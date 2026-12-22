"""Scan use case: accept, compile, static analysis (C0) or LLM reasoning (C2a-v2),
verify, store.

Saves the scan after each step change so the UI can read progress. What happens is
reported through `ScanTrail`.
"""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.pipeline.fix_check_stage import check_fixes
from vulnscan.application.pipeline.grounding_stage import split_by_grounding
from vulnscan.application.pipeline.llm_trace import LlmTracer
from vulnscan.application.pipeline.review_sheet_stage import (
    ReasoningOutcome,
    run_review_sheet,
)
from vulnscan.application.ports.outbound.analysis.code_facts_port import (
    CodeFactsPort,
    CodeFactsUnavailable,
)
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import (
    StaticAnalysisFailed,
    StaticAnalyzerPort,
)
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmCallFailed, LlmPort
from vulnscan.application.ports.outbound.storage.artifact_store_port import ArtifactStorePort
from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditLogPort,
)
from vulnscan.application.ports.outbound.storage.run_log_port import NoRunLog, RunLogPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.application.prompts.facts_appendix import build_facts_appendix
from vulnscan.application.usecases.scanning.scan_trail import ScanTrail
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.services.review_triage import is_note
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepStatus
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_scan_id() -> str:
    return uuid4().hex[:12]


def _reasoning_detail(outcome: ReasoningOutcome) -> str:
    return (
        f"{outcome.model}, {outcome.prompt_version}, "
        f"{outcome.usage.input_tokens} tokens in, {outcome.usage.output_tokens} tokens out, "
        f"{len(outcome.rejected)} malformed elements"
        + (f", {outcome.note}" if outcome.note else "")
    )


class ScanContract:
    def __init__(
        self,
        *,
        compiler: CompilerPort,
        static_analyzer: StaticAnalyzerPort,
        llm: LlmPort,
        artifacts: ArtifactStorePort,
        scans: ScanRepositoryPort,
        audit: AuditLogPort,
        clock: Callable[[], datetime] | None = None,
        new_id: Callable[[], str] | None = None,
        run_log: RunLogPort | None = None,
        code_facts: CodeFactsPort | None = None,
    ) -> None:
        self._code_facts = code_facts
        self._compiler = compiler
        self._static_analyzer = static_analyzer
        self._llm = llm
        self._artifacts = artifacts
        self._scans = scans
        self._clock = clock or _utc_now
        self._trail = ScanTrail(run_log or NoRunLog(), audit, self._clock)
        self._new_id = new_id or _new_scan_id

    def execute(self, request: ScanRequest) -> ScanRun:
        """Accept and scan at once (CLI). Web uses `submit`, then `process` in a background job."""
        return self.process(self.submit(request), request)

    def submit(self, request: ScanRequest) -> ScanRun:
        """Validate input, store code and scan (steps `pending`), write audit; does not scan yet.

        Raises `DomainError` if the code bundle is invalid.
        """
        bundle = CodeBundle(request.files, request.main_path)
        input_hash = bundle.content_hash()
        run = ScanRun(
            id=self._new_id(),
            config=request.config.value,
            input_hash=input_hash,
            main_path=bundle.main_path,
            created_at=self._clock(),
            sources=bundle.files,
        )
        for source in bundle.files:
            self._artifacts.put(f"inputs/{input_hash}/{source.path}", source.content.encode())
        self._scans.save(run)
        self._trail.accepted(request.actor, run, bundle)
        return run

    def abandon(self, run: ScanRun, request: ScanRequest, reason: str) -> ScanRun:
        """Mark a `submit`ted scan that will never be processed as `failed`."""
        run.abort(self._clock(), reason)
        return self._stop(request.actor, run)

    def process(self, run: ScanRun, request: ScanRequest) -> ScanRun:
        """Run the steps for a scan already `submit`ted with the same `request`.

        Unexpected errors (bugs, tool crash) must not leave the scan stuck in `running`:
        mark `failed`, save, write audit, then re-raise for the caller to log.
        """
        bundle = CodeBundle(request.files, request.main_path)
        if bundle.content_hash() != run.input_hash:
            raise ValueError("request does not match the accepted scan")
        try:
            return self._process(run, request, bundle)
        except Exception as exc:
            if run.status is ScanStatus.RUNNING:
                run.abort(self._clock(), f"Internal error: {type(exc).__name__}")
                self._stop(request.actor, run)
            raise

    def _process(self, run: ScanRun, request: ScanRequest, bundle: CodeBundle) -> ScanRun:
        self._compile(run, bundle)
        findings: list[Finding] = []
        appendix = ""
        if request.config.uses_static_analysis:
            if not self._static_analysis(run, bundle, findings):
                self._trail.step(run, ScanStep.STATIC_ANALYSIS)
                return self._stop(request.actor, run)
        elif request.config.uses_facts:
            made = self._facts(run, bundle, request)
            if made is None:
                self._trail.step(run, ScanStep.STATIC_ANALYSIS)
                return self._stop(request.actor, run)
            appendix = made
        else:
            run.skip(
                ScanStep.STATIC_ANALYSIS, f"{request.config.value} does not use static analysis"
            )
        self._trail.step(run, ScanStep.STATIC_ANALYSIS)
        if request.config.uses_llm:
            done = self._reasoning(run, bundle, findings, request, appendix)
            self._trail.step(run, ScanStep.REASONING)
            if not done:
                return self._stop(request.actor, run)
        else:
            run.skip(ScanStep.REASONING, f"{request.config.value} does not use an LLM")
            self._trail.step(run, ScanStep.REASONING)
        self._scans.save(run)

        self._verify(run, bundle, findings, request.config.separates_notes)
        self._trail.step(run, ScanStep.VERIFICATION)
        run.start(ScanStep.REPORT, self._clock())
        run.complete(ScanStep.REPORT, self._clock())
        self._trail.step(run, ScanStep.REPORT)
        run.finish(self._clock())
        self._scans.save(run)
        self._trail.finished(request.actor, run)
        return run

    def _compile(self, run: ScanRun, bundle: CodeBundle) -> None:
        run.start(ScanStep.COMPILE, self._clock())
        self._scans.save(run)
        result = self._compiler.compile(bundle)
        run.compilation = result
        detail = result.status.value
        if result.compiler_version:
            detail += f", solc {result.compiler_version}"
        run.complete(ScanStep.COMPILE, self._clock(), detail)
        self._scans.save(run)
        self._trail.compiled(run, result)

    def _static_analysis(self, run: ScanRun, bundle: CodeBundle, out: list[Finding]) -> bool:
        if run.compilation is None or not run.compilation.ok:
            reason = "Does not compile, so static analysis is not possible"
            run.fail(ScanStep.STATIC_ANALYSIS, self._clock(), reason)
            return False
        run.start(ScanStep.STATIC_ANALYSIS, self._clock())
        self._scans.save(run)
        try:
            found = self._static_analyzer.analyze(bundle)
        except StaticAnalysisFailed as exc:
            run.fail(ScanStep.STATIC_ANALYSIS, self._clock(), str(exc))
            return False
        out.extend(found)
        self._trail.static_result(run, found)
        run.complete(ScanStep.STATIC_ANALYSIS, self._clock(), f"{len(found)} warnings")
        return True

    def _facts(self, run: ScanRun, bundle: CodeBundle, request: ScanRequest) -> str | None:
        """The Facts appendix ('' when there is nothing to show), or None when the scan stops.

        Like C2a-v2, a scan that cannot get Facts still runs when `keep_partial` (CLI, web): the
        step is skipped with the reason. A benchmark run fails instead, so a sample without Facts
        never passes for a sample of this configuration."""
        compilation = run.compilation
        if compilation is None or not compilation.ok:
            run.skip(ScanStep.STATIC_ANALYSIS, "Does not compile, so there are no Facts")
            return ""
        if self._code_facts is None:
            return self._no_facts(run, request, "No Facts reader is configured")
        run.start(ScanStep.STATIC_ANALYSIS, self._clock())
        self._scans.save(run)
        try:
            facts = self._code_facts.extract(bundle, compilation.functions)
        except CodeFactsUnavailable as exc:
            return self._no_facts(run, request, str(exc))
        appendix = build_facts_appendix(facts)
        self._trail.facts(run, facts, len(appendix))
        run.complete(
            ScanStep.STATIC_ANALYSIS,
            self._clock(),
            f"{facts.fact_count} Facts, {len(facts.unreadable_functions())} unreadable functions",
        )
        return appendix

    def _no_facts(self, run: ScanRun, request: ScanRequest, reason: str) -> str | None:
        if request.keep_partial:
            if run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.RUNNING:
                run.complete(ScanStep.STATIC_ANALYSIS, self._clock(), f"No Facts: {reason}")
            else:
                run.skip(ScanStep.STATIC_ANALYSIS, f"No Facts: {reason}")
            return ""
        if run.steps[ScanStep.STATIC_ANALYSIS].status is not StepStatus.RUNNING:
            run.start(ScanStep.STATIC_ANALYSIS, self._clock())
        run.fail(ScanStep.STATIC_ANALYSIS, self._clock(), reason)
        return None

    def _reasoning(
        self,
        run: ScanRun,
        bundle: CodeBundle,
        out: list[Finding],
        request: ScanRequest,
        facts_appendix: str = "",
    ) -> bool:
        run.start(ScanStep.REASONING, self._clock())
        self._scans.save(run)

        emit = self._trail.event_sink(run)
        tracer = LlmTracer(
            self._llm, emit, self._trail.llm_audit_sink(request.actor, run), scan_id=run.id
        )
        try:
            functions = run.compilation.functions if run.compilation is not None else ()
            outcome = run_review_sheet(
                bundle,
                functions,
                tracer,
                emit,
                bypass_cache=request.bypass_llm_cache,
                keep_partial=request.keep_partial,
                facts_appendix=facts_appendix,
            )
        except LlmCallFailed as exc:
            run.fail(ScanStep.REASONING, self._clock(), str(exc))
            return False
        out.extend(outcome.findings)
        run.complete(ScanStep.REASONING, self._clock(), _reasoning_detail(outcome))
        return True

    def _verify(
        self,
        run: ScanRun,
        bundle: CodeBundle,
        findings: list[Finding],
        separates_notes: bool,
    ) -> None:
        run.start(ScanStep.VERIFICATION, self._clock())
        self._scans.save(run)
        compilation = run.compilation
        original_ok = compilation is not None and compilation.ok
        functions = compilation.functions if compilation is not None else ()
        grounded, ungrounded = split_by_grounding(findings, bundle, functions)
        checked = check_fixes(grounded, bundle, self._compiler, original_ok, self._static_analyzer)
        if separates_notes:
            checked = [replace(f, note=is_note(f)) for f in checked]
        ordered = sorted(
            checked,
            key=lambda f: (f.note, _SEVERITY_ORDER[f.severity], f.span.file, f.span.line_start),
        )
        run.findings = []
        for i, finding in enumerate(ordered, start=1):
            final = replace(finding, id=f"F-{i:02d}")
            run.findings.append(final)
            self._trail.anchored(run, final)
        run.ungrounded = ungrounded
        for u in ungrounded:
            self._trail.ungrounded(run, u)
        anchor = "by AST" if functions else "by text"
        counts = f"{len(run.findings)} anchored, {len(ungrounded)} unanchored"
        if separates_notes:
            counts += f", {sum(f.note for f in run.findings)} notes"
        run.complete(ScanStep.VERIFICATION, self._clock(), f"{counts} ({anchor})")

    def _stop(self, actor: str, run: ScanRun) -> ScanRun:
        assert run.status is ScanStatus.FAILED
        self._scans.save(run)
        self._trail.finished(actor, run)
        return run
