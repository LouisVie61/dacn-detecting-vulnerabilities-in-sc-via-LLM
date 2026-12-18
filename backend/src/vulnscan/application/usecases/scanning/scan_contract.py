"""Scan use case: accept, compile, static analysis (C0) or LLM reasoning (C1 and C2), verify,
store.

Saves the scan after each step change so the UI can read progress. Every step is
reported to the run log as it happens, and every LLM call also to the audit log.
"""

from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import (
    ReasoningMode,
    ScanConfig,
    ToolAuditLimits,
)
from vulnscan.application.pipeline.fix_check_stage import check_fixes
from vulnscan.application.pipeline.grounding_stage import split_by_grounding
from vulnscan.application.pipeline.llm_trace import LlmTracer
from vulnscan.application.pipeline.reasoning_stage import (
    C1_PROMPT,
    ReasoningOutcome,
    SingleCallPrompt,
    run_reasoning,
)
from vulnscan.application.pipeline.tool_audit_stage import run_tool_audit
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import (
    StaticAnalysisFailed,
    StaticAnalyzerPort,
)
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmCallFailed, LlmPort
from vulnscan.application.ports.outbound.storage.artifact_store_port import ArtifactStorePort
from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditAction,
    AuditEvent,
    AuditLogPort,
)
from vulnscan.application.ports.outbound.storage.run_log_port import NoRunLog, RunLogPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.application.prompts.c2a_review_passes import REVIEW_PASSES
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.services.finding_merger import MergedFinding, merge_findings
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.scanning.step_record import ScanStep
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}
_SINGLE_CALL_PROMPTS: dict[ScanConfig, SingleCallPrompt] = {ScanConfig.C1: C1_PROMPT}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_scan_id() -> str:
    return uuid4().hex[:12]


def _brief(finding: Finding) -> dict[str, object]:
    return {
        "title": finding.title,
        "severity": finding.severity.value,
        "category": finding.category.value,
        "file": finding.span.file,
        "line_start": finding.span.line_start,
        "line_end": finding.span.line_end,
        "lines": f"{finding.span.line_start}-{finding.span.line_end}",
        "function": finding.function,
    }


def _reasoning_detail(outcome: ReasoningOutcome) -> str:
    detail = (
        f"{outcome.model}, {outcome.prompt_version}, "
        f"{outcome.usage.input_tokens} tokens in, {outcome.usage.output_tokens} tokens out, "
        f"{len(outcome.rejected)} malformed elements"
    )
    if outcome.ended_by:
        detail += f", {outcome.turns} turns, ended by {outcome.ended_by}"
    if outcome.passes_total:
        detail += f", passes {outcome.passes_completed}/{outcome.passes_total}"
    return detail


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
        limits: ToolAuditLimits | None = None,  # None: the configuration's own
    ) -> None:
        self._run_log: RunLogPort = run_log or NoRunLog()
        self._limits = limits
        self._compiler = compiler
        self._static_analyzer = static_analyzer
        self._llm = llm
        self._artifacts = artifacts
        self._scans = scans
        self._audit = audit
        self._clock = clock or _utc_now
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
        self._log(
            request.actor,
            "scan.requested",
            run,
            config=run.config,
            files=str(len(bundle.files)),
            bytes=str(sum(len(f.content.encode()) for f in bundle.files)),
        )
        self._run_log.record(
            run.id,
            "scan.started",
            {
                "config": run.config,
                "input_sha256": input_hash,
                "main_file": bundle.main_path,
                "files": [f.path for f in bundle.files],
                "lines": sum(len(f.lines()) for f in bundle.files),
            },
        )
        return run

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
        if request.config.uses_static_analysis:
            if not self._static_analysis(run, bundle, findings):
                self._emit_step(run, ScanStep.STATIC_ANALYSIS)
                return self._stop(request.actor, run)
        else:
            run.skip(
                ScanStep.STATIC_ANALYSIS, f"{request.config.value} does not use static analysis"
            )
        self._emit_step(run, ScanStep.STATIC_ANALYSIS)
        record_ids: dict[int, str] = {}
        if request.config.uses_llm:
            done = self._reasoning(run, bundle, findings, record_ids, request)
            self._emit_step(run, ScanStep.REASONING)
            if not done:
                return self._stop(request.actor, run)
        else:
            run.skip(ScanStep.REASONING, f"{request.config.value} does not use an LLM")
            self._emit_step(run, ScanStep.REASONING)
        self._scans.save(run)

        # A tool audit collects findings in parts over several turns: assemble them.
        assemble = request.config.reasoning_mode is ReasoningMode.TOOL_AUDIT
        self._verify(run, bundle, findings, record_ids, assemble)
        self._emit_step(run, ScanStep.VERIFICATION)
        run.start(ScanStep.REPORT, self._clock())
        run.complete(ScanStep.REPORT, self._clock())
        self._emit_step(run, ScanStep.REPORT)
        run.finish(self._clock())
        self._scans.save(run)
        self._log(request.actor, "scan.completed", run, findings=str(len(run.findings)))
        self._record_finish(run)
        return run

    def _record_finish(self, run: ScanRun) -> None:
        self._run_log.record(
            run.id,
            "scan.finished",
            {
                "status": run.status.value,
                "failure_reason": run.failure_reason,
                "duration_seconds": run.duration_seconds,
                "steps": {
                    r.step.value: {
                        "status": r.status.value,
                        "seconds": r.duration_seconds,
                        "detail": r.detail,
                    }
                    for r in run.steps.values()
                },
                "findings": [
                    {
                        "id": f.id,
                        "severity": f.severity.value,
                        "category": f.category.value,
                        "file": f.span.file,
                        "function": f.function,
                        "lines": [f.span.line_start, f.span.line_end],
                        "origin": f.origin.value,
                        "fix_check": f.fix_check.value,
                        "fix_warnings": list(f.fix_warnings),
                    }
                    for f in run.findings
                ],
                "ungrounded": [
                    {"reason": u.reason, "function": u.finding.function, "title": u.finding.title}
                    for u in run.ungrounded
                ],
            },
        )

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
        self._run_log.record(
            run.id,
            "compile",
            {
                "status": result.status.value,
                "compiler_version": result.compiler_version,
                "messages": list(result.messages),
                "functions": len(result.functions),
            },
        )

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
        self._run_log.record(run.id, "static.result", {"findings": [_brief(f) for f in found]})
        run.complete(ScanStep.STATIC_ANALYSIS, self._clock(), f"{len(found)} warnings")
        return True

    def _reasoning(
        self,
        run: ScanRun,
        bundle: CodeBundle,
        out: list[Finding],
        record_ids: dict[int, str],
        request: ScanRequest,
    ) -> bool:
        run.start(ScanStep.REASONING, self._clock())
        self._scans.save(run)

        def emit(kind: str, data: Mapping[str, object]) -> None:
            self._run_log.record(run.id, kind, data)

        def audit(outcome: Literal["ok", "error"], details: Mapping[str, str]) -> None:
            self._log(request.actor, "llm.called", run, outcome, **details)

        tracer = LlmTracer(self._llm, emit, audit, scan_id=run.id)
        try:
            if request.config.reasoning_mode is ReasoningMode.SINGLE_CALL:
                outcome = run_reasoning(
                    bundle,
                    self._llm,
                    prompt=_SINGLE_CALL_PROMPTS[request.config],
                    tracer=tracer,
                    bypass_cache=request.bypass_llm_cache,
                )
            else:
                outcome = run_tool_audit(
                    bundle,
                    tracer,
                    passes=REVIEW_PASSES,
                    limits=self._limits or request.config.limits,
                    bypass_cache=request.bypass_llm_cache,
                    emit=emit,
                )
        except LlmCallFailed as exc:
            run.fail(ScanStep.REASONING, self._clock(), str(exc))
            return False
        out.extend(outcome.findings)
        for finding, record_id in zip(outcome.findings, outcome.record_ids, strict=False):
            record_ids[id(finding)] = record_id
        run.complete(ScanStep.REASONING, self._clock(), _reasoning_detail(outcome))
        return True

    def _verify(
        self,
        run: ScanRun,
        bundle: CodeBundle,
        findings: list[Finding],
        record_ids: Mapping[int, str],
        assemble: bool,
    ) -> None:
        run.start(ScanStep.VERIFICATION, self._clock())
        self._scans.save(run)
        compilation = run.compilation
        original_ok = compilation is not None and compilation.ok
        functions = compilation.functions if compilation is not None else ()
        grounded, ungrounded = split_by_grounding(findings, bundle, functions)
        merged: list[MergedFinding] = []
        if assemble:
            # After anchoring, so a finding with wrong lines cannot absorb a correct one.
            grounded, merged = merge_findings(grounded)
            for m in merged:
                self._run_log.record(
                    run.id,
                    "finding.merged",
                    _brief(m.dropped)
                    | {
                        "record_id": record_ids.get(id(m.dropped)),
                        "into_record_id": record_ids.get(id(m.into)),
                    },
                )
        checked = check_fixes(grounded, bundle, self._compiler, original_ok, self._static_analyzer)
        # Checking a fix returns new objects in the same order: carry the record ids over.
        sources = [record_ids.get(id(f)) for f in grounded]
        ordered = sorted(
            zip(checked, sources, strict=True),
            key=lambda p: (_SEVERITY_ORDER[p[0].severity], p[0].span.file, p[0].span.line_start),
        )
        run.findings = []
        for i, (finding, record_id) in enumerate(ordered, start=1):
            final = replace(finding, id=f"F-{i:02d}")
            run.findings.append(final)
            self._run_log.record(
                run.id,
                "finding.verified",
                _brief(final)
                | {
                    "status": "anchored",
                    "finding_id": final.id,
                    "record_id": record_id,
                    "fix_check": final.fix_check.value,
                    "fix_warnings": list(final.fix_warnings),
                },
            )
        run.ungrounded = ungrounded
        for u in ungrounded:
            self._run_log.record(
                run.id,
                "finding.verified",
                _brief(u.finding)
                | {
                    "status": "ungrounded",
                    "reason": u.reason,
                    "record_id": record_ids.get(id(u.finding)),
                },
            )
        anchor = "by AST" if functions else "by text"
        counts = f"{len(run.findings)} anchored, {len(ungrounded)} unanchored"
        if assemble:
            counts += f", {len(merged)} merged"
        run.complete(ScanStep.VERIFICATION, self._clock(), f"{counts} ({anchor})")

    def _emit_step(self, run: ScanRun, step: ScanStep) -> None:
        record = run.steps[step]
        self._run_log.record(
            run.id,
            "step",
            {
                "step": step.value,
                "status": record.status.value,
                "seconds": record.duration_seconds,
                "detail": record.detail,
            },
        )

    def _stop(self, actor: str, run: ScanRun) -> ScanRun:
        assert run.status is ScanStatus.FAILED
        self._scans.save(run)
        self._log(actor, "scan.failed", run, outcome="error", reason=run.failure_reason or "")
        self._record_finish(run)
        return run

    def _log(
        self,
        actor: str,
        action: AuditAction,
        run: ScanRun,
        outcome: Literal["ok", "error"] = "ok",
        **details: str,
    ) -> None:
        self._audit.append(
            AuditEvent(
                at=self._clock(),
                actor=actor,
                action=action,
                target=run.id,
                input_sha256=run.input_hash,
                outcome=outcome,
                details=details,
            )
        )
