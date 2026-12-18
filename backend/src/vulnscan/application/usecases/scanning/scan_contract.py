"""Scan use case: accept, compile, static analysis (C0) or reasoning (C1), verify, store.

Saves the scan after each step change so the UI can read progress.
"""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.pipeline.fix_check_stage import check_fixes
from vulnscan.application.pipeline.grounding_stage import split_by_grounding
from vulnscan.application.pipeline.reasoning_stage import run_reasoning
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import (
    StaticAnalysisFailed,
    StaticAnalyzerPort,
)
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmPort,
    LlmRequest,
    LlmResponse,
)
from vulnscan.application.ports.outbound.storage.artifact_store_port import ArtifactStorePort
from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditAction,
    AuditEvent,
    AuditLogPort,
)
from vulnscan.application.ports.outbound.storage.run_log_port import NoRunLog, RunLogPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.application.prompts.c1_single_call import PROMPT_VERSION
from vulnscan.domain.entities.contract import CodeBundle
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus, ScanStep
from vulnscan.domain.value_objects.assessment.severity import Severity

_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_scan_id() -> str:
    return uuid4().hex[:12]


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
    ) -> None:
        self._run_log: RunLogPort = run_log or NoRunLog()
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
        self._log(request.actor, "scan.requested", run, config=run.config)
        self._run_log.record(
            run.id,
            "scan.started",
            {
                "config": run.config,
                "input_sha256": input_hash,
                "main_file": bundle.main_path,
                "files": [f.path for f in bundle.files],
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
                return self._stop(request.actor, run)
        else:
            run.skip(ScanStep.STATIC_ANALYSIS, "C1 does not use static analysis")
        if request.config.uses_llm:
            if not self._reasoning(run, bundle, findings, request.bypass_llm_cache):
                return self._stop(request.actor, run)
        else:
            run.skip(ScanStep.REASONING, "C0 does not use an LLM")
        self._scans.save(run)

        self._verify(run, bundle, findings)
        run.start(ScanStep.REPORT, self._clock())
        run.complete(ScanStep.REPORT, self._clock())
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
        run.complete(ScanStep.STATIC_ANALYSIS, self._clock(), f"{len(found)} warnings")
        return True

    def _reasoning(
        self, run: ScanRun, bundle: CodeBundle, out: list[Finding], bypass_cache: bool = False
    ) -> bool:
        run.start(ScanStep.REASONING, self._clock())
        self._scans.save(run)

        def record_call(attempt: int, req: LlmRequest, resp: LlmResponse) -> None:
            self._run_log.record(
                run.id,
                "llm.call",
                {
                    "attempt": attempt,
                    "prompt_version": PROMPT_VERSION,
                    "model": resp.model,
                    "temperature": req.temperature,
                    "messages": [{"role": m.role, "content": m.content} for m in req.messages],
                    "response_schema": dict(req.response_schema or {}),
                    "response": resp.text,
                    "input_tokens": resp.usage.input_tokens,
                    "output_tokens": resp.usage.output_tokens,
                    "cached": resp.cached,
                },
            )

        try:
            outcome = run_reasoning(
                bundle, self._llm, on_call=record_call, bypass_cache=bypass_cache
            )
        except LlmCallFailed as exc:
            run.fail(ScanStep.REASONING, self._clock(), str(exc))
            return False
        out.extend(outcome.findings)
        detail = (
            f"{outcome.model}, {outcome.prompt_version}, "
            f"{outcome.usage.input_tokens} tokens in, {outcome.usage.output_tokens} tokens out, "
            f"{len(outcome.rejected)} malformed elements"
        )
        run.complete(ScanStep.REASONING, self._clock(), detail)
        return True

    def _verify(self, run: ScanRun, bundle: CodeBundle, findings: list[Finding]) -> None:
        run.start(ScanStep.VERIFICATION, self._clock())
        self._scans.save(run)
        compilation = run.compilation
        original_ok = compilation is not None and compilation.ok
        functions = compilation.functions if compilation is not None else ()
        grounded, ungrounded = split_by_grounding(findings, bundle, functions)
        checked = check_fixes(grounded, bundle, self._compiler, original_ok, self._static_analyzer)
        checked.sort(key=lambda f: (_SEVERITY_ORDER[f.severity], f.span.file, f.span.line_start))
        run.findings = [replace(f, id=f"F-{i:02d}") for i, f in enumerate(checked, start=1)]
        run.ungrounded = ungrounded
        anchor = "by AST" if functions else "by text"
        run.complete(
            ScanStep.VERIFICATION,
            self._clock(),
            f"{len(run.findings)} anchored, {len(ungrounded)} unanchored ({anchor})",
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
