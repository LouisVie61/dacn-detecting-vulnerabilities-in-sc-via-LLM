"""The record of one scan: every step to the run log as it happens (what a benchmark or a trace
reads back), and the actions that matter for accountability to the audit log.
"""

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Literal

from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditAction,
    AuditEvent,
    AuditLogPort,
)
from vulnscan.application.ports.outbound.storage.run_log_port import RunLogPort
from vulnscan.domain.entities.finding import Finding, UngroundedFinding
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.value_objects.compilation.compile_status import CompilationResult
from vulnscan.domain.value_objects.scanning.step_record import ScanStep
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle
from vulnscan.domain.value_objects.static_analysis.code_facts import CodeFacts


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


class ScanTrail:
    def __init__(
        self, run_log: RunLogPort, audit: AuditLogPort, clock: Callable[[], datetime]
    ) -> None:
        self._run_log = run_log
        self._audit = audit
        self._clock = clock

    def event_sink(self, run: ScanRun) -> Callable[[str, Mapping[str, object]], None]:
        def emit(kind: str, data: Mapping[str, object]) -> None:
            self._run_log.record(run.id, kind, data)

        return emit

    def llm_audit_sink(
        self, actor: str, run: ScanRun
    ) -> Callable[[Literal["ok", "error"], Mapping[str, str]], None]:
        def audit(outcome: Literal["ok", "error"], details: Mapping[str, str]) -> None:
            self._log(actor, "llm.called", run, outcome, **details)

        return audit

    def accepted(self, actor: str, run: ScanRun, bundle: CodeBundle) -> None:
        self._log(
            actor,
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
                "input_sha256": run.input_hash,
                "main_file": bundle.main_path,
                "files": [f.path for f in bundle.files],
                "lines": sum(len(f.lines()) for f in bundle.files),
            },
        )

    def step(self, run: ScanRun, step: ScanStep) -> None:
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

    def compiled(self, run: ScanRun, result: CompilationResult) -> None:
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

    def static_result(self, run: ScanRun, found: Sequence[Finding]) -> None:
        self._run_log.record(run.id, "static.result", {"findings": [_brief(f) for f in found]})

    def facts(self, run: ScanRun, facts: CodeFacts, appendix_chars: int) -> None:
        """The whole snapshot, so a run can be read and reproduced without Slither."""
        self._run_log.record(
            run.id,
            "facts.result",
            {
                "appendix_chars": appendix_chars,
                "unreadable": [
                    {"function": f.name, "reason": e.unreadable}
                    for e in facts.functions
                    for f in (e.function,)
                    if e.unreadable is not None
                ],
                "facts": [
                    {
                        "id": f.id,
                        "kind": f.kind.value,
                        "file": f.file,
                        "lines": list(f.lines),
                        "text": f.text,
                    }
                    for e in facts.functions
                    for f in e.facts
                ],
            },
        )

    def anchored(self, run: ScanRun, finding: Finding) -> None:
        self._run_log.record(
            run.id,
            "finding.verified",
            _brief(finding)
            | {
                "status": "anchored",
                "finding_id": finding.id,
                "note": finding.note,
                "fix_check": finding.fix_check.value,
                "fix_warnings": list(finding.fix_warnings),
            },
        )

    def ungrounded(self, run: ScanRun, item: UngroundedFinding) -> None:
        self._run_log.record(
            run.id,
            "finding.verified",
            _brief(item.finding) | {"status": "ungrounded", "reason": item.reason},
        )

    def finished(self, actor: str, run: ScanRun) -> None:
        if run.status is ScanStatus.FAILED:
            self._log(actor, "scan.failed", run, outcome="error", reason=run.failure_reason or "")
        else:
            self._log(actor, "scan.completed", run, findings=str(len(run.findings)))
        self._record_finish(run)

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
