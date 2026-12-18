from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum

from vulnscan.domain.entities.contract import SourceFile
from vulnscan.domain.entities.finding import Finding, UngroundedFinding
from vulnscan.domain.value_objects.compilation.compile_status import CompilationResult


class ScanStep(StrEnum):
    """Steps of one scan, in execution order."""

    COMPILE = "compile"
    STATIC_ANALYSIS = "static_analysis"
    REASONING = "reasoning"
    VERIFICATION = "verification"
    REPORT = "report"


class StepStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    SKIPPED = "skipped"
    FAILED = "failed"


class ScanStatus(StrEnum):
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class StepRecord:
    step: ScanStep
    status: StepStatus = StepStatus.PENDING
    started_at: datetime | None = None
    finished_at: datetime | None = None
    detail: str = ""

    @property
    def duration_seconds(self) -> float | None:
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()


def _initial_steps() -> dict[ScanStep, StepRecord]:
    return {s: StepRecord(step=s) for s in ScanStep}


@dataclass
class ScanRun:
    """One scan: configuration, per-step state, results."""

    id: str
    config: str
    input_hash: str
    main_path: str
    created_at: datetime
    status: ScanStatus = ScanStatus.RUNNING
    steps: dict[ScanStep, StepRecord] = field(default_factory=_initial_steps)
    compilation: CompilationResult | None = None
    findings: list[Finding] = field(default_factory=list)
    ungrounded: list[UngroundedFinding] = field(default_factory=list)
    finished_at: datetime | None = None
    failure_reason: str | None = None
    sources: tuple[SourceFile, ...] = ()  # scanned code, so the report can show snippets

    def start(self, step: ScanStep, at: datetime) -> None:
        self._set(step, status=StepStatus.RUNNING, started_at=at)

    def complete(self, step: ScanStep, at: datetime, detail: str = "") -> None:
        self._set(step, status=StepStatus.DONE, finished_at=at, detail=detail)

    def skip(self, step: ScanStep, detail: str = "") -> None:
        self._set(step, status=StepStatus.SKIPPED, detail=detail)

    def fail(self, step: ScanStep, at: datetime, reason: str) -> None:
        """A failed step stops the whole scan; later steps stay `pending`."""
        self._set(step, status=StepStatus.FAILED, finished_at=at, detail=reason)
        self.status = ScanStatus.FAILED
        self.failure_reason = reason
        self.finished_at = at

    def abort(self, at: datetime, reason: str) -> None:
        """Stop a scan from outside (e.g. process killed): the running step becomes `failed`."""
        running = [s for s, r in self.steps.items() if r.status is StepStatus.RUNNING]
        if running:
            self.fail(running[0], at, reason)
        else:
            self.status = ScanStatus.FAILED
            self.failure_reason = reason
            self.finished_at = at

    def finish(self, at: datetime) -> None:
        self.status = ScanStatus.DONE
        self.finished_at = at

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.created_at).total_seconds()

    def _set(self, step: ScanStep, **changes: object) -> None:
        self.steps[step] = replace(self.steps[step], **changes)  # type: ignore[arg-type]
