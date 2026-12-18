from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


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
