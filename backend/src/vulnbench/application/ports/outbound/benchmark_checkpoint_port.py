from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class SampleState(StrEnum):
    """`quota_stopped` and `error` samples are retried when the same run is started again."""

    PENDING = "pending"
    DONE = "done"
    ERROR = "error"
    QUOTA_STOPPED = "quota_stopped"


@dataclass(frozen=True, slots=True)
class BenchmarkRunInfo:
    """What a run is; resuming must use exactly the same values."""

    run_name: str
    manifest: str
    manifest_sha256: str
    config: str
    model: str
    split: str
    variance_only: bool
    bypass_llm_cache: bool
    created_at: datetime


@dataclass(frozen=True, slots=True)
class SampleCheckpoint:
    run_name: str
    sample_id: str
    state: SampleState
    scan_id: str | None
    attempts: int
    error: str | None
    llm_calls: int
    input_tokens: int
    output_tokens: int
    seconds: float
    updated_at: datetime


class BenchmarkCheckpointPort(Protocol):
    def get_run(self, run_name: str) -> BenchmarkRunInfo | None: ...

    def save_run(self, info: BenchmarkRunInfo) -> None: ...

    def get(self, run_name: str, sample_id: str) -> SampleCheckpoint | None: ...

    def save(self, checkpoint: SampleCheckpoint) -> None: ...

    def list(self, run_name: str) -> tuple[SampleCheckpoint, ...]: ...
