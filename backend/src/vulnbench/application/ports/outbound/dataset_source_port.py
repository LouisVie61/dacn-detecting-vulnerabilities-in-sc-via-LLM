from typing import Protocol

from vulnbench.application.dto.dataset import SourceRevision
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample


class DatasetSourcePort(Protocol):
    """A labeled dataset on disk, read as `original` samples (no cleaning, no selection)."""

    def revision(self) -> SourceRevision: ...

    def load(self) -> tuple[BenchmarkSample, ...]: ...
