"""Inbound ports of the evaluation use cases, called by the batch CLI."""

from collections.abc import Sequence
from typing import Protocol

from vulnbench.application.dto.benchmark_run import (
    BenchmarkRunRequest,
    BenchmarkRunSummary,
    MergeRunsReport,
    MergeRunsRequest,
)
from vulnbench.application.dto.dataset import (
    BuildDatasetReport,
    BuildDatasetRequest,
    DeriveDatasetReport,
    DeriveDatasetRequest,
)
from vulnbench.application.dto.grading import GradeSheetReport, GradeSheetRequest
from vulnbench.application.dto.scoring import (
    CurveReport,
    CurveRequest,
    MetricsReport,
    MetricsRequest,
    ScoreReport,
    ScoreRequest,
)


class BuildDatasetPort(Protocol):
    def execute(self, request: BuildDatasetRequest) -> BuildDatasetReport: ...


class DeriveDatasetPort(Protocol):
    def execute(self, request: DeriveDatasetRequest) -> DeriveDatasetReport: ...


class RunBenchmarkPort(Protocol):
    def execute(self, request: BenchmarkRunRequest) -> BenchmarkRunSummary: ...


class ScoreBenchmarkPort(Protocol):
    def execute(self, request: ScoreRequest) -> ScoreReport: ...


class ComputeMetricsPort(Protocol):
    def execute(self, request: MetricsRequest) -> MetricsReport: ...


class BuildGradeSheetPort(Protocol):
    def execute(self, request: GradeSheetRequest) -> GradeSheetReport: ...


class MergeRunsPort(Protocol):
    def execute(self, request: MergeRunsRequest) -> MergeRunsReport: ...


class BudgetCurvePort(Protocol):
    def execute(self, request: CurveRequest) -> CurveReport: ...


class ReadGradesPort(Protocol):
    def execute(self, folders: Sequence[str], run: str) -> dict[tuple[str, str], bool]: ...
