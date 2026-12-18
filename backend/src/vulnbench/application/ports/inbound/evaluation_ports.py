"""Inbound ports of the evaluation use cases, called by the batch CLI."""

from typing import Protocol

from vulnbench.application.dto.benchmark import (
    BenchmarkRunRequest,
    BenchmarkRunSummary,
    BuildDatasetReport,
    BuildDatasetRequest,
    DeriveDatasetReport,
    DeriveDatasetRequest,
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
