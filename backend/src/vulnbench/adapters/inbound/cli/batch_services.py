"""What the benchmark commands need. Use cases are built lazily (factories) because building
them reads datasets or opens an LLM client; `--help` should not."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from vulnbench.application.ports.inbound.evaluation_ports import (
    BudgetCurvePort,
    BuildDatasetPort,
    BuildGradeSheetPort,
    ComputeMetricsPort,
    DeriveDatasetPort,
    MergeRunsPort,
    ReadGradesPort,
    RunBenchmarkPort,
    ScoreBenchmarkPort,
)
from vulnscan.application.experiments.configurations import ScanConfig


@dataclass
class BatchServices:
    build_dataset: Callable[[], BuildDatasetPort]
    derive_dataset: Callable[[], DeriveDatasetPort]
    run_benchmark: Callable[[ScanConfig], RunBenchmarkPort]
    score_benchmark: Callable[[], ScoreBenchmarkPort]
    compute_metrics: Callable[[], ComputeMetricsPort]
    build_grade_sheet: Callable[[], BuildGradeSheetPort]
    read_grades: Callable[[], ReadGradesPort]
    merge_runs: Callable[[], MergeRunsPort]
    budget_curve: Callable[[], BudgetCurvePort]
    output_dir: Path
    model: str
