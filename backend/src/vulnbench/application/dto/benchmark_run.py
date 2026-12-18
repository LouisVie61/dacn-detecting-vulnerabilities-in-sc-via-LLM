"""Running a configuration on a dataset, and merging repeat runs."""

from dataclasses import dataclass

from vulnbench.domain.value_objects.dataset_layer import DatasetLayer, DatasetSplit
from vulnscan.application.experiments.configurations import ScanConfig


@dataclass(frozen=True, slots=True)
class BenchmarkRunRequest:
    manifest: str
    run_name: str
    config: ScanConfig
    split: DatasetSplit
    variance_only: bool = False
    layers: tuple[DatasetLayer, ...] = ()
    limit: int | None = None
    bypass_llm_cache: bool = False  # repeat runs: fresh answers, not the cached first run


@dataclass(frozen=True, slots=True)
class BenchmarkRunSummary:
    run_name: str
    total: int
    done: int
    error: int
    pending: int
    quota_stopped: int
    stopped_reason: str | None
    llm_calls: int
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True, slots=True)
class MergeRunsRequest:
    runs: tuple[str, ...]
    name: str


@dataclass(frozen=True, slots=True)
class MergeRunsReport:
    run_name: str
    config: str
    samples_merged: int
    samples_skipped: int  # not done in every source run
    findings_before: int
    findings_after: int
    llm_calls: int
    input_tokens: int
    output_tokens: int
