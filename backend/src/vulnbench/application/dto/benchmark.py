"""Data passed in and out of the evaluation use cases (dataset build, benchmark run, scoring)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from vulnbench.application.experiments.dataset_plan import DatasetPlan
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.services.metrics import LayerMetrics
from vulnbench.domain.value_objects.dataset_layer import (
    CutoffSide,
    DatasetLayer,
    DatasetSplit,
)
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass


@dataclass(frozen=True, slots=True)
class SourceRevision:
    """Exact upstream version of a public dataset (written to the manifest and sources.lock)."""

    name: str
    url: str
    commit: str


@dataclass(frozen=True, slots=True)
class ManifestSample:
    sample: BenchmarkSample
    split: DatasetSplit
    variance_subset: bool
    loc_bucket: str
    compiler_version: str | None
    cutoff: Mapping[str, CutoffSide]
    renamed: Mapping[str, str] = field(default_factory=dict)
    near_duplicate_of: str | None = None


@dataclass(frozen=True, slots=True)
class BenchmarkManifest:
    name: str
    plan: str
    seed: int
    created_at: datetime
    sources: tuple[SourceRevision, ...]
    samples: tuple[ManifestSample, ...]
    # Set when derived from another manifest: parent, dropped samples, relabeling.
    derivation: Mapping[str, object] | None = None

    def select(
        self,
        split: DatasetSplit,
        variance_only: bool = False,
        layers: tuple[DatasetLayer, ...] = (),
    ) -> tuple[ManifestSample, ...]:
        return tuple(
            s
            for s in self.samples
            if s.split is split
            and (not variance_only or s.variance_subset)
            and (not layers or s.sample.layer in layers)
        )


@dataclass(frozen=True, slots=True)
class BuildDatasetRequest:
    plan: DatasetPlan
    name: str


@dataclass(frozen=True, slots=True)
class DroppedCandidate:
    sample_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class BuildDatasetReport:
    manifest_name: str
    manifest_sha256: str
    counts: Mapping[str, int]
    dropped: tuple[DroppedCandidate, ...]
    near_duplicates: int
    renamed_identifiers: int


@dataclass(frozen=True, slots=True)
class DeriveDatasetRequest:
    """`relabel`: source category -> new scanner class for its labels. `drop_ids`: samples to
    leave out (e.g. ones no configuration could run). `keep_variance_subset`: reuse the parent's
    variance subset instead of drawing it again, so repeat runs already made stay valid."""

    parent: str
    name: str
    require_static_analysis: bool
    relabel: Mapping[str, VulnerabilityClass]
    variance_subset_size: int
    note: str = ""
    drop_ids: tuple[str, ...] = ()
    keep_variance_subset: bool = False


@dataclass(frozen=True, slots=True)
class DeriveDatasetReport:
    manifest_name: str
    manifest_sha256: str
    counts: Mapping[str, int]
    dropped: tuple[DroppedCandidate, ...]
    relabeled_labels: int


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
class ScoreRequest:
    run_name: str
    tolerance: int


@dataclass(frozen=True, slots=True)
class RecallRow:
    """Labels of one class in one layer and variant, and how many the run found."""

    layer: str
    variant: str
    category: str
    labels: int
    detected_strict: int
    detected_any: int


@dataclass(frozen=True, slots=True)
class FindingRow:
    """What the run reported in one layer and variant."""

    layer: str
    variant: str
    samples: int
    findings: int
    on_label: int
    on_label_strict: int
    to_grade: int
    ungrounded: int
    llm_calls: int
    input_tokens: int
    output_tokens: int
    seconds: float
    # Fixed twins (L5): decoy places, and findings on them (same class / any class).
    decoys: int = 0
    decoy_hits_strict: int = 0
    decoy_hits_any: int = 0
    merged_findings: int = 0  # findings left after the scanner's merge rule


@dataclass(frozen=True, slots=True)
class GradingItem:
    """A finding that hit no label; a person decides if it is real, without seeing the config."""

    sample_id: str
    scan_id: str
    finding_id: str
    file: str
    line_start: int
    line_end: int
    category: str
    severity: str
    title: str
    explanation: str
    excerpt: str  # numbered code lines around the finding
    layer: str = ""  # for stratified grading samples; never shown on the sheet
    variant: str = ""


@dataclass(frozen=True, slots=True)
class ScoreReport:
    run_name: str
    manifest: str
    config: str
    model: str
    split: str
    tolerance: int
    samples_total: int
    samples_done: int
    recall: tuple[RecallRow, ...]
    findings: tuple[FindingRow, ...]
    grading: tuple[GradingItem, ...]

    @property
    def complete(self) -> bool:
        return self.samples_done == self.samples_total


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


@dataclass(frozen=True, slots=True)
class CurveRequest:
    run_name: str
    tolerance: int


@dataclass(frozen=True, slots=True)
class CurveRow:
    """Totals over the samples of one layer and variant if every audit stopped after `turns`."""

    layer: str
    variant: str
    turns: int
    labels: int
    detected_strict: int
    detected_any: int
    findings: int
    merged_away: int
    llm_calls: int
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True, slots=True)
class CurveReport:
    run_name: str
    config: str
    samples_total: int
    samples_done: int
    samples_without_trace: int
    rows: tuple[CurveRow, ...]

    @property
    def complete(self) -> bool:
        return self.samples_done == self.samples_total and not self.samples_without_trace


@dataclass(frozen=True, slots=True)
class GradeSheetRequest:
    """`sample` None lists every unmatched finding of the runs."""

    runs: tuple[str, ...]
    name: str
    seed: int = 1
    sample: int | None = None


@dataclass(frozen=True, slots=True)
class GradeSheetReport:
    findings: int
    sheet: str
    key: str


@dataclass(frozen=True, slots=True)
class MetricsRequest:
    """`grades`: (sample id, finding id) -> True real issue / False false alarm, for the graded
    findings of this run (unsure ones are left out)."""

    run_name: str
    tolerance: int
    grades: Mapping[tuple[str, str], bool]
    replicates: int = 1000
    seed: int = 20261116


@dataclass(frozen=True, slots=True)
class MetricsRow:
    layer: str
    variant: str
    metrics: LayerMetrics


@dataclass(frozen=True, slots=True)
class MetricsReport:
    run_name: str
    manifest: str
    config: str
    model: str
    split: str
    tolerance: int
    samples_total: int
    samples_done: int
    graded: int
    replicates: int
    seed: int
    rows: tuple[MetricsRow, ...]

    @property
    def complete(self) -> bool:
        return self.samples_done == self.samples_total
