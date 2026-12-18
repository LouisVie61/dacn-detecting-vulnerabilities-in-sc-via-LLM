"""Scores of a run: against the labels, per turn, and final metrics."""

from collections.abc import Mapping
from dataclasses import dataclass

from vulnbench.domain.services.metrics import LayerMetrics


@dataclass(frozen=True, slots=True)
class ScoreRequest:
    run_name: str
    tolerance: int
    without_notes: bool = False  # drop what counts as a note, whatever the config


@dataclass(frozen=True, slots=True)
class RecallRow:
    """Labels of one class in one layer and variant, and how many the run found."""

    layer: str
    variant: str
    category: str
    labels: int
    detected_strict: int
    detected_any: int
    detected_one_to_one: int = 0  # strict, each finding counted for one label only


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
    without_function: int = 0  # name no function, so anchored by file and lines only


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
class CurveRequest:
    run_name: str
    tolerance: int
    without_notes: bool = False  # drop what counts as a note, whatever the config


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
class MetricsRequest:
    """`grades`: (sample id, finding id) -> True real issue / False false alarm, for the graded
    findings of this run (unsure ones are left out)."""

    run_name: str
    tolerance: int
    grades: Mapping[tuple[str, str], bool]
    replicates: int = 1000
    seed: int = 20261116
    without_notes: bool = False  # drop what counts as a note, whatever the config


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
