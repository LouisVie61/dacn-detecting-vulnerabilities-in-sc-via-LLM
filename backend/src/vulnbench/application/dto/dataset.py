"""Frozen datasets: the manifest, building and deriving one."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from vulnbench.application.experiments.dataset_plan import DatasetPlan
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.value_objects.dataset_layer import CutoffSide, DatasetLayer, DatasetSplit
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
