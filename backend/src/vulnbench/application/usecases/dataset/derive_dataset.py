"""Derive a new frozen dataset from an existing one, changing only what is asked.

Two changes are possible, both recorded in the new manifest:
- drop samples the static analyzer (Slither, C0) cannot run on, found by running it again, so
  every configuration is compared on samples all of them can process;
- relabel: give labels of one source category another scanner class (a label-mapping fix).

Every other sample keeps its id, files, labels, split and cutoff tags. Only the variance subset is
drawn again, so it holds samples that exist in the new dataset.
"""

import random
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime

from vulnbench.application.dto.dataset import (
    BenchmarkManifest,
    DeriveDatasetReport,
    DeriveDatasetRequest,
    DroppedCandidate,
    ManifestSample,
)
from vulnbench.application.ports.outbound.manifest_store_port import ManifestStorePort
from vulnbench.application.usecases.dataset.build_dataset import BuildDataset
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import (
    StaticAnalysisFailed,
    StaticAnalyzerPort,
)
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass

ProgressCallback = Callable[[str], None]


def relabel(
    sample: BenchmarkSample, mapping: Mapping[str, VulnerabilityClass]
) -> tuple[BenchmarkSample, int]:
    """Sample with labels (and decoys) of the given source categories moved to a new class;
    the sample's own class follows its first label. Returns the number of labels changed."""
    if not mapping:
        return sample, 0
    changed = 0

    def move(labels: tuple[GroundTruthLabel, ...]) -> tuple[GroundTruthLabel, ...]:
        nonlocal changed
        out = []
        for label in labels:
            new = mapping.get(label.source_category)
            if new is not None and new is not label.category:
                changed += 1
                label = replace(label, category=new)
            out.append(label)
        return tuple(out)

    labels, decoys = move(sample.labels), move(sample.decoys)
    if not changed:
        return sample, 0
    category = (
        mapping.get(sample.labels[0].source_category, sample.category)
        if labels
        else (sample.category)
    )
    return replace(sample, labels=labels, decoys=decoys, category=category), changed


class DeriveDataset:
    def __init__(
        self,
        compiler: CompilerPort,
        analyzer: StaticAnalyzerPort,
        manifests: ManifestStorePort,
        clock: Callable[[], datetime] | None = None,
        progress: ProgressCallback | None = None,
    ) -> None:
        self._compiler = compiler
        self._analyzer = analyzer
        self._manifests = manifests
        self._clock = clock or (lambda: datetime.now(UTC))
        self._progress = progress or (lambda _msg: None)

    def execute(self, request: DeriveDatasetRequest) -> DeriveDatasetReport:
        parent = self._manifests.load(request.parent)
        known = {item.sample.id for item in parent.samples}
        unknown = sorted(set(request.drop_ids) - known)
        if unknown:
            raise ValueError(f"Cannot drop samples not in {request.parent}: {unknown}")
        dropped: list[DroppedCandidate] = []
        relabeled = 0
        kept: list[ManifestSample] = []
        for index, item in enumerate(parent.samples, start=1):
            sample = item.sample
            if sample.id in request.drop_ids:
                dropped.append(
                    DroppedCandidate(sample.id, f"dropped on request: {request.note}"[:300])
                )
                continue
            if request.require_static_analysis:
                self._progress(f"analyze {index}/{len(parent.samples)} {sample.id}")
                # Compile first, as a scan does: the analyzer reuses the solc version that compiled.
                self._compiler.compile(sample.bundle())
                try:
                    self._analyzer.analyze(sample.bundle())
                except StaticAnalysisFailed as exc:
                    dropped.append(
                        DroppedCandidate(sample.id, f"static analyzer cannot run: {exc}"[:300])
                    )
                    continue
            new_sample, changed = relabel(sample, request.relabel)
            relabeled += changed
            flag = item.variance_subset if request.keep_variance_subset else False
            kept.append(replace(item, sample=new_sample, variance_subset=flag))

        if not request.keep_variance_subset:
            rng = random.Random(parent.seed)
            kept = BuildDataset._mark_variance_subset(kept, request.variance_subset_size, rng)
        derivation = {
            "parent": parent.name,
            "parent_sha256": self._manifests.digest(parent.name),
            "dropped": [{"id": d.sample_id, "reason": d.reason} for d in dropped],
            "relabel": {k: v.value for k, v in sorted(request.relabel.items())},
            "relabeled_labels": relabeled,
            "note": request.note,
        }
        manifest = BenchmarkManifest(
            name=request.name,
            plan=parent.plan,
            seed=parent.seed,
            created_at=self._clock(),
            sources=parent.sources,
            samples=tuple(kept),
            derivation=derivation,
        )
        digest = self._manifests.save(manifest)
        counts = Counter(f"{m.sample.layer}/{m.sample.variant}/{m.split}" for m in kept)
        return DeriveDatasetReport(
            manifest_name=request.name,
            manifest_sha256=digest,
            counts=dict(sorted(counts.items())),
            dropped=tuple(dropped),
            relabeled_labels=relabeled,
        )
