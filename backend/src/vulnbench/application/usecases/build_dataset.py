"""Build a frozen evaluation dataset from labeled sources, following a `DatasetPlan`.

Steps: load original samples, drop exact duplicates, make the planned variants (clean: comments
blanked, revealing names renamed, lines unchanged), keep only samples whose every variant
compiles, split dev/test by group, pick per class with LOC strata, flag near duplicates across
layers, choose the variance subset, tag each sample against each model's cutoff, store.
"""

import random
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime

from vulnbench.application.dto.benchmark import (
    BenchmarkManifest,
    BuildDatasetReport,
    BuildDatasetRequest,
    DroppedCandidate,
    ManifestSample,
    SourceRevision,
)
from vulnbench.application.experiments.dataset_plan import DatasetPlan, LayerPlan, loc_bucket
from vulnbench.application.ports.outbound.dataset_source_port import DatasetSourcePort
from vulnbench.application.ports.outbound.manifest_store_port import ManifestStorePort
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.services.knowledge_cutoff import cutoff_side
from vulnbench.domain.services.near_duplicates import jaccard, normalized_hash, shingles
from vulnbench.domain.services.source_sanitizing import (
    apply_renames,
    blank_comments,
    plan_renames,
)
from vulnbench.domain.services.stratified_sampling import split_groups, stratified_pick
from vulnbench.domain.value_objects.dataset_layer import (
    DatasetLayer,
    DatasetSplit,
    SampleVariant,
)
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import (
    StaticAnalysisFailed,
    StaticAnalyzerPort,
)
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

ProgressCallback = Callable[[str], None]


def _utc_now() -> datetime:
    return datetime.now(UTC)


Variant = tuple[BenchmarkSample, dict[str, str], str | None]  # sample, renames, solc version
Candidate = tuple[BenchmarkSample, list[Variant]]  # original sample and its compiled variants


_OWN_TYPE_LAYERS = (DatasetLayer.L1_SMARTBUGS, DatasetLayer.L2_SOLIDIFI)


def _stratum(sample: BenchmarkSample) -> str:
    """Sampling stratum: for L1 and L2 the dataset's own bug type (SolidiFI has two types that
    map to one scanner class, and each type gets its own quota); for the other layers, whose
    `source_category` is a finding title or a template name, the scanner class."""
    if sample.layer in _OWN_TYPE_LAYERS and sample.labels:
        return sample.labels[0].source_category
    return sample.category.value


def _make_variant(
    sample: BenchmarkSample, variant: SampleVariant, layer_plan: LayerPlan
) -> tuple[BenchmarkSample, dict[str, str]]:
    base_id = sample.id.rsplit(":", 1)[0]
    if variant is SampleVariant.ORIGINAL:
        return replace(sample, id=f"{base_id}:{variant}", variant=variant), {}
    if variant is not SampleVariant.CLEAN:
        raise ValueError(f"variant {variant} is not built from sources")
    blanked = [blank_comments(f.content) for f in sample.files]
    mapping = plan_renames(blanked, layer_plan.is_revealing)
    files = tuple(
        SourceFile(f.path, apply_renames(text, mapping))
        for f, text in zip(sample.files, blanked, strict=True)
    )
    return replace(sample, id=f"{base_id}:{variant}", variant=variant, files=files), mapping


class BuildDataset:
    def __init__(
        self,
        sources: Sequence[DatasetSourcePort],
        compiler: CompilerPort,
        manifests: ManifestStorePort,
        analyzer: StaticAnalyzerPort | None = None,
        clock: Callable[[], datetime] | None = None,
        progress: ProgressCallback | None = None,
    ) -> None:
        self._sources = sources
        self._compiler = compiler
        self._analyzer = analyzer  # when set, a sample must also be analyzable by C0
        self._manifests = manifests
        self._clock = clock or _utc_now
        self._progress = progress or (lambda _msg: None)

    def execute(self, request: BuildDatasetRequest) -> BuildDatasetReport:
        plan = request.plan
        rng = random.Random(plan.seed)
        dropped: list[DroppedCandidate] = []
        layer_plans = {lp.layer: lp for lp in plan.layers}

        originals: dict[str, list[BenchmarkSample]] = defaultdict(list)
        revisions: list[SourceRevision] = []
        for source in self._sources:
            revisions.append(source.revision())
            for sample in source.load():
                if sample.layer in layer_plans:
                    originals[sample.layer].append(sample)

        chosen: list[ManifestSample] = []
        renamed_total = 0
        for layer_plan in plan.layers:
            pool = sorted(originals.get(layer_plan.layer, []), key=lambda s: s.id)
            pool = self._drop_exact_duplicates(pool, dropped)
            usable: list[Candidate] = []
            for index, sample in enumerate(pool, start=1):
                self._progress(f"{layer_plan.layer}: compile {index}/{len(pool)} {sample.id}")
                variants = self._compiled_variants(sample, layer_plan, dropped)
                if variants is not None:
                    usable.append((sample, variants))
            picked = self._pick(usable, layer_plan, plan, rng)
            for split, (_sample, variants) in picked:
                for variant_sample, renamed, version in variants:
                    renamed_total += len(renamed)
                    chosen.append(
                        ManifestSample(
                            sample=variant_sample,
                            split=split,
                            variance_subset=False,
                            loc_bucket=loc_bucket(variant_sample.loc),
                            compiler_version=version,
                            cutoff={
                                model: cutoff_side(
                                    variant_sample.source_date, year, month, plan.buffer_months
                                )
                                for model, (year, month) in sorted(plan.model_cutoffs.items())
                            },
                            renamed=renamed,
                        )
                    )

        chosen, near = self._flag_near_duplicates(chosen, plan.near_duplicate_threshold)
        chosen = self._mark_variance_subset(chosen, plan.variance_subset_size, rng)
        manifest = BenchmarkManifest(
            name=request.name,
            plan=plan.name,
            seed=plan.seed,
            created_at=self._clock(),
            sources=tuple(revisions),
            samples=tuple(chosen),
        )
        digest = self._manifests.save(manifest)
        counts = Counter(f"{m.sample.layer}/{m.sample.variant}/{m.split}" for m in chosen)
        return BuildDatasetReport(
            manifest_name=request.name,
            manifest_sha256=digest,
            counts=dict(sorted(counts.items())),
            dropped=tuple(dropped),
            near_duplicates=near,
            renamed_identifiers=renamed_total,
        )

    @staticmethod
    def _drop_exact_duplicates(
        pool: list[BenchmarkSample], dropped: list[DroppedCandidate]
    ) -> list[BenchmarkSample]:
        seen: dict[str, str] = {}
        kept: list[BenchmarkSample] = []
        for sample in pool:
            key = "|".join(normalized_hash(f.content) for f in sample.files)
            if key in seen:
                dropped.append(DroppedCandidate(sample.id, f"exact duplicate of {seen[key]}"))
                continue
            seen[key] = sample.id
            kept.append(sample)
        return kept

    def _compiled_variants(
        self, sample: BenchmarkSample, layer_plan: LayerPlan, dropped: list[DroppedCandidate]
    ) -> list[Variant] | None:
        variants: list[Variant] = []
        for variant in layer_plan.variants:
            variant_sample, renamed = _make_variant(sample, variant, layer_plan)
            result = self._compiler.compile(variant_sample.bundle())
            if not result.ok:
                reason = "; ".join(result.messages)[:300] or result.status.value
                dropped.append(DroppedCandidate(variant_sample.id, f"does not compile: {reason}"))
                return None
            if self._analyzer is not None:
                try:
                    self._analyzer.analyze(variant_sample.bundle())
                except StaticAnalysisFailed as exc:
                    dropped.append(
                        DroppedCandidate(
                            variant_sample.id, f"static analyzer cannot run: {exc}"[:300]
                        )
                    )
                    return None
            variants.append((variant_sample, renamed, result.compiler_version))
        return variants

    @staticmethod
    def _pick(
        usable: list[Candidate],
        layer_plan: LayerPlan,
        plan: DatasetPlan,
        rng: random.Random,
    ) -> list[tuple[DatasetSplit, Candidate]]:
        categories_by_group: dict[str, set[str]] = defaultdict(set)
        for sample, _ in usable:
            categories_by_group[sample.group].add(_stratum(sample))
        group_stratum = {
            g: (next(iter(c)) if len(c) == 1 else "mixed") for g, c in categories_by_group.items()
        }
        dev_groups = split_groups(group_stratum, plan.dev_share, rng)
        result: list[tuple[DatasetSplit, Candidate]] = []
        for split in (DatasetSplit.DEV, DatasetSplit.TEST):
            side = [u for u in usable if (u[0].group in dev_groups) == (split is DatasetSplit.DEV)]
            if layer_plan.per_category is None:
                result.extend((split, u) for u in side)
                continue
            dev_quota = round(layer_plan.per_category * plan.dev_share)
            quota = dev_quota if split is DatasetSplit.DEV else layer_plan.per_category - dev_quota
            by_category: dict[str, list[Candidate]] = defaultdict(list)
            for u in side:
                by_category[_stratum(u[0])].append(u)
            for category in sorted(by_category):
                picked = stratified_pick(
                    by_category[category], lambda u: loc_bucket(u[0].loc), quota, rng
                )
                result.extend((split, u) for u in sorted(picked, key=lambda u: u[0].id))
        return result

    @staticmethod
    def _flag_near_duplicates(
        chosen: list[ManifestSample], threshold: float
    ) -> tuple[list[ManifestSample], int]:
        """Flag a sample whose main file is near-identical to one of an earlier layer. Only the
        main file: bundles share library code (OpenZeppelin) that says nothing about forks."""
        fingerprints = [(m, shingles(m.sample.bundle().main.content)) for m in chosen]
        flagged = 0
        result: list[ManifestSample] = []
        layer_order = {m.sample.layer: i for i, m in reversed(list(enumerate(chosen)))}
        for m, prints in fingerprints:
            match = next(
                (
                    other.sample.id
                    for other, other_prints in fingerprints
                    if layer_order[other.sample.layer] < layer_order[m.sample.layer]
                    and jaccard(prints, other_prints) >= threshold
                ),
                None,
            )
            if match is not None:
                flagged += 1
                m = replace(m, near_duplicate_of=match)
            result.append(m)
        return result, flagged

    @staticmethod
    def _mark_variance_subset(
        chosen: list[ManifestSample], size: int, rng: random.Random
    ) -> list[ManifestSample]:
        """Test samples run by every configuration. An `original` sample that has a `clean` twin
        (L1, kept only to measure label leaks) is left out; layers with only `original` samples
        (Code4rena, self-built) take part."""
        has_clean = {
            m.sample.id.rsplit(":", 1)[0] for m in chosen if m.sample.variant is SampleVariant.CLEAN
        }
        candidates = [
            m
            for m in chosen
            if m.split is DatasetSplit.TEST
            and not (
                m.sample.variant is SampleVariant.ORIGINAL
                and m.sample.id.rsplit(":", 1)[0] in has_clean
            )
        ]
        picked = {
            m.sample.id
            for m in stratified_pick(
                candidates, lambda m: f"{m.sample.layer}/{m.sample.category}", size, rng
            )
        }
        return [replace(m, variance_subset=m.sample.id in picked) for m in chosen]
