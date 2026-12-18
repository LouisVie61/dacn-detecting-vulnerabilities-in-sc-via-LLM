"""Final metrics of a finished benchmark run: recall, precision, F1 with intervals, per layer.

Matching is the same as `ScoreBenchmark`. Precision needs grades of findings that hit no label:
a person graded a random sample of them (`vulnbench bench grade-sheet --sample`). Grades are
pooled per layer across variants, so the L1 `original` variant (left out of the grading sample,
its findings are those of its `clean` twin for C0) uses the grades of its layer.
"""

import random
from collections import defaultdict

from vulnbench.application.dto.scoring import MetricsReport, MetricsRequest, MetricsRow
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkCheckpointPort,
    SampleState,
)
from vulnbench.application.ports.outbound.manifest_store_port import ManifestStorePort
from vulnbench.application.usecases.scoring.score_benchmark import UnknownBenchmarkRun
from vulnbench.application.usecases.scoring.scored_findings import scored_findings
from vulnbench.domain.services.label_matching import FindingRef, match_findings
from vulnbench.domain.services.metrics import (
    FindingOutcome,
    LabelOutcome,
    SampleOutcome,
    layer_metrics,
)
from vulnbench.domain.value_objects.dataset_layer import DatasetSplit
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort


class ComputeMetrics:
    def __init__(
        self,
        *,
        manifests: ManifestStorePort,
        checkpoints: BenchmarkCheckpointPort,
        scans: ScanRepositoryPort,
    ) -> None:
        self._manifests = manifests
        self._checkpoints = checkpoints
        self._scans = scans

    def execute(self, request: MetricsRequest) -> MetricsReport:
        info = self._checkpoints.get_run(request.run_name)
        if info is None:
            raise UnknownBenchmarkRun(request.run_name)
        manifest = self._manifests.load(info.manifest)
        samples = manifest.select(DatasetSplit(info.split), info.variance_only)
        checkpoints = {cp.sample_id: cp for cp in self._checkpoints.list(request.run_name)}

        outcomes: dict[tuple[str, str], list[SampleOutcome]] = defaultdict(list)
        grades: dict[str, dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))
        done = 0
        for item in samples:
            sample = item.sample
            cp = checkpoints.get(sample.id)
            if cp is None or cp.state is not SampleState.DONE or cp.scan_id is None:
                continue
            run = self._scans.get(cp.scan_id)
            if run is None:
                continue
            done += 1
            findings = scored_findings(run, request.without_notes)
            refs = [
                FindingRef(f.id, f.span.file, f.span.line_start, f.span.line_end, f.category)
                for f in findings
            ]
            result = match_findings(sample.labels, refs, request.tolerance)
            on_label = result.findings_on_label
            decoy = match_findings(sample.decoys, refs, request.tolerance)
            layer = sample.layer.value
            outcomes[(layer, sample.variant.value)].append(
                SampleOutcome(
                    group=sample.group,
                    labels=tuple(
                        LabelOutcome(
                            label.category.value,
                            i in result.labels_detected_strict,
                            i in result.labels_detected_any,
                        )
                        for i, label in enumerate(sample.labels)
                    ),
                    findings=tuple(
                        FindingOutcome(
                            f.category.value,
                            f.id in on_label,
                            f.id in result.findings_on_label_strict,
                        )
                        for f in findings
                    ),
                    decoys=len(sample.decoys),
                    decoys_hit_strict=len(decoy.labels_detected_strict),
                    decoys_hit_any=len(decoy.labels_detected_any),
                    seconds=cp.seconds,
                )
            )
            for f in findings:
                verdict = request.grades.get((sample.id, f.id))
                if f.id not in on_label and verdict is not None:
                    grades[layer][f.category.value].append(verdict)

        rng = random.Random(request.seed)
        rows = tuple(
            MetricsRow(
                layer,
                variant,
                layer_metrics(outcomes[(layer, variant)], grades[layer], rng, request.replicates),
            )
            for layer, variant in sorted(outcomes)
        )
        return MetricsReport(
            run_name=request.run_name,
            manifest=info.manifest,
            config=info.config,
            model=info.model,
            split=info.split,
            tolerance=request.tolerance,
            samples_total=len(samples),
            samples_done=done,
            graded=sum(len(v) for by_class in grades.values() for v in by_class.values()),
            replicates=request.replicates,
            seed=request.seed,
            rows=rows,
        )
