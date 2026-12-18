"""Score a benchmark run against the labels of its frozen dataset.

Recall comes from labels (strict: same class; any: location only). Findings that hit no label
are listed for blind human grading; precision needs those grades. Only `done` samples are
scored; the report says how many are missing, and an incomplete run must not be reported as a
result.
"""

from collections import defaultdict
from dataclasses import dataclass

from vulnbench.application.dto.scoring import (
    FindingRow,
    GradingItem,
    RecallRow,
    ScoreReport,
    ScoreRequest,
)
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkCheckpointPort,
    SampleState,
)
from vulnbench.application.ports.outbound.manifest_store_port import ManifestStorePort
from vulnbench.application.usecases.scoring.scored_findings import scored_findings
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.services.label_matching import FindingRef, match_findings
from vulnbench.domain.value_objects.dataset_layer import DatasetSplit
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.domain.services.finding_merger import merge_findings
from vulnscan.domain.services.grounding_rules import names_function


class UnknownBenchmarkRun(KeyError):
    pass


_CONTEXT_LINES = 3


def _excerpt(sample: BenchmarkSample, path: str, start: int, end: int) -> str:
    source = sample.bundle().file(path)
    if source is None:
        return ""
    lines = source.content.splitlines()
    first = max(1, start - _CONTEXT_LINES)
    last = min(len(lines), end + _CONTEXT_LINES)
    return "\n".join(f"{n:>5} | {lines[n - 1]}" for n in range(first, last + 1))


@dataclass
class _RecallAcc:
    labels: int = 0
    strict: int = 0
    any: int = 0
    one_to_one: int = 0


@dataclass
class _FindingAcc:
    samples: int = 0
    findings: int = 0
    on_label: int = 0
    on_label_strict: int = 0
    to_grade: int = 0
    merged_findings: int = 0
    ungrounded: int = 0
    without_function: int = 0
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    decoys: int = 0
    decoy_hits_strict: int = 0
    decoy_hits_any: int = 0


class ScoreBenchmark:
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

    def execute(self, request: ScoreRequest) -> ScoreReport:
        info = self._checkpoints.get_run(request.run_name)
        if info is None:
            raise UnknownBenchmarkRun(request.run_name)
        manifest = self._manifests.load(info.manifest)
        samples = manifest.select(DatasetSplit(info.split), info.variance_only)
        checkpoints = {cp.sample_id: cp for cp in self._checkpoints.list(request.run_name)}

        recall: dict[tuple[str, str, str], _RecallAcc] = defaultdict(_RecallAcc)
        found: dict[tuple[str, str], _FindingAcc] = defaultdict(_FindingAcc)
        grading: list[GradingItem] = []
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
            for index, label in enumerate(sample.labels):
                acc = recall[(sample.layer.value, sample.variant.value, label.category.value)]
                acc.labels += 1
                acc.strict += index in result.labels_detected_strict
                acc.any += index in result.labels_detected_any
                acc.one_to_one += index in result.labels_one_to_one
            row = found[(sample.layer.value, sample.variant.value)]
            row.samples += 1
            row.findings += len(refs)
            row.on_label += len(result.findings_on_label)
            row.on_label_strict += len(result.findings_on_label_strict)
            row.to_grade += len(result.unmatched_findings)
            row.ungrounded += len(run.ungrounded)
            row.without_function += sum(not names_function(f) for f in findings)
            row.merged_findings += len(merge_findings(findings)[0])
            row.llm_calls += cp.llm_calls
            row.input_tokens += cp.input_tokens
            row.output_tokens += cp.output_tokens
            row.seconds += cp.seconds
            if sample.decoys:
                on_decoy = match_findings(sample.decoys, refs, request.tolerance)
                row.decoys += len(sample.decoys)
                row.decoy_hits_strict += len(on_decoy.labels_detected_strict)
                row.decoy_hits_any += len(on_decoy.labels_detected_any)
            unmatched = set(result.unmatched_findings)
            grading.extend(
                GradingItem(
                    layer=sample.layer.value,
                    variant=sample.variant.value,
                    sample_id=sample.id,
                    scan_id=run.id,
                    finding_id=f.id,
                    file=f.span.file,
                    line_start=f.span.line_start,
                    line_end=f.span.line_end,
                    category=f.category.value,
                    severity=f.severity.value,
                    title=f.title,
                    explanation=f.explanation,
                    excerpt=_excerpt(sample, f.span.file, f.span.line_start, f.span.line_end),
                )
                for f in findings
                if f.id in unmatched
            )

        return ScoreReport(
            run_name=request.run_name,
            manifest=info.manifest,
            config=info.config,
            model=info.model,
            split=info.split,
            tolerance=request.tolerance,
            samples_total=len(samples),
            samples_done=done,
            recall=tuple(
                RecallRow(layer, variant, category, acc.labels, acc.strict, acc.any, acc.one_to_one)
                for (layer, variant, category), acc in sorted(recall.items())
            ),
            findings=tuple(
                FindingRow(
                    layer,
                    variant,
                    acc.samples,
                    acc.findings,
                    acc.on_label,
                    acc.on_label_strict,
                    acc.to_grade,
                    acc.ungrounded,
                    acc.llm_calls,
                    acc.input_tokens,
                    acc.output_tokens,
                    round(acc.seconds, 1),
                    acc.decoys,
                    acc.decoy_hits_strict,
                    acc.decoy_hits_any,
                    acc.merged_findings,
                    acc.without_function,
                )
                for (layer, variant), acc in sorted(found.items())
            ),
            grading=tuple(grading),
        )
