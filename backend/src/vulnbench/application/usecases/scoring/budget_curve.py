"""Recall against cost, turn by turn: what a run would have reported had it stopped after turn k.

Nothing the model sees depends on the remaining budget, so cutting a tool audit at turn k equals
a run limited to k turns. A single-call run has one point.
"""

from collections import defaultdict
from dataclasses import dataclass

from vulnbench.application.dto.scoring import CurveReport, CurveRequest, CurveRow
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkCheckpointPort,
    SampleState,
)
from vulnbench.application.ports.outbound.manifest_store_port import ManifestStorePort
from vulnbench.application.traces.turn_costs import ScanTrace, read_trace
from vulnbench.application.usecases.scoring.score_benchmark import UnknownBenchmarkRun
from vulnbench.application.usecases.scoring.scored_findings import scored_findings
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.services.label_matching import FindingRef, match_findings
from vulnbench.domain.value_objects.dataset_layer import DatasetSplit
from vulnscan.application.ports.outbound.storage.run_log_port import RunLogReaderPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.domain.entities.scan_run import ScanRun

ALL = ("all", "all")


@dataclass
class _Point:
    labels: int = 0
    strict: int = 0
    any: int = 0
    findings: int = 0
    merged_away: int = 0
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0


class BudgetCurve:
    def __init__(
        self,
        *,
        manifests: ManifestStorePort,
        checkpoints: BenchmarkCheckpointPort,
        scans: ScanRepositoryPort,
        traces: RunLogReaderPort,
    ) -> None:
        self._manifests = manifests
        self._checkpoints = checkpoints
        self._scans = scans
        self._traces = traces

    def execute(self, request: CurveRequest) -> CurveReport:
        info = self._checkpoints.get_run(request.run_name)
        if info is None:
            raise UnknownBenchmarkRun(request.run_name)
        manifest = self._manifests.load(info.manifest)
        samples = manifest.select(DatasetSplit(info.split), info.variance_only)
        checkpoints = {cp.sample_id: cp for cp in self._checkpoints.list(request.run_name)}
        done: list[tuple[BenchmarkSample, ScanRun, ScanTrace]] = []
        for item in samples:
            cp = checkpoints.get(item.sample.id)
            if cp is None or cp.state is not SampleState.DONE or cp.scan_id is None:
                continue
            run = self._scans.get(cp.scan_id)
            if run is not None:
                done.append((item.sample, run, read_trace(self._traces.events(run.id))))
        turns = max((trace.last_turn for _, _, trace in done), default=0)
        points: dict[tuple[str, str, int], _Point] = defaultdict(_Point)
        for sample, run, trace in done:
            for turn in range(1, turns + 1):
                refs = [
                    FindingRef(f.id, f.span.file, f.span.line_start, f.span.line_end, f.category)
                    for f in scored_findings(run, request.without_notes)
                    if trace.found_in.get(
                        (f.span.file, f.span.line_start, f.span.line_end, f.category.value), 1
                    )
                    <= turn
                ]
                result = match_findings(sample.labels, refs, request.tolerance)
                cost = trace.total(turn)
                for layer, variant in ((sample.layer.value, sample.variant.value), ALL):
                    point = points[(layer, variant, turn)]
                    point.labels += len(sample.labels)
                    point.strict += len(result.labels_detected_strict)
                    point.any += len(result.labels_detected_any)
                    point.findings += len(refs)
                    point.merged_away += cost.merged_away
                    point.calls += cost.calls
                    point.input_tokens += cost.input_tokens
                    point.output_tokens += cost.output_tokens
        return CurveReport(
            run_name=request.run_name,
            config=info.config,
            samples_total=len(samples),
            samples_done=len(done),
            samples_without_trace=sum(1 for _, _, trace in done if not trace.present),
            rows=tuple(
                CurveRow(
                    layer,
                    variant,
                    turn,
                    p.labels,
                    p.strict,
                    p.any,
                    p.findings,
                    p.merged_away,
                    p.calls,
                    p.input_tokens,
                    p.output_tokens,
                )
                for (layer, variant, turn), p in sorted(points.items())
            ),
        )
