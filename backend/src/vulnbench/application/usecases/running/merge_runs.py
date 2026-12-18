"""Merge K runs of one configuration into one run (the equal-budget baseline C1xK): per sample,
the findings of all runs assembled with the scanner's own merge rule, costs added up.

The result is stored as an ordinary run, so scoring, grading and metrics work unchanged.
"""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

from vulnbench.application.dto.benchmark_run import MergeRunsReport, MergeRunsRequest
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkCheckpointPort,
    BenchmarkRunInfo,
    SampleCheckpoint,
    SampleState,
)
from vulnbench.application.traces.turn_costs import read_trace
from vulnscan.application.ports.outbound.storage.run_log_port import RunLogReaderPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.domain.entities.scan_run import ScanRun
from vulnscan.domain.services.finding_merger import merge_findings
from vulnscan.domain.value_objects.assessment.severity import Severity

_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


class MergeRefused(ValueError):
    """The runs cannot be merged into a meaningful baseline."""


class MergeRuns:
    def __init__(
        self,
        *,
        checkpoints: BenchmarkCheckpointPort,
        scans: ScanRepositoryPort,
        traces: RunLogReaderPort,
        clock: Callable[[], datetime] | None = None,
        new_id: Callable[[], str] | None = None,
    ) -> None:
        self._checkpoints = checkpoints
        self._scans = scans
        self._traces = traces
        self._clock = clock or (lambda: datetime.now(UTC))
        self._new_id = new_id or (lambda: uuid4().hex[:12])

    def execute(self, request: MergeRunsRequest) -> MergeRunsReport:
        infos = self._check(request)
        first = infos[0]
        config = f"{first.config}x{len(infos)}"
        per_run = [
            {cp.sample_id: cp for cp in self._checkpoints.list(info.run_name)} for info in infos
        ]
        everywhere = [s for s in per_run[0] if all(_done(run.get(s)) for run in per_run)]
        seen = set().union(*per_run)
        self._checkpoints.save_run(
            replace(
                first,
                run_name=request.name,
                config=config,
                bypass_llm_cache=True,
                created_at=self._clock(),
            )
        )
        before = after = calls = tokens_in = tokens_out = 0
        for sample_id in sorted(everywhere):
            sources = [self._load(run[sample_id]) for run in per_run]
            merged, _ = merge_findings(f for scan in sources for f in scan.findings)
            before += sum(len(scan.findings) for scan in sources)
            after += len(merged)
            merged.sort(key=lambda f: (_SEVERITY_ORDER[f.severity], f.span.file, f.span.line_start))
            costs = [read_trace(self._traces.events(scan.id)).total() for scan in sources]
            cost = (
                sum(c.calls for c in costs),
                sum(c.input_tokens for c in costs),
                sum(c.output_tokens for c in costs),
            )
            calls += cost[0]
            tokens_in += cost[1]
            tokens_out += cost[2]
            now = self._clock()
            scan = replace(
                sources[0],
                id=self._new_id(),
                config=config,
                created_at=now,
                finished_at=now,
                steps=dict(sources[0].steps),
                findings=[replace(f, id=f"F-{i:02d}") for i, f in enumerate(merged, start=1)],
                ungrounded=[u for source in sources for u in source.ungrounded],
            )
            self._scans.save(scan)
            self._checkpoints.save(
                SampleCheckpoint(
                    run_name=request.name,
                    sample_id=sample_id,
                    state=SampleState.DONE,
                    scan_id=scan.id,
                    attempts=1,
                    error=None,
                    llm_calls=cost[0],
                    input_tokens=cost[1],
                    output_tokens=cost[2],
                    seconds=round(sum(run[sample_id].seconds for run in per_run), 3),
                    updated_at=now,
                )
            )
        return MergeRunsReport(
            run_name=request.name,
            config=config,
            samples_merged=len(everywhere),
            samples_skipped=len(seen) - len(everywhere),
            findings_before=before,
            findings_after=after,
            llm_calls=calls,
            input_tokens=tokens_in,
            output_tokens=tokens_out,
        )

    def _check(self, request: MergeRunsRequest) -> list[BenchmarkRunInfo]:
        if len(set(request.runs)) < 2 or len(set(request.runs)) != len(request.runs):
            raise MergeRefused("Give at least two different runs")
        if self._checkpoints.get_run(request.name) is not None:
            raise MergeRefused(f"Run {request.name!r} already exists; pick a new name")
        infos = []
        for name in request.runs:
            info = self._checkpoints.get_run(name)
            if info is None:
                raise MergeRefused(f"Unknown run {name!r}")
            infos.append(info)

        def scope(i: BenchmarkRunInfo) -> tuple[object, ...]:
            return i.manifest, i.manifest_sha256, i.config, i.model, i.split, i.variance_only

        if any(scope(i) != scope(infos[0]) for i in infos):
            raise MergeRefused("Runs differ in manifest, config, model or split")
        if sum(not i.bypass_llm_cache for i in infos) > 1:
            raise MergeRefused(
                "Only one run may use the LLM cache; the others need --fresh, or they hold the "
                "same answers"
            )
        return infos

    def _load(self, checkpoint: SampleCheckpoint) -> ScanRun:
        scan = self._scans.get(checkpoint.scan_id or "")
        if scan is None:
            raise MergeRefused(f"{checkpoint.run_name}: scan of {checkpoint.sample_id} is missing")
        return scan


def _done(checkpoint: SampleCheckpoint | None) -> bool:
    return checkpoint is not None and checkpoint.state is SampleState.DONE
