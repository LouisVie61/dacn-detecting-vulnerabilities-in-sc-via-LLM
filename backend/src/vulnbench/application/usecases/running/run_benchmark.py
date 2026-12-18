"""Run one configuration over a split of a frozen dataset, safely within LLM quota.

Every sample is a normal scan (stored, audited, logged). Progress is checkpointed per sample, so
running the same command again resumes: `done` samples are skipped, `error` and `quota_stopped`
ones are tried again. A sample whose scan failed is never scored as "found nothing".

Before each LLM sample the daily budget must hold the worst case for one sample, so a sample is
never cut in half by the daily limit. When the provider refuses for the day, the run stops and
the remaining samples wait for the next quota day.
"""

import time
from collections.abc import Callable
from datetime import UTC, datetime

from vulnbench.application.dto.benchmark_run import BenchmarkRunRequest, BenchmarkRunSummary
from vulnbench.application.dto.dataset import ManifestSample
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkCheckpointPort,
    BenchmarkRunInfo,
    SampleCheckpoint,
    SampleState,
)
from vulnbench.application.ports.outbound.manifest_store_port import ManifestStorePort
from vulnbench.application.ports.outbound.quota_budget_port import (
    QuotaBudgetPort,
    QuotaLimits,
    QuotaUsage,
)
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.ports.inbound.scan_contract_port import ScanContractPort
from vulnscan.domain.entities.scan_run import ScanStatus

ProgressCallback = Callable[[str], None]


class BenchmarkRunMismatch(ValueError):
    """A run with this name exists with other settings; pick a new run name."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RunBenchmark:
    def __init__(
        self,
        *,
        scan: ScanContractPort,
        manifests: ManifestStorePort,
        checkpoints: BenchmarkCheckpointPort,
        budget: QuotaBudgetPort,
        limits: QuotaLimits,
        model: str,
        quota_key: str | None = None,  # None: quota is counted under the model name
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        progress: ProgressCallback | None = None,
    ) -> None:
        self._scan = scan
        self._manifests = manifests
        self._checkpoints = checkpoints
        self._budget = budget
        self._limits = limits
        self._model = model
        self._quota = quota_key or model
        self._clock = clock or _utc_now
        self._monotonic = monotonic
        self._progress = progress or (lambda _msg: None)

    def execute(self, request: BenchmarkRunRequest) -> BenchmarkRunSummary:
        manifest = self._manifests.load(request.manifest)
        self._check_run(request, self._manifests.digest(request.manifest))
        samples = manifest.select(request.split, request.variance_only, request.layers)
        if request.limit is not None:
            samples = samples[: request.limit]
        per_sample = request.config.max_llm_calls
        if per_sample and self._quota != self._model:
            self._progress(f"Quota counted under {self._quota}")
        stopped: str | None = None
        for index, item in enumerate(samples, start=1):
            previous = self._checkpoints.get(request.run_name, item.sample.id)
            if previous is not None and previous.state is SampleState.DONE:
                continue
            if per_sample:
                stopped = self._budget_refusal(per_sample)
                if stopped is not None:
                    self._save(request, item, previous, SampleState.QUOTA_STOPPED, None, stopped)
                    break
            self._progress(f"[{index}/{len(samples)}] {item.sample.id}")
            stopped = self._run_one(request, item, previous, per_sample)
            if stopped is not None:
                break
        return self._summary(request, samples, stopped)

    def _check_run(self, request: BenchmarkRunRequest, digest: str) -> None:
        wanted = BenchmarkRunInfo(
            run_name=request.run_name,
            manifest=request.manifest,
            manifest_sha256=digest,
            config=request.config.value,
            model=self._model if request.config.uses_llm else "-",
            split=request.split.value,
            variance_only=request.variance_only,
            bypass_llm_cache=request.bypass_llm_cache,
            created_at=self._clock(),
        )
        existing = self._checkpoints.get_run(request.run_name)
        if existing is None:
            self._checkpoints.save_run(wanted)
            return
        mine = (wanted.manifest, wanted.manifest_sha256, wanted.config, wanted.model)
        theirs = (existing.manifest, existing.manifest_sha256, existing.config, existing.model)
        same_scope = (wanted.split, wanted.variance_only, wanted.bypass_llm_cache) == (
            existing.split,
            existing.variance_only,
            existing.bypass_llm_cache,
        )
        if mine != theirs or not same_scope:
            raise BenchmarkRunMismatch(
                f"Run {request.run_name!r} already exists with manifest {existing.manifest}, "
                f"config {existing.config}, model {existing.model}, split {existing.split}"
            )

    def _budget_refusal(self, needed: int) -> str | None:
        usage = self._budget.today(self._quota)
        if usage.exhausted:
            return f"{self._quota}: provider refused for today; resume after the quota resets"
        usable = self._limits.usable(self._limits.rpd)
        if usable is not None and usage.calls + needed > usable:
            return (
                f"{self._quota}: {usage.calls} calls today, {needed} more could pass the "
                f"{usable} usable of {self._limits.rpd} per day; resume after the quota resets"
            )
        return None

    def _run_one(
        self,
        request: BenchmarkRunRequest,
        item: ManifestSample,
        previous: SampleCheckpoint | None,
        per_sample: int,
    ) -> str | None:
        before = self._budget.today(self._quota) if per_sample else QuotaUsage()
        started = self._monotonic()
        scan_request = ScanRequest(
            files=item.sample.files,
            main_path=item.sample.main_path,
            config=request.config,
            actor="benchmark",
            bypass_llm_cache=request.bypass_llm_cache,
            keep_partial=False,
        )
        try:
            run = self._scan.execute(scan_request)
        except Exception as exc:  # a bug in one sample must not stop the batch
            self._save(request, item, previous, SampleState.ERROR, None, repr(exc)[:500])
            return None
        seconds = self._monotonic() - started
        after = self._budget.today(self._quota) if per_sample else QuotaUsage()
        cost = (
            after.calls - before.calls,
            after.input_tokens - before.input_tokens,
            after.output_tokens - before.output_tokens,
        )
        if run.status is ScanStatus.DONE:
            self._save(request, item, previous, SampleState.DONE, run.id, None, cost, seconds)
            return None
        if per_sample and after.exhausted:
            reason = f"{self._quota}: provider refused for today ({run.failure_reason})"
            self._save(
                request, item, previous, SampleState.QUOTA_STOPPED, run.id, reason, cost, seconds
            )
            return reason
        self._save(
            request, item, previous, SampleState.ERROR, run.id, run.failure_reason, cost, seconds
        )
        return None

    def _save(
        self,
        request: BenchmarkRunRequest,
        item: ManifestSample,
        previous: SampleCheckpoint | None,
        state: SampleState,
        scan_id: str | None,
        error: str | None,
        cost: tuple[int, int, int] = (0, 0, 0),
        seconds: float = 0.0,
    ) -> None:
        tried = state is not SampleState.QUOTA_STOPPED or scan_id is not None
        self._checkpoints.save(
            SampleCheckpoint(
                run_name=request.run_name,
                sample_id=item.sample.id,
                state=state,
                scan_id=scan_id,
                attempts=(previous.attempts if previous else 0) + (1 if tried else 0),
                error=error,
                llm_calls=cost[0],
                input_tokens=cost[1],
                output_tokens=cost[2],
                seconds=round(seconds, 3),
                updated_at=self._clock(),
            )
        )

    def _summary(
        self,
        request: BenchmarkRunRequest,
        samples: tuple[ManifestSample, ...],
        stopped: str | None,
    ) -> BenchmarkRunSummary:
        wanted = {s.sample.id for s in samples}
        states = {
            cp.sample_id: cp
            for cp in self._checkpoints.list(request.run_name)
            if cp.sample_id in wanted
        }

        def count(state: SampleState) -> int:
            return sum(1 for cp in states.values() if cp.state is state)

        return BenchmarkRunSummary(
            run_name=request.run_name,
            total=len(samples),
            done=count(SampleState.DONE),
            error=count(SampleState.ERROR),
            pending=len(samples) - len(states),
            quota_stopped=count(SampleState.QUOTA_STOPPED),
            stopped_reason=stopped,
            llm_calls=sum(cp.llm_calls for cp in states.values()),
            input_tokens=sum(cp.input_tokens for cp in states.values()),
            output_tokens=sum(cp.output_tokens for cp in states.values()),
        )
