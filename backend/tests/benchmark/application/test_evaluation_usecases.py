from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from fakes import FakeCompiler
from fakes.benchmark_fakes import (
    MemoryBudget,
    MemoryCheckpoints,
    MemoryManifestStore,
    make_sample,
)
from fakes.in_memory_storage import (
    InMemoryScanRepository,
)
from vulnbench.application.dto.benchmark_run import BenchmarkRunRequest
from vulnbench.application.dto.dataset import (
    BenchmarkManifest,
    BuildDatasetRequest,
    ManifestSample,
    SourceRevision,
)
from vulnbench.application.dto.scoring import ScoreRequest
from vulnbench.application.experiments.dataset_plan import DatasetPlan, LayerPlan
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import SampleState
from vulnbench.application.ports.outbound.quota_budget_port import QuotaLimits
from vulnbench.application.usecases.dataset.build_dataset import BuildDataset
from vulnbench.application.usecases.running.run_benchmark import (
    BenchmarkRunMismatch,
    RunBenchmark,
)
from vulnbench.application.usecases.scoring.score_benchmark import ScoreBenchmark
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.value_objects.dataset_layer import (
    CutoffSide,
    DatasetLayer,
    DatasetSplit,
    SampleVariant,
)
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V
from vulnscan.domain.value_objects.compilation.compile_status import (
    CompilationResult,
    CompileStatus,
)
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.scanning.step_record import ScanStep

T0 = datetime(2026, 11, 15, tzinfo=UTC)
MODEL = "gemini-test"


def _finding(line: int, cat: V = V.REENTRANCY, fid: str = "F-01") -> Finding:
    return Finding(
        title="t",
        severity=Severity.HIGH,
        category=cat,
        span=SourceSpan("A.sol", line, line),
        function="f",
        explanation="e",
        recommendation="r",
        id=fid,
    )


Behavior = Callable[[MemoryBudget], tuple[ScanStatus, list[Finding]]]


def _ok(findings: list[Finding] | None = None) -> Behavior:
    def run(budget: MemoryBudget) -> tuple[ScanStatus, list[Finding]]:
        budget.record(MODEL, 100, 10)
        return ScanStatus.DONE, findings or []

    return run


def _quota_hit(budget: MemoryBudget) -> tuple[ScanStatus, list[Finding]]:
    budget.mark_exhausted(MODEL)
    return ScanStatus.FAILED, []


def _broken(budget: MemoryBudget) -> tuple[ScanStatus, list[Finding]]:
    return ScanStatus.FAILED, []


class FakeScan:
    def __init__(self, budget: MemoryBudget, behaviors: list[Behavior]) -> None:
        self.budget = budget
        self.behaviors = behaviors
        self.repo = InMemoryScanRepository()
        self.calls: list[ScanRequest] = []

    def execute(self, request: ScanRequest) -> ScanRun:
        self.calls.append(request)
        status, findings = self.behaviors.pop(0)(self.budget)
        run = ScanRun(
            id=f"scan-{len(self.calls)}",
            config=request.config.value,
            input_hash="h",
            main_path=request.main_path,
            created_at=T0,
            sources=request.files,
        )
        if status is ScanStatus.DONE:
            run.findings = findings
            run.finish(T0)
        else:
            run.start(ScanStep.REASONING, T0)
            run.fail(ScanStep.REASONING, T0, "LLM failed")
        self.repo.save(run)
        return run

    def submit(self, request: ScanRequest) -> ScanRun:
        raise NotImplementedError

    def process(self, run: ScanRun, request: ScanRequest) -> ScanRun:
        raise NotImplementedError


def _manifest(samples: list[BenchmarkSample]) -> BenchmarkManifest:
    return BenchmarkManifest(
        name="m1",
        plan="test",
        seed=1,
        created_at=T0,
        sources=(),
        samples=tuple(
            ManifestSample(s, DatasetSplit.DEV, False, "<100", "0.8.19", {}) for s in samples
        ),
    )


def _setup(
    behaviors: list[Behavior], n: int = 3, rpd: int | None = None
) -> tuple[RunBenchmark, FakeScan, MemoryCheckpoints, MemoryManifestStore, MemoryBudget]:
    store = MemoryManifestStore()
    store.save(_manifest([make_sample(f"s{i}") for i in range(n)]))
    budget = MemoryBudget()
    scan = FakeScan(budget, behaviors)
    checkpoints = MemoryCheckpoints()
    use_case = RunBenchmark(
        scan=scan,
        manifests=store,
        checkpoints=checkpoints,
        budget=budget,
        limits=QuotaLimits(rpd=rpd, safety=1.0),
        model=MODEL,
        clock=lambda: T0,
    )
    return use_case, scan, checkpoints, store, budget


def _request(**kw: object) -> BenchmarkRunRequest:
    args: dict[str, object] = {
        "manifest": "m1",
        "run_name": "r1",
        "config": ScanConfig.C2A_V2,
        "split": DatasetSplit.DEV,
    }
    args.update(kw)
    return BenchmarkRunRequest(**args)  # type: ignore[arg-type]


def test_run_records_cost_and_resumes_without_rescanning_done_samples() -> None:
    use_case, scan, checkpoints, _, _ = _setup([_ok(), _broken, _ok(), _ok()])
    first = use_case.execute(_request())
    assert (first.done, first.error) == (2, 1)
    assert first.llm_calls == 2 and first.input_tokens == 200
    second = use_case.execute(_request())
    assert second.done == 3 and len(scan.calls) == 4  # only the failed sample ran again
    assert checkpoints.get("r1", "s1:original").attempts == 2  # type: ignore[union-attr]


def test_provider_daily_refusal_stops_the_batch_and_is_not_scored_as_empty() -> None:
    use_case, scan, checkpoints, _, _ = _setup([_ok(), _quota_hit, _ok()])
    summary = use_case.execute(_request())
    assert summary.stopped_reason is not None and "refused" in summary.stopped_reason
    assert (summary.done, summary.quota_stopped, summary.pending) == (1, 1, 1)
    assert len(scan.calls) == 2
    cp = checkpoints.get("r1", "s1:original")
    assert cp is not None and cp.state is SampleState.QUOTA_STOPPED


def test_budget_check_refuses_before_a_sample_that_could_exceed_the_day() -> None:
    # rpd 5, each C2a-v2 sample may need 4 calls: after one sample (1 call) 1+4 = 5 fits, after
    # two samples 2+4 > 5, so the third never starts.
    use_case, scan, _, _, _ = _setup([_ok(), _ok(), _ok()], rpd=5)
    summary = use_case.execute(_request())
    assert len(scan.calls) == 2 and summary.quota_stopped == 1


def test_c0_ignores_the_llm_budget() -> None:
    use_case, scan, _, _, budget = _setup([_broken, _broken, _broken], rpd=1)
    budget.mark_exhausted(MODEL)
    use_case.execute(_request(config=ScanConfig.C0, run_name="c0"))
    assert len(scan.calls) == 3


def test_resuming_with_other_settings_is_refused() -> None:
    use_case, _, _, _, _ = _setup([_ok(), _ok(), _ok()])
    use_case.execute(_request())
    with pytest.raises(BenchmarkRunMismatch):
        use_case.execute(_request(config=ScanConfig.C0))


def test_repeat_runs_pass_the_cache_bypass_to_the_scan() -> None:
    use_case, scan, _, _, _ = _setup([_ok()], n=1)
    use_case.execute(_request(run_name="r-repeat", bypass_llm_cache=True))
    assert scan.calls[0].bypass_llm_cache is True


def test_score_counts_strict_and_location_only_hits_and_lists_the_rest() -> None:
    hit = _finding(2, fid="F-01")
    wrong_class = _finding(3, V.ARITHMETIC, fid="F-02")
    stray = _finding(3, fid="F-03")
    use_case, scan, checkpoints, store, _ = _setup(
        [_ok([hit, stray]), _ok([wrong_class]), _broken], n=3
    )
    use_case.execute(_request())  # tolerance 0 below: line 3 does not touch the label on line 2
    report = ScoreBenchmark(manifests=store, checkpoints=checkpoints, scans=scan.repo).execute(
        ScoreRequest("r1", tolerance=0)
    )
    assert (report.samples_done, report.samples_total, report.complete) == (2, 3, False)
    row = report.recall[0]
    assert (row.labels, row.detected_strict, row.detected_any) == (2, 1, 1)
    findings = report.findings[0]
    assert (findings.findings, findings.on_label, findings.to_grade) == (3, 1, 2)
    assert {g.finding_id for g in report.grading} == {"F-02", "F-03"}
    assert "3 |" in report.grading[0].excerpt


def test_score_without_notes_leaves_out_good_practice() -> None:
    note = replace(_finding(3, fid="F-02"), severity=Severity.INFO)
    use_case, scan, checkpoints, store, _ = _setup([_ok([_finding(2), note])], n=1)
    use_case.execute(_request())
    score = ScoreBenchmark(manifests=store, checkpoints=checkpoints, scans=scan.repo)
    counts = [
        score.execute(ScoreRequest("r1", 0, without_notes=flag)).findings[0].findings
        for flag in (False, True)
    ]
    assert counts == [2, 1]


class _Source:
    def __init__(self, samples: list[BenchmarkSample]) -> None:
        self.samples = samples

    def revision(self) -> SourceRevision:
        return SourceRevision("fake", "https://example.invalid", "abc")

    def load(self) -> tuple[BenchmarkSample, ...]:
        return tuple(self.samples)


class _PickyCompiler(FakeCompiler):
    def compile(self, bundle):  # type: ignore[no-untyped-def]
        if "nocompile" in bundle.main.content:
            return CompilationResult(CompileStatus.DEGRADED, None, ("syntax error",))
        return super().compile(bundle)


def test_build_dataset_variants_split_drops_and_cutoffs() -> None:
    def code(i: int) -> str:
        return f"contract Attacker{i} {{\n  // <yes> <report> REENTRANCY\n  function f() {{}}\n}}\n"

    samples = [make_sample(f"c{i:02d}", content=code(i), label_lines=(3,)) for i in range(20)]
    samples.append(make_sample("broken", content="nocompile\n\n\n"))
    samples.append(make_sample("dup", content=code(0) + "\n", label_lines=(3,)))
    plan = DatasetPlan(
        name="t",
        seed=3,
        dev_share=0.1,
        variance_subset_size=4,
        near_duplicate_threshold=0.99,
        buffer_months=1,
        layers=(
            LayerPlan(
                DatasetLayer.L1_SMARTBUGS,
                (SampleVariant.ORIGINAL, SampleVariant.CLEAN),
                None,
                r"Attack",
            ),
        ),
        model_cutoffs={"m": (2025, 1)},
    )
    store = MemoryManifestStore()
    report = BuildDataset([_Source(samples)], _PickyCompiler(), store, clock=lambda: T0).execute(
        BuildDatasetRequest(plan, "v1")
    )
    manifest = store.load("v1")
    reasons = {d.sample_id: d.reason for d in report.dropped}
    assert "does not compile" in reasons["broken:original"]
    assert "exact duplicate" in reasons["dup:original"]
    clean = [m for m in manifest.samples if m.sample.variant is SampleVariant.CLEAN]
    assert len(clean) == 20 and all("<report>" not in m.sample.files[0].content for m in clean)
    assert all("Attacker" not in m.sample.files[0].content for m in clean)
    assert clean[0].sample.files[0].content.count("\n") == code(0).count("\n")
    dev_groups = {m.sample.group for m in manifest.samples if m.split is DatasetSplit.DEV}
    test_groups = {m.sample.group for m in manifest.samples if m.split is DatasetSplit.TEST}
    assert len(dev_groups) == 2 and not dev_groups & test_groups
    assert sum(m.variance_subset for m in manifest.samples) == 4
    assert all(m.cutoff == {"m": CutoffSide.BEFORE} for m in manifest.samples)


def test_score_counts_findings_on_the_decoys_of_fixed_twins() -> None:
    from dataclasses import replace

    from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel

    store = MemoryManifestStore()
    fixed = replace(
        make_sample("fix"),
        labels=(),
        decoys=(GroundTruthLabel("A.sol", (2,), V.REENTRANCY, "injected:reentrancy"),),
    )
    store.save(_manifest([fixed]))
    budget = MemoryBudget()
    scan = FakeScan(budget, [_ok([_finding(2, V.ARITHMETIC)])])
    checkpoints = MemoryCheckpoints()
    RunBenchmark(
        scan=scan,
        manifests=store,
        checkpoints=checkpoints,
        budget=budget,
        limits=QuotaLimits(safety=1.0),
        model=MODEL,
        clock=lambda: T0,
    ).execute(_request())
    report = ScoreBenchmark(manifests=store, checkpoints=checkpoints, scans=scan.repo).execute(
        ScoreRequest("r1", tolerance=0)
    )
    row = report.findings[0]
    assert (row.decoys, row.decoy_hits_strict, row.decoy_hits_any) == (1, 0, 1)
    assert report.recall == ()


def test_metrics_use_grades_for_findings_on_no_label() -> None:
    from vulnbench.application.dto.scoring import MetricsRequest
    from vulnbench.application.usecases.scoring.compute_metrics import ComputeMetrics

    hit = _finding(2, fid="F-01")
    stray = _finding(30, V.OTHER, fid="F-02")
    use_case, scan, checkpoints, store, _ = _setup([_ok([hit, stray]), _ok(), _ok()], n=3)
    use_case.execute(_request())
    report = ComputeMetrics(manifests=store, checkpoints=checkpoints, scans=scan.repo).execute(
        MetricsRequest("r1", tolerance=0, grades={("s0:original", "F-02"): False}, replicates=50)
    )
    assert report.complete and report.graded == 1
    (row,) = report.rows
    m = row.metrics
    assert (m.labels, m.findings, m.on_label, m.unlabeled) == (3, 2, 1, 1)
    assert m.recall_strict[0] == pytest.approx(1 / 3)
    assert m.precision[0] == pytest.approx(0.5)  # 1 on a label + 1 graded false alarm


def test_a_run_stopped_for_one_project_resumes_under_another() -> None:
    def refused_a(budget: MemoryBudget) -> tuple[ScanStatus, list[Finding]]:
        budget.mark_exhausted(f"{MODEL}@A")
        return ScanStatus.FAILED, []

    def done_b(budget: MemoryBudget) -> tuple[ScanStatus, list[Finding]]:
        budget.record(f"{MODEL}@B", 100, 10)
        return ScanStatus.DONE, []

    budget = MemoryBudget()
    store, checkpoints = MemoryManifestStore(), MemoryCheckpoints()
    store.save(_manifest([make_sample(f"s{i}") for i in range(2)]))
    scan = FakeScan(budget, [refused_a, done_b, done_b])

    def runner(project: str) -> RunBenchmark:
        return RunBenchmark(
            scan=scan,
            manifests=store,
            checkpoints=checkpoints,
            budget=budget,
            limits=QuotaLimits(),
            model=MODEL,
            quota_key=f"{MODEL}@{project}",
            clock=lambda: T0,
        )

    first = runner("A").execute(_request())
    assert first.stopped_reason is not None and f"{MODEL}@A" in first.stopped_reason
    assert runner("A").execute(_request()).done == 0 and len(scan.calls) == 1
    # Same run name: the record keeps the model, so another project may finish it.
    second = runner("B").execute(_request())
    assert (second.done, second.stopped_reason, second.llm_calls) == (2, None, 2)
    run = checkpoints.get_run("r1")
    assert run is not None and run.model == MODEL
