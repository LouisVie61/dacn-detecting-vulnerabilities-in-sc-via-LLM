import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from fakes.benchmark_fakes import MemoryBudget, make_sample
from vulnbench.adapters.outbound.llm.budgeted_llm_adapter import BudgetedLlmAdapter
from vulnbench.adapters.outbound.source.smartbugs_curated_source import SmartBugsCuratedSource
from vulnbench.adapters.outbound.source.solidifi_source import SolidiFiSource
from vulnbench.adapters.outbound.storage.benchmark_state_adapter import (
    SqliteBenchmarkCheckpoints,
    SqliteQuotaBudget,
    pacific_date,
)
from vulnbench.adapters.outbound.storage.manifest_store_adapter import (
    LocalFsManifestStore,
)
from vulnbench.application.dto.dataset import BenchmarkManifest, ManifestSample, SourceRevision
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkRunInfo,
    SampleCheckpoint,
    SampleState,
)
from vulnbench.application.ports.outbound.manifest_store_port import (
    ManifestIntegrityError,
)
from vulnbench.application.ports.outbound.quota_budget_port import QuotaLimits
from vulnbench.domain.value_objects.dataset_layer import CutoffSide, DatasetSplit
from vulnscan.adapters.outbound.llm.gemini_llm_adapter import quota_hint
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmMessage,
    LlmQuotaExhausted,
    LlmRequest,
    LlmResponse,
    LlmUsage,
)
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V

T0 = datetime(2026, 11, 15, 12, tzinfo=UTC)
REQUEST = LlmRequest(messages=(LlmMessage("user", "x" * 400),))


class _Inner:
    def __init__(self, fail: Exception | None = None) -> None:
        self.calls = 0
        self.fail = fail

    def complete(self, request: LlmRequest) -> LlmResponse:
        self.calls += 1
        if self.fail:
            raise self.fail
        return LlmResponse("{}", "m", LlmUsage(100, 5))


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def test_budgeted_adapter_paces_requests_per_minute_and_records_usage() -> None:
    clock, budget = _Clock(), MemoryBudget()
    llm = BudgetedLlmAdapter(
        _Inner(), "m", budget, QuotaLimits(rpm=2, safety=1.0), sleep=clock.sleep, clock=clock
    )
    for _ in range(3):
        llm.complete(REQUEST)
    assert len(clock.slept) == 1 and clock.slept[0] >= 60
    assert budget.today("m").calls == 3 and budget.today("m").input_tokens == 300


def test_budgeted_adapter_paces_tokens_per_minute() -> None:
    clock, budget = _Clock(), MemoryBudget()
    llm = BudgetedLlmAdapter(
        _Inner(), "m", budget, QuotaLimits(tpm=250, safety=1.0), sleep=clock.sleep, clock=clock
    )
    llm.complete(REQUEST)  # 100 tokens used; next estimate 101 fits under 250
    llm.complete(REQUEST)  # 200 used; next 101 would pass 250
    llm.complete(REQUEST)
    assert len(clock.slept) == 1


def test_budgeted_adapter_refuses_at_the_daily_limit() -> None:
    budget = MemoryBudget()
    inner = _Inner()
    llm = BudgetedLlmAdapter(inner, "m", budget, QuotaLimits(rpd=10, safety=0.2))
    llm.complete(REQUEST)
    llm.complete(REQUEST)
    with pytest.raises(LlmQuotaExhausted):
        llm.complete(REQUEST)
    assert inner.calls == 2 and budget.today("m").exhausted


def test_budgeted_adapter_marks_the_day_when_the_provider_refuses() -> None:
    budget = MemoryBudget()
    llm = BudgetedLlmAdapter(_Inner(LlmQuotaExhausted("daily")), "m", budget, QuotaLimits())
    with pytest.raises(LlmQuotaExhausted):
        llm.complete(REQUEST)
    assert budget.today("m").exhausted


def test_quota_hint_reads_daily_quota_and_retry_delay() -> None:
    details = {
        "error": {
            "details": [
                {"violations": [{"quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]},
                {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "45s"},
            ]
        }
    }
    assert quota_hint("Resource exhausted", details) == (True, 45.0)
    assert quota_hint("Quota exceeded. Please retry in 12.5s.", None) == (False, 12.5)
    assert quota_hint("Resource exhausted", None) == (False, None)


@pytest.mark.parametrize(
    ("moment", "expected"),
    [
        (datetime(2026, 11, 15, 7, 59, tzinfo=UTC), date(2026, 11, 14)),  # PST, UTC-8
        (datetime(2026, 11, 15, 8, 0, tzinfo=UTC), date(2026, 11, 15)),
        (datetime(2026, 7, 1, 6, 59, tzinfo=UTC), date(2026, 6, 30)),  # PDT, UTC-7
        (datetime(2026, 7, 1, 7, 0, tzinfo=UTC), date(2026, 7, 1)),
    ],
)
def test_pacific_date_follows_daylight_saving(moment: datetime, expected: date) -> None:
    assert pacific_date(moment) == expected


def test_sqlite_budget_is_per_model_and_per_quota_day(tmp_path: Path) -> None:
    now = [T0]
    budget = SqliteQuotaBudget(tmp_path / "b.sqlite3", clock=lambda: now[0])
    budget.record("a", 10, 1)
    budget.record("a", 5, 1)
    budget.mark_exhausted("b")
    assert (budget.today("a").calls, budget.today("a").input_tokens) == (2, 15)
    assert budget.today("b").exhausted and not budget.today("a").exhausted
    now[0] = datetime(2026, 11, 16, 12, tzinfo=UTC)
    assert budget.today("a").calls == 0 and not budget.today("b").exhausted


def test_sqlite_checkpoints_round_trip(tmp_path: Path) -> None:
    store = SqliteBenchmarkCheckpoints(tmp_path / "b.sqlite3")
    info = BenchmarkRunInfo("r", "m", "sha", "C2a-v2", "gm", "dev", False, True, T0)
    store.save_run(info)
    cp = SampleCheckpoint("r", "s", SampleState.DONE, "scan", 1, None, 1, 10, 2, 1.5, T0)
    store.save(cp)
    store.save(cp)
    assert store.get_run("r") == info
    assert store.get("r", "s") == cp and store.list("r") == (cp,)


def _manifest(name: str = "v1") -> BenchmarkManifest:
    sample = make_sample("sb:x/A", content="contract A {\n  f();\n}\n", label_lines=(2,))
    return BenchmarkManifest(
        name=name,
        plan="p",
        seed=1,
        created_at=T0,
        sources=(SourceRevision("s", "u", "c"),),
        samples=(
            ManifestSample(
                sample,
                DatasetSplit.TEST,
                True,
                "<100",
                "0.8.19",
                {"m": CutoffSide.BEFORE},
                {"Attacker": "x1"},
            ),
        ),
    )


def test_manifest_store_round_trip_refuses_overwrite_and_detects_changes(tmp_path: Path) -> None:
    store = LocalFsManifestStore(tmp_path / "manifests", tmp_path / "private")
    digest = store.save(_manifest())
    assert store.digest("v1") == digest
    assert store.load("v1") == _manifest()
    with pytest.raises(FileExistsError):
        store.save(_manifest())
    stored = next((tmp_path / "private").rglob("A.sol"))
    stored.write_text("tampered", encoding="utf-8")
    with pytest.raises(ManifestIntegrityError):
        store.load("v1")


def test_smartbugs_reader_uses_the_json_labels(tmp_path: Path) -> None:
    (tmp_path / "dataset" / "reentrancy").mkdir(parents=True)
    (tmp_path / "dataset" / "reentrancy" / "dao.sol").write_text("a\nb\nc\n", encoding="utf-8")
    entries = [
        {
            "path": "dataset/reentrancy/dao.sol",
            "vulnerabilities": [{"lines": [2], "category": "reentrancy"}],
        }
    ]
    (tmp_path / "vulnerabilities.json").write_text(json.dumps(entries), encoding="utf-8")
    (sample,) = SmartBugsCuratedSource(tmp_path).load()
    assert sample.id == "sb:reentrancy/dao:original" and sample.main_path == "dao.sol"
    assert sample.labels[0].lines == (2,) and sample.labels[0].category is V.REENTRANCY


def test_solidifi_reader_turns_bug_log_into_line_ranges(tmp_path: Path) -> None:
    folder = tmp_path / "buggy_contracts" / "TOD"
    folder.mkdir(parents=True)
    (folder / "buggy_7.sol").write_text("\n".join(f"l{i}" for i in range(20)), encoding="utf-8")
    (folder / "BugLog_7.csv").write_text(
        "loc,length,bug type,approach\n3,4,TOD,code snippet injection\n", encoding="utf-8"
    )
    (sample,) = SolidiFiSource(tmp_path).load()
    assert sample.group == "solidifi:base-7"
    assert sample.labels[0].lines == (3, 4, 5, 6)
    assert sample.labels[0].category is V.FRONT_RUNNING
    assert sample.labels[0].source_category == "TOD"


def test_one_projects_refusal_does_not_block_another(tmp_path: Path) -> None:
    budget = SqliteQuotaBudget(tmp_path / "bench.sqlite3")
    refused = BudgetedLlmAdapter(
        _Inner(LlmQuotaExhausted("daily")), "m@A", budget, QuotaLimits(rpd=10, safety=1.0)
    )
    with pytest.raises(LlmQuotaExhausted):
        refused.complete(REQUEST)
    other = BudgetedLlmAdapter(_Inner(), "m@B", budget, QuotaLimits(rpd=10, safety=1.0))
    other.complete(REQUEST)
    assert budget.today("m@A").exhausted and not budget.today("m@B").exhausted
    assert (budget.today("m@B").calls, budget.today("m").calls) == (1, 0)


def test_budgeted_adapter_counts_resends_and_paid_empty_answers() -> None:
    resent = LlmResponse("{}", "m", LlmUsage(100, 10), provider_errors=("503", "503"))
    empty = LlmEmptyResponse("no text", ("503", "no text"), LlmUsage(70, 5))

    class _Scripted:
        def __init__(self) -> None:
            self.answers: list[LlmResponse | LlmCallFailed] = [resent, empty]

        def complete(self, request: LlmRequest) -> LlmResponse:
            answer = self.answers.pop(0)
            if isinstance(answer, LlmCallFailed):
                raise answer
            return answer

    budget = MemoryBudget()
    llm = BudgetedLlmAdapter(_Scripted(), "m", budget, QuotaLimits())
    llm.complete(REQUEST)
    with pytest.raises(LlmEmptyResponse):
        llm.complete(REQUEST)
    used = budget.today("m")
    assert (used.calls, used.input_tokens, used.output_tokens) == (5, 170, 15)


def test_quota_day_adds_up_requests(tmp_path: Path) -> None:
    budget = SqliteQuotaBudget(tmp_path / "bench.sqlite3")
    budget.record("m", 10, 1, requests=3)
    budget.record("m", 10, 1)
    assert budget.today("m").calls == 4


def test_failed_requests_count_against_tokens_per_minute() -> None:
    class _Resent:
        def complete(self, request: LlmRequest) -> LlmResponse:
            return LlmResponse("{}", "m", LlmUsage(100, 5), provider_errors=("503", "503"))

    clock = _Clock()
    llm = BudgetedLlmAdapter(
        _Resent(), "m", MemoryBudget(), QuotaLimits(tpm=350, safety=1.0),
        sleep=clock.sleep, clock=clock,
    )  # fmt: skip
    llm.complete(REQUEST)  # 100 reported + 2 failed requests estimated at 101 each
    llm.complete(REQUEST)
    assert len(clock.slept) == 1
