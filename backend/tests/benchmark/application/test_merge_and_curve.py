"""Equal-budget baseline and recall against cost, over real scans with a scripted LLM."""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

import pytest

from fakes import FakeCompiler, FakeStaticAnalyzer
from fakes.benchmark_fakes import MemoryCheckpoints, MemoryManifestStore, make_sample
from vulnbench.application.dto.benchmark import (
    BenchmarkManifest,
    CurveRequest,
    ManifestSample,
    MergeRunsRequest,
)
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkRunInfo,
    SampleCheckpoint,
    SampleState,
)
from vulnbench.application.traces.turn_costs import read_trace
from vulnbench.application.usecases.budget_curve import BudgetCurve
from vulnbench.application.usecases.merge_runs import MergeRefused, MergeRuns
from vulnbench.domain.value_objects.dataset_layer import DatasetSplit
from vulnscan.adapters.outbound.llm.scripted_llm_adapter import Reply, ScriptedLlmAdapter
from vulnscan.adapters.outbound.storage.in_memory.scan_repository_adapter import (
    InMemoryScanRepository,
)
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.ports.outbound.reasoning.llm_port import ToolCall
from vulnscan.application.ports.outbound.storage.run_log_port import RunEvent
from vulnscan.bootstrap.container import build_in_memory

NOW = datetime(2026, 11, 26, tzinfo=UTC)
CODE = "contract A {\n  function f() public {\n  }\n\n\n  uint x;\n}\n"
SAMPLE = make_sample("s1", content=CODE, label_lines=(6,))


def _item(line: int, end: int | None = None) -> dict[str, object]:
    return {
        "title": f"line {line}",
        "severity": "high",
        "category": "reentrancy",
        "file": "A.sol",
        "line_start": line,
        "line_end": end or line,
        "explanation": "e",
        "recommendation": "r",
    }


class Events:
    def __init__(self) -> None:
        self.by_scan: dict[str, list[RunEvent]] = {}

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None:
        stored = json.loads(json.dumps(data, default=str))
        self.by_scan.setdefault(scan_id, []).append(RunEvent(kind, stored))

    def events(self, scan_id: str) -> Sequence[RunEvent]:
        return self.by_scan.get(scan_id, [])


class World:
    """Scans, their logs and checkpoints, as a benchmark run would leave them."""

    def __init__(self) -> None:
        self.scans = InMemoryScanRepository()
        self.events = Events()
        self.checkpoints = MemoryCheckpoints()

    def run(self, name: str, config: ScanConfig, replies: list[Reply], fresh: bool = False) -> str:
        scan_id = f"scan{name}"
        app = build_in_memory(
            compiler=FakeCompiler(),
            static_analyzer=FakeStaticAnalyzer(),
            llm=ScriptedLlmAdapter(replies),
            run_log=self.events,
            new_id=lambda: scan_id,
        )
        run = app.scan_contract.execute(ScanRequest(SAMPLE.files, SAMPLE.main_path, config))
        self.scans.save(run)
        self.checkpoints.save_run(
            BenchmarkRunInfo(
                name, "m1", "sha-m1", config.value, "scripted", "dev", False, fresh, NOW
            )
        )
        self.checkpoints.save(
            SampleCheckpoint(name, SAMPLE.id, SampleState.DONE, scan_id, 1, None, 1, 1, 1, 2, NOW)
        )
        return scan_id

    def merge(self) -> MergeRuns:
        return MergeRuns(
            checkpoints=self.checkpoints,
            scans=self.scans,
            traces=self.events,
            new_id=lambda: "merged1",
        )


CHECKED = [{"subject": "f", "lines": [2], "verdict": "no_issue", "reason": "r"}]
# Three review passes: the first takes two turns, the other two close at once.
AUDIT: list[Reply] = [
    [ToolCall("1", "report_findings", {"findings": [_item(2)]})],
    [
        ToolCall("2", "report_findings", {"findings": [_item(2, 3), _item(6)]}),
        ToolCall("3", "finish_pass", {"checked": CHECKED}),
    ],
    [ToolCall("4", "finish_pass", {"checked": CHECKED})],
    [ToolCall("5", "finish_pass", {"checked": CHECKED})],
]


def test_tool_audit_parts_are_assembled_and_traced_per_turn() -> None:
    world = World()
    scan_id = world.run("a", ScanConfig.C2A, list(AUDIT))
    run = world.scans.get(scan_id)
    assert run is not None
    assert sorted(f.title for f in run.findings) == ["line 2", "line 6"]
    trace = read_trace(world.events.events(scan_id))
    assert trace.found_in[("A.sol", 6, 6, "reentrancy")] == 2
    assert (trace.total(1).calls, trace.total().calls, trace.total().merged_away) == (1, 4, 1)
    assert trace.total().input_tokens > trace.total(1).input_tokens > 0


def test_a_finding_repeated_by_a_later_pass_counts_for_the_first_turn() -> None:
    def pass_turn(call_id: str) -> list[ToolCall]:
        return [
            ToolCall(call_id, "report_findings", {"findings": [_item(6)]}),
            ToolCall(f"{call_id}c", "finish_pass", {"checked": []}),
        ]

    # Each pass is rejected once (empty list) and accepted the second time.
    world = World()
    scan_id = world.run("p", ScanConfig.C2A, [pass_turn(str(i)) for i in range(6)])
    run = world.scans.get(scan_id)
    assert run is not None
    assert [f.title for f in run.findings] == ["line 6"]
    trace = read_trace(world.events.events(scan_id))
    assert trace.found_in[("A.sol", 6, 6, "reentrancy")] == 1
    assert trace.last_turn == 6


def test_single_call_findings_are_not_merged() -> None:
    world = World()
    reply = json.dumps({"findings": [_item(2), _item(2, 3)]})
    run = world.scans.get(world.run("a", ScanConfig.C1, [reply]))
    assert run is not None and len(run.findings) == 2


def test_curve_shows_what_each_extra_turn_found_and_cost() -> None:
    world = World()
    world.run("a", ScanConfig.C2A, list(AUDIT))
    manifests = MemoryManifestStore()
    item = ManifestSample(SAMPLE, DatasetSplit.DEV, False, "<100", "0.8.19", {})
    manifests.save(BenchmarkManifest("m1", "test", 1, NOW, (), (item,)))
    report = BudgetCurve(
        manifests=manifests,
        checkpoints=world.checkpoints,
        scans=world.scans,
        traces=world.events,
    ).execute(CurveRequest("a", tolerance=0))
    assert report.complete
    rows = [r for r in report.rows if r.layer == "all"]
    assert len(rows) == 4
    first, second = rows[:2]
    assert (first.turns, first.detected_strict, first.findings, first.llm_calls) == (1, 0, 1, 1)
    assert (second.turns, second.detected_strict, second.findings, second.llm_calls) == (2, 1, 2, 2)
    assert second.merged_away == 1 and second.input_tokens > first.input_tokens


def test_merge_runs_assembles_findings_and_adds_costs() -> None:
    world = World()
    for name, other, fresh in (("a", 2, False), ("b", 6, True)):
        reply = json.dumps({"findings": [_item(2), _item(other)]})
        world.run(name, ScanConfig.C1, [reply], fresh)

    report = world.merge().execute(MergeRunsRequest(("a", "b"), "ab"))

    assert (report.config, report.samples_merged) == ("C1x2", 1)
    assert (report.findings_before, report.findings_after, report.llm_calls) == (4, 2, 2)
    merged = world.scans.get("merged1")
    assert merged is not None and [f.id for f in merged.findings] == ["F-01", "F-02"]
    info = world.checkpoints.get_run("ab")
    assert info is not None and info.config == "C1x2"
    with pytest.raises(MergeRefused, match="already exists"):
        world.merge().execute(MergeRunsRequest(("a", "b"), "ab"))


def test_merge_refuses_two_cached_runs() -> None:
    world = World()
    for name in ("a", "b"):
        world.run(name, ScanConfig.C1, [json.dumps({"findings": []})])
    with pytest.raises(MergeRefused, match="--fresh"):
        world.merge().execute(MergeRunsRequest(("a", "b"), "ab"))
