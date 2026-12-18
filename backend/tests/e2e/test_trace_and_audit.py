"""Terminal trace and user-action audit through the real wiring, with fake analysis and LLM."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fakes import FakeCompiler, FakeStaticAnalyzer
from vulnscan.adapters.outbound.llm.scripted_llm_adapter import Reply, ScriptedLlmAdapter
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.ports.outbound.reasoning.llm_port import ToolCall
from vulnscan.application.prompts.c2a_review_passes import REVIEW_PASSES
from vulnscan.bootstrap.container import AppContainer, build_app
from vulnscan.bootstrap.settings import Settings
from vulnscan.bootstrap.web_entry import build_web_app
from vulnscan.domain.entities.scan_run import ScanStatus
from vulnscan.domain.value_objects.scanning.step_record import ScanStep
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

CODE = "pragma solidity ^0.8.19;\ncontract A {\n  function f() external {}\n}\n"


def _item(function: str = "f") -> dict[str, object]:
    return {
        "title": "Marker title",
        "severity": "high",
        "category": "reentrancy",
        "file": "A.sol",
        "function": function,
        "line_start": 3,
        "line_end": 3,
        "explanation": "Marker explanation",
        "recommendation": "r",
    }


CHECKED = [{"subject": "f", "lines": [3], "verdict": "no_issue", "reason": "r"}]
AUDIT_TURNS: list[Reply] = [
    [ToolCall("1", "report_findings", {"findings": [_item(), _item("ghost") | {"line_end": 4}]})],
    [ToolCall("2", "finish_pass", {"checked": CHECKED})],
    [ToolCall("3", "finish_pass", {"checked": CHECKED})],
    [ToolCall("4", "finish_pass", {"checked": CHECKED})],
]


def _app(tmp_path: Path, replies: list[Reply], trace: str) -> AppContainer:
    settings = Settings(
        google_api_key=None,
        gemini_model="scripted",
        llm_min_interval_seconds=0,
        var_dir=tmp_path,
        debug=False,
        trace=trace,
    )
    return build_app(
        settings,
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=ScriptedLlmAdapter(replies),
    )


def _request(config: ScanConfig) -> ScanRequest:
    return ScanRequest((SourceFile("A.sol", CODE),), "A.sol", config)


def test_steps_trace_prints_every_model_json_and_each_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, AUDIT_TURNS, "steps")
    run = app.scan_contract.execute(_request(ScanConfig.C2A))
    out = capsys.readouterr().out
    assert run.status is ScanStatus.DONE
    assert len(run.findings) == 1 and len(run.ungrounded) == 1
    for expected in (
        "[audit] local scan.requested",
        "INPUT    A.sol",
        "COMPILE",
        "LLM >    turn 1",
        "turn 1 model output",
        '"explanation": "Marker explanation"',
        "turn 1 tool result: report_findings",
        '"status": "recorded"',
        "+ R-01 high reentrancy A.sol:3-3",
        "turn 2 model output",
        "ended_by=passes_completed",
        "R-01 -> F-01 anchored",
        "R-02 -> ungrounded",
        "DONE     done, 1 findings, 1 ungrounded",
        "[audit] local scan.completed",
    ):
        assert expected in out, expected
    assert '\n{\n  "tool_calls": [' in out  # JSON starts on its own line: copyable
    assert "senior smart contract security auditor" not in out  # inputs only at `full`
    assert "llm.called" not in out
    assert app.audit.verify().ok


def test_harness_trace_shows_each_pass_and_what_the_model_listed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    checked = [
        {
            "subject": "Marker subject",
            "lines": [3],
            "verdict": "no_issue",
            "reason": "r",
        }
    ]
    replies: list[Reply] = [
        [ToolCall(str(i), "finish_pass", {"checked": checked})] for i in range(len(REVIEW_PASSES))
    ]
    app = _app(tmp_path, replies, "steps")
    run = app.scan_contract.execute(_request(ScanConfig.C2A))
    out = capsys.readouterr().out
    assert run.status is ScanStatus.DONE
    for expected in (
        "passes functions, shared_state, values",
        '"subject": "Marker subject"',
        "PASS     functions accepted, 1 checked",
        "PASS     shared_state started at turn 2",
        "PASS     values accepted",
        "ended_by=passes_completed passes=3/3",
    ):
        assert expected in out, expected
    assert "passes 3/3" in run.steps[ScanStep.REASONING].detail


def test_full_trace_adds_the_model_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, [json.dumps({"findings": []})], "full")
    app.scan_contract.execute(_request(ScanConfig.C1))
    out = capsys.readouterr().out
    assert "senior smart contract security auditor" in out
    assert "4 | }" in out


def test_broken_json_is_printed_as_the_model_wrote_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, ["not json {", json.dumps({"findings": []})], "steps")
    app.scan_contract.execute(_request(ScanConfig.C1))
    out = capsys.readouterr().out
    assert "not json {" in out and "not valid JSON" in out


def test_off_prints_nothing_and_still_logs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, AUDIT_TURNS, "off")
    run = app.scan_contract.execute(_request(ScanConfig.C2A))
    assert capsys.readouterr().out == ""
    kinds = [e.kind for e in app.run_events.events(run.id)]
    assert {"llm.request", "llm.call", "tool.result", "finding.verified"} <= set(kinds)


def _actions(app: AppContainer) -> list[str]:
    rows = app.audit.recent(100)  # type: ignore[attr-defined]
    return [str(r["action"]) for r in reversed(rows)]


def test_web_actions_are_audited(tmp_path: Path) -> None:
    app = _app(tmp_path, [json.dumps({"findings": []})], "off")
    run = app.scan_contract.execute(_request(ScanConfig.C1))
    web, _ = build_web_app(Settings(None, "scripted", 0, tmp_path, False), app, executor=None)
    with TestClient(web) as client:
        before = len(_actions(app))
        client.get("/api/scans")
        client.get(f"/api/scans/{run.id}")
        client.get(f"/api/scans/{run.id}/export", params={"format": "md"})
        client.get("/api/scans/unknown123")
        client.get("/api/scans", params={"page": 0})
        client.get("/api/health")
        client.head("/")  # a probe of the page, not a user action
    assert _actions(app)[before:] == [
        "history.viewed",
        "report.viewed",
        "report.exported",
        "request.rejected",
        "request.rejected",
    ]
    assert app.audit.verify().ok


def test_polling_a_running_scan_is_not_audited(tmp_path: Path) -> None:
    app = _app(tmp_path, [], "off")
    run = app.scan_contract.submit(_request(ScanConfig.C1))
    before = len(_actions(app))
    assert app.get_report.execute(run.id, actor="web") is not None
    assert len(_actions(app)) == before


def test_a_process_sharing_the_database_leaves_running_scans_alone(tmp_path: Path) -> None:
    settings = Settings(None, "scripted", 0, tmp_path, False)

    def build(recover: bool) -> AppContainer:
        return build_app(
            settings,
            compiler=FakeCompiler(),
            static_analyzer=FakeStaticAnalyzer(),
            llm=ScriptedLlmAdapter([]),
            recover_interrupted=recover,
        )

    first = build(True)
    running = first.scan_contract.submit(_request(ScanConfig.C1))
    running.start(ScanStep.COMPILE, running.created_at)
    first.scans.save(running)

    def status() -> ScanStatus:
        found = first.scans.get(running.id)
        assert found is not None
        return found.status

    build(False)
    assert status() is ScanStatus.RUNNING
    build(True)
    assert status() is ScanStatus.FAILED
