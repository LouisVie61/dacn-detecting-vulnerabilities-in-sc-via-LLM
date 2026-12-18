"""Terminal trace and user-action audit through the real wiring, with fake analysis and LLM."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fakes import FakeCompiler, FakeStaticAnalyzer
from fakes.scripted_llm import Reply, ScriptedLlm, sheet_reply
from vulnscan.adapters.outbound.storage.sqlite.database import connect
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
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


ANSWER: list[Reply] = [sheet_reply(_item(), _item("ghost"))]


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
        llm=ScriptedLlm(replies),
    )


def _request(config: ScanConfig) -> ScanRequest:
    return ScanRequest((SourceFile("A.sol", CODE),), "A.sol", config)


def test_steps_trace_prints_every_model_json_and_each_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, ANSWER, "steps")
    run = app.scan_contract.execute(_request(ScanConfig.C2A_V2))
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
        "VERIFY   F-01 anchored",
        "VERIFY   ungrounded: No function ghost",
        "DONE     done, 1 findings, 1 ungrounded",
        "[audit] local scan.completed",
    ):
        assert expected in out, expected
    assert '\n{\n  "functions": [' in out  # JSON starts on its own line: copyable
    assert "senior smart contract security auditor" not in out  # inputs only at `full`
    assert "llm.called" not in out
    assert app.audit.verify().ok


def test_full_trace_adds_the_model_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, [sheet_reply()], "full")
    app.scan_contract.execute(_request(ScanConfig.C2A_V2))
    out = capsys.readouterr().out
    assert "senior smart contract security auditor" in out
    assert "4 | }" in out


def test_broken_json_is_printed_as_the_model_wrote_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, ["not json {", sheet_reply()], "steps")
    app.scan_contract.execute(_request(ScanConfig.C2A_V2))
    out = capsys.readouterr().out
    assert "not json {" in out and "not valid JSON" in out


def test_off_prints_nothing_and_still_logs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = _app(tmp_path, ANSWER, "off")
    run = app.scan_contract.execute(_request(ScanConfig.C2A_V2))
    assert capsys.readouterr().out == ""
    kinds = [e.kind for e in app.run_events.events(run.id)]
    assert {"llm.request", "llm.call", "finding.verified"} <= set(kinds)


def _actions(var_dir: Path) -> list[str]:
    with connect(Settings(None, "scripted", 0, var_dir, False).database_path) as conn:
        rows = conn.execute("SELECT action FROM audit_events ORDER BY id").fetchall()
    return [str(r["action"]) for r in rows]


def test_web_actions_are_audited(tmp_path: Path) -> None:
    app = _app(tmp_path, [sheet_reply()], "off")
    run = app.scan_contract.execute(_request(ScanConfig.C2A_V2))
    web, _ = build_web_app(Settings(None, "scripted", 0, tmp_path, False), app, executor=None)
    with TestClient(web) as client:
        before = len(_actions(tmp_path))
        client.get("/api/scans")
        client.get(f"/api/scans/{run.id}")
        client.get(f"/api/scans/{run.id}/export", params={"format": "md"})
        client.get("/api/scans/unknown123")
        client.get("/api/scans", params={"page": 0})
        client.get("/api/health")
        client.head("/")  # a probe of the page, not a user action
    assert _actions(tmp_path)[before:] == [
        "history.viewed",
        "report.viewed",
        "report.exported",
        "request.rejected",
        "request.rejected",
    ]
    assert app.audit.verify().ok


def test_polling_a_running_scan_is_not_audited(tmp_path: Path) -> None:
    app = _app(tmp_path, [], "off")
    run = app.scan_contract.submit(_request(ScanConfig.C2A_V2))
    before = len(_actions(tmp_path))
    assert app.get_report.execute(run.id, actor="web") is not None
    assert len(_actions(tmp_path)) == before


def test_a_process_sharing_the_database_leaves_running_scans_alone(tmp_path: Path) -> None:
    settings = Settings(None, "scripted", 0, tmp_path, False)

    def build(recover: bool) -> AppContainer:
        return build_app(
            settings,
            compiler=FakeCompiler(),
            static_analyzer=FakeStaticAnalyzer(),
            llm=ScriptedLlm([]),
            recover_interrupted=recover,
        )

    first = build(True)
    running = first.scan_contract.submit(_request(ScanConfig.C2A_V2))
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
