"""E2E via bootstrap: C1 on SimpleVault.sol with a scripted LLM, no network or solc needed."""

import json
from pathlib import Path

from fakes import FakeCompiler, FakeStaticAnalyzer
from vulnscan.adapters.outbound.llm.cached_llm_adapter import CachedLlmAdapter
from vulnscan.adapters.outbound.llm.scripted_llm_adapter import ScriptedLlmAdapter
from vulnscan.adapters.outbound.storage.sqlite.scan_codec import finding_to_dict
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.bootstrap.container import AppContainer, build_app, build_in_memory
from vulnscan.bootstrap.settings import Settings
from vulnscan.domain.entities.scan_run import ScanStatus
from vulnscan.domain.value_objects.fix.fix_edit import FixCheck
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepStatus
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

FIXTURE = Path(__file__).parents[2] / "data" / "fixtures" / "simple_vault" / "SimpleVault.sol"


def _finding(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "file": "SimpleVault.sol",
        "explanation": "explanation",
        "recommendation": "fix",
        "exploit_path": ["step 1"],
        "fix_edits": [],
    }
    return base | overrides


REPLY = json.dumps(
    {
        "findings": [
            _finding(
                title="Anyone can change the owner",
                severity="high",
                category="access_control",
                function="setOwner",
                line_start=26,
                line_end=27,
                fix_edits=[
                    {
                        "line_start": 26,
                        "line_end": 26,
                        "replacement": "    function setOwner(address newOwner) external {\n"
                        '        require(msg.sender == owner, "not owner");',
                    }
                ],
            ),
            _finding(
                title="Reentrancy on withdrawal",
                severity="high",
                category="reentrancy",
                function="withdrawAll",
                line_start=21,
                line_end=23,
                fix_edits=[
                    {
                        "line_start": 20,
                        "line_end": 20,
                        "replacement": '        require(amount > 0, "nothing to withdraw");\n'
                        "        balances[msg.sender] = 0;",
                    },
                    {"line_start": 23, "line_end": 23, "replacement": ""},
                ],
            ),
            _finding(
                title="tx.origin authentication",
                severity="medium",
                category="tx_origin",
                function="emergencyWithdraw",
                line_start=31,
                line_end=31,
                # The fix drops the closing } of the function: must be marked failed, no diff.
                fix_edits=[
                    {
                        "line_start": 31,
                        "line_end": 33,
                        "replacement": '        require(msg.sender == owner, "not owner");',
                    }
                ],
            ),
            _finding(
                title="Overflow when adding rewards",
                severity="high",
                category="arithmetic",
                function="calculateReward",
                line_start=41,
                line_end=41,
            ),
            _finding(
                title="Wrong severity",
                severity="critical",
                category="other",
                line_start=1,
                line_end=1,
            ),
        ]
    }
)


def test_c1_scan_of_simple_vault() -> None:
    source = FIXTURE.read_text(encoding="utf-8")
    container = build_in_memory(
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=ScriptedLlmAdapter([REPLY]),
    )
    run = container.scan_contract.execute(
        ScanRequest(
            files=(SourceFile("SimpleVault.sol", source),),
            main_path="SimpleVault.sol",
            config=ScanConfig.C1,
        )
    )

    assert run.status is ScanStatus.DONE
    assert [s.status for s in run.steps.values()] == [
        StepStatus.DONE,
        StepStatus.SKIPPED,
        StepStatus.DONE,
        StepStatus.DONE,
        StepStatus.DONE,
    ]
    assert "1 malformed elements" in run.steps[ScanStep.REASONING].detail

    by_title = {f.title: f for f in run.findings}
    assert [f.id for f in run.findings] == ["F-01", "F-02", "F-03"]
    assert run.findings[0].title == "Reentrancy on withdrawal"  # high, smaller line first

    reentrancy = by_title["Reentrancy on withdrawal"]
    assert reentrancy.fix_check is FixCheck.COMPILED
    assert reentrancy.fix_diff is not None
    assert "+        balances[msg.sender] = 0;" in reentrancy.fix_diff

    tx_origin = by_title["tx.origin authentication"]
    assert tx_origin.fix_check is FixCheck.FAILED
    assert tx_origin.fix_diff is None

    assert [u.finding.function for u in run.ungrounded] == ["calculateReward"]

    stored = container.scans.get(run.id)
    assert stored is not None
    assert len(stored.findings) == 3
    page = container.scans.list(page=1, page_size=10, query="vault")
    assert page.total == 1


# ---- Real storage (SQLite, blob store, run log) and rerun from cache ----


def _app(var_dir: Path, inner: ScriptedLlmAdapter) -> AppContainer:
    settings = Settings(
        google_api_key=None,
        gemini_model="scripted",
        llm_min_interval_seconds=0,
        var_dir=var_dir,
        debug=False,
    )
    llm = CachedLlmAdapter(inner, "scripted", settings.llm_cache_dir)
    return build_app(
        settings, compiler=FakeCompiler(), static_analyzer=FakeStaticAnalyzer(), llm=llm
    )


def test_rerun_from_cache_gives_the_same_result_and_is_audited(tmp_path: Path) -> None:
    source = FIXTURE.read_text(encoding="utf-8")
    request = ScanRequest(
        files=(SourceFile("SimpleVault.sol", source),),
        main_path="SimpleVault.sol",
        config=ScanConfig.C1,
    )
    inner = ScriptedLlmAdapter([REPLY])
    first = _app(tmp_path, inner).scan_contract.execute(request)

    # Reopen from scratch like a new process: data must remain, the LLM is not called again.
    app = _app(tmp_path, ScriptedLlmAdapter([]))
    second = app.scan_contract.execute(request)
    assert len(inner.requests) == 1
    assert second.id != first.id
    assert [finding_to_dict(f) for f in second.findings] == [
        finding_to_dict(f) for f in first.findings
    ]
    assert second.input_hash == first.input_hash

    stored = app.scans.get(first.id)
    assert stored is not None
    assert stored.sources[0].content == source  # reloaded from the blob store
    assert app.list_scans.execute().total == 2

    exported = app.export_report.execute(first.id, "md")
    assert exported is not None
    assert exported.text.startswith("# Security review report")

    check = app.verify_audit.execute()
    assert check.ok
    assert check.events == 7  # 2 x (requested, llm.called, completed) + 1 exported

    log = (tmp_path / "runs" / f"{second.id}.jsonl").read_text(encoding="utf-8").splitlines()
    kinds = [json.loads(line)["kind"] for line in log]
    assert [k for k in kinds if k != "finding.verified"] == [
        "environment",
        "scan.started",
        "compile",
        "step",  # static analysis skipped
        "llm.request",
        "llm.call",
        "step",  # reasoning
        "step",  # verification
        "step",  # report
        "scan.finished",
    ]
    assert json.loads(log[kinds.index("llm.call")])["data"]["cached"] is True
