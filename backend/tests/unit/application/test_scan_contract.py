import json
from datetime import UTC, datetime, timedelta
from itertools import count

import pytest

from fakes import FakeCompiler, FakeStaticAnalyzer
from vulnscan.adapters.outbound.llm.scripted_llm_adapter import ScriptedLlmAdapter
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.bootstrap.container import Container, build_in_memory
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanStatus
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepStatus
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

CODE = "contract A {\n  function f() external {}\n}\n"
STATIC = Finding(
    title="tx-origin",
    severity=Severity.MEDIUM,
    category=VulnerabilityClass.TX_ORIGIN,
    span=SourceSpan("A.sol", 2, 2),
    function="f",
    explanation="e",
    recommendation="r",
    origin=Origin.STATIC_ANALYSIS,
)


def _container(
    replies: list[str] | None = None, analyzer: FakeStaticAnalyzer | None = None
) -> Container:
    ticks = count()
    t0 = datetime(2026, 11, 15, tzinfo=UTC)
    return build_in_memory(
        compiler=FakeCompiler(),
        static_analyzer=analyzer or FakeStaticAnalyzer([STATIC]),
        llm=ScriptedLlmAdapter(replies or []),
        clock=lambda: t0 + timedelta(seconds=next(ticks)),
        new_id=lambda: "scan-1",
    )


def _request(config: ScanConfig, code: str = CODE) -> ScanRequest:
    return ScanRequest(files=(SourceFile("A.sol", code),), main_path="A.sol", config=config)


def test_c0_uses_static_analysis_only() -> None:
    c = _container()
    run = c.scan_contract.execute(_request(ScanConfig.C0))
    assert run.status is ScanStatus.DONE
    assert [f.id for f in run.findings] == ["F-01"]
    assert run.steps[ScanStep.REASONING].status is StepStatus.SKIPPED
    stored = c.scans.get("scan-1")
    assert stored is not None
    assert stored.status is ScanStatus.DONE
    assert [e.action for e in c.audit.events] == ["scan.requested", "scan.completed"]
    assert c.artifacts.keys() == [f"inputs/{run.input_hash}/A.sol"]


def test_c1_skips_static_analysis() -> None:
    c = _container(replies=[json.dumps({"findings": []})])
    run = c.scan_contract.execute(_request(ScanConfig.C1))
    assert run.status is ScanStatus.DONE
    assert run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.SKIPPED
    assert run.steps[ScanStep.REASONING].status is StepStatus.DONE
    assert run.steps[ScanStep.COMPILE].duration_seconds == 1


def test_c0_fails_when_code_does_not_compile() -> None:
    c = _container()
    run = c.scan_contract.execute(_request(ScanConfig.C0, code="contract A {"))
    assert run.status is ScanStatus.FAILED
    assert run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.FAILED
    assert c.audit.events[-1].action == "scan.failed"
    assert c.audit.events[-1].outcome == "error"


def test_c1_still_runs_on_degraded_code() -> None:
    c = _container(replies=[json.dumps({"findings": []})])
    run = c.scan_contract.execute(_request(ScanConfig.C1, code="contract A {"))
    assert run.status is ScanStatus.DONE
    assert run.compilation is not None
    assert not run.compilation.ok


def test_llm_failure_stops_the_scan() -> None:
    c = _container(replies=["oops", "still oops"])
    run = c.scan_contract.execute(_request(ScanConfig.C1))
    assert run.status is ScanStatus.FAILED
    assert run.steps[ScanStep.REASONING].status is StepStatus.FAILED
    assert run.steps[ScanStep.VERIFICATION].status is StepStatus.PENDING


class _CrashingCompiler(FakeCompiler):
    def compile(self, bundle):  # type: ignore[no-untyped-def]
        raise RuntimeError("solc crashed")


def test_unexpected_crash_marks_the_scan_failed_instead_of_stuck() -> None:
    c = build_in_memory(
        compiler=_CrashingCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=ScriptedLlmAdapter([]),
        new_id=lambda: "scan-1",
    )
    request = _request(ScanConfig.C1)
    run = c.scan_contract.submit(request)
    with pytest.raises(RuntimeError):
        c.scan_contract.process(run, request)
    stored = c.scans.get("scan-1")
    assert stored is not None
    assert stored.status is ScanStatus.FAILED
    assert stored.failure_reason == "Internal error: RuntimeError"
    assert stored.steps[ScanStep.COMPILE].status is StepStatus.FAILED
    assert c.audit.events[-1].action == "scan.failed"
