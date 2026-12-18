"""Every ScanRepositoryPort adapter runs this suite: the fake must not drift from the real one."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fakes.in_memory_storage import (
    InMemoryScanRepository,
)
from vulnscan.adapters.outbound.storage.sqlite.scan_repository_adapter import (
    SqliteScanRepository,
)
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.domain.entities.finding import Finding, UngroundedFinding
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.compilation.compile_status import (
    CompilationResult,
    CompileStatus,
)
from vulnscan.domain.value_objects.fix.fix_edit import FixCheck, FixEdit
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepStatus
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

T0 = datetime(2026, 11, 15, 8, 0, tzinfo=UTC)
CODE = "contract A {\n  function f() external {}\n}\n"


@pytest.fixture(params=["in_memory", "sqlite"])
def repo(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[ScanRepositoryPort]:
    if request.param == "in_memory":
        yield InMemoryScanRepository()
    else:
        blobs = {("h1", "A.sol"): CODE, ("h2", "B.sol"): CODE}
        yield SqliteScanRepository(
            tmp_path / "db.sqlite3", source_loader=lambda h, p: blobs.get((h, p))
        )


def _finding(fid: str) -> Finding:
    return Finding(
        title="Reentrancy",
        severity=Severity.HIGH,
        category=VulnerabilityClass.REENTRANCY,
        span=SourceSpan("A.sol", 2, 2),
        function="f",
        explanation="giải thích có dấu",
        recommendation="fix",
        exploit_path=("b1", "b2"),
        fix_edits=(FixEdit(2, 2, "  function f() internal {}"),),
        origin=Origin.LLM,
        id=fid,
        fix_diff="--- a/A.sol\n+++ b/A.sol\n",
        fix_check=FixCheck.NOT_FIXED,
        fix_warnings=("Fix removes a guard line: require(x);",),
        note=True,
    )


def _run(scan_id: str = "s1", main: str = "A.sol", h: str = "h1", minutes: int = 0) -> ScanRun:
    run = ScanRun(
        scan_id,
        "C2a-v2",
        h,
        main,
        T0 + timedelta(minutes=minutes),
        sources=(SourceFile(main, CODE),),
    )
    run.start(ScanStep.COMPILE, run.created_at)
    run.complete(ScanStep.COMPILE, run.created_at + timedelta(seconds=1), "ok, solc 0.8.19")
    run.skip(ScanStep.STATIC_ANALYSIS, "C2a-v2")
    run.compilation = CompilationResult(
        CompileStatus.OK, "0.8.19", (), (FunctionRange("A.sol", "A", "f", 2, 2),)
    )
    run.findings = [_finding("F-01")]
    run.ungrounded = [UngroundedFinding(_finding(""), "No function ghost")]
    return run


def test_round_trip_keeps_every_field(repo: ScanRepositoryPort) -> None:
    run = _run()
    run.finish(T0 + timedelta(seconds=5))
    repo.save(run)
    loaded = repo.get("s1")
    assert loaded == run
    assert repo.get("missing") is None


def test_save_updates_progress(repo: ScanRepositoryPort) -> None:
    run = ScanRun("s1", "C2a-v2", "h1", "A.sol", T0, sources=(SourceFile("A.sol", CODE),))
    repo.save(run)
    run.start(ScanStep.COMPILE, T0)
    repo.save(run)
    loaded = repo.get("s1")
    assert loaded is not None
    assert loaded.steps[ScanStep.COMPILE].status is StepStatus.RUNNING
    run.finish(T0 + timedelta(seconds=2))
    repo.save(run)
    loaded = repo.get("s1")
    assert loaded is not None
    assert loaded.status is ScanStatus.DONE


def test_list_newest_first_with_paging_and_query(repo: ScanRepositoryPort) -> None:
    for i in range(12):
        repo.save(
            _run(f"s{i:02d}", "B.sol" if i % 3 == 0 else "A.sol", "h2" if i % 3 == 0 else "h1", i)
        )
    page1 = repo.list(page=1, page_size=5)
    assert page1.total == 12
    assert [r.id for r in page1.items] == ["s11", "s10", "s09", "s08", "s07"]
    page3 = repo.list(page=3, page_size=5)
    assert [r.id for r in page3.items] == ["s01", "s00"]
    only_b = repo.list(page=1, page_size=10, query="b.SOL")
    assert only_b.total == 4
    assert {r.main_path for r in only_b.items} == {"B.sol"}


def test_fail_unfinished_marks_running_scans(repo: ScanRepositoryPort) -> None:
    running = ScanRun("s1", "C2a-v2", "h1", "A.sol", T0, sources=(SourceFile("A.sol", CODE),))
    running.start(ScanStep.REASONING, T0)
    repo.save(running)
    done = _run("s2")
    done.finish(T0)
    repo.save(done)
    assert repo.fail_unfinished("process was stopped", T0 + timedelta(minutes=1)) == 1
    loaded = repo.get("s1")
    assert loaded is not None
    assert loaded.status is ScanStatus.FAILED
    assert loaded.steps[ScanStep.REASONING].status is StepStatus.FAILED
    assert loaded.failure_reason == "process was stopped"
    second = repo.get("s2")
    assert second is not None
    assert second.status is ScanStatus.DONE
