from datetime import UTC, datetime, timedelta

from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepStatus

T0 = datetime(2026, 11, 15, 10, 0, tzinfo=UTC)


def _run() -> ScanRun:
    return ScanRun(id="s1", config="C2a-v2", input_hash="h", main_path="A.sol", created_at=T0)


def test_step_timing_and_finish() -> None:
    run = _run()
    assert all(r.status is StepStatus.PENDING for r in run.steps.values())
    run.start(ScanStep.COMPILE, T0)
    run.complete(ScanStep.COMPILE, T0 + timedelta(seconds=2), "ok")
    run.skip(ScanStep.STATIC_ANALYSIS, "C2a-v2")
    run.finish(T0 + timedelta(seconds=5))
    assert run.steps[ScanStep.COMPILE].duration_seconds == 2
    assert run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.SKIPPED
    assert run.status is ScanStatus.DONE
    assert run.duration_seconds == 5


def test_fail_stops_the_run() -> None:
    run = _run()
    run.start(ScanStep.REASONING, T0)
    run.fail(ScanStep.REASONING, T0 + timedelta(seconds=1), "LLM error")
    assert run.status is ScanStatus.FAILED
    assert run.failure_reason == "LLM error"
    assert run.steps[ScanStep.VERIFICATION].status is StepStatus.PENDING
