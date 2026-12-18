import json
from datetime import UTC, datetime

from vulnscan.application.dto.scan_report import to_report_dict
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan


def _run() -> ScanRun:
    run = ScanRun("s1", "C2a-v2", "h", "A.sol", datetime(2026, 11, 15, tzinfo=UTC))
    run.findings = [
        Finding(
            title="t",
            severity=Severity.HIGH,
            category=VulnerabilityClass.REENTRANCY,
            span=SourceSpan("A.sol", 3, 4),
            function="f",
            explanation="e",
            recommendation="r",
            id="F-01",
        )
    ]
    return run


def test_origin_only_in_debug_mode() -> None:
    assert "origin" not in to_report_dict(_run())["findings"][0]
    assert to_report_dict(_run(), debug=True)["findings"][0]["origin"] == "llm"


def test_summary_and_json_serializable() -> None:
    report = to_report_dict(_run())
    assert report["summary"]["by_severity"]["high"] == 1
    assert report["summary"]["by_category"] == {"reentrancy": 1}
    assert len(report["steps"]) == 5
    json.dumps(report)
