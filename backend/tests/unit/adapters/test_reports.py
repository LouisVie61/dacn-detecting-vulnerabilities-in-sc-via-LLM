import re
from typing import Any

from vulnscan.adapters.outbound.reporting.html_report_adapter import HtmlReportRenderer
from vulnscan.adapters.outbound.reporting.markdown_report_adapter import MarkdownReportRenderer

CODE = "contract A {\n  function f() external {\n    x();\n  }\n}\n"


def _report(title: str = "Sample finding", check: str = "compiled") -> dict[str, Any]:
    finding = {
        "id": "F-01",
        "title": title,
        "severity": "high",
        "category": "reentrancy",
        "location": {"file": "A.sol", "function": "f", "line_start": 3, "line_end": 3},
        "explanation": "explanation",
        "exploit_path": ["step 1", "step 2"],
        "recommendation": "fix",
        "fix": {
            "check": check,
            "diff": "--- a/A.sol\n+++ b/A.sol\n@@ -3 +3 @@\n-    x();\n+    y();\n",
            "warnings": ["Fix removes a guard line: require(ok);"],
        },
    }
    return {
        "schema_version": "2",
        "scan": {
            "id": "s1",
            "config": "C2a-v2",
            "status": "done",
            "main_file": "A.sol",
            "input_sha256": "ab" * 32,
            "duration_seconds": 12.5,
            "failure_reason": None,
        },
        "compilation": {"status": "ok", "compiler_version": "0.8.19", "messages": []},
        "steps": [
            {"step": "compile", "status": "done", "duration_seconds": 0.4, "detail": "ok | x"}
        ],
        "summary": {
            "total": 1,
            "by_severity": {"high": 1, "medium": 0, "low": 0, "info": 0},
            "by_category": {"reentrancy": 1},
        },
        "findings": [finding],
        "ungrounded": [],
        "sources": [{"path": "A.sol", "content": CODE}],
    }


def test_markdown_has_pentest_sections_code_and_diff() -> None:
    md = MarkdownReportRenderer().render(_report())
    for heading in (
        "## 1. Summary",
        "## 2. Scope and method",
        "## 3. Findings",
        "## 4. Appendix",
    ):
        assert heading in md
    assert "> 3 |     x();" in md
    assert "```diff\n@@ -3 +3 @@\n-    x();\n+    y();\n```" in md
    assert "Warning: Fix removes a guard line" in md
    assert "Behavior not checked" in md
    assert "ok \\| x" in md  # the | character in a table is escaped


def test_html_escapes_content_and_loads_nothing_external() -> None:
    html = HtmlReportRenderer().render(_report(title="<script>alert(1)</script>"))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert not re.search(r"""(src|href)=["']https?://""", html)
    assert 'class="add"' in html
    assert 'class="del"' in html


def test_html_marks_not_fixed() -> None:
    html = HtmlReportRenderer().render(_report(check="not_fixed"))
    assert "does not resolve it" in html


def test_notes_are_listed_in_the_appendix_only_when_there_are_some() -> None:
    report = _report()
    note = report["findings"][0] | {"id": "F-02", "title": "Owner risk", "severity": "low"}
    for renderer in (MarkdownReportRenderer(), HtmlReportRenderer()):
        assert "Notes: good practice" not in renderer.render(report)
        text = renderer.render(report | {"notes": [note]})
        assert text.index("Appendix") < text.index("Notes: good practice") < text.index("F-02")
