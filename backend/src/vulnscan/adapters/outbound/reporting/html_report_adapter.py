"""Self-contained HTML report (loads nothing externally), opens offline; built with Jinja2."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from vulnscan.adapters.outbound.reporting import labels

_TEMPLATES = Path(__file__).parent / "templates"


class HtmlReportRenderer:
    extension = "html"

    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(_TEMPLATES),
            autoescape=select_autoescape(["html", "j2"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def render(self, report: Mapping[str, Any]) -> str:
        findings = [
            {
                **f,
                "location_text": labels.location_text(f),
                "snippet": labels.snippet(report, f),
                "diff_rows": labels.diff_rows(f["fix"]["diff"]),
            }
            for f in report["findings"]
        ]
        total = report["summary"]["total"] or 1
        return self._env.get_template("report.html.j2").render(
            report=report,
            findings=findings,
            total=total,
            labels=labels,
        )
