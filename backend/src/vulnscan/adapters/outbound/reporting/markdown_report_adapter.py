"""Markdown report following a pentest report outline: summary, scope, findings, appendix."""

from collections.abc import Mapping
from typing import Any

from vulnscan.adapters.outbound.reporting import labels


class MarkdownReportRenderer:
    extension = "md"

    def render(self, report: Mapping[str, Any]) -> str:
        scan = report["scan"]
        summary = report["summary"]
        out: list[str] = [f"# Security review report: {scan['main_file']}", ""]

        out += ["## 1. Summary", ""]
        if scan["status"] == "failed":
            out += [f"Scan stopped midway: {scan['failure_reason']}", ""]
        out += [
            f"Total findings: **{summary['total']}**.",
            "",
            "| Severity | Count |",
            "|---|---|",
        ]
        out += [f"| {labels.SEVERITY[k]} | {n} |" for k, n in summary["by_severity"].items()]
        if summary["by_category"]:
            out += ["", "| Category | Count |", "|---|---|"]
            out += [
                f"| {labels.CATEGORY.get(k, k)} | {n} |" for k, n in summary["by_category"].items()
            ]

        compilation = report["compilation"]
        out += ["", "## 2. Scope and method", ""]
        out += [f"- Main file: `{scan['main_file']}`"]
        out += [f"- Files: {', '.join(f'`{s["path"]}`' for s in report.get('sources', []))}"]
        solc = compilation.get("compiler_version") or "unknown"
        out += [f"- Compilation: {compilation.get('status')}, solc {solc}"]
        out += [f"- Configuration: {scan['config']}"]
        out += [f"- Scan id: `{scan['id']}`, input hash `{scan['input_sha256'][:16]}…`"]
        if scan.get("duration_seconds") is not None:
            out += [f"- Run time: {scan['duration_seconds']:.1f} s"]

        out += ["", "## 3. Findings", ""]
        if not report["findings"]:
            out += ["No findings.", ""]
        for f in report["findings"]:
            out += self._finding(report, f)

        out += ["## 4. Appendix", ""]
        if report.get("notes"):
            out += ["### Notes: good practice and owner risk", ""]
            for f in report["notes"]:
                where = labels.location_text(f)
                severity = labels.SEVERITY[f["severity"]]
                out.append(f"- {f['id']} {f['title']} ({severity}, {where}): {f['explanation']}")
            out.append("")
        out += ["### Findings not anchored to code", ""]
        if report["ungrounded"]:
            for u in report["ungrounded"]:
                where = labels.location_text(u["finding"])
                out.append(f"- {u['finding']['title']} ({where}): {u['reason']}")
        else:
            out.append("- None")
        out += [
            "",
            "### Steps",
            "",
            "| Step | Status | Time (s) | Details |",
            "|---|---|---|---|",
        ]
        for step in report["steps"]:
            took = f"{step['duration_seconds']:.1f}" if step["duration_seconds"] is not None else ""
            detail = str(step["detail"]).replace("|", "\\|")
            out.append(f"| {labels.STEP[step['step']]} | {step['status']} | {took} | {detail} |")
        return "\n".join(out) + "\n"

    def _finding(self, report: Mapping[str, Any], f: Mapping[str, Any]) -> list[str]:
        out = [f"### {f['id']} · {f['title']}", ""]
        out += [
            f"- Severity: **{labels.SEVERITY[f['severity']]}**",
            f"- Category: {labels.CATEGORY.get(f['category'], f['category'])}",
            f"- Location: `{labels.location_text(f)}`",
        ]
        if "origin" in f:
            out.append(f"- Origin (debug): {f['origin']}")
        rows = labels.snippet(report, f)
        if rows:
            width = len(str(rows[-1][0]))
            out += ["", "```solidity"]
            out += [f"{'>' if hit else ' '} {n:>{width}} | {text}" for n, text, hit in rows]
            out += ["```"]
        out += ["", "**Issue.** " + f["explanation"], ""]
        if f["exploit_path"]:
            out += ["**Exploit path.**", ""]
            out += [f"{i}. {step}" for i, step in enumerate(f["exploit_path"], start=1)]
            out.append("")
        out += ["**Fix.** " + f["recommendation"], ""]
        fix = f["fix"]
        if fix["diff"]:
            out += [f"**Proposed fix.** {labels.FIX_CHECK[fix['check']]}", ""]
            out += [f"> Warning: {w}" for w in fix["warnings"]]
            if fix["warnings"]:
                out.append("")
            out += ["```diff", *[text for _, text in labels.diff_rows(fix["diff"])], "```", ""]
        elif fix["check"] == "failed":
            out += [f"_{labels.FIX_CHECK['failed']}_", ""]
        return out
