"""English labels and code snippets shared by the Markdown and HTML reports."""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

SEVERITY: Mapping[str, str] = MappingProxyType(
    {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
)

CATEGORY: Mapping[str, str] = MappingProxyType(
    {
        "reentrancy": "Reentrancy",
        "access_control": "Access control",
        "tx_origin": "tx.origin authentication",
        "arithmetic": "Arithmetic",
        "unchecked_call": "Unchecked external call",
        "denial_of_service": "Denial of service, locked funds",
        "randomness_time": "Randomness and time",
        "front_running": "Transaction ordering",
        "input_validation": "Input validation",
        "best_practice": "Best practice",
        "other": "Other",
    }
)

FIX_CHECK: Mapping[str, str] = MappingProxyType(
    {
        "compiled": "Proposed fix, compiles. Behavior not checked, needs human review.",
        "not_fixed": "Proposed fix does not resolve it: static analysis still reports the issue.",
        "failed": "Proposed fix does not compile, so it is not shown.",
        "none": "",
    }
)

STEP: Mapping[str, str] = MappingProxyType(
    {
        "compile": "Compile",
        "static_analysis": "Static analysis",
        "reasoning": "AI reasoning",
        "verification": "Verification",
        "report": "Report",
    }
)

CONTEXT_LINES = 3


def snippet(report: Mapping[str, Any], finding: Mapping[str, Any]) -> list[tuple[int, str, bool]]:
    """(line number, content, whether it is the flagged line) around the finding location."""
    loc = finding["location"]
    content = next(
        (s["content"] for s in report.get("sources", []) if s["path"] == loc["file"]), None
    )
    if content is None:
        return []
    lines = content.splitlines()
    start = max(1, loc["line_start"] - CONTEXT_LINES)
    end = min(len(lines), loc["line_end"] + CONTEXT_LINES)
    return [
        (n, lines[n - 1], loc["line_start"] <= n <= loc["line_end"]) for n in range(start, end + 1)
    ]


def diff_rows(diff: str | None) -> list[tuple[str, str]]:
    """(kind, content), kind = `add`, `del`, `hunk` or `ctx`; skips the two file header lines."""
    if not diff:
        return []
    rows: list[tuple[str, str]] = []
    for line in diff.splitlines():
        if line.startswith(("---", "+++")):
            continue
        kind = {"+": "add", "-": "del", "@": "hunk"}.get(line[:1], "ctx")
        rows.append((kind, line))
    return rows


def location_text(finding: Mapping[str, Any]) -> str:
    loc = finding["location"]
    lines = str(loc["line_start"])
    if loc["line_end"] != loc["line_start"]:
        lines += f"-{loc['line_end']}"
    fn = f"{loc['function']}() · " if loc.get("function") else ""
    return f"{loc['file']} · {fn}line {lines}"
