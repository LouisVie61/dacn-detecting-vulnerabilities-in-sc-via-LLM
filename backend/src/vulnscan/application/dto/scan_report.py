"""Report data as JSON (source of truth): CLI, API, Markdown and HTML are built from it.

Field `origin` is present only when `debug=True` (dev mode).
"""

from typing import Any

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun
from vulnscan.domain.value_objects.assessment.severity import Severity

# 2: adds fix.warnings, fix.check = not_fixed, sources. 3: adds notes.
REPORT_SCHEMA_VERSION = "3"


def _finding(f: Finding, debug: bool) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": f.id,
        "title": f.title,
        "severity": f.severity.value,
        "category": f.category.value,
        "location": {
            "file": f.span.file,
            "function": f.function,
            "line_start": f.span.line_start,
            "line_end": f.span.line_end,
        },
        "explanation": f.explanation,
        "exploit_path": list(f.exploit_path),
        "recommendation": f.recommendation,
        "fix": {"check": f.fix_check.value, "diff": f.fix_diff, "warnings": list(f.fix_warnings)},
    }
    if debug:
        data["origin"] = f.origin.value
    return data


def to_report_dict(run: ScanRun, debug: bool = False) -> dict[str, Any]:
    main = run.main_findings
    counts = {s.value: 0 for s in Severity}
    for f in main:
        counts[f.severity.value] += 1
    categories: dict[str, int] = {}
    for f in main:
        categories[f.category.value] = categories.get(f.category.value, 0) + 1
    compilation = run.compilation
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "scan": {
            "id": run.id,
            "config": run.config,
            "status": run.status.value,
            "main_file": run.main_path,
            "input_sha256": run.input_hash,
            "created_at": run.created_at.isoformat(),
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            "duration_seconds": run.duration_seconds,
            "failure_reason": run.failure_reason,
        },
        "compilation": {
            "status": compilation.status.value if compilation else None,
            "compiler_version": compilation.compiler_version if compilation else None,
            "messages": list(compilation.messages) if compilation else [],
        },
        "steps": [
            {
                "step": r.step.value,
                "status": r.status.value,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "duration_seconds": r.duration_seconds,
                "detail": r.detail,
            }
            for r in run.steps.values()
        ],
        "summary": {"total": len(main), "by_severity": counts, "by_category": categories},
        "findings": [_finding(f, debug) for f in main],
        "notes": [_finding(f, debug) for f in run.findings if f.note],
        "ungrounded": [
            {"reason": u.reason, "finding": _finding(u.finding, debug)} for u in run.ungrounded
        ],
        "sources": [{"path": s.path, "content": s.content} for s in run.sources],
    }
