"""Convert between domain objects and the JSON stored in columns of the `scans` table."""

from typing import Any

from vulnscan.domain.entities.finding import Finding, UngroundedFinding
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


def finding_to_dict(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "title": f.title,
        "severity": f.severity.value,
        "category": f.category.value,
        "file": f.span.file,
        "line_start": f.span.line_start,
        "line_end": f.span.line_end,
        "function": f.function,
        "explanation": f.explanation,
        "recommendation": f.recommendation,
        "exploit_path": list(f.exploit_path),
        "fix_edits": [[e.line_start, e.line_end, e.replacement] for e in f.fix_edits],
        "origin": f.origin.value,
        "fix_diff": f.fix_diff,
        "fix_check": f.fix_check.value,
        "fix_warnings": list(f.fix_warnings),
        "note": f.note,
        "fact_ids": list(f.fact_ids),
    }


def finding_from_dict(d: dict[str, Any]) -> Finding:
    return Finding(
        title=d["title"],
        severity=Severity(d["severity"]),
        category=VulnerabilityClass(d["category"]),
        span=SourceSpan(d["file"], d["line_start"], d["line_end"]),
        function=d["function"],
        explanation=d["explanation"],
        recommendation=d["recommendation"],
        exploit_path=tuple(d["exploit_path"]),
        fix_edits=tuple(FixEdit(a, b, c) for a, b, c in d["fix_edits"]),
        origin=Origin(d["origin"]),
        id=d["id"],
        fix_diff=d["fix_diff"],
        fix_check=FixCheck(d["fix_check"]),
        fix_warnings=tuple(d["fix_warnings"]),
        note=d.get("note", False),  # absent in scans stored before notes existed
        fact_ids=tuple(d.get("fact_ids", ())),  # absent before C2b
    )


def ungrounded_to_dict(u: UngroundedFinding) -> dict[str, Any]:
    return {"reason": u.reason, "finding": finding_to_dict(u.finding)}


def ungrounded_from_dict(d: dict[str, Any]) -> UngroundedFinding:
    return UngroundedFinding(finding_from_dict(d["finding"]), d["reason"])


def compilation_to_dict(c: CompilationResult) -> dict[str, Any]:
    return {
        "status": c.status.value,
        "compiler_version": c.compiler_version,
        "messages": list(c.messages),
        "functions": [[f.file, f.contract, f.name, f.line_start, f.line_end] for f in c.functions],
    }


def compilation_from_dict(d: dict[str, Any]) -> CompilationResult:
    return CompilationResult(
        status=CompileStatus(d["status"]),
        compiler_version=d["compiler_version"],
        messages=tuple(d["messages"]),
        functions=tuple(FunctionRange(*row) for row in d["functions"]),
    )
