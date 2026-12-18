"""Assemble the parts a scan collected into one list, dropping repeats.

Two findings report the same thing when they name the same file and vulnerability class and
their line ranges overlap. The one that came first is kept. Two different bugs of one class on
overlapping lines are therefore counted once; the benchmark applies this same rule to every
configuration it compares.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from vulnscan.domain.entities.finding import Finding


@dataclass(frozen=True, slots=True)
class MergedFinding:
    dropped: Finding
    into: Finding


def same_issue(a: Finding, b: Finding) -> bool:
    return (
        a.span.file == b.span.file
        and a.category is b.category
        and a.span.line_start <= b.span.line_end
        and b.span.line_start <= a.span.line_end
    )


def merge_findings(findings: Iterable[Finding]) -> tuple[list[Finding], list[MergedFinding]]:
    """(kept in their original order, dropped with the finding that already covered each)."""
    kept: list[Finding] = []
    merged: list[MergedFinding] = []
    for finding in findings:
        existing = next((k for k in kept if same_issue(k, finding)), None)
        if existing is None:
            kept.append(finding)
        else:
            merged.append(MergedFinding(finding, existing))
    return kept, merged
