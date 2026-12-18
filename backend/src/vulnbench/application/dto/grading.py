"""Blind grading sheets."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class GradeSheetRequest:
    """`sample` None lists every unmatched finding of the runs."""

    runs: tuple[str, ...]
    name: str
    seed: int = 1
    sample: int | None = None


@dataclass(frozen=True, slots=True)
class GradeSheetReport:
    findings: int
    sheet: str
    key: str
