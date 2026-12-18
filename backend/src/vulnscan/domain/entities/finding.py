from dataclasses import dataclass
from enum import StrEnum

from vulnscan.domain.errors import InvalidFixEdits
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin


@dataclass(frozen=True, slots=True)
class FixEdit:
    """Replace lines `line_start..line_end` with `replacement` (empty means delete)."""

    line_start: int
    line_end: int
    replacement: str

    def __post_init__(self) -> None:
        if self.line_start < 1 or self.line_end < self.line_start:
            raise InvalidFixEdits(f"Invalid edit line range: {self.line_start}-{self.line_end}")


class FixCheck(StrEnum):
    """Result of checking a fix.

    `compiled`: compiles and the static analyzer no longer reports the issue (or it cannot be
    checked by the tool). Does not mean the fix is certainly correct.
    `not_fixed`: compiles but the tool still reports the same kind of issue in the same function.
    `failed`: cannot be applied or does not compile. `none`: no fix, or it cannot be checked.
    """

    COMPILED = "compiled"
    NOT_FIXED = "not_fixed"
    FAILED = "failed"
    NONE = "none"


@dataclass(frozen=True, slots=True)
class Finding:
    """A suspected vulnerability, anchored to a span of code."""

    title: str
    severity: Severity
    category: VulnerabilityClass
    span: SourceSpan
    function: str | None
    explanation: str
    recommendation: str
    exploit_path: tuple[str, ...] = ()
    fix_edits: tuple[FixEdit, ...] = ()
    origin: Origin = Origin.LLM
    id: str = ""
    fix_diff: str | None = None
    fix_check: FixCheck = FixCheck.NONE
    fix_warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class UngroundedFinding:
    """Finding not anchored to real code; goes to the appendix, its ratio measures hallucination."""

    finding: Finding
    reason: str
