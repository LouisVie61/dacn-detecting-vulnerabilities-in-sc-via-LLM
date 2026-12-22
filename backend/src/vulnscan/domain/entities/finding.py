from dataclasses import dataclass

from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.fix.fix_edit import FixCheck, FixEdit
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin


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
    note: bool = False  # kept out of the main list (configurations that separate notes)
    fact_ids: tuple[str, ...] = ()  # Facts (C2b) the model says it relied on, as it wrote them


@dataclass(frozen=True, slots=True)
class UngroundedFinding:
    """Finding not anchored to real code; goes to the appendix. Its ratio is a lower
    bound of hallucination: real code can still be described wrongly."""

    finding: Finding
    reason: str
