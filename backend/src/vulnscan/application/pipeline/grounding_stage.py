"""Split findings into anchored and unanchored (by AST when available)."""

from collections.abc import Sequence

from vulnscan.domain.entities.finding import Finding, UngroundedFinding
from vulnscan.domain.services.grounding_rules import ungrounded_reason
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


def split_by_grounding(
    findings: Sequence[Finding],
    bundle: CodeBundle,
    functions: Sequence[FunctionRange] = (),
) -> tuple[list[Finding], list[UngroundedFinding]]:
    grounded: list[Finding] = []
    ungrounded: list[UngroundedFinding] = []
    for finding in findings:
        reason = ungrounded_reason(finding, bundle, functions)
        if reason is None:
            grounded.append(finding)
        else:
            ungrounded.append(UngroundedFinding(finding, reason))
    return grounded, ungrounded
