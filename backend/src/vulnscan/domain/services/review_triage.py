"""Decisions of C2a-v2 taken in code between its two calls: which findings are only notes, and
which functions get a second look.
"""

from collections.abc import Collection, Iterable, Sequence

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.risk_signals import (
    merge_verdicts,
    modifier_checks,
    reads_of_caller,
    risk_signals,
    state_variables,
)
from vulnscan.domain.services.source_outline import functions_of
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

_NOTE_WHEN_LOW = frozenset(
    {
        VulnerabilityClass.INPUT_VALIDATION,
        VulnerabilityClass.ACCESS_CONTROL,
        VulnerabilityClass.BEST_PRACTICE,
    }
)


def is_note(finding: Finding) -> bool:
    """A note: good practice or owner risk by the prompt's own severity scale. Notes stay in
    the report, outside the main list."""
    if finding.severity is Severity.INFO:
        return True
    return finding.severity is Severity.LOW and finding.category in _NOTE_WHEN_LOW


def contested_functions(
    bundle: CodeBundle,
    findings: Iterable[Finding],
    known: Sequence[FunctionRange] = (),
    *,
    admitted_harm: Collection[FunctionRange] = (),
    max_lines: int,
) -> tuple[FunctionRange, ...]:
    """Functions without a finding whose "no issue" is doubtful, in source order.

    `admitted_harm`: the model said an outsider can do harm, yet reported nothing. They come
    first when `max_lines` cannot hold everything, then the functions with the most signals.
    """
    spans = [f.span for f in findings]
    ranked: list[tuple[int, int, FunctionRange]] = []
    ranges = {f.path: functions_of(f.path, f.content, known) for f in bundle.files}
    # A modifier and the function it calls are often inherited from another file.
    reads = merge_verdicts(
        v for f in bundle.files for v in reads_of_caller(f.content, ranges[f.path])
    )
    readers = frozenset(name for name, reading in reads.items() if reading)
    modifiers = merge_verdicts(
        v for f in bundle.files for v in modifier_checks(f.content, ranges[f.path], readers)
    )
    for source in bundle.files:
        functions = ranges[source.path]
        variables = state_variables(source.content, functions)
        for fn in functions:
            if any(
                s.file == fn.file and s.line_start <= fn.line_end and fn.line_start <= s.line_end
                for s in spans
            ):
                continue
            signals = risk_signals(source.content, fn, variables, modifiers)
            if fn in admitted_harm or signals:
                ranked.append((0 if fn in admitted_harm else 1, -len(signals), fn))
    chosen: set[FunctionRange] = set()
    for _, _, fn in sorted(ranked, key=lambda r: r[:2]):
        size = fn.line_end - fn.line_start + 1
        if size <= max_lines:
            chosen.add(fn)
            max_lines -= size
    return tuple(fn for _, _, fn in ranked if fn in chosen)
