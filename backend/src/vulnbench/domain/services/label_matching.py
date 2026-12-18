"""Match a scan's findings to a sample's ground-truth labels.

A finding hits a label when both are in the same file and the finding's line span comes within
`tolerance` lines of one of the label's lines. `strict` also requires the same class; `any`
ignores the class (location only). Findings that hit no label go to blind human grading.

One finding with a wide span can hit several labels. `labels_one_to_one` is the stricter reading
in which it counts for one of them only: a largest set of strict hits with no finding used twice.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass


@dataclass(frozen=True, slots=True)
class FindingRef:
    """The parts of a finding that matching needs."""

    key: str
    file: str
    line_start: int
    line_end: int
    category: VulnerabilityClass


@dataclass(frozen=True, slots=True)
class MatchResult:
    labels_detected_strict: frozenset[int]
    labels_detected_any: frozenset[int]
    findings_on_label: frozenset[str]
    findings_on_label_strict: frozenset[str]
    unmatched_findings: tuple[str, ...]
    labels_one_to_one: frozenset[int]


def _touches(finding: FindingRef, label: GroundTruthLabel, tolerance: int) -> bool:
    if finding.file != label.file:
        return False
    return any(
        finding.line_start - tolerance <= line <= finding.line_end + tolerance
        for line in label.lines
    )


def match_findings(
    labels: Sequence[GroundTruthLabel], findings: Sequence[FindingRef], tolerance: int
) -> MatchResult:
    if tolerance < 0:
        raise ValueError("tolerance must not be negative")
    strict: set[int] = set()
    any_class: set[int] = set()
    on_label: set[str] = set()
    on_label_strict: set[str] = set()
    hits: dict[int, list[int]] = {}  # label -> findings that hit it with its class
    for position, finding in enumerate(findings):
        for index, label in enumerate(labels):
            if not _touches(finding, label, tolerance):
                continue
            any_class.add(index)
            on_label.add(finding.key)
            if finding.category is label.category:
                strict.add(index)
                on_label_strict.add(finding.key)
                hits.setdefault(index, []).append(position)
    unmatched = tuple(f.key for f in findings if f.key not in on_label)
    return MatchResult(
        labels_detected_strict=frozenset(strict),
        labels_detected_any=frozenset(any_class),
        findings_on_label=frozenset(on_label),
        findings_on_label_strict=frozenset(on_label_strict),
        unmatched_findings=unmatched,
        labels_one_to_one=_largest_matching(hits),
    )


def _largest_matching(hits: dict[int, list[int]]) -> frozenset[int]:
    """Labels of a maximum bipartite matching (augmenting paths). Labels only share findings of
    their own class, so the count is also right class by class."""
    owner: dict[int, int] = {}  # finding -> label

    def assign(label: int, seen: set[int]) -> bool:
        for finding in hits[label]:
            if finding in seen:
                continue
            seen.add(finding)
            if finding not in owner or assign(owner[finding], seen):
                owner[finding] = label
                return True
        return False

    for label in hits:
        assign(label, set())
    return frozenset(owner.values())
