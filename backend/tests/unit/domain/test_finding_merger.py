from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.finding_merger import merge_findings
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan


def _finding(
    title: str,
    start: int,
    end: int,
    category: VulnerabilityClass = VulnerabilityClass.REENTRANCY,
    file: str = "A.sol",
) -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        category=category,
        span=SourceSpan(file, start, end),
        function=None,
        explanation="e",
        recommendation="r",
    )


def test_overlap_of_the_same_class_keeps_the_first() -> None:
    first, wider, apart = _finding("a", 5, 8), _finding("b", 8, 12), _finding("c", 13, 14)
    kept, merged = merge_findings([first, wider, apart])
    assert kept == [first, apart]
    assert [(m.dropped, m.into) for m in merged] == [(wider, first)]


def test_other_class_or_file_stays() -> None:
    base = _finding("a", 5, 8)
    other_class = _finding("b", 5, 8, VulnerabilityClass.ACCESS_CONTROL)
    other_file = _finding("c", 5, 8, file="B.sol")
    assert merge_findings([base, other_class, other_file])[0] == [base, other_class, other_file]


def test_a_dropped_finding_does_not_chain_further_ones_in() -> None:
    """Only kept findings absorb: c overlaps the dropped b but not a."""
    a, b, c = _finding("a", 1, 3), _finding("b", 3, 6), _finding("c", 5, 7)
    assert merge_findings([a, b, c])[0] == [a, c]
