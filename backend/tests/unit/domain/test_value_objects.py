import pytest

from vulnscan.domain.errors import InvalidFixEdits, InvalidSourceSpan
from vulnscan.domain.value_objects.assessment.vulnerability_class import (
    SWC_CODES,
    VulnerabilityClass,
)
from vulnscan.domain.value_objects.fix.fix_edit import FixEdit
from vulnscan.domain.value_objects.location.source_span import SourceSpan


def test_source_span_rejects_bad_ranges() -> None:
    assert SourceSpan("A.sol", 3, 3).line_end == 3
    with pytest.raises(InvalidSourceSpan):
        SourceSpan("A.sol", 0, 1)
    with pytest.raises(InvalidSourceSpan):
        SourceSpan("A.sol", 5, 4)


def test_fix_edit_rejects_bad_ranges() -> None:
    with pytest.raises(InvalidFixEdits):
        FixEdit(4, 3, "")


def test_every_vulnerability_class_has_swc_entry() -> None:
    assert set(SWC_CODES) == set(VulnerabilityClass)
