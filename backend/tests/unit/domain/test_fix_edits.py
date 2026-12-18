import pytest

from vulnscan.domain.errors import InvalidFixEdits
from vulnscan.domain.services.fix_edits import apply_fix_edits, unified_diff
from vulnscan.domain.value_objects.fix.fix_edit import FixEdit

SOURCE = "a\nb\nc\nd\n"


def test_replace_insert_and_delete() -> None:
    edits = [FixEdit(1, 1, "a\nnew"), FixEdit(3, 3, "")]
    assert apply_fix_edits(SOURCE, edits) == "a\nnew\nb\nd\n"


def test_edits_applied_regardless_of_order() -> None:
    edits = [FixEdit(4, 4, "D"), FixEdit(2, 2, "B")]
    assert apply_fix_edits(SOURCE, edits) == "a\nB\nc\nD\n"


def test_rejects_overlap_out_of_range_and_empty() -> None:
    with pytest.raises(InvalidFixEdits):
        apply_fix_edits(SOURCE, [FixEdit(1, 2, "x"), FixEdit(2, 3, "y")])
    with pytest.raises(InvalidFixEdits):
        apply_fix_edits(SOURCE, [FixEdit(4, 5, "x")])
    with pytest.raises(InvalidFixEdits):
        apply_fix_edits(SOURCE, [])


def test_unified_diff_marks_changed_lines() -> None:
    diff = unified_diff(SOURCE, "a\nB\nc\nd\n", "A.sol")
    assert diff.startswith("--- a/A.sol\n+++ b/A.sol\n")
    assert "-b\n" in diff
    assert "+B\n" in diff
