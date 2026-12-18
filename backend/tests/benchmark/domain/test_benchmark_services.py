import random
from datetime import date

import pytest

from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.errors import InvalidBenchmarkSample
from vulnbench.domain.services.knowledge_cutoff import cutoff_side
from vulnbench.domain.services.label_matching import FindingRef, match_findings
from vulnbench.domain.services.near_duplicates import jaccard, normalized_hash, shingles
from vulnbench.domain.services.source_sanitizing import (
    apply_renames,
    blank_comments,
    plan_renames,
)
from vulnbench.domain.services.stratified_sampling import (
    allocate,
    split_groups,
    stratified_pick,
)
from vulnbench.domain.value_objects.dataset_layer import (
    CutoffSide,
    DatasetLayer,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

CODE = """pragma solidity ^0.4.24; // header
/* block
   comment */
contract A {
    string s = "http://x // not a comment";
    // <yes> <report> REENTRANCY
    function bug_re_ent1() public {}
}
"""


def test_blank_comments_keeps_lines_and_strings() -> None:
    out = blank_comments(CODE)
    assert out.count("\n") == CODE.count("\n")
    assert "<report>" not in out and "header" not in out and "block" not in out
    assert '"http://x // not a comment"' in out
    assert out.splitlines()[6].strip() == "function bug_re_ent1() public {}"


def test_renames_skip_strings_and_avoid_collisions() -> None:
    text = 'uint x1; function bug_tmstmp2() { bug_tmstmp2(); string m = "bug_tmstmp2"; }'
    mapping = plan_renames([text], lambda n: "bug" in n)
    out = apply_renames(text, mapping)
    assert mapping == {"bug_tmstmp2": "x2"}
    assert out.count("x2()") == 2 and '"bug_tmstmp2"' in out


def test_plan_renames_shares_one_mapping_across_files() -> None:
    mapping = plan_renames(["contract Attacker {}", "Attacker a;"], lambda n: "Attack" in n)
    assert apply_renames("Attacker a;", mapping) == "x1 a;"


def _label(lines: tuple[int, ...], cat: V = V.REENTRANCY) -> GroundTruthLabel:
    return GroundTruthLabel("A.sol", lines, cat, "reentrancy")


def test_match_findings_strict_any_and_unmatched() -> None:
    labels = [_label((10,)), _label((40, 41), V.ARITHMETIC)]
    findings = [
        FindingRef("F1", "A.sol", 12, 13, V.REENTRANCY),  # within 3 lines of 10
        FindingRef("F2", "A.sol", 44, 44, V.REENTRANCY),  # touches label 2, wrong class
        FindingRef("F3", "A.sol", 80, 81, V.REENTRANCY),
        FindingRef("F4", "B.sol", 10, 10, V.REENTRANCY),  # other file
    ]
    r = match_findings(labels, findings, tolerance=3)
    assert r.labels_detected_strict == {0}
    assert r.labels_detected_any == {0, 1}
    assert r.findings_on_label == {"F1", "F2"} and r.findings_on_label_strict == {"F1"}
    assert r.unmatched_findings == ("F3", "F4")


def test_allocate_is_proportional_and_capped() -> None:
    assert allocate({"a": 10, "b": 30}, 8) == {"a": 2, "b": 6}
    assert (
        allocate({"a": 1, "b": 30}, 8) == {"a": 0, "b": 8}
        or sum(allocate({"a": 1, "b": 30}, 8).values()) == 8
    )
    assert allocate({"a": 2}, 5) == {"a": 2}


def test_sampling_is_deterministic_for_a_seed() -> None:
    items = list(range(100))
    a = stratified_pick(items, lambda i: i % 3, 12, random.Random(7))
    b = stratified_pick(items, lambda i: i % 3, 12, random.Random(7))
    assert a == b and len(a) == 12
    groups = {f"g{i}": "s" for i in range(50)}
    dev = split_groups(groups, 0.1, random.Random(1))
    assert len(dev) == 5 and dev == split_groups(groups, 0.1, random.Random(1))


def test_near_duplicates_ignore_comments_and_spacing() -> None:
    assert normalized_hash("a  =  1; // x") == normalized_hash("a = 1;")
    assert jaccard(shingles(CODE), shingles(CODE + "\n// more")) == 1.0


@pytest.mark.parametrize(
    ("day", "side"),
    [
        (date(2025, 1, 31), CutoffSide.BEFORE),
        (date(2025, 2, 10), CutoffSide.BUFFER),
        (date(2025, 3, 1), CutoffSide.AFTER),
    ],
)
def test_cutoff_side(day: date, side: CutoffSide) -> None:
    assert cutoff_side(day, 2025, 1, buffer_months=1) is side


def test_sample_rejects_label_past_end_of_file() -> None:
    with pytest.raises(InvalidBenchmarkSample):
        BenchmarkSample(
            id="x:original",
            layer=DatasetLayer.L1_SMARTBUGS,
            variant=SampleVariant.ORIGINAL,
            group="x",
            source="t",
            original_id="x",
            files=(SourceFile("A.sol", "line1\nline2\n"),),
            main_path="A.sol",
            labels=(_label((3,)),),
            label_origin=LabelOrigin.HUMAN,
            category=V.REENTRANCY,
            source_date=date(2020, 1, 1),
            date_basis="test",
        )


def test_one_to_one_counts_a_finding_for_one_label_only() -> None:
    labels = [_label((10,)), _label((12,)), _label((40,))]
    wide = FindingRef("F1", "A.sol", 9, 13, V.REENTRANCY)
    r = match_findings(labels, [wide], tolerance=0)
    assert r.labels_detected_strict == {0, 1}
    assert len(r.labels_one_to_one) == 1
    # Another finding on line 10 only: the wide one is moved to the label it alone can cover.
    r = match_findings(labels, [wide, FindingRef("F2", "A.sol", 10, 10, V.REENTRANCY)], 0)
    assert r.labels_one_to_one == {0, 1}
