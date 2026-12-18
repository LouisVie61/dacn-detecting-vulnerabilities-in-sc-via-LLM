import math
import random

import pytest

from vulnbench.domain.services.metrics import (
    FindingOutcome,
    LabelOutcome,
    SampleOutcome,
    f1,
    layer_metrics,
    macro_recall,
    parse_verdict,
    precision,
    real_share,
    recall,
    wilson,
)
from vulnbench.domain.services.stratified_sampling import allocate_equal


def _sample(group: str, labels: list[tuple[str, bool, bool]], findings: list[tuple[str, bool]]):  # type: ignore[no-untyped-def]
    return SampleOutcome(
        group,
        tuple(LabelOutcome(*lbl) for lbl in labels),
        tuple(FindingOutcome(*f) for f in findings),
    )


OUTCOMES = [
    _sample(
        "g1", [("reentrancy", True, True), ("arithmetic", False, True)], [("reentrancy", True)]
    ),
    _sample("g2", [("arithmetic", False, False)], [("other", False), ("other", False)]),
]


def test_recall_micro_and_macro() -> None:
    assert recall(OUTCOMES, strict=True) == pytest.approx(1 / 3)
    assert recall(OUTCOMES, strict=False) == pytest.approx(2 / 3)
    # reentrancy 1/1, arithmetic 0/2 -> mean 0.5 (strict); 1/1 and 1/2 -> 0.75 (location)
    assert macro_recall(OUTCOMES, strict=True) == pytest.approx(0.5)
    assert macro_recall(OUTCOMES, strict=False) == pytest.approx(0.75)


def test_precision_uses_graded_share_per_class_with_a_fallback() -> None:
    shares = real_share({"other": [True, False, False, False]})
    # 1 finding on a label + 2 unlabeled 'other' findings at 25% real -> 1.5 / 3
    assert precision(OUTCOMES, shares) == pytest.approx(0.5)
    assert real_share({"other": []})["other"] is not None
    assert math.isnan(precision(OUTCOMES, {}))  # unlabeled findings, no grades at all
    assert f1(0.5, 2 / 3) == pytest.approx(2 * 0.5 * (2 / 3) / (0.5 + 2 / 3))


def test_strict_precision_counts_only_same_class_hits_on_a_label() -> None:
    outcomes = [
        SampleOutcome(
            "g",
            (LabelOutcome("reentrancy", True, True),),
            (
                FindingOutcome("reentrancy", on_label=True, on_label_strict=True),
                FindingOutcome("best_practice", on_label=True, on_label_strict=False),
                FindingOutcome("best_practice", on_label=False),
            ),
        )
    ]
    shares = real_share({"best_practice": [False, False, False, True]})
    assert precision(outcomes, shares) == pytest.approx((2 + 0.25) / 3)
    # the naming warning next to the bug no longer counts as a hit: it takes the 25% share
    assert precision(outcomes, shares, strict=True) == pytest.approx((1 + 0.25 + 0.25) / 3)


def test_wilson_interval_and_verdicts() -> None:
    p, lo, hi = wilson(0, 25)
    assert p == 0 and lo == 0 and 0.1 < hi < 0.2
    assert parse_verdict(" Real ") is True and parse_verdict("fp") is False
    assert parse_verdict("unsure") is None and parse_verdict("") is None


def test_layer_metrics_intervals_contain_the_point() -> None:
    m = layer_metrics(OUTCOMES, {"other": [True, False]}, random.Random(1), replicates=200)
    assert m.samples == 2 and m.labels == 3 and m.findings == 3 and m.unlabeled == 2
    for point, lo, hi in (m.recall_any, m.precision):
        assert lo <= point <= hi
    assert m.graded == 2 and m.graded_real == 1


def test_equal_allocation_moves_spare_quota_to_bigger_strata() -> None:
    assert allocate_equal({"a": 100, "b": 100, "c": 5}, 60) == {"a": 28, "b": 27, "c": 5}
    assert sum(allocate_equal({"a": 3, "b": 4}, 100).values()) == 7
