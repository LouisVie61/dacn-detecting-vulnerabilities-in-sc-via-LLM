import pytest

from vulnbench.domain.services.bug_injection import inject, insertion_points, placeholders, render
from vulnbench.domain.services.finding_title_class import class_from_title
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V

HOST = """pragma solidity ^0.8.20;

contract Host {
    uint256 public x;

    function a() external {
        x = 1;
    }

    function b() external {
        x = 2;
    }

}
"""

TEMPLATE = """    uint256 private {{slot}};

    function {{fn}}() external {
        {{slot}} += 1; //@bug
    }
"""


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Reentrancy in withdraw lets attacker drain the vault", V.REENTRANCY),
        ("Anyone can call setFee and change protocol fees", V.ACCESS_CONTROL),
        ("Rounding down in share calculation leaks value", V.ARITHMETIC),
        ("Attacker can sandwich the swap due to missing slippage", V.FRONT_RUNNING),
        ("Signature replay across chains", V.INPUT_VALIDATION),
        ("Unbounded loop over positions can DoS liquidations", V.DENIAL_OF_SERVICE),
        ("Rewards are distributed to the wrong epoch", V.OTHER),
    ],
)
def test_finding_titles_map_to_classes(title: str, expected: V) -> None:
    assert class_from_title(title) is expected


def test_render_removes_markers_and_records_lines() -> None:
    snippet = render(TEMPLATE, {"slot": "count", "fn": "bump"})
    assert placeholders(TEMPLATE) == {"slot", "fn"}
    assert snippet.marked == (3,)
    assert snippet.lines[3] == "        count += 1;"
    assert all("//@" not in line for line in snippet.lines)
    with pytest.raises(ValueError):
        render(TEMPLATE, {"slot": "count"})


def test_inject_after_a_member_keeps_label_lines_exact() -> None:
    points = insertion_points(HOST)
    assert points == [7, 11]  # after a() and after b(), both followed by a blank line
    snippet = render(TEMPLATE, {"slot": "count", "fn": "bump"})
    code, lines = inject(HOST, snippet, points[0])
    assert code.splitlines()[lines[0] - 1] == "        count += 1;"
    assert code.endswith("\n") and code.count("\n") == HOST.count("\n") + len(snippet.lines) + 1
