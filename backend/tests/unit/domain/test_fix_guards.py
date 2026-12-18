"""Regression: the real Gemini reentrancy fix compiles but removes `require(ok)`."""

from vulnscan.domain.services.fix_edits import removed_guards

ORIGINAL = """    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] = 0;
    }
"""

GEMINI_FIX = """    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
    }
"""

CORRECT_FIX = """    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }
"""


def test_flags_the_require_gemini_deleted() -> None:
    assert removed_guards(ORIGINAL, GEMINI_FIX) == ['require(ok, "transfer failed");']


def test_moving_lines_is_not_removing() -> None:
    assert removed_guards(ORIGINAL, CORRECT_FIX) == []


def test_replacing_a_guard_with_another_is_not_flagged() -> None:
    """Regression: the Gemini tx.origin fix changes the check condition, not removes it."""
    before = '        require(tx.origin == owner, "not owner");\n'
    after = '        require(msg.sender == owner, "not owner");\n'
    assert removed_guards(before, after) == []


def test_access_checks_count_as_guards() -> None:
    before = "function f() external onlyOwner {\n  if (msg.sender == owner) { x = 1; }\n}\n"
    after = "function f() external {\n  x = 1;\n}\n"
    assert removed_guards(before, after) == [
        "function f() external onlyOwner {",
        "if (msg.sender == owner) { x = 1; }",
    ]
