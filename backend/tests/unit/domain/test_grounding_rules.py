from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.grounding_rules import ungrounded_reason
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

CODE = """contract A {
    constructor() {}
    function pay() external {}
}
"""
BUNDLE = CodeBundle((SourceFile("A.sol", CODE),), "A.sol")


def _finding(file: str = "A.sol", start: int = 3, end: int = 3, fn: str | None = "pay") -> Finding:
    return Finding(
        title="t",
        severity=Severity.LOW,
        category=VulnerabilityClass.OTHER,
        span=SourceSpan(file, start, end),
        function=fn,
        explanation="e",
        recommendation="r",
    )


def test_grounded_when_file_line_and_function_exist() -> None:
    assert ungrounded_reason(_finding(), BUNDLE) is None
    assert ungrounded_reason(_finding(fn="constructor", start=2, end=2), BUNDLE) is None
    assert ungrounded_reason(_finding(fn=None), BUNDLE) is None


def _bundle(code: str) -> CodeBundle:
    return CodeBundle((SourceFile("A.sol", code),), "A.sol")


def test_old_style_constructor_may_be_called_constructor() -> None:
    ranges = (FunctionRange("A.sol", "Vault", "Vault", 2, 3),)
    bundle = _bundle("contract Vault {\n  function Vault() {\n  }\n}\n")
    for name in ("constructor", "Vault"):
        assert ungrounded_reason(_finding(start=2, end=2, fn=name), bundle, ranges) is None
    assert ungrounded_reason(_finding(start=2, end=2, fn="constructor"), bundle) is None  # text


def test_old_style_fallback_is_found_in_the_text() -> None:
    bundle = _bundle("contract A {\n  function () payable {\n  }\n}\n")
    assert ungrounded_reason(_finding(start=2, end=2, fn="fallback"), bundle) is None
    named = _bundle("contract A {\n  function pay() payable {\n  }\n}\n")
    assert ungrounded_reason(_finding(start=2, end=2, fn="fallback"), named) is not None
    assert ungrounded_reason(_finding(start=2, end=2, fn="constructor"), named) is not None


def test_ungrounded_reasons() -> None:
    assert "B.sol" in (ungrounded_reason(_finding(file="B.sol"), BUNDLE) or "")
    assert "exceeds" in (ungrounded_reason(_finding(start=4, end=9), BUNDLE) or "")
    assert "calculateReward" in (ungrounded_reason(_finding(fn="calculateReward"), BUNDLE) or "")


# With AST: 20-line contract, function pay at lines 5-9, function take at lines 11-15.
LONG = "\n".join(f"uint line{i};" for i in range(1, 21)) + "\n"
LONG_BUNDLE = CodeBundle((SourceFile("A.sol", LONG),), "A.sol")
AST = (
    FunctionRange("A.sol", "A", "pay", 5, 9),
    FunctionRange("A.sol", "A", "take", 11, 15),
)


def test_ast_accepts_span_inside_the_named_function() -> None:
    assert ungrounded_reason(_finding(start=6, end=8), LONG_BUNDLE, AST) is None
    assert ungrounded_reason(_finding(start=5, end=10), LONG_BUNDLE, AST) is None  # +1 line


def test_ast_rejects_span_in_another_function() -> None:
    reason = ungrounded_reason(_finding(start=12, end=13), LONG_BUNDLE, AST)
    assert reason is not None
    assert "not inside function pay" in reason


def test_ast_rejects_span_running_far_past_the_function() -> None:
    assert ungrounded_reason(_finding(start=8, end=14), LONG_BUNDLE, AST) is not None


def test_unknown_function_is_rejected_even_if_a_comment_mentions_it() -> None:
    text = "contract A {\n  uint x; // function ghost() is mentioned only in a comment\n}\n"
    bundle = CodeBundle((SourceFile("A.sol", text),), "A.sol")
    ast = (FunctionRange("A.sol", "A", "real", 1, 3),)
    assert ungrounded_reason(_finding(start=2, end=2, fn="ghost"), bundle) is not None  # text
    assert ungrounded_reason(_finding(start=2, end=2, fn="ghost"), bundle, ast) is not None


WITHOUT_AST = """contract A {
    uint public total;
    // constructor() is explained here
    string note = "function ghost() {}";

    function pay() external {
        total += 1;
    }

    function take() external {
        total -= 1;
    }
}
"""


def test_without_an_ast_the_lines_must_still_be_inside_the_function() -> None:
    bundle = _bundle(WITHOUT_AST)
    assert ungrounded_reason(_finding(start=7, end=7), bundle) is None
    reason = ungrounded_reason(_finding(start=11, end=11), bundle)
    assert reason is not None and "not inside function pay (lines 6-8)" in reason


def test_without_an_ast_comments_and_strings_do_not_define_functions() -> None:
    bundle = _bundle(WITHOUT_AST)
    for name, line in (("constructor", 2), ("ghost", 4)):
        assert ungrounded_reason(_finding(start=line, end=line, fn=name), bundle) is not None


def test_without_a_function_the_lines_must_hold_code() -> None:
    bundle = _bundle(WITHOUT_AST)
    assert ungrounded_reason(_finding(start=2, end=2, fn=None), bundle) is None  # state variable
    for line in (3, 5, 8):  # comment, blank, closing brace
        reason = ungrounded_reason(_finding(start=line, end=line, fn=None), bundle)
        assert reason is not None and "hold no code" in reason


def test_how_a_function_name_is_written_does_not_matter() -> None:
    for name in ("pay()", "pay(uint256, address payable)", "A.pay", "function pay()"):
        assert ungrounded_reason(_finding(start=6, end=8, fn=name), LONG_BUNDLE, AST) is None, name
    fallback = (FunctionRange("A.sol", "A", "fallback", 5, 9),)
    for name in ("()", "() (fallback)", "function()", "<fallback>"):
        reason = ungrounded_reason(_finding(start=6, end=8, fn=name), LONG_BUNDLE, fallback)
        assert reason is None, name
