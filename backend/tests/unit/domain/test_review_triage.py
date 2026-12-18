import pytest

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.review_triage import contested_functions, is_note
from vulnscan.domain.services.risk_signals import (
    RiskSignal,
    merge_verdicts,
    modifier_checks,
    risk_signals,
    state_variables,
)
from vulnscan.domain.services.source_outline import outline_functions
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

CODE = """contract A {
    address public owner;
    uint256 constant FEE = 3;
    mapping(address => uint256) private balances;
    uint[] list;

    function setOwner(address next) external { owner = next; }
    function guarded(address next) external onlyOwner { owner = next; }
    function pay() external payable returns (uint256) { return 1; }
    function add(uint256 v) public virtual override(B) { balances[msg.sender] += v; }
    function read() external view returns (bool) { return owner == msg.sender; } // tx.origin / 2
    function local() external pure { uint256 ownership = 1; ownership = 2; }
    function draw() external onlyOwner {
        uint256 r = block.timestamp / 2;
        payable(tx.origin).transfer(r);
    }
    function raw(address t) external onlyOwner { t.delegatecall(""); assembly { } }
    function declared(address t) external payable;
}
"""
BUNDLE = CodeBundle((SourceFile("A.sol", CODE),), "A.sol")
FUNCTIONS = {f.name: f for f in outline_functions("A.sol", CODE)}
VARIABLES = state_variables(CODE, tuple(FUNCTIONS.values()))


def _finding(
    severity: Severity = Severity.HIGH,
    category: VulnerabilityClass = VulnerabilityClass.OTHER,
    line: int = 7,
) -> Finding:
    return Finding(
        title="t",
        severity=severity,
        category=category,
        span=SourceSpan("A.sol", line, line),
        function=None,
        explanation="e",
        recommendation="r",
    )


def test_state_variables_leave_out_constants() -> None:
    assert {"owner", "balances", "list"} == VARIABLES


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("setOwner", {RiskSignal.UNGUARDED_WRITE}),
        ("guarded", set()),
        ("pay", {RiskSignal.PAYABLE}),
        ("add", {RiskSignal.UNGUARDED_WRITE}),
        ("read", set()),
        ("local", set()),
        (
            "draw",
            {
                RiskSignal.BLOCK_DATA,
                RiskSignal.DIVISION,
                RiskSignal.TX_ORIGIN,
                RiskSignal.EXTERNAL_CALL,
            },
        ),
        ("raw", {RiskSignal.DELEGATECALL, RiskSignal.ASSEMBLY}),
        ("declared", set()),
    ],
)
def test_signals_of_each_function(name: str, expected: set[RiskSignal]) -> None:
    assert risk_signals(CODE, FUNCTIONS[name], VARIABLES) == expected


def _names(**options: object) -> list[str]:
    findings = [_finding()]  # line 7: setOwner already has a finding
    chosen = contested_functions(BUNDLE, findings, **{"max_lines": 100, **options})  # type: ignore[arg-type]
    return [f.name for f in chosen]


def test_contested_functions_have_a_signal_and_no_finding() -> None:
    assert _names() == ["pay", "add", "draw", "raw"]


def test_a_tight_line_budget_keeps_admitted_harm_then_most_signals() -> None:
    assert _names(max_lines=4) == ["draw"]
    assert _names(max_lines=5, admitted_harm=[FUNCTIONS["read"]]) == ["read", "draw"]
    assert _names(max_lines=0) == []


@pytest.mark.parametrize(
    ("severity", "category", "note"),
    [
        (Severity.INFO, VulnerabilityClass.REENTRANCY, True),
        (Severity.LOW, VulnerabilityClass.ACCESS_CONTROL, True),
        (Severity.LOW, VulnerabilityClass.ARITHMETIC, False),
        (Severity.MEDIUM, VulnerabilityClass.ACCESS_CONTROL, False),
    ],
)
def test_notes_are_good_practice_and_owner_risk(
    severity: Severity, category: VulnerabilityClass, note: bool
) -> None:
    assert is_note(_finding(severity, category)) is note


GUARDS = """contract B {
    address owner;
    modifier lock() { require(!busy); _; }
    modifier onlyWhenOpen() { require(open); _; }
    modifier vetted() { require(msg.sender == owner); _; }
    modifier oz() { _checkOwner(); _; }
    function a(address o) external nonReentrant { owner = o; }
    function b(address o) external lock { owner = o; }
    function c(address o) external onlyWhenOpen { owner = o; }
    function d(address o) external vetted { owner = o; }
    function e(address o) external oz { owner = o; }
    function f(address o) external lock onlyRole(ADMIN) { owner = o; }
}
"""


def test_only_a_modifier_that_checks_the_caller_guards_a_write() -> None:
    functions = outline_functions("B.sol", GUARDS)
    modifiers = merge_verdicts(modifier_checks(GUARDS, functions))
    assert modifiers == {"lock": False, "onlyWhenOpen": False, "vetted": True, "oz": True}
    variables = state_variables(GUARDS, functions)
    unguarded = [
        f.name
        for f in functions
        if RiskSignal.UNGUARDED_WRITE in risk_signals(GUARDS, f, variables, modifiers)
    ]
    assert unguarded == ["a", "b", "c"]


def test_modifier_defined_in_another_file_is_read_there() -> None:
    user = "contract C is D {\n uint x;\n function f() external isOpen { x = 1; }\n}\n"
    base = "contract D {\n modifier isOpen() { require(CHECK); _; }\n}\n"
    for check, expected in (("open", ["f"]), ("msg.sender == boss", [])):
        files = (SourceFile("C.sol", user), SourceFile("D.sol", base.replace("CHECK", check)))
        chosen = contested_functions(CodeBundle(files, "C.sol"), [], max_lines=100)
        assert [fn.name for fn in chosen] == expected


def test_modifier_that_checks_the_caller_through_a_helper_guards() -> None:
    user = "contract E is F {\n uint x;\n function f() external gate { x = 1; }\n}\n"
    base = (
        "contract F {\n modifier gate() { confirm(); _; }\n"
        " function confirm() internal {\n BODY\n }\n}\n"
    )
    for body, expected in (("count += 1;", ["f"]), ("require(msg.sender == boss);", [])):
        files = (SourceFile("E.sol", user), SourceFile("F.sol", base.replace("BODY", body)))
        chosen = contested_functions(CodeBundle(files, "E.sol"), [], max_lines=100)
        assert [fn.name for fn in chosen if fn.file == "E.sol"] == expected


@pytest.mark.parametrize("order", [1, -1])
def test_same_named_modifiers_that_disagree_do_not_guard(order: int) -> None:
    strict = "contract G {\n modifier only() { require(msg.sender == boss); _; }\n}\n"
    loose = (
        "contract H {\n uint x;\n modifier only() { require(open); _; }\n"
        " function f() external only { x = 1; }\n}\n"
    )
    files = (SourceFile("G.sol", strict), SourceFile("H.sol", loose))[::order]
    chosen = contested_functions(CodeBundle(files, "H.sol"), [], max_lines=100)
    assert "f" in [fn.name for fn in chosen]


def test_declaration_without_body_does_not_outvote_the_definition() -> None:
    code = (
        "abstract contract I {\n modifier only() virtual;\n}\n"
        "contract J is I {\n modifier only() override { require(msg.sender == boss); _; }\n}\n"
    )
    assert merge_verdicts(modifier_checks(code, outline_functions("I.sol", code))) == {"only": True}


def test_modifier_not_supplied_guards_only_when_its_name_has_a_role() -> None:
    code = """contract K is Lib {
    uint x;
    function a() external onlyWhenNotPaused { x = 1; }
    function b() external onlyInitializing { x = 1; }
    function c() external onlyOwner { x = 1; }
    function d() external onlyRole(ADMIN) { x = 1; }
}
"""
    bundle = CodeBundle((SourceFile("K.sol", code),), "K.sol")
    chosen = contested_functions(bundle, [], max_lines=100)
    assert [fn.name for fn in chosen] == ["a", "b"]
