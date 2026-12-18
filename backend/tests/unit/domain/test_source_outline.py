from vulnscan.domain.services.source_outline import blank_comments_and_strings, outline_functions

CODE = """library L {
    function add(uint a) internal returns (uint) { return a; }
}
contract Old is Base {
    function Old() public {
        if (true) { call("}"); }
    }
    function () payable { }
    modifier only { require(msg.sender == owner); _; }
    function named(
        uint a
    ) external;
    /* function hidden() {}
       } */
    receive() external payable {}
}
"""


def test_ranges_survive_braces_in_strings_and_comments() -> None:
    found = [(f.contract, f.name, f.line_start, f.line_end) for f in outline_functions("A", CODE)]
    assert found == [
        ("L", "add", 2, 2),
        ("Old", "Old", 5, 7),
        ("Old", "fallback", 8, 8),
        ("Old", "only", 9, 9),
        ("Old", "named", 10, 12),
        ("Old", "receive", 15, 15),
    ]


def test_blanking_keeps_every_position() -> None:
    blanked = blank_comments_and_strings(CODE)
    assert len(blanked) == len(CODE)
    assert blanked.count("\n") == CODE.count("\n")


def test_unfinished_code_ends_at_the_last_line() -> None:
    (only,) = outline_functions("A", "contract A {\n  function f() {\n    x = 1;\n")
    assert (only.line_start, only.line_end) == (2, 4)


def test_variable_of_function_type_is_not_a_fallback() -> None:
    code = """contract A {
    function (uint256) external callback;
    function() external hook;
    function() internal pure next = step;
    struct S { function() external done; }
    function() external payable only(x) { }
}
"""
    assert [(f.name, f.line_start) for f in outline_functions("A.sol", code)] == [("fallback", 6)]
