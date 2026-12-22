import pytest

from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.static_analysis.code_facts import (
    CodeFacts,
    Fact,
    FactDraft,
    FactKind,
    FunctionDrafts,
    FunctionFacts,
    InvalidCodeFacts,
    number_facts,
)

WITHDRAW = FunctionRange("A.sol", "Vault", "withdraw", 4, 8)
DEPOSIT = FunctionRange("A.sol", "Vault", "deposit", 10, 12)
CALL = FactDraft(FactKind.EXTERNAL_CALL, "A.sol", (6,), "calls out with value")
WRITE = FactDraft(FactKind.STATE_WRITE, "A.sol", (7,), "writes balances")
ENTRY = FactDraft(FactKind.ENTRY, "A.sol", (4,), "external, no modifier")
PAYABLE = FactDraft(FactKind.PAYABLE, "A.sol", (10,), "payable")


def _ids(facts: CodeFacts, function: FunctionRange) -> list[str]:
    entry = facts.of(function)
    assert entry is not None
    return [f.id for f in entry.facts]


def test_codes_follow_file_line_and_kind_not_the_order_found() -> None:
    forward = number_facts([FunctionDrafts(WITHDRAW, (ENTRY, CALL, WRITE))])
    backward = number_facts([FunctionDrafts(WITHDRAW, (WRITE, CALL, ENTRY))])
    assert forward == backward
    entry = forward.of(WITHDRAW)
    assert entry is not None
    assert [(f.id, f.kind) for f in entry.facts] == [
        ("FA-1", FactKind.ENTRY),
        ("FA-2", FactKind.EXTERNAL_CALL),
        ("FA-3", FactKind.STATE_WRITE),
    ]


def test_codes_do_not_depend_on_the_order_of_functions() -> None:
    one = number_facts(
        [FunctionDrafts(WITHDRAW, (ENTRY, CALL)), FunctionDrafts(DEPOSIT, (PAYABLE,))]
    )
    other = number_facts(
        [FunctionDrafts(DEPOSIT, (PAYABLE,)), FunctionDrafts(WITHDRAW, (ENTRY, CALL))]
    )
    assert _ids(one, WITHDRAW) == _ids(other, WITHDRAW) == ["FA-1", "FA-2"]
    assert _ids(one, DEPOSIT) == _ids(other, DEPOSIT) == ["FA-3"]


def test_a_function_with_no_fact_is_not_an_unreadable_one() -> None:
    facts = number_facts([FunctionDrafts(DEPOSIT), FunctionDrafts(WITHDRAW, unreadable="no IR")])
    quiet = facts.of(DEPOSIT)
    assert quiet is not None
    assert quiet.facts == () and quiet.unreadable is None
    assert facts.unreadable_functions() == (WITHDRAW,)


def test_lookup_is_by_range_not_by_name() -> None:
    overload = FunctionRange("A.sol", "Vault", "withdraw", 20, 24)
    facts = number_facts([FunctionDrafts(WITHDRAW, (CALL,)), FunctionDrafts(overload, (WRITE,))])
    assert _ids(facts, WITHDRAW) != _ids(facts, overload)
    assert facts.of(FunctionRange("A.sol", "Vault", "withdraw", 1, 2)) is None


def test_fact_by_code_and_count() -> None:
    facts = number_facts([FunctionDrafts(WITHDRAW, (ENTRY, CALL))])
    fact = facts.fact("FA-2")
    assert fact is not None and fact.kind is FactKind.EXTERNAL_CALL
    assert facts.fact("FA-9") is None
    assert facts.fact_count == 2


def test_two_facts_with_one_code_are_refused() -> None:
    fact = Fact("FA-1", FactKind.ENTRY, "A.sol", (4,), "x")
    with pytest.raises(InvalidCodeFacts):
        CodeFacts((FunctionFacts(WITHDRAW, (fact,)), FunctionFacts(DEPOSIT, (fact,))))


def test_an_unreadable_function_cannot_carry_facts() -> None:
    fact = Fact("FA-1", FactKind.ENTRY, "A.sol", (4,), "x")
    with pytest.raises(InvalidCodeFacts):
        CodeFacts((FunctionFacts(WITHDRAW, (fact,), unreadable="no IR"),))
