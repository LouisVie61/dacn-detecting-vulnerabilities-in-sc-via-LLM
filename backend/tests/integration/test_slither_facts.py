"""Facts adapter on real Slither: the control cases.

Each case has a known correct answer. The adapter must say "no Fact" only when the situation is
absent, and "unreadable" when it cannot read.
"""

from pathlib import Path

import pytest

from vulnscan.adapters.outbound.compilation.crytic_compile_adapter import CryticCompileCompiler
from vulnscan.adapters.outbound.compilation.solc_version_resolver import SolcVersionResolver
from vulnscan.adapters.outbound.static_analysis.slither_facts_adapter import SlitherCodeFacts
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile
from vulnscan.domain.value_objects.static_analysis.code_facts import CodeFacts, FactKind

FIXTURES = Path(__file__).parents[2] / "data" / "fixtures"

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def resolver() -> SolcVersionResolver:
    return SolcVersionResolver.from_solc_select()


def _facts(resolver: SolcVersionResolver, rel: str) -> CodeFacts:
    path = FIXTURES / rel
    bundle = CodeBundle((SourceFile(path.name, path.read_text(encoding="utf-8")),), path.name)
    functions = CryticCompileCompiler(resolver).compile(bundle).functions
    return SlitherCodeFacts(resolver.resolve).extract(bundle, functions)


@pytest.fixture(scope="module")
def cases(resolver: SolcVersionResolver) -> CodeFacts:
    return _facts(resolver, "facts_cases/FactsCases.sol")


def _kinds(facts: CodeFacts, name: str) -> set[FactKind]:
    entry = next(e for e in facts.functions if e.function.name == name)
    assert entry.unreadable is None, entry.unreadable
    return {f.kind for f in entry.facts}


def test_call_then_write_is_found_and_the_reverse_order_is_not(cases: CodeFacts) -> None:
    assert FactKind.CALL_THEN_WRITE in _kinds(cases, "callThenWrite")
    assert FactKind.CALL_THEN_WRITE not in _kinds(cases, "writeThenCall")


def test_exclusive_branches_have_no_path_from_call_to_write(cases: CodeFacts) -> None:
    kinds = _kinds(cases, "exclusiveBranches")
    assert FactKind.EXTERNAL_CALL in kinds
    assert FactKind.CALL_THEN_WRITE not in kinds


def test_a_check_in_one_branch_does_not_guard_the_write_after_it(cases: CodeFacts) -> None:
    assert FactKind.UNCHECKED_WRITE in _kinds(cases, "checkInOneBranch")
    on_every_path = _kinds(cases, "checkOnEveryPath")
    assert FactKind.UNCHECKED_WRITE not in on_every_path
    assert FactKind.STATE_WRITE in on_every_path


def test_effects_in_helpers_are_followed_and_named(cases: CodeFacts) -> None:
    entry = next(e for e in cases.functions if e.function.name == "viaHelpers")
    assert entry.unreadable is None
    kinds = {f.kind for f in entry.facts}
    assert {FactKind.EXTERNAL_CALL, FactKind.UNCHECKED_WRITE} <= kinds
    assert any("via _send" in f.text for f in entry.facts)
    assert any("via _record" in f.text for f in entry.facts)


@pytest.mark.parametrize(
    ("function", "kind"),
    [
        ("loopCall", FactKind.LOOP_CALL),
        ("origin", FactKind.TX_ORIGIN),
        ("stamp", FactKind.BLOCK_DATA),
        ("stamp", FactKind.DIVISION),
        ("delegate", FactKind.DELEGATECALL),
        ("raw", FactKind.ASSEMBLY),
    ],
)
def test_one_situation_gives_its_kind(cases: CodeFacts, function: str, kind: FactKind) -> None:
    assert kind in _kinds(cases, function)


def test_a_function_that_is_not_in_the_project_is_unreadable_not_empty(
    resolver: SolcVersionResolver,
) -> None:
    path = FIXTURES / "simple_vault" / "SimpleVault.sol"
    bundle = CodeBundle((SourceFile(path.name, path.read_text(encoding="utf-8")),), path.name)
    ghost = FunctionRange("SimpleVault.sol", "SimpleVault", "ghost", 90, 95)
    facts = SlitherCodeFacts(resolver.resolve).extract(bundle, [ghost])
    entry = facts.of(ghost)
    assert entry is not None and entry.unreadable is not None and entry.facts == ()


def test_simple_vault_withdraw_all_has_call_then_write_and_safe_vault_does_not(
    resolver: SolcVersionResolver,
) -> None:
    assert FactKind.CALL_THEN_WRITE in _kinds(
        _facts(resolver, "simple_vault/SimpleVault.sol"), "withdrawAll"
    )
    assert FactKind.CALL_THEN_WRITE not in _kinds(
        _facts(resolver, "safe_vault/SafeVault.sol"), "withdrawAll"
    )


def test_numbering_is_the_same_on_every_run(resolver: SolcVersionResolver) -> None:
    assert _facts(resolver, "simple_vault/SimpleVault.sol") == _facts(
        resolver, "simple_vault/SimpleVault.sol"
    )


def test_whole_scan_of_simple_vault_sends_its_facts_to_the_model(
    resolver: SolcVersionResolver,
) -> None:
    from fakes import FakeStaticAnalyzer
    from fakes.in_memory_container import build_in_memory
    from fakes.scripted_llm import ScriptedLlm, sheet_reply
    from vulnscan.application.dto.scan_request import ScanRequest
    from vulnscan.application.experiments.configurations import ScanConfig

    path = FIXTURES / "simple_vault" / "SimpleVault.sol"
    llm = ScriptedLlm([sheet_reply(), sheet_reply()])
    container = build_in_memory(
        compiler=CryticCompileCompiler(resolver),
        static_analyzer=FakeStaticAnalyzer(),
        llm=llm,
        code_facts=SlitherCodeFacts(resolver.resolve),
    )
    request = ScanRequest(
        files=(SourceFile(path.name, path.read_text(encoding="utf-8")),),
        main_path=path.name,
        config=ScanConfig.C2B_F1A,
    )
    container.scan_contract.execute(request)
    sent = llm.requests[0].messages[1].content
    assert "=== Facts from static analysis ===" in sent
    assert "after the external call at line 21" in sent
