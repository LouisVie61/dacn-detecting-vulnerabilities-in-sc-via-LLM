"""C2b-F1a: Facts in the first call, and nothing else changed."""

import json

import pytest

from fakes import FakeCodeFacts, FakeCompiler, FakeStaticAnalyzer
from fakes.in_memory_container import build_in_memory
from fakes.scripted_llm import ScriptedLlm, sheet_reply
from unit.application.test_c2a_v2_golden import (
    CODE,
    FIRST_SCHEMA_SHA256,
    FIRST_SYSTEM_SHA256,
    FIRST_USER_MESSAGE,
    _sha,
)
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.pipeline.finding_parsing import parse_finding
from vulnscan.application.prompts.c2b_review_sheet import sheet_prompt
from vulnscan.application.prompts.facts_appendix import build_facts_appendix
from vulnscan.domain.entities.scan_run import ScanStatus
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepStatus
from vulnscan.domain.value_objects.source.code_bundle import SourceFile
from vulnscan.domain.value_objects.static_analysis.code_facts import (
    CodeFacts,
    FactDraft,
    FactKind,
    FunctionDrafts,
    number_facts,
)

WITHDRAW = FunctionRange("Vault.sol", "Vault", "withdraw", 4, 8)
CALL = FactDraft(FactKind.EXTERNAL_CALL, "Vault.sol", (6,), "Low-level call sending ether")
WRITE = FactDraft(FactKind.UNCHECKED_WRITE, "Vault.sol", (7,), "Writes `balances`")
FACTS = number_facts([FunctionDrafts(WITHDRAW, (CALL, WRITE))])
FINDING = {
    "title": "Reentrancy",
    "severity": "high",
    "category": "reentrancy",
    "file": "Vault.sol",
    "line_start": 6,
    "line_end": 7,
    "explanation": "e",
    "exploit_path": ["a"],
    "recommendation": "r",
    "fact_ids": ["FA-1"],
}


def _scan(config: ScanConfig, facts: FakeCodeFacts, keep_partial: bool = True):  # type: ignore[no-untyped-def]
    llm = ScriptedLlm([sheet_reply(FINDING), sheet_reply()])
    c = build_in_memory(
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=llm,
        new_id=lambda: "scan-1",
        code_facts=facts,
    )
    request = ScanRequest(
        files=(SourceFile("Vault.sol", CODE),),
        main_path="Vault.sol",
        config=config,
        keep_partial=keep_partial,
    )
    return c.scan_contract.execute(request), llm


def test_config_switches() -> None:
    assert ScanConfig.C2B_F1A.facts_in_review_sheet and ScanConfig.C2B_F1A.uses_facts
    assert not ScanConfig.C2A_V2.uses_facts
    assert ScanConfig.C2B_F1A.max_llm_calls == ScanConfig.C2A_V2.max_llm_calls == 4
    assert ScanConfig.C2B_F1A.separates_notes and not ScanConfig.C2B_F1A.uses_static_analysis


def test_no_facts_gives_the_c2a_v2_prompt_exactly() -> None:
    plain = sheet_prompt(False)
    assert _sha(plain.system) == FIRST_SYSTEM_SHA256
    assert _sha(json.dumps(plain.schema)) == FIRST_SCHEMA_SHA256
    assert build_facts_appendix(CodeFacts(())) == ""


def test_facts_schema_adds_fact_ids_and_requires_nothing_new() -> None:
    plain, with_facts = sheet_prompt(False), sheet_prompt(True)
    assert with_facts.version != plain.version
    assert with_facts.system.startswith(plain.system[:200])
    assert "fact_ids" in json.dumps(with_facts.schema)
    assert "fact_ids" not in json.dumps(plain.schema)
    assert json.dumps(with_facts.schema).count("fact_ids") == 2
    strip = json.dumps(with_facts.schema).replace(
        ', "fact_ids": {"type": "array", "items": {"type": "string"}}', ""
    )
    assert strip == json.dumps(plain.schema)


def test_appendix_lists_facts_and_says_when_a_function_is_unreadable() -> None:
    text = build_facts_appendix(
        number_facts(
            [
                FunctionDrafts(WITHDRAW, (CALL, WRITE)),
                FunctionDrafts(
                    FunctionRange("Vault.sol", "Vault", "f", 10, 12), unreadable="no IR"
                ),
            ]
        )
    )
    assert "FA-1 [line 6] Low-level call sending ether" in text
    assert "could NOT read" in text and "no IR" in text
    assert text == build_facts_appendix(FACTS) or "Vault.f" in text


def test_over_the_cap_whole_kinds_are_dropped_and_counted() -> None:
    text = build_facts_appendix(FACTS, max_chars=60)
    assert "FA-1" in text and "FA-2" not in text
    assert "Omitted to keep this short: 1 unchecked_write" in text


def test_the_appendix_goes_after_the_code_and_the_finding_keeps_its_fact_ids() -> None:
    run, llm = _scan(ScanConfig.C2B_F1A, FakeCodeFacts(FACTS))
    assert run.status is ScanStatus.DONE
    first = llm.requests[0]
    assert first.messages[1].content.startswith(FIRST_USER_MESSAGE)
    assert first.messages[1].content.endswith(build_facts_appendix(FACTS))
    assert "fact_ids" in json.dumps(first.response_schema)
    assert run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.DONE
    assert [f.fact_ids for f in run.findings] == [("FA-1",)]


def test_empty_facts_send_the_c2a_v2_call() -> None:
    run, llm = _scan(ScanConfig.C2B_F1A, FakeCodeFacts(CodeFacts(())))
    assert llm.requests[0].messages[1].content == FIRST_USER_MESSAGE
    assert _sha(llm.requests[0].messages[0].content) == FIRST_SYSTEM_SHA256
    assert run.status is ScanStatus.DONE


def test_facts_failure_continues_like_c2a_v2_when_partial_is_kept() -> None:
    run, llm = _scan(ScanConfig.C2B_F1A, FakeCodeFacts(fail=True))
    assert run.status is ScanStatus.DONE
    assert run.steps[ScanStep.STATIC_ANALYSIS].detail.startswith("No Facts")
    assert llm.requests[0].messages[1].content == FIRST_USER_MESSAGE


def test_facts_failure_fails_a_benchmark_run() -> None:
    run, llm = _scan(ScanConfig.C2B_F1A, FakeCodeFacts(fail=True), keep_partial=False)
    assert run.status is ScanStatus.FAILED
    assert run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.FAILED
    assert llm.requests == []


def test_c2a_v2_never_asks_for_facts() -> None:
    facts = FakeCodeFacts(FACTS)
    run, _ = _scan(ScanConfig.C2A_V2, facts)
    assert facts.calls == []
    assert run.steps[ScanStep.STATIC_ANALYSIS].status is StepStatus.SKIPPED


@pytest.mark.parametrize("value", [None, "FA-1", 3, [1, "FA-2", " "]])
def test_odd_fact_ids_never_break_a_finding(value: object) -> None:
    item = {**FINDING, "fact_ids": value}
    expected = ("FA-2",) if value == [1, "FA-2", " "] else ()
    assert parse_finding(item, "Vault.sol").fact_ids == expected
