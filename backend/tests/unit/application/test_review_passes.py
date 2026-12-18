"""The C2a harness: review passes closed through `finish_pass`."""

import re
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from vulnscan.adapters.outbound.llm.scripted_llm_adapter import Reply, ScriptedLlmAdapter
from vulnscan.application.experiments.configurations import (
    TOOL_AUDIT_RETRIES,
    ScanConfig,
    ToolAuditLimits,
)
from vulnscan.application.pipeline.llm_trace import LlmTracer, request_sha256
from vulnscan.application.pipeline.reasoning_stage import ReasoningOutcome
from vulnscan.application.pipeline.tool_audit_stage import run_tool_audit
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmCallFailed, ToolCall
from vulnscan.application.prompts import c1_single_call, c2a_tool_audit
from vulnscan.application.prompts.c2a_review_passes import REVIEW_PASSES
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

BUNDLE = CodeBundle(
    (SourceFile("A.sol", "contract A {\n  function f() external {}\n}\n"),), "A.sol"
)
ROOMY = ToolAuditLimits(token_budget=1000)
FIRST, SECOND, THIRD = (p.name for p in REVIEW_PASSES)


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


# ---- the guard against fitting the harness to a test contract


def test_every_review_question_is_quoted_from_the_c1_prompt() -> None:
    c1 = _flat(c1_single_call.SYSTEM_PROMPT)
    for review in REVIEW_PASSES:
        for question in review.questions:
            assert question in c1, f"{review.name}: not in the C1 prompt: {question}"


def test_no_checklist_item_is_left_out_of_the_passes() -> None:
    checklist = c1_single_call.SYSTEM_PROMPT.split("# Checklist per entry point")[1]
    checklist = checklist.split("# Reporting rules")[0]
    bullets = [_flat(b).strip() for b in checklist.split("\n- ") if b.strip()]
    assert len(bullets) == 8
    asked = " ".join(q for review in REVIEW_PASSES for q in review.questions)
    for bullet in bullets:
        for sentence in bullet.split("? "):
            assert sentence.rstrip("?.") in asked, sentence


# ---- the loop


def _item(line: int = 2) -> dict[str, object]:
    return {
        "title": f"line {line}",
        "severity": "high",
        "category": "reentrancy",
        "file": "A.sol",
        "line_start": line,
        "line_end": line,
        "explanation": "e",
        "recommendation": "r",
    }


def _checked(**changes: object) -> dict[str, object]:
    item: dict[str, object] = {
        "subject": "f",
        "lines": [2],
        "verdict": "no_issue",
        "reason": "it changes no state",
    }
    return item | changes


def _finish(*items: object, call_id: str = "p") -> ToolCall:
    checked = list(items) if items else [_checked()]
    return ToolCall(call_id, "finish_pass", {"checked": checked})


def _report(*items: object) -> ToolCall:
    return ToolCall("r", "report_findings", {"findings": list(items)})


class Run:
    def __init__(self, replies: Sequence[Reply], limits: ToolAuditLimits = ROOMY) -> None:
        self.llm = ScriptedLlmAdapter(replies)
        self.events: list[tuple[str, Mapping[str, Any]]] = []
        self.outcome: ReasoningOutcome = run_tool_audit(
            BUNDLE,
            LlmTracer(self.llm, self._emit),
            passes=REVIEW_PASSES,
            limits=limits,
            emit=self._emit,
        )

    def _emit(self, kind: str, data: Mapping[str, object]) -> None:
        self.events.append((kind, data))

    def of(self, kind: str) -> list[Mapping[str, Any]]:
        return [d for k, d in self.events if k == kind]

    def results(self, name: str = "finish_pass") -> list[Mapping[str, Any]]:
        return [d["result"] for d in self.of("tool.result") if d["name"] == name]


ALL: list[Reply] = [[_finish()], [_finish()], [_finish()]]


def test_each_pass_is_a_fresh_conversation_with_only_its_own_questions() -> None:
    run = Run([[_report(_item(1)), _finish()], [_finish()], [_finish()]])
    assert (run.outcome.ended_by, run.outcome.turns) == ("passes_completed", 3)
    assert (run.outcome.passes_completed, run.outcome.passes_total) == (3, 3)
    assert run.outcome.prompt_version == c2a_tool_audit.PROMPT_VERSION
    for index, request in enumerate(run.llm.requests):
        assert [m.role for m in request.messages] == ["system", "user"]
        assert [t.name for t in request.tools] == ["report_findings", "finish_pass"]
        system = request.messages[0].content
        assert [p.instruction in system for p in REVIEW_PASSES] == [i == index for i in range(3)]
        assert "line 1" not in request.messages[1].content[-200:]  # no finding leaks across
    assert [d["pass"] for d in run.of("pass.started")] == [FIRST, SECOND, THIRD]


def test_every_conversation_is_traced_in_full() -> None:
    sent = Run(list(ALL)).of("llm.request")
    assert [len(d["messages"]) for d in sent] == [2, 2, 2]
    assert all("tool_declarations" in d for d in sent)


def test_findings_of_every_pass_accumulate_with_ids_unique_over_the_audit() -> None:
    run = Run(
        [
            [_report(_item(1)), _finish()],
            [_report(_item(1), _item(2)), _finish()],  # a repeat of another pass is kept here
            [_report(_item(3)), _finish()],
        ]
    )
    assert [f.span.line_start for f in run.outcome.findings] == [1, 1, 2, 3]  # merged later
    assert run.outcome.record_ids == ("R-01", "R-02", "R-03", "R-04")


def test_reporting_and_closing_a_pass_takes_one_turn() -> None:
    by_lines = _checked(verdict="reported")  # no record id: the model has not seen it yet
    run = Run([[_finish(by_lines), _report(_item(2))], *ALL[1:]])  # reports are run first
    assert [r["accepted"] for r in run.results()] == [True, True, True]
    assert run.outcome.turns == 3


def test_a_misspelled_file_name_is_harmless_with_one_file() -> None:
    run = Run([[_finish(_checked(file="Aa.sol"))], *ALL[1:]])
    assert run.results()[0]["accepted"] is True


def test_a_tool_the_harness_does_not_offer_is_refused() -> None:
    skip = ToolCall("x", "finish_audit", {"reviewed_functions": []})
    run = Run([[skip], *ALL])
    assert run.results("finish_audit") == [{"error": "unknown tool finish_audit"}]
    assert run.outcome.ended_by == "passes_completed"


def test_requests_of_every_pass_are_unchanged() -> None:
    """Hashes of the requests C2a sent in its benchmark runs (prompt c2a-tool-audit-v5): any
    change here breaks the LLM cache and the comparison with those runs."""
    sent = [request_sha256(r) for r in Run(list(ALL)).llm.requests]
    assert sent == [
        "efda3f693f9bccdc4ebbc5d1b226d3e9162d604696784aaddba69291c4a1ab7f",
        "ed8536064e6ffd5265eca4c182e2f97bfc50b3b6a9a176920e7fab0ae443c97e",
        "d069f4ae5fee37672ca552898441a79ca6374961761b6714b49427d5a40e7a8b",
    ]


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"lines": []}, "lines is empty"),
        ({"lines": [9]}, "between 1 and 3"),
        ({"reason": " "}, "missing reason"),
        ({"verdict": "reported", "record_id": "R-07"}, "no recorded finding"),
    ],
)
def test_a_bad_item_is_sent_back(changes: dict[str, object], problem: str) -> None:
    run = Run([[_finish(_checked(**changes))], *ALL])
    rejected = run.results()[0]
    assert rejected["accepted"] is False
    assert problem in " ".join(rejected["problems"])
    assert (run.outcome.passes_completed, run.outcome.turns) == (3, 4)


def test_a_list_rejected_twice_is_accepted_with_a_flag() -> None:
    bad = _checked(reason="")
    run = Run([[_finish(*[bad] * 7)], [_finish(bad)], *ALL[1:]])
    rejected, accepted = run.results()[:2]
    assert len(rejected["problems"]) == 6 and "2 more items" in rejected["problems"][-1]
    assert accepted["accepted"] is True
    assert run.of("reasoning.end")[0]["passes_flagged"] == [FIRST]


def test_empty_list_is_rejected() -> None:
    empty = ToolCall("p", "finish_pass", {"checked": []})
    run = Run([[empty], *ALL])
    assert "checked is empty" in run.results()[0]["problems"][0]


def test_a_second_close_in_the_same_turn_is_refused() -> None:
    run = Run([[_finish(), _finish(call_id="q")], *ALL[1:]])
    assert run.results()[1] == {"error": "this pass is already closed"}
    assert (run.outcome.turns, run.outcome.passes_completed) == (3, 3)


def test_a_pass_that_does_not_close_keeps_its_findings_and_the_next_still_runs() -> None:
    limits = ToolAuditLimits(token_budget=1000, max_turns=1)
    run = Run([[_report(_item())], [_finish()], [_finish()]], limits)
    assert (run.outcome.ended_by, run.outcome.passes_completed) == ("turn_limit", 2)
    assert (run.outcome.turns, len(run.outcome.findings)) == (3, 1)


def test_text_instead_of_a_tool_call_opening_a_pass_never_counts_as_clean() -> None:
    with pytest.raises(LlmCallFailed):
        Run([[_finish()], "looks fine", "still fine"])


def test_the_harness_configuration_has_its_own_limits() -> None:
    per_pass = ScanConfig.C2A.limits.max_turns
    assert ScanConfig.C2A.max_llm_calls == len(REVIEW_PASSES) * per_pass + TOOL_AUDIT_RETRIES
