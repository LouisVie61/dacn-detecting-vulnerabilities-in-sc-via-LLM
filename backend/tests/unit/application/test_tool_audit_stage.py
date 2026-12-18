"""The tool audit loop with a scripted LLM, inside one review pass."""

from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from vulnscan.adapters.outbound.llm.scripted_llm_adapter import Reply, ScriptedLlmAdapter
from vulnscan.application.experiments.configurations import ToolAuditLimits
from vulnscan.application.pipeline.llm_trace import LlmTracer, request_sha256
from vulnscan.application.pipeline.reasoning_stage import ReasoningOutcome
from vulnscan.application.pipeline.tool_audit_stage import run_tool_audit
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    ToolCall,
)
from vulnscan.application.prompts import c2a_tool_audit as prompt
from vulnscan.application.prompts.c2a_review_passes import REVIEW_PASSES
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

BUNDLE = CodeBundle(
    (SourceFile("A.sol", "contract A {\n  function f() external {}\n}\n"),), "A.sol"
)
ROOMY = ToolAuditLimits(token_budget=1000)
ONE_PASS = REVIEW_PASSES[:1]


def _item(line: int = 2, **changes: object) -> dict[str, object]:
    item: dict[str, object] = {
        "title": f"Issue at {line}",
        "severity": "high",
        "category": "reentrancy",
        "file": "A.sol",
        "function": "f",
        "line_start": line,
        "line_end": line,
        "explanation": "e",
        "recommendation": "r",
    }
    return item | changes


def _report(*items: object, call_id: str = "r") -> ToolCall:
    return ToolCall(call_id, "report_findings", {"findings": list(items)})


def _finish(call_id: str = "z") -> ToolCall:
    checked = [{"subject": "f", "lines": [2], "verdict": "no_issue", "reason": "no state"}]
    return ToolCall(call_id, "finish_pass", {"checked": checked})


class Run:
    def __init__(
        self,
        replies: Sequence[Reply],
        limits: ToolAuditLimits = ROOMY,
    ) -> None:
        self.llm = ScriptedLlmAdapter(replies)
        self.events: list[tuple[str, Mapping[str, Any]]] = []
        self.outcome: ReasoningOutcome = run_tool_audit(
            BUNDLE,
            LlmTracer(self.llm, self._emit),
            passes=ONE_PASS,
            limits=limits,
            emit=self._emit,
        )

    def _emit(self, kind: str, data: Mapping[str, object]) -> None:
        self.events.append((kind, data))

    def of(self, kind: str) -> list[Mapping[str, Any]]:
        return [d for k, d in self.events if k == kind]


def test_closing_at_once_is_a_clean_pass() -> None:
    run = Run([[_finish()]])
    assert (run.outcome.findings, run.outcome.turns, run.outcome.ended_by) == (
        (),
        1,
        "passes_completed",
    )
    request = run.llm.requests[0]
    assert request.require_tool and request.response_schema is None
    assert [t.name for t in request.tools] == ["report_findings", "finish_pass"]
    assert run.outcome.prompt_version == prompt.PROMPT_VERSION


def test_a_tool_audit_needs_a_review_pass() -> None:
    with pytest.raises(ValueError, match="review pass"):
        run_tool_audit(BUNDLE, LlmTracer(ScriptedLlmAdapter([])), passes=())


def test_findings_accumulate_over_turns_and_calls() -> None:
    run = Run(
        [
            [_report(_item(1), call_id="a"), _report(_item(2), call_id="b")],
            [_report(_item(3)), _finish()],
        ]
    )
    assert [f.span.line_start for f in run.outcome.findings] == [1, 2, 3]
    assert run.outcome.record_ids == ("R-01", "R-02", "R-03")
    assert (run.outcome.turns, run.outcome.ended_by) == (2, "passes_completed")
    second = run.llm.requests[1].messages
    assert [m.role for m in second] == ["system", "user", "assistant", "tool"]
    assert [r.call_id for r in second[-1].tool_results] == ["a", "b"]


def test_bad_and_duplicate_elements_are_rejected_with_a_reason() -> None:
    run = Run(
        [
            [_report(_item(1), _item(2, severity="critical"))],
            [_report(_item(1), _item(2)), _finish()],
        ]
    )
    assert [f.span.line_start for f in run.outcome.findings] == [1, 2]
    reasons = [r["reason"] for r in run.of("finding.rejected")]
    assert "critical" in reasons[0] and "duplicate of R-01" in reasons[1]
    result = run.of("tool.result")[0]["result"]
    assert [r["status"] for r in result["results"]] == ["recorded", "rejected"]


def test_result_does_not_tell_how_many_turns_remain() -> None:
    run = Run([[_report(_item())], [_finish()]])
    assert set(run.of("tool.result")[0]["result"]) == {"results", "recorded_total"}


def test_turn_limit_ends_the_pass_and_keeps_the_findings() -> None:
    limits = ToolAuditLimits(token_budget=1000, max_turns=2)
    run = Run([[_report(_item(1))], [_report(_item(2))]], limits)
    assert (run.outcome.ended_by, run.outcome.turns) == ("turn_limit", 2)
    assert len(run.outcome.findings) == 2


def test_cutting_at_a_turn_equals_a_run_with_a_smaller_budget() -> None:
    replies: list[Reply] = [[_report(_item(1))], [_report(_item(2))], [_finish()]]
    short = Run(replies[:2], ToolAuditLimits(token_budget=1000, max_turns=2))
    full = Run(replies, ROOMY)
    assert short.llm.requests == full.llm.requests[:2]


def test_token_budget_ends_the_pass_after_one_last_turn() -> None:
    # Each turn costs about the same input, so a budget of 2 first turns allows a second, last one.
    limits = ToolAuditLimits(token_budget=2.0)
    run = Run([[_report(_item(1))], [_report(_item(2))], [_finish()]], limits)
    assert (run.outcome.ended_by, run.outcome.turns) == ("token_budget", 2)


def test_text_in_the_first_turn_is_retried_and_never_counts_as_clean() -> None:
    run = Run(["I think it is fine", [_finish()]])
    assert run.outcome.attempts == 2
    assert run.llm.requests[1].bypass_cache
    with pytest.raises(LlmCallFailed):
        Run(["fine", "still fine"])


def test_text_after_findings_keeps_them() -> None:
    run = Run([[_report(_item())], "done"])
    assert (run.outcome.ended_by, len(run.outcome.findings)) == ("no_tool_call", 1)


def test_empty_answer_is_retried_once_then_the_audit_fails() -> None:
    run = Run([LlmEmptyResponse("empty"), [_finish()]])
    assert run.outcome.attempts == 2
    with pytest.raises(LlmCallFailed):
        Run([[_report(_item())], LlmEmptyResponse("a"), LlmEmptyResponse("b")])


def test_unknown_tool_is_answered_with_an_error() -> None:
    run = Run([[ToolCall("x", "run_code", {})], [_finish()]])
    assert run.of("tool.result")[0]["result"] == {"error": "unknown tool run_code"}


def test_every_call_is_traced_and_the_request_can_be_rebuilt() -> None:
    run = Run([[_report(_item())], [_finish()]])
    sent, answered = run.of("llm.request"), run.of("llm.call")
    assert [d["turn"] for d in answered] == [1, 2]
    assert [len(d["messages"]) for d in sent] == [2, 2]  # only new messages each turn
    assert sent[1]["request_sha256"] == request_sha256(run.llm.requests[1])
    assert answered[0]["tool_calls"][0]["name"] == "report_findings"


def test_a_failed_call_is_traced_too() -> None:
    llm = ScriptedLlmAdapter([LlmCallFailed("503", ("503 overloaded",))])
    events: list[tuple[str, Mapping[str, object]]] = []
    audited: list[tuple[str, Mapping[str, str]]] = []
    tracer = LlmTracer(
        llm,
        lambda kind, data: events.append((kind, data)),
        lambda outcome, details: audited.append((outcome, details)),
    )
    with pytest.raises(LlmCallFailed):
        run_tool_audit(BUNDLE, tracer)
    call = dict(events)["llm.call"]
    assert (call["outcome"], call["provider_errors"]) == ("error", ["503 overloaded"])
    assert audited[0][0] == "error" and "content" not in audited[0][1]
