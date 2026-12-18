"""Tool audit (C2a): the model submits findings through tool calls over several turns,
until the conversation is closed or a limit is reached.

The harness runs one fresh conversation per review pass: a pass sees the code and its
questions, never the findings or the verdicts of another, so it cannot settle for confirming
them. The parts are assembled later by the finding merger.

Turns are numbered over the whole audit and nothing the model sees depends on how many turns or
tokens remain, so cutting a run at turn k equals a run that stopped there.
"""

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from vulnscan.application.experiments.configurations import (
    REVIEW_PASS_LIMITS,
    TOOL_AUDIT_RETRIES,
    ToolAuditLimits,
)
from vulnscan.application.pipeline.llm_trace import EventSink, LlmTracer
from vulnscan.application.pipeline.reasoning_stage import ReasoningOutcome
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmMessage,
    LlmRequest,
    LlmResponse,
    LlmUsage,
    ToolCall,
    ToolResult,
)
from vulnscan.application.prompts import c2a_tool_audit as prompt
from vulnscan.application.prompts.c2a_review_passes import REVIEW_PASSES, ReviewPass
from vulnscan.application.prompts.source_listing import build_user_message
from vulnscan.application.tools import finish_pass
from vulnscan.application.tools.toolbox import CLOSING_TOOLS, TOOL_SPECS, Toolbox
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

# How one conversation ends when the model or the harness closes it.
_PASS_CLOSED = "pass_closed"


@dataclass(slots=True)
class _Spent:
    """What the whole audit has used so far, over its conversations."""

    turns: int = 0
    calls: int = 0
    retries: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""


@dataclass(frozen=True, slots=True)
class _Session:
    """What every conversation of one audit shares."""

    tracer: LlmTracer
    prompt_version: str
    limits: ToolAuditLimits  # token budget and turns apply to each conversation
    bypass_cache: bool
    sink: EventSink
    monotonic: Callable[[], float]


def run_tool_audit(
    bundle: CodeBundle,
    tracer: LlmTracer,
    *,
    passes: Sequence[ReviewPass] = REVIEW_PASSES,
    limits: ToolAuditLimits = REVIEW_PASS_LIMITS,
    bypass_cache: bool = False,
    emit: EventSink | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> ReasoningOutcome:
    """Raises `LlmCallFailed` when a turn cannot be obtained; findings recorded before that are
    discarded, so an interrupted audit is never mistaken for a complete one."""
    if not passes:
        raise ValueError("a tool audit needs at least one review pass")
    sink: EventSink = emit or (lambda _kind, _data: None)
    version = prompt.PROMPT_VERSION
    session = _Session(tracer, version, limits, bypass_cache, sink, monotonic)
    sink(
        "reasoning.start",
        {
            "prompt_version": version,
            "passes": [p.name for p in passes],
            "limits": {
                "token_budget": limits.token_budget,
                "max_turns": limits.max_turns,
                "max_recorded": limits.max_recorded,
            },
            "tools": [s.name for s in TOOL_SPECS],
        },
    )
    code = build_user_message(bundle)
    spent = _Spent()
    toolboxes: list[Toolbox] = []
    endings: list[str] = []
    files = {f.path: f.lines() for f in bundle.files}
    for review_pass in passes:
        found = sum(len(t.recorder.recorded) for t in toolboxes)
        toolbox = Toolbox(
            bundle.main_path,
            limits.max_recorded - found,
            finish_pass.PassReview(review_pass, files, bundle.main_path),
            first_number=found + 1,
        )
        toolboxes.append(toolbox)
        sink("pass.started", {"pass": review_pass.name, "turn": spent.turns + 1})
        system = prompt.SYSTEM_PROMPT + review_pass.instruction + "\n"
        endings.append(_converse(session, system, code, toolbox, spent))
    reviews = [t.review for t in toolboxes]
    completed = [r.name for r in reviews if r.done]
    # The first pass that did not close says why the audit is incomplete.
    ended_by = next((e for e in endings if e != _PASS_CLOSED), "passes_completed")
    recorded = [r for t in toolboxes for r in t.recorder.recorded]
    rejected = [r for t in toolboxes for r in t.recorder.rejected]
    sink(
        "reasoning.end",
        {
            "ended_by": ended_by,
            "turns": spent.turns,
            "calls": spent.calls,
            "recorded": len(recorded),
            "rejected": len(rejected),
            "input_tokens": spent.input_tokens,
            "output_tokens": spent.output_tokens,
            "passes_total": len(passes),
            "passes_completed": completed,
            "passes_flagged": [r.name for r in reviews if r.flagged],
        },
    )
    return ReasoningOutcome(
        findings=tuple(r.finding for r in recorded),
        rejected=tuple(r.reason for r in rejected),
        model=spent.model,
        prompt_version=version,
        usage=LlmUsage(spent.input_tokens, spent.output_tokens),
        attempts=spent.calls,
        turns=spent.turns,
        ended_by=ended_by,
        record_ids=tuple(r.record_id for r in recorded),
        passes_completed=len(completed),
        passes_total=len(passes),
    )


def _converse(session: _Session, system: str, code: str, toolbox: Toolbox, spent: _Spent) -> str:
    """Run one conversation to its end and say why it ended."""
    session.tracer.start_conversation()
    messages = [LlmMessage("system", system), LlmMessage("user", code)]
    turn = used = first_input = last_input = last_output = 0  # `turn` counts this conversation
    while True:
        turn += 1
        spent.turns += 1
        # The next input holds this one plus the last answer; if that passes the budget, the
        # coming turn is the last one.
        over_budget = turn > 1 and (
            used + last_input + last_output > session.limits.token_budget * first_input
        )
        last_turn = over_budget or turn >= session.limits.max_turns
        request = LlmRequest(
            messages=tuple(messages),
            tools=toolbox.specs,
            require_tool=True,
            bypass_cache=session.bypass_cache,
        )
        response, tokens = _ask(session, request, spent, opening=turn == 1)
        used += tokens
        spent.model = response.model
        last_input = response.usage.input_tokens
        last_output = response.usage.output_tokens
        if turn == 1:
            first_input = last_input
        if not response.tool_calls:
            return "no_tool_call"
        results = _run_calls(session, toolbox, response.tool_calls, spent.turns)
        if toolbox.finished:
            return _PASS_CLOSED
        if last_turn:
            return "token_budget" if over_budget else "turn_limit"
        messages.append(
            LlmMessage(
                "assistant",
                response.text,
                tool_calls=response.tool_calls,
                provider_state=response.provider_state,
            )
        )
        messages.append(LlmMessage("tool", tool_results=results))


def _ask(
    session: _Session, request: LlmRequest, spent: _Spent, *, opening: bool
) -> tuple[LlmResponse, int]:
    """One turn, retrying unusable answers. Also returns the input tokens every attempt cost."""
    attempt = tokens = 0
    while True:
        attempt += 1
        spent.calls += 1
        try:
            answer = session.tracer.complete(
                request, turn=spent.turns, attempt=attempt, prompt_version=session.prompt_version
            )
        except LlmEmptyResponse:
            if attempt > 1 or spent.retries >= TOOL_AUDIT_RETRIES:
                raise
        else:
            tokens += answer.usage.input_tokens
            spent.input_tokens += answer.usage.input_tokens
            spent.output_tokens += answer.usage.output_tokens
            if answer.tool_calls or not opening:
                return answer, tokens
            # No finding can exist yet: a text answer must not count as "found nothing".
            if attempt > 1 or spent.retries >= TOOL_AUDIT_RETRIES:
                raise LlmCallFailed("LLM answered with text instead of calling a tool")
        spent.retries += 1
        request = replace(request, bypass_cache=True)


def _run_calls(
    session: _Session, toolbox: Toolbox, calls: tuple[ToolCall, ...], turn: int
) -> tuple[ToolResult, ...]:
    """Run every call of a turn, closing tools last, and return results in call order."""
    sink = session.sink
    results: dict[int, ToolResult] = {}
    order = sorted(range(len(calls)), key=lambda i: calls[i].name in CLOSING_TOOLS)
    for index in order:
        call = calls[index]
        started = session.monotonic()
        done = toolbox.execute(call, turn)
        sink(
            "tool.result",
            {
                "turn": turn,
                "call_id": call.id,
                "name": call.name,
                "arguments": dict(call.arguments),
                "result": done.result,
                "duration_ms": round((session.monotonic() - started) * 1000),
            },
        )
        for record in done.recorded:
            f = record.finding
            sink(
                "finding.recorded",
                {
                    "turn": turn,
                    "record_id": record.record_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "category": f.category.value,
                    "file": f.span.file,
                    "line_start": f.span.line_start,
                    "line_end": f.span.line_end,
                    "lines": f"{f.span.line_start}-{f.span.line_end}",
                    "function": f.function,
                },
            )
        for rejected in done.rejected:
            sink(
                "finding.rejected",
                {"turn": turn, "reason": rejected.reason, "item": rejected.item},
            )
        if done.submission is not None:
            s = done.submission
            sink(
                "pass.accepted" if s.accepted else "pass.rejected",
                {"turn": turn, "pass": s.pass_name, "checked": s.checked, "problems": s.problems},
            )
        results[index] = ToolResult(call.id, call.name, done.result)
    return tuple(results[i] for i in range(len(calls)))
