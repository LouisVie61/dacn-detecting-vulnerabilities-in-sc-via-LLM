"""Experiment configurations: which parts of the pipeline each one switches on."""

from dataclasses import dataclass
from enum import StrEnum

from vulnscan.application.prompts.c2a_review_passes import REVIEW_PASSES

# One retry of a broken JSON answer.
SINGLE_CALL_ATTEMPTS = 2
# Extra calls a tool audit may spend retrying empty answers.
TOOL_AUDIT_RETRIES = 2


@dataclass(frozen=True, slots=True)
class ToolAuditLimits:
    """`token_budget`: input tokens of one conversation (one review pass), as a multiple of its
    first turn's input; the turn that would pass it is the last one. `max_turns` is per
    conversation too. `max_recorded` is for the whole audit. The turn and record limits are
    safety stops.
    """

    token_budget: float = 4.0
    max_turns: int = 12
    max_recorded: int = 100


# One pass takes about two to four turns (report, close, redo a rejected list), every turn
# resending the history of that pass. Values of the C2a benchmark runs.
REVIEW_PASS_LIMITS = ToolAuditLimits(token_budget=6.0, max_turns=6)


class ReasoningMode(StrEnum):
    NONE = "none"
    SINGLE_CALL = "single_call"  # one answer as a JSON object
    TOOL_AUDIT = "tool_audit"  # several turns, findings submitted through tools


class ScanConfig(StrEnum):
    C0 = "C0"  # static analysis only (plain Slither)
    C1 = "C1"  # plain LLM: one call, structured output, no Slither, no tools
    C2A = "C2a"  # findings through tool calls, one independent conversation per review pass

    @property
    def uses_static_analysis(self) -> bool:
        """Detector warnings as findings."""
        return self is ScanConfig.C0

    @property
    def reasoning_mode(self) -> ReasoningMode:
        if self is ScanConfig.C0:
            return ReasoningMode.NONE
        if self is ScanConfig.C2A:
            return ReasoningMode.TOOL_AUDIT
        return ReasoningMode.SINGLE_CALL

    @property
    def uses_llm(self) -> bool:
        return self.reasoning_mode is not ReasoningMode.NONE

    @property
    def limits(self) -> ToolAuditLimits:
        """Limits of the tool audit; ignored by the other reasoning modes."""
        return REVIEW_PASS_LIMITS

    @property
    def max_llm_calls(self) -> int:
        """Worst case for one sample, used to keep a sample inside the daily quota."""
        if self.reasoning_mode is ReasoningMode.SINGLE_CALL:
            return SINGLE_CALL_ATTEMPTS
        if self.reasoning_mode is ReasoningMode.TOOL_AUDIT:
            return len(REVIEW_PASSES) * self.limits.max_turns + TOOL_AUDIT_RETRIES
        return 0
