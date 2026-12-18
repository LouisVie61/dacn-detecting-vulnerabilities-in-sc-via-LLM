import json
from collections.abc import Sequence

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmRequest,
    LlmResponse,
    LlmUsage,
    ToolCall,
)

# A text answer, a turn of tool calls, or an error to raise.
Reply = str | Sequence[ToolCall] | LlmCallFailed


def sheet_reply(*findings: object) -> str:
    """A review sheet that reports `findings` outside any function."""
    return json.dumps({"functions": [], "contract_level": list(findings)})


class ScriptedLlm:
    """Returns prepared answers in order."""

    def __init__(self, replies: Sequence[Reply], model: str = "scripted") -> None:
        self._replies = list(replies)
        self._model = model
        self.requests: list[LlmRequest] = []

    def complete(self, request: LlmRequest) -> LlmResponse:
        self.requests.append(request)
        if not self._replies:
            raise LlmCallFailed("Scripted answers exhausted")
        reply = self._replies.pop(0)
        if isinstance(reply, LlmCallFailed):
            raise reply
        text, calls = (reply, ()) if isinstance(reply, str) else ("", tuple(reply))
        prompt_chars = sum(len(m.content) for m in request.messages)
        output_chars = len(text) + sum(len(str(c.arguments)) for c in calls)
        return LlmResponse(
            text=text,
            model=self._model,
            usage=LlmUsage(input_tokens=prompt_chars // 4, output_tokens=output_chars // 4),
            tool_calls=calls,
        )
