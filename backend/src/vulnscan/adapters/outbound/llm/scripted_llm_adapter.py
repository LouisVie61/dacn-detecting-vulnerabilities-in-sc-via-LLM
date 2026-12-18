from collections.abc import Sequence

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmRequest,
    LlmResponse,
    LlmUsage,
)


class ScriptedLlmAdapter:
    """Returns prepared answers in order. For tests and offline trial runs."""

    def __init__(self, replies: Sequence[str], model: str = "scripted") -> None:
        self._replies = list(replies)
        self._model = model
        self.requests: list[LlmRequest] = []

    def complete(self, request: LlmRequest) -> LlmResponse:
        self.requests.append(request)
        if not self._replies:
            raise LlmCallFailed("Scripted answers exhausted")
        text = self._replies.pop(0)
        prompt_chars = sum(len(m.content) for m in request.messages)
        return LlmResponse(
            text=text,
            model=self._model,
            usage=LlmUsage(input_tokens=prompt_chars // 4, output_tokens=len(text) // 4),
        )
