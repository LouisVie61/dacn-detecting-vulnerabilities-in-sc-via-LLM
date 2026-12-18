from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmRequest,
    LlmResponse,
)


class UnavailableLlmAdapter:
    """No LLM configured: C0 still runs, C2a-v2 stops at the reasoning step with a clear reason."""

    def __init__(self, reason: str) -> None:
        self._reason = reason

    def complete(self, request: LlmRequest) -> LlmResponse:
        raise LlmCallFailed(self._reason)
