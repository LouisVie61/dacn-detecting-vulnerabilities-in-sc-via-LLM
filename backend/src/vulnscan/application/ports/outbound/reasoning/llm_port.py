from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol


@dataclass(frozen=True, slots=True)
class LlmUsage:
    input_tokens: int = 0
    output_tokens: int = 0  # includes `thought_tokens`
    thought_tokens: int = 0


class LlmCallFailed(Exception):
    """LLM call failed after the adapter retried according to its own policy."""

    def __init__(self, message: str, provider_errors: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.provider_errors = provider_errors  # one entry per failed request to the provider


class LlmQuotaExhausted(LlmCallFailed):
    """The provider's daily quota is used up; retrying before the quota resets is pointless."""


class LlmEmptyResponse(LlmCallFailed):
    """The model answered with neither text nor a usable tool call; one retry may help.
    `usage` is what that answer cost."""

    def __init__(
        self, message: str, provider_errors: tuple[str, ...] = (), usage: LlmUsage = LlmUsage()
    ) -> None:
        super().__init__(message, provider_errors)
        self.usage = usage


@dataclass(frozen=True, slots=True)
class ToolCall:
    """The model asking for a tool. `id` pairs the call with its result."""

    id: str
    name: str
    arguments: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class ToolResult:
    call_id: str
    name: str
    content: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class LlmMessage:
    """`tool` messages carry results. An assistant turn is replayed from `provider_state`, an
    opaque provider value (signatures the provider requires back unchanged)."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_results: tuple[ToolResult, ...] = ()
    provider_state: str | None = None


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Describes a tool for the LLM; `parameters` is a JSON schema."""

    name: str
    description: str
    parameters: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class LlmRequest:
    messages: tuple[LlmMessage, ...]
    response_schema: Mapping[str, object] | None = None
    temperature: float = 0.0
    tools: tuple[ToolSpec, ...] = ()
    bypass_cache: bool = False  # retry: skip any cached answer for this request
    require_tool: bool = False  # the model must answer by calling a tool


@dataclass(frozen=True, slots=True)
class LlmResponse:
    text: str
    model: str
    usage: LlmUsage = LlmUsage()
    cached: bool = False  # served from cache, no real LLM call
    tool_calls: tuple[ToolCall, ...] = ()
    provider_state: str | None = None
    finish_reason: str | None = None
    provider_errors: tuple[str, ...] = ()  # attempts the adapter retried before this answer


class LlmPort(Protocol):
    def complete(self, request: LlmRequest) -> LlmResponse: ...
