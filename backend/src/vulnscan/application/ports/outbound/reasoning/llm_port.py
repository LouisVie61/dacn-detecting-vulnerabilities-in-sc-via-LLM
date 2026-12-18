from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol


class LlmCallFailed(Exception):
    """LLM call failed after the adapter retried according to its own policy."""


class LlmQuotaExhausted(LlmCallFailed):
    """The provider's daily quota is used up; retrying before the quota resets is pointless."""


@dataclass(frozen=True, slots=True)
class LlmMessage:
    role: Literal["system", "user", "assistant"]
    content: str


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Describes a tool for the LLM. Unused in v0 (C1 is plain LLM); for later use."""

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


@dataclass(frozen=True, slots=True)
class LlmUsage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True, slots=True)
class LlmResponse:
    text: str
    model: str
    usage: LlmUsage = LlmUsage()
    cached: bool = False  # served from cache, no real LLM call


class LlmPort(Protocol):
    def complete(self, request: LlmRequest) -> LlmResponse: ...
