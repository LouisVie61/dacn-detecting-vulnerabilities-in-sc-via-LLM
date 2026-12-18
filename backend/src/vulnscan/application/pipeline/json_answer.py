"""Ask the LLM for one JSON answer. An answer that is empty or cannot be read triggers exactly one
retry."""

import json
from collections.abc import Callable
from dataclasses import dataclass, replace

from vulnscan.application.experiments.configurations import ANSWER_ATTEMPTS
from vulnscan.application.pipeline.llm_trace import LlmTracer
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmRequest,
    LlmUsage,
)


class MalformedAnswer(ValueError):
    pass


class UnusableAnswer(LlmCallFailed):
    """Every attempt was malformed; `usage` is what they cost."""

    def __init__(self, usage: LlmUsage) -> None:
        super().__init__(
            f"LLM returned no JSON matching the schema after {ANSWER_ATTEMPTS} attempts"
        )
        self.usage = usage
        self.attempts = ANSWER_ATTEMPTS


@dataclass(frozen=True, slots=True)
class JsonAnswer[T]:
    value: T
    model: str
    usage: LlmUsage  # over all attempts
    attempts: int


def ask_for_json[T](
    tracer: LlmTracer,
    request: LlmRequest,
    read: Callable[[dict[str, object]], T],
    *,
    prompt_version: str,
    turn: int = 1,
) -> JsonAnswer[T]:
    """`read` raises `MalformedAnswer` when the object lacks what the schema asks for."""
    in_tokens = out_tokens = 0
    for attempt in range(1, ANSWER_ATTEMPTS + 1):
        if attempt > 1:
            request = replace(request, bypass_cache=True)  # same request would hit the bad answer
        try:
            response = tracer.complete(
                request, turn=turn, attempt=attempt, prompt_version=prompt_version
            )
        except LlmEmptyResponse as exc:
            in_tokens += exc.usage.input_tokens
            out_tokens += exc.usage.output_tokens
            continue
        in_tokens += response.usage.input_tokens
        out_tokens += response.usage.output_tokens
        try:
            value = read(_json_object(response.text))
        except MalformedAnswer:
            continue
        return JsonAnswer(value, response.model, LlmUsage(in_tokens, out_tokens), attempt)
    raise UnusableAnswer(LlmUsage(in_tokens, out_tokens))


def array(payload: dict[str, object], key: str) -> list[object]:
    value = payload.get(key)
    if not isinstance(value, list):
        raise MalformedAnswer(f"Missing {key} array")
    return value


def _json_object(text: str) -> dict[str, object]:
    try:
        payload = json.loads(_strip_code_fence(text))
    except json.JSONDecodeError as exc:
        raise MalformedAnswer(str(exc)) from exc
    if not isinstance(payload, dict):
        raise MalformedAnswer("Not an object")
    return payload


def _strip_code_fence(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else ""
        stripped = stripped.rsplit("```", 1)[0]
    return stripped
