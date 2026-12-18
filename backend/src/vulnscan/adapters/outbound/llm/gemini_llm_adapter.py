"""First real LLM: Google Gemini via `google-genai`.

The free tier limits requests per minute and per day, so the adapter spaces out calls and
retries on 429 or server errors, waiting at least as long as the server asks. A 429 for the
daily quota is not retried: it raises `LlmQuotaExhausted`.

Tool calling: Gemini 3 models refuse (400) a function call replayed without its thought
signature, so a model turn that calls tools is returned as `provider_state` (the whole turn as
JSON) and sent back unchanged.
"""

import logging
import re
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmMessage,
    LlmQuotaExhausted,
    LlmRequest,
    LlmResponse,
    LlmUsage,
    ToolCall,
)

log = logging.getLogger(__name__)

_RETRYABLE = {429, 500, 502, 503, 504}
_PER_DAY_MARKERS = ("PerDay", "per_day", "per day")
_RETRY_HINT = re.compile(r"retry in ([0-9.]+)\s*s|retryDelay\W+([0-9.]+)s", re.IGNORECASE)
# Prefix of call ids made up here when the provider sends none; they are not sent back.
_LOCAL_ID = "local-"


def quota_hint(message: str, details: object) -> tuple[bool, float | None]:
    """From a 429: is it the daily quota, and how long does the server ask us to wait?

    The error body is not always complete (some 429s carry no quota id or retry delay)."""
    text = f"{message} {details}"
    per_day = any(marker in text for marker in _PER_DAY_MARKERS)
    found = _RETRY_HINT.search(text)
    delay = float(found.group(1) or found.group(2)) if found else None
    return per_day, delay


def _first_candidate(response: Any) -> Any:
    candidates = getattr(response, "candidates", None) or []
    return candidates[0] if candidates else None


def _finish_reason(response: Any) -> str | None:
    reason = getattr(_first_candidate(response), "finish_reason", None)
    return None if reason is None else str(getattr(reason, "value", reason))


def _parts(response: Any) -> list[Any]:
    content = getattr(_first_candidate(response), "content", None)
    return list(getattr(content, "parts", None) or [])


def _tool_calls(response: Any) -> tuple[ToolCall, ...]:
    calls = [p.function_call for p in _parts(response) if getattr(p, "function_call", None)]
    return tuple(
        ToolCall(
            id=c.id or f"{_LOCAL_ID}{index}",
            name=c.name or "",
            arguments=dict(c.args or {}),
        )
        for index, c in enumerate(calls, start=1)
    )


def _content(message: LlmMessage) -> Any:
    from google.genai import types

    if message.role == "tool":
        return types.Content(
            role="user",
            parts=[
                types.Part(
                    function_response=types.FunctionResponse(
                        id=None if r.call_id.startswith(_LOCAL_ID) else r.call_id,
                        name=r.name,
                        response=dict(r.content),
                    )
                )
                for r in message.tool_results
            ],
        )
    if message.role == "assistant":
        if message.provider_state:
            return types.Content.model_validate_json(message.provider_state)
        parts = [types.Part(text=message.content)] if message.content else []
        parts += [
            types.Part(function_call=types.FunctionCall(name=c.name, args=dict(c.arguments)))
            for c in message.tool_calls
        ]
        return types.Content(role="model", parts=parts)
    return types.Content(role="user", parts=[types.Part(text=message.content)])


def _tool_config(request: LlmRequest) -> dict[str, Any]:
    if not request.tools:
        return {}
    from google.genai import types

    return {
        "tools": [
            types.Tool(
                function_declarations=[
                    types.FunctionDeclaration(
                        name=t.name,
                        description=t.description,
                        parameters_json_schema=dict(t.parameters),
                    )
                    for t in request.tools
                ]
            )
        ],
        "tool_config": types.ToolConfig(
            function_calling_config=types.FunctionCallingConfig(
                mode=types.FunctionCallingConfigMode.ANY
                if request.require_tool
                else types.FunctionCallingConfigMode.AUTO
            )
        ),
        # The application runs the tools; the SDK must never do it.
        "automatic_function_calling": types.AutomaticFunctionCallingConfig(disable=True),
    }


class GeminiLlmAdapter:
    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        min_interval_seconds: float = 6.0,
        max_attempts: int = 4,
        backoff_seconds: float = 10.0,
        timeout_seconds: float = 120.0,
        thinking_budget: int | None = None,
        thinking_level: str | None = None,  # Gemini 3: minimal, low, medium or high
        max_wait_seconds: float = 90.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        client: Any = None,
    ) -> None:
        if client is None:
            from google import genai
            from google.genai import types

            # API v1 of this SDK does not accept system instruction; v1beta does.
            client = genai.Client(
                api_key=api_key,
                http_options=types.HttpOptions(
                    api_version="v1beta", timeout=int(timeout_seconds * 1000)
                ),
            )
        self._client = client
        self._api_key = api_key
        self._model = model
        self._min_interval = min_interval_seconds
        self._max_attempts = max_attempts
        self._backoff = backoff_seconds
        self._max_wait = max_wait_seconds
        self._sleep = sleep
        self._clock = clock
        self._timeout = timeout_seconds
        if thinking_budget is not None and thinking_level is not None:
            raise ValueError("set a thinking budget or a thinking level, not both")
        self._thinking_budget = thinking_budget
        self._thinking_level = thinking_level
        self._last_call = 0.0
        self._lock = threading.Lock()

    @property
    def model(self) -> str:
        return self._model

    @property
    def cache_variant(self) -> str | None:
        """Settings outside the request that change answers; None: the model's defaults."""
        if self._thinking_level is not None:
            return f"thinking_level={self._thinking_level}"
        if self._thinking_budget is not None:
            return f"thinking_budget={self._thinking_budget}"
        return None

    def _thinking(self) -> dict[str, Any]:
        from google.genai import types

        if self._thinking_level is not None:
            level = types.ThinkingLevel(self._thinking_level.upper())
            return {"thinking_config": types.ThinkingConfig(thinking_level=level)}
        if self._thinking_budget is not None:
            budget = types.ThinkingConfig(thinking_budget=self._thinking_budget)
            return {"thinking_config": budget}
        return {}

    def complete(self, request: LlmRequest) -> LlmResponse:
        from google.genai import errors, types

        system = "\n\n".join(m.content for m in request.messages if m.role == "system")
        contents = [_content(m) for m in request.messages if m.role != "system"]
        config = types.GenerateContentConfig(
            system_instruction=system or None,
            temperature=request.temperature,
            response_mime_type="application/json" if request.response_schema else None,
            response_json_schema=dict(request.response_schema) if request.response_schema else None,
            **self._thinking(),
            **_tool_config(request),
        )
        retried: list[str] = []
        last_error = ""
        started = self._clock()
        for attempt in range(1, self._max_attempts + 1):
            self._throttle()
            try:
                response = self._client.models.generate_content(
                    model=self._model, contents=contents, config=config
                )
            except httpx.TimeoutException as exc:
                message = f"Gemini timed out after {self._timeout:.0f} s"
                raise LlmCallFailed(message, (*retried, message)) from exc
            except errors.APIError as exc:
                last_error = self._redact(f"{exc.code} {exc.message or ''}".strip())
                hinted: float | None = None
                if exc.code == 429:
                    per_day, hinted = quota_hint(exc.message or "", getattr(exc, "details", ""))
                    if per_day:
                        raise LlmQuotaExhausted(
                            f"Gemini daily quota used up: {last_error[:200]}",
                            (*retried, last_error),
                        ) from exc
                if exc.code in _RETRYABLE and attempt < self._max_attempts:
                    delay = self._backoff * attempt
                    if hinted is not None:
                        delay = max(delay, hinted + 1)
                    elapsed = self._clock() - started
                    if elapsed + delay > self._max_wait:
                        raise LlmCallFailed(
                            f"Gemini unavailable ({last_error}); gave up after {elapsed:.0f} s. "
                            "Try again later or set another GEMINI_MODEL.",
                            (*retried, last_error),
                        ) from exc
                    log.warning("Gemini %s, retry %d in %.0f s", last_error[:80], attempt, delay)
                    retried.append(last_error[:200])
                    self._sleep(delay)
                    continue
                raise LlmCallFailed(
                    f"Gemini error: {last_error}", (*retried, last_error[:200])
                ) from exc
            return self._answer(response, tuple(retried), request.require_tool)
        raise LlmCallFailed(
            f"Gemini error after {self._max_attempts} attempts: {last_error}", tuple(retried)
        )

    def _answer(self, response: Any, retried: tuple[str, ...], require_tool: bool) -> LlmResponse:
        meta = response.usage_metadata
        # "Thinking" tokens are billed like output tokens, so add them.
        thoughts = (meta.thoughts_token_count or 0) if meta else 0
        usage = LlmUsage(
            input_tokens=(meta.prompt_token_count or 0) if meta else 0,
            output_tokens=(meta.candidates_token_count or 0) + thoughts if meta else 0,
            thought_tokens=thoughts,
        )
        calls = _tool_calls(response)
        state: str | None = None
        if calls:
            # `response.text` warns on function call parts, so join the text parts here.
            text = "".join(
                p.text
                for p in _parts(response)
                if getattr(p, "text", None) and not getattr(p, "thought", False)
            )
            state = _first_candidate(response).content.model_dump_json(exclude_none=True)
        else:
            text = response.text or ""
            if require_tool or not text.strip():
                reason = _finish_reason(response)
                detail = f"finish_reason={reason}" if reason else "no candidates"
                missing = "tool call" if require_tool else "text"
                message = f"Gemini returned no {missing} ({detail})"
                raise LlmEmptyResponse(message, (*retried, message), usage)
        return LlmResponse(
            text=text,
            model=self._model,
            usage=usage,
            tool_calls=calls,
            provider_state=state,
            finish_reason=_finish_reason(response),
            provider_errors=retried,
        )

    def _redact(self, text: str) -> str:
        return text.replace(self._api_key, "[api key]") if self._api_key else text

    def _throttle(self) -> None:
        with self._lock:
            wait = self._last_call + self._min_interval - time.monotonic()
            if wait > 0:
                self._sleep(wait)
            self._last_call = time.monotonic()
