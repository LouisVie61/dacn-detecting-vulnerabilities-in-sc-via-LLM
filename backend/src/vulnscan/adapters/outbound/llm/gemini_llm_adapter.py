"""First real LLM: Google Gemini via `google-genai`.

The free tier limits requests per minute and per day, so the adapter spaces out calls and
retries on 429 or server errors, waiting at least as long as the server asks. A 429 for the
daily quota is not retried: it raises `LlmQuotaExhausted`.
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
    LlmQuotaExhausted,
    LlmRequest,
    LlmResponse,
    LlmUsage,
)

log = logging.getLogger(__name__)

_RETRYABLE = {429, 500, 502, 503, 504}
_PER_DAY_MARKERS = ("PerDay", "per_day", "per day")
_RETRY_HINT = re.compile(r"retry in ([0-9.]+)\s*s|retryDelay\W+([0-9.]+)s", re.IGNORECASE)


def quota_hint(message: str, details: object) -> tuple[bool, float | None]:
    """From a 429: is it the daily quota, and how long does the server ask us to wait?

    The error body is not always complete (some 429s carry no quota id or retry delay)."""
    text = f"{message} {details}"
    per_day = any(marker in text for marker in _PER_DAY_MARKERS)
    found = _RETRY_HINT.search(text)
    delay = float(found.group(1) or found.group(2)) if found else None
    return per_day, delay


def _finish_reason(response: Any) -> str:
    candidates = getattr(response, "candidates", None) or []
    reason = getattr(candidates[0], "finish_reason", None) if candidates else None
    return f"finish_reason={reason}" if reason is not None else "no candidates"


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
        self._model = model
        self._min_interval = min_interval_seconds
        self._max_attempts = max_attempts
        self._backoff = backoff_seconds
        self._max_wait = max_wait_seconds
        self._sleep = sleep
        self._clock = clock
        self._timeout = timeout_seconds
        self._thinking_budget = thinking_budget
        self._last_call = 0.0
        self._lock = threading.Lock()

    @property
    def model(self) -> str:
        return self._model

    def complete(self, request: LlmRequest) -> LlmResponse:
        if request.tools:
            raise LlmCallFailed("Gemini adapter v0 does not support tool calling yet")
        from google.genai import errors, types

        system = "\n\n".join(m.content for m in request.messages if m.role == "system")
        contents = [
            types.Content(
                role="model" if m.role == "assistant" else "user",
                parts=[types.Part(text=m.content)],
            )
            for m in request.messages
            if m.role != "system"
        ]
        config = types.GenerateContentConfig(
            system_instruction=system or None,
            temperature=request.temperature,
            response_mime_type="application/json" if request.response_schema else None,
            response_json_schema=dict(request.response_schema) if request.response_schema else None,
            thinking_config=(
                types.ThinkingConfig(thinking_budget=self._thinking_budget)
                if self._thinking_budget is not None
                else None
            ),
        )
        last_error = ""
        started = self._clock()
        for attempt in range(1, self._max_attempts + 1):
            self._throttle()
            try:
                response = self._client.models.generate_content(
                    model=self._model, contents=contents, config=config
                )
            except httpx.TimeoutException as exc:
                raise LlmCallFailed(f"Gemini timed out after {self._timeout:.0f} s") from exc
            except errors.APIError as exc:
                last_error = f"{exc.code} {exc.message or ''}".strip()
                hinted: float | None = None
                if exc.code == 429:
                    per_day, hinted = quota_hint(exc.message or "", getattr(exc, "details", ""))
                    if per_day:
                        raise LlmQuotaExhausted(
                            f"Gemini daily quota used up: {last_error[:200]}"
                        ) from exc
                if exc.code in _RETRYABLE and attempt < self._max_attempts:
                    delay = self._backoff * attempt
                    if hinted is not None:
                        delay = max(delay, hinted + 1)
                    elapsed = self._clock() - started
                    if elapsed + delay > self._max_wait:
                        raise LlmCallFailed(
                            f"Gemini unavailable ({last_error}); gave up after {elapsed:.0f} s. "
                            "Try again later or set another GEMINI_MODEL."
                        ) from exc
                    log.warning("Gemini %s, retry %d in %.0f s", last_error[:80], attempt, delay)
                    self._sleep(delay)
                    continue
                raise LlmCallFailed(f"Gemini error: {last_error}") from exc
            if not (response.text or "").strip():
                raise LlmCallFailed(f"Gemini returned no text ({_finish_reason(response)})")
            usage = response.usage_metadata
            # Gemini 2.5 "thinking" tokens are billed like output tokens, so add them.
            output_tokens = 0
            if usage:
                output_tokens = (usage.candidates_token_count or 0) + (
                    usage.thoughts_token_count or 0
                )
            return LlmResponse(
                text=response.text,
                model=self._model,
                usage=LlmUsage(
                    input_tokens=(usage.prompt_token_count or 0) if usage else 0,
                    output_tokens=output_tokens,
                ),
            )
        raise LlmCallFailed(f"Gemini error after {self._max_attempts} attempts: {last_error}")

    def _throttle(self) -> None:
        with self._lock:
            wait = self._last_call + self._min_interval - time.monotonic()
            if wait > 0:
                self._sleep(wait)
            self._last_call = time.monotonic()
