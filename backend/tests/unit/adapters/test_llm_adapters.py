import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from google.genai import errors

from vulnscan.adapters.outbound.llm.cached_llm_adapter import CachedLlmAdapter
from vulnscan.adapters.outbound.llm.gemini_llm_adapter import GeminiLlmAdapter
from vulnscan.adapters.outbound.llm.scripted_llm_adapter import ScriptedLlmAdapter
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmMessage,
    LlmRequest,
    ToolSpec,
)

REQUEST = LlmRequest(
    messages=(LlmMessage("system", "sys"), LlmMessage("user", "code")),
    response_schema={"type": "object"},
)


def test_cache_returns_stored_response_without_calling_inner(tmp_path: Path) -> None:
    inner = ScriptedLlmAdapter(['{"findings": []}'], model="m")
    cached = CachedLlmAdapter(inner, "m", tmp_path)
    first = cached.complete(REQUEST)
    second = cached.complete(REQUEST)
    assert (first.text, first.model, first.usage) == (second.text, second.model, second.usage)
    assert (first.cached, second.cached) == (False, True)
    assert (cached.hits, cached.misses) == (1, 1)
    assert len(inner.requests) == 1


def test_cache_key_changes_with_model_and_prompt(tmp_path: Path) -> None:
    inner = ScriptedLlmAdapter(["a", "b", "c"])
    CachedLlmAdapter(inner, "m1", tmp_path).complete(REQUEST)
    CachedLlmAdapter(inner, "m2", tmp_path).complete(REQUEST)
    other = LlmRequest(messages=(LlmMessage("user", "other"),))
    CachedLlmAdapter(inner, "m1", tmp_path).complete(other)
    assert len(inner.requests) == 3


class _FakeModels:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = outcomes
        self.calls: list[dict[str, Any]] = []

    def generate_content(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _response(text: str) -> Any:
    usage = SimpleNamespace(prompt_token_count=10, candidates_token_count=5, thoughts_token_count=7)
    return SimpleNamespace(text=text, usage_metadata=usage)


def _gemini(outcomes: list[Any], sleeps: list[float]) -> tuple[GeminiLlmAdapter, _FakeModels]:
    models = _FakeModels(outcomes)
    adapter = GeminiLlmAdapter(
        "key",
        "gemini-test",
        min_interval_seconds=0,
        backoff_seconds=1,
        sleep=sleeps.append,
        client=SimpleNamespace(models=models),
    )
    return adapter, models


def test_gemini_sends_schema_and_counts_thinking_tokens() -> None:
    adapter, models = _gemini([_response('{"findings": []}')], [])
    response = adapter.complete(REQUEST)
    assert response.text == '{"findings": []}'
    assert (response.usage.input_tokens, response.usage.output_tokens) == (10, 12)
    config = models.calls[0]["config"]
    assert config.system_instruction == "sys"
    assert config.response_json_schema == {"type": "object"}
    assert config.response_mime_type == "application/json"


def test_gemini_retries_rate_limit_then_succeeds() -> None:
    sleeps: list[float] = []
    rate_limited = errors.APIError(429, {"error": {"message": "quota"}})
    adapter, models = _gemini([rate_limited, _response("{}")], sleeps)
    assert adapter.complete(REQUEST).text == "{}"
    assert len(models.calls) == 2
    assert sleeps == [1]


def test_gemini_does_not_retry_client_errors() -> None:
    bad = errors.APIError(400, {"error": {"message": "bad request"}})
    adapter, models = _gemini([bad], [])
    with pytest.raises(LlmCallFailed, match="400"):
        adapter.complete(REQUEST)
    assert len(models.calls) == 1


def test_gemini_rejects_tools_in_v0() -> None:
    adapter, _ = _gemini([], [])
    request = LlmRequest(messages=REQUEST.messages, tools=(ToolSpec("get_source", "", {}),))
    with pytest.raises(LlmCallFailed):
        adapter.complete(request)


def test_cache_never_stores_an_empty_answer(tmp_path: Path) -> None:
    inner = ScriptedLlmAdapter(["", '{"findings": []}'])
    cached = CachedLlmAdapter(inner, "m", tmp_path)
    assert cached.complete(REQUEST).text == ""
    assert cached.complete(REQUEST).text == '{"findings": []}'  # not served from the cache
    assert len(inner.requests) == 2


def test_bypass_cache_forces_a_new_call_and_overwrites(tmp_path: Path) -> None:
    inner = ScriptedLlmAdapter(["bad", "good"])
    cached = CachedLlmAdapter(inner, "m", tmp_path)
    cached.complete(REQUEST)
    retry = dataclasses.replace(REQUEST, bypass_cache=True)
    assert cached.complete(retry).text == "good"
    assert cached.complete(REQUEST).text == "good"  # the overwritten entry is now served


def test_reasoning_retry_does_not_reuse_a_cached_bad_answer(tmp_path: Path) -> None:
    from vulnscan.application.pipeline.reasoning_stage import run_reasoning
    from vulnscan.domain.entities.contract import CodeBundle, SourceFile

    bundle = CodeBundle((SourceFile("A.sol", "contract A {}\n"),), "A.sol")
    inner = ScriptedLlmAdapter(["not json", '{"findings": []}'])
    outcome = run_reasoning(bundle, CachedLlmAdapter(inner, "m", tmp_path))
    assert (outcome.attempts, len(inner.requests)) == (2, 2)


def test_gemini_fails_fast_on_empty_text_with_finish_reason() -> None:
    empty = SimpleNamespace(
        text=None, usage_metadata=None, candidates=[SimpleNamespace(finish_reason="MAX_TOKENS")]
    )
    adapter, models = _gemini([empty], [])
    with pytest.raises(LlmCallFailed, match="MAX_TOKENS"):
        adapter.complete(REQUEST)
    assert len(models.calls) == 1  # no retry loop on a 100+ s call


def test_gemini_timeout_becomes_llm_call_failed() -> None:
    adapter, models = _gemini([httpx.ReadTimeout("slow")], [])
    with pytest.raises(LlmCallFailed, match="timed out"):
        adapter.complete(REQUEST)
    assert len(models.calls) == 1


def test_gemini_passes_thinking_budget() -> None:
    models = _FakeModels([_response("{}")])
    adapter = GeminiLlmAdapter(
        "key",
        "gemini-test",
        min_interval_seconds=0,
        thinking_budget=0,
        client=SimpleNamespace(models=models),
    )
    adapter.complete(REQUEST)
    assert models.calls[0]["config"].thinking_config.thinking_budget == 0


def test_gemini_gives_up_when_overload_retries_exceed_the_wait_budget() -> None:
    now = [0.0]
    overloaded = errors.APIError(503, {"error": {"message": "high demand"}})
    models = _FakeModels([overloaded, overloaded, overloaded, _response("{}")])

    def advance(seconds: float) -> None:
        now[0] += seconds + 100  # waits and calls are slow when overloaded

    adapter = GeminiLlmAdapter(
        "key",
        "gemini-test",
        min_interval_seconds=0,
        backoff_seconds=10,
        max_wait_seconds=90,
        sleep=advance,
        clock=lambda: now[0],
        client=SimpleNamespace(models=models),
    )
    with pytest.raises(LlmCallFailed, match="gave up"):
        adapter.complete(REQUEST)
    assert len(models.calls) <= 2  # fails fast instead of looping 4 times
