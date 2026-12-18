import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from google.genai import errors, types

from vulnscan.adapters.outbound.llm.cached_llm_adapter import CachedLlmAdapter, request_key
from vulnscan.adapters.outbound.llm.gemini_llm_adapter import GeminiLlmAdapter
from vulnscan.adapters.outbound.llm.scripted_llm_adapter import ScriptedLlmAdapter
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmMessage,
    LlmRequest,
    ToolCall,
    ToolResult,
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


def _tool_response(signature: bytes = b"\x00\xffsig") -> Any:
    call = types.FunctionCall(id="c1", name="finish_pass", args={"checked": []})
    content = types.Content(
        role="model", parts=[types.Part(function_call=call, thought_signature=signature)]
    )
    usage = SimpleNamespace(prompt_token_count=10, candidates_token_count=5, thoughts_token_count=0)
    candidate = SimpleNamespace(content=content, finish_reason="STOP")
    return SimpleNamespace(candidates=[candidate], usage_metadata=usage)


TOOL_REQUEST = LlmRequest(
    messages=REQUEST.messages[:2],
    tools=(ToolSpec("finish_pass", "done", {"type": "object", "properties": {}}),),
    require_tool=True,
)


def test_gemini_forces_a_tool_call_and_never_runs_tools_itself() -> None:
    adapter, models = _gemini([_tool_response()], [])
    response = adapter.complete(TOOL_REQUEST)
    config = models.calls[0]["config"]
    calling = config.tool_config.function_calling_config
    assert calling.mode == types.FunctionCallingConfigMode.ANY
    assert config.automatic_function_calling.disable is True
    assert config.response_mime_type is None
    assert [(c.id, c.name) for c in response.tool_calls] == [("c1", "finish_pass")]
    assert response.text == ""
    assert response.provider_state is not None


def test_gemini_replays_the_model_turn_with_its_signature() -> None:
    adapter, models = _gemini([_tool_response(), _tool_response()], [])
    first = adapter.complete(TOOL_REQUEST)
    history = (
        *TOOL_REQUEST.messages,
        LlmMessage("assistant", tool_calls=first.tool_calls, provider_state=first.provider_state),
        LlmMessage("tool", tool_results=(ToolResult("c1", "finish_pass", {"ok": True}),)),
    )
    adapter.complete(dataclasses.replace(TOOL_REQUEST, messages=history))
    _, model_turn, results = models.calls[1]["contents"]
    assert model_turn.parts[0].thought_signature == b"\x00\xffsig"
    reply = results.parts[0].function_response
    assert (results.role, reply.id, reply.name, reply.response) == (
        "user",
        "c1",
        "finish_pass",
        {"ok": True},
    )


def test_gemini_never_reports_the_api_key() -> None:
    bad = errors.APIError(400, {"error": {"message": "key secret-key-123 is invalid"}})
    adapter = GeminiLlmAdapter(
        "secret-key-123",
        "gemini-test",
        min_interval_seconds=0,
        client=SimpleNamespace(models=_FakeModels([bad])),
    )
    with pytest.raises(LlmCallFailed) as caught:
        adapter.complete(REQUEST)
    assert "secret-key-123" not in str(caught.value)


def test_cache_key_of_a_plain_request_is_unchanged() -> None:
    """Recorded before tool calling was added: C1 must keep hitting its cached answers."""
    from vulnscan.application.prompts import c1_single_call as prompt
    from vulnscan.application.prompts.source_listing import build_user_message
    from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

    bundle = CodeBundle(
        (SourceFile("A.sol", "contract A {\n  function f() external {}\n}\n"),), "A.sol"
    )
    request = LlmRequest(
        messages=(
            LlmMessage("system", prompt.SYSTEM_PROMPT),
            LlmMessage("user", build_user_message(bundle)),
        ),
        response_schema=prompt.FINDINGS_SCHEMA,
    )
    assert request_key("gemini-3.5-flash-lite", request) == (
        "d6d532ce5000ec8a41ec43bc6a1f09d2f6772279b1ee8ae3ca2ffd1c76c311ef"
    )


def test_cache_stores_and_replays_a_tool_turn(tmp_path: Path) -> None:
    call = ToolCall("c1", "finish_pass", {"checked": []})
    inner = ScriptedLlmAdapter([[call]])
    cached = CachedLlmAdapter(inner, "m", tmp_path)
    first = cached.complete(TOOL_REQUEST)
    second = cached.complete(TOOL_REQUEST)
    assert second.cached and second.tool_calls == first.tool_calls == (call,)
    assert len(inner.requests) == 1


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
    from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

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


def test_gemini_passes_a_thinking_level_and_names_it_for_the_cache() -> None:
    models = _FakeModels([_response("{}")])
    adapter = GeminiLlmAdapter(
        "key",
        "gemini-test",
        min_interval_seconds=0,
        thinking_level="high",
        client=SimpleNamespace(models=models),
    )
    adapter.complete(REQUEST)
    assert models.calls[0]["config"].thinking_config.thinking_level.value == "HIGH"
    assert adapter.cache_variant == "thinking_level=high"


def test_gemini_refuses_both_thinking_settings() -> None:
    with pytest.raises(ValueError, match="not both"):
        GeminiLlmAdapter(
            "key",
            "gemini-test",
            thinking_budget=0,
            thinking_level="low",
            client=SimpleNamespace(models=_FakeModels([])),
        )


def test_default_model_settings_leave_cache_keys_as_they_were() -> None:
    adapter = GeminiLlmAdapter("key", "gemini-test", client=SimpleNamespace(models=_FakeModels([])))
    assert adapter.cache_variant is None
    assert request_key("m", REQUEST, adapter.cache_variant) == request_key("m", REQUEST)
    assert request_key("m", REQUEST, "thinking_level=high") != request_key("m", REQUEST)


def test_an_answer_cached_at_one_thinking_level_is_not_used_at_another(tmp_path: Path) -> None:
    inner = ScriptedLlmAdapter(["minimal", "high"])
    assert CachedLlmAdapter(inner, "m", tmp_path).complete(REQUEST).text == "minimal"
    again = CachedLlmAdapter(inner, "m", tmp_path, "thinking_level=high").complete(REQUEST)
    assert (again.text, again.cached) == ("high", False)
