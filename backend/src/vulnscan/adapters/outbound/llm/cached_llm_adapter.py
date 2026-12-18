"""Cache layer wrapping the LLM: same model and same request return the earlier result.

Serves identical reruns of experiments and saves free tier quota. The key is the sha256 of
model, messages, schema, temperature, tools and the model settings outside the request
(`variant`, such as the thinking level). One JSON file per entry in the cache directory.
Tool fields and the variant enter the key only when set, so keys of plain requests (C1) never
change.
"""

import hashlib
import json
from dataclasses import asdict
from pathlib import Path

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmMessage,
    LlmPort,
    LlmRequest,
    LlmResponse,
    LlmUsage,
    ToolCall,
)


def _message(m: LlmMessage) -> list[object]:
    entry: list[object] = [m.role, m.content]
    extra: dict[str, object] = {}
    if m.tool_calls:
        extra["tool_calls"] = [asdict(c) for c in m.tool_calls]
    if m.tool_results:
        extra["tool_results"] = [asdict(r) for r in m.tool_results]
    if m.provider_state:
        extra["provider_state"] = m.provider_state
    if extra:
        entry.append(extra)
    return entry


def request_key(model: str, request: LlmRequest, variant: str | None = None) -> str:
    payload: dict[str, object] = {
        "model": model,
        "messages": [_message(m) for m in request.messages],
        "schema": request.response_schema,
        "temperature": request.temperature,
        "tools": [[t.name, t.description, t.parameters] for t in request.tools],
    }
    if request.require_tool:
        payload["require_tool"] = True
    if variant is not None:
        payload["variant"] = variant
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


class CachedLlmAdapter:
    def __init__(
        self, inner: LlmPort, model: str, cache_dir: Path, variant: str | None = None
    ) -> None:
        self._inner = inner
        self._model = model
        self._variant = variant
        self._dir = cache_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self.hits = 0
        self.misses = 0

    def complete(self, request: LlmRequest) -> LlmResponse:
        path = self._dir / f"{request_key(self._model, request, self._variant)}.json"
        if path.exists() and not request.bypass_cache:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.hits += 1
            return LlmResponse(
                text=data["text"],
                model=data["model"],
                usage=LlmUsage(
                    data["input_tokens"], data["output_tokens"], data.get("thought_tokens", 0)
                ),
                cached=True,
                tool_calls=tuple(ToolCall(**c) for c in data.get("tool_calls", [])),
                provider_state=data.get("provider_state"),
                finish_reason=data.get("finish_reason"),
            )
        self.misses += 1
        response = self._inner.complete(request)
        if not response.text.strip() and not response.tool_calls:
            return response  # an empty answer must never poison the cache
        record = {
            "model": response.model,
            "text": response.text,
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
            "thought_tokens": response.usage.thought_tokens,
            "tool_calls": [asdict(c) for c in response.tool_calls],
            "provider_state": response.provider_state,
            "finish_reason": response.finish_reason,
        }
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(path)
        return response
