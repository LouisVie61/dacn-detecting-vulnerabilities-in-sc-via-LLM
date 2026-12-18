"""Cache layer wrapping the LLM: same model and same request return the earlier result.

Serves identical reruns of experiments and saves free tier quota. The key is the sha256 of
model, messages, schema, temperature. One JSON file per entry in the cache directory.
"""

import hashlib
import json
from pathlib import Path

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmPort,
    LlmRequest,
    LlmResponse,
    LlmUsage,
)


def request_key(model: str, request: LlmRequest) -> str:
    payload = {
        "model": model,
        "messages": [[m.role, m.content] for m in request.messages],
        "schema": request.response_schema,
        "temperature": request.temperature,
        "tools": [[t.name, t.description, t.parameters] for t in request.tools],
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


class CachedLlmAdapter:
    def __init__(self, inner: LlmPort, model: str, cache_dir: Path) -> None:
        self._inner = inner
        self._model = model
        self._dir = cache_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self.hits = 0
        self.misses = 0

    def complete(self, request: LlmRequest) -> LlmResponse:
        path = self._dir / f"{request_key(self._model, request)}.json"
        if path.exists() and not request.bypass_cache:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.hits += 1
            return LlmResponse(
                text=data["text"],
                model=data["model"],
                usage=LlmUsage(data["input_tokens"], data["output_tokens"]),
                cached=True,
            )
        self.misses += 1
        response = self._inner.complete(request)
        if not response.text.strip():
            return response  # an empty answer must never poison the cache
        record = {
            "model": response.model,
            "text": response.text,
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
        }
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(path)
        return response
