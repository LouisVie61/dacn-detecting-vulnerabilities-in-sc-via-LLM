"""Record every LLM call, successful or not: the full content goes to the run log, a hash
summary to the audit log (code and prompts stay out of the audit log).
"""

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict
from typing import Literal

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmMessage,
    LlmPort,
    LlmRequest,
    LlmResponse,
)

EventSink = Callable[[str, Mapping[str, object]], None]
# (outcome, details) of one call, for the audit log.
CallAudit = Callable[[Literal["ok", "error"], Mapping[str, str]], None]


def _digest(payload: object) -> str:
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def _message(m: LlmMessage) -> dict[str, object]:
    data: dict[str, object] = {"role": m.role, "content": m.content}
    if m.tool_calls:
        data["tool_calls"] = [asdict(c) for c in m.tool_calls]
    if m.tool_results:
        data["tool_results"] = [asdict(r) for r in m.tool_results]
    if m.provider_state:
        data["provider_state"] = m.provider_state
    return data


def request_sha256(request: LlmRequest) -> str:
    return _digest(
        {
            "messages": [_message(m) for m in request.messages],
            "response_schema": request.response_schema,
            "temperature": request.temperature,
            "tools": [asdict(t) for t in request.tools],
            "require_tool": request.require_tool,
        }
    )


def response_sha256(response: LlmResponse) -> str:
    return _digest(
        {
            "text": response.text,
            "tool_calls": [asdict(c) for c in response.tool_calls],
            "provider_state": response.provider_state,
        }
    )


class LlmTracer:
    """One per scan. Only the messages not logged before are written for each call; replaying
    them in order, from the start of their conversation, rebuilds the request."""

    def __init__(
        self,
        llm: LlmPort,
        emit: EventSink | None = None,
        audit: CallAudit | None = None,
        scan_id: str = "-",
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._llm = llm
        self._emit: EventSink = emit or (lambda _kind, _data: None)
        self._audit: CallAudit = audit or (lambda _outcome, _details: None)
        self._scan_id = scan_id
        self._monotonic = monotonic
        self._logged = 0

    def start_conversation(self) -> None:
        """The next request shares no message with the ones before."""
        self._logged = 0

    def complete(
        self, request: LlmRequest, *, turn: int, attempt: int, prompt_version: str
    ) -> LlmResponse:
        call_id = f"{self._scan_id}:{turn}:{attempt}"
        sha = request_sha256(request)
        first = self._logged == 0
        # A retry of the same request has no new message; show none rather than repeat all.
        new = [_message(m) for m in request.messages[self._logged :]]
        self._logged = len(request.messages)
        base: dict[str, object] = {
            "call_id": call_id,
            "turn": turn,
            "attempt": attempt,
            "prompt_version": prompt_version,
            "temperature": request.temperature,
            "request_sha256": sha,
        }
        sent = dict(base) | {
            "messages": new,
            "tools": [t.name for t in request.tools],
            "require_tool": request.require_tool,
        }
        if first:
            sent["tool_declarations"] = [asdict(t) for t in request.tools]
            sent["response_schema"] = dict(request.response_schema or {})
        self._emit("llm.request", sent)
        started = self._monotonic()
        try:
            response = self._llm.complete(request)
        except Exception as exc:
            errors = exc.provider_errors if isinstance(exc, LlmCallFailed) else ()
            # An empty answer is paid for: the run log must count its tokens too.
            spent: dict[str, object] = {}
            if isinstance(exc, LlmEmptyResponse):
                spent = {
                    "input_tokens": exc.usage.input_tokens,
                    "output_tokens": exc.usage.output_tokens,
                    "thought_tokens": exc.usage.thought_tokens,
                }
            self._emit(
                "llm.call",
                base
                | spent
                | {
                    "outcome": "error",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "provider_errors": list(errors),
                    "latency_ms": self._elapsed(started),
                },
            )
            self._audit(
                "error",
                self._details(call_id, prompt_version, sha) | {"error_type": type(exc).__name__},
            )
            raise
        answer = response_sha256(response)
        self._emit(
            "llm.call",
            base
            | {
                "outcome": "ok",
                "model": response.model,
                "messages": new,
                "response": response.text,
                "tool_calls": [asdict(c) for c in response.tool_calls],
                "provider_state": response.provider_state,
                "finish_reason": response.finish_reason,
                "response_sha256": answer,
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "thought_tokens": response.usage.thought_tokens,
                "cached": response.cached,
                "latency_ms": self._elapsed(started),
                "provider_errors": list(response.provider_errors),
            },
        )
        self._audit(
            "ok",
            self._details(call_id, prompt_version, sha)
            | {
                "model": response.model,
                "response_sha256": answer,
                "input_tokens": str(response.usage.input_tokens),
                "output_tokens": str(response.usage.output_tokens),
                "cached": str(response.cached).lower(),
            },
        )
        return response

    def _elapsed(self, started: float) -> int:
        return round((self._monotonic() - started) * 1000)

    @staticmethod
    def _details(call_id: str, prompt_version: str, sha: str) -> dict[str, str]:
        return {"call_id": call_id, "prompt_version": prompt_version, "request_sha256": sha}
