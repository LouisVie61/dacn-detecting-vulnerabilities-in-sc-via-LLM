"""Keep LLM calls inside the provider's free-tier limits.

Sits between the cache and the real adapter, so cache hits cost nothing. Before a call it waits
until the last minute's calls and input tokens leave room (RPM, TPM); it refuses once today's
calls reach the usable daily limit (RPD). Every real call is recorded in the persistent budget.
When the provider says the day's quota is used up, the budget is marked exhausted so the batch
stops instead of failing sample after sample.
"""

import json
import threading
import time
from collections import deque
from collections.abc import Callable

from vulnbench.application.ports.outbound.quota_budget_port import (
    QuotaBudgetPort,
    QuotaLimits,
)
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmPort,
    LlmQuotaExhausted,
    LlmRequest,
    LlmResponse,
    LlmUsage,
)

_WINDOW_SECONDS = 60.0
_CHARS_PER_TOKEN = 4  # rough estimate before the call; the real count is recorded after


def estimate_tokens(request: LlmRequest) -> int:
    chars = sum(len(m.content) for m in request.messages)
    # Tool traffic is part of the input too: earlier calls, their results, the declarations.
    extra: list[object] = [t.parameters for t in request.tools]
    for m in request.messages:
        extra.extend(c.arguments for c in m.tool_calls)
        extra.extend(r.content for r in m.tool_results)
    chars += sum(len(json.dumps(item, default=str)) for item in extra)
    return chars // _CHARS_PER_TOKEN + 1


class BudgetedLlmAdapter:
    def __init__(
        self,
        inner: LlmPort,
        quota_key: str,  # model, or model@project
        budget: QuotaBudgetPort,
        limits: QuotaLimits,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._inner = inner
        self._key = quota_key
        self._budget = budget
        self._limits = limits
        self._sleep = sleep
        self._clock = clock
        self._window: deque[tuple[float, int]] = deque()
        self._lock = threading.Lock()

    def complete(self, request: LlmRequest) -> LlmResponse:
        usage = self._budget.today(self._key)
        if usage.exhausted:
            raise LlmQuotaExhausted(f"{self._key}: daily quota already used up today")
        rpd = self._limits.usable(self._limits.rpd)
        if rpd is not None and usage.calls >= rpd:
            self._budget.mark_exhausted(self._key)
            raise LlmQuotaExhausted(
                f"{self._key}: {usage.calls} calls today reached the usable daily limit {rpd}"
            )
        estimate = estimate_tokens(request)
        with self._lock:
            self._wait_for_room(estimate)
            try:
                response = self._inner.complete(request)
            except LlmCallFailed as exc:
                # Failed requests count against the quota too (assumed: counting high is safe).
                spent = exc.usage if isinstance(exc, LlmEmptyResponse) else LlmUsage()
                self._spend(spent, len(exc.provider_errors), estimate)
                if isinstance(exc, LlmQuotaExhausted):
                    self._budget.mark_exhausted(self._key)
                raise
            self._spend(response.usage, len(response.provider_errors) + 1, estimate)
        return response

    def _spend(self, usage: LlmUsage, requests: int, estimate: int) -> None:
        if not requests:
            return  # nothing reached the provider
        now = self._clock()
        self._window.append((now, usage.input_tokens or estimate))
        # The provider reports no usage for a failed request; the minute limit assumes it was
        # sized like this one. The day's token totals keep reported usage only.
        self._window.extend((now, estimate) for _ in range(requests - 1))
        self._budget.record(self._key, usage.input_tokens, usage.output_tokens, requests)

    def _wait_for_room(self, estimate: int) -> None:
        rpm = self._limits.usable(self._limits.rpm)
        tpm = self._limits.usable(self._limits.tpm)
        while True:
            now = self._clock()
            while self._window and now - self._window[0][0] >= _WINDOW_SECONDS:
                self._window.popleft()
            if not self._window:
                return
            calls_full = rpm is not None and len(self._window) >= rpm
            used = sum(t for _, t in self._window)
            tokens_full = tpm is not None and used + estimate > tpm
            if not (calls_full or tokens_full):
                return
            self._sleep(self._window[0][0] + _WINDOW_SECONDS - now + 0.5)
