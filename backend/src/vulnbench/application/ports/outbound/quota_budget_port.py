from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class QuotaLimits:
    """Provider limits for one model (None: unknown, not enforced). Only `safety` of each limit
    is used, leaving a margin for calls made outside this process and for counting drift."""

    rpm: int | None = None
    tpm: int | None = None
    rpd: int | None = None
    safety: float = 0.8

    def usable(self, limit: int | None) -> int | None:
        if limit is None:
            return None
        return max(1, int(limit * self.safety))


@dataclass(frozen=True, slots=True)
class QuotaUsage:
    """Requests sent to the provider (resends in, cache hits out) on one model's quota day."""

    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    exhausted: bool = False


class QuotaBudgetPort(Protocol):
    """Daily usage per model, kept across processes. The adapter decides when a quota day
    starts (Gemini: midnight Pacific time)."""

    def today(self, model: str) -> QuotaUsage: ...

    def record(self, model: str, input_tokens: int, output_tokens: int, requests: int = 1) -> None:
        """`requests` counts every one sent to the provider, failed ones included."""
        ...

    def mark_exhausted(self, model: str) -> None:
        """The provider refused for the day; no more calls until the next quota day."""
        ...
