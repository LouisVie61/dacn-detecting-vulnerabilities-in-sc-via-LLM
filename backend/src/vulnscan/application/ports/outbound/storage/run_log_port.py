from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol


class RunLogPort(Protocol):
    """Run log: enough to rerun identically and compute cost.

    Unlike the audit log: has the full prompt, response and tool versions; internal use only.
    """

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None: ...


@dataclass(frozen=True, slots=True)
class RunEvent:
    kind: str
    data: Mapping[str, object]


class RunLogReaderPort(Protocol):
    def events(self, scan_id: str) -> Sequence[RunEvent]:
        """Events of one scan in the order recorded; empty when there is no log."""
        ...


class NoRunLog:
    """Writes nothing; used when a test needs no run log."""

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None:
        return None
