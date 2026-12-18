from collections.abc import Mapping
from typing import Protocol


class RunLogPort(Protocol):
    """Run log: enough to rerun identically and compute cost.

    Unlike the audit log: has the full prompt, response and tool versions; internal use only.
    """

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None: ...


class NoRunLog:
    """Writes nothing; used when a test needs no run log."""

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None:
        return None
