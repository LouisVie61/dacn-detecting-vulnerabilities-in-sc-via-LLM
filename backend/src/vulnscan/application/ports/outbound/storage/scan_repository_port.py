from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from vulnscan.domain.entities.scan_run import ScanRun


@dataclass(frozen=True, slots=True)
class ScanPage:
    items: tuple[ScanRun, ...]
    total: int
    page: int
    page_size: int


class ScanRepositoryPort(Protocol):
    """Scans, per-step state, results. Saved after every step so the UI can follow progress."""

    def save(self, run: ScanRun) -> None: ...

    def get(self, scan_id: str) -> ScanRun | None: ...

    def list(self, page: int, page_size: int, query: str = "") -> ScanPage:
        """Newest first; `query` filters by main file name."""
        ...

    def fail_unfinished(self, reason: str, at: datetime) -> int:
        """Mark every scan still `running` as `failed` (the process was stopped midway).

        Returns the number of scans marked.
        """
        ...
