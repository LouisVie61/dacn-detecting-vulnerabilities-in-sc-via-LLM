import copy
import threading
from datetime import datetime

from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanPage
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus


class InMemoryScanRepository:
    """Store a copy so later changes by the use case do not leak into the store before `save`."""

    def __init__(self) -> None:
        self._runs: dict[str, ScanRun] = {}
        self._lock = threading.Lock()

    def save(self, run: ScanRun) -> None:
        with self._lock:
            self._runs[run.id] = copy.deepcopy(run)

    def get(self, scan_id: str) -> ScanRun | None:
        with self._lock:
            run = self._runs.get(scan_id)
            return copy.deepcopy(run) if run else None

    def list(self, page: int, page_size: int, query: str = "") -> ScanPage:
        with self._lock:
            runs = [r for r in self._runs.values() if query.lower() in r.main_path.lower()]
        runs.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        start = (page - 1) * page_size
        items = tuple(copy.deepcopy(r) for r in runs[start : start + page_size])
        return ScanPage(items=items, total=len(runs), page=page, page_size=page_size)

    def fail_unfinished(self, reason: str, at: datetime) -> int:
        with self._lock:
            unfinished = [r for r in self._runs.values() if r.status is ScanStatus.RUNNING]
            for run in unfinished:
                run.abort(at, reason)
        return len(unfinished)
