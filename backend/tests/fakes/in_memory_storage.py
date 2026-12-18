"""In-memory versions of the storage ports."""

import copy
import threading
from datetime import datetime

from vulnscan.application.ports.outbound.storage.audit_log_port import AuditCheck, AuditEvent
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanPage
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus


class InMemoryArtifactStore:
    def __init__(self) -> None:
        self._blobs: dict[str, bytes] = {}

    def put(self, key: str, data: bytes) -> None:
        self._blobs[key] = data

    def get(self, key: str) -> bytes | None:
        return self._blobs.get(key)

    def keys(self) -> list[str]:
        return sorted(self._blobs)


class InMemoryAuditLog:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def append(self, event: AuditEvent) -> None:
        self._events.append(event)

    def verify(self) -> AuditCheck:
        """In memory nobody can tamper from outside the process: always valid."""
        return AuditCheck(ok=True, events=len(self._events))

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)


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
