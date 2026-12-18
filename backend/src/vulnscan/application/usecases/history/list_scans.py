"""List saved scans. When a user asked (`actor` given), the view is audited."""

from collections.abc import Callable
from datetime import UTC, datetime

from vulnscan.application.ports.outbound.storage.audit_log_port import AuditEvent, AuditLogPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import (
    ScanPage,
    ScanRepositoryPort,
)

MAX_PAGE_SIZE = 100


class ListScans:
    def __init__(
        self,
        scans: ScanRepositoryPort,
        audit: AuditLogPort | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._scans = scans
        self._audit = audit
        self._clock = clock or (lambda: datetime.now(UTC))

    def execute(
        self, page: int = 1, page_size: int = 10, query: str = "", actor: str | None = None
    ) -> ScanPage:
        page = max(1, page)
        page_size = min(max(1, page_size), MAX_PAGE_SIZE)
        result = self._scans.list(page, page_size, query.strip())
        if actor is not None and self._audit is not None:
            self._audit.append(
                AuditEvent(
                    at=self._clock(),
                    actor=actor,
                    action="history.viewed",
                    target="history",
                    details={"page": str(page), "query": query.strip()[:100]},
                )
            )
        return result
