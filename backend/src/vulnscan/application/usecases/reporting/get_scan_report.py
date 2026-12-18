"""Read the report (JSON) of a scan, including while it is still running.

A user viewing a finished report (`actor` given) is audited. Reads while the scan is running are
not: the UI polls progress every second, which would bloat the audit log without adding
information. Downloading a report file goes through `ExportReport`, which audits.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from vulnscan.application.dto.scan_report import to_report_dict
from vulnscan.application.ports.outbound.storage.audit_log_port import AuditEvent, AuditLogPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.domain.entities.scan_run import ScanStatus


class GetScanReport:
    def __init__(
        self,
        scans: ScanRepositoryPort,
        debug: bool = False,
        audit: AuditLogPort | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._scans = scans
        self._debug = debug
        self._audit = audit
        self._clock = clock or (lambda: datetime.now(UTC))

    def execute(self, scan_id: str, actor: str | None = None) -> dict[str, Any] | None:
        run = self._scans.get(scan_id)
        if run is None:
            return None
        if actor is not None and self._audit is not None and run.status is not ScanStatus.RUNNING:
            self._audit.append(
                AuditEvent(
                    at=self._clock(),
                    actor=actor,
                    action="report.viewed",
                    target=run.id,
                    input_sha256=run.input_hash,
                )
            )
        return to_report_dict(run, debug=self._debug)
