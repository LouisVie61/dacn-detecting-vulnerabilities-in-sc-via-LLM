"""Read the report (JSON) of a scan, including while it is still running.

Writes no audit: the UI polls progress every second, so writing each time would bloat the audit log
without adding information. Downloading a report file goes through `ExportReport`, which audits.
"""

from typing import Any

from vulnscan.application.dto.scan_report import to_report_dict
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort


class GetScanReport:
    def __init__(self, scans: ScanRepositoryPort, debug: bool = False) -> None:
        self._scans = scans
        self._debug = debug

    def execute(self, scan_id: str) -> dict[str, Any] | None:
        run = self._scans.get(scan_id)
        return to_report_dict(run, debug=self._debug) if run else None
