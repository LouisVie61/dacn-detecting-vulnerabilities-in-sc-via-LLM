from typing import Any, Protocol


class GetScanReportPort(Protocol):
    def execute(self, scan_id: str) -> dict[str, Any] | None: ...
