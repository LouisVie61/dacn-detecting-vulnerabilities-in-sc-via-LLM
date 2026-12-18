from typing import Any, Protocol


class GetScanReportPort(Protocol):
    def execute(self, scan_id: str, actor: str | None = None) -> dict[str, Any] | None: ...
