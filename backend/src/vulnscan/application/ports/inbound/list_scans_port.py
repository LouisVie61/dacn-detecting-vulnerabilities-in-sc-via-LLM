from typing import Protocol

from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanPage


class ListScansPort(Protocol):
    def execute(
        self, page: int = 1, page_size: int = 10, query: str = "", actor: str | None = None
    ) -> ScanPage: ...
