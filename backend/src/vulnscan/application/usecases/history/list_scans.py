from vulnscan.application.ports.outbound.storage.scan_repository_port import (
    ScanPage,
    ScanRepositoryPort,
)

MAX_PAGE_SIZE = 100


class ListScans:
    def __init__(self, scans: ScanRepositoryPort) -> None:
        self._scans = scans

    def execute(self, page: int = 1, page_size: int = 10, query: str = "") -> ScanPage:
        page = max(1, page)
        page_size = min(max(1, page_size), MAX_PAGE_SIZE)
        return self._scans.list(page, page_size, query.strip())
