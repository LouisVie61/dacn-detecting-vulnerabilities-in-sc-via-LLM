from typing import Protocol

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.domain.entities.scan_run import ScanRun


class ScanContractPort(Protocol):
    """Common entry point for CLI and web.

    CLI calls `execute` (accept and scan immediately). Web calls `submit` to get the scan id right
    away, then calls `process` in a background job.
    """

    def execute(self, request: ScanRequest) -> ScanRun: ...

    def submit(self, request: ScanRequest) -> ScanRun: ...

    def process(self, run: ScanRun, request: ScanRequest) -> ScanRun: ...
