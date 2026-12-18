"""Run scans on a background thread of the web process itself (no Celery or Redis yet).

One thread by default: scans run one after another, avoiding parallel Slither runs and LLM calls
hitting the free tier limit. Scans queued or unfinished when the server stops are marked `failed` on
restart (`ScanRepositoryPort.fail_unfinished`).
"""

import logging
from concurrent.futures import Executor, Future, ThreadPoolExecutor

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.ports.inbound.scan_contract_port import ScanContractPort
from vulnscan.domain.entities.scan_run import ScanRun

log = logging.getLogger(__name__)


class ScanJobRunner:
    def __init__(self, scan: ScanContractPort, executor: Executor | None = None) -> None:
        self._scan = scan
        self._executor = executor or ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")

    def submit(self, request: ScanRequest) -> tuple[ScanRun, Future[ScanRun]]:
        """Save the scan right away (returned so the id is known), queue the scan work."""
        run = self._scan.submit(request)
        future = self._executor.submit(self._process, run, request)
        return run, future

    def _process(self, run: ScanRun, request: ScanRequest) -> ScanRun:
        try:
            return self._scan.process(run, request)
        except Exception:
            log.exception("Scan %s failed unexpectedly", run.id)
            raise

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
