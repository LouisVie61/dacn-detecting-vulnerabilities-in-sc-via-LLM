"""Run scans on a background thread of the web process itself (no Celery or Redis yet).

One thread by default: scans run one after another, avoiding parallel Slither runs and LLM calls
hitting the free tier limit. Scans queued or unfinished when the server stops are marked `failed` on
restart (`ScanRepositoryPort.fail_unfinished`). At most `MAX_PENDING` scans wait or run; more are
refused before anything is stored.
"""

import logging
import threading
from concurrent.futures import Executor, Future, ThreadPoolExecutor

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.ports.inbound.scan_contract_port import ScanContractPort
from vulnscan.domain.entities.scan_run import ScanRun

log = logging.getLogger(__name__)

MAX_PENDING = 10


class ScanQueueFull(Exception):
    pass


class ScanJobRunner:
    def __init__(self, scan: ScanContractPort, executor: Executor | None = None) -> None:
        self._scan = scan
        self._executor = executor or ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
        self._slots = threading.BoundedSemaphore(MAX_PENDING)

    def submit(self, request: ScanRequest) -> tuple[ScanRun, Future[ScanRun]]:
        """Save the scan right away (returned so the id is known), queue the scan work."""
        if not self._slots.acquire(blocking=False):
            raise ScanQueueFull(f"{MAX_PENDING} scans are already waiting; try again later")
        try:
            run = self._scan.submit(request)
            future = self._start(run, request)
        except BaseException:
            self._slots.release()
            raise
        future.add_done_callback(lambda _: self._slots.release())
        return run, future

    def _start(self, run: ScanRun, request: ScanRequest) -> Future[ScanRun]:
        try:
            return self._executor.submit(self._process, run, request)
        except Exception:
            # Stored already, so it must not be left looking like it is still running.
            self._scan.abandon(run, request, "The scan could not be queued")
            raise

    def _process(self, run: ScanRun, request: ScanRequest) -> ScanRun:
        try:
            return self._scan.process(run, request)
        except Exception:
            log.exception("Scan %s failed unexpectedly", run.id)
            raise

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
