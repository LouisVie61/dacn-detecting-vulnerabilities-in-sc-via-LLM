"""Send each run log event to several sinks, in order."""

from collections.abc import Mapping

from vulnscan.application.ports.outbound.storage.run_log_port import RunLogPort


class FanOutRunLog:
    def __init__(self, *sinks: RunLogPort) -> None:
        self._sinks = sinks

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None:
        for sink in self._sinks:
            sink.record(scan_id, kind, data)
