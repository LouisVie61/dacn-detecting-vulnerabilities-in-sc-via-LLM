"""Print each user and scan action as it is audited. Storage stays with the wrapped log."""

from vulnscan.adapters.outbound.trace.terminal_writer import TerminalWriter
from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditCheck,
    AuditEvent,
    AuditLogPort,
)

# Already shown, in full, by the run trace.
_NOT_PRINTED = {"llm.called"}


class PrintingAuditLog:
    def __init__(self, inner: AuditLogPort, writer: TerminalWriter) -> None:
        self._inner = inner
        self._writer = writer

    def append(self, event: AuditEvent) -> None:
        self._inner.append(event)
        if event.action in _NOT_PRINTED:
            return
        details = " ".join(f"{k}={v}" for k, v in event.details.items())
        outcome = "" if event.outcome == "ok" else f" outcome={event.outcome}"
        self._writer.write(
            f"{event.at.astimezone():%H:%M:%S} [audit] {event.actor} {event.action} "
            f"target={event.target}{outcome} {details}".rstrip()
        )

    def verify(self) -> AuditCheck:
        return self._inner.verify()
