from vulnscan.application.ports.outbound.storage.audit_log_port import AuditCheck, AuditEvent


class InMemoryAuditLog:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def append(self, event: AuditEvent) -> None:
        self._events.append(event)

    def verify(self) -> AuditCheck:
        """In memory nobody can tamper from outside the process: always valid."""
        return AuditCheck(ok=True, events=len(self._events))

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)
