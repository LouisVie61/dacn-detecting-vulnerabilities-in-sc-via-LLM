from typing import Protocol

from vulnscan.application.ports.outbound.storage.audit_log_port import AuditCheck


class VerifyAuditLogPort(Protocol):
    def execute(self) -> AuditCheck: ...
