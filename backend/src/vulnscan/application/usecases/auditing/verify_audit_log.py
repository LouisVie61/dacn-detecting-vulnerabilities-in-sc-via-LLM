from vulnscan.application.ports.outbound.storage.audit_log_port import AuditCheck, AuditLogPort


class VerifyAuditLog:
    def __init__(self, audit: AuditLogPort) -> None:
        self._audit = audit

    def execute(self) -> AuditCheck:
        return self._audit.verify()
