from collections.abc import Mapping
from typing import Literal, Protocol

from vulnscan.application.ports.outbound.storage.audit_log_port import AuditAction


class RecordUserActionPort(Protocol):
    def execute(
        self,
        actor: str,
        action: AuditAction,
        target: str,
        details: Mapping[str, str],
        outcome: Literal["ok", "error"] = "ok",
    ) -> None:
        """Audit a user action that no other use case records."""
        ...
