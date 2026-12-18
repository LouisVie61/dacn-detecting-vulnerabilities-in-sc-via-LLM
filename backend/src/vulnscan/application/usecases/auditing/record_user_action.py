"""Audit a user action that reaches no other use case, such as a refused request."""

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Literal

from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditAction,
    AuditEvent,
    AuditLogPort,
)


class RecordUserAction:
    def __init__(self, audit: AuditLogPort, clock: Callable[[], datetime] | None = None) -> None:
        self._audit = audit
        self._clock = clock or (lambda: datetime.now(UTC))

    def execute(
        self,
        actor: str,
        action: AuditAction,
        target: str,
        details: Mapping[str, str],
        outcome: Literal["ok", "error"] = "ok",
    ) -> None:
        self._audit.append(
            AuditEvent(
                at=self._clock(),
                actor=actor,
                action=action,
                target=target,
                outcome=outcome,
                details=dict(details),
            )
        )
