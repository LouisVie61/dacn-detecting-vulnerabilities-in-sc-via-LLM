from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal, Protocol

AuditAction = Literal[
    "scan.requested",
    "scan.completed",
    "scan.failed",
    "report.viewed",
    "report.exported",
    "input.deleted",
    "history.viewed",
    "request.rejected",
    "llm.called",
]


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One audit log line. Contains no source code, prompt or API key."""

    at: datetime
    actor: str
    action: AuditAction
    target: str
    input_sha256: str | None = None
    outcome: Literal["ok", "error"] = "ok"
    details: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AuditCheck:
    ok: bool
    events: int
    problem: str | None = None


class AuditLogPort(Protocol):
    def append(self, event: AuditEvent) -> None:
        """Append only: no edit, no delete."""
        ...

    def verify(self) -> AuditCheck:
        """Check whether audit log lines were edited or deleted (hash chain)."""
        ...
