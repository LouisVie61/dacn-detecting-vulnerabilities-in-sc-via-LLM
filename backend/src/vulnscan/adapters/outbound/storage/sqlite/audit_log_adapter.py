"""Audit log on SQLite: triggers block UPDATE and DELETE; each row holds the previous row's hash.

The hash chain detects rows edited or deleted in the middle (even if triggers are removed). It
does not detect deletion of just the last rows; blocking that needs the latest hash kept elsewhere
(out of scope for v0).
"""

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from vulnscan.adapters.outbound.storage.sqlite.database import connect, migrate
from vulnscan.application.ports.outbound.storage.audit_log_port import AuditCheck, AuditEvent

GENESIS = "0" * 64


def row_digest(prev_hash: str, fields: Mapping[str, object]) -> str:
    canonical = json.dumps(fields, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def _fields(
    at: str, actor: str, action: str, target: str, sha: str | None, outcome: str, details: str
) -> dict[str, object]:
    return {
        "at": at,
        "actor": actor,
        "action": action,
        "target": target,
        "input_sha256": sha,
        "outcome": outcome,
        "details": details,
    }


class SqliteAuditLog:
    def __init__(self, path: Path) -> None:
        self._path = path
        migrate(path)

    def append(self, event: AuditEvent) -> None:
        details = json.dumps(dict(event.details), sort_keys=True, ensure_ascii=False)
        at = event.at.isoformat()
        with connect(self._path) as conn:
            last = conn.execute(
                "SELECT row_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev = last["row_hash"] if last else GENESIS
            fields = _fields(
                at,
                event.actor,
                event.action,
                event.target,
                event.input_sha256,
                event.outcome,
                details,
            )
            conn.execute(
                """INSERT INTO audit_events (at, actor, action, target, input_sha256, outcome,
                       details, prev_hash, row_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    at,
                    event.actor,
                    event.action,
                    event.target,
                    event.input_sha256,
                    event.outcome,
                    details,
                    prev,
                    row_digest(prev, fields),
                ),
            )

    def verify(self) -> AuditCheck:
        with connect(self._path) as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
        prev = GENESIS
        for row in rows:
            if row["prev_hash"] != prev:
                return AuditCheck(False, len(rows), f"Row {row['id']}: hash chain broken")
            fields = _fields(
                row["at"],
                row["actor"],
                row["action"],
                row["target"],
                row["input_sha256"],
                row["outcome"],
                row["details"],
            )
            if row_digest(prev, fields) != row["row_hash"]:
                return AuditCheck(False, len(rows), f"Row {row['id']}: content was modified")
            prev = row["row_hash"]
        return AuditCheck(True, len(rows))

    def recent(self, limit: int = 50) -> list[dict[str, object]]:
        with connect(self._path) as conn:
            rows = conn.execute(
                "SELECT id, at, actor, action, target, outcome, details FROM audit_events "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
