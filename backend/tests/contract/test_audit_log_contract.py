import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vulnscan.adapters.outbound.storage.in_memory.audit_log_adapter import InMemoryAuditLog
from vulnscan.adapters.outbound.storage.sqlite.audit_log_adapter import SqliteAuditLog
from vulnscan.application.ports.outbound.storage.audit_log_port import (
    AuditAction,
    AuditEvent,
    AuditLogPort,
)

T0 = datetime(2026, 11, 15, tzinfo=UTC)


def _event(target: str, action: AuditAction = "scan.requested") -> AuditEvent:
    return AuditEvent(
        at=T0,
        actor="local",
        action=action,
        target=target,
        input_sha256="h",
        details={"config": "C1"},
    )


@pytest.fixture(params=["in_memory", "sqlite"])
def audit(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[AuditLogPort]:
    yield InMemoryAuditLog() if request.param == "in_memory" else SqliteAuditLog(tmp_path / "db")


def test_append_then_verify(audit: AuditLogPort) -> None:
    assert audit.verify().ok
    for i in range(3):
        audit.append(_event(f"s{i}"))
    check = audit.verify()
    assert check.ok
    assert check.events == 3


# ---- SQLite only: append-only, and detects tampering ----


def _sqlite_with_events(tmp_path: Path, n: int = 3) -> tuple[SqliteAuditLog, Path]:
    path = tmp_path / "db"
    log = SqliteAuditLog(path)
    for i in range(n):
        log.append(_event(f"s{i}"))
    return log, path


def test_sqlite_blocks_update_and_delete(tmp_path: Path) -> None:
    _, path = _sqlite_with_events(tmp_path)
    conn = sqlite3.connect(path)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_events SET actor = 'x' WHERE id = 1")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_events WHERE id = 1")
    conn.close()


def _tamper(path: Path, statement: str) -> None:
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("DROP TRIGGER audit_events_no_update")
    conn.execute("DROP TRIGGER audit_events_no_delete")
    conn.execute(statement)
    conn.close()


def test_sqlite_detects_edited_row_even_without_triggers(tmp_path: Path) -> None:
    log, path = _sqlite_with_events(tmp_path)
    _tamper(path, "UPDATE audit_events SET outcome = 'error' WHERE id = 2")
    check = log.verify()
    assert not check.ok
    assert check.problem == "Row 2: content was modified"


def test_sqlite_detects_deleted_middle_row(tmp_path: Path) -> None:
    log, path = _sqlite_with_events(tmp_path)
    _tamper(path, "DELETE FROM audit_events WHERE id = 2")
    check = log.verify()
    assert not check.ok
    assert check.problem == "Row 3: hash chain broken"
