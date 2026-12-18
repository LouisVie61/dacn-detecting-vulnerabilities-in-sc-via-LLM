"""Open a connection and create tables. Schema version is stored in `PRAGMA user_version`."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1

_SCHEMA_V1 = """
CREATE TABLE scans (
    id              TEXT PRIMARY KEY,
    config          TEXT NOT NULL,
    status          TEXT NOT NULL,
    main_path       TEXT NOT NULL,
    input_hash      TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    finished_at     TEXT,
    failure_reason  TEXT,
    compilation     TEXT,
    findings        TEXT NOT NULL,
    ungrounded      TEXT NOT NULL,
    source_paths    TEXT NOT NULL,
    summary         TEXT NOT NULL
);
CREATE INDEX scans_by_created ON scans (created_at DESC, id DESC);
CREATE INDEX scans_by_status ON scans (status);

CREATE TABLE scan_steps (
    scan_id      TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    step         TEXT NOT NULL,
    position     INTEGER NOT NULL,
    status       TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT,
    detail       TEXT NOT NULL,
    PRIMARY KEY (scan_id, step)
);

CREATE TABLE audit_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    at            TEXT NOT NULL,
    actor         TEXT NOT NULL,
    action        TEXT NOT NULL,
    target        TEXT NOT NULL,
    input_sha256  TEXT,
    outcome       TEXT NOT NULL,
    details       TEXT NOT NULL,
    prev_hash     TEXT NOT NULL,
    row_hash      TEXT NOT NULL
);
CREATE INDEX audit_by_target ON audit_events (target);
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only, no edits'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only, no deletes'); END;
"""


@contextmanager
def connect(path: Path) -> Iterator[sqlite3.Connection]:
    """One connection per operation; auto commit or rollback. Safe to call from many threads."""
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def migrate(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"DB version {version} is newer than supported {SCHEMA_VERSION}")
        if version < 1:
            conn.executescript(
                "BEGIN;" + _SCHEMA_V1 + f"PRAGMA user_version = {SCHEMA_VERSION};COMMIT;"
            )
    finally:
        conn.close()
