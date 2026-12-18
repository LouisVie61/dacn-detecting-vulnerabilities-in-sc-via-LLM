"""Benchmark progress and LLM quota usage, in their own SQLite file (separate from scans).

Quota days follow Gemini: requests-per-day limits reset at midnight Pacific time (checked on
the Gemini API rate-limits page, 2026-11-15). Pacific time is computed from US daylight-saving
rules so no time-zone database is needed (none ships with Python on Windows).
"""

import sqlite3
from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path

from vulnbench.adapters.outbound.storage.sqlite_connection import connect
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkRunInfo,
    SampleCheckpoint,
    SampleState,
)
from vulnbench.application.ports.outbound.quota_budget_port import QuotaUsage

_SCHEMA = """
CREATE TABLE IF NOT EXISTS benchmark_runs (
    run_name          TEXT PRIMARY KEY,
    manifest          TEXT NOT NULL,
    manifest_sha256   TEXT NOT NULL,
    config            TEXT NOT NULL,
    model             TEXT NOT NULL,
    split             TEXT NOT NULL,
    variance_only     INTEGER NOT NULL,
    bypass_llm_cache  INTEGER NOT NULL,
    created_at        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS benchmark_samples (
    run_name       TEXT NOT NULL REFERENCES benchmark_runs (run_name),
    sample_id      TEXT NOT NULL,
    state          TEXT NOT NULL,
    scan_id        TEXT,
    attempts       INTEGER NOT NULL,
    error          TEXT,
    llm_calls      INTEGER NOT NULL,
    input_tokens   INTEGER NOT NULL,
    output_tokens  INTEGER NOT NULL,
    seconds        REAL NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (run_name, sample_id)
);
CREATE TABLE IF NOT EXISTS llm_quota_days (
    model          TEXT NOT NULL,
    quota_day      TEXT NOT NULL,
    calls          INTEGER NOT NULL,
    input_tokens   INTEGER NOT NULL,
    output_tokens  INTEGER NOT NULL,
    exhausted      INTEGER NOT NULL,
    PRIMARY KEY (model, quota_day)
);
"""


def _nth_sunday(year: int, month: int, n: int) -> date:
    first = date(year, month, 1)
    return first + timedelta(days=(6 - first.weekday()) % 7 + 7 * (n - 1))


def pacific_date(moment: datetime) -> date:
    """Calendar date in US Pacific time. DST: 2nd Sunday of March 02:00 PST to 1st Sunday of
    November 02:00 PDT (10:00 and 09:00 UTC)."""
    utc = moment.astimezone(UTC)
    starts = datetime.combine(_nth_sunday(utc.year, 3, 2), time(10), UTC)
    ends = datetime.combine(_nth_sunday(utc.year, 11, 1), time(9), UTC)
    offset = -7 if starts <= utc < ends else -8
    return (utc + timedelta(hours=offset)).date()


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _migrate(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA)
    finally:
        conn.close()


class SqliteBenchmarkCheckpoints:
    def __init__(self, path: Path) -> None:
        self._path = path
        _migrate(path)

    def get_run(self, run_name: str) -> BenchmarkRunInfo | None:
        with connect(self._path) as conn:
            row = conn.execute(
                "SELECT * FROM benchmark_runs WHERE run_name = ?", (run_name,)
            ).fetchone()
        if row is None:
            return None
        return BenchmarkRunInfo(
            run_name=row["run_name"],
            manifest=row["manifest"],
            manifest_sha256=row["manifest_sha256"],
            config=row["config"],
            model=row["model"],
            split=row["split"],
            variance_only=bool(row["variance_only"]),
            bypass_llm_cache=bool(row["bypass_llm_cache"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def save_run(self, info: BenchmarkRunInfo) -> None:
        with connect(self._path) as conn:
            conn.execute(
                "INSERT INTO benchmark_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    info.run_name,
                    info.manifest,
                    info.manifest_sha256,
                    info.config,
                    info.model,
                    info.split,
                    int(info.variance_only),
                    int(info.bypass_llm_cache),
                    info.created_at.isoformat(),
                ),
            )

    def get(self, run_name: str, sample_id: str) -> SampleCheckpoint | None:
        with connect(self._path) as conn:
            row = conn.execute(
                "SELECT * FROM benchmark_samples WHERE run_name = ? AND sample_id = ?",
                (run_name, sample_id),
            ).fetchone()
        return _checkpoint(row) if row is not None else None

    def save(self, checkpoint: SampleCheckpoint) -> None:
        c = checkpoint
        with connect(self._path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO benchmark_samples VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    c.run_name,
                    c.sample_id,
                    c.state.value,
                    c.scan_id,
                    c.attempts,
                    c.error,
                    c.llm_calls,
                    c.input_tokens,
                    c.output_tokens,
                    c.seconds,
                    c.updated_at.isoformat(),
                ),
            )

    def list(self, run_name: str) -> tuple[SampleCheckpoint, ...]:
        with connect(self._path) as conn:
            rows = conn.execute(
                "SELECT * FROM benchmark_samples WHERE run_name = ? ORDER BY sample_id",
                (run_name,),
            ).fetchall()
        return tuple(_checkpoint(r) for r in rows)


def _checkpoint(row: sqlite3.Row) -> SampleCheckpoint:
    return SampleCheckpoint(
        run_name=row["run_name"],
        sample_id=row["sample_id"],
        state=SampleState(row["state"]),
        scan_id=row["scan_id"],
        attempts=row["attempts"],
        error=row["error"],
        llm_calls=row["llm_calls"],
        input_tokens=row["input_tokens"],
        output_tokens=row["output_tokens"],
        seconds=row["seconds"],
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


class SqliteQuotaBudget:
    def __init__(self, path: Path, clock: Callable[[], datetime] | None = None) -> None:
        self._path = path
        self._clock = clock or _utc_now
        _migrate(path)

    def _day(self) -> str:
        return pacific_date(self._clock()).isoformat()

    def today(self, model: str) -> QuotaUsage:
        with connect(self._path) as conn:
            row = conn.execute(
                "SELECT * FROM llm_quota_days WHERE model = ? AND quota_day = ?",
                (model, self._day()),
            ).fetchone()
        if row is None:
            return QuotaUsage()
        return QuotaUsage(
            calls=row["calls"],
            input_tokens=row["input_tokens"],
            output_tokens=row["output_tokens"],
            exhausted=bool(row["exhausted"]),
        )

    def record(self, model: str, input_tokens: int, output_tokens: int, requests: int = 1) -> None:
        with connect(self._path) as conn:
            conn.execute(
                "INSERT INTO llm_quota_days VALUES (?, ?, ?, ?, ?, 0) "
                "ON CONFLICT (model, quota_day) DO UPDATE SET calls = calls + excluded.calls, "
                "input_tokens = input_tokens + excluded.input_tokens, "
                "output_tokens = output_tokens + excluded.output_tokens",
                (model, self._day(), requests, input_tokens, output_tokens),
            )

    def mark_exhausted(self, model: str) -> None:
        with connect(self._path) as conn:
            conn.execute(
                "INSERT INTO llm_quota_days VALUES (?, ?, 0, 0, 0, 1) "
                "ON CONFLICT (model, quota_day) DO UPDATE SET exhausted = 1",
                (model, self._day()),
            )
