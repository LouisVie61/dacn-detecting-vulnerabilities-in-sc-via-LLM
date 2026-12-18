"""Scan store on SQLite. Source lives in the blob store, not here: the table keeps only
a list of paths; on read, contents are reloaded via `source_loader(input_hash, path)`.
"""

import json
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from sqlite3 import Connection, Row

from vulnscan.adapters.outbound.storage.sqlite import scan_codec as codec
from vulnscan.adapters.outbound.storage.sqlite.database import connect, migrate
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanPage
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.value_objects.scanning.step_record import ScanStep, StepRecord, StepStatus
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

SourceLoader = Callable[[str, str], str | None]


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


class SqliteScanRepository:
    def __init__(self, path: Path, source_loader: SourceLoader | None = None) -> None:
        self._path = path
        self._load_source = source_loader
        migrate(path)

    def save(self, run: ScanRun) -> None:
        summary: dict[str, int] = {}
        for f in run.main_findings:
            summary[f.severity.value] = summary.get(f.severity.value, 0) + 1
        with connect(self._path) as conn:
            conn.execute(
                """INSERT INTO scans (id, config, status, main_path, input_hash, created_at,
                       finished_at, failure_reason, compilation, findings, ungrounded,
                       source_paths, summary)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (id) DO UPDATE SET
                       status = excluded.status, finished_at = excluded.finished_at,
                       failure_reason = excluded.failure_reason,
                       compilation = excluded.compilation, findings = excluded.findings,
                       ungrounded = excluded.ungrounded, summary = excluded.summary""",
                (
                    run.id,
                    run.config,
                    run.status.value,
                    run.main_path,
                    run.input_hash,
                    _iso(run.created_at),
                    _iso(run.finished_at),
                    run.failure_reason,
                    json.dumps(codec.compilation_to_dict(run.compilation))
                    if run.compilation
                    else None,
                    json.dumps([codec.finding_to_dict(f) for f in run.findings]),
                    json.dumps([codec.ungrounded_to_dict(u) for u in run.ungrounded]),
                    json.dumps([s.path for s in run.sources]),
                    json.dumps(summary),
                ),
            )
            conn.executemany(
                """INSERT INTO scan_steps (scan_id, step, position, status, started_at,
                       finished_at, detail)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (scan_id, step) DO UPDATE SET
                       status = excluded.status, started_at = excluded.started_at,
                       finished_at = excluded.finished_at, detail = excluded.detail""",
                [
                    (
                        run.id,
                        r.step.value,
                        position,
                        r.status.value,
                        _iso(r.started_at),
                        _iso(r.finished_at),
                        r.detail,
                    )
                    for position, r in enumerate(run.steps.values())
                ],
            )

    def get(self, scan_id: str) -> ScanRun | None:
        with connect(self._path) as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            return self._to_run(conn, row) if row else None

    def list(self, page: int, page_size: int, query: str = "") -> ScanPage:
        pattern = f"%{query.lower()}%"
        with connect(self._path) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE lower(main_path) LIKE ?", (pattern,)
            ).fetchone()[0]
            rows = conn.execute(
                """SELECT * FROM scans WHERE lower(main_path) LIKE ?
                   ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
                (pattern, page_size, (page - 1) * page_size),
            ).fetchall()
            items = tuple(self._to_run(conn, r) for r in rows)
        return ScanPage(items=items, total=total, page=page, page_size=page_size)

    def fail_unfinished(self, reason: str, at: datetime) -> int:
        with connect(self._path) as conn:
            ids = [
                r["id"] for r in conn.execute("SELECT id FROM scans WHERE status = ?", ("running",))
            ]
        for scan_id in ids:
            run = self.get(scan_id)
            if run is not None:
                run.abort(at, reason)
                self.save(run)
        return len(ids)

    def _to_run(self, conn: Connection, row: Row) -> ScanRun:
        steps: dict[ScanStep, StepRecord] = {}
        for s in conn.execute(
            "SELECT * FROM scan_steps WHERE scan_id = ? ORDER BY position", (row["id"],)
        ):
            step = ScanStep(s["step"])
            steps[step] = StepRecord(
                step=step,
                status=StepStatus(s["status"]),
                started_at=_dt(s["started_at"]),
                finished_at=_dt(s["finished_at"]),
                detail=s["detail"],
            )
        for step in ScanStep:
            steps.setdefault(step, StepRecord(step=step))
        created_at = _dt(row["created_at"])
        assert created_at is not None
        return ScanRun(
            id=row["id"],
            config=row["config"],
            input_hash=row["input_hash"],
            main_path=row["main_path"],
            created_at=created_at,
            status=ScanStatus(row["status"]),
            steps={s: steps[s] for s in ScanStep},
            compilation=codec.compilation_from_dict(json.loads(row["compilation"]))
            if row["compilation"]
            else None,
            findings=[codec.finding_from_dict(d) for d in json.loads(row["findings"])],
            ungrounded=[codec.ungrounded_from_dict(d) for d in json.loads(row["ungrounded"])],
            finished_at=_dt(row["finished_at"]),
            failure_reason=row["failure_reason"],
            sources=self._sources(row["input_hash"], json.loads(row["source_paths"])),
        )

    def _sources(self, input_hash: str, paths: Sequence[str]) -> tuple[SourceFile, ...]:
        if self._load_source is None:
            return ()
        files: list[SourceFile] = []
        for path in paths:
            content = self._load_source(input_hash, path)
            if content is not None:
                files.append(SourceFile(path, content))
        return tuple(files)
