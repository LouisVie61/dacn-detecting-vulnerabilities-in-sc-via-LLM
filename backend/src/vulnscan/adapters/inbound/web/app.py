"""FastAPI: the 4 endpoints of the web API.

    POST /api/scans                       accepts files (multipart), returns 202 with the scan id
    GET  /api/scans?page=&q=              history, paginated
    GET  /api/scans/{id}                  per-step status and report (UI polls every second)
    GET  /api/scans/{id}/export?format=   download report as json, md, html (audited)

Code pasted into the editor is sent as one file. A folder sends several files with `paths`
(relative paths, same order as `files`).
"""

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from vulnscan.adapters.inbound.web import schemas
from vulnscan.adapters.inbound.web.job_runner import ScanJobRunner, ScanQueueFull
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.ports.inbound.export_report_port import ExportReportPort
from vulnscan.application.ports.inbound.get_scan_report_port import GetScanReportPort
from vulnscan.application.ports.inbound.list_scans_port import ListScansPort
from vulnscan.application.ports.inbound.record_user_action_port import RecordUserActionPort
from vulnscan.domain.entities.scan_run import ScanStatus
from vulnscan.domain.errors import DomainError
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

MAX_FILES = 200
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 5_000_000
ACTOR = "web"

_MEDIA = {"json": "application/json", "md": "text/markdown", "html": "text/html"}


@dataclass(frozen=True)
class WebServices:
    runner: ScanJobRunner
    report: GetScanReportPort
    export: ExportReportPort
    history: ListScansPort
    actions: RecordUserActionPort


def _clean_path(raw: str) -> str:
    path = raw.replace("\\", "/").strip()
    while path.startswith(("./", "/")):
        path = path[2:] if path.startswith("./") else path[1:]
    return str(PurePosixPath(path)) if path else ""


def _check_scan_id(scan_id: str) -> None:
    if not (scan_id.isalnum() and len(scan_id) <= 64):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such scan")


async def _read_sources(files: list[UploadFile], paths: list[str] | None) -> tuple[SourceFile, ...]:
    if not files:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No files")
    if len(files) > MAX_FILES:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE, f"At most {MAX_FILES} files per scan"
        )
    if paths is not None and len(paths) != len(files):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "`paths` count must equal `files` count")
    sources: list[SourceFile] = []
    total = 0
    for i, upload in enumerate(files):
        path = _clean_path(paths[i] if paths else upload.filename or "")
        if not path.lower().endswith(".sol"):
            continue  # a folder may include README, images...: skip them, no error
        data = await upload.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise HTTPException(
                status.HTTP_413_CONTENT_TOO_LARGE, f"{path} exceeds {MAX_FILE_BYTES:,} bytes"
            )
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise HTTPException(
                status.HTTP_413_CONTENT_TOO_LARGE, f"Total size exceeds {MAX_TOTAL_BYTES:,} bytes"
            )
        try:
            sources.append(SourceFile(path, data.decode("utf-8")))
        except UnicodeDecodeError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"{path} is not UTF-8 text") from exc
    if not sources:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No .sol files")
    return tuple(sources)


def _serve_frontend(app: FastAPI, static_dir: Path) -> None:
    """Serve the React build. Paths that are not files (`/history`, `/scan/<id>`) return
    `index.html` for the browser-side router to handle; unknown `/api/...` still returns 404."""
    root = static_dir.resolve()
    if (root / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=root / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such endpoint")
        candidate = (root / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(root):
            return FileResponse(candidate)
        return FileResponse(root / "index.html")


def _audit_refusals(app: FastAPI, actions: RecordUserActionPort) -> None:
    """Every refused API request is audited (method, path, status and a short reason, never the
    uploaded content), then answered as FastAPI would. Pages and static files are not."""

    def record(request: Request, code: int, reason: str) -> None:
        if not request.url.path.startswith("/api/"):
            return
        actions.execute(
            ACTOR,
            "request.rejected",
            request.url.path[:200],
            {"method": request.method, "status": str(code), "reason": reason[:200]},
            outcome="error",
        )

    @app.exception_handler(StarletteHTTPException)
    async def refused(request: Request, exc: StarletteHTTPException) -> Response:
        if 400 <= exc.status_code < 500:
            record(request, exc.status_code, str(exc.detail))
        return await http_exception_handler(request, exc)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> Response:
        fields = ", ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['type']}" for e in exc.errors()
        )
        record(request, 422, f"invalid request ({fields})")
        return await request_validation_exception_handler(request, exc)


def create_app(
    services: WebServices,
    cors_origins: list[str] | None = None,
    static_dir: Path | None = None,
) -> FastAPI:
    app = FastAPI(
        title="VulnScan API",
        version="0.1.0",
        summary="Detect vulnerabilities in Solidity smart contracts",
    )
    if cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_methods=["GET", "POST"],
            allow_headers=["*"],
            expose_headers=["Content-Disposition"],
        )

    _audit_refusals(app, services.actions)

    @app.post(
        "/api/scans",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=schemas.ScanCreated,
        summary="Accept code and start scanning",
    )
    async def create_scan(
        files: Annotated[
            list[UploadFile], File(description=".sol files, several when scanning a folder")
        ],
        paths: Annotated[
            list[str] | None, Form(description="Relative paths, same order as files")
        ] = None,
        main: Annotated[
            str | None, Form(description="Main file, required when there are several files")
        ] = None,
        config: Annotated[
            Literal["C0", "C2a-v2"],
            Form(description="How to scan. The web UI sends none and gets C2a-v2"),
        ] = "C2a-v2",
    ) -> schemas.ScanCreated:
        sources = await _read_sources(files, paths)
        if main is not None:
            main_path = _clean_path(main)
        elif len(sources) == 1:
            main_path = sources[0].path
        else:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Several files: choose the main file (`main`)"
            )
        # A user rescanning wants a new answer, not the cached one. The cache is still written;
        # it serves reruns of experiments (CLI and benchmark).
        request = ScanRequest(
            sources, main_path, ScanConfig(config), actor=ACTOR, bypass_llm_cache=True
        )
        try:
            run, _ = services.runner.submit(request)
        except DomainError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except ScanQueueFull as exc:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(exc)) from exc
        return schemas.ScanCreated(
            id=run.id,
            status=run.status.value,
            main_file=run.main_path,
            files=[s.path for s in sources],
        )

    @app.get("/api/scans", response_model=schemas.ScanList, summary="Scan history")
    def list_scans(
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=100)] = 10,
        q: Annotated[str, Query(max_length=200, description="Filter by file name")] = "",
    ) -> schemas.ScanList:
        result = services.history.execute(page=page, page_size=page_size, query=q, actor=ACTOR)
        items = []
        for run in result.items:
            counts = {s: 0 for s in ("high", "medium", "low", "info")}
            for f in run.main_findings:
                counts[f.severity.value] += 1
            items.append(
                schemas.ScanListItem(
                    id=run.id,
                    main_file=run.main_path,
                    config=run.config,
                    status=run.status.value,
                    created_at=run.created_at,
                    duration_seconds=run.duration_seconds,
                    by_severity=counts,
                    failure_reason=run.failure_reason,
                )
            )
        return schemas.ScanList(
            items=items, total=result.total, page=result.page, page_size=result.page_size
        )

    @app.get(
        "/api/scans/{scan_id}",
        response_model=schemas.ScanReport,
        response_model_exclude_none=False,
        summary="Status and report of a scan",
    )
    def get_scan(scan_id: str) -> schemas.ScanReport:
        _check_scan_id(scan_id)
        report = services.report.execute(scan_id, actor=ACTOR)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such scan")
        return schemas.ScanReport.model_validate(report)

    @app.get(
        "/api/scans/{scan_id}/export",
        summary="Download report",
        responses={200: {"content": {m: {} for m in _MEDIA.values()}}},
    )
    def export_scan(scan_id: str, format: Literal["json", "md", "html"] = "json") -> Response:
        _check_scan_id(scan_id)
        current = services.report.execute(scan_id)
        if current is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such scan")
        if current["scan"]["status"] == ScanStatus.RUNNING.value:
            raise HTTPException(status.HTTP_409_CONFLICT, "Scan not finished")
        exported = services.export.execute(scan_id, format, actor=ACTOR)
        if exported is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such scan")
        stem = PurePosixPath(current["scan"]["main_file"]).stem
        filename = f"{stem}-{exported.scan_id}.{exported.extension}"
        return Response(
            content=exported.text,
            media_type=f"{_MEDIA[format]}; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"},
        )

    @app.get("/api/health", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"status": "ok"}

    if static_dir is not None and (static_dir / "index.html").is_file():
        _serve_frontend(app, static_dir)

    return app
