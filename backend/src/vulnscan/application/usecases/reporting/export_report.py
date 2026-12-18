"""Export the report of a saved scan to JSON or a format with a renderer; writes audit."""

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from vulnscan.application.dto.exported_report import ExportedReport
from vulnscan.application.dto.scan_report import to_report_dict
from vulnscan.application.ports.outbound.reporting.report_renderer_port import ReportRendererPort
from vulnscan.application.ports.outbound.storage.audit_log_port import AuditEvent, AuditLogPort
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort


class UnknownReportFormat(ValueError):
    pass


class ExportReport:
    def __init__(
        self,
        scans: ScanRepositoryPort,
        audit: AuditLogPort,
        renderers: Mapping[str, ReportRendererPort],
        debug: bool = False,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._scans = scans
        self._audit = audit
        self._renderers = dict(renderers)
        self._debug = debug
        self._clock = clock or (lambda: datetime.now(UTC))

    @property
    def formats(self) -> tuple[str, ...]:
        return ("json", *self._renderers)

    def execute(
        self, scan_id: str, fmt: str = "json", actor: str = "local"
    ) -> ExportedReport | None:
        if fmt not in self.formats:
            raise UnknownReportFormat(f"Unsupported format: {fmt}")
        run = self._scans.get(scan_id)
        if run is None:
            return None
        report = to_report_dict(run, debug=self._debug)
        if fmt == "json":
            text, ext = json.dumps(report, ensure_ascii=False, indent=2), "json"
        else:
            renderer = self._renderers[fmt]
            text, ext = renderer.render(report), renderer.extension
        self._audit.append(
            AuditEvent(
                at=self._clock(),
                actor=actor,
                action="report.exported",
                target=run.id,
                input_sha256=run.input_hash,
                details={"format": fmt},
            )
        )
        return ExportedReport(run.id, ext, text)
