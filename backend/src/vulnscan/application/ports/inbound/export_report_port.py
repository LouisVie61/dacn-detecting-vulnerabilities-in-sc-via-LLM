from typing import Protocol

from vulnscan.application.dto.exported_report import ExportedReport


class ExportReportPort(Protocol):
    @property
    def formats(self) -> tuple[str, ...]: ...

    def execute(
        self, scan_id: str, fmt: str = "json", actor: str = "local"
    ) -> ExportedReport | None: ...
