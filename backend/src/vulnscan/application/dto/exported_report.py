from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ExportedReport:
    scan_id: str
    extension: str
    text: str
