"""JSON schemas of the API (Pydantic). Contract with the frontend: TypeScript types from OpenAPI."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

Severity = Literal["high", "medium", "low", "info"]
FixCheck = Literal["compiled", "not_fixed", "failed", "none"]
StepStatus = Literal["pending", "running", "done", "skipped", "failed"]
ScanStatus = Literal["running", "done", "failed"]


class Location(BaseModel):
    file: str
    function: str | None
    line_start: int
    line_end: int


class Fix(BaseModel):
    check: FixCheck
    diff: str | None
    warnings: list[str]


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    location: Location
    explanation: str
    exploit_path: list[str]
    recommendation: str
    fix: Fix
    origin: str | None = None  # only in debug mode


class Ungrounded(BaseModel):
    reason: str
    finding: Finding


class Step(BaseModel):
    step: Literal["compile", "static_analysis", "reasoning", "verification", "report"]
    status: StepStatus
    started_at: datetime | None
    finished_at: datetime | None
    duration_seconds: float | None
    detail: str


class ScanInfo(BaseModel):
    id: str
    config: str
    status: ScanStatus
    main_file: str
    input_sha256: str
    created_at: datetime
    finished_at: datetime | None
    duration_seconds: float | None
    failure_reason: str | None


class Compilation(BaseModel):
    status: str | None
    compiler_version: str | None
    messages: list[str]


class Summary(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_category: dict[str, int]


class Source(BaseModel):
    path: str
    content: str


class ScanReport(BaseModel):
    """Full state of one scan. The UI polls until `scan.status` is no longer running."""

    schema_version: str
    scan: ScanInfo
    compilation: Compilation
    steps: list[Step]
    summary: Summary
    findings: list[Finding]
    notes: list[Finding]  # good practice and owner risk, not counted in `summary`
    ungrounded: list[Ungrounded]
    sources: list[Source]


class ScanCreated(BaseModel):
    id: str
    status: ScanStatus
    main_file: str
    files: list[str]


class ScanListItem(BaseModel):
    id: str
    main_file: str
    config: str
    status: ScanStatus
    created_at: datetime
    duration_seconds: float | None
    by_severity: dict[str, int]
    failure_reason: str | None


class ScanList(BaseModel):
    items: list[ScanListItem]
    total: int
    page: int
    page_size: int
