"""Which findings of a scan count in a score."""

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.entities.scan_run import ScanRun
from vulnscan.domain.services.review_triage import is_note


def scored_findings(run: ScanRun, without_notes: bool) -> list[Finding]:
    """The note rule is applied here rather than read from the scan, so every configuration can
    be compared with and without it."""
    return [f for f in run.findings if not (without_notes and is_note(f))]
