"""CLI commands: `scan`, `history`, `show` (re-export a report), `audit-verify`."""

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer

from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.ports.inbound.export_report_port import ExportReportPort
from vulnscan.application.ports.inbound.list_scans_port import ListScansPort
from vulnscan.application.ports.inbound.scan_contract_port import ScanContractPort
from vulnscan.application.ports.inbound.verify_audit_log_port import VerifyAuditLogPort
from vulnscan.domain.entities.scan_run import ScanRun, ScanStatus
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

_SEVERITY_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
_STEP_LABEL = {
    "compile": "Compile",
    "static_analysis": "Static analysis",
    "reasoning": "AI reasoning",
    "verification": "Verification",
    "report": "Report",
}
_SKIP_DIRS = {"node_modules", ".git", "lib", "out", "cache", "artifacts"}


def read_sources(path: Path, main: str | None) -> tuple[tuple[SourceFile, ...], str]:
    if path.is_file():
        return (SourceFile(path.name, path.read_text(encoding="utf-8")),), path.name
    if not path.is_dir():
        raise typer.BadParameter(f"Not found: {path}")
    files = tuple(
        SourceFile(p.relative_to(path).as_posix(), p.read_text(encoding="utf-8"))
        for p in sorted(path.rglob("*.sol"))
        if not _SKIP_DIRS.intersection(p.relative_to(path).parts[:-1])
    )
    if not files:
        raise typer.BadParameter(f"No .sol files in {path}")
    if main is None:
        if len(files) == 1:
            return files, files[0].path
        names = ", ".join(f.path for f in files)
        raise typer.BadParameter(f"Several files found, pick the main one with --main: {names}")
    if main not in {f.path for f in files}:
        raise typer.BadParameter(f"--main {main} is not in the directory")
    return files, main


def _print_summary(run: ScanRun, written: list[Path]) -> None:
    typer.echo(f"Scan {run.id} · {run.main_path} · {run.config} · {run.status.value}")
    for record in run.steps.values():
        took = f"{record.duration_seconds:.1f}s" if record.duration_seconds is not None else ""
        typer.echo(
            f"  {_STEP_LABEL[record.step.value]:<15} {record.status.value:<8} {took:>7}  "
            f"{record.detail}"
        )
    if run.status is ScanStatus.FAILED:
        typer.secho(f"Stopped: {run.failure_reason}", fg=typer.colors.RED)
    else:
        main = run.main_findings
        notes = len(run.findings) - len(main)
        counts: dict[str, int] = {}
        for f in main:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        summary = ", ".join(f"{n} {_SEVERITY_LABEL[s].lower()}" for s, n in counts.items())
        typer.echo(f"{len(main)} findings" + (f" ({summary})" if summary else ""))
        for f in main:
            fix = {
                "compiled": "fix proposed",
                "not_fixed": "fix does not resolve the issue",
                "failed": "fix is broken",
                "none": "",
            }[f.fix_check.value]
            if f.fix_warnings:
                fix += f" (warning: {len(f.fix_warnings)} guard lines removed)"
            typer.echo(
                f"  {f.id} [{_SEVERITY_LABEL[f.severity.value]:<10}] {f.title}"
                f" · {f.function or '-'}:{f.span.line_start} {fix}"
            )
        if notes:
            typer.echo(f"{notes} notes: good practice and owner risk (see appendix of the report)")
        if run.ungrounded:
            typer.echo(f"{len(run.ungrounded)} unanchored findings (see appendix in JSON)")
    if run.duration_seconds is not None:
        typer.echo(f"Run time: {run.duration_seconds:.1f} s")
    for path in written:
        typer.echo(f"Report: {path}")


@dataclass(frozen=True)
class CliServices:
    scan: ScanContractPort
    export: ExportReportPort
    history: ListScansPort
    verify_audit: VerifyAuditLogPort
    reports_dir: Path


def _write_reports(
    services: CliServices, scan_id: str, formats: list[str], target_dir: Path
) -> list[Path]:
    target_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in dict.fromkeys(["json", *formats]):  # always write JSON: source of truth
        exported = services.export.execute(scan_id, name)
        if exported is None:
            raise typer.BadParameter(f"No scan {scan_id}")
        path_out = target_dir / f"{exported.scan_id}.{exported.extension}"
        path_out.write_text(exported.text, encoding="utf-8")
        written.append(path_out)
    return written


def _check_formats(services: CliServices, formats: list[str]) -> None:
    unknown = [f for f in formats if f not in services.export.formats]
    if unknown:
        raise typer.BadParameter(f"Unsupported format: {', '.join(unknown)}")


_FORMAT_HELP = "json, md, html; repeat to export several formats (JSON is always written)"


def build_app(services: CliServices) -> typer.Typer:
    app = typer.Typer(add_completion=False, help="Detect Solidity smart contract vulnerabilities.")

    @app.callback()
    def _root() -> None:
        """VulnScan."""

    @app.command("scan")
    def scan_command(
        path: Annotated[Path, typer.Argument(help="A .sol file or a project directory")],
        config: Annotated[
            ScanConfig,
            typer.Option("--config", "-c", help="C0 or C2a-v2"),
        ] = ScanConfig.C2A_V2,
        main: Annotated[str | None, typer.Option(help="Main file when scanning a folder")] = None,
        out: Annotated[
            Path | None, typer.Option(help="Directory for reports (default backend/var/reports)")
        ] = None,
        fmt: Annotated[list[str] | None, typer.Option("--format", "-f", help=_FORMAT_HELP)] = None,
        fresh: Annotated[
            bool, typer.Option("--fresh", help="Bypass the LLM cache (repeat runs)")
        ] = False,
    ) -> None:
        """Scan a Solidity file or directory."""
        formats = fmt or ["json"]
        _check_formats(services, formats)
        files, main_path = read_sources(path, main)
        run = services.scan.execute(
            ScanRequest(files=files, main_path=main_path, config=config, bypass_llm_cache=fresh)
        )
        written = _write_reports(services, run.id, formats, out or services.reports_dir)
        _print_summary(run, written)
        if run.status is ScanStatus.FAILED:
            raise typer.Exit(code=1)

    @app.command("history")
    def history_command(
        page: Annotated[int, typer.Option(help="Page, starting from 1")] = 1,
        query: Annotated[str, typer.Option("--query", "-q", help="Filter by file name")] = "",
    ) -> None:
        """List saved scans, newest first."""
        result = services.history.execute(page=page, page_size=10, query=query, actor="local")
        pages = max(1, -(-result.total // result.page_size))
        typer.echo(f"Page {result.page}/{pages} · {result.total} scans")
        for run in result.items:
            counts: dict[str, int] = {}
            for f in run.main_findings:
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            outcome = (
                "could not be scanned"
                if run.status is ScanStatus.FAILED
                else ", ".join(f"{n} {_SEVERITY_LABEL[s].lower()}" for s, n in counts.items())
                or "0 findings"
            )
            took = f"{run.duration_seconds:.1f}s" if run.duration_seconds is not None else "…"
            when = run.created_at.astimezone().strftime("%d/%m/%Y %H:%M")
            typer.echo(f"  {run.id}  {when}  {run.config}  {took:>6}  {run.main_path}  · {outcome}")

    @app.command("show")
    def show_command(
        scan_id: Annotated[str, typer.Argument(help="Scan id")],
        out: Annotated[Path | None, typer.Option(help="Directory for reports")] = None,
        fmt: Annotated[list[str] | None, typer.Option("--format", "-f", help=_FORMAT_HELP)] = None,
    ) -> None:
        """Re-export the report of a saved scan."""
        formats = fmt or ["json"]
        _check_formats(services, formats)
        for path_out in _write_reports(services, scan_id, formats, out or services.reports_dir):
            typer.echo(f"Report: {path_out}")

    @app.command("audit-verify")
    def audit_verify_command() -> None:
        """Check whether audit log lines were edited or deleted."""
        check = services.verify_audit.execute()
        if check.ok:
            typer.echo(f"Audit log intact: {check.events} events")
        else:
            typer.secho(f"Audit log has a problem: {check.problem}", fg=typer.colors.RED)
            raise typer.Exit(code=2)

    return app
