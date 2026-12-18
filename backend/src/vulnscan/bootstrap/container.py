"""Wire adapters into use cases."""

import importlib.metadata
import platform
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from vulnscan.adapters.outbound.compilation.crytic_compile_adapter import CryticCompileCompiler
from vulnscan.adapters.outbound.compilation.solc_version_resolver import SolcVersionResolver
from vulnscan.adapters.outbound.llm.cached_llm_adapter import CachedLlmAdapter
from vulnscan.adapters.outbound.llm.gemini_llm_adapter import GeminiLlmAdapter
from vulnscan.adapters.outbound.llm.unavailable_llm_adapter import UnavailableLlmAdapter
from vulnscan.adapters.outbound.reporting.html_report_adapter import HtmlReportRenderer
from vulnscan.adapters.outbound.reporting.markdown_report_adapter import MarkdownReportRenderer
from vulnscan.adapters.outbound.static_analysis.slither_adapter import SlitherAnalyzer
from vulnscan.adapters.outbound.storage.in_memory.artifact_store_adapter import (
    InMemoryArtifactStore,
)
from vulnscan.adapters.outbound.storage.in_memory.audit_log_adapter import InMemoryAuditLog
from vulnscan.adapters.outbound.storage.in_memory.scan_repository_adapter import (
    InMemoryScanRepository,
)
from vulnscan.adapters.outbound.storage.local_fs.artifact_store_adapter import (
    LocalFsArtifactStore,
)
from vulnscan.adapters.outbound.storage.local_fs.run_log_adapter import LocalFsRunLog
from vulnscan.adapters.outbound.storage.sqlite.audit_log_adapter import SqliteAuditLog
from vulnscan.adapters.outbound.storage.sqlite.scan_repository_adapter import (
    SqliteScanRepository,
)
from vulnscan.adapters.outbound.trace.console_run_log_adapter import ConsoleRunLog
from vulnscan.adapters.outbound.trace.fan_out_run_log_adapter import FanOutRunLog
from vulnscan.adapters.outbound.trace.printing_audit_log_adapter import PrintingAuditLog
from vulnscan.adapters.outbound.trace.terminal_writer import TerminalWriter
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import StaticAnalyzerPort
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmPort
from vulnscan.application.ports.outbound.reporting.report_renderer_port import ReportRendererPort
from vulnscan.application.ports.outbound.storage.artifact_store_port import ArtifactStorePort
from vulnscan.application.ports.outbound.storage.audit_log_port import AuditLogPort
from vulnscan.application.ports.outbound.storage.run_log_port import (
    RunLogPort,
    RunLogReaderPort,
)
from vulnscan.application.ports.outbound.storage.scan_repository_port import ScanRepositoryPort
from vulnscan.application.usecases.auditing.record_user_action import RecordUserAction
from vulnscan.application.usecases.auditing.verify_audit_log import VerifyAuditLog
from vulnscan.application.usecases.history.list_scans import ListScans
from vulnscan.application.usecases.reporting.export_report import ExportReport
from vulnscan.application.usecases.reporting.get_scan_report import GetScanReport
from vulnscan.application.usecases.scanning.scan_contract import ScanContract
from vulnscan.bootstrap.settings import Settings

INTERRUPTED = "The process was stopped while the scan was running"


@dataclass
class Container:
    """In-memory wiring, for tests and trial runs."""

    scan_contract: ScanContract
    artifacts: InMemoryArtifactStore
    scans: InMemoryScanRepository
    audit: InMemoryAuditLog


@dataclass
class AppContainer:
    """Full wiring for the CLI (and web)."""

    compiler: CompilerPort
    scan_contract: ScanContract
    export_report: ExportReport
    get_report: GetScanReport
    list_scans: ListScans
    verify_audit: VerifyAuditLog
    record_action: RecordUserAction
    run_events: RunLogReaderPort
    scans: ScanRepositoryPort
    audit: AuditLogPort
    artifacts: ArtifactStorePort


def build_in_memory(
    *,
    compiler: CompilerPort,
    static_analyzer: StaticAnalyzerPort,
    llm: LlmPort,
    clock: Callable[[], datetime] | None = None,
    new_id: Callable[[], str] | None = None,
    run_log: RunLogPort | None = None,
) -> Container:
    artifacts = InMemoryArtifactStore()
    scans = InMemoryScanRepository()
    audit = InMemoryAuditLog()
    use_case = ScanContract(
        compiler=compiler,
        static_analyzer=static_analyzer,
        llm=llm,
        artifacts=artifacts,
        scans=scans,
        audit=audit,
        clock=clock,
        new_id=new_id,
        run_log=run_log,
    )
    return Container(use_case, artifacts, scans, audit)


def tool_versions() -> dict[str, str]:
    """Environment versions written at the top of each run log (reproducibility)."""
    versions = {"python": sys.version.split()[0], "platform": platform.platform()}
    for package in (
        "vulnscan",
        "slither-analyzer",
        "crytic-compile",
        "solc-select",
        "google-genai",
    ):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "n/a"
    return versions


def default_renderers() -> dict[str, ReportRendererPort]:
    return {"md": MarkdownReportRenderer(), "html": HtmlReportRenderer()}


def build_app(
    settings: Settings,
    *,
    compiler: CompilerPort | None = None,
    static_analyzer: StaticAnalyzerPort | None = None,
    llm: LlmPort | None = None,
    renderers: Mapping[str, ReportRendererPort] | None = None,
    trace_default: str = "off",
    recover_interrupted: bool = True,
) -> AppContainer:
    """Real storage in `settings.var_dir`. Analysis and LLM adapters can be swapped for tests.

    `trace_default`: terminal trace level when VULNSCAN_TRACE is not set.
    `recover_interrupted`: mark scans left `running` by a stopped process as failed. Off when
    several processes may share the database."""
    if compiler is None or static_analyzer is None:
        resolver = SolcVersionResolver.from_solc_select()
        compiler = compiler or CryticCompileCompiler(resolver)
        static_analyzer = static_analyzer or SlitherAnalyzer(resolver.resolve)
    if llm is None:
        if settings.google_api_key:
            gemini = GeminiLlmAdapter(
                settings.google_api_key,
                settings.gemini_model,
                min_interval_seconds=settings.llm_min_interval_seconds,
                timeout_seconds=settings.gemini_timeout_seconds,
                thinking_budget=settings.gemini_thinking_budget,
                thinking_level=settings.gemini_thinking_level,
                max_wait_seconds=settings.gemini_max_wait_seconds,
            )
            llm = CachedLlmAdapter(
                gemini, settings.gemini_model, settings.llm_cache_dir, gemini.cache_variant
            )
        else:
            llm = UnavailableLlmAdapter("GOOGLE_API_KEY is not set in backend/.env")

    artifacts = LocalFsArtifactStore(settings.blobs_dir)

    def load_source(input_hash: str, path: str) -> str | None:
        data = artifacts.get(f"inputs/{input_hash}/{path}")
        return data.decode("utf-8") if data is not None else None

    scans = SqliteScanRepository(settings.database_path, source_loader=load_source)
    audit: AuditLogPort = SqliteAuditLog(settings.database_path)
    run_files = LocalFsRunLog(settings.runs_dir, tool_versions())
    run_log: RunLogPort = run_files
    level = settings.trace or trace_default
    if level != "off":
        writer = TerminalWriter()
        run_log = FanOutRunLog(run_files, ConsoleRunLog(writer, level, settings.runs_dir))
        audit = PrintingAuditLog(audit, writer)
    if recover_interrupted:
        scans.fail_unfinished(INTERRUPTED, datetime.now(UTC))
    scan_contract = ScanContract(
        compiler=compiler,
        static_analyzer=static_analyzer,
        llm=llm,
        artifacts=artifacts,
        scans=scans,
        audit=audit,
        run_log=run_log,
    )
    return AppContainer(
        compiler=compiler,
        scan_contract=scan_contract,
        export_report=ExportReport(
            scans,
            audit,
            renderers if renderers is not None else default_renderers(),
            debug=settings.debug,
        ),
        get_report=GetScanReport(scans, debug=settings.debug, audit=audit),
        list_scans=ListScans(scans, audit=audit),
        verify_audit=VerifyAuditLog(audit),
        record_action=RecordUserAction(audit),
        run_events=run_files,
        scans=scans,
        audit=audit,
        artifacts=artifacts,
    )
