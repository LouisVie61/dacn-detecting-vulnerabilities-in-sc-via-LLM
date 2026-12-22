"""The scan use case wired to in-memory storage."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from fakes.in_memory_storage import (
    InMemoryArtifactStore,
    InMemoryAuditLog,
    InMemoryScanRepository,
)
from vulnscan.application.ports.outbound.analysis.code_facts_port import CodeFactsPort
from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import StaticAnalyzerPort
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmPort
from vulnscan.application.ports.outbound.storage.run_log_port import RunLogPort
from vulnscan.application.usecases.scanning.scan_contract import ScanContract


@dataclass
class Container:
    scan_contract: ScanContract
    artifacts: InMemoryArtifactStore
    scans: InMemoryScanRepository
    audit: InMemoryAuditLog


def build_in_memory(
    *,
    compiler: CompilerPort,
    static_analyzer: StaticAnalyzerPort,
    llm: LlmPort,
    clock: Callable[[], datetime] | None = None,
    new_id: Callable[[], str] | None = None,
    run_log: RunLogPort | None = None,
    code_facts: CodeFactsPort | None = None,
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
        code_facts=code_facts,
    )
    return Container(use_case, artifacts, scans, audit)
