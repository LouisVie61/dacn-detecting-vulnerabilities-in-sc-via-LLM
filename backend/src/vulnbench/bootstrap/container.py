"""Wire the benchmark: dataset sources, manifest store, checkpoints, quota, and the system.

The system is built with `vulnscan.bootstrap.container.build_app`, which takes any LLM. For runs
that call Gemini, the benchmark hands it its own chain Cache -> Budgeted -> Gemini: cache hits
cost no quota, real calls are paced and counted per model per quota day.
"""

from collections.abc import Callable

from vulnbench.adapters.inbound.cli.benchmark_commands import BatchServices
from vulnbench.adapters.outbound.llm.budgeted_llm_adapter import BudgetedLlmAdapter
from vulnbench.adapters.outbound.source.code4rena_source import Code4renaSource
from vulnbench.adapters.outbound.source.self_built_source import SelfBuiltSource
from vulnbench.adapters.outbound.source.smartbugs_curated_source import SmartBugsCuratedSource
from vulnbench.adapters.outbound.source.solidifi_source import SolidiFiSource
from vulnbench.adapters.outbound.storage.benchmark_state_adapter import (
    SqliteBenchmarkCheckpoints,
    SqliteQuotaBudget,
)
from vulnbench.adapters.outbound.storage.manifest_store_adapter import LocalFsManifestStore
from vulnbench.application.ports.outbound.dataset_source_port import DatasetSourcePort
from vulnbench.application.ports.outbound.quota_budget_port import QuotaLimits
from vulnbench.application.usecases.build_dataset import BuildDataset
from vulnbench.application.usecases.compute_metrics import ComputeMetrics
from vulnbench.application.usecases.derive_dataset import DeriveDataset
from vulnbench.application.usecases.run_benchmark import RunBenchmark
from vulnbench.application.usecases.score_benchmark import ScoreBenchmark
from vulnbench.bootstrap.settings import BenchSettings
from vulnscan.adapters.outbound.compilation.crytic_compile_adapter import CryticCompileCompiler
from vulnscan.adapters.outbound.compilation.solc_version_resolver import SolcVersionResolver
from vulnscan.adapters.outbound.llm.cached_llm_adapter import CachedLlmAdapter
from vulnscan.adapters.outbound.llm.gemini_llm_adapter import GeminiLlmAdapter
from vulnscan.adapters.outbound.llm.unavailable_llm_adapter import UnavailableLlmAdapter
from vulnscan.adapters.outbound.static_analysis.slither_adapter import SlitherAnalyzer
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmPort
from vulnscan.bootstrap.container import build_app

# Seed for placing snippets and drawing names in the self-built layer (L5).
L5_SEED = 20261116


def build_batch(settings: BenchSettings, progress: Callable[[str], None]) -> BatchServices:
    system = settings.system
    datasets = settings.datasets_dir
    manifests = LocalFsManifestStore(datasets / "manifests", datasets / "private-project-dataset")
    budget = SqliteQuotaBudget(settings.benchmark_database_path)
    checkpoints = SqliteBenchmarkCheckpoints(settings.benchmark_database_path)
    limits = QuotaLimits(settings.gemini_rpm, settings.gemini_tpm, settings.gemini_rpd)

    def batch_llm() -> LlmPort:
        if not system.google_api_key:
            return UnavailableLlmAdapter("GOOGLE_API_KEY is not set in backend/.env")
        gemini = GeminiLlmAdapter(
            system.google_api_key,
            system.gemini_model,
            min_interval_seconds=system.llm_min_interval_seconds,
            timeout_seconds=system.gemini_timeout_seconds,
            thinking_budget=system.gemini_thinking_budget,
            max_wait_seconds=settings.gemini_batch_max_wait_seconds,
            max_attempts=8,
        )
        budgeted = BudgetedLlmAdapter(gemini, system.gemini_model, budget, limits)
        return CachedLlmAdapter(budgeted, system.gemini_model, system.llm_cache_dir)

    def build_dataset() -> BuildDataset:
        public = datasets / "public-datasets"
        sources: list[DatasetSourcePort] = [
            SmartBugsCuratedSource(public / "smartbugs-curated"),
            SolidiFiSource(public / "SolidiFI-benchmark"),
        ]
        if (public / "code4rena" / "contests.json").is_file():
            sources.append(Code4renaSource(public / "code4rena"))
        if (settings.self_built_dir / "hosts").is_dir():
            sources.append(SelfBuiltSource(settings.self_built_dir, seed=L5_SEED))
        resolver = SolcVersionResolver.from_solc_select()
        return BuildDataset(
            sources=tuple(sources),
            compiler=CryticCompileCompiler(resolver),
            manifests=manifests,
            analyzer=SlitherAnalyzer(resolver.resolve),
            progress=progress,
        )

    def derive_dataset() -> DeriveDataset:
        resolver = SolcVersionResolver.from_solc_select()
        return DeriveDataset(
            compiler=CryticCompileCompiler(resolver),
            analyzer=SlitherAnalyzer(resolver.resolve),
            manifests=manifests,
            progress=progress,
        )

    def run_benchmark(config: ScanConfig) -> RunBenchmark:
        llm = batch_llm() if config.uses_llm else UnavailableLlmAdapter("C0 does not use an LLM")
        app = build_app(system, llm=llm)
        return RunBenchmark(
            scan=app.scan_contract,
            manifests=manifests,
            checkpoints=checkpoints,
            budget=budget,
            limits=limits,
            model=system.gemini_model,
            progress=progress,
        )

    def score_benchmark() -> ScoreBenchmark:
        app = build_app(system, llm=UnavailableLlmAdapter("scoring does not use an LLM"))
        return ScoreBenchmark(manifests=manifests, checkpoints=checkpoints, scans=app.scans)

    def compute_metrics() -> ComputeMetrics:
        app = build_app(system, llm=UnavailableLlmAdapter("metrics do not use an LLM"))
        return ComputeMetrics(manifests=manifests, checkpoints=checkpoints, scans=app.scans)

    return BatchServices(
        build_dataset=build_dataset,
        derive_dataset=derive_dataset,
        run_benchmark=run_benchmark,
        score_benchmark=score_benchmark,
        compute_metrics=compute_metrics,
        output_dir=settings.benchmarks_dir,
        model=system.gemini_model,
    )
