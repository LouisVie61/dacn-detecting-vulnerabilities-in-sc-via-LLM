from dataclasses import dataclass

from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.domain.value_objects.source.code_bundle import SourceFile


@dataclass(frozen=True, slots=True)
class ScanRequest:
    files: tuple[SourceFile, ...]
    main_path: str
    config: ScanConfig = ScanConfig.C2A_V2
    actor: str = "local"
    bypass_llm_cache: bool = False  # benchmark repeat runs: ask the LLM again, skip cached answers
    # Keep what was found when a later LLM call fails. Off in the benchmark: a partial sample must
    # be rerun, not scored as if it were complete.
    keep_partial: bool = True
