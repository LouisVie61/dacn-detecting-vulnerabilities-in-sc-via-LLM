from dataclasses import dataclass

from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.domain.entities.contract import SourceFile


@dataclass(frozen=True, slots=True)
class ScanRequest:
    files: tuple[SourceFile, ...]
    main_path: str
    config: ScanConfig = ScanConfig.C1
    actor: str = "local"
    bypass_llm_cache: bool = False  # benchmark repeat runs: ask the LLM again, skip cached answers
