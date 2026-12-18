from enum import StrEnum


class ScanConfig(StrEnum):
    """Experiment configurations."""

    C0 = "C0"  # static analysis only (plain Slither)
    C1 = "C1"  # plain LLM: one call, structured output, no Slither, no tools

    @property
    def uses_static_analysis(self) -> bool:
        return self is ScanConfig.C0

    @property
    def uses_llm(self) -> bool:
        return self is ScanConfig.C1
