from enum import StrEnum


class Origin(StrEnum):
    """Where a finding came from. Used only for measurement and debug mode, never shown to users."""

    STATIC_ANALYSIS = "static_analysis"
    LLM = "llm"
