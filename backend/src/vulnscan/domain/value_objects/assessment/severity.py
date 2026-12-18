from enum import StrEnum


class Severity(StrEnum):
    """Severity of a finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
