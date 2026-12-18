"""Domain errors: data violating domain rules."""


class DomainError(ValueError):
    """Root of all domain errors."""


class InvalidSourceSpan(DomainError):
    """Invalid location in code (negative line, end line before start line)."""


class InvalidCodeBundle(DomainError):
    """Invalid input code bundle (empty, duplicate path, path escaping the directory)."""


class InvalidFixEdits(DomainError):
    """Fix proposal cannot be applied (outside file range, overlapping edits)."""
