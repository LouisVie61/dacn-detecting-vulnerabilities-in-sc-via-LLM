from dataclasses import dataclass

from vulnscan.domain.errors import InvalidSourceSpan


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """A run of consecutive lines in one file, numbered from 1."""

    file: str
    line_start: int
    line_end: int

    def __post_init__(self) -> None:
        if self.line_start < 1:
            raise InvalidSourceSpan(f"Start line must be at least 1, got {self.line_start}")
        if self.line_end < self.line_start:
            raise InvalidSourceSpan(
                f"End line {self.line_end} is before start line {self.line_start}"
            )
