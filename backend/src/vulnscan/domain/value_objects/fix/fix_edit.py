from dataclasses import dataclass
from enum import StrEnum

from vulnscan.domain.errors import InvalidFixEdits


@dataclass(frozen=True, slots=True)
class FixEdit:
    """Replace lines `line_start..line_end` with `replacement` (empty means delete)."""

    line_start: int
    line_end: int
    replacement: str

    def __post_init__(self) -> None:
        if self.line_start < 1 or self.line_end < self.line_start:
            raise InvalidFixEdits(f"Invalid edit line range: {self.line_start}-{self.line_end}")


class FixCheck(StrEnum):
    """Result of checking a fix.

    `compiled`: compiles and the static analyzer no longer reports the issue (or it cannot be
    checked by the tool). Does not mean the fix is certainly correct.
    `not_fixed`: compiles but the tool still reports the same kind of issue in the same function.
    `failed`: cannot be applied or does not compile. `none`: no fix, or it cannot be checked.
    """

    COMPILED = "compiled"
    NOT_FIXED = "not_fixed"
    FAILED = "failed"
    NONE = "none"
