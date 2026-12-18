from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol


class RunNotScored(LookupError):
    """The run has no list of findings to grade yet."""


@dataclass(frozen=True, slots=True)
class GradingSheet:
    """`rows` are shown to the grader; `key_rows` join the grades back; `design` describes the
    sample (None when every finding is listed)."""

    columns: tuple[str, ...]
    rows: tuple[tuple[object, ...], ...]
    key_columns: tuple[str, ...]
    key_rows: tuple[tuple[object, ...], ...]
    design: Mapping[str, object] | None = None


@dataclass(frozen=True, slots=True)
class SheetLocation:
    sheet: str
    key: str


class GradingStorePort(Protocol):
    def candidates(self, run: str) -> Sequence[Mapping[str, object]]:
        """Findings of a scored run that hit no label, each with `run_name` and `config`.

        Raises `RunNotScored`."""
        ...

    def save(self, name: str, sheet: GradingSheet) -> SheetLocation: ...

    def load_graded(
        self, folder: str
    ) -> tuple[Sequence[Mapping[str, str]], Sequence[Mapping[str, str]]]:
        """(key rows, graded sheet rows) of one sheet folder."""
        ...
