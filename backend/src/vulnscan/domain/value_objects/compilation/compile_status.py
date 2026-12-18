from dataclasses import dataclass
from enum import StrEnum

from vulnscan.domain.value_objects.location.function_range import FunctionRange


class CompileStatus(StrEnum):
    """`ok`: fully compiled. `degraded`: does not compile, only source reading remains."""

    OK = "ok"
    DEGRADED = "degraded"


@dataclass(frozen=True, slots=True)
class CompilationResult:
    status: CompileStatus
    compiler_version: str | None = None
    messages: tuple[str, ...] = ()
    functions: tuple[FunctionRange, ...] = ()  # empty when `degraded`

    @property
    def ok(self) -> bool:
        return self.status is CompileStatus.OK
