from typing import Protocol

from vulnscan.domain.entities.contract import CodeBundle
from vulnscan.domain.value_objects.compilation.compile_status import CompilationResult


class CompilerPort(Protocol):
    def compile(self, bundle: CodeBundle) -> CompilationResult:
        """Compile the main file. Does not raise on bad code: returns `degraded` with a message."""
        ...
