from typing import Protocol

from vulnscan.domain.value_objects.compilation.compile_status import CompilationResult
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


class CompilerPort(Protocol):
    def compile(self, bundle: CodeBundle) -> CompilationResult:
        """Compile the main file. Does not raise on bad code: returns `degraded` with a message."""
        ...
