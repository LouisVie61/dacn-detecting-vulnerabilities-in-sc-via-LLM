"""Test-only fakes of outbound ports: compile and static analysis without solc."""

from collections.abc import Sequence

from vulnscan.application.ports.outbound.analysis.static_analyzer_port import StaticAnalysisFailed
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.compilation.compile_status import (
    CompilationResult,
    CompileStatus,
)
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


class FakeCompiler:
    """`degraded` when braces are unbalanced or SYNTAX_ERROR appears; otherwise `ok`."""

    def __init__(self) -> None:
        self.calls = 0

    def compile(self, bundle: CodeBundle) -> CompilationResult:
        self.calls += 1
        for source in bundle.files:
            text = source.content
            if "SYNTAX_ERROR" in text or text.count("{") != text.count("}"):
                return CompilationResult(
                    CompileStatus.DEGRADED, "0.8.19", (f"{source.path}: syntax error",)
                )
        return CompilationResult(CompileStatus.OK, "0.8.19")


class FakeStaticAnalyzer:
    def __init__(self, findings: Sequence[Finding] = (), fail: bool = False) -> None:
        self._findings = tuple(findings)
        self._fail = fail

    def analyze(self, bundle: CodeBundle) -> Sequence[Finding]:
        if self._fail:
            raise StaticAnalysisFailed("Slither failed")
        return self._findings
