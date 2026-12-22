"""Test-only fakes of outbound ports: compile and static analysis without solc."""

from collections.abc import Sequence

from vulnscan.application.ports.outbound.analysis.code_facts_port import CodeFactsUnavailable
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import StaticAnalysisFailed
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.compilation.compile_status import (
    CompilationResult,
    CompileStatus,
)
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle
from vulnscan.domain.value_objects.static_analysis.code_facts import CodeFacts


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


class FakeCodeFacts:
    """Returns prepared Facts, or fails; records what it was asked."""

    def __init__(self, facts: CodeFacts | None = None, fail: bool = False) -> None:
        self._facts = facts if facts is not None else CodeFacts(())
        self._fail = fail
        self.calls: list[tuple[CodeBundle, tuple[FunctionRange, ...]]] = []

    def extract(self, bundle: CodeBundle, functions: Sequence[FunctionRange]) -> CodeFacts:
        self.calls.append((bundle, tuple(functions)))
        if self._fail:
            raise CodeFactsUnavailable("Slither failed")
        return self._facts


class FakeStaticAnalyzer:
    def __init__(self, findings: Sequence[Finding] = (), fail: bool = False) -> None:
        self._findings = tuple(findings)
        self._fail = fail

    def analyze(self, bundle: CodeBundle) -> Sequence[Finding]:
        if self._fail:
            raise StaticAnalysisFailed("Slither failed")
        return self._findings
