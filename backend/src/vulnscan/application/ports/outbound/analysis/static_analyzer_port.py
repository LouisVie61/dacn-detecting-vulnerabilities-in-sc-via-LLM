from collections.abc import Sequence
from typing import Protocol

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


class StaticAnalysisFailed(Exception):
    """The static analysis tool cannot run on this input."""


class StaticAnalyzerPort(Protocol):
    def analyze(self, bundle: CodeBundle) -> Sequence[Finding]:
        """Run detectors, turn results into Findings (origin = static_analysis)."""
        ...
