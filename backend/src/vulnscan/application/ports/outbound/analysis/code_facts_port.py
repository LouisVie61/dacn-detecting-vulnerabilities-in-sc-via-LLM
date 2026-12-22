from collections.abc import Sequence
from typing import Protocol

from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle
from vulnscan.domain.value_objects.static_analysis.code_facts import CodeFacts


class CodeFactsUnavailable(Exception):
    """No Facts can be read from this input at all (the whole bundle, not one function)."""


class CodeFactsPort(Protocol):
    def extract(self, bundle: CodeBundle, functions: Sequence[FunctionRange]) -> CodeFacts:
        """Read the Facts of every function in `functions`, the ranges the compiler gave.

        A function the tool cannot read is returned with `unreadable` set, never with an empty
        list: "no Fact" and "cannot read" mean different things. Raises `CodeFactsUnavailable`
        when nothing can be read.
        """
        ...
