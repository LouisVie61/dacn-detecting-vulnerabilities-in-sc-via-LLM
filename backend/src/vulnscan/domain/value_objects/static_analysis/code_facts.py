"""Facts (C2b): structural data about each function, read from the code and never a verdict.

A `Fact` says "this function calls out here" or "no check on the caller dominates this write",
not "this is a vulnerability". The two states "no Fact" and "the tool could not read this
function" are different and stay different: `FunctionFacts.unreadable` carries the reason.

Fact codes are numbered by file, line and kind, so the same source always gives the same codes. A
changed code would change the prompt and the LLM cache key, and the run could not be reproduced.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from vulnscan.domain.errors import DomainError
from vulnscan.domain.value_objects.location.function_range import FunctionRange


class FactKind(StrEnum):
    ENTRY = "entry"  # visibility, modifiers
    PAYABLE = "payable"
    EXTERNAL_CALL = "external_call"  # target, low or high level, sends value
    STATE_WRITE = "state_write"  # a caller check dominates it
    UNCHECKED_WRITE = "unchecked_write"  # a state write no caller check dominates
    CALL_THEN_WRITE = "call_then_write"  # a CFG path from the call to the write
    CALLER_CHECK = "caller_check"  # a condition on the caller that dominates a write
    LOOP_CALL = "loop_call"
    TX_ORIGIN = "tx_origin"
    BLOCK_DATA = "block_data"
    DIVISION = "division"
    DELEGATECALL = "delegatecall"
    ASSEMBLY = "assembly"
    CALLED_BY = "called_by"


_KIND_ORDER = {kind: index for index, kind in enumerate(FactKind)}


class InvalidCodeFacts(DomainError):
    """Facts that break a rule of this module (two Facts with one code, a code with no Fact)."""


@dataclass(frozen=True, slots=True)
class FactDraft:
    """A Fact before it has a code: what an adapter finds."""

    kind: FactKind
    file: str
    lines: tuple[int, ...]  # original numbering
    text: str  # one English sentence for the prompt


@dataclass(frozen=True, slots=True)
class Fact:
    id: str  # "FA-12"
    kind: FactKind
    file: str
    lines: tuple[int, ...]  # original numbering
    text: str  # one English sentence for the prompt


@dataclass(frozen=True, slots=True)
class FunctionFacts:
    function: FunctionRange
    facts: tuple[Fact, ...]
    unreadable: str | None = None  # why the tool has no Facts for this function


@dataclass(frozen=True, slots=True)
class FunctionDrafts:
    """What an adapter found for one function, before numbering."""

    function: FunctionRange
    drafts: tuple[FactDraft, ...] = ()
    unreadable: str | None = None


@dataclass(frozen=True, slots=True)
class CodeFacts:
    """An immutable snapshot of the Facts of one code bundle."""

    functions: tuple[FunctionFacts, ...]

    def __post_init__(self) -> None:
        seen: set[str] = set()
        for entry in self.functions:
            if entry.unreadable is not None and entry.facts:
                raise InvalidCodeFacts(
                    f"{entry.function.name} is unreadable yet has Facts: a function either is "
                    "read or is not"
                )
            for fact in entry.facts:
                if fact.id in seen:
                    raise InvalidCodeFacts(f"Two Facts share the code {fact.id}")
                seen.add(fact.id)

    def of(self, function: FunctionRange) -> FunctionFacts | None:
        """The Facts of a function, matched by its range and not by its name: names repeat with
        overloads and inheritance, ranges do not."""
        return next((entry for entry in self.functions if entry.function == function), None)

    def fact(self, fact_id: str) -> Fact | None:
        return next((f for entry in self.functions for f in entry.facts if f.id == fact_id), None)

    def unreadable_functions(self) -> tuple[FunctionRange, ...]:
        return tuple(e.function for e in self.functions if e.unreadable is not None)

    @property
    def fact_count(self) -> int:
        return sum(len(entry.facts) for entry in self.functions)


def number_facts(entries: Iterable[FunctionDrafts]) -> CodeFacts:
    """Give every Fact its code, in the order file, first line, kind, text; the order the adapter
    found them in does not matter."""
    found: Sequence[FunctionDrafts] = tuple(entries)
    positions = [(i, j) for i, entry in enumerate(found) for j in range(len(entry.drafts))]

    def sort_key(position: tuple[int, int]) -> tuple[object, ...]:
        draft = found[position[0]].drafts[position[1]]
        return (draft.file, draft.lines, _KIND_ORDER[draft.kind], draft.text, position)

    codes = {position: n for n, position in enumerate(sorted(positions, key=sort_key), start=1)}
    functions = []
    for i, entry in enumerate(found):
        facts = tuple(
            Fact(f"FA-{codes[(i, j)]}", d.kind, d.file, d.lines, d.text)
            for j, d in sorted(enumerate(entry.drafts), key=lambda pair: codes[(i, pair[0])])
        )
        functions.append(FunctionFacts(entry.function, facts, entry.unreadable))
    return CodeFacts(tuple(functions))
