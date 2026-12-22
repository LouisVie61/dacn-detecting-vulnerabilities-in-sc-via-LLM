"""The Facts appendix of C2b: what static analysis read about each function, as text.

The same Facts always read the same. With no Facts to show it
returns an empty string, which keeps the prompt byte-identical to C2a-v2's (the LLM cache key
depends on it).
"""

from vulnscan.domain.value_objects.static_analysis.code_facts import (
    CodeFacts,
    Fact,
    FactKind,
)

# About 6,000 tokens. Over it, whole kinds are dropped, least useful first (the order of
# `_KEEP_ORDER`), so a function is never cut in the middle. Measured on the dev split: 6 of 64
# samples exceed it.
MAX_APPENDIX_CHARS = 24_000

_KEEP_ORDER = (
    FactKind.CALL_THEN_WRITE,
    FactKind.EXTERNAL_CALL,
    FactKind.DELEGATECALL,
    FactKind.UNCHECKED_WRITE,
    FactKind.TX_ORIGIN,
    FactKind.CALLER_CHECK,
    FactKind.LOOP_CALL,
    FactKind.BLOCK_DATA,
    FactKind.ASSEMBLY,
    FactKind.DIVISION,
    FactKind.ENTRY,
    FactKind.PAYABLE,
    FactKind.STATE_WRITE,
    FactKind.CALLED_BY,
)

_HEADER = """

=== Facts from static analysis ===
A tool read the structure of each function below. A Fact states what the code does, never that
it is vulnerable: decide that yourself. A function that is not listed has no Facts. Line
numbers are those shown above. Cite the codes of the Facts a finding relies on in `fact_ids`.
"""


def _line(fact: Fact) -> str:
    where = ",".join(str(n) for n in fact.lines)
    return f"  {fact.id} [line {where}] {fact.text}\n"


def build_facts_appendix(facts: CodeFacts, max_chars: int = MAX_APPENDIX_CHARS) -> str:
    kept = _kept_kinds(facts, max_chars)
    body: list[str] = []
    dropped: dict[FactKind, int] = {}
    for entry in facts.functions:
        shown = [f for f in entry.facts if f.kind in kept]
        for fact in entry.facts:
            if fact.kind not in kept:
                dropped[fact.kind] = dropped.get(fact.kind, 0) + 1
        label = (
            f"{entry.function.contract}.{entry.function.name} "
            f"({entry.function.file}, lines {entry.function.line_start}-{entry.function.line_end})"
        )
        if entry.unreadable is not None:
            body.append(
                f"Function {label}: the tool could NOT read this function "
                f"({entry.unreadable}). This is not the same as having no Facts.\n"
            )
        elif shown:
            body.append(f"Function {label}:\n" + "".join(_line(f) for f in shown))
    if not body and not dropped:
        return ""
    text = _HEADER + "".join(body)
    if dropped:
        parts = ", ".join(f"{n} {kind.value}" for kind, n in sorted(dropped.items()))
        text += f"Omitted to keep this short: {parts}. Their absence here proves nothing.\n"
    return text


def _kept_kinds(facts: CodeFacts, max_chars: int) -> frozenset[FactKind]:
    cost: dict[FactKind, int] = {}
    for entry in facts.functions:
        for fact in entry.facts:
            cost[fact.kind] = cost.get(fact.kind, 0) + len(_line(fact))
    kept: set[FactKind] = set()
    used = 0
    for kind in _KEEP_ORDER:
        if used + cost.get(kind, 0) > max_chars:
            break
        used += cost.get(kind, 0)
        kept.add(kind)
    return frozenset(kept)
