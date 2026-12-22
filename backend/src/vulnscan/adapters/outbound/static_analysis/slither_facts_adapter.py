"""C2b: Facts about each function, read from Slither's structure (CFG and SlithIR), no detectors.

A Fact is a structural statement ("this write is reachable from that external call", "no check on
the caller dominates this write"), never a verdict. Anything the code below cannot read is stated
as `unreadable` with a reason, and anything it follows only partly (calls into other functions)
is labelled "via <function>" in the text.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnscan.adapters.outbound.static_analysis.slither_project import (
    SlitherProjectError,
    SolcLocator,
    slither_project,
)
from vulnscan.application.ports.outbound.analysis.code_facts_port import CodeFactsUnavailable
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle
from vulnscan.domain.value_objects.static_analysis.code_facts import (
    CodeFacts,
    FactDraft,
    FactKind,
    FunctionDrafts,
    number_facts,
)

_MAX_DEPTH = 3  # how far to follow internal calls
_BLOCK_VARIABLES = ("block.timestamp", "block.number", "block.prevrandao", "block.difficulty")
_CALLER_VARIABLES = ("msg.sender", "tx.origin")


@dataclass(frozen=True, slots=True)
class _Event:
    kind: str  # call, write, check, tx_origin, block, division, delegatecall, assembly
    line: int
    text: str
    variable: str | None = None  # for writes
    via: str | None = None  # name of the internal function the event lives in


class SlitherCodeFacts:
    def __init__(self, solc_for: SolcLocator) -> None:
        self._solc_for = solc_for

    def extract(self, bundle: CodeBundle, functions: Sequence[FunctionRange]) -> CodeFacts:
        try:
            with slither_project(bundle, self._solc_for) as (slither, root):
                index = _index_functions(slither, root)
                return number_facts(_facts_of(f, index, root) for f in functions)
        except SlitherProjectError as exc:
            raise CodeFactsUnavailable(str(exc)) from exc


def _relative(source_mapping: Any, root: Path) -> str | None:
    try:
        return (
            Path(source_mapping.filename.absolute).resolve().relative_to(root.resolve()).as_posix()
        )
    except (ValueError, AttributeError):
        return None


def _index_functions(slither: Any, root: Path) -> dict[tuple[str, str, str, int], Any]:
    index: dict[tuple[str, str, str, int], Any] = {}
    for contract in slither.contracts:
        for function in contract.functions_and_modifiers_declared:
            rel = _relative(function.source_mapping, root)
            if rel is None or not function.source_mapping.lines:
                continue
            index[(rel, contract.name, function.name, min(function.source_mapping.lines))] = (
                function
            )
    return index


def _facts_of(
    target: FunctionRange, index: dict[tuple[str, str, str, int], Any], root: Path
) -> FunctionDrafts:
    function = index.get((target.file, target.contract, target.name, target.line_start))
    if function is None:
        return FunctionDrafts(target, unreadable="Slither has no such function")
    if not function.is_implemented:
        return FunctionDrafts(target)  # no body: nothing to read, and nothing is missing
    try:
        drafts = _drafts(function, target, root)
    except Exception as exc:  # Slither fails on some IR; one function must not sink the scan
        return FunctionDrafts(target, unreadable=f"{type(exc).__name__}: {exc}"[:200])
    return FunctionDrafts(target, tuple(drafts))


def _temporary(destination: Any) -> bool:
    return str(destination).startswith(("TMP_", "REF_"))


def _to(destination: Any) -> str:
    """ " to `x`" for a named target; nothing for a temporary Slither made up (TMP_n, REF_n)."""
    return "" if _temporary(destination) else f" to `{destination}`"


def _named(destination: Any) -> str:
    return "" if _temporary(destination) else f"{destination}."


# --- events -------------------------------------------------------------------------------------


def _node_events(node: Any, via: str | None, depth: int, seen: frozenset[Any]) -> list[_Event]:
    from slither.core.cfg.node import NodeType
    from slither.core.declarations import Modifier
    from slither.slithir.operations import (
        Binary,
        BinaryType,
        HighLevelCall,
        InternalCall,
        LibraryCall,
        LowLevelCall,
        Send,
        Transfer,
    )

    line = min(node.source_mapping.lines) if node.source_mapping.lines else 0
    events: list[_Event] = []
    suffix = f" (via {via})" if via else ""
    if node.type == NodeType.ASSEMBLY:
        events.append(_Event("assembly", line, f"Inline assembly block{suffix}", via=via))
    for variable in node.state_variables_written:
        events.append(
            _Event(
                "write",
                line,
                f"writes state variable `{variable.name}`{suffix}",
                variable.name,
                via,
            )
        )
    names = {str(v) for v in node.solidity_variables_read}
    if "tx.origin" in names:
        events.append(_Event("tx_origin", line, f"Reads tx.origin{suffix}", via=via))
    for name in _BLOCK_VARIABLES:
        if name in names:
            events.append(_Event("block", line, f"Reads {name}{suffix}", via=via))
    if names & set(_CALLER_VARIABLES) and (
        node.contains_require_or_assert() or node.type == NodeType.IF
    ):
        who = " and ".join(sorted(names & set(_CALLER_VARIABLES)))
        events.append(_Event("check", line, f"Condition on {who}{suffix}", via=via))
    for ir in node.irs:
        if isinstance(ir, LibraryCall):
            continue
        if isinstance(ir, LowLevelCall):
            name = str(ir.function_name)
            value = " sending ether" if ir.call_value is not None else ""
            kind = "delegatecall" if name == "delegatecall" else "call"
            text = f"Low-level {name}{_to(ir.destination)}{value}{suffix}"
            events.append(_Event(kind, line, text, via=via))
        elif isinstance(ir, HighLevelCall):
            value = " sending ether" if ir.call_value is not None else ""
            text = f"Call to `{_named(ir.destination)}{ir.function_name}()`{value}{suffix}"
            events.append(_Event("call", line, text, via=via))
        elif isinstance(ir, (Transfer, Send)):
            word = "transfer" if isinstance(ir, Transfer) else "send"
            where = _to(ir.destination)
            events.append(_Event("call", line, f"Ether {word}{where}{suffix}", via=via))
        elif isinstance(ir, Binary) and ir.type == BinaryType.DIVISION:
            events.append(_Event("division", line, f"Integer division{suffix}", via=via))
        elif isinstance(ir, InternalCall) and depth < _MAX_DEPTH:
            callee = ir.function
            if (
                callee is not None
                and not isinstance(callee, Modifier)  # modifiers are handled apart, around `_`
                and callee not in seen
                and getattr(callee, "is_implemented", False)
            ):
                for inner in callee.nodes:
                    for event in _node_events(inner, callee.name, depth + 1, seen | {callee}):
                        # the callee's lines are not in this function: pin them to the call site
                        events.append(
                            _Event(event.kind, line, event.text, event.variable, via=callee.name)
                        )
    return events


# --- facts --------------------------------------------------------------------------------------


def _descendants(node: Any) -> set[Any]:
    reached: set[Any] = set()
    stack = list(node.sons)
    while stack:
        current = stack.pop()
        if current in reached:
            continue
        reached.add(current)
        stack.extend(current.sons)
    return reached


def _drafts(function: Any, target: FunctionRange, root: Path) -> list[FactDraft]:
    from slither.core.cfg.node import NodeType
    from slither.core.declarations import Modifier

    file = target.file
    drafts: list[FactDraft] = []

    def add(kind: FactKind, lines: Iterable[int], text: str) -> None:
        drafts.append(FactDraft(kind, file, tuple(lines), text))

    nodes = [n for n in function.nodes if n.type != NodeType.ENTRYPOINT or n.irs]
    per_node = [(n, _node_events(n, None, 0, frozenset({function}))) for n in nodes]
    is_entry = function.visibility in ("public", "external") and not function.is_constructor
    modifiers = [m.name for m in function.modifiers]

    # Modifiers: events before `_` guard the whole body; events after `_` follow the body.
    guard_checks, after_body = _modifier_events(function)

    if function.is_constructor:
        descriptor = "constructor"
    elif isinstance(function, Modifier):
        descriptor = "modifier"
    else:
        descriptor = f"{function.visibility} function"
    if modifiers:
        descriptor += f", modifiers: {', '.join(modifiers)}"
    add(FactKind.ENTRY, [target.line_start], f"Entry: {descriptor}")
    if function.payable:
        add(FactKind.PAYABLE, [target.line_start], "Accepts ether (payable)")

    check_nodes = [n for n, events in per_node if any(e.kind == "check" for e in events)]
    for node, events in per_node:
        for event in events:
            line = event.line
            if event.kind == "call":
                add(FactKind.EXTERNAL_CALL, [line], event.text)
            elif event.kind == "delegatecall":
                add(FactKind.DELEGATECALL, [line], event.text)
            elif event.kind == "tx_origin":
                add(FactKind.TX_ORIGIN, [line], event.text)
            elif event.kind == "block":
                add(FactKind.BLOCK_DATA, [line], event.text)
            elif event.kind == "division":
                add(FactKind.DIVISION, [line], event.text)
            elif event.kind == "assembly":
                add(FactKind.ASSEMBLY, [line], event.text)
            elif event.kind == "check":
                add(FactKind.CALLER_CHECK, [line], event.text)
            elif event.kind == "write":
                guarded = bool(guard_checks) or any(
                    c is not node and c in node.dominators for c in check_nodes
                )
                if is_entry and not guarded:
                    add(
                        FactKind.UNCHECKED_WRITE,
                        [line],
                        f"Writes state variable `{event.variable}`{_via(event)}; no check on "
                        "msg.sender or tx.origin runs before it on any path",
                    )
                else:
                    add(FactKind.STATE_WRITE, [line], _write_text(event, guarded))
    for event in (e for _, e in guard_checks):
        add(
            FactKind.CALLER_CHECK,
            [event.line],
            f"{event.text} (in a modifier, runs before the body)",
        )
    for event in after_body:
        add(FactKind.STATE_WRITE, [event.line], event.text)

    # Call, then write on a path from it (body only).
    for call_node, call_events in per_node:
        calls = [e for e in call_events if e.kind == "call"]
        if not calls:
            continue
        reached = _descendants(call_node)
        for node, events in per_node:
            if node is call_node or node not in reached:
                continue
            for write in (e for e in events if e.kind == "write"):
                add(
                    FactKind.CALL_THEN_WRITE,
                    [calls[0].line, write.line],
                    f"State variable `{write.variable}` is written at line {write.line}, after "
                    f"the external call at line {calls[0].line}, on the same path",
                )
        if call_node in reached:
            add(FactKind.LOOP_CALL, [calls[0].line], "External call inside a loop")

    internal_callers = sorted(
        {c.name for c in _callers(function)}
        if function.visibility in ("internal", "private")
        else set()
    )
    if internal_callers:
        add(
            FactKind.CALLED_BY,
            [target.line_start],
            f"Called from: {', '.join(internal_callers)}",
        )
    return drafts


def _via(event: _Event) -> str:
    return f" (via {event.via})" if event.via else ""


def _write_text(event: _Event, guarded: bool) -> str:
    base = event.text[0].upper() + event.text[1:]
    return base + ("; a check on the caller runs before it" if guarded else "")


def _callers(function: Any) -> list[Any]:
    return (
        list(function.reachable_from_functions)
        if hasattr(function, "reachable_from_functions")
        else []
    )


def _modifier_events(function: Any) -> tuple[list[tuple[Any, _Event]], list[_Event]]:
    """Caller checks that run before `_` in each modifier, and writes that run after it."""
    from slither.core.cfg.node import NodeType

    guards: list[tuple[Any, _Event]] = []
    after: list[_Event] = []
    for modifier in function.modifiers:
        passed = False
        for node in modifier.nodes:
            if node.type == NodeType.PLACEHOLDER:
                passed = True
                continue
            line = min(node.source_mapping.lines) if node.source_mapping.lines else 0
            for event in _node_events(node, None, 0, frozenset({function, modifier})):
                if not passed and event.kind == "check":
                    text = f"{event.text} in modifier {modifier.name}, before the body runs"
                    guards.append((node, _Event("check", line, text)))
                elif passed and event.kind == "write":
                    text = (
                        f"Writes state variable `{event.variable}` in modifier "
                        f"{modifier.name}, after the body has run"
                    )
                    after.append(_Event("write", line, text, event.variable))
    return guards, after
