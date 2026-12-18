"""Signs in the text of a function that make "no issue" worth a second look (C2a-v2).

A sign is not a warning: most functions with one are safe. It only decides which functions are
sent back to the model, and the model is never shown it. Comments and strings are ignored.
"""

import re
from collections.abc import Iterable, Iterator, Mapping
from enum import StrEnum

from vulnscan.domain.services.source_outline import blank_comments_and_strings
from vulnscan.domain.value_objects.location.function_range import FunctionRange


class RiskSignal(StrEnum):
    PAYABLE = "payable"
    EXTERNAL_CALL = "external_call"
    DIVISION = "division"
    TX_ORIGIN = "tx_origin"
    BLOCK_DATA = "block_data"
    DELEGATECALL = "delegatecall"
    ASSEMBLY = "assembly"
    UNGUARDED_WRITE = "unguarded_write"  # writes a state variable, no modifier checks the caller


_IN_BODY = {
    RiskSignal.EXTERNAL_CALL: re.compile(
        r"\.\s*(?:call|send|transfer|transferFrom|safeTransfer|safeTransferFrom)\s*[({.]"
    ),
    RiskSignal.DIVISION: re.compile(r"/|\.div\s*\("),
    RiskSignal.TX_ORIGIN: re.compile(r"\btx\s*\.\s*origin\b"),
    RiskSignal.BLOCK_DATA: re.compile(
        r"\bblock\s*\.\s*(?:timestamp|number|difficulty|prevrandao|coinbase|blockhash)\b"
        r"|\bblockhash\s*\(|\bnow\b"
    ),
    RiskSignal.DELEGATECALL: re.compile(r"\.\s*(?:delegatecall|callcode)\b"),
    RiskSignal.ASSEMBLY: re.compile(r"\bassembly\b"),
}
_STATE_VARIABLE = re.compile(
    r"(?:^|[;{}])\s*(?:mapping\s*\([^;]*?\)|[\w.]+)(?:\s*\[[^\]]*\])*"
    r"(?:\s+(?:public|private|internal))*\s+(?P<name>\w+)\s*(?:=[^;]*)?(?=;)"
)
_WRITE = r"(?:\s*\[[^\]]*\]|\s*\.\s*\w+)*\s*(?:(?:[-+*/%|&^]|<<|>>)?=(?!=)|\+\+|--)"
_MODIFIER = re.compile(r"\s*modifier\s+(?P<name>\w+)")
_CALLER = re.compile(r"\bmsg\s*\.\s*sender\b|\b_?msgSender\b|\btx\s*\.\s*origin\b")
# A role in the name. Not the `only` prefix alone: `onlyWhenNotPaused` checks no caller.
_CALLER_NAME = re.compile(r"auth|owner|admin|role|govern", re.IGNORECASE)
_NOT_A_MODIFIER = re.compile(
    r"\breturns\s*\([^)]*\)|\boverride\s*\([^)]*\)"
    r"|\b(?:public|external|internal|private|view|pure|payable|constant|virtual|override)\b"
)


def state_variables(text: str, functions: tuple[FunctionRange, ...]) -> frozenset[str]:
    """Names assignable outside functions; constants and immutables are left out."""
    lines = blank_comments_and_strings(text).split("\n")
    for fn in functions:
        for index in range(fn.line_start - 1, min(fn.line_end, len(lines))):
            lines[index] = ""
    outside = "\n".join(lines)
    return frozenset(m["name"] for m in _STATE_VARIABLE.finditer(outside))


def merge_verdicts(verdicts: Iterable[tuple[str, bool]]) -> dict[str, bool]:
    """Names are not resolved by contract or inheritance, so definitions that share a name may
    differ: a name passes only when every one of them does. The other answer costs a second look,
    a wrong "guarded" would hide a function."""
    merged: dict[str, bool] = {}
    for name, verdict in verdicts:
        merged[name] = merged.get(name, True) and verdict
    return merged


def _bodies(text: str, functions: tuple[FunctionRange, ...]) -> Iterator[tuple[str, str, str]]:
    """(name, code, body) of every definition that has a body."""
    lines = blank_comments_and_strings(text).split("\n")
    for fn in functions:
        code = "\n".join(lines[fn.line_start - 1 : fn.line_end])
        _, brace, body = code.partition("{")
        if brace:
            yield fn.name, code, body


def reads_of_caller(text: str, functions: tuple[FunctionRange, ...]) -> list[tuple[str, bool]]:
    """For each function and modifier, whether its body reads who is calling."""
    return [(name, bool(_CALLER.search(body))) for name, _, body in _bodies(text, functions)]


def modifier_checks(
    text: str,
    functions: tuple[FunctionRange, ...],
    caller_readers: frozenset[str] = frozenset(),
) -> list[tuple[str, bool]]:
    """For each modifier, whether it looks at who is calling: itself, through a function it calls
    (`caller_readers`), or through one named after a role (`_checkOwner`), which may be in a
    library that was not supplied. A reentrancy lock or a pause does not."""
    checks: list[tuple[str, bool]] = []
    for _, code, body in _bodies(text, functions):
        if match := _MODIFIER.match(code):
            checked = bool(_CALLER.search(body)) or any(
                word in caller_readers or _CALLER_NAME.search(word)
                for word in re.findall(r"\w+", body)
            )
            checks.append((match["name"], checked))
    return checks


def risk_signals(
    text: str,
    function: FunctionRange,
    variables: frozenset[str],
    modifiers: Mapping[str, bool] | None = None,
) -> frozenset[RiskSignal]:
    """Empty for a function without a body. `modifiers`: see `modifier_checks`; one
    that is not listed is judged by its name."""
    lines = blank_comments_and_strings(text).split("\n")
    code = "\n".join(lines[function.line_start - 1 : function.line_end])
    header, brace, body = code.partition("{")
    if not brace:
        return frozenset()
    found = {signal for signal, pattern in _IN_BODY.items() if pattern.search(body)}
    after_parameters = header[header.find(")") + 1 :]
    if re.search(r"\bpayable\b", after_parameters):
        found.add(RiskSignal.PAYABLE)
    used = re.findall(r"\w+", _NOT_A_MODIFIER.sub("", after_parameters))
    known = modifiers or {}
    guarded = any(known.get(word, bool(_CALLER_NAME.search(word))) for word in used)
    if not guarded and _writes(body, variables):
        found.add(RiskSignal.UNGUARDED_WRITE)
    return frozenset(found)


def _writes(body: str, variables: frozenset[str]) -> bool:
    if not variables:
        return False
    names = "|".join(map(re.escape, sorted(variables)))
    return re.search(rf"\b(?:{names})\b{_WRITE}|\bdelete\s+(?:{names})\b", body) is not None
