"""Anchoring check: a finding must point to a real file, line and function.

With an AST (code compiles): the start line must be inside the named function, the end line
must not exceed the function end by more than `END_TOLERANCE` lines. Without an AST: only check that
the function name appears in the file (string match).

Before Solidity 0.5 a constructor could be a function named like its contract, and a fallback
was a function without a name; findings may call them `constructor` and `fallback`.
"""

import re
from collections.abc import Sequence

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

_SPECIAL_FUNCTIONS = frozenset({"constructor", "fallback", "receive"})
END_TOLERANCE = 1


def ungrounded_reason(
    finding: Finding, bundle: CodeBundle, functions: Sequence[FunctionRange] = ()
) -> str | None:
    """Return the reason if the finding cannot be anchored; `None` if it can."""
    span = finding.span
    source = bundle.file(span.file)
    if source is None:
        return f"File {span.file} is not in the input"
    line_count = len(source.lines())
    if span.line_end > line_count:
        return f"Line {span.line_end} exceeds the {line_count} lines of {span.file}"
    if not finding.function:
        return None
    name = finding.function
    in_file = [f for f in functions if f.file == span.file]
    if not in_file:
        return _textual_reason(name, source.content, span.file)
    candidates = [f for f in in_file if _is_named(f, name)]
    if not candidates:
        return f"No function {name} in {span.file}"
    for fn in candidates:
        if fn.contains_line(span.line_start) and span.line_end <= fn.line_end + END_TOLERANCE:
            return None
    ranges = ", ".join(f"{f.line_start}-{f.line_end}" for f in candidates)
    return f"Lines {span.line_start}-{span.line_end} not inside function {name} (lines {ranges})"


def _is_named(function: FunctionRange, name: str) -> bool:
    if function.name == name:
        return True
    return name == "constructor" and function.name == function.contract


def _textual_reason(name: str, content: str, path: str) -> str | None:
    if name in _SPECIAL_FUNCTIONS:
        patterns = [rf"\b{name}\s*\("]
        if name == "fallback":
            patterns.append(r"\bfunction\s*\(\s*\)")
        elif name == "constructor":
            contracts = re.findall(r"\bcontract\s+(\w+)", content)
            patterns.extend(rf"\bfunction\s+{re.escape(c)}\s*\(" for c in contracts)
    else:
        patterns = [rf"\b(function|modifier)\s+{re.escape(name)}\s*\("]
    if not any(re.search(pattern, content) for pattern in patterns):
        return f"No function {name} in {path}"
    return None
