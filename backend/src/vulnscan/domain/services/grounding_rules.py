"""Anchoring check: a finding must point to a real file, real code and, when it names
a function, to lines of that function.

Function ranges come from the AST, or from the outline of the text for a file without one. The
start line must be inside the named function; the end line may pass its end by at most
`END_TOLERANCE` lines.

What it does not prove: that the flaw is on those lines. An anchored finding can still be wrong,
so the unanchored rate is a lower bound of hallucination; correctness is measured against labels
and by grading. A finding that names no function (a state variable, a whole contract) is only
checked by line, see `names_function`.

Before Solidity 0.5 a constructor could be a function named like its contract, and a fallback
was a function without a name; findings may call them `constructor` and `fallback`. How a name is
written is not held against a finding: `pay(uint256)`, `Vault.pay` and `()` are understood.
"""

import re
from collections.abc import Sequence

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.source_outline import functions_of, has_code
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

END_TOLERANCE = 1
_WRITTEN_NAME = re.compile(r"(?:function\s+)?(?:[\w$]+\.)?([\w$]+)\s*(?:\(.*\))?", re.DOTALL)


def names_function(finding: Finding) -> bool:
    """False for the weaker anchoring: file and lines only."""
    return bool(finding.function)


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
    if not has_code(source.content, span.line_start, span.line_end):
        return f"Lines {span.line_start}-{span.line_end} of {span.file} hold no code"
    if not finding.function:
        return None
    name = _plain_name(finding.function)
    in_file = functions_of(span.file, source.content, functions)
    candidates = [f for f in in_file if _is_named(f, name)]
    if not candidates:
        return f"No function {name} in {span.file}"
    for fn in candidates:
        if fn.contains_line(span.line_start) and span.line_end <= fn.line_end + END_TOLERANCE:
            return None
    ranges = ", ".join(f"{f.line_start}-{f.line_end}" for f in candidates)
    return f"Lines {span.line_start}-{span.line_end} not inside function {name} (lines {ranges})"


def _plain_name(written: str) -> str:
    name = written.strip().strip("<>")
    if re.match(r"(function\s*)?\(\s*\)", name):
        return "fallback"
    signature = _WRITTEN_NAME.fullmatch(name)
    return signature[1] if signature else name


def _is_named(function: FunctionRange, name: str) -> bool:
    if function.name == name:
        return True
    return name == "constructor" and function.name == function.contract
