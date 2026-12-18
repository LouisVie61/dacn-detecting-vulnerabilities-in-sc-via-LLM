"""The user message of the second call of C2a-v2: selected functions with the context needed to
judge them, under their original line numbers.

Context is the code outside functions in the same file (state variables, types, contract headers)
and every modifier named in the header of a selected function, wherever it is defined.
"""

import re
from collections.abc import Sequence

from vulnscan.domain.services.source_outline import blank_comments_and_strings, functions_of
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


def build_excerpt_message(
    bundle: CodeBundle,
    selected: Sequence[FunctionRange],
    known: Sequence[FunctionRange] = (),
) -> str:
    code = {f.path: blank_comments_and_strings(f.content).split("\n") for f in bundle.files}
    ranges = {f.path: functions_of(f.path, f.content, known) for f in bundle.files}
    used = {name for fn in selected for name in re.findall(r"\w+", _header(code[fn.file], fn))}
    names = ", ".join(f"{fn.contract}.{fn.name} (line {fn.line_start})" for fn in selected)
    parts = [f"Functions to review: {names}", ""]
    for source in bundle.files:
        inside = {n for fn in ranges[source.path] for n in range(fn.line_start, fn.line_end + 1)}
        shown: set[int] = set()
        for fn in ranges[source.path]:
            modifier = fn.name in used and re.search(
                rf"\bmodifier\s+{re.escape(fn.name)}\b", code[source.path][fn.line_start - 1]
            )
            if fn in selected or modifier:
                shown.update(range(fn.line_start, fn.line_end + 1))
        if not shown:
            continue
        if any(fn.file == source.path for fn in selected):
            shown.update(
                n
                for n, line in enumerate(code[source.path], start=1)
                if n not in inside and line.strip()
            )
        parts += [f"=== File: {source.path} ===", *_numbered(source.lines(), shown), ""]
    return "\n".join(parts)


def _header(lines: Sequence[str], fn: FunctionRange) -> str:
    return "\n".join(lines[fn.line_start - 1 : fn.line_end]).partition("{")[0]


def _numbered(lines: Sequence[str], shown: set[int]) -> list[str]:
    width = len(str(len(lines)))
    out: list[str] = []
    previous = 0
    for number in sorted(n for n in shown if n <= len(lines)):
        if any(line.strip() for line in lines[previous : number - 1]):
            out.append(f"{'...':>{width}}")
        out.append(f"{number:>{width}} | {lines[number - 1]}")
        previous = number
    if any(line.strip() for line in lines[previous:]):
        out.append(f"{'...':>{width}}")
    return out
