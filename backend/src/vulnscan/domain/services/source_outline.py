"""Where functions are in Solidity text, for files the compiler gave no AST for.

Comments and strings are blanked first, so a function that is only mentioned in one is never
found. Braces are then matched; this is not a parser, but it gives the same line ranges as the
AST for code that is written normally.
"""

import re
from collections.abc import Sequence

from vulnscan.domain.value_objects.location.function_range import FunctionRange

_COMMENT_OR_STRING = re.compile(
    r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.DOTALL
)
_DEFINITION = re.compile(
    r"\b(?:(?:contract|library|interface)\s+(?P<contract>\w+)"
    r"|function\s+(?P<function>[\w$]+)\s*\("
    # Old-style fallback. Without a body it is a variable of function type.
    r"|function\s*(?P<unnamed>\(\s*\))(?=[^;{}=]*\{)"
    r"|modifier\s+(?P<modifier>[\w$]+)"
    r"|(?P<special>constructor|fallback|receive)\s*\()"
)
_CODE = re.compile(r"\w")


def blank_comments_and_strings(text: str) -> str:
    """Same length and same lines, with comments and strings replaced by spaces."""
    return _COMMENT_OR_STRING.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)


def has_code(text: str, line_start: int, line_end: int) -> bool:
    """Whether the lines hold more than comments, strings, blanks and braces."""
    lines = blank_comments_and_strings(text).split("\n")
    return any(_CODE.search(line) for line in lines[line_start - 1 : line_end])


def functions_of(file: str, text: str, known: Sequence[FunctionRange]) -> tuple[FunctionRange, ...]:
    """The AST ranges of the file when the compiler gave any, else the outline."""
    return tuple(f for f in known if f.file == file) or outline_functions(file, text)


def outline_functions(file: str, text: str) -> tuple[FunctionRange, ...]:
    """Functions and modifiers, named as `FunctionRange` documents."""
    code = blank_comments_and_strings(text)
    ranges: list[FunctionRange] = []
    contract = ""
    position = 0
    while match := _DEFINITION.search(code, position):
        position = match.end()
        if match["contract"]:
            contract = match["contract"]
            continue
        name = match["function"] or match["modifier"] or match["special"] or "fallback"
        end = _definition_end(code, match.end())
        ranges.append(
            FunctionRange(
                file=file,
                contract=contract,
                name=name,
                line_start=code.count("\n", 0, match.start()) + 1,
                line_end=code.count("\n", 0, end) + 1,
            )
        )
        position = end  # nothing is defined inside a body
    return tuple(ranges)


def _definition_end(code: str, start: int) -> int:
    """Offset of the closing brace of the body, or of the `;` when there is none."""
    depth = 0
    for offset in range(start, len(code)):
        char = code[offset]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth <= 0:
                return offset
        elif char == ";" and depth == 0:
            return offset
    return len(code)
