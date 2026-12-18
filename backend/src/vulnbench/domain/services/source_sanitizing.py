"""Clean Solidity source for the `clean` variant without moving any line.

Labels point at line numbers, so every transformation here keeps the line count: comments are
blanked (their newlines stay), identifiers are renamed in place.
"""

import re
from collections.abc import Callable, Mapping, Sequence

_IDENTIFIER = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b")
_STRING = re.compile(r"(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')")


def blank_comments(text: str) -> str:
    """Remove `//` and `/* */` comments, keep newlines and strings, strip trailing spaces."""
    out: list[str] = []
    i, n = 0, len(text)
    state: str | None = None  # None, "line", "block", or the quote char of an open string
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and nxt == "/":
                state, i = "line", i + 2
                continue
            if c == "/" and nxt == "*":
                state, i = "block", i + 2
                continue
            if c in "\"'":
                state = c
            out.append(c)
            i += 1
        elif state == "line":
            if c == "\n":
                state = None
                out.append(c)
            i += 1
        elif state == "block":
            if c == "*" and nxt == "/":
                state, i = None, i + 2
                continue
            if c == "\n":
                out.append(c)
            i += 1
        else:
            out.append(c)
            if c == "\\" and nxt:
                out.append(nxt)
                i += 2
                continue
            if c == state or c == "\n":
                state = None
            i += 1
    return "\n".join(line.rstrip() for line in "".join(out).split("\n"))


def identifiers(text: str) -> list[str]:
    """Identifiers in code outside string literals, in order of appearance."""
    found: list[str] = []
    for i, part in enumerate(_STRING.split(text)):
        if i % 2 == 0:
            found.extend(_IDENTIFIER.findall(part))
    return found


def plan_renames(
    texts: Sequence[str], is_revealing: Callable[[str], bool], prefix: str = "x"
) -> dict[str, str]:
    """New name `{prefix}{n}` for every identifier `is_revealing` accepts, over several files
    (one mapping keeps cross-file references consistent). Names follow first appearance and
    never collide with names already present."""
    seen = [name for text in texts for name in identifiers(text)]
    present = set(seen)
    mapping: dict[str, str] = {}
    counter = 0
    for name in seen:
        if name in mapping or not is_revealing(name):
            continue
        counter += 1
        while f"{prefix}{counter}" in present:
            counter += 1
        mapping[name] = f"{prefix}{counter}"
    return mapping


def apply_renames(text: str, mapping: Mapping[str, str]) -> str:
    """Replace whole identifiers outside string literals. Run on comment-free text."""
    if not mapping:
        return text
    parts = _STRING.split(text)
    for i in range(0, len(parts), 2):
        parts[i] = _IDENTIFIER.sub(lambda m: mapping.get(m.group(0), m.group(0)), parts[i])
    return "".join(parts)


def rename_identifiers(
    text: str, is_revealing: Callable[[str], bool], prefix: str = "x"
) -> tuple[str, dict[str, str]]:
    mapping = plan_renames([text], is_revealing, prefix)
    return apply_renames(text, mapping), mapping
