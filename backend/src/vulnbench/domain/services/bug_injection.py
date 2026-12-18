"""Inject a bug snippet into a host contract, keeping exact label lines (L5, self-built data).

A template is Solidity text with `{{name}}` placeholders. A line ending in `//@bug` shows the
vulnerability; a line ending in `//@spot` marks the same place in the fixed twin. Markers are
removed when rendering, so the code carries no hint. The snippet goes in between two members
of the host's last contract, after a line that closes a member at one indent level (`    }`)
and is followed by a blank line.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass

_PLACEHOLDER = re.compile(r"\{\{(\w+)\}\}")
_MARKER = re.compile(r"\s*//@(bug|spot)\s*$")


@dataclass(frozen=True, slots=True)
class RenderedSnippet:
    lines: tuple[str, ...]
    marked: tuple[int, ...]  # 0-based indexes into `lines`


def placeholders(template: str) -> set[str]:
    return set(_PLACEHOLDER.findall(template))


def render(template: str, names: Mapping[str, str]) -> RenderedSnippet:
    missing = placeholders(template) - set(names)
    if missing:
        raise ValueError(f"No name for placeholders: {sorted(missing)}")
    lines: list[str] = []
    marked: list[int] = []
    for raw in template.strip("\n").splitlines():
        text = _PLACEHOLDER.sub(lambda m: names[m.group(1)], raw)
        if _MARKER.search(text):
            text = _MARKER.sub("", text)
            marked.append(len(lines))
        lines.append(text.rstrip())
    return RenderedSnippet(tuple(lines), tuple(marked))


def insertion_points(host: str) -> list[int]:
    """0-based indexes of lines after which a snippet may go: a `    }` that closes a member of
    the last contract and is followed by a blank line."""
    lines = host.splitlines()
    last_contract = max(
        (i for i, line in enumerate(lines) if re.match(r"(abstract\s+)?contract\s", line)),
        default=-1,
    )
    return [
        i
        for i in range(max(last_contract, 0), len(lines) - 1)
        if lines[i] == "    }" and lines[i + 1].strip() == ""
    ]


def inject(host: str, snippet: RenderedSnippet, after: int) -> tuple[str, tuple[int, ...]]:
    """Host text with the snippet after line `after` (0-based), and the 1-based line numbers of
    the snippet's marked lines in the result."""
    lines = host.splitlines()
    if not 0 <= after < len(lines):
        raise ValueError(f"Insertion line {after} outside the host")
    first = after + 2  # 0-based index of the snippet's first line, after one blank line
    out = [*lines[: after + 1], "", *snippet.lines, *lines[after + 1 :]]
    ending = "\n" if host.endswith("\n") else ""
    return "\n".join(out) + ending, tuple(first + i + 1 for i in snippet.marked)
