"""Apply line-based fix edits to the source and compute a unified diff. The LLM writes no diff."""

import difflib
import itertools
import re
from collections import Counter
from collections.abc import Sequence

from vulnscan.domain.errors import InvalidFixEdits
from vulnscan.domain.value_objects.fix.fix_edit import FixEdit


def apply_fix_edits(content: str, edits: Sequence[FixEdit]) -> str:
    if not edits:
        raise InvalidFixEdits("No fix edits")
    lines = content.splitlines()
    ordered = sorted(edits, key=lambda e: e.line_start)
    for prev, cur in itertools.pairwise(ordered):
        if cur.line_start <= prev.line_end:
            raise InvalidFixEdits(
                f"Two fix edits overlap: {prev.line_start}-{prev.line_end} "
                f"and {cur.line_start}-{cur.line_end}"
            )
    if ordered[-1].line_end > len(lines):
        raise InvalidFixEdits(f"Fix edit goes beyond the file's {len(lines)} lines")
    for edit in reversed(ordered):
        lines[edit.line_start - 1 : edit.line_end] = edit.replacement.splitlines()
    trailing = "\n" if content.endswith("\n") else ""
    return "\n".join(lines) + trailing


# Lines acting as guards: condition checks, permission checks, reentrancy locks.
_GUARD = re.compile(
    r"\b(require|assert|revert)\b|\bonly[A-Z]\w*|\bnonReentrant\b"
    r"|msg\.sender\s*==|==\s*msg\.sender"
)


def _guards_missing_from(source: str, other: str) -> list[str]:
    """Guard lines of `source` that are absent from `other` (compared with whitespace stripped)."""
    remaining = Counter(line.strip() for line in other.splitlines())
    missing: list[str] = []
    for line in source.splitlines():
        text = line.strip()
        if remaining[text] > 0:
            remaining[text] -= 1
        elif text and _GUARD.search(text):
            missing.append(text)
    return missing


def removed_guards(before: str, after: str) -> list[str]:
    """Guard lines removed, only when the fix **reduces** the number of guard lines.

    Lines that are merely moved do not count. Replacing one check with another (e.g. `tx.origin`
    to `msg.sender`) does not count. A heuristic to prompt human review, not a conclusion.
    """
    removed = _guards_missing_from(before, after)
    added = _guards_missing_from(after, before)
    return removed if len(removed) > len(added) else []


def unified_diff(before: str, after: str, path: str, context: int = 3) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            n=context,
        )
    )
