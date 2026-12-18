"""`finish_pass` (harness): the model closes its review pass by listing what it checked.

Only the structure of the list is checked. Whether it is complete or its verdicts hold cannot
be known without facts about the code, and `no_issue` is always a valid verdict. It is
not asked for the attack tried or the blocking lines: it tends to fill them in for form's sake
and to report more false positives.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from vulnscan.application.ports.outbound.reasoning.llm_port import ToolSpec
from vulnscan.application.prompts.c2a_review_passes import ReviewPass
from vulnscan.domain.value_objects.location.source_span import SourceSpan

NAME = "finish_pass"
NO_ISSUE = "no_issue"
REPORTED = "reported"
MAX_PROBLEMS = 5

_ITEM = {
    "type": "object",
    "properties": {
        "subject": {"type": "string", "description": "What you examined"},
        "file": {"type": "string"},
        "lines": {"type": "array", "items": {"type": "integer"}},
        "reason": {"type": "string", "description": "One sentence"},
        "verdict": {"type": "string", "enum": [NO_ISSUE, REPORTED]},
        "record_id": {"type": "string", "description": "Id of the finding, if you have it"},
    },
    "required": ["subject", "lines", "reason", "verdict"],
}

SPEC = ToolSpec(
    NAME,
    "Close this review pass with the list of everything you checked in it.",
    {
        "type": "object",
        "properties": {"checked": {"type": "array", "items": _ITEM}},
        "required": ["checked"],
    },
)


@dataclass(frozen=True, slots=True)
class Submission:
    pass_name: str
    accepted: bool
    checked: int
    problems: tuple[str, ...]
    result: dict[str, object]


class PassReview:
    """The state of one pass. A list rejected once is accepted the second time with its problems
    kept as a flag, so a model that cannot satisfy the check does not burn the whole budget."""

    def __init__(
        self,
        review_pass: ReviewPass,
        files: Mapping[str, Sequence[str]],  # path -> source lines
        default_file: str,
    ) -> None:
        self._pass = review_pass
        self._files = dict(files)
        self._default_file = default_file
        self._rejected = False
        self.done = False
        self.flagged = False

    @property
    def name(self) -> str:
        return self._pass.name

    def submit(
        self, arguments: Mapping[str, object], recorded: Mapping[str, SourceSpan]
    ) -> Submission:
        """`recorded`: where each finding recorded in this pass sits, by record id."""
        items = arguments.get("checked")
        checked = items if isinstance(items, list) else []
        problems = self._problems(checked, recorded)
        if problems and not self._rejected:
            self._rejected = True
            result: dict[str, object] = {"accepted": False, "problems": list(problems)}
            return Submission(self.name, False, len(checked), problems, result)
        self.done = True
        self.flagged = bool(problems)
        return Submission(self.name, True, len(checked), problems, {"accepted": True})

    def _problems(
        self, checked: list[object], recorded: Mapping[str, SourceSpan]
    ) -> tuple[str, ...]:
        if not checked:
            return (f"checked is empty: list one item per {self._pass.list_what}",)
        problems: list[str] = []
        for index, item in enumerate(checked):
            problem = self._item_problem(item, recorded)
            if problem:
                problems.append(f"checked[{index}]: {problem}")
        if len(problems) > MAX_PROBLEMS:
            more = len(problems) - MAX_PROBLEMS
            problems = [*problems[:MAX_PROBLEMS], f"{more} more items have such problems"]
        return tuple(problems)

    def _item_problem(self, item: object, recorded: Mapping[str, SourceSpan]) -> str | None:
        if not isinstance(item, dict):
            return "not an object"
        for key in ("subject", "reason"):
            if not _is_text(item.get(key)):
                return f"missing {key}"
        verdict = item.get("verdict")
        if verdict not in (NO_ISSUE, REPORTED):
            return f"verdict must be {NO_ISSUE} or {REPORTED}"
        # With a single file there is nothing to tell apart: a misspelled name is harmless.
        only = len(self._files) == 1
        file = self._default_file if only else item.get("file") or self._default_file
        if not isinstance(file, str) or file not in self._files:
            return f"unknown file {file}"
        lines = item.get("lines")
        if not isinstance(lines, list) or not lines:
            return "lines is empty"
        last = len(self._files[file])
        if not all(_is_line(n, last) for n in lines):
            return f"lines must be between 1 and {last}"
        if verdict == REPORTED and item.get("record_id") not in recorded:
            covered = any(
                span.file == file and any(span.line_start <= n <= span.line_end for n in lines)
                for span in recorded.values()
            )
            if not covered:
                return "reported, but no recorded finding covers these lines"
        return None


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_line(value: object, last: int) -> bool:
    # Function call arguments may carry whole numbers as floats.
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return value == int(value) and 1 <= value <= last
