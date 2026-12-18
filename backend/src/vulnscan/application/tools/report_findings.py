"""`report_findings`: the model submits findings, several per call.

Only the structure is checked, with the same parser as C1. Anchoring is checked later: asking
the model here to correct wrong lines would force the ungrounded rate to zero and make it
useless as a comparison with C1.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from vulnscan.application.pipeline.finding_parsing import MalformedFinding, parse_finding
from vulnscan.application.ports.outbound.reasoning.llm_port import ToolSpec
from vulnscan.application.prompts.c1_single_call import FINDINGS_SCHEMA
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.errors import DomainError

NAME = "report_findings"


def _item_schema() -> object:
    properties = FINDINGS_SCHEMA["properties"]
    assert isinstance(properties, Mapping)
    return properties["findings"]["items"]


SPEC = ToolSpec(
    NAME,
    "Submit confirmed findings. Each element is recorded or rejected with a reason.",
    {
        "type": "object",
        "properties": {"findings": {"type": "array", "items": _item_schema()}},
        "required": ["findings"],
    },
)


@dataclass(frozen=True, slots=True)
class Recorded:
    record_id: str
    turn: int
    finding: Finding


@dataclass(frozen=True, slots=True)
class Rejected:
    turn: int
    reason: str
    item: object


class FindingRecorder:
    def __init__(self, default_file: str, max_recorded: int, first_number: int = 1) -> None:
        self._default_file = default_file
        self._max = max_recorded
        self._first = first_number
        self._seen: dict[tuple[str, int, int, str], str] = {}
        self.recorded: list[Recorded] = []
        self.rejected: list[Rejected] = []

    def run(
        self, arguments: Mapping[str, object], turn: int
    ) -> tuple[dict[str, object], list[Recorded], list[Rejected]]:
        """(result for the model, newly recorded, newly rejected)."""
        items = arguments.get("findings")
        if not isinstance(items, list):
            rejected = Rejected(turn, "findings must be an array", dict(arguments))
            self.rejected.append(rejected)
            return {"error": rejected.reason}, [], [rejected]
        results: list[dict[str, object]] = []
        new: list[Recorded] = []
        bad: list[Rejected] = []
        for index, item in enumerate(items):
            reason, finding = self._check(item)
            if finding is None:
                entry = Rejected(turn, f"Element {index}: {reason}", item)
                self.rejected.append(entry)
                bad.append(entry)
                results.append({"index": index, "status": "rejected", "reason": reason})
                continue
            record = Recorded(f"R-{self._first + len(self.recorded):02d}", turn, finding)
            self._seen[_key(finding)] = record.record_id
            self.recorded.append(record)
            new.append(record)
            results.append({"index": index, "status": "recorded", "id": record.record_id})
        return {"results": results, "recorded_total": len(self.recorded)}, new, bad

    def _check(self, item: object) -> tuple[str, Finding | None]:
        try:
            finding = parse_finding(item, self._default_file)
        except (MalformedFinding, DomainError) as exc:
            return str(exc), None
        duplicate = self._seen.get(_key(finding))
        if duplicate is not None:
            return f"duplicate of {duplicate}", None
        if len(self.recorded) >= self._max:
            return "record limit reached", None
        return "", finding


def _key(finding: Finding) -> tuple[str, int, int, str]:
    """Identifies a finding within one conversation; the run trace joins on the same fields."""
    span = finding.span
    return span.file, span.line_start, span.line_end, finding.category.value
