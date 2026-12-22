"""C2a-v2: one call that fills a review sheet per function, then at most one more that
looks again at the functions whose "no issue" is doubtful. Which ones is decided in code.

The log names the call that found each finding, so a run also shows what it would have reported
with the first call alone.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from vulnscan.application.pipeline.finding_parsing import parse_findings
from vulnscan.application.pipeline.grounding_stage import split_by_grounding
from vulnscan.application.pipeline.json_answer import (
    JsonAnswer,
    MalformedAnswer,
    UnusableAnswer,
    array,
    ask_for_json,
)
from vulnscan.application.pipeline.llm_trace import EventSink, LlmTracer
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmMessage,
    LlmRequest,
    LlmUsage,
)
from vulnscan.application.prompts import c2a_v2_review_sheet as prompt
from vulnscan.application.prompts.c2b_review_sheet import sheet_prompt
from vulnscan.application.prompts.function_excerpt import build_excerpt_message
from vulnscan.application.prompts.source_listing import build_user_message
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.finding_merger import merge_findings
from vulnscan.domain.services.review_triage import contested_functions
from vulnscan.domain.services.source_outline import functions_of
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

# Lines of the functions themselves. Their context (declarations, modifiers) comes on top, yet the
# excerpt holds only lines the first call already read plus a list of names, so it is at most
# slightly longer than that prompt (1.09 times, over all benchmark samples).
# Enough for every dev sample: the largest needs 1,262.
MAX_SECOND_LOOK_LINES = 1300


@dataclass(frozen=True, slots=True)
class ReasoningOutcome:
    findings: tuple[Finding, ...]
    rejected: tuple[str, ...]
    model: str
    prompt_version: str
    usage: LlmUsage
    attempts: int  # LLM calls made
    note: str = ""  # shown with the step


@dataclass(frozen=True, slots=True)
class Sheet:
    findings: tuple[Finding, ...]
    rejected: tuple[str, ...]
    entries: int
    harm: tuple[tuple[str, str, int], ...]  # (file, name, first line) with `harm` true


def run_review_sheet(
    bundle: CodeBundle,
    functions: Sequence[FunctionRange],
    tracer: LlmTracer,
    emit: EventSink,
    *,
    bypass_cache: bool = False,
    keep_partial: bool = True,
    facts_appendix: str = "",
) -> ReasoningOutcome:
    """`functions`: ranges from the compiler, empty when it gave none. The findings returned are
    already merged; the unanchored ones are kept, to be set apart later.

    When the second call fails (provider error or unreadable answer), `keep_partial` returns what
    the first one found and says so; otherwise the error is raised.

    `facts_appendix` is appended after the code in the first call. Empty means the call is the
    same as C2a-v2's, character for character.
    """
    ledger = _Ledger(bundle, functions, emit)
    sheet = sheet_prompt(bool(facts_appendix))
    first = _ask(
        tracer,
        sheet.system,
        build_user_message(bundle) + facts_appendix,
        sheet.schema,
        sheet.version,
        turn=1,
        default_file=bundle.main_path,
        bypass_cache=bypass_cache,
    )
    ledger.add(first.value, turn=1)
    usage, calls = first.usage, first.attempts
    contested = contested_functions(
        bundle,
        ledger.kept,
        functions,
        admitted_harm=_admitted(bundle, functions, first.value),
        max_lines=MAX_SECOND_LOOK_LINES,
    )
    emit(
        "review.contested",
        {
            "functions": [
                {"file": f.file, "function": f.name, "lines": f"{f.line_start}-{f.line_end}"}
                for f in contested
            ],
        },
    )
    note = f"{len(contested)} functions looked at again"
    if contested:
        tracer.start_conversation()
        try:
            second = _ask(
                tracer,
                prompt.SECOND_LOOK_SYSTEM_PROMPT,
                build_excerpt_message(bundle, contested, functions),
                prompt.SECOND_LOOK_SCHEMA,
                prompt.SECOND_LOOK_VERSION,
                turn=2,
                default_file=bundle.main_path,
                bypass_cache=bypass_cache,
            )
        except UnusableAnswer as exc:
            if not keep_partial:
                raise
            # The first call stands on its own, so its findings are not thrown away.
            usage, calls = _plus(usage, exc.usage), calls + exc.attempts
            note = f"PARTIAL, second look unusable: {exc}"
        except LlmCallFailed as exc:
            if not keep_partial:
                raise
            note = f"PARTIAL, second look failed: {exc}"
        else:
            ledger.add(second.value, turn=2)
            usage, calls = _plus(usage, second.usage), calls + second.attempts
    return ReasoningOutcome(
        findings=(*ledger.kept, *ledger.unanchored),
        rejected=tuple(ledger.rejected),
        model=first.model,
        prompt_version=f"{sheet.version} + {prompt.SECOND_LOOK_VERSION}",
        usage=usage,
        attempts=calls,
        note=note,
    )


class _Ledger:
    """Findings of both calls: anchored, then merged, each with the call that recorded it."""

    def __init__(
        self, bundle: CodeBundle, functions: Sequence[FunctionRange], emit: EventSink
    ) -> None:
        self._bundle = bundle
        self._functions = functions
        self._emit = emit
        self._recorded = 0
        self._ids: dict[int, str] = {}  # id() of a kept finding -> record id
        self.kept: list[Finding] = []
        self.unanchored: list[Finding] = []
        self.rejected: list[str] = []

    def add(self, sheet: Sheet, turn: int) -> None:
        self._emit(
            "review.sheet",
            {
                "turn": turn,
                "functions": sheet.entries,
                "harm": len(sheet.harm),
                "findings": len(sheet.findings),
                "rejected": list(sheet.rejected),
            },
        )
        self.rejected += sheet.rejected
        for finding in sheet.findings:
            self._recorded += 1
            record_id = f"R-{self._recorded:02d}"
            self._emit("finding.recorded", _event(record_id, finding) | {"turn": turn})
            anchored, _ = split_by_grounding([finding], self._bundle, self._functions)
            if not anchored:
                self.unanchored.append(finding)
                continue
            # After anchoring, so a finding with wrong lines cannot absorb a correct one.
            self.kept, merged = merge_findings([*self.kept, finding])
            if merged:
                into = self._ids[id(merged[0].into)]
                self._emit("finding.merged", _event(record_id, finding) | {"into_record_id": into})
            else:
                self._ids[id(finding)] = record_id


def _event(record_id: str, finding: Finding) -> dict[str, object]:
    cited = {"fact_ids": list(finding.fact_ids)} if finding.fact_ids else {}
    return cited | {
        "record_id": record_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "category": finding.category.value,
        "file": finding.span.file,
        "function": finding.function,
        "line_start": finding.span.line_start,
        "line_end": finding.span.line_end,
    }


def _ask(
    tracer: LlmTracer,
    system: str,
    user: str,
    schema: Mapping[str, object],
    version: str,
    *,
    turn: int,
    default_file: str,
    bypass_cache: bool,
) -> JsonAnswer[Sheet]:
    request = LlmRequest(
        messages=(LlmMessage("system", system), LlmMessage("user", user)),
        response_schema=schema,
        bypass_cache=bypass_cache,
    )
    return ask_for_json(
        tracer,
        request,
        lambda payload: read_sheet(payload, default_file, schema),
        prompt_version=version,
        turn=turn,
    )


def read_sheet(
    payload: dict[str, object],
    default_file: str,
    schema: Mapping[str, object] = prompt.SHEET_SCHEMA,
) -> Sheet:
    """A field the schema requires that is missing or mistyped makes the answer malformed, asked
    again: read as empty or false, it would turn a lost judgement into "no issue". A broken finding
    is dropped with a reason. A function left out of the sheet is not an error: the second look
    picks it up if it shows a risk signal."""
    entries = array(payload, "functions")
    groups: list[tuple[str, list[object]]] = [(default_file, array(payload, "contract_level"))]
    harm: list[tuple[str, str, int]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise MalformedAnswer(f"Function {index} is not an object")
        for field, kind in _required_fields(schema):
            if type(entry.get(field)) is not kind:  # `True` is not a line number
                raise MalformedAnswer(f"Function {index}: {field} missing or not {kind.__name__}")
        file = entry["file"] or default_file
        if entry["harm"]:
            harm.append((file, entry["name"], entry["line_start"]))
        groups.append((file, [_named_after(f, entry) for f in entry["findings"]]))
    findings: list[Finding] = []
    rejected: list[str] = []
    for file, items in groups:
        good, bad = parse_findings(items, file)
        findings += good
        rejected += bad
    return Sheet(tuple(findings), tuple(rejected), len(entries), tuple(harm))


def _named_after(finding: object, entry: Mapping[str, Any]) -> object:
    """A finding that left out `function` takes the entry's name when its lines are inside the
    entry, so anchoring still checks the name against the code."""
    if not isinstance(finding, dict) or finding.get("function"):
        return finding
    start, end = finding.get("line_start"), finding.get("line_end")
    if not (isinstance(start, int) and isinstance(end, int)):
        return finding
    if entry["line_start"] <= start and end <= entry["line_end"]:
        return {**finding, "function": entry["name"]}
    return finding


_PYTHON_TYPES = {"string": str, "integer": int, "boolean": bool, "array": list}


def _required_fields(schema: Mapping[str, Any]) -> list[tuple[str, type]]:
    entry = schema["properties"]["functions"]["items"]
    return [(f, _PYTHON_TYPES[entry["properties"][f]["type"]]) for f in entry["required"]]


def _admitted(
    bundle: CodeBundle, known: Sequence[FunctionRange], sheet: Sheet
) -> frozenset[FunctionRange]:
    marked = set(sheet.harm)
    return frozenset(
        fn
        for source in bundle.files
        for fn in functions_of(source.path, source.content, known)
        if any(
            file == fn.file and name == fn.name and fn.contains_line(line)
            for file, name, line in marked
        )
    )


def _plus(a: LlmUsage, b: LlmUsage) -> LlmUsage:
    return LlmUsage(a.input_tokens + b.input_tokens, a.output_tokens + b.output_tokens)
