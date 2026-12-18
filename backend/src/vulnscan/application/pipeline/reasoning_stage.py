"""C1: one LLM call, parse the returned JSON into Findings.

Structure is checked here with stdlib (application does not use Pydantic). Malformed elements are
dropped with a reason; fully broken JSON triggers exactly one retry.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmMessage,
    LlmPort,
    LlmRequest,
    LlmResponse,
    LlmUsage,
)
from vulnscan.application.prompts import c1_single_call as prompt
from vulnscan.domain.entities.contract import CodeBundle
from vulnscan.domain.entities.finding import Finding, FixEdit
from vulnscan.domain.errors import DomainError
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin

MAX_ATTEMPTS = 2


@dataclass(frozen=True, slots=True)
class ReasoningOutcome:
    findings: tuple[Finding, ...]
    rejected: tuple[str, ...]
    model: str
    prompt_version: str
    usage: LlmUsage
    attempts: int
    raw_responses: tuple[str, ...] = field(default=())


class _Malformed(ValueError):
    pass


def run_reasoning(
    bundle: CodeBundle,
    llm: LlmPort,
    on_call: Callable[[int, LlmRequest, LlmResponse], None] | None = None,
    bypass_cache: bool = False,
) -> ReasoningOutcome:
    """`on_call(attempt, request, response)` runs after each call, even on broken JSON.

    `bypass_cache` makes even the first call skip cached answers (benchmark repeat runs)."""
    request = LlmRequest(
        messages=(
            LlmMessage("system", prompt.SYSTEM_PROMPT),
            LlmMessage("user", prompt.build_user_message(bundle)),
        ),
        response_schema=prompt.FINDINGS_SCHEMA,
        bypass_cache=bypass_cache,
    )
    raw: list[str] = []
    in_tokens = out_tokens = 0
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if attempt > 1:
            request = replace(request, bypass_cache=True)  # same request would hit the bad answer
        response = llm.complete(request)
        if on_call is not None:
            on_call(attempt, request, response)
        raw.append(response.text)
        in_tokens += response.usage.input_tokens
        out_tokens += response.usage.output_tokens
        try:
            items = _findings_array(response.text)
        except _Malformed:
            continue
        findings, rejected = parse_findings(items, default_file=bundle.main_path)
        return ReasoningOutcome(
            findings=tuple(findings),
            rejected=tuple(rejected),
            model=response.model,
            prompt_version=prompt.PROMPT_VERSION,
            usage=LlmUsage(in_tokens, out_tokens),
            attempts=attempt,
            raw_responses=tuple(raw),
        )
    raise LlmCallFailed(f"LLM returned JSON not matching the schema after {MAX_ATTEMPTS} attempts")


def _findings_array(text: str) -> list[object]:
    try:
        payload = json.loads(_strip_code_fence(text))
    except json.JSONDecodeError as exc:
        raise _Malformed(str(exc)) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise _Malformed("Missing findings array")
    items: list[object] = payload["findings"]
    return items


def _strip_code_fence(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else ""
        stripped = stripped.rsplit("```", 1)[0]
    return stripped


def parse_findings(items: list[object], default_file: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    rejected: list[str] = []
    for index, item in enumerate(items):
        try:
            findings.append(_parse_one(item, default_file))
        except (_Malformed, DomainError) as exc:
            rejected.append(f"Element {index}: {exc}")
    return findings, rejected


def _parse_one(item: object, default_file: str) -> Finding:
    if not isinstance(item, dict):
        raise _Malformed("not an object")
    severity = _enum(Severity, _text(item, "severity"))
    category = _enum(VulnerabilityClass, _text(item, "category"))
    function = item.get("function")
    if function is not None and not isinstance(function, str):
        raise _Malformed("function must be a string")
    file = item.get("file") or default_file
    if not isinstance(file, str):
        raise _Malformed("file must be a string")
    return Finding(
        title=_text(item, "title"),
        severity=severity,
        category=category,
        span=SourceSpan(file, _int(item, "line_start"), _int(item, "line_end")),
        function=function or None,
        explanation=_text(item, "explanation"),
        recommendation=_text(item, "recommendation"),
        exploit_path=tuple(_text_list(item.get("exploit_path", []), "exploit_path")),
        fix_edits=tuple(_fix_edits(item.get("fix_edits", []))),
        origin=Origin.LLM,
    )


def _text(item: dict[str, object], key: str) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise _Malformed(f"missing {key}")
    return value.strip()


def _int(item: dict[str, object], key: str) -> int:
    value = item.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise _Malformed(f"{key} must be an integer")
    return value


def _enum[E: (Severity, VulnerabilityClass)](kind: type[E], value: str) -> E:
    try:
        return kind(value.lower())
    except ValueError as exc:
        raise _Malformed(f"value {value!r} is not in {kind.__name__}") from exc


def _text_list(value: object, key: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _Malformed(f"{key} must be a list of strings")
    return [v for v in value if v.strip()]


def _fix_edits(value: object) -> list[FixEdit]:
    if not isinstance(value, list):
        raise _Malformed("fix_edits must be a list")
    edits = []
    for raw in value:
        if not isinstance(raw, dict) or not isinstance(raw.get("replacement"), str):
            raise _Malformed("fix_edits has wrong structure")
        edits.append(FixEdit(_int(raw, "line_start"), _int(raw, "line_end"), raw["replacement"]))
    return edits
