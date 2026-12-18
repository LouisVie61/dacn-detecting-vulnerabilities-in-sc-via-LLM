"""Single call (C1): one LLM call, parse the returned JSON into Findings.

Fully broken JSON triggers exactly one retry.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field, replace

from vulnscan.application.experiments.configurations import SINGLE_CALL_ATTEMPTS
from vulnscan.application.pipeline.finding_parsing import parse_findings
from vulnscan.application.pipeline.llm_trace import LlmTracer
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmMessage,
    LlmPort,
    LlmRequest,
    LlmUsage,
)
from vulnscan.application.prompts import c1_single_call
from vulnscan.application.prompts.source_listing import build_user_message
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

MAX_ATTEMPTS = SINGLE_CALL_ATTEMPTS


@dataclass(frozen=True, slots=True)
class SingleCallPrompt:
    version: str
    system: str
    schema: Mapping[str, object]


C1_PROMPT = SingleCallPrompt(
    c1_single_call.PROMPT_VERSION,
    c1_single_call.SYSTEM_PROMPT,
    c1_single_call.FINDINGS_SCHEMA,
)


@dataclass(frozen=True, slots=True)
class ReasoningOutcome:
    findings: tuple[Finding, ...]
    rejected: tuple[str, ...]
    model: str
    prompt_version: str
    usage: LlmUsage
    attempts: int  # LLM calls made
    raw_responses: tuple[str, ...] = field(default=())
    # Tool audit only.
    turns: int = 1
    ended_by: str = ""
    record_ids: tuple[str, ...] = ()  # one per finding, to trace it back to its turn
    passes_completed: int = 0  # review passes (C2a)
    passes_total: int = 0


class _Malformed(ValueError):
    pass


def run_reasoning(
    bundle: CodeBundle,
    llm: LlmPort,
    *,
    prompt: SingleCallPrompt = C1_PROMPT,
    tracer: LlmTracer | None = None,
    bypass_cache: bool = False,
) -> ReasoningOutcome:
    """`bypass_cache` makes even the first call skip cached answers (benchmark repeat runs)."""
    tracer = tracer or LlmTracer(llm)
    request = LlmRequest(
        messages=(
            LlmMessage("system", prompt.system),
            LlmMessage("user", build_user_message(bundle)),
        ),
        response_schema=prompt.schema,
        bypass_cache=bypass_cache,
    )
    raw: list[str] = []
    in_tokens = out_tokens = 0
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if attempt > 1:
            request = replace(request, bypass_cache=True)  # same request would hit the bad answer
        response = tracer.complete(request, turn=1, attempt=attempt, prompt_version=prompt.version)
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
            prompt_version=prompt.version,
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
