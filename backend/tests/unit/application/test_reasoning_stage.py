import json

import pytest

from vulnscan.adapters.outbound.llm.scripted_llm_adapter import ScriptedLlmAdapter
from vulnscan.application.pipeline.reasoning_stage import run_reasoning
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmCallFailed
from vulnscan.application.prompts.c1_single_call import PROMPT_VERSION
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

BUNDLE = CodeBundle(
    (SourceFile("A.sol", "contract A {\n  function f() external {}\n}\n"),), "A.sol"
)

GOOD = {
    "title": "Sample finding",
    "severity": "HIGH",
    "category": "reentrancy",
    "file": "A.sol",
    "function": "f",
    "line_start": 2,
    "line_end": 2,
    "explanation": "e",
    "exploit_path": ["b1", "b2"],
    "recommendation": "r",
    "fix_edits": [{"line_start": 2, "line_end": 2, "replacement": "  function f() internal {}"}],
}


def _reply(*items: object) -> str:
    return json.dumps({"findings": list(items)})


def test_parses_findings_and_rejects_bad_items() -> None:
    bad = dict(GOOD, severity="critical")
    llm = ScriptedLlmAdapter([_reply(GOOD, bad, "not an object")])
    outcome = run_reasoning(BUNDLE, llm)
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.exploit_path == ("b1", "b2")
    assert finding.fix_edits[0].line_start == 2
    assert len(outcome.rejected) == 2
    assert outcome.prompt_version == PROMPT_VERSION
    assert outcome.attempts == 1


def test_prompt_shows_numbered_lines_and_schema() -> None:
    llm = ScriptedLlmAdapter([_reply()])
    run_reasoning(BUNDLE, llm)
    request = llm.requests[0]
    assert request.response_schema is not None
    assert request.tools == ()
    assert "2 |   function f() external {}" in request.messages[1].content


def test_retries_once_on_malformed_json_then_fails() -> None:
    llm = ScriptedLlmAdapter(["not json", "```json\n" + _reply(GOOD) + "\n```"])
    assert run_reasoning(BUNDLE, llm).attempts == 2

    with pytest.raises(LlmCallFailed):
        run_reasoning(BUNDLE, ScriptedLlmAdapter(["{}", "[]"]))
