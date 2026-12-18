import json
from collections.abc import Mapping
from typing import Any

import pytest

from fakes import FakeCompiler, FakeStaticAnalyzer
from fakes.in_memory_container import build_in_memory
from fakes.scripted_llm import Reply, ScriptedLlm
from vulnscan.application.dto.scan_report import to_report_dict
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.application.pipeline.json_answer import MalformedAnswer
from vulnscan.application.pipeline.llm_trace import LlmTracer
from vulnscan.application.pipeline.review_sheet_stage import (
    ReasoningOutcome,
    read_sheet,
    run_review_sheet,
)
from vulnscan.application.ports.outbound.reasoning.llm_port import (
    LlmCallFailed,
    LlmEmptyResponse,
    LlmUsage,
)
from vulnscan.application.prompts.c2a_v2_review_sheet import (
    SECOND_LOOK_SCHEMA,
    SHEET_SCHEMA,
)
from vulnscan.domain.entities.scan_run import ScanStatus
from vulnscan.domain.value_objects.scanning.step_record import ScanStep
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

CODE = """contract A {
    address owner;
    uint256 total; // kept
    modifier onlyOwner() { require(msg.sender == owner); _; }
    modifier unused() { require(total > 0); _; }
    function setOwner(address next) external { owner = next; }
    function pay(address payable to) external onlyOwner {
        to.transfer(total);
    }
    function read() external view returns (uint256) { return total; }
}
"""
BUNDLE = CodeBundle((SourceFile("A.sol", CODE),), "A.sol")


def _finding(line: int, **changes: object) -> dict[str, object]:
    return {
        "title": "t",
        "severity": "high",
        "category": "access_control",
        "file": "A.sol",
        "line_start": line,
        "line_end": line,
        "explanation": "e",
        "recommendation": "r",
    } | changes


def _entry(name: str, line: int, *findings: object, harm: bool = False) -> dict[str, object]:
    return {
        "file": "A.sol",
        "name": name,
        "line_start": line,
        "line_end": line,
        "outsider_can": "x",
        "harm": harm,
        "blocked_by": "",  # asked by the second look only
        "findings": list(findings),
    }


def _sheet(*entries: object, contract_level: tuple[object, ...] = ()) -> str:
    return json.dumps({"functions": list(entries), "contract_level": list(contract_level)})


class Log:
    def __init__(self) -> None:
        self.events: list[tuple[str, Mapping[str, object]]] = []

    def __call__(self, kind: str, data: Mapping[str, object]) -> None:
        self.events.append((kind, data))

    def of(self, kind: str) -> list[Mapping[str, object]]:
        return [d for k, d in self.events if k == kind]


def _run(*replies: Reply, code: str = CODE) -> tuple[ReasoningOutcome, ScriptedLlm, Log]:
    llm, log = ScriptedLlm(replies), Log()
    bundle = CodeBundle((SourceFile("A.sol", code),), "A.sol")
    return run_review_sheet(bundle, (), LlmTracer(llm, log), log), llm, log


def test_doubtful_functions_are_looked_at_again_and_findings_merged() -> None:
    outcome, llm, log = _run(
        _sheet(_entry("setOwner", 6, _finding(6)), _entry("pay", 7), _entry("read", 10)),
        _sheet(_entry("pay", 7, _finding(8, category="unchecked_call"), _finding(6))),
    )
    assert [f.span.line_start for f in outcome.findings] == [6, 8]
    assert (outcome.attempts, len(llm.requests)) == (2, 2)
    assert [f["function"] for f in log.of("review.contested")[0]["functions"]] == ["pay"]  # type: ignore[attr-defined]
    assert [(e["record_id"], e["turn"]) for e in log.of("finding.recorded")] == [
        ("R-01", 1),
        ("R-02", 2),
        ("R-03", 2),
    ]
    (merged,) = log.of("finding.merged")
    assert (merged["record_id"], merged["into_record_id"]) == ("R-03", "R-01")


def test_second_call_sees_only_the_function_and_its_context() -> None:
    _, llm, log = _run(_sheet(_entry("setOwner", 6, _finding(6))), _sheet())
    system, user = llm.requests[1].messages
    for shown in (
        " 2 |     address owner;",
        "modifier onlyOwner",
        " 8 |         to.transfer(total);",
    ):
        assert shown in user.content
    for hidden in ("modifier unused", "setOwner", "function read"):
        assert hidden not in user.content
    assert "..." in user.content
    assert "blocked_by" in system.content
    # The log holds the whole second conversation, not just what follows the first.
    assert len(log.of("llm.request")[1]["messages"]) == 2  # type: ignore[arg-type]


def test_no_second_call_when_nothing_is_doubtful() -> None:
    outcome, llm, _ = _run(
        _sheet(_entry("f", 1)), code="contract A { function f() external pure {} }\n"
    )
    assert (outcome.findings, outcome.attempts, len(llm.requests)) == ((), 1, 1)


def test_harm_without_a_finding_is_doubtful_even_without_a_signal() -> None:
    code = "contract A { function f() external pure {} }\n"
    _, llm, _ = _run(_sheet(_entry("f", 1, harm=True)), _sheet(), code=code)
    assert len(llm.requests) == 2


def test_unusable_second_answer_keeps_the_first_and_counts_its_cost() -> None:
    outcome, _, _ = _run(_sheet(_entry("setOwner", 6, _finding(6))), "broken", "broken")
    assert len(outcome.findings) == 1
    assert outcome.attempts == 3
    assert "second look unusable" in outcome.note


def test_unusable_first_answer_fails() -> None:
    with pytest.raises(LlmCallFailed):
        _run("broken", '{"findings": []}')


@pytest.mark.parametrize("keep_partial", [True, False])
@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        ((LlmCallFailed("quota"),), "second look failed: quota"),
        (("broken", "broken"), "second look unusable"),
    ],
)
def test_second_call_that_fails(
    keep_partial: bool, failure: tuple[Reply, ...], reason: str
) -> None:
    sheet = _sheet(_entry("setOwner", 6, _finding(6)))
    app = build_in_memory(
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=ScriptedLlm([sheet, *failure]),
    )
    request = ScanRequest(BUNDLE.files, "A.sol", ScanConfig.C2A_V2, keep_partial=keep_partial)
    run = app.scan_contract.execute(request)
    if keep_partial:
        assert run.status is ScanStatus.DONE
        assert len(run.findings) == 1
        assert f"PARTIAL, {reason}" in run.steps[ScanStep.REASONING].detail
    else:  # the benchmark reruns the sample instead of scoring half of it
        assert run.status is ScanStatus.FAILED


def test_excerpt_holds_only_lines_of_the_first_prompt() -> None:
    _, llm, _ = _run(_sheet(), _sheet())
    first, second = (r.messages[1].content.split("\n") for r in llm.requests)
    assert {line for line in second[1:] if line.strip() not in ("", "...")} <= set(first)


def test_unanchored_findings_are_kept_apart_from_merging() -> None:
    outcome, _, _ = _run(_sheet(contract_level=(_finding(99), _finding(2))), _sheet())
    assert [f.span.line_start for f in outcome.findings] == [2, 99]


def test_read_sheet_drops_a_broken_finding_with_a_reason() -> None:
    entry = _entry("a", 1, {"title": "only"})
    sheet = read_sheet({"functions": [entry], "contract_level": []}, "A.sol")
    assert (sheet.entries, len(sheet.findings), len(sheet.rejected)) == (1, 0, 1)


@pytest.mark.parametrize(
    "payload",
    [
        {"contract_level": []},
        {"functions": []},
        {"functions": [], "contract_level": None},
        {"functions": ["x"], "contract_level": []},
        {"functions": [{"name": "a"}], "contract_level": []},
        {"functions": [{"name": "a", "findings": 3}], "contract_level": []},
    ],
)
def test_sheet_without_a_required_array_is_malformed(payload: dict[str, object]) -> None:
    with pytest.raises(MalformedAnswer):
        read_sheet(payload, "A.sol")


@pytest.mark.parametrize(
    "broken",
    [
        {"harm": None},
        {"harm": "true"},
        {"name": None},
        {"file": None},
        {"line_start": "6"},
        {"line_end": True},
        {"outsider_can": None},
    ],
)
def test_entry_with_a_missing_or_mistyped_field_is_malformed(broken: dict[str, object]) -> None:
    entry = _entry("a", 1) | broken
    with pytest.raises(MalformedAnswer):
        read_sheet({"functions": [entry], "contract_level": []}, "A.sol")


def test_second_look_entry_must_say_what_blocks_the_attack() -> None:
    entry = {k: v for k, v in _entry("a", 1).items() if k != "blocked_by"}
    payload = {"functions": [entry], "contract_level": []}
    with pytest.raises(MalformedAnswer, match="blocked_by"):
        read_sheet(payload, "A.sol", SECOND_LOOK_SCHEMA)
    read_sheet({**payload, "functions": [_entry("a", 1)]}, "A.sol", SECOND_LOOK_SCHEMA)


def test_sheet_missing_findings_is_asked_again() -> None:
    lost = json.dumps({"functions": [{"name": "setOwner"}], "contract_level": []})
    outcome, llm, _ = _run(lost, _sheet(contract_level=(_finding(6),)), _sheet())
    assert len(outcome.findings) == 1
    assert llm.requests[1].bypass_cache


def test_scan_lists_notes_apart() -> None:
    reply = _sheet(
        _entry("setOwner", 6, _finding(6, severity="low")), _entry("pay", 7, _finding(8))
    )
    app = build_in_memory(
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=ScriptedLlm([reply, _sheet()]),
    )
    run = app.scan_contract.execute(ScanRequest(BUNDLE.files, "A.sol", ScanConfig.C2A_V2))
    assert run.status is ScanStatus.DONE, run.failure_reason
    assert [(f.id, f.span.line_start, f.note) for f in run.findings] == [
        ("F-01", 8, False),
        ("F-02", 6, True),
    ]
    report = to_report_dict(run)
    assert [f["id"] for f in report["findings"]] == ["F-01"]
    assert [f["id"] for f in report["notes"]] == ["F-02"]
    assert report["summary"]["total"] == 1


def test_bad_findings_are_dropped_and_the_rest_parsed() -> None:
    good = _finding(6, severity="HIGH", exploit_path=["b1", "b2"])
    outcome, _, _ = _run(
        _sheet(contract_level=(good, _finding(6, severity="critical"), "not an object")),
        _sheet(),
    )
    (finding,) = outcome.findings
    assert (finding.severity.value, finding.exploit_path) == ("high", ("b1", "b2"))
    assert len(outcome.rejected) == 2


def test_first_call_shows_numbered_lines_and_a_schema_without_tools() -> None:
    _, llm, _ = _run(_sheet(), _sheet())
    request = llm.requests[0]
    assert request.response_schema is not None
    assert request.tools == ()
    assert " 6 |     function setOwner(address next)" in request.messages[1].content


def test_retries_once_on_malformed_json() -> None:
    outcome, llm, _ = _run("not json", "```json\n" + _sheet() + "\n```", _sheet())
    assert outcome.attempts == 3
    assert llm.requests[1].bypass_cache


def test_empty_answer_is_asked_again_once() -> None:
    empty = LlmEmptyResponse("no text")
    outcome, llm, _ = _run(empty, _sheet(contract_level=(_finding(6),)), _sheet())
    assert (len(outcome.findings), outcome.attempts) == (1, 3)
    assert llm.requests[1].bypass_cache
    with pytest.raises(LlmCallFailed, match="after 2 attempts"):
        _run(empty, empty)


def test_tokens_of_an_empty_answer_are_counted_and_logged() -> None:
    empty = LlmEmptyResponse("no text", usage=LlmUsage(100, 7))
    outcome, _, log = _run(empty, _sheet(), _sheet())
    paid = _run(_sheet(), _sheet())[0]
    assert outcome.usage.input_tokens == paid.usage.input_tokens + 100
    assert outcome.usage.output_tokens == paid.usage.output_tokens + 7
    failed = log.of("llm.call")[0]
    assert (failed["outcome"], failed["input_tokens"]) == ("error", 100)


def test_schema_asks_for_the_function_only_inside_a_function_entry() -> None:
    for schema in (SHEET_SCHEMA, SECOND_LOOK_SCHEMA):
        parts: Any = schema["properties"]
        inside = parts["functions"]["items"]["properties"]["findings"]["items"]["required"]
        outside = parts["contract_level"]["items"]["required"]
        assert {"function", "exploit_path"} <= set(inside)
        assert "exploit_path" in outside and "function" not in outside


def test_finding_without_a_function_takes_the_name_of_its_entry() -> None:
    def names(*findings: dict[str, object], outside: tuple[dict[str, object], ...] = ()) -> list:
        entry = _entry("setOwner", 6, *findings)
        sheet = read_sheet({"functions": [entry], "contract_level": list(outside)}, "A.sol")
        return [f.function for f in sheet.findings]

    assert names(_finding(6)) == ["setOwner"]
    assert names(_finding(8)) == [None]  # lines outside the entry: not guessed
    assert names(_finding(6, function="pay")) == ["pay"]  # what the model wrote is kept
    assert names(outside=(_finding(6),)) == [None]
