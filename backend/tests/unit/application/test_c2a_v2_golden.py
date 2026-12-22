"""What C2a-v2 sends to the model must not change by one character.

C2b adds Facts to the prompts through parameters that default to empty. A call without
Facts must still send exactly what C2a-v2 sends, so that the LLM cache of the C2a-v2 dev
run keeps answering that call. The
snapshot below was taken from the code of C2a-v2 before any C2b change. Change it only on purpose,
and bump the prompt versions when you do.
"""

import hashlib
import json

from fakes import FakeCompiler, FakeStaticAnalyzer
from fakes.in_memory_container import build_in_memory
from fakes.scripted_llm import ScriptedLlm, sheet_reply
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

CODE = """\
contract Vault {
  mapping(address => uint256) public balances;

  function withdraw() external {
    uint256 amount = balances[msg.sender];
    msg.sender.call{value: amount}("");
    balances[msg.sender] = 0;
  }
}
"""

FIRST_USER_MESSAGE = (
    "Main file: Vault.sol\n\n=== File: Vault.sol ===\n"
    "1 | contract Vault {\n"
    "2 |   mapping(address => uint256) public balances;\n"
    "3 | \n"
    "4 |   function withdraw() external {\n"
    "5 |     uint256 amount = balances[msg.sender];\n"
    '6 |     msg.sender.call{value: amount}("");\n'
    "7 |     balances[msg.sender] = 0;\n"
    "8 |   }\n"
    "9 | }\n"
)
SECOND_USER_MESSAGE = (
    "Functions to review: Vault.withdraw (line 4)\n\n=== File: Vault.sol ===\n"
    "1 | contract Vault {\n"
    "2 |   mapping(address => uint256) public balances;\n"
    "4 |   function withdraw() external {\n"
    "5 |     uint256 amount = balances[msg.sender];\n"
    '6 |     msg.sender.call{value: amount}("");\n'
    "7 |     balances[msg.sender] = 0;\n"
    "8 |   }\n"
    "9 | }\n"
)

# sha256 of the system prompt and of the JSON of the schema as written (field order counts).
FIRST_SYSTEM_SHA256 = "c022ef33719044e96735ae793fd1f05f466fc888fa9627a278cc58b8a8108d21"
FIRST_SCHEMA_SHA256 = "77e9407eaf0edc43b2236a8931ffa294a3ee27955ba60bc37c59985392f8023d"
SECOND_SYSTEM_SHA256 = "4d39d0906f0258fb90bc2b01f1d91e1cfc8698212cd50ba3196dd26c49cce096"
SECOND_SCHEMA_SHA256 = "0b948760442737e373249bd413b94a946c4493b9190ea05a323d78fbe564fff7"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _requests() -> list[tuple[str, str, str]]:
    """(system prompt, user message, schema as JSON) of each call of one C2a-v2 scan."""
    llm = ScriptedLlm([sheet_reply(), sheet_reply()])
    container = build_in_memory(
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=llm,
        new_id=lambda: "scan-1",
    )
    request = ScanRequest(
        files=(SourceFile("Vault.sol", CODE),), main_path="Vault.sol", config=ScanConfig.C2A_V2
    )
    container.scan_contract.execute(request)
    return [
        (r.messages[0].content, r.messages[1].content, json.dumps(r.response_schema))
        for r in llm.requests
    ]


def test_c2a_v2_sends_two_calls_for_a_contract_with_a_risky_function() -> None:
    assert len(_requests()) == 2


def test_first_call_is_unchanged() -> None:
    system, user, schema = _requests()[0]
    assert user == FIRST_USER_MESSAGE
    assert _sha(system) == FIRST_SYSTEM_SHA256
    assert _sha(schema) == FIRST_SCHEMA_SHA256


def test_second_call_is_unchanged() -> None:
    system, user, schema = _requests()[1]
    assert _sha(system) == SECOND_SYSTEM_SHA256
    assert _sha(schema) == SECOND_SCHEMA_SHA256
    assert user == SECOND_USER_MESSAGE
