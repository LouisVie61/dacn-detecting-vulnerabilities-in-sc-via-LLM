"""Findings on constructors and fallback functions anchor on every compiler generation.

Before 0.5 the AST names a fallback (and a `constructor()`) with an empty string, and before
0.4.13 there is no compact AST at all, so anchoring falls back to the text.
"""

import pytest

from vulnscan.adapters.outbound.compilation.crytic_compile_adapter import CryticCompileCompiler
from vulnscan.adapters.outbound.compilation.solc_version_resolver import SolcVersionResolver
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.services.grounding_rules import ungrounded_reason
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

pytestmark = pytest.mark.integration

# Line 4: constructor. Line 7: fallback. Line 10: plain function.
OLD_NAMED = """pragma solidity {version};

contract Vault {{
    function Vault() public {{
        owner = msg.sender;
    }}
    function () public payable {{
    }}
    address owner;
    function f() public {{
    }}
}}
"""
OLD_KEYWORD = OLD_NAMED.replace("function Vault() public", "constructor() public")
NEW = """pragma solidity {version};

contract Vault {{
    constructor() public {{
        owner = msg.sender;
    }}
    function () external payable {{
    }}
    address owner;
    function f() public {{
    }}
}}
"""


@pytest.fixture(scope="module")
def compiler() -> CryticCompileCompiler:
    return CryticCompileCompiler(SolcVersionResolver.from_solc_select())


def _finding(function: str, line: int) -> Finding:
    return Finding(
        title="t",
        severity=Severity.LOW,
        category=VulnerabilityClass.OTHER,
        span=SourceSpan("V.sol", line, line),
        function=function,
        explanation="e",
        recommendation="r",
    )


@pytest.mark.parametrize(
    ("template", "version"),
    [
        (OLD_NAMED, "0.4.11"),  # no compact AST
        (OLD_NAMED, "0.4.25"),
        (OLD_KEYWORD, "0.4.25"),
        (NEW, "0.5.17"),
    ],
)
def test_constructor_and_fallback_anchor(
    compiler: CryticCompileCompiler, template: str, version: str
) -> None:
    bundle = CodeBundle((SourceFile("V.sol", template.format(version=version)),), "V.sol")
    result = compiler.compile(bundle)
    assert result.ok, result.messages
    assert result.compiler_version == version

    def reason(function: str, line: int) -> str | None:
        return ungrounded_reason(_finding(function, line), bundle, result.functions)

    assert reason("constructor", 4) is None
    assert reason("fallback", 7) is None
    assert reason("f", 10) is None
    assert reason("ghost", 10) is not None
    if result.functions:  # with an AST the line must be inside the named function
        assert reason("fallback", 10) is not None
        assert reason("constructor", 10) is not None
