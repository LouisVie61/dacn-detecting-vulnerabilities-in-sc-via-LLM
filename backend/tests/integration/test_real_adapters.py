"""Real adapters with solc and Slither (needs network the first time to install solc by pragma)."""

from pathlib import Path

import pytest

from vulnscan.adapters.outbound.compilation.crytic_compile_adapter import CryticCompileCompiler
from vulnscan.adapters.outbound.compilation.solc_version_resolver import SolcVersionResolver
from vulnscan.adapters.outbound.static_analysis.slither_adapter import SlitherAnalyzer
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.compilation.compile_status import CompileStatus
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

FIXTURES = Path(__file__).parents[2] / "data" / "fixtures"

pytestmark = pytest.mark.integration


def _bundle(rel: str) -> CodeBundle:
    path = FIXTURES / rel
    return CodeBundle((SourceFile(path.name, path.read_text(encoding="utf-8")),), path.name)


@pytest.fixture(scope="module")
def resolver() -> SolcVersionResolver:
    return SolcVersionResolver.from_solc_select()


def test_compiles_fixture_with_lowest_matching_solc(resolver: SolcVersionResolver) -> None:
    result = CryticCompileCompiler(resolver).compile(_bundle("simple_vault/SimpleVault.sol"))
    assert result.status is CompileStatus.OK
    assert result.compiler_version == "0.8.19"
    ranges = {f.name: (f.line_start, f.line_end) for f in result.functions}
    assert ranges == {
        "constructor": (10, 12),
        "deposit": (14, 16),
        "withdrawAll": (18, 24),
        "setOwner": (26, 28),
        "emergencyWithdraw": (30, 33),
    }


# Reentrancy fix for SimpleVault.sol (lines 18-24), applied via fix_check_stage with real adapters.
_WITHDRAW = 18


def _check(resolver: SolcVersionResolver, replacement: str) -> object:
    from vulnscan.application.pipeline.fix_check_stage import check_fixes
    from vulnscan.domain.entities.finding import Finding
    from vulnscan.domain.value_objects.fix.fix_edit import FixEdit
    from vulnscan.domain.value_objects.location.source_span import SourceSpan

    bundle = _bundle("simple_vault/SimpleVault.sol")
    finding = Finding(
        title="reentrancy",
        severity=Severity.HIGH,
        category=VulnerabilityClass.REENTRANCY,
        span=SourceSpan("SimpleVault.sol", 21, 23),
        function="withdrawAll",
        explanation="e",
        recommendation="r",
        fix_edits=(FixEdit(_WITHDRAW, 24, replacement),),
    )
    [checked] = check_fixes(
        [finding], bundle, CryticCompileCompiler(resolver), True, SlitherAnalyzer(resolver.resolve)
    )
    return checked


_HEAD = (
    "    function withdrawAll() external {\n"
    "        uint256 amount = balances[msg.sender];\n"
    '        require(amount > 0, "nothing to withdraw");\n'
)


def test_correct_fix_clears_slither_and_has_no_warning(resolver: SolcVersionResolver) -> None:
    from vulnscan.domain.value_objects.fix.fix_edit import FixCheck

    checked = _check(
        resolver,
        _HEAD + "        balances[msg.sender] = 0;\n"
        '        (bool ok, ) = msg.sender.call{value: amount}("");\n'
        '        require(ok, "transfer failed");\n    }',
    )
    assert checked.fix_check is FixCheck.COMPILED  # type: ignore[attr-defined]
    assert checked.fix_warnings == ()  # type: ignore[attr-defined]


def test_gemini_b2_fix_compiles_but_is_flagged(resolver: SolcVersionResolver) -> None:
    from vulnscan.domain.value_objects.fix.fix_edit import FixCheck

    checked = _check(
        resolver,
        _HEAD + "        balances[msg.sender] = 0;\n"
        '        (bool ok, ) = msg.sender.call{value: amount}("");\n    }',
    )
    assert checked.fix_check is FixCheck.COMPILED  # type: ignore[attr-defined]
    assert checked.fix_warnings == (  # type: ignore[attr-defined]
        'Fix removes a guard line: require(ok, "transfer failed");',
    )


def test_cosmetic_fix_is_not_fixed(resolver: SolcVersionResolver) -> None:
    from vulnscan.domain.value_objects.fix.fix_edit import FixCheck

    checked = _check(
        resolver,
        _HEAD + '        (bool ok, ) = msg.sender.call{value: amount}("");\n'
        '        require(ok, "transfer failed"); // checked\n'
        "        balances[msg.sender] = 0;\n    }",
    )
    assert checked.fix_check is FixCheck.NOT_FIXED  # type: ignore[attr-defined]


def test_broken_code_is_degraded_not_an_exception(resolver: SolcVersionResolver) -> None:
    bundle = CodeBundle(
        (SourceFile("Broken.sol", "pragma solidity ^0.8.19;\ncontract B { function f( }\n"),),
        "Broken.sol",
    )
    result = CryticCompileCompiler(resolver).compile(bundle)
    assert result.status is CompileStatus.DEGRADED
    assert result.messages
    assert "vulnscan-" not in result.messages[0]


def test_multi_file_relative_import(resolver: SolcVersionResolver) -> None:
    bundle = CodeBundle(
        (
            SourceFile(
                "Main.sol", 'pragma solidity ^0.8.19;\nimport "./lib/L.sol";\ncontract M is L {}\n'
            ),
            SourceFile("lib/L.sol", "pragma solidity ^0.8.19;\ncontract L {}\n"),
        ),
        "Main.sol",
    )
    assert CryticCompileCompiler(resolver).compile(bundle).status is CompileStatus.OK


def test_slither_findings_point_into_the_bundle(resolver: SolcVersionResolver) -> None:
    findings = SlitherAnalyzer(resolver.resolve).analyze(_bundle("simple_vault/SimpleVault.sol"))
    reentrancy = [f for f in findings if f.category is VulnerabilityClass.REENTRANCY]
    assert reentrancy
    f = reentrancy[0]
    assert f.severity is Severity.HIGH
    assert f.span.file == "SimpleVault.sol"
    assert f.function == "withdrawAll"
    assert f.span.line_start == 21  # line of the external call, not the whole function
    assert "vulnscan-slither" not in f.explanation
    assert any(x.category is VulnerabilityClass.TX_ORIGIN for x in findings)
