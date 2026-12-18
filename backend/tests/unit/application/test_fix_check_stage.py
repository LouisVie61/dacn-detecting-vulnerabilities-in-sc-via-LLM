from collections.abc import Sequence

from fakes import FakeCompiler
from vulnscan.application.pipeline.fix_check_stage import check_fixes
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.fix.fix_edit import FixCheck, FixEdit
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile

CODE = """contract A {
    function f() external {
        require(x > 0);
        bug();
    }
}
"""
BUNDLE = CodeBundle((SourceFile("A.sol", CODE),), "A.sol")


def _finding(*edits: FixEdit) -> Finding:
    return Finding(
        title="t",
        severity=Severity.HIGH,
        category=VulnerabilityClass.REENTRANCY,
        span=SourceSpan("A.sol", 4, 4),
        function="f",
        explanation="e",
        recommendation="r",
        fix_edits=edits,
    )


class BugDetector:
    """Fake static analysis: reports reentrancy in f while the code still calls `bug()`."""

    def __init__(self) -> None:
        self.calls = 0

    def analyze(self, bundle: CodeBundle) -> Sequence[Finding]:
        self.calls += 1
        if "bug()" not in bundle.main.content:
            return ()
        return (_finding(),)


def test_fix_that_removes_the_issue_stays_compiled() -> None:
    detector = BugDetector()
    [checked] = check_fixes(
        [_finding(FixEdit(4, 4, "        safe();"))], BUNDLE, FakeCompiler(), True, detector
    )
    assert checked.fix_check is FixCheck.COMPILED
    assert checked.fix_diff is not None
    assert checked.fix_warnings == ()
    assert detector.calls == 2  # original once, fix once


def test_fix_that_leaves_the_issue_is_not_fixed() -> None:
    [checked] = check_fixes(
        [_finding(FixEdit(4, 4, "        bug(); // fixed"))],
        BUNDLE,
        FakeCompiler(),
        True,
        BugDetector(),
    )
    assert checked.fix_check is FixCheck.NOT_FIXED
    assert checked.fix_diff is not None


def test_fix_that_drops_a_guard_gets_a_warning() -> None:
    [checked] = check_fixes(
        [_finding(FixEdit(3, 4, "        safe();"))], BUNDLE, FakeCompiler(), True, BugDetector()
    )
    assert checked.fix_check is FixCheck.COMPILED
    assert checked.fix_warnings == ("Fix removes a guard line: require(x > 0);",)


def test_no_baseline_issue_means_no_verdict_from_the_tool() -> None:
    detector = BugDetector()
    clean = CodeBundle((SourceFile("A.sol", CODE.replace("bug()", "ok()")),), "A.sol")
    [checked] = check_fixes(
        [_finding(FixEdit(4, 4, "        bug();"))], clean, FakeCompiler(), True, detector
    )
    assert checked.fix_check is FixCheck.COMPILED
    assert detector.calls == 1  # not rerun on the fix


def test_no_fix_or_uncompilable_original_means_none() -> None:
    [no_fix] = check_fixes([_finding()], BUNDLE, FakeCompiler(), True, BugDetector())
    assert no_fix.fix_check is FixCheck.NONE
    [degraded] = check_fixes(
        [_finding(FixEdit(4, 4, "x();"))], BUNDLE, FakeCompiler(), False, BugDetector()
    )
    assert degraded.fix_check is FixCheck.NONE


def test_origin_is_untouched() -> None:
    [checked] = check_fixes([_finding()], BUNDLE, FakeCompiler(), True, None)
    assert checked.origin is Origin.LLM
