"""Check the fix proposed by the LLM.

1. Apply the edits to the original code; if they cannot be applied, `failed`.
2. Recompile; if that fails, `failed` and drop the diff.
3. Warn if the fix removes guard lines (require, assert, revert, permission checks).
4. Rerun the static analyzer: if the original has a warning of the same class in the same function
      and the fix still has it, `not_fixed`. If the original has no matching warning the result is
      inconclusive, keep `compiled`.

Step 4 is only used to assess the fix; it never adds or removes findings, so a configuration
reports what its own method found.
"""

from collections.abc import Sequence
from dataclasses import replace

from vulnscan.application.ports.outbound.analysis.compiler_port import CompilerPort
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import (
    StaticAnalysisFailed,
    StaticAnalyzerPort,
)
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.errors import InvalidFixEdits
from vulnscan.domain.services.fix_edits import apply_fix_edits, removed_guards, unified_diff
from vulnscan.domain.value_objects.fix.fix_edit import FixCheck
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


class _Baseline:
    """Static analysis result on the original code, run only when needed and only once."""

    def __init__(self, analyzer: StaticAnalyzerPort | None, bundle: CodeBundle) -> None:
        self._analyzer = analyzer
        self._bundle = bundle
        self._findings: Sequence[Finding] | None = None
        self.available = analyzer is not None

    def findings(self) -> Sequence[Finding]:
        if self._findings is None:
            assert self._analyzer is not None
            try:
                self._findings = self._analyzer.analyze(self._bundle)
            except StaticAnalysisFailed:
                self._findings = ()
                self.available = False
        return self._findings

    def analyze(self, bundle: CodeBundle) -> Sequence[Finding]:
        assert self._analyzer is not None
        try:
            return self._analyzer.analyze(bundle)
        except StaticAnalysisFailed:
            return ()


def _same_issue(a: Finding, b: Finding) -> bool:
    return a.category is b.category and a.function == b.function and a.span.file == b.span.file


def check_fixes(
    findings: Sequence[Finding],
    bundle: CodeBundle,
    compiler: CompilerPort,
    original_ok: bool,
    analyzer: StaticAnalyzerPort | None = None,
) -> list[Finding]:
    """Original code does not compile so the fix cannot be checked: leave `none`, no diff."""
    baseline = _Baseline(analyzer, bundle)
    return [_check_one(f, bundle, compiler, original_ok, baseline) for f in findings]


def _check_one(
    finding: Finding,
    bundle: CodeBundle,
    compiler: CompilerPort,
    original_ok: bool,
    baseline: _Baseline,
) -> Finding:
    if not finding.fix_edits or not original_ok:
        return replace(finding, fix_check=FixCheck.NONE, fix_diff=None)
    source = bundle.file(finding.span.file)
    if source is None:
        return replace(finding, fix_check=FixCheck.FAILED, fix_diff=None)
    try:
        patched = apply_fix_edits(source.content, finding.fix_edits)
    except InvalidFixEdits:
        return replace(finding, fix_check=FixCheck.FAILED, fix_diff=None)
    patched_bundle = bundle.with_file_content(source.path, patched)
    if not compiler.compile(patched_bundle).ok:
        return replace(finding, fix_check=FixCheck.FAILED, fix_diff=None)

    warnings = tuple(
        f"Fix removes a guard line: {line}" for line in removed_guards(source.content, patched)
    )
    check = FixCheck.COMPILED
    flagged_before = baseline.available and any(
        _same_issue(finding, b) for b in baseline.findings()
    )
    if flagged_before and any(_same_issue(finding, a) for a in baseline.analyze(patched_bundle)):
        check = FixCheck.NOT_FIXED
    return replace(
        finding,
        fix_check=check,
        fix_diff=unified_diff(source.content, patched, source.path),
        fix_warnings=warnings,
    )
