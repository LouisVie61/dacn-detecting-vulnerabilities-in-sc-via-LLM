import logging
import re
import tempfile
from pathlib import Path
from typing import Any

from vulnscan.adapters.outbound.compilation.solc_version_resolver import (
    SolcVersionResolver,
    pragma_constraint,
)
from vulnscan.domain.value_objects.compilation.compile_status import (
    CompilationResult,
    CompileStatus,
)
from vulnscan.domain.value_objects.location.function_range import FunctionRange
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

_MAX_MESSAGE = 2000
# Temp directory path (both \ and / forms) before the file name in solc error messages.
_TEMP_PREFIX = re.compile(r"[^\s'\"]*vulnscan-[A-Za-z0-9_]+[\\/]")


def clean_message(message: str) -> str:
    return _TEMP_PREFIX.sub("", message).strip()[:_MAX_MESSAGE]


def write_bundle(bundle: CodeBundle, root: Path) -> Path:
    """Write files to a temp directory, keeping the structure so relative imports work."""
    for source in bundle.files:
        target = root / source.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.content.encode("utf-8"))  # keep line endings as-is
    return root / bundle.main_path


class CryticCompileCompiler:
    def __init__(self, resolver: SolcVersionResolver) -> None:
        self._resolver = resolver

    def compile(self, bundle: CodeBundle) -> CompilationResult:
        """Try the resolver's candidates in order; keep the first that compiles."""
        failures: list[CompilationResult] = []
        others = tuple(
            c
            for f in bundle.files
            if f.path != bundle.main_path and (c := pragma_constraint(f.content)) is not None
        )
        for attempt in range(2):
            resolved = self._resolver.resolve(bundle.main.content, attempt, also=others)
            if resolved is None:
                break
            result = self._compile_with(bundle, *resolved)
            if result.ok:
                self._resolver.confirm(bundle.main.content, resolved[0])
                return result
            failures.append(result)
        if not failures:
            return CompilationResult(
                CompileStatus.DEGRADED,
                None,
                ("No solc version matches the pragma of the main file",),
            )
        tried = ", ".join(f.compiler_version or "?" for f in failures)
        first = failures[0]
        return CompilationResult(
            CompileStatus.DEGRADED,
            first.compiler_version,
            (*first.messages, f"tried solc {tried}"),
        )

    def _compile_with(self, bundle: CodeBundle, version: str, solc_path: Path) -> CompilationResult:
        with tempfile.TemporaryDirectory(prefix="vulnscan-") as tmp:
            root = Path(tmp)
            write_bundle(bundle, root)
            try:
                logging.getLogger("CryticCompile").setLevel(logging.ERROR)
                # Run from the bundle root: non-relative imports (`@openzeppelin/...`) are
                # stored at their import path and resolve without remappings.
                compiled = _crytic(bundle.main_path, solc_path, root)
            except Exception as exc:  # crytic-compile raises many kinds of errors
                return CompilationResult(
                    CompileStatus.DEGRADED, version, (clean_message(str(exc)),)
                )
            functions = tuple(_function_ranges(compiled, root, bundle))
        return CompilationResult(CompileStatus.OK, version, functions=functions)


VIA_IR_ARGS = "--via-ir --optimize"


def _crytic(main: str, solc: Path, root: Path) -> Any:
    """Compile; when solc reports "Stack too deep", retry once with the IR pipeline, which is
    how such projects are built (`via_ir = true` in their config)."""
    from crytic_compile import CryticCompile

    try:
        return CryticCompile(main, solc=str(solc), solc_working_dir=str(root))
    except Exception as exc:
        if "Stack too deep" not in str(exc):
            raise
        return CryticCompile(
            main, solc=str(solc), solc_working_dir=str(root), solc_args=VIA_IR_ARGS
        )


_SPECIAL_KINDS = {"constructor", "fallback", "receive"}


def _function_name(node: dict[str, Any]) -> str:
    """solc 0.5+ says what a special function is in `kind`. Older ASTs have no `kind`: they
    flag constructors and leave the name of a fallback (and of `constructor()`) empty. An
    old-style constructor keeps the contract's name."""
    if node.get("kind") in _SPECIAL_KINDS:
        return str(node["kind"])
    name = str(node.get("name") or "")
    if name:
        return name
    return "constructor" if node.get("isConstructor") else "fallback"


def _function_ranges(compiled: Any, root: Path, bundle: CodeBundle) -> list[FunctionRange]:
    """Read function and modifier definitions from the AST; byte offsets become line numbers."""
    ranges: list[FunctionRange] = []
    seen: set[str] = set()
    for unit in compiled.compilation_units.values():
        for filename, source_unit in unit.source_units.items():
            try:
                rel = Path(filename.absolute).resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                continue
            source = bundle.file(rel)
            if source is None or rel in seen or not isinstance(source_unit.ast, dict):
                continue
            seen.add(rel)
            data = source.content.encode("utf-8")
            for contract in source_unit.ast.get("nodes", []):
                if contract.get("nodeType") != "ContractDefinition":
                    continue
                for node in contract.get("nodes", []):
                    kind = node.get("nodeType")
                    if kind not in ("FunctionDefinition", "ModifierDefinition"):
                        continue
                    start, length = (int(x) for x in str(node["src"]).split(":")[:2])
                    name = node.get("name") or ""
                    if kind == "FunctionDefinition":
                        name = _function_name(node)
                    ranges.append(
                        FunctionRange(
                            file=rel,
                            contract=str(contract.get("name", "")),
                            name=name,
                            line_start=data.count(b"\n", 0, start) + 1,
                            line_end=data.count(b"\n", 0, start + length) + 1,
                        )
                    )
    return ranges
