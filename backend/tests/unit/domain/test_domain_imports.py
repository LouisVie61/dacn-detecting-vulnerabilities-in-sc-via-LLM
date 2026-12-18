"""Domain uses only the standard library and domain code (an allowlist; import-linter only
denies named packages)."""

import ast
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[3] / "src"
ALLOWED = {
    "vulnscan": ("vulnscan.domain",),
    "vulnbench": ("vulnbench.domain", "vulnscan.domain"),
}


def _imports(path: Path) -> list[str]:
    names: list[str] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"relative import in {path}"
            names.append(node.module or "")
    return names


@pytest.mark.parametrize("package", sorted(ALLOWED))
def test_domain_imports_only_stdlib_and_domain(package: str) -> None:
    files = list((SRC / package / "domain").rglob("*.py"))
    assert files
    bad = [
        f"{path.relative_to(SRC)}: {name}"
        for path in files
        for name in _imports(path)
        if name.split(".")[0] not in sys.stdlib_module_names
        and not any(name == p or name.startswith(p + ".") for p in ALLOWED[package])
    ]
    assert bad == []
