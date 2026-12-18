from pathlib import Path

import pytest
import typer

from vulnscan.adapters.inbound.cli.scan_command import read_sources


def test_single_file(tmp_path: Path) -> None:
    f = tmp_path / "A.sol"
    f.write_text("contract A {}", encoding="utf-8")
    files, main = read_sources(f, None)
    assert main == "A.sol"
    assert files[0].content == "contract A {}"


def test_folder_keeps_relative_paths_and_skips_dependencies(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "src" / "Main.sol").write_text("main", encoding="utf-8")
    (tmp_path / "src" / "Lib.sol").write_text("lib", encoding="utf-8")
    (tmp_path / "node_modules" / "x" / "Dep.sol").write_text("dep", encoding="utf-8")
    files, main = read_sources(tmp_path, "src/Main.sol")
    assert main == "src/Main.sol"
    assert sorted(f.path for f in files) == ["src/Lib.sol", "src/Main.sol"]


def test_folder_with_many_files_needs_main(tmp_path: Path) -> None:
    (tmp_path / "A.sol").write_text("a", encoding="utf-8")
    (tmp_path / "B.sol").write_text("b", encoding="utf-8")
    with pytest.raises(typer.BadParameter, match="--main"):
        read_sources(tmp_path, None)
