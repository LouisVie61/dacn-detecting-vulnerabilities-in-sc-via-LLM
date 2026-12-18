from pathlib import Path

import pytest

from vulnscan.adapters.outbound.compilation.solc_version_resolver import (
    SolcVersionResolver,
    candidate_versions,
    pragma_constraint,
    satisfies,
)

RELEASES = ["0.4.26", "0.6.12", "0.7.6", "0.8.0", "0.8.19", "0.8.20", "0.8.30"]


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        ("^0.8.19", "0.8.19"),
        ("0.8.20", "0.8.20"),
        ("=0.8.20", "0.8.20"),
        (">=0.8.0 <0.9.0", "0.8.0"),
        ("^0.7.6", "0.7.6"),
        ("~0.8.20", "0.8.20"),
        ("^0.8", "0.8.0"),
        (">=0.6.0 <0.7.0 || ^0.8.30", "0.6.12"),
        ("^0.5.0", None),
    ],
)
def test_lowest_matching_release(constraint: str, expected: str | None) -> None:
    assert candidate_versions(constraint, RELEASES)[:1] == ([expected] if expected else [])


def test_caret_on_zero_minor_is_patch_only() -> None:
    assert satisfies((0, 0, 3), "^0.0.3")
    assert not satisfies((0, 0, 4), "^0.0.3")


def test_pragma_extraction() -> None:
    assert pragma_constraint("// x\npragma solidity >=0.8.0 <0.9.0;\n") == ">=0.8.0 <0.9.0"
    assert pragma_constraint("contract A {}") is None


def test_resolver_ignores_what_happens_to_be_installed() -> None:
    installed = ["0.8.20"]
    installs: list[list[str]] = []
    resolver = SolcVersionResolver(
        installed=lambda: installed,
        installable=lambda: [v for v in RELEASES if v not in installed],
        install=lambda versions: installs.append(versions) or True,
        binary_path=lambda v: Path(f"/solc/{v}"),
    )
    assert resolver.resolve("pragma solidity ^0.8.19;") == ("0.8.19", Path("/solc/0.8.19"))
    assert installs == [["0.8.19"]]
    assert resolver.resolve("contract A {}") is None


def test_resolver_falls_back_to_installed_when_offline() -> None:
    def offline() -> list[str]:
        raise OSError("no network")

    resolver = SolcVersionResolver(
        installed=lambda: ["0.8.20"],
        installable=offline,
        install=lambda versions: False,
        binary_path=lambda v: Path(v),
    )
    assert resolver.resolve("pragma solidity ^0.8.19;") == ("0.8.20", Path("0.8.20"))


def test_candidates_are_lowest_then_highest() -> None:
    assert candidate_versions(">=0.4.22 <0.9.0", RELEASES) == ["0.4.26", "0.8.30"]
    assert candidate_versions("0.8.20", RELEASES) == ["0.8.20"]
    assert candidate_versions("^0.5.0", RELEASES) == []


def test_second_attempt_and_confirmed_version() -> None:
    resolver = SolcVersionResolver(
        installed=lambda: RELEASES,
        installable=lambda: [],
        install=lambda versions: True,
        binary_path=lambda v: Path(v),
    )
    source = "pragma solidity >=0.8.0 <0.9.0;"
    assert resolver.resolve(source)[0] == "0.8.0"  # type: ignore[index]
    assert resolver.resolve(source, attempt=1)[0] == "0.8.30"  # type: ignore[index]
    assert resolver.resolve(source, attempt=2) is None
    resolver.confirm(source, "0.8.30")
    assert resolver.resolve(source)[0] == "0.8.30"  # type: ignore[index]
    assert resolver.resolve("pragma solidity >=0.8.0 <0.9.0;\n// other")[0] == "0.8.0"  # type: ignore[index]
