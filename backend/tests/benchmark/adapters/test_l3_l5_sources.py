from datetime import date
from pathlib import Path

from vulnbench.adapters.outbound.source.code4rena_source import layer_for, map_lines, parse_report
from vulnbench.adapters.outbound.source.import_closure import ImportResolver, imports_of
from vulnbench.adapters.outbound.source.self_built_source import SelfBuiltSource
from vulnbench.domain.value_objects.dataset_layer import DatasetLayer

L5_DATA = Path(__file__).resolve().parents[3] / "data" / "l5_self_built"

REPORT = """<html><h1>Report</h1>
<h2><a href="x">[H-01] Reentrancy in withdraw</a></h2>
<p>See <a href="https://github.com/code-423n4/2024-01-demo/blob/0123456789abcdef0123456789abcdef01234567/src/Vault.sol#L10-L12">x</a>
and https://github.com/code-423n4/2024-01-demo/blob/main/src/Lib.sol#L3</p>
<h2><a href="y">[M-02] Fee is &amp; rounds down</a></h2>
<p>https://github.com/code-423n4/2024-01-demo/blob/0123456789abcdef0123456789abcdef01234567/src/Vault.sol#L20</p>
<h2>Low Risk</h2><p>https://github.com/code-423n4/2024-01-demo/blob/main/src/Other.sol#L1</p>
<script>"\\u003ch2 escaped copy"</script>"""


def test_report_sections_and_links() -> None:
    findings = parse_report(REPORT, "2024-01-demo")
    assert [f.id for f in findings] == ["H-01", "M-02"]
    assert findings[1].title == "Fee is & rounds down"
    first = findings[0].links
    assert [(link.path, link.start, link.end) for link in first] == [
        ("src/Vault.sol", 10, 12),
        ("src/Lib.sol", 3, 3),
    ]
    assert all(link.path != "src/Other.sol" for f in findings for link in f.links)


def test_lines_follow_the_code_between_commits() -> None:
    old = "a\nb\nc\nd\n"
    new = "header\na\nb\nX\nd\n"
    assert map_lines(old, new, range(1, 3)) == [2, 3]  # a, b moved down one line
    assert map_lines(old, new, range(3, 4)) == []  # c changed
    assert map_lines(old, old, range(2, 4)) == [2, 3]


def test_layers_follow_the_cutoff_windows() -> None:
    assert layer_for(date(2024, 7, 1)) is DatasetLayer.L3_C4_2024
    assert layer_for(date(2025, 2, 20)) is None  # buffer month of 3.1
    assert layer_for(date(2025, 11, 3)) is DatasetLayer.L4_C4_RECENT
    assert layer_for(date(2026, 4, 24)) is None  # buffer month of 3.5


def test_import_closure_uses_remappings_and_keeps_paths(tmp_path: Path) -> None:
    project = tmp_path / "repo" / "protocol"
    (project / "src" / "core").mkdir(parents=True)
    (project / "lib" / "oz" / "contracts" / "token").mkdir(parents=True)
    (project / "foundry.toml").write_text(
        '[profile.default]\nremappings = ["@oz/=lib/oz/contracts/"]\n'
    )
    (project / "src" / "core" / "Vault.sol").write_text(
        'import "@oz/token/ERC20.sol";\nimport {Math} from "../Math.sol";\n'
        '// import "commented/Out.sol";\ncontract Vault {}\n'
    )
    (project / "src" / "Math.sol").write_text("library Math {}\n")
    (project / "lib" / "oz" / "contracts" / "token" / "ERC20.sol").write_text(
        'import "./IERC20.sol";\ncontract ERC20 {}\n'
    )
    (project / "lib" / "oz" / "contracts" / "token" / "IERC20.sol").write_text("interface I {}\n")
    assert imports_of((project / "src" / "core" / "Vault.sol").read_text()) == [
        "@oz/token/ERC20.sol",
        "../Math.sol",
    ]
    closure = ImportResolver(tmp_path / "repo").closure(project / "src" / "core" / "Vault.sol")
    assert sorted(closure.files) == [
        "@oz/token/ERC20.sol",
        "@oz/token/IERC20.sol",
        "src/Math.sol",
        "src/core/Vault.sol",
    ]
    assert closure.missing == []
    assert closure.bundle_path_of(project / "src" / "Math.sol") == "src/Math.sol"


def test_self_built_pairs_are_labeled_on_the_injected_lines() -> None:
    samples = SelfBuiltSource(L5_DATA, seed=1).load()
    assert len(samples) == 60
    bugs = [s for s in samples if "/bug:" in s.id]
    fixes = [s for s in samples if "/fix:" in s.id]
    assert len(bugs) == len(fixes) == 30
    assert all(s.labels and not s.decoys for s in bugs)
    assert all(s.decoys and not s.labels for s in fixes)
    by_class: dict[str, int] = {}
    for s in bugs:
        by_class[s.category.value] = by_class.get(s.category.value, 0) + 1
        text = s.files[0].content.splitlines()
        assert all(text[n - 1].strip() for n in s.labels[0].lines)
        assert "//@" not in s.files[0].content and "{{" not in s.files[0].content
    assert sorted(by_class.values()) == [3, 3, 4, 4, 4, 4, 4, 4]
    reentrancy = next(s for s in bugs if s.category.value == "reentrancy")
    lines = reentrancy.files[0].content.splitlines()
    assert ".call{value: amount}" in lines[reentrancy.labels[0].lines[0] - 1]
    assert SelfBuiltSource(L5_DATA, seed=1).load() == samples  # same seed, same data


def test_manifest_keeps_decoys_and_omits_the_key_when_empty(tmp_path: Path) -> None:
    import json
    from datetime import UTC, datetime

    from vulnbench.adapters.outbound.storage.manifest_store_adapter import (
        LocalFsManifestStore,
    )
    from vulnbench.application.dto.benchmark import BenchmarkManifest, ManifestSample
    from vulnbench.domain.value_objects.dataset_layer import DatasetSplit

    pair = SelfBuiltSource(L5_DATA, seed=1).load()[:2]
    manifest = BenchmarkManifest(
        name="l5",
        plan="p",
        seed=1,
        created_at=datetime(2026, 11, 16, tzinfo=UTC),
        sources=(),
        samples=tuple(
            ManifestSample(s, DatasetSplit.TEST, False, "<100", "0.8.20", {}) for s in pair
        ),
    )
    store = LocalFsManifestStore(tmp_path / "m", tmp_path / "p")
    store.save(manifest)
    assert store.load("l5") == manifest
    raw = json.loads((tmp_path / "m" / "l5.json").read_text(encoding="utf-8"))
    assert ["decoys" in s for s in raw["samples"]] == [False, True]
