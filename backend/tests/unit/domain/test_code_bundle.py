import pytest

from vulnscan.domain.errors import InvalidCodeBundle
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile


def _bundle(*files: tuple[str, str], main: str = "A.sol") -> CodeBundle:
    return CodeBundle(tuple(SourceFile(p, c) for p, c in files), main)


def test_hash_ignores_file_order() -> None:
    a = _bundle(("A.sol", "a"), ("lib/B.sol", "b"))
    b = _bundle(("lib/B.sol", "b"), ("A.sol", "a"))
    assert a.content_hash() == b.content_hash()
    assert a.content_hash() != _bundle(("A.sol", "a2"), ("lib/B.sol", "b")).content_hash()


@pytest.mark.parametrize("bad", ["../x.sol", "/abs.sol", "C:/x.sol", "a\\b.sol", ""])
def test_rejects_paths_escaping_the_bundle(bad: str) -> None:
    with pytest.raises(InvalidCodeBundle):
        _bundle((bad, "x"), main=bad)


def test_rejects_empty_duplicate_and_missing_main() -> None:
    with pytest.raises(InvalidCodeBundle):
        CodeBundle((), "A.sol")
    with pytest.raises(InvalidCodeBundle):
        _bundle(("A.sol", "1"), ("A.sol", "2"))
    with pytest.raises(InvalidCodeBundle):
        _bundle(("A.sol", "1"), main="B.sol")


def test_with_file_content_replaces_one_file() -> None:
    bundle = _bundle(("A.sol", "old"), ("B.sol", "keep"))
    changed = bundle.with_file_content("A.sol", "new")
    assert changed.main.content == "new"
    assert changed.file("B.sol") == bundle.file("B.sol")
    assert bundle.main.content == "old"
