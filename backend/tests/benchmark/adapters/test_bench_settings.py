"""Benchmark settings read from the environment."""

from pathlib import Path

import pytest

from vulnbench.bootstrap.settings import load_bench_settings


def _load(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, project: str | None) -> str:
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test")
    monkeypatch.delenv("GEMINI_QUOTA_PROJECT", raising=False)
    if project is not None:
        monkeypatch.setenv("GEMINI_QUOTA_PROJECT", project)
    return load_bench_settings(tmp_path / "absent.env").quota_key


def test_quota_is_counted_under_the_model_unless_a_project_is_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _load(monkeypatch, tmp_path, None) == "gemini-test"
    assert _load(monkeypatch, tmp_path, "  ") == "gemini-test"
    assert _load(monkeypatch, tmp_path, " B ") == "gemini-test@B"


@pytest.mark.parametrize("value", ["a b", "AIza" + "x" * 35, "x@y"])
def test_a_label_that_is_not_a_short_name_is_refused_without_echoing_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: str
) -> None:
    with pytest.raises(ValueError, match="GEMINI_QUOTA_PROJECT") as refused:
        _load(monkeypatch, tmp_path, value)
    assert value not in str(refused.value)
