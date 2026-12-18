"""Settings read from the environment."""

from pathlib import Path

import pytest

from vulnscan.bootstrap.settings import load_settings


def _load(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, **env: str) -> str | None:
    for name in ("GEMINI_THINKING_LEVEL", "GEMINI_THINKING_BUDGET"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return load_settings(tmp_path / "absent.env").gemini_thinking_level


def test_thinking_level_is_optional_and_normalised(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _load(monkeypatch, tmp_path) is None
    assert _load(monkeypatch, tmp_path, GEMINI_THINKING_LEVEL=" High ") == "high"


@pytest.mark.parametrize(
    "env",
    [
        {"GEMINI_THINKING_LEVEL": "max"},
        {"GEMINI_THINKING_LEVEL": "low", "GEMINI_THINKING_BUDGET": "0"},
    ],
)
def test_a_bad_thinking_setting_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, env: dict[str, str]
) -> None:
    with pytest.raises(ValueError, match="GEMINI_THINKING"):
        _load(monkeypatch, tmp_path, **env)
