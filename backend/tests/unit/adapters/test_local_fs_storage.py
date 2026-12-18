import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vulnscan.adapters.outbound.storage.local_fs.artifact_store_adapter import (
    InvalidArtifactKey,
    LocalFsArtifactStore,
)
from vulnscan.adapters.outbound.storage.local_fs.run_log_adapter import LocalFsRunLog


def test_artifact_store_round_trip(tmp_path: Path) -> None:
    store = LocalFsArtifactStore(tmp_path)
    store.put("inputs/abc/src/A.sol", b"contract A {}")
    assert store.get("inputs/abc/src/A.sol") == b"contract A {}"
    assert (tmp_path / "inputs" / "abc" / "src" / "A.sol").is_file()
    assert store.get("inputs/abc/missing.sol") is None


@pytest.mark.parametrize("key", ["../x", "/abs", "C:/x", "a\\b", "", "inputs/../../x"])
def test_artifact_store_rejects_keys_escaping_root(tmp_path: Path, key: str) -> None:
    with pytest.raises(InvalidArtifactKey):
        LocalFsArtifactStore(tmp_path).put(key, b"x")


def test_run_log_starts_with_environment_and_appends(tmp_path: Path) -> None:
    log = LocalFsRunLog(
        tmp_path, {"python": "3.12.3"}, clock=lambda: datetime(2026, 11, 15, tzinfo=UTC)
    )
    log.record("abc123", "scan.started", {"config": "C2a-v2"})
    log.record("abc123", "llm.call", {"response": "{}", "cached": False})
    lines = [json.loads(x) for x in (tmp_path / "abc123.jsonl").read_text("utf-8").splitlines()]
    assert [x["kind"] for x in lines] == ["environment", "scan.started", "llm.call"]
    assert lines[0]["data"] == {"python": "3.12.3"}


def test_run_log_rejects_odd_scan_ids(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        LocalFsRunLog(tmp_path, {}).record("../x", "k", {})
