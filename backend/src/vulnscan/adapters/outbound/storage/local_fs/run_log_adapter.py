"""Run log: one JSONL file per scan, `runs/{scan_id}.jsonl`, append only.

First line of each file is `environment`: Python version, tools, OS, for reproducibility.
"""

import json
import threading
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path


class LocalFsRunLog:
    def __init__(
        self,
        root: Path,
        environment: Mapping[str, str],
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._root = root
        self._root.mkdir(parents=True, exist_ok=True)
        self._environment = dict(environment)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()

    def path_for(self, scan_id: str) -> Path:
        if not scan_id.isalnum():
            raise ValueError(f"Invalid scan id: {scan_id!r}")
        return self._root / f"{scan_id}.jsonl"

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None:
        path = self.path_for(scan_id)
        with self._lock:
            lines = []
            if not path.exists():
                lines.append(self._line("environment", self._environment))
            lines.append(self._line(kind, data))
            with path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write("".join(lines))

    def _line(self, kind: str, data: Mapping[str, object]) -> str:
        entry = {"at": self._clock().isoformat(), "kind": kind, "data": data}
        return json.dumps(entry, ensure_ascii=False, default=str) + "\n"
