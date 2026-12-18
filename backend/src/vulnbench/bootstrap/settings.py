"""Benchmark settings: the system's settings plus quota limits and dataset locations.

Read from the same `backend/.env` as the system. Quota limits are the free-tier numbers read in
AI Studio; empty means no pacing for that limit. The provider counts quota per project, so a
run that uses the key of another project names it (`GEMINI_QUOTA_PROJECT`) and is counted
on its own.
"""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from vulnscan.bootstrap.settings import BACKEND_DIR, Settings, load_settings


@dataclass(frozen=True)
class BenchSettings:
    system: Settings
    gemini_rpm: int | None = None
    gemini_tpm: int | None = None
    gemini_rpd: int | None = None
    gemini_batch_max_wait_seconds: float = 600.0
    datasets_dir: Path = BACKEND_DIR.parent / "datasets-evaluation"
    gemini_quota_project: str | None = None  # label of the project the API key belongs to

    @property
    def quota_key(self) -> str:
        """What calls and the daily refusal are counted under."""
        model = self.system.gemini_model
        project = self.gemini_quota_project
        return f"{model}@{project}" if project else model

    @property
    def benchmark_database_path(self) -> Path:
        return self.system.var_dir / "benchmark.sqlite3"

    @property
    def benchmarks_dir(self) -> Path:
        return self.system.var_dir / "benchmarks"

    @property
    def self_built_dir(self) -> Path:
        return BACKEND_DIR / "data" / "l5_self_built"


def _optional_int(value: str | None) -> int | None:
    return int(value) if value and value.strip() else None


def _project_label(value: str | None) -> str | None:
    label = (value or "").strip()
    if not label:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", label):
        raise ValueError(
            "GEMINI_QUOTA_PROJECT is a short label (letters, digits, - and _), not a key"
        )
    return label


def load_bench_settings(env_file: Path | None = None) -> BenchSettings:
    system = load_settings(env_file)  # also loads the .env into the environment
    return BenchSettings(
        system=system,
        gemini_rpm=_optional_int(os.environ.get("GEMINI_RPM")),
        gemini_tpm=_optional_int(os.environ.get("GEMINI_TPM")),
        gemini_rpd=_optional_int(os.environ.get("GEMINI_RPD")),
        gemini_batch_max_wait_seconds=float(os.environ.get("GEMINI_BATCH_MAX_WAIT_SECONDS") or 600),
        datasets_dir=Path(
            os.environ.get("VULNSCAN_DATASETS_DIR") or BACKEND_DIR.parent / "datasets-evaluation"
        ),
        gemini_quota_project=_project_label(os.environ.get("GEMINI_QUOTA_PROJECT")),
    )
