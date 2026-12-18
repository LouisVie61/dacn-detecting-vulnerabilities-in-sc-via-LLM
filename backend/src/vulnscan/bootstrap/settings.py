"""Read settings from environment variables and the `.env` file in `backend/`. Never logs keys."""

import os
from dataclasses import dataclass
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[3]

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


@dataclass(frozen=True)
class Settings:
    google_api_key: str | None
    gemini_model: str
    llm_min_interval_seconds: float
    var_dir: Path
    debug: bool
    web_host: str = "127.0.0.1"
    web_port: int = 8000
    cors_origins: tuple[str, ...] = ("http://localhost:5173",)
    gemini_timeout_seconds: float = 120.0
    gemini_thinking_budget: int | None = None
    gemini_max_wait_seconds: float = 90.0
    trace: str | None = None  # VULNSCAN_TRACE: off, steps or full; None: the entry point decides
    gemini_thinking_level: str | None = None  # minimal, low, medium, high; None: model default

    @property
    def frontend_dist(self) -> Path:
        """Frontend build; if present, the web server serves it at `/`."""
        return BACKEND_DIR.parent / "frontend" / "dist"

    @property
    def llm_cache_dir(self) -> Path:
        return self.var_dir / "llm_cache"

    @property
    def reports_dir(self) -> Path:
        return self.var_dir / "reports"

    @property
    def database_path(self) -> Path:
        return self.var_dir / "vulnscan.sqlite3"

    @property
    def blobs_dir(self) -> Path:
        return self.var_dir / "blobs"

    @property
    def runs_dir(self) -> Path:
        return self.var_dir / "runs"


def _optional_int(value: str | None) -> int | None:
    return int(value) if value and value.strip() else None


def _trace_level(value: str | None) -> str | None:
    if not value or not value.strip():
        return None
    level = value.strip().lower()
    if level not in {"off", "steps", "full"}:
        raise ValueError(f"VULNSCAN_TRACE must be off, steps or full, got {value!r}")
    return level


def _thinking_level(value: str | None, budget: str | None) -> str | None:
    if not value or not value.strip():
        return None
    level = value.strip().lower()
    if level not in {"minimal", "low", "medium", "high"}:
        raise ValueError(
            f"GEMINI_THINKING_LEVEL must be minimal, low, medium or high, got {value!r}"
        )
    if budget and budget.strip():
        raise ValueError("Set GEMINI_THINKING_LEVEL or GEMINI_THINKING_BUDGET, not both")
    return level


def load_settings(env_file: Path | None = None) -> Settings:
    from dotenv import load_dotenv

    load_dotenv(env_file or BACKEND_DIR / ".env", override=False)
    return Settings(
        google_api_key=os.environ.get("GOOGLE_API_KEY") or None,
        gemini_model=os.environ.get("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL,
        llm_min_interval_seconds=float(os.environ.get("LLM_MIN_INTERVAL_SECONDS") or 6),
        var_dir=Path(os.environ.get("VULNSCAN_VAR_DIR") or BACKEND_DIR / "var"),
        debug=(os.environ.get("VULNSCAN_DEBUG") or "").lower() in {"1", "true", "yes"},
        gemini_timeout_seconds=float(os.environ.get("GEMINI_TIMEOUT_SECONDS") or 120),
        gemini_max_wait_seconds=float(os.environ.get("GEMINI_MAX_WAIT_SECONDS") or 90),
        gemini_thinking_budget=_optional_int(os.environ.get("GEMINI_THINKING_BUDGET")),
        gemini_thinking_level=_thinking_level(
            os.environ.get("GEMINI_THINKING_LEVEL"), os.environ.get("GEMINI_THINKING_BUDGET")
        ),
        trace=_trace_level(os.environ.get("VULNSCAN_TRACE")),
        web_host=os.environ.get("VULNSCAN_WEB_HOST") or "127.0.0.1",
        web_port=int(os.environ.get("VULNSCAN_WEB_PORT") or 8000),
        cors_origins=tuple(
            o.strip()
            for o in (os.environ.get("VULNSCAN_CORS_ORIGINS") or "http://localhost:5173").split(",")
            if o.strip()
        ),
    )
