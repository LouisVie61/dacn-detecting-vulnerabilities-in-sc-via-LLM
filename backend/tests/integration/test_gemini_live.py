"""Call real Gemini once (uses quota). Run: uv run pytest -m llm."""

import pytest

from vulnscan.adapters.outbound.llm.gemini_llm_adapter import GeminiLlmAdapter
from vulnscan.application.ports.outbound.reasoning.llm_port import LlmMessage, LlmRequest
from vulnscan.bootstrap.settings import load_settings


@pytest.mark.llm
def test_gemini_returns_json_matching_schema() -> None:
    settings = load_settings()
    if not settings.google_api_key:
        pytest.skip("GOOGLE_API_KEY is not set")
    adapter = GeminiLlmAdapter(
        settings.google_api_key, settings.gemini_model, min_interval_seconds=0
    )
    schema = {
        "type": "object",
        "properties": {"answer": {"type": "string", "enum": ["yes", "no"]}},
        "required": ["answer"],
    }
    response = adapter.complete(
        LlmRequest(
            messages=(
                LlmMessage("system", "Answer with JSON only."),
                LlmMessage("user", "Is 2 greater than 1?"),
            ),
            response_schema=schema,
        )
    )
    assert response.text.replace(" ", "") in {'{"answer":"yes"}', '{\n"answer":"yes"\n}'}
    assert response.usage.input_tokens > 0
