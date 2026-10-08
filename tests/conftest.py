"""Shared pytest fixtures.

Fixture files under `tests/fixtures/` are real log samples (one per
built-in parser) and two malicious-input samples (ANSI/control-character
injection, a prompt-injection payload corpus) — see
`tests/fixtures/sample_logs/` and `tests/fixtures/malicious_logs/`.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from src.core.config import AppConfig, default_config
from src.ollama.client import OllamaClient

FIXTURES_DIR = Path(__file__).parent / "fixtures"
SAMPLE_LOGS_DIR = FIXTURES_DIR / "sample_logs"
MALICIOUS_LOGS_DIR = FIXTURES_DIR / "malicious_logs"

# Port 1 is effectively never listening, so connecting to it is refused
# immediately. Tests that need "Ollama is unreachable" use this rather
# than the default localhost:11434, which would be reachable on any
# machine that actually has Ollama running.
UNREACHABLE_OLLAMA_URL = "http://127.0.0.1:1"


@pytest.fixture(autouse=True)
def _hermetic_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove any ambient AI_LOG_ANALYZER_* variables (e.g. from a
    developer's shell or an exported .env) so no test depends on, or is
    broken by, the machine it happens to run on."""
    for key in [k for k in os.environ if k.startswith("AI_LOG_ANALYZER_")]:
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def sample_logs_dir() -> Path:
    return SAMPLE_LOGS_DIR


@pytest.fixture
def malicious_logs_dir() -> Path:
    return MALICIOUS_LOGS_DIR


@pytest.fixture
def app_config() -> AppConfig:
    """A pure in-code-default AppConfig, isolated from any file/env state."""
    return default_config()


@pytest.fixture
def isolated_config(tmp_path: Path) -> AppConfig:
    """An AppConfig with cache/knowledge directories redirected under
    pytest's tmp_path, so tests never touch the real
    `~/.ai-log-analyzer/` directory."""
    cfg = default_config()
    return cfg.model_copy(
        update={
            "cache": cfg.cache.model_copy(update={"directory": tmp_path / "cache"}),
            "knowledge": cfg.knowledge.model_copy(
                update={"persist_directory": tmp_path / "knowledge_index"}
            ),
        }
    )


VALID_AI_RESPONSE: dict[str, Any] = {
    "severity": "HIGH",
    "attack_type": "SSH Brute Force Attempt",
    "summary": "Repeated failed SSH logins from one external IP targeting root.",
    "detailed_analysis": (
        "Multiple failed authentication attempts observed from a single "
        "source IP within a short window, consistent with automated "
        "credential guessing."
    ),
    "attacker_behavior": "Automated, systematic credential guessing against root.",
    "mitre_tactics": ["T1110"],
    "recommendations": ["Block the source IP.", "Enforce SSH key-based authentication."],
    "confidence": 0.9,
    "requires_immediate_action": True,
}


def make_ollama_mock_transport(
    *,
    generate_response: str | None = None,
    models: list[dict[str, Any]] | None = None,
    version: str = "0.23.1",
) -> httpx.MockTransport:
    """Build a mock transport serving `/api/version`, `/api/tags`, and
    `/api/generate` with canned responses, for tests that need an
    `OllamaClient` without a real server."""
    generate_text = generate_response or json.dumps(VALID_AI_RESPONSE)
    installed_models = models or [
        {
            "name": "qwen2.5:7b",
            "model": "qwen2.5:7b",
            "size": 4_000_000_000,
            "digest": "abc123",
            "modified_at": "2026-01-01T00:00:00Z",
            "details": {
                "family": "qwen2",
                "parameter_size": "7.6B",
                "quantization_level": "Q4_K_M",
            },
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": version})
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": installed_models})
        if request.url.path == "/api/generate":
            body = json.loads(request.content)
            if body.get("stream"):
                half = len(generate_text) // 2
                lines = [
                    json.dumps({"response": generate_text[:half], "done": False}),
                    json.dumps({"response": generate_text[half:], "done": True}),
                ]
                return httpx.Response(200, content="\n".join(lines) + "\n")
            return httpx.Response(200, json={"response": generate_text, "done": True})
        if request.url.path == "/api/embed":
            return httpx.Response(
                200, json={"model": "nomic-embed-text", "embeddings": [[0.1, 0.2, 0.3]]}
            )
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


@pytest.fixture
def mock_ollama_client() -> Callable[..., OllamaClient]:
    """Factory fixture: `mock_ollama_client(generate_response=...)` returns
    an `OllamaClient` wired to a mock transport."""

    def _make(**kwargs: Any) -> OllamaClient:
        transport = make_ollama_mock_transport(**kwargs)
        return OllamaClient("http://localhost:11434", transport=transport)

    return _make
