"""Tests for src.ollama.client, src.ollama.health, and src.ollama.manager."""

from __future__ import annotations

import json

import httpx
import pytest

from src.core.config import OllamaConfig
from src.core.exceptions import (
    ModelNotFoundError,
    NoModelsAvailableError,
    OllamaConnectionError,
)
from src.core.models import ModelInfo, OllamaHealthStatus
from src.ollama import health as ollama_health
from src.ollama import manager as ollama_manager
from src.ollama.client import OllamaClient
from tests.conftest import UNREACHABLE_OLLAMA_URL, make_ollama_mock_transport


class TestOllamaClientAgainstMock:
    @pytest.mark.asyncio
    async def test_get_version(self) -> None:
        client = OllamaClient("http://localhost:11434", transport=make_ollama_mock_transport())
        assert await client.get_version() == "0.23.1"

    @pytest.mark.asyncio
    async def test_list_models(self) -> None:
        client = OllamaClient("http://localhost:11434", transport=make_ollama_mock_transport())
        models = await client.list_models()
        assert len(models) == 1
        assert models[0].name == "qwen2.5:7b"
        assert models[0].parameter_size == "7.6B"

    @pytest.mark.asyncio
    async def test_generate_non_streaming(self) -> None:
        client = OllamaClient(
            "http://localhost:11434",
            transport=make_ollama_mock_transport(generate_response='{"ok": true}'),
        )
        text = await client.generate(model="qwen2.5:7b", prompt="hi", response_format="json")
        assert text == '{"ok": true}'

    @pytest.mark.asyncio
    async def test_generate_stream(self) -> None:
        client = OllamaClient(
            "http://localhost:11434",
            transport=make_ollama_mock_transport(generate_response="hello world"),
        )
        chunks = [c async for c in client.generate_stream(model="qwen2.5:7b", prompt="hi")]
        assert "".join(chunks) == "hello world"

    @pytest.mark.asyncio
    async def test_generate_missing_model_raises(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"error": "model 'ghost' not found, try pulling it"})

        client = OllamaClient("http://localhost:11434", transport=httpx.MockTransport(handler))
        with pytest.raises(ModelNotFoundError):
            await client.generate(model="ghost", prompt="hi")

    @pytest.mark.asyncio
    async def test_embed_uses_new_endpoint_first(self) -> None:
        client = OllamaClient("http://localhost:11434", transport=make_ollama_mock_transport())
        vector = await client.embed(model="nomic-embed-text", text="test")
        assert vector == [0.1, 0.2, 0.3]

    @pytest.mark.asyncio
    async def test_embed_falls_back_to_legacy_endpoint(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/embed":
                return httpx.Response(404, json={"error": "404 page not found"})
            if request.url.path == "/api/embeddings":
                return httpx.Response(200, json={"embedding": [0.4, 0.5]})
            return httpx.Response(404, json={"error": "not found"})

        client = OllamaClient(
            "http://localhost:11434", transport=httpx.MockTransport(handler), max_retries=0
        )
        vector = await client.embed(model="nomic-embed-text", text="test")
        assert vector == [0.4, 0.5]

    @pytest.mark.asyncio
    async def test_connection_error_raises_ollama_connection_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        client = OllamaClient(
            "http://localhost:11434", transport=httpx.MockTransport(handler), max_retries=0
        )
        with pytest.raises(OllamaConnectionError):
            await client.generate(model="qwen2.5:7b", prompt="hi")

    @pytest.mark.asyncio
    async def test_retries_on_transient_failure_then_succeeds(self) -> None:
        attempts = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise httpx.ConnectError("transient")
            return httpx.Response(200, json={"response": "ok", "done": True})

        client = OllamaClient(
            "http://localhost:11434",
            transport=httpx.MockTransport(handler),
            max_retries=2,
            retry_backoff_seconds=0.01,
        )
        text = await client.generate(model="qwen2.5:7b", prompt="hi")
        assert text == "ok"
        assert attempts["n"] == 2

    @pytest.mark.asyncio
    async def test_model_not_found_is_never_retried(self) -> None:
        attempts = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            return httpx.Response(404, json={"error": "model 'x' not found"})

        client = OllamaClient(
            "http://localhost:11434", transport=httpx.MockTransport(handler), max_retries=3
        )
        with pytest.raises(ModelNotFoundError):
            await client.generate(model="x", prompt="hi")
        assert attempts["n"] == 1

    @pytest.mark.asyncio
    async def test_response_format_json_sets_format_field(self) -> None:
        captured = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content)
            return httpx.Response(200, json={"response": "{}", "done": True})

        client = OllamaClient("http://localhost:11434", transport=httpx.MockTransport(handler))
        await client.generate(model="m", prompt="p", response_format="json")
        assert captured["body"]["format"] == "json"


class TestHealthCheck:
    @pytest.mark.asyncio
    async def test_check_health_never_raises_when_unreachable(self) -> None:
        # Real network call to a port nothing listens on, independent of
        # whether this machine happens to be running Ollama.
        status = await ollama_health.check_health(UNREACHABLE_OLLAMA_URL, timeout_seconds=1.0)
        assert isinstance(status, OllamaHealthStatus)
        assert status.server_running is False
        assert status.is_healthy is False
        assert len(status.errors) >= 1

    def test_is_healthy_does_not_require_local_binary(self) -> None:
        status = OllamaHealthStatus(
            installed=False, server_running=True, base_url="http://x", errors=[]
        )
        assert status.is_healthy is True


class TestModelSelection:
    def _health(self, models: list[ModelInfo]) -> OllamaHealthStatus:
        return OllamaHealthStatus(
            installed=True, server_running=True, base_url="http://x", models=models
        )

    def test_explicit_model_wins_when_installed(self) -> None:
        health = self._health([ModelInfo(name="qwen2.5:7b"), ModelInfo(name="llama3.2")])
        cfg = OllamaConfig()
        name, reason = ollama_manager.select_model(health, cfg, requested_model="llama3.2")
        assert name == "llama3.2"
        assert "explicitly requested" in reason

    def test_explicit_missing_model_raises_with_available_list(self) -> None:
        health = self._health([ModelInfo(name="llama3.2")])
        cfg = OllamaConfig()
        with pytest.raises(ModelNotFoundError) as exc_info:
            ollama_manager.select_model(health, cfg, requested_model="qwen2.5:7b")
        assert "llama3.2" in exc_info.value.available_models

    def test_preference_list_order_respected(self) -> None:
        health = self._health([ModelInfo(name="llama3.2"), ModelInfo(name="qwen2.5:14b")])
        cfg = OllamaConfig(model_preference=["qwen2.5:7b", "qwen2.5:14b", "llama3.2"])
        name, _ = ollama_manager.select_model(health, cfg)
        assert name == "qwen2.5:14b"  # first preference not installed, second is

    def test_falls_back_to_any_installed_model(self) -> None:
        health = self._health([ModelInfo(name="some-random-model")])
        cfg = OllamaConfig(model_preference=["qwen2.5:7b"])
        name, reason = ollama_manager.select_model(health, cfg)
        assert name == "some-random-model"
        assert "no preferred model" in reason.lower()

    def test_no_models_available_raises(self) -> None:
        health = self._health([])
        cfg = OllamaConfig()
        with pytest.raises(NoModelsAvailableError):
            ollama_manager.select_model(health, cfg)

    def test_embedding_models_excluded_from_fallback(self) -> None:
        health = self._health([ModelInfo(name="nomic-embed-text")])
        cfg = OllamaConfig(model_preference=["qwen2.5:7b"])
        with pytest.raises(NoModelsAvailableError):
            ollama_manager.select_model(health, cfg)

    def test_select_embedding_model_prefers_configured_name(self) -> None:
        health = self._health([ModelInfo(name="nomic-embed-text"), ModelInfo(name="other-embed")])
        cfg = OllamaConfig(embedding_model="nomic-embed-text")
        assert ollama_manager.select_embedding_model(health, cfg) == "nomic-embed-text"

    def test_select_embedding_model_returns_none_when_unavailable(self) -> None:
        health = self._health([ModelInfo(name="qwen2.5:7b")])
        cfg = OllamaConfig()
        assert ollama_manager.select_embedding_model(health, cfg) is None
