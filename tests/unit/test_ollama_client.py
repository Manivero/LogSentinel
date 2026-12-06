"""Tests for src.ollama.client, src.ollama.health, and src.ollama.manager."""

from __future__ import annotations

import json
from typing import Any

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
from src.ollama.client import GenerationStats, OllamaClient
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


class TestInstallationGuidance:
    @staticmethod
    def _health(models: list[ModelInfo]) -> OllamaHealthStatus:
        return OllamaHealthStatus(
            installed=True, server_running=True, base_url="http://x", models=models
        )

    def test_no_models(self) -> None:
        text = ollama_manager.format_installation_guidance(self._health([]), OllamaConfig())
        assert "no models are installed" in text
        assert "ollama pull qwen2.5:7b" in text

    def test_embedding_only_is_not_treated_as_having_a_model(self) -> None:
        health = self._health([ModelInfo(name="nomic-embed-text")])
        text = ollama_manager.format_installation_guidance(health, OllamaConfig())
        assert "only embedding models are installed" in text
        assert not ollama_manager.has_generation_model(health)

    def test_generation_model_present_needs_no_guidance(self) -> None:
        health = self._health([ModelInfo(name="llama3.2"), ModelInfo(name="nomic-embed-text")])
        assert ollama_manager.format_installation_guidance(health, OllamaConfig()) == ""
        assert ollama_manager.has_generation_model(health)


class TestTagAwareModelNames:
    """Ollama treats `llama3.2` as `llama3.2:latest` and always reports
    installed models with the tag. These tests use real-world installed
    names; the original tests used identical strings on both sides, so a
    real server's `llama3.2:latest` was never matched by `--model llama3.2`
    or by the (tagless) default preference list. Found by running the CLI
    against a real Ollama."""

    @staticmethod
    def _health(*names: str) -> OllamaHealthStatus:
        return OllamaHealthStatus(
            installed=True,
            server_running=True,
            base_url="http://x",
            models=[ModelInfo(name=name) for name in names],
        )

    @pytest.mark.parametrize(
        ("name", "canonical"),
        [
            ("llama3.2", "llama3.2:latest"),
            ("llama3.2:latest", "llama3.2:latest"),
            ("qwen2.5:7b", "qwen2.5:7b"),
            ("user/model", "user/model:latest"),
            ("host:5000/ns/model", "host:5000/ns/model:latest"),  # a port is not a tag
            ("host:5000/ns/model:v2", "host:5000/ns/model:v2"),
            ("  mistral  ", "mistral:latest"),
        ],
    )
    def test_canonical_model_name(self, name: str, canonical: str) -> None:
        assert ollama_manager.canonical_model_name(name) == canonical

    def test_tagless_request_matches_the_latest_tag_and_returns_the_installed_name(self) -> None:
        name, reason = ollama_manager.select_model(
            self._health("llama3.2:latest"), OllamaConfig(), requested_model="llama3.2"
        )
        assert name == "llama3.2:latest"
        assert "explicitly requested" in reason

    def test_tagged_request_matches_a_tagless_installed_name(self) -> None:
        name, _ = ollama_manager.select_model(
            self._health("mistral"), OllamaConfig(), requested_model="mistral:latest"
        )
        assert name == "mistral"

    def test_default_preference_list_matches_real_installed_names(self) -> None:
        # The shipped preference list is `qwen2.5:7b, qwen2.5:14b, llama3.2, mistral, gemma3`.
        name, reason = ollama_manager.select_model(
            self._health("mistral:latest", "gemma3:latest"), OllamaConfig()
        )
        assert name == "mistral:latest"
        assert "preference list" in reason  # a real match, not the any-model fallback

    def test_configured_default_model_matches_without_a_tag(self) -> None:
        name, reason = ollama_manager.select_model(
            self._health("phi3:latest", "llama3.2:latest"), OllamaConfig(default_model="phi3")
        )
        assert name == "phi3:latest"
        assert reason == "configured default_model"

    @pytest.mark.parametrize(
        ("installed", "requested"),
        [
            ("qwen2.5:7b", "qwen2.5:14b"),  # a different tag is a different model
            ("qwen2.5:7b", "qwen2.5"),  # bare means :latest, which is not :7b
            ("llama3.2:latest", "llama3.1"),
        ],
    )
    def test_a_different_model_or_tag_is_still_not_found(
        self, installed: str, requested: str
    ) -> None:
        with pytest.raises(ModelNotFoundError):
            ollama_manager.select_model(
                self._health(installed), OllamaConfig(), requested_model=requested
            )

    def test_embedding_model_matches_without_a_tag(self) -> None:
        health = self._health("llama3.2:latest", "nomic-embed-text:latest")
        assert ollama_manager.select_embedding_model(health, OllamaConfig()) == (
            "nomic-embed-text:latest"
        )


class TestGenerationStats:
    """Token counts reported by the server are surfaced through an optional
    out-parameter (real servers send `eval_count` / `prompt_eval_count`)."""

    @staticmethod
    def _client(handler: object) -> OllamaClient:
        return OllamaClient(
            "http://localhost:11434",
            transport=httpx.MockTransport(handler),  # type: ignore[arg-type]
            max_retries=0,
        )

    @pytest.mark.asyncio
    async def test_non_streaming_counts_are_captured(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"response": "hi", "done": True, "prompt_eval_count": 12, "eval_count": 34},
            )

        stats = GenerationStats()
        await self._client(handler).generate(model="m", prompt="p", stats=stats)
        assert (stats.prompt_tokens, stats.completion_tokens) == (12, 34)

    @pytest.mark.asyncio
    async def test_streaming_counts_come_from_the_final_chunk_only(self) -> None:
        lines = [
            json.dumps({"response": "a", "done": False}),
            json.dumps({"response": "b", "done": False, "eval_count": 999}),  # not final: ignored
            json.dumps({"response": "", "done": True, "prompt_eval_count": 5, "eval_count": 7}),
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content="\n".join(lines) + "\n")

        stats = GenerationStats()
        chunks = [
            c
            async for c in self._client(handler).generate_stream(model="m", prompt="p", stats=stats)
        ]
        assert "".join(chunks) == "ab"
        assert (stats.prompt_tokens, stats.completion_tokens) == (5, 7)

    @pytest.mark.asyncio
    async def test_a_stream_cut_off_before_its_final_chunk_reports_nothing(self) -> None:
        lines = [json.dumps({"response": "a", "done": False, "eval_count": 3})]

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content="\n".join(lines) + "\n")

        stats = GenerationStats()
        _ = [
            c
            async for c in self._client(handler).generate_stream(model="m", prompt="p", stats=stats)
        ]
        assert stats == GenerationStats()

    @pytest.mark.asyncio
    async def test_a_server_that_reports_no_counts_leaves_them_unset(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"response": "hi", "done": True})

        stats = GenerationStats()
        await self._client(handler).generate(model="m", prompt="p", stats=stats)
        assert stats == GenerationStats()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bogus", [-1, True, "12", 1.5, None, [7]])
    async def test_untrusted_values_are_never_taken_as_counts(self, bogus: object) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "response": "hi",
                    "done": True,
                    "prompt_eval_count": bogus,
                    "eval_count": bogus,
                },
            )

        stats = GenerationStats()
        await self._client(handler).generate(model="m", prompt="p", stats=stats)
        assert stats == GenerationStats()

    @pytest.mark.asyncio
    async def test_a_zero_count_is_a_real_count(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, json={"response": "", "done": True, "prompt_eval_count": 0, "eval_count": 0}
            )

        stats = GenerationStats()
        await self._client(handler).generate(model="m", prompt="p", stats=stats)
        assert (stats.prompt_tokens, stats.completion_tokens) == (0, 0)

    @pytest.mark.asyncio
    async def test_stats_are_optional(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"response": "hi", "done": True, "eval_count": 3})

        assert await self._client(handler).generate(model="m", prompt="p") == "hi"


class TestCapabilityBasedClassification:
    """A real server reports what each model can do. Names are a poor guide:
    `all-minilm` and `bge-m3` are embedding models without "embed" in their
    name, and were offered to the analyzer as generation models."""

    @pytest.mark.parametrize(
        ("name", "capabilities", "expected"),
        [
            ("all-minilm:latest", ["embedding"], True),  # no "embed" in the name
            ("bge-m3:latest", ["embedding"], True),
            ("embed-helper:latest", ["completion"], False),  # "embed" in the name, but it generates
            ("odd:latest", ["completion", "embedding"], False),  # can generate: not embedding-only
            ("llama3.2:latest", ["completion", "tools"], False),
            ("nomic-embed-text:latest", None, True),  # older server: name heuristic
            ("llama3.2:latest", None, False),
            ("nomic-embed-text:latest", [], True),  # an empty list says nothing: heuristic
        ],
    )
    def test_classification(
        self, name: str, capabilities: list[str] | None, expected: bool
    ) -> None:
        assert ModelInfo(name=name, capabilities=capabilities).is_embedding_model is expected

    @pytest.mark.asyncio
    async def test_the_client_reads_capabilities_from_the_tags_response(self) -> None:
        models: list[dict[str, Any]] = [
            {"name": "all-minilm:latest", "capabilities": ["embedding"]},
            {"name": "llama3.2:latest", "capabilities": ["completion", "tools"]},
            {"name": "old:latest"},  # an older server reports none
            {"name": "junk:latest", "capabilities": "embedding"},  # not a list: ignored
            {"name": "junk2:latest", "capabilities": [1, 2]},  # not strings: ignored
        ]
        client = OllamaClient(
            "http://localhost:11434", transport=make_ollama_mock_transport(models=models)
        )
        by_name = {m.name: m for m in await client.list_models()}
        assert by_name["all-minilm:latest"].capabilities == ["embedding"]
        assert by_name["llama3.2:latest"].capabilities == ["completion", "tools"]
        assert by_name["old:latest"].capabilities is None
        assert by_name["junk:latest"].capabilities is None
        assert by_name["junk2:latest"].capabilities is None

    @staticmethod
    def _health(*models: ModelInfo) -> OllamaHealthStatus:
        return OllamaHealthStatus(
            installed=True, server_running=True, base_url="http://x", models=list(models)
        )

    def test_an_embedding_model_without_embed_in_its_name_is_never_used_for_analysis(self) -> None:
        minilm = ModelInfo(name="all-minilm:latest", capabilities=["embedding"])
        health = self._health(minilm)
        assert not ollama_manager.has_generation_model(health)
        with pytest.raises(NoModelsAvailableError):
            ollama_manager.select_model(health, OllamaConfig())
        assert "only embedding models are installed" in ollama_manager.format_installation_guidance(
            health, OllamaConfig()
        )

    def test_a_generation_model_is_chosen_over_such_an_embedder(self) -> None:
        health = self._health(
            ModelInfo(name="all-minilm:latest", capabilities=["embedding"]),
            ModelInfo(name="llama3.2:latest", capabilities=["completion"]),
        )
        chosen, _ = ollama_manager.select_model(health, OllamaConfig(model_preference=[]))
        assert chosen == "llama3.2:latest"

    def test_such_an_embedder_is_found_for_embeddings_when_the_configured_one_is_absent(
        self,
    ) -> None:
        health = self._health(
            ModelInfo(name="all-minilm:latest", capabilities=["embedding"]),
            ModelInfo(name="llama3.2:latest", capabilities=["completion"]),
        )
        assert ollama_manager.select_embedding_model(health, OllamaConfig()) == "all-minilm:latest"
