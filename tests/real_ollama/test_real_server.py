"""Protocol- and pipeline-level tests against a REAL Ollama server.

Every mock-based test in this project passed while real defects were
present; they only appeared when the code met an actual server. Each test
here pins one of those findings or one real wire-format fact (the toy models
are gibberish, so nothing asserts on *what* they say):

* a real server reports `llama3.2:latest`, so `--model llama3.2` and the
  tag-less default preference list must still match;
* its error bodies differ from the phrasing the mocks assumed;
* a model that cannot produce the schema must degrade, not crash the run;
* indexing the knowledge base twice must not duplicate chunks.

Run with:  pytest -m real_ollama --no-cov
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.analysis.ai_analyzer import AIAnalyzer, AnalyzerSettings
from src.core.config import AppConfig, OllamaConfig
from src.core.exceptions import ModelNotFoundError, OllamaError
from src.core.models import LogEntry
from src.knowledge.base import KnowledgeSource
from src.knowledge.retriever import KnowledgeBase
from src.knowledge.sources.mitre_attack import MitreAttackSource
from src.knowledge.sources.owasp import OwaspSource
from src.knowledge.sources.sigma_rules import SigmaRulesSource
from src.ollama import manager as ollama_manager
from src.ollama.client import GenerationStats, OllamaClient
from src.ollama.health import check_health
from src.parsing.factory import ParserFactory
from tests.conftest import SAMPLE_LOGS_DIR
from tests.real_ollama.conftest import (
    TOY_COMPLETION,
    TOY_COMPLETION_TAGGED,
    TOY_EMBEDDING,
    TOY_EMBEDDING_TAGGED,
    TOY_VEC,
    RealOllama,
)
from tests.real_ollama.toy_gguf import EMBEDDING_DIMENSION

pytestmark = pytest.mark.real_ollama

# Deterministic sampling, bounded length.
_DETERMINISTIC = {"num_predict": 8, "temperature": 0, "seed": 7}


@pytest.fixture
def client(real_ollama: RealOllama) -> OllamaClient:
    # No transport: genuine HTTP to the private server.
    return OllamaClient(real_ollama.url, max_retries=0)


@pytest.fixture
def entry(app_config: AppConfig) -> LogEntry:
    factory = ParserFactory(security_config=app_config.security, parsing_config=app_config.parsing)
    return factory.parse_file(SAMPLE_LOGS_DIR / "auth.log").entries[0]


class TestClientAgainstARealServer:
    async def test_version_and_installed_models(self, client: OllamaClient) -> None:
        assert await client.get_version()
        models = await client.list_models()
        by_name = {m.name: m for m in models}
        # A real server always reports the tag, even for models created without one.
        assert {TOY_COMPLETION_TAGGED, TOY_EMBEDDING_TAGGED} <= set(by_name)
        assert by_name[TOY_COMPLETION_TAGGED].family == "llama"

    async def test_unknown_model_is_classified_for_every_endpoint(
        self, client: OllamaClient
    ) -> None:
        # The three endpoints phrase "not found" differently; all must classify.
        with pytest.raises(ModelNotFoundError):
            await client.generate(model="ghost:1b", prompt="hi")
        with pytest.raises(ModelNotFoundError):
            await client.generate(model="ghost:1b", prompt="hi", response_format="json")
        with pytest.raises(ModelNotFoundError):
            _ = [chunk async for chunk in client.generate_stream(model="ghost:1b", prompt="hi")]
        with pytest.raises(ModelNotFoundError):
            await client.embed(model="ghost:1b", text="hi")

    async def test_non_streaming_and_streaming_agree(self, client: OllamaClient) -> None:
        whole = await client.generate(
            model=TOY_COMPLETION_TAGGED, prompt="hello", options=_DETERMINISTIC
        )
        chunks = [
            chunk
            async for chunk in client.generate_stream(
                model=TOY_COMPLETION_TAGGED, prompt="hello", options=_DETERMINISTIC
            )
        ]
        assert isinstance(whole, str)
        assert all(isinstance(chunk, str) for chunk in chunks)
        assert "".join(chunks) == whole

    async def test_the_server_reports_token_counts(self, client: OllamaClient) -> None:
        # The metrics once *estimated* tokens from text length on the premise that
        # Ollama reports none. It reports exact counts (`eval_count`).
        stats = GenerationStats()
        await client.generate(
            model=TOY_COMPLETION_TAGGED, prompt="hello", options=_DETERMINISTIC, stats=stats
        )
        assert stats.completion_tokens is not None
        assert 1 <= stats.completion_tokens <= _DETERMINISTIC["num_predict"]
        assert stats.prompt_tokens is not None
        assert stats.prompt_tokens >= 1

    async def test_streaming_reports_the_same_completion_count(self, client: OllamaClient) -> None:
        whole, streamed = GenerationStats(), GenerationStats()
        await client.generate(
            model=TOY_COMPLETION_TAGGED, prompt="hello", options=_DETERMINISTIC, stats=whole
        )
        _ = [
            chunk
            async for chunk in client.generate_stream(
                model=TOY_COMPLETION_TAGGED,
                prompt="hello",
                options=_DETERMINISTIC,
                stats=streamed,
            )
        ]
        # Deterministic sampling, so the same text and the same count. (Prompt
        # counts can differ: the server may reuse its prompt cache.)
        assert streamed.completion_tokens == whole.completion_tokens is not None

    async def test_json_mode_is_accepted(self, client: OllamaClient) -> None:
        # `format: "json"` makes the server constrain output to JSON syntax.
        text = await client.generate(
            model=TOY_COMPLETION_TAGGED,
            prompt="x",
            response_format="json",
            options=_DETERMINISTIC,
        )
        assert isinstance(text, str)

    async def test_embedding_vectors(self, client: OllamaClient) -> None:
        vector = await client.embed(model=TOY_EMBEDDING_TAGGED, text="hello world")
        assert len(vector) == EMBEDDING_DIMENSION
        assert all(isinstance(value, float) for value in vector)

    async def test_a_completion_only_model_refuses_embeddings_cleanly(
        self, client: OllamaClient
    ) -> None:
        # The real server answers 501/500 ("does not support embeddings"); that
        # is an error, but not a missing model.
        with pytest.raises(OllamaError) as exc_info:
            await client.embed(model=TOY_COMPLETION_TAGGED, text="hello")
        assert not isinstance(exc_info.value, ModelNotFoundError)


class TestModelSelectionAgainstRealNames:
    async def test_health_check_sees_the_installed_models(self, real_ollama: RealOllama) -> None:
        status = await check_health(real_ollama.url)
        assert status.server_running
        assert status.version
        assert status.installed  # the binary is on PATH (the suite requires it)
        names = {m.name for m in status.models}
        assert {TOY_COMPLETION_TAGGED, TOY_EMBEDDING_TAGGED} <= names
        assert TOY_EMBEDDING_TAGGED in {m.name for m in status.embedding_models}
        assert ollama_manager.has_generation_model(status)

    async def test_a_bare_name_matches_the_installed_latest_tag(
        self, real_ollama: RealOllama
    ) -> None:
        # Found by running `--model toy` against a real server: "not installed".
        status = await check_health(real_ollama.url)
        chosen, _ = ollama_manager.select_model(
            status, OllamaConfig(), requested_model=TOY_COMPLETION
        )
        assert chosen == TOY_COMPLETION_TAGGED

        # The shipped preference list is tag-less (`llama3.2`, `mistral`, ...).
        chosen, reason = ollama_manager.select_model(
            status, OllamaConfig(model_preference=["not-installed", TOY_COMPLETION])
        )
        assert chosen == TOY_COMPLETION_TAGGED
        assert "preference list" in reason

        embedding = ollama_manager.select_embedding_model(
            status, OllamaConfig(embedding_model=TOY_EMBEDDING)
        )
        assert embedding == TOY_EMBEDDING_TAGGED

    async def test_an_embedding_only_choice_is_never_used_for_analysis(
        self, real_ollama: RealOllama
    ) -> None:
        status = await check_health(real_ollama.url)
        chosen, _ = ollama_manager.select_model(status, OllamaConfig(model_preference=[]))
        assert chosen == TOY_COMPLETION_TAGGED


class TestCapabilitiesAgainstARealServer:
    """The server says what each model can do. Classifying by name alone put
    an embedder called `aila-toy-vec` (like `all-minilm` / `bge-m3`) among the
    generation models, where analysis could pick it and `check` called it ready."""

    async def test_the_server_reports_capabilities(
        self, client: OllamaClient, toy_vec_model: str
    ) -> None:
        by_name = {m.name: m for m in await client.list_models()}
        assert by_name[TOY_COMPLETION_TAGGED].capabilities == ["completion"]
        assert by_name[TOY_EMBEDDING_TAGGED].capabilities == ["embedding"]
        assert by_name[toy_vec_model].capabilities == ["embedding"]

    async def test_an_embedder_without_embed_in_its_name_is_not_a_generation_model(
        self, real_ollama: RealOllama, toy_vec_model: str
    ) -> None:
        assert "embed" not in TOY_VEC  # the name gives nothing away
        status = await check_health(real_ollama.url)
        vec = next(m for m in status.models if m.name == toy_vec_model)
        assert vec.is_embedding_model
        assert toy_vec_model in {m.name for m in status.embedding_models}
        chosen, _ = ollama_manager.select_model(status, OllamaConfig(model_preference=[]))
        assert chosen == TOY_COMPLETION_TAGGED  # never the embedder

    async def test_it_works_as_an_embedder(self, client: OllamaClient, toy_vec_model: str) -> None:
        vector = await client.embed(model=toy_vec_model, text="hello")
        assert len(vector) == EMBEDDING_DIMENSION


class TestPipelineAgainstARealServer:
    @pytest.mark.parametrize("stream", [False, True])
    async def test_a_model_that_cannot_produce_the_schema_degrades(
        self, client: OllamaClient, entry: LogEntry, stream: bool
    ) -> None:
        # The toy model's output never matches the schema. The degraded path used
        # to raise (its explanation overflowed a 2000-character limit), crashing
        # the whole run; it must produce a flagged placeholder instead.
        analyzer = AIAnalyzer(
            client,
            AnalyzerSettings(
                model_name=TOY_COMPLETION_TAGGED,
                use_cache=False,
                stream=stream,
                live_render=False,
            ),
        )
        record = await analyzer.analyze_entry(entry)
        assert record.degraded is True
        assert len(record.result.detailed_analysis) <= 2000
        assert record.result.confidence == 0.0
        # Even an unusable answer cost real tokens, and the record says how many:
        # up to 64 per attempt (the toy model's num_predict), two attempts.
        assert record.completion_tokens is not None
        assert 0 < record.completion_tokens <= 2 * 64
        assert record.prompt_tokens is not None
        assert record.prompt_tokens > 0

    async def test_indexing_real_embeddings_twice_does_not_duplicate_chunks(
        self, client: OllamaClient, app_config: AppConfig, tmp_path: Path
    ) -> None:
        config = app_config.knowledge.model_copy(
            update={
                "enabled": True,
                "persist_directory": tmp_path / "kb",
                "top_k": 3,
                "similarity_threshold": 0.0,
            }
        )
        knowledge_base = KnowledgeBase(config, client=client, embedding_model=TOY_EMBEDDING_TAGGED)
        assert knowledge_base.enabled

        def sources() -> list[KnowledgeSource]:
            return [MitreAttackSource(), OwaspSource(), SigmaRulesSource()]

        first = await knowledge_base.build_index(sources())
        second = await knowledge_base.build_index(sources())
        assert first.total_chunks == second.total_chunks == 26
        assert await knowledge_base.retrieve_context("repeated failed ssh logins") is not None
