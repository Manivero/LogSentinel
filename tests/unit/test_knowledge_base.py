"""Tests for src.knowledge.*: sources, vector store, and the RAG facade."""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

import chromadb
import httpx
import pytest
from chromadb.config import Settings
from chromadb.telemetry.product import ProductTelemetryClient

from src.core.config import AppConfig
from src.core.exceptions import KnowledgeBaseError, VectorStoreError
from src.core.models import KNOWLEDGE_CHUNK_MAX_CHARS, KnowledgeChunk
from src.knowledge.base import KnowledgeSource
from src.knowledge.embeddings import chunk_text
from src.knowledge.retriever import KnowledgeBase
from src.knowledge.sources.custom_directory import CustomDirectorySource
from src.knowledge.sources.mitre_attack import MitreAttackSource
from src.knowledge.sources.owasp import OwaspSource
from src.knowledge.sources.sigma_rules import SigmaRulesSource
from src.knowledge.vector_store import VectorStore
from src.ollama.client import OllamaClient


def _blocked_child_path(tmp_path: Path, name: str) -> Path:
    """Return a child path whose parent is a regular file, not a directory."""
    parent_file = tmp_path / f"{name}-parent-file"
    parent_file.write_text("not a directory", encoding="utf-8")
    return parent_file / "child"


class TestBundledSources:
    def test_mitre_attack_loads_ten_techniques(self) -> None:
        chunks = MitreAttackSource().load()
        assert len(chunks) == 10
        assert chunks[0].source.startswith("mitre_attack:")

    def test_owasp_loads_ten_categories(self) -> None:
        chunks = OwaspSource().load()
        assert len(chunks) == 10

    def test_sigma_rules_loads_six_concepts(self) -> None:
        chunks = SigmaRulesSource().load()
        assert len(chunks) == 6


class TestChunkText:
    def test_short_text_single_chunk(self) -> None:
        assert chunk_text("A short paragraph.", chunk_size=800, overlap=100) == [
            "A short paragraph."
        ]

    def test_long_text_split_into_multiple_chunks(self) -> None:
        text = "\n\n".join(f"Paragraph {i} with padding content." for i in range(50))
        chunks = chunk_text(text, chunk_size=200, overlap=20)
        assert len(chunks) > 1
        assert all(len(c) <= 250 for c in chunks)

    def test_huge_single_paragraph_hard_split(self) -> None:
        chunks = chunk_text("x" * 5000, chunk_size=800, overlap=100)
        assert len(chunks) > 1
        assert all(len(c) <= 800 for c in chunks)

    def test_whitespace_only_produces_no_chunks(self) -> None:
        assert chunk_text("   \n\n   ", chunk_size=800, overlap=100) == []

    def test_zero_chunk_size_rejected(self) -> None:
        with pytest.raises(ValueError, match="chunk_size"):
            chunk_text("text", chunk_size=0, overlap=0)


class TestCustomDirectorySource:
    def test_loads_and_chunks_files(self, tmp_path: Path) -> None:
        (tmp_path / "notes.md").write_text("Some notes.\n\nAnother paragraph.")
        (tmp_path / "ignored.pdf").write_bytes(b"not text")
        source = CustomDirectorySource(tmp_path, chunk_size=800, chunk_overlap=100)
        chunks = source.load()
        assert len(chunks) == 1
        assert chunks[0].metadata["file"] == "notes.md"

    def test_missing_directory_raises(self, tmp_path: Path) -> None:
        source = CustomDirectorySource(tmp_path / "nonexistent", chunk_size=800, chunk_overlap=100)
        with pytest.raises(KnowledgeBaseError):
            source.load()


class TestOversizedChunkSize:
    def test_an_oversized_chunk_size_is_clamped_instead_of_crashing(self, tmp_path: Path) -> None:
        # chunk_size is clamped at load time even if the config check is bypassed.
        (tmp_path / "big.md").write_text("word " * 2400)  # one 12,000-character paragraph
        source = CustomDirectorySource(tmp_path, chunk_size=10_000, chunk_overlap=0)
        chunks = source.load()
        assert len(chunks) >= 2
        assert all(len(c.text) <= KNOWLEDGE_CHUNK_MAX_CHARS for c in chunks)


class TestVectorStore:
    def test_upsert_and_query(self, tmp_path: Path) -> None:
        store = VectorStore(tmp_path / "vs")
        chunks = [
            KnowledgeChunk(chunk_id="c1", source="mitre_attack:T1110", text="brute force"),
            KnowledgeChunk(chunk_id="c2", source="owasp:A03", text="sql injection"),
        ]
        store.upsert(chunks, [[1.0, 0.0], [0.0, 1.0]])
        assert store.count() == 2
        results = store.query([1.0, 0.0], top_k=1)
        assert results[0].chunk.chunk_id == "c1"
        assert results[0].score > 0.99

    def test_mismatched_lengths_raise(self, tmp_path: Path) -> None:
        store = VectorStore(tmp_path / "vs")
        with pytest.raises(VectorStoreError):
            store.upsert([KnowledgeChunk(chunk_id="c1", source="s", text="t")], [[1.0], [2.0]])

    def test_source_counts_groups_by_prefix(self, tmp_path: Path) -> None:
        store = VectorStore(tmp_path / "vs")
        chunks = [
            KnowledgeChunk(chunk_id="c1", source="mitre_attack:T1110", text="a"),
            KnowledgeChunk(chunk_id="c2", source="mitre_attack:T1046", text="b"),
            KnowledgeChunk(chunk_id="c3", source="owasp:A03", text="c"),
        ]
        store.upsert(chunks, [[1.0, 0], [0.9, 0.1], [0, 1.0]])
        counts = store.source_counts()
        assert counts["mitre_attack"] == 2
        assert counts["owasp"] == 1

    def test_document_count_deduplicates_chunked_files(self, tmp_path: Path) -> None:
        store = VectorStore(tmp_path / "vs")
        chunks = [
            KnowledgeChunk(chunk_id="c1", source="custom:notes.md#0", text="part1"),
            KnowledgeChunk(chunk_id="c2", source="custom:notes.md#1", text="part2"),
        ]
        store.upsert(chunks, [[1.0, 0], [0.9, 0.1]])
        assert store.count() == 2
        assert store.document_count() == 1

    def test_reset_clears_store(self, tmp_path: Path) -> None:
        store = VectorStore(tmp_path / "vs")
        store.upsert([KnowledgeChunk(chunk_id="c1", source="s", text="t")], [[1.0]])
        store.reset()
        assert store.count() == 0

    def test_disabled_on_unwritable_directory(self, tmp_path: Path) -> None:
        store = VectorStore(_blocked_child_path(tmp_path, "vector-store"))
        assert store.enabled is False
        assert store.count() == 0
        assert store.query([1.0], top_k=5) == []


class TestKnowledgeBaseFacade:
    @pytest.fixture
    def mock_client(self) -> OllamaClient:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/embed":
                body = json.loads(request.content)
                text = body.get("input", "").lower()
                if "brute force" in text or "t1110" in text:
                    vector = [1.0, 0.0, 0.0]
                elif "injection" in text or "sql" in text:
                    vector = [0.0, 1.0, 0.0]
                else:
                    vector = [0.3, 0.3, 0.3]
                return httpx.Response(
                    200, json={"model": "nomic-embed-text", "embeddings": [vector]}
                )
            return httpx.Response(404, json={"error": "not found"})

        return OllamaClient("http://localhost:11434", transport=httpx.MockTransport(handler))

    def test_disabled_by_default_config(
        self, app_config: AppConfig, mock_client: OllamaClient
    ) -> None:
        kb = KnowledgeBase(
            app_config.knowledge, client=mock_client, embedding_model="nomic-embed-text"
        )
        assert kb.enabled is False

    @pytest.mark.asyncio
    async def test_disabled_kb_retrieve_context_returns_none(
        self, app_config: AppConfig, mock_client: OllamaClient
    ) -> None:
        kb = KnowledgeBase(
            app_config.knowledge, client=mock_client, embedding_model="nomic-embed-text"
        )
        assert await kb.retrieve_context("anything") is None

    def test_disabled_when_no_embedding_model(
        self, app_config: AppConfig, mock_client: OllamaClient, tmp_path: Path
    ) -> None:
        cfg = app_config.knowledge.model_copy(
            update={"enabled": True, "persist_directory": tmp_path / "kb"}
        )
        kb = KnowledgeBase(cfg, client=mock_client, embedding_model=None)
        assert kb.enabled is False

    @pytest.mark.asyncio
    async def test_full_index_and_retrieve(
        self, app_config: AppConfig, mock_client: OllamaClient, tmp_path: Path
    ) -> None:
        cfg = app_config.knowledge.model_copy(
            update={
                "enabled": True,
                "persist_directory": tmp_path / "kb",
                "top_k": 3,
                "similarity_threshold": 0.5,
            }
        )
        kb = KnowledgeBase(cfg, client=mock_client, embedding_model="nomic-embed-text")
        assert kb.enabled is True

        stats = await kb.build_index([MitreAttackSource(), OwaspSource(), SigmaRulesSource()])
        assert stats.total_chunks == 26
        assert set(stats.sources.keys()) == {"mitre_attack", "owasp", "sigma_rules"}
        assert stats.last_indexed_at is not None

        context = await kb.retrieve_context("Multiple brute force login attempts detected")
        assert context is not None
        assert "T1110" in context

        injection_context = await kb.retrieve_context("suspicious SQL injection attempt")
        assert injection_context is not None

    def test_disabled_on_unwritable_persist_directory(
        self, app_config: AppConfig, mock_client: OllamaClient, tmp_path: Path
    ) -> None:
        cfg = app_config.knowledge.model_copy(
            update={
                "enabled": True,
                "persist_directory": _blocked_child_path(tmp_path, "knowledge-base"),
            }
        )
        kb = KnowledgeBase(cfg, client=mock_client, embedding_model="nomic-embed-text")
        assert kb.enabled is False


def _make_kb(app_config: AppConfig, tmp_path: Path, *, name: str = "kb") -> KnowledgeBase:
    """A KnowledgeBase over a fresh store, with an embedder whose vectors
    are keyword-driven so retrieval results are predictable."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/embed":
            return httpx.Response(404, json={"error": "not found"})
        text = json.loads(request.content).get("input", "").lower()
        vector = [1.0, 0.0, 0.0] if "brute force" in text or "t1110" in text else [0.3, 0.3, 0.3]
        return httpx.Response(200, json={"model": "nomic-embed-text", "embeddings": [vector]})

    cfg = app_config.knowledge.model_copy(
        update={
            "enabled": True,
            "persist_directory": tmp_path / name,
            "top_k": 5,
            "similarity_threshold": 0.0,
        }
    )
    client = OllamaClient("http://localhost:11434", transport=httpx.MockTransport(handler))
    return KnowledgeBase(cfg, client=client, embedding_model="nomic-embed-text")


def _bundled() -> list[KnowledgeSource]:
    return [MitreAttackSource(), OwaspSource(), SigmaRulesSource()]


class TestChunkIdentity:
    """Chunk IDs must be stable across loads. They were once random per
    load, so every run added a second, third, ... copy of every chunk."""

    @pytest.mark.parametrize("source_cls", [MitreAttackSource, OwaspSource, SigmaRulesSource])
    def test_ids_are_stable_and_unique(self, source_cls: type[KnowledgeSource]) -> None:
        first = [c.chunk_id for c in source_cls().load()]
        second = [c.chunk_id for c in source_cls().load()]
        assert first == second
        assert len(set(first)) == len(first)

    @pytest.mark.parametrize("source_cls", [MitreAttackSource, OwaspSource, SigmaRulesSource])
    def test_source_name_prefixes_every_chunk_source(
        self, source_cls: type[KnowledgeSource]
    ) -> None:
        # Stale-chunk removal relies on this to attribute chunks to a source.
        source = source_cls()
        assert all(c.source.split(":", 1)[0] == source.name for c in source.load())

    def test_custom_directory_ids_are_stable_and_attributable(self, tmp_path: Path) -> None:
        (tmp_path / "a.md").write_text("one\n\ntwo")
        source = CustomDirectorySource(tmp_path, chunk_size=800, chunk_overlap=100)
        first, second = source.load(), source.load()
        assert [c.chunk_id for c in first] == [c.chunk_id for c in second]
        assert all(c.source.split(":", 1)[0] == source.name for c in first)

    def test_id_defaults_to_the_source(self) -> None:
        assert KnowledgeChunk(source="owasp:A03", text="t").chunk_id == "owasp:A03"

    def test_explicit_id_is_respected(self) -> None:
        assert KnowledgeChunk(chunk_id="x", source="owasp:A03", text="t").chunk_id == "x"


class TestReindexing:
    @pytest.mark.asyncio
    async def test_repeated_indexing_does_not_accumulate_duplicates(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        kb = _make_kb(app_config, tmp_path)
        counts = [(await kb.build_index(_bundled())).total_chunks for _ in range(3)]
        assert counts == [26, 26, 26]

    @pytest.mark.asyncio
    async def test_retrieval_is_unaffected_by_how_many_times_it_was_indexed(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        once = _make_kb(app_config, tmp_path, name="once")
        await once.build_index(_bundled())
        thrice = _make_kb(app_config, tmp_path, name="thrice")
        for _ in range(3):
            await thrice.build_index(_bundled())
        query = "brute force login attempts"
        assert await thrice.retrieve_context(query) == await once.retrieve_context(query)

    @pytest.mark.asyncio
    async def test_chunks_of_a_deleted_file_are_removed(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "keep.md").write_text("keep this")
        (docs / "drop.md").write_text("drop this")
        kb = _make_kb(app_config, tmp_path)

        def sources() -> list[KnowledgeSource]:
            return [CustomDirectorySource(docs, chunk_size=800, chunk_overlap=100)]

        assert (await kb.build_index(sources())).total_chunks == 2
        (docs / "drop.md").unlink()
        assert (await kb.build_index(sources())).total_chunks == 1
        context = await kb.retrieve_context("anything") or ""
        assert "keep this" in context
        assert "drop this" not in context

    @pytest.mark.asyncio
    async def test_extra_chunks_of_a_shortened_file_are_removed(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        docs = tmp_path / "docs"
        docs.mkdir()
        doc = docs / "doc.md"
        doc.write_text("\n\n".join(f"Paragraph number {i} with padding." for i in range(20)))
        kb = _make_kb(app_config, tmp_path)

        def sources() -> list[KnowledgeSource]:
            return [CustomDirectorySource(docs, chunk_size=100, chunk_overlap=10)]

        assert (await kb.build_index(sources())).total_chunks > 1
        doc.write_text("short")
        assert (await kb.build_index(sources())).total_chunks == 1

    @pytest.mark.asyncio
    async def test_a_source_that_is_now_empty_is_cleared(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "a.md").write_text("some notes")
        kb = _make_kb(app_config, tmp_path)

        def sources() -> list[KnowledgeSource]:
            return [CustomDirectorySource(docs, chunk_size=800, chunk_overlap=100)]

        assert (await kb.build_index(sources())).total_chunks == 1
        (docs / "a.md").unlink()
        assert (await kb.build_index(sources())).total_chunks == 0

    @pytest.mark.asyncio
    async def test_a_source_that_fails_to_load_keeps_its_existing_chunks(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        # A transient read error must not erase good knowledge.
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "a.md").write_text("some notes")
        kb = _make_kb(app_config, tmp_path)
        await kb.build_index(
            [MitreAttackSource(), CustomDirectorySource(docs, chunk_size=800, chunk_overlap=100)]
        )

        missing = CustomDirectorySource(tmp_path / "gone", chunk_size=800, chunk_overlap=100)
        stats = await kb.build_index([MitreAttackSource(), missing])
        assert stats.sources["custom"] == 1
        assert stats.sources["mitre_attack"] == 10

    @pytest.mark.asyncio
    async def test_an_index_with_legacy_random_id_duplicates_heals_itself(
        self, app_config: AppConfig, tmp_path: Path
    ) -> None:
        kb = _make_kb(app_config, tmp_path)
        await kb.build_index([MitreAttackSource()])
        legacy = [
            c.model_copy(update={"chunk_id": uuid.uuid4().hex}) for c in MitreAttackSource().load()
        ]
        assert kb._vector_store is not None
        kb._vector_store.upsert(legacy, [[0.3, 0.3, 0.3]] * len(legacy))
        assert kb.stats().total_chunks == 20  # the duplicated state older versions produced
        assert (await kb.build_index([MitreAttackSource()])).total_chunks == 10


class TestNoTelemetry:
    def test_store_initializes_with_the_noop_telemetry_client(self, tmp_path: Path) -> None:
        # Fails if the dotted path is wrong or the class is rejected by ChromaDB
        # (which enforces @override at class creation): the store then degrades
        # to disabled, which would otherwise make "no telemetry" results vacuous.
        assert VectorStore(tmp_path / "vs").enabled is True

    @pytest.mark.asyncio
    async def test_indexing_writes_no_tracking_id_and_logs_no_chromadb_warnings(
        self,
        app_config: AppConfig,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # USER_ID_PATH is a class attribute read via `self`; patching a module
        # global would silently do nothing.
        id_file = tmp_path / "chroma" / "telemetry_user_id"
        monkeypatch.setattr(ProductTelemetryClient, "USER_ID_PATH", str(id_file))
        caplog.set_level(logging.WARNING)

        kb = _make_kb(app_config, tmp_path)
        assert (await kb.build_index(_bundled())).total_chunks == 26  # the index really worked
        assert await kb.retrieve_context("brute force") is not None

        assert not id_file.exists()
        assert [r.getMessage() for r in caplog.records if r.name.startswith("chromadb")] == []

    def test_control_stock_chromadb_client_does_write_a_tracking_id(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Why NoOpProductTelemetry exists, and proof the test above can fail:
        with ChromaDB's stock client, even `anonymized_telemetry=False` writes
        a persistent anonymous ID."""
        id_file = tmp_path / "chroma" / "telemetry_user_id"
        monkeypatch.setattr(ProductTelemetryClient, "USER_ID_PATH", str(id_file))
        client = chromadb.PersistentClient(
            path=str(tmp_path / "stock"),
            settings=Settings(anonymized_telemetry=False, allow_reset=True),
        )
        client.get_or_create_collection("control")
        if not id_file.exists():
            pytest.skip(
                "ChromaDB no longer writes a tracking ID when telemetry is disabled; "
                "NoOpProductTelemetry may be unnecessary - review src/knowledge/telemetry.py"
            )
