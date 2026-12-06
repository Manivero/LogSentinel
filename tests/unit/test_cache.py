"""Tests for src.analysis.cache: prompt-version-aware response caching."""

from __future__ import annotations

from pathlib import Path

from src.analysis.cache import ResponseCache, compute_cache_key
from src.core.models import AIAnalysisResult, AnalysisRecord, Severity


def _blocked_child_path(tmp_path: Path, name: str) -> Path:
    """Return a child path whose parent is a regular file, not a directory."""
    parent_file = tmp_path / f"{name}-parent-file"
    parent_file.write_text("not a directory", encoding="utf-8")
    return parent_file / "child"


def make_record() -> AnalysisRecord:
    return AnalysisRecord(
        result=AIAnalysisResult(
            severity=Severity.HIGH,
            attack_type="Test Attack",
            summary="Test summary.",
            detailed_analysis="Test detail.",
            attacker_behavior="Test behavior.",
            mitre_tactics=["T1110"],
            recommendations=["Do the thing."],
            confidence=0.8,
            requires_immediate_action=True,
        ),
        model_name="qwen2.5:7b",
        prompt_version="v1",
        schema_version="1.0.0",
        latency_ms=123.4,
    )


class TestComputeCacheKey:
    def test_identical_inputs_produce_identical_keys(self) -> None:
        k1 = compute_cache_key(
            log_entry_text="line", model_name="m", prompt_version="v1", knowledge_version="none"
        )
        k2 = compute_cache_key(
            log_entry_text="line", model_name="m", prompt_version="v1", knowledge_version="none"
        )
        assert k1 == k2

    def test_different_model_produces_different_key(self) -> None:
        k1 = compute_cache_key(
            log_entry_text="line", model_name="a", prompt_version="v1", knowledge_version="none"
        )
        k2 = compute_cache_key(
            log_entry_text="line", model_name="b", prompt_version="v1", knowledge_version="none"
        )
        assert k1 != k2

    def test_different_prompt_version_produces_different_key(self) -> None:
        k1 = compute_cache_key(
            log_entry_text="line", model_name="m", prompt_version="v1", knowledge_version="none"
        )
        k2 = compute_cache_key(
            log_entry_text="line", model_name="m", prompt_version="v2", knowledge_version="none"
        )
        assert k1 != k2

    def test_different_knowledge_version_produces_different_key(self) -> None:
        k1 = compute_cache_key(
            log_entry_text="line", model_name="m", prompt_version="v1", knowledge_version="a"
        )
        k2 = compute_cache_key(
            log_entry_text="line", model_name="m", prompt_version="v1", knowledge_version="b"
        )
        assert k1 != k2


class TestResponseCache:
    def test_enabled_with_writable_directory(self, tmp_path: Path) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        assert cache.enabled is True
        cache.close()

    def test_miss_on_empty_cache(self, tmp_path: Path) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        assert cache.get("nonexistent-key") is None
        assert cache.misses == 1
        cache.close()

    def test_set_then_get_roundtrips(self, tmp_path: Path) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        record = make_record()
        cache.set("key1", record)
        cached = cache.get("key1")
        assert cached is not None
        assert cached.result.attack_type == "Test Attack"
        assert cache.hits == 1
        cache.close()

    def test_stats_model_reports_hit_rate(self, tmp_path: Path) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        cache.get("miss1")
        cache.set("key1", make_record())
        cache.get("key1")
        stats = cache.to_stats_model()
        assert stats.hits == 1
        assert stats.misses == 1
        assert abs(stats.hit_rate - 0.5) < 0.01
        cache.close()

    def test_clear_removes_entries(self, tmp_path: Path) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        cache.set("key1", make_record())
        removed = cache.clear()
        assert removed >= 1
        assert cache.get("key1") is None
        cache.close()

    def test_disabled_on_unwritable_directory(self, tmp_path: Path) -> None:
        cache = ResponseCache(
            _blocked_child_path(tmp_path, "blocked"),
            ttl_seconds=3600,
            size_limit_bytes=1000,
        )
        assert cache.enabled is False

    def test_get_on_disabled_cache_returns_none_not_raises(self, tmp_path: Path) -> None:
        cache = ResponseCache(
            _blocked_child_path(tmp_path, "blocked"),
            ttl_seconds=3600,
            size_limit_bytes=1000,
        )
        assert cache.get("anything") is None

    def test_set_on_disabled_cache_is_silent_noop(self, tmp_path: Path) -> None:
        cache = ResponseCache(
            _blocked_child_path(tmp_path, "blocked"),
            ttl_seconds=3600,
            size_limit_bytes=1000,
        )
        cache.set("anything", make_record())  # must not raise

    def test_stats_model_works_when_disabled(self, tmp_path: Path) -> None:
        cache = ResponseCache(
            _blocked_child_path(tmp_path, "blocked"),
            ttl_seconds=3600,
            size_limit_bytes=1000,
        )
        stats = cache.to_stats_model()
        assert stats.enabled is False
        assert stats.entry_count == 0
