"""Tests for src.core.config: layered loading, env overrides, validation."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from src.core.config import (
    AppConfig,
    KnowledgeConfig,
    LoggingConfig,
    OllamaConfig,
    ParsingConfig,
    default_config,
    load_config,
)
from src.core.exceptions import ConfigurationError
from src.core.models import KNOWLEDGE_CHUNK_MAX_CHARS, KnowledgeChunk


class TestDefaultConfig:
    def test_default_config_has_expected_ollama_host(self) -> None:
        cfg = default_config()
        assert cfg.ollama.host == "http://localhost:11434"

    def test_default_model_preference_starts_with_qwen(self) -> None:
        cfg = default_config()
        assert cfg.ollama.model_preference[0] == "qwen2.5:7b"

    def test_default_security_limits(self) -> None:
        cfg = default_config()
        assert cfg.security.max_file_size_bytes == 100 * 1024 * 1024

    def test_default_parsing_config(self) -> None:
        cfg = default_config()
        assert cfg.parsing.sample_lines == 50
        assert cfg.parsing.confidence_threshold == 0.5

    def test_default_config_is_deterministic(self) -> None:
        assert default_config() == default_config()


class TestLoadConfig:
    def test_load_config_reads_bundled_defaults(self) -> None:
        cfg = load_config()
        assert isinstance(cfg, AppConfig)
        assert cfg.ollama.host == "http://localhost:11434"

    def test_load_config_expands_cache_directory(self) -> None:
        cfg = load_config()
        assert str(cfg.cache.directory).startswith(str(Path.home()))

    def test_load_config_missing_user_file_raises(self) -> None:
        with pytest.raises(ConfigurationError):
            load_config("/nonexistent/path/config.yaml")

    def test_load_config_user_file_merges_over_defaults(self, tmp_path: Path) -> None:
        custom = tmp_path / "custom.yaml"
        custom.write_text("ollama:\n  host: 'http://custom-host:9999'\n")
        cfg = load_config(custom)
        assert cfg.ollama.host == "http://custom-host:9999"
        # unrelated defaults are preserved
        assert cfg.security.max_file_size_bytes == 100 * 1024 * 1024

    def test_load_config_invalid_yaml_top_level_raises(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.yaml"
        bad.write_text("- just\n- a\n- list\n")
        with pytest.raises(ConfigurationError):
            load_config(bad)


class TestEnvironmentOverrides:
    @pytest.fixture(autouse=True)
    def _clean_env(self):  # type: ignore[no-untyped-def]
        keys = [
            "AI_LOG_ANALYZER_OLLAMA_HOST",
            "AI_LOG_ANALYZER_MAX_FILE_SIZE_MB",
            "AI_LOG_ANALYZER_CACHE_ENABLED",
            "AI_LOG_ANALYZER_OLLAMA_TIMEOUT",
        ]
        saved = {k: os.environ.pop(k, None) for k in keys}
        yield
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)

    def test_env_var_overrides_host(self) -> None:
        os.environ["AI_LOG_ANALYZER_OLLAMA_HOST"] = "http://ollama:11434"
        cfg = load_config()
        assert cfg.ollama.host == "http://ollama:11434"

    def test_env_var_overrides_max_file_size_with_mb_conversion(self) -> None:
        os.environ["AI_LOG_ANALYZER_MAX_FILE_SIZE_MB"] = "250"
        cfg = load_config()
        assert cfg.security.max_file_size_bytes == 250 * 1024 * 1024

    def test_env_var_overrides_boolean(self) -> None:
        os.environ["AI_LOG_ANALYZER_CACHE_ENABLED"] = "false"
        cfg = load_config()
        assert cfg.cache.enabled is False

    def test_invalid_env_var_raises_configuration_error(self) -> None:
        os.environ["AI_LOG_ANALYZER_OLLAMA_TIMEOUT"] = "not-a-number"
        with pytest.raises(ConfigurationError):
            load_config()


class TestValidation:
    def test_invalid_confidence_threshold_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ParsingConfig(confidence_threshold=1.5)

    def test_negative_max_retries_rejected(self) -> None:
        with pytest.raises(ValidationError):
            OllamaConfig(max_retries=-1)

    def test_unknown_top_level_key_rejected(self) -> None:
        with pytest.raises(ValidationError):
            AppConfig(**{"totally_unknown_section": {}})


class TestLoggingConfig:
    def test_default_level_is_warning(self) -> None:
        assert default_config().logging.level == "WARNING"

    def test_bundled_default_yaml_matches_model_default(self) -> None:
        # Guards against config/default.yaml and the model drifting apart.
        assert load_config().logging.level == LoggingConfig().level

    def test_level_is_normalized_to_uppercase(self) -> None:
        assert LoggingConfig(level=" debug ").level == "DEBUG"

    def test_invalid_level_rejected(self) -> None:
        with pytest.raises(ValidationError, match="Invalid logging level"):
            LoggingConfig(level="loud")

    def test_env_var_sets_level(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AI_LOG_ANALYZER_LOG_LEVEL", "error")
        assert load_config().logging.level == "ERROR"

    def test_invalid_env_level_raises_configuration_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AI_LOG_ANALYZER_LOG_LEVEL", "loud")
        with pytest.raises(ConfigurationError):
            load_config()


class TestKnowledgeChunkSizeBounds:
    """`knowledge.chunk_size` once had no upper bound while a knowledge chunk
    is capped at 8000 characters, so a value the config accepted crashed
    indexing with a ValidationError."""

    def test_the_largest_valid_size_is_accepted(self) -> None:
        assert KnowledgeConfig(chunk_size=KNOWLEDGE_CHUNK_MAX_CHARS).chunk_size == 8000

    def test_a_size_above_the_chunk_limit_is_rejected_at_config_time(self) -> None:
        with pytest.raises(ValidationError):
            KnowledgeConfig(chunk_size=KNOWLEDGE_CHUNK_MAX_CHARS + 1)

    def test_loading_such_a_config_file_is_a_clean_configuration_error(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "c.yaml"
        path.write_text("knowledge:\n  chunk_size: 10000\n")
        with pytest.raises(ConfigurationError):
            load_config(path)

    def test_the_config_limit_is_the_model_limit(self) -> None:
        field = KnowledgeChunk.model_fields["text"]
        limits = [m.max_length for m in field.metadata if hasattr(m, "max_length")]
        assert limits == [KNOWLEDGE_CHUNK_MAX_CHARS]
