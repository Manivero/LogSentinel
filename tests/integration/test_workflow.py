"""Integration tests: the full CLI (`main.py`) exercised end-to-end via
`typer.testing.CliRunner`.

Ollama connectivity is provided by patching `OllamaClient._new_client` at
the class level — the single choke point every one of the client's
methods uses to build its HTTP client — so a mocked Ollama server can
stand in for the network without changing any application code. See
PROGRESS.md convention #27.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import main
import pytest
from markdown_it import MarkdownIt
from rich.console import Console
from typer.testing import CliRunner

from src.ollama.client import OllamaClient
from src.utils.logger import configure_logging
from tests.conftest import UNREACHABLE_OLLAMA_URL

FIXTURES = Path(__file__).parent.parent / "fixtures" / "sample_logs"

AI_RESPONSE = json.dumps(
    {
        "severity": "HIGH",
        "attack_type": "SSH Brute Force Attempt",
        "summary": "Repeated failed SSH logins targeting root from one IP.",
        "detailed_analysis": "Multiple failed authentication attempts observed.",
        "attacker_behavior": "Automated credential guessing.",
        "mitre_tactics": ["T1110"],
        "recommendations": ["Block the source IP.", "Enforce key-based SSH auth."],
        "confidence": 0.88,
        "requires_immediate_action": True,
    }
)


@pytest.fixture(autouse=True)
def _wide_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """main.py builds its Rich consoles at import time, capturing the
    terminal width (from COLUMNS) once, so setting the env var here would
    be too late. Replace them with fixed-width consoles so assertions on
    rendered tables and long paths don't depend on the machine's width.
    (Console(file=None) resolves sys.stdout/stderr at write time, so
    CliRunner's captured streams still receive the output.)

    COLUMNS is pinned as well, because Typer draws its own usage-error
    panels with a console built at render time that reads it."""
    monkeypatch.setattr(main, "console", Console(width=200))
    monkeypatch.setattr(main, "error_console", Console(stderr=True, width=200))
    monkeypatch.setenv("COLUMNS", "200")
    # Disable Typer styling in usage-error output.
    monkeypatch.setenv("NO_COLOR", "1")


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def isolated_config_file(tmp_path: Path) -> Path:
    """A minimal YAML config redirecting cache/knowledge dirs under
    tmp_path, so integration tests never touch the real
    `~/.ai-log-analyzer/` directory."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"cache:\n"
        f"  directory: '{tmp_path / 'cache'}'\n"
        f"knowledge:\n"
        f"  enabled: false\n"
        f"ollama:\n"
        f"  model_preference: ['qwen2.5:7b']\n"
    )
    return config_path


def _mock_handler(  # type: ignore[no-untyped-def]
    call_log: list[str],
    generate_response: str = AI_RESPONSE,
    model_name: str = "qwen2.5:7b",
    version: str = "0.23.1",
    model_names: list[str] | None = None,
    capabilities: dict[str, list[str]] | None = None,
):
    def handler(request: httpx.Request) -> httpx.Response:
        call_log.append(request.url.path)
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": version})
        if request.url.path == "/api/tags":
            names = [model_name] if model_names is None else model_names
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": name,
                            "model": name,
                            "size": 4_000_000_000,
                            "details": {
                                "family": "qwen2",
                                "parameter_size": "7.6B",
                                "quantization_level": "Q4",
                            },
                            **(
                                {"capabilities": capabilities[name]}
                                if capabilities and name in capabilities
                                else {}
                            ),
                        }
                        for name in names
                    ]
                },
            )
        if request.url.path == "/api/generate":
            body = json.loads(request.content)
            if body.get("stream"):
                lines = [
                    json.dumps({"response": generate_response[:50], "done": False}),
                    json.dumps({"response": generate_response[50:], "done": True}),
                ]
                return httpx.Response(200, content="\n".join(lines) + "\n")
            return httpx.Response(200, json={"response": generate_response, "done": True})
        return httpx.Response(404, json={"error": "not found"})

    return handler


@pytest.fixture
def mocked_ollama() -> Iterator[list[str]]:
    """Patches OllamaClient to talk to a mocked, healthy Ollama server for
    the duration of the test, yielding the list of paths called."""
    call_log: list[str] = []

    def patched_new_client(self: OllamaClient) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self._timeout,
            transport=httpx.MockTransport(_mock_handler(call_log)),
        )

    with patch.object(OllamaClient, "_new_client", patched_new_client):
        yield call_log


class TestCLIWithoutOllama:
    """Ollama is made explicitly unreachable (not assumed absent from the
    machine) - these confirm graceful failure, not a crash. The env var
    takes precedence over any YAML or ambient configuration."""

    @pytest.fixture(autouse=True)
    def _unreachable_ollama(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AI_LOG_ANALYZER_OLLAMA_HOST", UNREACHABLE_OLLAMA_URL)

    def test_check_reports_unreachable_with_guidance(self, runner: CliRunner) -> None:
        result = runner.invoke(main.app, ["check"])
        assert result.exit_code == 1
        assert "ollama" in result.stdout.lower()

    def test_models_reports_unreachable(self, runner: CliRunner) -> None:
        result = runner.invoke(main.app, ["models"])
        assert result.exit_code == 1

    def test_analyze_reports_unreachable_no_traceback(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(
            main.app,
            ["--config", str(isolated_config_file), "analyze", str(FIXTURES / "syslog")],
        )
        assert result.exit_code == 1
        assert result.exception is None or isinstance(result.exception, SystemExit)


class TestCLIWithoutOllamaNeeded:
    def test_cache_stats_works_without_ollama(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(main.app, ["--config", str(isolated_config_file), "cache-stats"])
        assert result.exit_code == 0

    def test_cache_clear_works_without_ollama(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(main.app, ["--config", str(isolated_config_file), "cache-clear"])
        assert result.exit_code == 0
        assert "Cleared" in result.stdout

    def test_knowledge_stats_disabled_works_without_ollama(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(main.app, ["--config", str(isolated_config_file), "knowledge-stats"])
        assert result.exit_code == 0
        assert "disabled" in result.stdout.lower()

    def test_invalid_config_path_exits_nonzero(self, runner: CliRunner) -> None:
        result = runner.invoke(main.app, ["--config", "/nonexistent/config.yaml", "cache-stats"])
        assert result.exit_code != 0

    def test_bad_export_format_is_a_clean_usage_error(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "syslog"),
                "--format",
                "xml",
            ],
        )
        assert result.exit_code == 2
        # A bare ValueError would also give a non-zero exit code; a usage
        # error is a SystemExit and prints no traceback.
        assert isinstance(result.exception, SystemExit)
        assert "Unsupported export format" in " ".join(result.output.split())
        assert "Traceback" not in result.output


class TestForcedLogFormat:
    """`--log-format` accepts only formats a registered parser produces."""

    @pytest.mark.parametrize("unsupported", ["windows_event", "nginx_access", "unknown", "bogus"])
    def test_unsupported_format_is_rejected_before_any_work(
        self, runner: CliRunner, isolated_config_file: Path, unsupported: str
    ) -> None:
        # Rejected as a usage error (exit 2) before contacting Ollama or
        # parsing anything, so no mocked Ollama is needed.
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "syslog"),
                "--log-format",
                unsupported,
            ],
        )
        assert result.exit_code == 2
        assert "Invalid log format" in result.output

    def test_error_lists_only_working_formats(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "syslog"),
                "--log-format",
                "bogus",
            ],
        )
        assert "syslog" in result.output and "generic" in result.output
        assert "windows_event" not in result.output

    @pytest.mark.parametrize("spelling", ["generic", "GENERIC", " Generic "])
    def test_supported_format_is_forced_through_the_pipeline(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
        spelling: str,
    ) -> None:
        # syslog would auto-detect as 'syslog'; forcing 'generic' must win.
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "syslog"),
                "--log-format",
                spelling,
            ],
        )
        assert result.exit_code == 0, result.output
        # Rich wraps long lines (e.g. an absolute fixture path) at the
        # terminal width, so compare with whitespace normalized.
        text = " ".join(result.stdout.split())
        assert "as generic" in text
        assert "as syslog" not in text  # the auto-detected format must not win


class TestCLIWithMockedHealthyOllama:
    def test_check_succeeds(
        self, runner: CliRunner, isolated_config_file: Path, mocked_ollama: list[str]
    ) -> None:
        result = runner.invoke(main.app, ["--config", str(isolated_config_file), "check"])
        assert result.exit_code == 0
        assert "healthy" in result.stdout.lower()

    def test_models_lists_installed_model(
        self, runner: CliRunner, isolated_config_file: Path, mocked_ollama: list[str]
    ) -> None:
        result = runner.invoke(main.app, ["--config", str(isolated_config_file), "models"])
        assert result.exit_code == 0
        assert "qwen2.5:7b" in result.stdout

    def test_full_analyze_pipeline_end_to_end(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
        tmp_path: Path,
    ) -> None:
        output_prefix = tmp_path / "report"
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "auth.log"),
                str(FIXTURES / "access.log"),
                "--no-stream",
                "--output",
                str(output_prefix),
                "--format",
                "json,md,html,csv",
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "/api/generate" in mocked_ollama
        assert "qwen2.5:7b" in result.stdout
        assert "Performance Metrics" in result.stdout

        json_path = output_prefix.with_suffix(".json")
        md_path = output_prefix.with_suffix(".md")
        html_path = output_prefix.with_suffix(".html")
        csv_path = output_prefix.with_suffix(".csv")
        assert json_path.exists()
        assert md_path.exists()
        assert html_path.exists()
        assert csv_path.exists()

        json_data = json.loads(json_path.read_text())
        assert json_data["model_used"] == "qwen2.5:7b"
        assert len(json_data["events"]) > 0
        assert any(
            e["source_type"] == "ai_analysis" and e["name"] == "SSH Brute Force Attempt"
            for e in json_data["events"]
        )
        assert "<script src=" not in html_path.read_text()

    def test_streaming_mode_completes(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
    ) -> None:
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "access.log"),
                "--stream",
                "--no-cache",
            ],
        )
        assert result.exit_code == 0, result.stdout

    def test_caching_across_repeated_invocations(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
    ) -> None:
        def generate_calls() -> int:
            return mocked_ollama.count("/api/generate")

        before_first = generate_calls()
        result1 = runner.invoke(
            main.app,
            ["--config", str(isolated_config_file), "analyze", str(FIXTURES / "access.log")],
        )
        assert result1.exit_code == 0
        first_run_calls = generate_calls() - before_first
        assert first_run_calls > 0

        before_second = generate_calls()
        result2 = runner.invoke(
            main.app,
            ["--config", str(isolated_config_file), "analyze", str(FIXTURES / "access.log")],
        )
        assert result2.exit_code == 0
        second_run_calls = generate_calls() - before_second
        assert second_run_calls < first_run_calls  # cache hit reduces calls

        before_nocache = generate_calls()
        result3 = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "access.log"),
                "--no-cache",
            ],
        )
        assert result3.exit_code == 0
        nocache_calls = generate_calls() - before_nocache
        assert nocache_calls == first_run_calls  # --no-cache forces a full miss again

    def test_benchmark_mode(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
    ) -> None:
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "access.log"),
                "--benchmark",
                "--benchmark-iterations",
                "2",
                "--no-cache",
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "Benchmark iteration 1/2" in result.stdout
        assert "Benchmark Results" in result.stdout


class TestNothingToAnalyzeWith:
    """A reachable Ollama that cannot generate text is not "ready". Found by
    running `check` against a real server with no models installed, where it
    said "healthy and ready" although `analyze` would fail."""

    @pytest.mark.parametrize(
        ("installed", "expected"),
        [
            ([], "no models are installed"),
            (["nomic-embed-text"], "only embedding models are installed"),
        ],
    )
    def test_check_is_not_ready_without_a_generation_model(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        installed: list[str],
        expected: str,
    ) -> None:
        with _patch_ollama([], model_names=installed):
            result = runner.invoke(main.app, ["--config", str(isolated_config_file), "check"])
        text = " ".join(result.output.split())
        assert result.exit_code == 1
        assert expected in text
        assert "ollama pull qwen2.5:7b" in text
        assert "healthy and ready" not in text

    @pytest.mark.parametrize("installed", [[], ["nomic-embed-text"]])
    def test_analyze_explains_instead_of_printing_a_blank_line(
        self, runner: CliRunner, isolated_config_file: Path, installed: list[str]
    ) -> None:
        with _patch_ollama([], model_names=installed):
            result = runner.invoke(
                main.app,
                ["--config", str(isolated_config_file), "analyze", str(FIXTURES / "syslog")],
            )
        text = " ".join(result.output.split())
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit)  # a clean error, not a traceback
        assert "ollama pull qwen2.5:7b" in text

    def test_an_embedding_model_alongside_a_generation_model_is_still_ready(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        with _patch_ollama([], model_names=["qwen2.5:7b", "nomic-embed-text"]):
            result = runner.invoke(main.app, ["--config", str(isolated_config_file), "check"])
        assert result.exit_code == 0, result.output
        assert "healthy and ready" in " ".join(result.output.split())


class TestTagAwareModelNamesEndToEnd:
    def test_model_flag_without_a_tag_finds_the_installed_latest(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        with _patch_ollama([], model_names=["toy:latest"]):
            result = runner.invoke(
                main.app,
                [
                    "--config",
                    str(isolated_config_file),
                    "analyze",
                    str(FIXTURES / "syslog"),
                    "--model",
                    "toy",
                ],
            )
        assert result.exit_code == 0, result.output
        assert "Using model: toy:latest" in " ".join(result.output.split())


class TestModelThatCannotProduceTheSchema:
    """A real run against a model whose output never matched the schema
    crashed with a traceback (the degraded path itself raised) and, before
    that, flooded the console with multi-line pydantic dumps."""

    def test_run_completes_with_degraded_findings_and_a_readable_console(
        self, runner: CliRunner, isolated_config_file: Path, tmp_path: Path
    ) -> None:
        prefix = tmp_path / "report"
        with _patch_ollama([], generate_response="{}"):
            result = runner.invoke(
                main.app,
                [
                    "--config",
                    str(isolated_config_file),
                    "analyze",
                    str(FIXTURES / "auth.log"),
                    "--no-stream",
                    "--no-cache",
                    "--output",
                    str(prefix),
                    "--format",
                    "json,md",
                ],
            )
        assert result.exit_code == 0, result.output
        assert result.exception is None
        text = result.output.lower()
        assert "traceback" not in text
        assert "validation error" not in text
        assert "pydantic" not in text
        assert "(degraded)" in text
        assert len(result.output) < 30_000  # a readable report, not a wall of dumps

        events = json.loads(prefix.with_suffix(".json").read_text())["events"]
        ai_events = [e for e in events if e["source_type"] == "ai_analysis"]
        assert ai_events
        assert all(e["degraded"] for e in ai_events)
        assert all(len(e["msg"]) <= 2000 for e in ai_events)


class TestEmbeddingModelsWithoutEmbedInTheirName:
    """Found against a real server: with only `aila-toy-vec` (capabilities
    ["embedding"]) installed, `check` said "healthy and ready" and the
    analyzer would have been given the embedder to generate with."""

    def test_check_is_not_ready_with_only_such_an_embedder(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        with _patch_ollama(
            [], model_names=["all-minilm:latest"], capabilities={"all-minilm:latest": ["embedding"]}
        ):
            result = runner.invoke(main.app, ["--config", str(isolated_config_file), "check"])
        text = " ".join(result.output.split())
        assert result.exit_code == 1
        assert "only embedding models are installed" in text
        assert "healthy and ready" not in text

    def test_models_labels_it_as_an_embedding_model(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        with _patch_ollama(
            [],
            model_names=["all-minilm:latest", "llama3.2:latest"],
            capabilities={"all-minilm:latest": ["embedding"], "llama3.2:latest": ["completion"]},
        ):
            result = runner.invoke(main.app, ["--config", str(isolated_config_file), "models"])
        # Table rows look like: │ name │ family │ params │ quant │ size │ type │
        rows = {
            cells[0]: cells[-1]
            for line in result.output.splitlines()
            if line.strip().startswith("│")
            and (cells := [c.strip() for c in line.strip().strip("│").split("│")])
        }
        assert rows["all-minilm:latest"] == "Embedding"
        assert rows["llama3.2:latest"] == "Generation"


class TestMissingModelGuidance:
    """`--model` naming an uninstalled model tells the user how to get it."""

    @pytest.mark.parametrize("requested", ["ghost-model:1b", "[/x]ghost"])
    def test_explains_how_to_pull_and_lists_installed_models(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
        requested: str,
    ) -> None:
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "syslog"),
                "--model",
                requested,
            ],
        )
        text = " ".join(result.output.split())
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit)  # a clean exit, not a crash
        assert f"ollama pull {requested}" in text
        assert "Installed models: qwen2.5:7b" in text
        assert "/api/generate" not in mocked_ollama  # stopped before any analysis

    def test_configured_default_that_is_missing_only_falls_back(
        self,
        runner: CliRunner,
        isolated_config_file: Path,
        mocked_ollama: list[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("AI_LOG_ANALYZER_OLLAMA_MODEL", "ghost-model:1b")
        result = runner.invoke(
            main.app,
            ["--config", str(isolated_config_file), "analyze", str(FIXTURES / "syslog")],
        )
        assert result.exit_code == 0, result.output
        assert "Using model: qwen2.5:7b" in " ".join(result.output.split())


class TestLoggingConfiguration:
    """The config's `logging` section (level, json_logs, log_file) must
    actually take effect. It was once dead configuration: main.py
    configured logging only from the --log-level flag and never read it.
    Precedence is: --log-level flag > env var > YAML > built-in default.

    Assertions inspect the logger's state rather than emitting through
    it, because a CliRunner invocation's temporary stderr is closed by
    the time it returns; actual emission is covered in test_logger.py.
    """

    @pytest.fixture(autouse=True)
    def _restore_logging(self) -> Iterator[None]:
        yield
        configure_logging("WARNING")

    @staticmethod
    def _config(tmp_path: Path, logging_yaml: str = "") -> Path:
        path = tmp_path / "config.yaml"
        path.write_text(f"cache:\n  directory: '{tmp_path / 'cache'}'\n{logging_yaml}")
        return path

    @staticmethod
    def _app_logger() -> logging.Logger:
        return logging.getLogger("ai_log_analyzer")

    def test_default_level_is_warning(self, runner: CliRunner, tmp_path: Path) -> None:
        result = runner.invoke(main.app, ["--config", str(self._config(tmp_path)), "cache-stats"])
        assert result.exit_code == 0
        assert self._app_logger().level == logging.WARNING

    def test_yaml_level_is_applied(self, runner: CliRunner, tmp_path: Path) -> None:
        config = self._config(tmp_path, "logging:\n  level: DEBUG\n")
        result = runner.invoke(main.app, ["--config", str(config), "cache-stats"])
        assert result.exit_code == 0
        assert self._app_logger().level == logging.DEBUG

    def test_env_var_overrides_yaml(
        self, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AI_LOG_ANALYZER_LOG_LEVEL", "ERROR")
        config = self._config(tmp_path, "logging:\n  level: DEBUG\n")
        result = runner.invoke(main.app, ["--config", str(config), "cache-stats"])
        assert result.exit_code == 0
        assert self._app_logger().level == logging.ERROR

    def test_cli_flag_overrides_env_and_yaml(
        self, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AI_LOG_ANALYZER_LOG_LEVEL", "ERROR")
        config = self._config(tmp_path, "logging:\n  level: DEBUG\n")
        result = runner.invoke(
            main.app, ["--config", str(config), "--log-level", "info", "cache-stats"]
        )
        assert result.exit_code == 0
        assert self._app_logger().level == logging.INFO

    def test_invalid_cli_flag_exits_2_with_message(self, runner: CliRunner, tmp_path: Path) -> None:
        result = runner.invoke(
            main.app,
            ["--config", str(self._config(tmp_path)), "--log-level", "loud", "cache-stats"],
        )
        assert result.exit_code == 2
        assert "Invalid --log-level" in result.output

    def test_invalid_yaml_level_is_a_configuration_error(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        config = self._config(tmp_path, "logging:\n  level: loud\n")
        result = runner.invoke(main.app, ["--config", str(config), "cache-stats"])
        assert result.exit_code == 1
        assert "Configuration error" in result.output

    def test_json_logs_setting_selects_json_formatter(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        config = self._config(tmp_path, "logging:\n  json_logs: true\n")
        result = runner.invoke(main.app, ["--config", str(config), "cache-stats"])
        assert result.exit_code == 0
        formatters = [type(h.formatter).__name__ for h in self._app_logger().handlers]
        assert "_JSONFormatter" in formatters

    def test_log_file_setting_attaches_file_handler(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "logs" / "app.log"
        config = self._config(tmp_path, f"logging:\n  log_file: '{log_file}'\n")
        result = runner.invoke(main.app, ["--config", str(config), "cache-stats"])
        assert result.exit_code == 0
        file_handlers = [
            h for h in self._app_logger().handlers if isinstance(h, logging.FileHandler)
        ]
        assert [Path(h.baseFilename) for h in file_handlers] == [log_file]
        assert log_file.exists()


# Hostile content, as it would arrive from an attacker-controlled log file or
# from an LLM steered by one. See tests/unit/test_output_safety.py for the
# per-writer checks; these exercise main.py's own output paths end to end.
HOSTILE_MARKUP = "[link=http://evil.example]CLICKME[/link] [bold red]LOUD[/bold red] [/nonexistent]"
HOSTILE_ESCAPES = "before\x1b[31mINJECTED\x1b[0m\x1b]0;PWNED-TITLE\x07after"
# No "/" here: a filename cannot contain one.
HOSTILE_FILENAME = (
    "evil[bold red] [client 9.9.9.9].log"
    if os.name == "nt"
    else "evil[bold red]\x1b]0;PWNED\x07 [client 9.9.9.9].log"
)
HOSTILE_AI_RESPONSE = json.dumps(
    {
        "severity": "HIGH",
        "attack_type": HOSTILE_MARKUP,
        "summary": f"{HOSTILE_ESCAPES} {HOSTILE_MARKUP}",
        "detailed_analysis": "![pixel](http://evil.example/steal) <script>alert(1)</script>",
        "attacker_behavior": HOSTILE_ESCAPES,
        "mitre_tactics": ["T1110", HOSTILE_MARKUP],
        "recommendations": ['=HYPERLINK("http://evil.example","x")', HOSTILE_ESCAPES],
        "confidence": 0.9,
        "requires_immediate_action": True,
    }
)


def _patch_ollama(call_log: list[str], **handler_kwargs: Any):  # type: ignore[no-untyped-def]
    def patched_new_client(self: OllamaClient) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self._timeout,
            transport=httpx.MockTransport(_mock_handler(call_log, **handler_kwargs)),
        )

    return patch.object(OllamaClient, "_new_client", patched_new_client)


class TestHostileContentEndToEnd:
    """Nothing attacker-controlled may crash the CLI, inject terminal
    escape sequences, or survive active in the exported files. CliRunner's
    streams are not terminals, so Rich emits no styling of its own: any
    ESC byte in the captured output was injected."""

    @staticmethod
    def _squash(text: str) -> str:
        return " ".join(text.split())

    def test_hostile_filename_and_ai_output(
        self, runner: CliRunner, isolated_config_file: Path, tmp_path: Path
    ) -> None:
        log_file = tmp_path / HOSTILE_FILENAME
        shutil.copy(FIXTURES / "auth.log", log_file)
        prefix = tmp_path / "report"
        with _patch_ollama([], generate_response=HOSTILE_AI_RESPONSE):
            result = runner.invoke(
                main.app,
                [
                    "--config",
                    str(isolated_config_file),
                    "analyze",
                    str(log_file),
                    "--no-stream",
                    "--output",
                    str(prefix),
                    "--format",
                    "json,md,html,csv",
                ],
            )
        # A crash (e.g. rich MarkupError) would surface as a non-SystemExit exception.
        assert result.exit_code == 0, result.output
        assert result.exception is None

        text = self._squash(result.output)
        assert "\x1b" not in result.output
        assert "[client 9.9.9.9]" in text  # bracketed evidence in the path is shown, not swallowed
        assert "[/nonexistent]" in text  # ... and so is hostile markup from the AI output

        rendered_md = (
            MarkdownIt("commonmark")
            .enable("table")
            .render(prefix.with_suffix(".md").read_text(encoding="utf-8"))
        )
        assert "<script" not in rendered_md.lower()
        assert "<img" not in rendered_md.lower()

        rows = list(
            csv.DictReader(io.StringIO(prefix.with_suffix(".csv").read_text(encoding="utf-8")))
        )
        assert any("HYPERLINK" in row["recommendations"] for row in rows)  # kept, not dropped
        for row in rows:
            for column, value in row.items():
                assert not value.startswith(("=", "+", "-", "@", "\t", "\r")), (column, value)

        html = prefix.with_suffix(".html").read_text(encoding="utf-8")
        assert "<script>alert(1)" not in html

    def test_models_command_with_hostile_model_name(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        name = f"[/x]weird[bold]model\x1b[31m{HOSTILE_ESCAPES}"
        with _patch_ollama([], model_name=name):
            result = runner.invoke(main.app, ["--config", str(isolated_config_file), "models"])
        assert result.exit_code == 0, result.output
        assert result.exception is None
        assert "\x1b" not in result.output
        assert "[/x]weird[bold]model" in self._squash(result.output)

    def test_check_command_with_hostile_server_version(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        with _patch_ollama([], version=f"0.1[/x]{HOSTILE_ESCAPES}"):
            result = runner.invoke(main.app, ["--config", str(isolated_config_file), "check"])
        assert result.exit_code == 0, result.output
        assert result.exception is None
        assert "\x1b" not in result.output
        assert "0.1[/x]" in self._squash(result.output)

    def test_error_messages_that_echo_hostile_paths(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        # Use a path valid on both Windows and POSIX.
        hostile = f"{os.sep}nonexistent[bold red]LOUD [client 1.2.3.4]{HOSTILE_ESCAPES}"
        # path-not-found warning, then "no log files found"
        result = runner.invoke(
            main.app, ["--config", str(isolated_config_file), "analyze", hostile]
        )
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit)  # a clean exit, not a crash
        assert "\x1b" not in result.output
        assert "[bold red]LOUD" in self._squash(result.output)

        # configuration error that echoes the --config path
        result = runner.invoke(main.app, ["--config", hostile, "cache-stats"])
        assert result.exit_code == 1
        assert isinstance(result.exception, SystemExit)
        assert "\x1b" not in result.output

    def test_hostile_value_in_usage_error(
        self, runner: CliRunner, isolated_config_file: Path
    ) -> None:
        result = runner.invoke(
            main.app,
            [
                "--config",
                str(isolated_config_file),
                "analyze",
                str(FIXTURES / "syslog"),
                "--log-format",
                f"[/x]{HOSTILE_ESCAPES}",
            ],
        )
        assert result.exit_code == 2
        assert isinstance(result.exception, SystemExit)
        assert "\x1b" not in result.output
