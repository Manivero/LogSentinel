"""The real CLI (`python main.py ...`, a genuine subprocess) against REAL
Ollama servers.

These are the scenarios that only a real server and a real process can
show: what the user sees with no models installed, `--auto-start-ollama`
spawning an actual `ollama serve` that must outlive the CLI, and whole runs
against a model that cannot produce the analysis schema.

Run with:  pytest -m real_ollama --no-cov
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from tests.conftest import SAMPLE_LOGS_DIR
from tests.real_ollama.conftest import (
    TOY_COMPLETION,
    TOY_COMPLETION_TAGGED,
    TOY_EMBEDDING,
    TOY_EMBEDDING_TAGGED,
    TOY_VEC_TAGGED,
    RealOllama,
)

pytestmark = [
    pytest.mark.real_ollama,
    pytest.mark.skipif(sys.platform == "win32", reason="uses POSIX signals and process groups"),
]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _squash(text: str) -> str:
    return " ".join(text.split())


def _run_cli(
    server: RealOllama, *args: str, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = {
        **server.env,
        "AI_LOG_ANALYZER_OLLAMA_HOST": server.url,
        "COLUMNS": "200",  # keep Rich from wrapping lines we match on
        **(extra_env or {}),
    }
    return subprocess.run(  # noqa: S603 - fixed arguments, test-only
        [sys.executable, "main.py", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


class TestAgainstAServerWithModels:
    def test_models_and_check(self, real_ollama: RealOllama) -> None:
        models = _run_cli(real_ollama, "models")
        assert models.returncode == 0, _output(models)
        assert TOY_COMPLETION_TAGGED in models.stdout
        assert TOY_EMBEDDING_TAGGED in models.stdout

        check = _run_cli(real_ollama, "check")
        assert check.returncode == 0, _output(check)
        assert "healthy and ready" in _squash(check.stdout)

    def test_analyze_with_a_tagless_model_name_writes_every_report(
        self, real_ollama: RealOllama, tmp_path: Path
    ) -> None:
        prefix = tmp_path / "report"
        result = _run_cli(
            real_ollama,
            "analyze",
            str(SAMPLE_LOGS_DIR / "auth.log"),
            "--model",
            TOY_COMPLETION,  # no tag: the server calls it `aila-toy:latest`
            "--no-stream",
            "--no-cache",
            "--output",
            str(prefix),
            "--format",
            "json,md,html,csv",
        )
        output = _output(result)
        assert result.returncode == 0, output
        assert "Traceback" not in output
        assert "validation error" not in output.lower()  # no pydantic dumps on the console
        assert f"Using model: {TOY_COMPLETION_TAGGED}" in _squash(result.stdout)
        for extension in ("json", "md", "html", "csv"):
            assert prefix.with_suffix(f".{extension}").exists(), extension

        events = json.loads(prefix.with_suffix(".json").read_text(encoding="utf-8"))["events"]
        ai_events = [e for e in events if e["source_type"] == "ai_analysis"]
        assert ai_events
        # The toy model cannot produce the schema: every finding is a flagged placeholder.
        assert all(e["degraded"] for e in ai_events)
        assert all(len(e["msg"]) <= 2000 for e in ai_events)

        # The performance table shows the server's own token counts, not an estimate.
        text = _squash(result.stdout.replace("│", " "))
        match = re.search(r"Tokens generated (~?)(\d+)", text)
        assert match, text
        assert match.group(1) == ""  # no "~": counts were reported, none estimated
        assert "(estimated)" not in text
        # Every attempt on every flagged entry is bounded by the toy model's num_predict (64).
        assert 0 < int(match.group(2)) <= len(ai_events) * 2 * 64
        assert re.search(r"Prompt tokens [1-9]\d*", text), text

    def test_streaming_mode(self, real_ollama: RealOllama) -> None:
        result = _run_cli(
            real_ollama,
            "analyze",
            str(SAMPLE_LOGS_DIR / "access.log"),
            "--model",
            TOY_COMPLETION,
            "--stream",
            "--no-cache",
        )
        assert result.returncode == 0, _output(result)
        assert "Traceback" not in _output(result)

    def test_the_knowledge_base_does_not_grow_on_repeated_runs(
        self, real_ollama: RealOllama, tmp_path: Path
    ) -> None:
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "runbook.md").write_text(
            "If SSH brute force is detected, block the source address."
        )
        # Same HOME for both runs, so the second run sees the first run's index.
        env = {
            "AI_LOG_ANALYZER_OLLAMA_EMBEDDING_MODEL": TOY_EMBEDDING
        }  # bare name, as users write it

        def run() -> subprocess.CompletedProcess[str]:
            return _run_cli(
                real_ollama,
                "analyze",
                str(SAMPLE_LOGS_DIR / "syslog"),  # no detections: skips AI, still indexes
                "--knowledge-base",
                str(docs),
                "--model",
                TOY_COMPLETION,
                extra_env=env,
            )

        counts = []
        for _ in range(2):
            result = run()
            assert result.returncode == 0, _output(result)
            match = re.search(r"Knowledge base ready: (\d+) chunk", _squash(result.stdout))
            assert match, _output(result)
            counts.append(int(match.group(1)))
        assert counts == [27, 27]  # 26 bundled + 1 from the runbook, both times

        stats = _run_cli(
            real_ollama,
            "knowledge-stats",
            extra_env={**env, "AI_LOG_ANALYZER_KNOWLEDGE_ENABLED": "true"},
        )
        assert stats.returncode == 0, _output(stats)
        assert re.search(r"Total chunks\s*│\s*27\b", stats.stdout), stats.stdout


class TestAgainstAServerWithOnlyAnEmbedder:
    """The scenario found against a real server: the only installed model is an
    embedder whose name lacks "embed". It cannot analyze anything."""

    def test_check_says_it_is_not_ready(self, real_ollama_only_an_embedder: RealOllama) -> None:
        result = _run_cli(real_ollama_only_an_embedder, "check")
        text = _squash(result.stdout)
        assert result.returncode == 1
        assert "only embedding models are installed" in text
        assert "healthy and ready" not in text

    def test_analyze_stops_instead_of_generating_with_the_embedder(
        self, real_ollama_only_an_embedder: RealOllama
    ) -> None:
        result = _run_cli(
            real_ollama_only_an_embedder, "analyze", str(SAMPLE_LOGS_DIR / "auth.log")
        )
        output = _output(result)
        assert result.returncode == 1
        assert "Traceback" not in output
        assert "ollama pull" in output
        assert "Using model" not in output


def test_models_labels_an_embedder_without_embed_in_its_name(
    real_ollama: RealOllama, toy_vec_model: str
) -> None:
    result = _run_cli(real_ollama, "models")
    assert result.returncode == 0, _output(result)
    rows = {
        cells[0]: cells[-1]
        for line in result.stdout.splitlines()
        if line.strip().startswith("│")
        and (cells := [c.strip() for c in line.strip().strip("│").split("│")])
    }
    assert rows[TOY_VEC_TAGGED] == "Embedding"
    assert rows[TOY_COMPLETION_TAGGED] == "Generation"


class TestAgainstAServerWithNoModels:
    def test_check_says_it_is_not_ready_instead_of_claiming_to_be_healthy(
        self, real_ollama_empty: RealOllama
    ) -> None:
        result = _run_cli(real_ollama_empty, "check")
        text = _squash(result.stdout)
        assert result.returncode == 1
        assert "no models are installed" in text
        assert "ollama pull" in text
        assert "healthy and ready" not in text

    def test_models_lists_nothing_and_suggests_a_pull(self, real_ollama_empty: RealOllama) -> None:
        result = _run_cli(real_ollama_empty, "models")
        assert result.returncode == 0, _output(result)
        assert "No models installed" in result.stdout
        assert "ollama pull" in result.stdout

    def test_analyze_stops_with_guidance_not_a_traceback(
        self, real_ollama_empty: RealOllama
    ) -> None:
        result = _run_cli(real_ollama_empty, "analyze", str(SAMPLE_LOGS_DIR / "auth.log"))
        output = _output(result)
        assert result.returncode == 1
        assert "Traceback" not in output
        assert "ollama pull" in output


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_auto_start_launches_a_real_server_that_outlives_the_cli(tmp_path: Path) -> None:
    """`--auto-start-ollama` once launched the server through asyncio, which
    kills a still-running child when the interpreter exits: the "background
    service" died with the CLI. Only a real binary and a real process show it."""
    if shutil.which("ollama") is None:
        pytest.skip("the `ollama` binary is not on PATH")
    port = _free_port()
    home = tmp_path / "home"
    home.mkdir()
    env = {
        **os.environ,
        "HOME": str(home),
        "OLLAMA_HOST": f"127.0.0.1:{port}",  # where the spawned server will listen
        "OLLAMA_MODELS": str(tmp_path / "models"),
        "AI_LOG_ANALYZER_OLLAMA_HOST": f"http://127.0.0.1:{port}",
        "COLUMNS": "200",
    }
    pid: int | None = None
    try:
        result = subprocess.run(  # noqa: S603 - fixed arguments, test-only
            [
                sys.executable,
                "main.py",
                "analyze",
                str(SAMPLE_LOGS_DIR / "syslog"),
                "--auto-start-ollama",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        output = _squash(_output(result))
        match = re.search(r"Started Ollama in the background \(pid (\d+)\)", output)
        assert match, output
        pid = int(match.group(1))
        assert f"kill {pid}" in output  # tells the user how to stop it
        assert result.returncode == 1  # it started fine; no models are installed

        # The CLI process has exited. The server must still be there.
        assert httpx.get(f"http://127.0.0.1:{port}/api/version", timeout=5).status_code == 200
    finally:
        if pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
