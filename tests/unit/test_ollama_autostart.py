"""Tests for `--auto-start-ollama` (src.ollama.manager.ensure_ready).

These use real subprocesses and a fake `ollama` executable, because the
behavior that matters is operating-system behavior no mock can show. A
mock-only suite missed a real bug: the server was launched through
asyncio's subprocess API, which kills a still-running child when the
interpreter exits, so the "detached background service" the code documents
died together with the CLI that started it. That was only discovered by
running the CLI against a real Ollama.
"""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import socket
import subprocess
import sys
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from src.core.config import OllamaConfig
from src.ollama.manager import ensure_ready

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="uses POSIX executable scripts and signals"
)

REPO_ROOT = Path(__file__).resolve().parents[2]

# A stand-in for `ollama serve`: records its PID, then serves /api/version
# and /api/tags on $OLLAMA_HOST like the real thing.
SERVER_SCRIPT = """#!PYTHON
import json, os, pathlib
from http.server import BaseHTTPRequestHandler, HTTPServer

pathlib.Path(os.environ["FAKE_OLLAMA_PIDFILE"]).write_text(str(os.getpid()))
host, port = os.environ["OLLAMA_HOST"].rsplit(":", 1)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = {"version": "0.0.0-fake"} if self.path == "/api/version" else {"models": []}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


HTTPServer((host, int(port)), Handler).serve_forever()
""".replace("PYTHON", sys.executable)

EXITS_IMMEDIATELY = "#!/bin/sh\nexit 3\n"
NEVER_BECOMES_REACHABLE = '#!/bin/sh\necho $$ > "$FAKE_OLLAMA_PIDFILE"\nexec sleep 60\n'


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class FakeOllama:
    def __init__(self, tmp_path: Path) -> None:
        self.bin_dir = tmp_path / "bin"
        self.bin_dir.mkdir()
        self.pidfile = tmp_path / "server.pid"
        self.port = _free_port()
        self.host = f"http://127.0.0.1:{self.port}"

    def install(self, script: str) -> None:
        binary = self.bin_dir / "ollama"
        binary.write_text(script)
        binary.chmod(0o755)

    def is_up(self) -> bool:
        try:
            return httpx.get(f"{self.host}/api/version", timeout=1).status_code == 200
        except httpx.HTTPError:
            return False

    def wait_until_down(self, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.is_up():
                return True
            time.sleep(0.1)
        return not self.is_up()

    def pid(self) -> int | None:
        try:
            return int(self.pidfile.read_text())
        except (OSError, ValueError):
            return None

    def stop(self) -> None:
        pid = self.pid()
        if pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


@pytest.fixture
def fake_ollama(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeOllama]:
    fake = FakeOllama(tmp_path)
    monkeypatch.setenv("PATH", f"{fake.bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("OLLAMA_HOST", f"127.0.0.1:{fake.port}")
    monkeypatch.setenv("FAKE_OLLAMA_PIDFILE", str(fake.pidfile))
    try:
        yield fake
    finally:
        fake.stop()


class TestAutoStart:
    def test_started_server_outlives_the_process_that_started_it(
        self, fake_ollama: FakeOllama
    ) -> None:
        # Reproduces the real failure: the CLI (a separate Python process)
        # starts the server and exits; the server must keep running.
        fake_ollama.install(SERVER_SCRIPT)
        launcher = textwrap.dedent(
            f"""
            import asyncio
            from src.core.config import OllamaConfig
            from src.ollama.manager import ensure_ready

            status = asyncio.run(
                ensure_ready(OllamaConfig(host="{fake_ollama.host}"), auto_start=True)
            )
            print("RESULT:" + str(status.server_running))
            """
        )
        result = subprocess.run(  # noqa: S603 - fixed arguments, test-only
            [sys.executable, "-c", launcher],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert "RESULT:True" in result.stdout, result.stdout + result.stderr
        time.sleep(0.5)  # give a mistaken kill-at-exit time to land
        assert fake_ollama.is_up(), "the server died together with the process that started it"

    @pytest.mark.asyncio
    async def test_success_is_reported_with_the_pid_and_how_to_stop_it(
        self, fake_ollama: FakeOllama
    ) -> None:
        # The app logger does not propagate to the root logger (so caplog
        # cannot see it), and Rich could wrap a rendered message mid-"kill N";
        # attach a handler directly and inspect the raw records.
        fake_ollama.install(SERVER_SCRIPT)
        records: list[logging.LogRecord] = []

        class Collect(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        app_logger = logging.getLogger("ai_log_analyzer")
        handler = Collect()
        previous_level = app_logger.level
        app_logger.addHandler(handler)
        app_logger.setLevel(logging.WARNING)
        try:
            status = await ensure_ready(OllamaConfig(host=fake_ollama.host), auto_start=True)
        finally:
            app_logger.removeHandler(handler)
            app_logger.setLevel(previous_level)
        assert status.server_running is True
        pid = fake_ollama.pid()
        assert pid is not None
        message = " ".join(r.getMessage() for r in records)
        assert f"pid {pid}" in message
        assert f"kill {pid}" in message

    @pytest.mark.asyncio
    async def test_nothing_is_started_without_consent(self, fake_ollama: FakeOllama) -> None:
        fake_ollama.install(SERVER_SCRIPT)
        status = await ensure_ready(OllamaConfig(host=fake_ollama.host), auto_start=False)
        assert status.server_running is False
        assert fake_ollama.pid() is None
        assert not fake_ollama.is_up()

    @pytest.mark.asyncio
    async def test_no_binary_on_path_returns_not_running(
        self, fake_ollama: FakeOllama, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))
        status = await ensure_ready(OllamaConfig(host=fake_ollama.host), auto_start=True)
        assert status.server_running is False

    @pytest.mark.asyncio
    async def test_binary_that_exits_immediately_fails_fast(self, fake_ollama: FakeOllama) -> None:
        fake_ollama.install(EXITS_IMMEDIATELY)
        started = time.monotonic()
        status = await ensure_ready(
            OllamaConfig(host=fake_ollama.host), auto_start=True, autostart_timeout_seconds=20
        )
        assert status.server_running is False
        # It must not sit out the whole 20 s waiting for a process that is already dead.
        assert time.monotonic() - started < 10

    @pytest.mark.asyncio
    async def test_server_that_never_becomes_reachable_is_stopped(
        self, fake_ollama: FakeOllama
    ) -> None:
        fake_ollama.install(NEVER_BECOMES_REACHABLE)
        status = await ensure_ready(
            OllamaConfig(host=fake_ollama.host), auto_start=True, autostart_timeout_seconds=1.5
        )
        assert status.server_running is False
        pid = fake_ollama.pid()
        assert pid is not None
        # No half-started daemon is left behind (and the child was reaped, not a zombie).
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
