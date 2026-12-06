"""Fixtures for tests that talk to a REAL Ollama server.

Each test server is private: its own port, its own model directory and its
own HOME, so these tests never touch a developer's running Ollama or their
installed models. Nothing is downloaded: the models are tiny toy GGUF files
generated locally (see `toy_gguf.py`).

Opt-in. The suite is deselected by default (`-m "not real_ollama"` in
pyproject's addopts) and needs an `ollama` binary on PATH:

    pytest -m real_ollama --no-cov
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from tests.real_ollama.toy_gguf import write_toy_gguf

TOY_COMPLETION = "aila-toy"
TOY_EMBEDDING = "aila-toy-embed"
# What a real server reports: a bare name is stored with the `:latest` tag.
TOY_COMPLETION_TAGGED = f"{TOY_COMPLETION}:latest"
TOY_EMBEDDING_TAGGED = f"{TOY_EMBEDDING}:latest"
# An embedding model with no "embed" in its name, like `all-minilm` or `bge-m3`:
# only the capabilities the server reports identify it as an embedder.
TOY_VEC = "aila-toy-vec"
TOY_VEC_TAGGED = f"{TOY_VEC}:latest"

_STARTUP_TIMEOUT_SECONDS = 90


@dataclass(frozen=True)
class RealOllama:
    """A running, private Ollama server."""

    binary: str
    port: int
    url: str
    env: dict[str, str]
    home: Path
    models_dir: Path


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _require_binary() -> str:
    binary = shutil.which("ollama")
    if binary is None:
        pytest.skip("the `ollama` binary is not on PATH")
    return binary


def _private_environment(workdir: Path, port: int) -> dict[str, str]:
    home = workdir / "home"
    home.mkdir(parents=True, exist_ok=True)
    return {
        **os.environ,
        "HOME": str(home),
        "OLLAMA_HOST": f"127.0.0.1:{port}",
        "OLLAMA_MODELS": str(workdir / "models"),
    }


def _serve(binary: str, workdir: Path) -> Iterator[RealOllama]:
    port = _free_port()
    env = _private_environment(workdir, port)
    log_path = workdir / "ollama.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(  # noqa: S603 - fixed arguments, a PATH-resolved binary, no shell
            [binary, "serve"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + _STARTUP_TIMEOUT_SECONDS
        while True:
            try:
                if httpx.get(f"{url}/api/version", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if process.poll() is not None or time.monotonic() > deadline:
                tail = log_path.read_text(errors="replace")[-1500:]
                pytest.fail(f"Ollama did not become ready on {url}:\n{tail}")
            time.sleep(0.25)
        yield RealOllama(
            binary=binary,
            port=port,
            url=url,
            env=env,
            home=workdir / "home",
            models_dir=workdir / "models",
        )
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _create_model(server: RealOllama, workdir: Path, name: str, modelfile: str) -> None:
    path = workdir / f"{name}.Modelfile"
    path.write_text(modelfile)
    result = subprocess.run(  # noqa: S603 - fixed arguments, a PATH-resolved binary, no shell
        [server.binary, "create", name, "-f", str(path)],
        env=server.env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if result.returncode != 0:
        pytest.fail(f"`ollama create {name}` failed:\n{result.stdout}\n{result.stderr}")


@pytest.fixture(scope="session")
def real_ollama(tmp_path_factory: pytest.TempPathFactory) -> Iterator[RealOllama]:
    """A real Ollama server with two toy models installed:
    `aila-toy` (completion) and `aila-toy-embed` (embedding)."""
    # exc_type=ImportError: skip for a broken install too, not only a missing one.
    pytest.importorskip(
        "gguf",
        reason="the `gguf` package (dev extra) builds the toy models",
        exc_type=ImportError,
    )
    binary = _require_binary()
    workdir = tmp_path_factory.mktemp("real-ollama")
    for server in _serve(binary, workdir):
        completion = workdir / "toy.gguf"
        embedding = workdir / "toy-embed.gguf"
        write_toy_gguf(completion, name=TOY_COMPLETION, embedding=False)
        write_toy_gguf(embedding, name=TOY_EMBEDDING, embedding=True)
        # num_predict bounds every generation so a gibberish model cannot ramble.
        _create_model(
            server,
            workdir,
            TOY_COMPLETION,
            f'FROM {completion}\nTEMPLATE "{{{{ .Prompt }}}}"\n'
            "PARAMETER num_ctx 4096\nPARAMETER num_predict 64\n",
        )
        _create_model(server, workdir, TOY_EMBEDDING, f"FROM {embedding}\n")
        yield server


def _install_vec_model(server: RealOllama, workdir: Path) -> None:
    pytest.importorskip(
        "gguf", reason="the `gguf` package builds the toy models", exc_type=ImportError
    )
    path = workdir / "toy-vec.gguf"
    write_toy_gguf(path, name=TOY_VEC, embedding=True)
    _create_model(server, workdir, TOY_VEC, f"FROM {path}\n")


@pytest.fixture(scope="session")
def toy_vec_model(real_ollama: RealOllama) -> str:
    """Install `aila-toy-vec` (an embedding model whose name lacks "embed") on
    the shared server and return its tagged name."""
    _install_vec_model(real_ollama, real_ollama.models_dir.parent)
    return TOY_VEC_TAGGED


@pytest.fixture
def real_ollama_empty(tmp_path: Path) -> Iterator[RealOllama]:
    """A real Ollama server with NO models installed."""
    binary = _require_binary()
    yield from _serve(binary, tmp_path)


@pytest.fixture
def real_ollama_only_an_embedder(tmp_path: Path) -> Iterator[RealOllama]:
    """A real Ollama server whose ONLY model is an embedder named without "embed"."""
    binary = _require_binary()
    for server in _serve(binary, tmp_path):
        _install_vec_model(server, tmp_path)
        yield server
