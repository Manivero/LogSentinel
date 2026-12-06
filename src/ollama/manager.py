"""Ollama environment management: readiness checks, model selection, and
best-effort server autostart.

This module contains the *decision logic* for which model to use and
whether/how to bring Ollama up; `src.ollama.client` and `src.ollama.health`
provide the underlying I/O primitives.
"""

from __future__ import annotations

import asyncio
import subprocess
import time
from collections.abc import Iterable

from src.core.config import OllamaConfig
from src.core.exceptions import ModelNotFoundError, NoModelsAvailableError
from src.core.models import OllamaHealthStatus
from src.ollama.health import check_health, detect_local_binary
from src.utils.logger import get_logger

logger = get_logger("ollama.manager")

_AUTOSTART_POLL_INTERVAL_SECONDS = 0.5


async def ensure_ready(
    config: OllamaConfig,
    *,
    auto_start: bool = False,
    autostart_timeout_seconds: float = 15.0,
) -> OllamaHealthStatus:
    """Check Ollama readiness, optionally attempting to start the server.

    Args:
        config: Ollama configuration (base URL, timeouts).
        auto_start: If True and the server is not running but the `ollama`
            binary is found, attempt to launch `ollama serve` in the
            background and wait for it to become reachable. Callers
            (typically the CLI) should only pass `True` after obtaining
            explicit user consent — this module never assumes consent on
            its own.
        autostart_timeout_seconds: How long to wait for the server to
            become reachable after starting it.

    Returns:
        The resulting `OllamaHealthStatus` (reflects the post-autostart
        state if autostart was attempted).
    """
    status = await check_health(config.host, timeout_seconds=config.connect_timeout_seconds)
    if status.server_running or not auto_start:
        return status

    binary_path = detect_local_binary()
    if not binary_path:
        logger.warning("Ollama server is not running and no local binary was found to start it.")
        return status

    started = await _attempt_autostart(
        binary_path, config.host, timeout_seconds=autostart_timeout_seconds
    )
    if not started:
        return status

    return await check_health(config.host, timeout_seconds=config.connect_timeout_seconds)


# Handles of servers this process started. They are deliberately retained:
# it marks them as intentionally detached, and it stops `Popen.__del__` from
# warning that a subprocess "is still running" when the handle is collected.
_STARTED_SERVERS: list[subprocess.Popen[bytes]] = []


def _start_detached(binary_path: str) -> subprocess.Popen[bytes]:
    """Spawn `ollama serve` in its own session, with no inherited streams."""
    return subprocess.Popen(  # noqa: S603 - argument list from a PATH-resolved binary, no shell
        [binary_path, "serve"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    """Terminate (then, if necessary, kill) a process and reap it."""
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


async def _attempt_autostart(binary_path: str, base_url: str, *, timeout_seconds: float) -> bool:
    """Launch `ollama serve` as a detached background service and wait for it.

    The server is started with `subprocess.Popen(start_new_session=True)`
    and NOT through asyncio's subprocess API. asyncio kills a still-running
    child when its transport is cleaned up at interpreter exit, so a server
    started that way dies together with the CLI that started it - the
    opposite of a background service. (Found by running the CLI against a
    real Ollama; `Popen` has no such cleanup.) Spawning does not block the
    event loop, and the server is never started through a shell.

    The user is told the PID and how to stop it, since it outlives this
    command. If the process exits at once, or never becomes reachable
    within the timeout, nothing is left running.
    """
    try:
        process = _start_detached(binary_path)
    except OSError as exc:
        logger.warning("Failed to start Ollama server: %s", exc)
        return False
    _STARTED_SERVERS.append(process)

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            logger.warning(
                "`ollama serve` exited immediately (exit code %s); the server was not started.",
                process.returncode,
            )
            return False
        status = await check_health(base_url, timeout_seconds=2.0)
        if status.server_running:
            logger.warning(
                "Started Ollama in the background (pid %d). It keeps running after this "
                "command exits; stop it with: kill %d",
                process.pid,
                process.pid,
            )
            return True
        await asyncio.sleep(_AUTOSTART_POLL_INTERVAL_SECONDS)

    logger.warning(
        "Ollama did not become reachable within %.0fs; stopping the process that was started.",
        timeout_seconds,
    )
    await asyncio.to_thread(_stop_process, process)
    return False


def canonical_model_name(name: str) -> str:
    """Ollama's canonical spelling of a model name: a name with no tag means
    `:latest` (`llama3.2` is `llama3.2:latest`).

    A real server always *reports* installed models with their tag, so
    comparing a user-supplied or configured name to the installed list as
    plain strings misses the most common case. Only a tag-less last path
    segment gets `:latest`, so a registry host's port is not mistaken for a
    tag (`host:5000/ns/model`).
    """
    name = name.strip()
    return name if ":" in name.rsplit("/", 1)[-1] else f"{name}:latest"


def _find_installed(name: str, installed_names: Iterable[str]) -> str | None:
    """The installed model that `name` refers to, spelled as the server
    reports it, or None."""
    wanted = canonical_model_name(name)
    for candidate in installed_names:
        if canonical_model_name(candidate) == wanted:
            return candidate
    return None


def select_model(
    health: OllamaHealthStatus,
    config: OllamaConfig,
    *,
    requested_model: str | None = None,
) -> tuple[str, str]:
    """Choose which model to use and explain why.

    Selection order:
      1. `requested_model` (explicit `--model` flag), if it is installed.
      2. `config.default_model`, if configured and installed.
      3. The first installed model from `config.model_preference`.
      4. Any other installed, non-embedding model.

    Returns:
        `(model_name, reason)` — `reason` is a short human-readable
        explanation suitable for CLI display.

    Raises:
        ModelNotFoundError: `requested_model` was given but is not installed.
        NoModelsAvailableError: No usable model is installed at all.
    """
    installed_names = {m.name for m in health.models}
    non_embedding_models = [m for m in health.models if not m.is_embedding_model]

    if requested_model is not None:
        found = _find_installed(requested_model, installed_names)
        if found is not None:
            return found, "explicitly requested via --model"
        raise ModelNotFoundError(requested_model, available_models=sorted(installed_names))

    if config.default_model is not None:
        found = _find_installed(config.default_model, installed_names)
        if found is not None:
            return found, "configured default_model"
        logger.warning(
            "Configured default_model '%s' is not installed; falling back to auto-selection.",
            config.default_model,
        )

    for preferred in config.model_preference:
        found = _find_installed(preferred, installed_names)
        if found is not None:
            return found, f"first available match from preference list ({preferred})"

    if non_embedding_models:
        fallback = non_embedding_models[0]
        return fallback.name, "no preferred model installed; using first available model"

    raise NoModelsAvailableError(
        "No usable Ollama models are installed.",
        details={"installed": sorted(installed_names)},
    )


def select_embedding_model(health: OllamaHealthStatus, config: OllamaConfig) -> str | None:
    """Choose an embedding model for RAG, or None if none is installed."""
    found = _find_installed(config.embedding_model, {m.name for m in health.models})
    if found is not None:
        return found
    # Derived from `models`, like `select_model`, rather than read from the
    # status's stored `embedding_models` copy, which could disagree with it.
    embedding_models = [m for m in health.models if m.is_embedding_model]
    if embedding_models:
        return embedding_models[0].name
    return None


def has_generation_model(health: OllamaHealthStatus) -> bool:
    """True if at least one installed model can generate text (embedding-only
    models cannot, and are never selected for analysis)."""
    return any(not model.is_embedding_model for model in health.models)


def format_installation_guidance(health: OllamaHealthStatus, config: OllamaConfig) -> str:
    """Render human-readable next steps when Ollama or a model is missing."""
    if not health.installed and not health.server_running:
        return (
            "Ollama does not appear to be installed or reachable.\n"
            "Install it from https://ollama.com/download, then run: ollama serve"
        )
    if not health.server_running:
        return (
            f"Ollama is installed but not reachable at {health.base_url}.\n"
            "Start it with: ollama serve"
        )
    if not has_generation_model(health):
        # Embedding-only installs (e.g. just nomic-embed-text) cannot analyze
        # anything: analysis needs a generation model.
        what = "only embedding models are installed" if health.models else "no models are installed"
        return (
            f"Ollama is running but {what}.\n"
            f"Pull a recommended model with: ollama pull {config.model_preference[0]}"
        )
    return ""
