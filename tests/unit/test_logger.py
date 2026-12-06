"""Tests for src.utils.logger: the application's own logging setup."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from src.utils.logger import configure_logging, get_logger

APP_LOGGER = "ai_log_analyzer"


@pytest.fixture(autouse=True)
def _restore_logging(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """configure_logging mutates a process-global logger; put it back.

    Also pins the terminal width: the Rich handler wraps (even mid-word)
    at the width it reads from COLUMNS when configure_logging runs, so
    assertions about message text must not depend on the machine's width.
    """
    monkeypatch.setenv("COLUMNS", "200")
    yield
    configure_logging("WARNING")


def _flush_handlers() -> None:
    for handler in logging.getLogger(APP_LOGGER).handlers:
        handler.flush()


class TestStreamRouting:
    def test_rich_handler_writes_to_stderr_not_stdout(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Diagnostics must never interleave with report output on stdout.
        configure_logging("INFO")
        get_logger("probe").info("hello-from-logger")
        captured = capsys.readouterr()
        assert "hello-from-logger" in captured.err
        assert "hello-from-logger" not in captured.out

    def test_json_handler_writes_to_stderr_not_stdout(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging("INFO", json_logs=True)
        get_logger("probe").warning("structured")
        captured = capsys.readouterr()
        assert "structured" in captured.err
        assert captured.out == ""


class TestLevelFiltering:
    def test_messages_below_level_are_suppressed(self, capsys: pytest.CaptureFixture[str]) -> None:
        configure_logging("ERROR")
        get_logger("probe").warning("should-not-appear")
        get_logger("probe").error("should-appear")
        err = capsys.readouterr().err
        assert "should-not-appear" not in err
        assert "should-appear" in err

    def test_level_name_is_case_insensitive(self) -> None:
        configure_logging("debug")
        assert logging.getLogger(APP_LOGGER).level == logging.DEBUG


class TestJSONFormat:
    def test_each_record_is_a_single_line_json_object(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging("INFO", json_logs=True)
        get_logger("probe").warning("structured message")
        lines = capsys.readouterr().err.strip().splitlines()
        payload = json.loads(lines[-1])
        assert payload["level"] == "WARNING"
        assert payload["message"] == "structured message"
        assert payload["logger"] == f"{APP_LOGGER}.probe"
        assert "T" in payload["timestamp"]

    def test_exception_info_is_included(self, capsys: pytest.CaptureFixture[str]) -> None:
        configure_logging("INFO", json_logs=True)
        try:
            raise ValueError("boom")
        except ValueError:
            get_logger("probe").exception("something failed")
        payload = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
        assert "ValueError: boom" in payload["exception"]


class TestLogFile:
    def test_records_are_written_as_json_and_parent_dir_is_created(self, tmp_path: Path) -> None:
        log_file = tmp_path / "nested" / "dir" / "app.log"
        configure_logging("INFO", log_file=log_file)
        get_logger("probe").info("to-file")
        _flush_handlers()
        record = json.loads(log_file.read_text(encoding="utf-8").strip().splitlines()[-1])
        assert record["message"] == "to-file"

    def test_unwritable_log_file_degrades_without_raising(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        parent_file = tmp_path / "not-a-directory"
        parent_file.write_text("block", encoding="utf-8")
        configure_logging("INFO", log_file=parent_file / "app.log")
        get_logger("probe").info("still-logging")
        assert "still-logging" in capsys.readouterr().err


class TestIdempotence:
    def test_repeated_configuration_does_not_duplicate_handlers(self) -> None:
        configure_logging("INFO")
        configure_logging("INFO")
        configure_logging("INFO")
        assert len(logging.getLogger(APP_LOGGER).handlers) == 1

    def test_log_messages_do_not_interpret_rich_markup(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Log messages may echo untrusted log-file content; markup must be
        # rendered literally, never interpreted as formatting directives.
        configure_logging("INFO")
        get_logger("probe").warning("payload [bold red]not-markup[/bold red]")
        assert "[bold red]not-markup[/bold red]" in capsys.readouterr().err
