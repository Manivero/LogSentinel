"""Tests for src.utils.security."""

from __future__ import annotations

import subprocess

import pytest

from src.utils.security import (
    is_valid_ip,
    run_subprocess_safely,
    strip_control_characters,
    truncate,
)


class TestStripControlCharacters:
    def test_strips_ansi_escape_sequences(self) -> None:
        malicious = "normal \x1b[31mred\x1b[0m text"
        cleaned = strip_control_characters(malicious)
        assert "\x1b" not in cleaned
        assert "normal" in cleaned and "red" in cleaned and "text" in cleaned

    def test_strips_c0_control_characters(self) -> None:
        malicious = "before\x00\x01\x07after"
        cleaned = strip_control_characters(malicious)
        assert cleaned == "beforeafter"

    def test_preserves_tabs_and_newlines(self) -> None:
        text = "line1\nline2\ttabbed"
        assert strip_control_characters(text) == text

    def test_strips_osc_sequences(self) -> None:
        # OSC sequence setting a terminal title, terminated by BEL
        malicious = "before\x1b]0;Fake Title\x07after"
        cleaned = strip_control_characters(malicious)
        assert "\x1b" not in cleaned and "\x07" not in cleaned

    def test_benign_text_unchanged(self) -> None:
        text = "Jul 24 03:14:12 web01 sshd[1234]: Failed password for root"
        assert strip_control_characters(text) == text


class TestTruncate:
    def test_short_text_unchanged(self) -> None:
        assert truncate("short", 100) == "short"

    def test_long_text_truncated_with_suffix(self) -> None:
        result = truncate("x" * 100, 20)
        assert len(result) == 20
        assert result.endswith("...[truncated]")

    def test_exact_length_unchanged(self) -> None:
        text = "x" * 20
        assert truncate(text, 20) == text


class TestIsValidIP:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("192.168.1.1", True),
            ("203.0.113.5", True),
            ("::1", True),
            ("2001:db8::1", True),
            ("not-an-ip", False),
            ("999.999.999.999", False),
            ("", False),
        ],
    )
    def test_ip_validation(self, value: str, expected: bool) -> None:
        assert is_valid_ip(value) is expected


class TestRunSubprocessSafely:
    def test_runs_a_simple_command(self) -> None:
        result = run_subprocess_safely(["echo", "hello"])
        assert result.stdout.strip() == "hello"

    def test_rejects_shell_string_input(self) -> None:
        with pytest.raises(TypeError):
            run_subprocess_safely("echo hello")

    def test_never_uses_shell(self) -> None:
        # A shell metacharacter should be passed through literally, not
        # interpreted, proving shell=False is genuinely in effect.
        result = run_subprocess_safely(["echo", "$(whoami)"])
        assert result.stdout.strip() == "$(whoami)"

    def test_check_true_raises_on_nonzero_exit(self) -> None:
        with pytest.raises(subprocess.CalledProcessError):
            run_subprocess_safely(["false"], check=True)

    def test_timeout_is_enforced(self) -> None:
        with pytest.raises(subprocess.TimeoutExpired):
            run_subprocess_safely(["sleep", "5"], timeout_seconds=0.1)
