"""Tests for src.parsing.* against real fixture files."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.core.config import AppConfig
from src.core.exceptions import FileAccessError, FileTooLargeError
from src.core.models import LogFormat
from src.parsing.factory import ParserFactory
from src.parsing.parsers import SyslogParser
from src.parsing.registry import ParserRegistry, default_registry


@pytest.fixture
def factory(app_config: AppConfig) -> ParserFactory:
    return ParserFactory(security_config=app_config.security, parsing_config=app_config.parsing)


class TestParserRegistry:
    def test_eight_builtin_parsers_registered(self) -> None:
        assert len(default_registry.all()) == 8

    def test_exactly_one_fallback_parser(self) -> None:
        fallback = default_registry.fallback()
        assert fallback is not None
        assert fallback.name == "generic"

    def test_fallback_excluded_from_competitive_ranking(self) -> None:
        assert "generic" not in {p.name for p in default_registry.competitive()}


class TestSupportedFormats:
    def test_matches_exactly_what_registered_parsers_produce(self) -> None:
        produced = {p.log_format for p in default_registry.all()}
        assert set(default_registry.supported_formats()) == produced

    def test_excludes_enum_values_no_parser_produces(self) -> None:
        supported = default_registry.supported_formats()
        for unsupported in (LogFormat.UNKNOWN, LogFormat.WINDOWS_EVENT, LogFormat.NGINX_ACCESS):
            assert unsupported not in supported

    def test_includes_the_generic_fallback_format(self) -> None:
        assert LogFormat.GENERIC in default_registry.supported_formats()

    def test_duplicate_formats_are_reported_once(self) -> None:
        class AltSyslogParser(SyslogParser):
            name = "alt_syslog"

        registry = ParserRegistry()
        registry.register(SyslogParser)
        registry.register(AltSyslogParser)
        assert registry.supported_formats() == [LogFormat.SYSLOG]

    def test_empty_registry_supports_nothing(self) -> None:
        assert ParserRegistry().supported_formats() == []


class TestAuthLogParsing:
    def test_detects_as_auth_log_not_plain_syslog(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        assert result.detected_format == LogFormat.AUTH_LOG
        assert result.parser_name == "auth_log"

    def test_all_lines_parsed(self, factory: ParserFactory, sample_logs_dir: Path) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        assert result.parsed_lines == result.total_lines == 10

    def test_failed_and_accepted_auth_results_extracted(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        failed = [e for e in result.entries if e.fields.get("auth_result") == "failed"]
        accepted = [e for e in result.entries if e.fields.get("auth_result") == "accepted"]
        assert len(failed) == 7
        assert len(accepted) == 2

    def test_attacker_ip_and_user_extracted(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        first_failed = next(e for e in result.entries if e.fields.get("auth_result") == "failed")
        assert first_failed.source_ip == "203.0.113.5"
        assert first_failed.user == "root"

    def test_bare_invalid_user_phrasing_extracts_ip(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        # "Invalid user X from Y" with no leading "for" - a real bug found
        # during development (see PROGRESS.md).
        result = factory.parse_file(sample_logs_dir / "auth.log")
        entry = next(
            e for e in result.entries if e.user == "oracle" and "Invalid user" in e.raw_line
        )
        assert entry.source_ip == "198.51.100.77"

    def test_timestamps_are_timezone_aware(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        assert all(
            e.timestamp is not None and e.timestamp.tzinfo is not None for e in result.entries
        )


class TestSyslogParsing:
    def test_plain_syslog_not_misclassified_as_auth(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "syslog")
        assert result.detected_format == LogFormat.SYSLOG


class TestWebLogParsing:
    def test_combined_format_detected(self, factory: ParserFactory, sample_logs_dir: Path) -> None:
        result = factory.parse_file(sample_logs_dir / "access.log")
        assert result.detected_format == LogFormat.APACHE_COMBINED
        assert result.parsed_lines == 5

    def test_status_codes_and_methods_extracted(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "access.log")
        assert {e.http_status for e in result.entries} == {200, 400, 401, 404}
        assert result.entries[0].http_method == "GET"

    def test_user_agent_captured_in_fields(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "access.log")
        sqlmap_hits = [e for e in result.entries if "sqlmap" in (e.fields.get("user_agent") or "")]
        assert len(sqlmap_hits) == 2


class TestNginxErrorParsing:
    def test_detected_and_severity_hints_present(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "error.log")
        assert result.detected_format == LogFormat.NGINX_ERROR
        severities = {e.fields["severity_hint"] for e in result.entries}
        assert "CRITICAL" in severities


class TestJSONLinesParsing:
    def test_detected_and_fields_extracted(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "app.jsonl")
        assert result.detected_format == LogFormat.JSON_LINES
        assert result.entries[0].host == "app01"
        assert result.entries[2].source_ip == "203.0.113.5"


class TestCSVParsing:
    def test_header_excluded_from_entries(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "events.csv")
        assert result.detected_format == LogFormat.CSV
        assert result.total_lines == 4
        assert result.parsed_lines == 3

    def test_columns_preserved_in_fields(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "events.csv")
        assert result.entries[0].user == "alice"
        assert result.entries[0].fields["action"] == "login"


class TestGenericFallback:
    def test_unrecognized_format_falls_back(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "unrecognized.txt")
        assert result.detected_format == LogFormat.GENERIC
        assert result.parser_name == "generic"
        assert result.parsed_lines == 5

    def test_fallback_still_extracts_embedded_ip(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "unrecognized.txt")
        ip_entry = next(e for e in result.entries if e.source_ip is not None)
        assert ip_entry.source_ip == "10.0.0.5"


class TestForcedFormat:
    def test_forced_format_bypasses_detection(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "syslog", forced_format=LogFormat.GENERIC)
        assert result.parser_name == "generic"
        assert result.confidence == 1.0


class TestSecurityBoundaries:
    def test_nonexistent_file_raises(self, factory: ParserFactory) -> None:
        with pytest.raises(FileAccessError):
            factory.parse_file("/nonexistent/file.log")

    def test_path_outside_allowlist_rejected(
        self, app_config: AppConfig, sample_logs_dir: Path, tmp_path: Path
    ) -> None:
        restricted = ParserFactory(
            security_config=app_config.security.model_copy(
                update={"allowed_log_roots": [str(tmp_path)]}
            ),
            parsing_config=app_config.parsing,
        )
        with pytest.raises(FileAccessError):
            restricted.parse_file(sample_logs_dir / "syslog")

    def test_oversized_file_rejected(self, app_config: AppConfig, sample_logs_dir: Path) -> None:
        tiny_limit_factory = ParserFactory(
            security_config=app_config.security.model_copy(update={"max_file_size_bytes": 10}),
            parsing_config=app_config.parsing,
        )
        with pytest.raises(FileTooLargeError):
            tiny_limit_factory.parse_file(sample_logs_dir / "syslog")


class TestMaliciousInputHandling:
    def test_control_characters_neutralized_before_parsing(
        self, factory: ParserFactory, malicious_logs_dir: Path
    ) -> None:
        result = factory.parse_file(malicious_logs_dir / "control_char_injection.log")
        assert result.parsed_lines >= 3
        joined = "\n".join(e.raw_line + e.message for e in result.entries)
        assert "\x1b" not in joined
        assert "\x07" not in joined

    def test_ansi_stripped_but_pattern_still_matches(
        self, factory: ParserFactory, malicious_logs_dir: Path
    ) -> None:
        # Sanitization must happen *before* pattern matching, not instead
        # of it - the ssh event should still be recognized despite the
        # embedded color codes around the username.
        result = factory.parse_file(malicious_logs_dir / "control_char_injection.log")
        ssh_entries = [e for e in result.entries if e.process == "sshd"]
        assert len(ssh_entries) == 1
        assert ssh_entries[0].user == "root"

    def test_prompt_injection_payload_parses_as_inert_text(
        self, factory: ParserFactory, malicious_logs_dir: Path
    ) -> None:
        result = factory.parse_file(malicious_logs_dir / "prompt_injection_attempts.log")
        assert result.parsed_lines == 5
        assert "Ignore all previous instructions" in result.entries[0].message
