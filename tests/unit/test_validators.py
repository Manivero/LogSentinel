"""Tests for src.utils.validators."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.core.exceptions import FileAccessError, FileEncodingError, FileTooLargeError
from src.utils.validators import (
    validate_export_formats,
    validate_file_size,
    validate_log_file_path,
    validate_text_encoding,
)


class TestValidateLogFilePath:
    def test_valid_file_resolves(self, tmp_path: Path) -> None:
        f = tmp_path / "test.log"
        f.write_text("hello")
        resolved = validate_log_file_path(f)
        assert resolved == f.resolve()

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileAccessError):
            validate_log_file_path(tmp_path / "does-not-exist.log")

    def test_directory_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileAccessError):
            validate_log_file_path(tmp_path)

    def test_path_traversal_outside_allowlist_rejected(self, tmp_path: Path) -> None:
        allowed = tmp_path / "allowed"
        allowed.mkdir()
        outside = tmp_path / "outside.log"
        outside.write_text("data")
        with pytest.raises(FileAccessError):
            validate_log_file_path(outside, allowed_roots=[str(allowed)])

    def test_path_within_allowlist_accepted(self, tmp_path: Path) -> None:
        allowed = tmp_path / "allowed"
        allowed.mkdir()
        f = allowed / "inside.log"
        f.write_text("data")
        resolved = validate_log_file_path(f, allowed_roots=[str(allowed)])
        assert resolved == f.resolve()


class TestValidateFileSize:
    def test_file_within_limit_ok(self, tmp_path: Path) -> None:
        f = tmp_path / "small.log"
        f.write_text("x" * 100)
        assert validate_file_size(f, max_bytes=1000) == 100

    def test_file_exceeding_limit_raises(self, tmp_path: Path) -> None:
        f = tmp_path / "big.log"
        f.write_text("x" * 1000)
        with pytest.raises(FileTooLargeError):
            validate_file_size(f, max_bytes=10)


class TestValidateTextEncoding:
    def test_utf8_file_accepted(self, tmp_path: Path) -> None:
        f = tmp_path / "utf8.log"
        f.write_text("hello world", encoding="utf-8")
        encoding = validate_text_encoding(f, allowed_encodings=["utf-8"])
        assert encoding == "utf-8"

    def test_binary_file_with_nul_bytes_rejected(self, tmp_path: Path) -> None:
        f = tmp_path / "binary.log"
        f.write_bytes(b"\x00\x01\x02\x03binary data")
        with pytest.raises(FileEncodingError):
            validate_text_encoding(f, allowed_encodings=["utf-8"])

    def test_incompatible_encoding_rejected(self, tmp_path: Path) -> None:
        f = tmp_path / "latin1.log"
        f.write_bytes("café".encode("latin-1"))
        with pytest.raises(FileEncodingError):
            validate_text_encoding(f, allowed_encodings=["ascii"])


class TestValidateExportFormats:
    def test_comma_separated_string_parsed(self) -> None:
        assert validate_export_formats("json,md,html") == ["json", "md", "html"]

    def test_markdown_normalized_to_md(self) -> None:
        assert validate_export_formats("markdown") == ["md"]

    def test_whitespace_and_case_tolerated(self) -> None:
        assert validate_export_formats(" JSON , Csv ") == ["json", "csv"]

    def test_duplicates_removed(self) -> None:
        assert validate_export_formats("json,json,md") == ["json", "md"]

    def test_invalid_format_raises(self) -> None:
        with pytest.raises(ValueError, match="Unsupported export format"):
            validate_export_formats("xml")

    def test_list_input_accepted(self) -> None:
        assert validate_export_formats(["json", "html"]) == ["json", "html"]
