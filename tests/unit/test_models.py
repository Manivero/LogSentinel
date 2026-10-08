"""Tests for src.core.models and src.core.schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from src.core.models import (
    AIAnalysisResult,
    AnalysisReport,
    DetectionRule,
    LogEntry,
    LogFormat,
    RuleCondition,
    Severity,
)
from src.core.schemas import (
    AI_RESPONSE_SCHEMA_VERSION,
    get_ai_response_json_schema,
    render_prompt_schema_block,
    validate_example_matches_schema,
)


class TestSeverity:
    def test_rank_orders_correctly(self) -> None:
        assert Severity.INFO.rank < Severity.LOW.rank < Severity.MEDIUM.rank
        assert Severity.MEDIUM.rank < Severity.HIGH.rank < Severity.CRITICAL.rank

    def test_cvss_scale_values(self) -> None:
        assert Severity.CRITICAL.cvss_scale == 10
        assert Severity.HIGH.cvss_scale == 8
        assert Severity.INFO.cvss_scale == 0

    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (9.5, Severity.CRITICAL),
            (7.0, Severity.HIGH),
            (4.0, Severity.MEDIUM),
            (1.0, Severity.LOW),
            (0.0, Severity.INFO),
        ],
    )
    def test_from_score(self, score: float, expected: Severity) -> None:
        assert Severity.from_score(score) == expected


class TestLogEntry:
    def test_strips_whitespace_from_ip_fields(self) -> None:
        entry = LogEntry(
            raw_line="test",
            line_number=1,
            source_file="x.log",
            message="test",
            source_ip="  203.0.113.5  ",
        )
        assert entry.source_ip == "203.0.113.5"

    def test_blank_string_becomes_none(self) -> None:
        entry = LogEntry(
            raw_line="test",
            line_number=1,
            source_file="x.log",
            message="test",
            user="   ",
        )
        assert entry.user is None

    def test_line_number_must_be_positive(self) -> None:
        with pytest.raises(ValidationError):
            LogEntry(raw_line="test", line_number=0, source_file="x.log", message="test")

    def test_extra_fields_forbidden(self) -> None:
        with pytest.raises(ValidationError):
            LogEntry(
                raw_line="test",
                line_number=1,
                source_file="x.log",
                message="test",
                unexpected_field="oops",  # type: ignore[call-arg]
            )

    def test_default_format_is_unknown(self) -> None:
        entry = LogEntry(raw_line="test", line_number=1, source_file="x.log", message="test")
        assert entry.format == LogFormat.UNKNOWN


class TestAIAnalysisResult:
    def test_valid_result_constructs(self) -> None:
        result = AIAnalysisResult(
            severity=Severity.HIGH,
            attack_type="Test",
            summary="s",
            detailed_analysis="d",
            attacker_behavior="b",
            confidence=0.5,
            requires_immediate_action=False,
        )
        assert result.severity == Severity.HIGH

    def test_confidence_out_of_range_rejected(self) -> None:
        with pytest.raises(ValidationError):
            AIAnalysisResult(
                severity=Severity.LOW,
                attack_type="t",
                summary="s",
                detailed_analysis="d",
                attacker_behavior="b",
                confidence=1.5,
                requires_immediate_action=False,
            )

    def test_over_length_summary_rejected(self) -> None:
        with pytest.raises(ValidationError):
            AIAnalysisResult(
                severity=Severity.LOW,
                attack_type="t",
                summary="x" * 501,
                detailed_analysis="d",
                attacker_behavior="b",
                confidence=0.5,
                requires_immediate_action=False,
            )

    def test_more_than_five_recommendations_rejected(self) -> None:
        with pytest.raises(ValidationError):
            AIAnalysisResult(
                severity=Severity.LOW,
                attack_type="t",
                summary="s",
                detailed_analysis="d",
                attacker_behavior="b",
                confidence=0.5,
                requires_immediate_action=False,
                recommendations=["a", "b", "c", "d", "e", "f"],
            )

    def test_empty_recommendations_stripped(self) -> None:
        result = AIAnalysisResult(
            severity=Severity.LOW,
            attack_type="t",
            summary="s",
            detailed_analysis="d",
            attacker_behavior="b",
            confidence=0.5,
            requires_immediate_action=False,
            recommendations=["real one", "  ", ""],
        )
        assert result.recommendations == ["real one"]


class TestDetectionRule:
    def test_threshold_fields_must_be_set_together(self) -> None:
        with pytest.raises(ValidationError):
            DetectionRule(
                id="X",
                name="n",
                category="c",
                severity=Severity.LOW,
                description="d",
                threshold_count=5,
            )

    def test_valid_threshold_rule(self) -> None:
        rule = DetectionRule(
            id="X",
            name="n",
            category="c",
            severity=Severity.LOW,
            description="d",
            threshold_count=5,
            threshold_window_seconds=60,
        )
        assert rule.threshold_group_by is None

    def test_description_whitespace_stripped(self) -> None:
        rule = DetectionRule(
            id="X",
            name="n",
            category="c",
            severity=Severity.LOW,
            description="  padded  \n",
            conditions=[RuleCondition(field="message", operator="contains", value="x")],
        )
        assert rule.description == "padded"


class TestAnalysisReport:
    def test_empty_report_highest_severity_is_info(self) -> None:
        report = AnalysisReport(tool_version="0.1.0", model_used="none")
        assert report.highest_severity == Severity.INFO
        assert report.requires_immediate_action is False


class TestSchemas:
    def test_canonical_example_matches_model(self) -> None:
        result = validate_example_matches_schema()
        assert result.severity == Severity.HIGH

    def test_json_schema_export_is_dict(self) -> None:
        schema = get_ai_response_json_schema()
        assert isinstance(schema, dict)
        assert "properties" in schema

    def test_prompt_schema_block_includes_example(self) -> None:
        block = render_prompt_schema_block()
        assert '"severity"' in block
        assert "confidence" in block

    def test_schema_version_is_semver_like(self) -> None:
        parts = AI_RESPONSE_SCHEMA_VERSION.split(".")
        assert len(parts) == 3
        assert all(p.isdigit() for p in parts)
