"""Tests for src.reporting.*: JSON, CSV, Markdown, HTML, and terminal output."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from src.core.config import AppConfig
from src.core.models import (
    AIAnalysisResult,
    AnalysisRecord,
    AnalysisReport,
    PerformanceMetrics,
    Severity,
)
from src.detection.context import build_context
from src.detection.engine import DetectionEngine
from src.detection.rules import load_default_rules
from src.parsing.factory import ParserFactory
from src.reporting import csv_report, html_report, json_report, markdown, terminal


@pytest.fixture
def sample_report(app_config: AppConfig, sample_logs_dir: Path) -> AnalysisReport:
    factory = ParserFactory(security_config=app_config.security, parsing_config=app_config.parsing)
    auth_result = factory.parse_file(sample_logs_dir / "auth.log")
    access_result = factory.parse_file(sample_logs_dir / "access.log")
    rules = load_default_rules()
    engine = DetectionEngine(rules)
    all_entries = auth_result.entries + access_result.entries
    detections = engine.evaluate(all_entries)
    context = build_context(all_entries, detections)

    brute_force_entry = next(e for e in auth_result.entries if e.source_ip == "203.0.113.5")
    ai_high = AnalysisRecord(
        result=AIAnalysisResult(
            severity=Severity.HIGH,
            attack_type="SSH Brute Force Attempt",
            summary="Repeated failed SSH logins from one external IP targeting root.",
            detailed_analysis="Five consecutive authentication failures from 203.0.113.5.",
            attacker_behavior="Automated, systematic credential guessing against root.",
            mitre_tactics=["T1110"],
            recommendations=["Block source IP 203.0.113.5.", "Enforce SSH key-based auth."],
            confidence=0.91,
            requires_immediate_action=True,
        ),
        log_entry=brute_force_entry,
        related_detection_ids=[d.match_id for d in detections if d.rule_id == "AUTH-001"],
        model_name="qwen2.5:7b",
        prompt_version="v1",
        schema_version="1.0.0",
        latency_ms=842.3,
        degraded=False,
    )
    sqlmap_entry = next(
        e for e in access_result.entries if "sqlmap" in (e.fields.get("user_agent") or "")
    )
    ai_degraded = AnalysisRecord(
        result=AIAnalysisResult(
            severity=Severity.INFO,
            attack_type="Analysis Unavailable",
            summary="The AI model did not return a usable structured response.",
            detailed_analysis="Automated JSON repair failed.",
            attacker_behavior="Unknown.",
            confidence=0.0,
            requires_immediate_action=False,
            recommendations=["Review manually."],
        ),
        log_entry=sqlmap_entry,
        model_name="qwen2.5:7b",
        prompt_version="v1",
        schema_version="1.0.0",
        latency_ms=1204.7,
        degraded=True,
    )

    metrics = PerformanceMetrics()
    metrics.parsing.files_parsed = 2
    metrics.ai.requests_made = 2
    metrics.ai.cache_hits = 1
    metrics.ai.cache_misses = 1
    metrics.ai.degraded_results = 1
    metrics.total_wall_time_seconds = 2.5

    return AnalysisReport(
        tool_version="0.1.0",
        model_used="qwen2.5:7b",
        files_analyzed=["auth.log", "access.log"],
        parse_results=[auth_result, access_result],
        detections=detections,
        ai_analyses=[ai_high, ai_degraded],
        cross_log_context=context,
        metrics=metrics,
        knowledge_base_used=True,
    )


class TestJSONReport:
    def test_produces_valid_json(self, sample_report: AnalysisReport) -> None:
        parsed = json.loads(json_report.render(sample_report))
        assert isinstance(parsed, dict)

    def test_summary_counts_match(self, sample_report: AnalysisReport) -> None:
        parsed = json.loads(json_report.render(sample_report))
        assert parsed["summary"]["total_detections"] == len(sample_report.detections)
        assert parsed["summary"]["total_ai_analyses"] == 2

    def test_severity_is_0_to_10_scale(self, sample_report: AnalysisReport) -> None:
        parsed = json.loads(json_report.render(sample_report))
        assert parsed["summary"]["highest_severity_score"] == 8

    def test_events_include_cef_style_fields(self, sample_report: AnalysisReport) -> None:
        events = json_report.build_siem_events(sample_report)
        detection_event = next(e for e in events if e["source_type"] == "detection")
        assert "src" in detection_event
        assert "rt" in detection_event
        assert detection_event["rt"] is not None and "T" in detection_event["rt"]

    def test_ai_event_present_with_expected_content(self, sample_report: AnalysisReport) -> None:
        events = json_report.build_siem_events(sample_report)
        ai_events = [e for e in events if e["source_type"] == "ai_analysis"]
        assert len(ai_events) == 2
        high = next(e for e in ai_events if e["severity_label"] == "HIGH")
        assert high["confidence"] == 0.91
        assert len(high["related_detection_ids"]) >= 1


class TestCSVReport:
    def test_produces_header_and_rows(self, sample_report: AnalysisReport) -> None:
        text = csv_report.render(sample_report)
        rows = list(csv.DictReader(io.StringIO(text)))
        assert len(rows) == len(sample_report.detections) + 2

    def test_list_fields_joined_with_semicolon(self, sample_report: AnalysisReport) -> None:
        text = csv_report.render(sample_report)
        rows = list(csv.DictReader(io.StringIO(text)))
        high_ai_row = next(
            r for r in rows if r["severity_label"] == "HIGH" and r["source_type"] == "ai_analysis"
        )
        assert "; " in high_ai_row["recommendations"]


class TestMarkdownReport:
    def test_contains_all_sections(self, sample_report: AnalysisReport) -> None:
        text = markdown.render(sample_report)
        for heading in (
            "## Executive Summary",
            "## Detection Findings",
            "## AI Analysis",
            "## Cross-Log Context",
            "## Performance Metrics",
        ):
            assert heading in text

    def test_uses_collapsible_details_for_ai_findings(self, sample_report: AnalysisReport) -> None:
        text = markdown.render(sample_report)
        assert "<details>" in text and "</details>" in text

    def test_flags_degraded_result(self, sample_report: AnalysisReport) -> None:
        assert "degraded" in markdown.render(sample_report).lower()

    def test_empty_report_does_not_crash(self) -> None:
        empty = AnalysisReport(tool_version="0.1.0", model_used="none")
        text = markdown.render(empty)
        assert "No rule-based detections" in text
        assert "No AI analyses" in text


class TestHTMLReport:
    def test_is_self_contained_no_external_references(self, sample_report: AnalysisReport) -> None:
        html = html_report.render(sample_report)
        assert "<script src=" not in html
        assert "<link " not in html
        assert "cdn." not in html

    def test_contains_findings_and_filter_controls(self, sample_report: AnalysisReport) -> None:
        html = html_report.render(sample_report)
        assert "sev-filter" in html
        assert "search-box" in html
        assert "SSH Brute Force Attempt" in html

    def test_search_index_includes_process_field(self, sample_report: AnalysisReport) -> None:
        # Regression: search index must include `process` (e.g. "sshd")
        # for searches to match what a user would reasonably expect.
        html = html_report.render(sample_report)
        assert "sshd" in html.lower()


class TestTerminalReport:
    def test_render_report_shows_key_facts(self, sample_report: AnalysisReport) -> None:
        console = Console(record=True, width=120)
        terminal.render_report(sample_report, console)
        output = console.export_text()
        assert "qwen2.5:7b" in output
        assert "Detection Findings" in output
        assert "AI Analysis" in output

    def test_render_metrics_shows_wall_time(self, sample_report: AnalysisReport) -> None:
        console = Console(record=True, width=120)
        assert sample_report.metrics is not None
        terminal.render_metrics(sample_report.metrics, console)
        output = console.export_text()
        assert "Wall clock time" in output

    def test_empty_report_does_not_crash(self) -> None:
        console = Console(record=True, width=120)
        terminal.render_report(AnalysisReport(tool_version="0.1.0", model_used="none"), console)
        assert "No rule-based detections" in console.export_text()
