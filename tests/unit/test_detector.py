"""Tests for src.detection.* against real fixture files."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.core.config import AppConfig
from src.core.exceptions import RuleLoadError
from src.core.models import DetectionRule, RuleCondition, Severity
from src.detection.context import build_context
from src.detection.engine import DetectionEngine
from src.detection.rules import load_default_rules, load_rules_from_file
from src.parsing.factory import ParserFactory


@pytest.fixture
def factory(app_config: AppConfig) -> ParserFactory:
    return ParserFactory(security_config=app_config.security, parsing_config=app_config.parsing)


class TestRuleLoading:
    def test_bundled_rules_load(self) -> None:
        rules = load_default_rules()
        assert len(rules) == 14

    def test_rule_ids_are_unique(self) -> None:
        rules = load_default_rules()
        assert len({r.id for r in rules}) == len(rules)

    def test_category_filter(self) -> None:
        assert len(load_default_rules(enabled_categories=["auth"])) == 5

    def test_malformed_top_level_shape_raises(self, tmp_path: Path) -> None:
        bad = tmp_path / "broken.yaml"
        bad.write_text("not_a_rules_key: [1, 2, 3]\n")
        with pytest.raises(RuleLoadError):
            load_rules_from_file(bad)

    def test_invalid_rule_entry_skipped_not_fatal(self, tmp_path: Path) -> None:
        f = tmp_path / "partial.yaml"
        f.write_text(
            "rules:\n"
            "  - id: OK-001\n"
            "    name: Valid rule\n"
            "    category: test\n"
            "    severity: LOW\n"
            "    description: fine\n"
            "    conditions: [{field: message, operator: contains, value: x}]\n"
            "  - id: BAD-001\n"
            "    name: Bad rule\n"
            "    category: test\n"
            "    severity: NOT_A_SEVERITY\n"
            "    description: broken severity\n"
        )
        rules = load_rules_from_file(f)
        assert len(rules) == 1
        assert rules[0].id == "OK-001"


class TestDetectionEngineSimpleRules:
    def test_web_attack_rules_fire_on_access_log(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "access.log")
        engine = DetectionEngine(load_default_rules())
        detections = engine.evaluate(result.entries)
        by_rule = {d.rule_id for d in detections}
        assert "WEB-002" in by_rule  # path traversal
        assert "WEB-003" in by_rule  # scanner signature
        assert "WEB-004" in by_rule  # admin path probing

    def test_scanner_signature_fires_twice_for_two_sqlmap_requests(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "access.log")
        engine = DetectionEngine(load_default_rules())
        detections = engine.evaluate(result.entries)
        scanner_hits = [d for d in detections if d.rule_id == "WEB-003"]
        assert len(scanner_hits) == 2


class TestDetectionEngineThresholdRules:
    def test_brute_force_fires_exactly_once(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        engine = DetectionEngine(load_default_rules())
        detections = engine.evaluate(result.entries)
        brute_force_hits = [d for d in detections if d.rule_id == "AUTH-001"]
        assert len(brute_force_hits) == 1
        assert brute_force_hits[0].log_entry.source_ip == "203.0.113.5"

    def test_threshold_rule_never_fires_more_than_once_per_group(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "auth.log")
        rule = DetectionRule(
            id="TEST-THRESH",
            name="test",
            category="test",
            severity=Severity.LOW,
            description="test",
            conditions=[RuleCondition(field="source_ip", operator="exists")],
            threshold_count=3,
            threshold_window_seconds=3600,
            threshold_group_by="source_ip",
        )
        engine = DetectionEngine([rule])
        matches = engine.evaluate(result.entries)
        assert len(matches) == 1

    def test_threshold_rule_does_not_fire_below_threshold(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        result = factory.parse_file(sample_logs_dir / "syslog")
        rule = DetectionRule(
            id="TEST-THRESH-HIGH",
            name="test",
            category="test",
            severity=Severity.LOW,
            description="test",
            conditions=[RuleCondition(field="process", operator="exists")],
            threshold_count=1000,
            threshold_window_seconds=60,
        )
        engine = DetectionEngine([rule])
        assert engine.evaluate(result.entries) == []

    def test_evaluate_sorts_mixed_timezone_naive_and_aware_entries_safely(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        # Regression test: mixing entries from different parsers must not
        # raise TypeError when the engine internally sorts by timestamp.
        auth_entries = factory.parse_file(sample_logs_dir / "auth.log").entries
        access_entries = factory.parse_file(sample_logs_dir / "access.log").entries
        engine = DetectionEngine(load_default_rules())
        detections = engine.evaluate(auth_entries + access_entries)
        assert isinstance(detections, list)


class TestCrossLogContext:
    def test_recurring_ip_detected_across_files(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        auth_result = factory.parse_file(sample_logs_dir / "auth.log")
        access_result = factory.parse_file(sample_logs_dir / "access.log")
        all_entries = auth_result.entries + access_result.entries
        engine = DetectionEngine(load_default_rules())
        detections = engine.evaluate(all_entries)
        context = build_context(all_entries, detections)
        assert "203.0.113.5" in context.recurring_ips

    def test_context_counts_files_and_entries(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        auth_result = factory.parse_file(sample_logs_dir / "auth.log")
        access_result = factory.parse_file(sample_logs_dir / "access.log")
        all_entries = auth_result.entries + access_result.entries
        context = build_context(all_entries, [])
        assert context.total_files == 2
        assert context.total_entries == len(all_entries)

    def test_summarize_produces_nonempty_text_mentioning_recurring_ip(
        self, factory: ParserFactory, sample_logs_dir: Path
    ) -> None:
        auth_result = factory.parse_file(sample_logs_dir / "auth.log")
        access_result = factory.parse_file(sample_logs_dir / "access.log")
        all_entries = auth_result.entries + access_result.entries
        engine = DetectionEngine(load_default_rules())
        detections = engine.evaluate(all_entries)
        context = build_context(all_entries, detections)
        summary = context.summarize()
        assert len(summary) > 0
        assert "203.0.113.5" in summary

    def test_empty_context_does_not_crash(self) -> None:
        context = build_context([], [])
        assert context.total_files == 0
        assert context.summarize()  # should still produce non-crashing text
