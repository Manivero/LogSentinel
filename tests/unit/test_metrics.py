"""Tests for src.metrics.collector and src.metrics.benchmark."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from rich.console import Console

from src.analysis.cache import ResponseCache
from src.core.config import AppConfig
from src.core.models import AIAnalysisResult, AnalysisRecord, Severity
from src.metrics.benchmark import run_benchmark
from src.metrics.collector import MetricsCollector
from src.parsing.factory import ParserFactory
from src.reporting import terminal


def make_record(*, degraded: bool = False) -> AnalysisRecord:
    return AnalysisRecord(
        result=AIAnalysisResult(
            severity=Severity.INFO if degraded else Severity.HIGH,
            attack_type="Test",
            summary="s",
            detailed_analysis="d" * 40,
            attacker_behavior="b",
            confidence=0.0 if degraded else 0.8,
            requires_immediate_action=False,
        ),
        model_name="qwen2.5:7b",
        prompt_version="v1",
        schema_version="1.0.0",
        latency_ms=10.0,
        degraded=degraded,
    )


class TestMetricsCollector:
    def test_records_parsing_stats(self, app_config: AppConfig, sample_logs_dir: Path) -> None:
        factory = ParserFactory(
            security_config=app_config.security, parsing_config=app_config.parsing
        )
        collector = MetricsCollector()
        collector.start()
        with collector.time_parsing():
            result = factory.parse_file(sample_logs_dir / "auth.log")
            collector.record_parse_result(result)
        metrics = collector.finalize()
        assert metrics.parsing.files_parsed == 1
        assert metrics.parsing.total_lines == result.total_lines

    def test_records_detection_stats(self) -> None:
        collector = MetricsCollector()
        collector.record_detections([], rules_evaluated=14)
        metrics = collector.finalize()
        assert metrics.detection.rules_evaluated == 14

    def test_records_ai_analysis_stats(self) -> None:
        collector = MetricsCollector()
        collector.record_ai_analysis(make_record())
        collector.record_ai_analysis(make_record(degraded=True))
        metrics = collector.finalize()
        assert metrics.ai.requests_made == 2
        assert metrics.ai.degraded_results == 1
        assert metrics.ai.tokens_generated > 0

    def test_cache_stats_copied_from_response_cache(self, tmp_path: Path) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        cache.get("miss")
        cache.set("key", make_record())
        cache.get("key")
        collector = MetricsCollector()
        collector.record_cache_stats(cache)
        metrics = collector.finalize()
        assert metrics.ai.cache_hits == 1
        assert metrics.ai.cache_misses == 1
        cache.close()

    def test_rate_not_computed_below_minimum_duration(self) -> None:
        # Regression: a stage with near-zero duration must not produce an
        # absurd rate (e.g. millions of events/sec) from dividing by a
        # measurement-noise-dominated elapsed time.
        collector = MetricsCollector()
        collector.record_detections([], rules_evaluated=1)
        # No sleep inside time_detection() -> duration stays ~0.
        with collector.time_detection():
            pass
        metrics = collector.finalize()
        assert metrics.detection.events_per_second == 0.0

    def test_finalize_computes_total_wall_time(self) -> None:
        collector = MetricsCollector()
        collector.start()
        metrics = collector.finalize()
        assert metrics.total_wall_time_seconds >= 0.0

    def test_finalize_is_idempotent(self) -> None:
        collector = MetricsCollector()
        collector.record_ai_analysis(make_record())
        first = collector.finalize()
        second = collector.finalize()
        assert first.ai.requests_made == second.ai.requests_made == 1

    def test_render_metrics_shows_all_stages(self) -> None:
        collector = MetricsCollector()
        collector.start()
        collector.record_ai_analysis(make_record())
        metrics = collector.finalize()
        console = Console(record=True, width=120)
        terminal.render_metrics(metrics, console)
        output = console.export_text()
        assert "Parsing" in output and "Detection" in output and "AI Analysis" in output


class TestRunBenchmark:
    @pytest.mark.asyncio
    async def test_runs_correct_number_of_iterations(self) -> None:
        async def op() -> int:
            await asyncio.sleep(0.001)
            return 1

        result, results = await run_benchmark("test", op, iterations=5)
        assert result.iterations == 5
        assert len(result.durations_seconds) == 5
        assert results == [1, 1, 1, 1, 1]

    @pytest.mark.asyncio
    async def test_statistics_are_internally_consistent(self) -> None:
        async def op() -> None:
            await asyncio.sleep(0.001)

        result, _ = await run_benchmark("test", op, iterations=5)
        assert result.min_seconds <= result.mean_seconds <= result.max_seconds
        assert result.min_seconds <= result.median_seconds <= result.max_seconds
        assert result.stdev_seconds >= 0

    @pytest.mark.asyncio
    async def test_single_iteration_stdev_is_zero_not_error(self) -> None:
        async def op() -> None:
            pass

        result, _ = await run_benchmark("test", op, iterations=1)
        assert result.stdev_seconds == 0.0

    @pytest.mark.asyncio
    async def test_zero_iterations_rejected(self) -> None:
        async def op() -> None:
            pass

        with pytest.raises(ValueError, match="iterations"):
            await run_benchmark("test", op, iterations=0)

    def test_render_benchmark_shows_label_and_iterations(self) -> None:
        from src.metrics.benchmark import BenchmarkResult

        result = BenchmarkResult(label="my op", iterations=3, durations_seconds=[0.1, 0.2, 0.15])
        console = Console(record=True, width=120)
        terminal.render_benchmark(result, console)
        output = console.export_text()
        assert "my op" in output
        assert "3" in output
