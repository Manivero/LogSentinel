"""Tests for src.analysis.ai_analyzer: the orchestration layer tying
Ollama, prompts, repair, and caching together."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from src.analysis.ai_analyzer import AIAnalyzer, AnalyzerSettings
from src.analysis.cache import ResponseCache
from src.core.models import LogEntry, LogFormat
from src.ollama.client import OllamaClient

VALID_RESPONSE = json.dumps(
    {
        "severity": "HIGH",
        "attack_type": "SSH Brute Force",
        "summary": "Failed login attempt.",
        "detailed_analysis": "A failed SSH login was observed.",
        "attacker_behavior": "Automated credential guessing.",
        "mitre_tactics": ["T1110"],
        "recommendations": ["Block the source IP."],
        "confidence": 0.85,
        "requires_immediate_action": True,
    }
)
UNREPAIRABLE_GARBAGE = "I'm sorry, I cannot process this request."


def make_entry(raw_line: str = "Failed password for root from 203.0.113.5") -> LogEntry:
    return LogEntry(
        raw_line=raw_line,
        line_number=1,
        source_file="test.log",
        format=LogFormat.AUTH_LOG,
        message=raw_line,
        source_ip="203.0.113.5",
        user="root",
    )


class ScriptedTransport:
    """Plays back a scripted sequence of /api/generate responses, one per
    call, for deterministic retry/repair/degradation testing."""

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.call_count = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/generate":
            return httpx.Response(404, json={"error": "not found"})
        self.call_count += 1
        text = self.responses.pop(0) if self.responses else UNREPAIRABLE_GARBAGE
        return httpx.Response(200, json={"response": text, "done": True})


def client_for(scripted: ScriptedTransport) -> OllamaClient:
    return OllamaClient("http://localhost:11434", transport=httpx.MockTransport(scripted.handler))


class TestAnalyzeEntrySuccess:
    @pytest.mark.asyncio
    async def test_clean_response_produces_non_degraded_record(self) -> None:
        scripted = ScriptedTransport([VALID_RESPONSE])
        analyzer = AIAnalyzer(
            client_for(scripted), AnalyzerSettings(model_name="qwen2.5:7b", use_cache=False)
        )
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is False
        assert record.result.severity.value == "HIGH"
        assert scripted.call_count == 1
        assert record.from_cache is False

    @pytest.mark.asyncio
    async def test_code_fenced_response_repaired_without_retry(self) -> None:
        scripted = ScriptedTransport([f"```json\n{VALID_RESPONSE}\n```"])
        analyzer = AIAnalyzer(
            client_for(scripted), AnalyzerSettings(model_name="qwen2.5:7b", use_cache=False)
        )
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is False
        assert scripted.call_count == 1


class TestAnalyzeEntryRetryAndDegradation:
    @pytest.mark.asyncio
    async def test_retry_after_repair_failure_succeeds(self) -> None:
        scripted = ScriptedTransport([UNREPAIRABLE_GARBAGE, VALID_RESPONSE])
        analyzer = AIAnalyzer(
            client_for(scripted),
            AnalyzerSettings(
                model_name="qwen2.5:7b", use_cache=False, max_retries_on_repair_failure=1
            ),
        )
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is False
        assert scripted.call_count == 2

    @pytest.mark.asyncio
    async def test_both_attempts_failing_degrades_never_raises(self) -> None:
        scripted = ScriptedTransport([UNREPAIRABLE_GARBAGE, UNREPAIRABLE_GARBAGE])
        analyzer = AIAnalyzer(
            client_for(scripted),
            AnalyzerSettings(
                model_name="qwen2.5:7b", use_cache=False, max_retries_on_repair_failure=1
            ),
        )
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is True
        assert record.result.severity.value == "INFO"
        assert record.result.confidence == 0.0
        assert scripted.call_count == 2


class TestAnalyzeEntryCaching:
    @pytest.mark.asyncio
    async def test_second_call_hits_cache_not_transport(self, tmp_path: Path) -> None:
        scripted = ScriptedTransport([VALID_RESPONSE])
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        analyzer = AIAnalyzer(
            client_for(scripted),
            AnalyzerSettings(model_name="qwen2.5:7b", use_cache=True),
            cache=cache,
        )
        entry = make_entry()
        first = await analyzer.analyze_entry(entry)
        assert scripted.call_count == 1
        assert first.from_cache is False

        second = await analyzer.analyze_entry(entry)
        assert scripted.call_count == 1  # no new transport call
        assert second.from_cache is True
        assert second.result.attack_type == first.result.attack_type
        cache.close()

    @pytest.mark.asyncio
    async def test_degraded_results_are_never_cached(self, tmp_path: Path) -> None:
        scripted = ScriptedTransport([UNREPAIRABLE_GARBAGE, UNREPAIRABLE_GARBAGE])
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        analyzer = AIAnalyzer(
            client_for(scripted),
            AnalyzerSettings(
                model_name="qwen2.5:7b", use_cache=True, max_retries_on_repair_failure=1
            ),
            cache=cache,
        )
        entry = make_entry(raw_line="degraded entry test")
        first = await analyzer.analyze_entry(entry)
        assert first.degraded is True
        assert scripted.call_count == 2

        # a fresh attempt should retry (not serve a cached degraded result)
        scripted.responses = [VALID_RESPONSE]
        second = await analyzer.analyze_entry(entry)
        assert second.degraded is False
        assert scripted.call_count == 3
        cache.close()


class TestAnalyzeEntryStreaming:
    @pytest.mark.asyncio
    async def test_streaming_mode_produces_same_result_shape(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/api/generate":
                return httpx.Response(404, json={"error": "not found"})
            body = json.loads(request.content)
            if body.get("stream"):
                lines = [
                    json.dumps({"response": VALID_RESPONSE[:50], "done": False}),
                    json.dumps({"response": VALID_RESPONSE[50:], "done": True}),
                ]
                return httpx.Response(200, content="\n".join(lines) + "\n")
            return httpx.Response(200, json={"response": VALID_RESPONSE, "done": True})

        client = OllamaClient("http://localhost:11434", transport=httpx.MockTransport(handler))
        analyzer = AIAnalyzer(
            client,
            AnalyzerSettings(
                model_name="qwen2.5:7b", use_cache=False, stream=True, live_render=False
            ),
        )
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is False
        assert record.result.attack_type == "SSH Brute Force"


class TestAnalyzeMany:
    @pytest.mark.asyncio
    async def test_analyze_many_preserves_order_and_concurrency(self) -> None:
        scripted = ScriptedTransport([VALID_RESPONSE] * 5)
        analyzer = AIAnalyzer(
            client_for(scripted), AnalyzerSettings(model_name="qwen2.5:7b", use_cache=False)
        )
        entries = [
            make_entry(f"entry {i}").model_copy(update={"line_number": i + 1}) for i in range(5)
        ]
        records = await analyzer.analyze_many(entries, max_concurrency=2)
        assert len(records) == 5
        assert all(
            r.log_entry is not None and r.log_entry.line_number == i + 1
            for i, r in enumerate(records)
        )
        assert scripted.call_count == 5
