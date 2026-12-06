"""Tests for src.analysis.ai_analyzer: the orchestration layer tying
Ollama, prompts, repair, and caching together."""

from __future__ import annotations

import json
import logging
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


class TestMalformedModelOutput:
    """Responses seen from a real server running a model that cannot produce
    the schema (including grammar-constrained `format=json` output)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "response",
        [
            "{}",
            "{\t\n    }",
            '{"": null}',
            json.dumps({"a": "x" * 50_000}),
            '{"\u001b[31m": "\u001b]0;PWNED\u0007"}',
        ],
        ids=[
            "empty-object",
            "whitespace-object",
            "empty-key",
            "oversized-payload",
            "terminal-escape-sequence",
        ],
    )
    async def test_every_such_response_degrades_instead_of_raising(self, response: str) -> None:
        scripted = ScriptedTransport([response, response])
        analyzer = AIAnalyzer(
            client_for(scripted),
            AnalyzerSettings(
                model_name="qwen2.5:7b", use_cache=False, max_retries_on_repair_failure=1
            ),
        )
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is True
        assert len(record.result.detailed_analysis) <= 2000
        assert "\x1b" not in record.result.detailed_analysis
        assert scripted.call_count == 2

    @pytest.mark.asyncio
    async def test_logging_is_concise_and_warns_once_per_degraded_entry(self) -> None:
        records: list[logging.LogRecord] = []

        class Collect(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        app_logger = logging.getLogger("ai_log_analyzer")
        handler = Collect()
        previous_level = app_logger.level
        app_logger.addHandler(handler)
        app_logger.setLevel(logging.INFO)
        try:
            scripted = ScriptedTransport(["{}", "{}"])
            analyzer = AIAnalyzer(
                client_for(scripted),
                AnalyzerSettings(
                    model_name="qwen2.5:7b", use_cache=False, max_retries_on_repair_failure=1
                ),
            )
            await analyzer.analyze_entry(make_entry())
        finally:
            app_logger.removeHandler(handler)
            app_logger.setLevel(previous_level)

        messages = [r.getMessage() for r in records if r.name.endswith("ai_analyzer")]
        assert messages, "expected the analyzer to log something"
        assert all(len(m) < 500 for m in messages)
        assert not any("validation error" in m.lower() or "pydantic" in m.lower() for m in messages)
        warnings = [
            r for r in records if r.levelno >= logging.WARNING and r.name.endswith("ai_analyzer")
        ]
        assert len(warnings) == 1  # one per degraded entry, not one per attempt
        assert "missing required field(s)" in warnings[0].getMessage()


class CountedTransport:
    """Plays back (text, prompt_tokens, completion_tokens) per /api/generate
    call, answering streaming requests with the counts in the final chunk, as
    a real server does."""

    def __init__(self, script: list[tuple[str, int | None, int | None]]) -> None:
        self.script = list(script)
        self.call_count = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/generate":
            return httpx.Response(404, json={"error": "not found"})
        self.call_count += 1
        text, prompt_tokens, completion_tokens = self.script.pop(0)
        counts: dict[str, int] = {}
        if prompt_tokens is not None:
            counts["prompt_eval_count"] = prompt_tokens
        if completion_tokens is not None:
            counts["eval_count"] = completion_tokens
        if json.loads(request.content).get("stream"):
            half = len(text) // 2
            lines = [
                json.dumps({"response": text[:half], "done": False}),
                json.dumps({"response": text[half:], "done": True, **counts}),
            ]
            return httpx.Response(200, content="\n".join(lines) + "\n")
        return httpx.Response(200, json={"response": text, "done": True, **counts})


def counted_analyzer(
    transport: CountedTransport, *, stream: bool = False, cache: ResponseCache | None = None
) -> AIAnalyzer:
    return AIAnalyzer(
        OllamaClient("http://localhost:11434", transport=httpx.MockTransport(transport.handler)),
        AnalyzerSettings(
            model_name="qwen2.5:7b",
            use_cache=cache is not None,
            stream=stream,
            live_render=False,
            max_retries_on_repair_failure=1,
        ),
        cache=cache,
    )


class TestServerReportedTokenCounts:
    """The record carries the token counts the model server reported, summed
    over every attempt (a retry after an unusable answer is real work). They
    were once estimated from the result text, which for a degraded result is
    just the length of the placeholder sentence."""

    @pytest.mark.asyncio
    async def test_a_first_attempt_success_carries_its_counts(self) -> None:
        analyzer = counted_analyzer(CountedTransport([(VALID_RESPONSE, 100, 40)]))
        record = await analyzer.analyze_entry(make_entry())
        assert (record.prompt_tokens, record.completion_tokens) == (100, 40)

    @pytest.mark.asyncio
    async def test_counts_are_summed_across_a_retry(self) -> None:
        transport = CountedTransport([(UNREPAIRABLE_GARBAGE, 100, 30), (VALID_RESPONSE, 100, 40)])
        record = await counted_analyzer(transport).analyze_entry(make_entry())
        assert record.degraded is False
        assert (record.prompt_tokens, record.completion_tokens) == (200, 70)

    @pytest.mark.asyncio
    async def test_a_degraded_result_still_counts_the_tokens_the_model_produced(self) -> None:
        transport = CountedTransport(
            [(UNREPAIRABLE_GARBAGE, 100, 30), (UNREPAIRABLE_GARBAGE, 110, 31)]
        )
        record = await counted_analyzer(transport).analyze_entry(make_entry())
        assert record.degraded is True
        assert (record.prompt_tokens, record.completion_tokens) == (210, 61)

    @pytest.mark.asyncio
    async def test_counts_stay_unset_when_the_server_reports_none(self) -> None:
        analyzer = counted_analyzer(CountedTransport([(VALID_RESPONSE, None, None)]))
        record = await analyzer.analyze_entry(make_entry())
        assert record.prompt_tokens is None
        assert record.completion_tokens is None

    @pytest.mark.asyncio
    async def test_streaming_takes_the_counts_from_the_final_chunk(self) -> None:
        analyzer = counted_analyzer(CountedTransport([(VALID_RESPONSE, 80, 25)]), stream=True)
        record = await analyzer.analyze_entry(make_entry())
        assert record.degraded is False
        assert (record.prompt_tokens, record.completion_tokens) == (80, 25)

    @pytest.mark.asyncio
    async def test_a_cache_hit_keeps_the_counts_but_is_marked_as_cached(
        self, tmp_path: Path
    ) -> None:
        cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600, size_limit_bytes=10_000_000)
        transport = CountedTransport([(VALID_RESPONSE, 100, 40)])
        analyzer = counted_analyzer(transport, cache=cache)
        entry = make_entry()
        first = await analyzer.analyze_entry(entry)
        second = await analyzer.analyze_entry(entry)
        assert transport.call_count == 1
        assert first.from_cache is False
        assert second.from_cache is True  # the collector must not count these tokens again
        assert (second.prompt_tokens, second.completion_tokens) == (100, 40)
        cache.close()
