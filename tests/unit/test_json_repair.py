"""Tests for src.analysis.repair: JSON repair and schema validation."""

from __future__ import annotations

import json

import pytest

from src.analysis import repair as repair_module
from src.analysis.repair import build_degraded_result, repair_and_validate
from src.core.exceptions import JSONRepairError
from src.core.models import AIAnalysisResult, Severity

VALID_JSON = """{
  "severity": "HIGH",
  "attack_type": "SSH Brute Force",
  "summary": "Repeated failed logins.",
  "detailed_analysis": "Multiple failed SSH attempts observed from one IP.",
  "attacker_behavior": "Automated credential guessing.",
  "mitre_tactics": ["T1110"],
  "recommendations": ["Block the source IP."],
  "confidence": 0.9,
  "requires_immediate_action": true
}"""


class TestRepairAndValidate:
    def test_clean_json_parses_directly(self) -> None:
        result = repair_and_validate(VALID_JSON)
        assert result.severity == Severity.HIGH

    def test_markdown_code_fenced_json_repaired(self) -> None:
        fenced = f"```json\n{VALID_JSON}\n```"
        result = repair_and_validate(fenced)
        assert result.attack_type == "SSH Brute Force"

    def test_plain_code_fence_without_language_tag(self) -> None:
        fenced = f"```\n{VALID_JSON}\n```"
        result = repair_and_validate(fenced)
        assert result.confidence == 0.9

    def test_prose_wrapped_json_repaired_via_brace_matching(self) -> None:
        chatty = f"Sure! Here's my analysis:\n\n{VALID_JSON}\n\nLet me know if you need more!"
        result = repair_and_validate(chatty)
        assert result.severity == Severity.HIGH

    def test_trailing_comma_repaired(self) -> None:
        broken = VALID_JSON.replace(
            '"requires_immediate_action": true', '"requires_immediate_action": true,'
        )
        result = repair_and_validate(broken)
        assert result.requires_immediate_action is True

    def test_lowercase_severity_coerced(self) -> None:
        broken = VALID_JSON.replace('"HIGH"', '"high"')
        result = repair_and_validate(broken)
        assert result.severity == Severity.HIGH

    def test_confidence_on_0_to_100_scale_normalized(self) -> None:
        broken = VALID_JSON.replace('"confidence": 0.9', '"confidence": 90')
        result = repair_and_validate(broken)
        assert abs(result.confidence - 0.9) < 0.001

    def test_over_long_recommendations_truncated_to_five(self) -> None:
        broken = VALID_JSON.replace(
            '"recommendations": ["Block the source IP."]',
            '"recommendations": ["a", "b", "c", "d", "e", "f", "g"]',
        )
        result = repair_and_validate(broken)
        assert len(result.recommendations) == 5

    def test_over_length_summary_truncated_not_rejected(self) -> None:
        broken = VALID_JSON.replace(
            '"summary": "Repeated failed logins."', f'"summary": "{"x" * 600}"'
        )
        result = repair_and_validate(broken)
        assert len(result.summary) <= 500

    def test_brace_matching_handles_embedded_braces_in_strings(self) -> None:
        broken = VALID_JSON.replace(
            '"detailed_analysis": "Multiple failed SSH attempts observed from one IP."',
            '"detailed_analysis": "Payload had a JSON fragment: {\\"foo\\": \\"bar\\"} embedded."',
        )
        wrapped = f"Analysis follows:\n{broken}\nDone."
        result = repair_and_validate(wrapped)
        assert "foo" in result.detailed_analysis

    def test_non_json_garbage_raises(self) -> None:
        with pytest.raises(JSONRepairError):
            repair_and_validate("I cannot analyze this log entry, sorry.")

    def test_json_array_not_object_raises(self) -> None:
        with pytest.raises(JSONRepairError):
            repair_and_validate('["not", "an", "object"]')

    def test_missing_required_fields_raises(self) -> None:
        with pytest.raises(JSONRepairError):
            repair_and_validate('{"severity": "HIGH"}')

    def test_error_details_include_response_preview(self) -> None:
        with pytest.raises(JSONRepairError) as exc_info:
            repair_and_validate("definitely not json")
        assert "response_preview" in exc_info.value.details


class TestBuildDegradedResult:
    def test_degraded_result_has_info_severity(self) -> None:
        degraded = build_degraded_result(reason="model returned prose only")
        assert degraded.severity == Severity.INFO

    def test_degraded_result_has_zero_confidence(self) -> None:
        degraded = build_degraded_result(reason="x")
        assert degraded.confidence == 0.0

    def test_degraded_result_does_not_require_immediate_action(self) -> None:
        degraded = build_degraded_result(reason="x")
        assert degraded.requires_immediate_action is False

    def test_degraded_result_includes_reason(self) -> None:
        degraded = build_degraded_result(reason="model returned prose only")
        assert "model returned prose only" in degraded.detailed_analysis

    def test_degraded_result_includes_preview_when_given(self) -> None:
        degraded = build_degraded_result(reason="x", raw_response_preview="Sorry, I can't help.")
        assert "Sorry, I can't help" in degraded.detailed_analysis

    def test_degraded_result_is_always_schema_valid(self) -> None:
        # Constructing it via AIAnalysisResult would have already raised
        # if invalid; this just documents the guarantee explicitly.
        degraded = build_degraded_result(reason="anything")
        assert degraded.model_dump()  # serializes without error


WRONG_CONFIDENCE_TYPE = json.dumps(
    {
        "severity": "HIGH",
        "attack_type": "a",
        "summary": "s",
        "detailed_analysis": "d",
        "attacker_behavior": "b",
        "confidence": "high",  # must be a number
        "requires_immediate_action": True,
    }
)


class TestRealWorldFailureHandling:
    """Found by running the CLI against a real Ollama: a model whose JSON did
    not match the schema made `build_degraded_result` raise (the pydantic
    error dump overflowed the 2000-character `detailed_analysis` limit), so
    the path meant to never fail the run crashed it with a traceback."""

    def test_schema_invalid_response_is_summarized_in_one_short_line(self) -> None:
        with pytest.raises(JSONRepairError) as exc_info:
            repair_and_validate("{}")
        message = exc_info.value.message
        assert len(message) < 300
        assert "missing required field(s)" in message
        assert "severity" in message and "attack_type" in message
        assert "validation error" not in message  # no pydantic dump

    def test_the_whole_exception_text_stays_bounded(self) -> None:
        # str(exc) appends the details, and reaches logs and the terminal.
        with pytest.raises(JSONRepairError) as exc_info:
            repair_and_validate("{" + '"junk": "' + "x" * 50_000 + '"}')
        assert len(str(exc_info.value)) < 2500

    @pytest.mark.parametrize(
        ("response", "expected"),
        [
            ("definitely not json", "not valid JSON"),
            ('["not", "an", "object"]', "not a JSON object"),
            ('{"severity": "HIGH"}', "missing required field(s)"),
            (WRONG_CONFIDENCE_TYPE, "invalid field(s): confidence"),
        ],
    )
    def test_each_failure_kind_gets_a_specific_reason(self, response: str, expected: str) -> None:
        with pytest.raises(JSONRepairError) as exc_info:
            repair_and_validate(response)
        assert expected in exc_info.value.message

    def test_details_carry_no_control_characters(self) -> None:
        with pytest.raises(JSONRepairError) as exc_info:
            repair_and_validate('{"a": "\u001b[31mred\u001b]0;title\u0007"}')
        assert "\x1b" not in str(exc_info.value)
        assert "\x07" not in str(exc_info.value)

    @pytest.mark.parametrize("length", [0, 1, 299, 300, 301, 1999, 2000, 2001, 10_000, 200_000])
    def test_degraded_result_is_valid_for_any_reason_or_preview_length(self, length: int) -> None:
        text = "é\u2581x" * length
        degraded = build_degraded_result(reason=text, raw_response_preview=text)
        assert len(degraded.detailed_analysis) <= 2000
        assert degraded.severity == Severity.INFO

    def test_degraded_result_is_valid_with_control_characters_and_newlines(self) -> None:
        nasty = "line one\nline two\x1b[31m\x1b]0;PWNED\x07\r\n" * 500
        degraded = build_degraded_result(reason=nasty, raw_response_preview=nasty)
        assert "\x1b" not in degraded.detailed_analysis
        assert "\n" not in degraded.detailed_analysis  # flattened to one line
        assert "line one" in degraded.detailed_analysis

    def test_a_long_reason_is_truncated_but_still_leads_with_its_start(self) -> None:
        degraded = build_degraded_result(reason="START " + "y" * 5000)
        assert "START" in degraded.detailed_analysis
        assert "[truncated]" in degraded.detailed_analysis

    def test_the_length_limit_used_matches_the_schema(self) -> None:
        # If someone changes the schema limit, the guard above must follow.
        field = AIAnalysisResult.model_fields["detailed_analysis"]
        limits = [m.max_length for m in field.metadata if hasattr(m, "max_length")]
        assert limits == [repair_module._MAX_DETAIL_CHARS]
