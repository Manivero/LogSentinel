"""JSON repair and schema validation for AI responses.

Local LLMs — especially smaller or quantized models — sometimes wrap JSON
in markdown code fences, leave a trailing comma, emit a stray sentence
before or after the object, or get a field's type slightly wrong (e.g.
`"confidence": 87` instead of `0.87`). This module attempts a series of
increasingly aggressive, purely mechanical repairs — never asking the
model to fix itself — and validates the result against the canonical
`AIAnalysisResult` schema.

Retrying the underlying AI request when repair fails entirely is
`src.analysis.ai_analyzer`'s responsibility, not this module's — a
function here only ever looks at one response string at a time and
either returns a valid result or raises.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import ValidationError

from src.core.exceptions import JSONRepairError
from src.core.models import AIAnalysisResult, Severity
from src.utils.logger import get_logger
from src.utils.security import strip_control_characters, truncate

logger = get_logger("analysis.repair")

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.MULTILINE)
_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")

_STRING_FIELD_LIMITS = {
    "attack_type": 200,
    "summary": 500,
    "detailed_analysis": 2000,
    "attacker_behavior": 1000,
}
_TRUNCATION_SUFFIX = "...[truncated]"


def _strip_code_fences(text: str) -> str:
    return _CODE_FENCE_RE.sub("", text).strip()


def _extract_json_object(text: str) -> str | None:
    """Extract the first balanced `{...}` block via brace matching.

    More robust than a naive `\\{.*\\}` regex: correctly ignores braces
    that appear inside quoted string values (e.g. a log message quoted
    inside the JSON that itself contains `{` or `}`) instead of matching
    too much or too little.
    """
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_string = False
    escape = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def _remove_trailing_commas(text: str) -> str:
    return _TRAILING_COMMA_RE.sub(r"\1", text)


def _strip_controls(value: Any) -> Any:
    """Recursively strip control characters / escape sequences from the
    strings in a decoded JSON value."""
    if isinstance(value, str):
        return strip_control_characters(value)
    if isinstance(value, list):
        return [_strip_controls(item) for item in value]
    return value


def _coerce_to_schema_bounds(data: dict[str, Any]) -> dict[str, Any]:
    """Soft-repair common out-of-bounds shapes before strict validation.

    Truncates over-length strings/lists to their schema maximums (instead
    of letting Pydantic reject the *entire* response over one over-long
    field) and normalizes a couple of common model quirks: severity given
    in the wrong case, confidence given on a 0-100 scale instead of
    0.0-1.0.

    Also strips terminal control characters and escape sequences from every
    string: the model's output is untrusted (it is shaped by attacker-
    controlled log content) and ends up in terminals, reports and the
    cache, so it is sanitized at this single boundary.
    """
    coerced = {key: _strip_controls(value) for key, value in data.items()}

    severity = coerced.get("severity")
    if isinstance(severity, str):
        coerced["severity"] = severity.strip().upper()

    confidence = coerced.get("confidence")
    if isinstance(confidence, int | float) and confidence > 1.0:
        coerced["confidence"] = min(1.0, confidence / 100.0)

    for field, limit in _STRING_FIELD_LIMITS.items():
        value = coerced.get(field)
        if isinstance(value, str) and len(value) > limit:
            cut = max(0, limit - len(_TRUNCATION_SUFFIX))
            coerced[field] = value[:cut] + _TRUNCATION_SUFFIX

    recommendations = coerced.get("recommendations")
    if isinstance(recommendations, list) and len(recommendations) > 5:
        coerced["recommendations"] = recommendations[:5]

    mitre_tactics = coerced.get("mitre_tactics")
    if isinstance(mitre_tactics, list) and len(mitre_tactics) > 25:
        coerced["mitre_tactics"] = mitre_tactics[:25]

    return coerced


# `detailed_analysis` is capped by the schema; a degraded result must fit.
_MAX_DETAIL_CHARS = 2000
_MAX_REASON_CHARS = 300
_MAX_PREVIEW_CHARS = 300
_MAX_ERROR_DETAIL_CHARS = 1500


def _flatten(text: str) -> str:
    """One line, control characters removed."""
    return " ".join(strip_control_characters(text).split())


def _describe_failure(error: BaseException | None) -> str:
    """One short line saying why a response was unusable. The full error text
    (a pydantic dump runs to thousands of characters) stays in `details`."""
    if isinstance(error, ValidationError):
        missing: list[str] = []
        invalid: list[str] = []
        for item in error.errors():
            field = str(item["loc"][0]) if item["loc"] else "?"
            (missing if item["type"] == "missing" else invalid).append(field)
        parts: list[str] = []
        if missing:
            parts.append("missing required field(s): " + ", ".join(dict.fromkeys(missing)))
        if invalid:
            parts.append("invalid field(s): " + ", ".join(dict.fromkeys(invalid)))
        return "; ".join(parts) or "response did not match the expected schema"
    if isinstance(error, json.JSONDecodeError):
        return "response was not valid JSON"
    return "response was not a JSON object"


def repair_and_validate(raw_response: str) -> AIAnalysisResult:
    """Attempt to parse and validate `raw_response` as an `AIAnalysisResult`.

    Tries, in order: direct parse, code-fence stripping, brace-matched
    object extraction, trailing-comma removal — revalidating after each
    step so the least invasive successful repair wins, and every
    candidate also goes through `_coerce_to_schema_bounds` before
    validation.

    Raises:
        JSONRepairError: If no combination of repairs produces a valid
            `AIAnalysisResult`. Callers (typically `ai_analyzer`) decide
            whether to retry the underlying AI request or fall back to a
            degraded result — this function never does either itself.
    """
    fenced_stripped = _strip_code_fences(raw_response)
    extracted = _extract_json_object(fenced_stripped)

    candidates: list[str] = [raw_response]
    if fenced_stripped != raw_response:
        candidates.append(fenced_stripped)
    if extracted:
        candidates.append(extracted)
        candidates.append(_remove_trailing_commas(extracted))

    last_error: BaseException | None = None
    for candidate in candidates:
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError as exc:
            last_error = exc
            continue
        if not isinstance(data, dict):
            last_error = TypeError(f"Top-level JSON value is {type(data).__name__}, not an object")
            continue
        try:
            return AIAnalysisResult.model_validate(_coerce_to_schema_bounds(data))
        except ValidationError as exc:
            last_error = exc
            continue

    raise JSONRepairError(
        f"AI response was not usable analysis JSON: {_describe_failure(last_error)}",
        # Bounded and control-character free: details are appended to str(exc),
        # which reaches logs and the terminal (see AILogAnalyzerError's docs).
        details={
            "error": truncate(strip_control_characters(str(last_error)), _MAX_ERROR_DETAIL_CHARS),
            "response_preview": strip_control_characters(raw_response[:200]),
        },
    )


def build_degraded_result(*, reason: str, raw_response_preview: str = "") -> AIAnalysisResult:
    """A schema-valid placeholder for an analysis that could not be completed.

    Always valid by construction: both inputs are flattened, stripped of
    control characters and truncated, and the assembled text is capped at the
    schema's limit. (It once embedded the full failure reason unbounded, so a
    real model's malformed output overflowed `detailed_analysis` and the
    degraded path - whose whole purpose is to never fail the run - raised.)
    """
    detail = f"Automated JSON repair failed: {truncate(_flatten(reason), _MAX_REASON_CHARS)}."
    if raw_response_preview:
        preview = truncate(_flatten(raw_response_preview), _MAX_PREVIEW_CHARS)
        detail += f" Raw response preview: {preview}"
    detail = truncate(detail, _MAX_DETAIL_CHARS)

    return AIAnalysisResult(
        severity=Severity.INFO,
        attack_type="Analysis Unavailable",
        summary="The AI model did not return a usable structured response for this entry.",
        detailed_analysis=detail,
        attacker_behavior="Unknown - automated analysis could not be completed.",
        mitre_tactics=[],
        recommendations=["Review this log entry manually; AI analysis was unavailable."],
        confidence=0.0,
        requires_immediate_action=False,
    )
