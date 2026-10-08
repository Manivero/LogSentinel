# ADR-0002: Parser Plugin Design and Registry Pattern

## Status

Accepted

## Context

The tool must handle log files whose format is not known in advance -
the original specification explicitly calls for automatic format
detection with heuristic scoring, a confidence threshold, and a generic
fallback. It must also be extensible: adding support for a new log
format should not require touching a central dispatch function, both
because that function would grow without bound and because "did adding
format X break format Y's detection" is exactly the kind of regression
risk a plugin architecture is meant to avoid.

A secondary constraint came from a real format relationship discovered
during implementation: `auth.log` is syslog-framed, so any parser
written specifically for authentication events is, by construction, a
*specialization* of the generic syslog parser. The detection mechanism
needed to let a more specific parser win over a more generic one it is
built on, without requiring every future specialization to reinvent that
logic.

## Decision

**Every parser is a `BaseParser` subclass implementing two methods.**
`detect_confidence(sample_lines) -> float` scores how well a sample
matches the format; `parse_line(line, line_number, source_file) ->
LogEntry | None` parses one line, returning `None` for a line that
doesn't match (a normal outcome, not an error). `BaseParser.parse()` is
a concrete template method, implemented once, that all parsers inherit:
it validates file size/encoding, sanitizes each line (control characters
stripped, length capped) *before* handing it to `parse_line`, and
isolates per-line exceptions so one malformed line degrades to a skipped
line rather than aborting the file.

**A dependency-free registry decouples "which parsers exist" from "which
one wins."** `ParserRegistry` holds registered parser classes;
`@register_parser` is the only integration point a new parser needs.
`ParserFactory` samples a file's first N lines (`ParsingConfig.
sample_lines`), asks every *competitive* parser (see below) for its
confidence, and picks the highest-scoring one above
`ParsingConfig.confidence_threshold` - falling back to the registry's
designated fallback parser (`GenericLineParser`, `is_fallback = True`,
excluded from the competitive ranking) otherwise.

**Specificity is resolved with an explicit `priority: ClassVar[int]`,
not a numeric confidence bonus.** `AuthLogParser` builds on
`SyslogParser`'s line structure and, when its own auth-specific criteria
are met, reports the *same* confidence as its parent rather than a
diluted or inflated one. `ParserFactory` ranks candidates by
`(confidence, priority)` as a tuple, so a specialization can validly tie
its parent's confidence and still win deterministically.

**The factory instantiates a fresh parser object per file.** This makes
it safe for a parser to hold per-file mutable state on `self` - notably
`CSVParser`, which must remember its header row to interpret subsequent
rows and therefore cannot be a stateless function the way every other
parser's `parse_line` is.

**Format-detection heuristics live in a separate module
(`heuristics.py`) from the parsers that use them,** and are written with
the same regex-safety discipline as the rest of the security-sensitive
code path: no nested or overlapping quantifiers, since these patterns
run directly against untrusted, adversary-controlled text.

## Consequences

**Positive:**
- Adding a ninth built-in parser requires one new file and zero changes
  to `factory.py`, `registry.py`, or any existing parser.
- The generic fallback parser guarantees every file produces *some*
  structured output, satisfying the specification's explicit
  "fall back to generic line-by-line parser" requirement without special
  -casing it in the factory's control flow.
- `CSVParser`'s delimiter detection is self-contained (it re-sniffs from
  the real header line the first time `parse_line` runs, rather than
  trusting whatever `detect_confidence` guessed from a sample) - it
  works correctly even when selected via a forced `--log-format` that skips
  detection entirely, which the confidence-carrying design alone would
  not have guaranteed.

**Negative / trade-offs:**
- The `priority` mechanism only actually matters for parent/child format
  relationships, of which there is currently exactly one
  (`SyslogParser`/`AuthLogParser`). It is a small amount of generality
  purchased for one concrete case, on the judgment that a second such
  relationship (e.g. a specialized nginx-JSON-access-log parser
  building on the generic JSON-lines parser) is more likely than not
  to arise as the parser set grows.
- Sampling and full parsing each read the file from the start, rather
  than reusing the sample as the first N lines of the full parse. This
  is a minor inefficiency accepted for simplicity, bounded in practice
  by `SecurityConfig.max_file_size_bytes` (100 MB default).

## Alternatives Considered

**A hardcoded `if/elif` dispatch chain keyed on file extension or a
`--log-format` flag alone** was rejected as the primary mechanism: it cannot
satisfy the specification's auto-detection requirement, and it does not
scale past a handful of formats without becoming exactly the kind of
central bottleneck the plugin architecture exists to avoid. A `--log-format`
override *is* still supported (`ParserFactory.parse_file(...,
forced_format=...)`), but as an explicit escape hatch, not the default
path.

**Confidence-formula tuning as the sole mechanism for specificity**
(e.g. having `AuthLogParser` return `syslog_confidence + epsilon`) was
attempted first and rejected after discovering it fails outright once
the parent's confidence is already at its ceiling of 1.0 - there is no
room left for an additive bonus within a bounded `[0, 1]` score. The
`priority` tie-breaker replaced it as a deliberate mechanism rather than
a numeric workaround.

**A machine-learning or statistical format classifier** (e.g. training a
small classifier on line shape) was considered and rejected as
disproportionate: the built-in formats are well-defined enough that
hand-written regex-based heuristics achieve high accuracy with zero
training data, zero additional dependencies, and fully explainable
detection scores - important for a security tool where an analyst may
need to know *why* a file was classified a certain way.
