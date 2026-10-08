# ADR-0001: Project Architecture and Technology Choices

## Status

Accepted

## Context

AI Log Analyzer needed an architecture that could support a large number
of subsystems (parsing, rule-based detection, AI analysis, an optional
RAG knowledge layer, five report formats, a CLI) while satisfying three
constraints that cut across all of them:

1. **100% local and offline.** No subsystem may assume network access to
   anything other than a local Ollama instance. This affects dependency
   choices (e.g. no vector-store SDK that phones home), report formats
   (the HTML report must be a single self-contained file), and testing
   strategy (every external boundary needs to be mockable).
2. **Security-first.** Every subsystem receives untrusted input (the log
   files being analyzed) at some point. A log line can reach the parser,
   the detection engine, and — most sensitively — an LLM prompt. The
   architecture needed a consistent answer to "who is responsible for
   sanitizing this, and when."
3. **Buildable incrementally, over many sessions, without regressions.**
   The project is large enough that no single session could hold the
   whole implementation in working memory. Each module needed to be
   independently testable and its public interface documented well
   enough that a later session (or a different contributor) could build
   on it without re-reading its implementation.

## Decision

**Layered package structure with one-directional dependencies.**
`src/core` (config, models, exceptions, schemas) depends on nothing else
in `src`. `src/utils` depends only on `core`. `src/ollama` and
`src/parsing` depend on `core` + `utils`. `src/detection` additionally
depends on `parsing` (it consumes `LogEntry` objects). `src/analysis` and
`src/knowledge` additionally depend on `ollama`. `src/reporting` and
`src/metrics` are presentation/instrumentation layers that depend on
`core` + `utils` (and, narrowly, `reporting` on `metrics`, for rendering
benchmark results — never the reverse). `main.py` is the only module
permitted to import from every package, since its entire job is
orchestration.

**Every Pydantic model lives in `src/core/models.py`.** Rather than
letting each subsystem define its own data shapes, `core/models.py` is
the single source of truth for `LogEntry`, `DetectionRule`,
`AIAnalysisResult`, `AnalysisReport`, and everything in between. This
keeps JSON contracts consistent across the parsing to detection to
analysis to reporting pipeline and makes `Model.model_json_schema()` a
reliable source of documentation. `src/core/schemas.py` adds *metadata*
about one specific model (`AIAnalysisResult`) - version, a prompt-ready
rendering - without defining a competing model.

**Graceful degradation over exceptions for expected runtime
conditions.** Ollama not running, a model missing, a knowledge base
misconfigured, a single log line failing to parse, a cache directory
being unwritable - none of these abort the run. Each produces a status
object, a logged warning, or a documented fallback. Hard exceptions
(`AILogAnalyzerError` and its subclasses) are reserved for programmer
errors and genuinely unexpected failures, and every subsystem has its
own exception base class so callers can catch at whatever granularity
they need.

**Dependency injection at every external boundary, for testability.**
`OllamaClient` accepts an optional `httpx.AsyncBaseTransport`;
`ParserFactory` accepts an optional `ParserRegistry`; `AIAnalyzer`
accepts an optional `ResponseCache`. This is what made it possible to
test the *entire* pipeline - including the CLI itself - against a mocked
Ollama server without a single line of production code branching on
"are we in a test."

**No dependency beyond what the spec explicitly calls for.** No
templating engine (Jinja2) for report generation - plain f-strings and
`string.Template` instead. No `json-repair`-style third-party library -
a hand-rolled repair pipeline instead. Every third-party dependency that
*is* used was checked for surprising defaults before being trusted (see
ADR-0003 for the concrete example: ChromaDB's telemetry).

## Consequences

**Positive:**
- A change to a shared shape (e.g. adding a field to `LogEntry`) happens
  in exactly one place and is immediately visible to every consumer via
  `mypy --strict`.
- Every subsystem can be, and was, tested in complete isolation before
  any integration work began, which meant `main.py` was mostly wiring,
  not debugging, when it was finally written.
- The dependency graph is simple enough to state in one paragraph (see
  above), which matters for a project intended to be read by someone
  other than its author.

**Negative / trade-offs:**
- `core/models.py` is a large file (by line count) because it is the
  single source of truth for every shape in the system. This was judged
  preferable to splitting models by subsystem and accepting the
  cross-import complexity that would require.
- The one-directional dependency rule occasionally required a small
  design compromise - e.g. `AnalysisRecord.related_detection_ids` is
  populated by `main.py` after the fact via `model_copy(update=...)`,
  rather than `AIAnalyzer` reaching into `src.detection` to know about
  detection IDs directly. This was the correct trade-off (see ADR-0002's
  discussion of specificity vs. generality for a related example) but it
  does mean detection/analysis linkage is an orchestration-layer
  concern, not something either subsystem enforces on its own.

## Alternatives Considered

**A flatter, less-layered structure** (e.g. everything under a single
`src/` namespace with no subpackage dependency discipline) was rejected
because the project's own scope - 19 planned subsystems - made
"everything can import everything" a near-guarantee of circular imports
and unclear ownership within the first few sessions, not a theoretical
risk.

**A web-first architecture** (FastAPI as the primary interface, CLI as a
thin wrapper) was rejected because the primary documented usage in the
original specification is CLI-driven (`python main.py analyze ...`), and
a local, offline security tool's most natural interface is a terminal,
not a browser. FastAPI remains an optional, explicitly-scoped addition
(`pyproject.toml`'s `api` extra) rather than the architectural spine.

**Per-subsystem Pydantic models** (each package defining its own
`LogEntry`-equivalent and converting at package boundaries) was
considered and rejected: it would have added a conversion layer at every
subsystem boundary for no benefit, since every subsystem in this project
ultimately needs the *same* facts about a log entry.
