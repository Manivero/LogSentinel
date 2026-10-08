# ADR-0004: Ollama Client Design (Streaming, Retries, Model-Agnostic)

## Status

Accepted

## Context

Every AI-facing feature in this project - analysis, embeddings, model
listing, health checks - ultimately goes through one HTTP boundary: the
local Ollama server. The specification requires this boundary to be
model-agnostic (no model name ever hardcoded), to support both streaming
and non-streaming generation, to handle a server that may not be
running or may not have the requested model installed, and - since
Ollama's own API has evolved across versions (e.g. the embeddings
endpoint) - to remain compatible with more than one server version
without configuration.

A project-wide constraint from ADR-0001 also applies here more than
anywhere else: this is the one boundary that talks to a live process
outside the Python program, and the project could not have been
developed or tested without a way to exercise that boundary
deterministically, since no CI environment (and, for long stretches of
this project's own development, no sandbox) had a real Ollama server
available.

## Decision

**A single `OllamaClient` class wraps every endpoint used anywhere in
the codebase** (`/api/generate`, `/api/tags`, `/api/version`,
`/api/embed` with `/api/embeddings` fallback, `/api/pull`), built on
`httpx.AsyncClient`. No other module constructs its own HTTP client to
talk to Ollama - `src.ollama.health.check_health`,
`src.knowledge.embeddings.EmbeddingService`, and
`src.analysis.ai_analyzer.AIAnalyzer` all go through this one class, so
a fix to retry logic, timeout handling, or error translation applies
everywhere at once.

**The client accepts an optional `transport: httpx.AsyncBaseTransport`
at construction, defaulting to `None` (real networking).** Every
HTTP-issuing method funnels through a single private method,
`_new_client()`, that is the sole place `httpx.AsyncClient` gets
constructed. This is what makes
`unittest.mock.patch.object(OllamaClient, "_new_client", ...)`
sufficient to redirect *every* Ollama interaction in a test - including
ones several layers removed, like the full CLI pipeline exercised
through `typer.testing.CliRunner` - to a mock transport, without
touching production code.

**A model name is always a required argument, never a default.** No
method signature anywhere in the client has a model name with a
fallback value; model selection (`src.ollama.manager.select_model`) is
entirely the caller's responsibility, informed by what
`OllamaClient.list_models()` reports is actually installed.

**Retries apply to transient failures, never to a missing model.**
`ModelNotFoundError` is raised and re-raised immediately without
consuming a retry attempt, since retrying cannot make an uninstalled
model appear. Connection and timeout errors retry up to
`OllamaConfig.max_retries` times with linear backoff.

**Embeddings try the current endpoint first, falling back to the legacy
one on any failure.** `/api/embed` (batch-capable, `input`/`embeddings`
fields) is attempted first; any `OllamaError` from that attempt falls
through to `/api/embeddings` (`prompt`/`embedding` fields) rather than
failing outright, so the client works unmodified against older Ollama
server versions.

**Streaming and non-streaming share the same downstream repair and
caching logic.** `AIAnalyzer._generate` branches on
`AnalyzerSettings.stream` but converges on a plain string either way -
`src.ollama.streaming.consume_stream` aggregates a token stream into
that same string shape, so JSON repair, caching, and metrics collection
never need to know which mode produced their input.

## Consequences

**Positive:**
- The full analysis pipeline, including the CLI itself, is tested
  end-to-end against a scripted mock Ollama server (retry-then-succeed,
  both-attempts-fail degradation, cache hit/miss across repeated CLI
  invocations, streaming) with zero production code paths that exist
  only for testing.
- A future Ollama server version that renames or removes an endpoint
  again (as happened between `/api/embeddings` and `/api/embed`) can be
  supported the same way: try the new shape, fall back to the old one on
  failure, in one function.

**Negative / trade-offs:**
- The fallback-on-any-`OllamaError` behavior in `embed()` means a
  transient network failure on `/api/embed` triggers a second attempt
  against `/api/embeddings` rather than immediately surfacing the
  original error. This is deliberate (a 404 for "endpoint doesn't exist
  on an older server" and a 404 for "model not found" are not always
  distinguishable from the error message alone) but does mean a
  best-effort double-attempt is possible in edge cases.
- `_new_client()` being the sole test seam means any future method that
  constructs an `httpx.AsyncClient` directly (bypassing `_new_client`)
  would silently escape test coverage via the standard patching
  approach. This is mitigated by there being exactly one such method
  today (`pull_model`, which uses an unbounded timeout for large model
  downloads and is documented as the exception) and by code review
  discipline rather than a structural guarantee.

## Alternatives Considered

**The official `ollama-python` client library** was considered and
rejected in favor of a hand-rolled `httpx`-based client. The project's
security-first, minimal-dependency-surface philosophy (ADR-0001) argued
for owning this boundary directly, and dependency injection of the
transport - the mechanism this project's entire test strategy depends on
- is not something a third-party client's public API can be assumed to
support.

**A synchronous client** was rejected because the rest of the pipeline
(AI analysis, knowledge retrieval) is `asyncio`-based throughout, and
`AIAnalyzer.analyze_many`'s bounded-concurrency batch analysis
(`src.utils.concurrency.bounded_gather`) requires an async client to be
useful at all.

**Constructing one long-lived `httpx.AsyncClient` per `OllamaClient`
instance**, reused across calls, was considered for its
connection-pooling benefit and rejected for this project's scale:
analysis runs are short-lived CLI invocations, not a long-running server
process, so the overhead of a short-lived client per call is negligible
next to the simplicity of never having to manage the lifecycle of a
shared client across concurrent `asyncio` tasks.
