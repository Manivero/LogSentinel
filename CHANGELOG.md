# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial project scaffolding: directory layout, packaging (`pyproject.toml`,
  `requirements.txt`), MIT license, changelog, and version file.
- Custom exception hierarchy for every subsystem (`src/core/exceptions.py`).
- Core domain models covering log entries, parse results, rule-based
  detections, the canonical AI analysis schema, cross-log correlation
  context, Ollama metadata, knowledge-base records, performance metrics,
  and the aggregate report (`src/core/models.py`).
- Canonical AI response JSON Schema, semantic versioning, and a
  prompt-ready rendering of the schema (`src/core/schemas.py`).
- Layered configuration system — code defaults < bundled `config/default.yaml`
  < user config file < environment variables (`src/core/config.py`).
- Security and validation utilities: ANSI/control-character stripping
  (terminal-injection defense), safe subprocess execution, path-traversal-safe
  file validation, size/encoding checks, and export-format validation
  (`src/utils/`).
- Structured application logging (Rich console + optional JSON) with
  markup disabled to prevent log-content injection into the terminal
  (`src/utils/logger.py`).
- Bounded-concurrency async batch helper and timeout wrapper
  (`src/utils/concurrency.py`).
- Model-agnostic async Ollama client with streaming and non-streaming
  generation, embeddings (with `/api/embed` → `/api/embeddings` fallback),
  model listing, version check, model pulling, retries with backoff, and
  dependency-injectable HTTP transport for testing (`src/ollama/client.py`).
- Ollama health checking, distinguishing local-binary detection from actual
  server reachability (`src/ollama/health.py`).
- Model selection strategy (explicit → configured default → preference list
  → any installed model), best-effort consent-gated server autostart, and
  installation guidance rendering (`src/ollama/manager.py`).
- Streaming response aggregation with optional live console rendering and
  graceful handling of user interruption (`src/ollama/streaming.py`).
- Parser plugin architecture: `BaseParser` abstract interface with a
  shared template-method `parse()` (validation, sanitization, per-line
  error isolation), a dependency-free `ParserRegistry`, and format-
  detection heuristics with ReDoS-conscious regex design
  (`src/parsing/base_parser.py`, `registry.py`, `heuristics.py`).
- Eight built-in log parsers covering syslog, auth.log (with
  user/source-IP/result extraction), Apache/nginx common and combined
  access logs, nginx error logs, JSON Lines, CSV, and a generic
  best-effort fallback for unrecognized formats (`src/parsing/parsers.py`).
- `ParserFactory`: samples a file, scores every registered parser by
  confidence, selects the best match (with an explicit priority
  tie-breaker for specialized parsers), falls back to the generic parser
  below threshold, and enforces path/size/encoding validation before
  parsing (`src/parsing/factory.py`).
- Test fixtures for every built-in parser plus two malicious-input
  fixtures (ANSI/control-character injection, prompt-injection payload
  corpus) under `tests/fixtures/`.
- `DetectionRule`/`RuleCondition` models with a validator enforcing that
  threshold-based fields are set together or not at all
  (`src/core/models.py`).
- Rule-based detection engine supporting both single-entry rules and
  rate/threshold rules (e.g. "5 failed logins from one IP in 120s"),
  firing once per group to avoid alert-fatigue spam
  (`src/detection/engine.py`).
- Data-driven YAML rule loading with per-rule validation (invalid entries
  are skipped, not fatal) and duplicate-ID protection
  (`src/detection/rules.py`).
- 14 bundled detection rules across authentication, web-attack, and
  network-anomaly categories, including SSH brute force, SQL injection,
  path traversal, XSS, vulnerability-scanner signatures, and port-scan
  detection (`src/detection/rules/*.yaml`).
- Cross-log correlation: per-IP activity profiles, recurring-IP detection
  across files, and a severity-filtered timeline, with a plain-text
  summary renderer for LLM prompt injection (`src/detection/context.py`).
- Prompt-injection defense layer: control-character stripping, length
  capping, boundary-collision neutralization, and random-nonce boundary
  wrapping, plus a non-exhaustive heuristic injection-pattern detector
  used as a logging/analyst-awareness signal rather than a content filter
  (`src/analysis/sanitizer.py`).
- Versioned prompt construction assembling plain-text templates
  (`config/prompts/v1/`) with the canonical JSON schema and sanitized,
  boundary-wrapped log evidence (`src/analysis/prompts.py`).
- Mechanical JSON repair (code-fence stripping, brace-matched object
  extraction that correctly ignores braces inside quoted strings,
  trailing-comma removal) with schema-bounds coercion (severity
  case-normalization, 0-100→0.0-1.0 confidence scaling, over-length
  field/list truncation) and an always-valid degraded fallback for
  unrecoverable responses (`src/analysis/repair.py`).
- Prompt-version-aware, diskcache-backed response caching that degrades
  to a cache-miss (never raises) on any storage error, and never caches
  degraded analysis results (`src/analysis/cache.py`).
- `AIAnalyzer`: ties the above together with `src.ollama.client` into
  `analyze_entry`/`analyze_many`, supporting both streaming and
  non-streaming generation, bounded-concurrency batch analysis, and a
  cache → generate → repair → retry-once → degrade pipeline that never
  raises for AI-side failures (`src/analysis/ai_analyzer.py`).
- Optional, fully local RAG knowledge base: `KnowledgeSource` interface,
  bundled MITRE ATT&CK (10 techniques), OWASP Top 10 (10 categories), and
  Sigma-style detection-concept (6 concepts) reference data in original
  wording, plus a loader for user-supplied organizational knowledge
  directories (`src/knowledge/base.py`, `src/knowledge/sources/`).
- Paragraph-aware text chunking and an Ollama-backed embedding service
  reusing the existing `OllamaClient` rather than a new HTTP client
  (`src/knowledge/embeddings.py`).
- Local, persistent ChromaDB vector store wrapper with analytics
  telemetry explicitly disabled and deliberate read/write error-handling
  asymmetry (queries degrade silently, writes raise clearly)
  (`src/knowledge/vector_store.py`).
- `KnowledgeBase` facade tying sources, embeddings, and the vector store
  into `build_index`/`retrieve_context`/`stats`, remaining fully optional
  and gracefully degrading at every entry point
  (`src/knowledge/retriever.py`).
- Five report formats over a single `AnalysisReport`: SIEM-compatible
  JSON with CEF/LEEF-inspired field names (`src`, `dst`, `spt`, `dpt`,
  `suser`, `shost`, `rt`) and 0-10 numeric severity
  (`src/reporting/json_report.py`); flat CSV reusing the exact same
  event mapping (`src/reporting/csv_report.py`); Markdown with a table of
  contents, emoji severity badges, and collapsible AI-finding details
  (`src/reporting/markdown.py`); a self-contained, offline-safe
  interactive HTML report with zero external references and JS-based
  severity/search filtering, verified with real headless-Chromium
  Playwright tests (`src/reporting/html_report.py`); and Rich console
  output including the required post-run performance metrics table
  (`src/reporting/terminal.py`).
- `MetricsCollector`: context-manager stage timing plus count recording
  for parsing, detection, AI analysis, and reporting, computing derived
  rates (lines/events/tokens per second) once at the end with a
  minimum-duration floor to avoid nonsensical rates from near-zero
  elapsed time (`src/metrics/collector.py`).
- `run_benchmark`: repeated-run timing utility producing min/max/mean/
  median/stdev statistics for the `--benchmark` CLI flag, plus a
  terminal renderer for the results (`src/metrics/benchmark.py`,
  `reporting.terminal.render_benchmark`).
- `main.py`: the CLI entry point (Typer + Rich) wiring every subsystem
  together into `analyze`, `check`, `models`, `knowledge-stats`,
  `cache-clear`, and `cache-stats`. `analyze` runs the full parse →
  detect → correlate → (optional) knowledge retrieval → AI-analyze →
  report pipeline, AI-analyzing only deduplicated entries behind a rule
  match (never every parsed line) with bounded concurrency and per-entry
  knowledge-base queries. Supports `--stream`/`--no-stream`,
  `--knowledge-base`, `--output`/`--format` (json/md/html/csv),
  `--benchmark`, `--model`, `--log-format` (forced parser), `--no-cache`,
  and `--auto-start-ollama`. Verified end-to-end through the actual CLI
  (`typer.testing.CliRunner`) against both a genuinely unreachable
  Ollama (graceful failure with installation guidance) and a mocked-
  healthy one covering the complete pipeline, all four export formats,
  streaming, and cache hit/miss behavior across repeated invocations.

- Formal `pytest` suite (unit and integration) with a shared mock-Ollama
  transport and hermetic fixtures; coverage is enforced at >= 85%.
- `README.md`; architecture decision records `docs/ADR-0001` to
  `ADR-0004`; `Makefile` (install, lint, format, test, test-cov, run,
  docker-*, clean, help).
- `Dockerfile` (multi-stage, non-root), `docker-compose.yml` (Ollama +
  analyzer, with `.env` forwarding via `${VAR:-default}`), `.env.example`.
- GitHub Actions: `lint.yml`, `tests.yml`, and `release.yml` (test gate,
  tag-vs-`VERSION` check, changelog-derived notes, image publish).
- `terminal_safe` helper (`src/utils/security.py`) and per-destination
  escaping in the Markdown and CSV writers; control-character stripping of
  AI output and live-streamed tokens.
- `ParserRegistry.supported_formats()`; `--log-format` is validated against it.
- `VectorStore.chunk_sources()` / `delete()` and stale-chunk removal in
  `KnowledgeBase.build_index`.
- `NoOpProductTelemetry` (`src/knowledge/telemetry.py`) and a direct
  `overrides` dependency.
- A missing `--model` now prints the `ollama pull` command and the list of
  installed models.

- An opt-in suite, `tests/real_ollama/` (`make test-real-ollama`, or
  `pytest -m real_ollama --no-cov`), that runs the client, the pipeline and the
  CLI against a **real `ollama` binary**: a private server per run (own port,
  model directory and `HOME`) with two tiny randomly-initialised toy models
  generated locally by `gguf` (nothing is downloaded). Also a
  `real-ollama.yml` workflow (on demand, and on pull requests touching the
  code that talks to Ollama) that installs a checksum-verified Ollama release.
  Dev extra gains `gguf`.
- `ollama_manager.has_generation_model()` and `canonical_model_name()`.

### Changed
- `logging.level` / `json_logs` / `log_file` from the config are now applied;
  `--log-level` overrides them for a run. The built-in default level is
  `WARNING` (the CLI's previous effective behavior), now validated.
- Application logs are written to stderr instead of stdout.
- `KnowledgeChunk.chunk_id` defaults to the chunk's `source` instead of a
  random UUID.
- `--log-format` accepts only formats that a registered parser produces
  (previously also `windows_event`, `nginx_access`, `unknown`).
- `check` now exits with `1` and prints guidance when no *generation* model is
  installed (embedding-only counts as none), instead of saying "healthy and
  ready". The same guidance fixes the blank line `analyze` printed for an
  embedding-only install.
- A degraded AI result is now reported with a single concise `WARNING` per
  entry (failed attempts are `INFO`; full detail is `DEBUG`) instead of
  multi-line validation dumps at `WARNING`/`ERROR`.
- `--auto-start-ollama` now prints the server's PID and how to stop it, since
  the server keeps running after the command exits.
- `knowledge.chunk_size` is limited to 8000 (the chunk model's own limit).
- The performance table's "Tokens generated" and "Tokens/sec" now use the token
  counts the model server reports (`eval_count`), summed over every attempt,
  and a "Prompt tokens" row is added. Cache hits add no tokens. If a server
  reports no counts, the figures fall back to a rough estimate and are shown
  as `~N (estimated)`. `GenerationStats` (an optional out-parameter of
  `OllamaClient.generate` / `generate_stream`) carries the counts, and
  `AnalysisRecord.prompt_tokens` / `completion_tokens` - fields that existed
  but were never filled - now hold them.

- `ModelInfo` carries the `capabilities` the server reports for each model, and
  `is_embedding_model` uses them when present (name heuristic otherwise).
  `select_embedding_model` now derives its candidates from `models`, as
  `select_model` does, instead of a stored duplicate list.

### Security
- ChromaDB telemetry is disabled *and* its client replaced with a no-op.
  `anonymized_telemetry=False` alone still ran ChromaDB's capture code and
  wrote an anonymous tracking-ID file to `~/.cache/chroma/` (measured: no
  network connection was ever attempted). Verified with a socket guard and a
  redirected home directory; see `src/knowledge/telemetry.py`.
- CSV export defangs cells that begin with `=`, `+`, `-`, `@`, tab or CR
  (CWE-1236, spreadsheet formula injection).
- Markdown export escapes raw HTML, links, images and code-span breakouts
  from log- and AI-derived text, and keeps tables intact.
- Terminal output escapes Rich markup and strips escape sequences and
  carriage returns from log-, AI-, filename- and server-derived strings.
- AI output is stripped of control characters at the single validation
  boundary.

### Fixed
- `OllamaClient._post_with_retries` now correctly catches the `httpx`
  exceptions needed to trigger its own retry logic (previously never
  caught them at all).
- `AuthLogParser` no longer silently loses to its parent `SyslogParser`
  during format detection when both report the same confidence; resolved
  with an explicit priority tie-breaker rather than a numeric confidence
  bonus (which broke once confidence hit its 1.0 ceiling).
- `AuthLogParser` now correctly extracts `user`/`source_ip` from sshd's
  `"Invalid user X from Y"` phrasing (previously only matched phrasings
  containing the word "for").
- Every parser now produces timezone-aware `LogEntry.timestamp` values
  (explicit UTC assumption where the source format has no offset), fixing
  a `TypeError` when sorting/comparing entries parsed from different log
  formats together.
- `analysis.prompts._build_evidence_text` no longer renders structured
  fields as `"user: root"`, which collided with the sanitizer's own
  `fake_role_marker` injection heuristic and produced a false-positive
  injection indicator on nearly every entry with a `user` field; switched
  to `field=value` formatting throughout.
- `DetectionRule.name`/`category`/`description` are now stripped of
  incidental whitespace at the model boundary, fixing trailing newlines
  from YAML `>` folded block scalars that were leaking into every rule
  description shown in every report format.
- `html_report.py`'s finding-card search index now includes
  `LogEntry.process`, fixing searches like `"sshd"` or `"sudo"` that
  previously matched nothing despite being exactly what a user would
  expect to search for — caught by an interactive Playwright test, not
  static inspection of the generated markup.
- `MetricsCollector` no longer reports rates (events/sec, tokens/sec) in
  the millions when a stage's measured duration is near-zero (e.g. an
  AI-analysis stage that was entirely cache hits); rate calculation now
  requires a minimum duration floor before dividing.

[Unreleased]: https://github.com/your-username/ai-log-analyzer/compare/v0.1.0...HEAD
- Rich markup in log text no longer crashes the terminal report
  (`MarkupError`), and bracketed evidence such as `[client 1.2.3.4]` is no
  longer silently swallowed.
- `--format xml` now reports a clean usage error instead of a traceback.
- The knowledge index no longer grows by a full copy of every chunk on each
  run (26 -> 52 -> 78 chunks over three runs, with duplicate passages in
  retrieval), and chunks of deleted or shortened files are removed; an index
  created by the old behavior heals on its first run.
- `.gitignore` no longer excludes the `.log` test fixtures (5 of 9 were
  silently dropped, which would have failed every fresh clone and CI run).
- The test suite no longer depends on whether Ollama is running locally, on
  `AI_LOG_ANALYZER_*` variables in the environment, or on terminal width.
- `docker-compose.yml` now honors `.env`; the Dockerfile no longer installs
  an unused `curl`.
- ADR-0002 named the wrong flag (`--format` for `--log-format`); ADR-0003's
  claims about idempotent indexing and telemetry were corrected (see its
  revision history).
- **`--auto-start-ollama` started a server that died with the CLI.** It was
  launched through asyncio's subprocess API, which kills a still-running child
  when the interpreter exits, contradicting the documented "detached
  background service". It now uses a detached `Popen`; a process that exits
  at once fails fast, and one that never becomes reachable is stopped.
- **Model names were compared as exact strings.** A real server reports
  `llama3.2:latest`, so `--model llama3.2`, `ollama.default_model`, the
  embedding model and the tag-less default preference list (`llama3.2`,
  `mistral`, `gemma3`) never matched an installed model. A bare name now means
  `:latest`, as in Ollama.
- **The degraded-result path crashed on a real model's output.** Its
  explanation embedded the full pydantic error dump, overflowing the
  2000-character `detailed_analysis` limit, so a model that could not produce
  the schema raised a `ValidationError` and aborted the whole run. The result
  is now bounded by construction, failure reasons are one short line, and
  exception details are truncated.
- `knowledge.chunk_size` above 8000 crashed indexing with a `ValidationError`;
  it is now rejected at config load and clamped in the source.
- `check` reported "healthy and ready" with no generation model installed.
- **Embedding models without "embed" in their name were treated as generation
  models.** Classification was name-only, so a model such as `all-minilm` or
  `bge-m3` was offered to the analyzer (and chosen by the any-model fallback),
  and `check` reported "healthy and ready" with only such a model installed.
  The server's reported capabilities are now authoritative.
- **Token metrics were fiction.** "Tokens generated" and "Tokens/sec" were
  `len(result text) // 4`, shown as exact, on the mistaken premise (written into
  two docstrings) that Ollama reports no token counts. For a degraded result it
  was the length of the placeholder sentence, and cache hits were counted as
  generated. Ollama reports exact counts; they are now used.
- The opt-in `tests/real_ollama` package no longer breaks collection of the
  ordinary test suite when `gguf` is not installed (it skips instead).
