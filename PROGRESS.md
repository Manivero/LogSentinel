# Implementation Progress Log

This file is the source of truth for what has been built, what conventions
were established, and what to build next. Update it at the end of every
module (or batch of modules) so work can resume correctly across sessions.

Legend: `[x]` complete and self-reviewed · `[~]` in progress · `[ ]` pending

## High-level checklist

- [x] Project skeleton (config, models, exceptions)
- [x] Security utilities (sanitizer, validators)
- [x] Ollama client and manager
- [x] Log parser base and registry
- [x] Built-in parsers
- [x] Detection rules system
- [x] Cross-log context engine
- [x] Prompt templates (versioned)
- [x] AI analyzer with JSON repair
- [x] Response caching
- [x] Knowledge base (RAG)
- [x] Report generators
- [x] Performance metrics
- [x] CLI interface
- [x] Docker setup (written and statically checked; **never built** — no Docker here)
- [x] CI/CD workflows (validated locally; **never run on GitHub**)
- [x] Tests (formal pytest suite, hermetic; ~90% coverage)
- [x] Documentation (README, four ADRs, CHANGELOG)
- [x] Makefile
- [x] LICENSE

## File-level detail

### `src/core/` — foundation layer (no dependency on any other `src` package)
- [x] `exceptions.py` — full exception hierarchy, one base per subsystem
- [x] `models.py` — **single source of truth** for every Pydantic model
- [x] `schemas.py` — canonical AI response schema, version, prompt rendering
- [x] `config.py` — layered config loader (defaults < YAML < env vars)

### `src/utils/` — cross-cutting (depends only on `core`)
- [x] `logger.py` — Rich console logging, optional JSON logs
- [x] `security.py` — ANSI/control-char stripping, safe subprocess, IP validation
- [x] `validators.py` — path/size/encoding/format validation
- [x] `concurrency.py` — bounded-concurrency gather, timeout wrapper

### `src/ollama/` — depends on `core` + `utils`
- [x] `client.py` — async client, streaming, retries, injectable transport
- [x] `health.py` — binary detection + server reachability, built on `client.py`
- [x] `manager.py` — model selection strategy, consent-gated autostart
- [x] `streaming.py` — stream aggregation, live render, graceful interruption

### `src/parsing/` — depends on `core` + `utils`
- [x] `base_parser.py` — `BaseParser` ABC, template-method `parse()`
- [x] `heuristics.py` — pattern-matching helpers (confidence scoring, IP/timestamp extraction)
- [x] `registry.py` — `ParserRegistry`, `@register_parser` decorator
- [x] `parsers.py` — 8 built-in parsers: syslog, auth_log, apache_common,
      apache_combined, nginx_error, json_lines, csv, generic (fallback)
- [x] `factory.py` — `ParserFactory`: sampling, confidence ranking, validation, parsing

### `src/detection/` — depends on `core`, `utils`, `parsing`
- [x] `rules.py` — YAML rule loading, per-rule validation (bad entries
      skipped, not fatal), duplicate-ID protection, category filtering
- [x] `engine.py` — simple + threshold (rate-based) rule evaluation,
      fires once per group per threshold rule (no alert-fatigue spam)
- [x] `context.py` — cross-log correlation: `CrossLogContext` with
      per-IP activity, recurring-IP detection, severity-filtered timeline
- [x] `rules/auth.yaml` (5 rules), `rules/web.yaml` (6 rules),
      `rules/network.yaml` (3 rules) — 14 bundled rules total

### `src/analysis/` — depends on `core`, `utils`, `ollama`
- [x] `sanitizer.py` — injection defense: control-char stripping, length
      capping, boundary-collision neutralization, random-nonce wrapping,
      heuristic injection-pattern detection (signal, not a filter)
- [x] `prompts.py` — assembles `config/prompts/<version>/*.txt` templates
      with the canonical schema block and sanitized evidence
- [x] `repair.py` — mechanical JSON repair (code fences, brace-matched
      extraction respecting quoted strings, trailing commas) +
      bounds-coercion (severity case, 0-100→0.0-1.0 confidence,
      over-length truncation) + a safe always-valid degraded fallback
- [x] `cache.py` — diskcache-backed, key = hash(entry + model + prompt
      version + knowledge version), degrades to cache-miss on any
      storage error rather than raising
- [x] `ai_analyzer.py` — `AIAnalyzer.analyze_entry`/`analyze_many`: cache
      check → generate (streaming or not) → repair → retry once on
      repair failure → degrade (never raise) → cache only non-degraded
      results
- [x] `config/prompts/v1/system_prompt.txt`, `user_template.txt` —
      prompt text as versioned plain-text files, not Python string
      literals

### `src/knowledge/` — depends on `core`, `utils`, `ollama` (optional layer)
- [x] `base.py` — `KnowledgeSource` ABC every loader implements
- [x] `sources/mitre_attack.py`, `owasp.py`, `sigma_rules.py` — bundled,
      original-text reference data (10 + 10 + 6 chunks) loaded from
      `sources/data/*.yaml`, never reproducing upstream text verbatim
- [x] `sources/custom_directory.py` — loads a user-configured directory
      of `.txt`/`.md` organizational knowledge
- [x] `embeddings.py` — paragraph-aware `chunk_text` + `EmbeddingService`
      (reuses `OllamaClient.embed`, no new HTTP client)
- [x] `vector_store.py` — ChromaDB wrapper; **telemetry explicitly
      disabled** (verified `anonymized_telemetry` defaults to `True` via
      PostHog before writing any code — see convention #17)
- [x] `retriever.py` — `KnowledgeBase` facade: `build_index`,
      `retrieve_context` (returns `None` on anything short of a
      confident match), `stats`

### `src/reporting/` — depends on `core`, `utils` (pure presentation layer)
- [x] `json_report.py` — SIEM-compatible export; defines
      `build_siem_events`, the single source of truth for how detections
      and AI analyses flatten into CEF/LEEF-inspired events, reused
      by `csv_report.py`
- [x] `csv_report.py` — same events as JSON, fixed column order, list
      fields joined with `"; "`
- [x] `markdown.py` — TOC, emoji severity badges (no external image
      dependency), collapsible `<details>` sections for AI findings
- [x] `html_report.py` — single self-contained file, inline CSS/JS, no
      CDN references; server-rendered cards with `data-*` attributes,
      JS only toggles visibility (never re-renders from JSON) —
      **verified interactively with real Playwright/Chromium**, not
      just "the Python didn't crash" (see convention #21)
- [x] `terminal.py` — Rich console summary + the required post-run
      performance metrics table

### `src/metrics/` — depends on `core`, `analysis.cache`
- [x] `collector.py` — `MetricsCollector`: context-manager stage timing +
      `record_*` calls, rates computed once in `finalize()` with a
      minimum-duration floor to avoid nonsensical rates from near-zero
      elapsed time (see convention #25)
- [x] `benchmark.py` — `run_benchmark`: repeated-run timing with
      min/max/mean/median/stdev

### `main.py` — depends on every `src` package (the integration point)
- [x] `analyze` — full pipeline: parse → detect → correlate → (optional)
      index/query knowledge base → AI-analyze only flagged, deduplicated
      entries with bounded concurrency → assemble report → write
      requested formats → always show terminal summary + metrics
- [x] `check`, `models` — Ollama environment/model introspection
- [x] `knowledge-stats`, `cache-clear`, `cache-stats` — subsystem
      introspection/management, no Ollama required
- [x] `--benchmark` — repeated full-pipeline runs via `metrics.benchmark`
- [x] `--stream`/`--no-stream`, `--no-cache`, `--knowledge-base`,
      `--model`, `--log-format`, `--output`/`--format`,
      `--auto-start-ollama` — all wired and tested
- [x] **Verified through the actual CLI**, not just by calling internal
      functions directly: `typer.testing.CliRunner` end-to-end, with
      `OllamaClient._new_client` patched at the class level (the single
      choke point for every HTTP client `OllamaClient` creates) so a
      mocked Ollama serves `/api/version`, `/api/tags`, and
      `/api/generate` — no application code changed to make this
      possible (see convention #27)

### Remaining work (everything here needs something this sandbox lacks)
See "Next steps" at the end of this file. Nothing in the original completion
criteria is unwritten; what remains is *verification against real systems*:
a real Ollama with real models, a real `docker build`, and a real GitHub
Actions run.

### Test fixtures already in place (`tests/fixtures/`)
- `sample_logs/`: `auth.log`, `syslog`, `access.log`, `error.log`,
  `app.jsonl`, `events.csv`, `unrecognized.txt` — one per built-in parser,
  plus a fallback case. Reused by the future `tests/unit/test_parser.py`.
- `malicious_logs/`: `control_char_injection.log` (real ANSI/control
  bytes for terminal-injection testing), `prompt_injection_attempts.log`
  (standard prompt-injection payload corpus, for the future
  `src.analysis.sanitizer` tests). Both already verified to parse as
  inert text with control bytes neutralized before pattern matching.

## Conventions established so far (read this before continuing)

1. **Model centralization**: *every* Pydantic model lives in
   `src/core/models.py`. Other modules import from there rather than
   defining competing/duplicate models. `src/core/schemas.py` only adds
   schema *metadata* (version, prompt rendering) on top of
   `models.AIAnalysisResult` — it does not define its own model.
2. **Dependency direction** (no cycles): `core` → (nothing in `src`).
   `utils` → `core`. `ollama`, `parsing` → `core`, `utils`. Every later
   package may depend on any earlier one, never the reverse. See
   ADR-0001 (to be written).
3. **Exceptions**: every subsystem has a base exception in
   `core/exceptions.py` (e.g. `OllamaError`, `ParsingError`,
   `AnalysisError`, `KnowledgeBaseError`, `ReportGenerationError`,
   `SecurityValidationError`). Catch the base class when subsystem-level
   granularity is enough; catch a specific subclass when behavior differs
   (e.g. `ModelNotFoundError` is never retried, unlike connection errors).
4. **Graceful degradation over exceptions** for expected runtime
   conditions: Ollama not running, a model missing, a knowledge base
   misconfigured, a single log line failing to parse — these produce a
   status object or a logged warning + fallback, not a crash. Hard
   exceptions are reserved for programmer errors and genuinely unexpected
   failures. `BaseParser.parse()` isolates per-line failures the same way
   Ollama health-checking isolates connection failures.
5. **Ollama is never assumed present.** `src.ollama.health.check_health`
   never raises — it always returns an `OllamaHealthStatus` with
   `errors` populated. `OllamaHealthStatus.is_healthy` only requires
   `server_running` (not `installed`), since Ollama may run in a separate
   Docker container with no local binary.
6. **Testability**: `OllamaClient` accepts an optional
   `transport: httpx.AsyncBaseTransport` so tests can inject
   `httpx.MockTransport` without touching the network. `ParserFactory`
   accepts an optional `registry: ParserRegistry` for the same reason
   (test with an isolated set of parsers). Prefer this injectable-
   dependency pattern for any future module with an external boundary.
7. **Security layering**: `utils.security` = generic, content-agnostic
   defenses (control chars, ANSI escapes, safe subprocess, IP validation).
   `utils.validators` = structural input validation (paths, size,
   encoding). `parsing.heuristics` = format-detection pattern matching
   (not security per se, but written with the same ReDoS-avoidance
   discipline: no nested/overlapping quantifiers, always applied *after*
   line-length capping). `analysis.sanitizer` (not yet built) = LLM-
   prompt-specific defenses (injection-pattern detection, data-marker
   wrapping) and will build on `utils.security.strip_control_characters`,
   not duplicate it.
8. **Config precedence**: code defaults < `config/default.yaml` <
   `--config <file>.yaml` < `AI_LOG_ANALYZER_*` environment variables <
   CLI flags (CLI flags are applied by `main.py`, not `config.py`, once it
   exists). Env var names are declared in `config._ENV_OVERRIDES`. Config
   is organized into sections mirroring subsystems (`OllamaConfig`,
   `SecurityConfig`, `CacheConfig`, `KnowledgeConfig`, `ParsingConfig`,
   `DetectionConfig`, `LoggingConfig`, `AnalysisConfig`) — note
   `ParsingConfig` (format *detection* tuning) is deliberately separate
   from `DetectionConfig` (security *threat* detection rules), since
   "detection" means two different things in this codebase.
9. **Parser plugin pattern**: a parser is a `BaseParser` subclass
   decorated with `@register_parser`; the factory instantiates a *fresh*
   instance per file, so per-file mutable state on `self` (e.g.
   `CSVParser._header`) is always safe. When a specialized parser can
   report the same confidence as a more generic parent it builds on
   (e.g. `AuthLogParser` vs `SyslogParser`), use the `priority: ClassVar`
   tie-breaker rather than trying to numerically out-score the parent —
   confidence is capped at 1.0 so a "+bonus" approach silently breaks
   once the parent is already maxed out (this was a real bug, caught and
   fixed during this session).
10. **All `LogEntry.timestamp` values are timezone-aware, always.**
    Formats with an explicit offset (`%z`) are trusted as-is; formats
    without one (RFC 3164 syslog, nginx error log, bare `%Y-%m-%d
    %H:%M:%S`) explicitly assume UTC via `.replace(tzinfo=UTC)`. This is
    load-bearing: mixing naive and aware datetimes raises `TypeError` the
    instant anything sorts or compares them, which is exactly what
    `DetectionEngine.evaluate()`'s threshold-window logic and
    `context.build_context`'s timeline do across every file in a run.
    Confirmed as a real bug (not just theoretical) before the detection
    engine was built on top of it — see "Verification performed" below.
11. **Detection rules are 100% data-driven YAML**, loaded by
    `detection.rules`, never hardcoded Python per rule. A rule is either
    *simple* (matches one entry via `conditions` + `condition_logic`) or
    *threshold* (`threshold_count`/`threshold_window_seconds`/
    `threshold_group_by` — rate-based, e.g. brute force), never both;
    `DetectionRule` enforces that pairing at validation time. Threshold
    rules fire exactly once per group (not once per subsequent matching
    event) to avoid alert-fatigue spam — verified in
    `test_detection_package.py`.
12. **Cache key formula** (implemented in `analysis/cache.py`, matches
    original spec exactly): `hash(log_entry_text + model_name +
    prompt_version + knowledge_version)`. Degraded results are **never**
    cached (a transient model hiccup shouldn't permanently poison the
    cache for that entry) — verified explicitly in
    `test_ai_analyzer.py`.
13. **No templating engine dependency.** Markdown/HTML/CSV reports will
    be hand-built with f-strings/`string.Template`, not Jinja2 — keeps
    the dependency surface (and therefore the supply-chain attack
    surface) minimal, consistent with the security-first philosophy.
    Prompt templates use the same `string.Template` approach.
14. **Prompt-injection defense is layered, not filter-based**:
    boundary-wrapping with a fresh random nonce per call (so a
    wrapper-escape attempt can't predict the exact closing tag) is the
    *primary* defense, backed by an explicit system-prompt instruction.
    Heuristic pattern detection (`sanitizer.detect_injection_indicators`)
    is a *secondary signal* for logging/analyst awareness — it's
    deliberately not exhaustive and never blocks or rewrites content on
    its own, since perfect detection isn't achievable and false
    confidence in a pattern list is worse than an honest "this helps,
    it isn't complete."
15. **Own-formatting-vs-own-detector collisions are a real risk class.**
    `prompts._build_evidence_text` originally rendered structured fields
    as `"user: root"`, which is *exactly* the shape
    `sanitizer`'s own `fake_role_marker` heuristic looks for — the
    tool's own formatting was tripping its own injection detector on
    every entry with a `user` field. Fixed by switching structured-field
    rendering to `field=value` (no bare `word:` prefixes). Caught by a
    full false-positive sweep across every benign fixture, not by
    inspection — worth re-running that sweep after any change to either
    `_build_evidence_text` or `_INJECTION_PATTERNS`.
16. **AI analysis targets flagged entries, not every line.**
    `AIAnalyzer` has no opinion on which `LogEntry` objects are "worth"
    analyzing — that's the caller's job. The intended pipeline (to be
    wired up in `main.py`) is: parse → detect (cheap, rule-based,
    everything) → AI-analyze only the entries behind a `DetectionMatch`
    (expensive, LLM-based, filtered) → report. Running the LLM over
    every parsed line regardless of relevance would be both wasteful and
    slow.
17. **Third-party telemetry is a real, non-obvious risk — verify, don't
    assume.** ChromaDB's `anonymized_telemetry` defaults to `True`
    (routed through PostHog); this was caught by installing the package
    and inspecting `chromadb.config.Settings()`'s actual defaults
    *before* writing `vector_store.py`, not by reading docs or assuming
    good defaults. Explicitly passing
    `Settings(anonymized_telemetry=False)` at client construction is
    load-bearing for the "no telemetry" project guarantee — any future
    dependency that talks to a persistent store, cache, or SDK should
    get the same check before being trusted by default.
18. **`KnowledgeBase` (the RAG facade) never lets an entry point fail.**
    `enabled` is computed from three independent conditions (config
    enabled, embedding model available, vector store initialized
    successfully) collapsing to one boolean; every public method
    (`build_index`, `retrieve_context`, `stats`) checks it first and
    returns an empty/`None`/zeroed result rather than raising. This
    mirrors `ResponseCache`'s degrade-don't-raise pattern exactly —
    optional infrastructure should fail the same way everywhere in this
    codebase, not each in its own bespoke style.
19. **Read/write asymmetry at storage boundaries.** Both `ResponseCache`
    and `VectorStore` raise clearly on write failures (`set`/`upsert`)
    but degrade silently on read failures (`get`/`query`) — a failed
    write during an explicit indexing/caching step is worth surfacing to
    whoever triggered it, while a failed read during live analysis
    should never be the reason a whole run aborts. Apply this same
    asymmetry to any future storage-backed module rather than picking
    one behavior for both directions.
20. **Testing retrieval without a real embedding model**: mock the
    `/api/embed` endpoint to return a *deterministic* vector derived
    from keyword presence in the input text (see
    `test_knowledge_base.py`'s `deterministic_embedding_handler`) rather
    than a random one — this makes retrieval *ordering* assertable
    (`"brute force" query -> T1110 ranks first`) without needing real
    semantic embeddings, while still exercising the actual
    `VectorStore`/ChromaDB cosine-similarity math for real.
21. **One event model, multiple serializations.**
    `json_report.build_siem_events` is the single source of truth for
    how a detection or AI analysis flattens into a CEF/LEEF-inspired
    event dict; `csv_report.py` imports and reuses it rather than
    re-deriving the same field mapping. Any future export format that
    needs "one row per event" (not full-document formats like Markdown/
    HTML, which have their own section-based structure) should do the
    same rather than hand-rolling another mapping.
22. **Generated HTML must be genuinely offline-safe, not just
    "no `<script src>`."** `html_report.py` has zero external
    references of any kind (fonts, CDN JS/CSS, images) — this is a
    downloaded artifact that may be opened on an air-gapped machine, a
    stricter bar than the chat UI's artifact conventions elsewhere
    (which do permit CDN imports). Every finding renders server-side
    with `data-severity`/`data-search` attributes; the inline JS only
    ever toggles `display`, it never re-renders from a JSON blob — keep
    that pattern for any future interactive report feature rather than
    introducing client-side templating.
23. **"It didn't crash" is not the same as "it works" for anything with
    a JS runtime.** `html_report.py`'s filter/search interactivity is
    verified with a real headless Chromium via Playwright
    (`test_html_report_interactive.py`), not just by checking the
    generated markup contains expected strings. That test caught a real
    gap: the search index excluded `entry.process`, so searching
    `"sshd"` silently matched nothing even though a user would
    reasonably expect it to (fixed by including `process` in both card
    types' `data-search` text). Playwright works in this sandbox via
    `playwright install chromium` (no `--with-deps`, which fails on a
    blocked apt domain) — browser binary download succeeds even though
    the sandbox network allowlist doesn't obviously include it.
24. **Free-text model fields need whitespace normalization at the
    boundary, once.** YAML `>` folded block scalars (used for readable
    multi-line rule descriptions) leave a trailing newline;
    `DetectionRule` now strips `name`/`category`/`description` via a
    field validator so every consumer (reporting, prompts, CLI) gets
    clean text automatically rather than each needing its own `.strip()`
    call. Apply the same pattern (validator at the model boundary, not
    scattered call-site fixes) to any future free-text field sourced
    from YAML/config.
25. **Rates need a minimum-duration floor, not just a zero check.**
    `MetricsCollector.finalize()` only computes a rate
    (lines/events/tokens per second) when the stage's measured duration
    clears `_MIN_DURATION_FOR_RATE` (0.01s) — `duration > 0` isn't a
    strong enough guard, since a near-instantaneous stage (e.g. an
    AI-analysis stage that was entirely cache hits) can have a
    real-but-tiny positive duration and produce a rate in the millions,
    which is technically-correct arithmetic but a misleading number to
    show anyone.
26. **`reporting` may depend on `metrics` (one direction only).**
    `terminal.render_benchmark` takes a `metrics.benchmark.BenchmarkResult`
    directly — reporting renders "things worth showing the user," and a
    benchmark result is one of those things, same as `PerformanceMetrics`
    from `core.models`. `metrics` does not and must not import anything
    from `reporting`.
27. **Testing a full CLI pipeline without a real Ollama server**: patch
    `OllamaClient._new_client` at the class level
    (`unittest.mock.patch.object(OllamaClient, "_new_client", ...)`) to
    always return an `httpx.AsyncClient` wired to a mock transport. This
    is the single choke point every one of `OllamaClient`'s methods uses
    to build its HTTP client, so patching it there — rather than each
    call site — makes the *entire* CLI pipeline (health check, model
    listing, generation, streaming) testable through
    `typer.testing.CliRunner` with zero production code changes. Combine
    with `--config` pointing at a temp YAML file (isolated cache
    directory) so CLI tests never touch the real `~/.ai-log-analyzer/`.
28. **`AIAnalyzer` doesn't know about detection IDs, and that's
    correct.** `main.py` enriches each returned `AnalysisRecord` with
    `related_detection_ids` via `record.model_copy(update=...)` *after*
    analysis, using a `(source_file, line_number)` key built from the
    detection list — rather than threading detection IDs into
    `AIAnalyzer` itself. Keeps the analyzer's interface focused on "here
    is one entry, analyze it," with all detection-engine-specific
    bookkeeping living in the orchestration layer that actually has both
    pieces of information.
29. **AI analysis targets deduplicated flagged entries, concurrently,
    with knowledge retrieval per entry.** `main.py` does *not* use
    `AIAnalyzer.analyze_many` (which takes one shared
    `knowledge_context` for a whole batch) — it calls
    `utils.concurrency.bounded_gather` directly with a closure that does
    per-entry `KnowledgeBase.retrieve_context` before
    `analyzer.analyze_entry`, since each flagged entry's specific
    content should drive its own retrieval query. `analyze_many` remains
    available/tested for simpler callers that don't need per-entry
    knowledge. Live token rendering (`live_render=True`) is only enabled
    when concurrency can't interleave output (a single flagged entry, or
    `max_concurrent_requests == 1`) — otherwise concurrent streams would
    garble each other on the same console.

30. **Untrusted text is neutralized at every sink, per destination.** Log
    text, AI output, filenames, exception messages and server-supplied
    strings are all attacker-influenced. `utils.security.terminal_safe`
    (Rich markup + control characters + bare CR) wraps every string that
    reaches a Rich print or table cell; `reporting.markdown` has `_md` /
    `_code` / `_html`; `reporting.csv_report._defang` prefixes
    formula-leading cells; `strip_control_characters` guards the AI-output
    boundary (`repair._coerce_to_schema_bounds`) and live token rendering.
    A new output sink needs its own escape *and* a test in
    `tests/unit/test_output_safety.py` plus, if reachable from the CLI,
    `TestHostileContentEndToEnd` in `tests/integration/test_workflow.py`.
31. **Test the effect, not the string.** Markdown safety is asserted by
    rendering with `markdown-it-py` (already installed as a Rich
    dependency) with raw HTML enabled; terminal safety by inspecting the
    bytes a forced-terminal `Console` emits; CSV by parsing it. Every
    safety test was confirmed to *fail* against the unfixed code (identity
    stub or mutation) before the fix went in. A test that passes
    pre-fix is a bug in the test: it happened twice (a "5 cells per row"
    table check — GFM silently drops excess cells and turns a newline
    into a new row — and a first terminal probe whose stderr I had
    suppressed).
32. **The test suite is hermetic.** An autouse fixture scrubs
    `AI_LOG_ANALYZER_*`; "Ollama unreachable" tests use
    `UNREACHABLE_OLLAMA_URL` (`127.0.0.1:1`), never the default port
    (which is reachable on any machine that runs Ollama — the tool's own
    audience); terminal width is pinned by patching `main`'s import-time
    consoles and setting `COLUMNS`. Verified under: nothing listening,
    a fake server on 11434, hostile ambient variables, `COLUMNS` 10-200
    and unset.
33. **Measure dependency behavior; don't trust flags or recall.**
    `anonymized_telemetry=False` still ran ChromaDB's capture code and
    wrote `~/.cache/chroma/telemetry_user_id`; `NoOpProductTelemetry`
    (selected via `chroma_product_telemetry_impl`) removes the path.
    ChromaDB enforces `@override` at class creation, so a class without it
    *silently disables the vector store* — which makes every "no telemetry"
    result vacuous. Hence: assert the index really worked before asserting
    anything negative. `USER_ID_PATH` is a class attribute; patching a
    module global would be a silent no-op, so a control test shows the
    stock client writes the file under the same patching.
34. **The knowledge index mirrors its sources.** `KnowledgeChunk.chunk_id`
    defaults to `source` (it was a random UUID per load, so the index
    grew by a full copy every run). `build_index` deletes chunks a
    *successfully loaded* source no longer produces, matched by the
    `<source.name>:` prefix; a source that failed to load is left alone;
    an index full of legacy random-ID duplicates heals on its first run.
    Any store-backed feature needs a repeated-operation test — a single
    run cannot reveal accumulation.
35. **Verify CI's install separately from the dev environment.** In a fresh
    venv, `pip install -e ".[dev]"` resolves pytest 8.x / pytest-cov 5.x /
    rich 13.x per the declared ranges, which is not what an unpinned
    ad hoc install gives. The full gate was re-run there. Capture pip's
    real exit status (`$?` after a pipe reports `tail`'s). Test
    `.gitignore` with real git: `*.log` silently excluded 5 of 9 fixtures,
    so tests would pass locally and fail on a fresh clone. GitHub Action
    majors were looked up (`git ls-remote`), not recalled — each recalled
    version was one major behind.
36. **Documentation is a set of claims; check them against the code.**
    Errors caught this way: a rule table containing an invented rule;
    "upsert is idempotent" and "the index is never stale" (both false);
    `.env` documented but never forwarded by compose; `--format` where
    ADR-0002 meant `--log-format`; an unused `curl` with a comment
    claiming the healthcheck used it; and this file claiming the CLI had
    been run against a real Ollama (it has only run against a mock).
    Compose's `${VAR:-default}` substitution was simulated, not executed.

37. **Mocks encode assumptions; run against the real system.** Six defects
    survived hundreds of mock-based tests and appeared only when the CLI met
    a real Ollama 0.40.1 (see bugs 25-30). `tests/real_ollama/` keeps that
    check repeatable: a private server per run (own port, `OLLAMA_MODELS` and
    `HOME`, so it never touches a developer's Ollama), two toy models
    generated locally with `gguf` (a completion model and an embedding model
    with a pooling type), opt-in via `-m real_ollama` (`make
    test-real-ollama`). No weights are downloaded. The toy models emit
    gibberish, so the suite verifies plumbing and failure handling - real
    HTTP, streaming, embeddings, error bodies, model naming, auto-start, the
    empty-server case, whole CLI runs - **not** model quality. The
    `real-ollama.yml` workflow was rehearsed by extracting its `run:` script
    from the YAML and executing it verbatim. Optional-dependency imports in
    that package are lazy: pytest imports deselected modules too, and a
    missing `gguf` once broke collection of the whole ordinary suite.
38. **A mutation that is not caught may mean redundant guards, not a weak
    test.** Reverting to random chunk IDs did not fail the real
    knowledge-base test because stale-chunk removal healed the index;
    breaking both reproduced the original `[27, 54]` doubling. Likewise the
    short failure message and the bounded degraded-result builder each
    prevent the overflow. Do the double mutation to prove a test has teeth,
    and keep a unit test per layer.
39. **A bounded model fed unbounded external text crashes.** Anything written
    into a field with `max_length` (`AIAnalysisResult.detailed_analysis`,
    `KnowledgeChunk.text`) from external data must be truncated by the
    producer or bounded by configuration (`KNOWLEDGE_CHUNK_MAX_CHARS` is
    shared by model and config so they cannot drift). `AILogAnalyzerError`
    appends `details` to `str(exc)`, which reaches logs and the terminal, so
    details must be truncated and control-character free.
40. **Process notes for this sandbox.** Do not pipe a long CLI run into
    `head`: SIGPIPE kills it before it writes its reports (the "failure" was
    mine). `sh` has no `$PIPESTATUS` or `<(...)`; use `bash -c`. Background
    processes are killed between commands, so start a server inside the
    command that uses it. A single command is limited to 300 s: split slow
    installs and use `timeout`. A mutation check proves nothing unless the
    script asserts that its mutation applied (one "passed" because the script
    had failed its own assertion; re-run until it prints "mutation applied").
41. **Checkpoint after every unit of work, without exception.** `/tmp`,
    installs and the whole working tree vanish on a sandbox reset; only
    `/mnt/user-data/outputs` survives. A stretch of work (the real-Ollama
    suite, its wiring and its docs) was lost because it was not saved
    first, and had to be rebuilt from the conversation. Anything worth
    keeping belongs in the repository, and the zip follows each step.

## Verification performed, cumulative across sessions
- `python3 -c "import ..."` / dedicated scripts under `/home/claude/verify/`
  (outside the repo, not shipped) smoke-test every module against real
  installed dependencies. A shared `report_fixture.py` builds one
  realistic `AnalysisReport` from real parsing/detection output plus two
  hand-built `AnalysisRecord`s (one HIGH, one degraded), reused across
  every reporting-format test. `test_metrics.py` runs `MetricsCollector`
  against real (not mocked) parsing output. The CLI test suite
  (`test_cli_no_ollama.py`, `test_cli_full_pipeline.py`,
  `test_cli_extra_scenarios.py`) drives the actual `main.py` Typer app
  via `CliRunner`, covering unreachable-Ollama graceful failure,
  mocked-healthy full pipeline (all 4 export formats individually
  re-parsed and asserted on), streaming, cache hit/miss across repeated
  invocations, `--no-cache`, and `--benchmark`.
- `ruff check`, `ruff format --check`, and `mypy --strict` pass with
  zero issues across all 52 source files as of this checkpoint.
- Real bugs found and fixed via this verification (not just caught by
  inspection), in the order found:
  1. `OllamaClient._post_with_retries` never caught the `httpx`
     exceptions it needed to catch for its own retry logic to trigger.
  2. `AuthLogParser`'s confidence formula could mathematically never
     outrank its parent `SyslogParser`.
  3. `AuthLogParser` silently failed to extract `user`/`source_ip` from
     sshd's bare `"Invalid user X from Y"` phrasing.
  4. Mixed timezone-naive/aware `datetime` objects across parsers would
     have raised `TypeError` on the first cross-format sort/compare.
  5. `prompts._build_evidence_text`'s own `"user: root"`-style formatting
     collided with `sanitizer`'s own `fake_role_marker` injection
     heuristic.
  6. ChromaDB's default telemetry — caught before it shipped.
  7. YAML folded-scalar trailing newlines leaking into every rule
     description shown in every report format.
  8. `html_report.py`'s search index excluded `entry.process`, silently
     breaking searches like `"sshd"`.
  9. `MetricsCollector` could report rates in the millions from
     near-zero-duration stages.
  10. Rich markup in log-derived text crashed the terminal report
      (`MarkupError` on e.g. `[/x]`) and silently swallowed bracketed
      evidence such as `[client 1.2.3.4]`.
  11. CSV formula injection (CWE-1236): `=`/`+`/`-`/`@` cells unescaped.
  12. Markdown injection: raw HTML, auto-fetching images, `javascript:`
      links, backtick breakout, table corruption.
  13. Terminal escape sequences reachable via AI output, filenames and
      server-supplied strings; bare carriage returns.
  14. The whole `logging` config section was dead (never applied); logs
      went to stdout, interleaving with report output.
  15. `--format xml` printed a raw Python traceback (uncaught `ValueError`).
  16. `--log-format` accepted formats no parser produces
      (`windows_event`, `nginx_access`, `unknown`).
  17. Random per-load `KnowledgeChunk` IDs: the knowledge index grew by a
      full copy every run (26 -> 52 -> 78), retrieval returned duplicates,
      and chunks of deleted files were never removed.
  18. "Disabled" ChromaDB telemetry still wrote a tracking-ID file and
      logged `Failed to send telemetry event` errors (nothing was ever
      actually sent: 0 connection attempts measured).
  19. `.gitignore`'s `*.log` excluded 5 of 9 test fixtures.
  20. Tests depended on ambient state (Ollama on 11434, `AI_LOG_ANALYZER_*`
      variables, terminal width).
  21. Dockerfile installed an unused `curl` under a false comment.
  22. `docker-compose.yml` ignored `.env` although `.env.example` told
      users to use it.
  23. No `ollama pull` hint for a missing `--model` (original-spec gap).
  24. My own test errors: weak assertions (cell counts, `exit_code != 0`),
      a non-discriminating probe, and an accidental deletion of a test
      class (noticed only because the total count didn't add up).
  25. `--auto-start-ollama` launched the server via asyncio's subprocess API,
      which kills a running child at interpreter exit: the "detached
      background service" died with the CLI (documented otherwise).
  26. `check` printed "healthy and ready" with no generation model
      installed; the guidance was a blank line for an embedding-only install.
  27. Model names were compared as exact strings. A real server reports
      `llama3.2:latest`, so `--model llama3.2` and the tag-less default
      preference list (`llama3.2`, `mistral`, `gemma3`) never matched.
  28. The degraded-result path itself crashed on a real model's malformed
      output: the pydantic dump in its explanation overflowed the
      2000-character `detailed_analysis` limit (`ValidationError`).
  29. Multi-line pydantic dumps flooded the console, twice per entry (the
      exception text carried unbounded details).
  30. `knowledge.chunk_size` > 8000 crashed indexing (config had no bound
      while `KnowledgeChunk.text` caps at 8000).
  31. The token metrics were estimates (`len(text) // 4` of the *result*,
      so the placeholder sentence for a degraded result, with cache hits
      counted) shown as exact, justified by a comment claiming Ollama reports
      no counts. A real server reports `eval_count`/`prompt_eval_count`; the
      collector now uses them, flags any estimate, and skips cache hits.
  32. Embedding models were recognised by name only (`"embed" in name`), so
      `all-minilm`, `bge-m3` and similar were treated as generation models,
      chosen for analysis by the fallback, and `check` said "ready" with only
      such a model installed. A real server reports `capabilities`
      (`["embedding"]` / `["completion"]`); they are now authoritative, with
      the name heuristic as the fallback for older servers.

- One test-design bug caught and fixed *in the test itself*, not the
  app: an early streaming-mode CLI test analyzed `access.log` without
  `--no-cache`, silently pre-warming the cache before a later
  cache-behavior test ran against the same file. Fixed by isolating the
  streaming test with `--no-cache` — shared test state (here, a cache
  directory reused across cases in one script) needs the same care as
  shared state in application code.
- Ollama endpoint shapes cross-checked against official docs via web
  search in an earlier session.
- The formal `pytest` suite now exists (unit + integration, hermetic;
  ~90% coverage, >=85% enforced by `pyproject.toml`).
- Docker, GitHub Actions and the README's Docker section were verified only
  as far as a sandbox without Docker or GitHub allows (see convention #35,
  #36 and the README's "Verification status" section).

## Next steps
Nothing in the original completion criteria is unwritten. The protocol layer
has now met a real server (convention #37); what remains needs resources this
sandbox lacks:

1. **Real language models.** Run `qwen2.5:7b` (and `llama3.2`, `mistral`,
   `gemma3`) and a real embedding model (`nomic-embed-text`). Measure how
   often output conforms to the schema versus hitting repair or the degraded
   fallback, analysis quality, speed and timeout behavior on real hardware.
   Update the README's "Models" and "Verification status" with the results.
2. **`docker build` and `docker compose` end to end.** Expect to learn
   something (bind-mount UID 1000 permissions, healthcheck cost, ChromaDB
   wheels on `python:3.12-slim`).
3. **Push to GitHub and watch the four workflows run** (lint, tests,
   real-ollama, release). Action major versions were looked up but their
   inputs never exercised; the real-ollama install script was rehearsed
   locally but not on a runner. When tagging, promote CHANGELOG
   `[Unreleased]` to the release version first.
4. Optional: port the headless-browser interactive HTML test into the suite;
   skip re-embedding unchanged knowledge chunks via a content hash; use the
   a Windows Event Log parser; an opt-in recursive directory
   scan; the optional FastAPI layer.
