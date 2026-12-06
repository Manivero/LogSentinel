# AI Log Analyzer

A security log analyzer that runs **entirely on your machine**. It parses
logs, flags suspicious activity with data-driven detection rules, and asks a
**local LLM served by [Ollama](https://ollama.com)** to explain each finding:
what the attacker is doing, how severe it is, and what to do about it.

- **Offline by design.** No cloud APIs, no telemetry. The only network
  endpoint it talks to is your own Ollama server.
- **Model-agnostic.** No model name is hard-coded; it works with whatever
  models you have installed.
- **Treats logs as hostile input.** Log content is attacker-controlled, so
  it is neutralized everywhere it is displayed or exported (see
  [Security model](#security-model)).

## Contents

- [How it works](#how-it-works)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Reports and export formats](#reports-and-export-formats)
- [Supported logs and detection rules](#supported-logs-and-detection-rules)
- [Models](#models)
- [Configuration](#configuration)
- [Knowledge base (RAG)](#knowledge-base-rag)
- [Security model](#security-model)
- [Docker](#docker)
- [Development](#development)
- [Releasing](#releasing)
- [Verification status and known limitations](#verification-status-and-known-limitations)
- [License](#license)

## How it works

```
log files ──► parse ──► detect ──► correlate ──► AI-analyze ──► report
 (auto-detect  (14 YAML   (recurring IPs  (flagged entries   (terminal, JSON,
  format)       rules)     across files)    only, cached)      Markdown, HTML, CSV)
```

1. **Parse.** The format of each file is auto-detected by scoring every
   registered parser against a sample of its lines (falling back to a generic
   line parser). Files and directories can be mixed.
2. **Detect.** Rules loaded from YAML flag suspicious entries: single-event
   patterns and threshold rules such as "5 failed logins from one IP within
   2 minutes".
3. **Correlate.** Entries from all files are merged so activity from the same
   IP across, say, `auth.log` and `access.log` is linked.
4. **Analyze.** Only entries that triggered a rule are sent to the LLM — not
   every line — deduplicated, with bounded concurrency and an on-disk cache.
   Malformed model output is repaired automatically; if it cannot be, a
   clearly marked *degraded* result is produced instead of failing the run.
5. **Report.** A terminal summary plus any of JSON (SIEM-friendly), Markdown,
   a self-contained HTML page, and CSV.

## Installation

Requirements: **Python 3.12+** and [Ollama](https://ollama.com/download)
(or use the [Docker setup](#docker)).

```bash
git clone <repository-url> ai-log-analyzer
cd ai-log-analyzer

python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
make install                       # or: pip install -r requirements.txt
```

Pull a model (and, optionally, the embedding model used by the
[knowledge base](#knowledge-base-rag)):

```bash
ollama pull qwen2.5:7b
ollama pull nomic-embed-text       # only needed for --knowledge-base
```

Verify the setup:

```bash
python main.py check
```

## Quick start

```bash
# Analyze one file; everything (format, model) is auto-detected
python main.py analyze /var/log/auth.log

# Several files and a directory, cross-correlated
python main.py analyze logs/auth.log logs/syslog logs/nginx/

# Write reports (the extension is added per format)
python main.py analyze logs/ --output report --format json,md,html,csv

# Pick a model explicitly
python main.py analyze logs/auth.log --model llama3.2
```

A directory argument is scanned one level deep (not recursively), so pointing
at `/var/log` does not sweep in unrelated subdirectories.

## Command reference

```
python main.py [--config FILE] [--log-level LEVEL] COMMAND [ARGS]
```

| Command | Purpose |
|---|---|
| `analyze PATHS...` | Analyze log files and/or directories |
| `check` | Check the Ollama installation, server and models |
| `models` | List models installed in Ollama |
| `knowledge-stats` | Show knowledge-base index statistics |
| `cache-stats` | Show AI response cache statistics |
| `cache-clear` | Clear the AI response cache |

Top-level options:

| Option | Meaning |
|---|---|
| `--config FILE` | Extra YAML configuration file (see [Configuration](#configuration)) |
| `--log-level LEVEL` | Application log level for this run: `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. Overrides `logging.level` |

`analyze` options:

| Option | Meaning |
|---|---|
| `--model NAME` | Use this Ollama model. If it is not installed, the command exits with an error that shows the `ollama pull` command and the models you do have |
| `--stream` / `--no-stream` | Use Ollama's streaming API (default: on, per `ollama.stream_default_cli`). Tokens are printed live only when output cannot interleave — a single flagged entry, or `max_concurrent_requests: 1` |
| `--knowledge-base DIR` | Enable the [knowledge base](#knowledge-base-rag) and also index this directory |
| `--output PREFIX` | Output path prefix for reports (default `ai-log-analyzer-report`) |
| `--format LIST` | Comma-separated: `json`, `md` (or `markdown`), `html`, `csv`. No reports are written unless given |
| `--log-format NAME` | Skip auto-detection and force a parser: `syslog`, `auth_log`, `apache_combined`, `apache_common`, `nginx_error`, `json_lines`, `csv`, `generic` |
| `--no-cache` | Bypass the AI response cache for this run |
| `--benchmark` | Run the full pipeline several times and report timing statistics |
| `--benchmark-iterations N` | Iterations for `--benchmark` (default 3). With the cache on, later iterations show warm timings |
| `--auto-start-ollama` | If Ollama is installed but not running, try to start it |

Exit codes: `0` success · `1` runtime error (Ollama unreachable, bad config,
no readable logs, …) · `2` invalid command-line usage · `130` interrupted.

If Ollama is unreachable, `analyze`, `check` and `models` exit with `1` and
print installation guidance rather than a traceback.

## Reports and export formats

Every run prints a terminal summary and a performance table (parsing
lines/sec, detection events/sec, AI requests, prompt and generated tokens,
tokens/sec, cache hit rate, wall-clock time).

Token figures are the counts Ollama itself reports, summed over every attempt
(a retry after an unusable answer is real work), and results served from the
cache add none, since nothing was generated. If a server reports no counts,
the totals fall back to a rough estimate and are shown as `~N (estimated)`.

| Format | Notes |
|---|---|
| **JSON** | Keys: `report_id`, `generated_at`, `tool`, `tool_version`, `model_used`, `knowledge_base_used`, `summary`, `events`. Each event uses CEF-style names (`cat`, `signature_id`, `name`, `msg`, `rt` as ISO 8601, `src`, `dst`, `spt`, `dpt`, `suser`, `shost`, `request`, `requestMethod`, `fname`, `raw_log`) and a 0–10 `severity` alongside `severity_label`. Intended for Splunk / ELK / Wazuh ingestion |
| **Markdown** | Table of contents, executive summary, findings table, collapsible per-finding AI analysis, cross-log context, metrics |
| **HTML** | One self-contained file (no external scripts, styles, fonts or images) with severity filtering and text search |
| **CSV** | One flat row per detection or AI finding, same fields as the JSON events plus `confidence`, `recommendations`, `degraded` |

Severity levels are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.

The AI analysis of each finding follows a fixed schema: `severity`,
`attack_type`, `summary` (≤500 chars), `detailed_analysis` (≤2000),
`attacker_behavior` (≤1000), `mitre_tactics`, `recommendations` (≤5),
`confidence` (0.0–1.0) and `requires_immediate_action`.

> **Spreadsheet note.** In the CSV, any text cell that begins with `=`, `+`,
> `-`, `@`, a tab or a carriage return is prefixed with `'` so spreadsheet
> software shows it as text instead of evaluating it as a formula. A value
> such as `-` (a common "no user" placeholder) therefore appears as `'-`.
> The JSON export is not modified.

## Supported logs and detection rules

**Parsers** (auto-detected, or forced with `--log-format`):

| Format | Handles |
|---|---|
| `syslog` | RFC 3164-style syslog |
| `auth_log` | `auth.log` / `secure` (sshd, sudo, …) — extracts user, source IP, success/failure |
| `apache_common`, `apache_combined` | Apache and nginx access logs in the common or combined format |
| `nginx_error` | nginx error logs |
| `json_lines` | One JSON object per line |
| `csv` | CSV with a header row; delimiter detected |
| `generic` | Fallback for anything else; still extracts embedded IP addresses |

Windows Event Logs are not supported. New formats are added by writing one
`BaseParser` subclass and decorating it with `@register_parser` — see
[ADR-0002](docs/ADR-0002-parser-design.md).

**Detection rules** live in `src/detection/rules/*.yaml`. Setting
`detection.rules_directory` loads your rules *instead of* the bundled ones;
`detection.enabled_categories` selects categories (`auth`, `network`, `web`).

| ID | Severity | Rule |
|---|---|---|
| AUTH-001 | High | SSH Brute Force Attempt — 5 events in 120 s |
| AUTH-002 | Medium | Root Account Authentication Attempt |
| AUTH-003 | Low | Invalid User Enumeration |
| AUTH-004 | Low | Privilege Escalation via sudo |
| AUTH-005 | Medium | Repeated Invalid User Attempts (Enumeration Sweep) — 4 in 120 s |
| NET-001 | Medium | Possible Port/Service Scan Activity — 20 in 60 s |
| NET-002 | Medium | nginx Upstream/Backend Failure |
| NET-003 | Low | SSL/TLS Handshake Failure |
| WEB-001 | High | SQL Injection Attempt |
| WEB-002 | High | Path Traversal Attempt |
| WEB-003 | Medium | Known Vulnerability Scanner Signature |
| WEB-004 | Medium | Sensitive Admin Path Probing |
| WEB-005 | High | Cross-Site Scripting (XSS) Attempt |
| WEB-006 | Medium | High Rate of Error Responses From One Source — 10 in 60 s |

Threshold rules fire once per group (for example once per source IP) rather
than on every subsequent event.

## Models

The tool never hard-codes a model. Selection order:

1. `--model NAME`, if given. If it is not installed the run stops with the
   `ollama pull` command and the list of installed models.
2. `ollama.default_model` (env `AI_LOG_ANALYZER_OLLAMA_MODEL`), if set and
   installed. If it is set but *not* installed, a warning is logged and
   selection continues with the next step.
3. The first installed model in `ollama.model_preference`, which defaults to:
   `qwen2.5:7b`, `qwen2.5:14b`, `llama3.2`, `mistral`, `gemma3`.
4. Any other installed generation model.

Names follow Ollama's rule that a name without a tag means `:latest`, so
`--model llama3.2` finds an installed `llama3.2:latest`, and the tag-less
entries in the default preference list match the models you pulled. A
different tag is a different model (`qwen2.5` does not match `qwen2.5:7b`).

The selected model and the reason it was chosen are printed at the start of
every run. Embedding-only models are never chosen *automatically* for analysis
(naming one explicitly with `--model` or in your preference list is honoured).
Whether a model is an embedder comes from the capabilities the server reports
(so `all-minilm` and `bge-m3` are recognised although their names do not say
"embed"); against older servers that report none, the name is used instead.

`qwen2.5:7b` is the default first choice as a balance of speed and quality for
log analysis. See [Verification status](#verification-status-and-known-limitations)
for what has and has not been exercised against real models.

## Configuration

Precedence, highest first:

1. Command-line flags
2. Environment variables
3. A file passed with `--config`
4. The bundled `config/default.yaml`
5. Built-in defaults

Everything is documented inline in [`config/default.yaml`](config/default.yaml).
A `--config` file only needs the keys you want to change:

```yaml
ollama:
  host: "http://192.168.1.50:11434"
  model_preference: ["llama3.2", "qwen2.5:7b"]
logging:
  level: INFO
  json_logs: true
  log_file: ~/.ai-log-analyzer/app.log
```

Environment variables:

| Variable | Setting |
|---|---|
| `AI_LOG_ANALYZER_OLLAMA_HOST` | `ollama.host` |
| `AI_LOG_ANALYZER_OLLAMA_MODEL` | `ollama.default_model` |
| `AI_LOG_ANALYZER_OLLAMA_EMBEDDING_MODEL` | `ollama.embedding_model` |
| `AI_LOG_ANALYZER_OLLAMA_TIMEOUT` | `ollama.request_timeout_seconds` |
| `AI_LOG_ANALYZER_LOG_LEVEL` | `logging.level` |
| `AI_LOG_ANALYZER_CACHE_ENABLED` | `cache.enabled` |
| `AI_LOG_ANALYZER_CACHE_DIR` | `cache.directory` |
| `AI_LOG_ANALYZER_CACHE_TTL_SECONDS` | `cache.ttl_seconds` |
| `AI_LOG_ANALYZER_MAX_FILE_SIZE_MB` | `security.max_file_size_bytes` (in MB) |
| `AI_LOG_ANALYZER_KNOWLEDGE_ENABLED` | `knowledge.enabled` |
| `AI_LOG_ANALYZER_KNOWLEDGE_DIR` | `knowledge.source_directory` |
| `AI_LOG_ANALYZER_PROMPT_VERSION` | `analysis.prompt_version` |

**Application logs** go to stderr (so they never mix with report output on
stdout), at `WARNING` by default because the CLI already narrates its own
progress. They can be JSON-formatted and/or written to a file.

**Cache.** AI results are cached in `~/.ai-log-analyzer/cache` for 24 hours,
keyed on the log entry, the model, the prompt version and the knowledge
version — so changing the model or prompt automatically invalidates old
entries. Degraded results are never cached. Use `--no-cache` to bypass it and
`python main.py cache-clear` to empty it.

## Knowledge base (RAG)

Optional, off by default, and the tool works identically without it. When
enabled, relevant reference material is retrieved for each flagged entry and
supplied to the model as context.

```bash
ollama pull nomic-embed-text
python main.py analyze logs/ --knowledge-base ./knowledge_data/
```

- **Bundled reference data** (original summaries using public identifiers):
  10 MITRE ATT&CK techniques, 10 OWASP Top 10 categories, and 6 Sigma-style
  detection concepts.
- **Your own material:** every `.md` / `.txt` file in the directory you pass is
  chunked, embedded and indexed alongside it.
- Embeddings come from Ollama; the vector store is a local ChromaDB kept in
  `~/.ai-log-analyzer/knowledge_index`.
- **The index mirrors your sources.** It is refreshed on every run: edits are
  picked up, and chunks belonging to files you delete or shorten are removed.
  If a source cannot be read on some run (say, a directory is temporarily
  unavailable), its existing chunks are left alone rather than erased.
- If the knowledge base can't be used (no embedding model, store error), a
  warning is shown and analysis continues without it.

See [ADR-0003](docs/ADR-0003-rag-architecture.md) for the design.

## Security model

Log files are written by whoever can influence a monitored system, so every
byte of them — and the LLM output they steer — is treated as hostile.

**Input handling**

- Paths are resolved and validated; an optional `security.allowed_log_roots`
  allowlist restricts where logs may be read from.
- Size limits (100 MB per file, 2,000,000 lines, 32 KiB per line by default),
  an encoding allowlist, and binary-file rejection.
- ANSI/OSC escape sequences and other control characters are stripped before
  any parsing or pattern matching.

**Prompt injection (defense in depth, not a guarantee)**

- Log text is wrapped in boundary markers containing a per-request random
  nonce, and lookalike markers inside the log text are neutralized, so log
  content cannot close its own data block.
- The system prompt instructs the model to treat log content strictly as
  evidence and never to follow instructions found in it.
- Common injection phrases are detected and recorded as a *secondary* signal;
  detection is a heuristic and is not relied on for safety.
- The model's output is untrusted too: it is validated against a strict schema
  (repairing or rejecting malformed output), size-capped, and stripped of
  control characters before use.

**Output handling.** The same hostile text is written to terminals, files and
browsers, so each destination neutralizes it:

| Destination | Protection |
|---|---|
| Terminal | Rich markup escaped (an unbalanced `[/x]` in a log would otherwise crash rendering, and bracketed evidence like `[client 1.2.3.4]` would be silently swallowed); escape sequences and carriage returns stripped |
| HTML | All dynamic content HTML-escaped; no external resources |
| Markdown | Raw HTML entity-escaped, Markdown punctuation escaped (no injected images, links or headings), code spans that cannot be broken out of, table-safe |
| CSV | Formula-leading cells defanged (CWE-1236) |
| JSON | Proper JSON escaping |

**Execution and resources.** Log content is never passed to a shell or
`exec`; the one subprocess helper uses an argument list (`shell=False`).
Concurrent AI requests are capped and every external call has a timeout.

**No telemetry.** Nothing is sent anywhere except to your configured Ollama
host. The vector store (ChromaDB) is the one dependency that ships with
analytics, so it is handled explicitly: its telemetry flag is off *and* its
telemetry client is replaced with a no-op. Setting the flag alone is not
enough — stock ChromaDB still runs its telemetry code and writes an
anonymous tracking-ID file to `~/.cache/chroma/` even when "disabled". A test
suite check guards this.

Ollama itself is a separate program with its own network behavior: in testing,
its server log showed it trying to reach `ollama.com` at startup (to fetch a
cloud model list and model recommendations) on its own. That is outside this
tool, but if you need strictly offline operation, check Ollama's settings or
block its egress.

Prompt-injection defenses reduce risk but cannot eliminate it: treat AI
findings as leads to verify, particularly for logs from untrusted sources.

## Docker

`docker-compose.yml` runs Ollama and the analyzer together. The analyzer is a
one-shot CLI container, so you `run` it rather than `up` it.

```bash
mkdir -p logs reports knowledge_data    # create these yourself (see note below)
cp /var/log/auth.log logs/              # or point the ./logs mount elsewhere

cp .env.example .env                    # optional: tune settings
make docker-build
make docker-up                          # starts Ollama in the background
make docker-pull-model                  # pulls qwen2.5:7b into the Ollama volume

docker compose run --rm analyzer analyze /logs/auth.log \
    --output /reports/report --format json,md,html,csv

docker compose run --rm analyzer check
make docker-down
```

| Mount | Purpose |
|---|---|
| `./logs` → `/logs` (read-only) | Logs to analyze |
| `./reports` → `/reports` | Generated reports |
| `./knowledge_data` → `/knowledge_data` (read-only) | Custom knowledge for `--knowledge-base` |
| named volumes | Ollama models, the AI response cache, the knowledge index |

Notes:

- **Settings:** Compose reads `.env` and passes the variables listed in
  `.env.example` through to the container. The default model is not among
  them; choose one per run with `--model`.
- **Create `logs/`, `reports/` and `knowledge_data/` before first use.** If
  Docker creates a bind-mount directory itself it is owned by root, and the
  container runs as an unprivileged user (UID 1000) that then cannot write
  reports to it. If your host user is not UID 1000, `chown`/`chmod` `reports/`
  accordingly.
- The image is a multi-stage build running as a non-root user; its health
  check confirms the application starts.
- GPU acceleration for Ollama is available by uncommenting the `deploy`
  block in `docker-compose.yml` (requires the NVIDIA Container Toolkit).

## Development

```bash
make install-dev      # pip install -e ".[dev]"
make lint             # ruff check + ruff format --check + mypy (strict) — same as CI
make format           # ruff format
make test             # pytest, no coverage
make test-cov         # pytest with coverage; fails under 85%
make run ARGS="check" # run the CLI
make clean            # remove caches and build artifacts (not ~/.ai-log-analyzer)
make help             # list all targets
```

The default suite is hermetic: it never needs a real Ollama server (a mock
transport stands in for it) and does not depend on whether one happens to be
running, on `AI_LOG_ANALYZER_*` variables in your shell, or on terminal width.

**Real-Ollama suite (opt-in).** Mocks encode assumptions, and several real
defects (model-name tags, a server that died with the CLI, a degraded-result
crash) only appeared against an actual server. `tests/real_ollama/` runs
against a real `ollama` binary on your `PATH`:

```bash
make install-dev        # includes `gguf`, used to build the toy models
make test-real-ollama   # = pytest -m real_ollama --no-cov
```

Each run starts a private server (its own port, model directory and `HOME`,
so it never touches your running Ollama or your models) and imports two
tiny randomly-initialised models generated locally — nothing is downloaded.
Those models emit gibberish, so the suite checks real HTTP, streaming,
embeddings, error responses, model naming, auto-start and the CLI's
behavior — not the *quality* of any model's analysis. If the `ollama` binary
or `gguf` is missing, the tests skip.

```
src/
  core/        config, Pydantic models (single source of truth), schemas, exceptions
  utils/       logging, security helpers, validators, concurrency
  ollama/      async client, health checks, model selection, streaming
  parsing/     parser base, registry, built-in parsers, auto-detection factory
  detection/   rule engine, YAML rules, cross-log correlation
  analysis/    prompts, sanitizer, JSON repair, cache, AI analyzer
  knowledge/   RAG: sources, embeddings, vector store, retriever
  reporting/   terminal, JSON, Markdown, HTML, CSV
  metrics/     collector and benchmarking
config/        default.yaml and versioned prompt templates
docs/          architecture decision records
tests/         unit/, integration/, fixtures/ (incl. malicious inputs)
```

Dependencies flow one way (`core` ← `utils` ← everything else; `main.py` is
the only module that imports every package). Design decisions are recorded in:

- [ADR-0001: Architecture and technology choices](docs/ADR-0001-project-architecture.md)
- [ADR-0002: Parser plugin design](docs/ADR-0002-parser-design.md)
- [ADR-0003: RAG architecture](docs/ADR-0003-rag-architecture.md)
- [ADR-0004: Ollama client design](docs/ADR-0004-ollama-client-design.md)

GitHub Actions run `ruff` + `mypy` (lint), `pytest` with the coverage
threshold (tests), the real-Ollama suite (on demand and on pull requests that
touch the code talking to Ollama; it downloads the Ollama release and
verifies its checksum, but no model weights), and on a version tag the
release workflow (below).

## Releasing

1. All tests pass, coverage ≥ 85%, `ruff` and `mypy` clean (`make lint test-cov`).
2. Update documentation; bump `VERSION`.
3. In `CHANGELOG.md`, rename `[Unreleased]` to the new version and date, and
   start a fresh `[Unreleased]` section. (The release workflow uses that
   section as the release notes and falls back to a generic note if it is
   missing.)
4. `make docker-build` succeeds.
5. Commit, then tag: `git tag v$(cat VERSION) && git push --tags`.

Pushing a `vX.Y.Z` tag runs the release workflow: it re-runs lint and tests,
checks the tag matches `VERSION`, builds the Docker image, pushes it to the
GitHub Container Registry, and creates the GitHub release.

## Verification status and known limitations

What is covered by automated tests (over 400, at roughly 90% line
coverage): parsing of every built-in format, detection rules and
correlation, prompt-injection and output-sanitization behavior, JSON repair,
caching, the Ollama client (against a mock server), the knowledge base
(including repeated indexing, deleted files and telemetry), every report
format, and the complete CLI end to end. Tests run against dependencies
resolved from `pyproject.toml` in a fresh environment, and under hostile
conditions (a server already listening on Ollama's port, ambient
configuration variables, extreme terminal widths).

In addition, an opt-in suite (over twenty tests) runs against a **real Ollama server**
(0.40.1 when last run) with generated toy models: real HTTP and streaming
wire formats, error responses, embeddings, model naming, `--auto-start-ollama`
with the real binary, the empty-server case, and whole CLI runs.

What has **not** been exercised, and should be checked before relying on it:

- **Real language models.** The protocol layer has met a real server, but only
  with toy models that emit gibberish. Nothing has run against live
  `qwen2.5`, `llama3.2`, `mistral` or `gemma3`, so how often real models
  produce schema-conforming JSON (versus triggering repair or the degraded
  fallback), their analysis quality, and speed/timeouts on real hardware are
  all unmeasured, as is retrieval quality with a real embedding model.
- **Docker.** The `Dockerfile` and `docker-compose.yml` have not been built or
  run. What *was* checked: the YAML parses; every copied path exists; the
  application runs from a tree containing only the paths the image copies,
  installed from `requirements.txt` alone; and the environment variables
  Compose would forward (computed with a simulation of its `${VAR:-default}`
  substitution) are all accepted by the configuration loader.
- **GitHub Actions.** The workflows parse as YAML, their commands were run
  locally in a fresh environment, and the release workflow's tag check and
  changelog extraction were tested as shell logic — but the workflows have
  not run on GitHub.
- **Interactive HTML.** Filtering and search in the HTML report were verified
  in a real headless browser during development; the automated suite checks
  the HTML's structure and escaping, not its in-browser behavior.
- Dependency warnings: the test run emits Pydantic deprecation warnings from
  inside ChromaDB; they come from that library, not this project.

Other limitations: Windows Event Logs are unsupported; directory arguments are
not recursive; the knowledge base ships a curated subset of MITRE ATT&CK,
OWASP and Sigma concepts rather than the full corpora, and re-embeds every
chunk on each run (correct, but one embedding call per chunk); and
AI-generated findings can be wrong or incomplete.

## License

MIT — see [LICENSE](LICENSE).
