# ADR-0003: RAG Architecture and Knowledge Base Design

## Status

Accepted

## Context

The specification asks for an optional retrieval-augmented generation
layer that can inject MITRE ATT&CK, Sigma-style detection concepts,
OWASP Top 10, and custom organizational knowledge into the AI analysis
prompt - while remaining entirely optional, degrading gracefully when
unavailable, and never requiring anything beyond the local Ollama
instance already required for analysis itself.

Two concerns shaped the design more than anything else:

1. **The "100% local, no telemetry" constraint applies to dependencies,
   not just to application code.** A vector store library that phones
   home by default would violate the project's core promise silently -
   the kind of bug that is invisible in code review because it lives in
   a dependency's configuration defaults, not in anything this project
   wrote.
2. **Reference material has to exist without either downloading it at
   runtime or reproducing copyrighted text.** MITRE ATT&CK technique IDs,
   OWASP category names, and the general concept of a Sigma-style
   detection rule are public, factual taxonomy. The prose describing
   them is not something this project has a license to reproduce
   verbatim from any single source.

## Decision

**ChromaDB as a pure vector store, Ollama for embeddings - never
Chroma's own embedding functions.** `VectorStore` wraps a
`chromadb.PersistentClient` and is given pre-computed embedding vectors
by `EmbeddingService`, which itself is a thin wrapper over
`OllamaClient.embed` (see ADR-0004) - reusing the same client, and
therefore the same retry/timeout/error handling, as every other Ollama
call in the codebase, rather than standing up a second HTTP client for
embeddings alone.

**ChromaDB's telemetry is switched off *and* its client replaced with a
no-op.** ChromaDB's `anonymized_telemetry` defaults to `True` (routed
through PostHog), which was found by installing the package and reading
`chromadb.config.Settings()` rather than assuming. Setting it to `False`
turned out to be necessary but not sufficient. Measured against the
resolved dependency set, with the flag off ChromaDB still called
`posthog.capture(...)` on every event (failing with a `Failed to send
telemetry event` error log whenever the installed `posthog` release did
not match the signature ChromaDB expects) and still wrote a persistent
anonymous identifier to `~/.cache/chroma/telemetry_user_id`. No network
connection was ever attempted, but a tracking-ID file on the user's disk,
for a feature that was switched off, is not what "no telemetry" means.
`src.knowledge.telemetry.NoOpProductTelemetry`, selected through
`Settings(chroma_product_telemetry_impl=...)`, removes the code path
entirely, so the guarantee no longer depends on which `posthog` version
happens to be installed. Any future dependency that persists state or
reports usage gets the same scrutiny before being trusted with its
defaults: read them, then measure what actually happens.

**Chunk identity is stable, and the index mirrors its sources.** A
`KnowledgeChunk`'s `chunk_id` defaults to its `source` string
(`mitre_attack:T1110`, `custom:notes.md#2`), which is unique per chunk.
Loading the same knowledge twice therefore yields the same IDs, and
re-indexing updates chunks in place. `KnowledgeBase.build_index` also
deletes chunks that a *successfully loaded* source no longer produces (a
deleted or shortened file, a removed entry), attributing chunks to sources
by the `<source.name>:` prefix. A source that fails to load is left alone,
so a transient read error cannot erase good knowledge. An index built by
an earlier version (see Revision history) heals itself on its first run.

**Bundled reference data is original writing, using public taxonomy
IDs.** `src/knowledge/sources/data/{mitre_attack,owasp,sigma_rules}.yaml`
use MITRE's technique IDs, OWASP's category IDs, and Sigma's general
rule-file concept - all factual, public identifiers - paired with
descriptions and "typical log evidence" notes written for this project.
None of it is copied from MITRE's, OWASP's, or the Sigma project's own
text.

**`KnowledgeBase` is a single facade with no partially-available
state.** `enabled` collapses three independent conditions (config
enabled, an embedding model actually installed, the vector store
initializing successfully) into one boolean, checked first by every
public method (`build_index`, `retrieve_context`, `stats`). A disabled
or degraded knowledge base returns an empty/`None`/zeroed result from
every one of them - `src.analysis.ai_analyzer` and
`src.analysis.prompts` treat `knowledge_context=None` as the normal
case, so nothing downstream needs a special code path for "RAG is off"
versus "RAG is on."

**Read and write paths fail differently, deliberately.**
`VectorStore.upsert` (and `KnowledgeBase.build_index`'s propagation of
it) raises clearly on failure, because a failed *write* during an
explicit indexing step is worth surfacing to whoever triggered it.
`VectorStore.query` (and `retrieve_context`) degrades silently to an
empty result, because a failed *read* during live analysis should never
be the reason a whole run aborts. This same read/write asymmetry is used
by `src.analysis.cache.ResponseCache` for the identical reason.

## Consequences

**Positive:**
- The knowledge base can be deleted, corrupted, or never configured at
  all, and every other subsystem behaves exactly as if RAG had never
  been requested - verified directly by tests that point
  `persist_directory` at an unwritable path and assert every public
  method still returns cleanly.
- The custom-directory source (`CustomDirectorySource`) reuses the exact
  same `KnowledgeSource` interface as the bundled sources, so an
  organization's own runbooks are indexed and retrieved identically to
  MITRE ATT&CK content, with no special-casing anywhere in
  `retriever.py`.

**Negative / trade-offs:**
- The bundled reference data is a curated subset (10 MITRE techniques,
  10 OWASP categories, 6 Sigma-style concepts), not the full corpus of
  any of the three sources. This was a deliberate scope decision -
  broader coverage is additive work for a future session, not an
  architectural change, since it means adding YAML entries, not new
  code.
- Every `analyze` run with the knowledge base enabled re-embeds every
  chunk, even unchanged ones, because there is no content-hash check to
  skip them. The result is correct (stable IDs, stale chunks removed) but
  costs one embedding call per chunk per run. Skipping unchanged chunks is
  a pure optimization that was left out; correctness of the custom
  directory's content (never stale, never duplicated) was judged more
  important for the current scope.

## Alternatives Considered

**FAISS or another embedded vector library** instead of ChromaDB was
considered. ChromaDB was chosen for its persistent-client mode requiring
no separate server process, its native metadata filtering (used for
`source_counts`/`document_count`), and because the specification named
it explicitly.

**Downloading MITRE ATT&CK's full STIX bundle or the Sigma rules
repository at first run** was rejected outright by the "100% local and
offline" constraint - the tool must be fully functional on a machine
with no internet access at all, including on first run.

**Treating the knowledge base as required infrastructure** (failing
`analyze` if RAG is configured but unavailable) was rejected in favor of
graceful degradation, consistent with ADR-0001's project-wide philosophy
and the specification's explicit requirement that AI analysis "work
normally without RAG."

## Revision history

**Corrected after implementation.** The first version of this ADR stated
that `VectorStore.upsert` is idempotent, so re-indexing on every run was
safe. That was true of the vector store but false of the system: chunk IDs
defaulted to a random UUID per load, so every run added a complete second,
third, ... copy of every chunk. Measured with the real bundled sources, the
index grew 26 → 52 → 78 chunks over three runs and a single retrieval
returned the same passage several times, crowding other knowledge out of
`top_k`. The original unit test indexed only once and so could not see it.
The stable-ID and stale-removal decisions above are the fix, covered by
tests that index repeatedly, delete and shorten files, and simulate a
source that fails to load. The same review found that telemetry was less
fully disabled than this ADR first claimed (see the telemetry decision).
