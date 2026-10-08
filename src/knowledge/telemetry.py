"""A ChromaDB product-telemetry client that does nothing.

`Settings(anonymized_telemetry=False)` alone is not enough to honor this
project's "no telemetry" promise. With ChromaDB's default client
(`chromadb.telemetry.product.posthog.Posthog`):

* Every captured event still calls `posthog.capture(...)`; "disabled" only
  makes the PostHog library return early. When the installed `posthog`
  release has a different signature than ChromaDB expects, that call raises
  and ChromaDB logs a misleading `Failed to send telemetry event ...` error
  on every run.
* Building each event reads `user_id`, which writes a persistent anonymous
  identifier to `~/.cache/chroma/telemetry_user_id` - a tracking-ID file
  created on the user's disk for a feature that was switched off.

Selecting this class through `Settings(chroma_product_telemetry_impl=...)`
(see `src.knowledge.vector_store`) removes that code path entirely, so
behavior no longer depends on which `posthog` version happens to be
installed.
"""

from __future__ import annotations

from chromadb.telemetry.product import ProductTelemetryClient, ProductTelemetryEvent
from overrides import override


class NoOpProductTelemetry(ProductTelemetryClient):
    """Discards every event; reads and writes nothing.

    ChromaDB enforces `@override` on its component subclasses at class
    creation time, so the decorator is required, not decorative: without
    it the vector store fails to initialize.
    """

    @override
    def capture(self, event: ProductTelemetryEvent) -> None:
        return None
