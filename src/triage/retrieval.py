"""Retrieval over the ATT&CK and KEV indexes: exact ID lookup and vector search.

Distances are Chroma's default squared L2: LOWER means more similar.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from triage.ids import extract_cve_ids, extract_technique_ids


@dataclass(frozen=True)
class Hit:
    """One retrieved record: an ATT&CK technique or a KEV entry."""

    id: str
    name: str
    text: str
    url: str | None = None
    # None for exact ID lookups (no similarity was computed).
    distance: float | None = None
    source: str = "attack"
    # When the source published the record and when we downloaded it (YYYY-MM-DD).
    # None if the index doesn't have it, as for all ATT&CK records so far.
    date: str | None = None
    downloaded: str | None = None


def _hit(text: str, metadata: dict[str, Any], distance: float | None = None) -> Hit:
    return Hit(
        id=metadata.get("id") or metadata["technique_id"],
        name=metadata.get("name", ""),
        text=text,
        url=metadata.get("url"),
        distance=distance,
        source=metadata.get("source", "attack"),
        date=metadata.get("date"),
        downloaded=metadata.get("downloaded"),
    )


def lookup_ids(db: Any, ids: list[str]) -> list[Hit]:
    """Fetch records by technique or CVE ID straight from the local store.

    Uses Chroma's get(), which reads stored documents by key and never calls
    the embedding model. IDs not in the store are left out. Results keep the
    order of `ids`.
    """
    if not ids:
        return []
    got = db.get(ids=ids, include=["documents", "metadatas"])
    hits = [_hit(doc, md) for doc, md in zip(got["documents"], got["metadatas"])]
    by_id = {h.id: h for h in hits}
    return [by_id[i] for i in ids if i in by_id]


def search(db: Any, query: str, k: int = 5) -> list[Hit]:
    """Vector search. Embeds the query once. Best (lowest distance) first."""
    return [
        _hit(doc.page_content, doc.metadata, float(score))
        for doc, score in db.similarity_search_with_score(query, k=k)
    ]


def retrieve(db: Any, text: str, k: int = 5) -> list[Hit]:
    """What the assistant retrieves from ATT&CK for text.

    If text names technique IDs, return those records by exact lookup (no
    embedding; empty if none exist). Otherwise run vector search.
    """
    ids = extract_technique_ids(text)
    if ids:
        return lookup_ids(db, ids)
    return search(db, text, k=k)


def retrieve_kev(db: Any, text: str, k: int = 5) -> list[Hit]:
    """The same rule for the KEV index: CVE IDs by exact lookup, else vector search."""
    ids = extract_cve_ids(text)
    if ids:
        return lookup_ids(db, ids)
    return search(db, text, k=k)
