"""Retrieval over the ATT&CK index: exact ID lookup and vector search.

Distances are Chroma's default squared L2: LOWER means more similar.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# T1110 or T1110.001. Case-insensitive so "t1110" also counts; IDs are
# normalised to upper case. \b stops "T11100" or "XT1110" from matching.
TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


@dataclass(frozen=True)
class Hit:
    """One retrieved technique."""

    technique_id: str
    name: str
    text: str
    url: str | None = None
    # None for exact ID lookups (no similarity was computed).
    distance: float | None = None


def extract_technique_ids(text: str) -> list[str]:
    """Return technique IDs mentioned in text, upper-cased, in order, without repeats."""
    seen: dict[str, None] = {}
    for match in TECHNIQUE_ID_RE.finditer(text):
        seen.setdefault(match.group(0).upper(), None)
    return list(seen)


def _hit(text: str, metadata: dict[str, Any], distance: float | None = None) -> Hit:
    return Hit(
        technique_id=metadata["technique_id"],
        name=metadata.get("name", ""),
        text=text,
        url=metadata.get("url"),
        distance=distance,
    )


def lookup_ids(db: Any, ids: list[str]) -> list[Hit]:
    """Fetch records by technique ID straight from the local store.

    Uses Chroma's get(), which reads stored documents by key and never calls
    the embedding model. IDs not in the store are left out. Results keep the
    order of `ids`.
    """
    if not ids:
        return []
    got = db.get(ids=ids, include=["documents", "metadatas"])
    by_id = {
        md["technique_id"]: _hit(doc, md)
        for doc, md in zip(got["documents"], got["metadatas"])
    }
    return [by_id[i] for i in ids if i in by_id]


def search(db: Any, query: str, k: int = 5) -> list[Hit]:
    """Vector search. Embeds the query once. Best (lowest distance) first."""
    return [
        _hit(doc.page_content, doc.metadata, float(score))
        for doc, score in db.similarity_search_with_score(query, k=k)
    ]


def retrieve(db: Any, text: str, k: int = 5) -> list[Hit]:
    """What the assistant retrieves for text.

    If text names technique IDs, return those records by exact lookup (no
    embedding; empty if none exist). Otherwise run vector search.
    """
    ids = extract_technique_ids(text)
    if ids:
        return lookup_ids(db, ids)
    return search(db, text, k=k)
