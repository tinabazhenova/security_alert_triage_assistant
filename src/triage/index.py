"""Build and open the Chroma vector index of ATT&CK techniques.

Run from the repo root: PYTHONPATH=src python -m triage.index [--batch-size N] [--limit N]

Embeds locally (triage.llm.get_local_embeddings), so it uses no watsonx quota.

Re-runnable: technique IDs already in the collection are skipped, so an
interrupted build resumes where it stopped.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from langchain_chroma import Chroma
from langchain_core.embeddings import Embeddings

from triage.ingest.attack import TechniqueDoc, load_techniques

COLLECTION_NAME = "attack"
# Repo root is two levels above src/triage/. data/ is gitignored.
PERSIST_DIR = Path(__file__).resolve().parents[2] / "data" / "chroma_attack"


def get_db(
    embeddings: Embeddings | None = None, persist_dir: str | Path = PERSIST_DIR
) -> Chroma:
    """Open (or create) the persisted ATT&CK collection."""
    if embeddings is None:
        from triage.llm import get_local_embeddings

        embeddings = get_local_embeddings()
    return Chroma(
        collection_name=COLLECTION_NAME,
        persist_directory=str(persist_dir),
        embedding_function=embeddings,
    )


def chroma_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Drop values Chroma can't store: None (silently lost) and empty lists (rejected)."""
    return {k: v for k, v in metadata.items() if v is not None and v != []}


def build_index(
    db: Chroma | None = None,
    techniques: list[TechniqueDoc] | None = None,
    batch_size: int = 25,
) -> int:
    """Embed and add techniques not yet in the collection. Returns how many were added."""
    db = db if db is not None else get_db()
    techniques = techniques if techniques is not None else load_techniques()

    have = set(db.get(include=[])["ids"])
    ids = [t.metadata["technique_id"] for t in techniques]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate technique IDs in source data")

    todo = [t for t in techniques if t.metadata["technique_id"] not in have]
    print(f"{len(have)} already indexed, {len(todo)} to add")

    for i in range(0, len(todo), batch_size):
        batch = todo[i : i + batch_size]
        docs = [t.to_langchain() for t in batch]
        for d in docs:
            d.metadata = chroma_metadata(d.metadata)
        db.add_documents(docs, ids=[t.metadata["technique_id"] for t in batch])
        print(f"indexed {i + len(batch)}/{len(todo)}")
    return len(todo)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument(
        "--limit", type=int, default=None, help="index only the first N techniques"
    )
    args = parser.parse_args()

    techniques = load_techniques()[: args.limit]
    build_index(techniques=techniques, batch_size=args.batch_size)


if __name__ == "__main__":
    main()
