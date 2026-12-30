"""Build and open the Chroma vector indexes: ATT&CK techniques and KEV entries.

Run from the repo root: python -m triage.index [--source kev] [--batch-size N] [--limit N]

Each source has its own folder and collection, so building one never touches the other.

Embeds locally (triage.llm.get_local_embeddings), so it uses no watsonx quota.

ATT&CK: IDs already in the collection are skipped, so an interrupted build
resumes where it stopped. KEV: every build rewrites all records and removes
entries CISA has withdrawn, because the catalog changes and answers show its dates.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from langchain_chroma import Chroma
from langchain_core.embeddings import Embeddings

from triage.ingest.attack import TechniqueDoc, load_techniques
from triage.ingest.kev import KevDoc, load_kev

COLLECTION_NAME = "attack"
# Repo root is two levels above src/triage/. data/ is gitignored.
PERSIST_DIR = Path(__file__).resolve().parents[2] / "data" / "chroma_attack"
KEV_COLLECTION_NAME = "kev"
KEV_PERSIST_DIR = PERSIST_DIR.with_name("chroma_kev")


def get_db(
    embeddings: Embeddings | None = None,
    persist_dir: str | Path = PERSIST_DIR,
    collection_name: str = COLLECTION_NAME,
) -> Chroma:
    """Open (or create) a persisted collection. Default: ATT&CK."""
    if embeddings is None:
        from triage.llm import get_local_embeddings

        embeddings = get_local_embeddings()
    return Chroma(
        collection_name=collection_name,
        persist_directory=str(persist_dir),
        embedding_function=embeddings,
    )


def get_kev_db(
    embeddings: Embeddings | None = None, persist_dir: str | Path = KEV_PERSIST_DIR
) -> Chroma:
    """Open (or create) the persisted KEV collection."""
    return get_db(embeddings, persist_dir, KEV_COLLECTION_NAME)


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


def build_kev_index(db: Chroma, records: list[KevDoc], batch_size: int = 25) -> int:
    """Make the collection match records exactly. Returns how many were written."""
    if not records:
        raise ValueError("no KEV records: refusing to empty the index")
    for i in range(0, len(records), batch_size):
        batch = records[i : i + batch_size]
        docs = [r.to_langchain() for r in batch]
        for d in docs:
            # Chroma merges metadata on upsert: a key left out keeps its old value,
            # and only an explicit None removes it.
            d.metadata = {k: None if v == [] else v for k, v in d.metadata.items()}
        db.add_documents(docs, ids=[r.metadata["id"] for r in batch])  # upserts
        print(f"indexed {i + len(batch)}/{len(records)}")

    withdrawn = set(db.get(include=[])["ids"]) - {r.metadata["id"] for r in records}
    if withdrawn:
        db.delete(ids=sorted(withdrawn))
        print(f"removed {len(withdrawn)} no longer in the catalog")
    return len(records)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", choices=("attack", "kev"), default="attack")
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument(
        "--limit", type=int, default=None, help="index only the first N techniques"
    )
    args = parser.parse_args()

    if args.source == "kev":
        if args.limit is not None:
            parser.error("--limit works only with ATT&CK: a KEV build removes unlisted records")
        build_kev_index(get_kev_db(), load_kev(), batch_size=args.batch_size)
        return
    techniques = load_techniques()[: args.limit]
    build_index(techniques=techniques, batch_size=args.batch_size)


if __name__ == "__main__":
    main()
