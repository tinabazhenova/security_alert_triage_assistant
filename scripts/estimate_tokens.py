"""Estimate embedding tokens for the ATT&CK index before spending watsonx quota.

Makes no watsonx calls. By default counts tokens exactly with the embedding
model's own tokenizer (downloaded once from Hugging Face, then cached); use
--rough for the offline ~4 chars/token guess, which overestimates.

Usage:
    python scripts/estimate_tokens.py [--rough] [--quota 300000]
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from triage.index import COLLECTION_NAME, PERSIST_DIR
from triage.ingest.attack import load_techniques

CAP = 512  # TRUNCATE_INPUT_TOKENS in triage.llm: tokens past this are not billed
TOKENIZER_ID = "ibm-granite/granite-embedding-278m-multilingual"


def count_tokens(texts: list[str], rough: bool) -> tuple[list[int], str]:
    if rough:
        return [round(len(t) / 4) for t in texts], "rough (~4 chars/token)"
    from tokenizers import Tokenizer

    tok = Tokenizer.from_pretrained(TOKENIZER_ID)
    return [len(e.ids) for e in tok.encode_batch(texts)], f"exact ({TOKENIZER_ID})"


def indexed_ids() -> set[str]:
    """IDs already in the local Chroma index (read directly, no embeddings needed)."""
    if not PERSIST_DIR.exists():
        return set()
    import chromadb

    client = chromadb.PersistentClient(path=str(PERSIST_DIR))
    if COLLECTION_NAME not in {c.name for c in client.list_collections()}:
        return set()
    return set(client.get_collection(COLLECTION_NAME).get(include=[])["ids"])


def billed(tokens: list[int], cap: int) -> int:
    return sum(min(t, cap) for t in tokens)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rough", action="store_true", help="chars/4 instead of tokenizer")
    parser.add_argument("--quota", type=int, default=300_000, help="monthly token quota")
    args = parser.parse_args()

    docs = load_techniques()
    tokens, method = count_tokens([d.page_content for d in docs], args.rough)
    have = indexed_ids()
    ids = [d.metadata["technique_id"] for d in docs]
    is_sub = [d.metadata["is_subtechnique"] for d in docs]

    def pct(n: int) -> str:
        return f"{n:>9,}  ({n / args.quota:5.1%} of quota)"

    print(f"method: {method}")
    print(f"records: {len(docs)}   raw tokens (no cap): {sum(tokens):,}")
    print(f"full index at cap {CAP}:    {pct(billed(tokens, CAP))}")
    for cap in (256, 128):
        print(f"  if cap were {cap}:      {pct(billed(tokens, cap))}")

    parents = [t for t, s in zip(tokens, is_sub) if not s]
    print(f"parent techniques only ({len(parents)}): {pct(billed(parents, CAP))}")

    todo = [t for t, i in zip(tokens, ids) if i not in have]
    print(f"already indexed: {len(have)}   left to embed ({len(todo)}): {pct(billed(todo, CAP))}")

    over = sorted(((t, i) for t, i in zip(tokens, ids) if t > CAP), reverse=True)
    print(f"records over {CAP} tokens (truncated): {len(over)}")
    for t, i in over[:5]:
        print(f"  {i:10} {t:,}")


if __name__ == "__main__":
    main()
