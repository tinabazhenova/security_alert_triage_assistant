"""Throwaway exploration of the real ATT&CK data (Day 4).

Run from the repo root:  python scripts/explore_attack.py
Paste the output into docs/experiments.md as entry 0.
"""
import statistics

from triage.ingest.attack import load_techniques

docs = load_techniques()
subs = [d for d in docs if d.metadata["is_subtechnique"]]
lengths = [len(d.page_content) for d in docs]
long_docs = [d for d in docs if len(d.page_content) > 2000]  # ~512 tokens at 4 chars/token
no_tactics = [d for d in docs if not d.metadata["tactics"]]
short = [d for d in docs if len(d.page_content) < 200]

print(f"documents: {len(docs)}  (techniques: {len(docs) - len(subs)}, sub-techniques: {len(subs)})")
print(f"length chars: min={min(lengths)} median={int(statistics.median(lengths))} max={max(lengths)}")
print(f"longer than ~2000 chars (may exceed 512 tokens): {len(long_docs)}")
print(f"no tactics: {len(no_tactics)}   very short (<200 chars): {len(short)}")
print("\n--- sample document ---")
print(docs[0].page_content[:600])
print("\n--- 5 longest ---")
for d in sorted(docs, key=lambda d: -len(d.page_content))[:5]:
    print(d.metadata["technique_id"], d.metadata["name"], len(d.page_content))
