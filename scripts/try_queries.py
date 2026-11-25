"""Run five probe queries against the ATT&CK index (Day 5).

Scores are Chroma's default L2 distance: LOWER means more similar.

Usage:  python scripts/try_queries.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from triage.index import get_db

QUERIES = [
    "repeated failed SSH logins followed by a successful login",   # clear
    "weird traffic leaving a server at night",                      # vague
    "what is T1110?",                                               # an ID
    "someone keeps guessing passwords until one works",             # paraphrase
    "what is the weather today?",                                   # irrelevant
]

db = get_db()
for q in QUERIES:
    print(f"\n{q}")
    for doc, score in db.similarity_search_with_score(q, k=5):
        print(f"  {score:.3f}  {doc.metadata['technique_id']:10} {doc.metadata['name']}")
