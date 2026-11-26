"""Print the best (top-1) distance for on-topic and off-topic probe questions.

Used to choose NO_ANSWER_THRESHOLD in triage.answer. Retrieval only: embeds
locally, no LLM and no watsonx calls. Distances are squared L2, lower = closer.

Usage:  python scripts/score_probe.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from triage.answer import NO_ANSWER_THRESHOLD
from triage.index import get_db

# No technique IDs here: ID questions bypass vector search entirely.
ON_TOPIC = [
    "repeated failed SSH logins followed by a successful login",
    "someone keeps guessing passwords until one works",
    "weird traffic leaving a server at night",
    "powershell launched with an encoded command",
    "a new scheduled task was created to run a script at startup",
    "a user received an email with a malicious attachment",
    "files on the file server are being encrypted and renamed",
    "lsass process memory was dumped",
    "outbound DNS queries with very long random subdomains",
    "a new local administrator account was created",
]
OFF_TOPIC = [
    "what is the weather today?",
    "what's the capital of France?",
    "best pizza recipe",
    "how do I bake sourdough bread?",
    "who won the football world cup?",
    "recommend a good science fiction novel",
    "how many calories are in a banana?",
    "translate 'good morning' into Spanish",
    "what time does the train to Boston leave?",
    "how do I change a flat bicycle tire?",
]


def best(db, query):
    doc, score = db.similarity_search_with_score(query, k=1)[0]
    return score, doc.metadata["technique_id"], doc.metadata["name"]


def main() -> None:
    db = get_db()
    groups = {}
    for label, queries in (("ON-TOPIC", ON_TOPIC), ("OFF-TOPIC", OFF_TOPIC)):
        print(f"\n{label}")
        scores = []
        for q in queries:
            score, tid, name = best(db, q)
            scores.append(score)
            print(f"  {score:.3f}  {tid:10} {name:40.40}  | {q}")
        groups[label] = scores

    on_max, off_min = max(groups["ON-TOPIC"]), min(groups["OFF-TOPIC"])
    print(f"\non-topic max  {on_max:.3f}")
    print(f"off-topic min {off_min:.3f}")
    if on_max < off_min:
        print(f"separated; midpoint {(on_max + off_min) / 2:.3f}")
    else:
        print("NOT separated: the groups overlap")
    t = NO_ANSWER_THRESHOLD
    wrongly_refused = sum(s > t for s in groups["ON-TOPIC"])
    wrongly_answered = sum(s <= t for s in groups["OFF-TOPIC"])
    print(f"current threshold {t}: refuses {wrongly_refused}/10 on-topic, "
          f"answers {wrongly_answered}/10 off-topic")


if __name__ == "__main__":
    main()
