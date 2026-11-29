"""Retrieval-only evaluation on eval/alerts.jsonl. No LLM calls, no tokens.

Prints hit or miss for each alert (with the rank of the first correct result),
hit rate at 1, 3 and 5 for dev and test separately, and appends one row to the
"Retrieval evaluation runs" table in docs/experiments.md.

Usage:  python scripts/evaluate.py [--no-log]
"""

import argparse
import datetime
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from triage.answer import NO_ANSWER_THRESHOLD
from triage.evaluation import ALERTS_PATH, KS, evaluate, load_alerts, summarize
from triage.index import get_db

EXPERIMENTS = ROOT / "docs" / "experiments.md"
SECTION = "## Retrieval evaluation runs"
HEADER = (
    f"{SECTION}\n\n"
    "Appended by `scripts/evaluate.py`. Hit@k = share of alerts with a correct ID in the "
    "top k. Refused = alerts whose best distance is above the \"I don't know\" threshold.\n\n"
    "| Date | Commit | Alerts file | k | Dev hit@1 / @3 / @5 (n) | Test hit@1 / @3 / @5 (n) "
    "| Refused dev / test |\n"
    "|---|---|---|---|---|---|---|\n"
)


def git_commit() -> str:
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    return sha + ("-dirty" if dirty else "")


def fmt(s) -> str:
    return " / ".join(f"{s[f'hit@{k}']:.0%}" for k in KS) + f" ({s['n']})"


def append_row(dev, test, k) -> None:
    alerts_hash = hashlib.sha256(ALERTS_PATH.read_bytes()).hexdigest()[:8]
    row = (f"| {datetime.date.today()} | `{git_commit()}` | `{alerts_hash}` | {k} "
           f"| {fmt(dev)} | {fmt(test)} | {dev['refused']} / {test['refused']} |\n")
    text = EXPERIMENTS.read_text(encoding="utf-8")
    if SECTION not in text:
        text = text.rstrip("\n") + "\n\n" + HEADER
    # Insert at the end of this section's table, even if sections follow it.
    start = text.index(SECTION)
    nxt = text.find("\n## ", start + len(SECTION))
    end = len(text) if nxt == -1 else nxt
    section = text[start:end].rstrip("\n") + "\n" + row
    text = text[:start] + section + ("\n" + text[end:].lstrip("\n") if nxt != -1 else "")
    EXPERIMENTS.write_text(text, encoding="utf-8")
    print(f"\nappended to {EXPERIMENTS.name}:\n{row}", end="")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-log", action="store_true", help="don't append to experiments.md")
    args = parser.parse_args()

    k = max(KS)
    alerts = load_alerts()
    results = evaluate(get_db(), alerts, k=k)

    for split in ("dev", "test"):
        print(f"\n{split.upper()}")
        for r in (r for r in results if r.split == split):
            status = f"hit @{r.rank}" if r.rank else "MISS  "
            print(f"  {status:7} {r.best_distance:.3f}  {r.alert_id:10} "
                  f"want {','.join(r.acceptable_ids):28} got {' '.join(r.retrieved_ids)}")

    dev = summarize(results, "dev", threshold=NO_ANSWER_THRESHOLD)
    test = summarize(results, "test", threshold=NO_ANSWER_THRESHOLD)
    print()
    for name, s in (("dev", dev), ("test", test)):
        print(f"{name:4} hit@1/@3/@5: {fmt(s)}   refused by threshold: {s['refused']}")

    if not args.no_log:
        append_row(dev, test, k)


if __name__ == "__main__":
    main()
