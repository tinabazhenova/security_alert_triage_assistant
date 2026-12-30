"""Retrieval-only evaluation on the labeled alerts. No LLM calls, no tokens.

Prints hit or miss for each alert (with the rank of the first correct result),
hit rate at 1, 3 and 5 for dev and test separately, and appends one row to the
"Retrieval evaluation runs" table in docs/experiments.md.

With --source kev it uses eval/kev_alerts.jsonl and the KEV index instead, and logs
to its own table. Exact lookups and refusals are pass/fail there, and hit@k covers
only the alerts without a CVE ID, so that easy lookups can't raise the hit rate.

Usage:  python scripts/evaluate.py [--source kev] [--no-log]
"""

import argparse
import datetime
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from triage.answer import NO_ANSWER_THRESHOLD, answer
from triage.evaluation import (
    ALERTS_PATH,
    KEV_ALERTS_PATH,
    KS,
    evaluate,
    load_alerts,
    summarize,
)
from triage.index import get_db, get_kev_db
from triage.retrieval import lookup_ids, retrieve_kev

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

KEV_SECTION = "## KEV evaluation runs"
KEV_HEADER = (
    f"{KEV_SECTION}\n\n"
    "Appended by `scripts/evaluate.py --source kev`. Lookups = alerts with a CVE ID where exactly "
    "the labeled entries were found and every CVE not in KEV was named. Refusals = alerts whose "
    "only CVE is not in KEV, refused with no LLM call. Hit@k covers only the alerts without a "
    "CVE ID.\n\n"
    "| Date | Commit | Alerts file | KEV download | Lookups dev / test | Refusals dev / test "
    "| Dev search hit@1 / @3 / @5 (n) | Test search hit@1 / @3 / @5 (n) | Refused dev / test |\n"
    "|---|---|---|---|---|---|---|---|---|\n"
)


def git_commit() -> str:
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    return sha + ("-dirty" if dirty else "")


def fmt(s) -> str:
    return " / ".join(f"{s[f'hit@{k}']:.0%}" for k in KS) + f" ({s['n']})"


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:8]


def append_row(row: str, section_title: str = SECTION, header: str = HEADER) -> None:
    text = EXPERIMENTS.read_text(encoding="utf-8")
    if section_title not in text:
        text = text.rstrip("\n") + "\n\n" + header
    # Insert at the end of this section's table, even if sections follow it.
    start = text.index(section_title)
    nxt = text.find("\n## ", start + len(section_title))
    end = len(text) if nxt == -1 else nxt
    section = text[start:end].rstrip("\n") + "\n" + row
    text = text[:start] + section + ("\n" + text[end:].lstrip("\n") if nxt != -1 else "")
    EXPERIMENTS.write_text(text, encoding="utf-8")
    print(f"\nappended to {EXPERIMENTS.name}:\n{row}", end="")


class NoLLM:
    def __init__(self):
        self.calls = 0

    def invoke(self, messages):
        self.calls += 1
        return "I don't know."


def check_ids(alert, db) -> bool:
    """Run the real answer() on an alert with CVE IDs, with a stub in place of the LLM."""
    llm = NoLLM()
    result = answer(alert["text"], None, llm, kev_db=db)
    said = result.note + result.text
    named = all(cve in said for cve in alert["missing_ids"])
    if alert["expect"] == "refuse":
        return result.reason == "unknown_id" and llm.calls == 0 and named
    return [h.id for h in result.sources] == alert["acceptable_ids"] and named


def evaluate_kev(log: bool) -> None:
    db = get_kev_db()
    downloaded = db.get(limit=1, include=["metadatas"])["metadatas"][0]["downloaded"]
    alerts = load_alerts(KEV_ALERTS_PATH)
    labeled = [i for a in alerts for i in a["acceptable_ids"]]
    absent = set(labeled) - {h.id for h in lookup_ids(db, labeled)}
    if absent:
        raise SystemExit(f"labeled CVEs missing from the index: {sorted(absent)}")

    passed = {}
    for split in ("dev", "test"):
        for expect in ("exact", "refuse"):
            rows = [a for a in alerts if (a["split"], a["expect"]) == (split, expect)]
            oks = [check_ids(a, db) for a in rows]
            passed[split, expect] = f"{sum(oks)}/{len(oks)}"
            for a, ok in zip(rows, oks):
                print(f"{split:4} {expect:6} {'pass' if ok else 'FAIL'}  {a['id']}")

    searches = [a for a in alerts if a["expect"] == "search"]
    results = evaluate(db, searches, k=max(KS), retrieve_fn=retrieve_kev)
    print_results(results)
    dev = summarize(results, "dev", threshold=NO_ANSWER_THRESHOLD)
    test = summarize(results, "test", threshold=NO_ANSWER_THRESHOLD)
    print_summary(dev, test)
    if log:
        append_row(
            f"| {datetime.date.today()} | `{git_commit()}` | `{file_hash(KEV_ALERTS_PATH)}` "
            f"| {downloaded} | {passed['dev', 'exact']} / {passed['test', 'exact']} "
            f"| {passed['dev', 'refuse']} / {passed['test', 'refuse']} "
            f"| {fmt(dev)} | {fmt(test)} | {dev['refused']} / {test['refused']} |\n",
            KEV_SECTION, KEV_HEADER)


def print_results(results) -> None:
    for split in ("dev", "test"):
        print(f"\n{split.upper()}")
        for r in (r for r in results if r.split == split):
            status = f"hit @{r.rank}" if r.rank else "MISS  "
            print(f"  {status:7} {r.best_distance:.3f}  {r.alert_id:10} "
                  f"want {','.join(r.acceptable_ids):28} got {' '.join(r.retrieved_ids)}")


def print_summary(dev, test) -> None:
    print()
    for name, s in (("dev", dev), ("test", test)):
        print(f"{name:4} hit@1/@3/@5: {fmt(s)}   refused by threshold: {s['refused']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", choices=("attack", "kev"), default="attack")
    parser.add_argument("--no-log", action="store_true", help="don't append to experiments.md")
    args = parser.parse_args()

    if args.source == "kev":
        evaluate_kev(log=not args.no_log)
        return

    k = max(KS)
    alerts = load_alerts()
    results = evaluate(get_db(), alerts, k=k)
    print_results(results)
    dev = summarize(results, "dev", threshold=NO_ANSWER_THRESHOLD)
    test = summarize(results, "test", threshold=NO_ANSWER_THRESHOLD)
    print_summary(dev, test)

    if not args.no_log:
        append_row(f"| {datetime.date.today()} | `{git_commit()}` | `{file_hash(ALERTS_PATH)}` "
                   f"| {k} | {fmt(dev)} | {fmt(test)} "
                   f"| {dev['refused']} / {test['refused']} |\n")


if __name__ == "__main__":
    main()
