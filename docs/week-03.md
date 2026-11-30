# Week 3 note (2026-11-28 to 2026-11-29): v0.3.0

**Goal for the week:** replace hand-judged questions with a labeled, repeatable retrieval measurement, and find out why retrieval misses. Status: **done**, and tagged `v0.3.0`.

## What works
- **Evaluation set** (`eval/alerts.jsonl`): 40 alerts written as realistic SIEM/EDR text across 8 categories, 24 dev / 16 test, 11 hard, 1–3 acceptable IDs each. It includes the three known misses (SSH logins, file encryption, DNS) rewritten as log lines. The labels were committed (`23e7c75`) before any retrieval ran.
- **Retrieval evaluation** (`python scripts/evaluate.py`): runs the assistant's own `retrieve()`, with no LLM and no tokens. It prints the rank of the first correct result for each alert and hit@1/3/5 for dev and test, and appends a row (date, commit, alerts-file hash) to `docs/experiments.md`.
- **Reproducible:** two runs on 2026-11-28 and one on 2026-11-29 gave identical numbers.
- **Tooling:** 70 offline tests (the metric is tested with a fake store), ruff clean.

## Baseline (experiments entry 4)

| Split | Hit@1 | Hit@3 | Hit@5 |
|---|---|---|---|
| dev (24) | 17% | 29% | 42% |
| test (16) | 19% | 50% | 62% |

- Hard alerts: 2/11 hit at 5.
- The "I don't know" threshold refused none of the on-topic alerts, and none of the misses either: wrong results look as confident as right ones.

## Why it misses (14 dev misses)

| Cause | Count |
|---|---|
| Ranking problem | 10 |
| Right record but poor chunk | 4 |
| Vague alert text / technique missing / wrong label | 0 |

## What I learned
- **Exact tool names get lost in vector search.** T1490 contains the word "vssadmin" and still ranked 47th for a vssadmin alert. PsExec, AnyDesk and whoami showed the same pattern.
- **ATT&CK text is abstract.** It leaves out the tools and artifacts analysts actually see (rclone, MEGA, ICMP, ransom-note files).
- **Truncation was not the problem:** none of the dev misses came from the 512-token limit, so the long-records decision can wait.
- **Labels first, test split blind:** the miss analysis covers dev only, so test stays an honest check of future changes.

## Next week
- **Hybrid search (BM25 + vector)** for the ranking problems, measured with `scripts/evaluate.py` (target: dev hit@5 above 42%, confirmed on test).
- Add hit@20/30 to the report, to measure the candidate pool for a reranker.
- **Richer records:** add linked software names and procedure examples from the ATT&CK bundle, for the poor-chunk misses.
- Review the 40 labels (drafted with Claude) before treating the numbers as final.
- Carried over from week 2: the prompt rule for "no technique fits" and a citation check against the full local data.
