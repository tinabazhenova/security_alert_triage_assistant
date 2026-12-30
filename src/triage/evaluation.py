"""Retrieval evaluation: hit rate at k over labeled alerts. No LLM calls.

Match rule: a retrieved ID counts as correct if it is one of the alert's
acceptable IDs, or a sub-technique of an acceptable parent (T1110.001 counts
for T1110). A parent never counts for an acceptable sub-technique.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from triage.retrieval import retrieve

ALERTS_PATH = Path(__file__).resolve().parents[2] / "eval" / "alerts.jsonl"
KEV_ALERTS_PATH = ALERTS_PATH.with_name("kev_alerts.jsonl")
KS = (1, 3, 5)
REQUIRED_FIELDS = ("id", "text", "acceptable_ids", "notes", "split")


@dataclass(frozen=True)
class AlertResult:
    alert_id: str
    split: str
    acceptable_ids: list[str]
    retrieved_ids: list[str]
    rank: int | None  # 1-based rank of the first correct result; None = miss
    best_distance: float | None


def load_alerts(path: str | Path = ALERTS_PATH) -> list[dict[str, Any]]:
    alerts = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            alert = json.loads(line)
            missing = [k for k in REQUIRED_FIELDS if k not in alert]
            if missing:
                raise ValueError(f"line {n}: missing {missing}")
            if alert["split"] not in ("dev", "test"):
                raise ValueError(f"line {n}: split must be dev or test")
            alerts.append(alert)
    ids = [a["id"] for a in alerts]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate alert ids")
    return alerts


def is_match(retrieved_id: str, acceptable_ids: list[str]) -> bool:
    return retrieved_id in acceptable_ids or retrieved_id.split(".")[0] in acceptable_ids


def first_hit_rank(retrieved_ids: list[str], acceptable_ids: list[str]) -> int | None:
    for rank, tid in enumerate(retrieved_ids, 1):
        if is_match(tid, acceptable_ids):
            return rank
    return None


def hit_rate(ranks: list[int | None], k: int) -> float:
    """Share of alerts whose first correct result is at rank k or better."""
    if not ranks:
        return 0.0
    return sum(r is not None and r <= k for r in ranks) / len(ranks)


def evaluate(
    db: Any, alerts: list[dict[str, Any]], k: int = max(KS), retrieve_fn=retrieve
) -> list[AlertResult]:
    results = []
    for alert in alerts:
        hits = retrieve_fn(db, alert["text"], k=k)
        retrieved = [h.id for h in hits]
        results.append(
            AlertResult(
                alert_id=alert["id"],
                split=alert["split"],
                acceptable_ids=list(alert["acceptable_ids"]),
                retrieved_ids=retrieved,
                rank=first_hit_rank(retrieved, alert["acceptable_ids"]),
                best_distance=hits[0].distance if hits else None,
            )
        )
    return results


def summarize(results: list[AlertResult], split: str, ks=KS, threshold: float | None = None):
    """Return {"n", "hit@k"..., "refused"} for one split."""
    rows = [r for r in results if r.split == split]
    out: dict[str, Any] = {"n": len(rows)}
    for k in ks:
        out[f"hit@{k}"] = hit_rate([r.rank for r in rows], k)
    if threshold is not None:
        # On-topic alerts that the "I don't know" threshold would refuse.
        out["refused"] = sum(
            r.best_distance is not None and r.best_distance > threshold for r in rows
        )
    return out
