"""Offline tests for triage.evaluation (fake store, no embeddings)."""

import json

import pytest
from langchain_core.documents import Document

from triage.evaluation import (
    KEV_ALERTS_PATH,
    evaluate,
    first_hit_rank,
    hit_rate,
    is_match,
    load_alerts,
    summarize,
)
from triage.ids import extract_cve_ids


class FakeDB:
    """Returns a fixed ranking per query text."""

    def __init__(self, rankings):
        self.rankings = rankings  # {text: [technique_id, ...]}

    def similarity_search_with_score(self, query, k):
        ids = self.rankings[query][:k]
        return [(Document(page_content=t, metadata={"technique_id": t}), 0.5 + i / 10)
                for i, t in enumerate(ids)]

    def get(self, ids, include=None):
        return {"documents": [f"{i}: x" for i in ids],
                "metadatas": [{"technique_id": i} for i in ids]}


def test_is_match_accepts_sub_of_acceptable_parent_only():
    assert is_match("T1110", ["T1110"])
    assert is_match("T1110.001", ["T1110"])          # sub of an acceptable parent
    assert not is_match("T1110", ["T1110.001"])      # parent is too vague
    assert not is_match("T1110.003", ["T1110.001"])  # sibling
    assert not is_match("T1120", ["T1110"])


def test_first_hit_rank():
    assert first_hit_rank(["T1", "T2", "T1110.001"], ["T1110"]) == 3
    assert first_hit_rank(["T1110", "T1110"], ["T1110"]) == 1
    assert first_hit_rank(["T1", "T2"], ["T1110"]) is None
    assert first_hit_rank([], ["T1110"]) is None


def test_hit_rate():
    ranks = [1, 3, None, 5]
    assert hit_rate(ranks, 1) == 0.25
    assert hit_rate(ranks, 3) == 0.5
    assert hit_rate(ranks, 5) == 0.75
    assert hit_rate([], 5) == 0.0


def test_evaluate_and_summarize_with_fake_store():
    alerts = [
        {"id": "a", "text": "q1", "acceptable_ids": ["T1110"], "split": "dev"},
        {"id": "b", "text": "q2", "acceptable_ids": ["T1486"], "split": "dev"},
        {"id": "c", "text": "q3", "acceptable_ids": ["T1046"], "split": "test"},
        {"id": "d", "text": "what is T1059?", "acceptable_ids": ["T1059"], "split": "test"},
    ]
    db = FakeDB({
        "q1": ["T1110.001", "T2", "T3"],               # hit @1 (sub-technique)
        "q2": ["T1", "T2", "T3", "T4", "T1486", "T6"],  # hit @5
        "q3": ["T1", "T2", "T3", "T4", "T5", "T1046"],  # rank 6: miss at k=5
    })
    results = evaluate(db, alerts, k=5)

    assert [r.rank for r in results] == [1, 5, None, 1]
    assert results[0].best_distance == 0.5
    assert results[3].best_distance is None  # exact ID lookup

    dev = summarize(results, "dev", threshold=0.55)
    assert dev == {"n": 2, "hit@1": 0.5, "hit@3": 0.5, "hit@5": 1.0, "refused": 0}
    test = summarize(results, "test", threshold=0.45)
    assert test["hit@1"] == 0.5 and test["hit@5"] == 0.5
    assert test["refused"] == 1  # q3 at 0.5 > 0.45; exact lookups are never refused


def test_evaluation_is_deterministic():
    alerts = [{"id": "a", "text": "q", "acceptable_ids": ["T2"], "split": "dev"}]
    db = FakeDB({"q": ["T1", "T2"]})
    assert evaluate(db, alerts) == evaluate(db, alerts)


def _write(tmp_path, rows):
    p = tmp_path / "alerts.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    return p


GOOD = {"id": "a", "text": "t", "acceptable_ids": ["T1"], "notes": "", "split": "dev"}


def test_load_alerts_validates(tmp_path):
    assert load_alerts(_write(tmp_path, [GOOD])) == [GOOD]
    with pytest.raises(ValueError, match="missing"):
        load_alerts(_write(tmp_path, [{"id": "a"}]))
    with pytest.raises(ValueError, match="split"):
        load_alerts(_write(tmp_path, [{**GOOD, "split": "train"}]))
    with pytest.raises(ValueError, match="duplicate"):
        load_alerts(_write(tmp_path, [GOOD, GOOD]))


def test_real_alert_file_is_valid():
    alerts = load_alerts()
    assert len(alerts) == 40
    assert all(1 <= len(a["acceptable_ids"]) <= 3 for a in alerts)


def test_real_kev_alert_file_is_valid():
    alerts = load_alerts(KEV_ALERTS_PATH)
    assert len(alerts) == 10
    for a in alerts:
        has_cve = bool(extract_cve_ids(a["text"]))
        assert a["expect"] in ("exact", "refuse", "search")
        assert has_cve == (a["expect"] != "search")
        assert bool(a["acceptable_ids"]) == (a["expect"] != "refuse")
        if has_cve:
            assert extract_cve_ids(a["text"]) == a["acceptable_ids"] + a["missing_ids"]
