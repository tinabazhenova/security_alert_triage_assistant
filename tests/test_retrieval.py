"""Offline tests for triage.retrieval (fake embeddings, temp Chroma)."""

import pytest
from langchain_core.embeddings import DeterministicFakeEmbedding

from triage.index import build_index, get_db
from triage.ingest.attack import TechniqueDoc
from triage.retrieval import extract_technique_ids, lookup_ids, search


@pytest.mark.parametrize(
    "text, expected",
    [
        ("what is T1110?", ["T1110"]),
        ("T1110.001 and T1110.003", ["T1110.001", "T1110.003"]),
        ("lower case t1059.001 works", ["T1059.001"]),
        ("T1110, again T1110", ["T1110"]),
        ("T11100 and XT1110 are not IDs", []),
        ("no ids here", []),
    ],
)
def test_extract_technique_ids(text, expected):
    assert extract_technique_ids(text) == expected


class CountingEmbedding(DeterministicFakeEmbedding):
    """Fake embedding that counts query embeddings."""

    query_calls: int = 0

    def embed_query(self, text):
        self.query_calls += 1
        return super().embed_query(text)


@pytest.fixture
def db(tmp_path):
    db = get_db(embeddings=CountingEmbedding(size=16), persist_dir=tmp_path)
    techs = [
        TechniqueDoc(
            page_content=f"{tid}: {name}",
            metadata={"technique_id": tid, "name": name, "url": f"https://x/{tid}"},
        )
        for tid, name in [("T1110", "Brute Force"), ("T1110.001", "Password Guessing"),
                          ("T1021.004", "SSH")]
    ]
    build_index(db, techs)
    return db


def test_lookup_ids_reads_records_without_embedding(db):
    hits = lookup_ids(db, ["T1110.001", "T9999", "T1110"])
    assert [h.technique_id for h in hits] == ["T1110.001", "T1110"]  # order kept, missing dropped
    assert hits[0].name == "Password Guessing"
    assert hits[0].text == "T1110.001: Password Guessing"
    assert hits[0].url == "https://x/T1110.001"
    assert hits[0].distance is None
    assert db.embeddings.query_calls == 0


def test_lookup_ids_empty(db):
    assert lookup_ids(db, []) == []


def test_search_returns_sorted_distances(db):
    hits = search(db, "anything", k=3)
    assert len(hits) == 3
    distances = [h.distance for h in hits]
    assert distances == sorted(distances)
    assert db.embeddings.query_calls == 1
