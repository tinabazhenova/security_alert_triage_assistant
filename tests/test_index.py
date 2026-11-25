"""Offline tests for the Chroma index build (fake embeddings, temp dir)."""

import pytest
from langchain_core.embeddings import DeterministicFakeEmbedding

from triage.index import build_index, chroma_metadata, get_db
from triage.ingest.attack import TechniqueDoc


def _tech(tid, **extra):
    md = {"technique_id": tid, "name": f"name {tid}", "tactics": ["execution"],
          "platforms": ["Windows"], "parent_id": None, **extra}
    return TechniqueDoc(page_content=f"{tid}: text", metadata=md)


@pytest.fixture
def db(tmp_path):
    return get_db(embeddings=DeterministicFakeEmbedding(size=16), persist_dir=tmp_path)


def test_chroma_metadata_drops_none_and_empty_lists():
    assert chroma_metadata({"a": None, "b": [], "c": ["x"], "d": False}) == {
        "c": ["x"], "d": False}


def test_build_index_adds_then_skips_existing(db):
    techs = [_tech("T1001"), _tech("T1002"), _tech("T1003", platforms=[])]
    assert build_index(db, techs, batch_size=2) == 3
    assert sorted(db.get(include=[])["ids"]) == ["T1001", "T1002", "T1003"]

    # Re-run: nothing new to embed.
    assert build_index(db, techs + [_tech("T1004")]) == 1
    assert len(db.get(include=[])["ids"]) == 4


def test_build_index_keeps_list_metadata(db):
    build_index(db, [_tech("T1001")])
    md = db.get(ids=["T1001"])["metadatas"][0]
    assert md["tactics"] == ["execution"]
    assert "parent_id" not in md


def test_build_index_rejects_duplicate_ids(db):
    with pytest.raises(ValueError, match="duplicate"):
        build_index(db, [_tech("T1001"), _tech("T1001")])
