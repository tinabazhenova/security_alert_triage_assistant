"""Offline tests for CVE lookup, KEV search, refusals and dates in answers.

Uses real temporary Chroma collections with fake embeddings. The LLM is a fake.
"""

import pytest
from langchain_core.embeddings import DeterministicFakeEmbedding

from triage import answer as ans
from triage.ids import extract_cve_ids, extract_technique_ids
from triage.index import build_index, build_kev_index, get_db, get_kev_db
from triage.ingest.attack import TechniqueDoc
from triage.ingest.kev import KevDoc
from triage.retrieval import Hit, retrieve_kev


class CountingEmbedding(DeterministicFakeEmbedding):
    query_calls: int = 0

    def embed_query(self, text):
        self.query_calls += 1
        return super().embed_query(text)


class FakeLLM:
    def __init__(self, reply="Command injection [CVE-2024-3400]."):
        self.reply = reply
        self.calls = []

    def invoke(self, messages):
        self.calls.append(messages)
        return self.reply


def record(cve_id, text="text", **metadata):
    return KevDoc(f"{cve_id}: {text}", {
        "source": "kev", "id": cve_id, "date": "2024-04-12", "downloaded": "2026-12-29",
        "name": f"name {cve_id}", "notes": None, "cwes": [], **metadata})


PANOS, LOG4J = record("CVE-2024-3400"), record("CVE-2021-44228")


@pytest.fixture
def kev_db(tmp_path):
    db = get_kev_db(CountingEmbedding(size=16), tmp_path / "kev")
    build_kev_index(db, [PANOS, LOG4J])
    return db


@pytest.fixture
def attack_db(tmp_path):
    db = get_db(CountingEmbedding(size=16), tmp_path / "attack")
    build_index(db, [TechniqueDoc("T1190: Exploit Public-Facing Application",
                                  {"technique_id": "T1190", "name": "Exploit"})])
    return db


# --- exact lookup ------------------------------------------------------------


def test_cve_goes_to_lookup_without_embedding(attack_db, kev_db):
    llm = FakeLLM()
    result = ans.answer("alert for cve-2024-3400", attack_db, llm, kev_db=kev_db)

    assert [h.id for h in result.sources] == ["CVE-2024-3400"]
    assert result.sources[0].distance is None
    assert result.cited_ids == ["CVE-2024-3400"] and result.verified and result.note == ""
    assert attack_db.embeddings.query_calls == kev_db.embeddings.query_calls == 0
    (_, system), (_, user) = llm.calls[0]
    assert system == ans.KEV_SYSTEM_PROMPT
    assert '<kev_entry id="CVE-2024-3400">' in user


def test_unknown_cve_is_refused_without_llm_and_without_implying_safety(attack_db, kev_db):
    llm = FakeLLM()
    result = ans.answer("is CVE-2024-3094 a problem?", attack_db, llm, kev_db=kev_db)

    assert result.reason == "unknown_id" and not result.used_llm and result.verified
    assert "CVE-2024-3094 is not in the KEV data I have" in result.text
    assert "downloaded 2026-12-29" in result.text
    assert "may still be exploited" in result.text
    assert "not exploited" not in result.text
    assert llm.calls == []
    assert kev_db.embeddings.query_calls == 0


def test_partly_known_cves_answer_and_name_the_missing_one(attack_db, kev_db):
    result = ans.answer("CVE-2024-3400 and CVE-2024-3094", attack_db, FakeLLM(), kev_db=kev_db)
    assert result.used_llm
    assert "CVE-2024-3094 is not in the KEV data I have" in result.note
    assert "CVE-2024-3400" not in result.note


def test_technique_and_cve_in_one_question(attack_db, kev_db):
    llm = FakeLLM("Exploited [CVE-2024-3400] [T1190].")
    result = ans.answer("T1190 with CVE-2024-3400", attack_db, llm, kev_db=kev_db)
    assert [h.id for h in result.sources] == ["T1190", "CVE-2024-3400"]
    assert result.verified


def test_unknown_technique_and_unknown_cve_are_both_named(attack_db, kev_db):
    text = ans.answer("T9999 CVE-2024-3094", attack_db, FakeLLM(), kev_db=kev_db).text
    assert "T9999 is not in the local ATT&CK data" in text
    assert "CVE-2024-3094 is not in the KEV data I have" in text


def test_invented_cve_citation_is_flagged(attack_db, kev_db):
    llm = FakeLLM("See [CVE-2024-3400] and [CVE-2099-0001].")
    result = ans.answer("CVE-2024-3400", attack_db, llm, kev_db=kev_db)
    assert result.invalid_citations == ["CVE-2099-0001"] and not result.verified


def test_missing_kev_index_is_not_reported_as_missing_cve(attack_db, tmp_path):
    empty = get_kev_db(CountingEmbedding(size=16), tmp_path / "empty")
    for kev_db in (None, empty):
        result = ans.answer("CVE-2024-3400", attack_db, FakeLLM(), kev_db=kev_db)
        assert result.reason == "no_kev_data" and "not in" not in result.text


def test_kev_prompt_has_no_ids_to_copy():
    prompt = ans.KEV_SYSTEM_PROMPT
    assert extract_cve_ids(prompt) + extract_technique_ids(prompt) == []


# --- search ------------------------------------------------------------------


def test_question_without_ids_searches_attack_only_by_default(attack_db, kev_db):
    llm = FakeLLM("[T1190]")
    result = ans.answer("exploit", attack_db, llm, threshold=99, kev_db=kev_db)
    assert [h.id for h in result.sources] == ["T1190"]
    assert kev_db.embeddings.query_calls == 0
    assert llm.calls[0][0] == ("system", ans.SYSTEM_PROMPT)


def test_source_kev_searches_kev(attack_db, kev_db):
    result = ans.answer("firewall", attack_db, FakeLLM(), threshold=99, kev_db=kev_db,
                        source="kev")
    assert {h.id for h in result.sources} == {"CVE-2024-3400", "CVE-2021-44228"}
    assert attack_db.embeddings.query_calls == 0

    refused = ans.answer("firewall", attack_db, FakeLLM(), threshold=-1, kev_db=kev_db,
                         source="kev")
    assert refused.text == ans.KEV_DONT_KNOW and refused.reason == "no_match"


def test_retrieve_kev(kev_db):
    assert [h.id for h in retrieve_kev(kev_db, "cve-2021-44228")] == ["CVE-2021-44228"]
    assert retrieve_kev(kev_db, "CVE-2024-3094") == []
    assert len(retrieve_kev(kev_db, "log4j", k=2)) == 2


# --- dates -------------------------------------------------------------------


def test_provenance_with_dates():
    hit = Hit("CVE-2024-3400", "n", "t", source="kev", date="2024-05-01", downloaded="2026-12-27")
    assert ans.provenance(hit) == "KEV, added 2024-05-01, data downloaded 2026-12-27"


def test_missing_dates_are_said_to_be_missing(attack_db, kev_db):
    # Through the real store: Chroma drops None, so the keys are absent there.
    build_kev_index(kev_db, [record("CVE-2024-3400", date=None, downloaded=None)])
    result = ans.answer("CVE-2024-3400", attack_db, FakeLLM(), kev_db=kev_db)
    assert ans.provenance(result.sources[0]) == (
        "KEV, date added not recorded, download date not recorded")
    unknown = ans.answer("CVE-2024-3094", attack_db, FakeLLM(), kev_db=kev_db)
    assert "download date not recorded" in unknown.text and "None" not in unknown.text


def test_attack_records_have_no_dates_yet(attack_db):
    hit = ans.answer("T1190", attack_db, FakeLLM("[T1190]")).sources[0]
    assert ans.provenance(hit) == "ATT&CK, date added not recorded, download date not recorded"


# --- index -------------------------------------------------------------------


def test_rebuild_updates_changed_and_removes_withdrawn_records(kev_db):
    newer = record("CVE-2024-3400", "new text", downloaded="2027-01-05")
    build_kev_index(kev_db, [newer])
    got = kev_db.get()
    assert got["ids"] == ["CVE-2024-3400"]
    assert got["documents"] == ["CVE-2024-3400: new text"]
    assert got["metadatas"][0]["downloaded"] == "2027-01-05"


def test_empty_build_is_refused(kev_db):
    with pytest.raises(ValueError):
        build_kev_index(kev_db, [])
    assert len(kev_db.get()["ids"]) == 2
