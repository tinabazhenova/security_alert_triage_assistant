"""Offline tests for triage.answer. The LLM and the vector store are fakes."""

import pytest
from langchain_core.documents import Document
from langchain_core.messages import AIMessage

from triage import answer as ans
from triage.retrieval import Hit

RECORDS = {
    "T1110": "T1110: Brute Force\nTactics: credential-access\n\nAdversaries may guess passwords.",
    "T1110.001": "T1110.001: Password Guessing\n\nAdversaries may guess passwords.",
}


class FakeDB:
    """Stands in for Chroma. Records which methods were called."""

    def __init__(self, results=()):
        self.results = list(results)  # [(technique_id, distance)] for vector search
        self.searches = []
        self.gets = []

    def get(self, ids, include=None):
        self.gets.append(ids)
        found = [i for i in ids if i in RECORDS]
        return {
            "ids": found,
            "documents": [RECORDS[i] for i in found],
            "metadatas": [{"technique_id": i, "name": RECORDS[i].split(": ")[1].split("\n")[0]}
                          for i in found],
        }

    def similarity_search_with_score(self, query, k):
        self.searches.append(query)
        return [
            (Document(page_content=RECORDS[tid], metadata={"technique_id": tid, "name": tid}), d)
            for tid, d in self.results[:k]
        ]


class FakeLLM:
    def __init__(self, reply="Brute force [T1110]."):
        self.reply = reply
        self.calls = []

    def invoke(self, messages):
        self.calls.append(messages)
        return AIMessage(content=self.reply)


def test_answers_with_citations_from_retrieved_context():
    db = FakeDB([("T1110.001", 0.65), ("T1110", 0.70)])
    llm = FakeLLM("Repeated guessing is password guessing [T1110.001], part of [T1110].")

    result = ans.answer("someone keeps guessing passwords", db, llm)

    assert result.used_llm and result.reason == "llm"
    assert result.cited_ids == ["T1110.001", "T1110"]
    assert [h.technique_id for h in result.sources] == ["T1110.001", "T1110"]
    assert len(llm.calls) == 1


def test_prompt_contains_rules_context_and_question():
    db = FakeDB([("T1110", 0.5)])
    llm = FakeLLM()
    ans.answer("what is brute force?", db, llm)

    (system_role, system), (user_role, user) = llm.calls[0]
    assert (system_role, user_role) == ("system", "user")
    assert "ONLY" in system and "[T1110]" in system and "Never invent" in system
    assert '<technique id="T1110">' in user
    assert RECORDS["T1110"] in user
    assert "<question>\nwhat is brute force?\n</question>" in user


def test_dont_know_skips_llm_when_best_distance_above_threshold():
    db = FakeDB([("T1110", 0.83)])
    llm = FakeLLM()

    result = ans.answer("what is the weather today?", db, llm, threshold=0.76)

    assert result.reason == "no_match"
    assert result.text == ans.DONT_KNOW
    assert not result.used_llm
    assert llm.calls == []


def test_distance_at_threshold_still_answers():
    llm = FakeLLM()
    ans.answer("q", FakeDB([("T1110", 0.76)]), llm, threshold=0.76)
    assert len(llm.calls) == 1


def test_no_results_means_dont_know():
    llm = FakeLLM()
    result = ans.answer("q", FakeDB([]), llm)
    assert result.reason == "no_match" and llm.calls == []


def test_exact_id_uses_lookup_not_vector_search():
    db = FakeDB([("T1110.001", 0.1)])
    llm = FakeLLM()

    result = ans.answer("what is T1110?", db, llm)

    assert db.searches == []  # no embedding call
    assert db.gets == [["T1110"]]
    assert [h.technique_id for h in result.sources] == ["T1110"]
    assert result.sources[0].distance is None
    assert len(llm.calls) == 1


def test_unknown_id_skips_llm():
    db = FakeDB()
    llm = FakeLLM()

    result = ans.answer("what is T9999?", db, llm)

    assert result.reason == "unknown_id"
    assert "T9999" in result.text
    assert llm.calls == [] and db.searches == []


def test_partially_known_ids_answer_from_known_ones():
    db = FakeDB()
    llm = FakeLLM()
    result = ans.answer("compare T1110 and T9999", db, llm)
    assert [h.technique_id for h in result.sources] == ["T1110"]
    assert len(llm.calls) == 1


def test_valid_citations_are_verified():
    result = ans.answer("q", FakeDB([("T1110", 0.5)]), FakeLLM("Brute force [T1110]."))
    assert result.verified and result.invalid_citations == []


def test_invented_citation_is_flagged():
    result = ans.answer("q", FakeDB([("T1110", 0.5)]), FakeLLM("See [T1110] and [T9999]."))
    assert not result.verified
    assert result.cited_ids == ["T1110", "T9999"]
    assert result.invalid_citations == ["T9999"]


def test_unbracketed_invented_id_is_still_flagged():
    result = ans.answer("q", FakeDB([("T1110", 0.5)]), FakeLLM("Related to T1120 [T1110]."))
    assert result.invalid_citations == ["T1120"] and not result.verified


def test_answer_without_citations_is_unverified():
    result = ans.answer("q", FakeDB([("T1110", 0.5)]), FakeLLM("Someone guesses passwords."))
    assert result.used_llm and result.reason == "llm"
    assert result.cited_ids == [] and not result.verified


@pytest.mark.parametrize("reply", ["I don't know.", "  i don\u2019t know, sorry", "I don't know"])
def test_model_dont_know_becomes_standard_reply(reply):
    result = ans.answer("q", FakeDB([("T1110", 0.5)]), FakeLLM(reply))
    assert result.reason == "model_dont_know"
    assert result.text == ans.MODEL_DONT_KNOW
    assert result.used_llm and result.verified


def test_refusals_without_llm_are_verified():
    assert ans.answer("weather", FakeDB([("T1110", 0.9)]), FakeLLM()).verified
    assert ans.answer("T9999?", FakeDB(), FakeLLM()).verified


def test_cache_serves_repeat_questions_without_llm(tmp_path):
    db, llm, cache = FakeDB([("T1110", 0.5)]), FakeLLM("Brute force [T1110]."), tmp_path / "c.json"
    first = ans.answer("q", db, llm, cache_path=cache)
    second = ans.answer("q", db, llm, cache_path=cache)
    assert len(llm.calls) == 1
    assert first.text == second.text and second.verified


def test_format_context_truncates_long_records():
    hit = Hit(technique_id="T1", name="n", text="x" * 50)
    out = ans.format_context([hit], max_chars=10)
    assert "x" * 10 + " …" in out and "x" * 11 not in out
