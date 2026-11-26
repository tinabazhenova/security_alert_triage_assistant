"""Offline tests for triage.cache."""

from langchain_core.messages import AIMessage

from triage.cache import cache_key, cached_invoke

MSGS = [("system", "rules"), ("user", "question")]


class FakeLLM:
    def __init__(self, model_id="m", params=None, reply="hi"):
        self.model_id, self.params, self.reply, self.calls = model_id, params or {}, reply, 0

    def invoke(self, messages):
        self.calls += 1
        return AIMessage(content=self.reply)


def test_miss_then_hit(tmp_path):
    llm, path = FakeLLM(), tmp_path / "sub" / "cache.json"
    assert cached_invoke(llm, MSGS, path) == "hi"
    assert cached_invoke(llm, MSGS, path) == "hi"
    assert llm.calls == 1
    assert path.exists() and not path.with_suffix(".tmp").exists()


def test_cache_survives_new_process(tmp_path):
    path = tmp_path / "cache.json"
    cached_invoke(FakeLLM(), MSGS, path)
    fresh = FakeLLM(reply="different")
    assert cached_invoke(fresh, MSGS, path) == "hi" and fresh.calls == 0


def test_key_changes_with_model_params_and_messages():
    base = cache_key(FakeLLM(), MSGS)
    assert cache_key(FakeLLM(model_id="other"), MSGS) != base
    assert cache_key(FakeLLM(params={"temperature": 0}), MSGS) != base
    assert cache_key(FakeLLM(), MSGS + [("user", "more")]) != base
    assert cache_key(FakeLLM(), MSGS) == base


def test_path_none_disables_cache():
    llm = FakeLLM()
    cached_invoke(llm, MSGS, None)
    cached_invoke(llm, MSGS, None)
    assert llm.calls == 2


def test_plain_string_replies_work(tmp_path):
    class StrLLM:
        def invoke(self, messages):
            return "plain"

    assert cached_invoke(StrLLM(), MSGS, tmp_path / "c.json") == "plain"
