"""Offline tests for triage.llm. No credentials or network needed."""

import pytest

from triage import llm
from triage.config import ConfigError, Settings

FAKE = Settings(
    watsonx_url="https://example.invalid",
    watsonx_project_id="test-project",
    watsonx_apikey="test-key",
)


def test_get_llm_passes_config_through(monkeypatch):
    captured = {}
    monkeypatch.setattr(llm, "ChatWatsonx", lambda **kw: captured.update(kw))
    llm.get_llm(FAKE)
    assert captured["model_id"] == llm.LLM_MODEL_ID
    assert captured["url"] == FAKE.watsonx_url
    assert captured["project_id"] == FAKE.watsonx_project_id
    assert captured["api_key"] == FAKE.watsonx_apikey


def test_get_embeddings_passes_config_through(monkeypatch):
    captured = {}
    monkeypatch.setattr(llm, "WatsonxEmbeddings", lambda **kw: captured.update(kw))
    llm.get_embeddings(FAKE)
    assert captured["model_id"] == llm.EMBEDDING_MODEL_ID
    assert captured["url"] == FAKE.watsonx_url
    assert captured["project_id"] == FAKE.watsonx_project_id
    assert captured["api_key"] == FAKE.watsonx_apikey


def test_get_llm_without_env_fails_with_config_error(monkeypatch):
    monkeypatch.delenv("WATSONX_APIKEY", raising=False)
    with pytest.raises(ConfigError):
        llm.get_llm()


def test_get_local_embeddings_uses_same_model_without_credentials(monkeypatch):
    for name in ("WATSONX_URL", "WATSONX_PROJECT_ID", "WATSONX_APIKEY"):
        monkeypatch.delenv(name, raising=False)
    captured = {}
    monkeypatch.setattr(llm, "HuggingFaceEmbeddings", lambda **kw: captured.update(kw))
    llm.get_local_embeddings()
    assert captured["model_name"] == llm.LOCAL_EMBEDDING_MODEL_ID
    # Same model as watsonx, under its Hugging Face repo name.
    assert llm.LOCAL_EMBEDDING_MODEL_ID.split("/")[1] == llm.EMBEDDING_MODEL_ID.split("/")[1]


# --- choosing the provider, and the local Ollama client ----------------------

MESSAGES = [("system", "rules"), ("user", "question")]


class FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self.ok = status_code < 400
        self.text = "server error"
        self.body = body

    def json(self):
        return self.body


def test_provider_ollama_needs_no_credentials(monkeypatch):
    monkeypatch.delenv("WATSONX_APIKEY", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", " Ollama ")
    assert isinstance(llm.get_answer_llm(), llm.OllamaLLM)


@pytest.mark.parametrize("value", [None, "", "watsonx"])
def test_provider_defaults_to_watsonx(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("LLM_PROVIDER", raising=False)
    else:
        monkeypatch.setenv("LLM_PROVIDER", value)
    monkeypatch.setattr(llm, "get_llm", lambda: "watsonx client")
    assert llm.get_answer_llm() == "watsonx client"


def test_unknown_provider_is_rejected(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "olama")
    with pytest.raises(ConfigError, match="olama"):
        llm.get_answer_llm()


def test_ollama_sends_messages_and_returns_text(monkeypatch):
    sent = {}

    def post(url, json, timeout):
        sent.update(json, url=url)
        return FakeResponse(body={"message": {"content": "hi [T1110]"}})

    monkeypatch.setattr(llm.requests, "post", post)
    assert llm.OllamaLLM().invoke(MESSAGES) == "hi [T1110]"
    assert sent["url"] == "http://localhost:11434/api/chat"
    assert sent["messages"] == [{"role": "system", "content": "rules"},
                                {"role": "user", "content": "question"}]
    assert sent["options"]["num_ctx"] == 8192 and sent["stream"] is False


@pytest.mark.parametrize("status, message", [(404, "ollama pull"), (500, "server error")])
def test_ollama_http_errors_are_explained(monkeypatch, status, message):
    monkeypatch.setattr(llm.requests, "post", lambda *a, **k: FakeResponse(status))
    with pytest.raises(llm.LLMError, match=message):
        llm.OllamaLLM().invoke(MESSAGES)


def test_ollama_not_running_is_explained(monkeypatch):
    def post(*args, **kwargs):
        raise llm.requests.ConnectionError

    monkeypatch.setattr(llm.requests, "post", post)
    with pytest.raises(llm.LLMError, match="not running"):
        llm.OllamaLLM().invoke(MESSAGES)
