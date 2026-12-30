"""LLM and embedding clients.

get_answer_llm() returns the LLM chosen by LLM_PROVIDER: "watsonx" (default) or
"ollama" (Granite on this machine: no account, no quota, nothing leaves it).
"""

import os

import requests
from ibm_watsonx_ai.metanames import EmbedTextParamsMetaNames as EmbedParams
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_ibm import ChatWatsonx, WatsonxEmbeddings

from triage.config import ConfigError, Settings, load_settings

LLM_MODEL_ID = "ibm/granite-4-h-small"
EMBEDDING_MODEL_ID = "ibm/granite-embedding-278m-multilingual"
# Same model on Hugging Face, for local embedding (the repo name differs from watsonx).
LOCAL_EMBEDDING_MODEL_ID = "ibm-granite/granite-embedding-278m-multilingual"

# Chat endpoint (/ml/v1/text/chat): applies Granite's chat template. The plain
# text-generation endpoint is deprecated and gave flaky output (empty replies or
# runs to max tokens) because instruct models need the template.
LLM_PARAMS = {
    "max_tokens": 256,
    "temperature": 0.5,
}

# A smaller Granite 4 than LLM_MODEL_ID (4 GB instead of 20 GB), so answers differ.
OLLAMA_MODEL_ID = "granite4:tiny-h"
OLLAMA_URL = "http://localhost:11434"
OLLAMA_PARAMS = {
    "num_predict": LLM_PARAMS["max_tokens"],
    "temperature": LLM_PARAMS["temperature"],
    # Room for five 2,000-character records. Ollama silently cuts longer prompts.
    "num_ctx": 8192,
}

EMBEDDING_PARAMS = {
    EmbedParams.TRUNCATE_INPUT_TOKENS: 512,
    EmbedParams.RETURN_OPTIONS: {"input_text": True},
}


def get_llm(settings: Settings | None = None) -> ChatWatsonx:
    """Return a Granite LLM client. Credentials come from config, not code."""
    settings = settings or load_settings()
    return ChatWatsonx(
        model_id=LLM_MODEL_ID,
        url=settings.watsonx_url,
        project_id=settings.watsonx_project_id,
        api_key=settings.watsonx_apikey,
        params=LLM_PARAMS,
    )


class LLMError(RuntimeError):
    """The LLM can't answer. The message says what to do about it."""


class OllamaLLM:
    """Minimal client for a local Ollama server, with the invoke() that answer() needs."""

    def __init__(self, model_id: str = OLLAMA_MODEL_ID, url: str = OLLAMA_URL):
        # model_id and params are part of the reply cache key (triage.cache).
        self.model_id = model_id
        self.params = OLLAMA_PARAMS
        self.url = url

    def invoke(self, messages: list[tuple[str, str]]) -> str:
        body = {
            "model": self.model_id,
            "messages": [{"role": role, "content": text} for role, text in messages],
            "options": self.params,
            "stream": False,
        }
        try:
            resp = requests.post(f"{self.url}/api/chat", json=body, timeout=300)
        except requests.ConnectionError:
            raise LLMError("Ollama is not running. Open the Ollama app and try again.") from None
        except requests.Timeout:
            raise LLMError("Ollama did not answer within 5 minutes.") from None
        if resp.status_code == 404:
            raise LLMError(f"Model not downloaded. Run: ollama pull {self.model_id}")
        if not resp.ok:
            raise LLMError(f"Ollama error {resp.status_code}: {resp.text[:200]}")
        return resp.json()["message"]["content"]


def get_answer_llm() -> ChatWatsonx | OllamaLLM:
    """Return the LLM named by LLM_PROVIDER. Only watsonx needs credentials."""
    provider = os.environ.get("LLM_PROVIDER", "").strip().lower() or "watsonx"
    if provider == "ollama":
        return OllamaLLM()
    if provider == "watsonx":
        return get_llm()
    raise ConfigError(f"LLM_PROVIDER must be watsonx or ollama, not {provider!r}")


def get_embeddings(settings: Settings | None = None) -> WatsonxEmbeddings:
    """Return a Granite embedding client. Credentials come from config, not code."""
    settings = settings or load_settings()
    return WatsonxEmbeddings(
        model_id=EMBEDDING_MODEL_ID,
        url=settings.watsonx_url,
        project_id=settings.watsonx_project_id,
        api_key=settings.watsonx_apikey,
        params=EMBEDDING_PARAMS,
    )


def get_local_embeddings() -> HuggingFaceEmbeddings:
    """Return the same Granite embedding model, run locally. No credentials or quota.

    Used for the ATT&CK index: a full build costs about 2/3 of the Lite plan's
    monthly tokens on watsonx (see scripts/estimate_tokens.py). Vectors match
    watsonx to about 3 decimal places, and the input cap is also 512 tokens.
    The model (~550 MB) is downloaded from Hugging Face on first use, then cached.
    """
    return HuggingFaceEmbeddings(model_name=LOCAL_EMBEDDING_MODEL_ID)
