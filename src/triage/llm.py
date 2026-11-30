"""LLM and embedding clients: get_llm(), get_embeddings(), get_local_embeddings()."""

from ibm_watsonx_ai.metanames import EmbedTextParamsMetaNames as EmbedParams
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_ibm import ChatWatsonx, WatsonxEmbeddings

from triage.config import Settings, load_settings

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
