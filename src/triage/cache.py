"""Disk cache for LLM replies, so repeat runs (evaluation, demos) cost no tokens.

The key covers the model ID, its parameters and the full message list, so
changing the model, temperature or prompt never serves a stale reply.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

# data/ is gitignored.
DEFAULT_CACHE_PATH = Path(__file__).resolve().parents[2] / "data" / "llm_cache.json"


def cache_key(llm: Any, messages: Any) -> str:
    payload = {
        "model_id": getattr(llm, "model_id", type(llm).__name__),
        "params": getattr(llm, "params", None),
        "messages": messages,
    }
    blob = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _reply_text(reply: Any) -> str:
    # ChatWatsonx returns an AIMessage; plain LLMs return a string.
    return reply.content if hasattr(reply, "content") else str(reply)


def cached_invoke(llm: Any, messages: Any, path: str | Path | None = DEFAULT_CACHE_PATH) -> str:
    """Return the reply text for messages, calling the LLM only on a cache miss.

    path=None disables caching.
    """
    if path is None:
        return _reply_text(llm.invoke(messages))

    path = Path(path)
    cache = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    key = cache_key(llm, messages)
    if key not in cache:
        cache[key] = _reply_text(llm.invoke(messages))
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, indent=1), encoding="utf-8")
        os.replace(tmp, path)  # atomic: an interrupted run can't corrupt the cache
    return cache[key]
