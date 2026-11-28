# Week 2 note (2026-11-25 to 2026-11-28): v0.2.0

**Goal for the week:** answer questions from the ATT&CK index with citations, refuse when retrieval is weak, and handle technique IDs exactly. Status: **done**, and tagged `v0.2.0`.

## What works
- **Cited answers:** `python -m triage.answer "<question>"` asks Granite to answer only from the retrieved techniques and cite IDs like `[T1110]`.
- **Exact ID lookup:** questions that contain an ID (T1110, T1110.001) read the record straight from Chroma, with no embedding call. Unknown IDs (T9999) are refused without an LLM call.
- **"I don't know":** if the best distance is above 0.76, the LLM is skipped. The threshold was chosen with `scripts/score_probe.py` (10 on-topic and 10 off-topic questions, experiments entry 2).
- **Citation check:** every ID in an answer must be among the retrieved records, and an answer with no citations is unverified.
- **LLM reply cache** (`data/llm_cache.json`): repeat questions cost no tokens.
- **Tooling:** 63 offline tests with a fake LLM and a fake store, ruff clean.

## First end-to-end run (experiments entry 3)
- 10 new questions: on-topic 2/6 correct, 1 partly, 3 wrong. Exact ID 2/2. Off-topic 2/2 refused.
- About 2,250 tokens per answer (~18,000 for 8 calls). Within my one-third budget, that is about 44 uncached answers a month.

## What I learned
- **A passing citation check is not a correct answer.** All 3 wrong answers were "verified". When the right technique isn't retrieved, Granite picks the closest wrong one and invents a reason instead of saying "I don't know".
- **Retrieval is the bottleneck.** Realistic alert text matches surface words (certutil → certificate techniques, SSH → SSH Hijacking) rather than behaviour. The same pattern appeared in every experiment so far.
- **The threshold only catches off-topic questions,** not wrong matches on security questions.
- **The LLM budget shapes the evaluation.** One LLM pass over 100 alerts would be 75% of the monthly quota, so retrieval has to be measured on its own, which is free.

## Next week
- Hybrid search (BM25 + vector) and a scripted retrieval hit rate on a labeled set.
- Prompt: say "I don't know" when no retrieved technique fits, and enforce the `[T####]` format.
- Citation check: validate against the full local data, and accept parents of retrieved sub-techniques.
- Lower the cost per answer (k, record length) and record tokens per call from the API response.
