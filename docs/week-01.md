# Week 1 note (2026-11-10 to 2026-11-24): v0.1.0

**Goal for the week:** a working skeleton that can search the real ATT&CK data. Status: **done**, and tagged `v0.1.0`.

## What works
- **watsonx connection:** `scripts/smoke_watsonx.py` gets a Granite chat reply and a 768-dim embedding. Credentials live only in `.env`.
- **ATT&CK loader:** v20.1 Enterprise gives 706 records (227 techniques, 479 sub-techniques), with cleaned descriptions and tests for the surprises found in the real data (experiments entry 0).
- **Vector index:** all 706 records are in Chroma, embedded locally with the same Granite embedding model. The build can be re-run and resumes where it stopped (`python -m triage.index`). The index is backed up outside the repo.
- **First retrieval baseline:** 3 of 4 relevant hand queries hit at top 5 (experiments entry 1).
- **Tooling:** 31 offline tests, ruff clean, CI runs both. `scripts/estimate_tokens.py` checks quota cost before any watsonx embedding.

## What went wrong, and what I changed
- **Empty LLM replies.** The smoke script printed "OK" with an empty answer. The deprecated `/text/generation` endpoint doesn't apply Granite's chat template, so I switched to `ChatWatsonx`. Lesson: a smoke test should check the content, not just that the call returned.
- **A real API key in `.env.example`.** I caught it before it was committed and moved it to `.env`. Lesson: run `git diff` on the example file before every commit.
- **Quota.** A full watsonx index would cost 66% of the 300k/month Lite quota, so I embed locally instead. Lite services are deleted after 30 days of inactivity, so a weekly reminder now tells me to run the smoke script.
- **Ruff import errors** appeared only when it ran from `tests/`. Fixed with `[tool.ruff] src = ["src"]`.

## What I learned from the baseline
- Realistic alert wording ("failed SSH logins… then success") retrieved SSH techniques, not T1110 Brute Force. A plain paraphrase worked better than the real alert text.
- Embeddings treat IDs as strings (T1110 sits next to T1120 and T1140), so exact ID lookup is required.
- The irrelevant query's distances (0.83 and up) were higher than every relevant query's top result (0.70 or lower). That gives a starting point for the "I don't know" threshold.

## Next week
- Exact-match ID lookup alongside vector search.
- A first labeled evaluation set, including brute-force-style alerts, and a scripted hit-rate measurement instead of eyeballing.
- Decide how to handle the 42 records over 512 tokens (split or accept truncation).
- Still open in `docs/design.md`: my own threat, the pipeline step rationale, non-goals and open questions, and the NVD license.
