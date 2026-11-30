# Security Alert Triage Assistant

[![ci](https://github.com/tinabazhenova/security_alert_triage_assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/tinabazhenova/security_alert_triage_assistant/actions/workflows/ci.yml)

A decision-support tool for tier-1 SOC analysts. Give it a security alert in plain text, and it explains which MITRE ATT&CK techniques the alert most likely shows, **citing the technique IDs it used**, or says "I don't know" when it can't find a good match. A human analyst always makes the final decision.

Status: early research prototype (v0.3.0). Retrieval finds a correct technique in the top 5 for 42% of the dev alerts and 62% of the test alerts (see [docs/experiments.md](docs/experiments.md), entry 4).

## How it works

```
alert text ──► technique ID in the text? ── yes ──► exact lookup (no embedding)
                     │ no                                   │
                     ▼                                      │
            vector search (top 5)                           │
                     │                                      │
       best distance > 0.76? ── yes ──► "I don't know" (no LLM call)
                     │ no                                   │
                     ▼                                      ▼
         IBM Granite on watsonx: answer only from the retrieved records, cite [T####]
                     │
                     ▼
         citation check: every cited ID must be among the retrieved records
```

- **Knowledge base:** MITRE ATT&CK Enterprise v20.1 (706 techniques and sub-techniques), downloaded from MITRE's public STIX repository.
- **Embeddings:** `ibm-granite/granite-embedding-278m-multilingual`, run **locally**, so indexing and retrieval cost no API quota.
- **Vector store:** Chroma, persisted in `data/chroma_attack/`.
- **LLM:** `ibm/granite-4-h-small` on IBM watsonx.ai. It is only used to write answers, and replies are cached on disk.

## Requirements

- Python 3.12 or newer
- About 1 GB of free disk: the embedding model (~550 MB, downloaded on first use), the ATT&CK data (~55 MB) and the index
- For answers only: an IBM watsonx.ai project (the free Lite plan works). Tests, indexing and evaluation need no account.

## Install

```bash
git clone https://github.com/tinabazhenova/security_alert_triage_assistant.git
cd security_alert_triage_assistant
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Test

No API key or network access is needed: the LLM and the embeddings are replaced by fakes.

```bash
pytest
ruff check .
```

CI runs the same two commands on every push, plus a secret scan of the full git history.

## Run

**1. Build the index** (first run only; downloads the ATT&CK data and the embedding model, then embeds locally in under a minute):

```bash
python -m triage.index
```

**2. Measure retrieval** on the 40 labeled alerts in `eval/alerts.jsonl` (free, no LLM):

```bash
python scripts/evaluate.py --no-log
```

This prints, for each alert, whether a correct technique was in the top 5 and at what rank, then hit@1/3/5 for the dev and test splits. Without `--no-log`, it also appends a results row to `docs/experiments.md`.

**3. Ask a question** (needs watsonx credentials):

```bash
cp .env.example .env               # then put your real values in .env
python -m triage.answer "vssadmin delete shadows /all /quiet ran on 40 servers"
```

Get the values from IBM Cloud: `WATSONX_URL` is your region's endpoint (for example `https://us-south.ml.cloud.ibm.com`), `WATSONX_PROJECT_ID` is in your watsonx project's **Manage → General** tab, and `WATSONX_APIKEY` is an IBM Cloud API key (**Manage → Access (IAM) → API keys**). `.env` is gitignored.

The output shows the answer, the path it took (`llm`, `no_match`, `unknown_id` or `model_dont_know`), whether its citations passed the check, and the retrieved sources with their distances. Each new answer uses about 2,250 tokens. Refusals and repeated questions cost nothing (cache: `data/llm_cache.json`).

## Project layout

```
src/triage/          the package
  ingest/attack.py   ATT&CK STIX loader and cleaning
  index.py           builds and opens the Chroma index
  retrieval.py       exact ID lookup and vector search
  answer.py          prompt, "I don't know" threshold, citation check, CLI
  cache.py           disk cache for LLM replies
  evaluation.py      hit@k metrics
  llm.py, config.py  watsonx clients and settings from the environment
scripts/             evaluation, threshold probes, token estimates, watsonx smoke test
eval/alerts.jsonl    40 labeled alerts (24 dev / 16 test)
tests/               offline unit tests
docs/                design, threat model, experiment log, weekly notes
```

## What it does not do

- **It takes no action.** No blocking, remediation, or changes to any system. It is read-only.
- **It does not detect attacks.** It explains alerts that another tool already raised.
- **It does not replace an analyst.** Answers can be wrong even when their citations pass the check (see experiments entry 3). Verify them against the cited techniques.
- **It is not for real production or customer data.** Alert text is sent to IBM watsonx when you ask a question, and there is no redaction yet. Use public data or logs from machines you own.
- **It is not a general chatbot.** Off-topic questions are refused.
- **It covers only ATT&CK Enterprise techniques.** No CVEs, threat intelligence feeds, or detection rules yet.

## Documentation

- [docs/design.md](docs/design.md): goals, users, design decisions
- [docs/threat-model.md](docs/threat-model.md): assets, entry points, trust boundaries and risks
- [docs/experiments.md](docs/experiments.md): every experiment and evaluation run, with results
- `docs/week-*.md`: weekly progress notes
