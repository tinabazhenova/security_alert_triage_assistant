# Security Alert Triage Assistant

[![ci](https://github.com/tinabazhenova/security_alert_triage_assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/tinabazhenova/security_alert_triage_assistant/actions/workflows/ci.yml)

A decision-support tool for tier-1 SOC analysts. Give it a security alert in plain text, and it explains which MITRE ATT&CK techniques the alert most likely shows, or what CISA's Known Exploited Vulnerabilities (KEV) catalog says about a CVE, **citing the technique IDs it used**, or says "I don't know" when it can't find a good match. A human analyst always makes the final decision.

Status: early research prototype (v0.5.0). Retrieval finds a correct technique in the top 5 for 42% of the dev alerts and 62% of the test alerts (see [docs/experiments.md](docs/experiments.md), entry 4). KEV support is new and has been measured on only 10 alerts (entry 5).

## How it works

```
alert text ──► technique or CVE ID? ─────── yes ──► exact lookup (no embedding)
                     │ no                                   │
                     ▼                                      │
            vector search (top 5)                           │
                     │                                      │
       best distance > 0.76? ── yes ──► "I don't know" (no LLM call)
                     │ no                                   │
                     ▼                                      ▼
         IBM Granite: answer only from the retrieved records, cite their IDs
                     │
                     ▼
         citation check: every cited ID must be among the retrieved records
```

- **Knowledge base:** MITRE ATT&CK Enterprise v20.1 (706 techniques and sub-techniques), downloaded from MITRE's public STIX repository, and CISA's [KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (1,874 CVEs on 2026-12-29).
- **Embeddings:** `ibm-granite/granite-embedding-278m-multilingual`, run **locally**, so indexing and retrieval cost no API quota.
- **Vector store:** Chroma, persisted in `data/chroma_attack/` and `data/chroma_kev/`.
- **LLM:** IBM Granite 4, either `ibm/granite-4-h-small` on IBM watsonx.ai or the smaller `granite4:tiny-h` on your own machine with [Ollama](https://ollama.com). It is only used to write answers, and replies are cached on disk.

## Requirements

- Python 3.12 or newer
- About 1 GB of free disk: the embedding model (~550 MB, downloaded on first use), the ATT&CK data (~55 MB) and the index
- For answers only: Ollama (free, about 5 GB of memory) or an IBM watsonx.ai project. Tests, indexing and evaluation need no account.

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

**1. Build the indexes** (first run only; downloads the data and the embedding model, then embeds locally in under a minute):

```bash
python -m triage.index                 # ATT&CK
python -m triage.index --source kev    # KEV
```

To update KEV later, run `python -m triage.ingest.kev` (saves today's catalog to a new dated file) and then the KEV build again.

**2. Measure retrieval** on the 40 labeled alerts in `eval/alerts.jsonl` (free, no LLM):

```bash
python scripts/evaluate.py --no-log
```

This prints, for each alert, whether a correct technique was in the top 5 and at what rank, then hit@1/3/5 for the dev and test splits. Without `--no-log`, it also appends a results row to `docs/experiments.md`. Add `--source kev` to run the 10 KEV alerts in `eval/kev_alerts.jsonl` instead.

**3. Ask a question.** Choose the LLM with `LLM_PROVIDER` in `.env`:

- `ollama`: install and open [Ollama](https://ollama.com/download), then run `ollama pull granite4:tiny-h` (4.2 GB). No account needed.
- `watsonx` (default): needs the credentials described below.

```bash
cp .env.example .env               # then edit .env
python -m triage.answer "vssadmin delete shadows /all /quiet ran on 40 servers"
python -m triage.answer "is CVE-2024-3400 being exploited?"
python -m triage.answer --source kev "spoolsv.exe loaded an unsigned DLL"   # search KEV without a CVE ID
```

A question without an ID searches ATT&CK unless you pass `--source kev`.

For watsonx, get the values from IBM Cloud: `WATSONX_URL` is your region's endpoint (for example `https://us-south.ml.cloud.ibm.com`), `WATSONX_PROJECT_ID` is in your watsonx project's **Manage → General** tab, and `WATSONX_APIKEY` is an IBM Cloud API key (**Manage → Access (IAM) → API keys**). `.env` is gitignored.

The output shows the answer, the path it took (`llm`, `no_match`, `unknown_id`, `no_kev_data` or `model_dont_know`), whether its citations passed the check, and the retrieved sources with their distances and dates, for example `KEV, added 2024-04-12, data downloaded 2026-12-29`. On watsonx, each new answer uses about 2,250 tokens. Refusals and repeated questions cost nothing (cache: `data/llm_cache.json`).

## Project layout

```
src/triage/          the package
  ingest/attack.py   ATT&CK STIX loader and cleaning
  ingest/kev.py      KEV download, validation and cleaning
  ids.py             finds technique and CVE IDs in text
  index.py           builds and opens the Chroma indexes
  retrieval.py       exact ID lookup and vector search
  answer.py          prompt, "I don't know" threshold, citation check, CLI
  cache.py           disk cache for LLM replies
  evaluation.py      hit@k metrics
  llm.py, config.py  watsonx and Ollama clients and settings from the environment
scripts/             evaluation, threshold probes, token estimates, watsonx smoke test
eval/alerts.jsonl    40 labeled alerts (24 dev / 16 test)
eval/kev_alerts.jsonl  10 labeled KEV alerts (6 dev / 4 test)
tests/               offline unit tests
docs/                design, threat model, experiment log, weekly notes
```

## What it does not do

- **It takes no action.** No blocking, remediation, or changes to any system. It is read-only.
- **It does not detect attacks.** It explains alerts that another tool already raised.
- **It does not replace an analyst.** Answers can be wrong even when their citations pass the check (see experiments entry 3). Verify them against the cited techniques.
- **It is not for real production or customer data.** With `LLM_PROVIDER=watsonx`, alert text is sent to IBM when you ask a question, and there is no redaction yet. Use public data or logs from machines you own.
- **It is not a general chatbot.** Off-topic questions are refused.
- **It can't tell you that a CVE is safe.** KEV is a curated list of vulnerabilities known to be exploited. A CVE missing from it may still be exploited or dangerous.
- **It covers only ATT&CK Enterprise and KEV.** No NVD records, other threat intelligence feeds, or detection rules yet.

## Documentation

- [docs/design.md](docs/design.md): goals, users, design decisions
- [docs/threat-model.md](docs/threat-model.md): assets, entry points, trust boundaries and risks
- [docs/experiments.md](docs/experiments.md): every experiment and evaluation run, with results
- `docs/week-*.md`: weekly progress notes
