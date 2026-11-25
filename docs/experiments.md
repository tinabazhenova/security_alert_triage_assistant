# Experiments

## Entry 0: First look at ATT&CK Enterprise data (2026-11-16)

**Goal:** Check the loader against the real file before indexing anything.

**Setup**
- Source: `mitre-attack/attack-stix-data`, `enterprise-attack/enterprise-attack.json` (master), 55.3 MB
- ATT&CK version: **20.1** (from the `x-mitre-collection` object)
- Command: `python scripts/explore_attack.py`

**Counts**

| | Count |
|---|---|
| STIX objects | 26,699 |
| `attack-pattern` objects | 867 |
| … revoked | 149 |
| … deprecated | 12 |
| Documents produced | **706** |
| … techniques | 227 |
| … sub-techniques | 479 |
| Records with no tactics | 0 |
| Records with no platforms | 0 |
| Records with more than one tactic | 145 |
| Sub-techniques with a missing parent | 0 |
| Duplicate IDs | 0 |

**Text length (characters, after cleaning)**
- min 301, median 1126, mean 1231, max 4107
- Under 200 chars: 0
- Over 2000 chars: **55** (86 before link/tag cleaning). The longest are T1553.003 SIP and Trust Provider Hijacking (4107), T1547.001 Registry Run Keys / Startup Folder (3784), T1574.001 DLL (3622).
- At about 4 chars per token, 2000 chars is roughly 500 tokens. These 55 records will likely be cut off by the 512-token embedding limit. Measured with the real tokenizer below: the true count is 42.

**Token estimate (added 2026-11-23)**
- Command: `python scripts/estimate_tokens.py` (exact count with the `ibm-granite/granite-embedding-278m-multilingual` tokenizer; no watsonx calls)
- Raw tokens with no cap: 203,657. The chars÷4 guess (`--rough`) is about 6% high.

| Scenario | Billed tokens | Share of 300k/month Lite quota |
|---|---|---|
| Full index, cap 512 (current setting) | 198,573 | 66.2% |
| Full index, cap 256 | 158,593 | 52.9% |
| Parent techniques only (227), cap 512 | 60,242 | 20.1% |

- Records over 512 tokens (truncated when embedded): **42**. Longest: T1547.001 (1,050), T1553.003 (1,025), T1574.001 (900), T1598.003 (841), T1528 (722).
- A cap of 256 saves only 20%, because most records are already under 256 tokens, and it would cut off many more descriptions.

**Sample document (T1110.003, shortened)**

```
T1110.003: Password Spraying
Tactics: credential-access
Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, Network Devices, Office Suite, SaaS, Windows, macOS

Adversaries may use a single or small list of commonly used passwords against many
different accounts to attempt to acquire valid account credentials. ...
```

Metadata: `technique_id`, `name`, `tactics`, `platforms`, `is_subtechnique`, `parent_id`, `url`, `stix_id`.

**Surprises**
1. **Tactics have changed.** `defense-evasion` is gone. v20 has `stealth` (151 records, the largest tactic) and `defense-impairment` (57). Any labeled alerts or prompts that use "Defense Evasion" must use the new names.
2. **Markdown links in 503 records**, e.g. `[schtasks](https://attack.mitre.org/software/S0111)`. The URLs used up tokens and added nothing to meaning. The loader now keeps only the link text.
3. **`<code>` tags in 181 records** (734 pairs), plus a few `<b>`/`<br>`. The loader removes them. Placeholders such as `<username>`, `<PID>`, and `<DOMAIN>` are real content, so the loader keeps them and does not strip all tags.
4. No records have a `x_mitre_detection` field in this version, so detection text is not available from the technique objects.
5. The data is otherwise clean: no empty descriptions, no missing tactics, and no orphan sub-techniques. The guess of "a few hundred of each" was low for sub-techniques (479).

Tests were added for surprises 2 and 3, the placeholder case, and multi-tactic records (`tests/test_attack_loader.py`).

## Entry 1: First retrieval baseline (2026-11-24)

**Goal:** Build the full ATT&CK index and see whether plain vector search returns sensible techniques for five hand-written queries.

**Setup**
- Data: the same ATT&CK v20.1 bundle as entry 0, 706 records, one record per technique.
- Embeddings: `ibm-granite/granite-embedding-278m-multilingual`, **run locally** (sentence-transformers, 512-token cap). This is the same model watsonx serves: on a test sentence, the local and watsonx vectors agree to about 3 decimal places.
- Why local: the exact count (entry 0) puts a full watsonx build at 198,573 tokens, 66% of the 300k Lite quota. That is far above my one-third limit. A local build costs no quota and took 14 s on my Mac.
- Store: Chroma at `data/chroma_attack/`, collection `attack`, default distance (squared L2, **lower = more similar**). Backed up to `~/Backups/security_alert_triage_assistant/chroma_attack-2026-11-24`.
- Commands: `PYTHONPATH=src python -m triage.index --batch-size 50`, then `python scripts/try_queries.py`.

**Results (top 5, distance)**

| Query (type) | Top 5 | Sensible? |
|---|---|---|
| "repeated failed SSH logins followed by a successful login" (clear) | 0.649 T1563.001 SSH Hijacking · 0.656 T1021.004 SSH · 0.681 T1098.004 SSH Authorized Keys · 0.703 T1563 Remote Service Session Hijacking · 0.725 T1037.002 Login Hook | **No.** The expected answer, T1110 Brute Force (or T1110.001), is not in the top 5. The model matched the word "SSH" rather than the behaviour. |
| "weird traffic leaving a server at night" (vague) | 0.699 T1029 Scheduled Transfer · 0.722 T1020.001 Traffic Duplication · 0.760 T1499.002 Service Exhaustion Flood · 0.764 T1498 Network Denial of Service · 0.770 T1011 Exfiltration Over Other Network Medium | Partly. T1029 and T1011 are reasonable for exfiltration. The two DoS results are noise. |
| "what is T1110?" (ID) | 0.475 T1110 Brute Force · 0.484 T1120 Peripheral Device Discovery · 0.533 T1140 Deobfuscate/Decode · 0.533 T1010 Application Window Discovery · 0.541 T1132 Data Encoding | Top 1 is right, but ranks 2–5 are IDs that *look* similar (T1120, T1140…), not related techniques. |
| "someone keeps guessing passwords until one works" (paraphrase) | 0.653 T1110.001 Password Guessing · 0.710 T1555 Credentials from Password Stores · 0.714 T1110.002 Password Cracking · 0.719 T1697 Steal Application Specific Passwords · 0.727 T1555.005 Password Managers | **Yes.** Top 1 is exactly right. T1110.003 Password Spraying is missing from the top 5. |
| "what is the weather today?" (irrelevant) | 0.831 T1124 System Time Discovery · 0.865 T1547.003 Time Providers · 0.882 T1499.003 · 0.886 T1497.003 Time Based Checks · 0.890 T1499.004 | Correctly poor: every distance is higher than any relevant query's top 1. Matches are on the word "time". |

**Observations**
1. **Hit rate at top 5 for the 4 relevant queries: 3/4** (vague, ID and paraphrase hit; clear missed). That's from 5 hand-picked queries, so it's only a smoke test, not a metric.
2. **The clearest alert failed.** Surface words ("SSH", "login") outweighed the behaviour (many failures, then a success). The plain-language paraphrase did better than the realistic alert text. Ideas: add tactic or behaviour keywords during query rewriting, use hybrid (keyword + vector) search, and add brute-force-style alerts to the evaluation set.
3. **IDs confirm the design decision** to use exact-match ID lookup next to vector search (design §9). Embeddings put T1110 near T1120 and T1140 because the strings look alike.
4. **A first hint for the "I don't know" threshold:** relevant top-1 distances were 0.475–0.699, and the irrelevant query's top 1 was 0.831. A cutoff around 0.8 separates them here, but 5 queries cannot set a threshold. Measure it on the labeled set.

## Phase 2 decisions

- **Long records:** 42 records are over 512 tokens (measured; 55 by the chars÷4 guess). Choose between splitting long records (keeping the ID/name/tactics header on each chunk) and accepting truncation.
- **Tactic names:** use v20 names (`stealth`, `defense-impairment`) in labels and evaluation data. Pin the ATT&CK version used for indexing, and record it with the index.
- **Detection guidance:** v20 techniques have no detection text. If the assistant should suggest what to check, use the bundle's `x-mitre-detection-strategy` (708) and `x-mitre-analytic` (1,773) objects, which are linked to techniques by relationships.
