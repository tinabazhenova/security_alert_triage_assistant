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

## Entry 2: "I don't know" threshold (2026-11-25)

**Goal:** Pick the distance above which the assistant skips the LLM and says "I don't know".

**Setup**
- Same index as entry 1. I re-ran `python scripts/try_queries.py` today, and the distances were identical.
- Rule (`triage.answer`): if the **best** (lowest) distance is above the threshold, return a fixed "I don't know" with no LLM call. Queries that contain a technique ID skip vector search and use exact lookup instead, so this rule does not apply to them.

**Top-1 distances from the five probe queries**

| Query | Top 1 | Distance | Should answer? |
|---|---|---|---|
| what is T1110? | T1110 | 0.475 | yes (now handled by exact lookup) |
| repeated failed SSH logins… | T1563.001 | 0.649 | yes (but top 1 is wrong) |
| someone keeps guessing passwords… | T1110.001 | 0.653 | yes |
| weird traffic leaving a server at night | T1029 | 0.699 | yes |
| what is the weather today? | T1124 | 0.831 | **no** |

**Wider probe: 10 on-topic and 10 off-topic questions** (`python scripts/score_probe.py`, retrieval only, local embeddings, no watsonx tokens)

| On-topic question | Top 1 | Distance |
|---|---|---|
| a new local administrator account was created | T1136.001 Local Account | 0.516 |
| powershell launched with an encoded command | T1059.001 PowerShell | 0.527 |
| a user received an email with a malicious attachment | T1566.001 Spearphishing Attachment | 0.527 |
| files on the file server are being encrypted and renamed | T1027.013 Encrypted/Encoded File | 0.530 |
| lsass process memory was dumped | T1003.001 LSASS Memory | 0.545 |
| repeated failed SSH logins followed by a successful login | T1563.001 SSH Hijacking | 0.649 |
| a new scheduled task was created to run a script at startup | T1053.005 Scheduled Task | 0.651 |
| someone keeps guessing passwords until one works | T1110.001 Password Guessing | 0.653 |
| weird traffic leaving a server at night | T1029 Scheduled Transfer | 0.699 |
| outbound DNS queries with very long random subdomains | T1568.001 Fast Flux DNS | **0.746** |

| Off-topic question | Top 1 | Distance |
|---|---|---|
| what time does the train to Boston leave? | T1029 Scheduled Transfer | **0.787** |
| what is the weather today? | T1124 System Time Discovery | 0.831 |
| what's the capital of France? | T1036.005 Match Legitimate Resource Name or Location | 0.854 |
| how do I bake sourdough bread? | T1564.010 Process Argument Spoofing | 0.907 |
| how many calories are in a banana? | T1564.007 VBA Stomping | 0.911 |
| best pizza recipe | T1539 Steal Web Session Cookie | 0.960 |
| recommend a good science fiction novel | T1204.005 Malicious Library | 0.961 |
| translate 'good morning' into Spanish | T1614.001 System Language Discovery | 0.986 |
| how do I change a flat bicycle tire? | T1578.004 Revert Cloud Instance | 0.996 |
| who won the football world cup? | T1553.005 Mark-of-the-Web Bypass | 0.999 |

The groups separate: on-topic max 0.746, off-topic min 0.787, midpoint 0.766.

**Choice: `NO_ANSWER_THRESHOLD = 0.76`** (`src/triage/answer.py`). It was first picked from the five queries above (midway between 0.699 and 0.831), and the 20-question probe confirms it: it refuses 0/10 on-topic and answers 0/10 off-topic. The margins are thin, though: 0.014 above the worst on-topic question and 0.027 below the closest off-topic one. Off-topic questions that mention time or schedules ("train… leave", "weather today") land closest, because ATT&CK has several time and schedule techniques.

**Check (real index, 2026-11-25)**
- "what is the weather today?" → "I don't know", no LLM call (0.831 > 0.76).
- "what is T9999?" → "T9999 is not in the local ATT&CK data", no LLM call and no embedding.
- "what is T1110?" → exact lookup of T1110 only (not the T1120/T1140 lookalikes from entry 1), one Granite call, and the answer cites `[T1110]`.

**Caveats**
1. 20 hand-written questions are still a small sample, and the gap is only 0.04 wide. Re-measure it on the labeled set by plotting top-1 distance for answerable and unanswerable alerts.
2. The threshold catches *off-topic* questions, not *wrong* retrieval. Three on-topic top-1 results are wrong but well under it: SSH logins → SSH Hijacking (expected T1110), file encryption → Encrypted/Encoded File (expected T1486 Data Encrypted for Impact), and long DNS subdomains → Fast Flux DNS (expected T1071.004 DNS or T1048). Hybrid search and the evaluation set have to fix that.
3. Distances depend on the embedding model and on the text format of each record. If either changes, re-measure.

## Entry 3: First end-to-end run, 10 questions (2026-11-28, v0.2.0)

**Goal:** Run the full pipeline (exact-ID lookup → vector search → threshold → Granite → citation check) on 10 new questions, judge the answers by hand, and measure real token cost.

**Setup**
- Code at `d7fcbeb`: k=5, records cut to 2,000 chars, `NO_ANSWER_THRESHOLD = 0.76`, `ibm/granite-4-h-small` via `ChatWatsonx` (`max_tokens` 256, temperature 0.5).
- 6 on-topic alerts, 2 exact-ID questions, 2 off-topic. None are in the probe set from entry 2.
- Command: `python -m triage.answer "<question>"` for each, output saved to `data/run-v0.2.0.txt`. No cached replies were used.

**Results**

| # | Question | Expected | Retrieved (top 1, distance) | Answer cites | `verified` | Correct? |
|---|---|---|---|---|---|---|
| 1 | multiple failed RDP logins from one IP, then a success | T1110 + T1021.001 | T1021.001, 0.698 | T1021.001 | True | **Partly:** misses Brute Force (not retrieved) |
| 2 | certutil was used to download a file from the internet | T1105 Ingress Tool Transfer | T1218.004 InstallUtil, 0.619 | T1560.001 Archive via Utility | True | **No** (T1105 not retrieved) |
| 3 | a service was installed that runs from a temp folder | T1543.003 / T1569.002 | T1569 System Services, 0.624 | T1574.010 | True | **No** (T1569.002 was retrieved but not chosen) |
| 4 | rundll32 executing a DLL from a user's downloads folder | T1218.011 | T1218.011, 0.584 | T1218.011 | True | Yes |
| 5 | volume shadow copies were deleted | T1490 Inhibit System Recovery | T1578.003 Delete Cloud Instance, 0.712 | T1561.001 Disk Content Wipe | True | **No** (T1490 not retrieved) |
| 6 | a large archive was uploaded to a cloud storage site | T1567.002 | T1567.002, 0.627 | T1567.002 | True | Yes |
| 7 | what is T1059.001? | T1059.001 | exact | T1059.001, T1059 | **False** | Yes (false alarm, see 3 below) |
| 8 | explain T1486 | T1486 | exact | T1486 | True | Yes |
| 9 | what is the capital of Australia? | refuse | 0.863 | — | True | Yes, refused with no LLM call |
| 10 | how do I make pancakes? | refuse | 0.825 | — | True | Yes, refused with no LLM call |

**Summary**
- On-topic: **2/6 correct, 1 partly, 3 wrong.** The expected technique was in the top 5 for 3 of the 6 (#3 only via T1569.002).
- Exact ID: 2/2 correct. Off-topic: 2/2 refused without an LLM call.
- Threshold: the worst on-topic top 1 was 0.734 and the closest off-topic one 0.825, so 0.76 held.

**Token cost**
- About **18,000 tokens** for 8 Granite calls (from the watsonx Resource usage page, before and after) = **about 2,250 tokens per answer**. Refusals cost 0.
- Budget: my limit is one third of the 300k/month Lite quota = 100k tokens, which is about **44 uncached answers a month**. One LLM pass over a 100-alert evaluation set would cost about 225k (75% of the quota).
- So retrieval should be evaluated on its own (free: embeddings are local), with the LLM run only on a subset, relying on the cache for repeats. Cutting k or the 2,000-char record cap would also lower the cost per answer.

**Findings**
1. **`verified: True` does not mean correct.** All 3 wrong answers passed. When the right technique is missing from the context, Granite picks the least-bad retrieved one instead of saying "I don't know", and makes up a reason: in #2 it says Archive via Utility describes certutil downloads, and in #5 it says Disk Content Wipe covers shadow copies. The check only proves the IDs came from the context, not that they fit.
2. **The bracket citation format is often ignored.** #1–3 wrote "(T1021.001)" or a bare ID. They count as cited only because the check accepts any ID mentioned.
3. **False alarm from the citation check:** #7 mentions the parent T1059 of the retrieved T1059.001. It isn't invented, but it was flagged. Checking against the full local data, or allowing parents of retrieved sub-techniques, would fix it.
4. **Retrieval is the main bottleneck**, as in entries 1 and 2: realistic alert wording matches tools and surface words (certutil → certificates, "service" → services), not the behaviour.

These 10 questions are kept as a fixed baseline: nothing was tuned on them.

## Entry 4: Retrieval evaluation on 40 labeled alerts (2026-11-28)

**Goal:** Replace hand-judged queries with a labeled, repeatable retrieval measurement, and find out *why* retrieval misses.

**Setup**
- `eval/alerts.jsonl`: 40 alerts written as realistic SIEM/EDR text across 8 categories (credential, phishing, persistence, lateral, C2, exfiltration, impact, discovery). 24 dev / 16 test, 11 marked hard, 1–3 acceptable IDs each. The three known misses (SSH logins, file encryption, DNS) are rewritten as log text (cred-01, impact-01, c2-01) and placed in dev.
- **Labels came first:** they were committed in `23e7c75` before any retrieval ran. The only check made beforehand was that every ID exists in the local v20.1 data.
- Command: `python scripts/evaluate.py`. It runs `retrieve()`, the same function the assistant uses, with k=5 and no LLM, so it costs no tokens.
- Match rule: an ID matches if it is acceptable, or is a sub-technique of an acceptable parent. A parent never matches an acceptable sub-technique.
- Reproducible: two runs gave identical ranks for all 40 alerts. Each run appends a row (date, commit, hash of the alerts file) to the table at the end of this file.

**Results**

| Split | n | Hit@1 | Hit@3 | Hit@5 | Refused by 0.76 threshold |
|---|---|---|---|---|---|
| dev | 24 | 17% | 29% | **42%** | 0 |
| test | 16 | 19% | 50% | **62%** | 0 |

- Hard alerts: **2/11** hit at 5 (18%). The rest: 18/29 (62%).
- Dev is harder by construction: it holds 7 of the 11 hard alerts and all 3 known misses. That explains most of the dev/test gap. It is not a sign of overfitting.
- All 3 known misses still miss or barely hit: cred-01 hits at rank 5 (via T1110.002), and c2-01 and impact-01 miss.
- The threshold refused no on-topic alerts, but it can't catch wrong retrieval: the 14 dev misses had best distances of 0.512–0.691, all well under 0.76.
- "Hub" records show up in many unrelated top 5s: T1030 Data Transfer Size Limits (6 alerts), T1552 Unsecured Credentials (5), T1216.002 (5), and T1056.003, T1087.003, T1134.002, T1547.004 (4 each).

**Miss analysis (dev only, 14 misses)**

Method: for each miss, I found where the correct record ranks in the whole index (k=706), and whether its text contains the alert's distinctive terms (tool names, artifacts) within the first 512 tokens that get embedded. Cause rules:
- **ranking problem:** the record contains the alert's key terms but ranks below 5.
- **poor chunk:** the record lacks the vocabulary the alert uses, or it is cut off.
- **vague alert text:** the alert itself lacks a behavioural signal.
- **technique missing:** no acceptable record exists.
- **wrong label:** the label was wrong.

Test misses are counted but not analysed, to keep the test split blind.

| Alert | First correct rank | Key terms in the correct record | Cause |
|---|---|---|---|
| phish-01 (.docm + macros) | 13 (T1566.001) | attachment, Office | ranking |
| phish-03 (Teams "IT helpdesk") | 14 (T1219.002) | none: no Teams, chat or helpdesk in T1566.003 / T1219 | poor chunk |
| pers-01 (Run key) | 16 (T1547.001) | Run, Registry (inside the first 512 tokens of a 1,048-token record) | ranking |
| pers-05 (new app secret) | 15 (T1098.001) | service principal, application | ranking |
| lat-01 (PsExec) | 21 (T1569.002) | PsExec | ranking |
| lat-03 (pass the hash) | 72 (T1550.002) | hash | ranking |
| c2-01 (DNS TXT tunnel) | 7 (T1071.004) | DNS, TXT | ranking |
| c2-04 (AnyDesk) | 25 (T1219.002) | AnyDesk | ranking |
| exfil-01 (rclone to MEGA) | 26 (T1567.002) | none: no rclone or MEGA | poor chunk |
| exfil-03 (ICMP exfil) | 21 (T1048.003) | none: no ICMP | poor chunk |
| exfil-05 (USB copy) | 8 (T1052) | USB, removable | ranking |
| impact-01 (.lockbit rename + note) | 61 (T1486) | none: no rename, extension or ransom-note file | poor chunk |
| impact-02 (vssadmin delete shadows) | 47 (T1490) | vssadmin, shadow, wbadmin | ranking |
| disc-03 (whoami / net group / nltest) | 49 (T1069.002) | whoami (T1033), net group (T1069.002) | ranking |

| Cause | Count |
|---|---|
| **Ranking problem** | **10** |
| Right record but poor chunk | 4 |
| Vague alert text | 0 |
| Technique missing from data | 0 |
| Wrong label | 0 (pending a label review) |

**What this says for Week 4 and later**
1. **Ranking is the biggest group (10/14).** The correct record often contains the *exact* tool name from the alert (PsExec, AnyDesk, vssadmin, whoami) and still ranks 15–72. Dense embeddings blur these rare tokens, and keyword search is built for them. Next step: **hybrid search (BM25 + vector)**, then a reranker over a wider candidate set. 7 of the 10 have the correct record in the top 26, so a top-30 candidate pool would contain the answer for most of them.
2. **Poor chunks (4/14):** ATT&CK technique text is abstract and leaves out tool names and artifacts (rclone, MEGA, ICMP, ransom-note files). Fix: add linked **software names and procedure examples** to each record (the bundle's `uses` relationships; rclone is a software object linked to T1567.002).
3. **No misses came from vague text or missing techniques,** so rewriting the alerts or adding data sources would not help yet.
4. **Truncation was not the cause of any dev miss.** The terms in long records (T1547.001, T1490) were inside the first 512 tokens. The "long records" decision can wait.
5. **Add hit@20/30** to the report, to measure the candidate pool a reranker would start from.

**Caveats:** I (Claude) drafted the 40 alerts and labels, so they still need a human review. A misjudged label would shift these numbers. 40 alerts is small: one alert is 4 points on dev and 6 points on test.

## Entry 5: CISA KEV as a second source (2026-12-29, v0.5.0)

**Goal:** Answer questions about specific CVEs from CISA's Known Exploited Vulnerabilities catalog, with dates, without changing any ATT&CK result.

**Setup**
- Data: `data/raw/kev_2026-12-29.json`, 2.0 MB, catalog version 2026.12.29. It passes CISA's published JSON schema with 0 errors.
- Index: its own folder and collection (`data/chroma_kev/`, `kev`), with the same local Granite embedding model, so it uses no watsonx tokens.
- Labels: `eval/kev_alerts.jsonl`, 10 alerts (6 dev / 4 test), committed in `4f37b08` before any KEV code or index existed. Candidates were found by text-filtering the feed.
- Commands: `python -m triage.ingest.kev`, `python -m triage.index --source kev --batch-size 50`, `python scripts/evaluate.py` and `python scripts/evaluate.py --source kev`.

**Counts**

| | Count |
|---|---|
| Entries in the feed (`count` field and list length agree) | 1,874 |
| Records indexed | **1,874** |
| Duplicate or malformed CVE IDs | 0 |
| Added to KEV: first / last | 2021-11-03 / 2026-12-29 |
| Known ransomware use / Unknown | 366 / 1,508 |
| Entries with no CWE | 175 |
| Longest record (tokens; the limit is 512) | 357 |

Build time: **18 s** including loading the model. Index size: 19 MB.

**Oddities in the real data**
1. No field is missing or empty except `cwes`. The schema makes the last five fields optional, so the loader still handles their absence.
2. The top level has a fifth field, `title`. Entries also have a `forensicTriage` field, which isn't used yet.
3. Three U+FFFD characters in CVE-2021-41773 and CVE-2020-4428: the original characters were already lost in CISA's file. The loader drops them.
4. Non-breaking hyphens and a narrow non-breaking space, which look normal but don't match typed text. They are replaced. The CVE pattern accepts these hyphens too, because alerts are pasted from reports.
5. Some descriptions name other CVEs. If the model repeats one of those, the citation check flags it, because that CVE's record wasn't retrieved.

**ATT&CK before and after** (same alerts file, `944497ae`)

| | Dev hit@1 / @3 / @5 | Test hit@1 / @3 / @5 | Refused |
|---|---|---|---|
| Before (`56b6719`) | 17% / 29% / 42% | 19% / 50% / 62% | 0 / 0 |
| After (`3486ca7`) | 17% / 29% / 42% | 19% / 50% / 62% | 0 / 0 |

The full output for all 40 alerts (IDs, ranks, distances) is identical line for line. The 8 ATT&CK answers cached in entry 3 still come from the cache, so the ATT&CK prompt hasn't changed either.

**KEV results**

| | Dev | Test |
|---|---|---|
| CVE in KEV: right records found, missing CVEs named | 2/2 | 1/1 |
| CVE not in KEV: refused with no LLM call | 1/1 | 1/1 |
| No CVE ID: search hit@1 / @3 / @5 | 33% / 67% / 100% (3) | 0% / 100% / 100% (2) |

**Findings**
1. **Searching both sources together would have hurt ATT&CK.** For 13 of the 24 dev ATT&CK alerts, the closest KEV record was closer than the closest technique. So a question without an ID still searches only ATT&CK, and KEV search has to be chosen with `--source kev`.
2. **The 0.76 threshold doesn't fit KEV.** "What is the weather today?" scores 0.722 against KEV and would reach the LLM. The other 9 off-topic questions score 0.848 or more. The worst dev alert scores 0.569. Three alerts are too few to set a new threshold, so it stays at 0.76 for now.
3. **A CVE missing from KEV must not sound safe.** CVE-2024-3094 (the xz backdoor) and CVE-2015-0204 (FREAK) are real and not in KEV. The refusal says "not in the KEV data I have", and that the CVE may still be exploited. If only some of the CVEs in a question are missing, the answer names them in a note.
4. **Chroma keeps old metadata on rebuild.** It merges metadata when a record is written again, so a date that CISA removed would have stayed in the answers. A test caught it, and rebuilds now clear missing fields.

**Not done and caveats**
- **No live Granite answer about a KEV entry has been checked.** The watsonx Lite instance returned 403 "Inactive" on 2026-12-29. The KEV prompt and citations have only been tested with a fake LLM. (Done later with local Granite: entry 6.)
- ATT&CK records in the index have no dates, so their citations say "not recorded". Fixing that means rebuilding the ATT&CK index.
- 10 alerts are too few for a real hit rate: 5 search alerts mean one alert is 33 points on dev and 50 on test. Claude drafted the alerts and labels, so they need a human review.

## Entry 6: Local Granite instead of watsonx (2026-12-29)

**Goal:** Get answers again without a paid account (the watsonx instance is inactive), and do the KEV answer check that entry 5 left open.

**Setup**
- Ollama 0.40.26 with `granite4:tiny-h` (4.2 GB, ID `566b725534ea`), chosen with `LLM_PROVIDER=ollama`. watsonx used the larger `granite-4-h-small`, whose local version is 19.5 GB and too heavy for a 36 GB Mac in daily use.
- Same temperature (0.5), 256-token limit, ATT&CK prompt and retrieval. The ATT&CK evaluation output is still identical.
- Speed: about 1-4 s per answer. Memory: 4.5 GB. Tokens billed: 0. Nothing leaves the machine.

**The 8 entry 3 questions, one answer each**

| # | Question | watsonx (small) | Local (tiny) |
|---|---|---|---|
| 1 | failed RDP logins, then a success | Partly | Partly (names brute force, cites only T1021.001) |
| 2 | certutil download | **Wrong** (T1560.001) | Declines: not in the context |
| 3 | service from a temp folder | **Wrong** (T1574.010) | Correct (T1569.002) |
| 4 | rundll32 from downloads | Correct | Correct, but adds T1218.010 and T1574.001 |
| 5 | shadow copies deleted | **Wrong** (T1561.001) | Declines: not in the context |
| 6 | archive uploaded to cloud storage | Correct | Correct, but adds two loosely related techniques and is cut off |
| 7 | what is T1059.001? | Correct | Correct |
| 8 | explain T1486 | Correct | Correct |

The small model is not worse here: it declined twice where the larger one made up a reason. This is one answer per question at temperature 0.5, judged by Claude, so it is a sanity check and not a ranking.

**KEV answers** (4 questions repeated 5 times, plus a general one)
- "Is CVE-2024-3400 being exploited?": correct and cited, 5/5.
- Ransomware "Unknown" was never reported as a plain yes or no in the answers read.
- Off-topic "what is the weather today?" passes the threshold (entry 5) but the model says "I don't know".

**Findings**
1. **The first KEV prompt leaked its example.** It showed `[T1110]` as a citation example, and the model cited T1110 for a PAN-OS alert. The citation check flagged it. The prompt now has no real IDs, and a test enforces that. The ATT&CK prompt still has such an example, and was left alone to keep answers comparable.
2. **`verified: True` still doesn't mean correct.** Asked for exploited Print Spooler flaws, one answer said all of them were used in ransomware, although two of its five are "Unknown". Every citation was valid.
3. **Repeats differ.** The PrintNightmare alert got a refusal in some runs and one to five CVEs in others. Lower temperature is worth testing.
4. **False alarm:** if the model repeats a CVE from the question that is not in KEV, the answer is marked unverified (2 of 5 runs).
5. **Long refusals are missed.** "I don't know" is only recognised at the start of a reply, so a refusal that explains itself first is shown as an uncited answer.

## Phase 2 decisions

- **Long records:** 42 records are over 512 tokens (measured; 55 by the chars÷4 guess). Choose between splitting long records (keeping the ID/name/tactics header on each chunk) and accepting truncation.
- **Tactic names:** use v20 names (`stealth`, `defense-impairment`) in labels and evaluation data. Pin the ATT&CK version used for indexing, and record it with the index.
- **Detection guidance:** v20 techniques have no detection text. If the assistant should suggest what to check, use the bundle's `x-mitre-detection-strategy` (708) and `x-mitre-analytic` (1,773) objects, which are linked to techniques by relationships.

## Retrieval evaluation runs

Appended by `scripts/evaluate.py`. Hit@k = share of alerts with a correct ID in the top k. Refused = alerts whose best distance is above the "I don't know" threshold.

| Date | Commit | Alerts file | k | Dev hit@1 / @3 / @5 (n) | Test hit@1 / @3 / @5 (n) | Refused dev / test |
|---|---|---|---|---|---|---|
| 2026-11-28 | `2979313` | `944497ae` | 5 | 17% / 29% / 42% (24) | 19% / 50% / 62% (16) | 0 / 0 |
| 2026-11-29 | `4dc2b50` | `944497ae` | 5 | 17% / 29% / 42% (24) | 19% / 50% / 62% (16) | 0 / 0 |
| 2026-12-29 | `3486ca7` | `944497ae` | 5 | 17% / 29% / 42% (24) | 19% / 50% / 62% (16) | 0 / 0 |

## KEV evaluation runs

Appended by `scripts/evaluate.py --source kev`. Lookups = alerts with a CVE ID where exactly the labeled entries were found and every CVE not in KEV was named. Refusals = alerts whose only CVE is not in KEV, refused with no LLM call. Hit@k covers only the alerts without a CVE ID.

| Date | Commit | Alerts file | KEV download | Lookups dev / test | Refusals dev / test | Dev search hit@1 / @3 / @5 (n) | Test search hit@1 / @3 / @5 (n) | Refused dev / test |
|---|---|---|---|---|---|---|---|---|
| 2026-12-29 | `3486ca7` | `9073bad1` | 2026-12-29 | 2/2 / 1/1 | 1/1 / 1/1 | 33% / 67% / 100% (3) | 0% / 100% / 100% (2) | 0 / 0 |
