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
- At about 4 chars per token, 2000 chars is roughly 500 tokens. These 55 records will likely be cut off by the 512-token embedding limit. This is not measured yet; check it with the real tokenizer.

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

## Phase 2 decisions

- **Long records:** 55 records are over 2000 chars. Measure the real token counts with the embedding model's tokenizer, then choose between splitting long records (keeping the ID/name/tactics header on each chunk) and accepting truncation.
- **Tactic names:** use v20 names (`stealth`, `defense-impairment`) in labels and evaluation data. Pin the ATT&CK version used for indexing, and record it with the index.
- **Detection guidance:** v20 techniques have no detection text. If the assistant should suggest what to check, use the bundle's `x-mitre-detection-strategy` (708) and `x-mitre-analytic` (1,773) objects, which are linked to techniques by relationships.
