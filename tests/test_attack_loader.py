"""Unit tests for the ATT&CK loader, using small fake STIX objects."""

import json

import pytest

from triage.ingest.attack import (
    TechniqueDoc,
    attack_version,
    clean_description,
    load_bundle,
    load_techniques,
    parse_techniques,
    strip_citations,
)


def make_pattern(
    technique_id="T1110",
    name="Brute Force",
    description="Adversaries may guess passwords.",
    tactics=("credential-access",),
    platforms=("Windows", "Linux"),
    is_sub=False,
    **extra,
):
    obj = {
        "type": "attack-pattern",
        "id": f"attack-pattern--{technique_id}",
        "name": name,
        "description": description,
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics
        ],
        "x_mitre_platforms": list(platforms),
        "x_mitre_is_subtechnique": is_sub,
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": technique_id,
                "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}",
            }
        ],
    }
    obj.update(extra)
    return obj


def bundle(*objects):
    return {"type": "bundle", "objects": list(objects)}


# --- the 9 base tests -------------------------------------------------------


def test_parses_basic_technique():
    docs = parse_techniques(bundle(make_pattern()))
    assert len(docs) == 1
    doc = docs[0]
    assert doc.page_content.startswith("T1110: Brute Force")
    assert "Adversaries may guess passwords." in doc.page_content
    assert doc.metadata["technique_id"] == "T1110"
    assert doc.metadata["tactics"] == ["credential-access"]
    assert doc.metadata["platforms"] == ["Windows", "Linux"]
    assert doc.metadata["url"] == "https://attack.mitre.org/techniques/T1110"


def test_skips_revoked():
    assert parse_techniques(bundle(make_pattern(revoked=True))) == []


def test_skips_deprecated():
    assert parse_techniques(bundle(make_pattern(x_mitre_deprecated=True))) == []


def test_skips_non_attack_pattern_objects():
    malware = {"type": "malware", "name": "X", "external_references": []}
    assert parse_techniques(bundle(malware)) == []


def test_skips_pattern_without_mitre_id():
    obj = make_pattern()
    obj["external_references"] = [{"source_name": "capec", "external_id": "CAPEC-49"}]
    assert parse_techniques(bundle(obj)) == []


def test_strips_citations():
    obj = make_pattern(description="Text here.(Citation: Vendor 2020) More text. (Citation: X)")
    text = parse_techniques(bundle(obj))[0].page_content
    assert "Citation" not in text
    assert "Text here. More text." in text


def test_subtechnique_flag_and_parent():
    obj = make_pattern(technique_id="T1110.003", name="Password Spraying", is_sub=True)
    meta = parse_techniques(bundle(obj))[0].metadata
    assert meta["is_subtechnique"] is True
    assert meta["parent_id"] == "T1110"
    assert parse_techniques(bundle(make_pattern()))[0].metadata["parent_id"] is None


def test_ignores_non_mitre_kill_chains():
    obj = make_pattern()
    obj["kill_chain_phases"].append({"kill_chain_name": "lockheed", "phase_name": "delivery"})
    assert parse_techniques(bundle(obj))[0].metadata["tactics"] == ["credential-access"]


def test_to_langchain():
    pytest.importorskip("langchain_core")
    doc = TechniqueDoc(page_content="hello", metadata={"technique_id": "T1"})
    lc = doc.to_langchain()
    assert lc.page_content == "hello"
    assert lc.metadata == {"technique_id": "T1"}


# --- edge cases found in the real ATT&CK v20.1 data --------------------------


def test_markdown_links_reduced_to_text():
    # 503 real records link to other techniques/software this way.
    desc = "Adversaries may use [schtasks](https://attack.mitre.org/software/S0111) to run code."
    obj = make_pattern(description=desc)
    text = parse_techniques(bundle(obj))[0].page_content
    assert "Adversaries may use schtasks to run code." in text
    assert "http" not in text


def test_code_tags_removed_but_content_kept():
    # 181 real records wrap commands in <code> tags (734 pairs).
    assert clean_description("Run <code>whoami</code> now.") == "Run whoami now."
    assert clean_description("a<br>b <b>bold</b>") == "ab bold"


def test_angle_bracket_placeholders_are_kept():
    # Real records use <username>, <PID>, <DOMAIN> as command placeholders.
    desc = "Run <code>net user <username> /domain</code>."
    assert clean_description(desc) == "Run net user <username> /domain."


def test_multiple_tactics_preserved_in_order():
    # 145 real records have more than one tactic.
    obj = make_pattern(tactics=("persistence", "privilege-escalation"))
    doc = parse_techniques(bundle(obj))[0]
    assert doc.metadata["tactics"] == ["persistence", "privilege-escalation"]
    assert "Tactics: persistence, privilege-escalation" in doc.page_content


def test_paragraph_breaks_kept_after_citation_strip():
    desc = "First para.(Citation: A)\n\nSecond para."
    assert strip_citations(desc) == "First para.\n\nSecond para."


def test_output_sorted_by_id():
    docs = parse_techniques(
        bundle(make_pattern("T1566"), make_pattern("T1110.003", is_sub=True), make_pattern("T1110"))
    )
    assert [d.metadata["technique_id"] for d in docs] == ["T1110", "T1110.003", "T1566"]


def test_attack_version_and_load_bundle(tmp_path):
    collection = {"type": "x-mitre-collection", "name": "Enterprise ATT&CK", "x_mitre_version": "20.1"}
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle(collection, make_pattern())))
    loaded = load_bundle(path)
    assert attack_version(loaded) == "20.1"
    assert attack_version(bundle()) is None


def test_load_techniques_uses_cached_file_without_download(tmp_path, monkeypatch):
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps(bundle(make_pattern())))

    def fail(*args, **kwargs):
        raise AssertionError("should not download when the file exists")

    monkeypatch.setattr("triage.ingest.attack.download_bundle", fail)
    docs = load_techniques(path)
    assert [d.metadata["technique_id"] for d in docs] == ["T1110"]
