"""Loader for MITRE ATT&CK data (Enterprise, STIX 2.1 JSON).

parse_techniques() turns a STIX bundle into one TechniqueDoc per active
technique or sub-technique. It has no LangChain dependency; call
to_langchain() right before indexing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ENTERPRISE_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
# Repo root is three levels above src/triage/ingest/. data/ is gitignored.
DEFAULT_RAW_PATH = Path(__file__).resolve().parents[3] / "data" / "raw" / "enterprise-attack.json"

# Matches " (Citation: Some Source 2020)" including the leading space.
_CITATION_RE = re.compile(r"\s*\(Citation:[^)]*\)")
# Matches markdown links "[text](url)"; keeps the text. Found in ~500 real records.
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)\s]+\)")
# Formatting-only HTML tags. Other angle-bracket tokens such as <username> or
# <PID> are command placeholders in the real data and must be kept.
_FORMAT_TAG_RE = re.compile(r"</?(?:code|b|i|br)\s*/?>", re.IGNORECASE)


@dataclass(frozen=True)
class TechniqueDoc:
    """One retrievable record: text to embed plus metadata to show/filter."""

    page_content: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_langchain(self):
        """Convert to a langchain_core Document (imported lazily)."""
        from langchain_core.documents import Document

        return Document(page_content=self.page_content, metadata=dict(self.metadata))


def strip_citations(text: str) -> str:
    """Remove (Citation: ...) markers and tidy leftover whitespace."""
    cleaned = _CITATION_RE.sub("", text)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    return cleaned.strip()


def clean_description(text: str) -> str:
    """Strip citations, markdown link URLs, and formatting tags."""
    cleaned = _MD_LINK_RE.sub(r"\1", text)
    cleaned = _FORMAT_TAG_RE.sub("", cleaned)
    return strip_citations(cleaned)


def load_bundle(path: str | Path) -> dict[str, Any]:
    """Read a STIX bundle from disk."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def download_bundle(dest: str | Path = DEFAULT_RAW_PATH, url: str = ENTERPRISE_ATTACK_URL) -> Path:
    """Download the STIX bundle to dest. requests is imported lazily."""
    import requests

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp = requests.get(url, timeout=120)
    resp.raise_for_status()
    dest.write_bytes(resp.content)
    return dest


def load_techniques(
    path: str | Path = DEFAULT_RAW_PATH, refresh: bool = False
) -> list[TechniqueDoc]:
    """Load techniques from the cached file, downloading it first if missing."""
    path = Path(path)
    if refresh or not path.exists():
        download_bundle(path)
    return parse_techniques(load_bundle(path))


def attack_version(bundle: dict[str, Any]) -> str | None:
    """Return the ATT&CK release version from the collection object, if present."""
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            return obj.get("x_mitre_version")
    return None


def _attack_reference(obj: dict[str, Any]) -> dict[str, Any] | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref
    return None


def _is_active(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def parse_techniques(bundle: dict[str, Any]) -> list[TechniqueDoc]:
    """Build one TechniqueDoc per active attack-pattern with an ATT&CK ID.

    Skips revoked and deprecated objects and anything without a
    mitre-attack external ID.
    """
    docs: list[TechniqueDoc] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or not _is_active(obj):
            continue
        ref = _attack_reference(obj)
        if ref is None:
            continue

        technique_id = ref["external_id"]
        name = obj.get("name", "").strip()
        description = clean_description(obj.get("description", "") or "")
        tactics = [
            phase["phase_name"]
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
        ]
        platforms = list(obj.get("x_mitre_platforms", []))
        is_sub = bool(obj.get("x_mitre_is_subtechnique", False))

        lines = [f"{technique_id}: {name}"]
        if tactics:
            lines.append("Tactics: " + ", ".join(tactics))
        if platforms:
            lines.append("Platforms: " + ", ".join(platforms))
        if description:
            lines.append("")
            lines.append(description)
        text = "\n".join(lines)

        metadata = {
            "technique_id": technique_id,
            "name": name,
            "tactics": tactics,
            "platforms": platforms,
            "is_subtechnique": is_sub,
            "parent_id": technique_id.split(".")[0] if is_sub else None,
            "url": ref.get("url"),
            "stix_id": obj.get("id"),
        }
        docs.append(TechniqueDoc(page_content=text, metadata=metadata))

    docs.sort(key=lambda d: d.metadata["technique_id"])
    return docs
