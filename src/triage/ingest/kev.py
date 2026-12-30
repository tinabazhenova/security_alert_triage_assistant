"""Loader for CISA's Known Exploited Vulnerabilities (KEV) catalog.

download_kev() saves the feed once per day as data/raw/kev_YYYY-MM-DD.json and
never overwrites a file. parse_kev() turns a catalog into one KevDoc per CVE,
in the same shape as the ATT&CK records (text to embed plus metadata).

KEV is a curated list of CVEs with evidence of exploitation. A CVE that is not
in it is not necessarily safe.

Download today's catalog:  python -m triage.ingest.kev
"""

from __future__ import annotations

import datetime
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
# Repo root is three levels above src/triage/ingest/. data/ is gitignored.
RAW_DIR = Path(__file__).resolve().parents[3] / "data" / "raw"

_FILE_RE = re.compile(r"kev_(\d{4}-\d{2}-\d{2})\.json")
_CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
# Look-alike characters found in the real data: non-breaking hyphens and spaces.
# U+FFFD marks a character that was already lost in CISA's file (curly quotes in
# CVE-2021-41773), so there is nothing to restore. Real letters (è) are kept.
_CHAR_FIXES = str.maketrans(
    {"\u2010": "-", "\u2011": "-", "\u00a0": " ", "\u202f": " ", "\ufffd": " "}
)


@dataclass(frozen=True)
class KevDoc:
    """One retrievable record: text to embed plus metadata to show/filter."""

    page_content: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_langchain(self):
        """Convert to a langchain_core Document (imported lazily)."""
        from langchain_core.documents import Document

        return Document(page_content=self.page_content, metadata=dict(self.metadata))


def clean_text(text: str | None) -> str:
    """Fix look-alike characters and collapse whitespace. None becomes ""."""
    return " ".join((text or "").translate(_CHAR_FIXES).split())


def iso_date(value: str | None) -> str | None:
    """Return value if it is a real YYYY-MM-DD date, else None (never a guess)."""
    try:
        return datetime.date.fromisoformat((value or "").strip()).isoformat()
    except ValueError:
        return None


def validate_catalog(catalog: dict[str, Any]) -> None:
    """Raise ValueError if the catalog is truncated, has bad IDs or repeats a CVE."""
    vulns = catalog.get("vulnerabilities")
    if not vulns:
        raise ValueError("KEV: no vulnerabilities in the file")
    if catalog.get("count") != len(vulns):
        raise ValueError(f"KEV: count is {catalog.get('count')} but the list has {len(vulns)}")
    ids = [v.get("cveID") or "" for v in vulns]
    bad = [i for i in ids if not _CVE_RE.fullmatch(i)]
    if bad:
        raise ValueError(f"KEV: invalid cveID: {bad[:5]}")
    if len(ids) != len(set(ids)):
        raise ValueError("KEV: duplicate cveID")


def download_kev(
    raw_dir: str | Path = RAW_DIR, today: datetime.date | None = None, url: str = KEV_URL
) -> Path:
    """Save today's catalog, unless today's file exists already. Returns its path.

    The catalog is validated before it is written, so a bad download is not kept.
    """
    today = today or datetime.date.today()
    dest = Path(raw_dir) / f"kev_{today.isoformat()}.json"
    if dest.exists():
        return dest

    import requests

    resp = requests.get(url, timeout=120)
    resp.raise_for_status()
    validate_catalog(json.loads(resp.content))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "xb") as f:  # "x": fail rather than overwrite
        f.write(resp.content)
    return dest


def latest_kev_file(raw_dir: str | Path = RAW_DIR) -> Path | None:
    """Return the newest kev_YYYY-MM-DD.json, or None if there is none."""
    files = [p for p in Path(raw_dir).glob("kev_*.json") if _FILE_RE.fullmatch(p.name)]
    return max(files, key=lambda p: p.name, default=None)


def load_kev(path: str | Path | None = None) -> list[KevDoc]:
    """Load a saved catalog (default: the newest), downloading one only if none exists.

    The download date comes from the file name, not from the file's timestamps,
    which change when a file is copied.
    """
    path = Path(path) if path is not None else latest_kev_file() or download_kev()
    match = _FILE_RE.fullmatch(path.name)
    catalog = json.loads(path.read_text(encoding="utf-8"))
    return parse_kev(catalog, downloaded=match[1] if match else None)


def parse_kev(catalog: dict[str, Any], downloaded: str | None) -> list[KevDoc]:
    """Build one KevDoc per CVE, sorted by ID. Missing optional fields are left out."""
    validate_catalog(catalog)
    docs = []
    for v in catalog["vulnerabilities"]:
        cve_id = v["cveID"]
        name = clean_text(v.get("vulnerabilityName"))
        vendor = clean_text(v.get("vendorProject"))
        product = clean_text(v.get("product"))
        description = clean_text(v.get("shortDescription"))
        action = clean_text(v.get("requiredAction"))
        added = iso_date(v.get("dateAdded"))
        # "Unknown" means CISA has not confirmed it, not "no".
        ransomware = clean_text(v.get("knownRansomwareCampaignUse")) or "Unknown"

        lines = [f"{cve_id}: {name}" if name else cve_id]
        if vendor or product:
            lines.append(f"Vendor and product: {' '.join(p for p in (vendor, product) if p)}")
        if added:
            lines.append(f"Added to KEV: {added}")
        lines.append(f"Used in ransomware campaigns: {ransomware}")
        if description:
            lines += ["", description]
        if action:
            lines += ["", f"Required action: {action}"]

        metadata = {
            "source": "kev",
            "id": cve_id,
            "date": added,
            "downloaded": downloaded,
            "name": name,
            "vendor": vendor,
            "product": product,
            "ransomware": ransomware,
            "due_date": iso_date(v.get("dueDate")),
            # Mostly reference links: kept for display, not embedded.
            "notes": clean_text(v.get("notes")) or None,
            "cwes": list(v.get("cwes") or []),
        }
        docs.append(KevDoc(page_content="\n".join(lines), metadata=metadata))

    docs.sort(key=lambda d: d.metadata["id"])
    return docs


def main() -> None:
    path = download_kev()
    catalog = json.loads(path.read_text(encoding="utf-8"))
    print(f"{path.name}: catalog {catalog.get('catalogVersion')}, "
          f"{len(parse_kev(catalog, None))} records")


if __name__ == "__main__":
    main()
