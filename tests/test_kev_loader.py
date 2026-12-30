"""Unit tests for the KEV loader, using small fake catalogs. No network."""

import datetime
import json

import pytest

from triage.ingest import kev
from triage.ingest.kev import (
    clean_text,
    download_kev,
    iso_date,
    latest_kev_file,
    load_kev,
    parse_kev,
    validate_catalog,
)


def make_vuln(cve_id="CVE-2024-3400", **changes):
    """One entry with every field. Pass field=None to leave a field out."""
    vuln = {
        "cveID": cve_id,
        "vendorProject": "Palo Alto Networks",
        "product": "PAN-OS",
        "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        "dateAdded": "2024-04-12",
        "shortDescription": "PAN-OS contains a command injection vulnerability.",
        "requiredAction": "Apply mitigations per vendor instructions.",
        "dueDate": "2024-04-19",
        "knownRansomwareCampaignUse": "Known",
        "forensicTriage": "No",
        "notes": "https://security.paloaltonetworks.com/CVE-2024-3400",
        "cwes": ["CWE-20", "CWE-77"],
        **changes,
    }
    return {k: v for k, v in vuln.items() if v is not None}


def catalog(*vulns, **changes):
    return {"catalogVersion": "2026.12.29", "dateReleased": "2026-12-29T17:48:43Z",
            "count": len(vulns), "vulnerabilities": list(vulns), **changes}


def parse_one(**changes):
    return parse_kev(catalog(make_vuln(**changes)), "2026-12-29")[0]


def test_parses_basic_record():
    doc = parse_one()
    assert doc.metadata == {
        "source": "kev",
        "id": "CVE-2024-3400",
        "date": "2024-04-12",
        "downloaded": "2026-12-29",
        "name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        "vendor": "Palo Alto Networks",
        "product": "PAN-OS",
        "ransomware": "Known",
        "due_date": "2024-04-19",
        "notes": "https://security.paloaltonetworks.com/CVE-2024-3400",
        "cwes": ["CWE-20", "CWE-77"],
    }
    text = doc.page_content
    assert text.startswith("CVE-2024-3400: Palo Alto Networks PAN-OS Command Injection")
    assert "Added to KEV: 2024-04-12" in text
    assert "Used in ransomware campaigns: Known" in text
    assert "PAN-OS contains a command injection vulnerability." in text
    assert "Required action: Apply mitigations per vendor instructions." in text


def test_output_sorted_by_id():
    docs = parse_kev(catalog(make_vuln("CVE-2024-3400"), make_vuln("CVE-2021-44228")), None)
    assert [d.metadata["id"] for d in docs] == ["CVE-2021-44228", "CVE-2024-3400"]


# --- missing or empty fields -------------------------------------------------
# The 2026-12-29 file has every field filled except cwes, but the published
# schema makes the last five optional, so older or later files may differ.


def test_missing_optional_fields():
    doc = parse_one(knownRansomwareCampaignUse=None, forensicTriage=None, notes=None, cwes=None)
    assert doc.metadata["notes"] is None
    assert doc.metadata["cwes"] == []
    assert doc.metadata["ransomware"] == "Unknown"
    assert "Used in ransomware campaigns: Unknown" in doc.page_content


@pytest.mark.parametrize("notes", ["", "   "])
def test_empty_notes_become_none(notes):
    assert parse_one(notes=notes).metadata["notes"] is None


def test_empty_cwes():
    assert parse_one(cwes=[]).metadata["cwes"] == []  # 175 real records


@pytest.mark.parametrize("added", [None, "", "soon", "2024-13-45"])
def test_missing_or_invalid_date_is_none_and_not_in_text(added):
    doc = parse_one(dateAdded=added)
    assert doc.metadata["date"] is None
    assert "Added to KEV" not in doc.page_content


def test_iso_date():
    assert iso_date("2024-04-12") == "2024-04-12"
    assert iso_date(" 2024-04-12 ") == "2024-04-12"
    assert iso_date(None) is None


def test_notes_are_kept_but_not_embedded():
    doc = parse_one()
    assert "http" in doc.metadata["notes"] and "http" not in doc.page_content


# --- odd characters found in the real 2026-12-29 data ------------------------


def test_lookalike_hyphens_and_spaces_are_fixed():
    assert clean_text("BOD 26\u201104") == "BOD 26-04"
    assert clean_text("Commerce and\u202fMagento") == "Commerce and Magento"  # CVE-2025-54236


def test_replacement_characters_are_dropped():
    # CVE-2021-41773: curly quotes were already lost in CISA's file.
    assert clean_text("default \ufffdrequire all denied\ufffd or") == "default require all denied or"
    assert clean_text("on the system.\ufffd") == "on the system."  # CVE-2020-4428


def test_double_spaces_collapse_and_real_letters_stay():
    assert clean_text(" a ;  b\n") == "a ; b"
    assert clean_text("Dassault Systèmes") == "Dassault Systèmes"
    assert clean_text(None) == ""


# --- validation --------------------------------------------------------------


@pytest.mark.parametrize(
    "bad, message",
    [
        (catalog(make_vuln(), count=2), "count"),
        (catalog(make_vuln(), make_vuln()), "duplicate"),
        (catalog(make_vuln("CVE-24-1")), "invalid cveID"),
        (catalog(make_vuln(cveID=None)), "invalid cveID"),
        (catalog(), "no vulnerabilities"),
        ({"count": 0}, "no vulnerabilities"),
    ],
)
def test_validate_catalog_rejects(bad, message):
    with pytest.raises(ValueError, match=message):
        validate_catalog(bad)


# --- download and files ------------------------------------------------------

DAY = datetime.date(2026, 12, 29)


class FakeResponse:
    def __init__(self, body):
        self.content = json.dumps(body).encode()

    def raise_for_status(self):
        pass


def test_download_saves_dated_file_and_never_overwrites(tmp_path, monkeypatch):
    calls = []

    def get(url, timeout):
        calls.append(url)
        return FakeResponse(catalog(make_vuln()))

    monkeypatch.setattr("requests.get", get)
    path = download_kev(tmp_path, today=DAY)
    assert path.name == "kev_2026-12-29.json"

    path.write_text("already here")
    assert download_kev(tmp_path, today=DAY) == path
    assert path.read_text() == "already here"
    assert len(calls) == 1


def test_bad_download_is_not_saved(tmp_path, monkeypatch):
    monkeypatch.setattr("requests.get", lambda *a, **k: FakeResponse(catalog(count=5)))
    with pytest.raises(ValueError):
        download_kev(tmp_path, today=DAY)
    assert list(tmp_path.iterdir()) == []


def test_latest_file_ignores_other_names(tmp_path):
    assert latest_kev_file(tmp_path) is None
    for name in ("kev_2026-12-27.json", "kev_2026-12-29.json", "kev_old.json", "x.json"):
        (tmp_path / name).write_text("{}")
    assert latest_kev_file(tmp_path).name == "kev_2026-12-29.json"


def test_load_takes_download_date_from_file_name(tmp_path, monkeypatch):
    path = tmp_path / "kev_2026-12-27.json"
    path.write_text(json.dumps(catalog(make_vuln())))
    assert load_kev(path)[0].metadata["downloaded"] == "2026-12-27"

    other = tmp_path / "copy.json"
    other.write_text(path.read_text())
    assert load_kev(other)[0].metadata["downloaded"] is None

    # With no path: the newest saved file, without a download.
    monkeypatch.setattr(kev, "latest_kev_file", lambda: path)
    monkeypatch.setattr(kev, "download_kev", lambda: pytest.fail("should not download"))
    assert len(load_kev()) == 1
