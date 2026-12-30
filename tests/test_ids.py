"""Tests for triage.ids. Technique IDs are covered in test_retrieval.py."""

import pytest

from triage.ids import extract_cve_ids


@pytest.mark.parametrize(
    "text, expected",
    [
        ("is CVE-2024-3400 exploited?", ["CVE-2024-3400"]),
        ("lower case cve-2021-44228 works", ["CVE-2021-44228"]),
        ("CVE-2026-161211", ["CVE-2026-161211"]),  # 6 and 7 digits are common in 2026
        ("CVE-2024-3400, again cve-2024-3400", ["CVE-2024-3400"]),
        ("CVE-2021-1675 and CVE-2021-34527", ["CVE-2021-1675", "CVE-2021-34527"]),
        ("CVE\u20112021\u201144228", ["CVE-2021-44228"]),  # non-breaking hyphens
        ("CVE\u20132021\u201344228", ["CVE-2021-44228"]),  # en dashes
        ("ET_EXPLOIT_CVE-2024-3400_attempt", ["CVE-2024-3400"]),
        ("(CVE-2024-3400).", ["CVE-2024-3400"]),
        ("CVE-2024-340 is too short", []),
        ("XCVE-2024-3400", []),
        ("CVE-24-3400", []),
        ("T1110 only", []),
    ],
)
def test_extract_cve_ids(text, expected):
    assert extract_cve_ids(text) == expected
