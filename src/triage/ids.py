"""Find technique and CVE IDs in text, so they can be fetched instead of searched."""

from __future__ import annotations

import re

# T1110 or T1110.001. Case-insensitive so "t1110" also counts; IDs are
# normalised to upper case. \b stops "T11100" or "XT1110" from matching.
TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

# CVE-2024-3400: a year, then 4 to 19 digits (CISA's schema). Any of the dashes
# that word processors put in place of "-" is accepted, because alerts are often
# pasted from reports. The lookarounds allow "_" next to the ID, as in rule names.
_DASH = "[-\u2010\u2011\u2012\u2013]"
CVE_ID_RE = re.compile(
    rf"(?<![A-Za-z0-9])CVE{_DASH}([0-9]{{4}}){_DASH}([0-9]{{4,19}})(?![A-Za-z0-9])",
    re.IGNORECASE,
)


def extract_technique_ids(text: str) -> list[str]:
    """Return technique IDs mentioned in text, upper-cased, in order, without repeats."""
    return list(dict.fromkeys(m.group(0).upper() for m in TECHNIQUE_ID_RE.finditer(text)))


def extract_cve_ids(text: str) -> list[str]:
    """Return CVE IDs mentioned in text as CVE-YYYY-NNNN, in order, without repeats."""
    return list(dict.fromkeys(f"CVE-{m[1]}-{m[2]}" for m in CVE_ID_RE.finditer(text)))
