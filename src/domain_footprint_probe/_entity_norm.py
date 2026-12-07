"""US state, NANP phone, and whole-token organization name normalizers."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

US_STATE_NAME_TO_CODE: dict[str, str] = {
    "ALABAMA": "AL",
    "ALASKA": "AK",
    "ARIZONA": "AZ",
    "ARKANSAS": "AR",
    "CALIFORNIA": "CA",
    "COLORADO": "CO",
    "CONNECTICUT": "CT",
    "DELAWARE": "DE",
    "DISTRICT OF COLUMBIA": "DC",
    "FLORIDA": "FL",
    "GEORGIA": "GA",
    "HAWAII": "HI",
    "IDAHO": "ID",
    "ILLINOIS": "IL",
    "INDIANA": "IN",
    "IOWA": "IA",
    "KANSAS": "KS",
    "KENTUCKY": "KY",
    "LOUISIANA": "LA",
    "MAINE": "ME",
    "MARYLAND": "MD",
    "MASSACHUSETTS": "MA",
    "MICHIGAN": "MI",
    "MINNESOTA": "MN",
    "MISSISSIPPI": "MS",
    "MISSOURI": "MO",
    "MONTANA": "MT",
    "NEBRASKA": "NE",
    "NEVADA": "NV",
    "NEW HAMPSHIRE": "NH",
    "NEW JERSEY": "NJ",
    "NEW MEXICO": "NM",
    "NEW YORK": "NY",
    "NORTH CAROLINA": "NC",
    "NORTH DAKOTA": "ND",
    "OHIO": "OH",
    "OKLAHOMA": "OK",
    "OREGON": "OR",
    "PENNSYLVANIA": "PA",
    "RHODE ISLAND": "RI",
    "SOUTH CAROLINA": "SC",
    "SOUTH DAKOTA": "SD",
    "TENNESSEE": "TN",
    "TEXAS": "TX",
    "UTAH": "UT",
    "VERMONT": "VT",
    "VIRGINIA": "VA",
    "WASHINGTON": "WA",
    "WEST VIRGINIA": "WV",
    "WISCONSIN": "WI",
    "WYOMING": "WY",
    "PUERTO RICO": "PR",
    "VIRGIN ISLANDS": "VI",
    "US VIRGIN ISLANDS": "VI",
    "GUAM": "GU",
    "AMERICAN SAMOA": "AS",
    "NORTHERN MARIANA ISLANDS": "MP",
}

US_STATE_CODES: frozenset[str] = frozenset(US_STATE_NAME_TO_CODE.values())

_TRAILING_MULTI_WORD_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("professional", "limited", "liability", "company"),
    ("professional", "service", "corporation"),
    ("limited", "liability", "company"),
    ("limited", "liability", "partnership"),
    ("professional", "corporation"),
    ("professional", "association"),
    ("limited", "partnership"),
    ("service", "corporation"),
)

_TRAILING_SINGLE_LEGAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "inc",
        "incorporated",
        "llc",
        "lllc",
        "pllc",
        "lc",
        "ltd",
        "limited",
        "corp",
        "corporation",
        "co",
        "company",
        "lp",
        "llp",
        "lllp",
        "pc",
        "pa",
        "ps",
        "sc",
        "psc",
        "plc",
        "aplc",
        "apc",
        "pl",
        "chartered",
        "gmbh",
        "na",
        "nv",
        "sa",
        "md",
        "do",
        "dds",
        "dmd",
        "dpm",
        "dc",
        "od",
        "dvm",
    }
)

_DOTTED_INITIALISM_RE = re.compile(
    r"\b(?:[a-z]\.){2,}[a-z]?(?=\b|[\s,;/)-]|$)",
    re.IGNORECASE,
)
_DBA_SPLIT_RE = re.compile(r"\b(?:d/?b/?a|doing\s+business\s+as|f/?k/?a)\b", re.IGNORECASE)
_NANP_PHONE_RE = re.compile(r"^[2-9]\d{2}[2-9]\d{6}$")
_BLANK_SENTINEL_RE = re.compile(r"^[\-\u2013\u2014_.\s/\\*#]+$")
_BLANK_SENTINEL_WORDS: frozenset[str] = frozenset(
    {
        "",
        "n/a",
        "na",
        "none",
        "null",
        "nil",
        "unknown",
        "not applicable",
        "not available",
        "not provided",
        "unavailable",
        "tbd",
    }
)


def sanitize_registry_value(raw: Any) -> str:
    """Turn blank sentinels such as ``"--"``, ``"N/A"``, and ``"null"`` into ``""``."""
    if raw is None:
        return ""
    cleaned = re.sub(r"\s+", " ", str(raw)).strip()
    if not cleaned:
        return ""
    if _BLANK_SENTINEL_RE.fullmatch(cleaned):
        return ""
    if cleaned.lower() in _BLANK_SENTINEL_WORDS:
        return ""
    return cleaned


def normalize_us_state(raw: str | None) -> str:
    """Normalize a US state or territory name or code into a 2-letter code."""
    cleaned = re.sub(r"[^A-Za-z\s]", " ", str(raw or "")).strip().upper()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return ""
    if cleaned in US_STATE_CODES:
        return cleaned
    return US_STATE_NAME_TO_CODE.get(cleaned, "")


def normalize_us_phone(raw: str | None) -> str:
    """Normalize a US phone string to a valid 10-digit NANP number, or ``""``."""
    if raw is None:
        return ""
    digits = re.sub(r"\D", "", str(raw))
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        return ""
    if not _NANP_PHONE_RE.fullmatch(digits):
        return ""
    if len(set(digits)) == 1 or digits in {"1234567890", "2345678901"}:
        return ""
    return digits


def normalize_org_name(name: str | None) -> str:
    """Normalize an organization name using whole-token trailing legal suffix stripping.

    Preserves words like ``Colorado``, ``Coastal``, and leading ``Co-Op`` while
    stripping trailing whole-token suffixes such as ``LLC``, ``L.L.C.``, ``Inc.``,
    ``Co.``, ``P.C.``, and ``Professional Corporation``.
    """
    raw = sanitize_registry_value(name)
    if not raw:
        return ""
    folded = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii")
    text = folded.lower()
    text = _DOTTED_INITIALISM_RE.sub(lambda m: m.group(0).replace(".", ""), text)
    text = text.replace("&", " and ")
    text = re.sub(r"['’`]", "", text)
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", text) if tok]
    if not tokens:
        return ""

    while len(tokens) > 1 and tokens[0] == "the":
        tokens.pop(0)

    changed = True
    while changed and len(tokens) > 1:
        changed = False
        for multi in _TRAILING_MULTI_WORD_SUFFIXES:
            n = len(multi)
            if len(tokens) > n and tuple(tokens[-n:]) == multi:
                tokens = tokens[:-n]
                changed = True
                break
        if changed:
            continue
        if len(tokens) > 1 and tokens[-1] in _TRAILING_SINGLE_LEGAL_SUFFIXES:
            tokens.pop()
            changed = True

    return " ".join(tokens)


def split_org_name_variants(name: str | None) -> list[str]:
    """Return normalized legal and DBA/FKA name variants for one entity string."""
    raw = sanitize_registry_value(name)
    if not raw:
        return []
    variants: list[str] = []
    for part in (p.strip() for p in _DBA_SPLIT_RE.split(raw) if p.strip()):
        norm = normalize_org_name(part)
        if norm and norm not in variants:
            variants.append(norm)
    full_norm = normalize_org_name(raw)
    if full_norm and full_norm not in variants:
        variants.append(full_norm)
    return variants
