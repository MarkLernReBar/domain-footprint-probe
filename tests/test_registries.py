"""Behavioral tests for offline quote-backed US public registry adapters."""

from __future__ import annotations

import pytest

from domain_footprint_probe._url_safety import UnsafeUrlError
from domain_footprint_probe.registries import (
    FmcsaAdapter,
    NppesAdapter,
    SamGovAdapter,
    normalize_org_name,
    normalize_us_phone,
    normalize_us_state,
    sanitize_registry_value,
    split_org_name_variants,
)


def test_org_name_normalizer_uses_whole_token_suffix_stripping() -> None:
    assert normalize_org_name("Colorado Coastal Co-Op, L.L.C.") == "colorado coastal co op"
    assert normalize_org_name("The Northstar Health Group, P.C.") == "northstar health group"
    assert normalize_org_name("Blue Ridge Dental Professional Corporation") == "blue ridge dental"
    assert normalize_org_name("Cascade Freight & Logistics Inc.") == "cascade freight and logistics"
    assert split_org_name_variants("Harbor Holdings LLC DBA Harbor Care Clinic") == [
        "harbor holdings",
        "harbor care clinic",
        "harbor holdings llc dba harbor care clinic",
    ]


def test_phone_state_and_sentinel_normalizers() -> None:
    assert normalize_us_phone("+1 (512) 555-0194") == "5125550194"
    assert normalize_us_phone("512.555.0194") == "5125550194"
    assert normalize_us_phone("000-000-0000") == ""
    assert normalize_us_phone("999-999-9999") == ""
    assert normalize_us_phone("123-456-7890") == ""

    assert normalize_us_state("Texas") == "TX"
    assert normalize_us_state("tx") == "TX"
    assert normalize_us_state("Puerto Rico") == "PR"
    assert normalize_us_state("Atlantis") == ""

    assert sanitize_registry_value("--") == ""
    assert sanitize_registry_value("N/A") == ""
    assert sanitize_registry_value("  Active  ") == "Active"


def test_registry_adapters_enforce_ssrf_and_official_host_allowlists() -> None:
    for bad_url in (
        "http://npiregistry.cms.hhs.gov/api/",
        "https://127.0.0.1/api/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/api/",
        "https://user:pass@npiregistry.cms.hhs.gov/api/",
        "https://evil.example.com/api/",
    ):
        with pytest.raises(UnsafeUrlError):
            NppesAdapter(api_url=bad_url)

    with pytest.raises(UnsafeUrlError):
        SamGovAdapter(api_url="https://api.evil.example/entities")
    with pytest.raises(UnsafeUrlError):
        FmcsaAdapter(api_url="http://localhost:8000/carriers")


def test_nppes_matches_by_phone_and_extracts_verbatim_quotes_and_official() -> None:
    payload = {
        "results": [
            {
                "enumeration_type": "NPI-2",
                "number": "1982736450",
                "basic": {
                    "organization_name": "NORTHSTAR CLINICS, P.C.",
                    "authorized_official_first_name": "ELENA",
                    "authorized_official_last_name": "VASQUEZ",
                    "authorized_official_title_or_position": "CHIEF OPERATING OFFICER",
                    "authorized_official_telephone_number": "512-555-0194",
                },
                "addresses": [{"state": "TX", "telephone_number": "512-555-0194"}],
                "taxonomies": [
                    {"code": "261QP2300X", "desc": "Primary Care Clinic/Center", "primary": True}
                ],
            }
        ]
    }
    res = NppesAdapter().match_payload(payload, phone="(512) 555-0194")
    assert res.status == "supported"
    assert res.match.match_type == "phone"
    assert res.facts["npi_number"].value == "1982736450"
    assert res.facts["primary_taxonomy_code"].value == "261QP2300X"
    assert len(res.contacts) == 1
    assert res.contacts[0].full_name == "ELENA VASQUEZ"
    assert res.contacts[0].phone == "5125550194"
    for fact in res.facts.values():
        assert fact.quote in res.raw_record_quote
    assert res.contacts[0].quote in res.raw_record_quote


def test_nppes_rejects_cross_state_homonym_and_sanitizes_dash_sentinels() -> None:
    payload = {
        "results": [
            {
                "enumeration_type": "NPI-2",
                "number": "1111111111",
                "basic": {
                    "organization_name": "SUMMIT CARE LLC",
                    "authorized_official_first_name": "--",
                    "authorized_official_last_name": "--",
                },
                "addresses": [{"state": "OH", "telephone_number": "614-555-0122"}],
            },
            {
                "enumeration_type": "NPI-2",
                "number": "2222222222",
                "basic": {
                    "organization_name": "SUMMIT CARE INC",
                    "authorized_official_first_name": "--",
                    "authorized_official_last_name": "N/A",
                },
                "addresses": [{"state": "CO", "telephone_number": "303-555-0177"}],
            },
        ]
    }
    res = NppesAdapter().match_payload(payload, company_name="Summit Care", state="CO")
    assert res.status == "supported"
    assert res.facts["npi_number"].value == "2222222222"
    assert res.records_rejected_homonym == 1
    assert res.contacts == ()


def test_nppes_dba_matching() -> None:
    payload = {
        "results": [
            {
                "enumeration_type": "NPI-2",
                "number": "1456789012",
                "basic": {"organization_name": "HARBOR HOLDINGS LLC"},
                "other_names": [{"organization_name": "HARBOR FAMILY DENTAL"}],
                "addresses": [{"state": "WA"}],
            }
        ]
    }
    res = NppesAdapter().match_payload(
        payload,
        company_name="Harbor Family Dental",
        state="Washington",
    )
    assert res.status == "supported"
    assert res.match.match_type == "dba_name_state"


def test_sam_gov_matches_uei_domain_and_extracts_pocs_with_verbatim_quotes() -> None:
    payload = {
        "entityData": [
            {
                "entityRegistration": {
                    "ueiSAM": "K7M2N9P4Q1R8",
                    "cageCode": "8X4B2",
                    "legalBusinessName": "NORTHSTAR CLINICS PC",
                    "registrationStatus": "Active",
                },
                "coreData": {
                    "entityInformation": {"entityURL": "https://www.northstar-clinics.example/"},
                    "physicalAddress": {"stateOrProvinceCode": "TX"},
                },
                "assertions": {"goodsAndServices": {"primaryNaics": "621111"}},
                "pointsOfContact": {
                    "governmentBusinessPOC": {
                        "firstName": "Elena",
                        "lastName": "Vasquez",
                        "title": "Chief Operating Officer",
                        "email": "evasquez@northstar-clinics.example",
                        "usPhone": "512-555-0194",
                    }
                },
            }
        ]
    }
    by_uei = SamGovAdapter().match_payload(payload, uei="k7m2n9p4q1r8")
    assert by_uei.status == "supported"
    assert by_uei.match.match_type == "uei"
    assert by_uei.facts["cage_code"].value == "8X4B2"
    assert by_uei.facts["primary_naics"].value == "621111"
    assert len(by_uei.contacts) == 1
    assert by_uei.contacts[0].email == "evasquez@northstar-clinics.example"
    for fact in by_uei.facts.values():
        assert fact.quote in by_uei.raw_record_quote

    by_domain = SamGovAdapter().match_payload(payload, domain="northstar-clinics.example")
    assert by_domain.status == "supported"
    assert by_domain.match.match_type == "domain"


def test_sam_gov_skips_inactive_by_default_and_checks_missing_api_key() -> None:
    payload = {
        "entityData": [
            {
                "entityRegistration": {
                    "ueiSAM": "A1B2C3D4E5F6",
                    "legalBusinessName": "OLD CONTRACTOR LLC",
                    "registrationStatus": "Inactive",
                },
                "coreData": {"physicalAddress": {"stateOrProvinceCode": "VA"}},
            }
        ]
    }
    skipped = SamGovAdapter().match_payload(
        payload,
        company_name="Old Contractor",
        state="VA",
    )
    assert skipped.status == "not_found"

    allowed = SamGovAdapter().match_payload(
        payload,
        company_name="Old Contractor",
        state="VA",
        allow_inactive=True,
    )
    assert allowed.status == "supported"

    missing_key = SamGovAdapter().lookup(company_name="Old Contractor", state="VA")
    assert missing_key.status == "not_checked"
    assert missing_key.reason == "missing_api_key"


def test_sam_gov_passes_api_key_strictly_in_header_never_in_url() -> None:
    captured: dict[str, object] = {}

    def _fetch(url: str, headers: dict[str, str]) -> dict[str, object]:
        captured["url"] = url
        captured["headers"] = headers
        return {"entityData": []}

    res = SamGovAdapter().lookup(
        company_name="Northstar Clinics",
        state="TX",
        api_key="super_secret_sam_key_value",
        fetch_fn=_fetch,
    )
    assert res.status == "not_found"
    assert "super_secret_sam_key_value" not in str(captured["url"])
    assert "super_secret_sam_key_value" not in res.source_url
    assert captured["headers"] == {
        "accept": "application/json",
        "X-Api-Key": "super_secret_sam_key_value",
    }


def test_fmcsa_matches_usdot_phone_and_name_state_with_verbatim_quotes() -> None:
    payload = {
        "content": [
            {
                "carrier": {
                    "dotNumber": 9000001,
                    "legalName": "CASCADE FREIGHT LINES INC",
                    "phyState": "FL",
                    "telephone": "305-555-0111",
                    "allowedToOperate": "Y",
                    "totalPowerUnits": 10,
                    "totalDrivers": 12,
                }
            },
            {
                "carrier": {
                    "dotNumber": 3489210,
                    "legalName": "CASCADE FREIGHT LINES LLC",
                    "dbaName": "CASCADE LOGISTICS",
                    "phyState": "OR",
                    "telephone": "503-555-0148",
                    "allowedToOperate": "Y",
                    "totalPowerUnits": 64,
                    "totalDrivers": 78,
                    "safetyRating": "Satisfactory",
                    "mcNumber": "MC-991204",
                }
            },
        ]
    }
    by_name = FmcsaAdapter().match_payload(
        payload,
        company_name="Cascade Freight Lines",
        state="OR",
    )
    assert by_name.status == "supported"
    assert by_name.match.match_type == "legal_name_state"
    assert by_name.records_rejected_homonym == 1
    assert by_name.facts["usdot_number"].value == "3489210"
    assert by_name.facts["power_units"].value == "64"
    assert by_name.facts["drivers"].value == "78"
    assert by_name.facts["safety_rating"].value == "Satisfactory"
    for fact in by_name.facts.values():
        assert fact.quote in by_name.raw_record_quote

    by_dot = FmcsaAdapter().match_payload(payload, usdot_number="USDOT 3489210")
    assert by_dot.status == "supported"
    assert by_dot.match.match_type == "usdot"

    by_phone = FmcsaAdapter().match_payload(payload, phone="(503) 555-0148")
    assert by_phone.status == "supported"
    assert by_phone.match.match_type == "phone"


def test_fmcsa_lookup_with_injectable_fetcher() -> None:
    def _fetch(url: str, headers: dict[str, str]) -> dict[str, object]:
        assert url == "https://mobile.fmcsa.dot.gov/qc/services/carriers/3489210"
        return {
            "content": {
                "carrier": {
                    "dotNumber": 3489210,
                    "legalName": "CASCADE FREIGHT LINES LLC",
                    "phyState": "OR",
                    "totalPowerUnits": 64,
                }
            }
        }

    res = FmcsaAdapter().lookup(usdot_number="3489210", fetch_fn=_fetch)
    assert res.status == "supported"
    assert res.facts["power_units"].value == "64"
