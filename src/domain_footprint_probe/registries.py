"""Offline-testable, quote-backed US public registry adapters with SSRF guards.

Provides strict entity matching and verbatim JSON quote verification for:
- ``NppesAdapter``: CMS NPPES NPI-2 organization registry (``npiregistry.cms.hhs.gov``)
- ``SamGovAdapter``: SAM.gov Entity Information API v3 (``api.sam.gov``)
- ``FmcsaAdapter``: FMCSA motor carrier registry (``mobile.fmcsa.dot.gov``)
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from domain_footprint_probe._entity_norm import (
    normalize_org_name,
    normalize_us_phone,
    normalize_us_state,
    sanitize_registry_value,
    split_org_name_variants,
)
from domain_footprint_probe._url_safety import (
    UnsafeUrlError,
    canonical_domain,
    redact_url,
    scrub_secret_text,
    validate_public_url,
)

RegistryName = Literal["nppes", "sam_gov", "fmcsa"]
RegistryStatus = Literal["supported", "not_found", "not_checked", "error"]
MatchType = Literal[
    "none",
    "npi",
    "usdot",
    "uei",
    "phone",
    "domain",
    "legal_name_state",
    "dba_name_state",
]

RegistryFetchFn = Callable[[str, dict[str, str]], Mapping[str, Any]]

_SAM_INACTIVE_STATUSES: frozenset[str] = frozenset(
    {
        "inactive",
        "expired",
        "deactivated",
        "deleted",
        "terminated",
        "work in progress",
        "id assigned",
    }
)

_SAM_POC_ROLES: tuple[tuple[str, str], ...] = (
    ("governmentBusinessPOC", "Government Business POC"),
    ("electronicBusinessPOC", "Electronic Business POC"),
    ("governmentBusinessAlternatePOC", "Government Business Alternate POC"),
    ("electronicBusinessAlternatePOC", "Electronic Business Alternate POC"),
)

_UEI_RE = re.compile(r"^[A-Z0-9]{12}$")


@dataclass(frozen=True, slots=True)
class EntityMatch:
    """Strict entity-matching verdict with explicit match basis and rejection reason."""

    matched: bool
    match_type: MatchType = "none"
    confidence: float = 0.0
    reason: str = ""
    matched_name: str = ""
    matched_state: str = ""
    matched_phone: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "match_type": self.match_type,
            "confidence": round(self.confidence, 3),
            "reason": self.reason,
            "matched_name": self.matched_name,
            "matched_state": self.matched_state,
            "matched_phone": self.matched_phone,
        }


@dataclass(frozen=True, slots=True)
class RegistryFact:
    """Single verbatim-quote-backed fact extracted from a public registry record."""

    field_key: str
    value: str
    quote: str
    source_url: str
    registry: RegistryName
    confidence: float = 0.95

    def to_dict(self) -> dict[str, Any]:
        return {
            "field_key": self.field_key,
            "value": self.value,
            "quote": self.quote,
            "source_url": self.source_url,
            "registry": self.registry,
            "confidence": round(self.confidence, 3),
        }


@dataclass(frozen=True, slots=True)
class RegistryContact:
    """Atomic, verbatim-quote-backed person extracted from one registry record."""

    full_name: str
    first_name: str
    last_name: str
    title: str
    phone: str
    email: str
    role_source: str
    quote: str
    source_url: str
    registry: RegistryName

    def to_dict(self) -> dict[str, Any]:
        return {
            "full_name": self.full_name,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "title": self.title,
            "phone": self.phone,
            "email": self.email,
            "role_source": self.role_source,
            "quote": self.quote,
            "source_url": self.source_url,
            "registry": self.registry,
        }


@dataclass(frozen=True, slots=True)
class RegistryRecordResult:
    """Quote-backed result from matching one authoritative US public registry."""

    registry: RegistryName
    status: RegistryStatus
    match: EntityMatch
    source_url: str
    facts: dict[str, RegistryFact]
    contacts: tuple[RegistryContact, ...]
    raw_record_quote: str = ""
    records_inspected: int = 0
    records_rejected_homonym: int = 0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "registry": self.registry,
            "status": self.status,
            "match": self.match.to_dict(),
            "source_url": self.source_url,
            "facts": {k: v.to_dict() for k, v in self.facts.items()},
            "contacts": [c.to_dict() for c in self.contacts],
            "raw_record_quote": self.raw_record_quote,
            "records_inspected": self.records_inspected,
            "records_rejected_homonym": self.records_rejected_homonym,
            "reason": self.reason,
        }


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _canonical_json(record: Mapping[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _verbatim_kv_quote(canonical_record: str, key: str, value: Any) -> str:
    """Build an exact verbatim JSON key-value substring present in ``canonical_record``."""
    fragment = f"{json.dumps(key, ensure_ascii=False)}:{json.dumps(value, ensure_ascii=False)}"
    if fragment in canonical_record:
        return fragment
    raise ValueError(f"Verbatim quote fragment {fragment!r} not found in serialized record")


def _default_json_fetch(url: str, headers: dict[str, str]) -> Mapping[str, Any]:
    req = Request(url=url, method="GET", headers=headers)
    with urlopen(req, timeout=12.0) as resp:  # noqa: S310
        raw = resp.read(5_000_000).decode("utf-8", errors="replace")
    loaded = json.loads(raw)
    if not isinstance(loaded, Mapping):
        raise ValueError("Registry endpoint returned non-object JSON payload")
    return loaded


def validate_registry_url(url: str, allowed_hosts: frozenset[str]) -> str:
    """Enforce HTTPS, SSRF safety, and exact official registry host allowlist."""
    return validate_public_url(url, allowed_hosts=allowed_hosts, require_https=True)


class NppesAdapter:
    """Quote-backed adapter for the CMS NPPES NPI-2 Organization Registry."""

    REGISTRY: RegistryName = "nppes"
    DEFAULT_API_URL = "https://npiregistry.cms.hhs.gov/api/"
    ALLOWED_HOSTS: frozenset[str] = frozenset({"npiregistry.cms.hhs.gov"})

    def __init__(self, api_url: str = DEFAULT_API_URL) -> None:
        self.api_url = validate_registry_url(api_url, self.ALLOWED_HOSTS)

    def build_query_url(
        self,
        *,
        company_name: str = "",
        state: str = "",
        npi_number: str = "",
        limit: int = 10,
    ) -> str:
        params: dict[str, str] = {
            "version": "2.1",
            "enumeration_type": "NPI-2",
            "limit": str(max(1, min(limit, 50))),
        }
        if npi_number.strip():
            params["number"] = re.sub(r"\D", "", npi_number)
        if company_name.strip():
            params["organization_name"] = company_name.strip()
        norm_state = normalize_us_state(state)
        if norm_state:
            params["state"] = norm_state
        url = f"{self.api_url}?{urlencode(params)}"
        return validate_registry_url(url, self.ALLOWED_HOSTS)

    def match_payload(
        self,
        payload: Mapping[str, Any],
        *,
        company_name: str = "",
        state: str = "",
        phone: str = "",
        npi_number: str = "",
        source_url: str = "",
    ) -> RegistryRecordResult:
        """Strictly match an offline or live NPPES JSON payload and emit verbatim quotes."""
        resolved_url = (
            validate_registry_url(source_url, self.ALLOWED_HOSTS)
            if source_url
            else self.api_url
        )
        results = payload.get("results")
        if not isinstance(results, list):
            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="not_found",
                match=EntityMatch(matched=False, reason="empty_results"),
                source_url=redact_url(resolved_url),
                facts={},
                contacts=(),
                reason="empty_results",
            )

        want_npi = re.sub(r"\D", "", npi_number)
        want_phone = normalize_us_phone(phone)
        want_state = normalize_us_state(state)
        want_names = set(split_org_name_variants(company_name))

        inspected = 0
        homonyms = 0

        for record in results:
            if not isinstance(record, Mapping):
                continue
            inspected += 1
            if str(record.get("enumeration_type") or "").upper() not in {"NPI-2", ""}:
                continue

            basic = record.get("basic")
            if not isinstance(basic, Mapping):
                continue

            rec_npi = re.sub(r"\D", "", str(record.get("number") or ""))
            legal_name = sanitize_registry_value(basic.get("organization_name"))
            other_names_raw = record.get("other_names") or []
            dba_names = [
                sanitize_registry_value(item.get("organization_name"))
                for item in other_names_raw
                if isinstance(item, Mapping)
            ]

            addresses = record.get("addresses") or []
            rec_states: set[str] = set()
            rec_phones: set[str] = set()
            for addr in addresses:
                if not isinstance(addr, Mapping):
                    continue
                st = normalize_us_state(str(addr.get("state") or ""))
                if st:
                    rec_states.add(st)
                ph = normalize_us_phone(str(addr.get("telephone_number") or ""))
                if ph:
                    rec_phones.add(ph)

            ao_phone = normalize_us_phone(
                str(basic.get("authorized_official_telephone_number") or "")
            )
            if ao_phone:
                rec_phones.add(ao_phone)

            match: EntityMatch | None = None
            if want_npi and rec_npi == want_npi:
                match = EntityMatch(
                    matched=True,
                    match_type="npi",
                    confidence=0.99,
                    reason="exact_npi_match",
                    matched_name=legal_name,
                    matched_state=next(iter(sorted(rec_states)), ""),
                )
            elif want_phone and want_phone in rec_phones:
                match = EntityMatch(
                    matched=True,
                    match_type="phone",
                    confidence=0.97,
                    reason="exact_10_digit_phone_match",
                    matched_name=legal_name,
                    matched_state=next(iter(sorted(rec_states)), ""),
                    matched_phone=want_phone,
                )
            elif want_names:
                legal_variants = set(split_org_name_variants(legal_name))
                dba_variants: set[str] = set()
                for dba in dba_names:
                    dba_variants.update(split_org_name_variants(dba))
                name_hit_legal = bool(want_names & legal_variants)
                name_hit_dba = bool(want_names & dba_variants)
                if name_hit_legal or name_hit_dba:
                    if want_state and rec_states and want_state not in rec_states:
                        homonyms += 1
                        continue
                    if not want_state:
                        homonyms += 1
                        continue
                    match = EntityMatch(
                        matched=True,
                        match_type="legal_name_state" if name_hit_legal else "dba_name_state",
                        confidence=0.95 if name_hit_legal else 0.92,
                        reason="exact_normalized_name_and_state_match",
                        matched_name=legal_name,
                        matched_state=want_state,
                    )

            if match is None:
                continue

            canonical = _canonical_json(record)
            clean_url = redact_url(resolved_url)
            facts: dict[str, RegistryFact] = {}

            if record.get("number") is not None and rec_npi:
                facts["npi_number"] = RegistryFact(
                    field_key="npi_number",
                    value=rec_npi,
                    quote=_verbatim_kv_quote(canonical, "number", record["number"]),
                    source_url=clean_url,
                    registry=self.REGISTRY,
                    confidence=match.confidence,
                )

            if legal_name and basic.get("organization_name") is not None:
                facts["organization_name"] = RegistryFact(
                    field_key="organization_name",
                    value=legal_name,
                    quote=_verbatim_kv_quote(
                        canonical, "organization_name", basic["organization_name"]
                    ),
                    source_url=clean_url,
                    registry=self.REGISTRY,
                    confidence=match.confidence,
                )

            taxonomies = record.get("taxonomies") or []
            primary_tax = next(
                (t for t in taxonomies if isinstance(t, Mapping) and t.get("primary")),
                taxonomies[0] if taxonomies and isinstance(taxonomies[0], Mapping) else None,
            )
            if isinstance(primary_tax, Mapping):
                tax_code = sanitize_registry_value(primary_tax.get("code"))
                tax_desc = sanitize_registry_value(primary_tax.get("desc"))
                if tax_code:
                    facts["primary_taxonomy_code"] = RegistryFact(
                        field_key="primary_taxonomy_code",
                        value=tax_code,
                        quote=_verbatim_kv_quote(canonical, "code", primary_tax["code"]),
                        source_url=clean_url,
                        registry=self.REGISTRY,
                        confidence=match.confidence,
                    )
                if tax_desc:
                    facts["primary_taxonomy_desc"] = RegistryFact(
                        field_key="primary_taxonomy_desc",
                        value=tax_desc,
                        quote=_verbatim_kv_quote(canonical, "desc", primary_tax["desc"]),
                        source_url=clean_url,
                        registry=self.REGISTRY,
                        confidence=match.confidence,
                    )

            contacts: list[RegistryContact] = []
            ao_first = sanitize_registry_value(basic.get("authorized_official_first_name"))
            ao_last = sanitize_registry_value(basic.get("authorized_official_last_name"))
            if ao_first and ao_last:
                ao_title = sanitize_registry_value(
                    basic.get("authorized_official_title_or_position")
                )
                ao_raw_phone = sanitize_registry_value(
                    basic.get("authorized_official_telephone_number")
                )
                quote = _verbatim_kv_quote(
                    canonical,
                    "authorized_official_last_name",
                    basic["authorized_official_last_name"],
                )
                contacts.append(
                    RegistryContact(
                        full_name=f"{ao_first} {ao_last}",
                        first_name=ao_first,
                        last_name=ao_last,
                        title=ao_title,
                        phone=normalize_us_phone(ao_raw_phone) or ao_raw_phone,
                        email="",
                        role_source="authorized_official",
                        quote=quote,
                        source_url=clean_url,
                        registry=self.REGISTRY,
                    )
                )

            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="supported",
                match=match,
                source_url=clean_url,
                facts=facts,
                contacts=tuple(contacts),
                raw_record_quote=canonical,
                records_inspected=inspected,
                records_rejected_homonym=homonyms,
                reason=match.reason,
            )

        return RegistryRecordResult(
            registry=self.REGISTRY,
            status="not_found",
            match=EntityMatch(
                matched=False,
                reason="rejected_homonyms" if homonyms else "no_matching_record",
            ),
            source_url=redact_url(resolved_url),
            facts={},
            contacts=(),
            records_inspected=inspected,
            records_rejected_homonym=homonyms,
            reason="rejected_homonyms" if homonyms else "no_matching_record",
        )

    def lookup(
        self,
        *,
        company_name: str = "",
        state: str = "",
        phone: str = "",
        npi_number: str = "",
        fetch_fn: RegistryFetchFn | None = None,
    ) -> RegistryRecordResult:
        """Query the NPPES endpoint (via injectable fetcher) and strictly match."""
        url = self.build_query_url(company_name=company_name, state=state, npi_number=npi_number)
        fetcher = fetch_fn or _default_json_fetch
        payload = fetcher(url, {"accept": "application/json"})
        return self.match_payload(
            payload,
            company_name=company_name,
            state=state,
            phone=phone,
            npi_number=npi_number,
            source_url=url,
        )


class SamGovAdapter:
    """Quote-backed adapter for the SAM.gov Entity Information API v3."""

    REGISTRY: RegistryName = "sam_gov"
    DEFAULT_API_URL = "https://api.sam.gov/entity-information/v3/entities"
    ALLOWED_HOSTS: frozenset[str] = frozenset({"api.sam.gov"})

    def __init__(self, api_url: str = DEFAULT_API_URL) -> None:
        self.api_url = validate_registry_url(api_url, self.ALLOWED_HOSTS)

    def build_query_url(
        self,
        *,
        company_name: str = "",
        state: str = "",
        uei: str = "",
    ) -> str:
        params: dict[str, str] = {"includeSections": "entityRegistration,coreData,pointsOfContact"}
        if uei.strip():
            params["ueiSAM"] = uei.strip().upper()
        if company_name.strip():
            params["legalBusinessName"] = company_name.strip()
        norm_state = normalize_us_state(state)
        if norm_state:
            params["physicalAddressProvinceOrStateCode"] = norm_state
        url = f"{self.api_url}?{urlencode(params)}"
        return validate_registry_url(url, self.ALLOWED_HOSTS)

    def match_payload(
        self,
        payload: Mapping[str, Any],
        *,
        company_name: str = "",
        state: str = "",
        domain: str = "",
        uei: str = "",
        allow_inactive: bool = False,
        source_url: str = "",
    ) -> RegistryRecordResult:
        """Strictly match an offline or live SAM.gov payload and emit verbatim quotes."""
        resolved_url = (
            validate_registry_url(source_url, self.ALLOWED_HOSTS)
            if source_url
            else self.api_url
        )
        rows = payload.get("entityData")
        if not isinstance(rows, list):
            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="not_found",
                match=EntityMatch(matched=False, reason="empty_entity_data"),
                source_url=redact_url(resolved_url),
                facts={},
                contacts=(),
                reason="empty_entity_data",
            )

        want_uei = uei.strip().upper()
        want_domain = canonical_domain(domain)
        want_state = normalize_us_state(state)
        want_names = set(split_org_name_variants(company_name))

        inspected = 0
        homonyms = 0

        for record in rows:
            if not isinstance(record, Mapping):
                continue
            inspected += 1
            reg = record.get("entityRegistration")
            if not isinstance(reg, Mapping):
                continue
            core = _as_mapping(record.get("coreData"))
            reg_status = sanitize_registry_value(reg.get("registrationStatus"))
            if not allow_inactive and reg_status.lower() in _SAM_INACTIVE_STATUSES:
                continue

            rec_uei = sanitize_registry_value(reg.get("ueiSAM")).upper()
            legal_name = sanitize_registry_value(reg.get("legalBusinessName"))
            dba_name = sanitize_registry_value(reg.get("dbaName"))

            entity_info = _as_mapping(core.get("entityInformation"))
            rec_domain = canonical_domain(str(entity_info.get("entityURL") or ""))
            phys_addr = _as_mapping(core.get("physicalAddress"))
            rec_state = normalize_us_state(str(phys_addr.get("stateOrProvinceCode") or ""))

            match: EntityMatch | None = None
            if want_uei and _UEI_RE.fullmatch(want_uei) and rec_uei == want_uei:
                match = EntityMatch(
                    matched=True,
                    match_type="uei",
                    confidence=0.99,
                    reason="exact_uei_match",
                    matched_name=legal_name,
                    matched_state=rec_state,
                )
            elif want_domain and rec_domain and rec_domain == want_domain:
                match = EntityMatch(
                    matched=True,
                    match_type="domain",
                    confidence=0.97,
                    reason="exact_domain_match",
                    matched_name=legal_name,
                    matched_state=rec_state,
                )
            elif want_names:
                legal_vars = set(split_org_name_variants(legal_name))
                dba_vars = set(split_org_name_variants(dba_name))
                hit_legal = bool(want_names & legal_vars)
                hit_dba = bool(want_names & dba_vars)
                if hit_legal or hit_dba:
                    if not want_state or (rec_state and rec_state != want_state):
                        homonyms += 1
                        continue
                    match = EntityMatch(
                        matched=True,
                        match_type="legal_name_state" if hit_legal else "dba_name_state",
                        confidence=0.95 if hit_legal else 0.92,
                        reason="exact_normalized_name_and_state_match",
                        matched_name=legal_name,
                        matched_state=rec_state,
                    )

            if match is None:
                continue

            canonical = _canonical_json(record)
            clean_url = redact_url(resolved_url)
            facts: dict[str, RegistryFact] = {}

            if rec_uei and reg.get("ueiSAM") is not None:
                facts["uei_sam"] = RegistryFact(
                    field_key="uei_sam",
                    value=rec_uei,
                    quote=_verbatim_kv_quote(canonical, "ueiSAM", reg["ueiSAM"]),
                    source_url=clean_url,
                    registry=self.REGISTRY,
                    confidence=match.confidence,
                )
            cage = sanitize_registry_value(reg.get("cageCode"))
            if cage:
                facts["cage_code"] = RegistryFact(
                    field_key="cage_code",
                    value=cage,
                    quote=_verbatim_kv_quote(canonical, "cageCode", reg["cageCode"]),
                    source_url=clean_url,
                    registry=self.REGISTRY,
                    confidence=match.confidence,
                )
            if reg_status:
                facts["registration_status"] = RegistryFact(
                    field_key="registration_status",
                    value=reg_status,
                    quote=_verbatim_kv_quote(
                        canonical, "registrationStatus", reg["registrationStatus"]
                    ),
                    source_url=clean_url,
                    registry=self.REGISTRY,
                    confidence=match.confidence,
                )

            assertions = _as_mapping(record.get("assertions"))
            goods = _as_mapping(assertions.get("goodsAndServices"))
            primary_naics = sanitize_registry_value(goods.get("primaryNaics"))
            if primary_naics:
                facts["primary_naics"] = RegistryFact(
                    field_key="primary_naics",
                    value=primary_naics,
                    quote=_verbatim_kv_quote(canonical, "primaryNaics", goods["primaryNaics"]),
                    source_url=clean_url,
                    registry=self.REGISTRY,
                    confidence=match.confidence,
                )

            contacts: list[RegistryContact] = []
            pocs = _as_mapping(record.get("pointsOfContact"))
            for poc_key, role_label in _SAM_POC_ROLES:
                poc = pocs.get(poc_key)
                if not isinstance(poc, Mapping):
                    continue
                first = sanitize_registry_value(poc.get("firstName"))
                last = sanitize_registry_value(poc.get("lastName"))
                if not (first and last):
                    continue
                title = sanitize_registry_value(poc.get("title"))
                email = sanitize_registry_value(poc.get("email"))
                phone_val = sanitize_registry_value(poc.get("usPhone"))
                quote = _verbatim_kv_quote(canonical, "lastName", poc["lastName"])
                contacts.append(
                    RegistryContact(
                        full_name=f"{first} {last}",
                        first_name=first,
                        last_name=last,
                        title=title,
                        phone=normalize_us_phone(phone_val) or phone_val,
                        email=email.lower() if "@" in email else "",
                        role_source=role_label,
                        quote=quote,
                        source_url=clean_url,
                        registry=self.REGISTRY,
                    )
                )

            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="supported",
                match=match,
                source_url=clean_url,
                facts=facts,
                contacts=tuple(contacts),
                raw_record_quote=canonical,
                records_inspected=inspected,
                records_rejected_homonym=homonyms,
                reason=match.reason,
            )

        return RegistryRecordResult(
            registry=self.REGISTRY,
            status="not_found",
            match=EntityMatch(
                matched=False,
                reason="rejected_homonyms" if homonyms else "no_matching_record",
            ),
            source_url=redact_url(resolved_url),
            facts={},
            contacts=(),
            records_inspected=inspected,
            records_rejected_homonym=homonyms,
            reason="rejected_homonyms" if homonyms else "no_matching_record",
        )

    def lookup(
        self,
        *,
        company_name: str = "",
        state: str = "",
        domain: str = "",
        uei: str = "",
        api_key: str = "",
        fetch_fn: RegistryFetchFn | None = None,
    ) -> RegistryRecordResult:
        """Query SAM.gov (passing ``api_key`` strictly in ``X-Api-Key`` header)."""
        url = self.build_query_url(company_name=company_name, state=state, uei=uei)
        if not api_key.strip() and fetch_fn is None:
            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="not_checked",
                match=EntityMatch(matched=False, reason="missing_api_key"),
                source_url=redact_url(url),
                facts={},
                contacts=(),
                reason="missing_api_key",
            )
        headers = {"accept": "application/json"}
        if api_key.strip():
            headers["X-Api-Key"] = api_key.strip()
        fetcher = fetch_fn or _default_json_fetch
        payload = fetcher(url, headers)
        return self.match_payload(
            payload,
            company_name=company_name,
            state=state,
            domain=domain,
            uei=uei,
            source_url=url,
        )


class FmcsaAdapter:
    """Quote-backed adapter for the FMCSA motor carrier registry."""

    REGISTRY: RegistryName = "fmcsa"
    DEFAULT_API_URL = "https://mobile.fmcsa.dot.gov/qc/services/carriers"
    ALLOWED_HOSTS: frozenset[str] = frozenset(
        {
            "mobile.fmcsa.dot.gov",
            "safer.fmcsa.dot.gov",
            "data.transportation.gov",
        }
    )

    def __init__(self, api_url: str = DEFAULT_API_URL) -> None:
        self.api_url = validate_registry_url(api_url, self.ALLOWED_HOSTS)

    def build_query_url(self, *, usdot_number: str = "", company_name: str = "") -> str:
        clean_dot = re.sub(r"\D", "", usdot_number)
        if clean_dot:
            url = f"{self.api_url.rstrip('/')}/{clean_dot}"
        else:
            url = f"{self.api_url.rstrip('/')}/name/{urlencode({'q': company_name.strip()})[2:]}"
        return validate_registry_url(url, self.ALLOWED_HOSTS)

    def _extract_records(self, payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        content = payload.get("content")
        if isinstance(content, Mapping) and isinstance(content.get("carrier"), Mapping):
            return [content["carrier"]]
        if isinstance(content, list):
            rows: list[Mapping[str, Any]] = []
            for item in content:
                if isinstance(item, Mapping):
                    carrier = item.get("carrier")
                    rows.append(carrier if isinstance(carrier, Mapping) else item)
            return rows
        carriers = payload.get("carriers")
        if isinstance(carriers, list):
            return [c for c in carriers if isinstance(c, Mapping)]
        if "dotNumber" in payload or "dot_number" in payload:
            return [payload]
        return []

    def match_payload(
        self,
        payload: Mapping[str, Any],
        *,
        company_name: str = "",
        state: str = "",
        phone: str = "",
        usdot_number: str = "",
        source_url: str = "",
    ) -> RegistryRecordResult:
        """Strictly match an offline or live FMCSA payload and emit verbatim quotes."""
        resolved_url = (
            validate_registry_url(source_url, self.ALLOWED_HOSTS)
            if source_url
            else self.api_url
        )
        rows = self._extract_records(payload)
        if not rows:
            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="not_found",
                match=EntityMatch(matched=False, reason="empty_carriers"),
                source_url=redact_url(resolved_url),
                facts={},
                contacts=(),
                reason="empty_carriers",
            )

        want_dot = re.sub(r"\D", "", usdot_number)
        want_phone = normalize_us_phone(phone)
        want_state = normalize_us_state(state)
        want_names = set(split_org_name_variants(company_name))

        inspected = 0
        homonyms = 0

        for record in rows:
            inspected += 1
            dot_key = "dotNumber" if "dotNumber" in record else "dot_number"
            legal_key = "legalName" if "legalName" in record else "legal_name"
            dba_key = "dbaName" if "dbaName" in record else "dba_name"
            state_key = "phyState" if "phyState" in record else "phy_state"
            phone_key = "telephone" if "telephone" in record else "phone"

            rec_dot = re.sub(r"\D", "", str(record.get(dot_key) or ""))
            legal_name = sanitize_registry_value(record.get(legal_key))
            dba_name = sanitize_registry_value(record.get(dba_key))
            rec_state = normalize_us_state(str(record.get(state_key) or ""))
            rec_phone = normalize_us_phone(str(record.get(phone_key) or ""))

            match: EntityMatch | None = None
            if want_dot and rec_dot == want_dot:
                match = EntityMatch(
                    matched=True,
                    match_type="usdot",
                    confidence=0.99,
                    reason="exact_usdot_match",
                    matched_name=legal_name,
                    matched_state=rec_state,
                )
            elif want_phone and rec_phone and rec_phone == want_phone:
                match = EntityMatch(
                    matched=True,
                    match_type="phone",
                    confidence=0.97,
                    reason="exact_10_digit_phone_match",
                    matched_name=legal_name,
                    matched_state=rec_state,
                    matched_phone=rec_phone,
                )
            elif want_names:
                legal_vars = set(split_org_name_variants(legal_name))
                dba_vars = set(split_org_name_variants(dba_name))
                hit_legal = bool(want_names & legal_vars)
                hit_dba = bool(want_names & dba_vars)
                if hit_legal or hit_dba:
                    if not want_state or (rec_state and rec_state != want_state):
                        homonyms += 1
                        continue
                    match = EntityMatch(
                        matched=True,
                        match_type="legal_name_state" if hit_legal else "dba_name_state",
                        confidence=0.95 if hit_legal else 0.92,
                        reason="exact_normalized_name_and_state_match",
                        matched_name=legal_name,
                        matched_state=rec_state,
                    )

            if match is None:
                continue

            canonical = _canonical_json(record)
            clean_url = redact_url(resolved_url)
            facts: dict[str, RegistryFact] = {}

            field_mappings = (
                ("usdot_number", (dot_key,)),
                ("legal_name", (legal_key,)),
                ("dba_name", (dba_key,)),
                ("phy_state", (state_key,)),
                ("allowed_to_operate", ("allowedToOperate", "allowed_to_operate")),
                ("power_units", ("totalPowerUnits", "power_units")),
                ("drivers", ("totalDrivers", "drivers")),
                ("safety_rating", ("safetyRating", "safety_rating")),
                ("mc_number", ("mcNumber", "mc_number")),
            )

            for fact_key, raw_keys in field_mappings:
                for rk in raw_keys:
                    if rk not in record:
                        continue
                    raw_val = record[rk]
                    cleaned = sanitize_registry_value(raw_val)
                    if not cleaned:
                        continue
                    facts[fact_key] = RegistryFact(
                        field_key=fact_key,
                        value=cleaned,
                        quote=_verbatim_kv_quote(canonical, rk, raw_val),
                        source_url=clean_url,
                        registry=self.REGISTRY,
                        confidence=match.confidence,
                    )
                    break

            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="supported",
                match=match,
                source_url=clean_url,
                facts=facts,
                contacts=(),
                raw_record_quote=canonical,
                records_inspected=inspected,
                records_rejected_homonym=homonyms,
                reason=match.reason,
            )

        return RegistryRecordResult(
            registry=self.REGISTRY,
            status="not_found",
            match=EntityMatch(
                matched=False,
                reason="rejected_homonyms" if homonyms else "no_matching_record",
            ),
            source_url=redact_url(resolved_url),
            facts={},
            contacts=(),
            records_inspected=inspected,
            records_rejected_homonym=homonyms,
            reason="rejected_homonyms" if homonyms else "no_matching_record",
        )

    def lookup(
        self,
        *,
        company_name: str = "",
        state: str = "",
        phone: str = "",
        usdot_number: str = "",
        fetch_fn: RegistryFetchFn | None = None,
    ) -> RegistryRecordResult:
        """Query the FMCSA endpoint (via injectable fetcher) and strictly match."""
        url = self.build_query_url(usdot_number=usdot_number, company_name=company_name)
        fetcher = fetch_fn or _default_json_fetch
        try:
            payload = fetcher(url, {"accept": "application/json"})
        except Exception as exc:
            return RegistryRecordResult(
                registry=self.REGISTRY,
                status="error",
                match=EntityMatch(matched=False, reason="fetch_error"),
                source_url=redact_url(url),
                facts={},
                contacts=(),
                reason=scrub_secret_text(str(exc)),
            )
        return self.match_payload(
            payload,
            company_name=company_name,
            state=state,
            phone=phone,
            usdot_number=usdot_number,
            source_url=url,
        )


__all__ = [
    "EntityMatch",
    "FmcsaAdapter",
    "MatchType",
    "NppesAdapter",
    "RegistryContact",
    "RegistryFact",
    "RegistryFetchFn",
    "RegistryName",
    "RegistryRecordResult",
    "RegistryStatus",
    "SamGovAdapter",
    "UnsafeUrlError",
    "normalize_org_name",
    "normalize_us_phone",
    "normalize_us_state",
    "sanitize_registry_value",
    "split_org_name_variants",
    "validate_registry_url",
]
