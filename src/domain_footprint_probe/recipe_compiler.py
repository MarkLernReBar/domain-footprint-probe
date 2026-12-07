"""Zero-eval declarative PublicSourceRecipe compiler, canary gate, and Skill Library.

Compiles captured XHR request/response samples into strictly validated, path-based
JSON extraction recipes without ever using ``eval``, ``exec``, or ``str.format``.
Recipes must pass a 5-record canary verification gate before ``RecipeSkillLibrary``
allows caching them to disk for $0 reuse.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from domain_footprint_probe._entity_norm import (
    normalize_org_name,
    normalize_us_state,
    split_org_name_variants,
)
from domain_footprint_probe._url_safety import (
    UnsafeUrlError,
    canonical_domain,
    redact_url,
    scrub_secret_text,
    validate_public_url,
)

RecipeStatus = Literal["draft", "verified", "rejected"]
ExecutionStatus = Literal[
    "supported",
    "not_found",
    "blocked_captcha",
    "blocked_paywall",
    "error",
]

SAFE_REQUEST_HEADERS: frozenset[str] = frozenset(
    {
        "accept",
        "accept-language",
        "cache-control",
        "content-type",
        "origin",
        "referer",
        "user-agent",
        "x-requested-with",
    }
)

_SAFE_PATH_RE = re.compile(r"^(?:\$|\$\.[a-zA-Z0-9_.\-]+|[a-zA-Z0-9_.\-]+)$")
_TEMPLATE_VAR_RE = re.compile(r"\{([a-zA-Z0-9_.-]+)\}")
_FIELD_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_RECIPE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

_NAME_FIELD_CANDIDATES: tuple[str, ...] = (
    "business_name",
    "company_name",
    "legal_name",
    "organization_name",
    "org_name",
    "entity_name",
    "facility_name",
    "provider_name",
    "licensee_name",
    "contractor_name",
    "carrier_name",
    "dba_name",
    "dba",
    "company",
    "business",
    "organization",
    "entity",
    "name",
    "title",
)

_STATE_FIELD_CANDIDATES: tuple[str, ...] = (
    "state_code",
    "phy_state",
    "state",
    "st",
    "address_state",
    "hq_state",
    "business_state",
    "region",
)

_DOMAIN_FIELD_CANDIDATES: tuple[str, ...] = (
    "website",
    "domain",
    "web_url",
    "website_url",
    "homepage",
    "company_url",
    "url",
)

_QUERY_NAME_PARAM_HINTS: tuple[str, ...] = (
    "q",
    "query",
    "search",
    "name",
    "company",
    "company_name",
    "business",
    "business_name",
    "legal_name",
    "organization",
    "entity",
    "keyword",
    "term",
)

_QUERY_STATE_PARAM_HINTS: tuple[str, ...] = (
    "state",
    "st",
    "state_code",
    "region",
    "jurisdiction",
)

_GENERIC_SINGLE_TOKENS: frozenset[str] = frozenset(
    {
        "acme",
        "apex",
        "premier",
        "national",
        "united",
        "american",
        "first",
        "summit",
        "elite",
        "quality",
        "precision",
        "advanced",
        "general",
        "pacific",
        "atlantic",
        "central",
        "metro",
        "capital",
        "global",
        "prime",
    }
)

_CAPTCHA_PATTERNS = re.compile(
    r"(?:g-recaptcha|h-captcha|hcaptcha|cf-turnstile|turnstile|cf-chl|"
    r"verify you are human|are you a robot|complete the captcha|"
    r"please solve the captcha|px-captcha|datadome|arkoselabs|"
    r"checking your browser before accessing)",
    re.IGNORECASE,
)

_PAYWALL_PATTERNS = re.compile(
    r"(?:subscription required|sign in to view|log in to view|login required|"
    r"members only|upgrade your plan|paywall|purchase access|paid subscription|"
    r"authentication required|unauthorized access)",
    re.IGNORECASE,
)


class SafePathError(ValueError):
    """Raised when a JSON extraction path violates the zero-eval path grammar."""


class UnsafeRecipeError(ValueError):
    """Raised when a recipe fails validation or attempts to bypass the canary gate."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def validate_safe_path(path: str, *, allow_empty: bool = False) -> str:
    """Validate a safe dot-separated path (zero eval, zero private/dunder segments)."""
    cleaned = str(path or "").strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise SafePathError("Extraction path cannot be empty")
    if ".." in cleaned:
        raise SafePathError(f"Empty path segment is not allowed: {cleaned!r}")
    if not _SAFE_PATH_RE.fullmatch(cleaned):
        raise SafePathError(f"Unsafe extraction path: {cleaned!r}")
    stripped = cleaned.removeprefix("$.").removeprefix("$")
    if stripped:
        for segment in stripped.split("."):
            if not segment or segment.startswith("_"):
                raise SafePathError(f"Private or dunder segment not allowed: {cleaned!r}")
    return cleaned


def extract_path(data: Any, path: str) -> Any:
    """Traverse a JSON mapping/list using a validated safe dot-path."""
    validated = validate_safe_path(path)
    if validated == "$":
        return data
    cleaned = validated.removeprefix("$.")
    current: Any = data
    for segment in cleaned.split("."):
        if isinstance(current, Mapping):
            current = current.get(segment)
        elif isinstance(current, list) and segment.isdigit():
            idx = int(segment)
            current = current[idx] if 0 <= idx < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


def render_safe_template(
    template: str,
    variables: Mapping[str, Any],
    *,
    url_encode: bool = False,
) -> str:
    """Substitute ``{key}`` tokens using ``extract_path`` without ``str.format``."""
    if not template:
        return ""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key.startswith("_") or "._" in key:
            return ""
        val = variables.get(key) if key in variables else extract_path(variables, key)
        if val is None:
            return ""
        rendered = str(val).strip()
        return quote(rendered, safe="") if url_encode else rendered

    return _TEMPLATE_VAR_RE.sub(_replace, template)


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Minimal HTTP response returned by an injectable recipe fetcher."""

    status_code: int
    body_text: str
    url: str = ""
    content_type: str = "application/json"


RecipeFetchFn = Callable[[str, str, dict[str, str]], HttpResponse | Mapping[str, Any]]


@dataclass(frozen=True, slots=True)
class XhrSample:
    """One captured XHR request and parsed JSON response used to compile a recipe."""

    request_url: str
    response_json: Any
    method: Literal["GET", "POST"] = "GET"
    query_params: Mapping[str, str] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)
    status_code: int = 200


@dataclass(frozen=True, slots=True)
class CanaryRecord:
    """One real or fixture record used to self-verify a compiled recipe."""

    record_id: str
    entity_name: str
    state: str = ""
    domain: str = ""
    expected_value: str | int | float | bool | None = None


@dataclass(frozen=True, slots=True)
class CanaryRecordResult:
    """Execution outcome for a single record inside the canary verification run."""

    record_id: str
    entity_name: str
    status: ExecutionStatus
    value: str | int | float | bool | None = None
    quote: str = ""
    citation_url: str = ""
    matched_entity_name: str = ""
    matched_expected: bool | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "entity_name": self.entity_name,
            "status": self.status,
            "value": self.value,
            "quote": self.quote,
            "citation_url": self.citation_url,
            "matched_entity_name": self.matched_entity_name,
            "matched_expected": self.matched_expected,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CanaryRecordResult:
        return cls(
            record_id=str(raw["record_id"]),
            entity_name=str(raw["entity_name"]),
            status=str(raw["status"]),  # type: ignore[arg-type]
            value=raw.get("value"),
            quote=str(raw.get("quote") or ""),
            citation_url=str(raw.get("citation_url") or ""),
            matched_entity_name=str(raw.get("matched_entity_name") or ""),
            matched_expected=raw.get("matched_expected"),
            reason=str(raw.get("reason") or ""),
        )


@dataclass(frozen=True, slots=True)
class CanaryVerificationReport:
    """Aggregate report from verifying a recipe across a 5-record canary batch."""

    recipe_id: str
    tested_count: int
    supported_count: int
    not_found_count: int
    blocked_count: int
    error_count: int
    mismatch_count: int
    fill_rate: float
    min_required_supported: int
    passed: bool
    verdict_reason: str
    verified_at: str
    samples: tuple[CanaryRecordResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipe_id": self.recipe_id,
            "tested_count": self.tested_count,
            "supported_count": self.supported_count,
            "not_found_count": self.not_found_count,
            "blocked_count": self.blocked_count,
            "error_count": self.error_count,
            "mismatch_count": self.mismatch_count,
            "fill_rate": round(self.fill_rate, 4),
            "min_required_supported": self.min_required_supported,
            "passed": self.passed,
            "verdict_reason": self.verdict_reason,
            "verified_at": self.verified_at,
            "samples": [s.to_dict() for s in self.samples],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CanaryVerificationReport:
        return cls(
            recipe_id=str(raw["recipe_id"]),
            tested_count=int(raw["tested_count"]),
            supported_count=int(raw["supported_count"]),
            not_found_count=int(raw["not_found_count"]),
            blocked_count=int(raw["blocked_count"]),
            error_count=int(raw["error_count"]),
            mismatch_count=int(raw["mismatch_count"]),
            fill_rate=float(raw["fill_rate"]),
            min_required_supported=int(raw["min_required_supported"]),
            passed=bool(raw["passed"]),
            verdict_reason=str(raw["verdict_reason"]),
            verified_at=str(raw["verified_at"]),
            samples=tuple(CanaryRecordResult.from_dict(s) for s in raw.get("samples", ())),
        )


@dataclass(frozen=True, slots=True)
class PublicSourceRecipe:
    """Declarative zero-eval JSON API extraction recipe."""

    recipe_id: str
    name: str
    field_key: str
    endpoint_url_template: str
    records_path: str
    entity_name_path: str
    value_path: str
    quote_template: str
    method: Literal["GET", "POST"] = "GET"
    query_params_template: tuple[tuple[str, str], ...] = ()
    headers: tuple[tuple[str, str], ...] = ()
    entity_state_path: str = ""
    entity_domain_path: str = ""
    citation_url_template: str = ""
    status: RecipeStatus = "draft"
    canary_report: CanaryVerificationReport | None = None
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not _RECIPE_ID_RE.fullmatch(self.recipe_id):
            raise UnsafeRecipeError(f"Invalid recipe_id: {self.recipe_id!r}")
        if not self.name.strip():
            raise UnsafeRecipeError("Recipe name cannot be empty")
        if not _FIELD_KEY_RE.fullmatch(self.field_key):
            raise UnsafeRecipeError(f"Invalid field_key: {self.field_key!r}")
        if self.method not in {"GET", "POST"}:
            raise UnsafeRecipeError(f"Unsupported HTTP method: {self.method!r}")

        probe_url = _TEMPLATE_VAR_RE.sub("placeholder", self.endpoint_url_template.strip())
        try:
            validate_public_url(probe_url)
        except UnsafeUrlError as exc:
            raise UnsafeRecipeError(f"Unsafe endpoint_url_template: {exc}") from exc

        for hdr_key, hdr_val in self.headers:
            kl = hdr_key.strip().lower()
            if kl not in SAFE_REQUEST_HEADERS:
                raise UnsafeRecipeError(
                    f"Header {hdr_key!r} is outside SAFE_REQUEST_HEADERS"
                )
            if "\r" in hdr_val or "\n" in hdr_val:
                raise UnsafeRecipeError(f"Header {hdr_key!r} contains CRLF characters")

        try:
            validate_safe_path(self.records_path, allow_empty=False)
            validate_safe_path(self.entity_name_path, allow_empty=False)
            validate_safe_path(self.value_path, allow_empty=False)
            validate_safe_path(self.entity_state_path, allow_empty=True)
            validate_safe_path(self.entity_domain_path, allow_empty=True)
        except SafePathError as exc:
            raise UnsafeRecipeError(str(exc)) from exc

        if not self.quote_template.strip():
            raise UnsafeRecipeError("quote_template cannot be empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipe_id": self.recipe_id,
            "name": self.name,
            "field_key": self.field_key,
            "endpoint_url_template": self.endpoint_url_template,
            "method": self.method,
            "query_params_template": dict(self.query_params_template),
            "headers": dict(self.headers),
            "records_path": self.records_path,
            "entity_name_path": self.entity_name_path,
            "entity_state_path": self.entity_state_path,
            "entity_domain_path": self.entity_domain_path,
            "value_path": self.value_path,
            "quote_template": self.quote_template,
            "citation_url_template": self.citation_url_template,
            "status": self.status,
            "canary_report": self.canary_report.to_dict() if self.canary_report else None,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PublicSourceRecipe:
        qp = raw.get("query_params_template") or {}
        hdrs = raw.get("headers") or {}
        canary_raw = raw.get("canary_report")
        return cls(
            recipe_id=str(raw["recipe_id"]),
            name=str(raw["name"]),
            field_key=str(raw["field_key"]),
            endpoint_url_template=str(raw["endpoint_url_template"]),
            method=str(raw.get("method", "GET")),  # type: ignore[arg-type]
            query_params_template=tuple((str(k), str(v)) for k, v in dict(qp).items()),
            headers=tuple((str(k), str(v)) for k, v in dict(hdrs).items()),
            records_path=str(raw["records_path"]),
            entity_name_path=str(raw["entity_name_path"]),
            entity_state_path=str(raw.get("entity_state_path") or ""),
            entity_domain_path=str(raw.get("entity_domain_path") or ""),
            value_path=str(raw["value_path"]),
            quote_template=str(raw["quote_template"]),
            citation_url_template=str(raw.get("citation_url_template") or ""),
            status=str(raw.get("status", "draft")),  # type: ignore[arg-type]
            canary_report=(
                CanaryVerificationReport.from_dict(canary_raw)
                if isinstance(canary_raw, Mapping)
                else None
            ),
            created_at=str(raw.get("created_at") or ""),
            updated_at=str(raw.get("updated_at") or ""),
        )


@dataclass(frozen=True, slots=True)
class RecipeExecutionResult:
    """Result of running a declarative recipe for one target entity."""

    status: ExecutionStatus
    recipe_id: str
    value: str | int | float | bool | None = None
    quote: str = ""
    citation_url: str = ""
    matched_entity_name: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "recipe_id": self.recipe_id,
            "value": self.value,
            "quote": self.quote,
            "citation_url": self.citation_url,
            "matched_entity_name": self.matched_entity_name,
            "reason": self.reason,
        }


def _slugify(text: str, max_len: int = 44) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return slug[:max_len] or "source"


def _make_recipe_id(field_key: str, endpoint_url: str) -> str:
    host = (urlsplit(endpoint_url).hostname or "src").lower().removeprefix("www.")
    digest = hashlib.sha256(f"{field_key}|{endpoint_url}".encode()).hexdigest()[:8]
    prefix = _slugify(f"src_{field_key}_{host}", max_len=52)
    return f"{prefix}_{digest}"[:64]


def _discover_records_path(payload: Any) -> tuple[str, list[Mapping[str, Any]]]:
    candidates: list[tuple[int, str, list[Mapping[str, Any]]]] = []

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 5:
            return
        if isinstance(node, list) and node:
            dict_rows = [row for row in node if isinstance(row, Mapping)]
            if dict_rows and len(dict_rows) == len(node):
                candidates.append((len(dict_rows), path, dict_rows))
                return
        if isinstance(node, Mapping):
            for key, value in node.items():
                key_str = str(key)
                if key_str.startswith("_") or not re.fullmatch(r"[a-zA-Z0-9_-]+", key_str):
                    continue
                next_path = f"$.{key_str}" if path == "$" else f"{path}.{key_str}"
                _walk(value, next_path, depth + 1)

    _walk(payload, "$", 0)
    if not candidates:
        raise UnsafeRecipeError("No list of record objects found in captured XHR JSON response")
    candidates.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    _, best_path, best_rows = candidates[0]
    return best_path, best_rows


def _flatten_scalar_paths(row: Mapping[str, Any], prefix: str = "", depth: int = 0) -> list[str]:
    if depth > 3:
        return []
    paths: list[str] = []
    for key, value in row.items():
        key_str = str(key)
        if key_str.startswith("_") or not re.fullmatch(r"[a-zA-Z0-9_-]+", key_str):
            continue
        cur = f"{prefix}.{key_str}" if prefix else key_str
        if isinstance(value, Mapping):
            paths.extend(_flatten_scalar_paths(value, cur, depth + 1))
        elif isinstance(value, (str, int, float, bool)):
            paths.append(cur)
    return paths


def _pick_by_candidates(
    paths: Sequence[str],
    candidates: Sequence[str],
    *,
    sample_rows: Sequence[Mapping[str, Any]] = (),
    sample_value: str = "",
) -> str:
    if sample_value and sample_rows:
        norm_sample = normalize_org_name(sample_value)
        for path in paths:
            for row in sample_rows[:5]:
                val = extract_path(row, path)
                if isinstance(val, str) and normalize_org_name(val) == norm_sample:
                    return path

    leaf_map = {p.rsplit(".", 1)[-1].lower(): p for p in paths}
    for cand in candidates:
        if cand in leaf_map:
            return leaf_map[cand]
    for cand in candidates:
        for path in paths:
            leaf = path.rsplit(".", 1)[-1].lower()
            if leaf.endswith("_" + cand) or leaf.startswith(cand + "_") or cand in leaf:
                return path
    return ""


def _tokenize_intent(text: str) -> set[str]:
    stops = {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "public",
        "company",
        "business",
        "account",
        "field",
    }
    return {
        tok
        for tok in re.findall(r"[a-z0-9]+", text.lower())
        if len(tok) >= 2 and tok not in stops
    }


def _pick_value_path(
    paths: Sequence[str],
    *,
    field_key: str,
    field_description: str,
    exclude: set[str],
) -> str:
    intent = _tokenize_intent(f"{field_key.replace('_', ' ')} {field_description}")
    if intent & {"license", "licensing", "licensed", "contractor", "permit"}:
        intent |= {"license", "lic", "number", "no", "status", "class", "permit"}
    if intent & {"fleet", "trucks", "vehicles", "dot", "fmcsa", "usdot"}:
        intent |= {"dot", "usdot", "fleet", "trucks", "power", "units", "drivers", "vehicles"}
    if intent & {"bed", "beds", "capacity", "units", "rooms", "locations"}:
        intent |= {"bed", "beds", "capacity", "units", "count", "total", "locations"}
    if intent & {"npi", "medicare", "cms", "clinic", "hospital", "provider"}:
        intent |= {"npi", "taxonomy", "specialty", "certification", "beds", "type"}

    ranked: list[tuple[int, int, str]] = []
    for idx, path in enumerate(paths):
        if path in exclude:
            continue
        leaf = path.rsplit(".", 1)[-1].lower()
        if leaf in {"id", "uuid", "created_at", "updated_at", "timestamp", "row_id", "index"}:
            continue
        tokens = _tokenize_intent(path.replace(".", " ").replace("_", " "))
        score = len(tokens & intent) * 10
        if leaf == field_key.lower():
            score += 30
        elif field_key.lower() in leaf or leaf in field_key.lower():
            score += 18
        ranked.append((score, -idx, path))

    ranked.sort(key=lambda item: (-item[0], -item[1]))
    if not ranked or ranked[0][0] <= 0:
        raise UnsafeRecipeError(
            f"Could not infer a value_path for field_key={field_key!r} from fields {list(paths)}"
        )
    return ranked[0][2]


def compile_xhr_recipe(
    sample: XhrSample,
    *,
    field_key: str,
    field_description: str = "",
    name: str = "",
    sample_entity_name: str = "",
    sample_state: str = "",
) -> PublicSourceRecipe:
    """Compile a captured XHR sample into a draft zero-eval ``PublicSourceRecipe``."""
    clean_field_key = field_key.strip().lower()
    if not _FIELD_KEY_RE.fullmatch(clean_field_key):
        raise UnsafeRecipeError(f"Invalid field_key: {field_key!r}")

    validated_url = validate_public_url(sample.request_url)
    parts = urlsplit(validated_url)
    base_endpoint = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))

    records_path, rows = _discover_records_path(sample.response_json)
    scalar_paths = _flatten_scalar_paths(rows[0])

    entity_name_path = _pick_by_candidates(
        scalar_paths,
        _NAME_FIELD_CANDIDATES,
        sample_rows=rows,
        sample_value=sample_entity_name,
    )
    if not entity_name_path:
        raise UnsafeRecipeError("Could not infer entity_name_path from XHR sample rows")

    entity_state_path = _pick_by_candidates(scalar_paths, _STATE_FIELD_CANDIDATES)
    entity_domain_path = _pick_by_candidates(scalar_paths, _DOMAIN_FIELD_CANDIDATES)
    exclude = {p for p in (entity_name_path, entity_state_path, entity_domain_path) if p}
    value_path = _pick_value_path(
        scalar_paths,
        field_key=clean_field_key,
        field_description=field_description,
        exclude=exclude,
    )

    merged_query: dict[str, str] = dict(parse_qsl(parts.query, keep_blank_values=True))
    merged_query.update({str(k): str(v) for k, v in sample.query_params.items()})

    norm_sample_name = normalize_org_name(sample_entity_name)
    norm_sample_state = normalize_us_state(sample_state)
    templated_params: list[tuple[str, str]] = []
    for qk, qv in merged_query.items():
        qk_low = qk.lower()
        if (norm_sample_name and normalize_org_name(qv) == norm_sample_name) or (
            qk_low in _QUERY_NAME_PARAM_HINTS
        ):
            templated_params.append((qk, "{entity_name}"))
        elif (norm_sample_state and normalize_us_state(qv) == norm_sample_state) or (
            qk_low in _QUERY_STATE_PARAM_HINTS
        ):
            templated_params.append((qk, "{state}"))
        else:
            templated_params.append((qk, qv))

    safe_headers = tuple(
        (k.strip().lower(), str(v).strip())
        for k, v in sample.headers.items()
        if k.strip().lower() in SAFE_REQUEST_HEADERS
        and "\r" not in str(v)
        and "\n" not in str(v)
    )

    now = _utc_now_iso()
    recipe_id = _make_recipe_id(clean_field_key, base_endpoint)
    recipe_name = name.strip() or f"{parts.hostname or 'public'} {clean_field_key}"
    quote_template = f"{{{entity_name_path}}}: {clean_field_key}={{{value_path}}}"

    return PublicSourceRecipe(
        recipe_id=recipe_id,
        name=recipe_name,
        field_key=clean_field_key,
        endpoint_url_template=base_endpoint,
        method=sample.method,
        query_params_template=tuple(templated_params),
        headers=safe_headers,
        records_path=records_path,
        entity_name_path=entity_name_path,
        entity_state_path=entity_state_path,
        entity_domain_path=entity_domain_path,
        value_path=value_path,
        quote_template=quote_template,
        citation_url_template=base_endpoint,
        status="draft",
        created_at=now,
        updated_at=now,
    )


def _detect_access_block(status_code: int, body_text: str) -> Literal["captcha", "paywall", ""]:
    if _CAPTCHA_PATTERNS.search(body_text):
        return "captcha"
    if status_code in {401, 402} or _PAYWALL_PATTERNS.search(body_text):
        return "paywall"
    return ""


def _default_urllib_fetch(url: str, method: str, headers: dict[str, str]) -> HttpResponse:
    req = Request(url=url, method=method, headers=headers)
    try:
        with urlopen(req, timeout=12.0) as resp:  # noqa: S310
            raw = resp.read(5_000_000)
            return HttpResponse(
                status_code=int(getattr(resp, "status", 200)),
                body_text=raw.decode("utf-8", errors="replace"),
                url=url,
                content_type=str(resp.headers.get("Content-Type", "application/json")),
            )
    except HTTPError as exc:
        body = exc.read(100_000).decode("utf-8", errors="replace")
        return HttpResponse(status_code=int(exc.code), body_text=body, url=url)
    except URLError as exc:
        raise RuntimeError(f"Network error fetching {redact_url(url)}: {exc}") from exc


def _coerce_http_response(raw: HttpResponse | Mapping[str, Any], url: str) -> HttpResponse:
    if isinstance(raw, HttpResponse):
        return raw
    return HttpResponse(
        status_code=int(raw.get("status_code", 200)),
        body_text=str(raw.get("body_text") or ""),
        url=str(raw.get("url") or url),
        content_type=str(raw.get("content_type") or "application/json"),
    )


def _row_matches_target(
    row: Mapping[str, Any],
    *,
    recipe: PublicSourceRecipe,
    target_name: str,
    target_state: str,
    target_domain: str,
) -> tuple[bool, str]:
    raw_name = extract_path(row, recipe.entity_name_path)
    row_name = str(raw_name or "").strip()

    if target_domain and recipe.entity_domain_path:
        raw_dom = extract_path(row, recipe.entity_domain_path)
        if canonical_domain(str(raw_dom or "")) == canonical_domain(target_domain):
            return True, row_name

    target_variants = set(split_org_name_variants(target_name))
    row_variants = set(split_org_name_variants(row_name))
    if not target_variants or not row_variants:
        return False, ""

    common = target_variants & row_variants
    if not common:
        return False, ""

    best_norm = max(common, key=len)
    tokens = best_norm.split()
    if len(tokens) == 1 and tokens[0] in _GENERIC_SINGLE_TOKENS and not target_state:
        return False, ""

    if target_state and recipe.entity_state_path:
        row_state = normalize_us_state(str(extract_path(row, recipe.entity_state_path) or ""))
        want_state = normalize_us_state(target_state)
        if want_state and row_state and row_state != want_state:
            return False, ""

    return True, row_name


def execute_recipe(
    recipe: PublicSourceRecipe,
    *,
    entity_name: str,
    state: str = "",
    domain: str = "",
    fetch_fn: RecipeFetchFn | None = None,
) -> RecipeExecutionResult:
    """Execute a declarative recipe for one entity with SSRF and entity-match guards."""
    variables = {
        "entity_name": entity_name.strip(),
        "state": normalize_us_state(state) or state.strip(),
        "domain": canonical_domain(domain),
    }

    rendered_base = render_safe_template(
        recipe.endpoint_url_template,
        variables,
        url_encode=True,
    )
    rendered_params = [
        (k, render_safe_template(v, variables, url_encode=False))
        for k, v in recipe.query_params_template
    ]
    non_empty_params = [(k, v) for k, v in rendered_params if v != ""]
    parts = urlsplit(rendered_base)
    query_str = urlencode(non_empty_params) if non_empty_params else parts.query
    request_url = urlunsplit((parts.scheme, parts.netloc, parts.path, query_str, ""))

    try:
        validated_url = validate_public_url(request_url)
    except UnsafeUrlError as exc:
        return RecipeExecutionResult(
            status="error",
            recipe_id=recipe.recipe_id,
            reason=f"unsafe_url: {exc}",
        )

    fetcher = fetch_fn or _default_urllib_fetch
    try:
        response = _coerce_http_response(
            fetcher(validated_url, recipe.method, dict(recipe.headers)),
            validated_url,
        )
    except Exception as exc:
        return RecipeExecutionResult(
            status="error",
            recipe_id=recipe.recipe_id,
            reason=f"fetch_error: {scrub_secret_text(str(exc))}",
        )

    block = _detect_access_block(response.status_code, response.body_text)
    if block == "captcha":
        return RecipeExecutionResult(
            status="blocked_captcha",
            recipe_id=recipe.recipe_id,
            citation_url=redact_url(validated_url),
            reason="blocked_by_captcha",
        )
    if block == "paywall":
        return RecipeExecutionResult(
            status="blocked_paywall",
            recipe_id=recipe.recipe_id,
            citation_url=redact_url(validated_url),
            reason="blocked_by_paywall",
        )
    if not (200 <= response.status_code < 300):
        return RecipeExecutionResult(
            status="error",
            recipe_id=recipe.recipe_id,
            citation_url=redact_url(validated_url),
            reason=f"http_{response.status_code}",
        )

    try:
        payload = json.loads(response.body_text)
    except json.JSONDecodeError:
        return RecipeExecutionResult(
            status="error",
            recipe_id=recipe.recipe_id,
            citation_url=redact_url(validated_url),
            reason="invalid_json_response",
        )

    rows = extract_path(payload, recipe.records_path)
    if not isinstance(rows, list):
        return RecipeExecutionResult(
            status="not_found",
            recipe_id=recipe.recipe_id,
            citation_url=redact_url(validated_url),
            reason="records_path_not_a_list",
        )

    for row in rows:
        if not isinstance(row, Mapping):
            continue
        matched, matched_name = _row_matches_target(
            row,
            recipe=recipe,
            target_name=entity_name,
            target_state=state,
            target_domain=domain,
        )
        if not matched:
            continue

        value = extract_path(row, recipe.value_path)
        if value is None or str(value).strip() == "":
            continue

        quote_text = scrub_secret_text(
            render_safe_template(recipe.quote_template, row, url_encode=False)
        ).strip()
        if not quote_text:
            quote_text = f"{matched_name}: {recipe.field_key}={value}"

        citation = (
            render_safe_template(recipe.citation_url_template, row, url_encode=True)
            if recipe.citation_url_template
            else validated_url
        )
        return RecipeExecutionResult(
            status="supported",
            recipe_id=recipe.recipe_id,
            value=value,
            quote=quote_text,
            citation_url=redact_url(citation or validated_url),
            matched_entity_name=matched_name,
            reason="exact_entity_match",
        )

    return RecipeExecutionResult(
        status="not_found",
        recipe_id=recipe.recipe_id,
        citation_url=redact_url(validated_url),
        reason="no_matching_entity_row",
    )


def verify_recipe_canary(
    recipe: PublicSourceRecipe,
    canary_records: Sequence[CanaryRecord],
    *,
    fetch_fn: RecipeFetchFn,
    min_records: int = 5,
    min_supported: int = 3,
    require_zero_mismatches: bool = True,
) -> tuple[PublicSourceRecipe, CanaryVerificationReport]:
    """Run a 5-record canary self-verification gate before allowing recipe caching."""
    now = _utc_now_iso()
    if len(canary_records) < min_records:
        report = CanaryVerificationReport(
            recipe_id=recipe.recipe_id,
            tested_count=len(canary_records),
            supported_count=0,
            not_found_count=0,
            blocked_count=0,
            error_count=0,
            mismatch_count=0,
            fill_rate=0.0,
            min_required_supported=min_supported,
            passed=False,
            verdict_reason=(
                f"insufficient_canary_records: got {len(canary_records)}, need >= {min_records}"
            ),
            verified_at=now,
            samples=(),
        )
        return (
            replace(recipe, status="rejected", canary_report=report, updated_at=now),
            report,
        )

    samples: list[CanaryRecordResult] = []
    supported = 0
    not_found = 0
    blocked = 0
    errors = 0
    mismatches = 0

    for record in canary_records:
        res = execute_recipe(
            recipe,
            entity_name=record.entity_name,
            state=record.state,
            domain=record.domain,
            fetch_fn=fetch_fn,
        )
        matched_expected: bool | None = None
        if res.status == "supported":
            supported += 1
            if record.expected_value is not None:
                matched_expected = str(res.value).strip() == str(record.expected_value).strip()
                if not matched_expected:
                    mismatches += 1
        elif res.status == "not_found":
            not_found += 1
        elif res.status in {"blocked_captcha", "blocked_paywall"}:
            blocked += 1
        else:
            errors += 1

        samples.append(
            CanaryRecordResult(
                record_id=record.record_id,
                entity_name=record.entity_name,
                status=res.status,
                value=res.value,
                quote=res.quote,
                citation_url=res.citation_url,
                matched_entity_name=res.matched_entity_name,
                matched_expected=matched_expected,
                reason=res.reason,
            )
        )

    tested = len(canary_records)
    fill_rate = supported / tested if tested else 0.0

    passed = (
        tested >= min_records
        and supported >= min_supported
        and blocked == 0
        and errors == 0
        and ((not require_zero_mismatches) or mismatches == 0)
    )

    if passed:
        verdict_reason = f"passed_canary: {supported}/{tested} supported, 0 blocks, 0 errors"
    elif blocked > 0:
        verdict_reason = f"blocked_during_canary: {blocked}/{tested} blocked"
    elif errors > 0:
        verdict_reason = f"errors_during_canary: {errors}/{tested} errors"
    elif mismatches > 0:
        verdict_reason = f"value_mismatch_in_canary: {mismatches}/{tested} mismatched expected"
    else:
        verdict_reason = f"below_min_supported: {supported}/{tested} < {min_supported}"

    report = CanaryVerificationReport(
        recipe_id=recipe.recipe_id,
        tested_count=tested,
        supported_count=supported,
        not_found_count=not_found,
        blocked_count=blocked,
        error_count=errors,
        mismatch_count=mismatches,
        fill_rate=fill_rate,
        min_required_supported=min_supported,
        passed=passed,
        verdict_reason=verdict_reason,
        verified_at=now,
        samples=tuple(samples),
    )
    updated = replace(
        recipe,
        status="verified" if passed else "rejected",
        canary_report=report,
        updated_at=now,
    )
    return updated, report


class RecipeSkillLibrary:
    """Disk-backed Skill Library caching only canary-verified zero-eval recipes."""

    def __init__(self, base_dir: str | Path, *, min_canary_records: int = 5) -> None:
        self.base_dir = Path(base_dir)
        self.min_canary_records = min_canary_records

    def _recipe_path(self, recipe_id: str) -> Path:
        if not _RECIPE_ID_RE.fullmatch(recipe_id):
            raise UnsafeRecipeError(f"Invalid recipe_id: {recipe_id!r}")
        return self.base_dir / f"{recipe_id}.json"

    def save(self, recipe: PublicSourceRecipe) -> Path:
        """Persist a verified recipe to disk, refusing unverified or failed recipes."""
        if recipe.status != "verified":
            raise UnsafeRecipeError(
                f"Refused to cache recipe {recipe.recipe_id!r} with status={recipe.status!r}; "
                "must pass canary verification first"
            )
        report = recipe.canary_report
        if report is None or not report.passed:
            raise UnsafeRecipeError(
                f"Refused to cache recipe {recipe.recipe_id!r}: missing passing canary_report"
            )
        if report.tested_count < self.min_canary_records:
            raise UnsafeRecipeError(
                f"Refused to cache recipe {recipe.recipe_id!r}: "
                f"canary tested {report.tested_count} < {self.min_canary_records}"
            )

        self.base_dir.mkdir(parents=True, exist_ok=True)
        dest = self._recipe_path(recipe.recipe_id)
        tmp = dest.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(recipe.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        tmp.replace(dest)
        return dest

    def get(self, recipe_id: str) -> PublicSourceRecipe | None:
        """Load and re-validate a verified recipe from disk."""
        path = self._recipe_path(recipe_id)
        if not path.is_file():
            return None
        loaded = json.loads(path.read_text(encoding="utf-8"))
        recipe = PublicSourceRecipe.from_dict(loaded)
        if (
            recipe.status != "verified"
            or recipe.canary_report is None
            or not recipe.canary_report.passed
        ):
            raise UnsafeRecipeError(
                f"Disk recipe {recipe_id!r} failed verified-status integrity check"
            )
        return recipe

    def list_recipes(self) -> list[PublicSourceRecipe]:
        """List all verified recipes stored in the Skill Library."""
        if not self.base_dir.is_dir():
            return []
        recipes: list[PublicSourceRecipe] = []
        for path in sorted(self.base_dir.glob("*.json")):
            loaded = json.loads(path.read_text(encoding="utf-8"))
            recipe = PublicSourceRecipe.from_dict(loaded)
            if recipe.status == "verified" and recipe.canary_report and recipe.canary_report.passed:
                recipes.append(recipe)
        return recipes

    def find_for_field(self, field_key: str) -> list[PublicSourceRecipe]:
        """Find cached verified recipes matching ``field_key`` for $0 reuse."""
        target = field_key.strip().lower()
        return [r for r in self.list_recipes() if r.field_key == target]
