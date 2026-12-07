"""Zero-LLM whole-domain operational software fingerprinter.

Extracts structural breadcrumbs across multiple pages of a domain (external
scripts, iframes, form actions, portal links, meta generators, widget data
attributes, and 1-hop portal redirects) and matches them against YAML or dict
signature packs while keeping bare marketing/blog prose strictly immune from
false positives.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import yaml

from domain_footprint_probe._url_safety import (
    UnsafeUrlError,
    canonical_domain,
    host_matches_suffix,
    normalize_host,
    redact_url,
    root_domain_of,
    scrub_secret_text,
    validate_public_url,
)

EvidenceClass = Literal[
    "explicit_host_redirect",
    "script_iframe_embed",
    "form_action",
    "portal_link",
    "meta_or_widget_attr",
]

SignalKind = Literal[
    "host",
    "script_src",
    "iframe_src",
    "form_action",
    "link_href",
    "meta",
    "data_attr",
    "inline_script",
]

SignalWeight = Literal["high", "medium", "low"]

PageRole = Literal[
    "homepage",
    "portal",
    "listings",
    "booking",
    "careers",
    "interior",
]

WEIGHT_SCORES: dict[SignalWeight, float] = {
    "high": 3.0,
    "medium": 2.0,
    "low": 1.0,
}

EVIDENCE_STRENGTH: dict[EvidenceClass, int] = {
    "explicit_host_redirect": 100,
    "script_iframe_embed": 85,
    "form_action": 85,
    "portal_link": 65,
    "meta_or_widget_attr": 55,
}

NOISE_WEB_INFRA_HOSTS: frozenset[str] = frozenset(
    {
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googletagmanager.com",
        "google-analytics.com",
        "doubleclick.net",
        "googlesyndication.com",
        "facebook.com",
        "facebook.net",
        "fbcdn.net",
        "instagram.com",
        "twitter.com",
        "x.com",
        "twimg.com",
        "linkedin.com",
        "licdn.com",
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "vimeo.com",
        "cloudflare.com",
        "cloudflareinsights.com",
        "cdnjs.cloudflare.com",
        "jsdelivr.net",
        "unpkg.com",
        "fontawesome.com",
        "typekit.net",
        "w3.org",
        "schema.org",
        "ogp.me",
        "sentry.io",
        "sentry-cdn.com",
        "datadoghq.com",
        "segment.io",
        "segment.com",
        "mixpanel.com",
        "hotjar.com",
        "clarity.ms",
        "onetrust.com",
        "cookiebot.com",
        "unsplash.com",
        "cloudinary.com",
        "wikipedia.org",
    }
)

_PORTAL_PATH_TOKENS: frozenset[str] = frozenset(
    {
        "portal",
        "login",
        "signin",
        "sign-in",
        "account",
        "pay",
        "payment",
        "payments",
        "billing",
        "book",
        "booking",
        "reserve",
        "schedule",
        "appointments",
        "apply",
        "careers",
        "jobs",
        "support",
        "help",
        "resident",
        "tenant",
        "owner",
        "patient",
        "client",
        "member",
    }
)

_INLINE_URL_RE = re.compile(r"""https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,240}""")
_META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)["']""",
    re.IGNORECASE,
)
_JS_REDIRECT_RE = re.compile(
    r"""(?:window\.)?location(?:\.href)?\s*=\s*["'](https?://[^"']+)["']|"""
    r"""(?:window\.)?location\.(?:replace|assign)\(\s*["'](https?://[^"']+)["']\s*\)""",
    re.IGNORECASE,
)
_GENERATOR_META_NAMES: frozenset[str] = frozenset(
    {"generator", "application-name", "powered-by", "framework"}
)
_MAX_QUOTE_CHARS = 240
_MAX_REDIRECT_HOPS = 2


@dataclass(frozen=True, slots=True)
class SignatureSignal:
    """One structural detection rule belonging to a software signature."""

    kind: SignalKind
    pattern: str
    weight: SignalWeight = "high"
    regex: bool = False
    case_insensitive: bool = True

    def __post_init__(self) -> None:
        if self.kind not in {
            "host",
            "script_src",
            "iframe_src",
            "form_action",
            "link_href",
            "meta",
            "data_attr",
            "inline_script",
        }:
            raise ValueError(f"Unsupported signal kind: {self.kind!r}")
        if self.weight not in WEIGHT_SCORES:
            raise ValueError(f"Unsupported signal weight: {self.weight!r}")
        if not self.pattern.strip():
            raise ValueError("Signal pattern cannot be empty")


@dataclass(frozen=True, slots=True)
class SoftwareSignature:
    """Signature definition for one operational software platform."""

    product_id: str
    display_name: str
    category: str
    signals: tuple[SignatureSignal, ...]
    aliases: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.product_id.strip():
            raise ValueError("product_id cannot be empty")
        if not self.display_name.strip():
            raise ValueError("display_name cannot be empty")
        if not self.category.strip():
            raise ValueError("category cannot be empty")
        if not self.signals:
            raise ValueError(f"SoftwareSignature {self.product_id!r} must have >= 1 signal")


@dataclass(frozen=True, slots=True)
class SignaturePack:
    """Validated collection of operational software signatures loaded from YAML or dict."""

    pack_id: str
    pack_version: str
    products: tuple[SoftwareSignature, ...]

    def __post_init__(self) -> None:
        if not self.pack_id.strip():
            raise ValueError("pack_id cannot be empty")
        if not self.pack_version.strip():
            raise ValueError("pack_version cannot be empty")
        if not self.products:
            raise ValueError("SignaturePack must contain at least one product")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> SignaturePack:
        """Validate and parse a signature pack mapping."""
        if not isinstance(raw, Mapping):
            raise ValueError("Signature pack root must be a mapping")
        pack_id = str(raw.get("pack_id") or "").strip()
        pack_version = str(raw.get("pack_version") or "1.0.0").strip()
        raw_products = raw.get("products")
        if not isinstance(raw_products, Sequence) or isinstance(raw_products, (str, bytes)):
            raise ValueError("Signature pack 'products' must be a non-empty list")

        products: list[SoftwareSignature] = []
        for item in raw_products:
            if not isinstance(item, Mapping):
                raise ValueError("Each product entry must be a mapping")
            raw_signals = item.get("signals")
            if not isinstance(raw_signals, Sequence) or isinstance(raw_signals, (str, bytes)):
                raise ValueError(f"Product {item.get('id')!r} must define a list of signals")
            signals = tuple(
                SignatureSignal(
                    kind=str(sig["kind"]).strip(),  # type: ignore[arg-type]
                    pattern=str(sig["pattern"]).strip(),
                    weight=str(sig.get("weight", "high")).strip(),  # type: ignore[arg-type]
                    regex=bool(sig.get("regex", False)),
                    case_insensitive=bool(sig.get("case_insensitive", True)),
                )
                for sig in raw_signals
            )
            aliases = tuple(str(a).strip() for a in (item.get("aliases") or ()) if str(a).strip())
            products.append(
                SoftwareSignature(
                    product_id=str(item.get("id") or item.get("product_id") or "").strip(),
                    display_name=str(item.get("display_name") or "").strip(),
                    category=str(item.get("category") or "").strip().lower(),
                    signals=signals,
                    aliases=aliases,
                )
            )
        return cls(pack_id=pack_id, pack_version=pack_version, products=tuple(products))

    @classmethod
    def from_yaml(cls, yaml_text: str) -> SignaturePack:
        """Parse a YAML or JSON signature pack string."""
        loaded = yaml.safe_load(yaml_text)
        if not isinstance(loaded, Mapping):
            raise ValueError("YAML signature pack must deserialize to a mapping")
        return cls.from_mapping(loaded)

    @classmethod
    def from_file(cls, path: str | Path) -> SignaturePack:
        """Load and validate a signature pack from a YAML or JSON file."""
        file_path = Path(path)
        return cls.from_yaml(file_path.read_text(encoding="utf-8"))

    def filter_categories(self, categories: Iterable[str] | None) -> SignaturePack:
        """Return a narrowed view containing only matching categories."""
        if categories is None:
            return self
        wanted = {c.strip().lower() for c in categories if c.strip()}
        if not wanted:
            return self
        filtered = tuple(p for p in self.products if p.category in wanted)
        if not filtered:
            raise ValueError(f"No products matched categories {sorted(wanted)}")
        return SignaturePack(
            pack_id=self.pack_id,
            pack_version=self.pack_version,
            products=filtered,
        )


@dataclass(frozen=True, slots=True)
class PageSnapshot:
    """One captured HTML page on the target domain."""

    url: str
    html: str
    page_role: PageRole | Literal["auto"] = "auto"


@dataclass(frozen=True, slots=True)
class RedirectHop:
    """Single HTTP hop observation returned by a redirect probe function."""

    url: str
    status_code: int = 0
    location: str = ""
    body_snippet: str = ""
    error: str = ""


RedirectProbeFn = Callable[[str], RedirectHop | Mapping[str, Any] | None]


@dataclass(frozen=True, slots=True)
class Breadcrumb:
    """One verbatim-quoted structural breadcrumb extracted from HTML or redirects."""

    kind: SignalKind
    evidence_class: EvidenceClass
    provider_host: str
    source_url: str
    target_url: str
    quote: str
    page_role: PageRole
    strength: int
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "evidence_class": self.evidence_class,
            "provider_host": self.provider_host,
            "source_url": self.source_url,
            "target_url": self.target_url,
            "quote": self.quote,
            "page_role": self.page_role,
            "strength": self.strength,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class MatchedSignal:
    """One structural breadcrumb that matched a software signature rule."""

    product_id: str
    kind: SignalKind
    evidence_class: EvidenceClass
    pattern: str
    weight: SignalWeight
    score: float
    source_url: str
    target_url: str
    quote: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_id": self.product_id,
            "kind": self.kind,
            "evidence_class": self.evidence_class,
            "pattern": self.pattern,
            "weight": self.weight,
            "score": self.score,
            "source_url": self.source_url,
            "target_url": self.target_url,
            "quote": self.quote,
        }


@dataclass(frozen=True, slots=True)
class ProseMentionRejection:
    """Record of a bare prose/blog mention intentionally excluded from matching."""

    product_id: str
    display_name: str
    source_url: str
    excerpt: str
    reason: str = "prose_only_mention"

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_id": self.product_id,
            "display_name": self.display_name,
            "source_url": self.source_url,
            "excerpt": self.excerpt,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class FingerprintMatch:
    """Aggregated match for one operational software product on the domain."""

    product_id: str
    display_name: str
    category: str
    score: float
    confidence: float
    evidence_classes: tuple[EvidenceClass, ...]
    matched_signals: tuple[MatchedSignal, ...]
    pages_matched: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_id": self.product_id,
            "display_name": self.display_name,
            "category": self.category,
            "score": round(self.score, 2),
            "confidence": round(self.confidence, 3),
            "evidence_classes": list(self.evidence_classes),
            "matched_signals": [s.to_dict() for s in self.matched_signals],
            "pages_matched": list(self.pages_matched),
        }


@dataclass(frozen=True, slots=True)
class DomainFootprintResult:
    """Complete whole-domain fingerprint report with breadcrumbs and prose rejections."""

    base_domain: str
    pack_id: str
    pack_version: str
    pages_scanned: int
    scanned_urls: tuple[str, ...]
    breadcrumbs: tuple[Breadcrumb, ...]
    redirects_resolved: tuple[Breadcrumb, ...]
    matches: tuple[FingerprintMatch, ...]
    rejected_prose_mentions: tuple[ProseMentionRejection, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_domain": self.base_domain,
            "pack_id": self.pack_id,
            "pack_version": self.pack_version,
            "pages_scanned": self.pages_scanned,
            "scanned_urls": list(self.scanned_urls),
            "breadcrumbs": [b.to_dict() for b in self.breadcrumbs],
            "redirects_resolved": [r.to_dict() for r in self.redirects_resolved],
            "matches": [m.to_dict() for m in self.matches],
            "rejected_prose_mentions": [p.to_dict() for p in self.rejected_prose_mentions],
        }


DEFAULT_PACK_YAML = """
pack_id: generic-operational-software
pack_version: "1.0.0"
products:
  - id: stripe
    display_name: Stripe
    category: payments
    signals:
      - kind: script_src
        pattern: js.stripe.com
        weight: high
      - kind: host
        pattern: checkout.stripe.com
        weight: high
      - kind: form_action
        pattern: stripe.com
        weight: high
  - id: square
    display_name: Square
    category: payments
    signals:
      - kind: script_src
        pattern: squarecdn.com
        weight: high
      - kind: host
        pattern: squareup.com
        weight: high
      - kind: host
        pattern: square.site
        weight: high
  - id: calendly
    display_name: Calendly
    category: scheduling
    signals:
      - kind: script_src
        pattern: assets.calendly.com
        weight: high
      - kind: iframe_src
        pattern: calendly.com
        weight: high
      - kind: host
        pattern: calendly.com
        weight: high
      - kind: data_attr
        pattern: calendly.com
        weight: medium
  - id: acuity
    display_name: Acuity Scheduling
    category: scheduling
    signals:
      - kind: iframe_src
        pattern: acuityscheduling.com
        weight: high
      - kind: host
        pattern: acuityscheduling.com
        weight: high
      - kind: host
        pattern: squarespacescheduling.com
        weight: high
  - id: opentable
    display_name: OpenTable
    category: booking
    signals:
      - kind: script_src
        pattern: opentable.com
        weight: high
      - kind: iframe_src
        pattern: opentable.com
        weight: high
      - kind: host
        pattern: opentable.com
        weight: high
  - id: fareharbor
    display_name: FareHarbor
    category: booking
    signals:
      - kind: script_src
        pattern: fareharbor.com
        weight: high
      - kind: iframe_src
        pattern: fareharbor.com
        weight: high
      - kind: host
        pattern: fareharbor.com
        weight: high
  - id: mindbody
    display_name: Mindbody
    category: booking
    signals:
      - kind: script_src
        pattern: healcode.com
        weight: high
      - kind: host
        pattern: mindbodyonline.com
        weight: high
      - kind: iframe_src
        pattern: mindbodyonline.com
        weight: high
  - id: okta
    display_name: Okta
    category: portal
    signals:
      - kind: host
        pattern: okta.com
        weight: high
      - kind: form_action
        pattern: okta.com
        weight: high
  - id: auth0
    display_name: Auth0
    category: portal
    signals:
      - kind: host
        pattern: auth0.com
        weight: high
      - kind: script_src
        pattern: cdn.auth0.com
        weight: high
  - id: servicenow
    display_name: ServiceNow
    category: portal
    signals:
      - kind: host
        pattern: service-now.com
        weight: high
      - kind: iframe_src
        pattern: service-now.com
        weight: high
  - id: greenhouse
    display_name: Greenhouse
    category: ats
    signals:
      - kind: host
        pattern: boards.greenhouse.io
        weight: high
      - kind: iframe_src
        pattern: boards.greenhouse.io
        weight: high
      - kind: script_src
        pattern: boards.greenhouse.io
        weight: high
      - kind: host
        pattern: job-boards.greenhouse.io
        weight: high
  - id: lever
    display_name: Lever
    category: ats
    signals:
      - kind: host
        pattern: jobs.lever.co
        weight: high
      - kind: iframe_src
        pattern: jobs.lever.co
        weight: high
  - id: ashby
    display_name: Ashby
    category: ats
    signals:
      - kind: host
        pattern: jobs.ashbyhq.com
        weight: high
      - kind: script_src
        pattern: jobs.ashbyhq.com
        weight: high
  - id: workday
    display_name: Workday
    category: ats
    signals:
      - kind: host
        pattern: myworkdayjobs.com
        weight: high
      - kind: host
        pattern: workday.com
        weight: medium
  - id: hubspot
    display_name: HubSpot
    category: crm
    signals:
      - kind: script_src
        pattern: hs-scripts.com
        weight: high
      - kind: script_src
        pattern: hsforms.net
        weight: high
      - kind: form_action
        pattern: hsforms.com
        weight: high
      - kind: host
        pattern: meetings.hubspot.com
        weight: high
  - id: salesforce
    display_name: Salesforce
    category: crm
    signals:
      - kind: form_action
        pattern: webto.salesforce.com
        weight: high
      - kind: host
        pattern: force.com
        weight: high
      - kind: script_src
        pattern: salesforceliveagent.com
        weight: high
  - id: shopify
    display_name: Shopify
    category: commerce
    signals:
      - kind: script_src
        pattern: cdn.shopify.com
        weight: high
      - kind: host
        pattern: myshopify.com
        weight: high
      - kind: meta
        pattern: shopify
        weight: medium
  - id: woocommerce
    display_name: WooCommerce
    category: commerce
    signals:
      - kind: meta
        pattern: woocommerce
        weight: high
      - kind: script_src
        pattern: woocommerce
        weight: medium
  - id: zendesk
    display_name: Zendesk
    category: helpdesk
    signals:
      - kind: script_src
        pattern: zdassets.com
        weight: high
      - kind: host
        pattern: zendesk.com
        weight: high
  - id: intercom
    display_name: Intercom
    category: helpdesk
    signals:
      - kind: script_src
        pattern: widget.intercom.io
        weight: high
      - kind: script_src
        pattern: js.intercomcdn.com
        weight: high
      - kind: host
        pattern: intercom.help
        weight: high
"""


def default_signature_pack() -> SignaturePack:
    """Return the built-in vertical-agnostic YAML signature pack across 8 categories."""
    return SignaturePack.from_yaml(DEFAULT_PACK_YAML)


def _infer_page_role(url: str) -> PageRole:
    parts = urlsplit(url)
    path = (parts.path or "/").lower().strip("/")
    if not path:
        return "homepage"
    tokens = set(re.split(r"[^a-z0-9]+", path))
    if tokens & {"portal", "login", "signin", "account", "pay", "billing", "support"}:
        return "portal"
    if tokens & {"book", "booking", "reserve", "schedule", "appointments"}:
        return "booking"
    if tokens & {"careers", "jobs", "apply"}:
        return "careers"
    if tokens & {"listings", "locations", "properties", "catalog", "products", "stores"}:
        return "listings"
    return "interior"


def _is_noise_host(host: str) -> bool:
    if not host:
        return True
    return any(host_matches_suffix(host, noise) for noise in NOISE_WEB_INFRA_HOSTS)


def _is_same_org_host(host: str, base_domain: str) -> bool:
    return host_matches_suffix(host, base_domain)


def _clip_quote(text: str) -> str:
    cleaned = scrub_secret_text(" ".join(text.split()))
    return cleaned[:_MAX_QUOTE_CHARS]


def _is_portal_link_candidate(url: str, anchor_text: str, base_domain: str) -> bool:
    host = normalize_host(url)
    if not host or not _is_same_org_host(host, base_domain):
        return False
    parts = urlsplit(url)
    path_tokens = set(re.split(r"[^a-z0-9-]+", (parts.path or "").lower()))
    anchor_tokens = set(re.split(r"[^a-z0-9-]+", anchor_text.lower()))
    subdomain_prefix = host.removesuffix(base_domain).strip(".")
    sub_tokens = set(re.split(r"[^a-z0-9-]+", subdomain_prefix)) if subdomain_prefix else set()
    return bool((path_tokens | anchor_tokens | sub_tokens) & _PORTAL_PATH_TOKENS)


class _BreadcrumbHTMLParser(HTMLParser):
    """Stdlib HTML parser separating structural attributes from visible body prose."""

    def __init__(self, page_url: str, base_domain: str, page_role: PageRole) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = redact_url(page_url)
        self.base_domain = base_domain
        self.page_role = page_role
        self.breadcrumbs: list[Breadcrumb] = []
        self.portal_probe_candidates: list[str] = []
        self.prose_chunks: list[str] = []

        self._in_script = False
        self._script_has_src = False
        self._script_chunks: list[str] = []
        self._in_style = False
        self._in_anchor = False
        self._anchor_href = ""
        self._anchor_text_parts: list[str] = []

    def _add_url_breadcrumb(
        self,
        *,
        kind: SignalKind,
        evidence_class: EvidenceClass,
        raw_url: str,
        tag_summary: str,
        allow_same_org_match: bool = False,
    ) -> None:
        resolved = urljoin(self.page_url, raw_url.strip())
        redacted = redact_url(resolved)
        host = normalize_host(redacted)
        if not host:
            return
        if not allow_same_org_match and _is_same_org_host(host, self.base_domain):
            return
        if _is_noise_host(host):
            return
        self.breadcrumbs.append(
            Breadcrumb(
                kind=kind,
                evidence_class=evidence_class,
                provider_host=host,
                source_url=self.page_url,
                target_url=redacted,
                quote=_clip_quote(tag_summary),
                page_role=self.page_role,
                strength=EVIDENCE_STRENGTH[evidence_class],
            )
        )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_low = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag_low == "script":
            self._in_script = True
            self._script_chunks = []
            src = attr_map.get("src", "")
            self._script_has_src = bool(src)
            if src:
                self._add_url_breadcrumb(
                    kind="script_src",
                    evidence_class="script_iframe_embed",
                    raw_url=src,
                    tag_summary=f'<script src="{redact_url(urljoin(self.page_url, src))}">',
                    allow_same_org_match=True,
                )
        elif tag_low == "style":
            self._in_style = True
        elif tag_low == "iframe":
            src = attr_map.get("src", "")
            if src:
                self._add_url_breadcrumb(
                    kind="iframe_src",
                    evidence_class="script_iframe_embed",
                    raw_url=src,
                    tag_summary=f'<iframe src="{redact_url(urljoin(self.page_url, src))}">',
                )
        elif tag_low == "form":
            action = attr_map.get("action", "")
            if action:
                self._add_url_breadcrumb(
                    kind="form_action",
                    evidence_class="form_action",
                    raw_url=action,
                    tag_summary=f'<form action="{redact_url(urljoin(self.page_url, action))}">',
                )
        elif tag_low == "link":
            href = attr_map.get("href", "")
            if href:
                self._add_url_breadcrumb(
                    kind="link_href",
                    evidence_class="portal_link",
                    raw_url=href,
                    tag_summary=f'<link href="{redact_url(urljoin(self.page_url, href))}">',
                )
        elif tag_low == "a":
            href = attr_map.get("href", "")
            self._in_anchor = True
            self._anchor_href = href
            self._anchor_text_parts = []
        elif tag_low == "meta":
            name = attr_map.get("name", "").lower()
            content = attr_map.get("content", "")
            if name in _GENERATOR_META_NAMES and content:
                self.breadcrumbs.append(
                    Breadcrumb(
                        kind="meta",
                        evidence_class="meta_or_widget_attr",
                        provider_host="",
                        source_url=self.page_url,
                        target_url="",
                        quote=_clip_quote(f'<meta name="{name}" content="{content}">'),
                        page_role=self.page_role,
                        strength=EVIDENCE_STRENGTH["meta_or_widget_attr"],
                        detail=content,
                    )
                )

        for key, value in attr_map.items():
            if not key.startswith("data-") or not value:
                continue
            if "://" in value or "." in value:
                maybe_url = value if "://" in value else ""
                host = normalize_host(maybe_url) if maybe_url else ""
                if host and (_is_noise_host(host) or _is_same_org_host(host, self.base_domain)):
                    continue
                self.breadcrumbs.append(
                    Breadcrumb(
                        kind="data_attr",
                        evidence_class="meta_or_widget_attr",
                        provider_host=host,
                        source_url=self.page_url,
                        target_url=redact_url(maybe_url) if maybe_url else "",
                        quote=_clip_quote(f'{key}="{value}"'),
                        page_role=self.page_role,
                        strength=EVIDENCE_STRENGTH["meta_or_widget_attr"],
                        detail=value,
                    )
                )

    def handle_endtag(self, tag: str) -> None:
        tag_low = tag.lower()
        if tag_low == "script":
            if not self._script_has_src and self._script_chunks:
                body = "".join(self._script_chunks)
                for match in _INLINE_URL_RE.finditer(body):
                    raw_url = match.group(0).rstrip(".,;)'\"")
                    self._add_url_breadcrumb(
                        kind="inline_script",
                        evidence_class="script_iframe_embed",
                        raw_url=raw_url,
                        tag_summary=f"inline_script:{redact_url(raw_url)}",
                    )
            self._in_script = False
            self._script_has_src = False
            self._script_chunks = []
        elif tag_low == "style":
            self._in_style = False
        elif tag_low == "a":
            if self._anchor_href:
                resolved = urljoin(self.page_url, self._anchor_href)
                redacted = redact_url(resolved)
                anchor_text = " ".join(self._anchor_text_parts).strip()
                host = normalize_host(redacted)
                if host and not _is_same_org_host(host, self.base_domain) and not _is_noise_host(
                    host
                ):
                    self.breadcrumbs.append(
                        Breadcrumb(
                            kind="link_href",
                            evidence_class="portal_link",
                            provider_host=host,
                            source_url=self.page_url,
                            target_url=redacted,
                            quote=_clip_quote(f'<a href="{redacted}">{anchor_text}</a>'),
                            page_role=self.page_role,
                            strength=EVIDENCE_STRENGTH["portal_link"],
                            detail=anchor_text,
                        )
                    )
                elif redacted and _is_portal_link_candidate(
                    redacted, anchor_text, self.base_domain
                ):
                    if redacted not in self.portal_probe_candidates:
                        self.portal_probe_candidates.append(redacted)
            self._in_anchor = False
            self._anchor_href = ""
            self._anchor_text_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_chunks.append(data)
            return
        if self._in_style:
            return
        if self._in_anchor:
            self._anchor_text_parts.append(data)
        text = data.strip()
        if text:
            self.prose_chunks.append(text)


def extract_page_breadcrumbs(
    url: str,
    html: str,
    base_domain: str,
    *,
    page_role: PageRole | Literal["auto"] = "auto",
) -> tuple[list[Breadcrumb], list[str], str]:
    """Extract structural breadcrumbs, portal redirect probe URLs, and visible prose."""
    canon_base = canonical_domain(base_domain) or canonical_domain(url)
    resolved_role: PageRole = _infer_page_role(url) if page_role == "auto" else page_role
    parser = _BreadcrumbHTMLParser(url, canon_base, resolved_role)
    parser.feed(html)
    parser.close()
    visible_prose = " ".join(parser.prose_chunks)
    return parser.breadcrumbs, parser.portal_probe_candidates, visible_prose


def _coerce_redirect_hop(raw: RedirectHop | Mapping[str, Any] | None, url: str) -> RedirectHop:
    if raw is None:
        return RedirectHop(url=url)
    if isinstance(raw, RedirectHop):
        return raw
    return RedirectHop(
        url=str(raw.get("url") or url),
        status_code=int(raw.get("status_code") or 0),
        location=str(raw.get("location") or ""),
        body_snippet=str(raw.get("body_snippet") or ""),
        error=str(raw.get("error") or ""),
    )


def _extract_next_redirect_target(current_url: str, hop: RedirectHop) -> tuple[str, str]:
    if hop.status_code in {301, 302, 303, 307, 308} and hop.location:
        return urljoin(current_url, hop.location.strip()), f"HTTP {hop.status_code} Location"
    if hop.body_snippet:
        meta_match = _META_REFRESH_RE.search(hop.body_snippet)
        if meta_match:
            return urljoin(current_url, meta_match.group(1).strip()), "meta_refresh"
        js_match = _JS_REDIRECT_RE.search(hop.body_snippet)
        if js_match:
            target = js_match.group(1) or js_match.group(2) or ""
            if target:
                return urljoin(current_url, target.strip()), "js_location"
    return "", ""


def probe_portal_redirects(
    candidate_urls: Sequence[str],
    base_domain: str,
    redirect_probe_fn: RedirectProbeFn,
    *,
    max_probes: int = 4,
) -> list[Breadcrumb]:
    """Resolve 1-hop (up to 2-hop same-org -> external) portal redirects with SSRF checks."""
    canon_base = canonical_domain(base_domain)
    resolved: list[Breadcrumb] = []
    seen_targets: set[tuple[str, str]] = set()

    for start_url in list(candidate_urls)[: max(0, max_probes)]:
        try:
            current_url = validate_public_url(start_url)
        except UnsafeUrlError:
            continue

        for _ in range(_MAX_REDIRECT_HOPS):
            hop = _coerce_redirect_hop(redirect_probe_fn(current_url), current_url)
            if hop.error:
                break
            next_raw, mechanism = _extract_next_redirect_target(current_url, hop)
            if not next_raw:
                break
            try:
                next_url = validate_public_url(next_raw)
            except UnsafeUrlError:
                break

            next_host = normalize_host(next_url)
            if not next_host:
                break
            if _is_same_org_host(next_host, canon_base):
                current_url = next_url
                continue
            if _is_noise_host(next_host):
                break

            clean_start = redact_url(start_url)
            clean_dest = redact_url(next_url)
            key = (clean_start, clean_dest)
            if key not in seen_targets:
                seen_targets.add(key)
                resolved.append(
                    Breadcrumb(
                        kind="host",
                        evidence_class="explicit_host_redirect",
                        provider_host=next_host,
                        source_url=clean_start,
                        target_url=clean_dest,
                        quote=_clip_quote(f"{clean_start} -> {clean_dest} ({mechanism})"),
                        page_role="portal",
                        strength=EVIDENCE_STRENGTH["explicit_host_redirect"],
                        detail=mechanism,
                    )
                )
            break

    return resolved


def _pattern_matches(signal: SignatureSignal, text: str) -> bool:
    if not text:
        return False
    flags = re.IGNORECASE if signal.case_insensitive else 0
    if signal.regex:
        return re.search(signal.pattern, text, flags=flags) is not None
    if signal.case_insensitive:
        return signal.pattern.lower() in text.lower()
    return signal.pattern in text


def _signal_matches_breadcrumb(signal: SignatureSignal, crumb: Breadcrumb) -> bool:
    if signal.kind == "host":
        if not crumb.provider_host:
            return False
        if signal.regex:
            return _pattern_matches(signal, crumb.provider_host) or _pattern_matches(
                signal, crumb.target_url
            )
        return host_matches_suffix(crumb.provider_host, signal.pattern) or _pattern_matches(
            signal, crumb.target_url
        )

    if signal.kind == "script_src":
        if crumb.kind not in {"script_src", "inline_script"}:
            return False
        return _pattern_matches(signal, crumb.target_url) or _pattern_matches(
            signal, crumb.provider_host
        )

    if signal.kind == "iframe_src":
        if crumb.kind != "iframe_src":
            return False
        return _pattern_matches(signal, crumb.target_url) or _pattern_matches(
            signal, crumb.provider_host
        )

    if signal.kind == "form_action":
        if crumb.kind != "form_action":
            return False
        return _pattern_matches(signal, crumb.target_url) or _pattern_matches(
            signal, crumb.provider_host
        )

    if signal.kind == "link_href":
        if crumb.kind not in {"link_href", "host"}:
            return False
        return _pattern_matches(signal, crumb.target_url) or _pattern_matches(
            signal, crumb.provider_host
        )

    if signal.kind == "meta":
        return crumb.kind == "meta" and _pattern_matches(signal, crumb.detail or crumb.quote)

    if signal.kind == "data_attr":
        return crumb.kind == "data_attr" and (
            _pattern_matches(signal, crumb.detail) or _pattern_matches(signal, crumb.quote)
        )

    if signal.kind == "inline_script":
        return crumb.kind == "inline_script" and _pattern_matches(signal, crumb.target_url)

    return False


def _compute_confidence(signals: Sequence[MatchedSignal], total_score: float) -> float:
    classes = {s.evidence_class for s in signals}
    if "explicit_host_redirect" in classes:
        return 0.96 if len(signals) >= 2 else 0.94
    if {"script_iframe_embed", "form_action"} & classes:
        return 0.94 if len(signals) >= 2 else 0.90
    if "portal_link" in classes:
        return 0.88 if len(signals) >= 2 else 0.82
    if total_score >= 3.0:
        return 0.80
    return 0.70


def _find_prose_rejections(
    pages_prose: Sequence[tuple[str, str]],
    pack: SignaturePack,
    matched_product_ids: set[str],
) -> list[ProseMentionRejection]:
    rejections: list[ProseMentionRejection] = []
    seen: set[tuple[str, str]] = set()
    for page_url, prose in pages_prose:
        if not prose:
            continue
        for product in pack.products:
            if product.product_id in matched_product_ids:
                continue
            terms = (product.display_name, *product.aliases)
            for term in terms:
                if len(term) < 3:
                    continue
                match = re.search(rf"\b{re.escape(term)}\b", prose, flags=re.IGNORECASE)
                if match:
                    key = (product.product_id, page_url)
                    if key in seen:
                        break
                    seen.add(key)
                    start = max(0, match.start() - 40)
                    end = min(len(prose), match.end() + 40)
                    rejections.append(
                        ProseMentionRejection(
                            product_id=product.product_id,
                            display_name=product.display_name,
                            source_url=page_url,
                            excerpt=_clip_quote(prose[start:end]),
                        )
                    )
                    break
    return rejections


def fingerprint_domain(
    base_domain: str,
    pages: Sequence[PageSnapshot | Mapping[str, str]],
    pack: SignaturePack | None = None,
    *,
    categories: Iterable[str] | None = None,
    min_score: float = 2.0,
    redirect_probe_fn: RedirectProbeFn | None = None,
    max_portal_probes: int = 4,
) -> DomainFootprintResult:
    """Fingerprint operational software across one or more pages on a domain.

    Structural signals (1-hop redirects, script/iframe embeds, form actions,
    portal links, meta generators, and data-* widget attributes) are scored
    against ``pack``. Bare prose/blog mentions never produce a match.
    """
    active_pack = (pack or default_signature_pack()).filter_categories(categories)
    canon_base = canonical_domain(base_domain)

    all_breadcrumbs: list[Breadcrumb] = []
    portal_candidates: list[str] = []
    scanned_urls: list[str] = []
    pages_prose: list[tuple[str, str]] = []

    for raw_page in pages:
        if isinstance(raw_page, PageSnapshot):
            page = raw_page
        else:
            page = PageSnapshot(
                url=str(raw_page.get("url") or f"https://{canon_base}/"),
                html=str(raw_page.get("html") or ""),
                page_role=str(raw_page.get("page_role") or "auto"),  # type: ignore[arg-type]
            )
        clean_url = redact_url(page.url) or f"https://{canon_base}/"
        if not canon_base:
            canon_base = canonical_domain(clean_url)
        scanned_urls.append(clean_url)
        crumbs, probes, prose = extract_page_breadcrumbs(
            clean_url,
            page.html,
            canon_base,
            page_role=page.page_role,
        )
        all_breadcrumbs.extend(crumbs)
        for candidate in probes:
            if candidate not in portal_candidates:
                portal_candidates.append(candidate)
        pages_prose.append((clean_url, prose))

    redirects: list[Breadcrumb] = []
    if redirect_probe_fn is not None and portal_candidates:
        redirects = probe_portal_redirects(
            portal_candidates,
            canon_base,
            redirect_probe_fn,
            max_probes=max_portal_probes,
        )
        all_breadcrumbs.extend(redirects)

    matches: list[FingerprintMatch] = []
    matched_ids: set[str] = set()

    for product in active_pack.products:
        matched_signals: list[MatchedSignal] = []
        seen_sig_keys: set[tuple[str, str, str]] = set()
        for signal in product.signals:
            for crumb in all_breadcrumbs:
                if not _signal_matches_breadcrumb(signal, crumb):
                    continue
                dedup_key = (signal.kind, signal.pattern.lower(), crumb.target_url or crumb.quote)
                if dedup_key in seen_sig_keys:
                    continue
                seen_sig_keys.add(dedup_key)
                matched_signals.append(
                    MatchedSignal(
                        product_id=product.product_id,
                        kind=signal.kind,
                        evidence_class=crumb.evidence_class,
                        pattern=signal.pattern,
                        weight=signal.weight,
                        score=WEIGHT_SCORES[signal.weight],
                        source_url=crumb.source_url,
                        target_url=crumb.target_url,
                        quote=crumb.quote,
                    )
                )

        if not matched_signals:
            continue

        total_score = sum(s.score for s in matched_signals)
        if total_score < min_score:
            continue

        matched_ids.add(product.product_id)
        evidence_classes = tuple(
            sorted(
                {s.evidence_class for s in matched_signals},
                key=lambda ec: -EVIDENCE_STRENGTH[ec],
            )
        )
        pages_matched = tuple(dict.fromkeys(s.source_url for s in matched_signals))
        matches.append(
            FingerprintMatch(
                product_id=product.product_id,
                display_name=product.display_name,
                category=product.category,
                score=total_score,
                confidence=_compute_confidence(matched_signals, total_score),
                evidence_classes=evidence_classes,
                matched_signals=tuple(matched_signals),
                pages_matched=pages_matched,
            )
        )

    matches.sort(key=lambda m: (-m.confidence, -m.score, m.product_id))
    prose_rejections = _find_prose_rejections(pages_prose, active_pack, matched_ids)

    return DomainFootprintResult(
        base_domain=canon_base,
        pack_id=active_pack.pack_id,
        pack_version=active_pack.pack_version,
        pages_scanned=len(scanned_urls),
        scanned_urls=tuple(scanned_urls),
        breadcrumbs=tuple(all_breadcrumbs),
        redirects_resolved=tuple(redirects),
        matches=tuple(matches),
        rejected_prose_mentions=tuple(prose_rejections),
    )


def summarize_provider_hosts(breadcrumbs: Sequence[Breadcrumb]) -> dict[str, list[str]]:
    """Group discovered third-party breadcrumb hosts by registrable root domain."""
    grouped: dict[str, list[str]] = {}
    for crumb in breadcrumbs:
        if not crumb.provider_host:
            continue
        root = root_domain_of(crumb.provider_host)
        hosts = grouped.setdefault(root, [])
        if crumb.provider_host not in hosts:
            hosts.append(crumb.provider_host)
    return grouped
