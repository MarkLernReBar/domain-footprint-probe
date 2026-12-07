"""SSRF URL validation, secret-redacting URL normalization, and domain helpers."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

_VALID_HOSTNAME_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)

_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
)

_BLOCKED_EXACT_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

_TWO_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.nz",
        "org.nz",
        "govt.nz",
        "co.za",
        "com.br",
        "com.mx",
        "gob.mx",
        "co.jp",
        "co.in",
        "com.sg",
        "com.hk",
        "co.il",
        "com.tr",
    }
)

_NON_TLD_EXTENSIONS: frozenset[str] = frozenset(
    {
        "js",
        "mjs",
        "cjs",
        "css",
        "html",
        "htm",
        "php",
        "json",
        "xml",
        "svg",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "ico",
        "woff",
        "woff2",
        "ttf",
        "pdf",
        "csv",
        "txt",
        "zip",
        "mp4",
        "map",
        "min",
        "py",
        "ts",
    }
)

_SENSITIVE_QUERY_RE = re.compile(
    r"(?:^|[_.-])("
    r"api[_-]?key|apikey|access[_-]?token|access[_-]?key|"
    r"auth(?:entication|orization|[_-]?token)?|bearer|client[_-]?secret|"
    r"cookie|credential|csrf|id[_-]?token|jwt|key|nonce|oauth[_-]?token|"
    r"pass(?:word|wd)?|private[_-]?key|refresh[_-]?token|secret|"
    r"session(?:[_-]?id)?|sig(?:nature)?|token|"
    r"x[_-]amz[_-](?:credential|security[_-]token|signature)|"
    r"x[_-]api[_-]?key|x[_-]auth[_-]?token"
    r")(?:$|[_.-])",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE),
    re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}\b", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
)

_TRACKING_PARAMS: frozenset[str] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "fbclid",
        "gclid",
        "msclkid",
        "mc_cid",
        "mc_eid",
        "_ga",
        "_gl",
    }
)


class UnsafeUrlError(ValueError):
    """Raised when a URL fails SSRF safety or host allowlist validation."""


def scrub_secret_text(value: str) -> str:
    """Redact bearer tokens, JWTs, and cloud access keys from a string."""
    cleaned = value
    for pattern in _SECRET_VALUE_PATTERNS:
        cleaned = pattern.sub(REDACTED, cleaned)
    return cleaned


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    stripped = host.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_non_public_ip(ip.ipv4_mapped)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_url(
    url: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
    require_https: bool = False,
) -> str:
    """Validate that a URL is safe against SSRF and optional host allowlists."""
    raw = str(url or "").strip()
    if not raw:
        raise UnsafeUrlError("URL cannot be empty")
    if any(ch in raw for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise UnsafeUrlError("URL contains forbidden whitespace or control characters")

    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise UnsafeUrlError(f"Malformed URL: {raw!r}") from exc

    scheme = parts.scheme.lower()
    allowed_schemes = ("https",) if require_https else ("http", "https")
    if scheme not in allowed_schemes:
        raise UnsafeUrlError(f"Disallowed URL scheme {scheme!r}; expected {allowed_schemes}")

    if parts.username is not None or parts.password is not None:
        raise UnsafeUrlError("Embedded credentials in URL are not allowed")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeUrlError("URL must include a hostname")

    try:
        _ = parts.port
    except ValueError as exc:
        raise UnsafeUrlError(f"Invalid port in URL: {raw!r}") from exc

    if host in _BLOCKED_EXACT_HOSTS or any(host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise UnsafeUrlError(f"Blocked internal or local hostname: {host!r}")

    ip = _parse_ip_literal(host)
    if ip is not None:
        if _is_non_public_ip(ip):
            raise UnsafeUrlError(f"Blocked non-public IP address: {host!r}")
    else:
        if "." not in host:
            raise UnsafeUrlError(f"Single-label hostname is not allowed: {host!r}")
        if not _VALID_HOSTNAME_RE.fullmatch(host):
            raise UnsafeUrlError(f"Invalid public hostname: {host!r}")

    if allowed_hosts is not None:
        normalized_allowlist = {h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip()}
        if host not in normalized_allowlist:
            raise UnsafeUrlError(
                f"Host {host!r} is not in allowed_hosts ({sorted(normalized_allowlist)})"
            )

    return raw


def redact_url(url: str, *, strip_tracking: bool = False) -> str:
    """Redact sensitive query parameters, strip fragments and userinfo, scrub tokens."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    if raw.startswith("//"):
        raw = "https:" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return scrub_secret_text(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return scrub_secret_text(raw)

    host = parts.hostname.lower().rstrip(".")
    netloc = host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        netloc = f"{host}:{port}"

    path = parts.path or ""
    if not parts.query:
        return urlunsplit((scheme, netloc, path, "", ""))

    pairs: list[tuple[str, str]] = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if strip_tracking and key.lower() in _TRACKING_PARAMS:
            continue
        if _SENSITIVE_QUERY_RE.search(key):
            pairs.append((key, REDACTED))
        else:
            pairs.append((key, scrub_secret_text(value)))
    return urlunsplit((scheme, netloc, path, urlencode(pairs, doseq=False, safe="[]"), ""))


def normalize_host(url_or_host: str) -> str:
    """Extract a normalized lowercase hostname without leading ``www.``."""
    raw = str(url_or_host or "").strip()
    if not raw or raw.startswith(
        ("data:", "javascript:", "mailto:", "tel:", "#", "about:", "blob:")
    ):
        return ""
    if raw.startswith("//"):
        raw = "https:" + raw
    elif "://" not in raw:
        raw = "https://" + raw
    try:
        host = (urlsplit(raw).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    if not host or not _VALID_HOSTNAME_RE.fullmatch(host):
        return ""
    if host.rsplit(".", 1)[-1] in _NON_TLD_EXTENSIONS:
        return ""
    return host


def canonical_domain(url_or_domain: str) -> str:
    """Return canonical lowercase domain without leading ``www.``."""
    return normalize_host(url_or_domain)


def root_domain_of(host: str) -> str:
    """Return the registrable root domain for grouping subdomains cleanly."""
    clean = normalize_host(host)
    if not clean:
        return str(host or "").strip().lower()
    labels = clean.split(".")
    if len(labels) <= 2:
        return clean
    tail2 = ".".join(labels[-2:])
    if tail2 in _TWO_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def host_matches_suffix(host: str, suffix: str) -> bool:
    """Return True if ``host`` equals ``suffix`` or is a subdomain of ``suffix``."""
    h = host.lower().rstrip(".")
    s = suffix.lower().rstrip(".")
    return bool(h and s and (h == s or h.endswith("." + s)))
