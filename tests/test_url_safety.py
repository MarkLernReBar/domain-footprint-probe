"""Behavioral tests for SSRF URL safety, root domain parsing, and redaction."""

from __future__ import annotations

import pytest

from domain_footprint_probe._url_safety import (
    UnsafeUrlError,
    canonical_domain,
    redact_url,
    root_domain_of,
    validate_public_url,
)


def test_validate_public_url_allows_public_https_and_http() -> None:
    assert validate_public_url("https://api.example.com/v1/items") == "https://api.example.com/v1/items"
    assert validate_public_url("http://portal.example.org/login") == "http://portal.example.org/login"


def test_validate_public_url_blocks_loopback_private_imds_and_ipv4_mapped_ipv6() -> None:
    for blocked in (
        "http://127.0.0.1/secret",
        "https://localhost/admin",
        "https://service.internal/api",
        "https://printer.local/status",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/metrics",
        "http://192.168.1.10/router",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "ftp://files.example.com/pub",
        "file:///etc/passwd",
        "https://user:pass@api.example.com/data",
        "https://api.example.com/path\r\nX-Injected: 1",
        "https://intranet/",
    ):
        with pytest.raises(UnsafeUrlError):
            validate_public_url(blocked)


def test_validate_public_url_enforces_https_and_host_allowlist() -> None:
    with pytest.raises(UnsafeUrlError):
        validate_public_url("http://api.sam.gov/entities", require_https=True)

    assert (
        validate_public_url(
            "https://api.sam.gov/entities",
            allowed_hosts={"api.sam.gov"},
            require_https=True,
        )
        == "https://api.sam.gov/entities"
    )

    with pytest.raises(UnsafeUrlError):
        validate_public_url(
            "https://other.example.com/entities",
            allowed_hosts={"api.sam.gov"},
            require_https=True,
        )


def test_redact_url_masks_secrets_and_drops_fragments_and_userinfo() -> None:
    raw = (
        "https://alice:pw@api.example.com/v1/search"
        "?q=clinic&api_key=abc123&access_token=tok_999&utm_source=email#frag"
    )
    redacted = redact_url(raw, strip_tracking=True)
    assert "alice" not in redacted
    assert "pw" not in redacted
    assert "abc123" not in redacted
    assert "tok_999" not in redacted
    assert "utm_source" not in redacted
    assert "#frag" not in redacted
    assert "q=clinic" in redacted
    assert "%5BREDACTED%5D" in redacted or "[REDACTED]" in redacted


def test_root_domain_of_handles_two_part_public_suffixes() -> None:
    assert root_domain_of("portal.clinic.co.uk") == "clinic.co.uk"
    assert root_domain_of("book.harbor.com.au") == "harbor.com.au"
    assert root_domain_of("boards.greenhouse.io") == "greenhouse.io"
    assert canonical_domain("https://www.Example.COM/path") == "example.com"


def test_canonical_domain_rejects_javascript_and_asset_extensions() -> None:
    assert canonical_domain("javascript:void(0)") == ""
    assert canonical_domain("window.location.js") == ""
    assert canonical_domain("mailto:ops@example.com") == ""
