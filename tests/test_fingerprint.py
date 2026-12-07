"""Behavioral tests for zero-LLM operational software fingerprinting."""

from __future__ import annotations

from pathlib import Path

import pytest

from domain_footprint_probe.fingerprint import (
    PageSnapshot,
    RedirectHop,
    SignaturePack,
    default_signature_pack,
    fingerprint_domain,
    probe_portal_redirects,
    summarize_provider_hosts,
)


def test_default_pack_covers_all_eight_generic_categories() -> None:
    pack = default_signature_pack()
    categories = {p.category for p in pack.products}
    assert {
        "booking",
        "payments",
        "scheduling",
        "portal",
        "ats",
        "crm",
        "commerce",
        "helpdesk",
    }.issubset(categories)


def test_yaml_signature_pack_loading_and_validation(tmp_path: Path) -> None:
    pack_yaml = """
pack_id: custom-test-pack
pack_version: "2.1.0"
products:
  - id: linear_portal
    display_name: Linear Portal
    category: portal
    signals:
      - kind: host
        pattern: portal.linear-demo.example
        weight: high
      - kind: script_src
        pattern: cdn.linear-demo.example/sdk.js
        weight: medium
"""
    pack_file = tmp_path / "pack.yaml"
    pack_file.write_text(pack_yaml, encoding="utf-8")
    loaded = SignaturePack.from_file(pack_file)
    assert loaded.pack_id == "custom-test-pack"
    assert loaded.pack_version == "2.1.0"
    assert loaded.products[0].product_id == "linear_portal"

    with pytest.raises(ValueError, match="Unsupported signal kind"):
        SignaturePack.from_yaml(
            "pack_id: bad\npack_version: '1.0'\nproducts:\n"
            "  - id: x\n    display_name: X\n    category: crm\n"
            "    signals:\n      - kind: blog_prose\n        pattern: x\n"
        )


def test_prose_mentions_never_trigger_false_positive_matches() -> None:
    blog_html = """
    <html>
      <body>
        <article>
          <h1>How we evaluated Stripe, Calendly, HubSpot, Salesforce, Zendesk, and Greenhouse</h1>
          <p>Many teams rely on Stripe for payments, Calendly for scheduling,
          HubSpot or Salesforce for CRM, Zendesk for helpdesk, and Greenhouse for hiring.
          We built our own lightweight internal workflow instead.</p>
        </article>
      </body>
    </html>
    """
    result = fingerprint_domain(
        "clean-site.example",
        [PageSnapshot(url="https://clean-site.example/blog/stack", html=blog_html)],
    )
    assert result.matches == ()
    rejected_ids = {r.product_id for r in result.rejected_prose_mentions}
    assert {"stripe", "calendly", "hubspot", "salesforce", "zendesk", "greenhouse"}.issubset(
        rejected_ids
    )
    assert all(r.reason == "prose_only_mention" for r in result.rejected_prose_mentions)


def test_distinguishes_script_iframe_form_action_and_meta_signals() -> None:
    html = """
    <html>
      <head>
        <meta name="generator" content="WooCommerce 8.9" />
        <script src="https://js.stripe.com/v3/"></script>
      </head>
      <body>
        <iframe src="https://calendly.com/acme-team/demo"></iframe>
        <form action="https://webto.salesforce.com/servlet/servlet.WebToLead"></form>
      </body>
    </html>
    """
    result = fingerprint_domain(
        "acme.example",
        [PageSnapshot(url="https://acme.example/", html=html)],
    )
    by_id = {m.product_id: m for m in result.matches}
    assert set(by_id) == {"stripe", "calendly", "salesforce", "woocommerce"}
    assert "script_iframe_embed" in by_id["stripe"].evidence_classes
    assert "script_iframe_embed" in by_id["calendly"].evidence_classes
    assert "form_action" in by_id["salesforce"].evidence_classes
    assert "meta_or_widget_attr" in by_id["woocommerce"].evidence_classes


def test_inline_script_and_data_attr_signals_detected() -> None:
    html = """
    <html>
      <body>
        <div class="calendly-inline-widget" data-url="https://calendly.com/harbor-clinic/visit"></div>
        <script>
          window.__CONFIG__ = { helpdeskWidget: "https://widget.intercom.io/widget/abc123" };
        </script>
      </body>
    </html>
    """
    result = fingerprint_domain(
        "harbor-clinic.example",
        [PageSnapshot(url="https://harbor-clinic.example/contact", html=html)],
    )
    by_id = {m.product_id: m for m in result.matches}
    assert "calendly" in by_id
    assert "intercom" in by_id
    assert "script_iframe_embed" in by_id["intercom"].evidence_classes


def test_one_hop_and_two_hop_portal_redirect_resolution() -> None:
    home_html = """
    <html>
      <body>
        <a href="/portal">Customer Portal</a>
        <a href="/careers">Open Roles</a>
      </body>
    </html>
    """
    hops = {
        "https://northwind.example/portal": RedirectHop(
            url="https://northwind.example/portal",
            status_code=302,
            location="https://auth.northwind.example/sso",
        ),
        "https://auth.northwind.example/sso": RedirectHop(
            url="https://auth.northwind.example/sso",
            status_code=302,
            location="https://northwind.okta.com/login",
        ),
        "https://northwind.example/careers": RedirectHop(
            url="https://northwind.example/careers",
            status_code=301,
            location="https://jobs.lever.co/northwind",
        ),
    }
    result = fingerprint_domain(
        "northwind.example",
        [PageSnapshot(url="https://northwind.example/", html=home_html)],
        redirect_probe_fn=lambda url: hops.get(url),
    )
    by_id = {m.product_id: m for m in result.matches}
    assert {"okta", "lever"} == set(by_id)
    assert by_id["okta"].evidence_classes == ("explicit_host_redirect",)
    assert by_id["okta"].confidence >= 0.94
    assert len(result.redirects_resolved) == 2


def test_meta_refresh_and_js_window_location_redirects() -> None:
    hops = {
        "https://studio.example/book": RedirectHop(
            url="https://studio.example/book",
            status_code=200,
            body_snippet='<meta http-equiv="refresh" content="0;url=https://studio.mindbodyonline.com/classic">',
        ),
        "https://studio.example/pay": RedirectHop(
            url="https://studio.example/pay",
            status_code=200,
            body_snippet='<script>window.location.replace("https://checkout.stripe.com/pay/cs_123");</script>',
        ),
    }
    crumbs = probe_portal_redirects(
        ["https://studio.example/book", "https://studio.example/pay"],
        "studio.example",
        redirect_probe_fn=lambda url: hops.get(url),
    )
    hosts = {c.provider_host for c in crumbs}
    assert hosts == {"studio.mindbodyonline.com", "checkout.stripe.com"}
    assert all(c.evidence_class == "explicit_host_redirect" for c in crumbs)


def test_redirect_probe_blocks_ssrf_targets_and_destinations() -> None:
    called: list[str] = []

    def _probe(url: str) -> RedirectHop:
        called.append(url)
        return RedirectHop(
            url=url,
            status_code=302,
            location="http://169.254.169.254/latest/meta-data/",
        )

    crumbs = probe_portal_redirects(
        [
            "http://127.0.0.1/admin",
            "http://localhost:8080/portal",
            "http://10.0.0.5/internal",
            "https://safe.example/portal",
        ],
        "safe.example",
        redirect_probe_fn=_probe,
    )
    assert called == ["https://safe.example/portal"]
    assert crumbs == []


def test_interior_page_traversal_finds_widgets_absent_from_homepage() -> None:
    pages = [
        PageSnapshot(url="https://bistro.example/", html="<html><body>Welcome</body></html>"),
        PageSnapshot(
            url="https://bistro.example/reservations",
            html='<html><body><script src="https://www.opentable.com/widget/loader.js"></script></body></html>',
        ),
    ]
    result = fingerprint_domain("bistro.example", pages)
    assert result.pages_scanned == 2
    assert len(result.matches) == 1
    assert result.matches[0].product_id == "opentable"
    assert result.matches[0].pages_matched == ("https://bistro.example/reservations",)


def test_noise_hosts_excluded_and_query_secrets_redacted() -> None:
    html = """
    <html>
      <head>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-123"></script>
        <script src="https://browser.sentry-cdn.com/bundle.js"></script>
        <script src="https://js.stripe.com/v3/?api_key=sk_live_secret999&token=abc123"></script>
      </head>
    </html>
    """
    result = fingerprint_domain(
        "shop.example",
        [PageSnapshot(url="https://shop.example/", html=html)],
    )
    hosts = {b.provider_host for b in result.breadcrumbs}
    assert "js.stripe.com" in hosts
    assert "googletagmanager.com" not in hosts
    assert "browser.sentry-cdn.com" not in hosts
    serialized = str(result.to_dict())
    assert "sk_live_secret999" not in serialized
    assert "abc123" not in serialized
    assert "[REDACTED]" in serialized


def test_category_filtering_and_provider_host_grouping() -> None:
    html = """
    <html>
      <head>
        <script src="https://js.stripe.com/v3/"></script>
        <script src="https://static.zdassets.com/ekr/snippet.js"></script>
      </head>
      <body>
        <a href="https://jobs.ashbyhq.com/acme">Jobs</a>
      </body>
    </html>
    """
    result = fingerprint_domain(
        "acme.example",
        [PageSnapshot(url="https://acme.example/", html=html)],
        categories=["payments", "ats"],
    )
    assert {m.product_id for m in result.matches} == {"stripe", "ashby"}
    grouped = summarize_provider_hosts(result.breadcrumbs)
    assert "stripe.com" in grouped
    assert "zdassets.com" in grouped
    assert "ashbyhq.com" in grouped


def test_min_score_threshold_filters_single_low_weight_hit() -> None:
    pack = SignaturePack.from_yaml(
        """
pack_id: threshold-test
pack_version: "1.0.0"
products:
  - id: weak_tool
    display_name: WeakTool
    category: crm
    signals:
      - kind: meta
        pattern: weaktool
        weight: low
"""
    )
    html = '<html><head><meta name="generator" content="WeakTool 1.0"></head></html>'
    strict_res = fingerprint_domain(
        "acme.example",
        [PageSnapshot(url="https://acme.example/", html=html)],
        pack=pack,
        min_score=2.0,
    )
    assert strict_res.matches == ()

    permissive_res = fingerprint_domain(
        "acme.example",
        [PageSnapshot(url="https://acme.example/", html=html)],
        pack=pack,
        min_score=1.0,
    )
    assert len(permissive_res.matches) == 1
    assert permissive_res.matches[0].score == 1.0
