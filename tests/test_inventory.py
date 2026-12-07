"""Behavioral tests for static-first plus captured-XHR inventory counting."""

from __future__ import annotations

import json

from domain_footprint_probe.inventory import XhrCapture, extract_inventory_count


def test_jsonld_itemlist_number_of_items_with_verbatim_quote() -> None:
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "ItemList",
          "numberOfItems": 142,
          "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Branch A"},
            {"@type": "ListItem", "position": 2, "name": "Branch B"}
          ]
        }
        </script>
      </head>
    </html>
    """
    result = extract_inventory_count("https://acme.example/locations", html=html)
    assert result.observed_count == 142
    assert result.count_basis == "jsonld_number_of_items"
    assert result.is_lower_bound is False
    assert result.provenance == "static_html"
    assert any(result.quote in p["text"] for p in result.evidence_passages)


def test_jsonld_itemlist_elements_only_reported_as_lower_bound() -> None:
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "ItemList",
          "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Clinic 1"},
            {"@type": "ListItem", "position": 2, "name": "Clinic 2"},
            {"@type": "ListItem", "position": 3, "name": "Clinic 3"},
            {"@type": "ListItem", "position": 4, "name": "Clinic 4"}
          ]
        }
        </script>
      </head>
    </html>
    """
    result = extract_inventory_count("https://health.example/clinics", html=html)
    assert result.observed_count == 4
    assert result.count_basis == "jsonld_item_list_elements"
    assert result.is_lower_bound is True


def test_pagination_summary_counters_and_page_of_total() -> None:
    html = "<html><body><div>Showing 1-24 of 186 locations</div></body></html>"
    result = extract_inventory_count("https://acme.example/locations", html=html)
    assert result.observed_count == 186
    assert result.count_basis == "pagination_summary"
    assert result.unit_label == "locations"
    assert result.is_lower_bound is False
    assert result.quote == "Showing 1-24 of 186 locations"

    html_page = "<html><body><span>Page 1 of 10 (240 properties)</span></body></html>"
    res2 = extract_inventory_count("https://stay.example/properties", html=html_page)
    assert res2.observed_count == 240
    assert res2.unit_label == "properties"


def test_dom_card_container_counting_respects_min_threshold() -> None:
    cards = "".join(
        f'<article class="listing-card" data-listing-id="{i}">Unit {i}</article>'
        for i in range(1, 9)
    )
    result = extract_inventory_count(
        "https://rentals.example/listings",
        html=f"<html><body><main>{cards}</main></body></html>",
    )
    assert result.observed_count == 8
    assert result.count_basis == "dom_card_count"
    assert result.is_lower_bound is True

    two_cards = '<article class="listing-card">A</article><article class="listing-card">B</article>'
    below = extract_inventory_count(
        "https://rentals.example/listings",
        html=f"<html><body>{two_cards}</body></html>",
        min_dom_cards=3,
    )
    assert below.observed_count is None


def test_xhr_json_total_extraction_and_noise_filtering() -> None:
    captures = [
        XhrCapture(
            url="https://www.google-analytics.com/g/collect?v=2",
            body_text=json.dumps({"total": 9999}),
        ),
        XhrCapture(
            url="https://api.acme.example/v1/stores?page=1&api_key=secret_xyz",
            body_text=json.dumps(
                {
                    "pagination": {"totalCount": 312, "page": 1, "limit": 20},
                    "stores": [{"id": 1}, {"id": 2}, {"id": 3}],
                }
            ),
        ),
        XhrCapture(
            url="https://api.acme.example/v1/broken",
            status_code=500,
            body_text=json.dumps({"total": 5}),
        ),
    ]
    result = extract_inventory_count("https://acme.example/stores", xhr_captures=captures)
    assert result.observed_count == 312
    assert result.count_basis == "xhr_json_total"
    assert result.provenance == "xhr_json"
    assert result.is_lower_bound is False
    assert "secret_xyz" not in result.source_url
    assert "[REDACTED]" in result.source_url
    assert any(result.quote in p["text"] for p in result.evidence_passages)


def test_conservative_floor_prefers_authoritative_total_over_inflated_marketing_copy() -> None:
    cards = "".join(f'<div class="location-card">Branch {i}</div>' for i in range(1, 7))
    html = f"""
    <html>
      <body>
        <p>Serving customers across 1,500 locations worldwide in media coverage.</p>
        <p>Showing 1-6 of 186 locations</p>
        {cards}
      </body>
    </html>
    """
    xhr = XhrCapture(
        url="https://api.acme.example/v1/locations?page=1",
        body_text=json.dumps(
            {
                "meta": {"total": 186},
                "locations": [{"id": i} for i in range(6)],
            }
        ),
    )
    result = extract_inventory_count(
        "https://acme.example/locations",
        html=html,
        xhr_captures=[xhr],
    )
    assert result.observed_count == 186
    assert result.count_basis == "xhr_json_total"
    assert result.is_lower_bound is False
    counts_seen = {c.count for c in result.candidates}
    assert {6, 186, 1500}.issubset(counts_seen)


def test_plausibility_ceiling_and_non_positive_rejection() -> None:
    xhr = XhrCapture(
        url="https://api.acme.example/v1/items",
        body_text=json.dumps(
            {
                "meta": {"totalCount": 9_500_000},
                "summary": {"total": 0},
                "items": [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}],
            }
        ),
    )
    result = extract_inventory_count(
        "https://acme.example/items",
        xhr_captures=[xhr],
        max_plausible_count=500_000,
    )
    assert result.observed_count == 4
    assert result.is_lower_bound is True
    reasons = {r.reason for r in result.rejected_candidates}
    assert reasons == {"exceeds_plausibility_ceiling", "non_positive"}


def test_only_lower_bounds_selects_largest_observed_floor() -> None:
    cards = "".join(f'<li class="job-item">Role {i}</li>' for i in range(1, 6))
    xhr = XhrCapture(
        url="https://api.acme.example/v1/jobs",
        body_text=json.dumps({"jobs": [{"id": i} for i in range(18)]}),
    )
    result = extract_inventory_count(
        "https://acme.example/careers",
        html=f"<html><body><ul>{cards}</ul></body></html>",
        xhr_captures=[xhr],
    )
    assert result.observed_count == 18
    assert result.is_lower_bound is True
    assert result.count_basis == "xhr_json_items_len"


def test_rendered_html_provenance_and_founded_year_exclusion() -> None:
    static_html = "<html><body><p>Founded 2019 locations guide.</p></body></html>"
    rendered_html = "<html><body><p>Viewing 1 to 12 of 54 clinics</p></body></html>"
    result = extract_inventory_count(
        "https://care.example/clinics",
        html=static_html,
        rendered_html=rendered_html,
    )
    assert result.observed_count == 54
    assert result.provenance == "rendered_dom"
    assert all(c.count != 2019 for c in result.candidates)


def test_root_json_array_xhr_capture_supported() -> None:
    xhr = XhrCapture(
        url="https://api.acme.example/v1/branches.json",
        body_text=json.dumps([{"name": "A"}, {"name": "B"}, {"name": "C"}]),
    )
    result = extract_inventory_count("https://acme.example/branches", xhr_captures=[xhr])
    assert result.observed_count == 3
    assert result.count_basis == "xhr_json_root_array"
    assert result.is_lower_bound is True


def test_exact_snippet_smaller_than_observed_dom_cards_yields_to_card_floor() -> None:
    cards = "".join(f'<article class="listing-card">Property {i}</article>' for i in range(1, 9))
    html = f"<html><body><p>Explore our 2 featured listings</p>{cards}</body></html>"
    result = extract_inventory_count("https://rentals.example/listings", html=html)
    assert result.observed_count == 8
    assert result.is_lower_bound is True
    assert result.count_basis == "dom_card_count"


def test_empty_inputs_return_honest_none_result() -> None:
    result = extract_inventory_count(
        "https://empty.example/",
        html="<html><body>Hello</body></html>",
    )
    assert result.observed_count is None
    assert result.count_basis == ""
    assert result.provenance is None
    assert result.candidates == ()
