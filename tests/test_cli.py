"""Behavioral tests for the domain-footprint-probe CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from domain_footprint_probe.cli import main


def test_cli_fingerprint_with_redirects_and_prose_rejection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home.html"
    home.write_text(
        """
        <html>
          <head><script src="https://js.stripe.com/v3/"></script></head>
          <body>
            <a href="/portal">Portal</a>
            <p>Our blog mentioned Salesforce in passing.</p>
          </body>
        </html>
        """,
        encoding="utf-8",
    )
    redirects = tmp_path / "redirects.json"
    redirects.write_text(
        json.dumps(
            {
                "https://acme.example/portal": {
                    "status_code": 302,
                    "location": "https://acme.okta.com/app",
                }
            }
        ),
        encoding="utf-8",
    )

    rc = main(
        [
            "fingerprint",
            "--domain",
            "acme.example",
            "--html",
            str(home),
            "--url",
            "https://acme.example/",
            "--redirects-json",
            str(redirects),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    matched_ids = {m["product_id"] for m in payload["matches"]}
    assert matched_ids == {"stripe", "okta"}
    rejected_ids = {p["product_id"] for p in payload["rejected_prose_mentions"]}
    assert "salesforce" in rejected_ids


def test_cli_count_inventory_combines_html_and_xhr(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    page = tmp_path / "locations.html"
    page.write_text(
        "<html><body><p>Showing 1-10 of 92 locations</p></body></html>",
        encoding="utf-8",
    )
    xhr = tmp_path / "xhr.json"
    xhr.write_text(
        json.dumps(
            {
                "url": "https://api.acme.example/v1/locations",
                "body_text": json.dumps({"meta": {"totalCount": 92}, "locations": []}),
            }
        ),
        encoding="utf-8",
    )

    rc = main(
        [
            "count-inventory",
            "--url",
            "https://acme.example/locations",
            "--html",
            str(page),
            "--xhr-json",
            str(xhr),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["observed_count"] == 92
    assert payload["count_basis"] == "xhr_json_total"


def test_cli_compile_recipe_with_five_record_canary_and_library_save(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(
        json.dumps(
            {
                "request_url": "https://registry.example.gov/api/search?name=Alpha+Builders&state=TX",
                "sample_entity_name": "Alpha Builders LLC",
                "sample_state": "TX",
                "response_json": {
                    "results": [
                        {
                            "business_name": "Alpha Builders LLC",
                            "state_code": "TX",
                            "license_number": "TX-1001",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    canary_path = tmp_path / "canary.json"
    canary_path.write_text(
        json.dumps(
            {
                "records": [
                    {
                        "record_id": f"c{i}",
                        "entity_name": name,
                        "state": st,
                        "expected_value": lic,
                    }
                    for i, (name, st, lic) in enumerate(
                        [
                            ("Alpha Builders", "TX", "TX-1001"),
                            ("Beacon Roofing", "CO", "CO-2002"),
                            ("Crest HVAC", "OH", "OH-3003"),
                            ("Delta Electric", "CA", "CA-4004"),
                            ("Ember Plumbing", "WA", "WA-5005"),
                        ],
                        1,
                    )
                ],
                "responses_by_query": {
                    name: {
                        "results": [
                            {
                                "business_name": f"{name} LLC",
                                "state_code": st,
                                "license_number": lic,
                            }
                        ]
                    }
                    for name, st, lic in [
                        ("Alpha Builders", "TX", "TX-1001"),
                        ("Beacon Roofing", "CO", "CO-2002"),
                        ("Crest HVAC", "OH", "OH-3003"),
                        ("Delta Electric", "CA", "CA-4004"),
                        ("Ember Plumbing", "WA", "WA-5005"),
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    lib_dir = tmp_path / "skill_lib"

    rc = main(
        [
            "compile-recipe",
            "--sample-json",
            str(sample_path),
            "--field-key",
            "license_number",
            "--canary-json",
            str(canary_path),
            "--library-dir",
            str(lib_dir),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["canary_report"]["passed"] is True
    assert payload["recipe"]["status"] == "verified"
    assert Path(payload["cached_path"]).is_file()


def test_cli_demo_text_and_json_modes(capsys: pytest.CaptureFixture[str]) -> None:
    rc_text = main(["demo"])
    assert rc_text == 0
    out_text = capsys.readouterr().out
    assert "DEMO PASSED" in out_text

    rc_json = main(["demo", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["inventory"]["observed_count"] == 186
    assert payload["recipe_canary"]["passed"] is True
    assert payload["registries"]["nppes"]["status"] == "supported"
    assert payload["registries"]["fmcsa"]["status"] == "supported"
    assert payload["registries"]["sam_gov"]["status"] == "supported"


def test_cli_returns_exit_code_2_for_missing_files(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["fingerprint", "--domain", "acme.example", "--html", "/nonexistent/page.html"])
    assert rc == 2
    err = json.loads(capsys.readouterr().err)
    assert "not found" in err["error"]
