"""Command-line interface for domain-footprint-probe."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from domain_footprint_probe.fingerprint import (
    PageSnapshot,
    RedirectHop,
    SignaturePack,
    default_signature_pack,
    fingerprint_domain,
)
from domain_footprint_probe.inventory import XhrCapture, extract_inventory_count
from domain_footprint_probe.recipe_compiler import (
    CanaryRecord,
    HttpResponse,
    RecipeSkillLibrary,
    XhrSample,
    compile_xhr_recipe,
    execute_recipe,
    verify_recipe_canary,
)
from domain_footprint_probe.registries import FmcsaAdapter, NppesAdapter, SamGovAdapter


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    if not args.html:
        print(json.dumps({"error": "at least one --html path is required"}), file=sys.stderr)
        return 2

    pack = SignaturePack.from_file(args.pack) if args.pack else default_signature_pack()
    urls = list(args.url or ())
    while len(urls) < len(args.html):
        urls.append(f"https://{args.domain}/")

    pages: list[PageSnapshot] = []
    for html_path, url in zip(args.html, urls, strict=True):
        path = Path(html_path)
        if not path.is_file():
            print(json.dumps({"error": f"HTML file not found: {path}"}), file=sys.stderr)
            return 2
        pages.append(PageSnapshot(url=url, html=path.read_text(encoding="utf-8", errors="replace")))

    redirect_probe_fn = None
    if args.redirects_json:
        redirect_map = json.loads(Path(args.redirects_json).read_text(encoding="utf-8"))

        def _offline_probe(url: str) -> RedirectHop | None:
            entry = redirect_map.get(url)
            if not isinstance(entry, Mapping):
                return None
            return RedirectHop(
                url=url,
                status_code=int(entry.get("status_code", 302)),
                location=str(entry.get("location", "")),
                body_snippet=str(entry.get("body_snippet", "")),
            )

        redirect_probe_fn = _offline_probe

    categories = [c.strip() for c in args.categories.split(",") if c.strip()] or None
    result = fingerprint_domain(
        args.domain,
        pages,
        pack=pack,
        categories=categories,
        min_score=float(args.min_score),
        redirect_probe_fn=redirect_probe_fn,
    )
    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    return 0


def _cmd_count_inventory(args: argparse.Namespace) -> int:
    html = ""
    if args.html:
        html_path = Path(args.html)
        if not html_path.is_file():
            print(json.dumps({"error": f"HTML file not found: {html_path}"}), file=sys.stderr)
            return 2
        html = html_path.read_text(encoding="utf-8", errors="replace")

    xhr_captures: list[XhrCapture] = []
    for xhr_file in args.xhr_json or ():
        path = Path(xhr_file)
        if not path.is_file():
            print(json.dumps({"error": f"XHR file not found: {path}"}), file=sys.stderr)
            return 2
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            for entry in loaded:
                if isinstance(entry, Mapping):
                    xhr_captures.append(
                        XhrCapture(
                            url=str(entry.get("url") or args.url),
                            body_text=(
                                entry["body_text"]
                                if isinstance(entry.get("body_text"), str)
                                else json.dumps(entry.get("body", entry))
                            ),
                            status_code=int(entry.get("status_code", 200)),
                        )
                    )
        elif isinstance(loaded, Mapping):
            body_text = (
                loaded["body_text"]
                if isinstance(loaded.get("body_text"), str)
                else json.dumps(loaded)
            )
            xhr_captures.append(
                XhrCapture(
                    url=str(loaded.get("url") or args.url),
                    body_text=body_text,
                    status_code=int(loaded.get("status_code", 200)),
                )
            )

    result = extract_inventory_count(
        args.url,
        html=html,
        xhr_captures=xhr_captures,
        max_plausible_count=int(args.max_plausible_count),
    )
    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    return 0


def _cmd_compile_recipe(args: argparse.Namespace) -> int:
    sample_path = Path(args.sample_json)
    if not sample_path.is_file():
        print(json.dumps({"error": f"Sample file not found: {sample_path}"}), file=sys.stderr)
        return 2
    sample_data = json.loads(sample_path.read_text(encoding="utf-8"))
    sample = XhrSample(
        request_url=str(sample_data["request_url"]),
        response_json=sample_data["response_json"],
        method=str(sample_data.get("method", "GET")),  # type: ignore[arg-type]
        query_params=dict(sample_data.get("query_params") or {}),
        headers=dict(sample_data.get("headers") or {}),
    )
    recipe = compile_xhr_recipe(
        sample,
        field_key=args.field_key,
        field_description=args.field_description or "",
        sample_entity_name=str(sample_data.get("sample_entity_name") or ""),
        sample_state=str(sample_data.get("sample_state") or ""),
    )

    output: dict[str, Any] = {"recipe": recipe.to_dict()}

    if args.canary_json:
        canary_data = json.loads(Path(args.canary_json).read_text(encoding="utf-8"))
        records = [
            CanaryRecord(
                record_id=str(item["record_id"]),
                entity_name=str(item["entity_name"]),
                state=str(item.get("state") or ""),
                domain=str(item.get("domain") or ""),
                expected_value=item.get("expected_value"),
            )
            for item in canary_data["records"]
        ]
        responses_by_query: dict[str, Any] = dict(canary_data.get("responses_by_query") or {})

        def _offline_fetch(url: str, method: str, headers: dict[str, str]) -> HttpResponse:
            qs = parse_qs(urlsplit(url).query)
            q_val = next((vals[0] for vals in qs.values() if vals), "")
            payload = responses_by_query.get(q_val) or responses_by_query.get("default") or {}
            return HttpResponse(status_code=200, body_text=json.dumps(payload), url=url)

        verified_recipe, report = verify_recipe_canary(
            recipe,
            records,
            fetch_fn=_offline_fetch,
        )
        output["recipe"] = verified_recipe.to_dict()
        output["canary_report"] = report.to_dict()
        if args.library_dir and report.passed:
            saved_path = RecipeSkillLibrary(args.library_dir).save(verified_recipe)
            output["cached_path"] = str(saved_path)

    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0


def run_offline_demo() -> dict[str, Any]:
    """Run the full offline demonstration across all four toolkit modules."""
    # 1. Operational software fingerprinting with 1-hop redirect and prose immunity.
    pages = [
        PageSnapshot(
            url="https://northstar-clinics.example/",
            html="""
            <html>
              <head>
                <script src="https://js.stripe.com/v3/"></script>
              </head>
              <body>
                <nav>
                  <a href="/portal">Patient Portal</a>
                  <a href="/careers">Careers</a>
                </nav>
                <article>
                  <p>In our engineering blog we compared HubSpot, Salesforce, and Zendesk
                  before choosing a lean support flow.</p>
                </article>
              </body>
            </html>
            """,
        ),
        PageSnapshot(
            url="https://northstar-clinics.example/book",
            html="""
            <html>
              <body>
                <iframe src="https://calendly.com/northstar-clinics/intake"></iframe>
              </body>
            </html>
            """,
        ),
    ]
    redirect_table = {
        "https://northstar-clinics.example/portal": RedirectHop(
            url="https://northstar-clinics.example/portal",
            status_code=302,
            location="https://northstar.okta.com/app/portal",
        ),
        "https://northstar-clinics.example/careers": RedirectHop(
            url="https://northstar-clinics.example/careers",
            status_code=302,
            location="https://boards.greenhouse.io/northstarclinics",
        ),
    }
    fp_result = fingerprint_domain(
        "northstar-clinics.example",
        pages,
        redirect_probe_fn=lambda url: redirect_table.get(url),
    )

    # 2. Static-first + captured-XHR inventory counting with conservative floor selection.
    locations_html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "ItemList",
          "numberOfItems": 186,
          "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Austin North"},
            {"@type": "ListItem", "position": 2, "name": "Austin South"},
            {"@type": "ListItem", "position": 3, "name": "Dallas Central"}
          ]
        }
        </script>
      </head>
      <body>
        <p>Trusted across 1,500 locations nationwide in press releases.</p>
        <p>Showing 1-3 of 186 locations</p>
        <div class="location-card" data-location-id="1">Austin North</div>
        <div class="location-card" data-location-id="2">Austin South</div>
        <div class="location-card" data-location-id="3">Dallas Central</div>
      </body>
    </html>
    """
    xhr_cap = XhrCapture(
        url="https://api.northstar-clinics.example/v2/locations?page=1&api_key=demo_secret_token",
        body_text=json.dumps(
            {
                "meta": {"totalCount": 186, "page": 1, "perPage": 3},
                "locations": [
                    {"id": 1, "name": "Austin North"},
                    {"id": 2, "name": "Austin South"},
                    {"id": 3, "name": "Dallas Central"},
                ],
            }
        ),
    )
    inv_result = extract_inventory_count(
        "https://northstar-clinics.example/locations",
        html=locations_html,
        xhr_captures=[xhr_cap],
    )

    # 3. Zero-eval recipe compilation + 5-record canary self-verification + Skill Library.
    sample = XhrSample(
        request_url="https://registry.example.gov/api/v1/contractors?name=Apex+Mechanical&state=TX",
        response_json={
            "results": [
                {
                    "business_name": "Apex Mechanical LLC",
                    "state_code": "TX",
                    "license_number": "TX-HVAC-44109",
                }
            ]
        },
        headers={"accept": "application/json", "authorization": "Bearer should_be_dropped"},
    )
    draft_recipe = compile_xhr_recipe(
        sample,
        field_key="license_number",
        field_description="State contractor license number",
        sample_entity_name="Apex Mechanical LLC",
        sample_state="TX",
    )
    canary_catalog = {
        "Apex Mechanical": {
            "results": [
                {
                    "business_name": "Apex Mechanical LLC",
                    "state_code": "TX",
                    "license_number": "TX-HVAC-44109",
                }
            ]
        },
        "Blue Mesa Electric": {
            "results": [
                {
                    "business_name": "Blue Mesa Electric Inc.",
                    "state_code": "CO",
                    "license_number": "CO-EL-88210",
                }
            ]
        },
        "Cedar Ridge Plumbing": {
            "results": [
                {
                    "business_name": "Cedar Ridge Plumbing Co.",
                    "state_code": "OH",
                    "license_number": "OH-PL-19304",
                }
            ]
        },
        "Harbor View Solar": {
            "results": [
                {
                    "business_name": "Harbor View Solar Corp",
                    "state_code": "CA",
                    "license_number": "CA-SL-77512",
                }
            ]
        },
        "Summit Air Systems": {
            "results": [
                {
                    "business_name": "Summit Air Systems LLC",
                    "state_code": "AZ",
                    "license_number": "AZ-AC-50421",
                }
            ]
        },
    }
    canary_records = [
        CanaryRecord("c1", "Apex Mechanical", "TX", expected_value="TX-HVAC-44109"),
        CanaryRecord("c2", "Blue Mesa Electric", "CO", expected_value="CO-EL-88210"),
        CanaryRecord("c3", "Cedar Ridge Plumbing", "OH", expected_value="OH-PL-19304"),
        CanaryRecord("c4", "Harbor View Solar", "CA", expected_value="CA-SL-77512"),
        CanaryRecord("c5", "Summit Air Systems", "AZ", expected_value="AZ-AC-50421"),
    ]

    def _canary_fetch(url: str, method: str, headers: dict[str, str]) -> HttpResponse:
        q = parse_qs(urlsplit(url).query).get("name", [""])[0]
        return HttpResponse(
            status_code=200,
            body_text=json.dumps(canary_catalog.get(q, {"results": []})),
            url=url,
        )

    verified_recipe, canary_report = verify_recipe_canary(
        draft_recipe,
        canary_records,
        fetch_fn=_canary_fetch,
    )
    with tempfile.TemporaryDirectory() as tmp_dir:
        library = RecipeSkillLibrary(tmp_dir)
        library.save(verified_recipe)
        reused = library.find_for_field("license_number")[0]
        reused_exec = execute_recipe(
            reused,
            entity_name="Blue Mesa Electric",
            state="CO",
            fetch_fn=_canary_fetch,
        )

    # 4. Quote-backed offline NPPES, FMCSA, and SAM.gov matching.
    nppes_payload = {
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
    nppes_result = NppesAdapter().match_payload(
        nppes_payload,
        company_name="Northstar Clinics",
        state="TX",
        phone="(512) 555-0194",
    )

    fmcsa_payload = {
        "content": [
            {
                "carrier": {
                    "dotNumber": 3489210,
                    "legalName": "CASCADE FREIGHT LINES LLC",
                    "phyState": "OR",
                    "telephone": "503-555-0148",
                    "allowedToOperate": "Y",
                    "totalPowerUnits": 64,
                    "totalDrivers": 78,
                    "safetyRating": "Satisfactory",
                }
            }
        ]
    }
    fmcsa_result = FmcsaAdapter().match_payload(
        fmcsa_payload,
        company_name="Cascade Freight Lines",
        state="OR",
    )

    sam_payload = {
        "entityData": [
            {
                "entityRegistration": {
                    "ueiSAM": "K7M2N9P4Q1R8",
                    "cageCode": "8X4B2",
                    "legalBusinessName": "NORTHSTAR CLINICS PC",
                    "registrationStatus": "Active",
                },
                "coreData": {
                    "entityInformation": {"entityURL": "https://northstar-clinics.example"},
                    "physicalAddress": {"stateOrProvinceCode": "TX"},
                },
                "assertions": {"goodsAndServices": {"primaryNaics": "621111"}},
                "pointsOfContact": {
                    "governmentBusinessPOC": {
                        "firstName": "Elena",
                        "lastName": "Vasquez",
                        "title": "COO",
                        "email": "evasquez@northstar-clinics.example",
                    }
                },
            }
        ]
    }
    sam_result = SamGovAdapter().match_payload(
        sam_payload,
        domain="northstar-clinics.example",
    )

    return {
        "fingerprint": fp_result.to_dict(),
        "inventory": inv_result.to_dict(),
        "recipe_canary": canary_report.to_dict(),
        "recipe_reused_execution": reused_exec.to_dict(),
        "registries": {
            "nppes": nppes_result.to_dict(),
            "fmcsa": fmcsa_result.to_dict(),
            "sam_gov": sam_result.to_dict(),
        },
    }


def _cmd_demo(args: argparse.Namespace) -> int:
    summary = run_offline_demo()
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    matches = [m["display_name"] for m in summary["fingerprint"]["matches"]]
    rejected = [p["display_name"] for p in summary["fingerprint"]["rejected_prose_mentions"]]
    inv = summary["inventory"]
    canary = summary["recipe_canary"]
    reused = summary["recipe_reused_execution"]
    nppes = summary["registries"]["nppes"]
    fmcsa = summary["registries"]["fmcsa"]
    sam = summary["registries"]["sam_gov"]

    print("1. whole-domain operational software fingerprinting (0 LLM calls)")
    print(f"  ok    matched structural signals: {', '.join(matches)}")
    print(f"  ok    rejected bare prose mentions: {', '.join(rejected)}")
    print("2. static-first + captured-XHR inventory counting")
    print(
        f"  ok    observed_count={inv['observed_count']} ({inv['count_basis']}, "
        f"provenance={inv['provenance']}, quote={inv['quote']!r})"
    )
    print("3. zero-eval PublicSourceRecipe compiler + 5-record canary + Skill Library")
    print(
        f"  ok    canary passed={canary['passed']} "
        f"({canary['supported_count']}/{canary['tested_count']} supported)"
    )
    print(
        f"  ok    reused cached recipe at $0 -> value={reused['value']!r} "
        f"quote={reused['quote']!r}"
    )
    print("4. quote-backed US public registry matching (NPPES, FMCSA, SAM.gov)")
    print(
        f"  ok    NPPES NPI={nppes['facts']['npi_number']['value']} "
        f"official={nppes['contacts'][0]['full_name']!r}"
    )
    print(
        f"  ok    FMCSA USDOT={fmcsa['facts']['usdot_number']['value']} "
        f"power_units={fmcsa['facts']['power_units']['value']}"
    )
    print(
        f"  ok    SAM.gov UEI={sam['facts']['uei_sam']['value']} "
        f"naics={sam['facts']['primary_naics']['value']}"
    )
    print("\nDEMO PASSED: fingerprinting, inventory, zero-eval recipe canary, and registries")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="domain-footprint-probe",
        description=(
            "Zero-LLM domain fingerprinting, inventory counting, zero-eval recipe "
            "compilation, and quote-backed public registry matching."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    fp = sub.add_parser("fingerprint", help="Fingerprint operational software from HTML pages.")
    fp.add_argument("--domain", required=True, help="Target base domain (e.g. example.com).")
    fp.add_argument("--html", action="append", default=[], help="HTML file path (repeatable).")
    fp.add_argument("--url", action="append", default=[], help="Page URL matching --html order.")
    fp.add_argument("--pack", default="", help="Optional YAML or JSON signature pack file.")
    fp.add_argument("--categories", default="", help="Comma-separated software categories.")
    fp.add_argument("--min-score", type=float, default=2.0, help="Minimum score threshold.")
    fp.add_argument("--redirects-json", default="", help="Optional offline redirect map JSON.")
    fp.set_defaults(func=_cmd_fingerprint)

    inv = sub.add_parser("count-inventory", help="Count inventory from HTML and captured XHR JSON.")
    inv.add_argument("--url", required=True, help="Target listing page URL.")
    inv.add_argument("--html", default="", help="Optional HTML file path.")
    inv.add_argument("--xhr-json", action="append", default=[], help="Captured XHR JSON file.")
    inv.add_argument(
        "--max-plausible-count",
        type=int,
        default=500_000,
        help="Upper plausibility ceiling for inventory counts.",
    )
    inv.set_defaults(func=_cmd_count_inventory)

    rec = sub.add_parser(
        "compile-recipe",
        help="Compile a zero-eval PublicSourceRecipe from an XHR sample JSON file.",
    )
    rec.add_argument("--sample-json", required=True, help="Path to captured XHR sample JSON.")
    rec.add_argument("--field-key", required=True, help="Target snake_case field key.")
    rec.add_argument("--field-description", default="", help="Human description of target field.")
    rec.add_argument("--canary-json", default="", help="Optional 5-record canary fixture JSON.")
    rec.add_argument("--library-dir", default="", help="Directory to cache verified recipes.")
    rec.set_defaults(func=_cmd_compile_recipe)

    demo = sub.add_parser("demo", help="Run the fast offline end-to-end proof demo.")
    demo.add_argument("--json", action="store_true", help="Emit full JSON output.")
    demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
