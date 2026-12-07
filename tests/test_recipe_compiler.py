"""Behavioral tests for zero-eval recipe compilation, canary gate, and Skill Library."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from domain_footprint_probe._url_safety import UnsafeUrlError
from domain_footprint_probe.recipe_compiler import (
    CanaryRecord,
    HttpResponse,
    PublicSourceRecipe,
    RecipeSkillLibrary,
    SafePathError,
    UnsafeRecipeError,
    XhrSample,
    compile_xhr_recipe,
    execute_recipe,
    extract_path,
    render_safe_template,
    validate_safe_path,
    verify_recipe_canary,
)


def _sample_xhr() -> XhrSample:
    return XhrSample(
        request_url="https://data.state-board.example/api/search?q=Apex+Mechanical&state=TX",
        response_json={
            "meta": {"total": 1},
            "data": {
                "records": [
                    {
                        "business_name": "Apex Mechanical LLC",
                        "state_code": "TX",
                        "website": "https://apexmechanical.example",
                        "license_number": "TX-HVAC-44109",
                    }
                ]
            },
        },
        headers={
            "accept": "application/json",
            "authorization": "Bearer secret_should_be_stripped",
            "cookie": "session=secret_cookie",
        },
    )


def _five_canary_records() -> list[CanaryRecord]:
    return [
        CanaryRecord("r1", "Apex Mechanical", "TX", expected_value="TX-HVAC-44109"),
        CanaryRecord("r2", "Blue Mesa Electric", "CO", expected_value="CO-EL-88210"),
        CanaryRecord("r3", "Cedar Ridge Plumbing", "OH", expected_value="OH-PL-19304"),
        CanaryRecord("r4", "Harbor View Solar", "CA", expected_value="CA-SL-77512"),
        CanaryRecord("r5", "Summit Air Systems", "AZ", expected_value="AZ-AC-50421"),
    ]


def _catalog_fetcher() -> tuple[dict[str, dict[str, object]], object]:
    catalog: dict[str, dict[str, object]] = {
        "Apex Mechanical": {
            "data": {
                "records": [
                    {
                        "business_name": "Apex Mechanical LLC",
                        "state_code": "TX",
                        "license_number": "TX-HVAC-44109",
                    }
                ]
            }
        },
        "Blue Mesa Electric": {
            "data": {
                "records": [
                    {
                        "business_name": "Blue Mesa Electric Inc.",
                        "state_code": "CO",
                        "license_number": "CO-EL-88210",
                    }
                ]
            }
        },
        "Cedar Ridge Plumbing": {
            "data": {
                "records": [
                    {
                        "business_name": "Cedar Ridge Plumbing Co.",
                        "state_code": "OH",
                        "license_number": "OH-PL-19304",
                    }
                ]
            }
        },
        "Harbor View Solar": {
            "data": {
                "records": [
                    {
                        "business_name": "Harbor View Solar Corp",
                        "state_code": "CA",
                        "license_number": "CA-SL-77512",
                    }
                ]
            }
        },
        "Summit Air Systems": {
            "data": {
                "records": [
                    {
                        "business_name": "Summit Air Systems LLC",
                        "state_code": "AZ",
                        "license_number": "AZ-AC-50421",
                    }
                ]
            }
        },
    }

    def _fetch(url: str, method: str, headers: dict[str, str]) -> HttpResponse:
        query_name = parse_qs(urlsplit(url).query).get("q", [""])[0]
        return HttpResponse(
            status_code=200,
            body_text=json.dumps(catalog.get(query_name, {"data": {"records": []}})),
            url=url,
        )

    return catalog, _fetch


def test_safe_path_grammar_blocks_eval_dunder_and_expressions() -> None:
    assert validate_safe_path("$") == "$"
    nested = "$.data.records.0.license_number"
    assert validate_safe_path(nested) == nested
    assert extract_path({"a": [{"b": 42}]}, "$.a.0.b") == 42

    for bad_path in (
        "",
        "$.__class__.__mro__",
        "data._secret",
        "records[0].name",
        "__import__('os').system('id')",
        "a..b",
        "eval(x)",
    ):
        with pytest.raises(SafePathError):
            validate_safe_path(bad_path)


def test_safe_template_never_traverses_python_attributes() -> None:
    out = render_safe_template(
        "{entity_name} | {entity_name.__class__} | {_private}",
        {"entity_name": "Northstar Clinic"},
    )
    assert out == "Northstar Clinic |  | "


def test_compile_xhr_recipe_synthesizes_safe_paths_and_strips_secret_headers() -> None:
    recipe = compile_xhr_recipe(
        _sample_xhr(),
        field_key="license_number",
        field_description="State contractor license number",
        sample_entity_name="Apex Mechanical LLC",
        sample_state="TX",
    )
    assert recipe.status == "draft"
    assert recipe.records_path == "$.data.records"
    assert recipe.entity_name_path == "business_name"
    assert recipe.entity_state_path == "state_code"
    assert recipe.entity_domain_path == "website"
    assert recipe.value_path == "license_number"
    assert dict(recipe.query_params_template) == {"q": "{entity_name}", "state": "{state}"}
    assert dict(recipe.headers) == {"accept": "application/json"}


def test_compile_xhr_recipe_refuses_ssrf_sample_url() -> None:
    bad_sample = XhrSample(
        request_url="http://169.254.169.254/latest/meta-data/",
        response_json={"results": [{"name": "A", "license_number": "123"}]},
    )
    with pytest.raises(UnsafeUrlError):
        compile_xhr_recipe(bad_sample, field_key="license_number")


def test_recipe_constructor_rejects_disallowed_headers_and_dunder_paths() -> None:
    with pytest.raises(UnsafeRecipeError, match="SAFE_REQUEST_HEADERS"):
        PublicSourceRecipe(
            recipe_id="bad_hdr",
            name="Bad Header",
            field_key="license_number",
            endpoint_url_template="https://api.public.example/search",
            records_path="$.results",
            entity_name_path="name",
            value_path="license_number",
            quote_template="{name}: {license_number}",
            headers=(("authorization", "Bearer secret"),),
        )

    with pytest.raises(UnsafeRecipeError, match="Private or dunder"):
        PublicSourceRecipe(
            recipe_id="bad_path",
            name="Bad Path",
            field_key="license_number",
            endpoint_url_template="https://api.public.example/search",
            records_path="$.__globals__",
            entity_name_path="name",
            value_path="license_number",
            quote_template="{name}: {license_number}",
        )


def test_execute_recipe_enforces_homonym_state_and_domain_matching() -> None:
    recipe = compile_xhr_recipe(
        _sample_xhr(),
        field_key="license_number",
        sample_entity_name="Apex Mechanical LLC",
        sample_state="TX",
    )
    payload = {
        "data": {
            "records": [
                {
                    "business_name": "Apex Mechanical LLC",
                    "state_code": "CA",
                    "website": "https://apex-ca.example",
                    "license_number": "CA-WRONG-01",
                },
                {
                    "business_name": "Apex Mechanical, Inc.",
                    "state_code": "TX",
                    "website": "https://apexmechanical.example",
                    "license_number": "TX-HVAC-44109",
                },
            ]
        }
    }

    def _fetch(url: str, method: str, headers: dict[str, str]) -> HttpResponse:
        return HttpResponse(status_code=200, body_text=json.dumps(payload), url=url)

    matched = execute_recipe(recipe, entity_name="Apex Mechanical", state="TX", fetch_fn=_fetch)
    assert matched.status == "supported"
    assert matched.value == "TX-HVAC-44109"

    wrong_state = execute_recipe(recipe, entity_name="Apex Mechanical", state="NY", fetch_fn=_fetch)
    assert wrong_state.status == "not_found"

    domain_match = execute_recipe(
        recipe,
        entity_name="Different Trade Name",
        domain="https://www.apexmechanical.example/about",
        fetch_fn=_fetch,
    )
    assert domain_match.status == "supported"
    assert domain_match.value == "TX-HVAC-44109"


def test_execute_recipe_reports_captcha_and_paywall_honestly() -> None:
    recipe = compile_xhr_recipe(_sample_xhr(), field_key="license_number")

    captcha_res = execute_recipe(
        recipe,
        entity_name="Apex Mechanical",
        state="TX",
        fetch_fn=lambda url, m, h: HttpResponse(
            status_code=200,
            body_text="<html>Please verify you are human via cf-turnstile</html>",
            url=url,
        ),
    )
    assert captcha_res.status == "blocked_captcha"

    paywall_res = execute_recipe(
        recipe,
        entity_name="Apex Mechanical",
        state="TX",
        fetch_fn=lambda url, m, h: HttpResponse(
            status_code=402,
            body_text="Subscription required to view contractor records.",
            url=url,
        ),
    )
    assert paywall_res.status == "blocked_paywall"


def test_canary_verification_gate_passes_five_records_and_caches_in_library(
    tmp_path: Path,
) -> None:
    recipe = compile_xhr_recipe(
        _sample_xhr(),
        field_key="license_number",
        sample_entity_name="Apex Mechanical LLC",
        sample_state="TX",
    )
    _, fetch_fn = _catalog_fetcher()
    verified, report = verify_recipe_canary(
        recipe,
        _five_canary_records(),
        fetch_fn=fetch_fn,  # type: ignore[arg-type]
    )
    assert report.passed is True
    assert report.tested_count == 5
    assert report.supported_count == 5
    assert report.mismatch_count == 0
    assert verified.status == "verified"

    lib = RecipeSkillLibrary(tmp_path / "skills")
    saved = lib.save(verified)
    assert saved.is_file()

    reloaded = lib.get(verified.recipe_id)
    assert reloaded is not None
    assert reloaded.status == "verified"
    found = lib.find_for_field("license_number")
    assert [r.recipe_id for r in found] == [verified.recipe_id]


def test_skill_library_refuses_draft_failed_or_undersized_canary_recipes(tmp_path: Path) -> None:
    recipe = compile_xhr_recipe(_sample_xhr(), field_key="license_number")
    lib = RecipeSkillLibrary(tmp_path / "skills")

    # 1. Draft recipe refused.
    with pytest.raises(UnsafeRecipeError, match="status='draft'"):
        lib.save(recipe)

    # 2. Fewer than 5 canary records -> rejected and refused.
    _, fetch_fn = _catalog_fetcher()
    undersized, report_short = verify_recipe_canary(
        recipe,
        _five_canary_records()[:3],
        fetch_fn=fetch_fn,  # type: ignore[arg-type]
    )
    assert report_short.passed is False
    assert "insufficient_canary_records" in report_short.verdict_reason
    assert undersized.status == "rejected"
    with pytest.raises(UnsafeRecipeError):
        lib.save(undersized)

    # 3. Value mismatch in canary -> rejected and refused.
    bad_expected = list(_five_canary_records())
    bad_expected[2] = CanaryRecord("r3", "Cedar Ridge Plumbing", "OH", expected_value="WRONG-VAL")
    mismatched, report_mismatch = verify_recipe_canary(
        recipe,
        bad_expected,
        fetch_fn=fetch_fn,  # type: ignore[arg-type]
    )
    assert report_mismatch.passed is False
    assert report_mismatch.mismatch_count == 1
    assert mismatched.status == "rejected"
    with pytest.raises(UnsafeRecipeError):
        lib.save(mismatched)


def test_canary_fails_when_captcha_blocks_any_record(tmp_path: Path) -> None:
    recipe = compile_xhr_recipe(_sample_xhr(), field_key="license_number")
    _, base_fetch = _catalog_fetcher()

    def _flaky_fetch(url: str, method: str, headers: dict[str, str]) -> HttpResponse:
        if "Summit" in url:
            return HttpResponse(
                status_code=200,
                body_text="<div>Please complete the captcha (hcaptcha)</div>",
                url=url,
            )
        return base_fetch(url, method, headers)  # type: ignore[operator]

    rejected, report = verify_recipe_canary(recipe, _five_canary_records(), fetch_fn=_flaky_fetch)
    assert report.passed is False
    assert report.blocked_count == 1
    assert rejected.status == "rejected"
    with pytest.raises(UnsafeRecipeError):
        RecipeSkillLibrary(tmp_path).save(rejected)


def test_skill_library_rejects_tampered_disk_recipe(tmp_path: Path) -> None:
    lib = RecipeSkillLibrary(tmp_path / "skills")
    lib.base_dir.mkdir(parents=True, exist_ok=True)
    tampered_path = lib.base_dir / "tampered_recipe.json"
    tampered_path.write_text(
        json.dumps(
            {
                "recipe_id": "tampered_recipe",
                "name": "Tampered",
                "field_key": "license_number",
                "endpoint_url_template": "https://api.public.example/search",
                "records_path": "$.results",
                "entity_name_path": "name",
                "value_path": "license_number",
                "quote_template": "{name}: {license_number}",
                "status": "verified",
                "canary_report": None,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(UnsafeRecipeError, match="integrity check"):
        lib.get("tampered_recipe")
