# domain-footprint-probe

**Stop AI research pipelines from guessing operational software from blog prose, inflating inventory from marketing copy, executing unverified scraper code, or conflating homonym registry records.**

`domain-footprint-probe` runs on Python 3.11+ with `PyYAML` as its only runtime dependency. It combines a zero-LLM multi-page HTML and 1-hop redirect fingerprinter, a static-first and captured-XHR inventory counter, a zero-`eval` declarative recipe compiler guarded by a 5-record canary Skill Library, and SSRF-hardened quote-backed adapters for NPPES, SAM.gov, and FMCSA.

[![CI](https://github.com/MarkLernReBar/domain-footprint-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/domain-footprint-probe/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests: 57 passed](https://img.shields.io/badge/tests-57%20passed-brightgreen)
![Dependencies: PyYAML only](https://img.shields.io/badge/deps-PyYAML%20only-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

## Why standard approaches break

| Failure mode | What naive setups do | What domain-footprint-probe guarantees mechanically |
| --- | --- | --- |
| Blog prose mistaken for installed software | Feed stripped markdown into an LLM and ask which tools a company runs, turning comparison articles into false positives. | `fingerprint_domain` parses raw HTML tags separately from body text, scores only structural evidence (`explicit_host_redirect`, `script_iframe_embed`, `form_action`, `portal_link`, `meta_or_widget_attr`), resolves 1-hop portal redirects, and records bare prose hits under `rejected_prose_mentions` with zero score. |
| Inflated inventory counts from marketing banners | Ask a model to guess store or location counts from headline copy or count only page 1 cards as the full total. | `extract_inventory_count` extracts JSON-LD `ItemList`, pagination summaries, repeated DOM cards (tagged `is_lower_bound=True`), and captured XHR JSON totals, drops values above `max_plausible_count`, and selects the conservative coherent floor backed by a verbatim substring in `evidence_passages`. |
| Arbitrary scraper code generation and broken API recipes | Ask an LLM to emit Python scraper code and run `eval` or cache untested endpoints that fail on real accounts. | `compile_xhr_recipe` builds a declarative `PublicSourceRecipe` validated by `validate_safe_path` (no `eval`, no `exec`, no dunder segments, no `str.format`). `RecipeSkillLibrary.save` raises `UnsafeRecipeError` for any recipe that has not passed `verify_recipe_canary` on at least 5 records with zero mismatches, blocks, or errors. |
| Registry homonyms, blank sentinels, and SSRF leaks | Match public registries on loose substring names, mix `"--"` fields across records, or fetch unvalidated URLs with keys in query strings. | `NppesAdapter`, `SamGovAdapter`, and `FmcsaAdapter` enforce HTTPS, private-IP and IMDS blocking, and strict host allowlists via `validate_registry_url`. They match on exact IDs, normalized 10-digit phones, domains, or whole-token legal names plus US state, and verify every fact quote against the serialized JSON record. |

## Verify in 30 seconds

Run the offline proof demo, test suite, linter, and type checker with Python 3.11+ and zero API keys:

```bash
git clone https://github.com/MarkLernReBar/domain-footprint-probe.git
cd domain-footprint-probe
python3 -m pip install -e ".[dev]"

# Offline proof across all four modules (<200ms, zero network calls)
PYTHONPATH=src python3 examples/demo.py

# Full verification gates
pytest -q
ruff check src tests examples
mypy src
```

Captured output from `PYTHONPATH=src python3 examples/demo.py`:

```text
1. whole-domain operational software fingerprinting (0 LLM calls)
  ok    matched 4 tools: Calendly (script_iframe_embed), Greenhouse (explicit_host_redirect), Okta (explicit_host_redirect), Stripe (script_iframe_embed)
  ok    rejected 3 bare prose mentions: HubSpot, Salesforce, Zendesk
2. static-first + captured-XHR inventory counting
  ok    selected observed_count=186 (basis=xhr_json_total, provenance=xhr_json, is_lower_bound=False)
  ok    verbatim quote='"totalCount": 186' from https://api.northstar-clinics.example/v2/locations?page=1&api_key=[REDACTED]
3. zero-eval PublicSourceRecipe compiler + 5-record canary + Skill Library
  ok    canary passed=True (5/5 supported, 0 mismatches)
  ok    reused cached recipe at $0 -> value='CO-EL-88210' quote='Blue Mesa Electric Inc.: license_number=CO-EL-88210'
4. quote-backed US public registry matching (NPPES, FMCSA, SAM.gov)
  ok    NPPES NPI=1982736450 official='ELENA VASQUEZ' quote="number":"1982736450"
  ok    FMCSA USDOT=3489210 power_units=64 quote="totalPowerUnits":64
  ok    SAM.gov UEI=K7M2N9P4Q1R8 naics=621111 quote="ueiSAM":"K7M2N9P4Q1R8"

DEMO PASSED in 12.5ms: fingerprinting, inventory, zero-eval recipe canary, and registries
```

## Architecture

Each probe validates URLs at the boundary, separates structural data from untrusted text, and emits verbatim-quoted results.

```mermaid
flowchart LR
    HTML["Multi-page HTML + Redirects"] --> FP["fingerprint_domain<br/>YAML SignaturePack<br/>prose immunity"]
    HTML --> INV["extract_inventory_count<br/>JSON-LD + pagination + DOM cards"]
    XHR["Captured XHR JSON"] --> INV
    XHR --> COMP["compile_xhr_recipe<br/>safe dot-paths, zero eval"]
    COMP --> CANARY["verify_recipe_canary<br/>5-record gate"]
    CANARY -->|"passed"| LIB["RecipeSkillLibrary<br/>disk cache for $0 reuse"]
    CANARY -->|"failed"| REJ["UnsafeRecipeError<br/>blocked from cache"]
    REG["NPPES / SAM.gov / FMCSA"] --> MATCH["Strict Entity Match<br/>SSRF allowlist + verbatim quotes"]
```

### Operational software fingerprinting (`fingerprint.py`)

`fingerprint_domain` scans the homepage and interior pages against a `SignaturePack` loaded from YAML or Python dictionaries. The built-in pack covers 8 generic categories (`booking`, `payments`, `scheduling`, `portal`, `ats`, `crm`, `commerce`, and `helpdesk`).

- `extract_page_breadcrumbs` uses stdlib `HTMLParser` to capture `<script src>`, inline `<script>` endpoint URLs, `<iframe src>`, `<form action>`, external `<a href>` and `<link href>`, `<meta name="generator">`, and `data-*` widget attributes while dropping analytics and CDN noise hosts.
- `probe_portal_redirects` resolves 1-hop (and up to 2-hop same-organization to vendor) redirects across HTTP 3xx `Location` headers, `<meta http-equiv="refresh">`, and JavaScript `window.location` redirects after validating both start and destination URLs with `validate_public_url`.
- Bare visible body text never contributes to `FingerprintMatch` scores. Any signature name seen only in prose is logged in `rejected_prose_mentions` with `reason="prose_only_mention"`.
- Every persisted URL and quote passes through `redact_url` and `scrub_secret_text` so query-string API keys, bearer tokens, and JWTs become `[REDACTED]`.

### Static-first and captured-XHR inventory counting (`inventory.py`)

`extract_inventory_count` reconciles four deterministic channels without calling an LLM:

1. JSON-LD `ItemList`, `CollectionPage`, `SearchResultsPage`, and `OfferCatalog` blocks (`numberOfItems` as an exact total and `itemListElement` length as a lower bound).
2. Single-line pagination counters (`"Showing 1-24 of 186 locations"`, `"Page 1 of 10 (240 properties)"`) and explicit unit summaries with calendar-year filtering.
3. Repeated DOM card containers (`article`, `div`, `li`, `section`, `tr`) meeting `min_dom_cards`, always tagged `is_lower_bound=True`.
4. Captured XHR JSON total fields (`total`, `totalCount`, `total_results`, `pagination.total`, `meta.totalCount`) and record array lengths, ignoring non-2xx responses and analytics hosts.

Candidates below `1` or above `max_plausible_count` (default `500_000`) move to `rejected_candidates`. Among valid exact totals at or above the observed lower-bound card floor, the selector picks the conservative minimum so marketing headlines cannot override an API or pagination total.

### Zero-eval recipe compiler and 5-record canary (`recipe_compiler.py`)

`compile_xhr_recipe` inspects a captured `XhrSample` and generates a declarative `PublicSourceRecipe` with status `"draft"`:

- `validate_safe_path` accepts only `$` and dot-separated alphanumeric paths, rejecting private or dunder segments (`__class__`, `_secret`), brackets, and expressions.
- `render_safe_template` interpolates `{entity_name}` and `{state}` from a plain dictionary without `str.format`, `eval`, or `exec`.
- Disallowed request headers outside `SAFE_REQUEST_HEADERS` (such as `Authorization` and `Cookie`) are stripped during compilation and rejected on direct construction.
- `execute_recipe` enforces SSRF validation, detects CAPTCHA (`blocked_captcha`) and paywall (`blocked_paywall`) responses without bypassing them, and matches rows strictly by canonical domain or normalized legal name plus US state.
- `verify_recipe_canary` tests the recipe across at least 5 `CanaryRecord` items and marks it `"verified"` only when at least 3 are supported with zero blocks, zero errors, and zero expected-value mismatches.
- `RecipeSkillLibrary.save` refuses to persist any draft, rejected, or under-tested recipe, and `RecipeSkillLibrary.get` re-validates every schema invariant when loading cached recipes from disk.

### Quote-backed US public registry adapters (`registries.py`)

`NppesAdapter`, `SamGovAdapter`, and `FmcsaAdapter` run offline against captured JSON fixtures or online through an injectable fetcher:

- `validate_registry_url` enforces HTTPS, blocks loopback, private, link-local, IMDS (`169.254.169.254`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and credential-bearing URLs, and pins each adapter to its official federal hostname allowlist.
- `normalize_org_name` strips trailing legal suffixes (`LLC`, `L.L.C.`, `Inc.`, `Co.`, `P.C.`, `Professional Corporation`) only as whole trailing tokens so words like `Colorado`, `Coastal`, and `Co-Op` stay intact.
- `sanitize_registry_value` turns `"--"`, `"N/A"`, and `"null"` sentinels into empty strings before assembling contacts.
- `SamGovAdapter.lookup` sends any API key strictly in the `X-Api-Key` header and returns `status="not_checked"` with `reason="missing_api_key"` when no key or offline fetcher is provided.
- Every emitted `RegistryFact` and `RegistryContact` carries a verbatim JSON key-value quote verified as an exact substring of `raw_record_quote`.

### CLI and portable agent skill

Run any module from the command line:

```bash
domain-footprint-probe fingerprint --domain example.com --html home.html --url https://example.com/
domain-footprint-probe count-inventory --url https://example.com/locations --html locations.html --xhr-json xhr.json
domain-footprint-probe compile-recipe --sample-json sample.json --field-key license_number --canary-json canary.json --library-dir ./skills_cache
domain-footprint-probe demo
```

A vendor-free agent skill describing the deterministic fingerprinting procedure and YAML pack schema lives at [skills/ops-software-fingerprint/SKILL.md](skills/ops-software-fingerprint/SKILL.md).

### Layout

```text
src/domain_footprint_probe/
  py.typed               PEP 561 typed marker
  _url_safety.py         SSRF validation, host allowlists, secret URL redaction, root-domain grouping
  _entity_norm.py        US state, 10-digit NANP phone, sentinel, and whole-token org name normalizers
  fingerprint.py         SignaturePack, HTML breadcrumb parser, 1-hop redirect prober, prose immunity
  inventory.py           JSON-LD, pagination, DOM card, and XHR JSON counter with conservative floor
  recipe_compiler.py     zero-eval PublicSourceRecipe compiler, 5-record canary, RecipeSkillLibrary
  registries.py          NppesAdapter, SamGovAdapter, FmcsaAdapter with verbatim JSON quote checks
  cli.py                 domain-footprint-probe CLI (fingerprint, count-inventory, compile-recipe, demo)
skills/
  ops-software-fingerprint/SKILL.md  portable vendor-free agent skill
examples/
  demo.py                fast offline proof across all four modules
tests/                   57 offline behavioral tests across all modules and CLI commands
.github/workflows/ci.yml ruff, mypy, pytest, demo, and wheel build on Python 3.11 to 3.14
```

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 1. Honest perception, prospect intelligence, and grounded decisions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [openprospect](https://github.com/MarkLernReBar/openprospect) | Open-source, provider-agnostic B2B prospect research and enrichment plugin for Claude Code, Codex, Cursor, and Antigravity (8 skills, 10 MCP tools) |
| **domain-footprint-probe** (this repo) | Zero-LLM operational software fingerprinter, static-plus-XHR inventory counter, zero-eval recipe compiler, and public registry clients |
| [localcrawl](https://github.com/MarkLernReBar/localcrawl) | Self-hosted, SSRF-hardened Firecrawl-compatible API, CLI, Python SDK, and MCP server |
| [conformal-discovery-bandit](https://github.com/MarkLernReBar/conformal-discovery-bandit) | Cold-start conformal threshold calibrator, 4-channel SPRT discovery bandit, and ground-truth-free decision-drift ledger |
| [decision-spec](https://github.com/MarkLernReBar/decision-spec) | YAML decision compiler with selection over generation and conformal calibration |
| [evidence-web](https://github.com/MarkLernReBar/evidence-web) | SSRF DNS-pinned web fetch, HTTP 200 CAPTCHA guards, and CDP render checks |
| [quotebank](https://github.com/MarkLernReBar/quotebank) | Zero-AWS TypeScript HMAC search relays, R2 Page Bank, DO pacer, and 0ms quote verification |
| [fact-truth-spine](https://github.com/MarkLernReBar/fact-truth-spine) | Prompt-injection HTML sanitizer, exact-offset UUIDv5 fact spine, 6-stage eligibility DAG, and 9-dim supply safety |
| [mail-oracle](https://github.com/MarkLernReBar/mail-oracle) | Pure-Python RFC 1035 DNS topology, 4-tier email lattice, and zero-false-verified QA |
| [measured-osint-skills](https://github.com/MarkLernReBar/measured-osint-skills) | Holdout-measured OSINT agent skills with explicit refusal contracts |
| [mobile-intel-waterfall](https://github.com/MarkLernReBar/mobile-intel-waterfall) | 4-tier early-stop mobile discovery waterfall with cached Twilio Lookup validation |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->

## License

MIT. See [LICENSE](LICENSE).
