---
name: ops-software-fingerprint
description: >
  Detect operational software across a target domain using deterministic HTML
  breadcrumbs, 1-hop portal redirects, and YAML signature packs without LLM
  guessing. Use when determining which booking, payments, scheduling, portal,
  ATS, CRM, commerce, or helpdesk tools a website runs in production.
license: MIT
compatibility: >
  Requires raw HTML pages (not stripped markdown) and the domain-footprint-probe
  Python package or CLI. Runs completely offline once HTML and optional redirect
  headers are captured.
metadata:
  version: "1.0.0"
  tool_budget: "8"
---

# Ops software fingerprint

Detect operational software from structural web breadcrumbs instead of marketing copy.

## Design

Separating the matching engine from the signature catalog keeps this skill portable across any industry:

1. This skill defines the deterministic capture and verification procedure.
2. YAML or JSON signature packs define which products and structural signals to check.
3. The `domain-footprint-probe` CLI executes the matcher with zero LLM calls and excludes bare prose mentions.

Do not hardcode a vendor list into agent prompts. Pass a YAML signature pack file or use the built-in generic pack.

## Inputs

| Input | Required | Notes |
| --- | --- | --- |
| `domain` | Yes | Canonical domain or homepage URL |
| `pages` | Yes | Raw HTML for homepage plus high-signal interior pages |
| `pack` | Optional | Path to a YAML or JSON signature pack (defaults to the bundled generic pack) |
| `categories` | Optional | Comma-separated subset such as `payments,scheduling,ats` |
| `redirects_json` | Optional | Captured HTTP 3xx, meta-refresh, or JS redirect targets for same-org portal paths |

## Procedure

1. Capture raw HTML, not markdown. Scripts, iframes, form actions, and data attributes live outside main article text. Start with the homepage (`https://{domain}/`), then fetch interior action pages such as `/book`, `/portal`, `/pay`, `/careers`, and `/support`.
2. Probe same-org portal links for 1-hop redirects (HTTP 3xx `Location`, `<meta http-equiv="refresh">`, or `window.location`) after SSRF URL validation.
3. Run the deterministic CLI matcher:

```bash
domain-footprint-probe fingerprint \
	--domain example.com \
	--html homepage.html --url https://example.com/ \
	--html book.html --url https://example.com/book \
	--pack signatures.yaml \
	--redirects-json redirects.json
```

4. Read `matches` and `rejected_prose_mentions` from the JSON output.
5. Report `not_found` when `matches` is empty. Do not infer software from blog posts, case studies, or industry priors.

## Evidence classes and confidence

| Evidence class | Mechanism | Typical confidence |
| --- | --- | --- |
| `explicit_host_redirect` | 1-hop portal redirect to an external provider host | 0.94 to 0.96 |
| `script_iframe_embed` | External `<script src>`, `<iframe src>`, or inline config URL | 0.90 to 0.94 |
| `form_action` | `<form action>` posting to a provider endpoint | 0.90 to 0.94 |
| `portal_link` | External `<a href>` or `<link href>` | 0.82 to 0.88 |
| `meta_or_widget_attr` | `<meta name="generator">` or `data-*` widget attributes | 0.70 to 0.80 |

## Signature pack schema

```yaml
pack_id: example-ops-pack
pack_version: "1.0.0"
products:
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
```

Supported signal kinds are `host`, `script_src`, `iframe_src`, `form_action`, `link_href`, `meta`, `data_attr`, and `inline_script`. Weights are `high` (3.0), `medium` (2.0), and `low` (1.0).

## Honesty rules

- Bare body text mentioning a product name is never a match. The matcher records prose-only sightings under `rejected_prose_mentions` for auditability.
- Strip or redact query-string tokens and bearer secrets before persisting quotes or URLs.
- Stop after scanning the homepage, one or two interior action pages, and at most four same-org portal redirect probes.
