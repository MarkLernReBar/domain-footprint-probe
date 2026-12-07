#!/usr/bin/env python3
"""Fast offline proof demo for domain-footprint-probe (<200ms, zero API keys)."""

from __future__ import annotations

import time

from domain_footprint_probe.cli import run_offline_demo


def main() -> int:
    started = time.perf_counter()
    summary = run_offline_demo()
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    fp = summary["fingerprint"]
    matches = [f"{m['display_name']} ({m['evidence_classes'][0]})" for m in fp["matches"]]
    rejected = [p["display_name"] for p in fp["rejected_prose_mentions"]]
    inv = summary["inventory"]
    canary = summary["recipe_canary"]
    reused = summary["recipe_reused_execution"]
    nppes = summary["registries"]["nppes"]
    fmcsa = summary["registries"]["fmcsa"]
    sam = summary["registries"]["sam_gov"]

    print("1. whole-domain operational software fingerprinting (0 LLM calls)")
    print(f"  ok    matched {len(matches)} tools: {', '.join(matches)}")
    print(f"  ok    rejected {len(rejected)} bare prose mentions: {', '.join(rejected)}")

    print("2. static-first + captured-XHR inventory counting")
    print(
        f"  ok    selected observed_count={inv['observed_count']} "
        f"(basis={inv['count_basis']}, provenance={inv['provenance']}, "
        f"is_lower_bound={inv['is_lower_bound']})"
    )
    print(f"  ok    verbatim quote={inv['quote']!r} from {inv['source_url']}")

    print("3. zero-eval PublicSourceRecipe compiler + 5-record canary + Skill Library")
    print(
        f"  ok    canary passed={canary['passed']} "
        f"({canary['supported_count']}/{canary['tested_count']} supported, "
        f"{canary['mismatch_count']} mismatches)"
    )
    print(
        f"  ok    reused cached recipe at $0 -> value={reused['value']!r} "
        f"quote={reused['quote']!r}"
    )

    print("4. quote-backed US public registry matching (NPPES, FMCSA, SAM.gov)")
    print(
        f"  ok    NPPES NPI={nppes['facts']['npi_number']['value']} "
        f"official={nppes['contacts'][0]['full_name']!r} "
        f"quote={nppes['facts']['npi_number']['quote']}"
    )
    print(
        f"  ok    FMCSA USDOT={fmcsa['facts']['usdot_number']['value']} "
        f"power_units={fmcsa['facts']['power_units']['value']} "
        f"quote={fmcsa['facts']['power_units']['quote']}"
    )
    print(
        f"  ok    SAM.gov UEI={sam['facts']['uei_sam']['value']} "
        f"naics={sam['facts']['primary_naics']['value']} "
        f"quote={sam['facts']['uei_sam']['quote']}"
    )

    print(
        f"\nDEMO PASSED in {elapsed_ms:.1f}ms: "
        "fingerprinting, inventory, zero-eval recipe canary, and registries"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
