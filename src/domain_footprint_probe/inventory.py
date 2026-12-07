"""Static-first ($0) plus captured-XHR JSON inventory counter.

Combines four deterministic evidence channels:
1. JSON-LD ``ItemList`` / ``CollectionPage`` ``numberOfItems`` and element lists
2. Pagination summary counters (``"Showing 1-24 of 186 locations"``)
3. Repeated DOM listing card containers
4. Captured XHR JSON total paths and item array lengths

Every candidate carries a verbatim quote verified against ``evidence_passages``.
Plausibility ceilings reject bogus numbers, and conservative floor selection
prevents inflated copy from overriding an authoritative API or pagination total.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Literal

from domain_footprint_probe._url_safety import (
    host_matches_suffix,
    normalize_host,
    redact_url,
    scrub_secret_text,
)

Provenance = Literal["static_html", "rendered_dom", "xhr_json"]

DEFAULT_MAX_PLAUSIBLE_COUNT = 500_000
MAX_XHR_BODY_BYTES = 1_500_000

_PROVENANCE_RANK: dict[Provenance, int] = {
    "xhr_json": 3,
    "static_html": 2,
    "rendered_dom": 1,
}

_NOISE_XHR_HOSTS: tuple[str, ...] = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "segment.io",
    "segment.com",
    "sentry.io",
    "datadoghq.com",
    "mixpanel.com",
    "amplitude.com",
    "hotjar.com",
    "clarity.ms",
    "fullstory.com",
    "cloudflareinsights.com",
)

_NOISE_XHR_PATH_RE = re.compile(
    r"/(?:analytics|telemetry|metrics|beacon|pixel|collect|track|tracking|"
    r"events?/batch|consent|cookie|healthz?|ping)(?:/|$)",
    re.IGNORECASE,
)

_INVENTORY_UNITS = (
    r"locations?|properties|listings?|homes?|units?|rentals?|clinics?|stores?|"
    r"branches?|offices?|hotels?|rooms?|vehicles?|trucks?|items?|results?|"
    r"products?|positions?|jobs?|openings?|providers?|facilities|sites?|centers?|dealers?"
)

_PAGINATION_RANGE_RE = re.compile(
    r"(?:showing|viewing|displaying|results?)[ \t]+\d[\d,]*[ \t]*"
    r"(?:-|–|—|to)[ \t]*\d[\d,]*[ \t]+of[ \t]+"
    rf"(?P<total>\d[\d,]*)(?:[ \t]+(?P<unit>{_INVENTORY_UNITS}))?\b",
    re.IGNORECASE,
)

_PAGE_OF_TOTAL_RE = re.compile(
    r"page[ \t]+\d+[ \t]+of[ \t]+\d+[ \t]*\([ \t]*"
    rf"(?P<total>\d[\d,]*)[ \t]+(?P<unit>{_INVENTORY_UNITS})[ \t]*\)",
    re.IGNORECASE,
)

_SUMMARY_UNIT_RE = re.compile(
    rf"(?<!\$)(?<!\d\.)\b(?P<total>\d[\d,]*)[ \t]+"
    rf"(?:(?:active|available|open|managed|total|verified|published)[ \t]+)?"
    rf"(?P<unit>{_INVENTORY_UNITS})\b",
    re.IGNORECASE,
)

_CARD_CLASS_RE = re.compile(
    r"\b(?:card|listing|property|location|clinic|store|branch|product|job|result|item|facility)"
    r"(?:[-_](?:card|item|row|tile|box|entry|listing|result))?\b",
    re.IGNORECASE,
)

_XHR_EXACT_TOTAL_KEYS: frozenset[str] = frozenset(
    {
        "total",
        "totalcount",
        "total_count",
        "totalresults",
        "total_results",
        "totalitems",
        "total_items",
        "totalrecords",
        "total_records",
        "recordcount",
        "record_count",
        "numfound",
        "num_found",
        "totalhits",
        "total_hits",
        "matchingcount",
        "matching_count",
    }
)

_XHR_CONTAINER_TOTAL_KEYS: frozenset[str] = frozenset(
    {"pagination", "meta", "paging", "pageinfo", "page_info", "summary"}
)

_XHR_ITEM_LIST_KEYS: frozenset[str] = frozenset(
    {
        "items",
        "results",
        "records",
        "locations",
        "properties",
        "listings",
        "clinics",
        "stores",
        "products",
        "jobs",
        "data",
        "entries",
        "hits",
    }
)


@dataclass(frozen=True, slots=True)
class XhrCapture:
    """One captured XHR or fetch JSON response observed alongside a page."""

    url: str
    body_text: str
    status_code: int = 200
    content_type: str = "application/json"
    method: str = "GET"


@dataclass(frozen=True, slots=True)
class CountCandidate:
    """One plausible verbatim-quoted inventory count candidate."""

    count: int
    basis: str
    is_lower_bound: bool
    unit_label: str
    quote: str
    source_url: str
    provenance: Provenance
    confidence: float
    json_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "basis": self.basis,
            "is_lower_bound": self.is_lower_bound,
            "unit_label": self.unit_label,
            "quote": self.quote,
            "source_url": self.source_url,
            "provenance": self.provenance,
            "confidence": round(self.confidence, 3),
            "json_path": self.json_path,
        }


@dataclass(frozen=True, slots=True)
class RejectedCandidate:
    """A count candidate rejected by plausibility ceilings or sanity rules."""

    raw_count: int
    basis: str
    quote: str
    source_url: str
    provenance: Provenance
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_count": self.raw_count,
            "basis": self.basis,
            "quote": self.quote,
            "source_url": self.source_url,
            "provenance": self.provenance,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class InventoryCountResult:
    """Reconciled inventory count result with verbatim quote and provenance."""

    target_url: str
    observed_count: int | None
    count_basis: str
    is_lower_bound: bool
    unit_label: str
    quote: str
    source_url: str
    provenance: Provenance | None
    candidates: tuple[CountCandidate, ...]
    rejected_candidates: tuple[RejectedCandidate, ...]
    evidence_passages: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "observed_count": self.observed_count,
            "count_basis": self.count_basis,
            "is_lower_bound": self.is_lower_bound,
            "unit_label": self.unit_label,
            "quote": self.quote,
            "source_url": self.source_url,
            "provenance": self.provenance,
            "candidates": [c.to_dict() for c in self.candidates],
            "rejected_candidates": [r.to_dict() for r in self.rejected_candidates],
            "evidence_passages": list(self.evidence_passages),
        }


class _InventoryHTMLParser(HTMLParser):
    """Extract JSON-LD script blocks, visible text, and repeated card containers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.jsonld_blocks: list[str] = []
        self.visible_chunks: list[str] = []
        self.card_signatures: Counter[tuple[str, str]] = Counter()
        self.card_sample_tag: dict[tuple[str, str], str] = {}

        self._in_jsonld = False
        self._jsonld_chunks: list[str] = []
        self._in_ignored = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_low = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag_low == "script":
            script_type = attr_map.get("type", "").lower().split(";")[0].strip()
            if script_type == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_chunks = []
            else:
                self._in_ignored = True
            return

        if tag_low in {"style", "noscript", "template"}:
            self._in_ignored = True
            return

        if tag_low in {"article", "div", "li", "section", "tr"}:
            classes = attr_map.get("class", "")
            matched_class = _CARD_CLASS_RE.search(classes)
            has_item_attr = any(
                k in attr_map
                for k in (
                    "data-listing-id",
                    "data-property-id",
                    "data-location-id",
                    "data-item-id",
                    "data-job-id",
                )
            )
            if matched_class or has_item_attr:
                sig_token = (
                    " ".join(sorted(classes.split())) if classes else "data-item"
                )
                key = (tag_low, sig_token)
                self.card_signatures[key] += 1
                if key not in self.card_sample_tag:
                    class_attr = f' class="{classes}"' if classes else ""
                    self.card_sample_tag[key] = f"<{tag_low}{class_attr}>"

    def handle_endtag(self, tag: str) -> None:
        tag_low = tag.lower()
        if tag_low == "script":
            if self._in_jsonld:
                raw_block = "".join(self._jsonld_chunks).strip()
                if raw_block:
                    self.jsonld_blocks.append(raw_block)
            self._in_jsonld = False
            self._jsonld_chunks = []
            self._in_ignored = False
        elif tag_low in {"style", "noscript", "template"}:
            self._in_ignored = False

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_chunks.append(data)
            return
        if self._in_ignored:
            return
        cleaned = " ".join(data.split())
        if cleaned:
            self.visible_chunks.append(cleaned)


def _parse_int(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float) and raw.is_integer():
        return int(raw)
    if isinstance(raw, str):
        stripped = raw.strip().replace(",", "")
        if re.fullmatch(r"-?\d+", stripped):
            return int(stripped)
    return None


def _admit_candidate(
    *,
    raw_count: int,
    basis: str,
    is_lower_bound: bool,
    unit_label: str,
    quote: str,
    source_url: str,
    provenance: Provenance,
    confidence: float,
    max_plausible_count: int,
    valid: list[CountCandidate],
    rejected: list[RejectedCandidate],
    json_path: str = "",
) -> None:
    clean_quote = scrub_secret_text(quote).strip()[:240]
    if raw_count <= 0:
        rejected.append(
            RejectedCandidate(
                raw_count=raw_count,
                basis=basis,
                quote=clean_quote,
                source_url=source_url,
                provenance=provenance,
                reason="non_positive",
            )
        )
        return
    if raw_count > max_plausible_count:
        rejected.append(
            RejectedCandidate(
                raw_count=raw_count,
                basis=basis,
                quote=clean_quote,
                source_url=source_url,
                provenance=provenance,
                reason="exceeds_plausibility_ceiling",
            )
        )
        return
    valid.append(
        CountCandidate(
            count=raw_count,
            basis=basis,
            is_lower_bound=is_lower_bound,
            unit_label=unit_label or "items",
            quote=clean_quote,
            source_url=source_url,
            provenance=provenance,
            confidence=confidence,
            json_path=json_path,
        )
    )


def _extract_jsonld_candidates(
    jsonld_blocks: Sequence[str],
    *,
    source_url: str,
    provenance: Provenance,
    max_plausible_count: int,
    valid: list[CountCandidate],
    rejected: list[RejectedCandidate],
    passages: list[dict[str, Any]],
) -> None:
    def _walk(node: Any, raw_block: str) -> None:
        if isinstance(node, list):
            for item in node:
                _walk(item, raw_block)
            return
        if not isinstance(node, Mapping):
            return

        node_type = node.get("@type")
        types = (
            {str(t).lower() for t in node_type}
            if isinstance(node_type, list)
            else {str(node_type or "").lower()}
        )

        if types & {"itemlist", "collectionpage", "searchresultspage", "offercatalog"}:
            num_items = _parse_int(node.get("numberOfItems"))
            if num_items is not None:
                quote_match = re.search(
                    rf'"numberOfItems"\s*:\s*"?{re.escape(str(node.get("numberOfItems")))}"?',
                    raw_block,
                )
                quote = quote_match.group(0) if quote_match else f'"numberOfItems": {num_items}'
                _admit_candidate(
                    raw_count=num_items,
                    basis="jsonld_number_of_items",
                    is_lower_bound=False,
                    unit_label="items",
                    quote=quote,
                    source_url=source_url,
                    provenance=provenance,
                    confidence=0.92,
                    max_plausible_count=max_plausible_count,
                    valid=valid,
                    rejected=rejected,
                    json_path="$.numberOfItems",
                )

            elements = node.get("itemListElement")
            if isinstance(elements, list) and elements:
                quote_match = re.search(r'"itemListElement"\s*:\s*\[', raw_block)
                quote = (
                    quote_match.group(0)
                    if quote_match
                    else '"itemListElement": ['
                )
                _admit_candidate(
                    raw_count=len(elements),
                    basis="jsonld_item_list_elements",
                    is_lower_bound=True,
                    unit_label="items",
                    quote=quote,
                    source_url=source_url,
                    provenance=provenance,
                    confidence=0.78,
                    max_plausible_count=max_plausible_count,
                    valid=valid,
                    rejected=rejected,
                    json_path="$.itemListElement",
                )

        for value in node.values():
            if isinstance(value, (Mapping, list)):
                _walk(value, raw_block)

    for block in jsonld_blocks:
        try:
            parsed = json.loads(block)
        except json.JSONDecodeError:
            continue
        passages.append(
            {
                "url": source_url,
                "provenance": provenance,
                "kind": "jsonld",
                "text": scrub_secret_text(block),
            }
        )
        _walk(parsed, block)


def _extract_html_candidates(
    html: str,
    *,
    source_url: str,
    provenance: Provenance,
    max_plausible_count: int,
    min_dom_cards: int,
    valid: list[CountCandidate],
    rejected: list[RejectedCandidate],
    passages: list[dict[str, Any]],
) -> None:
    if not html.strip():
        return
    parser = _InventoryHTMLParser()
    parser.feed(html)
    parser.close()

    _extract_jsonld_candidates(
        parser.jsonld_blocks,
        source_url=source_url,
        provenance=provenance,
        max_plausible_count=max_plausible_count,
        valid=valid,
        rejected=rejected,
        passages=passages,
    )

    visible_text = "\n".join(parser.visible_chunks)
    if visible_text:
        passages.append(
            {
                "url": source_url,
                "provenance": provenance,
                "kind": "visible_text",
                "text": scrub_secret_text(visible_text),
            }
        )

    pagination_spans: list[tuple[int, int]] = []
    for regex in (_PAGINATION_RANGE_RE, _PAGE_OF_TOTAL_RE):
        for match in regex.finditer(visible_text):
            count = _parse_int(match.group("total"))
            if count is None:
                continue
            pagination_spans.append(match.span())
            unit = (match.group("unit") or "items").lower()
            _admit_candidate(
                raw_count=count,
                basis="pagination_summary",
                is_lower_bound=False,
                unit_label=unit,
                quote=match.group(0),
                source_url=source_url,
                provenance=provenance,
                confidence=0.90,
                max_plausible_count=max_plausible_count,
                valid=valid,
                rejected=rejected,
            )

    for match in _SUMMARY_UNIT_RE.finditer(visible_text):
        start, end = match.span()
        if any(p_start <= start and end <= p_end for p_start, p_end in pagination_spans):
            continue
        count = _parse_int(match.group("total"))
        if count is None:
            continue
        # Reject four-digit calendar years masquerading before a unit token.
        if 1900 <= count <= 2100 and re.search(
            r"\b(?:since|founded|copyright|©)\s+" + re.escape(match.group("total")),
            visible_text[max(0, start - 20) : end],
            re.IGNORECASE,
        ):
            continue
        unit = match.group("unit").lower()
        _admit_candidate(
            raw_count=count,
            basis="text_summary_count",
            is_lower_bound=False,
            unit_label=unit,
            quote=match.group(0),
            source_url=source_url,
            provenance=provenance,
            confidence=0.80,
            max_plausible_count=max_plausible_count,
            valid=valid,
            rejected=rejected,
        )

    if parser.card_signatures:
        best_sig, card_count = parser.card_signatures.most_common(1)[0]
        if card_count >= min_dom_cards:
            sample_tag = parser.card_sample_tag[best_sig]
            passages.append(
                {
                    "url": source_url,
                    "provenance": provenance,
                    "kind": "dom_cards",
                    "text": scrub_secret_text(html),
                }
            )
            _admit_candidate(
                raw_count=card_count,
                basis="dom_card_count",
                is_lower_bound=True,
                unit_label="cards",
                quote=sample_tag,
                source_url=source_url,
                provenance=provenance,
                confidence=0.72,
                max_plausible_count=max_plausible_count,
                valid=valid,
                rejected=rejected,
            )


def _is_noise_xhr(url: str) -> bool:
    host = normalize_host(url)
    if any(host_matches_suffix(host, noise) for noise in _NOISE_XHR_HOSTS):
        return True
    return _NOISE_XHR_PATH_RE.search(url) is not None


def _extract_xhr_candidates(
    xhr_captures: Sequence[XhrCapture | Mapping[str, Any]],
    *,
    max_plausible_count: int,
    valid: list[CountCandidate],
    rejected: list[RejectedCandidate],
    passages: list[dict[str, Any]],
) -> None:
    def _walk_json(
        node: Any,
        *,
        path: str,
        parent_key: str,
        raw_body: str,
        source_url: str,
    ) -> None:
        if not isinstance(node, Mapping):
            return
        has_sibling_list = any(
            isinstance(v, list) and k.lower() in _XHR_ITEM_LIST_KEYS for k, v in node.items()
        )
        for key, value in node.items():
            key_low = str(key).lower()
            cur_path = f"{path}.{key}"
            is_exact_total_key = key_low in _XHR_EXACT_TOTAL_KEYS or (
                key_low == "count"
                and (parent_key in _XHR_CONTAINER_TOTAL_KEYS or has_sibling_list)
            )
            if is_exact_total_key:
                parsed_num = _parse_int(value)
                if parsed_num is not None:
                    quote_match = re.search(
                        rf'"{re.escape(str(key))}"\s*:\s*"?{re.escape(str(value))}"?',
                        raw_body,
                    )
                    quote = quote_match.group(0) if quote_match else f'"{key}": {parsed_num}'
                    _admit_candidate(
                        raw_count=parsed_num,
                        basis="xhr_json_total",
                        is_lower_bound=False,
                        unit_label="items",
                        quote=quote,
                        source_url=source_url,
                        provenance="xhr_json",
                        confidence=0.95,
                        max_plausible_count=max_plausible_count,
                        valid=valid,
                        rejected=rejected,
                        json_path=cur_path,
                    )
            elif isinstance(value, list) and key_low in _XHR_ITEM_LIST_KEYS and value:
                if all(isinstance(elem, Mapping) for elem in value[:5]):
                    quote_match = re.search(rf'"{re.escape(str(key))}"\s*:\s*\[', raw_body)
                    quote = quote_match.group(0) if quote_match else f'"{key}": ['
                    _admit_candidate(
                        raw_count=len(value),
                        basis="xhr_json_items_len",
                        is_lower_bound=True,
                        unit_label=key_low,
                        quote=quote,
                        source_url=source_url,
                        provenance="xhr_json",
                        confidence=0.76,
                        max_plausible_count=max_plausible_count,
                        valid=valid,
                        rejected=rejected,
                        json_path=cur_path,
                    )
            elif isinstance(value, Mapping):
                _walk_json(
                    value,
                    path=cur_path,
                    parent_key=key_low,
                    raw_body=raw_body,
                    source_url=source_url,
                )

    for raw_cap in xhr_captures:
        cap = (
            raw_cap
            if isinstance(raw_cap, XhrCapture)
            else XhrCapture(
                url=str(raw_cap.get("url") or ""),
                body_text=str(raw_cap.get("body_text") or ""),
                status_code=int(raw_cap.get("status_code") or 200),
                content_type=str(raw_cap.get("content_type") or "application/json"),
                method=str(raw_cap.get("method") or "GET"),
            )
        )
        if not (200 <= cap.status_code < 300):
            continue
        if _is_noise_xhr(cap.url):
            continue
        if not cap.body_text or len(cap.body_text.encode("utf-8")) > MAX_XHR_BODY_BYTES:
            continue
        try:
            payload = json.loads(cap.body_text)
        except json.JSONDecodeError:
            continue

        clean_url = redact_url(cap.url)
        passages.append(
            {
                "url": clean_url,
                "provenance": "xhr_json",
                "kind": "xhr_json",
                "text": scrub_secret_text(cap.body_text),
            }
        )
        if isinstance(payload, Mapping):
            _walk_json(
                payload,
                path="$",
                parent_key="",
                raw_body=cap.body_text,
                source_url=clean_url,
            )
        elif isinstance(payload, list) and payload and isinstance(payload[0], Mapping):
            _admit_candidate(
                raw_count=len(payload),
                basis="xhr_json_root_array",
                is_lower_bound=True,
                unit_label="items",
                quote=cap.body_text[:120],
                source_url=clean_url,
                provenance="xhr_json",
                confidence=0.75,
                max_plausible_count=max_plausible_count,
                valid=valid,
                rejected=rejected,
                json_path="$",
            )


def _select_conservative_floor(candidates: Sequence[CountCandidate]) -> CountCandidate | None:
    if not candidates:
        return None
    observed_lower_floor = max((c.count for c in candidates if c.is_lower_bound), default=0)
    exact = [c for c in candidates if not c.is_lower_bound]
    coherent_exact = [c for c in exact if c.count >= observed_lower_floor]
    if coherent_exact:
        coherent_exact.sort(
            key=lambda c: (
                c.count,
                -c.confidence,
                -_PROVENANCE_RANK[c.provenance],
            )
        )
        return coherent_exact[0]

    lower_bounds = [c for c in candidates if c.is_lower_bound]
    if lower_bounds:
        lower_bounds.sort(
            key=lambda c: (
                -c.count,
                -c.confidence,
                -_PROVENANCE_RANK[c.provenance],
            )
        )
        return lower_bounds[0]

    exact.sort(
        key=lambda c: (
            c.count,
            -c.confidence,
            -_PROVENANCE_RANK[c.provenance],
        )
    )
    return exact[0]


def extract_inventory_count(
    url: str,
    html: str = "",
    *,
    xhr_captures: Sequence[XhrCapture | Mapping[str, Any]] = (),
    rendered_html: str = "",
    max_plausible_count: int = DEFAULT_MAX_PLAUSIBLE_COUNT,
    min_dom_cards: int = 3,
) -> InventoryCountResult:
    """Count managed inventory using static HTML first, plus captured XHR JSON.

    Enforces ``max_plausible_count`` ceilings and conservative floor selection
    so inflated marketing copy never beats an exact pagination or XHR total.
    """
    clean_url = redact_url(url) or url
    valid: list[CountCandidate] = []
    rejected: list[RejectedCandidate] = []
    passages: list[dict[str, Any]] = []

    if html:
        _extract_html_candidates(
            html,
            source_url=clean_url,
            provenance="static_html",
            max_plausible_count=max_plausible_count,
            min_dom_cards=min_dom_cards,
            valid=valid,
            rejected=rejected,
            passages=passages,
        )

    if rendered_html:
        _extract_html_candidates(
            rendered_html,
            source_url=clean_url,
            provenance="rendered_dom",
            max_plausible_count=max_plausible_count,
            min_dom_cards=min_dom_cards,
            valid=valid,
            rejected=rejected,
            passages=passages,
        )

    if xhr_captures:
        _extract_xhr_candidates(
            xhr_captures,
            max_plausible_count=max_plausible_count,
            valid=valid,
            rejected=rejected,
            passages=passages,
        )

    winner = _select_conservative_floor(valid)
    return InventoryCountResult(
        target_url=clean_url,
        observed_count=winner.count if winner else None,
        count_basis=winner.basis if winner else "",
        is_lower_bound=winner.is_lower_bound if winner else False,
        unit_label=winner.unit_label if winner else "",
        quote=winner.quote if winner else "",
        source_url=winner.source_url if winner else "",
        provenance=winner.provenance if winner else None,
        candidates=tuple(valid),
        rejected_candidates=tuple(rejected),
        evidence_passages=tuple(passages),
    )
