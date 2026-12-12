"""First-class sub-accounts: balance-bearing products, currencies, or pockets under one account.

Sub-accounts are validated and resolved strictly from structured facts and explicit assignments;
filenames are never inspected.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

_SUBACCOUNT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_KIND_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_CCY_RE = re.compile(r"^[A-Z]{3}$")

RESERVED_SUBACCOUNT_IDS: frozenset[str] = frozenset({"none", "shared", "all", "unreadable"})
SUBACCOUNT_REF_TYPES: tuple[str, ...] = ("account_number", "iban", "feed_account", "card", "mask", "name")
_MATCHABLE_REF_TYPES: frozenset[str] = frozenset({"account_number", "iban", "feed_account", "card"})
_STRIP_DASH_SPACE_REF_TYPES: frozenset[str] = frozenset({"account_number", "iban", "card", "mask"})
_SUFFIX_MATCHABLE_REF_TYPES: frozenset[str] = frozenset({"account_number", "iban", "card"})
SUBACCOUNT_STATUSES: tuple[str, ...] = ("active", "closed")
SUBACCOUNT_ASSIGNMENT_SOURCES: tuple[str, ...] = ("manual", "decoder")
SUBACCOUNT_CADENCES: tuple[str, ...] = ("monthly", "quarterly", "annual", "on_demand")
SUBACCOUNT_EVIDENCE_MODES: tuple[str, ...] = ("official", "export")

MAX_SUBACCOUNTS = 64
MAX_SUBACCOUNT_REFS = 8
MAX_LABEL_LEN = 60
MAX_REF_VALUE_LEN = 64
_MIN_MASK_DIGITS = 4
_MAX_MASK_DIGITS = 8
_MIN_REL_SUFFIX_DIGITS = 6

_SUBACCOUNT_KEYS = frozenset(
    {
        "subaccount_id",
        "label",
        "kind",
        "currency",
        "refs",
        "status",
        "cadence",
        "lag_months",
        "evidence_mode",
        "quiet_evidence",
        "artifact_ids",
    }
)
_REF_KEYS = frozenset({"type", "value"})


def _clean_str(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _strip_ref_value(value: str) -> str:
    return re.sub(r"[\s\-/.]+", "", value)


def _normalize_ref(raw: Any, subaccount_id: str) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise ValueError(f"each ref for {subaccount_id} must be an object")
    unknown = sorted(set(raw) - _REF_KEYS)
    if unknown:
        raise ValueError(f"unknown ref field(s) for {subaccount_id}: {', '.join(unknown)}")
    ref_type = _clean_str(raw.get("type")).lower()
    if ref_type not in SUBACCOUNT_REF_TYPES:
        raise ValueError(f"invalid ref type for {subaccount_id}: {raw.get('type')!r}")
    value = _clean_str(raw.get("value"))
    if ref_type in _STRIP_DASH_SPACE_REF_TYPES:
        value = _strip_ref_value(value).upper()
    if not value:
        raise ValueError(f"empty ref value for {subaccount_id}")
    if ref_type == "mask":
        if not (value.isascii() and value.isdigit() and _MIN_MASK_DIGITS <= len(value) <= _MAX_MASK_DIGITS):
            raise ValueError(
                f"mask ref for {subaccount_id} must be {_MIN_MASK_DIGITS}-{_MAX_MASK_DIGITS} ASCII digits: "
                f"{raw.get('value')!r}"
            )
    if len(value) > MAX_REF_VALUE_LEN:
        raise ValueError(f"ref value for {subaccount_id} exceeds {MAX_REF_VALUE_LEN} chars")
    return {"type": ref_type, "value": value}


def normalize_subaccounts(raw: Any) -> list[dict[str, Any]]:
    """Validate and normalise a sub-account list; raise ValueError on anything malformed."""
    if raw in (None, ""):
        return []
    if not isinstance(raw, list):
        raise ValueError("subaccounts must be a list")
    if len(raw) > MAX_SUBACCOUNTS:
        raise ValueError(f"at most {MAX_SUBACCOUNTS} subaccounts per account")

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("each subaccount must be an object")
        unknown = sorted(set(item) - _SUBACCOUNT_KEYS)
        if unknown:
            raise ValueError(f"unknown subaccount field(s): {', '.join(unknown)}")

        sub_id = _clean_str(item.get("subaccount_id")).lower()
        if not _SUBACCOUNT_ID_RE.fullmatch(sub_id) or sub_id in RESERVED_SUBACCOUNT_IDS:
            raise ValueError(f"invalid subaccount_id: {item.get('subaccount_id')!r}")
        if sub_id in seen:
            raise ValueError(f"duplicate subaccount_id: {sub_id}")
        seen.add(sub_id)

        label = _clean_str(item.get("label"))
        if len(label) > MAX_LABEL_LEN:
            raise ValueError(f"label for {sub_id} exceeds {MAX_LABEL_LEN} chars")

        kind = _clean_str(item.get("kind")).lower()
        if kind and not _KIND_RE.fullmatch(kind):
            raise ValueError(f"invalid kind for {sub_id}: {item.get('kind')!r}")

        currency = _clean_str(item.get("currency")).upper()
        if currency and not _CCY_RE.fullmatch(currency):
            raise ValueError(f"invalid currency for {sub_id}: {item.get('currency')!r}")

        status = _clean_str(item.get("status")).lower() or "active"
        if status not in SUBACCOUNT_STATUSES:
            raise ValueError(f"invalid status for {sub_id}: {item.get('status')!r}")

        raw_refs = item.get("refs")
        if raw_refs is None:
            raw_refs = []
        if not isinstance(raw_refs, list):
            raise ValueError(f"refs for {sub_id} must be a list")
        if len(raw_refs) > MAX_SUBACCOUNT_REFS:
            raise ValueError(f"at most {MAX_SUBACCOUNT_REFS} refs per subaccount ({sub_id})")

        refs: list[dict[str, str]] = []
        seen_refs: set[tuple[str, str]] = set()
        for r in raw_refs:
            norm_ref = _normalize_ref(r, sub_id)
            key = (norm_ref["type"], norm_ref["value"])
            if key not in seen_refs:
                seen_refs.add(key)
                refs.append(norm_ref)

        entry: dict[str, Any] = {
            "subaccount_id": sub_id,
            "label": label,
            "kind": kind,
            "currency": currency,
            "refs": refs,
            "status": status,
        }

        if item.get("cadence") not in (None, ""):
            cadence = _clean_str(item.get("cadence")).lower()
            if cadence not in SUBACCOUNT_CADENCES:
                raise ValueError(f"invalid cadence for {sub_id}: {item.get('cadence')!r}")
            entry["cadence"] = cadence

        if item.get("lag_months") is not None:
            lag_raw = item.get("lag_months")
            if isinstance(lag_raw, bool) or not isinstance(lag_raw, int) or lag_raw < 0 or lag_raw > 24:
                raise ValueError(f"invalid lag_months for {sub_id}: {lag_raw!r}")
            entry["lag_months"] = lag_raw

        if item.get("evidence_mode") not in (None, ""):
            ev_mode = _clean_str(item.get("evidence_mode")).lower()
            if ev_mode not in SUBACCOUNT_EVIDENCE_MODES:
                raise ValueError(f"invalid evidence_mode for {sub_id}: {item.get('evidence_mode')!r}")
            entry["evidence_mode"] = ev_mode

        if item.get("quiet_evidence") is not None:
            qe = item.get("quiet_evidence")
            if not isinstance(qe, dict):
                raise ValueError(f"quiet_evidence for {sub_id} must be an object")
            if qe:
                entry["quiet_evidence"] = dict(qe)

        if item.get("artifact_ids") is not None:
            raw_aids = item.get("artifact_ids")
            if not isinstance(raw_aids, list):
                raise ValueError(f"artifact_ids for {sub_id} must be a list")
            deduped_aids: list[str] = []
            seen_aids: set[str] = set()
            for raw_aid in raw_aids:
                aid = _clean_str(raw_aid)
                if aid and aid not in seen_aids:
                    seen_aids.add(aid)
                    deduped_aids.append(aid)
            if deduped_aids:
                entry["artifact_ids"] = deduped_aids

        out.append(entry)
    return out


def _ref_matches(ref: Mapping[str, Any], candidate: str, *, allowed_types: frozenset[str]) -> bool:
    ref_type = str(ref.get("type") or "").strip().lower()
    if ref_type not in allowed_types:
        return False
    ref_val = str(ref.get("value") or "")
    if ref_type in _STRIP_DASH_SPACE_REF_TYPES:
        left, right = _strip_ref_value(candidate).upper(), _strip_ref_value(ref_val).upper()
    else:
        left, right = candidate.strip(), ref_val.strip()
    return bool(left) and bool(right) and left == right


def _ref_matches_mask(ref: Mapping[str, Any], mask_digits: str) -> bool:
    """Match a digits-only mask (>=4 digits) against a mask ref or account_number/iban/card suffix."""
    if not (mask_digits.isascii() and mask_digits.isdigit() and len(mask_digits) >= _MIN_MASK_DIGITS):
        return False
    ref_type = str(ref.get("type") or "").strip().lower()
    ref_val = _strip_ref_value(str(ref.get("value") or "")).upper()
    if not ref_val:
        return False
    if ref_type == "mask":
        return ref_val == mask_digits or mask_digits.endswith(ref_val)
    if ref_type in _SUFFIX_MATCHABLE_REF_TYPES:
        return ref_val.endswith(mask_digits)
    return False


def _cand_matches_mask_ref(ref: Mapping[str, Any], candidate: str) -> bool:
    """Match a full account_number/iban/card candidate against a sub-account's mask ref."""
    ref_type = str(ref.get("type") or "").strip().lower()
    if ref_type != "mask":
        return False
    ref_val = _strip_ref_value(str(ref.get("value") or ""))
    cand_val = _strip_ref_value(candidate)
    if not (ref_val.isascii() and ref_val.isdigit() and len(ref_val) >= _MIN_MASK_DIGITS):
        return False
    return bool(cand_val) and cand_val.endswith(ref_val)


_HUB_TO_PRODUCT: dict[str, str] = {
    "personal": "current",
    "current": "current",
    "general investment": "invest",
    "general-investment": "invest",
    "invest": "invest",
    "investments": "invest",
    "savings": "savings",
    "crypto": "crypto",
    "fiduciary": "fiduciary",
    "card": "card",
    "loan": "loan",
    "term deposit": "term-deposit",
    "term-deposit": "term-deposit",
    "term_deposit": "term-deposit",
}
_EXACT_KIND_PRODUCTS: frozenset[str] = frozenset(
    {"current", "savings", "invest", "crypto", "fiduciary", "card", "loan", "term-deposit"}
)


def _normalize_product_slug(raw: Any) -> str:
    product = _clean_str(raw).lower()
    if not product:
        return ""
    mapped = _HUB_TO_PRODUCT.get(re.sub(r"[\s_]+", " ", product).strip())
    if mapped is not None:
        return mapped
    return product.replace("_", "-")


def _prov_value(prov: Mapping[str, Any] | None, key: str) -> str:
    if not isinstance(prov, Mapping):
        return ""
    meta = prov.get("meta") if isinstance(prov.get("meta"), Mapping) else {}
    for source in (prov, meta):
        value = source.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def subaccount_facts(
    provenance: Mapping[str, Any] | None,
    parent_provenance: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Extract structured facts for sub-account resolution, with per-field parent fallback.

    Used only for ``place_document`` / ``resolve_subaccounts``; never expose reference,
    product, or scope fields in consumer-facing ``facts``.
    """

    def pick(key: str) -> str:
        return _prov_value(provenance, key) or _prov_value(parent_provenance, key)

    currency = pick("currency").upper()
    product = pick("product").lower()
    scope = (pick("scope") or pick("placement_scope")).lower()
    rel = pick("rel")
    account_number = pick("account_number")
    iban = pick("iban")
    feed_account = pick("feed_account")
    card = pick("card")
    mask = pick("mask")
    account_ref = pick("account_ref")

    kind_raw = pick("kind").lower()
    if product:
        # Collectors may slug the portal hub into ``product`` ("general-investment") or use underscores ("term_deposit").
        product = _normalize_product_slug(product)
    else:
        hub_raw = re.sub(r"[\s_]+", " ", pick("hub").lower()).strip()
        kind_slug = kind_raw.replace("_", "-")
        if hub_raw in _HUB_TO_PRODUCT:
            product = _HUB_TO_PRODUCT[hub_raw]
        elif kind_slug in _EXACT_KIND_PRODUCTS:
            product = kind_slug

    if not scope:
        source_raw = pick("source").lower()
        channel_raw = pick("channel").lower()
        family_raw = pick("artifact_family").lower()
        capture_id = pick("capture_id")
        if (
            source_raw == "synci"
            or bool(capture_id)
            or channel_raw == "synci"
            or family_raw == "synci_capture"
        ):
            scope = "account"
        else:
            has_specific_ref = bool(
                account_number or iban or feed_account or card or mask or account_ref or rel or currency
            )
            doc_type_raw = pick("doc_type").lower()
            artifact_id_raw = pick("artifact_id").lower()
            if not has_specific_ref and (
                family_raw == "tax"
                or doc_type_raw == "tax"
                or kind_raw == "tax"
                or "consolidated" in kind_raw
                or "consolidated" in doc_type_raw
                or "consolidated" in artifact_id_raw
            ):
                scope = "account"

    return {
        "currency": currency,
        "product": product,
        "scope": scope,
        "rel": rel,
        "account_number": account_number,
        "iban": iban,
        "feed_account": feed_account,
        "card": card,
        "mask": mask,
        "account_ref": account_ref,
    }


def match_subaccount_refs(
    subaccounts: Iterable[Mapping[str, Any]],
    facts: Mapping[str, Any] | None,
) -> set[str]:
    """Return every sub-account (any status) whose refs match an account reference in ``facts``.

    One element is a unique ref match; more than one requires narrowing by (kind, currency).
    """
    if not isinstance(facts, Mapping):
        return set()
    sub_list = list(subaccounts or ())
    typed_fact_refs: list[tuple[str, frozenset[str], bool]] = []
    for fact_key, ref_types, allow_mask_ref in (
        ("account_number", frozenset({"account_number"}), True),
        ("iban", frozenset({"iban"}), True),
        ("feed_account", frozenset({"feed_account"}), False),
        ("card", frozenset({"card"}), True),
        ("account_ref", _MATCHABLE_REF_TYPES, True),
        ("rel", _MATCHABLE_REF_TYPES, False),
    ):
        cand = _clean_str(facts.get(fact_key))
        if cand:
            typed_fact_refs.append((cand, ref_types, allow_mask_ref))

    matched: set[str] = set()
    for cand, allowed_types, allow_mask_ref in typed_fact_refs:
        for sub in sub_list:
            for ref in sub.get("refs") or ():
                if not isinstance(ref, Mapping):
                    continue
                if _ref_matches(ref, cand, allowed_types=allowed_types) or (
                    allow_mask_ref and _cand_matches_mask_ref(ref, cand)
                ):
                    matched.add(str(sub["subaccount_id"]))
                    break

    mask_raw = _strip_ref_value(_clean_str(facts.get("mask")))
    if mask_raw.isascii() and mask_raw.isdigit() and len(mask_raw) >= _MIN_MASK_DIGITS:
        for sub in sub_list:
            for ref in sub.get("refs") or ():
                if isinstance(ref, Mapping) and _ref_matches_mask(ref, mask_raw):
                    matched.add(str(sub["subaccount_id"]))
                    break

    rel_digits = _strip_ref_value(_clean_str(facts.get("rel")))
    if rel_digits.isascii() and rel_digits.isdigit() and len(rel_digits) >= _MIN_REL_SUFFIX_DIGITS:
        for sub in sub_list:
            for ref in sub.get("refs") or ():
                if isinstance(ref, Mapping) and _ref_matches_mask(ref, rel_digits):
                    matched.add(str(sub["subaccount_id"]))
                    break

    return matched


def _narrow_ref_candidates(
    candidates: list[Mapping[str, Any]],
    *,
    product: str,
    currency: str,
    scope: str,
) -> list[str]:
    """Narrow a >1 ref-matched candidate set by (kind, currency) or kind alone for scope=='multi'.

    Never narrows by bare currency without product; if narrowing produces 0 matches
    (contradictory facts), returns [] so the caller stops without falling through.
    """
    if product and currency:
        narrowed = [
            s
            for s in candidates
            if _clean_str(s.get("kind")).lower() == product
            and _clean_str(s.get("currency")).upper() == currency
        ]
        if len(narrowed) == 1 or (len(narrowed) > 1 and scope == "multi"):
            return sorted({str(s["subaccount_id"]) for s in narrowed})
        return []
    if product and not currency and scope == "multi":
        narrowed = [s for s in candidates if _clean_str(s.get("kind")).lower() == product]
        if narrowed:
            return sorted({str(s["subaccount_id"]) for s in narrowed})
        return []
    if product and not currency:
        narrowed = [s for s in candidates if _clean_str(s.get("kind")).lower() == product]
        if len(narrowed) == 1:
            return [str(narrowed[0]["subaccount_id"])]
        return []
    return []


def place_document(
    subaccounts: Iterable[Mapping[str, Any]],
    facts: Mapping[str, Any] | None,
    explicit: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Unified narrowing resolver placing one document onto sub-accounts, the whole account, or none.

    Precedence:
      1. Explicit manual assignment (``document_subaccounts``) filtered to existing IDs.
      2. Per-file ``scope == "account"`` -> whole account (``subaccount_ids: []``, ``scope: "account"``).
      3. Typed ref (``iban``, ``account_number``, ``feed_account``, ``card``) or ``mask`` match
         (plus legacy ``rel`` >= 6 digits against ``mask`` or number/IBAN/card suffix).
         If >1 sub-account matches the ref (e.g. shared IBAN), narrow THAT candidate set by
         ``(kind, currency)`` (and ``kind`` alone if ``scope == "multi"`` and ``currency == ""``).
         If narrowing yields 0 matches (contradictory facts), stop and return unassigned
         (``scope: "none"``) — NEVER fall through to bare currency.
      4. Unique active ``(kind, currency)`` — or all active of ``kind`` when ``scope == "multi"``
         and ``currency == ""``, or all active of ``(kind, currency)`` when ``scope == "multi"``
         and ``currency`` is set. When ``product`` is absent (or only kind-less active sub-accounts
         exist for that currency), falls back to unique active ``currency``.
      5. Unassigned (``scope: "none"``).

    Never inspects filenames and never auto-creates sub-accounts.
    """
    sub_list = list(subaccounts or ())
    facts_map: Mapping[str, Any] = facts if isinstance(facts, Mapping) else {}
    fact_scope = _clean_str(facts_map.get("scope")).lower()

    if not sub_list:
        if fact_scope == "account":
            return {"subaccount_ids": [], "scope": "account", "via": "scope"}
        return {"subaccount_ids": [], "scope": "none", "via": None}

    existing = {str(s["subaccount_id"]) for s in sub_list if s.get("subaccount_id")}

    # 1. Explicit manual assignment.
    explicit_clean: list[str] = []
    seen_explicit: set[str] = set()
    for raw_id in explicit or ():
        sub_id = _clean_str(raw_id).lower()
        if sub_id and sub_id not in seen_explicit:
            seen_explicit.add(sub_id)
            explicit_clean.append(sub_id)
    if explicit_clean:
        kept = [sub_id for sub_id in explicit_clean if sub_id in existing]
        if kept:
            return {"subaccount_ids": kept, "scope": "subaccounts", "via": "explicit"}
        return {"subaccount_ids": [], "scope": "none", "via": None}

    # 2. Per-file scope == "account".
    if fact_scope == "account":
        return {"subaccount_ids": [], "scope": "account", "via": "scope"}

    if not facts_map:
        return {"subaccount_ids": [], "scope": "none", "via": None}

    fact_product = _normalize_product_slug(facts_map.get("product"))
    fact_ccy = _clean_str(facts_map.get("currency")).upper()

    # 3. Typed ref / mask / legacy rel >=6 digits match (checks all statuses, including closed).
    matched_ids = match_subaccount_refs(sub_list, facts_map)
    if len(matched_ids) == 1:
        matched_id = next(iter(matched_ids))
        matched_sub = next((s for s in sub_list if str(s.get("subaccount_id")) == matched_id), None)
        if matched_sub is not None:
            sub_kind = _normalize_product_slug(matched_sub.get("kind"))
            sub_ccy = _clean_str(matched_sub.get("currency")).upper()
            if fact_product and sub_kind and sub_kind != fact_product:
                # Contradictory product on a ref/mask match stops here — fail closed.
                return {"subaccount_ids": [], "scope": "none", "via": None}
            if fact_product and fact_ccy and sub_ccy and sub_ccy != fact_ccy:
                # Structured product + currency contradiction (e.g. multi-currency extraction row) fails closed.
                return {"subaccount_ids": [], "scope": "none", "via": None}
        return {"subaccount_ids": [matched_id], "scope": "subaccounts", "via": "ref"}
    if len(matched_ids) > 1:
        candidates = [s for s in sub_list if str(s.get("subaccount_id")) in matched_ids]
        narrowed = _narrow_ref_candidates(
            candidates,
            product=fact_product,
            currency=fact_ccy,
            scope=fact_scope,
        )
        if narrowed:
            return {"subaccount_ids": narrowed, "scope": "subaccounts", "via": "ref"}
        # Critical narrowing rule: contradictory or still-ambiguous ref match stops here —
        # NEVER fall through to bare currency and pick an unrelated sub-account.
        return {"subaccount_ids": [], "scope": "none", "via": None}

    # 4. Active (kind, currency) / scope=="multi" / unique currency.
    active = [s for s in sub_list if _clean_str(s.get("status") or "active").lower() == "active"]
    if not active:
        return {"subaccount_ids": [], "scope": "none", "via": None}

    if fact_product:
        by_kind = [s for s in active if _clean_str(s.get("kind")).lower() == fact_product]
        if by_kind:
            if fact_ccy:
                by_kind_ccy = [s for s in by_kind if _clean_str(s.get("currency")).upper() == fact_ccy]
                if len(by_kind_ccy) == 1 or (len(by_kind_ccy) > 1 and fact_scope in ("", "multi")):
                    return {
                        "subaccount_ids": sorted({str(s["subaccount_id"]) for s in by_kind_ccy}),
                        "scope": "subaccounts",
                        "via": "product",
                    }
                if not by_kind_ccy and len(by_kind) == 1 and not _clean_str(by_kind[0].get("currency")):
                    return {
                        "subaccount_ids": [str(by_kind[0]["subaccount_id"])],
                        "scope": "subaccounts",
                        "via": "product",
                    }
                return {"subaccount_ids": [], "scope": "none", "via": None}
            if len(by_kind) == 1 or (len(by_kind) > 1 and fact_scope in ("", "multi")):
                return {
                    "subaccount_ids": sorted({str(s["subaccount_id"]) for s in by_kind}),
                    "scope": "subaccounts",
                    "via": "product",
                }
            return {"subaccount_ids": [], "scope": "none", "via": None}
        # No active sub-account declares this kind. Only fall back to bare currency if every
        # matching-currency active sub-account has a blank kind (legacy kind-less sub-accounts).
        if fact_ccy:
            by_ccy = [s for s in active if _clean_str(s.get("currency")).upper() == fact_ccy]
            if len(by_ccy) == 1 and not _clean_str(by_ccy[0].get("kind")):
                return {
                    "subaccount_ids": [str(by_ccy[0]["subaccount_id"])],
                    "scope": "subaccounts",
                    "via": "currency",
                }
        return {"subaccount_ids": [], "scope": "none", "via": None}

    if fact_ccy:
        by_ccy = [s for s in active if _clean_str(s.get("currency")).upper() == fact_ccy]
        if len(by_ccy) == 1:
            return {
                "subaccount_ids": [str(by_ccy[0]["subaccount_id"])],
                "scope": "subaccounts",
                "via": "currency",
            }

    # 5. Unassigned.
    return {"subaccount_ids": [], "scope": "none", "via": None}


def resolve_subaccounts(
    subaccounts: Iterable[Mapping[str, Any]],
    facts: Mapping[str, Any] | None,
    explicit: Iterable[str] | None = None,
) -> list[str]:
    """Resolve a document to zero, one, or more sub-account IDs (thin wrapper over ``place_document``)."""
    return place_document(subaccounts, facts, explicit)["subaccount_ids"]


def mask_subaccount_refs(
    subaccount: Mapping[str, Any],
    *,
    peers: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a copy of a sub-account dict with account_number/iban/card ref values masked to last 4 chars.

    When ``peers`` is provided, distinct ref values that collide on their last 4 chars extend minimally
    (keeping at least 1 leading char masked) so operator CLI/UI output never displays ambiguous masks.
    """
    peer_values: set[str] = set()
    if peers is not None:
        for peer in (*peers, subaccount):
            if not isinstance(peer, Mapping):
                continue
            for pref in peer.get("refs") or ():
                if not isinstance(pref, Mapping):
                    continue
                if str(pref.get("type") or "") in _STRIP_DASH_SPACE_REF_TYPES:
                    pval = str(pref.get("value") or "")
                    if pval:
                        peer_values.add(pval)

    masked_refs: list[dict[str, str]] = []
    for ref in subaccount.get("refs") or ():
        if not isinstance(ref, Mapping):
            continue
        ref_type = str(ref.get("type") or "")
        value = str(ref.get("value") or "")
        if ref_type in _STRIP_DASH_SPACE_REF_TYPES:
            tail = value[-4:]
            colliding = [pv for pv in peer_values if pv != value and pv.endswith(tail)]
            if colliding and len(value) > 4:
                for width in range(5, len(value)):
                    cand = value[-width:]
                    if all(not pv.endswith(cand) for pv in colliding):
                        tail = cand
                        break
            value = tail
        masked_refs.append({"type": ref_type, "value": value})
    out: dict[str, Any] = {
        "subaccount_id": str(subaccount.get("subaccount_id") or ""),
        "label": str(subaccount.get("label") or ""),
        "kind": str(subaccount.get("kind") or ""),
        "currency": str(subaccount.get("currency") or ""),
        "refs": masked_refs,
        "status": str(subaccount.get("status") or "active"),
    }
    for opt_key in ("cadence", "lag_months", "evidence_mode", "quiet_evidence", "artifact_ids"):
        if opt_key in subaccount and subaccount[opt_key] not in (None, "", {}, []):
            val = subaccount[opt_key]
            out[opt_key] = list(val) if isinstance(val, list) else val
    return out


def suggest_subaccounts(
    subaccounts: Iterable[Mapping[str, Any]],
    extractions: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    """Propose sub-accounts for the accounts extractions state that no declared sub-account takes.

    Each account an extraction states (currency, IBAN, number, feed account, product) is placed with
    the same resolver the library reads with. One that lands on exactly one sub-account needs nothing;
    one that lands on several is reported as ambiguous (never resolved by a guess); one that lands on
    none becomes a proposal carrying its typed refs. Proposals with the same facts are merged. Nothing
    is applied: the result is the input of ``subaccounts --set`` (declared + proposed).
    """
    declared = normalize_subaccounts([{k: v for k, v in s.items() if k in _SUBACCOUNT_KEYS}
                                      for s in subaccounts or ()])
    taken = {s["subaccount_id"] for s in declared}
    proposals: dict[tuple[str, ...], dict[str, Any]] = {}
    ambiguous: dict[tuple[str, ...], dict[str, Any]] = {}
    placed = 0
    for payload in extractions or ():
        for acc in payload.get("accounts") or ():
            facts = {
                "iban": _clean_str(acc.get("iban")),
                "account_number": _clean_str(acc.get("number")),
                "feed_account": _clean_str(acc.get("feed_account")),
                "product": _clean_str(acc.get("product")).lower(),
                "currency": _clean_str(acc.get("currency")).upper(),
            }
            key = tuple(facts[k] for k in ("iban", "account_number", "feed_account", "product", "currency"))
            result = place_document(declared, facts)
            ids = result["subaccount_ids"]
            if len(ids) == 1:
                placed += 1
                continue
            if len(ids) > 1:
                ambiguous.setdefault(key, {"facts": facts, "matches": sorted(ids), "statements": 0})["statements"] += 1
                continue
            if key in proposals:
                proposals[key]["statements"] += 1
                continue
            kind = facts["product"].replace("_", "-") if _KIND_RE.fullmatch(facts["product"].replace("_", "-")) else ""
            tail = (facts["account_number"] or facts["iban"] or facts["feed_account"])[-4:].lower()
            base = "-".join(p for p in (kind or "account", facts["currency"].lower()) if p)
            sub_id = base if base not in taken else f"{base}-{tail}" if tail else base
            n = 2
            while sub_id in taken:
                sub_id, n = f"{base}-{n}", n + 1
            taken.add(sub_id)
            refs = [{"type": t, "value": facts[f]} for t, f in (("iban", "iban"), ("account_number", "account_number"),
                                                                ("feed_account", "feed_account")) if facts[f]]
            proposals[key] = {
                "subaccount": normalize_subaccounts([{"subaccount_id": sub_id, "label": "",
                                                      "kind": kind, "currency": facts["currency"], "refs": refs}])[0],
                "statements": 1,
            }
    return {
        "placed": placed,
        "ambiguous": list(ambiguous.values()),
        "proposals": [{"statements": p["statements"], **p["subaccount"]} for p in proposals.values()],
        "subaccounts": declared + [p["subaccount"] for p in proposals.values()],
    }
