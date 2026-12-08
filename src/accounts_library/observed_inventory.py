"""Actor-scoped read-only portal inventory summary from observed collector runs."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from accounts_library.catalog import AccountsCatalog
from accounts_library.coverage_timeline import (
    document_evidence_class,
    resolve_account_routing_artifacts,
)
from accounts_library.store import (
    DEFAULT_LEDGER_ID,
    LibraryStore,
    document_month_span,
    iter_month_keys,
)
from accounts_library.subaccounts import match_subaccount_refs

_YM_RE = re.compile(r"(20\d{2})[-/](0[1-9]|1[0-2])")
_PORTAL_PLACEHOLDER_REFS = frozenset({"investor", "brokerage", "all", "default", "primary", "personal"})


def _normalize_ym(raw: str | None) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    m = _YM_RE.search(s)
    if not m:
        return ""
    return f"{m.group(1)}-{m.group(2)}"


def _extract_last4(raw: str | None) -> str:
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    return digits[-4:] if len(digits) >= 4 else ""


def _match_subaccount_ids_for_ref(subaccounts: list[dict[str, Any]], obs_ref: str) -> set[str]:
    clean_ref = str(obs_ref or "").strip()
    if not clean_ref or not subaccounts:
        return set()
    ref_last4 = _extract_last4(clean_ref)
    candidates: dict[str, Any] = {"account_ref": clean_ref}
    if ref_last4:
        candidates["mask"] = ref_last4
    return set(match_subaccount_refs(subaccounts, candidates))


def _account_matches_observed_ref(
    acct: Mapping[str, Any],
    subaccounts: list[dict[str, Any]],
    obs_ref: str,
) -> bool:
    clean_ref = str(obs_ref or "").strip()
    if not clean_ref:
        return False
    if _match_subaccount_ids_for_ref(subaccounts, clean_ref):
        return True
    ref_lower = clean_ref.lower()
    ref_last4 = _extract_last4(clean_ref)
    aid = str(acct.get("account_id") or "").strip()
    if aid:
        if aid.lower() == ref_lower:
            return True
        if ref_last4 and _extract_last4(aid) == ref_last4:
            return True
    return False


def _catalog_known_artifacts(prov_entry: Mapping[str, Any] | None) -> tuple[set[str], set[str]]:
    """Return ``(all_known_ids, default_ids)`` from a stored ``provider_catalog`` entry."""
    if not isinstance(prov_entry, Mapping):
        return set(), set()
    known: set[str] = set()
    defaults: set[str] = set()
    for aid in prov_entry.get("default_artifacts") or ():
        s = str(aid or "").strip()
        if s:
            known.add(s)
            defaults.add(s)
    for key in ("opt_in_artifacts", "archive_artifacts"):
        for aid in prov_entry.get(key) or ():
            s = str(aid or "").strip()
            if s:
                known.add(s)
    for art in prov_entry.get("artifacts") or ():
        if isinstance(art, Mapping):
            s = str(art.get("id") or "").strip()
            if s:
                known.add(s)
                if art.get("default"):
                    defaults.add(s)
    return known, defaults


def _doc_month_keys(doc: Mapping[str, Any]) -> list[str]:
    span = document_month_span(
        doc.get("period_start"),
        doc.get("period_end"),
        doc.get("period_label"),
    )
    if span is not None:
        return list(iter_month_keys(span[0], span[1]))
    ym = (
        _normalize_ym(doc.get("period_end"))
        or _normalize_ym(doc.get("period_start"))
        or _normalize_ym(doc.get("period_label"))
    )
    return [ym] if ym else []


def _is_inventory_evidence_doc(
    doc: Mapping[str, Any],
    *,
    capabilities: Mapping[str, Any] | None = None,
) -> bool:
    role = str(doc.get("accounting_role") or "").strip().lower()
    if role == "skip":
        return False
    doc_art = str(doc.get("artifact_id") or "").strip()
    if doc_art:
        channel = str(doc.get("channel") or "").strip().lower()
        family = str(doc.get("artifact_family") or "").strip().lower()
        mime = str(doc.get("source_mime") or "").strip().lower()
        fname = str(doc.get("filename") or "").strip().lower()
        if channel == "synci" or family in ("synci_capture", "screenshot", "note"):
            return False
        return not (mime in ("application/zip", "application/x-zip-compressed") or fname.endswith(".zip"))
    return document_evidence_class(doc, capabilities=capabilities) in ("official", "export")


def build_observed_provider_panel(
    store: LibraryStore,
    catalog: AccountsCatalog | None = None,
    *,
    ledger_id: str = DEFAULT_LEDGER_ID,
    actor: str,
    provider_catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Compute read-only actor-scoped observed inventory summaries per provider.

    Strict actor isolation:
    - Reads only ``observed_portal_providers`` / ``observed_portal_artifacts`` rows keyed to ``actor``.
    - Compares only against accounts and archived documents visible to ``actor`` in ``ledger_id``.
    - Never exposes another person's private accounts, documents, or portal observations.
    """
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    observed_rows = store.list_observed_portal(ledger_id=clean_ledger, actor=actor)
    if not observed_rows:
        return []

    prov_cat = dict(provider_catalog) if provider_catalog is not None else store.get_provider_catalog()

    # Load only accounts visible to this actor in this ledger.
    try:
        visible_accounts = store.list_accounts(actor, ledger_id=clean_ledger)
    except PermissionError:
        return []

    accounts_by_provider: dict[str, list[dict[str, Any]]] = {}
    visible_account_ids: set[str] = set()
    for acct in visible_accounts:
        aid = str(acct.get("account_id") or "").strip()
        if not aid:
            continue
        visible_account_ids.add(aid)
        prov = str(acct.get("provider") or "").strip().lower()
        if not prov and catalog is not None:
            cat_acct = catalog.get(aid)
            if cat_acct is not None:
                prov = str(cat_acct.provider or "").strip().lower()
        if prov:
            accounts_by_provider.setdefault(prov, []).append(acct)

    visible_subs = (
        store.list_account_subaccounts(ledger_id=clean_ledger, account_ids=visible_account_ids)
        if visible_account_ids
        else {}
    )
    routing_arts_by_acct = store.list_account_routing_artifacts(actor, ledger_id=clean_ledger)

    panels: list[dict[str, Any]] = []
    for obs in observed_rows:
        provider = str(obs.get("provider") or "").strip().lower()
        if not provider:
            continue
        prov_accounts = accounts_by_provider.get(provider, [])
        prov_entry = prov_cat.get(provider)
        known_catalog_arts, default_catalog_arts = _catalog_known_artifacts(prov_entry)

        # 1. Unmapped accounts: observed portal accounts not matching any actor-visible account/subaccount
        unmapped_accounts: list[dict[str, str]] = []
        for oa in obs.get("accounts") or ():
            if not isinstance(oa, Mapping):
                continue
            ref = str(oa.get("ref") or "").strip()
            if not ref:
                continue
            if prov_accounts and ref.lower() in _PORTAL_PLACEHOLDER_REFS:
                continue
            matched = any(
                _account_matches_observed_ref(
                    acct,
                    visible_subs.get(str(acct.get("account_id") or ""), []),
                    ref,
                )
                for acct in prov_accounts
            )
            if not matched:
                entry: dict[str, str] = {"ref": ref}
                for field in ("kind", "currency", "owner_hint"):
                    if oa.get(field):
                        entry[field] = str(oa[field])
                unmapped_accounts.append(entry)

        # 2. Untracked doc types: observed artifacts not tracked by actor's provider accounts + unrecognized
        tracked_artifacts: set[str] = set()
        has_default_account = False
        for acct in prov_accounts:
            aid = str(acct.get("account_id") or "")
            explicit_routing = resolve_account_routing_artifacts(
                provider,
                routing_arts_by_acct.get(aid, ()),
                capabilities=prov_entry,
            ) or []
            subs_for_acct = visible_subs.get(aid, ())
            sub_arts: list[str] = []
            any_sub_inherits_default = False
            for sub in subs_for_acct:
                s_list = [str(sa or "").strip() for sa in (sub.get("artifact_ids") or ()) if str(sa or "").strip()]
                if s_list:
                    sub_arts.extend(s_list)
                else:
                    any_sub_inherits_default = True
            if explicit_routing or sub_arts:
                tracked_artifacts.update(explicit_routing)
                tracked_artifacts.update(sub_arts)
                if not explicit_routing and any_sub_inherits_default:
                    has_default_account = True
            else:
                has_default_account = True
        if has_default_account:
            tracked_artifacts.update(default_catalog_arts)

        obs_artifacts = obs.get("artifacts") if isinstance(obs.get("artifacts"), Mapping) else {}
        untracked_doc_types: list[dict[str, Any]] = []
        unknown_catalog_artifacts: list[str] = []
        for art_id, art_info in sorted(obs_artifacts.items()):
            if not isinstance(art_info, Mapping):
                continue
            item_count = int(art_info.get("item_count") or len(art_info.get("items") or ()))
            if art_id not in tracked_artifacts:
                untracked_doc_types.append(
                    {
                        "artifact_id": art_id,
                        "item_count": item_count,
                        "source": "observed_artifact",
                    }
                )
            if known_catalog_arts and art_id not in known_catalog_arts:
                unknown_catalog_artifacts.append(art_id)

        unrecognized_map = obs.get("unrecognized") if isinstance(obs.get("unrecognized"), Mapping) else {}
        for cat, cnt in sorted(unrecognized_map.items()):
            try:
                c_int = int(cnt)
            except (TypeError, ValueError):
                continue
            if c_int > 0:
                untracked_doc_types.append(
                    {
                        "artifact_id": str(cat),
                        "item_count": c_int,
                        "source": "unrecognized",
                    }
                )

        # 3. Listed-not-on-file: observed items whose (artifact_id, period[, subaccount]) is not archived for actor
        # Each archived entry is (doc_art_id, ym, placement_scope, frozenset(subaccount_ids))
        archived_docs_by_acct: dict[str, list[tuple[str, str, str, frozenset[str]]]] = {}
        all_art_periods: set[tuple[str, str]] = set()
        all_untyped_periods: set[str] = set()
        for acct in prov_accounts:
            aid = str(acct.get("account_id") or "")
            if not aid:
                continue
            acct_entries: list[tuple[str, str, str, frozenset[str]]] = []
            for doc in store.list_account_period_documents(actor, aid, ledger_id=clean_ledger):
                if not _is_inventory_evidence_doc(doc, capabilities=prov_entry):
                    continue
                months = _doc_month_keys(doc)
                if not months:
                    continue
                doc_art = str(doc.get("artifact_id") or "").strip()
                p_scope = str(doc.get("placement_scope") or "").strip().lower()
                doc_sub_ids = frozenset(
                    str(s).strip() for s in (doc.get("subaccount_ids") or ()) if str(s).strip()
                )
                for ym in months:
                    acct_entries.append((doc_art, ym, p_scope, doc_sub_ids))
                    if doc_art:
                        all_art_periods.add((doc_art, ym))
                    else:
                        all_untyped_periods.add(ym)
            archived_docs_by_acct[aid] = acct_entries

        missing_buckets: dict[tuple[str, str, str], int] = {}
        for art_id, art_info in sorted(obs_artifacts.items()):
            if not isinstance(art_info, Mapping):
                continue
            for it in art_info.get("items") or ():
                if not isinstance(it, Mapping):
                    continue
                ym = _normalize_ym(it.get("period"))
                if not ym:
                    continue
                acc_ref = str(it.get("account_ref") or "").strip()
                if acc_ref and acc_ref.lower() not in _PORTAL_PLACEHOLDER_REFS:
                    on_file = False
                    for acct in prov_accounts:
                        aid = str(acct.get("account_id") or "")
                        subs = visible_subs.get(aid, [])
                        matched_subs = _match_subaccount_ids_for_ref(subs, acc_ref)
                        if not matched_subs and not _account_matches_observed_ref(acct, [], acc_ref):
                            continue
                        matched_sub_set = set(matched_subs)
                        for doc_art, doc_ym, p_scope, doc_sub_ids in archived_docs_by_acct.get(aid, ()):
                            if doc_ym != ym:
                                continue
                            if doc_art and doc_art != art_id:
                                continue
                            if subs and matched_sub_set:
                                if p_scope != "account" and not (doc_sub_ids & matched_sub_set):
                                    continue
                            on_file = True
                            break
                        if on_file:
                            break
                else:
                    on_file = (art_id, ym) in all_art_periods or ym in all_untyped_periods
                if not on_file:
                    bucket_key = (art_id, ym, acc_ref)
                    missing_buckets[bucket_key] = missing_buckets.get(bucket_key, 0) + 1

        listed_not_on_file_total = sum(missing_buckets.values())
        listed_not_on_file = [
            {
                "artifact_id": art_id,
                "period": ym,
                "account_ref": acc_ref,
                "count": cnt,
            }
            for (art_id, ym, acc_ref), cnt in sorted(
                missing_buckets.items(), key=lambda kv: (kv[0][1], kv[0][0], kv[0][2]), reverse=True
            )[:50]
        ]

        # 4. Pending confirmations
        pending_confirmations = [
            dict(c)
            for c in (obs.get("confirmations") or ())
            if isinstance(c, Mapping) and str(c.get("outcome") or "").strip().lower() != "cleared"
        ]

        # 5. Stale-map flag (provider-level OR any per-artifact incomplete)
        stale_map_reasons: list[str] = []
        if unrecognized_map:
            stale_map_reasons.append("unrecognized_categories")
        has_inventory_signal = bool(
            obs.get("accounts")
            or obs_artifacts
            or (isinstance(obs.get("window"), Mapping) and (obs["window"].get("from") or obs["window"].get("to")))
        )
        any_art_incomplete = any(
            isinstance(v, Mapping) and not v.get("complete") for v in obs_artifacts.values()
        )
        if has_inventory_signal and (not obs.get("complete") or any_art_incomplete):
            stale_map_reasons.append("incomplete_observation")
        if unknown_catalog_artifacts:
            stale_map_reasons.append("unknown_artifact_id")
        if unmapped_accounts:
            stale_map_reasons.append("unmapped_accounts")

        display_name = str((prov_entry or {}).get("display_name") or provider)
        panels.append(
            {
                "provider": provider,
                "display_name": display_name,
                "observed_at": str(obs.get("observed_at") or ""),
                "runner": str(obs.get("runner") or ""),
                "run_id": str(obs.get("run_id") or ""),
                "window": dict(obs.get("window") or {}),
                "complete": bool(obs.get("complete")) and not any_art_incomplete,
                "observed_account_count": len(obs.get("accounts") or ()),
                "observed_artifact_count": len(obs_artifacts),
                "unmapped_accounts": unmapped_accounts,
                "untracked_doc_types": untracked_doc_types,
                "listed_not_on_file_count": listed_not_on_file_total,
                "listed_not_on_file": listed_not_on_file,
                "pending_confirmations": pending_confirmations,
                "stale_map": bool(stale_map_reasons),
                "stale_map_reasons": stale_map_reasons,
            }
        )
    return panels
