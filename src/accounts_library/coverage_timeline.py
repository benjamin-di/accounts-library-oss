"""Canonical server-side Period Coverage Model (accounts-library#40).

Pure evaluator over pre-loaded account metadata, provider catalog capabilities,
active documents, inactive/trashed document periods, actor-isolated sync states,
and coverage marks. Zero provider-name branches.

State lattice precedence (highest to lowest):
    on_file > beyond_lookback > waiting_for_confirmation > verified_empty > synci_only > missing
    (with pending/current for not-yet-due / open periods and outside for pre-open/closed/future).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from enum import StrEnum
from typing import Any, Literal

from accounts_library.periods import (
    NON_PERIODIC_CADENCES,
    PERIOD_END_TOLERANCE_DAYS,
    PERIODIC_CADENCES,
    document_months,
    due_on,
    empty_since,
    issues_regularly,
    iter_calendar_months,
    latest_due_period_end,
    month_end,
    parse_iso_date,
)
from accounts_library.policy import get_capture_policies

PRIVATE_FUND_BACKFILL_FLOOR = date(2010, 1, 1)
ROLLING_BACKFILL_DAYS = 1095
STANDARD_BACKFILL_DAYS = ROLLING_BACKFILL_DAYS

DocumentEvidenceClass = Literal["official", "export", "synci", "non_evidence"]

OFFICIAL_ARTIFACT_FAMILIES: frozenset[str] = frozenset(
    {"estatement", "credit_card_statement", "broker_report", "custody_report", "quarterly"}
)
EXPORT_ARTIFACT_FAMILIES: frozenset[str] = frozenset(
    {
        "estatement",
        "credit_card_statement",
        "broker_report",
        "custody_report",
        "quarterly",
        "transactions_csv",
        "csv",
        "holdings_csv",
        "nav_report",
    }
)
NON_EVIDENCE_FAMILIES: frozenset[str] = frozenset(
    {"screenshot", "note", "legal", "tax", "audit", "other", "archive"}
)
NON_COVERAGE_CATALOG_CATEGORIES: frozenset[str] = frozenset(
    {"holdings", "advice", "tax", "legal", "other"}
)
_LEGACY_MONTHLY_STATEMENT_FAMILIES = frozenset({"estatement", "broker_report", "credit_card_statement"})


@dataclass(frozen=True)
class ArtifactCapability:
    artifact_id: str
    period_mode: str = "listing"  # "listing" | "range" | "single_period"
    cadence: str = "monthly"
    max_lookback_days: int | None = None
    max_span_days: int | None = None
    content_addressed: bool = True
    archive: bool = False
    default: bool = True
    category: str = ""
    format: str = ""


def _positive_int_or_none(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        iv = int(val)
        return iv if iv > 0 else None
    except (TypeError, ValueError):
        return None


def resolve_known_artifact_ids(
    provider: str,
    *,
    capabilities: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    """Return all known artifact IDs for ``provider`` (standard + opt-in + archive) in declaration order."""
    clean_provider = (provider or "").strip().lower()
    policy = get_capture_policies().get(clean_provider)
    ordered: list[str] = []
    seen: set[str] = set()

    def _add(aid: str) -> None:
        clean = aid.strip()
        if clean and clean not in seen:
            seen.add(clean)
            ordered.append(clean)

    raw_arts = (capabilities or {}).get("artifacts")
    if not isinstance(raw_arts, list) or not raw_arts:
        raw_arts = list(policy.artifacts) if (policy is not None and policy.artifacts) else None
    if isinstance(raw_arts, list):
        for entry in raw_arts:
            if isinstance(entry, Mapping) and entry.get("id"):
                _add(str(entry["id"]))
    if policy is not None:
        for aid in (*policy.default_artifacts, *policy.opt_in_artifacts, *policy.archive_artifacts):
            _add(aid)
    return tuple(ordered)


def resolve_account_routing_artifacts(
    provider: str,
    routing_artifacts: Iterable[str],
    *,
    capabilities: Mapping[str, Any] | None = None,
) -> list[str] | None:
    """Filter account routing ``artifact`` values to known provider artifact IDs."""
    known_by_lower = {k.lower(): k for k in resolve_known_artifact_ids(provider, capabilities=capabilities)}
    if not known_by_lower:
        return None
    matched: list[str] = []
    seen: set[str] = set()
    for raw_aid in routing_artifacts:
        aid_norm = str(raw_aid or "").strip().lower()
        if aid_norm and aid_norm in known_by_lower and aid_norm not in seen:
            seen.add(aid_norm)
            matched.append(known_by_lower[aid_norm])
    return matched or None


def resolve_artifact_capabilities(
    provider: str,
    *,
    account_class: str = "other",
    acquisition_cadence: str = "monthly",
    capabilities: Mapping[str, Any] | None = None,
    mode: str = "standard",
    requested_artifacts: Iterable[str] | None = None,
) -> list[ArtifactCapability]:
    """Resolve normalized artifact capabilities from ``/capabilities`` with fallback to capture policies."""
    clean_provider = (provider or "").strip().lower()
    clean_mode = (mode or "standard").strip().lower()
    policy = get_capture_policies().get(clean_provider)
    fallback_cadence = (
        acquisition_cadence.strip().lower()
        if acquisition_cadence and acquisition_cadence.strip().lower() not in ("", "none")
        else (policy.default_cadence if policy is not None else "monthly")
    )
    default_period_mode = "listing"

    cap_by_id: dict[str, ArtifactCapability] = {}
    ordered_ids: list[str] = []

    raw_arts = (capabilities or {}).get("artifacts")
    if not isinstance(raw_arts, list) or not raw_arts:
        raw_arts = list(policy.artifacts) if (policy is not None and policy.artifacts) else None
    if isinstance(raw_arts, list):
        for entry in raw_arts:
            if not isinstance(entry, Mapping) or not entry.get("id"):
                continue
            aid = str(entry["id"]).strip()
            if not aid:
                continue
            is_archive = bool(entry.get("archive", False))
            if not is_archive and policy is not None and aid in policy.archive_artifacts:
                is_archive = True
            art_cadence = str(entry.get("cadence") or fallback_cadence).strip().lower() or fallback_cadence
            raw_pm = str(entry.get("period_mode") or "").strip().lower()
            if raw_pm in ("listing", "range", "single_period"):
                period_mode = raw_pm
            elif _positive_int_or_none(entry.get("max_span_days")) is not None:
                period_mode = "range"
            else:
                period_mode = default_period_mode
            cap = ArtifactCapability(
                artifact_id=aid,
                period_mode=period_mode,
                cadence=art_cadence,
                max_lookback_days=_positive_int_or_none(entry.get("max_lookback_days")),
                max_span_days=_positive_int_or_none(entry.get("max_span_days")),
                content_addressed=bool(entry.get("content_addressed", True)),
                archive=is_archive,
                default=bool(entry.get("default", not is_archive)),
                category=str(entry.get("category") or "").strip().lower(),
                format=str(entry.get("format") or "").strip().lower(),
            )
            cap_by_id[aid] = cap
            if aid not in ordered_ids:
                ordered_ids.append(aid)

    if not cap_by_id and policy is not None:
        all_policy_ids = list(policy.default_artifacts) + [
            a for a in policy.archive_artifacts if a not in policy.default_artifacts
        ]
        for aid in all_policy_ids:
            is_arch = aid in policy.archive_artifacts and aid not in policy.default_artifacts
            cap_by_id[aid] = ArtifactCapability(
                artifact_id=aid,
                period_mode=default_period_mode,
                cadence=policy.default_cadence or fallback_cadence,
                max_lookback_days=None,
                max_span_days=None,
                content_addressed=not aid.endswith("csv"),
                archive=is_arch,
                default=aid in policy.default_artifacts,
            )
            ordered_ids.append(aid)

    if requested_artifacts is not None:
        selected: list[ArtifactCapability] = []
        for raw_a in requested_artifacts:
            aid = str(raw_a).strip()
            if not aid:
                continue
            if aid in cap_by_id:
                selected.append(cap_by_id[aid])
            else:
                selected.append(
                    ArtifactCapability(
                        artifact_id=aid,
                        period_mode=default_period_mode,
                        cadence=fallback_cadence,
                    )
                )
        return selected

    if clean_mode == "archive":
        if policy is not None and policy.archive_artifacts:
            pol_arch = [cap_by_id[aid] for aid in policy.archive_artifacts if aid in cap_by_id]
            if pol_arch:
                return pol_arch
        arch = [cap_by_id[aid] for aid in ordered_ids if cap_by_id[aid].archive]
        if arch:
            return arch
        return [cap_by_id[aid] for aid in ordered_ids]

    if policy is not None and policy.default_artifacts:
        pol_std = [cap_by_id[aid] for aid in policy.default_artifacts if aid in cap_by_id]
        if pol_std:
            return pol_std

    std = [cap_by_id[aid] for aid in ordered_ids if cap_by_id[aid].default and not cap_by_id[aid].archive]
    if std:
        return std
    non_arch = [cap_by_id[aid] for aid in ordered_ids if not cap_by_id[aid].archive]
    if non_arch:
        return non_arch
    return [cap_by_id[aid] for aid in ordered_ids]


def _extract_doc_artifact_id(doc: Mapping[str, Any]) -> str:
    """Return explicit or parent-inherited ``artifact_id`` from a document period dict."""
    direct = str(doc.get("artifact_id") or "").strip()
    if direct:
        return direct
    prov = doc.get("provenance")
    if isinstance(prov, Mapping):
        return str(prov.get("artifact_id") or "").strip()
    raw_prov = doc.get("provenance_json")
    if isinstance(raw_prov, str) and raw_prov.strip().startswith("{"):
        try:
            parsed = json.loads(raw_prov)
            if isinstance(parsed, dict):
                return str(parsed.get("artifact_id") or "").strip()
        except ValueError:
            pass
    return ""


def _doc_is_pdf(doc: Mapping[str, Any]) -> bool:
    raw_mime = str(doc.get("source_mime") or "").split(";", 1)[0].strip().lower()
    if raw_mime:
        return raw_mime == "application/pdf"
    filename = str(doc.get("filename") or "").strip().lower()
    if filename:
        return filename.endswith(".pdf")
    return False


def _doc_is_zip(doc: Mapping[str, Any]) -> bool:
    raw_mime = str(doc.get("source_mime") or "").split(";", 1)[0].strip().lower()
    if raw_mime in ("application/zip", "application/x-zip-compressed"):
        return True
    filename = str(doc.get("filename") or "").strip().lower()
    return filename.endswith(".zip")


def document_evidence_class(
    doc: Mapping[str, Any],
    *,
    capabilities: Mapping[str, Any] | None = None,
) -> DocumentEvidenceClass:
    """Classify one document into ``official`` | ``export`` | ``synci`` | ``non_evidence``.

    Uses the collector catalog ``category``/``format`` when available, with strict guards
    against non-evidence families (``tax``, ``audit``, ``legal``, ``note``, ``screenshot``)
    and parent ZIP containers, and falls back cleanly to ``(artifact_family, source_mime,
    filename, channel)`` for manual uploads, Synci, SFTP, and Flex exports.
    """
    channel = str(doc.get("channel") or "").strip().lower()
    family = str(doc.get("artifact_family") or "").strip().lower()
    role = str(doc.get("accounting_role") or "").strip().lower()
    if role == "skip":
        return "non_evidence"
    if channel == "synci" or family == "synci_capture":
        return "synci"
    if family in NON_EVIDENCE_FAMILIES:
        return "non_evidence"
    if _doc_is_zip(doc):
        return "non_evidence"

    is_pdf = _doc_is_pdf(doc)
    has_format_hint = bool(str(doc.get("source_mime") or "").strip() or str(doc.get("filename") or "").strip())

    doc_aid = _extract_doc_artifact_id(doc)
    if doc_aid and isinstance(capabilities, Mapping):
        raw_arts = capabilities.get("artifacts")
        if isinstance(raw_arts, list):
            for entry in raw_arts:
                if not isinstance(entry, Mapping):
                    continue
                if str(entry.get("id") or "").strip() != doc_aid:
                    continue
                cat = str(entry.get("category") or "").strip().lower()
                fmt = str(entry.get("format") or "").strip().lower()
                if cat in NON_COVERAGE_CATALOG_CATEGORIES:
                    return "non_evidence"
                if cat == "statement":
                    if is_pdf or (not has_format_hint and fmt == "pdf"):
                        return "official"
                    if fmt == "zip" and not is_pdf:
                        return "non_evidence"
                    return "export"
                if cat == "data_export":
                    return "export"
                break

    if family in OFFICIAL_ARTIFACT_FAMILIES:
        if is_pdf:
            return "official"
        # When neither source_mime nor filename was supplied (e.g. lightweight period rows),
        # treat official statement families as export-grade evidence so legacy rows still count.
        return "export"
    if family in EXPORT_ARTIFACT_FAMILIES:
        return "export"
    return "non_evidence"


def _coalesce_date_intervals(raw_intervals: Iterable[Any]) -> list[list[str]]:
    """Parse, sort, and coalesce overlapping/adjacent ISO date intervals, preserving optional ``checked_on``.

    Legacy 2-element intervals (``checked_on is None``) are never coalesced with one another
    (preventing retroactive elevation of ``eff_checked_on`` across separate chunks) and can never
    subsume a 3-element interval that carries an explicit ``checked_on`` date.
    """
    parsed: list[tuple[date, date, date | None]] = []
    for item in raw_intervals:
        if not isinstance(item, (list, tuple)) or len(item) not in (2, 3):
            continue
        sd = parse_iso_date(str(item[0] or ""))
        ed = parse_iso_date(str(item[1] or ""))
        cd = parse_iso_date(str(item[2] or "")) if len(item) == 3 and str(item[2] or "").strip() else None
        if sd is not None and ed is not None and sd <= ed:
            parsed.append((sd, ed, cd))
    if not parsed:
        return []
    by_checked: dict[date, list[tuple[date, date]]] = {}
    legacy: list[tuple[date, date]] = []
    for sd, ed, cd in parsed:
        if cd is None:
            legacy.append((sd, ed))
        else:
            by_checked.setdefault(cd, []).append((sd, ed))
    coalesced: list[tuple[date, date, date | None]] = [(s, e, None) for s, e in legacy]
    for cd, segs in by_checked.items():
        segs.sort()
        merged: list[tuple[date, date]] = [segs[0]]
        for sd, ed in segs[1:]:
            prev_s, prev_e = merged[-1]
            if sd <= prev_e + timedelta(days=1):
                merged[-1] = (prev_s, max(prev_e, ed))
            else:
                merged.append((sd, ed))
        for s, e in merged:
            coalesced.append((s, e, cd))
    kept: list[tuple[date, date, date | None]] = []
    for idx, (sd, ed, cd) in enumerate(coalesced):
        eff_c = cd if cd is not None else ed
        subsumed = False
        for jdx, (osd, oed, ocd) in enumerate(coalesced):
            if idx == jdx:
                continue
            # Never let a legacy 2-tuple subsume a 3-tuple with explicit checked_on.
            if ocd is None and cd is not None:
                continue
            eff_oc = ocd if ocd is not None else oed
            if osd <= sd and oed >= ed and eff_oc >= eff_c:
                if (osd, oed, eff_oc) != (sd, ed, eff_c):
                    subsumed = True
                    break
                # Exact (sd, ed, eff_c) tie: prefer 3-tuple over legacy 2-tuple.
                if ocd is not None and cd is None:
                    subsumed = True
                    break
                if (ocd is not None) == (cd is not None) and jdx < idx:
                    subsumed = True
                    break
        if not subsumed:
            kept.append((sd, ed, cd))
    kept.sort(key=lambda t: (t[0], t[1], t[2] or date.min))
    return [
        [s.isoformat(), e.isoformat(), c.isoformat()] if c is not None else [s.isoformat(), e.isoformat()]
        for s, e, c in kept
    ]


def _coalesce_unresolved_intervals(raw_intervals: Iterable[Any]) -> list[list[str]]:
    """Parse, sort, and coalesce overlapping/adjacent 2-element ISO date intervals."""
    parsed: list[tuple[date, date]] = []
    for item in raw_intervals or ():
        if not isinstance(item, (list, tuple)) or len(item) < 2:
            continue
        sd = parse_iso_date(str(item[0] or ""))
        ed = parse_iso_date(str(item[1] or ""))
        if sd is not None and ed is not None and sd <= ed:
            parsed.append((sd, ed))
    if not parsed:
        return []
    parsed.sort()
    merged: list[tuple[date, date]] = [parsed[0]]
    for sd, ed in parsed[1:]:
        prev_s, prev_e = merged[-1]
        if sd <= prev_e + timedelta(days=1):
            merged[-1] = (prev_s, max(prev_e, ed))
        else:
            merged.append((sd, ed))
    return [[s.isoformat(), e.isoformat()] for s, e in merged]


def _extract_unresolved_intervals_for_artifact(
    sync_state: Mapping[str, Any] | None,
) -> list[tuple[date, date]]:
    """Return coalesced ``(start, end)`` unresolved intervals for one artifact sync state."""
    if not sync_state:
        return []
    details = sync_state.get("details") if isinstance(sync_state.get("details"), Mapping) else {}
    raw_unres = details.get("unresolved_intervals")
    if isinstance(raw_unres, list):
        out: list[tuple[date, date]] = []
        for s_iso, e_iso in _coalesce_unresolved_intervals(raw_unres):
            sd = parse_iso_date(s_iso)
            ed = parse_iso_date(e_iso)
            if sd is not None and ed is not None and sd <= ed:
                out.append((sd, ed))
        return out
    trunc = str(details.get("truncated_reason") or sync_state.get("truncated_reason") or "").strip().lower()
    if trunc == "unresolved_row" and not bool(sync_state.get("exhausted")):
        cf = parse_iso_date(str(sync_state.get("covered_from") or ""))
        ct = parse_iso_date(str(sync_state.get("covered_to") or ""))
        if cf is not None and ct is not None and cf <= ct:
            return [(cf, ct)]
    return []


def _merge_sync_state_rows(base: dict[str, Any], preferred: dict[str, Any]) -> dict[str, Any]:
    """Monotonically merge two sync state rows, preferring metadata from ``preferred``."""
    p_cf = str(preferred.get("covered_from") or "").strip()
    b_cf = str(base.get("covered_from") or "").strip()
    p_ct = str(preferred.get("covered_to") or "").strip()
    b_ct = str(base.get("covered_to") or "").strip()
    p_det = preferred.get("details") if isinstance(preferred.get("details"), dict) else {}
    b_det = base.get("details") if isinstance(base.get("details"), dict) else {}
    same_acct = str(base.get("account_id") or "").strip() == str(preferred.get("account_id") or "").strip()
    merged = {
        **preferred,
        "covered_from": min(p_cf, b_cf) if (p_cf and b_cf) else (p_cf or b_cf),
        "covered_to": max(p_ct, b_ct) if (p_ct and b_ct) else (p_ct or b_ct),
        "exhausted": bool(preferred.get("exhausted")) or bool(base.get("exhausted")),
    }
    if p_det or b_det:
        merged_det = {**b_det, **p_det}
        combined_iv = _coalesce_date_intervals(
            [*(b_det.get("verified_intervals") or []), *(p_det.get("verified_intervals") or [])]
        )
        if combined_iv or ("verified_intervals" in b_det or "verified_intervals" in p_det):
            merged_det["verified_intervals"] = combined_iv
        if same_acct:
            combined_unres = _coalesce_unresolved_intervals(
                [*(b_det.get("unresolved_intervals") or []), *(p_det.get("unresolved_intervals") or [])]
            )
            if combined_unres:
                merged_det["unresolved_intervals"] = combined_unres
            else:
                merged_det.pop("unresolved_intervals", None)
        else:
            p_unres = _coalesce_unresolved_intervals(p_det.get("unresolved_intervals") or [])
            if p_unres:
                merged_det["unresolved_intervals"] = p_unres
            else:
                merged_det.pop("unresolved_intervals", None)
        merged["details"] = merged_det
    return merged


def _filter_sync_states_for_account(
    sync_states: Iterable[Mapping[str, Any]],
    account_id: str,
    *,
    portal_wide: bool = False,
) -> list[dict[str, Any]]:
    """Select sync state rows applicable to ``account_id``.

    Legacy ``account_id == ''`` rows are ignored when ``account_id`` is non-empty.
    When ``portal_wide`` is True (``capabilities.supports_accounts is False``), non-empty
    sibling account rows for the same ``(provider, artifact_id)`` are still merged because
    every portal login fetches all accounts together. Explicit account evidence stays local.
    """
    target = (account_id or "").strip()
    if not target and not portal_wide:
        return [dict(row) for row in sync_states if not str(row.get("account_id") or "").strip()]
    acct_rows: dict[tuple[str, str], dict[str, Any]] = {}
    shared_rows: dict[tuple[str, str], dict[str, Any]] = {}
    ordered_keys: list[tuple[str, str]] = []
    for raw_row in sync_states:
        row = dict(raw_row)
        row_acct = str(row.get("account_id") or "").strip()
        if not row_acct:
            continue
        details = row.get("details")
        scoped = isinstance(details, dict) and details.get("account_scoped") is True
        if row_acct != target and (not portal_wide or scoped):
            continue
        aid = str(row.get("artifact_id") or "").strip()
        if not aid:
            continue
        prov = str(row.get("provider") or "").strip().lower()
        key = (prov, aid)
        if key not in ordered_keys:
            ordered_keys.append(key)
        if target and row_acct == target:
            acct_rows[key] = row
        else:
            if isinstance(details, dict) and "unresolved_intervals" in details:
                clean_det = dict(details)
                clean_det.pop("unresolved_intervals", None)
                row = {**row, "details": clean_det}
            if key in shared_rows:
                shared_rows[key] = _merge_sync_state_rows(shared_rows[key], row)
            else:
                shared_rows[key] = row
    out: list[dict[str, Any]] = []
    for key in ordered_keys:
        a_row = acct_rows.get(key)
        s_row = shared_rows.get(key)
        own_details = a_row.get("details") if a_row else None
        if isinstance(own_details, dict) and own_details.get("account_scoped") is True:
            s_row = None
        if a_row is not None and s_row is not None:
            out.append(_merge_sync_state_rows(s_row, a_row))
        elif a_row is not None:
            out.append(a_row)
        elif s_row is not None:
            out.append(s_row)
    return out


def _untagged_doc_matches_artifact(
    ev_class: DocumentEvidenceClass,
    artifact: ArtifactCapability,
    *,
    require_artifact_id: bool,
) -> bool:
    """Match an untagged manual upload (no ``artifact_id``) to an artifact by evidence class."""
    cat = artifact.category.strip().lower()
    if cat == "statement" or (not cat and artifact.format == "pdf"):
        return ev_class == "official"
    if cat == "data_export" or (not cat and artifact.format in ("csv", "xlsx", "xls")):
        return ev_class == "export" if require_artifact_id else ev_class in ("official", "export")
    if require_artifact_id:
        return ev_class == "official"
    return ev_class in ("official", "export")


def _covered_months_from_documents(
    documents: Iterable[Mapping[str, Any]],
    *,
    today: date,
    artifact: ArtifactCapability | None = None,
    require_artifact_id: bool = False,
    capabilities: Mapping[str, Any] | None = None,
    evidence_mode: str = "any",
) -> set[str]:
    """Extract ``YYYY-MM`` periods covered by active evidence documents.

    Excludes Synci captures, non-evidence families (``tax``, ``audit``, ``legal``, ``note``,
    ``screenshot``, ``other``), parent ZIP containers, and future-dated documents. Applies
    ``PERIOD_END_TOLERANCE_DAYS`` to single-cycle ranged billing statements (<= 35 days)
    so a mid-month billing cycle like ``2026-09-26..2026-10-25`` credits ``2026-10`` without
    falsely crediting ``2026-09``.
    """
    covered: set[str] = set()
    today_iso = today.isoformat()
    cur_ym = f"{today.year:04d}-{today.month:02d}"
    want_aid = artifact.artifact_id.strip() if artifact is not None else ""
    is_single_monthly = bool(
        artifact is not None
        and artifact.period_mode == "single_period"
        and artifact.cadence == "monthly"
    )
    clean_mode = (evidence_mode or "any").strip().lower()

    for doc in documents:
        ev_class = document_evidence_class(doc, capabilities=capabilities)
        if ev_class in ("synci", "non_evidence"):
            continue
        role = str(doc.get("accounting_role") or "").strip().lower()
        if role == "skip":
            continue
        if clean_mode == "official" and ev_class != "official":
            continue

        family = str(doc.get("artifact_family") or "").strip().lower()
        doc_aid = _extract_doc_artifact_id(doc)
        if want_aid:
            if doc_aid:
                if doc_aid != want_aid:
                    continue
            else:
                if is_single_monthly and family not in _LEGACY_MONTHLY_STATEMENT_FAMILIES:
                    continue
                if artifact is not None and not _untagged_doc_matches_artifact(
                    ev_class, artifact, require_artifact_id=require_artifact_id
                ):
                    continue

        p_end_str = str(doc.get("period_end") or "").strip()
        p_start_str = str(doc.get("period_start") or "").strip()
        p_label = str(doc.get("period_label") or "").strip()

        p_end = parse_iso_date(p_end_str)
        p_start = parse_iso_date(p_start_str)

        if p_end is not None:
            if p_end.isoformat() > today_iso:
                continue
            if p_start is not None and p_start <= p_end:
                span_days = (p_end - p_start).days
                if is_single_monthly and not doc_aid and span_days > 35:
                    continue
                # Single-cycle mid-month billing statement straddling a month boundary
                # (e.g. 2026-09-26..2026-10-25): credit p_end's month under 14-day tolerance
                # rather than falsely crediting a partial prior-month overlap.
                if span_days <= 35 and (p_start.year, p_start.month) != (p_end.year, p_end.month) and p_start.day > 1:
                    end_ym = f"{p_end.year:04d}-{p_end.month:02d}"
                    end_me = month_end(p_end.year, p_end.month)
                    min_cover = max(date(p_end.year, p_end.month, 1), end_me - timedelta(days=PERIOD_END_TOLERANCE_DAYS))
                    if (end_ym < cur_ym and p_end >= min_cover) or (end_ym == cur_ym and p_end >= today):
                        covered.add(end_ym)
                else:
                    for ym, _ms, me in iter_calendar_months(p_start, p_end):
                        if (ym < cur_ym and p_end >= me) or (ym == cur_ym and p_end >= today):
                            covered.add(ym)
            else:
                if is_single_monthly and not doc_aid:
                    me = month_end(p_end.year, p_end.month)
                    if p_end < me - timedelta(days=PERIOD_END_TOLERANCE_DAYS):
                        continue
                covered.add(f"{p_end.year:04d}-{p_end.month:02d}")
        elif len(p_label) >= 7 and p_label[:4].isdigit() and p_label[4] == "-" and p_label[5:7].isdigit():
            ym = p_label[:7]
            if ym <= cur_ym:
                covered.add(ym)
    return covered


class PeriodState(StrEnum):
    ON_FILE = "on_file"
    SYNCI_ONLY = "synci_only"
    VERIFIED_EMPTY = "verified_empty"
    WAITING_FOR_CONFIRMATION = "waiting_for_confirmation"
    BEYOND_LOOKBACK = "beyond_lookback"
    MISSING = "missing"
    PENDING = "pending"
    CURRENT = "current"
    OUTSIDE = "outside"


@dataclass(frozen=True)
class PeriodCell:
    period: str
    state: PeriodState
    doc_count: int = 0
    synci_count: int = 0
    other_count: int = 0
    families: tuple[str, ...] = ()
    missing_artifacts: tuple[str, ...] = ()
    not_posted: bool = False  # checked without a document, although the account normally gets one
    account_empty: bool = False  # checked without a document, after a statement without holdings
    proven: bool = False  # on file, and its decoded statements reconcile and join the previous period

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "period": self.period,
            "state": self.state.value,
            "doc_count": self.doc_count,
            "synci_count": self.synci_count,
            "other_count": self.other_count,
        }
        if self.families:
            out["families"] = list(self.families)
        if self.missing_artifacts:
            out["missing_artifacts"] = list(self.missing_artifacts)
        if self.not_posted:
            out["not_posted"] = True
        if self.account_empty:
            out["account_empty"] = True
        if self.proven:
            out["proven"] = True
        return out


@dataclass(frozen=True)
class AccountCoverageTimeline:
    account_id: str
    cadence: str
    history_floor: str
    fetchable_floor: str
    expected_due_period: str
    this_period: str
    periods: tuple[PeriodCell, ...] = ()
    missing_periods: tuple[str, ...] = ()
    missing_by_artifact: dict[str, tuple[str, ...]] = field(default_factory=dict)
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        years: list[str] = sorted({p.period[:4] for p in self.periods if len(p.period) >= 4}, reverse=True)
        return {
            "account_id": self.account_id,
            "cadence": self.cadence,
            "history_floor": self.history_floor,
            "fetchable_floor": self.fetchable_floor,
            "expected_due_period": self.expected_due_period,
            "this_period": self.this_period,
            "years": years,
            "periods": [p.to_dict() for p in self.periods],
            "missing_periods": list(self.missing_periods),
            "summary": dict(self.summary),
        }


def subtract_date_interval(
    raw_intervals: Iterable[Any],
    cut_start: str | date,
    cut_end: str | date,
) -> list[list[str]]:
    """Subtract ``[cut_start, cut_end]`` (inclusive) from a list of 2- or 3-element ISO date intervals."""
    cs = cut_start if isinstance(cut_start, date) else parse_iso_date(str(cut_start or ""))
    ce = cut_end if isinstance(cut_end, date) else parse_iso_date(str(cut_end or ""))
    parsed: list[tuple[date, date, date | None]] = []
    for item in raw_intervals or ():
        if not isinstance(item, (list, tuple)) or len(item) not in (2, 3):
            continue
        sd = parse_iso_date(str(item[0] or ""))
        ed = parse_iso_date(str(item[1] or ""))
        cd = parse_iso_date(str(item[2] or "")) if len(item) == 3 and str(item[2] or "").strip() else None
        if sd is not None and ed is not None and sd <= ed:
            parsed.append((sd, ed, cd))
    if not parsed:
        return []
    if cs is None or ce is None or cs > ce:
        parsed.sort(key=lambda t: (t[0], t[1], t[2] or date.min))
        return [
            [s.isoformat(), e.isoformat(), c.isoformat()] if c is not None else [s.isoformat(), e.isoformat()]
            for s, e, c in parsed
        ]

    out: list[tuple[date, date, date | None]] = []
    for sd, ed, cd in parsed:
        if ed < cs or sd > ce:
            out.append((sd, ed, cd))
            continue
        if sd < cs:
            out.append((sd, cs - timedelta(days=1), cd))
        if ed > ce:
            out.append((ce + timedelta(days=1), ed, cd))
    out.sort(key=lambda t: (t[0], t[1], t[2] or date.min))
    return [
        [s.isoformat(), e.isoformat(), c.isoformat()] if c is not None else [s.isoformat(), e.isoformat()]
        for s, e, c in out
    ]


def _extract_gate_map(capabilities: Mapping[str, Any] | None) -> dict[str, str]:
    gates: dict[str, str] = {}
    raw_arts = (capabilities or {}).get("artifacts")
    if isinstance(raw_arts, list):
        for entry in raw_arts:
            if isinstance(entry, Mapping) and entry.get("id"):
                aid = str(entry["id"]).strip()
                gate = str(entry.get("gate") or "").strip().lower()
                if aid and gate:
                    gates[aid] = gate
    return gates


def _extract_verified_months_for_artifact(
    sync_state: Mapping[str, Any] | None,
    *,
    reachable_floor: date,
    today: date,
    cadence: str = "monthly",
    lag_months: int = 0,
    allow_pre_due_check: bool = False,
) -> set[str]:
    """Return calendar months cleanly verified for one artifact, clamped to ``[reachable_floor, today]``.

    Requires the verification run date (``checked_on`` for 3-tuple ``[from, to, checked_on]``
    intervals, or ``clamped_ed`` for legacy 2-tuple intervals) to reach
    ``due_on(month_end, cadence, lag_months)`` so early-month syncs never mark an unissued
    period ``verified_empty`` while historical/chunked/annual backfills run after ``due_on``
    still qualify. When ``allow_pre_due_check`` is True (used by range/single-period sync
    planners), months not yet past ``due_on`` as of ``today`` are accepted once cleanly
    checked so accounts do not loop in ``resume_backfill`` during the grace window.
    """
    if not sync_state:
        return set()
    details = sync_state.get("details") if isinstance(sync_state.get("details"), Mapping) else {}
    raw_intervals = details.get("verified_intervals")
    intervals: list[tuple[date, date, date | None]] = []
    if isinstance(raw_intervals, list):
        for item in raw_intervals:
            if not isinstance(item, (list, tuple)) or len(item) not in (2, 3):
                continue
            sd = parse_iso_date(str(item[0] or ""))
            ed = parse_iso_date(str(item[1] or ""))
            cd = parse_iso_date(str(item[2] or "")) if len(item) == 3 and str(item[2] or "").strip() else None
            if sd is not None and ed is not None and sd <= ed:
                intervals.append((sd, ed, cd))
    elif bool(sync_state.get("exhausted")) and not str(details.get("truncated_reason") or "").strip():
        cf = parse_iso_date(str(sync_state.get("covered_from") or ""))
        ct = parse_iso_date(str(sync_state.get("covered_to") or ""))
        if cf is not None and ct is not None and cf <= ct:
            intervals.append((cf, ct, None))

    unresolved = _extract_unresolved_intervals_for_artifact(sync_state)
    if intervals and unresolved:
        raw_iv_lists: list[list[str]] = [
            [sd.isoformat(), ed.isoformat(), (cd or ed).isoformat()]
            for sd, ed, cd in intervals
        ]
        for us, ue in unresolved:
            raw_iv_lists = subtract_date_interval(raw_iv_lists, us, ue)
        intervals = []
        for item in raw_iv_lists:
            sd = parse_iso_date(item[0])
            ed = parse_iso_date(item[1])
            cd = parse_iso_date(item[2]) if len(item) == 3 else None
            if sd is not None and ed is not None and sd <= ed:
                intervals.append((sd, ed, cd))

    eff_cad = cadence if cadence in PERIODIC_CADENCES else "monthly"
    covered_by_month: dict[str, list[tuple[date, date]]] = {}
    req_bounds: dict[str, tuple[date, date]] = {}
    for sd, ed, cd in intervals:
        clamped_sd = max(sd, reachable_floor)
        clamped_ed = min(ed, today)
        if clamped_sd > clamped_ed:
            continue
        eff_checked_on = min(cd, today) if cd is not None else clamped_ed
        for ym, ms, me in iter_calendar_months(clamped_sd, clamped_ed):
            if me > today:
                continue
            month_due = due_on(me, eff_cad, lag_months)
            if eff_checked_on >= month_due or (allow_pre_due_check and today < month_due):
                seg_s = max(clamped_sd, ms)
                seg_e = min(clamped_ed, me)
                if seg_s <= seg_e:
                    covered_by_month.setdefault(ym, []).append((seg_s, seg_e))
                    if ym not in req_bounds:
                        req_bounds[ym] = (max(ms, reachable_floor), me)

    months: set[str] = set()
    for ym, spans in covered_by_month.items():
        req_start, req_end = req_bounds[ym]
        if any(us <= req_end and ue >= req_start for us, ue in unresolved):
            continue
        spans.sort()
        cov_s, cov_e = spans[0]
        if cov_s > req_start:
            continue
        for seg_s, seg_e in spans[1:]:
            if seg_s > cov_e + timedelta(days=1):
                break
            if seg_e > cov_e:
                cov_e = seg_e
        if cov_e >= req_end:
            months.add(ym)
    return months


def _extract_beyond_lookback_marks(
    coverage_marks: Iterable[Mapping[str, Any]],
    *,
    artifact_id: str = "",
) -> set[str]:
    out: set[str] = set()
    want = artifact_id.strip().lower()
    for mark in coverage_marks:
        if str(mark.get("state") or "").strip().lower() != "beyond_lookback":
            continue
        if want:
            mf = str(mark.get("artifact_family") or mark.get("artifact_id") or "").strip().lower()
            if mf and mf != want:
                continue
        p = str(mark.get("period") or "").strip()
        if len(p) >= 7 and p[:4].isdigit() and p[4] == "-" and p[5:7].isdigit():
            out.add(p[:7])
    return out


def _extract_unavailable_marks(
    coverage_marks: Iterable[Mapping[str, Any]],
    *,
    artifact_id: str = "",
) -> set[str]:
    out: set[str] = set()
    want = artifact_id.strip().lower()
    for mark in coverage_marks:
        if str(mark.get("state") or "").strip().lower() != "unavailable":
            continue
        if want:
            mf = str(mark.get("artifact_family") or mark.get("artifact_id") or "").strip().lower()
            if mf and mf != want:
                continue
        p = str(mark.get("period") or "").strip()
        if len(p) >= 7 and p[:4].isdigit() and p[4] == "-" and p[5:7].isdigit():
            out.add(p[:7])
    return out


def _is_boundary_month(ym: str, cadence: str) -> bool:
    month_num = int(ym[5:7])
    if cadence == "quarterly":
        return month_num in (3, 6, 9, 12)
    if cadence == "annual":
        return month_num == 12
    return True


def compute_period_coverage(
    *,
    account: Mapping[str, Any],
    capabilities: Mapping[str, Any] | None = None,
    documents: Iterable[Mapping[str, Any]] = (),
    inactive_doc_periods: Iterable[tuple[str, str]] = (),
    user_trashed_periods: Iterable[tuple[str, str]] = (),
    sync_states: Iterable[Mapping[str, Any]] = (),
    coverage_marks: Iterable[Mapping[str, Any]] = (),
    requested_artifacts: Iterable[str] | None = None,
    today: date | None = None,
    rolling_backfill_days: int = STANDARD_BACKFILL_DAYS,
    expected_due_period: str | None = None,
    evidence_mode: str = "any",
) -> AccountCoverageTimeline:
    """Evaluate canonical per-period coverage for one account.

    Uses shared ``periods.due_on`` / ``latest_due_period_end`` grace semantics,
    ``document_evidence_class`` for evidence eligibility, and per-artifact cadences
    so badges, planner, and UI never disagree.
    """
    ref_today = today or date.today()
    acct_id = str(account.get("account_id") or "").strip()
    provider = str(account.get("provider") or "").strip().lower()
    account_class = str(account.get("account_class") or "other").strip().lower()
    cadence = str(account.get("close_cadence") or account.get("acquisition_cadence") or "monthly").strip().lower()
    on_demand = cadence in NON_PERIODIC_CADENCES or cadence not in PERIODIC_CADENCES
    opened_on = parse_iso_date(str(account.get("opened_on") or ""))
    closed_on = parse_iso_date(str(account.get("closed_on") or ""))
    lag_months = max(0, int(account.get("lag_months") or 0))

    base_floor = (
        PRIVATE_FUND_BACKFILL_FLOOR
        if account_class == "private_fund"
        else (ref_today - timedelta(days=int(rolling_backfill_days)))
    )
    history_floor = min(max(base_floor, opened_on), ref_today) if opened_on is not None else base_floor

    caps_dict = dict(capabilities) if isinstance(capabilities, Mapping) else None
    raw_artifacts = resolve_artifact_capabilities(
        provider,
        account_class=account_class,
        acquisition_cadence=cadence,
        capabilities=caps_dict,
        requested_artifacts=requested_artifacts,
    )
    # Require only coverage-relevant artifacts (statement / data_export / untagged legacy);
    # ignore auxiliary categories like holdings, advice, tax, legal, or other.
    artifacts = [
        cap
        for cap in raw_artifacts
        if not cap.category or cap.category not in NON_COVERAGE_CATALOG_CATEGORIES
    ]
    gate_by_art = _extract_gate_map(caps_dict)

    portal_wide = isinstance(caps_dict, dict) and caps_dict.get("supports_accounts") is False
    scoped_states = _filter_sync_states_for_account(sync_states, acct_id, portal_wide=portal_wide)
    state_by_art: dict[str, Mapping[str, Any]] = {}
    for row in scoped_states:
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row

    doc_list = [dict(d) for d in documents]
    mark_list = [
        dict(m)
        for m in coverage_marks
        if not acct_id
        or not str(m.get("account_id") or "").strip()
        or str(m.get("account_id") or "").strip() == acct_id
    ]
    inactive_set: set[tuple[str, str]] = {(str(a or "").strip(), str(p or "").strip()[:7]) for a, p in inactive_doc_periods}
    trashed_set: set[tuple[str, str]] = {(str(a or "").strip(), str(p or "").strip()[:7]) for a, p in user_trashed_periods}

    this_ym = f"{ref_today.year:04d}-{ref_today.month:02d}"
    if expected_due_period:
        due_ym = expected_due_period.strip()[:7]
    elif not on_demand:
        due_pe = latest_due_period_end(
            ref_today,
            close_cadence=cadence,
            lag_months=lag_months,
            closed_on=closed_on,
        )
        due_ym = f"{due_pe.year:04d}-{due_pe.month:02d}" if due_pe is not None else ""
    else:
        due_ym = ""

    opened_ym = f"{opened_on.year:04d}-{opened_on.month:02d}" if opened_on is not None else ""
    closed_ym = f"{closed_on.year:04d}-{closed_on.month:02d}" if closed_on is not None else ""

    # Per-artifact floors, cadences, due periods, & coverage sets
    art_floors: dict[str, date] = {}
    art_cadences: dict[str, str] = {}
    art_due_yms: dict[str, str] = {}
    art_on_file: dict[str, set[str]] = {}
    art_verified_empty: dict[str, set[str]] = {}
    art_beyond_marks: dict[str, set[str]] = {}
    art_unavail_marks: dict[str, set[str]] = {}
    require_aid = len(artifacts) >= 2

    for cap in artifacts:
        aid = cap.artifact_id
        art_cad = cap.cadence if cap.cadence in PERIODIC_CADENCES else (cadence if cadence in PERIODIC_CADENCES else "monthly")
        art_cadences[aid] = art_cad
        if expected_due_period and art_cad == cadence:
            art_due_yms[aid] = due_ym
        else:
            art_due_pe = latest_due_period_end(
                ref_today,
                close_cadence=art_cad,
                lag_months=lag_months,
                closed_on=closed_on,
            )
            art_due_yms[aid] = f"{art_due_pe.year:04d}-{art_due_pe.month:02d}" if art_due_pe is not None else ""

        if cap.max_lookback_days is not None:
            eff_floor = max(history_floor, ref_today - timedelta(days=int(cap.max_lookback_days)))
        else:
            eff_floor = history_floor
        if opened_on is not None:
            eff_floor = min(max(eff_floor, opened_on), ref_today)
        art_floors[aid] = eff_floor
        art_on_file[aid] = _covered_months_from_documents(
            doc_list,
            today=ref_today,
            artifact=cap,
            require_artifact_id=require_aid,
            capabilities=caps_dict,
            evidence_mode=evidence_mode,
        )
        art_verified_empty[aid] = _extract_verified_months_for_artifact(
            state_by_art.get(aid),
            reachable_floor=eff_floor,
            today=ref_today,
            cadence=art_cad,
            lag_months=lag_months,
        )
        art_beyond_marks[aid] = _extract_beyond_lookback_marks(mark_list, artifact_id=aid)
        art_unavail_marks[aid] = _extract_unavailable_marks(mark_list, artifact_id=aid)

    # Aggregate document counts & synci counts per month across all active docs
    doc_counts: dict[str, int] = {}
    synci_counts: dict[str, int] = {}
    other_counts: dict[str, int] = {}
    families_by_ym: dict[str, list[str]] = {}
    clean_ev_mode = (evidence_mode or "any").strip().lower()
    for d in doc_list:
        fam = str(d.get("artifact_family") or "").strip().lower()
        role = str(d.get("accounting_role") or "").strip().lower()
        if role == "skip":
            continue
        ev_class = document_evidence_class(d, capabilities=caps_dict)
        p_end = parse_iso_date(str(d.get("period_end") or ""))
        p_start = parse_iso_date(str(d.get("period_start") or ""))
        p_label = str(d.get("period_label") or "").strip()
        yms: list[str] = []
        if p_end is not None:
            yms = document_months(p_start, p_end, until=ref_today)
        elif len(p_label) >= 7 and p_label[:4].isdigit() and p_label[4] == "-" and p_label[5:7].isdigit():
            if p_label[:7] <= this_ym:
                yms = [p_label[:7]]
        for ym in yms:
            if ev_class == "synci":
                synci_counts[ym] = synci_counts.get(ym, 0) + 1
            elif ev_class == "non_evidence" or (clean_ev_mode == "official" and ev_class != "official"):
                other_counts[ym] = other_counts.get(ym, 0) + 1
            else:
                doc_counts[ym] = doc_counts.get(ym, 0) + 1
            if fam:
                fams = families_by_ym.setdefault(ym, [])
                if fam not in fams:
                    fams.append(fam)

    # Determine timeline span: [min(history_floor, earliest_doc), this_ym]
    all_doc_yms = sorted(set(doc_counts) | set(synci_counts))
    start_d = history_floor
    if all_doc_yms:
        earliest_doc_d = parse_iso_date(f"{all_doc_yms[0]}-01")
        if earliest_doc_d is not None and earliest_doc_d < start_d:
            start_d = earliest_doc_d

    overall_fetchable_floor = min(art_floors.values()) if art_floors else history_floor

    def _is_inactive(aid: str, ym: str) -> bool:
        return (aid, ym) in inactive_set or ("", ym) in inactive_set

    def _is_trashed(aid: str, ym: str) -> bool:
        return (aid, ym) in trashed_set or ("", ym) in trashed_set

    # Evaluate each month with explicit precedence:
    # on_file > beyond_lookback > waiting_for_confirmation > verified_empty > synci_only > missing
    cells: list[PeriodCell] = []
    missing_by_art_lists: dict[str, list[str]] = {a.artifact_id: [] for a in artifacts}
    missing_periods_list: list[str] = []
    summary = {
        "on_file_count": 0,
        "synci_only_count": 0,
        "verified_empty_count": 0,
        "waiting_for_confirmation_count": 0,
        "beyond_lookback_count": 0,
        "missing_count": 0,
    }

    # Precompute fallback verified/marked sets once when no provider artifacts are declared.
    fallback_verified: set[str] = set()
    fallback_beyond: set[str] = set()
    fallback_unavail: set[str] = set()
    if not artifacts:
        if state_by_art:
            per_st = [
                _extract_verified_months_for_artifact(
                    st,
                    reachable_floor=history_floor,
                    today=ref_today,
                    cadence=cadence if cadence in PERIODIC_CADENCES else "monthly",
                    lag_months=lag_months,
                )
                for st in state_by_art.values()
            ]
            fallback_verified = set.intersection(*per_st) if per_st else set()
        fallback_beyond = _extract_beyond_lookback_marks(mark_list)
        fallback_unavail = _extract_unavailable_marks(mark_list)

    for ym, _ms, me in iter_calendar_months(start_d, ref_today):
        dc = doc_counts.get(ym, 0)
        sc = synci_counts.get(ym, 0)
        oc = other_counts.get(ym, 0)
        fams = tuple(families_by_ym.get(ym, ()))

        if closed_ym and ym > closed_ym:
            cells.append(PeriodCell(period=ym, state=PeriodState.OUTSIDE, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue
        if opened_ym and ym < opened_ym:
            st = PeriodState.ON_FILE if dc > 0 else PeriodState.OUTSIDE
            if st == PeriodState.ON_FILE:
                summary["on_file_count"] += 1
            cells.append(PeriodCell(period=ym, state=st, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue
        if ym == this_ym:
            st = PeriodState.ON_FILE if dc > 0 else (PeriodState.SYNCI_ONLY if sc > 0 else PeriodState.CURRENT)
            if st == PeriodState.ON_FILE:
                summary["on_file_count"] += 1
            elif st == PeriodState.SYNCI_ONLY:
                summary["synci_only_count"] += 1
            cells.append(PeriodCell(period=ym, state=st, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue
        if on_demand or (not due_ym) or ym > due_ym:
            st = PeriodState.ON_FILE if dc > 0 else (PeriodState.SYNCI_ONLY if sc > 0 else PeriodState.PENDING)
            if st == PeriodState.ON_FILE:
                summary["on_file_count"] += 1
            elif st == PeriodState.SYNCI_ONLY:
                summary["synci_only_count"] += 1
            cells.append(PeriodCell(period=ym, state=st, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue
        # Non-boundary months for quarterly/annual cadences are not independently due
        if not _is_boundary_month(ym, cadence):
            st = PeriodState.ON_FILE if dc > 0 else (PeriodState.SYNCI_ONLY if sc > 0 else PeriodState.OUTSIDE)
            if st == PeriodState.ON_FILE:
                summary["on_file_count"] += 1
            elif st == PeriodState.SYNCI_ONLY:
                summary["synci_only_count"] += 1
            cells.append(PeriodCell(period=ym, state=st, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue

        # Historical due month
        if not artifacts:
            if dc > 0:
                st = PeriodState.ON_FILE
                summary["on_file_count"] += 1
            elif ym in fallback_beyond:
                st = PeriodState.BEYOND_LOOKBACK
                summary["beyond_lookback_count"] += 1
            elif (ym in fallback_verified or ym in fallback_unavail) and not _is_inactive("", ym):
                st = PeriodState.VERIFIED_EMPTY
                summary["verified_empty_count"] += 1
            elif sc > 0:
                st = PeriodState.SYNCI_ONLY
                summary["synci_only_count"] += 1
            elif me < history_floor:
                st = PeriodState.OUTSIDE
            else:
                st = PeriodState.MISSING
                summary["missing_count"] += 1
                missing_periods_list.append(ym)
            cells.append(PeriodCell(period=ym, state=st, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue

        # Evaluate each required artifact for this due month (honoring each artifact's own cadence & due_ym)
        art_states: dict[str, PeriodState] = {}
        missing_arts: list[str] = []
        for cap in artifacts:
            aid = cap.artifact_id
            art_cad = art_cadences[aid]
            if not _is_boundary_month(ym, art_cad):
                continue
            art_due = art_due_yms[aid]
            if not art_due or ym > art_due:
                continue
            eff_floor = art_floors[aid]
            is_gated = gate_by_art.get(aid) == "confirmation"
            # 1. on_file
            if ym in art_on_file[aid]:
                art_states[aid] = PeriodState.ON_FILE
            # 2. beyond_lookback (explicit mark OR older than non-gated lookback cap)
            elif ym in art_beyond_marks[aid] or (
                me < eff_floor and cap.max_lookback_days is not None and not is_gated
            ):
                art_states[aid] = PeriodState.BEYOND_LOOKBACK
            # 3. waiting_for_confirmation (older than routine cap on confirmation-gated artifact)
            elif me < eff_floor and cap.max_lookback_days is not None and is_gated:
                art_states[aid] = PeriodState.WAITING_FOR_CONFIRMATION
            # 3b. outside (older than history_floor for uncapped artifact with no explicit beyond_lookback mark)
            elif me < history_floor:
                art_states[aid] = PeriodState.OUTSIDE
            # 4. verified_empty (clean verified_intervals or unavailable mark, subject to read-time rule)
            elif (
                (ym in art_verified_empty[aid] or ym in art_unavail_marks[aid])
                and not _is_inactive(aid, ym)
            ):
                art_states[aid] = PeriodState.VERIFIED_EMPTY
            # 5. missing (due and fetchable)
            else:
                art_states[aid] = PeriodState.MISSING
                # Trashed by user: show MISSING in UI, do not auto-plan refetch
                if not _is_trashed(aid, ym):
                    missing_by_art_lists[aid].append(ym)
                missing_arts.append(aid)

        if not art_states:
            # No artifact was due at this month's boundary (e.g. monthly account with only quarterly/annual artifacts)
            st = PeriodState.ON_FILE if dc > 0 else (PeriodState.SYNCI_ONLY if sc > 0 else PeriodState.OUTSIDE)
            if st == PeriodState.ON_FILE:
                summary["on_file_count"] += 1
            elif st == PeriodState.SYNCI_ONLY:
                summary["synci_only_count"] += 1
            cells.append(PeriodCell(period=ym, state=st, doc_count=dc, synci_count=sc, other_count=oc, families=fams))
            continue

        # Combine artifact states into the period cell state
        # Precedence: on_file > beyond_lookback > waiting_for_confirmation > verified_empty > synci_only > missing > outside
        vals = set(art_states.values())
        if dc > 0 and PeriodState.MISSING not in vals:
            cell_state = PeriodState.ON_FILE
            summary["on_file_count"] += 1
        elif PeriodState.MISSING in vals:
            if sc > 0 and dc == 0:
                cell_state = PeriodState.SYNCI_ONLY
                summary["synci_only_count"] += 1
            else:
                cell_state = PeriodState.MISSING
                summary["missing_count"] += 1
            if any(not _is_trashed(a, ym) for a in missing_arts):
                missing_periods_list.append(ym)
        elif vals <= {PeriodState.ON_FILE}:
            cell_state = PeriodState.ON_FILE
            summary["on_file_count"] += 1
        elif PeriodState.BEYOND_LOOKBACK in vals:
            cell_state = PeriodState.BEYOND_LOOKBACK
            summary["beyond_lookback_count"] += 1
        elif PeriodState.WAITING_FOR_CONFIRMATION in vals:
            cell_state = PeriodState.WAITING_FOR_CONFIRMATION
            summary["waiting_for_confirmation_count"] += 1
        elif PeriodState.VERIFIED_EMPTY in vals:
            cell_state = PeriodState.VERIFIED_EMPTY
            summary["verified_empty_count"] += 1
        elif vals <= {PeriodState.OUTSIDE}:
            cell_state = PeriodState.OUTSIDE
        elif sc > 0:
            cell_state = PeriodState.SYNCI_ONLY
            summary["synci_only_count"] += 1
        else:
            cell_state = PeriodState.MISSING
            summary["missing_count"] += 1
            missing_periods_list.append(ym)

        cells.append(
            PeriodCell(
                period=ym,
                state=cell_state,
                doc_count=dc,
                synci_count=sc,
                other_count=oc,
                families=fams,
                missing_artifacts=tuple(missing_arts),
            )
        )

    # A checked month without a document is quiet for some accounts and a late statement for others.
    # A month the owner marked unavailable is settled either way.
    marked = _extract_unavailable_marks(mark_list)
    ended = str(account.get("status") or "").strip().lower() == "closed" or (
        closed_on is not None and closed_on <= ref_today
    )
    spans = account.get("empty_spans") or ()
    cells = [
        replace(c, account_empty=True)
        if not ended
        and c.state == PeriodState.VERIFIED_EMPTY
        and empty_since(spans, month_end(int(c.period[:4]), int(c.period[5:7])))
        else c
        for c in cells
    ]
    cells = [
        replace(c, not_posted=True)
        if not ended
        and not c.account_empty
        and c.state == PeriodState.VERIFIED_EMPTY
        and c.period not in marked
        and issues_regularly(doc_counts, month_end(int(c.period[:4]), int(c.period[5:7])), cadence)
        else c
        for c in cells
    ]
    summary["not_posted_count"] = sum(1 for c in cells if c.not_posted)

    return AccountCoverageTimeline(
        account_id=acct_id,
        cadence=cadence,
        history_floor=history_floor.isoformat(),
        fetchable_floor=overall_fetchable_floor.isoformat(),
        expected_due_period=due_ym,
        this_period=this_ym,
        periods=tuple(cells),
        missing_periods=tuple(missing_periods_list),
        missing_by_artifact={aid: tuple(ms) for aid, ms in missing_by_art_lists.items() if ms},
        summary=summary,
    )


def mark_proven(timeline: AccountCoverageTimeline, proven_periods: Iterable[str]) -> AccountCoverageTimeline:
    """Flag the on-file periods whose decoded statements reconcile and join the previous period's
    closing: balances prove no movement is missing, beyond the collector's word."""
    proven = set(proven_periods or ())
    if not proven:
        return timeline
    cells = tuple(replace(c, proven=True) if c.period in proven and c.state in (PeriodState.ON_FILE, PeriodState.SYNCI_ONLY)
                  else c for c in timeline.periods)
    summary = dict(timeline.summary)
    summary["proven_count"] = sum(1 for c in cells if c.proven)
    return replace(timeline, periods=cells, summary=summary)


SUBACCOUNT_GROUP_THRESHOLD = 4
_KIND_LABELS: dict[str, str] = {
    "cash": "Cash",
    "savings": "Savings",
    "brokerage": "Brokerage",
    "crypto": "Crypto",
    "commodities": "Commodities",
    "credit": "Credit",
    "loan": "Loan",
    "deposit": "Deposit",
    "other": "Other",
}


def _group_subaccounts_for_grid(subaccounts: list[Mapping[str, Any]]) -> tuple[bool, list[dict[str, Any]]]:
    """Mirror ``groupSubaccountsForBar``: flat when <= 4 active sub-accounts, grouped by ``kind`` when > 4."""
    active = [dict(s) for s in subaccounts if str(s.get("subaccount_id") or "").strip()]
    if not active:
        return False, []
    if len(active) <= SUBACCOUNT_GROUP_THRESHOLD:
        return False, [
            {
                "id": str(s["subaccount_id"]).strip(),
                "type": "subaccount",
                "label": str(s.get("label") or s["subaccount_id"]).strip(),
                "kind": str(s.get("kind") or "").strip().lower(),
                "buckets": [s],
            }
            for s in active
        ]
    groups: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for s in active:
        k = str(s.get("kind") or "").strip().lower() or "other"
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(s)
    items: list[dict[str, Any]] = []
    for k in order:
        buckets = groups[k]
        if len(buckets) == 1:
            b = buckets[0]
            items.append(
                {
                    "id": str(b["subaccount_id"]).strip(),
                    "type": "subaccount",
                    "label": str(b.get("label") or b["subaccount_id"]).strip(),
                    "kind": k,
                    "buckets": buckets,
                }
            )
        else:
            items.append(
                {
                    "id": f"kind:{k}",
                    "type": "kind",
                    "label": _KIND_LABELS.get(k, k.title()),
                    "kind": k,
                    "buckets": buckets,
                }
            )
    return True, items


def compute_account_coverage_grid(
    *,
    account: Mapping[str, Any],
    subaccounts: Iterable[Mapping[str, Any]] = (),
    capabilities: Mapping[str, Any] | None = None,
    documents: Iterable[Mapping[str, Any]] = (),
    inactive_doc_periods: Iterable[tuple[str, str]] = (),
    user_trashed_periods: Iterable[tuple[str, str]] = (),
    sync_states: Iterable[Mapping[str, Any]] = (),
    coverage_marks: Iterable[Mapping[str, Any]] = (),
    requested_artifacts: Iterable[str] | None = None,
    today: date | None = None,
    rolling_backfill_days: int = STANDARD_BACKFILL_DAYS,
    expected_due_period: str | None = None,
    proven_periods: Mapping[str, Iterable[str]] | None = None,
) -> dict[str, Any]:
    """Build the canonical server-computed coverage timeline + thin UI grid payload for one account.

    `proven_periods` maps a sub-account id (``""`` for the whole account) to the periods its decoded
    statements prove (see `mark_proven`).

    - Accounts with ``account_subaccounts`` emit ``mode="subaccounts"`` with one row per sub-account
      (grouped by ``kind`` when >4 buckets, preserving dual-filter IDs) plus an optional
      clickable ``unassigned_row`` (``id="none"``) when ``placement_scope=="none"`` docs exist.
    - Accounts with 0 sub-accounts emit ``mode="account"`` with year rows directly from
      ``compute_period_coverage``. Empty accounts (0 docs) emit ``has_documents=False`` so the UI
      does not paint 36 empty red cells.
    """
    ref_today = today or date.today()
    doc_list = [dict(d) for d in documents]
    subs_list = [dict(s) for s in subaccounts if str(s.get("subaccount_id") or "").strip()]
    base_tl = compute_period_coverage(
        account=account,
        capabilities=capabilities,
        documents=doc_list,
        inactive_doc_periods=inactive_doc_periods,
        user_trashed_periods=user_trashed_periods,
        sync_states=sync_states,
        coverage_marks=coverage_marks,
        requested_artifacts=requested_artifacts,
        today=ref_today,
        rolling_backfill_days=rolling_backfill_days,
        expected_due_period=expected_due_period,
    )
    proven_map = {str(k): set(v) for k, v in (proven_periods or {}).items()}
    base_tl = mark_proven(base_tl, proven_map.get("", ()))
    out = base_tl.to_dict()
    cadence = base_tl.cadence
    on_demand = cadence in NON_PERIODIC_CADENCES or cadence not in PERIODIC_CADENCES
    has_docs = any((c.doc_count > 0 or c.synci_count > 0 or c.other_count > 0) for c in base_tl.periods)
    out["on_demand"] = on_demand
    out["has_documents"] = has_docs
    out["closed_on"] = str(account.get("closed_on") or "")

    if not subs_list:
        # Display years for whole-account grid start at the first month with statement/export or Synci
        # evidence (never starting on a tax-only year or painting 36 empty red cells on an empty account),
        # while still including any earlier backfill-window year that contains missing or waiting cells.
        covered_yms = sorted(c.period for c in base_tl.periods if c.doc_count > 0 or c.synci_count > 0)
        display_missing = sorted(
            {c.period for c in base_tl.periods if c.state == PeriodState.MISSING}
            | set(base_tl.missing_periods)
        )
        if covered_yms:
            first_ev_year = covered_yms[0][:4]
            missing_or_waiting_years = {
                c.period[:4]
                for c in base_tl.periods
                if c.state in (PeriodState.MISSING, PeriodState.WAITING_FOR_CONFIRMATION)
            }
            out["grid_years"] = [
                y for y in out["years"] if y >= first_ev_year or y in missing_or_waiting_years
            ]
            out["first_evidence_period"] = covered_yms[0]
        else:
            out["grid_years"] = []
            out["first_evidence_period"] = ""
        out["display_missing_periods"] = display_missing
        out["mode"] = "account"
        out["grouped"] = False
        out["rows"] = []
        out["unassigned_row"] = None
        return out

    grouped, group_items = _group_subaccounts_for_grid(subs_list)
    sub_tl_by_id: dict[str, AccountCoverageTimeline] = {}
    all_doc_years: set[str] = set()
    for s in subs_list:
        sid = str(s["subaccount_id"]).strip()
        sub_docs = [
            d
            for d in doc_list
            if str(d.get("placement_scope") or "") == "account"
            or sid in (d.get("subaccount_ids") or ())
        ]
        sub_acct = dict(account)
        if str(s.get("cadence") or "").strip():
            sub_acct["close_cadence"] = str(s["cadence"]).strip().lower()
        if s.get("lag_months") is not None:
            sub_acct["lag_months"] = int(s["lag_months"])
        sub_ev = str(s.get("evidence_mode") or "").strip().lower() or "any"
        sub_arts_raw = s.get("artifact_ids")
        sub_req_arts = (
            [str(a).strip() for a in sub_arts_raw if str(a).strip()]
            if isinstance(sub_arts_raw, (list, tuple)) and sub_arts_raw
            else requested_artifacts
        )
        stl = compute_period_coverage(
            account=sub_acct,
            capabilities=capabilities,
            documents=sub_docs,
            inactive_doc_periods=inactive_doc_periods,
            user_trashed_periods=user_trashed_periods,
            sync_states=sync_states,
            coverage_marks=coverage_marks,
            requested_artifacts=sub_req_arts,
            today=ref_today,
            rolling_backfill_days=rolling_backfill_days,
            expected_due_period=expected_due_period,
            evidence_mode=sub_ev,
        )
        stl = mark_proven(stl, proven_map.get(sid, ()))
        sub_tl_by_id[sid] = stl
        for c in stl.periods:
            if c.doc_count > 0 or c.synci_count > 0:
                all_doc_years.add(c.period[:4])

    # Unassigned docs (placement_scope == "none")
    unassigned_docs = [d for d in doc_list if str(d.get("placement_scope") or "none") == "none"]
    unassigned_by_ym: dict[str, dict[str, int]] = {}
    for d in unassigned_docs:
        if str(d.get("accounting_role") or "").strip().lower() == "skip":
            continue
        ev_cls = document_evidence_class(d, capabilities=capabilities)
        if ev_cls == "non_evidence":
            continue
        p_end = parse_iso_date(str(d.get("period_end") or ""))
        p_start = parse_iso_date(str(d.get("period_start") or ""))
        p_label = str(d.get("period_label") or "").strip()
        yms: list[str] = []
        if p_end is not None:
            yms = document_months(p_start, p_end, until=ref_today)
        elif len(p_label) >= 7 and p_label[:4].isdigit() and p_label[4] == "-" and p_label[5:7].isdigit():
            if p_label[:7] <= base_tl.this_period:
                yms = [p_label[:7]]
        for ym in yms:
            all_doc_years.add(ym[:4])
            slot = unassigned_by_ym.setdefault(ym, {"doc_count": 0, "synci_count": 0, "other_count": 0})
            if ev_cls == "synci":
                slot["synci_count"] += 1
            else:
                slot["doc_count"] += 1

    sub_missing_refetchable: set[str] = set()
    sub_missing_display: set[str] = set()
    sub_waiting_yms: set[str] = set()
    for stl in sub_tl_by_id.values():
        sub_missing_refetchable.update(stl.missing_periods)
        for c in stl.periods:
            if c.state == PeriodState.MISSING:
                sub_missing_display.add(c.period)
            elif c.state == PeriodState.WAITING_FOR_CONFIRMATION:
                sub_waiting_yms.add(c.period)
    sub_missing_display |= sub_missing_refetchable
    if all_doc_years:
        for ym in sub_missing_display | sub_waiting_yms:
            all_doc_years.add(ym[:4])

    years_sorted = sorted(all_doc_years, reverse=True) if all_doc_years else []
    grid_rows: list[dict[str, Any]] = []
    for item in group_items:
        bucket_ids = [str(b["subaccount_id"]).strip() for b in item["buckets"]]
        # Combine per-month states across buckets in this row
        by_ym_cells: dict[str, list[PeriodCell]] = {}
        for bid in bucket_ids:
            stl = sub_tl_by_id[bid]
            for c in stl.periods:
                by_ym_cells.setdefault(c.period, []).append(c)
        row_periods: dict[str, dict[str, Any]] = {}
        for ym, clist in sorted(by_ym_cells.items()):
            on_file_buckets = sum(1 for c in clist if c.state == PeriodState.ON_FILE)
            synci_buckets = sum(1 for c in clist if c.state == PeriodState.SYNCI_ONLY)
            states = {c.state for c in clist}
            if ym == base_tl.this_period:
                st = PeriodState.CURRENT
            elif on_file_buckets > 0 and (len(bucket_ids) > 1 or PeriodState.MISSING not in states):
                st = PeriodState.ON_FILE
            elif PeriodState.SYNCI_ONLY in states:
                st = PeriodState.SYNCI_ONLY
            elif PeriodState.MISSING in states:
                st = PeriodState.MISSING
            elif PeriodState.WAITING_FOR_CONFIRMATION in states:
                st = PeriodState.WAITING_FOR_CONFIRMATION
            elif PeriodState.BEYOND_LOOKBACK in states:
                st = PeriodState.BEYOND_LOOKBACK
            elif PeriodState.VERIFIED_EMPTY in states:
                st = PeriodState.VERIFIED_EMPTY
            elif PeriodState.PENDING in states:
                st = PeriodState.PENDING
            else:
                st = PeriodState.OUTSIDE
            row_periods[ym] = {
                "state": st.value,
                "on_file_buckets": on_file_buckets,
                "synci_buckets": synci_buckets,
                "total_buckets": len(bucket_ids),
                "doc_count": sum(c.doc_count for c in clist),
                "synci_count": sum(c.synci_count for c in clist),
            }
            if st == PeriodState.VERIFIED_EMPTY and any(c.not_posted for c in clist):
                row_periods[ym]["not_posted"] = True
        grid_rows.append(
            {
                "id": item["id"],
                "type": item["type"],
                "label": item["label"],
                "kind": item["kind"],
                "bucket_count": len(bucket_ids),
                "periods": row_periods,
            }
        )

    unassigned_row: dict[str, Any] | None = None
    if unassigned_by_ym:
        unassigned_row = {
            "id": "none",
            "type": "unassigned",
            "label": "Not assigned",
            "kind": "",
            "bucket_count": 1,
            "periods": {
                ym: {
                    "state": (
                        PeriodState.CURRENT.value
                        if ym == base_tl.this_period
                        else (PeriodState.ON_FILE.value if counts["doc_count"] > 0 else PeriodState.SYNCI_ONLY.value)
                    ),
                    "on_file_buckets": 1 if counts["doc_count"] > 0 else 0,
                    "synci_buckets": 1 if counts["synci_count"] > 0 else 0,
                    "total_buckets": 1,
                    "doc_count": counts["doc_count"],
                    "synci_count": counts["synci_count"],
                }
                for ym, counts in sorted(unassigned_by_ym.items())
                if counts["doc_count"] > 0 or counts["synci_count"] > 0
            },
        }
        if not unassigned_row["periods"]:
            unassigned_row = None

    out["missing_periods"] = sorted(sub_missing_refetchable)
    out["display_missing_periods"] = sorted(sub_missing_display)
    out["summary"] = {
        **out.get("summary", {}),
        "missing_count": len(sub_missing_display),
        "waiting_for_confirmation_count": len(sub_waiting_yms),
        "not_posted_count": len({c.period for stl in sub_tl_by_id.values() for c in stl.periods if c.not_posted}),
    }
    out["mode"] = "subaccounts"
    out["grouped"] = grouped
    out["years"] = years_sorted
    out["rows"] = grid_rows
    out["unassigned_row"] = unassigned_row
    return out
