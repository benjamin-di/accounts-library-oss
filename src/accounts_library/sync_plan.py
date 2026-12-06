"""Provider-agnostic Sync Planner for plug-and-play portal synchronization.

Pure planning logic with ZERO provider-name branches: every decision is driven
solely by account metadata (`account_class`, `acquisition_cadence`, `lag_months`),
dynamic sidecar `/capabilities` metadata (with graceful fallback to
`DEFAULT_CAPTURE_POLICIES`), actor-isolated `provider_sync_state`, active portal
`documents`, and `coverage_marks`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any, Literal

from accounts_library.periods import (
    iter_calendar_months as _iter_calendar_months,
)
from accounts_library.periods import (
    month_end as _month_end,
)
from accounts_library.periods import (
    parse_iso_date as _parse_iso_date,
)
from accounts_library.periods import (
    shift_months as _shift_months,
)
from accounts_library.policy import get_capture_policies

PRIVATE_FUND_BACKFILL_FLOOR = date(2010, 1, 1)
ROLLING_BACKFILL_DAYS = 730

SyncPlanKind = Literal["backfill", "resume_backfill", "incremental"]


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


@dataclass(frozen=True)
class SyncPlan:
    kind: SyncPlanKind
    from_date: str  # YYYY-MM-DD
    to_date: str  # YYYY-MM-DD
    auto_widen: bool
    artifacts: tuple[str, ...]
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "from_date": self.from_date,
            "to_date": self.to_date,
            "auto_widen": self.auto_widen,
            "artifacts": list(self.artifacts),
            "label": self.label,
        }


def overlap_for_cadence(cadence: str, lag_months: int = 0) -> timedelta:
    """Compute safe incremental overlap window for a cadence and reporting lag."""
    cad = (cadence or "monthly").strip().lower()
    lag_days = max(0, int(lag_months or 0)) * 31
    if cad == "daily":
        return timedelta(days=14 + lag_days)
    if cad == "monthly":
        return timedelta(days=45 + lag_days)
    if cad == "quarterly":
        return timedelta(days=100 + lag_days)
    if cad == "annual":
        return timedelta(days=400 + lag_days)
    return timedelta(days=60 + lag_days)


def _positive_int_or_none(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        iv = int(val)
        return iv if iv > 0 else None
    except (TypeError, ValueError):
        return None


def resolve_artifact_capabilities(
    provider: str,
    *,
    account_class: str = "other",
    acquisition_cadence: str = "monthly",
    capabilities: dict[str, Any] | None = None,
    mode: str = "standard",
    requested_artifacts: Iterable[str] | None = None,
) -> list[ArtifactCapability]:
    """Resolve normalized artifact capabilities from `/capabilities` with fallback to `DEFAULT_CAPTURE_POLICIES`."""
    clean_provider = (provider or "").strip().lower()
    clean_mode = (mode or "standard").strip().lower()
    policy = get_capture_policies().get(clean_provider)
    fallback_cadence = (
        acquisition_cadence.strip().lower()
        if acquisition_cadence and acquisition_cadence.strip().lower() not in ("", "none")
        else (policy.default_cadence if policy is not None else "monthly")
    )
    default_period_mode = (
        "listing"
        if account_class == "private_fund" or fallback_cadence in ("quarterly", "annual", "event", "ad_hoc", "on_demand")
        else "listing"
    )

    cap_by_id: dict[str, ArtifactCapability] = {}
    ordered_ids: list[str] = []

    raw_arts = (capabilities or {}).get("artifacts")
    if isinstance(raw_arts, list):
        for entry in raw_arts:
            if not isinstance(entry, dict) or not entry.get("id"):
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


def _compute_backfill_floor(
    *,
    account_class: str,
    today: date,
    artifacts: list[ArtifactCapability],
    opened_on: date | None = None,
) -> tuple[date, date | None]:
    """Return `(floor_date, lookback_cap_floor_or_none)`."""
    base_floor = (
        PRIVATE_FUND_BACKFILL_FLOOR
        if (account_class or "").strip().lower() == "private_fund"
        else (today - timedelta(days=ROLLING_BACKFILL_DAYS))
    )
    cap_floor: date | None = None
    if artifacts and all(a.max_lookback_days is not None for a in artifacts):
        cap_days = max(int(a.max_lookback_days) for a in artifacts if a.max_lookback_days is not None)
        cap_floor = today - timedelta(days=cap_days)
        floor = max(base_floor, cap_floor)
    else:
        floor = base_floor
    if opened_on is not None:
        floor = min(max(floor, opened_on), today)
    return floor, cap_floor


def _covered_months_from_documents(
    documents: Iterable[dict[str, Any]],
    *,
    today: date,
) -> set[str]:
    """Extract `YYYY-MM` periods covered by active portal documents (ignoring Synci, non-statements, and future docs)."""
    covered: set[str] = set()
    today_iso = today.isoformat()
    cur_ym = f"{today.year:04d}-{today.month:02d}"
    for doc in documents:
        channel = str(doc.get("channel") or "").strip().lower()
        family = str(doc.get("artifact_family") or "").strip().lower()
        if channel == "synci" or family in ("synci_capture", "screenshot", "note", "legal"):
            continue
        role = str(doc.get("accounting_role") or "").strip().lower()
        if role in ("archive", "skip", "unmapped"):
            continue
        p_end_str = str(doc.get("period_end") or "").strip()
        p_start_str = str(doc.get("period_start") or "").strip()
        p_label = str(doc.get("period_label") or "").strip()

        p_end = _parse_iso_date(p_end_str)
        p_start = _parse_iso_date(p_start_str)

        if p_end is not None:
            if p_end.isoformat() > today_iso:
                # Ignore future-dated documents when computing historical coverage.
                continue
            if p_start is not None and p_start <= p_end:
                for ym, _ms, me in _iter_calendar_months(p_start, p_end):
                    if (ym < cur_ym and p_end >= me) or (ym == cur_ym and p_end >= today):
                        covered.add(ym)
            else:
                covered.add(f"{p_end.year:04d}-{p_end.month:02d}")
        elif len(p_label) >= 7 and p_label[:4].isdigit() and p_label[4] == "-" and p_label[5:7].isdigit():
            ym = p_label[:7]
            if ym <= cur_ym:
                covered.add(ym)
    return covered


def _marked_months_from_coverage_marks(coverage_marks: Iterable[dict[str, Any]]) -> set[str]:
    marked: set[str] = set()
    for mark in coverage_marks:
        state = str(mark.get("state") or "").strip().lower()
        if state not in ("unavailable", "beyond_lookback"):
            continue
        period = str(mark.get("period") or "").strip()
        if len(period) >= 7 and period[:4].isdigit() and period[4] == "-" and period[5:7].isdigit():
            marked.add(period[:7])
    return marked


def _plan_listing(
    *,
    artifacts: list[ArtifactCapability],
    sync_states: Iterable[dict[str, Any]],
    floor: date,
    cap_floor: date | None,
    today: date,
    cadence: str,
    lag_months: int,
    ignore_standard_exhausted: bool = False,
) -> SyncPlan:
    artifact_ids = tuple(a.artifact_id for a in artifacts)
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in sync_states:
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row

    def _is_backfilled(aid: str) -> bool:
        if ignore_standard_exhausted:
            return False
        st = state_by_art.get(aid) or {}
        if not bool(st.get("exhausted")):
            return False
        cf = _parse_iso_date(str(st.get("covered_from") or ""))
        return not (cf is not None and cf > floor)

    relevant_ids = artifact_ids if artifact_ids else tuple(state_by_art.keys())
    all_exhausted = bool(relevant_ids) and all(_is_backfilled(aid) for aid in relevant_ids)

    if all_exhausted:
        covered_to_dates: list[date] = []
        for aid in relevant_ids:
            d = _parse_iso_date(str(state_by_art[aid].get("covered_to") or ""))
            if d is not None:
                covered_to_dates.append(d)
        anchor = min(min(covered_to_dates), today) if covered_to_dates else today
        eff_cadence = artifacts[0].cadence if artifacts else cadence
        from_d = (anchor - overlap_for_cadence(eff_cadence, lag_months)).replace(day=1)
        if cap_floor is not None:
            from_d = max(from_d, cap_floor)
        if from_d > today:
            from_d = today
        return SyncPlan(
            kind="incremental",
            from_date=from_d.isoformat(),
            to_date=today.isoformat(),
            auto_widen=True,
            artifacts=artifact_ids,
            label="Sync new",
        )

    # Not yet exhausted: only target unexhausted artifacts on resume.
    unexhausted_ids = tuple(aid for aid in relevant_ids if not _is_backfilled(aid)) or artifact_ids
    has_any_exhausted = any(_is_backfilled(aid) for aid in relevant_ids)
    unexhausted_covered_from: list[date] = []
    unstarted_ids: list[str] = []
    for aid in unexhausted_ids:
        st = None if ignore_standard_exhausted else state_by_art.get(aid)
        cf = _parse_iso_date(str((st or {}).get("covered_from") or ""))
        if cf is not None:
            unexhausted_covered_from.append(cf)
        else:
            unstarted_ids.append(aid)

    if unexhausted_covered_from or has_any_exhausted:
        if unstarted_ids and unexhausted_covered_from:
            target_ids = tuple(unstarted_ids)
            resume_to = today
        elif unexhausted_covered_from:
            target_ids = unexhausted_ids
            resume_to = min(max(unexhausted_covered_from), today)
            if resume_to < floor:
                resume_to = floor
        else:
            target_ids = unexhausted_ids
            resume_to = today
        return SyncPlan(
            kind="resume_backfill",
            from_date=floor.isoformat(),
            to_date=resume_to.isoformat(),
            auto_widen=False,
            artifacts=target_ids,
            label="Resume backfill",
        )

    return SyncPlan(
        kind="backfill",
        from_date=floor.isoformat(),
        to_date=today.isoformat(),
        auto_widen=False,
        artifacts=unexhausted_ids,
        label=f"Backfill {floor.year}–present",
    )


def _covered_months_from_sync_states(
    artifacts: list[ArtifactCapability],
    sync_states: Iterable[dict[str, Any]],
    *,
    today: date,
) -> set[str]:
    """Months exhaustively checked across all requested range/single_period artifacts."""
    artifact_ids = [a.artifact_id for a in artifacts]
    if not artifact_ids:
        return set()
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in sync_states:
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row
    per_art_months: list[set[str]] = []
    for aid in artifact_ids:
        st = state_by_art.get(aid)
        if not st or not bool(st.get("exhausted")):
            return set()
        cf = _parse_iso_date(str(st.get("covered_from") or ""))
        ct = _parse_iso_date(str(st.get("covered_to") or ""))
        if cf is None or ct is None or cf > ct:
            return set()
        clamped_ct = min(ct, today)
        per_art_months.append({ym for ym, _, _ in _iter_calendar_months(cf, clamped_ct)})
    if not per_art_months:
        return set()
    common = set(per_art_months[0])
    for s in per_art_months[1:]:
        common &= s
    return common


def _plan_range_or_single_period(
    *,
    artifacts: list[ArtifactCapability],
    documents: Iterable[dict[str, Any]],
    coverage_marks: Iterable[dict[str, Any]],
    sync_states: Iterable[dict[str, Any]] = (),
    floor: date,
    today: date,
) -> SyncPlan:
    artifact_ids = tuple(a.artifact_id for a in artifacts)
    covered = _covered_months_from_documents(documents, today=today)
    marked = _marked_months_from_coverage_marks(coverage_marks)
    state_covered = _covered_months_from_sync_states(artifacts, sync_states, today=today)
    known = covered | marked | state_covered

    # Historical periods are completed calendar months in [floor, prev_month_end].
    prev_month_anchor = _shift_months(date(today.year, today.month, 1), -1)
    prev_month_end = _month_end(prev_month_anchor.year, prev_month_anchor.month)
    all_months = _iter_calendar_months(floor, prev_month_end)
    missing = [(ym, ms, me) for (ym, ms, me) in all_months if ym not in known]

    span_caps = [a.max_span_days for a in artifacts if a.max_span_days is not None]
    max_span_days = min(span_caps) if span_caps else None

    if missing:
        # Take the oldest contiguous missing gap window.
        gap_start_ym, gap_start_d, gap_end_d = missing[0]
        gap_prev_ym = gap_start_ym
        for ym, _ms, me in missing[1:]:
            # Check if `ym` is the immediate next calendar month after `gap_prev_ym`.
            py, pm = int(gap_prev_ym[:4]), int(gap_prev_ym[5:7])
            ny, nm = (py + 1, 1) if pm == 12 else (py, pm + 1)
            if ym != f"{ny:04d}-{nm:02d}":
                break
            candidate_end = me
            if max_span_days is not None and (candidate_end - max(gap_start_d, floor)).days > max_span_days:
                break
            gap_end_d = candidate_end
            gap_prev_ym = ym

        win_from = max(gap_start_d, floor)
        win_to = min(gap_end_d, today)
        if max_span_days is not None and (win_to - win_from).days > max_span_days:
            win_to = min(today, win_from + timedelta(days=max_span_days))
        if win_to < win_from:
            win_to = win_from

        is_fresh = len(covered) == 0 and len(marked) == 0 and len(state_covered) == 0
        if is_fresh:
            if max_span_days is None:
                win_to = today
                label = f"Backfill {win_from.year}–present"
            else:
                label = f"Backfill {win_from.strftime('%Y-%m')}–{win_to.strftime('%Y-%m')}"
            return SyncPlan(
                kind="backfill",
                from_date=win_from.isoformat(),
                to_date=win_to.isoformat(),
                auto_widen=False,
                artifacts=artifact_ids,
                label=label,
            )
        return SyncPlan(
            kind="resume_backfill",
            from_date=win_from.isoformat(),
            to_date=win_to.isoformat(),
            auto_widen=False,
            artifacts=artifact_ids,
            label="Resume backfill",
        )

    # No historical gaps remain -> incremental current/previous month.
    inc_from = max(date(prev_month_anchor.year, prev_month_anchor.month, 1), floor)
    if inc_from > today:
        inc_from = today
    return SyncPlan(
        kind="incremental",
        from_date=inc_from.isoformat(),
        to_date=today.isoformat(),
        auto_widen=True,
        artifacts=artifact_ids,
        label="Sync new",
    )


def _filter_sync_states_for_account(
    sync_states: Iterable[dict[str, Any]],
    account_id: str,
) -> list[dict[str, Any]]:
    """Select sync state rows applicable to `account_id`.

    When `account_id` is non-empty, rows scoped to a different non-empty `account_id` are ignored,
    and per-(provider, artifact_id) rows matching `account_id` are monotonically merged with any
    provider-wide (`account_id=''`) row (`min(covered_from)`, `max(covered_to)`, `ex1 or ex2`,
    preferring account-scoped metadata).
    """
    target = (account_id or "").strip()
    if not target:
        return [row for row in sync_states if not str(row.get("account_id") or "").strip()]
    acct_rows: dict[tuple[str, str], dict[str, Any]] = {}
    legacy_rows: dict[tuple[str, str], dict[str, Any]] = {}
    ordered_keys: list[tuple[str, str]] = []
    for row in sync_states:
        row_acct = str(row.get("account_id") or "").strip()
        if row_acct and row_acct != target:
            continue
        aid = str(row.get("artifact_id") or "").strip()
        if not aid:
            continue
        prov = str(row.get("provider") or "").strip().lower()
        key = (prov, aid)
        if key not in ordered_keys:
            ordered_keys.append(key)
        if row_acct == target:
            acct_rows[key] = row
        else:
            legacy_rows[key] = row
    out: list[dict[str, Any]] = []
    for key in ordered_keys:
        a_row = acct_rows.get(key)
        l_row = legacy_rows.get(key)
        if a_row is not None and l_row is not None:
            a_cf = str(a_row.get("covered_from") or "").strip()
            l_cf = str(l_row.get("covered_from") or "").strip()
            a_ct = str(a_row.get("covered_to") or "").strip()
            l_ct = str(l_row.get("covered_to") or "").strip()
            a_det = a_row.get("details") if isinstance(a_row.get("details"), dict) else {}
            l_det = l_row.get("details") if isinstance(l_row.get("details"), dict) else {}
            merged = {
                **a_row,
                "covered_from": min(a_cf, l_cf) if (a_cf and l_cf) else (a_cf or l_cf),
                "covered_to": max(a_ct, l_ct) if (a_ct and l_ct) else (a_ct or l_ct),
                "exhausted": bool(a_row.get("exhausted")) or bool(l_row.get("exhausted")),
            }
            if a_det or l_det:
                merged["details"] = {**l_det, **a_det}
            out.append(merged)
        elif a_row is not None:
            out.append(a_row)
        elif l_row is not None:
            out.append(l_row)
    return out


def compute_sync_plan(
    *,
    account: dict[str, Any] | None = None,
    provider: str = "",
    account_id: str = "",
    capabilities: dict[str, Any] | None = None,
    sync_states: Iterable[dict[str, Any]] = (),
    documents: Iterable[dict[str, Any]] = (),
    coverage_marks: Iterable[dict[str, Any]] = (),
    mode: str = "standard",
    requested_artifacts: Iterable[str] | None = None,
    today: date | None = None,
) -> SyncPlan:
    """Compute a provider-agnostic `SyncPlan` for an account/provider."""
    ref_today = today or date.today()
    acct = account or {}
    eff_provider = (provider or str(acct.get("provider") or "")).strip().lower()
    eff_account_id = (account_id or str(acct.get("account_id") or "")).strip()
    scoped_sync_states = _filter_sync_states_for_account(sync_states, eff_account_id)
    account_class = str(acct.get("account_class") or "other").strip().lower()
    cadence = str(acct.get("acquisition_cadence") or "monthly").strip().lower()
    lag_months = int(acct.get("lag_months") or 0)

    artifacts = resolve_artifact_capabilities(
        eff_provider,
        account_class=account_class,
        acquisition_cadence=cadence,
        capabilities=capabilities,
        mode=mode,
        requested_artifacts=requested_artifacts,
    )
    opened_on = _parse_iso_date(str(acct.get("opened_on") or ""))
    floor, cap_floor = _compute_backfill_floor(
        account_class=account_class,
        today=ref_today,
        artifacts=artifacts,
        opened_on=opened_on,
    )

    clean_mode = (mode or "standard").strip().lower()
    policy = get_capture_policies().get(eff_provider)
    has_range_only = clean_mode != "archive" and bool(artifacts) and all(a.period_mode in ("range", "single_period") for a in artifacts)
    if has_range_only:
        return _plan_range_or_single_period(
            artifacts=artifacts,
            documents=documents,
            coverage_marks=coverage_marks,
            sync_states=scoped_sync_states,
            floor=floor,
            today=ref_today,
        )

    ignore_std = bool(
        clean_mode == "archive"
        and policy is not None
        and not policy.archive_artifacts
        and policy.archive_options
    )
    return _plan_listing(
        artifacts=artifacts,
        sync_states=scoped_sync_states,
        floor=floor,
        cap_floor=cap_floor,
        today=ref_today,
        cadence=cadence,
        lag_months=lag_months,
        ignore_standard_exhausted=ignore_std,
    )
