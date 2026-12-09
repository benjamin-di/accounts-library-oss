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

from accounts_library.coverage_timeline import (
    PRIVATE_FUND_BACKFILL_FLOOR as PRIVATE_FUND_BACKFILL_FLOOR,
)
from accounts_library.coverage_timeline import (
    ROLLING_BACKFILL_DAYS as ROLLING_BACKFILL_DAYS,
)
from accounts_library.coverage_timeline import (
    ArtifactCapability as ArtifactCapability,
)
from accounts_library.coverage_timeline import (
    _coalesce_date_intervals as _coalesce_date_intervals,
)
from accounts_library.coverage_timeline import (
    _covered_months_from_documents as _covered_months_from_documents,
)
from accounts_library.coverage_timeline import (
    _extract_doc_artifact_id as _extract_doc_artifact_id,
)
from accounts_library.coverage_timeline import (
    _extract_verified_months_for_artifact as _extract_verified_months_for_artifact,
)
from accounts_library.coverage_timeline import (
    _filter_sync_states_for_account as _filter_sync_states_for_account,
)
from accounts_library.coverage_timeline import (
    _merge_sync_state_rows as _merge_sync_state_rows,
)
from accounts_library.coverage_timeline import (
    compute_period_coverage,
)
from accounts_library.coverage_timeline import (
    resolve_account_routing_artifacts as resolve_account_routing_artifacts,
)
from accounts_library.coverage_timeline import (
    resolve_artifact_capabilities as resolve_artifact_capabilities,
)
from accounts_library.coverage_timeline import (
    resolve_known_artifact_ids as resolve_known_artifact_ids,
)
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

SyncPlanKind = Literal["backfill", "resume_backfill", "incremental"]

# Acquisition cadences of accounts whose portal is checked whenever something new is announced.
ON_DEMAND_ACQUISITION_CADENCES: frozenset[str] = frozenset({"on_demand", "ad_hoc", "event"})


@dataclass(frozen=True)
class SyncPlan:
    kind: SyncPlanKind
    from_date: str  # YYYY-MM-DD
    to_date: str  # YYYY-MM-DD
    auto_widen: bool
    artifacts: tuple[str, ...]
    label: str
    missing_months: int | None = None
    unexhausted_artifacts: tuple[str, ...] = ()
    #: The run lists the portal's whole history for this account (an on-demand postbox check), so
    #: whatever it does not return for the account is not in the portal.
    full_listing: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "from_date": self.from_date,
            "to_date": self.to_date,
            "auto_widen": self.auto_widen,
            "artifacts": list(self.artifacts),
            "label": self.label,
        }
        if self.missing_months is not None:
            out["missing_months"] = self.missing_months
        if self.unexhausted_artifacts:
            out["unexhausted_artifacts"] = list(self.unexhausted_artifacts)
        if self.full_listing:
            out["full_listing"] = True
        return out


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


def _compute_artifact_backfill_floors(
    *,
    account_class: str,
    today: date,
    artifacts: list[ArtifactCapability],
    opened_on: date | None = None,
) -> dict[str, date]:
    """Return per-artifact effective backfill floors clamped by `max_lookback_days` and `opened_on`."""
    base_floor = (
        PRIVATE_FUND_BACKFILL_FLOOR
        if (account_class or "").strip().lower() == "private_fund"
        else (today - timedelta(days=ROLLING_BACKFILL_DAYS))
    )
    floors: dict[str, date] = {}
    for cap in artifacts:
        eff = (
            max(base_floor, today - timedelta(days=int(cap.max_lookback_days)))
            if cap.max_lookback_days is not None
            else base_floor
        )
        if opened_on is not None:
            eff = min(max(eff, opened_on), today)
        floors[cap.artifact_id] = eff
    return floors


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


def _marked_months_from_coverage_marks(
    coverage_marks: Iterable[dict[str, Any]],
    *,
    artifact: ArtifactCapability | None = None,
) -> set[str]:
    marked: set[str] = set()
    want_aid = artifact.artifact_id.strip().lower() if artifact is not None else ""
    for mark in coverage_marks:
        state = str(mark.get("state") or "").strip().lower()
        if state not in ("unavailable", "beyond_lookback"):
            continue
        if want_aid:
            mark_fam = str(mark.get("artifact_family") or mark.get("artifact_id") or "").strip().lower()
            if mark_fam and mark_fam != want_aid:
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
    artifact_floors: dict[str, date] | None = None,
    account: dict[str, Any] | None = None,
    capabilities: dict[str, Any] | None = None,
    documents: Iterable[dict[str, Any]] = (),
    coverage_marks: Iterable[dict[str, Any]] = (),
    inactive_doc_periods: Iterable[tuple[str, str]] = (),
    user_trashed_periods: Iterable[tuple[str, str]] = (),
) -> SyncPlan:
    artifact_ids = tuple(a.artifact_id for a in artifacts)
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in sync_states:
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row

    floors_map = artifact_floors or {}

    def _floor_for(aid: str) -> date:
        return floors_map.get(aid, floor)

    def _is_backfilled(aid: str) -> bool:
        if ignore_standard_exhausted:
            return False
        st = state_by_art.get(aid) or {}
        if not bool(st.get("exhausted")):
            return False
        cf = _parse_iso_date(str(st.get("covered_from") or ""))
        return not (cf is not None and cf > _floor_for(aid))

    def _is_skipped_unstarted(aid: str) -> bool:
        if ignore_standard_exhausted:
            return False
        st = state_by_art.get(aid)
        if not st:
            return False
        details = st.get("details") if isinstance(st.get("details"), dict) else {}
        trunc = str(details.get("truncated_reason") or st.get("truncated_reason") or "").strip()
        last_status = str(st.get("last_status") or "").strip().lower()
        return bool(trunc) or last_status in ("skipped", "error", "partial")

    def _incremental_from(ids: Iterable[str]) -> date:
        covered_to_dates: list[date] = []
        for aid in ids:
            st = state_by_art.get(aid)
            if not st:
                continue
            d = _parse_iso_date(str(st.get("covered_to") or ""))
            if d is not None:
                covered_to_dates.append(d)
        anchor = min(min(covered_to_dates), today) if covered_to_dates else today
        eff_cadence = artifacts[0].cadence if artifacts else cadence
        from_d = (anchor - overlap_for_cadence(eff_cadence, lag_months)).replace(day=1)
        if cap_floor is not None:
            from_d = max(from_d, cap_floor)
        if from_d > today:
            from_d = today
        return from_d

    relevant_ids = artifact_ids if artifact_ids else tuple(state_by_art.keys())
    all_exhausted = bool(relevant_ids) and all(_is_backfilled(aid) for aid in relevant_ids)

    inactive_list = list(inactive_doc_periods)
    trashed_list = list(user_trashed_periods)

    def _compute_timeline_missing() -> Any:
        if account is None or ignore_standard_exhausted:
            return None
        return compute_period_coverage(
            account=account,
            capabilities=capabilities,
            documents=documents,
            inactive_doc_periods=inactive_list,
            user_trashed_periods=trashed_list,
            sync_states=list(state_by_art.values()),
            coverage_marks=coverage_marks,
            requested_artifacts=list(artifact_ids) if artifact_ids else None,
            today=today,
        )

    if all_exhausted:
        from_d = _incremental_from(relevant_ids)
        # Check for true interior historical gaps strictly older than the incremental overlap
        # window so sticky exhausted=1 cannot hide interior missing months or unbound docs
        # while healthy monthly accounts stay on Sync new (incremental).
        has_explicit_vi = any(
            isinstance(((state_by_art.get(aid) or {}).get("details") or {}).get("verified_intervals"), list)
            for aid in relevant_ids
        )
        if (has_explicit_vi or bool(inactive_list)) and account is not None:
            tl = _compute_timeline_missing()
            inc_from_ym = f"{from_d.year:04d}-{from_d.month:02d}"
            has_interior_gap = bool(tl is not None and any(ym < inc_from_ym for ym in tl.missing_periods))
            if has_interior_gap and tl is not None:
                first_m = tl.missing_periods[0]
                last_m = tl.missing_periods[-1]
                ly, lm = int(last_m[:4]), int(last_m[5:7])
                gap_from = max(date(int(first_m[:4]), int(first_m[5:7]), 1), floor)
                gap_to = min(_month_end(ly, lm), today)
                gap_arts = tuple(tl.missing_by_artifact.keys()) or artifact_ids
                return SyncPlan(
                    kind="resume_backfill",
                    from_date=gap_from.isoformat(),
                    to_date=gap_to.isoformat(),
                    auto_widen=False,
                    artifacts=gap_arts,
                    label="Resume backfill",
                    missing_months=len(tl.missing_periods),
                    unexhausted_artifacts=gap_arts,
                )
        return SyncPlan(
            kind="incremental",
            from_date=from_d.isoformat(),
            to_date=today.isoformat(),
            auto_widen=True,
            artifacts=artifact_ids,
            label="Sync new",
        )

    # Not yet exhausted: target unexhausted artifacts, keeping healthy backfilled artifacts
    # in the plan if an unstarted artifact was skipped/truncated without progress.
    backfilled_ids = tuple(aid for aid in relevant_ids if _is_backfilled(aid))
    unexhausted_ids = tuple(aid for aid in relevant_ids if not _is_backfilled(aid)) or artifact_ids
    has_any_exhausted = bool(backfilled_ids)
    unexhausted_covered_from: list[date] = []
    unstarted_ids: list[str] = []
    for aid in unexhausted_ids:
        st = None if ignore_standard_exhausted else state_by_art.get(aid)
        cf = _parse_iso_date(str((st or {}).get("covered_from") or ""))
        if cf is not None:
            unexhausted_covered_from.append(cf)
        else:
            unstarted_ids.append(aid)

    has_skipped_unstarted = any(_is_skipped_unstarted(aid) for aid in unstarted_ids)

    if unexhausted_covered_from or has_any_exhausted:
        if has_any_exhausted and has_skipped_unstarted:
            target_ids = relevant_ids
            unexhausted_floor = min((_floor_for(aid) for aid in unexhausted_ids), default=floor)
            inc_from = max(_incremental_from(backfilled_ids), floor)
            plan_from = min(unexhausted_floor, inc_from)
            resume_to = today
        elif unstarted_ids and unexhausted_covered_from:
            target_ids = tuple(unstarted_ids)
            plan_from = min((_floor_for(aid) for aid in target_ids), default=floor)
            resume_to = today
        elif unexhausted_covered_from:
            target_ids = unexhausted_ids
            plan_from = min((_floor_for(aid) for aid in target_ids), default=floor)
            max_cf = max(unexhausted_covered_from)
            # When an unexhausted artifact already reached or preceded plan_from (e.g. a
            # partial/provider_error run), retrying through today avoids a degenerate 1-day
            # historical window at plan_from.
            resume_to = today if max_cf <= plan_from else min(max_cf, today)
        else:
            target_ids = unexhausted_ids
            plan_from = min((_floor_for(aid) for aid in target_ids), default=floor)
            resume_to = today
        tl_missing = _compute_timeline_missing()
        return SyncPlan(
            kind="resume_backfill",
            from_date=plan_from.isoformat(),
            to_date=resume_to.isoformat(),
            auto_widen=False,
            artifacts=target_ids,
            label="Resume backfill",
            missing_months=len(tl_missing.missing_periods) if tl_missing is not None else None,
            unexhausted_artifacts=unexhausted_ids,
        )

    plan_from = min((_floor_for(aid) for aid in unexhausted_ids), default=floor)
    tl_missing = _compute_timeline_missing()
    return SyncPlan(
        kind="backfill",
        from_date=plan_from.isoformat(),
        to_date=today.isoformat(),
        auto_widen=False,
        artifacts=unexhausted_ids,
        label=f"Backfill {plan_from.year}–present",
        missing_months=len(tl_missing.missing_periods) if tl_missing is not None else None,
        unexhausted_artifacts=unexhausted_ids,
    )


def _covered_months_from_sync_states(
    artifacts: list[ArtifactCapability],
    sync_states: Iterable[dict[str, Any]],
    *,
    today: date,
    floor: date | None = None,
    lag_months: int = 0,
) -> set[str]:
    """Months exhaustively checked across all requested range/single_period artifacts."""
    if not artifacts:
        return set()
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in sync_states:
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row
    reachable_floor = floor or date(1970, 1, 1)
    per_art_months: list[set[str]] = []
    for cap in artifacts:
        st = state_by_art.get(cap.artifact_id)
        if not st:
            return set()
        months = _extract_verified_months_for_artifact(
            st,
            reachable_floor=reachable_floor,
            today=today,
            cadence=cap.cadence,
            lag_months=lag_months,
            allow_pre_due_check=True,
        )
        if not months:
            return set()
        per_art_months.append(months)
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
    lag_months: int = 0,
    inactive_doc_periods: Iterable[tuple[str, str]] = (),
    user_trashed_periods: Iterable[tuple[str, str]] = (),
) -> SyncPlan:
    artifact_ids = tuple(a.artifact_id for a in artifacts)
    doc_list = list(documents)
    mark_list = list(coverage_marks)
    state_list = list(sync_states)
    inactive_set: set[tuple[str, str]] = {
        (str(a or "").strip(), str(p or "").strip()[:7]) for a, p in inactive_doc_periods
    }
    trashed_set: set[tuple[str, str]] = {
        (str(a or "").strip(), str(p or "").strip()[:7]) for a, p in user_trashed_periods
    }
    # When single_period artifacts are planned alongside auxiliary range snapshots (e.g. monthly + nav-csv),
    # drive document/mark coverage from the single_period artifact(s) so missing snapshots never mask or spuriously reopen months.
    primary_caps = [a for a in artifacts if a.period_mode == "single_period"] or list(artifacts)
    require_aid = len(primary_caps) >= 2
    per_cap_known: list[set[str]] = []
    has_any_prior_evidence = False
    for cap in primary_caps:
        aid = cap.artifact_id
        cap_covered = _covered_months_from_documents(
            doc_list, today=today, artifact=cap, require_artifact_id=require_aid
        )
        cap_marked = _marked_months_from_coverage_marks(mark_list, artifact=cap)
        cap_state = _covered_months_from_sync_states(
            [cap], state_list, today=today, floor=floor, lag_months=lag_months
        )
        if cap_covered or cap_marked or cap_state:
            has_any_prior_evidence = True
        cap_trashed = {ym for a, ym in trashed_set if a in ("", aid)}
        cap_non_trashed_inactive = {ym for a, ym in inactive_set if a in ("", aid)} - cap_trashed
        cap_known = cap_covered | cap_marked | (cap_state - cap_non_trashed_inactive) | cap_trashed
        per_cap_known.append(cap_known)
    known = set.intersection(*per_cap_known) if per_cap_known else set()

    # Historical periods are completed calendar months in [floor, prev_month_end].
    prev_month_anchor = _shift_months(date(today.year, today.month, 1), -1)
    prev_month_end = _month_end(prev_month_anchor.year, prev_month_anchor.month)
    all_months = _iter_calendar_months(floor, prev_month_end)
    missing = [(ym, ms, me) for (ym, ms, me) in all_months if ym not in known]

    span_caps = [a.max_span_days for a in artifacts if a.max_span_days is not None]
    max_span_days = min(span_caps) if span_caps else None

    if missing:
        # Take the newest contiguous missing gap window (walking backward up to max_span_days).
        gap_end_ym, gap_start_d, gap_end_d = missing[-1]
        gap_next_ym = gap_end_ym
        for ym, ms, _me in reversed(missing[:-1]):
            # Check if `ym` is the immediate previous calendar month before `gap_next_ym`.
            ny, nm = int(gap_next_ym[:4]), int(gap_next_ym[5:7])
            py, pm = (ny - 1, 12) if nm == 1 else (ny, nm - 1)
            if ym != f"{py:04d}-{pm:02d}":
                break
            candidate_start = max(ms, floor)
            if max_span_days is not None and (min(gap_end_d, today) - candidate_start).days > max_span_days:
                break
            gap_start_d = ms
            gap_next_ym = ym

        win_from = max(gap_start_d, floor)
        win_to = min(gap_end_d, today)
        if max_span_days is not None and (win_to - win_from).days > max_span_days:
            win_from = max(win_from, win_to - timedelta(days=max_span_days))
        if win_to < win_from:
            win_to = win_from

        is_fresh = not has_any_prior_evidence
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
                missing_months=len(missing),
            )
        return SyncPlan(
            kind="resume_backfill",
            from_date=win_from.isoformat(),
            to_date=win_to.isoformat(),
            auto_widen=False,
            artifacts=artifact_ids,
            label="Resume backfill",
            missing_months=len(missing),
        )

    # No historical gaps remain -> incremental current/previous month (clamped to max_span_days, month-aligned).
    inc_from = max(date(prev_month_anchor.year, prev_month_anchor.month, 1), floor)
    if max_span_days is not None and (today - inc_from).days > max_span_days:
        cur_month_start = date(today.year, today.month, 1)
        inc_from = min(today, max(inc_from, cur_month_start, today - timedelta(days=max_span_days)))
    if inc_from > today:
        inc_from = today
    return SyncPlan(
        kind="incremental",
        from_date=inc_from.isoformat(),
        to_date=today.isoformat(),
        auto_widen=True,
        artifacts=artifact_ids,
        label="Sync new",
        missing_months=0,
    )


def compute_sync_plan(
    *,
    account: dict[str, Any] | None = None,
    provider: str = "",
    account_id: str = "",
    capabilities: dict[str, Any] | None = None,
    sync_states: Iterable[dict[str, Any]] = (),
    documents: Iterable[dict[str, Any]] = (),
    coverage_marks: Iterable[dict[str, Any]] = (),
    inactive_doc_periods: Iterable[tuple[str, str]] = (),
    user_trashed_periods: Iterable[tuple[str, str]] = (),
    mode: str = "standard",
    requested_artifacts: Iterable[str] | None = None,
    today: date | None = None,
) -> SyncPlan:
    """Compute a provider-agnostic `SyncPlan` for an account/provider."""
    ref_today = today or date.today()
    acct = account or {}
    eff_provider = (provider or str(acct.get("provider") or "")).strip().lower()
    eff_account_id = (account_id or str(acct.get("account_id") or "")).strip()
    portal_wide = isinstance(capabilities, dict) and capabilities.get("supports_accounts") is False
    scoped_sync_states = _filter_sync_states_for_account(
        sync_states, eff_account_id, portal_wide=portal_wide
    )
    account_class = str(acct.get("account_class") or "other").strip().lower()
    cadence = str(acct.get("close_cadence") or acct.get("acquisition_cadence") or "monthly").strip().lower()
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
    artifact_floors = _compute_artifact_backfill_floors(
        account_class=account_class,
        today=ref_today,
        artifacts=artifacts,
        opened_on=opened_on,
    )

    clean_mode = (mode or "standard").strip().lower()
    acquisition = str(acct.get("acquisition_cadence") or "").strip().lower()
    if (
        clean_mode == "standard"
        and acquisition in ON_DEMAND_ACQUISITION_CADENCES
        and artifacts
        and all(a.period_mode == "listing" for a in artifacts)
    ):
        # On-demand listing portals (an insurer's postbox) post documents at no fixed rhythm and
        # list their whole history. Check all of it every time: files already held are skipped by
        # name, and no sibling account's sync state can narrow this account's check. Range and
        # single-period providers keep their span-limited planner below.
        return SyncPlan(
            kind="backfill",
            from_date=floor.isoformat(),
            to_date=ref_today.isoformat(),
            auto_widen=False,
            artifacts=tuple(a.artifact_id for a in artifacts),
            label="Check all documents",
            full_listing=True,
        )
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
            lag_months=lag_months,
            inactive_doc_periods=inactive_doc_periods,
            user_trashed_periods=user_trashed_periods,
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
        artifact_floors=artifact_floors,
        account={**acct, "provider": eff_provider, "account_id": eff_account_id},
        capabilities=capabilities,
        documents=documents,
        coverage_marks=coverage_marks,
        inactive_doc_periods=inactive_doc_periods,
        user_trashed_periods=user_trashed_periods,
    )
