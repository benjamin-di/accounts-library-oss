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
    NON_COVERAGE_CATALOG_CATEGORIES as NON_COVERAGE_CATALOG_CATEGORIES,
)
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
    _extract_unresolved_intervals_for_artifact as _extract_unresolved_intervals_for_artifact,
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
    PERIODIC_CADENCES as _PERIODIC_CADENCES,
)
from accounts_library.periods import (
    due_on as _due_on,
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


def _coalesce_date_spans(spans: Iterable[tuple[date, date]]) -> list[tuple[date, date]]:
    """Sort and coalesce overlapping or adjacent ``(start, end)`` date spans."""
    valid = sorted((s, e) for s, e in spans if s <= e)
    if not valid:
        return []
    merged: list[tuple[date, date]] = [valid[0]]
    for s, e in valid[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e + timedelta(days=1):
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return merged


def _subtract_date_spans(
    base: Iterable[tuple[date, date]],
    cuts: Iterable[tuple[date, date]],
) -> list[tuple[date, date]]:
    """Subtract inclusive ``cuts`` date spans from ``base`` date spans."""
    current = _coalesce_date_spans(base)
    if not current:
        return []
    for cs, ce in _coalesce_date_spans(cuts):
        next_spans: list[tuple[date, date]] = []
        for bs, be in current:
            if be < cs or bs > ce:
                next_spans.append((bs, be))
                continue
            if bs < cs:
                next_spans.append((bs, cs - timedelta(days=1)))
            if be > ce:
                next_spans.append((ce + timedelta(days=1), be))
        current = next_spans
        if not current:
            break
    return current


def _extract_verified_daily_spans_by_month(
    sync_state: dict[str, Any] | None,
    *,
    reachable_floor: date,
    today: date,
    cadence: str = "monthly",
    lag_months: int = 0,
    allow_pre_due_check: bool = False,
) -> dict[str, list[tuple[date, date]]]:
    """Return due-qualified verified daily spans per ``YYYY-MM`` after subtracting unresolved intervals."""
    if not sync_state:
        return {}
    details = sync_state.get("details") if isinstance(sync_state.get("details"), dict) else {}
    raw_intervals = details.get("verified_intervals")
    intervals: list[tuple[date, date, date | None]] = []
    if isinstance(raw_intervals, list):
        for item in raw_intervals:
            if not isinstance(item, (list, tuple)) or len(item) not in (2, 3):
                continue
            sd = _parse_iso_date(str(item[0] or ""))
            ed = _parse_iso_date(str(item[1] or ""))
            cd = _parse_iso_date(str(item[2] or "")) if len(item) == 3 and str(item[2] or "").strip() else None
            if sd is not None and ed is not None and sd <= ed:
                intervals.append((sd, ed, cd))
    elif bool(sync_state.get("exhausted")) and not str(details.get("truncated_reason") or "").strip():
        cf = _parse_iso_date(str(sync_state.get("covered_from") or ""))
        ct = _parse_iso_date(str(sync_state.get("covered_to") or ""))
        if cf is not None and ct is not None and cf <= ct:
            intervals.append((cf, ct, None))

    if not intervals:
        return {}

    unresolved = _extract_unresolved_intervals_for_artifact(sync_state)
    if unresolved:
        trimmed: list[tuple[date, date, date | None]] = []
        for sd, ed, cd in intervals:
            eff_cd = cd or ed
            for rem_s, rem_e in _subtract_date_spans([(sd, ed)], unresolved):
                trimmed.append((rem_s, rem_e, eff_cd))
        intervals = trimmed

    eff_cad = cadence if cadence in _PERIODIC_CADENCES else "monthly"
    by_month: dict[str, list[tuple[date, date]]] = {}
    for sd, ed, cd in intervals:
        clamped_sd = max(sd, reachable_floor)
        clamped_ed = min(ed, today)
        if clamped_sd > clamped_ed:
            continue
        eff_checked_on = min(cd, today) if cd is not None else clamped_ed
        for ym, ms, me in _iter_calendar_months(clamped_sd, clamped_ed):
            if me > today:
                continue
            month_due = _due_on(me, eff_cad, lag_months)
            if eff_checked_on >= month_due or (allow_pre_due_check and today < month_due):
                seg_s = max(clamped_sd, ms)
                seg_e = min(clamped_ed, me)
                if seg_s <= seg_e:
                    by_month.setdefault(ym, []).append((seg_s, seg_e))
    return {ym: _coalesce_date_spans(spans) for ym, spans in by_month.items()}


def _select_contiguous_missing_window(
    segments: list[tuple[date, date]],
    *,
    max_span_days: int | None = None,
) -> tuple[date, date]:
    """Select the newest contiguous missing window from sorted daily segments, then clamp to ``max_span_days``."""
    win_from, win_to = segments[-1]
    for seg_s, seg_e in reversed(segments[:-1]):
        if seg_e + timedelta(days=1) < win_from:
            break
        cand_from = min(win_from, seg_s)
        if max_span_days is not None and (win_to - cand_from).days > max_span_days:
            break
        win_from = cand_from
    if max_span_days is not None and (win_to - win_from).days > max_span_days:
        win_from = max(win_from, win_to - timedelta(days=max_span_days))
    if win_to < win_from:
        win_to = win_from
    return win_from, win_to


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
    cap_by_id = {a.artifact_id: a for a in artifacts}

    def _floor_for(aid: str) -> date:
        return floors_map.get(aid, floor)

    def _is_on_demand_artifact(aid: str) -> bool:
        cap = cap_by_id.get(aid)
        if cap is not None:
            return cap.cadence in ON_DEMAND_ACQUISITION_CADENCES or cap.category in NON_COVERAGE_CATALOG_CATEGORIES
        return cadence in ON_DEMAND_ACQUISITION_CADENCES

    def _is_non_blocking_unresolved_on_demand(aid: str) -> bool:
        if ignore_standard_exhausted or not _is_on_demand_artifact(aid):
            return False
        st = state_by_art.get(aid)
        if not st:
            return False
        details = st.get("details") if isinstance(st.get("details"), dict) else {}
        trunc = str(details.get("truncated_reason") or st.get("truncated_reason") or "").strip().lower()
        return trunc == "unresolved_row" or bool(_extract_unresolved_intervals_for_artifact(st))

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
    blocking_ids = tuple(aid for aid in relevant_ids if not _is_non_blocking_unresolved_on_demand(aid))
    all_exhausted = bool(relevant_ids) and all(_is_backfilled(aid) for aid in blocking_ids)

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
        from_d = _incremental_from(blocking_ids or relevant_ids)
        # Recurring listing artifacts with pending unresolved_intervals need a targeted recheck
        # of their unresolved window (clamped to [floor, today]), without triggering full backfill.
        unres_by_art: dict[str, list[tuple[date, date]]] = {}
        for aid in blocking_ids:
            if _is_on_demand_artifact(aid):
                continue
            art_floor = _floor_for(aid)
            clamped: list[tuple[date, date]] = []
            for us, ue in _extract_unresolved_intervals_for_artifact(state_by_art.get(aid)):
                cs = max(us, art_floor)
                ce = min(ue, today)
                if cs <= ce:
                    clamped.append((cs, ce))
            if clamped:
                unres_by_art[aid] = clamped
        if unres_by_art:
            all_unres_arts = tuple(aid for aid in blocking_ids if aid in unres_by_art)
            all_spans = sorted(iv for spans in unres_by_art.values() for iv in spans)
            # Coalesce overlapping/adjacent pending intervals into disjoint contiguous windows
            # and select a single contiguous window (newest first) so disjoint historical gaps
            # never pull verified intervening history into one giant retry.
            contiguous_windows: list[tuple[date, date]] = [all_spans[0]]
            for s, e in all_spans[1:]:
                prev_s, prev_e = contiguous_windows[-1]
                if s <= prev_e + timedelta(days=1):
                    contiguous_windows[-1] = (prev_s, max(prev_e, e))
                else:
                    contiguous_windows.append((s, e))
            win_from, win_to = contiguous_windows[-1]
            target_arts = tuple(
                aid
                for aid in all_unres_arts
                if any(s <= win_to and e >= win_from for s, e in unres_by_art[aid])
            )
            tl = _compute_timeline_missing()
            return SyncPlan(
                kind="resume_backfill",
                from_date=win_from.isoformat(),
                to_date=win_to.isoformat(),
                auto_widen=False,
                artifacts=target_arts,
                label="Resume backfill",
                missing_months=len(tl.missing_periods) if tl is not None else None,
                unexhausted_artifacts=all_unres_arts,
            )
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
                all_gap_arts = tuple(tl.missing_by_artifact.keys()) or artifact_ids
                missing_spans_by_art: dict[str, list[tuple[date, date]]] = {}
                if all_gap_arts:
                    for aid in all_gap_arts:
                        art_missing_yms = tl.missing_by_artifact.get(aid) or tl.missing_periods
                        art_floor = _floor_for(aid)
                        cap = cap_by_id.get(aid)
                        art_cad = cap.cadence if cap is not None else cadence
                        verified_by_month = _extract_verified_daily_spans_by_month(
                            state_by_art.get(aid),
                            reachable_floor=art_floor,
                            today=today,
                            cadence=art_cad,
                            lag_months=lag_months,
                            allow_pre_due_check=False,
                        )
                        art_spans: list[tuple[date, date]] = []
                        for ym in art_missing_yms:
                            y, m = int(ym[:4]), int(ym[5:7])
                            req_s = max(date(y, m, 1), art_floor)
                            req_e = min(_month_end(y, m), today)
                            if req_s > req_e:
                                continue
                            # Inactivity keeps the month open, but a partial
                            # recheck still advances through the days left.
                            rem = _subtract_date_spans([(req_s, req_e)], verified_by_month.get(ym, ()))
                            art_spans.extend(rem or [(req_s, req_e)])
                        if art_spans:
                            missing_spans_by_art[aid] = _coalesce_date_spans(art_spans)
                if missing_spans_by_art:
                    contiguous_windows = _coalesce_date_spans(
                        iv for spans in missing_spans_by_art.values() for iv in spans
                    )
                    win_from, win_to = contiguous_windows[-1]
                    target_arts = tuple(
                        aid
                        for aid in all_gap_arts
                        if any(s <= win_to and e >= win_from for s, e in missing_spans_by_art.get(aid, ()))
                    ) or all_gap_arts
                    target_span_caps = [
                        cap_by_id[aid].max_span_days
                        for aid in target_arts
                        if aid in cap_by_id and cap_by_id[aid].max_span_days is not None
                    ]
                    if target_span_caps:
                        max_span = min(target_span_caps)
                        if (win_to - win_from).days > max_span:
                            win_from = max(win_from, win_to - timedelta(days=max_span))
                            target_arts = tuple(
                                aid
                                for aid in all_gap_arts
                                if any(s <= win_to and e >= win_from for s, e in missing_spans_by_art.get(aid, ()))
                            ) or target_arts
                else:
                    fallback_spans: list[tuple[date, date]] = []
                    for ym in tl.missing_periods:
                        y, m = int(ym[:4]), int(ym[5:7])
                        req_s = max(date(y, m, 1), floor)
                        req_e = min(_month_end(y, m), today)
                        if req_s <= req_e:
                            fallback_spans.append((req_s, req_e))
                    contiguous_windows = _coalesce_date_spans(fallback_spans)
                    win_from, win_to = contiguous_windows[-1]
                    target_arts = all_gap_arts
                return SyncPlan(
                    kind="resume_backfill",
                    from_date=win_from.isoformat(),
                    to_date=win_to.isoformat(),
                    auto_widen=False,
                    artifacts=target_arts,
                    label="Resume backfill",
                    missing_months=len(tl.missing_periods),
                    unexhausted_artifacts=all_gap_arts,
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
    plan_scope_ids = blocking_ids or relevant_ids
    backfilled_ids = tuple(aid for aid in plan_scope_ids if _is_backfilled(aid))
    unexhausted_ids = tuple(aid for aid in plan_scope_ids if not _is_backfilled(aid)) or artifact_ids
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
            max_unresolved_to: date | None = None
            for aid in target_ids:
                if _is_on_demand_artifact(aid):
                    continue
                for _us, ue in _extract_unresolved_intervals_for_artifact(state_by_art.get(aid)):
                    if max_unresolved_to is None or ue > max_unresolved_to:
                        max_unresolved_to = ue
            # When an unexhausted artifact already reached or preceded plan_from (e.g. a
            # partial/provider_error run), retrying through today avoids a degenerate 1-day
            # historical window at plan_from. When unresolved_intervals exist, extend through
            # the latest unresolved end so the questionable window is retried rather than narrowed.
            if max_cf <= plan_from:
                resume_to = today
            elif max_unresolved_to is not None:
                resume_to = min(max(max_cf, max_unresolved_to), today)
            else:
                resume_to = min(max_cf, today)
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
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in state_list:
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row
    per_cap_known: list[set[str]] = []
    cap_fully_covered: dict[str, set[str]] = {}
    cap_verified_by_month: dict[str, dict[str, list[tuple[date, date]]]] = {}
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
        cap_daily_verified = _extract_verified_daily_spans_by_month(
            state_by_art.get(aid),
            reachable_floor=floor,
            today=today,
            cadence=cap.cadence,
            lag_months=lag_months,
            allow_pre_due_check=True,
        )
        if cap_covered or cap_marked or cap_state or cap_daily_verified:
            has_any_prior_evidence = True
        cap_trashed = {ym for a, ym in trashed_set if a in ("", aid)}
        cap_non_trashed_inactive = {ym for a, ym in inactive_set if a in ("", aid)} - cap_trashed
        cap_fully_covered[aid] = cap_covered | cap_marked | cap_trashed
        cap_verified_by_month[aid] = cap_daily_verified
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
        # Subtract exact daily verified intervals from each missing month before selecting
        # and clamping one contiguous missing range (newest first), so partial-month
        # verifications (e.g. Nov 16-30 under max_span_days=14) advance to remaining days.
        missing_segments: list[tuple[date, date]] = []
        for ym, ms, me in missing:
            req_s = max(ms, floor)
            req_e = min(me, today)
            if req_s > req_e:
                continue
            month_uncovered: list[tuple[date, date]] = []
            for cap in primary_caps:
                aid = cap.artifact_id
                if ym in cap_fully_covered[aid]:
                    continue
                rem = _subtract_date_spans([(req_s, req_e)], cap_verified_by_month[aid].get(ym, ()))
                month_uncovered.extend(rem)
            coalesced_month = _coalesce_date_spans(month_uncovered) or [(req_s, req_e)]
            missing_segments.extend(coalesced_month)

        if missing_segments:
            win_from, win_to = _select_contiguous_missing_window(
                missing_segments,
                max_span_days=max_span_days,
            )
        else:
            _ym, ms, me = missing[-1]
            win_from = max(ms, floor)
            win_to = min(me, today)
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
