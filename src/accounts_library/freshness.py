"""Single-axis Coverage & Freshness engine for accounts-library.

Evaluates periodic statement coverage using calendar periods + publication grace
(``due_on(P) = shift_months(P, lag_months) + grace(cadence)``), honors ``closed_on``
final-period obligations, accepts mid-month billing cycles
(``period_end >= max(period_start(P), P - 14 days)``), gates zero-activity clean checks
on ``last_clean_check_to >= due_on(P)`` to avoid early-month blind spots, and reports
automated feed health separately.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime, timedelta
from typing import Any

from accounts_library.channels import MANUAL_CHANNELS, STATEMENT_RUNNER_CHANNELS
from accounts_library.periods import (
    CADENCE_GRACE_DAYS as CADENCE_GRACE_DAYS,
)
from accounts_library.periods import (
    NON_PERIODIC_CADENCES,
    PERIOD_END_TOLERANCE_DAYS,
    PERIODIC_CADENCES,
    due_on,
    last_completed_period_end,
    next_period_end,
    period_end_for_date,
    period_start_for_end,
)
from accounts_library.periods import (
    expected_close_period_end as _expected_close_period_end,
)
from accounts_library.periods import (
    final_period_for_closed_on as _final_period_for_closed_on,
)
from accounts_library.periods import (
    latest_due_period_end as _latest_due_period_end,
)
from accounts_library.periods import (
    parse_iso_date as _parse_iso_date,
)
from accounts_library.requirements import UNREADABLE_REQUIREMENT, requirement_currency
from accounts_library.sync_plan import resolve_account_routing_artifacts, resolve_known_artifact_ids

__all__ = [
    "CADENCE_GRACE_DAYS",
    "NON_PERIODIC_CADENCES",
    "PERIOD_END_TOLERANCE_DAYS",
    "PERIODIC_CADENCES",
    "due_on",
    "_expected_close_period_end",
    "_final_period_for_closed_on",
    "_latest_due_period_end",
]

_GENERIC_EXTENSION_ROUTING_ARTIFACTS: frozenset[str] = frozenset({"pdf", "zip"})
FEED_STALE_DAYS = 3
# A daily-capture feed is stale once its newest ingested capture is older than this. A
# quiet account still gets a capture every 3 days (MAX_QUIET); a run just short of that
# threshold stretches the gap to 4, and the capture date is UTC while "today" is local: 5.
FEED_CAPTURE_STALE_DAYS = 5


def is_automated_channel(channel: str | None) -> bool:
    """Return True when ``channel`` is an automated feed rather than a manual portal/upload channel."""
    return (channel or "").strip().lower() not in MANUAL_CHANNELS


def _is_period_covered(
    period_end: date,
    cadence: str,
    lag_months: int,
    *,
    latest_close_pe: date | None,
    last_clean: date | None,
    unavailable_periods: set[str],
    tolerance_days: int = PERIOD_END_TOLERANCE_DAYS,
) -> bool:
    """Return True when ``period_end`` is satisfied by a close-eligible doc, unavailable mark, or post-grace clean check."""
    min_cover_date = max(
        period_start_for_end(period_end, cadence),
        period_end - timedelta(days=tolerance_days),
    )
    ym = f"{period_end.year:04d}-{period_end.month:02d}"
    return (
        (latest_close_pe is not None and latest_close_pe >= min_cover_date)
        or ym in unavailable_periods
        or (last_clean is not None and last_clean >= due_on(period_end, cadence, lag_months))
    )


def _next_uncovered_period_end(
    as_of: date,
    *,
    close_cadence: str,
    lag_months: int,
    latest_due_period: date | None,
    opened_on: date | None = None,
    closed_on: date | None = None,
    latest_close_pe: date | None = None,
    last_clean_clamped: date | None = None,
    unavailable_periods: set[str] | None = None,
    tolerance_days: int = PERIOD_END_TOLERANCE_DAYS,
) -> date | None:
    """Return the next uncovered period after ``latest_due_period``, capped to completed periods when skipping."""
    cadence = (close_cadence or "none").strip().lower()
    if cadence not in PERIODIC_CADENCES:
        return None
    if closed_on is not None and as_of >= closed_on:
        return None
    if latest_due_period is not None:
        nxt = next_period_end(latest_due_period, cadence)
    else:
        nxt = last_completed_period_end(as_of, cadence)
    if nxt is None:
        return None
    if opened_on is not None:
        nxt = max(nxt, period_end_for_date(opened_on, cadence))
    last_completed = last_completed_period_end(as_of, cadence)
    unavail = unavailable_periods or set()
    while (
        last_completed is not None
        and nxt <= last_completed
        and _is_period_covered(
            nxt,
            cadence,
            lag_months,
            latest_close_pe=latest_close_pe,
            last_clean=last_clean_clamped,
            unavailable_periods=unavail,
            tolerance_days=tolerance_days,
        )
    ):
        nxt = next_period_end(nxt, cadence)
    if closed_on is not None:
        final_period = _final_period_for_closed_on(closed_on, cadence)
        if final_period is None or nxt > final_period:
            return None
    return nxt


def compute_verified_covered_to(
    sync_states: Iterable[dict[str, Any]],
    *,
    required_artifact_ids: Iterable[str] = (),
) -> str | None:
    """Return `min(last_clean_check_to)` across required (or present) artifacts.

    Reads ``details.last_clean_check_to`` first (non-sticky per-run clean check).
    Falls back to legacy ``covered_to`` ONLY when ``exhausted`` is true and
    ``last_status`` is strictly ``ok`` or ``empty`` (never ``partial`` or ``error``).
    """
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in sync_states or ():
        aid = str(row.get("artifact_id") or "").strip().lower()
        if aid:
            state_by_art[aid] = row

    req_ids = [str(a).strip().lower() for a in (required_artifact_ids or ()) if str(a).strip()]
    target_ids = req_ids if req_ids else list(state_by_art.keys())
    if not target_ids:
        return None

    clean_dates: list[date] = []
    for aid in target_ids:
        st = state_by_art.get(aid)
        if st is None:
            return None
        # Prefer explicit non-sticky clean-check date stored on the row or in details.
        det = st.get("details")
        raw_clean = str(st.get("last_clean_check_to") or "").strip()
        if not raw_clean and isinstance(det, dict):
            raw_clean = str(det.get("last_clean_check_to") or "").strip()
        ct = _parse_iso_date(raw_clean) if raw_clean else None
        if ct is None:
            # Legacy compatibility: only accept exhausted + clean ok/empty status, never truncated runs.
            status_norm = str(st.get("last_status") or "").strip().lower()
            truncated_reason = str(st.get("truncated_reason") or "").strip()
            if not truncated_reason and isinstance(det, dict):
                truncated_reason = str(det.get("truncated_reason") or "").strip()
            if not bool(st.get("exhausted")) or status_norm not in ("ok", "empty") or truncated_reason:
                return None
            ct = _parse_iso_date(str(st.get("covered_to") or "").strip())
        if ct is None:
            return None
        clean_dates.append(ct)
    return min(clean_dates).isoformat() if clean_dates else None


def _parse_iso_timestamp_date(raw: str | None) -> date | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(UTC)
        return dt.date()
    except ValueError:
        return _parse_iso_date(text)


def _evaluate_feed_health(account: dict[str, Any], today: date) -> dict[str, Any] | None:
    """Compute feed health metadata for automated-channel accounts."""
    channel = str(account.get("channel") or "").strip().lower()
    if not is_automated_channel(channel):
        return None
    raw_fh = account.get("feed_health")
    if isinstance(raw_fh, dict):
        status = str(raw_fh.get("status") or "").strip().lower()
        if status in ("ok", "stale", "error", "quiet", "pending"):
            res = {
                "channel": channel,
                "status": status,
                "last_run_at": raw_fh.get("last_run_at"),
                "quiet_warning": bool(raw_fh.get("quiet_warning")),
                "detail": raw_fh.get("detail") or "",
            }
            if raw_fh.get("latest_capture_end"):
                res["latest_capture_end"] = str(raw_fh["latest_capture_end"])[:10]
            return res
        # Derive status from timestamps when raw_fh holds raw run/checkpoint timestamps
        last_run_status = str(raw_fh.get("last_run_status") or "").strip().lower()
        last_ok_at = raw_fh.get("last_ok_at") or raw_fh.get("checkpoint_updated_at") or raw_fh.get("last_run_at")
        quiet_warn = bool(raw_fh.get("quiet_warning"))
        if last_run_status in ("error", "failed"):
            derived = "error"
        elif quiet_warn:
            derived = "quiet"
        else:
            last_ok_d = _parse_iso_timestamp_date(last_ok_at)
            if last_ok_d is None:
                derived = "pending"
            elif (today - last_ok_d).days <= FEED_STALE_DAYS:
                derived = "ok"
            else:
                derived = "stale"
        detail = raw_fh.get("detail") or ""
        # Judge a daily-capture feed by what landed: runs can finish cleanly while ingesting nothing.
        if "latest_capture_end" in raw_fh and derived in ("ok", "pending"):
            latest_capture = _parse_iso_date(str(raw_fh.get("latest_capture_end") or "")[:10])
            if latest_capture is None:
                derived, detail = "stale", "No capture has been ingested for this account"
            elif (today - latest_capture).days > FEED_CAPTURE_STALE_DAYS:
                derived, detail = "stale", f"No capture ingested since {latest_capture.isoformat()}"
        res = {
            "channel": channel,
            "status": derived,
            "last_run_at": last_ok_at,
            "quiet_warning": quiet_warn,
            "detail": detail,
        }
        if raw_fh.get("latest_capture_end"):
            res["latest_capture_end"] = str(raw_fh["latest_capture_end"])[:10]
        return res
    return None


def compute_account_freshness(
    account: dict[str, Any],
    *,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Compute single-axis coverage status and separate feed health for one account row."""
    today = as_of or date.today()
    status = str(account.get("status") or "active").strip().lower()
    closed_on = _parse_iso_date(account.get("closed_on"))
    opened_on = _parse_iso_date(account.get("opened_on"))
    is_closed = status == "closed" or (closed_on is not None and today >= closed_on)

    # Single business cadence: close_cadence is authoritative.
    raw_close = str(account.get("close_cadence") or "").strip().lower()
    cadence = raw_close if raw_close else "none"
    lag_months = max(0, int(account.get("lag_months") or 0))
    channel = str(account.get("channel") or "").strip().lower()
    secondary_channel = str(account.get("secondary_channel") or "").strip().lower() or None
    is_auto_only = is_automated_channel(channel) and secondary_channel not in STATEMENT_RUNNER_CHANNELS

    # Close-eligible latest_period_end (fall back to latest_period_end only when key is absent in direct callers).
    if "latest_close_period_end" in account:
        latest_close_pe = _parse_iso_date(account.get("latest_close_period_end"))
    else:
        latest_close_pe = _parse_iso_date(account.get("latest_period_end"))
    if latest_close_pe is not None and latest_close_pe > today:
        latest_close_pe = None

    last_clean_raw = _parse_iso_date(account.get("last_clean_check_to") or account.get("verified_covered_to"))
    last_clean_clamped = min(last_clean_raw, today) if last_clean_raw is not None else None

    raw_unavail = account.get("covered_unavailable_periods") or ()
    unavailable_periods = {
        str(p).strip()[:7]
        for p in raw_unavail
        if str(p).strip() and len(str(p).strip()) >= 7
    }

    raw_doc_count = account.get("document_count")
    has_zero_docs = raw_doc_count is not None and int(raw_doc_count) == 0

    latest_due_period = (
        None
        if (is_closed and closed_on is None)
        else _latest_due_period_end(
            today,
            close_cadence=cadence,
            lag_months=lag_months,
            closed_on=closed_on,
        )
    )
    expected_period = (
        None
        if (latest_due_period is None or (opened_on is not None and latest_due_period < opened_on))
        else latest_due_period
    )
    expected_ym = f"{expected_period.year:04d}-{expected_period.month:02d}" if expected_period else ""
    expected_due_date = due_on(expected_period, cadence, lag_months) if expected_period else None

    # Daily Synci close evidence uses MAX_QUIET (3 days) rather than the 14-day billing-cycle tolerance.
    close_tolerance_days = 3 if (is_auto_only and channel == "synci") else PERIOD_END_TOLERANCE_DAYS
    period_covered = bool(
        expected_period is not None
        and _is_period_covered(
            expected_period,
            cadence,
            lag_months,
            latest_close_pe=latest_close_pe,
            last_clean=last_clean_clamped,
            unavailable_periods=unavailable_periods,
            tolerance_days=close_tolerance_days,
        )
    )

    feed_health = _evaluate_feed_health(account, today) if not is_closed else None
    feed_unhealthy = bool(feed_health and feed_health["status"] in ("stale", "error", "quiet"))

    # Single-axis coverage_status
    if is_closed:
        coverage_status = "due" if expected_period is not None and not period_covered else "closed"
    elif cadence in NON_PERIODIC_CADENCES or cadence not in PERIODIC_CADENCES:
        coverage_status = "on_demand"
    elif expected_period is None:
        coverage_status = "current"
    elif latest_close_pe is None and last_clean_clamped is None and expected_ym not in unavailable_periods:
        coverage_status = "missing"
    elif is_auto_only and feed_health is not None and feed_health["status"] == "ok" and not has_zero_docs:
        # Healthy automated-only feed with existing docs: quiet periods don't falsely age out.
        coverage_status = "current"
    elif period_covered:
        coverage_status = "current"
    else:
        coverage_status = "due"

    # Evidence through date & next due date
    evidence_candidates = [d for d in (latest_close_pe, last_clean_clamped) if d is not None]
    evidence_through = max(evidence_candidates) if evidence_candidates else None

    if coverage_status in ("due", "missing") and expected_due_date is not None:
        next_due_period: date | None = expected_period
        next_due_date: date | None = expected_due_date
    elif coverage_status in ("closed", "on_demand"):
        next_due_period = None
        next_due_date = None
    else:
        next_due_period = _next_uncovered_period_end(
            today,
            close_cadence=cadence,
            lag_months=lag_months,
            latest_due_period=latest_due_period,
            opened_on=opened_on,
            closed_on=closed_on,
            latest_close_pe=latest_close_pe,
            last_clean_clamped=last_clean_clamped,
            unavailable_periods=unavailable_periods,
            tolerance_days=close_tolerance_days,
        )
        next_due_date = due_on(next_due_period, cadence, lag_months) if next_due_period is not None else None

    # Legacy compatibility fields (mapped for one release)
    if is_closed:
        legacy_acq_status = "closed_archive"
    elif coverage_status == "on_demand":
        legacy_acq_status = "on_demand"
    elif coverage_status == "missing":
        legacy_acq_status = "missing"
    elif feed_unhealthy:
        legacy_acq_status = "stale"
    elif coverage_status == "due":
        legacy_acq_status = "due"
    else:
        legacy_acq_status = "fresh"

    if expected_period is None:
        legacy_close_status = "not_applicable"
    elif coverage_status == "current" or (is_closed and period_covered):
        legacy_close_status = "current"
    else:
        legacy_close_status = "due"

    legacy_acq_cadence = (
        "archive_only"
        if is_closed
        else ("daily" if is_auto_only and channel in ("synci", "portfolio_flex_export") else cadence)
    )

    row: dict[str, Any] = {
        "account_id": account.get("account_id"),
        "institution": account.get("institution"),
        "display_name": account.get("display_name"),
        "owner_scope": account.get("owner_scope"),
        "provider": account.get("provider"),
        "status": status,
        "closed_on": account.get("closed_on"),
        "channel": account.get("channel"),
        "secondary_channel": account.get("secondary_channel"),
        # New single-axis fields
        "cadence": cadence,
        "coverage_status": coverage_status,
        "evidence_through": evidence_through.isoformat() if evidence_through else None,
        "next_due_on": next_due_date.isoformat() if next_due_date else None,
        "next_due_period_end": next_due_period.isoformat() if next_due_period else None,
        "last_clean_check_to": last_clean_clamped.isoformat() if last_clean_clamped else None,
        "feed_health": feed_health,
        # Legacy compatibility fields (1 release)
        "acquisition_cadence": legacy_acq_cadence,
        "close_cadence": cadence,
        "lag_months": lag_months,
        "latest_period_end": account.get("latest_period_end"),
        "latest_close_period_end": latest_close_pe.isoformat() if latest_close_pe else None,
        "latest_document_id": account.get("latest_document_id"),
        "latest_document_filename": account.get("latest_document_filename"),
        "latest_evidence_end": account.get("latest_evidence_end") or account.get("latest_period_end"),
        "latest_evidence_document_id": account.get("latest_evidence_document_id") or account.get("latest_document_id"),
        "latest_evidence_filename": account.get("latest_evidence_filename") or account.get("latest_document_filename"),
        "last_synced_at": account.get("last_synced_at"),
        "verified_covered_to": last_clean_clamped.isoformat() if last_clean_clamped else None,
        "document_count": int(account.get("document_count") or 0),
        "acquisition_status": legacy_acq_status,
        "close_status": legacy_close_status,
        "expected_close_period_end": expected_period.isoformat() if expected_period else None,
    }
    if account.get("sync_plan") is not None:
        row["sync_plan"] = account["sync_plan"]
    if isinstance(account.get("last_check"), dict):
        row["last_check"] = dict(account["last_check"])
    if account.get("requirements_config"):
        rows = _compute_requirement_rows(account, row, today)
        row["requirements"] = rows
        # Same rows under the legacy key: the account page renders them as sub-account chips.
        row["legs"] = rows
    elif account.get("subaccounts_config"):
        rows = _compute_subaccount_rows(account, row, today)
        row["requirements"] = rows
        row["legs"] = rows
    else:
        row["legs"] = []
    return row


_ROLLUP_RANK = {"closed": 0, "on_demand": 1, "current": 2, "due": 3, "missing": 4}


def _compute_requirement_rows(account: dict[str, Any], row: dict[str, Any], today: date) -> list[dict[str, Any]]:
    """Per-requirement freshness; the account row takes the status of its worst requirement.

    Each requirement runs the ordinary freshness rules on its own evidence: its newest statement,
    a zero balance only when it opted in, and a clean check only from the export types it names.
    """
    reqs = account["requirements_config"]
    evidence = account.get("requirement_evidence") or {}
    per_req = evidence.get("per_requirement") or {}
    clean_checks = account.get("requirement_clean_checks") or {}
    out: list[dict[str, Any]] = []
    for req in reqs:
        if req["id"] == UNREADABLE_REQUIREMENT["id"]:
            # The stored list could not be read: missing, whatever the account's cadence, status or marks.
            out.append(
                {
                    "leg_id": req["id"], "requirement_id": req["id"], "currency": "", "label": req["label"],
                    "cadence": "none", "coverage_status": "missing", "evidence_through": None, "evidence_kind": None,
                    "next_due_on": None, "next_due_period_end": None, "expected_close_period_end": None,
                    "latest_statement_end": None, "latest_statement_filename": None, "zero_balance_through": None,
                    "last_clean_check_to": None, "document_count": 0,
                }
            )
            continue
        ev = per_req.get(req["id"]) or {}
        stmt_end = ev.get("latest_statement_end")
        zero_end = ev.get("zero_balance_through")
        clean_to = clean_checks.get(req["id"])
        close_candidates = [d for d in (_parse_iso_date(stmt_end), _parse_iso_date(zero_end)) if d is not None]
        cadence = req.get("cadence") or account.get("close_cadence")
        lag = req.get("lag_months") if req.get("lag_months") is not None else account.get("lag_months")
        req_row = compute_account_freshness(
            {
                "account_id": account.get("account_id"),
                "status": account.get("status"),
                "opened_on": account.get("opened_on"),
                "closed_on": account.get("closed_on"),
                "close_cadence": cadence,
                "lag_months": lag,
                # Neutral channel: requirement evidence is statement-grade, never a feed heartbeat.
                "channel": "",
                "latest_close_period_end": max(close_candidates).isoformat() if close_candidates else None,
                "last_clean_check_to": clean_to,
                "covered_unavailable_periods": account.get("covered_unavailable_periods"),
            },
            as_of=today,
        )
        dated = [
            (parsed.isoformat(), kind)
            for raw_d, kind in (
                (stmt_end, "document"),
                (req_row["last_clean_check_to"], "clean_check"),
                (zero_end, "zero_balance"),
            )
            if (parsed := _parse_iso_date(raw_d)) is not None
        ]
        # Newest evidence wins; on a tie a real statement outranks a clean check, which outranks a zero balance.
        evidence_kind = max(dated, key=lambda t: (t[0], -("document", "clean_check", "zero_balance").index(t[1])))[1] if dated else None
        out.append(
            {
                "leg_id": req["id"],
                "requirement_id": req["id"],
                "currency": requirement_currency(req),
                "label": req["label"],
                "cadence": req_row["cadence"],
                "evidence": ev.get("evidence") or req.get("evidence") or "export",
                "evidence_source": ev.get("evidence_source") or req.get("evidence_source") or "derived",
                "coverage_status": req_row["coverage_status"],
                "evidence_through": req_row["evidence_through"],
                "evidence_kind": evidence_kind,
                "next_due_on": req_row["next_due_on"],
                "next_due_period_end": req_row["next_due_period_end"],
                "expected_close_period_end": req_row["expected_close_period_end"],
                "latest_statement_end": stmt_end,
                "latest_statement_filename": ev.get("latest_statement_filename"),
                "zero_balance_through": zero_end,
                "last_clean_check_to": req_row["last_clean_check_to"],
                "document_count": int(ev.get("document_count") or 0),
            }
        )
    row["ambiguous_documents"] = int(evidence.get("ambiguous_documents") or 0)
    row["unassigned_documents"] = int(evidence.get("unassigned_documents") or 0)
    row["unassigned_latest_period_end"] = evidence.get("unassigned_latest_period_end")
    if not out:
        return out

    worst = max(out, key=lambda r: _ROLLUP_RANK.get(r["coverage_status"], 0))
    worst_status = worst["coverage_status"]
    behind = [r for r in out if r["coverage_status"] in ("due", "missing") and r["next_due_on"]]
    upcoming = [r for r in out if r["next_due_on"]]
    driver = min(behind or upcoming, key=lambda r: r["next_due_on"]) if (behind or upcoming) else None

    row["coverage_status"] = worst_status
    row["next_due_on"] = driver["next_due_on"] if driver else None
    row["next_due_period_end"] = driver["next_due_period_end"] if driver else None
    row["expected_close_period_end"] = (
        driver["expected_close_period_end"]
        if driver is not None
        else max((r["expected_close_period_end"] for r in out if r["expected_close_period_end"]), default=None)
    )
    periodic = [r for r in out if r["coverage_status"] != "on_demand"]
    throughs = [r["evidence_through"] for r in periodic]
    row["evidence_through"] = min(throughs) if throughs and all(throughs) else None

    # Legacy compatibility fields follow the rolled-up status.
    if worst_status in ("due", "missing"):
        row["close_status"] = "due"
    elif any(r["expected_close_period_end"] for r in out):
        row["close_status"] = "current"
    else:
        row["close_status"] = "not_applicable"
    if row["acquisition_status"] != "closed_archive":
        if worst_status == "missing":
            row["acquisition_status"] = "missing"
        elif row["acquisition_status"] != "stale":
            row["acquisition_status"] = {"due": "due", "on_demand": "on_demand"}.get(worst_status, "fresh")
    return out


def _compute_subaccount_rows(account: dict[str, Any], row: dict[str, Any], today: date) -> list[dict[str, Any]]:
    """Per-subaccount freshness rollup for accounts with declared sub-accounts and no legacy requirements."""
    subs = account["subaccounts_config"]
    evidence = account.get("subaccount_evidence") or {}
    per_sub = evidence.get("per_subaccount") or {}
    sub_clean_map = account.get("subaccount_clean_checks") or {}
    sub_unavail_map = account.get("subaccount_unavailable_periods")
    sub_art_clean_map = account.get("subaccount_artifact_clean_checks") or {}
    sub_art_unavail_map = account.get("subaccount_artifact_unavailable_periods") or {}
    out: list[dict[str, Any]] = []
    acct_status = str(account.get("status") or "active").strip().lower()

    def _scope_sub_feed_health(raw_fh: Any, evidence_end: str | None, *, evidence_mode: str) -> Any:
        if not isinstance(raw_fh, dict):
            return raw_fh
        if evidence_mode == "official":
            return None
        scoped = dict(raw_fh)
        if "latest_capture_end" in scoped:
            scoped["latest_capture_end"] = evidence_end
            if str(scoped.get("status") or "").strip().lower() in ("ok", "pending"):
                cap_d = _parse_iso_date(str(evidence_end or "")[:10])
                if cap_d is None:
                    scoped["status"] = "stale"
                    scoped["detail"] = "No capture has been ingested for this subaccount"
                elif (today - cap_d).days > FEED_CAPTURE_STALE_DAYS:
                    scoped["status"] = "stale"
                    scoped["detail"] = f"No capture ingested since {cap_d.isoformat()}"
        return scoped

    for sub in subs:
        sid = str(sub.get("subaccount_id") or "")
        if not sid:
            continue
        ev = per_sub.get(sid) or {}
        stmt_end = ev.get("latest_statement_end")
        sub_ev_mode = str(sub.get("evidence_mode") or "any").strip().lower()
        sub_status = "closed" if acct_status == "closed" else str(sub.get("status") or "active").strip().lower()
        cadence = str(sub.get("cadence") or "").strip().lower() or account.get("close_cadence")
        lag = sub.get("lag_months") if sub.get("lag_months") is not None else account.get("lag_months")
        req_arts = [
            str(a).strip().lower()
            for a in (sub.get("artifact_ids") or ())
            if str(a).strip()
        ]
        if len(req_arts) >= 2:
            by_art_docs = ev.get("by_artifact") or {}
            per_art_clean = sub_art_clean_map.get(sid) or {}
            per_art_unavail = sub_art_unavail_map.get(sid) or {}
            art_rows: list[dict[str, Any]] = []
            art_kinds: list[str | None] = []
            for aid in req_arts:
                doc_slot = by_art_docs.get(aid) or {}
                a_stmt = doc_slot.get("latest_statement_end")
                a_clean = per_art_clean.get(aid)
                a_unavail = per_art_unavail.get(aid) or []
                a_row = compute_account_freshness(
                    {
                        "account_id": account.get("account_id"),
                        "status": sub_status,
                        "opened_on": account.get("opened_on"),
                        "closed_on": account.get("closed_on"),
                        "close_cadence": cadence,
                        "lag_months": lag,
                        "channel": account.get("channel") or "",
                        "secondary_channel": account.get("secondary_channel") or "",
                        "feed_health": _scope_sub_feed_health(
                            account.get("feed_health"), a_stmt, evidence_mode=sub_ev_mode
                        ),
                        "latest_close_period_end": a_stmt,
                        "document_count": int(
                            doc_slot.get("document_count")
                            if "document_count" in doc_slot
                            else (1 if a_stmt else 0)
                        ),
                        "last_clean_check_to": a_clean,
                        "covered_unavailable_periods": a_unavail,
                    },
                    as_of=today,
                )
                a_dated = [
                    (parsed.isoformat(), kind)
                    for raw_d, kind in (
                        (a_stmt, "document"),
                        (a_row["last_clean_check_to"], "clean_check"),
                    )
                    if (parsed := _parse_iso_date(raw_d)) is not None
                ]
                a_kind = (
                    max(a_dated, key=lambda t: (t[0], -("document", "clean_check").index(t[1])))[1]
                    if a_dated
                    else None
                )
                art_rows.append(a_row)
                art_kinds.append(a_kind)
            worst_idx = max(range(len(art_rows)), key=lambda i: _ROLLUP_RANK.get(art_rows[i]["coverage_status"], 0))
            worst_art = art_rows[worst_idx]
            art_behind = [r for r in art_rows if r["coverage_status"] in ("due", "missing") and r["next_due_on"]]
            art_upcoming = [r for r in art_rows if r["next_due_on"]]
            art_driver = min(art_behind or art_upcoming, key=lambda r: r["next_due_on"]) if (art_behind or art_upcoming) else None
            ev_dates = [r["evidence_through"] for r in art_rows]
            if all(ev_dates):
                limiting_idx = min(range(len(art_rows)), key=lambda i: str(ev_dates[i]))
                sub_ev_through = str(ev_dates[limiting_idx])
                evidence_kind = art_kinds[limiting_idx]
            else:
                sub_ev_through = None
                evidence_kind = None
            clean_dates = [r["last_clean_check_to"] for r in art_rows]
            sub_clean_rollup = min(clean_dates) if all(clean_dates) else None
            sub_row = {
                "cadence": worst_art["cadence"],
                "coverage_status": worst_art["coverage_status"],
                "evidence_through": sub_ev_through,
                "next_due_on": art_driver["next_due_on"] if art_driver else None,
                "next_due_period_end": art_driver["next_due_period_end"] if art_driver else None,
                "expected_close_period_end": worst_art["expected_close_period_end"],
                "last_clean_check_to": sub_clean_rollup,
            }
        else:
            sub_clean_to = sub_clean_map.get(sid)
            sub_unavail = (
                sub_unavail_map.get(sid)
                if isinstance(sub_unavail_map, dict)
                else account.get("covered_unavailable_periods")
            )
            sub_row = compute_account_freshness(
                {
                    "account_id": account.get("account_id"),
                    "status": sub_status,
                    "opened_on": account.get("opened_on"),
                    "closed_on": account.get("closed_on"),
                    "close_cadence": cadence,
                    "lag_months": lag,
                    "channel": account.get("channel") or "",
                    "secondary_channel": account.get("secondary_channel") or "",
                    "feed_health": _scope_sub_feed_health(
                        account.get("feed_health"), stmt_end, evidence_mode=sub_ev_mode
                    ),
                    "latest_close_period_end": stmt_end,
                    "document_count": int(ev.get("document_count") or 0),
                    "last_clean_check_to": sub_clean_to,
                    "covered_unavailable_periods": sub_unavail,
                },
                as_of=today,
            )
            dated = [
                (parsed.isoformat(), kind)
                for raw_d, kind in (
                    (stmt_end, "document"),
                    (sub_row["last_clean_check_to"], "clean_check"),
                )
                if (parsed := _parse_iso_date(raw_d)) is not None
            ]
            evidence_kind = (
                max(dated, key=lambda t: (t[0], -("document", "clean_check").index(t[1])))[1]
                if dated
                else None
            )
        out.append(
            {
                "leg_id": sid,
                "requirement_id": sid,
                "currency": str(sub.get("currency") or "").strip().upper(),
                "label": str(sub.get("label") or sid),
                "cadence": sub_row["cadence"],
                "evidence": str(sub.get("evidence_mode") or "any"),
                "evidence_source": "subaccount",
                "coverage_status": sub_row["coverage_status"],
                "evidence_through": sub_row["evidence_through"],
                "evidence_kind": evidence_kind,
                "next_due_on": sub_row["next_due_on"],
                "next_due_period_end": sub_row["next_due_period_end"],
                "expected_close_period_end": sub_row["expected_close_period_end"],
                "latest_statement_end": stmt_end,
                "latest_statement_filename": ev.get("latest_statement_filename"),
                "zero_balance_through": None,
                "last_clean_check_to": sub_row["last_clean_check_to"],
                "document_count": int(ev.get("document_count") or 0),
            }
        )
    if not out:
        return out
    worst = max(out, key=lambda r: _ROLLUP_RANK.get(r["coverage_status"], 0))
    worst_status = worst["coverage_status"]
    behind = [r for r in out if r["coverage_status"] in ("due", "missing") and r["next_due_on"]]
    upcoming = [r for r in out if r["next_due_on"]]
    driver = min(behind or upcoming, key=lambda r: r["next_due_on"]) if (behind or upcoming) else None

    row["coverage_status"] = worst_status
    row["next_due_on"] = driver["next_due_on"] if driver else None
    row["next_due_period_end"] = driver["next_due_period_end"] if driver else None
    row["expected_close_period_end"] = (
        driver["expected_close_period_end"]
        if driver is not None
        else max((r["expected_close_period_end"] for r in out if r["expected_close_period_end"]), default=None)
    )
    periodic = [r for r in out if r["coverage_status"] not in ("on_demand", "closed")]
    throughs = [r["evidence_through"] for r in periodic]
    row["evidence_through"] = min(throughs) if throughs and all(throughs) else None

    if worst_status in ("due", "missing"):
        row["close_status"] = "due"
    elif any(r["expected_close_period_end"] for r in out):
        row["close_status"] = "current"
    else:
        row["close_status"] = "not_applicable"
    if row["acquisition_status"] != "closed_archive":
        if worst_status == "missing":
            row["acquisition_status"] = "missing"
        elif row["acquisition_status"] != "stale":
            row["acquisition_status"] = {"due": "due", "on_demand": "on_demand"}.get(worst_status, "fresh")
    return out


def row_needs_attention(row: dict[str, Any]) -> bool:
    """True when a coverage row is due/missing or its active feed is unhealthy."""
    feed = row.get("feed_health")
    return row.get("coverage_status") in ("due", "missing") or (
        row.get("status") == "active"
        and isinstance(feed, dict)
        and feed.get("status") in ("stale", "error", "quiet")
    )


def build_coverage_matrix(
    accounts: list[dict[str, Any]],
    *,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Build the full per-account coverage & freshness matrix grouped with summary counts."""
    today = as_of or date.today()
    real_accounts = [a for a in accounts if not str(a.get("account_id") or "").startswith("unmapped:")]
    rows = [compute_account_freshness(a, as_of=today) for a in real_accounts]
    needs_attention = sum(1 for r in rows if row_needs_attention(r))
    summary = {
        "total": len(rows),
        "active": sum(1 for r in rows if r["status"] == "active"),
        "closed": sum(1 for r in rows if r["status"] == "closed"),
        "current": sum(1 for r in rows if r["status"] == "active" and r["coverage_status"] == "current"),
        "due": sum(1 for r in rows if r["coverage_status"] == "due"),
        "missing": sum(1 for r in rows if r["coverage_status"] == "missing"),
        "feed_unhealthy": sum(
            1
            for r in rows
            if r["status"] == "active"
            and isinstance(r.get("feed_health"), dict)
            and r["feed_health"].get("status") in ("stale", "error", "quiet")
        ),
        # Legacy summary keys (1 release)
        "close_current": sum(1 for r in rows if r["close_status"] == "current"),
        "close_carry": 0,
        "close_due": sum(1 for r in rows if r["close_status"] == "due"),
        "acquisition_stale": sum(1 for r in rows if r["acquisition_status"] in ("stale", "missing", "due")),
        "needs_attention": needs_attention,
    }
    return {
        "as_of": today.isoformat(),
        "summary": summary,
        "rows": rows,
    }


def build_ledger_coverage(
    store: Any,
    person: str,
    *,
    ledger_id: str = "household",
    as_of: date | None = None,
    account_override: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
    enrich_hook: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
    consumer: str | None = None,
    conn: Any = None,
    include_subaccounts: bool = False,
    include_account_evidence: bool | None = None,
) -> dict[str, Any]:
    """Unified server-side coverage builder shared by `/api/coverage` and MCP `library_coverage`.

    Attaches privacy-safe `last_clean_check_to`, `covered_unavailable_periods`, and SQL-backed
    `feed_health` before computing the coverage matrix. Optional ``account_override`` transforms
    account rows before enrichment (for dry-run previews); optional ``enrich_hook`` attaches
    portal ``sync_plan`` metadata when provider capabilities are available (WebUI).
    When ``consumer`` is provided, only evidence from bindings explicitly allowing that consumer
    is counted. Account-level clean checks and coverage marks are controlled separately via
    ``include_account_evidence`` (defaults to ``consumer is None``).
    """
    today = as_of or date.today()
    if account_override is not None:
        accts = store.list_accounts(
            person,
            ledger_id=ledger_id,
            as_of=today,
            account_override=account_override,
            consumer=consumer,
            conn=conn,
        )
    else:
        accts = store.list_accounts(person, ledger_id=ledger_id, as_of=today, consumer=consumer, conn=conn)
    load_acct_evidence = (consumer is None) if include_account_evidence is None else bool(include_account_evidence)
    if not load_acct_evidence:
        clean_checks_by_acct = {}
        coverage_marks = []
        feed_health_data = {"by_channel": {}, "by_provider": {}, "quiet_accounts": set(), "latest_capture_end": {}}
        required_arts_by_acct = {}
    else:
        try:
            clean_checks_by_acct = store.list_account_clean_checks(person, ledger_id=ledger_id, conn=conn)
        except TypeError:
            clean_checks_by_acct = store.list_account_clean_checks(person, ledger_id=ledger_id)
        except Exception:
            clean_checks_by_acct = {}
        try:
            coverage_marks = store.list_coverage_marks(ledger_id=ledger_id, actor=person, conn=conn)
        except TypeError:
            coverage_marks = store.list_coverage_marks(ledger_id=ledger_id, actor=person)
        except Exception:
            coverage_marks = []
        try:
            feed_health_data = store.list_feed_health(
                person, ledger_id=ledger_id, as_of=today, consumer=consumer, conn=conn
            )
        except TypeError:
            try:
                feed_health_data = store.list_feed_health(person, ledger_id=ledger_id, as_of=today)
            except Exception:
                feed_health_data = {"by_channel": {}, "by_provider": {}, "quiet_accounts": set(), "latest_capture_end": {}}
        except Exception:
            feed_health_data = {"by_channel": {}, "by_provider": {}, "quiet_accounts": set(), "latest_capture_end": {}}
        try:
            required_arts_by_acct = store.list_account_routing_artifacts(person, ledger_id=ledger_id, conn=conn)
        except TypeError:
            required_arts_by_acct = store.list_account_routing_artifacts(person, ledger_id=ledger_id)
        except Exception:
            required_arts_by_acct = {}

    marks_by_acct: dict[str, list[dict[str, Any]]] = {}
    for mk in coverage_marks:
        aid = str(mk.get("account_id") or "").strip()
        if aid:
            marks_by_acct.setdefault(aid, []).append(mk)

    by_channel = feed_health_data.get("by_channel") or {}
    by_provider = feed_health_data.get("by_provider") or {}
    quiet_accounts = set(feed_health_data.get("quiet_accounts") or ())
    latest_capture_end = feed_health_data.get("latest_capture_end") or {}

    enriched: list[dict[str, Any]] = []
    for acct in accts:
        row = dict(acct)
        acct_id = str(row.get("account_id") or "")
        status = str(row.get("status") or "active").strip().lower()
        channel = str(row.get("channel") or "").strip().lower()
        provider = str(row.get("provider") or "").strip().lower()

        if not acct_id.startswith("unmapped:"):
            acct_marks = marks_by_acct.get(acct_id, ())
            unavail = sorted(
                {
                    str(mk.get("period") or "").strip()[:7]
                    for mk in acct_marks
                    if str(mk.get("state") or "").strip().lower() in ("unavailable", "beyond_lookback")
                    and len(str(mk.get("period") or "").strip()) >= 7
                }
            )
            if unavail:
                row["covered_unavailable_periods"] = unavail

            acct_clean_rows = clean_checks_by_acct.get(acct_id, ())
            raw_req_arts = required_arts_by_acct.get(acct_id, ())
            if resolve_known_artifact_ids(provider):
                req_arts: Iterable[str] = resolve_account_routing_artifacts(provider, raw_req_arts) or ()
            else:
                req_arts = tuple(
                    dict.fromkeys(
                        aid
                        for raw_aid in raw_req_arts
                        if (aid := str(raw_aid or "").strip().lower())
                        and aid not in _GENERIC_EXTENSION_ROUTING_ARTIFACTS
                    )
                )
            clean_to = compute_verified_covered_to(acct_clean_rows, required_artifact_ids=req_arts)
            if clean_to is not None:
                row["last_clean_check_to"] = clean_to
                row["verified_covered_to"] = clean_to

            if status != "closed" and is_automated_channel(channel):
                fh_raw = by_provider.get(provider) or by_channel.get(channel)
                if fh_raw is not None or acct_id in quiet_accounts:
                    fh_entry = dict(fh_raw or {})
                    if acct_id in quiet_accounts:
                        fh_entry["quiet_warning"] = True
                    if channel == "synci":
                        fh_entry["latest_capture_end"] = latest_capture_end.get(acct_id)
                    row["feed_health"] = fh_entry

        enriched.append(row)

    # No fallback here: a failure to read requirements must surface, never degrade to account-wide "current".
    reqs_by_acct = store.list_account_requirements(ledger_id=ledger_id, person=person, as_of=today, conn=conn)
    req_evidence = store.list_account_requirement_evidence(
        person, reqs_by_acct, ledger_id=ledger_id, as_of=today, consumer=consumer, conn=conn
    )
    for row in enriched:
        acct_id = str(row.get("account_id") or "")
        if acct_id in reqs_by_acct:
            # Declared requirements replace currency legs for this account.
            reqs = reqs_by_acct[acct_id]
            clean_rows = clean_checks_by_acct.get(acct_id, ())
            ev_by_req = req_evidence[acct_id].get("per_requirement") or {}
            row["requirements_config"] = reqs
            row["requirement_evidence"] = req_evidence[acct_id]
            # A clean check counts only from the export types the requirement names; naming none means none.
            # For an official requirement, only artifact ids that have produced an official document resolving
            # to this requirement count.
            req_clean: dict[str, str | None] = {}
            for r in reqs:
                arts = r["clean_check_artifacts"]
                if not arts:
                    continue
                ev_slot = ev_by_req.get(r["id"]) or {}
                if ev_slot.get("evidence") == "official":
                    official_arts = set(ev_slot.get("official_artifacts") or ())
                    arts = [a for a in arts if a.strip().lower() in official_arts]
                    if not arts:
                        continue
                req_clean[r["id"]] = compute_verified_covered_to(clean_rows, required_artifact_ids=arts)
            row["requirement_clean_checks"] = req_clean

    if include_subaccounts:
        no_req_ids = [
            str(row.get("account_id") or "")
            for row in enriched
            if str(row.get("account_id") or "")
            and not str(row.get("account_id") or "").startswith("unmapped:")
            and str(row.get("account_id") or "") not in reqs_by_acct
        ]
        if no_req_ids:
            if conn is not None:
                subs_by_acct = store._load_account_subaccounts(conn, ledger_id.strip().lower(), no_req_ids)
            else:
                subs_by_acct = store.list_account_subaccounts(ledger_id=ledger_id, account_ids=no_req_ids)
            if subs_by_acct:
                sub_ev = store.list_account_subaccount_evidence(
                    person,
                    subs_by_acct,
                    ledger_id=ledger_id,
                    as_of=today,
                    consumer=consumer,
                    conn=conn,
                )
                for row in enriched:
                    aid = str(row.get("account_id") or "")
                    if aid in subs_by_acct and subs_by_acct[aid]:
                        subs_list = subs_by_acct[aid]
                        row["subaccounts_config"] = subs_list
                        row["subaccount_evidence"] = sub_ev.get(aid) or {"per_subaccount": {}}
                        acct_clean_rows = clean_checks_by_acct.get(aid, ())
                        acct_marks = marks_by_acct.get(aid, ())
                        sub_clean_checks: dict[str, str | None] = {}
                        sub_unavailable: dict[str, list[str]] = {}
                        sub_art_clean_checks: dict[str, dict[str, str | None]] = {}
                        sub_art_unavailable: dict[str, dict[str, list[str]]] = {}
                        for sub in subs_list:
                            sid = str(sub.get("subaccount_id") or "")
                            if not sid:
                                continue
                            sub_arts = [
                                str(a).strip().lower()
                                for a in (sub.get("artifact_ids") or ())
                                if str(a).strip()
                            ]
                            sub_ev_mode = str(sub.get("evidence_mode") or "any").strip().lower()
                            ev_slot = (row["subaccount_evidence"].get("per_subaccount") or {}).get(sid) or {}
                            official_arts = {
                                str(a).strip().lower()
                                for a in (ev_slot.get("official_artifacts") or ())
                                if str(a).strip()
                            }
                            if load_acct_evidence:
                                if sub_ev_mode == "official":
                                    if sub_arts:
                                        eligible_arts = [a for a in sub_arts if a in official_arts]
                                        sub_clean_checks[sid] = (
                                            compute_verified_covered_to(
                                                acct_clean_rows, required_artifact_ids=eligible_arts
                                            )
                                            if eligible_arts
                                            else None
                                        )
                                        sub_art_clean_checks[sid] = {
                                            art_id: (
                                                compute_verified_covered_to(
                                                    acct_clean_rows, required_artifact_ids=[art_id]
                                                )
                                                if art_id in official_arts
                                                else None
                                            )
                                            for art_id in sub_arts
                                        }
                                    else:
                                        sub_clean_checks[sid] = (
                                            compute_verified_covered_to(
                                                acct_clean_rows, required_artifact_ids=sorted(official_arts)
                                            )
                                            if official_arts
                                            else None
                                        )
                                elif sub_arts:
                                    sub_clean_checks[sid] = compute_verified_covered_to(
                                        acct_clean_rows, required_artifact_ids=sub_arts
                                    )
                                    sub_art_clean_checks[sid] = {
                                        art_id: compute_verified_covered_to(
                                            acct_clean_rows, required_artifact_ids=[art_id]
                                        )
                                        for art_id in sub_arts
                                    }
                                else:
                                    sub_clean_checks[sid] = row.get("last_clean_check_to")
                                if len(sub_arts) >= 2:
                                    sub_art_unavailable[sid] = {
                                        art_id: (
                                            sorted(
                                                {
                                                    str(mk.get("period") or "").strip()[:7]
                                                    for mk in acct_marks
                                                    if str(mk.get("state") or "").strip().lower()
                                                    in ("unavailable", "beyond_lookback")
                                                    and len(str(mk.get("period") or "").strip()) >= 7
                                                    and str(mk.get("artifact_family") or "").strip().lower() == art_id
                                                }
                                            )
                                            if (sub_ev_mode != "official" or art_id in official_arts)
                                            else []
                                        )
                                        for art_id in sub_arts
                                    }
                                    # Account-wide fallback only when all required artifacts have the period marked
                                    if sub_ev_mode == "official":
                                        eligible_arts = [a for a in sub_arts if a in official_arts]
                                        all_sets = [set(sub_art_unavailable[sid][a]) for a in eligible_arts]
                                        sub_unavailable[sid] = (
                                            sorted(set.intersection(*all_sets)) if all_sets else []
                                        )
                                    else:
                                        all_sets = [set(v) for v in sub_art_unavailable[sid].values()]
                                        sub_unavailable[sid] = sorted(set.intersection(*all_sets)) if all_sets else []
                                elif sub_ev_mode == "official":
                                    eligible_arts_set = (
                                        {a for a in sub_arts if a in official_arts}
                                        if sub_arts
                                        else set(official_arts)
                                    )
                                    if eligible_arts_set:
                                        sub_unavailable[sid] = sorted(
                                            {
                                                str(mk.get("period") or "").strip()[:7]
                                                for mk in acct_marks
                                                if str(mk.get("state") or "").strip().lower()
                                                in ("unavailable", "beyond_lookback")
                                                and len(str(mk.get("period") or "").strip()) >= 7
                                                and str(mk.get("artifact_family") or "").strip().lower()
                                                in eligible_arts_set
                                            }
                                        )
                                    else:
                                        sub_unavailable[sid] = []
                                else:
                                    sub_arts_set = set(sub_arts)
                                    unavail_for_sub = sorted(
                                        {
                                            str(mk.get("period") or "").strip()[:7]
                                            for mk in acct_marks
                                            if str(mk.get("state") or "").strip().lower() in ("unavailable", "beyond_lookback")
                                            and len(str(mk.get("period") or "").strip()) >= 7
                                            and (
                                                not sub_arts_set
                                                or str(mk.get("artifact_family") or "").strip().lower() in sub_arts_set
                                            )
                                        }
                                    )
                                    sub_unavailable[sid] = unavail_for_sub
                            else:
                                sub_clean_checks[sid] = None
                                sub_unavailable[sid] = []
                                if sub_arts:
                                    sub_art_clean_checks[sid] = {art_id: None for art_id in sub_arts}
                                    sub_art_unavailable[sid] = {art_id: [] for art_id in sub_arts}
                        row["subaccount_clean_checks"] = sub_clean_checks
                        row["subaccount_unavailable_periods"] = sub_unavailable
                        row["subaccount_artifact_clean_checks"] = sub_art_clean_checks
                        row["subaccount_artifact_unavailable_periods"] = sub_art_unavailable

    if enrich_hook is not None:
        enriched = enrich_hook(enriched)

    return build_coverage_matrix(enriched, as_of=today)


def build_consumer_coverage(
    store: Any,
    *,
    ledger_id: str,
    consumer: str,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Coverage for one internal consumer: status per account and per declared requirement.

    Only accounts the consumer is granted are listed, computed from ledger-scope documents alone.
    The payload carries statuses and dates only: no match rules, sync state, people or filenames.
    """
    from accounts_library.store import LEDGER_ONLY_VIEWER, WORKSPACES_CONSUMER

    today = as_of or date.today()
    payload: dict[str, Any] = {"ledger_id": ledger_id, "consumer": consumer, "as_of": today.isoformat(), "accounts": []}
    lid = (ledger_id or "").strip().lower()
    clean_consumer = (consumer or "").strip().lower()
    if not lid or not clean_consumer:
        return payload
    with store._read_snapshot() as conn:
        allowed = store._list_consumer_account_ids_conn(conn, lid, clean_consumer)
        if not allowed:
            return payload
        matrix = build_ledger_coverage(
            store,
            LEDGER_ONLY_VIEWER,
            ledger_id=lid,
            as_of=today,
            consumer=clean_consumer,
            conn=conn,
            include_subaccounts=True,
            include_account_evidence=(clean_consumer != WORKSPACES_CONSUMER),
        )
    for row in matrix["rows"]:
        if row["account_id"] not in allowed or row.get("owner_scope") != "ledger":
            continue
        payload["accounts"].append(
            {
                "account_id": row["account_id"],
                "status": row["status"],
                "cadence": row["cadence"],
                "coverage_status": row["coverage_status"],
                "evidence_through": row["evidence_through"],
                "next_due_on": row["next_due_on"],
                "requirements": [
                    {
                        "id": r["requirement_id"],
                        "label": r["label"],
                        "cadence": r["cadence"],
                        "coverage_status": r["coverage_status"],
                        "evidence_through": r["evidence_through"],
                        "evidence_kind": r["evidence_kind"],
                        "latest_period_end": r["latest_statement_end"],
                        "next_due_on": r["next_due_on"],
                    }
                    for r in row.get("requirements") or ()
                ],
            }
        )
    return payload
