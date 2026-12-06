"""Per-artifact Coverage & Freshness matrix engine for accounts-library.

Separates ``acquisition_cadence`` from ``close_cadence``, honors ``closed_on``
(e.g. an account closed 2026-12-01 stays due for Nov 2026 close while future
acquisition polling stops), retains monthly close checks on daily feeds,
honors ``lag_months`` (e.g. quarterly private-fund ``lag_months: 3``)
and ``between_statements: carry``, and never marks event/on-demand notices overdue.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date
from typing import Any

from accounts_library.periods import (
    is_weekend_month_end_covered,
    last_completed_period_end,
)
from accounts_library.periods import (
    parse_iso_date as _parse_iso_date,
)
from accounts_library.periods import (
    shift_months as _shift_months,
)


def _expected_close_period_end(
    as_of: date,
    *,
    close_cadence: str,
    lag_months: int = 0,
    closed_on: date | None = None,
    opened_on: date | None = None,
) -> date | None:
    """Compute the latest close period_end that should be present as of ``as_of``."""
    cadence = (close_cadence or "none").strip().lower()
    if cadence in ("none", "event", "on_demand", "ad_hoc", "archive_only"):
        return None

    # Target the most recent completed period shifted back by lag_months.
    shifted = _shift_months(as_of, -max(0, int(lag_months)))
    expected = last_completed_period_end(shifted, cadence)
    if expected is None:
        return None

    # Closed accounts: if closed BEFORE expected period_end, cap to the last completed period of
    # the SAME cadence before closed_on (rather than forcing a monthly cap on quarterly/annual).
    if closed_on is not None and expected > closed_on:
        capped = last_completed_period_end(closed_on, cadence)
        if capped is None:
            return None
        expected = capped

    if opened_on is not None and expected < opened_on:
        return None
    return expected


def compute_verified_covered_to(
    sync_states: Iterable[dict[str, Any]],
    *,
    required_artifact_ids: Iterable[str] = (),
) -> str | None:
    """Return `min(covered_to)` iff every required (or present) artifact is exhausted, non-error, and ISO-dated."""
    state_by_art: dict[str, dict[str, Any]] = {}
    for row in sync_states or ():
        aid = str(row.get("artifact_id") or "").strip()
        if aid:
            state_by_art[aid] = row

    req_ids = [str(a).strip() for a in (required_artifact_ids or ()) if str(a).strip()]
    target_ids = req_ids if req_ids else list(state_by_art.keys())
    if not target_ids:
        return None

    covered_to_dates: list[date] = []
    for aid in target_ids:
        st = state_by_art.get(aid)
        if st is None or not bool(st.get("exhausted")):
            return None
        if str(st.get("last_status") or "").strip().lower() == "error":
            return None
        ct = _parse_iso_date(str(st.get("covered_to") or "").strip())
        if ct is None:
            return None
        covered_to_dates.append(ct)
    return min(covered_to_dates).isoformat() if covered_to_dates else None


def compute_account_freshness(
    account: dict[str, Any],
    *,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Compute separate acquisition & close freshness for a single account row."""
    today = as_of or date.today()
    status = str(account.get("status") or "active").strip().lower()
    closed_on = _parse_iso_date(account.get("closed_on"))
    acq_cadence = str(account.get("acquisition_cadence") or "ad_hoc").strip().lower()
    close_cadence = str(account.get("close_cadence") or "none").strip().lower()
    lag_months = int(account.get("lag_months") or 0)
    between = str(account.get("between_statements") or "carry").strip().lower()
    latest_period_end = _parse_iso_date(account.get("latest_period_end"))
    last_synced = _parse_iso_date(account.get("last_synced_at"))
    verified_covered_to = _parse_iso_date(account.get("verified_covered_to"))
    raw_unavail = account.get("covered_unavailable_periods") or ()
    unavailable_periods = {
        str(p).strip()[:7]
        for p in raw_unavail
        if str(p).strip() and len(str(p).strip()) >= 7
    }

    if latest_period_end is not None and verified_covered_to is not None:
        eff_period_end: date | None = max(latest_period_end, verified_covered_to)
    else:
        eff_period_end = latest_period_end or verified_covered_to

    raw_doc_count = account.get("document_count")
    has_zero_docs = raw_doc_count is not None and int(raw_doc_count) == 0

    # 1. Acquisition status
    if status == "closed" or (closed_on is not None and today >= closed_on):
        acquisition_status = "closed_archive"
    elif acq_cadence in ("event", "on_demand", "ad_hoc", "archive_only", "none"):
        acquisition_status = "on_demand"
    elif has_zero_docs and verified_covered_to is None:
        acquisition_status = "missing"
    elif acq_cadence == "daily":
        daily_refs = [d for d in (last_synced, eff_period_end) if d is not None]
        ref = max(daily_refs) if daily_refs else None
        if ref is None:
            acquisition_status = "missing"
        elif (today - ref).days <= 3:
            acquisition_status = "fresh"
        else:
            acquisition_status = "stale"
    else:
        ref = eff_period_end
        if ref is None:
            acquisition_status = "missing"
        else:
            max_age = {"monthly": 45, "quarterly": 110 + lag_months * 31, "annual": 400}.get(acq_cadence, 45)
            acquisition_status = "fresh" if (today - ref).days <= max_age else "due"

    # 2. Close-period status (independent of daily/event acquisition cadence!)
    opened_on = _parse_iso_date(account.get("opened_on"))
    expected_close = _expected_close_period_end(
        today,
        close_cadence=close_cadence,
        lag_months=lag_months,
        closed_on=closed_on,
        opened_on=opened_on,
    )
    expected_close_ym = f"{expected_close.year:04d}-{expected_close.month:02d}" if expected_close else ""
    carry_days = {"monthly": 95, "quarterly": 125, "annual": 400}.get(close_cadence, 95) + max(0, lag_months) * 31
    if expected_close is None:
        close_status = "not_applicable"
    elif (
        (latest_period_end is not None and is_weekend_month_end_covered(latest_period_end, expected_close))
        or (verified_covered_to is not None and is_weekend_month_end_covered(verified_covered_to, expected_close))
        or (expected_close_ym in unavailable_periods)
    ):
        close_status = "current"
    elif between == "carry" and eff_period_end is not None and (expected_close - eff_period_end).days <= carry_days:
        close_status = "carry"
    else:
        close_status = "due"

    row = {
        "account_id": account.get("account_id"),
        "institution": account.get("institution"),
        "display_name": account.get("display_name"),
        "owner_scope": account.get("owner_scope"),
        "provider": account.get("provider"),
        "status": status,
        "closed_on": account.get("closed_on"),
        "channel": account.get("channel"),
        "secondary_channel": account.get("secondary_channel"),
        "acquisition_cadence": acq_cadence,
        "close_cadence": close_cadence,
        "lag_months": lag_months,
        "between_statements": between,
        "latest_period_end": account.get("latest_period_end"),
        "latest_document_id": account.get("latest_document_id"),
        "latest_document_filename": account.get("latest_document_filename"),
        "last_synced_at": account.get("last_synced_at"),
        "verified_covered_to": verified_covered_to.isoformat() if verified_covered_to else None,
        "document_count": int(account.get("document_count") or 0),
        "acquisition_status": acquisition_status,
        "close_status": close_status,
        "expected_close_period_end": expected_close.isoformat() if expected_close else None,
    }
    if account.get("sync_plan") is not None:
        row["sync_plan"] = account["sync_plan"]
    return row


def build_coverage_matrix(
    accounts: list[dict[str, Any]],
    *,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Build the full per-account coverage & freshness matrix grouped with summary counts."""
    today = as_of or date.today()
    real_accounts = [a for a in accounts if not str(a.get("account_id") or "").startswith("unmapped:")]
    rows = [compute_account_freshness(a, as_of=today) for a in real_accounts]
    summary = {
        "total": len(rows),
        "active": sum(1 for r in rows if r["status"] == "active"),
        "closed": sum(1 for r in rows if r["status"] == "closed"),
        "close_current": sum(1 for r in rows if r["close_status"] == "current"),
        "close_carry": sum(1 for r in rows if r["close_status"] == "carry"),
        "close_due": sum(1 for r in rows if r["close_status"] == "due"),
        "acquisition_stale": sum(1 for r in rows if r["acquisition_status"] in ("stale", "missing", "due")),
        "needs_attention": sum(
            1
            for r in rows
            if r["status"] == "active"
            and (r["close_status"] == "due" or r["acquisition_status"] in ("stale", "missing", "due"))
        ),
    }
    return {
        "as_of": today.isoformat(),
        "summary": summary,
        "rows": rows,
    }
