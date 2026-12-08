"""Shared calendar period and date math for freshness and sync planning."""

from __future__ import annotations

import calendar
from datetime import date, timedelta


def shift_months(d: date, delta_months: int) -> date:
    """Shift ``d`` by ``delta_months``, clamping day to the target month's length."""
    total = (d.year * 12 + (d.month - 1)) + delta_months
    year, month0 = divmod(total, 12)
    month = month0 + 1
    day = min(d.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def month_end(year: int, month: int) -> date:
    """Return the last calendar day of ``(year, month)``."""
    return date(year, month, calendar.monthrange(year, month)[1])


def parse_iso_date(raw: str | None) -> date | None:
    """Parse a leading ``YYYY-MM-DD`` prefix into a ``date`` (or ``None``)."""
    if not raw or len(raw) < 10:
        return None
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        return None


def iter_calendar_months(start: date, end: date) -> list[tuple[str, date, date]]:
    """Return list of ``(YYYY-MM, month_start, month_end)`` covering ``[start, end]``."""
    if start > end:
        return []
    out: list[tuple[str, date, date]] = []
    cur_y, cur_m = start.year, start.month
    end_y, end_m = end.year, end.month
    while (cur_y, cur_m) <= (end_y, end_m):
        ms = date(cur_y, cur_m, 1)
        me = month_end(cur_y, cur_m)
        out.append((f"{cur_y:04d}-{cur_m:02d}", ms, me))
        if cur_m == 12:
            cur_y += 1
            cur_m = 1
        else:
            cur_m += 1
    return out


def last_completed_period_end(as_of: date, cadence: str) -> date | None:
    """Return the last completed period_end strictly before ``as_of``'s current period."""
    cad = (cadence or "none").strip().lower()
    if cad == "monthly":
        prev_month = shift_months(date(as_of.year, as_of.month, 1), -1)
        return month_end(prev_month.year, prev_month.month)
    if cad == "quarterly":
        q = (as_of.month - 1) // 3
        return date(as_of.year - 1, 12, 31) if q == 0 else month_end(as_of.year, q * 3)
    if cad == "annual":
        return date(as_of.year - 1, 12, 31)
    return None


def period_end_for_date(d: date, cadence: str) -> date:
    """Return the calendar period_end of the period containing ``d``."""
    cad = (cadence or "monthly").strip().lower()
    if cad == "quarterly":
        q_end_month = ((d.month - 1) // 3 + 1) * 3
        return month_end(d.year, q_end_month)
    if cad == "annual":
        return date(d.year, 12, 31)
    return month_end(d.year, d.month)


def period_start_for_end(period_end: date, cadence: str) -> date:
    """Return the first calendar day of the period ending on ``period_end``."""
    cad = (cadence or "monthly").strip().lower()
    if cad == "quarterly":
        q_start_month = ((period_end.month - 1) // 3) * 3 + 1
        return date(period_end.year, q_start_month, 1)
    if cad == "annual":
        return date(period_end.year, 1, 1)
    return date(period_end.year, period_end.month, 1)


def next_period_end(period_end: date, cadence: str) -> date:
    """Return the period_end of the period immediately following ``period_end``."""
    cad = (cadence or "monthly").strip().lower()
    if cad == "quarterly":
        nxt = shift_months(date(period_end.year, period_end.month, 1), 3)
        return month_end(nxt.year, nxt.month)
    if cad == "annual":
        return date(period_end.year + 1, 12, 31)
    nxt = shift_months(date(period_end.year, period_end.month, 1), 1)
    return month_end(nxt.year, nxt.month)


def prev_period_end(period_end: date, cadence: str) -> date:
    """Return the period_end of the period immediately preceding ``period_end``."""
    cad = (cadence or "monthly").strip().lower()
    if cad == "quarterly":
        prv = shift_months(date(period_end.year, period_end.month, 1), -3)
        return month_end(prv.year, prv.month)
    if cad == "annual":
        return date(period_end.year - 1, 12, 31)
    prv = shift_months(date(period_end.year, period_end.month, 1), -1)
    return month_end(prv.year, prv.month)


def is_weekend_month_end_covered(period_end: date, expected_close: date) -> bool:
    """Return True if ``period_end`` covers ``expected_close`` (allowing Friday for Sat/Sun month-ends)."""
    if period_end >= expected_close:
        return True
    # When expected_close falls on Saturday (5) or Sunday (6), the Friday statement covers month-end.
    wd = expected_close.weekday()
    if wd == 5:
        return period_end >= expected_close - timedelta(days=1)
    if wd == 6:
        return period_end >= expected_close - timedelta(days=2)
    return False


PERIODIC_CADENCES: frozenset[str] = frozenset({"monthly", "quarterly", "annual"})
NON_PERIODIC_CADENCES: frozenset[str] = frozenset({"none", "event", "on_demand", "ad_hoc", "archive_only"})

CADENCE_GRACE_DAYS: dict[str, int] = {
    "monthly": 15,
    "quarterly": 20,
    "annual": 35,
}
PERIOD_END_TOLERANCE_DAYS = 14


def due_on(period_end: date, cadence: str, lag_months: int = 0) -> date:
    """Return the date on which period ``period_end`` becomes due after lag + publication grace.

    Snaps ``shift_months(period_end, lag_months)`` to calendar month-end before adding grace so
    quarterly/monthly deadlines land consistently (e.g. ``2026-09-30 + 3m + 20d = 2027-01-20``).
    """
    cad = (cadence or "monthly").strip().lower()
    grace = CADENCE_GRACE_DAYS.get(cad, 15)
    shifted = shift_months(period_end, max(0, int(lag_months)))
    snapped = month_end(shifted.year, shifted.month)
    return snapped + timedelta(days=grace)


def final_period_for_closed_on(closed_on: date, cadence: str) -> date | None:
    """Return the last completed period_end on or before ``closed_on`` (keeping a period-end close date)."""
    return last_completed_period_end(closed_on + timedelta(days=1), cadence)


def latest_due_period_end(
    as_of: date,
    *,
    close_cadence: str,
    lag_months: int = 0,
    closed_on: date | None = None,
) -> date | None:
    """Compute the latest completed period ``P`` whose ``due_on(P) <= as_of`` (ignoring ``opened_on``)."""
    cadence = (close_cadence or "none").strip().lower()
    if cadence not in PERIODIC_CADENCES:
        return None

    candidate = last_completed_period_end(as_of, cadence)
    if candidate is None:
        return None

    if closed_on is not None and candidate > closed_on:
        capped = final_period_for_closed_on(closed_on, cadence)
        if capped is None:
            return None
        candidate = capped

    # Walk backward until due_on(candidate) <= as_of (bounded to cover up to AccountSpec max lag_months=36).
    for _ in range(max(24, max(0, int(lag_months)) + 4)):
        if due_on(candidate, cadence, lag_months) <= as_of:
            break
        candidate = prev_period_end(candidate, cadence)
    else:
        return None

    return candidate


def expected_close_period_end(
    as_of: date,
    *,
    close_cadence: str,
    lag_months: int = 0,
    closed_on: date | None = None,
    opened_on: date | None = None,
) -> date | None:
    """Compute the latest completed period ``P`` whose ``due_on(P) <= as_of``.

    Honors ``lag_months``, publication grace, ``closed_on`` (caps at the last completed
    period before close), and ``opened_on`` (returns ``None`` if ``P < opened_on``).
    """
    candidate = latest_due_period_end(
        as_of,
        close_cadence=close_cadence,
        lag_months=lag_months,
        closed_on=closed_on,
    )
    if candidate is None:
        return None
    if opened_on is not None and candidate < opened_on:
        return None
    return candidate
