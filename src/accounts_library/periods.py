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
