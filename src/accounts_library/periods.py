"""Shared calendar period and date math for freshness and sync planning."""

from __future__ import annotations

import calendar
from collections.abc import Iterable, Sequence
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


def document_months(period_start: date | None, period_end: date | None, *, until: date) -> list[str]:
    """Months (``YYYY-MM``) a document counts for, up to ``until``.

    A statement of one billing cycle that straddles two months counts for the month it closes in;
    a longer export counts for every month it touches.
    """
    if period_end is None:
        return []
    if period_start is None or period_start > period_end:
        return [f"{period_end:%Y-%m}"] if period_end <= until else []
    one_cycle = (
        (period_end - period_start).days <= 35
        and (period_start.year, period_start.month) != (period_end.year, period_end.month)
        and period_start.day > 1
    )
    if one_cycle:
        return [f"{period_end:%Y-%m}"] if period_end <= until else []
    return [ym for ym, _ms, _me in iter_calendar_months(period_start, min(period_end, until))]


def document_closings(period_start: date | None, period_end: date | None, *, until: date) -> list[date]:
    """The last day a document accounts for in each month of ``document_months``."""
    if period_end is None:
        return []
    last = min(period_end, until)
    return [
        min(month_end(int(ym[:4]), int(ym[5:7])), last)
        for ym in document_months(period_start, period_end, until=until)
    ]


# An account "normally issues" once it has this many earlier periods, most of them with a document.
REGULAR_MIN_PERIODS = 3
REGULAR_WINDOW = 8
REGULAR_SHARE = 0.75
# How much earlier than usual a period's last document may close and still be that period's statement.
CLOSING_DAY_SLACK = 5


def _days_before_period_ends(closings: Iterable[str], period_end: date, cadence: str) -> list[int | None]:
    """For ``period_end`` and then the periods before it: days from the last closing to the period's end.

    ``closings`` are ISO dates (or months). ``None`` marks a period without a document. Stops at the
    first document and after ``REGULAR_WINDOW`` earlier periods.
    """
    held = sorted({str(c) for c in closings if c})
    out: list[int | None] = []
    if not held or cadence not in PERIODIC_CADENCES:
        return out
    pe = period_end
    while len(out) <= REGULAR_WINDOW and (not out or f"{pe:%Y-%m}" >= held[0][:7]):
        first, last = f"{period_start_for_end(pe, cadence):%Y-%m}", f"{pe:%Y-%m}"
        inside = [c for c in held if first <= c[:7] <= last]
        closed = parse_iso_date(inside[-1]) or pe if inside else None
        out.append((pe - closed).days if closed is not None else None)
        pe = prev_period_end(pe, cadence)
    return out


def issues_regularly(closings: Iterable[str], period_end: date, cadence: str) -> bool:
    """True when the periods before ``period_end`` show that this account normally gets a document.

    Looks at up to ``REGULAR_WINDOW`` periods, starting no earlier than the first document, so a new
    account qualifies after ``REGULAR_MIN_PERIODS``. A quiet account does not, and neither does one
    that has issued nothing for several periods.
    """
    earlier = _days_before_period_ends(closings, period_end, cadence)[1:]
    held = sum(1 for days in earlier if days is not None)
    return len(earlier) >= REGULAR_MIN_PERIODS and held >= REGULAR_SHARE * len(earlier)


def closed_as_usual(closings: Iterable[str], period_end: date, cadence: str) -> bool:
    """True when the period has a document that closes about when this account's documents normally do.

    A card that closes on the 15th has its November statement on 15 November; an export up to
    15 November does not complete the month for an account whose statements run to month end.
    """
    current, *earlier = _days_before_period_ends(closings, period_end, cadence) or [None]
    usual = sorted(days for days in earlier if days is not None)
    return current is not None and bool(usual) and current <= usual[len(usual) // 2] + CLOSING_DAY_SLACK


def empty_since(spans: Iterable[Sequence[str | None]], period_end: date) -> str | None:
    """The statement date since which the account was empty for the whole of ``period_end``'s period, or None.

    ``spans`` are ``(statement date, date of the next document or None)`` for statements that closed
    without any holdings.
    """
    end = period_end.isoformat()
    return max(
        (str(start) for start, until in spans if start and str(start)[:7] < end[:7] and (until is None or str(until) > end)),
        default=None,
    )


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
