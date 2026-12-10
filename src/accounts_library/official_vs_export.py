"""Compare an official statement's extraction with the export and feed extractions of the same account.

The official statement is the bank's own record; an export or a feed is what a ledger consumer
books from. For each account the official statement states, the export accounts that name the same
account (IBAN, account number, or the only account of that product and currency) are compared over
the official period: booked entries are paired by amount within a few days of each other, and the
closing the official statement states is compared with the export's balance on that day. Every
disagreement is a finding; none is resolved here.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import date, timedelta
from decimal import Decimal
from typing import Any

PAIRING_DAYS = 4


def _digits(value: Any) -> str:
    return "".join(ch for ch in str(value or "") if ch.isalnum()).upper()


def _same_account(official: Mapping[str, Any], other: Mapping[str, Any], candidates: Sequence[Mapping[str, Any]]) -> bool:
    if str(official.get("currency") or "") != str(other.get("currency") or ""):
        return False
    op, xp = str(official.get("product") or ""), str(other.get("product") or "")
    if op and xp and op != xp:
        return False  # a savings pocket is never its bank's current account, whatever number they share
    oi, xi = _digits(official.get("iban")), _digits(other.get("iban"))
    if oi and xi:
        return oi == xi
    on, xn = _digits(official.get("number")), _digits(other.get("number"))
    if on and xn:
        return on.endswith(xn) or xn.endswith(on)
    def kind(acc: Mapping[str, Any]) -> tuple[str, str, str]:
        return (str(acc.get("currency") or ""), str(acc.get("product") or ""), str(acc.get("section") or ""))

    # Neither side names the account: the export's only account of the same product and currency.
    return kind(other) == kind(official) and sum(1 for c in candidates if kind(c) == kind(official)) == 1


def _booked(payload: Mapping[str, Any], ref: str, start: str, end: str) -> list[dict[str, Any]]:
    return [e for e in payload.get("entries") or ()
            if e.get("account_ref") == ref and e.get("status") == "booked" and start <= str(e.get("date")) <= end]


def _shift(day: str, days: int) -> str:
    return (date.fromisoformat(day) + timedelta(days=days)).isoformat()


def _days(a: str, b: str) -> int:
    return abs((date.fromisoformat(a) - date.fromisoformat(b)).days)


def _closing(payload: Mapping[str, Any], ref: str, on: str) -> Decimal | None:
    """The balance an export states for the end of `on`: a closing dated that day, else the running
    balance after its last booked entry on or before it (only when it states running balances)."""
    for b in payload.get("balances") or ():
        if b.get("account_ref") == ref and b.get("kind") == "closing" and b.get("date") == on:
            return Decimal(str(b["amount"]))
    rows = [e for e in payload.get("entries") or ()
            if e.get("account_ref") == ref and e.get("status") == "booked" and str(e.get("date")) <= on
            and e.get("running_balance") not in (None, "")]
    if not rows:
        return None
    last_day = max(str(e["date"]) for e in rows)
    that_day = [e for e in rows if str(e["date"]) == last_day]
    if len(that_day) > 1:
        stamps = [str(e.get("timestamp") or "") for e in that_day]
        if not all(stamps) or stamps.count(max(stamps)) > 1:
            return None  # several rows that day in an order the export does not state: no closing to compare
    return Decimal(str(max(that_day, key=lambda e: str(e.get("timestamp") or ""))["running_balance"]))


def _sources(others: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Each export as it is; each feed's captures merged into one ledger (a capture re-reads a rolling
    window, so one transaction appears in many: kept once, by its issuer id)."""
    out: list[dict[str, Any]] = []
    feeds: dict[str, dict[str, Any]] = {}
    for other in others:
        kind = other.get("source_kind")
        if kind == "official":
            continue
        period = other.get("period") or {}
        if not period.get("start") or not period.get("end"):
            continue  # a source that states no period covers nothing we can compare
        if kind != "feed":
            out.append({"payloads": [other], "start": str(period.get("start") or ""), "end": str(period.get("end") or ""),
                        "decoder": other.get("decoder"), "id": other.get("source_sha256")})
            continue
        feed = feeds.setdefault(str(other.get("decoder")), {"payloads": [], "start": "", "end": "",
                                                            "decoder": other.get("decoder"), "id": "feed"})
        feed["payloads"].append(other)
        s0, e0 = str(period.get("start") or ""), str(period.get("end") or "")
        feed["start"] = min(x for x in (feed["start"], s0) if x) if (feed["start"] or s0) else ""
        feed["end"] = max(feed["end"], e0)
    return out + list(feeds.values())


def compare(official: Mapping[str, Any], others: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Findings for one official extraction against export/feed extractions (in any order)."""
    period = official.get("period") or {}
    start, end = str(period.get("start") or ""), str(period.get("end") or "")
    if not start or not end:
        return [{"kind": "no_period", "official": official.get("source_sha256")}]
    results: list[dict[str, Any]] = []
    sources = _sources(others)
    for acc in official.get("accounts") or ():
        ref, currency = acc["ref"], acc["currency"]
        compared = False
        stated = next((Decimal(str(b["amount"])) for b in official.get("balances") or ()
                       if b.get("account_ref") == ref and b.get("kind") == "closing"), None)
        for src in sources:
            lo, hi = max(start, src["start"]), min(end, src["end"])
            if lo > hi:
                continue  # this export covers none of the statement's days
            theirs: list[dict[str, Any]] = []
            by_issuer: set[str] = set()
            named: dict[tuple[Any, ...], int] = {}  # feed rows kept by id, by (date, amount, description)
            unnamed: dict[tuple[Any, ...], int] = {}  # feed rows without an id: the most any capture holds
            matched_refs: list[tuple[Mapping[str, Any], str]] = []
            for payload in src["payloads"]:
                candidates = list(payload.get("accounts") or ())
                for xacc in candidates:
                    if not _same_account(acc, xacc, candidates):
                        continue
                    matched_refs.append((payload, xacc["ref"]))
                    here: dict[tuple[Any, ...], int] = {}
                    for e in _booked(payload, xacc["ref"], _shift(lo, -PAIRING_DAYS), _shift(hi, PAIRING_DAYS)):
                        if src["id"] != "feed":
                            theirs.append(e)
                        elif e.get("issuer_id"):
                            if e["issuer_id"] not in by_issuer:
                                by_issuer.add(e["issuer_id"])
                                key = (e.get("date"), e.get("amount"), e.get("description"))
                                named[key] = named.get(key, 0) + 1
                                theirs.append(e)
                        else:
                            key = (e.get("date"), e.get("amount"), e.get("description"))
                            here[key] = here.get(key, 0) + 1
                            if here[key] > max(unnamed.get(key, 0), named.get(key, 0)):
                                unnamed[key] = here[key]
                                theirs.append(e)
            if not matched_refs:
                continue
            compared = True
            for e in _booked(official, ref, lo, hi):
                amount = Decimal(str(e["amount"]))
                near = [(_days(str(x["date"]), str(e["date"])), i) for i, x in enumerate(theirs)
                        if Decimal(str(x["amount"])) == amount and _days(str(x["date"]), str(e["date"])) <= PAIRING_DAYS]
                match = min(near)[1] if near else None
                if match is None:
                    results.append({"account_ref": ref, "currency": currency, "kind": "only_official",
                                    "date": e["date"], "amount": e["amount"], "description": e.get("description", ""),
                                    "locator": e.get("locator", ""), "against": src["decoder"], "source": src["id"]})
                else:
                    theirs.pop(match)
            for x in theirs:
                if not lo <= str(x["date"]) <= hi:
                    continue  # read only to pair a row near the window's edge
                results.append({"account_ref": ref, "currency": currency, "kind": "only_export", "date": x["date"],
                                "amount": x["amount"], "description": x.get("description", ""),
                                "against": src["decoder"], "source": src["id"]})
            if stated is not None and src["end"] >= end and src["start"] <= end and src["id"] != "feed":
                for payload, xref in matched_refs:
                    held = _closing(payload, xref, end)
                    if held is not None and held != stated:
                        results.append({"account_ref": ref, "currency": currency, "kind": "closing_differs",
                                        "date": end, "official": str(stated), "export_balance": str(held),
                                        "against": src["decoder"], "source": src["id"]})
        if not compared:
            results.append({"account_ref": ref, "currency": currency, "kind": "no_export",
                            "official_entries": len(_booked(official, ref, start, end))})
    return results
