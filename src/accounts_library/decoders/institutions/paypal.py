"""Decoder for the PayPal Activity report CSV (`paypal/activity-csv`).

Requests the report as "Balance affecting" transactions for one calendar month,
or for a range of months within one calendar year when backfilling. Each row is one movement on a
per-currency PayPal balance (a currency conversion is a debit row in one currency and a credit row
in the other), carrying Gross, Fee, Net and the running Balance of that currency. The decoder books
Net and checks that Net = Gross + Fee, that the sign agrees with "Balance Impact", and that each
currency's running balance chains row to row.

Denied, cancelled and failed rows usually move no money and are dropped. PayPal can still move the
balance on one, though: a denied withdrawal reversal pays the money back. Such a row is booked when
its Balance is exactly the previous balance plus its Net (and Net is not zero), and it carries the
PayPal status in `meta.paypal_status`.
"""

from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime
from decimal import Decimal
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec
from accounts_library.decoders.institutions._common import decode_head_text as _decode_head_text
from accounts_library.decoders.institutions._common import fmt_decimal as _fmt
from accounts_library.decoders.institutions._common import parse_money_opt as _money
from accounts_library.extraction import EXTRACTION_SCHEMA, validate_extraction

PAYPAL_ACTIVITY_CATALOG_ID = "paypal/activity-csv"
PAYPAL_ACTIVITY_DECODER_NAME = "paypal-activity"
PAYPAL_ACTIVITY_DECODER_VERSION = 2

_REQUIRED_COLUMNS: frozenset[str] = frozenset(
    {
        "Date",
        "Time",
        "TimeZone",
        "Name",
        "Type",
        "Status",
        "Currency",
        "Gross",
        "Fee",
        "Net",
        "Transaction ID",
        "Balance",
        "Balance Impact",
    }
)
_STATUS: dict[str, str] = {
    "COMPLETED": "booked",
    "PENDING": "pending",
    "REVERSED": "reversed",
    "REFUNDED": "booked",
    "PARTIALLY REFUNDED": "booked",
}
_NO_MOVEMENT: frozenset[str] = frozenset({"DENIED", "CANCELED", "CANCELLED", "FAILED"})
_TZ_OFFSETS: dict[str, str] = {"CET": "+01:00", "CEST": "+02:00", "UTC": "+00:00", "GMT": "+00:00"}


def _header(text: str) -> list[str] | None:
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        try:
            return [c.strip() for c in next(csv.reader([raw_line]))]
        except csv.Error:
            return None
    return None


def detect_paypal_activity(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when bytes carry the PayPal Activity report CSV header."""
    _ = facts
    text = _decode_head_text(data)
    if text is None:
        return False
    cols = _header(text)
    return cols is not None and _REQUIRED_COLUMNS.issubset(cols)


def _iso_dmy_slash(raw: str, row_num: int) -> str:
    try:
        return datetime.strptime(raw.strip(), "%d/%m/%Y").date().isoformat()
    except ValueError as exc:
        raise ValueError(f"csv row {row_num}: bad PayPal date {raw!r}") from exc


def _timestamp(day: str, time_raw: str, tz_raw: str) -> str:
    offset = _TZ_OFFSETS.get(tz_raw.strip().upper())
    t = time_raw.strip()
    if not offset or len(t) != 8 or t[2] != ":" or t[5] != ":":
        return ""
    return f"{day}T{t}{offset}"


def decode_paypal_activity(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a PayPal Activity report CSV into `extraction/1`."""
    _ = hints
    source_sha256 = hashlib.sha256(data).hexdigest()
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    if reader.fieldnames is not None:
        reader.fieldnames = [c.strip() if c is not None else "" for c in reader.fieldnames]
    if not _REQUIRED_COLUMNS.issubset({c for c in reader.fieldnames or [] if c}):
        raise ValueError("PayPal activity CSV missing required header columns")

    accounts_by_ref: dict[str, dict[str, str]] = {}
    entries: list[dict[str, Any]] = []
    last_balance: dict[str, Decimal] = {}

    for row_num, row in enumerate(reader, start=2):

        def val(name: str, row: dict[str, Any] = row) -> str:
            raw = row.get(name)
            return "" if raw is None else str(raw).strip()

        status_raw = val("Status").upper()
        if status_raw not in _STATUS and status_raw not in _NO_MOVEMENT:
            raise ValueError(f"csv row {row_num}: unknown PayPal status {val('Status')!r}")
        ccy = val("Currency").upper()
        gross, fee, net, bal = (_money(val(c)) for c in ("Gross", "Fee", "Net", "Balance"))
        meta: dict[str, str] = {}
        if status_raw in _NO_MOVEMENT:
            prev = last_balance.get(ccy)
            moved = net is not None and net != 0 and bal is not None and prev is not None and prev + net == bal
            if not moved:
                continue
            meta["paypal_status"] = val("Status")
        if len(ccy) != 3:
            raise ValueError(f"csv row {row_num}: missing PayPal currency")
        if gross is None or net is None:
            raise ValueError(f"csv row {row_num}: missing PayPal Gross/Net")
        fee = fee or Decimal(0)
        if gross + fee != net:
            raise ValueError(f"csv row {row_num}: Net {net} != Gross {gross} + Fee {fee}")
        impact = val("Balance Impact").lower()
        if (impact == "debit" and net > 0) or (impact == "credit" and net < 0):
            raise ValueError(f"csv row {row_num}: Net {net} disagrees with Balance Impact {impact!r}")
        if bal is not None:
            prev = last_balance.get(ccy)
            if prev is not None and prev + net != bal:
                raise ValueError(
                    f"csv row {row_num}: running balance mismatch in {ccy} ({prev} + {net} != {bal})"
                )
            last_balance[ccy] = bal

        day = _iso_dmy_slash(val("Date"), row_num)
        acc_ref = f"balance-{ccy.lower()}"
        accounts_by_ref.setdefault(
            acc_ref,
            {
                "ref": acc_ref,
                "currency": ccy,
                "iban": "",
                "number": "",
                "product": "balance",
                "section": "",
                "holder": "",
            },
        )
        name, type_raw = val("Name"), val("Type")
        ref_txn = val("Reference Txn ID")
        if ref_txn:
            meta["reference_txn_id"] = ref_txn
        entries.append(
            {
                "account_ref": acc_ref,
                "locator": f"csv row {row_num}",
                "date": day,
                "booking_date": day,
                "transaction_date": day,
                "value_date": "",
                "timestamp": _timestamp(day, val("Time"), val("TimeZone")),
                "amount": _fmt(net),
                "currency": ccy,
                "description": " · ".join(p for p in (type_raw, name or val("Item Title")) if p),
                "issuer_id": val("Transaction ID"),
                "type_raw": type_raw,
                "running_balance": _fmt(bal) if bal is not None else None,
                "status": _STATUS.get(status_raw, "booked"),
                "fee": _fmt(fee),
                "original_amount": None,
                "original_currency": "",
                "fx_rate": None,
                "counterparty": name,
                "flags": [],
                "meta": meta,
            }
        )

    dates = [e["date"] for e in entries]
    catalog_id = str(facts.get("catalog_id") or "").strip() or PAYPAL_ACTIVITY_CATALOG_ID
    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": PAYPAL_ACTIVITY_DECODER_NAME,
            "decoder_version": PAYPAL_ACTIVITY_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "export",
            "status": "decoded",
            "error": "",
            "period": {"start": min(dates) if dates else None, "end": max(dates) if dates else None},
            "accounts": list(accounts_by_ref.values()),
            "entries": entries,
            "balances": [],
            "notes": [],
            "feed": None,
        }
    )


# ---------------------------------------------------------------------------
# Synthetic golden fixture
# ---------------------------------------------------------------------------

_FIXTURE_HEADER = (
    '"Date","Time","TimeZone","Name","Type","Status","Currency","Gross","Fee","Net",'
    '"From Email Address","To Email Address","Transaction ID","Reference Txn ID","Balance","Balance Impact"'
)
_FIXTURE_ROWS = (
    '"03/03/2099","09:15:00","CET","Example Shop","Express Checkout Payment","Completed","EUR","-25.00","0.00",'
    '"-25.00","payer@example.com","shop@example.com","1AA00000AA0000001","","75.00","Debit"',
    '"20/03/2099","18:40:12","CET","","General Currency Conversion","Completed","EUR","-10.00","0.00","-10.00",'
    '"","","2AA00000AA0000002","1AA00000AA0000003","65.00","Debit"',
    '"20/03/2099","18:40:12","CET","","General Currency Conversion","Completed","USD","11.20","0.00","11.20",'
    '"","","3AA00000AA0000003","1AA00000AA0000003","11.20","Credit"',
    '"30/03/2099","07:05:00","CEST","Example Friend","Mobile Payment","Completed","USD","-11.20","0.00","-11.20",'
    '"","friend@example.com","4AA00000AA0000004","","0.00","Debit"',
)
_FIXTURE_ACTIVITY = ("\ufeff" + "\r\n".join((_FIXTURE_HEADER, *_FIXTURE_ROWS)) + "\r\n").encode("utf-8")


def _fixture_entry(
    row: int, day: str, ts: str, amount: str, ccy: str, desc: str, txn: str, type_raw: str, bal: str, name: str,
    meta: dict[str, str],
) -> dict[str, Any]:
    return {
        "account_ref": f"balance-{ccy.lower()}",
        "locator": f"csv row {row}",
        "date": day,
        "booking_date": day,
        "transaction_date": day,
        "value_date": "",
        "timestamp": ts,
        "amount": amount,
        "currency": ccy,
        "description": desc,
        "issuer_id": txn,
        "type_raw": type_raw,
        "running_balance": bal,
        "status": "booked",
        "fee": "0",
        "original_amount": None,
        "original_currency": "",
        "fx_rate": None,
        "counterparty": name,
        "flags": [],
        "meta": meta,
    }


_FIXTURE_ACTIVITY_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": PAYPAL_ACTIVITY_DECODER_NAME,
    "decoder_version": PAYPAL_ACTIVITY_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_ACTIVITY).hexdigest(),
    "catalog_id": PAYPAL_ACTIVITY_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2099-03-03", "end": "2099-03-30"},
    "accounts": [
        {"ref": "balance-eur", "currency": "EUR", "iban": "", "number": "", "product": "balance", "section": "", "holder": ""},
        {"ref": "balance-usd", "currency": "USD", "iban": "", "number": "", "product": "balance", "section": "", "holder": ""},
    ],
    "entries": [
        _fixture_entry(
            2, "2099-03-03", "2099-03-03T09:15:00+01:00", "-25.00", "EUR",
            "Express Checkout Payment · Example Shop", "1AA00000AA0000001", "Express Checkout Payment", "75.00",
            "Example Shop", {},
        ),
        _fixture_entry(
            3, "2099-03-20", "2099-03-20T18:40:12+01:00", "-10.00", "EUR", "General Currency Conversion",
            "2AA00000AA0000002", "General Currency Conversion", "65.00", "", {"reference_txn_id": "1AA00000AA0000003"},
        ),
        _fixture_entry(
            4, "2099-03-20", "2099-03-20T18:40:12+01:00", "11.20", "USD", "General Currency Conversion",
            "3AA00000AA0000003", "General Currency Conversion", "11.20", "", {"reference_txn_id": "1AA00000AA0000003"},
        ),
        _fixture_entry(
            5, "2099-03-30", "2099-03-30T07:05:00+02:00", "-11.20", "USD", "Mobile Payment · Example Friend",
            "4AA00000AA0000004", "Mobile Payment", "0.00", "Example Friend", {},
        ),
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

PAYPAL_ACTIVITY_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="paypal_activity_payment_conversion_and_multi_currency_balances",
        data=_FIXTURE_ACTIVITY,
        facts={"catalog_id": PAYPAL_ACTIVITY_CATALOG_ID},
        hints={},
        expected=_FIXTURE_ACTIVITY_EXPECTED,
    ),
)

PAYPAL_ACTIVITY_DECODER = DecoderSpec(
    name=PAYPAL_ACTIVITY_DECODER_NAME,
    version=PAYPAL_ACTIVITY_DECODER_VERSION,
    catalog_ids=(PAYPAL_ACTIVITY_CATALOG_ID,),
    source_kind="export",
    decode=decode_paypal_activity,
    detect=detect_paypal_activity,
    fixtures=PAYPAL_ACTIVITY_FIXTURES,
)
