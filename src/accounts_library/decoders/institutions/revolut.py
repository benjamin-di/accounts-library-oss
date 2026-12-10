"""Decoders for Revolut current account CSV and savings CSV exports."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections import Counter
from datetime import datetime
from decimal import Decimal
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec
from accounts_library.decoders.institutions._common import (
    decode_head_text as _decode_head_text,
)
from accounts_library.decoders.institutions._common import (
    iso_date as _iso,
)
from accounts_library.decoders.institutions._common import (
    parse_money_opt as _money,
)
from accounts_library.extraction import EXTRACTION_SCHEMA, validate_extraction

REVOLUT_CATALOG_ID = "revolut/current-csv"
REVOLUT_DECODER_NAME = "revolut"
REVOLUT_DECODER_VERSION = 1

REVOLUT_SAVINGS_CATALOG_ID = "revolut/savings-csv"
REVOLUT_SAVINGS_DECODER_NAME = "revolut-savings"
REVOLUT_SAVINGS_DECODER_VERSION = 3

REVOLUT_STATUS: dict[str, str] = {
    "COMPLETED": "booked",
    "CONCLUÍDA": "booked",
    "REVERTED": "reversed",
    "REVERTIDA": "reversed",
    "PENDING": "pending",
    "PENDENTE": "pending",
}
REVOLUT_NO_MOVEMENT: frozenset[str] = frozenset({"DECLINED", "RECUSADA", "FAILED", "FALHADA"})

_REVOLUT_EN_COLUMNS: frozenset[str] = frozenset(
    {
        "Started Date",
        "Completed Date",
        "Description",
        "Amount",
        "Fee",
        "Currency",
        "State",
        "Balance",
    }
)
_REVOLUT_PT_COLUMNS: frozenset[str] = frozenset(
    {
        "Data de início",
        "Data de Conclusão",
        "Descrição",
        "Montante",
        "Comissão",
        "Moeda",
        "Estado",
        "Saldo",
    }
)

_REVOLUT_SAVINGS_HEADERS: list[str] = [
    "Date",
    "Description",
    "Money in",
    "Money out",
    "Balance",
]
_REVOLUT_SAVINGS_HEADER_SET: frozenset[str] = frozenset(_REVOLUT_SAVINGS_HEADERS)


def _is_savings_header(row: list[str]) -> bool:
    return bool(row) and row[0] == "Date" and _REVOLUT_SAVINGS_HEADER_SET.issubset(set(row))


def _parse_savings_date(raw: str) -> str:
    val = re.sub(r"\bSept\b", "Sep", (raw or "").strip())
    for fmt in ("%d %b %Y", "%b %d, %Y", "%d %B %Y", "%B %d, %Y"):
        try:
            return datetime.strptime(val, fmt).date().isoformat()
        except ValueError:
            continue
    return _iso(val, "%d %b %Y")


def _revolut_timestamp(raw: str) -> str:
    """Normalize Revolut Started Date into an `extraction/1` tz-aware ISO-8601 timestamp."""
    s = raw.strip()
    if not s:
        return ""
    try:
        parsed = datetime.fromisoformat(s)
    except ValueError:
        return ""
    if parsed.tzinfo is not None and parsed.utcoffset() is not None:
        return s
    if " " in s or "T" in s or "t" in s:
        return parsed.isoformat() + "Z"
    return ""


def detect_revolut(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when bytes carry English or Portuguese Revolut current-account CSV headers."""
    _ = facts
    text = _decode_head_text(data)
    if text is None:
        return False
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        try:
            cols = {c.strip() for c in next(csv.reader([raw_line]))}
        except csv.Error:
            return False
        return _REVOLUT_EN_COLUMNS.issubset(cols) or _REVOLUT_PT_COLUMNS.issubset(cols)
    return False


def decode_revolut(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a Revolut current-account CSV (English or Portuguese) into `extraction/1`."""
    _ = hints
    source_sha256 = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8-sig")
    raw_lines = text.splitlines(keepends=True)
    header_idx = 0
    while header_idx < len(raw_lines) and not raw_lines[header_idx].strip():
        header_idx += 1
    body_text = "".join(raw_lines[header_idx:])
    reader = csv.DictReader(io.StringIO(body_text))
    if reader.fieldnames is not None:
        reader.fieldnames = [c.strip() if c is not None else "" for c in reader.fieldnames]
    fieldnames = {c for c in (reader.fieldnames or []) if c}
    if not (_REVOLUT_EN_COLUMNS.issubset(fieldnames) or _REVOLUT_PT_COLUMNS.issubset(fieldnames)):
        raise ValueError("Revolut CSV missing required English or Portuguese header columns")

    accounts_by_ref: dict[str, dict[str, str]] = {}
    entries: list[dict[str, Any]] = []
    all_dates: list[str] = []

    for row_num, row in enumerate(reader, start=header_idx + 2):

        def val(en: str, pt: str, row: dict[str, Any] = row) -> str:
            raw_val = row.get(en, row.get(pt, ""))
            return "" if raw_val is None else str(raw_val)

        started = val("Started Date", "Data de início")
        completed = val("Completed Date", "Data de Conclusão")
        ccy = val("Currency", "Moeda").strip().upper()
        state = val("State", "Estado").strip().upper()
        if state in REVOLUT_NO_MOVEMENT:
            continue
        if state not in REVOLUT_STATUS:
            raise ValueError(f"csv row {row_num}: unknown Revolut state {state!r}")
        if not ccy:
            raise ValueError(f"csv row {row_num}: missing Revolut currency")

        a = _money(val("Amount", "Montante"))
        if a is None:
            raise ValueError(f"csv row {row_num}: missing Revolut amount")
        fee = _money(val("Fee", "Comissão")) or Decimal(0)
        bal = _money(val("Balance", "Saldo"))

        dt = _iso(completed or started)
        if not dt:
            raise ValueError(f"csv row {row_num}: missing Revolut date")
        txn_dt = _iso(started)
        acc_ref = f"current-{ccy.lower()}"
        all_dates.append(dt)
        accounts_by_ref.setdefault(
            acc_ref,
            {
                "ref": acc_ref,
                "currency": ccy,
                "iban": "",
                "number": "",
                "product": "current",
                "section": "",
                "holder": "",
            },
        )
        entries.append(
            {
                "account_ref": acc_ref,
                "locator": f"csv row {row_num}",
                "date": dt,
                "booking_date": dt,
                "transaction_date": txn_dt,
                "value_date": "",
                "timestamp": _revolut_timestamp(started),
                "amount": str(a - fee),
                "currency": ccy,
                "description": val("Description", "Descrição"),
                "issuer_id": "",
                "type_raw": val("Type", "Tipo"),
                "running_balance": str(bal) if bal is not None else None,
                "status": REVOLUT_STATUS[state],
                "fee": str(fee),
                "original_amount": None,
                "original_currency": "",
                "fx_rate": None,
                "counterparty": "",
                "flags": [],
                "meta": {},
            }
        )

    period_start = min(all_dates) if all_dates else None
    period_end = max(all_dates) if all_dates else None
    catalog_id = str(facts.get("catalog_id") or "").strip() or REVOLUT_CATALOG_ID

    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": REVOLUT_DECODER_NAME,
            "decoder_version": REVOLUT_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "export",
            "status": "decoded",
            "error": "",
            "period": {"start": period_start, "end": period_end},
            "accounts": list(accounts_by_ref.values()),
            "entries": entries,
            "balances": [],
            "notes": [],
            "feed": None,
        }
    )


def detect_revolut_savings(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when bytes contain a Revolut savings CSV header row."""
    _ = facts
    text = _decode_head_text(data)
    if text is None:
        return False
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        try:
            cols = [c.strip() for c in next(csv.reader([raw_line]))]
        except csv.Error:
            return False
        if _is_savings_header(cols):
            return True
    return False


def decode_revolut_savings(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a multi-section Revolut savings CSV into `extraction/1`."""
    source_sha256 = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8-sig")

    sections: list[list[tuple[int, dict[str, str]]]] = []
    part: list[tuple[int, dict[str, str]]] = []
    headers: list[str] | None = None
    saw_header = False

    for row_num, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        if not row or not any(cell.strip() for cell in row):
            continue
        stripped = [c.strip() for c in row]
        if _is_savings_header(stripped):
            saw_header = True
            if part:
                sections.append(part)
                part = []
            headers = stripped
            continue
        if headers and len(row) == len(headers):
            part.append((row_num, dict(zip(headers, row, strict=True))))
    if part:
        sections.append(part)

    if not saw_header:
        raise ValueError("Revolut savings CSV missing required header row")

    named = hints.get("sections")
    if named is not None and len(named) != len(sections):
        raise ValueError(f"Revolut savings CSV has {len(sections)} sections, {len(named)} named")

    counts: Counter[str] = Counter()
    accounts_by_ref: dict[str, dict[str, str]] = {}
    entries: list[dict[str, Any]] = []
    all_dates: list[str] = []

    prev_ccy: str | None = None
    prev_sec_name: str | None = None
    prev_last_date: str | None = None
    prev_last_balance: Decimal | None = None

    for sec_idx, sec_rows in enumerate(sections):
        first_row = sec_rows[0][1]
        bal_raw = first_row["Balance"]
        ccy = "GBP" if "£" in bal_raw else "USD" if "$" in bal_raw else "EUR"

        first_date = _parse_savings_date(first_row["Date"])
        first_amt = (_money(first_row["Money in"]) or Decimal(0)) - (
            _money(first_row["Money out"]) or Decimal(0)
        )
        first_bal = _money(bal_raw)

        if named is not None:
            sec_name = str(named[sec_idx]).strip()
            counts[ccy] += 1
        elif (
            prev_ccy == ccy
            and prev_sec_name is not None
            and prev_last_date is not None
            and prev_last_balance is not None
            and prev_last_balance != Decimal(0)
            and first_bal is not None
            and first_date >= prev_last_date
            and prev_last_balance + first_amt == first_bal
        ):
            sec_name = prev_sec_name
        else:
            counts[ccy] += 1
            sec_name = f"{ccy.lower()}-{counts[ccy]}"

        acc_ref = f"savings-{sec_name}"
        accounts_by_ref.setdefault(
            acc_ref,
            {
                "ref": acc_ref,
                "currency": ccy,
                "iban": "",
                "number": "",
                "product": "savings",
                "section": sec_name,
                "holder": "",
            },
        )

        last_date = first_date
        last_bal = first_bal
        for row_num, row in sec_rows:
            dt = _parse_savings_date(row["Date"])
            amt = (_money(row["Money in"]) or Decimal(0)) - (
                _money(row["Money out"]) or Decimal(0)
            )
            bal = _money(row["Balance"])
            all_dates.append(dt)
            last_date = dt
            last_bal = bal
            entries.append(
                {
                    "account_ref": acc_ref,
                    "locator": f"csv row {row_num}",
                    "date": dt,
                    "booking_date": dt,
                    "transaction_date": "",
                    "value_date": "",
                    "timestamp": "",
                    "amount": str(amt),
                    "currency": ccy,
                    "description": row["Description"],
                    "issuer_id": "",
                    "type_raw": "Savings",
                    "running_balance": str(bal) if bal is not None else None,
                    "status": "booked",
                    "fee": "0",
                    "original_amount": None,
                    "original_currency": "",
                    "fx_rate": None,
                    "counterparty": "",
                    "flags": [],
                    "meta": {},
                }
            )

        prev_ccy = ccy
        prev_sec_name = sec_name
        prev_last_date = last_date
        prev_last_balance = last_bal

    period_start = min(all_dates) if all_dates else None
    period_end = max(all_dates) if all_dates else None
    catalog_id = str(facts.get("catalog_id") or "").strip() or REVOLUT_SAVINGS_CATALOG_ID

    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": REVOLUT_SAVINGS_DECODER_NAME,
            "decoder_version": REVOLUT_SAVINGS_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "export",
            "status": "decoded",
            "error": "",
            "period": {"start": period_start, "end": period_end},
            "accounts": list(accounts_by_ref.values()),
            "entries": entries,
            "balances": [],
            "notes": [],
            "feed": None,
        }
    )


# ---------------------------------------------------------------------------
# Synthetic golden fixtures
# ---------------------------------------------------------------------------

_FIXTURE_REVOLUT_EN = (
    "\ufeffType,Product,Started Date,Completed Date,Description,Amount,Fee,Currency,State,Balance\n"
    "CARD_PAYMENT,Current,2026-05-10 09:15:00,2026-05-11 08:00:00,Coffee Roasters,-4.50,0.00,EUR,COMPLETED,195.50\n"
    "EXCHANGE,Current,2026-05-12 14:30:00,2026-05-12 14:30:00,Exchanged to USD,-100.00,0.50,EUR,COMPLETED,95.00\n"
    "CARD_PAYMENT,Current,2026-05-13 11:00:00,,Declined Merchant,-20.00,0.00,EUR,DECLINED,95.00\n"
    "CARD_PAYMENT,Current,2026-05-14 16:45:00,,Pending Cafe,-6.00,0.00,EUR,PENDING,\n"
).encode("utf-8")

_FIXTURE_REVOLUT_EN_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": REVOLUT_DECODER_NAME,
    "decoder_version": REVOLUT_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_REVOLUT_EN).hexdigest(),
    "catalog_id": REVOLUT_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-05-11", "end": "2026-05-14"},
    "accounts": [
        {
            "ref": "current-eur",
            "currency": "EUR",
            "iban": "",
            "number": "",
            "product": "current",
            "section": "",
            "holder": "",
        }
    ],
    "entries": [
        {
            "account_ref": "current-eur",
            "locator": "csv row 2",
            "date": "2026-05-11",
            "booking_date": "2026-05-11",
            "transaction_date": "2026-05-10",
            "value_date": "",
            "timestamp": "2026-05-10T09:15:00Z",
            "amount": "-4.50",
            "currency": "EUR",
            "description": "Coffee Roasters",
            "issuer_id": "",
            "type_raw": "CARD_PAYMENT",
            "running_balance": "195.50",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "current-eur",
            "locator": "csv row 3",
            "date": "2026-05-12",
            "booking_date": "2026-05-12",
            "transaction_date": "2026-05-12",
            "value_date": "",
            "timestamp": "2026-05-12T14:30:00Z",
            "amount": "-100.50",
            "currency": "EUR",
            "description": "Exchanged to USD",
            "issuer_id": "",
            "type_raw": "EXCHANGE",
            "running_balance": "95.00",
            "status": "booked",
            "fee": "0.50",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "current-eur",
            "locator": "csv row 5",
            "date": "2026-05-14",
            "booking_date": "2026-05-14",
            "transaction_date": "2026-05-14",
            "value_date": "",
            "timestamp": "2026-05-14T16:45:00Z",
            "amount": "-6.00",
            "currency": "EUR",
            "description": "Pending Cafe",
            "issuer_id": "",
            "type_raw": "CARD_PAYMENT",
            "running_balance": None,
            "status": "pending",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

_FIXTURE_REVOLUT_PT = (
    "Tipo,Produto,Data de início,Data de Conclusão,Descrição,Montante,Comissão,Moeda,Estado,Saldo\n"
    "TRANSFER,Atual,2026-06-01 10:00:00,2026-06-01 10:00:00,Transferência recebida,250.00,0.00,GBP,CONCLUÍDA,500.00\n"
    "CARD_PAYMENT,Atual,2026-06-02 12:00:00,2026-06-02 12:05:00,Estorno Loja,-15.00,0.00,GBP,REVERTIDA,500.00\n"
    "CARD_PAYMENT,Atual,2026-06-03 13:00:00,,Pagamento falhado,-10.00,0.00,GBP,FALHADA,500.00\n"
).encode()

_FIXTURE_REVOLUT_PT_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": REVOLUT_DECODER_NAME,
    "decoder_version": REVOLUT_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_REVOLUT_PT).hexdigest(),
    "catalog_id": REVOLUT_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-06-01", "end": "2026-06-02"},
    "accounts": [
        {
            "ref": "current-gbp",
            "currency": "GBP",
            "iban": "",
            "number": "",
            "product": "current",
            "section": "",
            "holder": "",
        }
    ],
    "entries": [
        {
            "account_ref": "current-gbp",
            "locator": "csv row 2",
            "date": "2026-06-01",
            "booking_date": "2026-06-01",
            "transaction_date": "2026-06-01",
            "value_date": "",
            "timestamp": "2026-06-01T10:00:00Z",
            "amount": "250.00",
            "currency": "GBP",
            "description": "Transferência recebida",
            "issuer_id": "",
            "type_raw": "TRANSFER",
            "running_balance": "500.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "current-gbp",
            "locator": "csv row 3",
            "date": "2026-06-02",
            "booking_date": "2026-06-02",
            "transaction_date": "2026-06-02",
            "value_date": "",
            "timestamp": "2026-06-02T12:00:00Z",
            "amount": "-15.00",
            "currency": "GBP",
            "description": "Estorno Loja",
            "issuer_id": "",
            "type_raw": "CARD_PAYMENT",
            "running_balance": "500.00",
            "status": "reversed",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

REVOLUT_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="revolut_en_booked_pending_and_declined",
        data=_FIXTURE_REVOLUT_EN,
        facts={"catalog_id": REVOLUT_CATALOG_ID},
        hints={},
        expected=_FIXTURE_REVOLUT_EN_EXPECTED,
    ),
    DecoderFixture(
        name="revolut_pt_booked_reverted_and_failed",
        data=_FIXTURE_REVOLUT_PT,
        facts={"catalog_id": REVOLUT_CATALOG_ID},
        hints={},
        expected=_FIXTURE_REVOLUT_PT_EXPECTED,
    ),
)

REVOLUT_DECODER = DecoderSpec(
    name=REVOLUT_DECODER_NAME,
    version=REVOLUT_DECODER_VERSION,
    catalog_ids=(REVOLUT_CATALOG_ID,),
    source_kind="export",
    decode=decode_revolut,
    detect=detect_revolut,
    fixtures=REVOLUT_FIXTURES,
)


_FIXTURE_SAVINGS_CONTINUATION = (
    "Date,Description,Money in,Money out,Balance\n"
    "10 Jun 2026,Deposit,€1000.00,,€1000.00\n"
    "22 Jun 2026,Interest earned,€1.25,,€1001.25\n"
    "\n"
    "Date,Description,Money in,Money out,Balance\n"
    "23 Jun 2026,Interest earned,€0.75,,€1002.00\n"
    "25 Jun 2026,Withdrawal,,€200.00,€802.00\n"
).encode()

_FIXTURE_SAVINGS_CONTINUATION_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": REVOLUT_SAVINGS_DECODER_NAME,
    "decoder_version": REVOLUT_SAVINGS_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_SAVINGS_CONTINUATION).hexdigest(),
    "catalog_id": REVOLUT_SAVINGS_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-06-10", "end": "2026-06-25"},
    "accounts": [
        {
            "ref": "savings-eur-1",
            "currency": "EUR",
            "iban": "",
            "number": "",
            "product": "savings",
            "section": "eur-1",
            "holder": "",
        }
    ],
    "entries": [
        {
            "account_ref": "savings-eur-1",
            "locator": "csv row 2",
            "date": "2026-06-10",
            "booking_date": "2026-06-10",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "1000.00",
            "currency": "EUR",
            "description": "Deposit",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "1000.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "savings-eur-1",
            "locator": "csv row 3",
            "date": "2026-06-22",
            "booking_date": "2026-06-22",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "1.25",
            "currency": "EUR",
            "description": "Interest earned",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "1001.25",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "savings-eur-1",
            "locator": "csv row 6",
            "date": "2026-06-23",
            "booking_date": "2026-06-23",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "0.75",
            "currency": "EUR",
            "description": "Interest earned",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "1002.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "savings-eur-1",
            "locator": "csv row 7",
            "date": "2026-06-25",
            "booking_date": "2026-06-25",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "-200.00",
            "currency": "EUR",
            "description": "Withdrawal",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "802.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

_FIXTURE_SAVINGS_MULTI_POCKET = (
    "Date,Description,Money in,Money out,Balance\n"
    "1 Sept 2026,Deposit,£500.00,,£500.00\n"
    "Date,Description,Money in,Money out,Balance\n"
    "2 Sept 2026,Deposit,$250.00,,$250.00\n"
    "Date,Description,Money in,Money out,Balance\n"
    "3 Sept 2026,Deposit,$100.00,,$100.00\n"
).encode()

_FIXTURE_SAVINGS_MULTI_POCKET_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": REVOLUT_SAVINGS_DECODER_NAME,
    "decoder_version": REVOLUT_SAVINGS_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_SAVINGS_MULTI_POCKET).hexdigest(),
    "catalog_id": REVOLUT_SAVINGS_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-09-01", "end": "2026-09-03"},
    "accounts": [
        {
            "ref": "savings-gbp-1",
            "currency": "GBP",
            "iban": "",
            "number": "",
            "product": "savings",
            "section": "gbp-1",
            "holder": "",
        },
        {
            "ref": "savings-usd-1",
            "currency": "USD",
            "iban": "",
            "number": "",
            "product": "savings",
            "section": "usd-1",
            "holder": "",
        },
        {
            "ref": "savings-usd-2",
            "currency": "USD",
            "iban": "",
            "number": "",
            "product": "savings",
            "section": "usd-2",
            "holder": "",
        },
    ],
    "entries": [
        {
            "account_ref": "savings-gbp-1",
            "locator": "csv row 2",
            "date": "2026-09-01",
            "booking_date": "2026-09-01",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "500.00",
            "currency": "GBP",
            "description": "Deposit",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "500.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "savings-usd-1",
            "locator": "csv row 4",
            "date": "2026-09-02",
            "booking_date": "2026-09-02",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "250.00",
            "currency": "USD",
            "description": "Deposit",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "250.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "savings-usd-2",
            "locator": "csv row 6",
            "date": "2026-09-03",
            "booking_date": "2026-09-03",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "100.00",
            "currency": "USD",
            "description": "Deposit",
            "issuer_id": "",
            "type_raw": "Savings",
            "running_balance": "100.00",
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "",
            "flags": [],
            "meta": {},
        },
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

REVOLUT_SAVINGS_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="revolut_savings_zero_hint_pocket_continuation",
        data=_FIXTURE_SAVINGS_CONTINUATION,
        facts={"catalog_id": REVOLUT_SAVINGS_CATALOG_ID},
        hints={},
        expected=_FIXTURE_SAVINGS_CONTINUATION_EXPECTED,
    ),
    DecoderFixture(
        name="revolut_savings_multi_currency_and_distinct_pockets",
        data=_FIXTURE_SAVINGS_MULTI_POCKET,
        facts={"catalog_id": REVOLUT_SAVINGS_CATALOG_ID},
        hints={},
        expected=_FIXTURE_SAVINGS_MULTI_POCKET_EXPECTED,
    ),
)

REVOLUT_SAVINGS_DECODER = DecoderSpec(
    name=REVOLUT_SAVINGS_DECODER_NAME,
    version=REVOLUT_SAVINGS_DECODER_VERSION,
    catalog_ids=(REVOLUT_SAVINGS_CATALOG_ID,),
    source_kind="export",
    decode=decode_revolut_savings,
    detect=detect_revolut_savings,
    fixtures=REVOLUT_SAVINGS_FIXTURES,
)
