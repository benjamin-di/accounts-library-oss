"""CSV export decoder for Deutsche Bank Umsätze (`deutsche-bank/csv`)."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from decimal import Decimal
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec
from accounts_library.decoders.institutions._common import (
    decode_head_text as _decode_head_text,
)
from accounts_library.decoders.institutions._common import (
    fmt_decimal as _fmt_dec,
)
from accounts_library.decoders.institutions._common import (
    parse_money as _money,
)
from accounts_library.extraction import (
    EXTRACTION_SCHEMA,
    make_failed_extraction,
    validate_extraction,
)

DEUTSCHE_BANK_CSV_CATALOG_ID = "deutsche-bank/csv"
DEUTSCHE_BANK_CSV_DECODER_NAME = "deutsche-bank-csv"
DEUTSCHE_BANK_CSV_DECODER_VERSION = 1

_DATE_RANGE_RE = re.compile(r"^(\d{1,2}\.\d{1,2}\.\d{4})\s*-\s*(\d{1,2}\.\d{1,2}\.\d{4})$")
_DMY_RE = re.compile(r"^(\d{1,2})\.(\d{1,2})\.(\d{4})$")
_ACCOUNT_HEADER_PREFIX = "Konto;Filial-/Kontonummer;IBAN;Währung"
_TABLE_HEADER_PREFIX = "Buchungstag;Wert;Umsatzart;Begünstigter / Auftraggeber;Verwendungszweck;"


def _iso_dmy_flex(raw: str) -> str:
    m = _DMY_RE.match(raw.strip())
    if m is None:
        return ""
    return f"{int(m.group(3)):04d}-{int(m.group(2)):02d}-{int(m.group(1)):02d}"


def _decode_csv_text(data: bytes) -> str | None:
    if b"\x00" in data[:8192]:
        return None
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def detect_deutsche_bank_csv(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when bytes match a Deutsche Bank Umsätze semicolon CSV export."""
    _ = facts
    head = _decode_head_text(data, "utf-8-sig")
    if head is None:
        head = _decode_head_text(data, "cp1252")
    if not head:
        return False
    lines = [ln.strip() for ln in head.splitlines() if ln.strip()]
    if len(lines) < 3:
        return False
    return (
        lines[0] == "Umsätze"
        and lines[1].startswith(_ACCOUNT_HEADER_PREFIX)
        and any(ln.startswith(_TABLE_HEADER_PREFIX) for ln in lines[:12])
    )


def decode_deutsche_bank_csv(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a Deutsche Bank Umsätze CSV export into an `extraction/1` payload."""
    _ = hints
    source_sha256 = hashlib.sha256(data).hexdigest()
    catalog_id = str(facts.get("catalog_id") or "").strip() or DEUTSCHE_BANK_CSV_CATALOG_ID

    text = _decode_csv_text(data)
    if text is None:
        return make_failed_extraction(
            decoder=DEUTSCHE_BANK_CSV_DECODER_NAME,
            decoder_version=DEUTSCHE_BANK_CSV_DECODER_VERSION,
            source_sha256=source_sha256,
            catalog_id=catalog_id,
            source_kind="export",
            error="invalid_csv_encoding",
        )

    rows = list(csv.reader(io.StringIO(text), delimiter=";"))
    header_idx: int | None = None
    for idx, row in enumerate(rows):
        if row and row[0].strip() == "Buchungstag" and len(row) >= 5 and row[1].strip() == "Wert":
            header_idx = idx
            break
    if header_idx is None:
        return make_failed_extraction(
            decoder=DEUTSCHE_BANK_CSV_DECODER_NAME,
            decoder_version=DEUTSCHE_BANK_CSV_DECODER_VERSION,
            source_sha256=source_sha256,
            catalog_id=catalog_id,
            source_kind="export",
            error="missing_csv_header",
        )

    product_raw = ""
    account_number = ""
    iban = ""
    currency = "EUR"
    period_start: str | None = None
    period_end: str | None = None
    opening_check: Decimal | None = None

    for idx, row in enumerate(rows[:header_idx]):
        if not row:
            continue
        first = row[0].strip()
        if first == "Konto" and idx + 1 < header_idx and len(rows[idx + 1]) >= 4:
            meta_row = rows[idx + 1]
            product_raw = meta_row[0].strip()
            account_number = meta_row[1].strip()
            iban = meta_row[2].strip().replace(" ", "")
            if meta_row[3].strip():
                currency = meta_row[3].strip().upper()
            continue
        m_range = _DATE_RANGE_RE.match(first)
        if m_range is not None:
            period_start = _iso_dmy_flex(m_range.group(1))
            period_end = _iso_dmy_flex(m_range.group(2))
            continue
        if first == "Letzter Kontostand" and len(row) >= 5 and row[4].strip():
            opening_check = _money(row[4].strip(), eu=True)

    header = [col.strip() for col in rows[header_idx]]
    col_idx = {name: i for i, name in enumerate(header)}

    def _cell(r: list[str], name: str) -> str:
        pos = col_idx.get(name)
        if pos is None or pos >= len(r):
            return ""
        return r[pos].strip()

    account_ref = "a0"
    entries: list[dict[str, Any]] = []
    closing_date = ""
    closing_amount: Decimal | None = None
    closing_currency = currency
    closing_locator = ""

    for row_num, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
        if not row or not any(c.strip() for c in row):
            continue
        first = row[0].strip()
        if first == "Kontostand":
            if len(row) >= 2:
                closing_date = _iso_dmy_flex(row[1])
            if len(row) >= 5 and row[4].strip():
                closing_amount = _money(row[4].strip(), eu=True)
            if len(row) >= 6 and row[5].strip():
                closing_currency = row[5].strip().upper()
            closing_locator = f"CSV row {row_num}"
            continue

        booking_date = _iso_dmy_flex(first)
        if not booking_date:
            continue
        value_date = _iso_dmy_flex(_cell(row, "Wert")) or booking_date
        raw_amt = _cell(row, "Betrag") or _cell(row, "Soll") or _cell(row, "Haben")
        if not raw_amt:
            continue
        amt = _money(raw_amt, eu=True)
        entry_ccy = _cell(row, "Währung").upper() or currency

        meta: dict[str, Any] = {}
        for csv_col, meta_key in (
            ("IBAN / Kontonummer", "counterparty_iban"),
            ("BIC", "bic"),
            ("Kundenreferenz", "customer_ref"),
            ("Mandatsreferenz", "mandate_ref"),
            ("Gläubiger ID", "creditor_id"),
        ):
            val = _cell(row, csv_col)
            if val:
                meta[meta_key] = val

        entries.append(
            {
                "account_ref": account_ref,
                "locator": f"CSV row {row_num}",
                "date": booking_date,
                "booking_date": booking_date,
                "transaction_date": "",
                "value_date": value_date,
                "timestamp": "",
                "amount": _fmt_dec(amt),
                "currency": entry_ccy,
                "description": _cell(row, "Verwendungszweck"),
                "issuer_id": "",
                "type_raw": _cell(row, "Umsatzart"),
                "running_balance": None,
                "status": "booked",
                "fee": "0",
                "original_amount": None,
                "original_currency": "",
                "fx_rate": None,
                "counterparty": _cell(row, "Begünstigter / Auftraggeber"),
                "flags": [],
                "meta": meta,
            }
        )

    if period_start is None and entries:
        period_start = min(e["date"] for e in entries)
    if period_end is None:
        if closing_date:
            period_end = closing_date
        elif entries:
            period_end = max(e["date"] for e in entries)

    product = "current" if "konto" in product_raw.lower() else ""
    accounts = [
        {
            "ref": account_ref,
            "currency": currency,
            "iban": iban,
            "number": account_number,
            "product": product,
            "section": "",
            "holder": "",
        }
    ]

    # Emit closing balance only (rolling-window exports overlap, so emitting opening+closing
    # would trigger false continuity breaks across overlapping exports).
    balances: list[dict[str, Any]] = []
    if closing_amount is not None and closing_date:
        balances.append(
            {
                "account_ref": account_ref,
                "kind": "closing",
                "date": closing_date,
                "amount": _fmt_dec(closing_amount),
                "currency": closing_currency,
                "locator": closing_locator,
            }
        )

    notes: list[str] = []
    if opening_check is not None and closing_amount is not None:
        booked_sum = sum((Decimal(e["amount"]) for e in entries), Decimal("0"))
        if opening_check + booked_sum != closing_amount:
            notes.append("csv_opening_closing_mismatch")

    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": DEUTSCHE_BANK_CSV_DECODER_NAME,
            "decoder_version": DEUTSCHE_BANK_CSV_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "export",
            "status": "decoded",
            "error": "",
            "period": {"start": period_start, "end": period_end},
            "accounts": accounts,
            "entries": entries,
            "balances": balances,
            "notes": notes,
            "feed": None,
        }
    )


_SYNTHETIC_IBAN = "".join(("DE", "00", "0000", "0000", "0000", "0000", "01"))
_SYNTHETIC_CP_IBAN_1 = "".join(("DE", "00", "0000", "0000", "0000", "0000", "99"))
_SYNTHETIC_CP_IBAN_2 = "".join(("DE", "00", "0000", "0000", "0000", "0000", "88"))
_SYNTHETIC_CREDITOR_ID = "".join(("DE", "99", "ZZZ", "00000000001"))

_FX_AKTIVKONTO_CSV = (
    "\ufeffUmsätze\r\n"
    "Konto;Filial-/Kontonummer;IBAN;Währung\r\n"
    f"AktivKonto;100 1234567 00;{_SYNTHETIC_IBAN};EUR\r\n"
    "\r\n"
    "1.10.2026 - 8.12.2026\r\n"
    "Letzter Kontostand;;;;1.000,00;EUR\r\n"
    "Vorgemerkte und noch nicht gebuchte Umsätze sind nicht Bestandteil dieser Übersicht.\r\n"
    "Buchungstag;Wert;Umsatzart;Begünstigter / Auftraggeber;Verwendungszweck;"
    "IBAN / Kontonummer;BIC;Kundenreferenz;Mandatsreferenz;Gläubiger ID;"
    "Fremde Gebühren;Betrag;Abweichender Empfänger;Anzahl der Aufträge;"
    "Anzahl der Schecks;Soll;Haben;Währung\r\n"
    f"2.12.2026;2.12.2026;SEPA Lastschrift;Acme Utilities GmbH;Invoice 2026-12;"
    f"{_SYNTHETIC_CP_IBAN_1};TESTDEFFXXX;REF-100;MAND-1;{_SYNTHETIC_CREDITOR_ID};;-83,74;;;;-83,74;;EUR\r\n"
    f"16.10.2026;16.10.2026;SEPA Echtzeitüberweisung;Sam Example;Transfer;"
    f"{_SYNTHETIC_CP_IBAN_2};;NOTPROVIDED;;;;250;;;;;250;EUR\r\n"
    "Kontostand;8.12.2026;;;1.166,26;EUR\r\n"
).encode()

_FX_AKTIVKONTO_CSV_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_CSV_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_CSV_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FX_AKTIVKONTO_CSV).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_CSV_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-10-01", "end": "2026-12-08"},
    "accounts": [
        {
            "ref": "a0",
            "currency": "EUR",
            "iban": _SYNTHETIC_IBAN,
            "number": "100 1234567 00",
            "product": "current",
            "section": "",
            "holder": "",
        }
    ],
    "entries": [
        {
            "account_ref": "a0",
            "locator": "CSV row 9",
            "date": "2026-12-02",
            "booking_date": "2026-12-02",
            "transaction_date": "",
            "value_date": "2026-12-02",
            "timestamp": "",
            "amount": "-83.74",
            "currency": "EUR",
            "description": "Invoice 2026-12",
            "issuer_id": "",
            "type_raw": "SEPA Lastschrift",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Acme Utilities GmbH",
            "flags": [],
            "meta": {
                "counterparty_iban": _SYNTHETIC_CP_IBAN_1,
                "bic": "TESTDEFFXXX",
                "customer_ref": "REF-100",
                "mandate_ref": "MAND-1",
                "creditor_id": _SYNTHETIC_CREDITOR_ID,
            },
        },
        {
            "account_ref": "a0",
            "locator": "CSV row 10",
            "date": "2026-10-16",
            "booking_date": "2026-10-16",
            "transaction_date": "",
            "value_date": "2026-10-16",
            "timestamp": "",
            "amount": "250",
            "currency": "EUR",
            "description": "Transfer",
            "issuer_id": "",
            "type_raw": "SEPA Echtzeitüberweisung",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Sam Example",
            "flags": [],
            "meta": {
                "counterparty_iban": _SYNTHETIC_CP_IBAN_2,
                "customer_ref": "NOTPROVIDED",
            },
        },
    ],
    "balances": [
        {
            "account_ref": "a0",
            "kind": "closing",
            "date": "2026-12-08",
            "amount": "1166.26",
            "currency": "EUR",
            "locator": "CSV row 11",
        }
    ],
    "notes": [],
    "feed": None,
}

_FX_MINIMAL_CSV = (
    "\ufeffUmsätze\r\n"
    "Konto;Filial-/Kontonummer;IBAN;Währung\r\n"
    f"AktivKonto;100 1234567 00;{_SYNTHETIC_IBAN};EUR\r\n"
    "\r\n"
    "1.11.2026 - 30.11.2026\r\n"
    "Letzter Kontostand;;;;387,74;EUR\r\n"
    "Vorgemerkte und noch nicht gebuchte Umsätze sind nicht Bestandteil dieser Übersicht.\r\n"
    "Buchungstag;Wert;Umsatzart;Begünstigter / Auftraggeber;Verwendungszweck;"
    "IBAN / Kontonummer;BIC;Kundenreferenz;Mandatsreferenz;Gläubiger ID;"
    "Fremde Gebühren;Betrag;Abweichender Empfänger;Anzahl der Aufträge;"
    "Anzahl der Schecks;Soll;Haben;Währung\r\n"
    "17.11.2026;17.11.2026;SEPA Lastschrift;Acme Subscriptions Ltd;Monthly Plan;"
    ";;;;;;-1,23;;;;-1,23;;EUR\r\n"
    "Kontostand;30.11.2026;;;386,51;EUR\r\n"
).encode()

_FX_MINIMAL_CSV_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_CSV_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_CSV_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FX_MINIMAL_CSV).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_CSV_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-11-01", "end": "2026-11-30"},
    "accounts": [
        {
            "ref": "a0",
            "currency": "EUR",
            "iban": _SYNTHETIC_IBAN,
            "number": "100 1234567 00",
            "product": "current",
            "section": "",
            "holder": "",
        }
    ],
    "entries": [
        {
            "account_ref": "a0",
            "locator": "CSV row 9",
            "date": "2026-11-17",
            "booking_date": "2026-11-17",
            "transaction_date": "",
            "value_date": "2026-11-17",
            "timestamp": "",
            "amount": "-1.23",
            "currency": "EUR",
            "description": "Monthly Plan",
            "issuer_id": "",
            "type_raw": "SEPA Lastschrift",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Acme Subscriptions Ltd",
            "flags": [],
            "meta": {},
        }
    ],
    "balances": [
        {
            "account_ref": "a0",
            "kind": "closing",
            "date": "2026-11-30",
            "amount": "386.51",
            "currency": "EUR",
            "locator": "CSV row 10",
        }
    ],
    "notes": [],
    "feed": None,
}

DEUTSCHE_BANK_CSV_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="deutsche_bank_csv_aktivkonto_utf8_bom",
        data=_FX_AKTIVKONTO_CSV,
        facts={"catalog_id": DEUTSCHE_BANK_CSV_CATALOG_ID},
        hints={},
        expected=_FX_AKTIVKONTO_CSV_EXPECTED,
    ),
    DecoderFixture(
        name="deutsche_bank_csv_minimal_single_entry",
        data=_FX_MINIMAL_CSV,
        facts={"catalog_id": DEUTSCHE_BANK_CSV_CATALOG_ID},
        hints={},
        expected=_FX_MINIMAL_CSV_EXPECTED,
    ),
)

DEUTSCHE_BANK_CSV_DECODER = DecoderSpec(
    name=DEUTSCHE_BANK_CSV_DECODER_NAME,
    version=DEUTSCHE_BANK_CSV_DECODER_VERSION,
    catalog_ids=(DEUTSCHE_BANK_CSV_CATALOG_ID,),
    source_kind="export",
    decode=decode_deutsche_bank_csv,
    detect=detect_deutsche_bank_csv,
    fixtures=DEUTSCHE_BANK_CSV_FIXTURES,
)
