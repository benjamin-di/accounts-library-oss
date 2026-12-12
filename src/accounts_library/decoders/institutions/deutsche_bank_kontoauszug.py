"""Official PDF statement decoder for Deutsche Bank Postfach Kontoauszug (`deutsche-bank/postbox_kontoauszug`)."""

from __future__ import annotations

import hashlib
import re
from decimal import Decimal
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec, pdf_layout_text
from accounts_library.decoders.institutions._common import (
    build_synthetic_pdf as _build_synthetic_pdf,
)
from accounts_library.decoders.institutions._common import (
    fmt_decimal as _fmt_dec,
)
from accounts_library.decoders.institutions._common import (
    iso_dmy as _iso_dmy,
)
from accounts_library.decoders.institutions._common import (
    parse_money as _money,
)
from accounts_library.extraction import (
    EXTRACTION_SCHEMA,
    make_failed_extraction,
    validate_extraction,
)

DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID = "deutsche-bank/postbox_kontoauszug"
DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME = "deutsche-bank-kontoauszug"
DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION = 1

_PERIOD_RE = re.compile(r"Kontoauszug\s+vom\s+(\d{2}\.\d{2}\.\d{4})\s+bis\s+(\d{2}\.\d{2}\.\d{4})")
_HOLDER_RE = re.compile(r"Kontoinhaber:\s*(.+)")
_AUSZUG_HDR_RE = re.compile(r"Auszug\s+Seite\s+von\s+IBAN(?:\s+Alter\s+Saldo\s+per\s+(\d{2}\.\d{2}\.\d{4}))?")
_IBAN_ROW_RE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(DE\d{2}(?:\s?\d{4}){4}\s?\d{2})"
    r"(?:\s+([A-Z]{3})\s+([+-]\s*[\d.]+,\d{2}))?\s*$"
)
_TX_START_RE = re.compile(
    r"^\s*(\d{2}\.\d{2}\.)\s+(\d{2}\.\d{2}\.)\s+(.*?)\s+([+-]\s*[\d.]+,\d{2})\s*$"
)
_YEAR_ROW_RE = re.compile(r"^\s*(\d{4})\s+(\d{4})(?:\s+(.*))?$")
_BATCH_FOOTER_RE = re.compile(r"^\d{10}\s*/\s*\d{8}\s*/\s*\d{8}\s*$")
_FILIAL_KONTO_RE = re.compile(r"^\s*(\d{3})\s+(\d+\s+\d{2})\b")
_NEUER_SALDO_RE = re.compile(r"([A-Z]{3})\s+([+-]\s*[\d.]+,\d{2})\s*$")

_KNOWN_TYPE_PREFIXES: tuple[str, ...] = (
    "SEPA Echtzeitüberweisung an",
    "SEPA Echtzeitüberweisung von",
    "SEPA Lastschrift-Rückgabe",
    "SEPA Lastschrifteinzug von",
    "SEPA Überweisung an",
    "SEPA Überweisung von",
    "Übertrag (Überweisung) an",
    "Übertrag (Überweisung) von",
)
_VORGANG_SKIP_COUNTERPARTY = frozenset({"Verwendungszweck/ Kundenreferenz"})


def detect_deutsche_bank_kontoauszug(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when PDF layout text matches a Deutsche Bank Postfach Kontoauszug."""
    _ = facts
    if not data.startswith(b"%PDF-"):
        return False
    try:
        text = pdf_layout_text(data)
    except Exception:
        return False
    return (
        "Deutsche Bank" in text
        and _PERIOD_RE.search(text) is not None
        and "Alter Saldo per " in text
        and "Buchung" in text
        and "Valuta" in text
        and "Vorgang" in text
    )


def _extract_type_and_counterparty(desc_lines: list[str]) -> tuple[str, str]:
    if not desc_lines:
        return "", ""
    first = desc_lines[0]
    for prefix in _KNOWN_TYPE_PREFIXES:
        if first == prefix or first.startswith(prefix + " "):
            cp = ""
            if len(desc_lines) >= 2 and desc_lines[1] not in _VORGANG_SKIP_COUNTERPARTY:
                cp = desc_lines[1]
            return prefix, cp
    return "", ""


def decode_deutsche_bank_kontoauszug(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a Deutsche Bank Postfach Kontoauszug PDF into an `extraction/1` payload."""
    _ = hints
    source_sha256 = hashlib.sha256(data).hexdigest()
    catalog_id = str(facts.get("catalog_id") or "").strip() or DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID
    text = pdf_layout_text(data)

    m_period = _PERIOD_RE.search(text)
    if m_period is None:
        return make_failed_extraction(
            decoder=DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
            decoder_version=DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
            source_sha256=source_sha256,
            catalog_id=catalog_id,
            source_kind="official",
            error="missing_statement_period",
        )

    period_start = _iso_dmy(m_period.group(1))
    period_end = _iso_dmy(m_period.group(2))
    m_holder = _HOLDER_RE.search(text)
    holder = m_holder.group(1).strip() if m_holder else ""

    iban = ""
    currency = ""
    opening_date = ""
    opening_amount: Decimal | None = None
    opening_locator = ""
    closing_amount: Decimal | None = None
    closing_locator = ""
    account_number = ""

    raw_entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_table = False
    finished = False

    for pg_idx, page in enumerate(text.split("\f"), 1):
        if finished:
            break
        lines = page.splitlines()
        idx = 0
        while idx < len(lines):
            raw = lines[idx]
            stripped = raw.strip()
            if not stripped or _BATCH_FOOTER_RE.match(stripped):
                idx += 1
                continue

            m_ah = _AUSZUG_HDR_RE.search(raw)
            if m_ah is not None:
                if m_ah.group(1) and not opening_date:
                    opening_date = _iso_dmy(m_ah.group(1))
                if idx + 1 < len(lines):
                    m_iban = _IBAN_ROW_RE.match(lines[idx + 1])
                    if m_iban is not None:
                        if not iban:
                            iban = m_iban.group(4).replace(" ", "")
                        if m_iban.group(5) and opening_amount is None:
                            currency = m_iban.group(5)
                            opening_amount = _money(m_iban.group(6), eu=True)
                            opening_locator = f"PDF page {pg_idx}, line {idx + 2}"
                        idx += 2
                        in_table = False
                        continue

            if "Buchung" in raw and "Valuta" in raw and "Vorgang" in raw and "Soll" in raw:
                in_table = True
                idx += 1
                continue

            if "Filialnummer" in raw and "Kontonummer" in raw and "Neuer Saldo" in raw:
                if current is not None:
                    raw_entries.append(current)
                    current = None
                in_table = False
                for look_idx in range(idx + 1, min(idx + 6, len(lines))):
                    look_line = lines[look_idx]
                    m_fk = _FILIAL_KONTO_RE.match(look_line)
                    if m_fk is not None and not account_number:
                        account_number = f"{m_fk.group(1)} {m_fk.group(2)}"
                    m_ns = _NEUER_SALDO_RE.search(look_line)
                    if m_ns is not None and closing_amount is None:
                        if not currency:
                            currency = m_ns.group(1)
                        closing_amount = _money(m_ns.group(2), eu=True)
                        closing_locator = f"PDF page {pg_idx}, line {look_idx + 1}"
                finished = True
                break

            if not in_table:
                idx += 1
                continue

            m_tx = _TX_START_RE.match(raw)
            if m_tx is not None:
                if current is not None:
                    raw_entries.append(current)
                start_line = idx + 1
                b_dm, v_dm, desc0, amt_str = m_tx.group(1), m_tx.group(2), m_tx.group(3).strip(), m_tx.group(4)
                amt = _money(amt_str, eu=True)
                desc_lines = [desc0] if desc0 else []
                b_yr, v_yr = "", ""
                if idx + 1 < len(lines):
                    m_yr = _YEAR_ROW_RE.match(lines[idx + 1])
                    if m_yr is not None:
                        b_yr, v_yr = m_yr.group(1), m_yr.group(2)
                        tail = (m_yr.group(3) or "").strip()
                        if tail:
                            desc_lines.append(tail)
                        idx += 1
                booking_date = _iso_dmy(f"{b_dm}{b_yr}") if b_yr else period_end
                value_date = _iso_dmy(f"{v_dm}{v_yr}") if v_yr else booking_date
                current = {
                    "locator": f"PDF page {pg_idx}, line {start_line}",
                    "booking_date": booking_date,
                    "value_date": value_date,
                    "amount": amt,
                    "desc_lines": desc_lines,
                }
                idx += 1
                continue

            if current is not None:
                current["desc_lines"].append(stripped)
            idx += 1

    if current is not None:
        raw_entries.append(current)

    if opening_amount is None or closing_amount is None or not opening_date:
        return make_failed_extraction(
            decoder=DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
            decoder_version=DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
            source_sha256=source_sha256,
            catalog_id=catalog_id,
            source_kind="official",
            error="missing_opening_or_closing_balance",
        )

    ccy = currency or "EUR"
    account_ref = "a0"
    entries: list[dict[str, Any]] = []
    for item in raw_entries:
        desc_lines: list[str] = item["desc_lines"]
        type_raw, counterparty = _extract_type_and_counterparty(desc_lines)
        entries.append(
            {
                "account_ref": account_ref,
                "locator": item["locator"],
                "date": item["booking_date"],
                "booking_date": item["booking_date"],
                "transaction_date": "",
                "value_date": item["value_date"],
                "timestamp": "",
                "amount": _fmt_dec(item["amount"]),
                "currency": ccy,
                "description": " | ".join(desc_lines),
                "issuer_id": "",
                "type_raw": type_raw,
                "running_balance": None,
                "status": "booked",
                "fee": "0",
                "original_amount": None,
                "original_currency": "",
                "fx_rate": None,
                "counterparty": counterparty,
                "flags": [],
                "meta": {},
            }
        )

    accounts = [
        {
            "ref": account_ref,
            "currency": ccy,
            "iban": iban,
            "number": account_number,
            "product": "",
            "section": "",
            "holder": holder,
        }
    ]
    balances = [
        {
            "account_ref": account_ref,
            "kind": "opening",
            "date": opening_date,
            "amount": _fmt_dec(opening_amount),
            "currency": ccy,
            "locator": opening_locator,
        },
        {
            "account_ref": account_ref,
            "kind": "closing",
            "date": period_end,
            "amount": _fmt_dec(closing_amount),
            "currency": ccy,
            "locator": closing_locator,
        },
    ]

    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
            "decoder_version": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "official",
            "status": "decoded",
            "error": "",
            "period": {"start": period_start, "end": period_end},
            "accounts": accounts,
            "entries": entries,
            "balances": balances,
            "notes": [],
            "feed": None,
        }
    )


_SYNTHETIC_IBAN_1 = "".join(("DE", "00", "0000", "0000", "0000", "0000", "01"))
_SYNTHETIC_IBAN_2 = "".join(("DE", "00", "0000", "0000", "0000", "0000", "02"))

_FX_SINGLE_PAGE = _build_synthetic_pdf(
    [
        [
            "                                                                          Deutsche Bank AG",
            "Alex Example                                                              Filiale Musterstadt",
            "Kontoauszug vom 01.06.2026 bis 30.06.2026",
            "Kontoinhaber: Alex Example",
            "Auszug   Seite  von  IBAN                             Alter Saldo per 31.05.2026",
            "6        1      1    DE00 0000 0000 0000 0000 01      EUR                  + 1.000,00",
            "Buchung  Valuta  Vorgang                                              Soll      Haben",
            "15.06.   15.06.  SEPA Lastschrifteinzug von                        - 25,50",
            "2026     2026    Acme Utilities GmbH",
            "                 Verwendungszweck/ Kundenreferenz",
            "                 Invoice 2026-06",
            "28.06.   30.06.  Verwendungszweck/ Kundenreferenz                  - 20,70",
            "2026     2026    Saldo der Abschlussposten",
            "29.06.   29.06.  SEPA Überweisung von                                        + 500,00",
            "2026     2026    Example Employer AG",
            "                 Salary June",
            "Filialnummer  Kontonummer                                    Neuer Saldo",
            "100           1234567 00",
            "                                                             EUR           + 1.453,80",
            "BIC (SWIFT)",
            "TESTDEFFXXX",
            "Wichtige Hinweise",
        ]
    ],
    positioned=True,
)

_FX_SINGLE_PAGE_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FX_SINGLE_PAGE).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID,
    "source_kind": "official",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-06-01", "end": "2026-06-30"},
    "accounts": [
        {
            "ref": "a0",
            "currency": "EUR",
            "iban": _SYNTHETIC_IBAN_1,
            "number": "100 1234567 00",
            "product": "",
            "section": "",
            "holder": "Alex Example",
        }
    ],
    "entries": [
        {
            "account_ref": "a0",
            "locator": "PDF page 1, line 8",
            "date": "2026-06-15",
            "booking_date": "2026-06-15",
            "transaction_date": "",
            "value_date": "2026-06-15",
            "timestamp": "",
            "amount": "-25.50",
            "currency": "EUR",
            "description": (
                "SEPA Lastschrifteinzug von | Acme Utilities GmbH | "
                "Verwendungszweck/ Kundenreferenz | Invoice 2026-06"
            ),
            "issuer_id": "",
            "type_raw": "SEPA Lastschrifteinzug von",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Acme Utilities GmbH",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "a0",
            "locator": "PDF page 1, line 12",
            "date": "2026-06-28",
            "booking_date": "2026-06-28",
            "transaction_date": "",
            "value_date": "2026-06-30",
            "timestamp": "",
            "amount": "-20.70",
            "currency": "EUR",
            "description": "Verwendungszweck/ Kundenreferenz | Saldo der Abschlussposten",
            "issuer_id": "",
            "type_raw": "",
            "running_balance": None,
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
            "account_ref": "a0",
            "locator": "PDF page 1, line 14",
            "date": "2026-06-29",
            "booking_date": "2026-06-29",
            "transaction_date": "",
            "value_date": "2026-06-29",
            "timestamp": "",
            "amount": "500.00",
            "currency": "EUR",
            "description": "SEPA Überweisung von | Example Employer AG | Salary June",
            "issuer_id": "",
            "type_raw": "SEPA Überweisung von",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Example Employer AG",
            "flags": [],
            "meta": {},
        },
    ],
    "balances": [
        {
            "account_ref": "a0",
            "kind": "opening",
            "date": "2026-05-31",
            "amount": "1000.00",
            "currency": "EUR",
            "locator": "PDF page 1, line 6",
        },
        {
            "account_ref": "a0",
            "kind": "closing",
            "date": "2026-06-30",
            "amount": "1453.80",
            "currency": "EUR",
            "locator": "PDF page 1, line 19",
        },
    ],
    "notes": [],
    "feed": None,
}

_FX_MULTIPAGE_OVERDRAFT = _build_synthetic_pdf(
    [
        [
            "                                                                          Deutsche Bank AG",
            "Kontoauszug vom 01.07.2026 bis 31.07.2026",
            "Kontoinhaber: Alex Example",
            "Auszug   Seite  von  IBAN                             Alter Saldo per 30.06.2026",
            "7        1      2    DE00 0000 0000 0000 0000 01      EUR                      - 5,34",
            "Buchung  Valuta  Vorgang                                              Soll      Haben",
            "10.07.   10.07.  SEPA Lastschrifteinzug von                         - 1,23",
            "2026     2026    Acme Subscriptions Ltd",
            "                 Verwendungszweck/ Kundenreferenz",
            "0000000003 / 06500900 / 20260801",
            "                 Monthly Plan",
        ],
        [
            "Auszug   Seite  von  IBAN",
            "7        2      2    DE00 0000 0000 0000 0000 01",
            "Buchung  Valuta  Vorgang                                              Soll      Haben",
            "14.07.   14.07.  SEPA Echtzeitüberweisung von                                + 100,00",
            "2026     2026    Sam Example",
            "                 Top up",
            "Filialnummer  Kontonummer                                    Neuer Saldo",
            "100           1234567 00",
            "                                                             EUR              + 93,43",
            "Wichtige Hinweise",
        ],
        [
            "Deutsche Bank AG",
            "Promotional Insert Letter",
            "01.07.   01.07.  Should not be parsed as transaction                - 999,99",
        ],
    ],
    positioned=True,
)

_FX_MULTIPAGE_OVERDRAFT_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FX_MULTIPAGE_OVERDRAFT).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID,
    "source_kind": "official",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-07-01", "end": "2026-07-31"},
    "accounts": [
        {
            "ref": "a0",
            "currency": "EUR",
            "iban": _SYNTHETIC_IBAN_1,
            "number": "100 1234567 00",
            "product": "",
            "section": "",
            "holder": "Alex Example",
        }
    ],
    "entries": [
        {
            "account_ref": "a0",
            "locator": "PDF page 1, line 7",
            "date": "2026-07-10",
            "booking_date": "2026-07-10",
            "transaction_date": "",
            "value_date": "2026-07-10",
            "timestamp": "",
            "amount": "-1.23",
            "currency": "EUR",
            "description": (
                "SEPA Lastschrifteinzug von | Acme Subscriptions Ltd | "
                "Verwendungszweck/ Kundenreferenz | Monthly Plan"
            ),
            "issuer_id": "",
            "type_raw": "SEPA Lastschrifteinzug von",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Acme Subscriptions Ltd",
            "flags": [],
            "meta": {},
        },
        {
            "account_ref": "a0",
            "locator": "PDF page 2, line 4",
            "date": "2026-07-14",
            "booking_date": "2026-07-14",
            "transaction_date": "",
            "value_date": "2026-07-14",
            "timestamp": "",
            "amount": "100.00",
            "currency": "EUR",
            "description": "SEPA Echtzeitüberweisung von | Sam Example | Top up",
            "issuer_id": "",
            "type_raw": "SEPA Echtzeitüberweisung von",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Sam Example",
            "flags": [],
            "meta": {},
        },
    ],
    "balances": [
        {
            "account_ref": "a0",
            "kind": "opening",
            "date": "2026-06-30",
            "amount": "-5.34",
            "currency": "EUR",
            "locator": "PDF page 1, line 5",
        },
        {
            "account_ref": "a0",
            "kind": "closing",
            "date": "2026-07-31",
            "amount": "93.43",
            "currency": "EUR",
            "locator": "PDF page 2, line 9",
        },
    ],
    "notes": [],
    "feed": None,
}

_FX_CROSS_YEAR = _build_synthetic_pdf(
    [
        [
            "                                                                          Deutsche Bank AG",
            "Kontoauszug vom 30.12.2025 bis 31.01.2026",
            "Kontoinhaber: Alex Example",
            "Auszug   Seite  von  IBAN                             Alter Saldo per 29.12.2025",
            "1        1      1    DE00 0000 0000 0000 0000 02      EUR                    + 500,00",
            "Buchung  Valuta  Vorgang                                              Soll      Haben",
            "30.12.   02.01.  SEPA Überweisung an                              - 50,00",
            "2025     2026    Example Utility Co",
            "                 Year-end settlement",
            "Filialnummer  Kontonummer                                    Neuer Saldo",
            "100           1234567 01",
            "                                                             EUR             + 450,00",
        ]
    ],
    positioned=True,
)

_FX_CROSS_YEAR_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FX_CROSS_YEAR).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID,
    "source_kind": "official",
    "status": "decoded",
    "error": "",
    "period": {"start": "2025-12-30", "end": "2026-01-31"},
    "accounts": [
        {
            "ref": "a0",
            "currency": "EUR",
            "iban": _SYNTHETIC_IBAN_2,
            "number": "100 1234567 01",
            "product": "",
            "section": "",
            "holder": "Alex Example",
        }
    ],
    "entries": [
        {
            "account_ref": "a0",
            "locator": "PDF page 1, line 7",
            "date": "2025-12-30",
            "booking_date": "2025-12-30",
            "transaction_date": "",
            "value_date": "2026-01-02",
            "timestamp": "",
            "amount": "-50.00",
            "currency": "EUR",
            "description": "SEPA Überweisung an | Example Utility Co | Year-end settlement",
            "issuer_id": "",
            "type_raw": "SEPA Überweisung an",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Example Utility Co",
            "flags": [],
            "meta": {},
        }
    ],
    "balances": [
        {
            "account_ref": "a0",
            "kind": "opening",
            "date": "2025-12-29",
            "amount": "500.00",
            "currency": "EUR",
            "locator": "PDF page 1, line 5",
        },
        {
            "account_ref": "a0",
            "kind": "closing",
            "date": "2026-01-31",
            "amount": "450.00",
            "currency": "EUR",
            "locator": "PDF page 1, line 12",
        },
    ],
    "notes": [],
    "feed": None,
}

DEUTSCHE_BANK_KONTOAUSZUG_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="deutsche_bank_kontoauszug_single_page",
        data=_FX_SINGLE_PAGE,
        facts={"catalog_id": DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID},
        hints={},
        expected=_FX_SINGLE_PAGE_EXPECTED,
    ),
    DecoderFixture(
        name="deutsche_bank_kontoauszug_multipage_overdraft_and_insert",
        data=_FX_MULTIPAGE_OVERDRAFT,
        facts={"catalog_id": DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID},
        hints={},
        expected=_FX_MULTIPAGE_OVERDRAFT_EXPECTED,
    ),
    DecoderFixture(
        name="deutsche_bank_kontoauszug_cross_year",
        data=_FX_CROSS_YEAR,
        facts={"catalog_id": DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID},
        hints={},
        expected=_FX_CROSS_YEAR_EXPECTED,
    ),
)

DEUTSCHE_BANK_KONTOAUSZUG_DECODER = DecoderSpec(
    name=DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
    version=DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
    catalog_ids=(DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID,),
    source_kind="official",
    decode=decode_deutsche_bank_kontoauszug,
    detect=detect_deutsche_bank_kontoauszug,
    fixtures=DEUTSCHE_BANK_KONTOAUSZUG_FIXTURES,
)
