"""PDF decoder for Deutsche Bank Finanzübersicht (`deutsche-bank/finanzuebersicht`)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec, pdf_layout_text
from accounts_library.decoders.institutions._common import (
    build_synthetic_pdf as _build_synthetic_pdf,
)
from accounts_library.decoders.institutions._common import (
    fmt_decimal as _fmt_dec,
)
from accounts_library.decoders.institutions._common import (
    iso_date as _iso,
)
from accounts_library.decoders.institutions._common import (
    parse_money as _money,
)
from accounts_library.extraction import EXTRACTION_SCHEMA, validate_extraction

DEUTSCHE_BANK_CATALOG_ID = "deutsche-bank/finanzuebersicht"
DEUTSCHE_BANK_DECODER_NAME = "deutsche-bank"
DEUTSCHE_BANK_DECODER_VERSION = 1

_DB_DATE_RE = re.compile(r"\d{2}\.\d{2}\.\d{4}")
_DB_AMOUNT_RE = re.compile(r"(-?[\d.]+,\d{2}) EUR")
_DB_PRINT_HEADER_RE = re.compile(r"^\d{2}/\d{2}/\d{4},\s+\d{2}:\d{2}\s+Finanzübersicht")


def detect_deutsche_bank(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when PDF layout text matches a Deutsche Bank Finanzübersicht export."""
    _ = facts
    if not data.startswith(b"%PDF-"):
        return False
    try:
        text = pdf_layout_text(data)
    except Exception:
        return False
    if "Finanzübersicht | Deutsche Bank" in text:
        return True
    return "Ihre Finanzübersicht" in text and "Deutsche Bank" in text


def decode_deutsche_bank(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a Deutsche Bank Finanzübersicht PDF export into an `extraction/1` payload."""
    source_sha256 = hashlib.sha256(data).hexdigest()
    catalog_id = str(facts.get("catalog_id") or "").strip() or DEUTSCHE_BANK_CATALOG_ID
    text = pdf_layout_text(data)

    skip_prefixes = tuple(s for p in (hints.get("skip_prefixes") or ()) if (s := str(p)))
    keep_lines = {str(k) for k in (hints.get("keep_lines") or ())}

    entries: list[dict[str, Any]] = []
    dt = ""
    desc: list[str] = []
    start = ""

    for pg, page in enumerate(text.split("\f"), 1):
        for ln, line in enumerate(page.splitlines(), 1):
            st = line.strip()
            if _DB_DATE_RE.fullmatch(st):
                dt, desc, start = _iso(st, "%d.%m.%Y"), [], ""
                continue
            if not dt or not st:
                continue
            if st not in keep_lines and (
                _DB_PRINT_HEADER_RE.match(st) is not None
                or st.startswith("https://")
                or (skip_prefixes and st.startswith(skip_prefixes))
            ):
                continue
            mt = _DB_AMOUNT_RE.fullmatch(st)
            if mt:
                amt = _money(mt.group(1), eu=True)
                entries.append(
                    {
                        "account_ref": "current-eur",
                        "locator": start or f"PDF page {pg}, line {ln}",
                        "date": dt,
                        "booking_date": dt,
                        "transaction_date": "",
                        "value_date": "",
                        "timestamp": "",
                        "amount": _fmt_dec(amt),
                        "currency": "EUR",
                        "description": " | ".join(desc),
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
                    }
                )
                desc, start = [], ""
                continue
            if not desc:
                start = f"PDF page {pg}, line {ln}"
            desc.append(st)

    accounts = (
        [
            {
                "ref": "current-eur",
                "currency": "EUR",
                "iban": "",
                "number": "",
                "product": "current",
                "section": "",
                "holder": "",
            }
        ]
        if entries
        else []
    )
    all_dates = [e["date"] for e in entries]
    period_start = min(all_dates) if all_dates else None
    period_end = max(all_dates) if all_dates else None

    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": DEUTSCHE_BANK_DECODER_NAME,
            "decoder_version": DEUTSCHE_BANK_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "export",
            "status": "decoded",
            "error": "",
            "period": {"start": period_start, "end": period_end},
            "accounts": accounts,
            "entries": entries,
            "balances": [],
            "notes": [],
            "feed": None,
        }
    )


_DB_FIXTURE_MULTI_PAGE = _build_synthetic_pdf(
    [
        [
            "14/05/2026, 09:15 Finanzübersicht | Deutsche Bank",
            "Finanzübersicht | Deutsche Bank",
            "05.05.2026",
            "SEPA-Lastschrift",
            "Acme Utilities GmbH",
            "-1.234,56 EUR",
            "https://portal.bank-alpha.example/trxm/db/example",
        ],
        [
            "14/05/2026, 09:15 Finanzübersicht | Deutsche Bank",
            "12.05.2026",
            "SEPA-Gutschrift",
            "Salary Payroll",
            "2.500,00 EUR",
            "https://portal.bank-alpha.example/trxm/db/example",
        ],
    ]
)

_DB_FIXTURE_MULTI_PAGE_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_DB_FIXTURE_MULTI_PAGE).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-05-05", "end": "2026-05-12"},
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
            "locator": "PDF page 1, line 4",
            "date": "2026-05-05",
            "booking_date": "2026-05-05",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "-1234.56",
            "currency": "EUR",
            "description": "SEPA-Lastschrift | Acme Utilities GmbH",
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
            "account_ref": "current-eur",
            "locator": "PDF page 2, line 3",
            "date": "2026-05-12",
            "booking_date": "2026-05-12",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "2500.00",
            "currency": "EUR",
            "description": "SEPA-Gutschrift | Salary Payroll",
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
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

_DB_FIXTURE_HINTS = _build_synthetic_pdf(
    [
        [
            "Ihre Finanzübersicht",
            "Deutsche Bank Privat- und Firmenkunden",
            "20.05.2026",
            "Seite 1 von 1",
            "IBAN XX00 0000 0000 0000 0000 00",
            "IBAN Reference Kept",
            "Card Settlement",
            "-89,90 EUR",
        ]
    ]
)

_DB_FIXTURE_HINTS_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": DEUTSCHE_BANK_DECODER_NAME,
    "decoder_version": DEUTSCHE_BANK_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_DB_FIXTURE_HINTS).hexdigest(),
    "catalog_id": DEUTSCHE_BANK_CATALOG_ID,
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-05-20", "end": "2026-05-20"},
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
            "locator": "PDF page 1, line 6",
            "date": "2026-05-20",
            "booking_date": "2026-05-20",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "-89.90",
            "currency": "EUR",
            "description": "IBAN Reference Kept | Card Settlement",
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
        }
    ],
    "balances": [],
    "notes": [],
    "feed": None,
}

DEUTSCHE_BANK_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="deutsche_bank_finanzuebersicht_multi_page",
        data=_DB_FIXTURE_MULTI_PAGE,
        facts={"catalog_id": DEUTSCHE_BANK_CATALOG_ID},
        hints={},
        expected=_DB_FIXTURE_MULTI_PAGE_EXPECTED,
    ),
    DecoderFixture(
        name="deutsche_bank_ihre_finanzuebersicht_with_hints",
        data=_DB_FIXTURE_HINTS,
        facts={"catalog_id": DEUTSCHE_BANK_CATALOG_ID},
        hints={"skip_prefixes": ["Seite ", "IBAN "], "keep_lines": ["IBAN Reference Kept"]},
        expected=_DB_FIXTURE_HINTS_EXPECTED,
    ),
)

DEUTSCHE_BANK_DECODER = DecoderSpec(
    name=DEUTSCHE_BANK_DECODER_NAME,
    version=DEUTSCHE_BANK_DECODER_VERSION,
    catalog_ids=(DEUTSCHE_BANK_CATALOG_ID,),
    source_kind="export",
    decode=decode_deutsche_bank,
    detect=detect_deutsche_bank,
    fixtures=DEUTSCHE_BANK_FIXTURES,
)
