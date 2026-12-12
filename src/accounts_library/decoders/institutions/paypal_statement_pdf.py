"""Decoder for PayPal official monthly Bank Statement PDFs (`paypal/statement-pdf`).

PayPal monthly Bank Statement PDFs contain:
- A header with optional `Merchant Account ID`, statement period
  (`Bank Statement for DD Month YYYY to DD Month YYYY`, with fallback
  `Balance Summary (DD/MM/YY - DD/MM/YY)`), and a per-currency `Balance Summary`
  listing `Available Beginning`, `Available Ending`, `Withheld Beginning`, and
  `Withheld Ending`.
- Zero or more `Transaction History - <CCY>` sections (which may span multiple
  pages), where each transaction row has vertically-centered cells under
  `pdftotext -layout` so `Type`, `Name`, and `Email` can wrap across lines above
  and below the main line carrying `Date`, `Transaction ID`, `Gross`, `Fee`, and
  `Net`.

Each currency becomes a wallet account (`paypal-<ccy>`) with opening and closing
balances reconciled against the sum of its booked `Net` amounts.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from decimal import Decimal
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec, pdf_layout_text
from accounts_library.decoders.institutions._common import (
    build_synthetic_pdf,
    fmt_decimal,
    parse_money,
)
from accounts_library.extraction import EXTRACTION_SCHEMA, validate_extraction

PAYPAL_STATEMENT_PDF_CATALOG_ID = "paypal/statement-pdf"
PAYPAL_STATEMENT_PDF_DECODER_NAME = "paypal-statement-pdf"
PAYPAL_STATEMENT_PDF_DECODER_VERSION = 1

_MONEY = r"(?:-?\d{1,3}(?:,\d{3})*\.\d{2}|-?\d+\.\d{2})"
_PERIOD_LONG_RE = re.compile(
    r"\bBank Statement for\s+(?P<start>\d{1,2}\s+[A-Za-z]+\s+\d{4})\s+to\s+(?P<end>\d{1,2}\s+[A-Za-z]+\s+\d{4})\b"
)
_PERIOD_SHORT_RE = re.compile(
    r"\bBalance Summary\s*\(\s*(?P<start>\d{2}/\d{2}/\d{2})\s*-\s*(?P<end>\d{2}/\d{2}/\d{2})\s*\)"
)
_MERCHANT_ID_RE = re.compile(r"\bMerchant Account ID:\s*([A-Z0-9]+)\b")
_BS_ROW_RE = re.compile(
    rf"^\s*(?P<ccy>[A-Z]{{3}})\s+(?P<avail_beg>{_MONEY})\s+(?P<avail_end>{_MONEY})\s+"
    rf"(?P<wh_beg>{_MONEY})\s+(?P<wh_end>{_MONEY})\s*$"
)
_TXN_SECTION_RE = re.compile(r"^Transaction History\s*-\s*([A-Z]{3})\s*$")
_TXN_LINE_RE = re.compile(
    rf"^\s*(?P<date>\d{{2}}/\d{{2}}/\d{{2}})\s+.*?"
    rf"(?P<txn>[A-Z0-9]{{10,25}})\s+"
    rf"(?P<gross>{_MONEY})\s+"
    rf"(?P<fee>{_MONEY})\s+"
    rf"(?P<net>{_MONEY})\s*$"
)
_FOOTER_PREFIXES = (
    "Note:",
    "Copyright",
    "Page ",
    "Merchant Account ID:",
    "Activity Summary",
)


def _has_paypal_statement_markers(text: str) -> bool:
    return "Bank Statement for " in text and "Balance Summary" in text and "PayPal" in text


def detect_paypal_statement_pdf(data: bytes, facts: dict[str, Any]) -> bool:
    """Return True when `data` is a PayPal monthly Bank Statement PDF."""
    _ = facts
    if not data.startswith(b"%PDF-"):
        return False
    try:
        return _has_paypal_statement_markers(pdf_layout_text(data))
    except Exception:
        return False


def _parse_long_date(raw: str) -> str:
    cleaned = " ".join(re.sub(r"\bSept\b", "Sep", raw.strip()).split())
    for fmt in ("%d %B %Y", "%d %b %Y"):
        try:
            return datetime.strptime(cleaned, fmt).date().isoformat()
        except ValueError:
            continue
    raise ValueError(f"PayPal statement PDF: unreadable date {raw!r}")


def _parse_short_dmy(raw: str) -> str:
    try:
        return datetime.strptime(raw.strip(), "%d/%m/%y").date().isoformat()
    except ValueError as exc:
        raise ValueError(f"PayPal statement PDF: unreadable short date {raw!r}") from exc


def _parse_period(text: str) -> tuple[str, str]:
    m = _PERIOD_LONG_RE.search(text)
    if m:
        return _parse_long_date(m.group("start")), _parse_long_date(m.group("end"))
    m = _PERIOD_SHORT_RE.search(text)
    if m:
        return _parse_short_dmy(m.group("start")), _parse_short_dmy(m.group("end"))
    raise ValueError("PayPal statement PDF states no statement period")


def _parse_balance_summary(pages: list[str]) -> dict[str, dict[str, Any]]:
    summary: dict[str, dict[str, Any]] = {}
    in_bs = False
    for page_no, page in enumerate(pages, start=1):
        for line_no, line in enumerate(page.splitlines(), start=1):
            stripped = line.strip()
            if "Balance Summary" in stripped:
                in_bs = True
                continue
            if not in_bs:
                continue
            if stripped.startswith(_FOOTER_PREFIXES) or stripped.startswith("Transaction History"):
                in_bs = False
                if summary:
                    return summary
                continue
            if not stripped:
                continue
            m = _BS_ROW_RE.match(line)
            if m:
                ccy = m.group("ccy")
                summary[ccy] = {
                    "avail_beg": parse_money(m.group("avail_beg")),
                    "avail_end": parse_money(m.group("avail_end")),
                    "wh_beg": parse_money(m.group("wh_beg")),
                    "wh_end": parse_money(m.group("wh_end")),
                    "locator": f"PDF page {page_no}, line {line_no}",
                }
        if summary:
            break
    if not summary:
        raise ValueError("PayPal statement PDF states no Balance Summary rows")
    return summary


def _parse_single_txn_block(
    *,
    ccy: str,
    page_no: int,
    block: list[tuple[int, str]],
    cols: tuple[int, int, int, int],
    main_idx: int,
    match: re.Match[str],
) -> dict[str, Any]:
    main_lno = block[main_idx][0]
    locator = f"PDF page {page_no}, line {main_lno}"
    day = _parse_short_dmy(match.group("date"))
    txn_id = match.group("txn")
    gross = parse_money(match.group("gross"))
    fee = parse_money(match.group("fee"))
    net = parse_money(match.group("net"))
    if gross + fee != net:
        raise ValueError(
            f"PayPal statement PDF {locator}: Net {net} != Gross {gross} + Fee {fee}"
        )

    c_type, c_name, c_email, c_txn = cols
    type_parts: list[str] = []
    name_parts: list[str] = []
    email_parts: list[str] = []
    for idx, (_, ln) in enumerate(block):
        email_end = min(c_txn, match.start("txn")) if idx == main_idx else c_txn
        t_seg = ln[c_type:c_name].strip()
        n_seg = ln[c_name:c_email].strip()
        e_seg = ln[c_email:email_end].strip()
        if t_seg:
            type_parts.append(t_seg)
        if n_seg:
            name_parts.append(n_seg)
        if e_seg:
            email_parts.append(e_seg)

    type_raw = " ".join(type_parts)
    counterparty = " ".join(name_parts)
    email = "".join(email_parts)
    meta: dict[str, str] = {}
    if email:
        meta["email"] = email

    return {
        "account_ref": f"paypal-{ccy.lower()}",
        "locator": locator,
        "date": day,
        "booking_date": day,
        "transaction_date": day,
        "value_date": "",
        "timestamp": "",
        "amount": fmt_decimal(net),
        "currency": ccy,
        "description": " · ".join(p for p in (type_raw, counterparty) if p),
        "issuer_id": txn_id,
        "type_raw": type_raw,
        "running_balance": None,
        "status": "booked",
        "fee": fmt_decimal(fee) if fee else "0",
        "original_amount": None,
        "original_currency": "",
        "fx_rate": None,
        "counterparty": counterparty,
        "flags": [],
        "meta": meta,
    }


def _flush_txn_block(
    entries: list[dict[str, Any]],
    block: list[tuple[int, str]],
    *,
    cur_ccy: str | None,
    page_no: int,
    cols: tuple[int, int, int, int] | None,
) -> None:
    if not block:
        return
    assert cur_ccy is not None and cols is not None
    matched: list[tuple[int, re.Match[str]]] = []
    for idx, (_, ln) in enumerate(block):
        m = _TXN_LINE_RE.match(ln)
        if m:
            matched.append((idx, m))
    if not matched:
        joined = " ".join(ln.strip().lower() for _, ln in block)
        if "no transaction" in joined or "no activity" in joined:
            block.clear()
            return
        raise ValueError(
            f"PayPal statement PDF page {page_no}, line {block[0][0]}: unparsed transaction block"
        )
    if len(matched) == 1:
        main_idx, m = matched[0]
        entries.append(
            _parse_single_txn_block(
                ccy=cur_ccy,
                page_no=page_no,
                block=block,
                cols=cols,
                main_idx=main_idx,
                match=m,
            )
        )
    elif len(matched) == len(block):
        for idx, m in matched:
            entries.append(
                _parse_single_txn_block(
                    ccy=cur_ccy,
                    page_no=page_no,
                    block=[block[idx]],
                    cols=cols,
                    main_idx=0,
                    match=m,
                )
            )
    else:
        raise ValueError(
            f"PayPal statement PDF page {page_no}, line {block[0][0]}: ambiguous multi-row block"
        )
    block.clear()


def _parse_transaction_history(pages: list[str]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for page_no, page in enumerate(pages, start=1):
        cur_ccy: str | None = None
        in_table = False
        cols: tuple[int, int, int, int] | None = None
        block: list[tuple[int, str]] = []

        for line_no, line in enumerate(page.splitlines(), start=1):
            stripped = line.strip()
            sm = _TXN_SECTION_RE.match(stripped)
            if sm:
                _flush_txn_block(entries, block, cur_ccy=cur_ccy, page_no=page_no, cols=cols)
                cur_ccy = sm.group(1)
                in_table = False
                cols = None
                continue
            if (
                cur_ccy is not None
                and stripped.startswith("Date")
                and all(h in line for h in ("Type", "Name", "Email", "Transaction ID", "Gross", "Fee", "Net"))
            ):
                _flush_txn_block(entries, block, cur_ccy=cur_ccy, page_no=page_no, cols=cols)
                cols = (
                    line.index("Type"),
                    line.index("Name"),
                    line.index("Email"),
                    line.index("Transaction ID"),
                )
                in_table = True
                continue
            if stripped.startswith(_FOOTER_PREFIXES):
                _flush_txn_block(entries, block, cur_ccy=cur_ccy, page_no=page_no, cols=cols)
                in_table = False
                continue
            if in_table:
                if not stripped:
                    _flush_txn_block(entries, block, cur_ccy=cur_ccy, page_no=page_no, cols=cols)
                else:
                    block.append((line_no, line))
        _flush_txn_block(entries, block, cur_ccy=cur_ccy, page_no=page_no, cols=cols)
    return entries


def decode_paypal_statement_pdf(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a PayPal monthly Bank Statement PDF into `extraction/1`."""
    _ = hints
    text = pdf_layout_text(data)
    if not _has_paypal_statement_markers(text):
        raise ValueError("not a PayPal Bank Statement PDF")

    start, end = _parse_period(text)
    mid_match = _MERCHANT_ID_RE.search(text)
    merchant_id = mid_match.group(1) if mid_match else ""

    pages = [p for p in text.split("\f") if p.strip()]
    balance_summary = _parse_balance_summary(pages)
    entries = _parse_transaction_history(pages)

    unknown_ccys = sorted({e["currency"] for e in entries} - set(balance_summary))
    if unknown_ccys:
        raise ValueError(
            f"PayPal statement PDF Transaction History contains currencies absent from Balance Summary: {unknown_ccys}"
        )

    accounts: list[dict[str, str]] = []
    balances: list[dict[str, str]] = []
    for ccy, info in balance_summary.items():
        ref = f"paypal-{ccy.lower()}"
        accounts.append(
            {
                "ref": ref,
                "currency": ccy,
                "iban": "",
                "number": merchant_id,
                "product": "wallet",
                "section": "",
                "holder": "",
            }
        )
        avail_beg: Decimal = info["avail_beg"]
        avail_end: Decimal = info["avail_end"]
        wh_beg: Decimal = info["wh_beg"]
        wh_end: Decimal = info["wh_end"]
        sum_net = sum((Decimal(e["amount"]) for e in entries if e["currency"] == ccy), Decimal("0"))

        if avail_beg + sum_net == avail_end:
            opening_amt, closing_amt = avail_beg, avail_end
        elif (wh_beg != 0 or wh_end != 0) and (avail_beg + wh_beg) + sum_net == (avail_end + wh_end):
            opening_amt, closing_amt = avail_beg + wh_beg, avail_end + wh_end
        else:
            raise ValueError(
                f"PayPal statement PDF {ccy} balance mismatch: "
                f"opening {avail_beg} + net {sum_net} != closing {avail_end}"
            )

        balances.append(
            {
                "account_ref": ref,
                "kind": "opening",
                "date": start,
                "amount": fmt_decimal(opening_amt),
                "currency": ccy,
                "locator": info["locator"],
            }
        )
        balances.append(
            {
                "account_ref": ref,
                "kind": "closing",
                "date": end,
                "amount": fmt_decimal(closing_amt),
                "currency": ccy,
                "locator": info["locator"],
            }
        )

    catalog_id = str(facts.get("catalog_id") or "").strip() or PAYPAL_STATEMENT_PDF_CATALOG_ID
    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": PAYPAL_STATEMENT_PDF_DECODER_NAME,
            "decoder_version": PAYPAL_STATEMENT_PDF_DECODER_VERSION,
            "source_sha256": hashlib.sha256(data).hexdigest(),
            "catalog_id": catalog_id,
            "source_kind": "official",
            "status": "decoded",
            "error": "",
            "period": {"start": start, "end": end},
            "accounts": accounts,
            "entries": entries,
            "balances": balances,
            "notes": [],
            "feed": None,
        }
    )


# ---------------------------------------------------------------------------
# Synthetic golden fixtures
# ---------------------------------------------------------------------------


def _r(left: str, *cols: tuple[int, str]) -> str:
    out = left
    for at, value in cols:
        out = out.ljust(at) + value
    return out


_FIXTURE_MULTI_PAGES = [
    [
        _r(
            "Merchant Account ID: SYNTHMERCH001",
            (46, "PayPal ID: alice@example.com"),
            (92, "01/03/26 - 31/03/26"),
        ),
        "",
        "Bank Statement for 01 March 2026 to 31 March 2026",
        "Alice Example",
        "Balance Summary (01/03/26 - 31/03/26)",
        _r("", (16, "Available Beginning"), (42, "Available Ending"), (66, "Withheld Beginning"), (90, "Withheld Ending")),
        _r(" EUR", (24, "100.00"), (50, "151.50"), (74, "0.00"), (98, "0.00")),
        _r(" USD", (24, "0.00"), (50, "11.00"), (74, "0.00"), (98, "0.00")),
        "",
        "Note: This bank statement is not an invoice.",
        "Copyright 1999-2026 PayPal. All rights reserved.",
        _r("", (100, "Page 1 of 2")),
    ],
    [
        _r(
            "Merchant Account ID: SYNTHMERCH001",
            (46, "PayPal ID: alice@example.com"),
            (92, "01/03/26 - 31/03/26"),
        ),
        "",
        "Transaction History - EUR",
        _r(
            " Date",
            (15, "Type"),
            (34, "Name"),
            (54, "Email"),
            (76, "Transaction ID"),
            (98, "Gross"),
            (110, "Fee"),
            (120, "Net"),
        ),
        "",
        _r("", (15, "Express"), (34, "Example Online")),
        _r(
            " 05/03/26",
            (15, "Checkout"),
            (34, "Shop GmbH"),
            (54, "billing@example-"),
            (76, "1AA00000AA0000001"),
            (98, "-35.00"),
            (110, "0.00"),
            (120, "-35.00"),
        ),
        _r("", (15, "Payment"), (54, "shop.example")),
        "",
        _r("", (15, "Website")),
        _r(
            " 12/03/26",
            (15, "Payment"),
            (34, "Bob Example"),
            (54, "bob@example.com"),
            (76, "2AA00000AA0000002"),
            (98, "100.00"),
            (110, "-3.50"),
            (120, "96.50"),
        ),
        "",
        _r("", (15, "General")),
        _r(
            " 20/03/26",
            (15, "Currency"),
            (76, "3AA00000AA0000003"),
            (98, "-10.00"),
            (110, "0.00"),
            (120, "-10.00"),
        ),
        _r("", (15, "Conversion")),
        "",
        "Transaction History - USD",
        _r(
            " Date",
            (15, "Type"),
            (34, "Name"),
            (54, "Email"),
            (76, "Transaction ID"),
            (98, "Gross"),
            (110, "Fee"),
            (120, "Net"),
        ),
        "",
        _r("", (15, "General")),
        _r(
            " 20/03/26",
            (15, "Currency"),
            (76, "4AA00000AA0000004"),
            (98, "11.00"),
            (110, "0.00"),
            (120, "11.00"),
        ),
        _r("", (15, "Conversion")),
        "",
        "Copyright 1999-2026 PayPal. All rights reserved.",
        _r("", (100, "Page 2 of 2")),
    ],
]

_FIXTURE_ZERO_ACTIVITY_PAGES = [
    [
        _r(
            "Merchant Account ID: SYNTHMERCH001",
            (46, "PayPal ID: alice@example.com"),
            (92, "01/04/26 - 30/04/26"),
        ),
        "",
        "Bank Statement for 01 April 2026 to 30 April 2026",
        "Alice Example",
        "Balance Summary (01/04/26 - 30/04/26)",
        _r("", (16, "Available Beginning"), (42, "Available Ending"), (66, "Withheld Beginning"), (90, "Withheld Ending")),
        _r(" EUR", (24, "-190.44"), (50, "-190.44"), (74, "0.00"), (98, "0.00")),
        "",
        "Copyright 1999-2026 PayPal. All rights reserved.",
        _r("", (100, "Page 1 of 1")),
    ],
]

_FIXTURE_MULTI = build_synthetic_pdf(_FIXTURE_MULTI_PAGES, positioned=True)
_FIXTURE_ZERO_ACTIVITY = build_synthetic_pdf(_FIXTURE_ZERO_ACTIVITY_PAGES, positioned=True)

_FIXTURE_MULTI_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": PAYPAL_STATEMENT_PDF_DECODER_NAME,
    "decoder_version": PAYPAL_STATEMENT_PDF_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_MULTI).hexdigest(),
    "catalog_id": PAYPAL_STATEMENT_PDF_CATALOG_ID,
    "source_kind": "official",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-03-01", "end": "2026-03-31"},
    "accounts": [
        {
            "ref": "paypal-eur",
            "currency": "EUR",
            "iban": "",
            "number": "SYNTHMERCH001",
            "product": "wallet",
            "section": "",
            "holder": "",
        },
        {
            "ref": "paypal-usd",
            "currency": "USD",
            "iban": "",
            "number": "SYNTHMERCH001",
            "product": "wallet",
            "section": "",
            "holder": "",
        },
    ],
    "entries": [
        {
            "account_ref": "paypal-eur",
            "locator": "PDF page 2, line 9",
            "date": "2026-03-05",
            "booking_date": "2026-03-05",
            "transaction_date": "2026-03-05",
            "value_date": "",
            "timestamp": "",
            "amount": "-35.00",
            "currency": "EUR",
            "description": "Express Checkout Payment · Example Online Shop GmbH",
            "issuer_id": "1AA00000AA0000001",
            "type_raw": "Express Checkout Payment",
            "running_balance": None,
            "status": "booked",
            "fee": "0",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Example Online Shop GmbH",
            "flags": [],
            "meta": {"email": "billing@example-shop.example"},
        },
        {
            "account_ref": "paypal-eur",
            "locator": "PDF page 2, line 14",
            "date": "2026-03-12",
            "booking_date": "2026-03-12",
            "transaction_date": "2026-03-12",
            "value_date": "",
            "timestamp": "",
            "amount": "96.50",
            "currency": "EUR",
            "description": "Website Payment · Bob Example",
            "issuer_id": "2AA00000AA0000002",
            "type_raw": "Website Payment",
            "running_balance": None,
            "status": "booked",
            "fee": "-3.50",
            "original_amount": None,
            "original_currency": "",
            "fx_rate": None,
            "counterparty": "Bob Example",
            "flags": [],
            "meta": {"email": "bob@example.com"},
        },
        {
            "account_ref": "paypal-eur",
            "locator": "PDF page 2, line 18",
            "date": "2026-03-20",
            "booking_date": "2026-03-20",
            "transaction_date": "2026-03-20",
            "value_date": "",
            "timestamp": "",
            "amount": "-10.00",
            "currency": "EUR",
            "description": "General Currency Conversion",
            "issuer_id": "3AA00000AA0000003",
            "type_raw": "General Currency Conversion",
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
            "account_ref": "paypal-usd",
            "locator": "PDF page 2, line 27",
            "date": "2026-03-20",
            "booking_date": "2026-03-20",
            "transaction_date": "2026-03-20",
            "value_date": "",
            "timestamp": "",
            "amount": "11.00",
            "currency": "USD",
            "description": "General Currency Conversion",
            "issuer_id": "4AA00000AA0000004",
            "type_raw": "General Currency Conversion",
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
    "balances": [
        {
            "account_ref": "paypal-eur",
            "kind": "opening",
            "date": "2026-03-01",
            "amount": "100.00",
            "currency": "EUR",
            "locator": "PDF page 1, line 8",
        },
        {
            "account_ref": "paypal-eur",
            "kind": "closing",
            "date": "2026-03-31",
            "amount": "151.50",
            "currency": "EUR",
            "locator": "PDF page 1, line 8",
        },
        {
            "account_ref": "paypal-usd",
            "kind": "opening",
            "date": "2026-03-01",
            "amount": "0.00",
            "currency": "USD",
            "locator": "PDF page 1, line 9",
        },
        {
            "account_ref": "paypal-usd",
            "kind": "closing",
            "date": "2026-03-31",
            "amount": "11.00",
            "currency": "USD",
            "locator": "PDF page 1, line 9",
        },
    ],
    "notes": [],
    "feed": None,
}

_FIXTURE_ZERO_ACTIVITY_EXPECTED: dict[str, Any] = {
    "schema": EXTRACTION_SCHEMA,
    "decoder": PAYPAL_STATEMENT_PDF_DECODER_NAME,
    "decoder_version": PAYPAL_STATEMENT_PDF_DECODER_VERSION,
    "source_sha256": hashlib.sha256(_FIXTURE_ZERO_ACTIVITY).hexdigest(),
    "catalog_id": PAYPAL_STATEMENT_PDF_CATALOG_ID,
    "source_kind": "official",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-04-01", "end": "2026-04-30"},
    "accounts": [
        {
            "ref": "paypal-eur",
            "currency": "EUR",
            "iban": "",
            "number": "SYNTHMERCH001",
            "product": "wallet",
            "section": "",
            "holder": "",
        },
    ],
    "entries": [],
    "balances": [
        {
            "account_ref": "paypal-eur",
            "kind": "opening",
            "date": "2026-04-01",
            "amount": "-190.44",
            "currency": "EUR",
            "locator": "PDF page 1, line 8",
        },
        {
            "account_ref": "paypal-eur",
            "kind": "closing",
            "date": "2026-04-30",
            "amount": "-190.44",
            "currency": "EUR",
            "locator": "PDF page 1, line 8",
        },
    ],
    "notes": [],
    "feed": None,
}

PAYPAL_STATEMENT_PDF_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="multi-currency-wrapped",
        data=_FIXTURE_MULTI,
        facts={"catalog_id": PAYPAL_STATEMENT_PDF_CATALOG_ID},
        hints={},
        expected=_FIXTURE_MULTI_EXPECTED,
    ),
    DecoderFixture(
        name="zero-activity-carryover",
        data=_FIXTURE_ZERO_ACTIVITY,
        facts={"catalog_id": PAYPAL_STATEMENT_PDF_CATALOG_ID},
        hints={},
        expected=_FIXTURE_ZERO_ACTIVITY_EXPECTED,
    ),
)

PAYPAL_STATEMENT_PDF_DECODER = DecoderSpec(
    name=PAYPAL_STATEMENT_PDF_DECODER_NAME,
    version=PAYPAL_STATEMENT_PDF_DECODER_VERSION,
    catalog_ids=(PAYPAL_STATEMENT_PDF_CATALOG_ID,),
    source_kind="official",
    decode=decode_paypal_statement_pdf,
    detect=detect_paypal_statement_pdf,
    fixtures=PAYPAL_STATEMENT_PDF_FIXTURES,
)
