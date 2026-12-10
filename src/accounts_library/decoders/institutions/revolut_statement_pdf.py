"""Decoder for Revolut's official monthly statement PDFs (`revolut/current-pdf`, `revolut/savings-pdf`).

Current-account statements hold one block per currency: a balance summary (opening, money out,
money in, closing) and the account's transactions with running balances, then any reverted
transactions (which never moved the balance). Savings statements hold one block per pocket: its
balance summary (opening, deposits, withdrawals, interest, closing) and its rows. A row's sign is
the change of the running balance; every block must chain from its opening to its closing.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from decimal import Decimal
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec, pdf_layout_text
from accounts_library.decoders.institutions._common import build_synthetic_pdf, fmt_decimal
from accounts_library.extraction import EXTRACTION_SCHEMA, validate_extraction

REVOLUT_CURRENT_PDF_CATALOG_ID = "revolut/current-pdf"
REVOLUT_SAVINGS_PDF_CATALOG_ID = "revolut/savings-pdf"
REVOLUT_STATEMENT_PDF_DECODER_NAME = "revolut-statement-pdf"
REVOLUT_STATEMENT_PDF_DECODER_VERSION = 2

_SYMBOLS = {"€": "EUR", "£": "GBP", "$": "USD", "US$": "USD", "HK$": "HKD", "NZ$": "NZD", "A$": "AUD",
            "AU$": "AUD", "C$": "CAD", "CA$": "CAD", "S$": "SGD", "SG$": "SGD", "¥": "JPY", "CHF": "CHF"}
_NUM = r"\d{1,3}(?:,\d{3})*\.\d{2}"
_SYM = r"(?:[A-Z]{1,2}\$|[€£$¥₹₩₪₺฿₱₫]|CHF|R)"
# Older statements put the symbol after the amount (`20.89£`).
_MONEY = rf"-?{_SYM}?{_NUM}(?:[€£$¥]| [A-Z]{{3}})?"
_MONEY_RE = re.compile(rf"^(?P<neg>-)?(?P<sym>{_SYM})?(?P<num>{_NUM})(?:(?P<post>[€£$¥])| (?P<code>[A-Z]{{3}}))?$")
_DATE = r"(?:[A-Z][a-z]{2} \d{1,2}, \d{4}|\d{1,2} [A-Z][a-z]{2} \d{4})"
# A booked row states its amount and the balance (its description may be empty); a pending or
# reverted row only its amount.
_ROW2_RE = re.compile(rf"^\s*(?P<date>{_DATE})\s{{2,}}(?:(?P<desc>\S.*?)\s{{2,}})?(?P<a1>{_MONEY})\s{{2,}}(?P<a2>{_MONEY})\s*$")
_ROW1_RE = re.compile(rf"^\s*(?P<date>{_DATE})\s{{2,}}(?P<desc>\S.*?)\s{{2,}}(?P<a1>{_MONEY})\s*$")
_CURRENCY_BLOCK_RE = re.compile(r"\b([A-Z]{3}) Statement\b")
_CURRENT_SUMMARY_RE = re.compile(
    rf"^\s*Account \((?P<product>Current Account|E-Money)\)\s+(?P<open>{_MONEY})\s+(?P<out>{_MONEY})\s+(?P<inn>{_MONEY})\s+(?P<close>{_MONEY})\s*$")
_SAVINGS_LINE_RE = re.compile(rf"^\s*(?P<label>Opening Balance|Total Deposit|Total Withdrawal|Total Interest Paid|Closing Balance)\s+(?P<amt>{_MONEY})\s*$")
_LONG_DATE = r"(?:[A-Z][a-z]+ \d{1,2}, \d{4}|\d{1,2} [A-Z][a-z]+ \d{4})"
_PERIOD_RE = re.compile(rf"(?:Period: |from )(?P<start>{_LONG_DATE}) (?:–|to) (?P<end>{_LONG_DATE})")
_IBAN_RE = re.compile(r"\bIBAN ([A-Z]{2}\d{2}[A-Z0-9]{10,30})\b")


def _money(raw: str) -> tuple[Decimal, str]:
    m = _MONEY_RE.match(raw.strip())
    if not m:
        raise ValueError(f"Revolut statement: unreadable amount {raw!r}")
    value = Decimal(m.group("num").replace(",", ""))
    currency = m.group("code") or _SYMBOLS.get(m.group("sym") or m.group("post") or "", "")
    return (-value if m.group("neg") else value), currency


def _date(raw: str) -> str:
    for fmt in ("%b %d, %Y", "%B %d, %Y", "%d %b %Y", "%d %B %Y"):
        try:
            return datetime.strptime(raw, fmt).date().isoformat()
        except ValueError:
            continue
    raise ValueError(f"Revolut statement: unreadable date {raw!r}")


def _kind(text: str) -> str | None:
    head = text[:4000]
    if "Revolut" not in text:
        return None
    if "Savings Statement" in head:
        return "savings"
    if _CURRENCY_BLOCK_RE.search(text) and ("Account (Current Account)" in text or "Account (E-Money)" in text):
        return "current"
    return None


def detect_revolut_statement_pdf(data: bytes, facts: dict[str, Any]) -> bool:
    """True for a Revolut current-account or savings statement PDF."""
    _ = facts
    if not data.startswith(b"%PDF-"):
        return False
    try:
        return _kind(pdf_layout_text(data)) is not None
    except Exception:
        return False


def _new_block(**kw: Any) -> dict[str, Any]:
    return {"rows": [], "unbooked": [], **kw}


def decode_revolut_statement_pdf(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
    """Decode a Revolut statement PDF into `extraction/1`."""
    _ = hints
    text = pdf_layout_text(data)
    kind = _kind(text)
    if kind is None:
        raise ValueError("not a Revolut current-account or savings statement")
    periods = [(_date(m.group("start")), _date(m.group("end"))) for m in _PERIOD_RE.finditer(text)]
    if not periods:
        raise ValueError("Revolut statement states no period")
    # The migration month states the e-money period and the bank account's: the statement spans both.
    start, end = min(p[0] for p in periods), max(p[1] for p in periods)
    iban = _IBAN_RE.search(text)

    blocks: list[dict[str, Any]] = []
    block: dict[str, Any] | None = None
    block_currency = ""
    mode = "booked"
    out_col = in_col = None
    for page_no, page in enumerate(text.split("\f"), start=1):
        cm = _CURRENCY_BLOCK_RE.search("\n".join(page.splitlines()[:4]))
        if cm and kind == "current" and cm.group(1) != block_currency:
            block_currency, block, mode = cm.group(1), None, "booked"
        page_iban = _IBAN_RE.search(page)  # the labelled "IBAN" of the page's own account
        for line_no, line in enumerate(page.splitlines(), start=1):
            locator = f"PDF page {page_no}, line {line_no}"
            stripped = line.strip()
            if not stripped:
                continue
            if kind == "current":
                sm = _CURRENT_SUMMARY_RE.match(line)
                if sm:
                    opening, stated_ccy = _money(sm.group("open"))
                    closing, _ = _money(sm.group("close"))
                    if stated_ccy and block_currency and stated_ccy != block_currency:
                        raise ValueError(f"Revolut statement block at {locator} states {stated_ccy} under a "
                                         f"{block_currency} heading")
                    block = _new_block(currency=block_currency or stated_ccy, opening=opening, closing=closing,
                                       opening_loc=locator, product="current", ledger=sm.group("product"),
                                       iban=page_iban.group(1) if page_iban else "")
                    blocks.append(block)
                    mode = "booked"
                    continue
            else:
                lm = _SAVINGS_LINE_RE.match(line)
                if lm:
                    amount, ccy = _money(lm.group("amt"))
                    if lm.group("label") == "Opening Balance":
                        block = _new_block(currency=ccy, opening=amount, opening_loc=locator, product="savings",
                                           ledger="savings", iban="")
                        blocks.append(block)
                        mode = "booked"
                    elif block is not None and lm.group("label") == "Closing Balance":
                        block["closing"] = amount
                    continue
            if stripped.startswith("Reverted from"):
                mode = "reversed"
                continue
            if stripped.startswith("Pending from"):
                mode = "pending"
                continue
            if stripped.startswith("Account transactions from"):
                mode = "booked"
                continue
            if stripped.startswith(("Start date", "Date ")) and "Money out" in line and "Money in" in line:
                out_col, in_col = line.index("Money out"), line.index("Money in")
                continue
            if block is None:
                continue
            rm = (_ROW2_RE.match(line) if mode == "booked" else None) or _ROW1_RE.match(line)
            if rm:
                row = {"date": _date(rm.group("date")), "description": (rm.group("desc") or "").strip(),
                       "locator": locator, "first": rm.group("a1"), "second": rm.groupdict().get("a2"),
                       "first_at": line.rfind(rm.group("a1")), "detail": [], "mode": mode}
                (block["rows"] if mode == "booked" else block["unbooked"]).append(row)
                continue
            target = block["rows"] if mode == "booked" else block["unbooked"]
            if target and stripped and not stripped.startswith(("©", "Page ", "Generated on")):
                if _MONEY_RE.match(stripped):
                    target[-1]["detail"].append(("fx", stripped))
                elif re.match(r"^(To|From|Card|Reference): ", stripped):
                    target[-1]["detail"].append(("text", stripped))

    if not blocks:
        raise ValueError("Revolut statement states no balance summary")
    accounts: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    balances: list[dict[str, Any]] = []
    pocket_counts: dict[str, int] = {}
    merged: list[dict[str, Any]] = []
    for block in blocks:
        ccy = block["currency"]
        if not ccy:
            raise ValueError(f"Revolut statement block at {block['opening_loc']} states no currency")
        if "closing" not in block:
            raise ValueError(f"Revolut statement block at {block['opening_loc']} states no closing balance")
        if block["product"] == "current":
            ref, section = f"current-{ccy.lower()}", ""
        else:
            pocket_counts[ccy] = pocket_counts.get(ccy, 0) + 1
            section = f"{ccy.lower()}-{pocket_counts[ccy]}"
            ref = f"savings-{section}"
        earlier = next((b for b in merged if b["ref"] == ref), None)
        if earlier is not None:
            # The migration month states the e-money account and the bank account it moved to: one
            # currency's ledger continues when the bank account opens at the e-money closing.
            if not (earlier.get("ledger") == "E-Money" and block.get("ledger") == "Current Account"):
                raise ValueError(f"Revolut statement states {ref} twice")
            if earlier["closing"] != block["opening"]:
                raise ValueError(f"Revolut statement states {ref} twice and they do not join")
            earlier["rows"] += block["rows"]
            earlier["unbooked"] += block["unbooked"]
            earlier["closing"] = block["closing"]
            earlier["iban"] = block["iban"] or earlier["iban"]  # the bank account it moved to
            continue
        block["ref"], block["section"] = ref, section
        merged.append(block)
    for block in merged:
        ref, section, ccy = block["ref"], block["section"], block["currency"]
        if not block["rows"] and block["opening"] == 0 and block["closing"] == 0 and not block["unbooked"]:
            continue  # an unused currency or pocket
        # A current account is named by its IBAN; savings pockets share one account number, so a pocket
        # is named by its section alone.
        accounts.append({"ref": ref, "currency": ccy,
                         "iban": (block.get("iban") or (iban.group(1) if iban else "")) if block["product"] == "current" else "",
                         "number": "", "product": block["product"], "section": section, "holder": ""})
        running = block["opening"]
        for idx, row in enumerate(block["rows"], start=1):
            if row["second"] is None:
                raise ValueError(f"Revolut statement {ref} row {idx} states no balance")
            amount, _ = _money(row["first"])
            balance, _ = _money(row["second"])
            delta = balance - running
            if abs(delta) != abs(amount):
                raise ValueError(f"Revolut statement {ref} running balance breaks at row {idx}: "
                                 f"{running} -> {balance} for {amount}")
            running = balance
            entries.append(_entry(ref, ccy, row, delta, balance, "booked"))
        if running != block["closing"]:
            raise ValueError(f"Revolut statement {ref} closes at {block['closing']}, rows reach {running}")
        for row in block["unbooked"]:
            amount, _ = _money(row["first"])
            out = out_col is not None and in_col is not None and abs(row["first_at"] - out_col) < abs(row["first_at"] - in_col)
            entries.append(_entry(ref, ccy, row, -amount if out else amount, None, row["mode"]))
        balances.append({"account_ref": ref, "kind": "opening", "date": start, "amount": fmt_decimal(block["opening"]),
                         "currency": ccy, "locator": block["opening_loc"]})
        balances.append({"account_ref": ref, "kind": "closing", "date": end, "amount": fmt_decimal(block["closing"]),
                         "currency": ccy, "locator": block["opening_loc"]})

    default_catalog = REVOLUT_CURRENT_PDF_CATALOG_ID if kind == "current" else REVOLUT_SAVINGS_PDF_CATALOG_ID
    catalog_id = str(facts.get("catalog_id") or "").strip() or default_catalog
    return validate_extraction({
        "schema": EXTRACTION_SCHEMA,
        "decoder": REVOLUT_STATEMENT_PDF_DECODER_NAME,
        "decoder_version": REVOLUT_STATEMENT_PDF_DECODER_VERSION,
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
    })


def _entry(ref: str, ccy: str, row: dict[str, Any], amount: Decimal, balance: Decimal | None, status: str) -> dict[str, Any]:
    fx = next((value for kind, value in row["detail"] if kind == "fx"), None)
    original = _money(fx) if fx else None
    counterparty = next((value.split(": ", 1)[1] for kind, value in row["detail"]
                         if kind == "text" and value.startswith(("To: ", "From: "))), "")
    return {
        "account_ref": ref, "locator": row["locator"], "date": row["date"], "booking_date": row["date"],
        "transaction_date": "", "value_date": "", "timestamp": "", "amount": fmt_decimal(amount), "currency": ccy,
        "description": row["description"], "issuer_id": "", "type_raw": "",
        "running_balance": fmt_decimal(balance) if balance is not None else None, "status": status, "fee": "0",
        "original_amount": fmt_decimal(original[0]) if original and original[1] and original[1] != ccy else None,
        "original_currency": original[1] if original and original[1] and original[1] != ccy else "",
        "fx_rate": None, "counterparty": counterparty, "flags": [], "meta": {},
    }


def _r(left: str, *cols: tuple[int, str]) -> str:
    out = left
    for at, value in cols:
        out = out.ljust(at) + value
    return out


_SYNTHETIC_IBAN = "".join(("XX", "00", "EXMP", "00000000000001"))

_CURRENT_FIXTURE_PAGES = [
    [
        _r("", (70, "EUR Statement")),
        _r("", (70, "Revolut Bank")),
        _r("SYNTHETIC HOLDER", (60, f"IBAN {_SYNTHETIC_IBAN}")),
        "Balance summary",
        _r(" Product", (40, "Opening balance"), (58, "Money out"), (72, "Money in"), (86, "Closing balance")),
        _r(" Account (Current Account)", (40, "€100.00"), (58, "€62.00"), (72, "€500.00"), (86, "€538.00")),
        "Account transactions from November 1, 2026 to November 30, 2026",
        _r(" Date", (20, "Description"), (58, "Money out"), (72, "Money in"), (86, "Balance")),
        _r(" Nov 3, 2026", (20, "Synthetic News"), (58, "€12.00"), (86, "€88.00")),
        _r("", (20, "To: Synthetic News, Amsterdam")),
        _r(" Nov 16, 2026", (20, "Payment from SYNTHETIC"), (72, "€500.00"), (86, "€588.00")),
        _r(" Nov 17, 2026", (20, "Exchanged to USD"), (58, "€50.00"), (86, "€538.00")),
        _r("", (58, "$54.95")),
        "Reverted from November 1, 2026 to November 30, 2026",
        _r("Start date", (20, "Description"), (58, "Money out"), (72, "Money in")),
        _r("Nov 21, 2026", (20, "Synthetic Shop"), (58, "€9.95")),
    ],
]
_SAVINGS_FIXTURE_PAGES = [
    [
        _r("", (60, "Savings Statement")),
        _r("", (60, "Period: Nov 1, 2026 – Dec 1, 2026")),
        _r("", (60, "Revolut Bank")),
        "Account number: 00000001",
        " Balance summary",
        _r(" Opening Balance", (50, "£100.00")),
        _r(" Total Deposit", (50, "£50.00")),
        _r(" Total Withdrawal", (50, "£0.00")),
        _r(" Total Interest Paid", (50, "£0.20")),
        _r(" Closing Balance", (50, "£150.20")),
        " Savings - Instant Access - Synthetic Bank",
        _r(" Date", (18, "Description"), (45, "Money out"), (62, "Money in"), (80, "Balance")),
        _r(" Nov 1, 2026", (18, "Gross Interest"), (62, "£0.20"), (80, "£100.20")),
        _r(" Nov 9, 2026", (18, "Deposit"), (62, "£50.00"), (80, "£150.20")),
    ],
]
_CURRENT_FIXTURE = build_synthetic_pdf(_CURRENT_FIXTURE_PAGES, positioned=True)
_SAVINGS_FIXTURE = build_synthetic_pdf(_SAVINGS_FIXTURE_PAGES, positioned=True)

# Golden payloads (recorded once, reviewed by hand): promotion compares the decoder's output with them.
_CURRENT_EXPECTED: dict[str, Any] = {'accounts': [{'currency': 'EUR',
               'holder': '',
               'iban': _SYNTHETIC_IBAN,
               'number': '',
               'product': 'current',
               'ref': 'current-eur',
               'section': ''}],
 'balances': [{'account_ref': 'current-eur',
               'amount': '100.00',
               'currency': 'EUR',
               'date': '2026-11-01',
               'kind': 'opening',
               'locator': 'PDF page 1, line 6'},
              {'account_ref': 'current-eur',
               'amount': '538.00',
               'currency': 'EUR',
               'date': '2026-11-30',
               'kind': 'closing',
               'locator': 'PDF page 1, line 6'}],
 'catalog_id': 'revolut/current-pdf',
 'decoder': 'revolut-statement-pdf',
 'decoder_version': 2,
 'entries': [{'account_ref': 'current-eur',
              'amount': '-12.00',
              'booking_date': '2026-11-03',
              'counterparty': 'Synthetic News, Amsterdam',
              'currency': 'EUR',
              'date': '2026-11-03',
              'description': 'Synthetic News',
              'fee': '0',
              'flags': [],
              'fx_rate': None,
              'issuer_id': '',
              'locator': 'PDF page 1, line 9',
              'meta': {},
              'original_amount': None,
              'original_currency': '',
              'running_balance': '88.00',
              'status': 'booked',
              'timestamp': '',
              'transaction_date': '',
              'type_raw': '',
              'value_date': ''},
             {'account_ref': 'current-eur',
              'amount': '500.00',
              'booking_date': '2026-11-16',
              'counterparty': '',
              'currency': 'EUR',
              'date': '2026-11-16',
              'description': 'Payment from SYNTHETIC',
              'fee': '0',
              'flags': [],
              'fx_rate': None,
              'issuer_id': '',
              'locator': 'PDF page 1, line 11',
              'meta': {},
              'original_amount': None,
              'original_currency': '',
              'running_balance': '588.00',
              'status': 'booked',
              'timestamp': '',
              'transaction_date': '',
              'type_raw': '',
              'value_date': ''},
             {'account_ref': 'current-eur',
              'amount': '-50.00',
              'booking_date': '2026-11-17',
              'counterparty': '',
              'currency': 'EUR',
              'date': '2026-11-17',
              'description': 'Exchanged to USD',
              'fee': '0',
              'flags': [],
              'fx_rate': None,
              'issuer_id': '',
              'locator': 'PDF page 1, line 12',
              'meta': {},
              'original_amount': '54.95',
              'original_currency': 'USD',
              'running_balance': '538.00',
              'status': 'booked',
              'timestamp': '',
              'transaction_date': '',
              'type_raw': '',
              'value_date': ''},
             {'account_ref': 'current-eur',
              'amount': '-9.95',
              'booking_date': '2026-11-21',
              'counterparty': '',
              'currency': 'EUR',
              'date': '2026-11-21',
              'description': 'Synthetic Shop',
              'fee': '0',
              'flags': [],
              'fx_rate': None,
              'issuer_id': '',
              'locator': 'PDF page 1, line 16',
              'meta': {},
              'original_amount': None,
              'original_currency': '',
              'running_balance': None,
              'status': 'reversed',
              'timestamp': '',
              'transaction_date': '',
              'type_raw': '',
              'value_date': ''}],
 'error': '',
 'feed': None,
 'notes': [],
 'period': {'end': '2026-11-30', 'start': '2026-11-01'},
 'schema': 'extraction/1',
 'source_kind': 'official',
 'status': 'decoded'}
_SAVINGS_EXPECTED: dict[str, Any] = {'accounts': [{'currency': 'GBP',
               'holder': '',
               'iban': '',
               'number': '',
               'product': 'savings',
               'ref': 'savings-gbp-1',
               'section': 'gbp-1'}],
 'balances': [{'account_ref': 'savings-gbp-1',
               'amount': '100.00',
               'currency': 'GBP',
               'date': '2026-11-01',
               'kind': 'opening',
               'locator': 'PDF page 1, line 6'},
              {'account_ref': 'savings-gbp-1',
               'amount': '150.20',
               'currency': 'GBP',
               'date': '2026-12-01',
               'kind': 'closing',
               'locator': 'PDF page 1, line 6'}],
 'catalog_id': 'revolut/savings-pdf',
 'decoder': 'revolut-statement-pdf',
 'decoder_version': 2,
 'entries': [{'account_ref': 'savings-gbp-1',
              'amount': '0.20',
              'booking_date': '2026-11-01',
              'counterparty': '',
              'currency': 'GBP',
              'date': '2026-11-01',
              'description': 'Gross Interest',
              'fee': '0',
              'flags': [],
              'fx_rate': None,
              'issuer_id': '',
              'locator': 'PDF page 1, line 13',
              'meta': {},
              'original_amount': None,
              'original_currency': '',
              'running_balance': '100.20',
              'status': 'booked',
              'timestamp': '',
              'transaction_date': '',
              'type_raw': '',
              'value_date': ''},
             {'account_ref': 'savings-gbp-1',
              'amount': '50.00',
              'booking_date': '2026-11-09',
              'counterparty': '',
              'currency': 'GBP',
              'date': '2026-11-09',
              'description': 'Deposit',
              'fee': '0',
              'flags': [],
              'fx_rate': None,
              'issuer_id': '',
              'locator': 'PDF page 1, line 14',
              'meta': {},
              'original_amount': None,
              'original_currency': '',
              'running_balance': '150.20',
              'status': 'booked',
              'timestamp': '',
              'transaction_date': '',
              'type_raw': '',
              'value_date': ''}],
 'error': '',
 'feed': None,
 'notes': [],
 'period': {'end': '2026-12-01', 'start': '2026-11-01'},
 'schema': 'extraction/1',
 'source_kind': 'official',
 'status': 'decoded'}
_CURRENT_EXPECTED["source_sha256"] = hashlib.sha256(_CURRENT_FIXTURE).hexdigest()
_SAVINGS_EXPECTED["source_sha256"] = hashlib.sha256(_SAVINGS_FIXTURE).hexdigest()

REVOLUT_STATEMENT_PDF_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(name="current-eur", data=_CURRENT_FIXTURE, facts={"catalog_id": REVOLUT_CURRENT_PDF_CATALOG_ID},
                   hints={}, expected=_CURRENT_EXPECTED),
    DecoderFixture(name="savings-gbp", data=_SAVINGS_FIXTURE, facts={"catalog_id": REVOLUT_SAVINGS_PDF_CATALOG_ID},
                   hints={}, expected=_SAVINGS_EXPECTED),
)

REVOLUT_STATEMENT_PDF_DECODER = DecoderSpec(
    name=REVOLUT_STATEMENT_PDF_DECODER_NAME,
    version=REVOLUT_STATEMENT_PDF_DECODER_VERSION,
    catalog_ids=(REVOLUT_CURRENT_PDF_CATALOG_ID, REVOLUT_SAVINGS_PDF_CATALOG_ID),
    source_kind="official",
    decode=decode_revolut_statement_pdf,
    detect=detect_revolut_statement_pdf,
    fixtures=REVOLUT_STATEMENT_PDF_FIXTURES,
)
