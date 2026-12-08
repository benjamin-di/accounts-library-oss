"""Public synthetic CSV demo decoder (`demo-transactions-csv` v1) for `demo/transactions_csv`."""

from __future__ import annotations

import csv
import hashlib
import io
from typing import Any

from accounts_library.decoders import DecoderFixture, DecoderSpec
from accounts_library.extraction import EXTRACTION_SCHEMA, validate_extraction

DEMO_CATALOG_ID = "demo/transactions_csv"
DEMO_DECODER_NAME = "demo-transactions-csv"
DEMO_DECODER_VERSION = 1

_EXPECTED_HEADER = ["date", "description", "amount", "currency", "running_balance", "account_ref"]


def _parse_balance_comment(line: str, line_no: int) -> dict[str, str] | None:
    """Parse `# opening_balance: <account_ref> <date> <amount> <currency>` or `# closing_balance: ...`."""
    stripped = line.strip()
    if not stripped.startswith("#"):
        return None
    body = stripped[1:].strip()
    for prefix, kind in (
        ("opening_balance:", "opening"),
        ("closing_balance:", "closing"),
        ("interim_balance:", "interim"),
    ):
        if body.lower().startswith(prefix):
            parts = body[len(prefix) :].strip().split()
            if len(parts) != 4:
                raise ValueError(f"Malformed {kind}_balance comment on line {line_no}")
            acc_ref, bal_date, amount, currency = parts
            return {
                "account_ref": acc_ref,
                "kind": kind,
                "date": bal_date,
                "amount": amount,
                "currency": currency.upper(),
                "locator": f"csv line {line_no}",
            }
    return None


def _parse_account_comment(line: str) -> dict[str, str] | None:
    """Parse `# account: <ref> <currency> [product=<p>] [number=<n>] [iban=<i>]`."""
    stripped = line.strip()
    if not stripped.startswith("#"):
        return None
    body = stripped[1:].strip()
    if not body.lower().startswith("account:"):
        return None
    parts = body[len("account:") :].strip().split()
    if not parts:
        raise ValueError(f"Malformed account comment: {line!r}")
    kv: dict[str, str] = {}
    pos: list[str] = []
    for token in parts:
        if "=" in token:
            k, v = token.split("=", 1)
            kv[k.strip().lower()] = v.strip()
        else:
            pos.append(token)
    ref = kv.get("ref") or (pos[0] if len(pos) >= 1 else "")
    ccy = (kv.get("currency") or (pos[1] if len(pos) >= 2 else "")).upper()
    if not ref or not ccy:
        raise ValueError(f"Malformed account comment: {line!r}")
    acc: dict[str, str] = {
        "ref": ref,
        "currency": ccy,
        "iban": kv.get("iban", ""),
        "number": kv.get("number", ""),
        "product": kv.get("product", ""),
        "section": kv.get("section", ""),
        "holder": kv.get("holder", ""),
    }
    return acc


def detect_demo_transactions_csv(data: bytes, facts: dict[str, Any]) -> bool | None:
    """Return True when bytes carry the synthetic demo CSV header signature."""
    _ = facts
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cols = [c.strip().lower() for c in next(csv.reader([line]))]
        return cols == _EXPECTED_HEADER
    return False


def decode_demo_transactions_csv(
    data: bytes,
    facts: dict[str, Any],
    hints: dict[str, Any],
) -> dict[str, Any]:
    """Decode a synthetic `demo/transactions_csv` file into an `extraction/1` payload."""
    _ = hints
    source_sha256 = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8")
    lines = text.splitlines()

    accounts_by_ref: dict[str, dict[str, str]] = {}
    balances: list[dict[str, str]] = []
    csv_lines: list[tuple[int, str]] = []

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            acc = _parse_account_comment(stripped)
            if acc is not None:
                accounts_by_ref[acc["ref"]] = acc
                continue
            bal = _parse_balance_comment(stripped, idx)
            if bal is not None:
                balances.append(bal)
                accounts_by_ref.setdefault(
                    bal["account_ref"],
                    {
                        "ref": bal["account_ref"],
                        "currency": bal["currency"],
                        "iban": "",
                        "number": "",
                        "product": "",
                        "section": "",
                        "holder": "",
                    },
                )
            continue
        csv_lines.append((idx, raw_line))

    if not csv_lines:
        raise ValueError("Empty demo CSV: missing header row")

    header_line_no, header_raw = csv_lines[0]
    header = [c.strip().lower() for c in next(csv.reader(io.StringIO(header_raw)))]
    if header != _EXPECTED_HEADER:
        raise ValueError(
            f"Unexpected CSV header on line {header_line_no}: {header!r} (expected {_EXPECTED_HEADER!r})"
        )

    entries: list[dict[str, Any]] = []
    all_dates: list[str] = [b["date"] for b in balances]

    for line_no, raw_line in csv_lines[1:]:
        row = next(csv.reader(io.StringIO(raw_line)))
        if len(row) != len(_EXPECTED_HEADER):
            raise ValueError(f"Expected {len(_EXPECTED_HEADER)} columns on csv line {line_no}, got {len(row)}")
        dt, desc, amount, currency, run_bal, acc_ref = (c.strip() for c in row)
        ccy = currency.upper()
        all_dates.append(dt)
        accounts_by_ref.setdefault(
            acc_ref,
            {
                "ref": acc_ref,
                "currency": ccy,
                "iban": "",
                "number": "",
                "product": "",
                "section": "",
                "holder": "",
            },
        )
        entries.append(
            {
                "account_ref": acc_ref,
                "locator": f"csv row {line_no}",
                "date": dt,
                "booking_date": dt,
                "transaction_date": "",
                "value_date": "",
                "timestamp": "",
                "amount": amount,
                "currency": ccy,
                "description": desc,
                "issuer_id": "",
                "type_raw": "",
                "running_balance": run_bal if run_bal else None,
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

    period_start = min(all_dates) if all_dates else None
    period_end = max(all_dates) if all_dates else None
    catalog_id = str(facts.get("catalog_id") or DEMO_CATALOG_ID)

    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": DEMO_DECODER_NAME,
            "decoder_version": DEMO_DECODER_VERSION,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": "export",
            "status": "decoded",
            "error": "",
            "period": {"start": period_start, "end": period_end},
            "accounts": list(accounts_by_ref.values()),
            "entries": entries,
            "balances": balances,
            "notes": [],
            "feed": None,
        }
    )


_DEMO_FIXTURE_CSV = (
    b"# account: checking-eur EUR product=checking number=ACCT-0001\n"
    b"# opening_balance: checking-eur 2026-10-01 1000.00 EUR\n"
    b"# closing_balance: checking-eur 2026-10-31 1150.00 EUR\n"
    b"date,description,amount,currency,running_balance,account_ref\n"
    b"2026-10-05,Nordic Grid Utility,-50.00,EUR,950.00,checking-eur\n"
    b"2026-10-15,Acme Payroll,200.00,EUR,1150.00,checking-eur\n"
)

_DEMO_FIXTURE_EXPECTED: dict[str, Any] = {
    "schema": "extraction/1",
    "decoder": "demo-transactions-csv",
    "decoder_version": 1,
    "source_sha256": "5073b16dd1519f3ff60a45b469acde97701e399e71d49c18c16c607e353a69f3",
    "catalog_id": "demo/transactions_csv",
    "source_kind": "export",
    "status": "decoded",
    "error": "",
    "period": {"start": "2026-10-01", "end": "2026-10-31"},
    "accounts": [
        {
            "ref": "checking-eur",
            "currency": "EUR",
            "iban": "",
            "number": "ACCT-0001",
            "product": "checking",
            "section": "",
            "holder": "",
        }
    ],
    "entries": [
        {
            "account_ref": "checking-eur",
            "locator": "csv row 5",
            "date": "2026-10-05",
            "booking_date": "2026-10-05",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "-50.00",
            "currency": "EUR",
            "description": "Nordic Grid Utility",
            "issuer_id": "",
            "type_raw": "",
            "running_balance": "950.00",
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
            "account_ref": "checking-eur",
            "locator": "csv row 6",
            "date": "2026-10-15",
            "booking_date": "2026-10-15",
            "transaction_date": "",
            "value_date": "",
            "timestamp": "",
            "amount": "200.00",
            "currency": "EUR",
            "description": "Acme Payroll",
            "issuer_id": "",
            "type_raw": "",
            "running_balance": "1150.00",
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
            "account_ref": "checking-eur",
            "kind": "opening",
            "date": "2026-10-01",
            "amount": "1000.00",
            "currency": "EUR",
            "locator": "csv line 2",
        },
        {
            "account_ref": "checking-eur",
            "kind": "closing",
            "date": "2026-10-31",
            "amount": "1150.00",
            "currency": "EUR",
            "locator": "csv line 3",
        },
    ],
    "notes": [],
    "feed": None,
}

DEMO_FIXTURES: tuple[DecoderFixture, ...] = (
    DecoderFixture(
        name="demo_checking_oct_2026",
        data=_DEMO_FIXTURE_CSV,
        facts={"catalog_id": DEMO_CATALOG_ID},
        hints={},
        expected=_DEMO_FIXTURE_EXPECTED,
    ),
)

DEMO_DECODER = DecoderSpec(
    name=DEMO_DECODER_NAME,
    version=DEMO_DECODER_VERSION,
    catalog_ids=(DEMO_CATALOG_ID,),
    source_kind="export",
    decode=decode_demo_transactions_csv,
    detect=detect_demo_transactions_csv,
    fixtures=DEMO_FIXTURES,
)
