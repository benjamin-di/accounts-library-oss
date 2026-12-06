"""Synthetic multi-domain demo catalog and document seeder for 30-second quickstart."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from accounts_library.store import LibraryStore


def build_minimal_digital_pdf(lines: list[str]) -> bytes:
    """Build a small, valid PDF 1.4 document with an extractable text layer."""
    escaped_lines = [
        line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        for line in lines
    ]
    ops = ["BT", "/F1 12 Tf", "50 740 Td", "16 TL"]
    for idx, text in enumerate(escaped_lines):
        if idx == 0:
            ops.append(f"({text}) Tj")
        else:
            ops.append(f"T* ({text}) Tj")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def seed_demo_library(data_dir: Path | str, *, actor: str = "alice") -> dict[str, Any]:
    """Seed a synthetic multi-domain library for local quickstart exploration."""
    root = Path(data_dir)
    store = LibraryStore(root, external_extractor_configured=False)

    demo_accounts = [
        {
            "account_id": "bank-alpha-checking",
            "institution": "Bank Alpha",
            "display_name": "Bank Alpha Checking",
            "account_class": "cash",
            "owner_scope": "ledger",
            "channel": "synci",
            "provider": "bank-alpha",
            "currency": "EUR",
            "acquisition_cadence": "daily",
            "close_cadence": "monthly",
        },
        {
            "account_id": "broker-beta-ibkr",
            "institution": "Broker Beta",
            "display_name": "Broker Beta IBKR Margin",
            "account_class": "brokerage",
            "owner_scope": "ledger",
            "channel": "portfolio_flex_export",
            "provider": "ibkr",
            "currency": "USD",
            "acquisition_cadence": "monthly",
            "close_cadence": "monthly",
        },
        {
            "account_id": "insurer-gamma-health",
            "institution": "Insurer Gamma",
            "display_name": "Insurer Gamma Health Policy",
            "account_class": "insurance",
            "owner_scope": "ledger",
            "channel": "upload",
            "provider": "insurer-gamma",
            "currency": "EUR",
            "acquisition_cadence": "ad_hoc",
            "close_cadence": "none",
        },
    ]

    for acct in demo_accounts:
        store.upsert_account(**acct)

    csv_bytes = (
        b"Date,Description,Category,Amount,Currency,Balance\n"
        b"2026-11-01,Opening Balance,Balance,4200.00,EUR,4200.00\n"
        b"2026-11-05,Acme Payroll Deposit,Income,5400.00,EUR,9600.00\n"
        b"2026-11-10,Harbor Apartments Rent,Housing,-1850.00,EUR,7750.00\n"
        b"2026-11-18,Nordic Grid Electric Utility,Utilities,-112.40,EUR,7637.60\n"
        b"2026-11-26,Fresh Market Groceries,Groceries,-245.10,EUR,7392.50\n"
    )

    synci_payload = {
        "schema": "synci-capture/1",
        "captured_at": "2026-12-01T08:00:00Z",
        "institution": {"name": "Bank Alpha", "country": "DE"},
        "accounts": [
            {
                "id": "acct_alpha_chk_01",
                "name": "Bank Alpha Checking",
                "currency": "EUR",
            }
        ],
        "balances": {
            "acct_alpha_chk_01": [
                {
                    "balance_type": "closing",
                    "amount": "7348.20",
                    "currency": "EUR",
                    "reference_date": "2026-12-01",
                }
            ]
        },
        "transactions": [
            {
                "booking_date": "2026-12-01",
                "description": "City Transit Monthly Pass",
                "amount": "-36.80",
                "currency": "EUR",
            },
            {
                "booking_date": "2026-12-01",
                "description": "Roastery Coffee House",
                "amount": "-7.50",
                "currency": "EUR",
            },
        ],
    }
    synci_bytes = json.dumps(synci_payload, indent=2).encode("utf-8")

    flex_xml_bytes = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<FlexQueryResponse queryName="DemoMonthlyFlex" type="AF">\n'
        b"  <FlexStatements count=\"1\">\n"
        b'    <FlexStatement accountId="U0000001" fromDate="20261101" toDate="20261130" '
        b'whenGenerated="20261201;080000">\n'
        b"      <OpenPositions>\n"
        b'        <OpenPosition symbol="VWCE" description="Vanguard FTSE All-World UCITS ETF" '
        b'position="120" markPrice="131.50" positionValue="15780.00" currency="EUR" />\n'
        b'        <OpenPosition symbol="VTI" description="Vanguard Total Stock Market ETF" '
        b'position="45" markPrice="289.20" positionValue="13014.00" currency="USD" />\n'
        b"      </OpenPositions>\n"
        b"      <Trades>\n"
        b'        <Trade symbol="VWCE" tradeDate="20261115" quantity="10" tradePrice="130.00" '
        b'netCash="-1300.00" currency="EUR" buySell="BUY" />\n'
        b"      </Trades>\n"
        b"    </FlexStatement>\n"
        b"  </FlexStatements>\n"
        b"</FlexQueryResponse>\n"
    )

    pdf_bytes = build_minimal_digital_pdf(
        [
            "Insurer Gamma Health - Explanation of Benefits",
            "Policy Number: POL-2026-0042",
            "Statement Period: 2026-11-01 to 2026-11-30",
            "Provider: Harbor Dental Clinic",
            "Billed Amount: EUR 220.00 | Covered Benefit: EUR 180.00 | Co-pay: EUR 40.00",
        ]
    )

    seeded_specs = [
        {
            "data": csv_bytes,
            "filename": "bank-alpha_2026-11_transactions.csv",
            "account_id": "bank-alpha-checking",
            "provider": "bank-alpha",
            "channel": "upload",
            "artifact_family": "estatement",
            "period_start": "2026-11-01",
            "period_end": "2026-11-30",
            "period_label": "2026-11",
        },
        {
            "data": synci_bytes,
            "filename": "2026-12-01_synci_bank-alpha.json",
            "account_id": "bank-alpha-checking",
            "provider": "bank-alpha",
            "channel": "synci",
            "artifact_family": "synci_capture",
            "period_start": "2026-12-01",
            "period_end": "2026-12-01",
            "period_label": "2026-12",
        },
        {
            "data": flex_xml_bytes,
            "filename": "2026-11-30_broker-beta_flex.xml",
            "account_id": "broker-beta-ibkr",
            "provider": "ibkr",
            "channel": "portfolio_flex_export",
            "artifact_family": "broker_report",
            "period_start": "2026-11-01",
            "period_end": "2026-11-30",
            "period_label": "2026-11",
        },
        {
            "data": pdf_bytes,
            "filename": "insurer-gamma_2026-11_eob.pdf",
            "account_id": "insurer-gamma-health",
            "provider": "insurer-gamma",
            "channel": "upload",
            "artifact_family": "legal",
            "period_start": "2026-11-01",
            "period_end": "2026-11-30",
            "period_label": "2026-11",
        },
    ]

    docs_out: list[dict[str, Any]] = []
    for spec in seeded_specs:
        doc, created = store.ingest_bytes(
            spec["data"],
            filename=spec["filename"],
            account_id=spec["account_id"],
            owner_scope="ledger",
            uploaded_by=actor,
            provider=spec["provider"],
            channel=spec["channel"],
            artifact_family=spec["artifact_family"],
            period_start=spec["period_start"],
            period_end=spec["period_end"],
            period_label=spec["period_label"],
            accounting_role="bind",
        )
        docs_out.append(
            {
                "document_id": doc.document_id,
                "account_id": doc.account_id,
                "filename": doc.filename,
                "parse_status": doc.parse_status,
                "created": created,
            }
        )

    catalog_path = store.export_catalog_yaml()
    return {
        "data_dir": str(root.resolve()),
        "catalog_path": str(catalog_path),
        "actor": actor,
        "accounts": [a["account_id"] for a in demo_accounts],
        "documents": docs_out,
        "next_steps": {
            "serve": f"accounts-library serve --data-dir {root} --auth-mode single-user --local-user {actor}",
            "mcp": f"accounts-library mcp --stdio --data-dir {root} --user {actor}",
        },
    }
