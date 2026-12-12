"""Tests for the public PayPal monthly Bank Statement PDF decoder (`paypal-statement-pdf`)."""

from __future__ import annotations

import pytest

from accounts_library.decoders.institutions._common import build_synthetic_pdf
from accounts_library.decoders.institutions.paypal_statement_pdf import (
    PAYPAL_STATEMENT_PDF_CATALOG_ID,
    PAYPAL_STATEMENT_PDF_DECODER,
    PAYPAL_STATEMENT_PDF_DECODER_NAME,
    PAYPAL_STATEMENT_PDF_DECODER_VERSION,
    PAYPAL_STATEMENT_PDF_FIXTURES,
    _r,
    decode_paypal_statement_pdf,
    detect_paypal_statement_pdf,
)
from accounts_library.extraction import continuity, reconcile, validate_extraction


def test_paypal_statement_pdf_spec_metadata() -> None:
    spec = PAYPAL_STATEMENT_PDF_DECODER
    assert spec.name == PAYPAL_STATEMENT_PDF_DECODER_NAME == "paypal-statement-pdf"
    assert spec.version == PAYPAL_STATEMENT_PDF_DECODER_VERSION == 1
    assert spec.catalog_ids == (PAYPAL_STATEMENT_PDF_CATALOG_ID,) == ("paypal/statement-pdf",)
    assert spec.source_kind == "official"
    assert spec.detect is detect_paypal_statement_pdf
    assert spec.decode is decode_paypal_statement_pdf
    assert len(spec.fixtures) >= 2


def test_paypal_statement_pdf_golden_fixtures_and_reconciliation() -> None:
    for fx in PAYPAL_STATEMENT_PDF_FIXTURES:
        assert detect_paypal_statement_pdf(fx.data, fx.facts) is True
        result = decode_paypal_statement_pdf(fx.data, fx.facts, fx.hints)
        assert result == fx.expected
        validate_extraction(result)
        rec = reconcile(result)
        assert len(rec) == len(result["accounts"])
        assert all(row["ok"] for row in rec), f"reconciliation failed for {fx.name}: {rec}"


def test_paypal_statement_pdf_detection_negative_cases() -> None:
    assert detect_paypal_statement_pdf(b"not a pdf", {}) is False
    assert detect_paypal_statement_pdf(b"%PDF-1.4\ncorrupt bytes", {}) is False
    generic_pdf = build_synthetic_pdf(
        [["Bank Statement for 01 March 2026 to 31 March 2026", "Balance Summary", "Example Bank"]],
        positioned=True,
    )
    assert detect_paypal_statement_pdf(generic_pdf, {}) is False
    with pytest.raises(ValueError, match="not a PayPal Bank Statement PDF"):
        decode_paypal_statement_pdf(generic_pdf, {}, {})


def test_paypal_statement_pdf_september_and_short_period_fallback() -> None:
    sept_pdf = build_synthetic_pdf(
        [
            [
                "Bank Statement for 01 September 2026 to 30 September 2026",
                "Balance Summary (01/09/26 - 30/09/26)",
                _r(" EUR", (24, "0.00"), (50, "0.00"), (74, "0.00"), (98, "0.00")),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ]
        ],
        positioned=True,
    )
    ext = decode_paypal_statement_pdf(sept_pdf, {}, {})
    assert ext["period"] == {"start": "2026-09-01", "end": "2026-09-30"}
    assert ext["accounts"][0]["number"] == ""

    fallback_pdf = build_synthetic_pdf(
        [
            [
                "Bank Statement for Alice Example",
                "Balance Summary (01/09/26 - 30/09/26)",
                _r(" EUR", (24, "10.00"), (50, "10.00"), (74, "0.00"), (98, "0.00")),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ]
        ],
        positioned=True,
    )
    ext_fb = decode_paypal_statement_pdf(fallback_pdf, {}, {})
    assert ext_fb["period"] == {"start": "2026-09-01", "end": "2026-09-30"}
    assert all(row["ok"] for row in reconcile(ext_fb))


def test_paypal_statement_pdf_multipage_continuation_and_continuity() -> None:
    header_line = _r(
        " Date",
        (15, "Type"),
        (34, "Name"),
        (54, "Email"),
        (76, "Transaction ID"),
        (98, "Gross"),
        (110, "Fee"),
        (120, "Net"),
    )
    pdf_month1 = build_synthetic_pdf(
        [
            [
                "Merchant Account ID: SYNTHMERCH002",
                "Bank Statement for 01 May 2026 to 31 May 2026",
                "Balance Summary (01/05/26 - 31/05/26)",
                _r(" EUR", (24, "0.00"), (50, "25.00"), (74, "0.00"), (98, "0.00")),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ],
            [
                "Transaction History - EUR",
                header_line,
                "",
                _r(
                    " 02/05/26",
                    (15, "General Payment"),
                    (34, "Alice Example"),
                    (54, "alice@example.com"),
                    (76, "5AA00000AA0000005"),
                    (98, "40.00"),
                    (110, "0.00"),
                    (120, "40.00"),
                ),
                "Page 2 of 3",
            ],
            [
                "Transaction History - EUR",
                header_line,
                "",
                _r(
                    " 15/05/26",
                    (15, "Website Payment"),
                    (34, "Example Store"),
                    (54, "store@example.com"),
                    (76, "6AA00000AA0000006"),
                    (98, "-15.00"),
                    (110, "0.00"),
                    (120, "-15.00"),
                ),
                "Page 3 of 3",
            ],
        ],
        positioned=True,
    )
    pdf_month2 = build_synthetic_pdf(
        [
            [
                "Merchant Account ID: SYNTHMERCH002",
                "Bank Statement for 01 June 2026 to 30 June 2026",
                "Balance Summary (01/06/26 - 30/06/26)",
                _r(" EUR", (24, "25.00"), (50, "25.00"), (74, "0.00"), (98, "0.00")),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ],
        ],
        positioned=True,
    )
    ext1 = decode_paypal_statement_pdf(pdf_month1, {}, {})
    ext2 = decode_paypal_statement_pdf(pdf_month2, {}, {})
    assert len(ext1["entries"]) == 2
    assert all(r["ok"] for r in reconcile(ext1))
    assert all(r["ok"] for r in reconcile(ext2))
    cont = continuity([ext1, ext2])
    assert len(cont) == 1 and cont[0]["ok"] is True


def test_paypal_statement_pdf_withheld_balance_reconciliation() -> None:
    pdf_withheld = build_synthetic_pdf(
        [
            [
                "Bank Statement for 01 July 2026 to 31 July 2026",
                "Balance Summary (01/07/26 - 31/07/26)",
                _r(" EUR", (24, "100.00"), (50, "70.00"), (74, "0.00"), (98, "50.00")),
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
                _r(
                    " 10/07/26",
                    (15, "General Payment"),
                    (34, "Client Example"),
                    (54, "client@example.com"),
                    (76, "7AA00000AA0000007"),
                    (98, "20.00"),
                    (110, "0.00"),
                    (120, "20.00"),
                ),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ]
        ],
        positioned=True,
    )
    ext = decode_paypal_statement_pdf(pdf_withheld, {}, {})
    rec = reconcile(ext)
    assert len(rec) == 1 and rec[0]["ok"] is True
    assert ext["balances"][0]["amount"] == "100.00"
    assert ext["balances"][1]["amount"] == "120.00"


def test_paypal_statement_pdf_integrity_failures() -> None:
    header_line = _r(
        " Date",
        (15, "Type"),
        (34, "Name"),
        (54, "Email"),
        (76, "Transaction ID"),
        (98, "Gross"),
        (110, "Fee"),
        (120, "Net"),
    )
    bad_fee_pdf = build_synthetic_pdf(
        [
            [
                "Bank Statement for 01 August 2026 to 31 August 2026",
                "Balance Summary (01/08/26 - 31/08/26)",
                _r(" EUR", (24, "0.00"), (50, "10.00"), (74, "0.00"), (98, "0.00")),
                "Transaction History - EUR",
                header_line,
                "",
                _r(
                    " 10/08/26",
                    (15, "Website Payment"),
                    (34, "Bob Example"),
                    (54, "bob@example.com"),
                    (76, "8AA00000AA0000008"),
                    (98, "10.00"),
                    (110, "-1.00"),
                    (120, "10.00"),
                ),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ]
        ],
        positioned=True,
    )
    with pytest.raises(ValueError, match="Net 10.00 != Gross 10.00"):
        decode_paypal_statement_pdf(bad_fee_pdf, {}, {})

    bad_balance_pdf = build_synthetic_pdf(
        [
            [
                "Bank Statement for 01 August 2026 to 31 August 2026",
                "Balance Summary (01/08/26 - 31/08/26)",
                _r(" EUR", (24, "0.00"), (50, "99.00"), (74, "0.00"), (98, "0.00")),
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ]
        ],
        positioned=True,
    )
    with pytest.raises(ValueError, match="EUR balance mismatch"):
        decode_paypal_statement_pdf(bad_balance_pdf, {}, {})

    missing_summary_pdf = build_synthetic_pdf(
        [
            [
                "Bank Statement for 01 August 2026 to 31 August 2026",
                "Balance Summary (01/08/26 - 31/08/26)",
                "Copyright 1999-2026 PayPal. All rights reserved.",
            ]
        ],
        positioned=True,
    )
    with pytest.raises(ValueError, match="no Balance Summary rows"):
        decode_paypal_statement_pdf(missing_summary_pdf, {}, {})
