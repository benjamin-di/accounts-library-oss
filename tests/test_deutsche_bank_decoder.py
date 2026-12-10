"""Unit tests, golden fixtures, and detect exclusivity for the public Deutsche Bank PDF decoder."""

from __future__ import annotations

from accounts_library.decoders import build_default_registry, pdf_layout_text
from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS
from accounts_library.decoders.institutions._common import build_synthetic_pdf
from accounts_library.decoders.institutions.deutsche_bank import (
    DEUTSCHE_BANK_CATALOG_ID,
    DEUTSCHE_BANK_DECODER,
    DEUTSCHE_BANK_DECODER_NAME,
    DEUTSCHE_BANK_DECODER_VERSION,
    DEUTSCHE_BANK_FIXTURES,
    decode_deutsche_bank,
    detect_deutsche_bank,
)
from accounts_library.extraction import validate_extraction


def test_deutsche_bank_decoder_metadata_and_fixtures() -> None:
    assert DEUTSCHE_BANK_DECODER.name == DEUTSCHE_BANK_DECODER_NAME == "deutsche-bank"
    assert DEUTSCHE_BANK_DECODER.version == DEUTSCHE_BANK_DECODER_VERSION == 1
    assert (
        DEUTSCHE_BANK_DECODER.catalog_ids
        == (DEUTSCHE_BANK_CATALOG_ID,)
        == ("deutsche-bank/finanzuebersicht",)
    )
    assert DEUTSCHE_BANK_DECODER.source_kind == "export"
    assert len(DEUTSCHE_BANK_FIXTURES) >= 2
    assert DEUTSCHE_BANK_DECODER in PUBLIC_INSTITUTION_DECODERS


def test_deutsche_bank_golden_fixtures_and_detect_exclusivity() -> None:
    reg = build_default_registry()
    for fx in DEUTSCHE_BANK_FIXTURES:
        assert fx.data.startswith(b"%PDF-")
        extracted_text = pdf_layout_text(fx.data)
        assert extracted_text.strip()

        status, matched = reg.detect(fx.data, fx.facts)
        assert status == "matched", f"{fx.name}: expected matched, got {status} ({matched})"
        assert matched == [DEUTSCHE_BANK_DECODER]

        actual = DEUTSCHE_BANK_DECODER.decode(fx.data, fx.facts, fx.hints)
        assert validate_extraction(actual) == actual
        assert actual == fx.expected


def test_deutsche_bank_same_day_multiple_entries_and_ignores_since() -> None:
    pdf = build_synthetic_pdf(
        [
            [
                "10/04/2026, 18:05 Finanzübersicht | Deutsche Bank",
                "03.04.2026",
                "First Transfer",
                "-10,00 EUR",
                "Second Transfer",
                "25,50 EUR",
                "https://portal.bank-alpha.example/footer",
            ]
        ]
    )
    assert detect_deutsche_bank(pdf, {}) is True
    # `since` hint must not filter rows in the library decoder
    out = decode_deutsche_bank(pdf, {}, {"since": "2099-01-01"})
    assert len(out["entries"]) == 2
    assert out["entries"][0]["date"] == "2026-04-03"
    assert out["entries"][0]["amount"] == "-10.00"
    assert out["entries"][0]["description"] == "First Transfer"
    assert out["entries"][0]["locator"] == "PDF page 1, line 3"
    assert out["entries"][1]["date"] == "2026-04-03"
    assert out["entries"][1]["amount"] == "25.50"
    assert out["entries"][1]["description"] == "Second Transfer"
    assert out["entries"][1]["locator"] == "PDF page 1, line 5"


def test_deutsche_bank_detect_conditions() -> None:
    only_bank = build_synthetic_pdf([["Deutsche Bank", "General Terms"]])
    assert detect_deutsche_bank(only_bank, {}) is False

    only_heading = build_synthetic_pdf([["Ihre Finanzübersicht", "Other Bank"]])
    assert detect_deutsche_bank(only_heading, {}) is False

    for bad in (b"not a pdf at all", b"%PDF-1.4\ncorrupted-stream-bytes\n"):
        assert detect_deutsche_bank(bad, {}) is False
