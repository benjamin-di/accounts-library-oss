"""Unit tests, golden fixtures, continuity safety, and detect exclusivity for Deutsche Bank CSV."""

from __future__ import annotations

from accounts_library.decoders import build_default_registry
from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS
from accounts_library.decoders.institutions.deutsche_bank_csv import (
    DEUTSCHE_BANK_CSV_CATALOG_ID,
    DEUTSCHE_BANK_CSV_DECODER,
    DEUTSCHE_BANK_CSV_DECODER_NAME,
    DEUTSCHE_BANK_CSV_DECODER_VERSION,
    DEUTSCHE_BANK_CSV_FIXTURES,
    decode_deutsche_bank_csv,
    detect_deutsche_bank_csv,
)
from accounts_library.extraction import continuity, validate_extraction


def test_deutsche_bank_csv_decoder_metadata_and_fixtures() -> None:
    assert (
        DEUTSCHE_BANK_CSV_DECODER.name
        == DEUTSCHE_BANK_CSV_DECODER_NAME
        == "deutsche-bank-csv"
    )
    assert (
        DEUTSCHE_BANK_CSV_DECODER.version
        == DEUTSCHE_BANK_CSV_DECODER_VERSION
        == 1
    )
    assert (
        DEUTSCHE_BANK_CSV_DECODER.catalog_ids
        == (DEUTSCHE_BANK_CSV_CATALOG_ID,)
        == ("deutsche-bank/csv",)
    )
    assert DEUTSCHE_BANK_CSV_DECODER.source_kind == "export"
    assert len(DEUTSCHE_BANK_CSV_FIXTURES) >= 2
    assert DEUTSCHE_BANK_CSV_DECODER in PUBLIC_INSTITUTION_DECODERS


def test_deutsche_bank_csv_golden_fixtures_and_detect_exclusivity() -> None:
    reg = build_default_registry()
    for fx in DEUTSCHE_BANK_CSV_FIXTURES:
        status, matched = reg.detect(fx.data, fx.facts)
        assert status == "matched", f"{fx.name}: expected matched, got {status} ({matched})"
        assert matched == [DEUTSCHE_BANK_CSV_DECODER]

        actual = DEUTSCHE_BANK_CSV_DECODER.decode(fx.data, fx.facts, fx.hints)
        assert validate_extraction(actual) == actual
        assert actual == fx.expected


def test_deutsche_bank_csv_overlapping_windows_have_zero_continuity_breaks() -> None:
    # Rolling-window exports emit closing balance only, so overlapping periods never cause continuity breaks.
    payloads = [
        decode_deutsche_bank_csv(fx.data, fx.facts, fx.hints)
        for fx in DEUTSCHE_BANK_CSV_FIXTURES
    ]
    assert continuity(payloads) == []


def test_deutsche_bank_csv_detect_rejects_other_csvs() -> None:
    assert detect_deutsche_bank_csv(b"Date,Description,Amount\n2026-01-01,Test,-1.00\n", {}) is False
    assert detect_deutsche_bank_csv(b"%PDF-1.4\n1 0 obj\n", {}) is False
    assert detect_deutsche_bank_csv(b"\x00\x01\x02\x03", {}) is False
