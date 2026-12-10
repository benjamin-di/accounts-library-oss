"""Tests for public Revolut CSV decoders (`revolut`, `revolut-savings`) and public registry exclusivity."""

from __future__ import annotations

import pytest

from accounts_library.decoders import DecoderRegistry, build_default_registry
from accounts_library.decoders.demo import DEMO_DECODER
from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS
from accounts_library.decoders.institutions.revolut import (
    REVOLUT_CATALOG_ID,
    REVOLUT_DECODER,
    REVOLUT_DECODER_NAME,
    REVOLUT_DECODER_VERSION,
    REVOLUT_FIXTURES,
    REVOLUT_SAVINGS_CATALOG_ID,
    REVOLUT_SAVINGS_DECODER,
    REVOLUT_SAVINGS_DECODER_NAME,
    REVOLUT_SAVINGS_DECODER_VERSION,
    REVOLUT_SAVINGS_FIXTURES,
    decode_revolut,
    decode_revolut_savings,
    detect_revolut,
    detect_revolut_savings,
)


def _public_registry() -> DecoderRegistry:
    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)
    for spec in PUBLIC_INSTITUTION_DECODERS:
        reg.register(spec)
    return reg


def test_revolut_decoder_specs_metadata_and_fixture_counts() -> None:
    assert REVOLUT_DECODER.name == REVOLUT_DECODER_NAME == "revolut"
    assert REVOLUT_DECODER.version == REVOLUT_DECODER_VERSION == 1
    assert REVOLUT_DECODER.catalog_ids == (REVOLUT_CATALOG_ID,) == ("revolut/current-csv",)
    assert REVOLUT_DECODER.source_kind == "export"
    assert len(REVOLUT_FIXTURES) >= 2

    assert REVOLUT_SAVINGS_DECODER.name == REVOLUT_SAVINGS_DECODER_NAME == "revolut-savings"
    assert REVOLUT_SAVINGS_DECODER.version == REVOLUT_SAVINGS_DECODER_VERSION == 3
    assert REVOLUT_SAVINGS_DECODER.catalog_ids == (REVOLUT_SAVINGS_CATALOG_ID,) == (
        "revolut/savings-csv",
    )
    assert REVOLUT_SAVINGS_DECODER.source_kind == "export"
    assert len(REVOLUT_SAVINGS_FIXTURES) >= 2


@pytest.mark.parametrize(
    "spec",
    (REVOLUT_DECODER, REVOLUT_SAVINGS_DECODER),
    ids=lambda s: s.name,
)
def test_revolut_golden_fixtures_detect_and_decode_exact_match(spec) -> None:
    assert spec.detect is not None
    for fx in spec.fixtures:
        assert spec.detect(fx.data, fx.facts) is True, f"{spec.name}:{fx.name} did not detect"
        actual = spec.decode(fx.data, fx.facts, fx.hints)
        assert actual == fx.expected, f"{spec.name}:{fx.name} output mismatch"


def test_public_registry_detect_exclusivity_across_all_public_decoders() -> None:
    reg = _public_registry()
    for spec in (DEMO_DECODER, *PUBLIC_INSTITUTION_DECODERS):
        assert spec.fixtures, f"{spec.name} missing fixtures"
        for fx in spec.fixtures:
            outcome, matched = reg.detect(fx.data, dict(fx.facts))
            assert outcome == "matched", f"{spec.name}:{fx.name} -> {outcome} ({[m.name for m in matched]})"
            assert matched == [spec]

    for junk in (
        b"",
        b"date,description,amount\n2026-01-01,Test,10.00\n",
        b"\xff\xfe\x00\x00",
        b"<html><body><table><tr><td>hello</td></tr></table></body></html>",
    ):
        outcome, matched = reg.detect(junk, {})
        assert outcome == "none"
        assert matched == []

    default_reg = build_default_registry()
    for spec in PUBLIC_INSTITUTION_DECODERS:
        assert default_reg.get(spec.name) == spec


def test_revolut_states_multicurrency_and_timestamps() -> None:
    raw = (
        b"Type,Product,Started Date,Completed Date,Description,Amount,Fee,Currency,State,Balance\n"
        b"CARD_PAYMENT,Current,2026-05-01 08:00:00+02:00,2026-05-01 08:01:00+02:00,Bakery,-5.00,0.00,EUR,COMPLETED,95.00\n"
        b"CARD_PAYMENT,Current,2026-05-02 09:00:00,,Declined 1,-1.00,0.00,EUR,DECLINED,95.00\n"
        b"CARD_PAYMENT,Current,2026-05-02 09:05:00,,Declined 2,-1.00,0.00,EUR,RECUSADA,95.00\n"
        b"CARD_PAYMENT,Current,2026-05-02 09:10:00,,Failed 1,-1.00,0.00,EUR,FAILED,95.00\n"
        b"CARD_PAYMENT,Current,2026-05-02 09:15:00,,Failed 2,-1.00,0.00,EUR,FALHADA,95.00\n"
        b"TRANSFER,Current,2026-05-03 10:00:00,2026-05-03 10:00:00,Reverted,-20.00,0.00,USD,REVERTED,100.00\n"
        b"CARD_PAYMENT,Current,2026-05-04 11:00:00,,Pendente,-3.00,0.25,USD,PENDENTE,\n"
    )
    assert detect_revolut(raw, {}) is True
    out = decode_revolut(raw, {}, {})
    assert out["catalog_id"] == REVOLUT_CATALOG_ID
    assert [a["ref"] for a in out["accounts"]] == ["current-eur", "current-usd"]
    assert len(out["entries"]) == 3
    assert out["entries"][0]["timestamp"] == "2026-05-01 08:00:00+02:00"
    assert out["entries"][1]["status"] == "reversed"
    assert out["entries"][2]["status"] == "pending"
    assert out["entries"][2]["amount"] == "-3.25"
    assert out["entries"][2]["fee"] == "0.25"
    assert out["entries"][2]["running_balance"] is None


def test_revolut_rejects_unknown_state_and_missing_headers() -> None:
    bad_state = (
        b"Started Date,Completed Date,Description,Amount,Fee,Currency,State,Balance\n"
        b"2026-05-01 10:00:00,2026-05-01 10:00:00,Test,-1.00,0.00,EUR,MYSTERY,99.00\n"
    )
    with pytest.raises(ValueError, match="unknown Revolut state"):
        decode_revolut(bad_state, {}, {})

    bad_hdr = b"Started Date,Description,Amount\n2026-05-01,Test,-1.00\n"
    assert detect_revolut(bad_hdr, {}) is False
    with pytest.raises(ValueError, match="missing required"):
        decode_revolut(bad_hdr, {}, {})


def test_revolut_savings_non_continuing_pockets_and_hints_override() -> None:
    # Same currency, but second section balance does NOT chain from first -> eur-2
    raw = (
        "Date,Description,Money in,Money out,Balance\n"
        "10 Jun 2026,Deposit,€1000.00,,€1000.00\n"
        "Date,Description,Money in,Money out,Balance\n"
        "12 Jun 2026,Deposit,€500.00,,€500.00\n"
    ).encode()
    out = decode_revolut_savings(raw, {}, {})
    assert [a["ref"] for a in out["accounts"]] == ["savings-eur-1", "savings-eur-2"]
    assert [a["section"] for a in out["accounts"]] == ["eur-1", "eur-2"]

    # Date going backwards does NOT continue even if balance happened to match
    backwards = (
        "Date,Description,Money in,Money out,Balance\n"
        "20 Jun 2026,Deposit,€100.00,,€100.00\n"
        "Date,Description,Money in,Money out,Balance\n"
        "15 Jun 2026,Deposit,€50.00,,€150.00\n"
    ).encode()
    out_back = decode_revolut_savings(backwards, {}, {})
    assert [a["ref"] for a in out_back["accounts"]] == ["savings-eur-1", "savings-eur-2"]

    # Explicit hints["sections"] override
    out_hint = decode_revolut_savings(raw, {}, {"sections": ["eur-a", "eur-b"]})
    assert [a["ref"] for a in out_hint["accounts"]] == ["savings-eur-a", "savings-eur-b"]
    assert [a["section"] for a in out_hint["accounts"]] == ["eur-a", "eur-b"]

    # Wrong length hints["sections"] raises
    with pytest.raises(ValueError, match="2 sections, 1 named"):
        decode_revolut_savings(raw, {}, {"sections": ["eur-1"]})


def test_revolut_savings_does_not_apply_skip_from_policy() -> None:
    raw = (
        "Date,Description,Money in,Money out,Balance\n"
        "10 Apr 2026,Deposit,€100.00,,€100.00\n"
        "20 Apr 2026,Interest,€0.50,,€100.50\n"
    ).encode()
    out = decode_revolut_savings(
        raw,
        {},
        {"skip_from": {"savings-eur-1": "2026-04-15"}},
    )
    assert len(out["entries"]) == 2
    assert out["notes"] == []


def test_revolut_savings_rejects_missing_header() -> None:
    bad = b"Date,Description,Amount\n10 Apr 2026,Test,10.00\n"
    assert detect_revolut_savings(bad, {}) is False
    with pytest.raises(ValueError, match="missing required header"):
        decode_revolut_savings(bad, {}, {})


def test_revolut_savings_does_not_merge_after_zero_balance_pocket() -> None:
    csv_bytes = (
        "Date,Description,Money in,Money out,Balance\n"
        "10 Jun 2026,Close pocket,,€100.00,€0.00\n"
        "Date,Description,Money in,Money out,Balance\n"
        "15 Jun 2026,Open new pocket,€500.00,,€500.00\n"
    ).encode()
    out = decode_revolut_savings(csv_bytes, {}, {})
    assert [a["ref"] for a in out["accounts"]] == ["savings-eur-1", "savings-eur-2"]
