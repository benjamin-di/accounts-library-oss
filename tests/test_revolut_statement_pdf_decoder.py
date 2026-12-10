"""Tests for the public Revolut statement PDF decoder (`revolut-statement-pdf`)."""

from __future__ import annotations

import pytest

from accounts_library.decoders import build_default_registry
from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS
from accounts_library.decoders.institutions._common import build_synthetic_pdf
from accounts_library.decoders.institutions.revolut_statement_pdf import (
    _CURRENT_FIXTURE_PAGES,
    _SAVINGS_FIXTURE_PAGES,
    _SYNTHETIC_IBAN,
    REVOLUT_STATEMENT_PDF_DECODER,
    REVOLUT_STATEMENT_PDF_FIXTURES,
    _r,
    decode_revolut_statement_pdf,
    detect_revolut_statement_pdf,
)
from accounts_library.extraction import reconcile


def _decode(pages):
    return decode_revolut_statement_pdf(build_synthetic_pdf(pages, positioned=True), {}, {})


def test_spec_is_one_official_decoder_for_both_statements():
    spec = REVOLUT_STATEMENT_PDF_DECODER
    assert (spec.name, spec.version, spec.source_kind) == ("revolut-statement-pdf", 2, "official")
    assert spec.catalog_ids == ("revolut/current-pdf", "revolut/savings-pdf")
    assert spec in PUBLIC_INSTITUTION_DECODERS


def test_current_statement_rows_take_their_sign_from_the_running_balance():
    fx = REVOLUT_STATEMENT_PDF_FIXTURES[0]
    e = decode_revolut_statement_pdf(fx.data, fx.facts, fx.hints)
    assert e["catalog_id"] == "revolut/current-pdf"
    assert [(a["ref"], a["product"], a["iban"]) for a in e["accounts"]] == [
        ("current-eur", "current", _SYNTHETIC_IBAN)]
    assert [(x["status"], x["amount"], x["running_balance"]) for x in e["entries"]] == [
        ("booked", "-12.00", "88.00"), ("booked", "500.00", "588.00"), ("booked", "-50.00", "538.00"),
        ("reversed", "-9.95", None)]
    fx_leg = e["entries"][2]
    assert (fx_leg["original_amount"], fx_leg["original_currency"]) == ("54.95", "USD")
    assert e["entries"][0]["counterparty"] == "Synthetic News, Amsterdam"
    assert [r["ok"] for r in reconcile(e)] == [True]  # the reverted row never moved the balance


def test_savings_statement_states_each_pocket():
    fx = REVOLUT_STATEMENT_PDF_FIXTURES[1]
    e = decode_revolut_statement_pdf(fx.data, fx.facts, fx.hints)
    assert e["catalog_id"] == "revolut/savings-pdf"
    assert [(a["ref"], a["section"], a["number"]) for a in e["accounts"]] == [("savings-gbp-1", "gbp-1", "")]
    assert [(b["kind"], b["amount"]) for b in e["balances"]] == [("opening", "100.00"), ("closing", "150.20")]
    assert all(r["ok"] for r in reconcile(e))


def test_a_row_that_breaks_the_running_balance_fails_closed():
    pages = [list(p) for p in _CURRENT_FIXTURE_PAGES]
    pages[0][8] = _r(" Nov 3, 2026", (20, "Synthetic News"), (58, "€12.00"), (86, "€89.00"))
    with pytest.raises(ValueError, match="running balance breaks"):
        _decode(pages)


def test_a_row_without_a_description_keeps_its_amount_and_balance():
    pages = [list(p) for p in _CURRENT_FIXTURE_PAGES]
    pages[0][8] = _r(" Nov 3, 2026", (58, "€12.00"), (86, "€88.00"))
    e = _decode(pages)
    assert (e["entries"][0]["description"], e["entries"][0]["amount"]) == ("", "-12.00")


def test_pending_rows_before_the_transactions_are_not_booked():
    pages = [list(p) for p in _CURRENT_FIXTURE_PAGES]
    pages[0][6:6] = ["Pending from November 1, 2026 to November 30, 2026",
                     _r("Start date", (20, "Description"), (58, "Money out"), (72, "Money in")),
                     _r("Nov 30, 2026", (20, "Synthetic Airline"), (58, "€700.00"))]
    e = _decode(pages)
    assert [(x["status"], x["amount"]) for x in e["entries"] if x["status"] != "booked"] == [
        ("pending", "-700.00"), ("reversed", "-9.95")]
    assert all(r["ok"] for r in reconcile(e))


def test_a_migration_month_joins_the_e_money_and_bank_accounts():
    emoney = [_r("", (70, "EUR Statement")), _r("", (70, "Revolut Ltd")),
              _r(" Account (E-Money)", (40, "€100.00"), (58, "€12.00"), (72, "€0.00"), (86, "€88.00")),
              "Account transactions from June 1, 2026 to June 23, 2026",
              _r(" Jun 3, 2026", (20, "Synthetic News"), (58, "€12.00"), (86, "€88.00"))]
    bank = [_r("", (70, "EUR Statement")), _r("", (70, "Revolut Bank")),
            _r(" Account (Current Account)", (40, "€88.00"), (58, "€0.00"), (72, "€10.00"), (86, "€98.00")),
            "Account transactions from June 23, 2026 to June 30, 2026",
            _r(" Jun 25, 2026", (20, "Refund"), (72, "€10.00"), (86, "€98.00"))]
    e = _decode([emoney, bank])
    assert e["period"] == {"start": "2026-06-01", "end": "2026-06-30"}  # spans both accounts' periods
    assert [a["ref"] for a in e["accounts"]] == ["current-eur"]
    assert [(b["kind"], b["amount"]) for b in e["balances"]] == [("opening", "100.00"), ("closing", "98.00")]
    assert all(r["ok"] for r in reconcile(e))
    bank[2] = _r(" Account (Current Account)", (40, "€90.00"), (58, "€0.00"), (72, "€8.00"), (86, "€98.00"))
    with pytest.raises(ValueError, match="do not join"):
        _decode([emoney, bank])


def test_old_savings_dates_read_day_first():
    pages = [list(p) for p in _SAVINGS_FIXTURE_PAGES]
    pages[0][1] = _r("", (60, "Period: 1 Nov 2026 – 1 Dec 2026"))
    pages[0][-2] = _r(" 1 Nov 2026", (18, "Gross Interest"), (62, "£0.20"), (80, "£100.20"))
    e = _decode(pages)
    assert e["period"] == {"start": "2026-11-01", "end": "2026-12-01"}
    assert e["entries"][0]["date"] == "2026-11-01"


def test_detect_takes_only_revolut_statements():
    reg = build_default_registry()
    for fx in REVOLUT_STATEMENT_PDF_FIXTURES:
        assert reg.detect(fx.data, fx.facts) == ("matched", [REVOLUT_STATEMENT_PDF_DECODER])
    for other in reg.latest_specs():
        if other is not REVOLUT_STATEMENT_PDF_DECODER:
            for ofx in other.fixtures:
                assert detect_revolut_statement_pdf(ofx.data, ofx.facts) is False, other.name


def test_a_summary_in_another_currency_than_its_heading_fails_closed():
    pages = [list(p) for p in _CURRENT_FIXTURE_PAGES]
    pages[0][5] = _r(" Account (Current Account)", (40, "$100.00"), (58, "$62.00"), (72, "$500.00"), (86, "$538.00"))
    with pytest.raises(ValueError, match="states USD under a EUR heading"):
        _decode(pages)


def test_savings_pockets_are_named_by_section_not_the_shared_account_number():
    pages = [list(p) for p in _SAVINGS_FIXTURE_PAGES]
    second = [_r(" Opening Balance", (50, "£10.00")), _r(" Total Deposit", (50, "£0.00")),
              _r(" Total Withdrawal", (50, "£0.00")), _r(" Total Interest Paid", (50, "£0.00")),
              _r(" Closing Balance", (50, "£10.00"))]
    pages[0][4:4] = second  # a second GBP pocket stated before the first's rows
    e = _decode(pages)
    assert [(a["ref"], a["section"], a["number"]) for a in e["accounts"]] == [
        ("savings-gbp-1", "gbp-1", ""), ("savings-gbp-2", "gbp-2", "")]


def test_two_current_blocks_of_one_currency_join_only_e_money_to_bank():
    block = [_r("", (70, "EUR Statement")), _r("", (70, "Revolut Bank")),
             _r(" Account (Current Account)", (40, "€10.00"), (58, "€0.00"), (72, "€0.00"), (86, "€10.00")),
             "Account transactions from November 1, 2026 to November 30, 2026"]
    with pytest.raises(ValueError, match="states current-eur twice"):
        _decode([block, list(block)])


def test_old_savings_amounts_carry_the_symbol_after_the_number():
    pages = [[line.replace("£100.00", "100.00£").replace("£150.20", "150.20£").replace("£100.20", "100.20£")
              .replace("£50.00", "50.00£").replace("£0.20", "0.20£").replace("£0.00", "0.00£")
              for line in page] for page in _SAVINGS_FIXTURE_PAGES]
    e = _decode(pages)
    assert [(b["kind"], b["amount"], b["currency"]) for b in e["balances"]] == [
        ("opening", "100.00", "GBP"), ("closing", "150.20", "GBP")]


def test_a_statement_without_a_balance_summary_fails_closed():
    pages = [[line for line in _SAVINGS_FIXTURE_PAGES[0] if "Balance" not in line]]
    with pytest.raises(ValueError, match="states no balance summary"):
        _decode(pages)


def test_fixtures_carry_golden_payloads_the_decoder_reproduces():
    for fx in REVOLUT_STATEMENT_PDF_FIXTURES:
        assert fx.expected is not None
        assert decode_revolut_statement_pdf(fx.data, dict(fx.facts), dict(fx.hints)) == fx.expected
