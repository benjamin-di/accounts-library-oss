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
    assert (spec.name, spec.version, spec.source_kind) == ("revolut-statement-pdf", 4, "official")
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
    assert (fx_leg["original_amount"], fx_leg["original_currency"]) == ("-54.95", "USD")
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


def test_two_current_blocks_of_one_currency_that_do_not_join_fail_closed():
    first = [_r("", (70, "EUR Statement")), _r("", (70, "Revolut Bank")),
             _r(" Account (Current Account)", (40, "€10.00"), (58, "€0.00"), (72, "€0.00"), (86, "€10.00")),
             "Account transactions from November 1, 2026 to November 15, 2026"]
    second = [_r("", (70, "EUR Statement")), _r("", (70, "Revolut Bank")),
              _r(" Account (Current Account)", (40, "€12.00"), (58, "€0.00"), (72, "€0.00"), (86, "€12.00")),
              "Account transactions from November 16, 2026 to November 30, 2026"]
    with pytest.raises(ValueError, match="do not join"):
        _decode([first, second])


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


def test_en_inline_card_fx_outflow_and_refund_extract_signed_amount_rate_and_card_last4():
    pages = [[
        _r("", (70, "EUR Statement")),
        _r("", (70, "Revolut Bank")),
        _r("SYNTHETIC HOLDER", (60, f"IBAN {_SYNTHETIC_IBAN}")),
        "Balance summary",
        _r(" Product", (40, "Opening balance"), (58, "Money out"), (72, "Money in"), (86, "Closing balance")),
        _r(" Account (Current Account)", (40, "€2,000.00"), (58, "€1,300.00"), (72, "€25.00"), (86, "€725.00")),
        "Account transactions from November 1, 2026 to November 30, 2026",
        _r(" Date", (20, "Description"), (58, "Money out"), (72, "Money in"), (86, "Balance")),
        _r(" Nov 4, 2026", (20, "Synthetic Alpine Shop"), (58, "€100.00"), (86, "€1,900.00")),
        _r("", (20, "Revolut Rate €1.00 = 0.9512 CHF (ECB rate* €1.00 = 0.9510 CHF)    95.12 CHF")),
        _r("", (20, "Card: 400000******1234")),
        _r(" Nov 8, 2026", (20, "Synthetic Pacific Travel"), (58, "€1,200.00"), (86, "€700.00")),
        _r("", (20, "Revolut Rate €1.00 = 1500.25 KRW (ECB rate* €1.00 = 1505 KRW)    1,800,300.00 KRW")),
        _r(" Nov 12, 2026", (20, "Synthetic Alpine Refund"), (72, "€25.00"), (86, "€725.00")),
        _r("", (20, "Revolut Rate €1.00 = 0.0006 BTC (ECB rate* €1.00 = 0.0006 BTC)    23.75 CHF")),
        _r("", (20, "Card: 400000******1234")),
    ]]
    e = _decode(pages)
    assert [r["ok"] for r in reconcile(e)] == [True]
    out_chf, out_krw, ref_chf = e["entries"]
    assert (out_chf["amount"], out_chf["original_amount"], out_chf["original_currency"], out_chf["fx_rate"]) == (
        "-100.00", "-95.12", "CHF", "0.9512")
    assert out_chf["meta"] == {"card_last4": "1234"}
    assert (out_krw["amount"], out_krw["original_amount"], out_krw["original_currency"], out_krw["fx_rate"]) == (
        "-1200.00", "-1800300.00", "KRW", "1500.25")
    assert out_krw["meta"] == {}
    assert (ref_chf["amount"], ref_chf["original_amount"], ref_chf["original_currency"], ref_chf["fx_rate"]) == (
        "25.00", "23.75", "CHF", "0.0006")
    assert ref_chf["meta"] == {"card_last4": "1234"}


def test_en_fee_subline_and_foreign_amount():
    pages = [[
        _r("", (70, "EUR Statement")),
        _r("", (70, "Revolut Bank")),
        _r("SYNTHETIC HOLDER", (60, f"IBAN {_SYNTHETIC_IBAN}")),
        "Balance summary",
        _r(" Product", (40, "Opening balance"), (58, "Money out"), (72, "Money in"), (86, "Closing balance")),
        _r(" Account (Current Account)", (40, "€3,000.00"), (58, "€1,210.00"), (72, "€0.00"), (86, "€1,790.00")),
        "Account transactions from November 1, 2026 to November 30, 2026",
        _r(" Date", (20, "Description"), (58, "Money out"), (72, "Money in"), (86, "Balance")),
        _r(" Nov 10, 2026", (20, "Exchanged to CHF"), (58, "€1,005.00"), (86, "€1,995.00")),
        _r("", (20, "Revolut Rate €1.00 = 0.95 CHF (ECB rate* €1.00 = 0.95 CHF)    950.00 CHF")),
        _r("", (20, "Fee: €5.00    €1,000.00")),
        _r(" Nov 15, 2026", (20, "Synthetic Wire"), (58, "€105.00"), (86, "€1,890.00")),
        _r("", (20, "Fee: €5.00 €100.00")),
        _r(" Nov 18, 2026", (20, "Synthetic Foreign Wire"), (58, "€100.00"), (86, "€1,790.00")),
        _r("", (20, "Fee: €2.00 110.00 USD")),
    ]]
    e = _decode(pages)
    assert [r["ok"] for r in reconcile(e)] == [True]
    fx_row, wire_row, foreign_wire = e["entries"]
    assert (fx_row["amount"], fx_row["fee"], fx_row["original_amount"], fx_row["original_currency"], fx_row["fx_rate"]) == (
        "-1005.00", "5.00", "-950.00", "CHF", "0.95")
    assert (wire_row["amount"], wire_row["fee"], wire_row["original_amount"], wire_row["original_currency"]) == (
        "-105.00", "5.00", None, "")
    assert (foreign_wire["amount"], foreign_wire["fee"], foreign_wire["original_amount"], foreign_wire["original_currency"]) == (
        "-100.00", "2.00", "-110.00", "USD")


def test_pt_lt_uab_and_sucursal_migration_join_dates_fx_fees_and_card():
    lt_iban = "".join(("XX", "00", "LTEX", "00000000000001"))
    pt_iban = "".join(("XX", "00", "PTEX", "00000000000002"))
    page1 = [
        _r("", (70, "Extrato de EUR")),
        _r("", (70, "Revolut Bank UAB")),
        _r("SYNTHETIC HOLDER", (55, f"IBAN {lt_iban}")),
        "Resumo de saldo",
        _r(" Produto", (34, "Saldo inicial"), (52, "Dinheiro retirado"), (72, "Dinheiro recebido"), (92, "Saldo final")),
        _r(" Conta (Conta Corrente)", (34, "5\u00a0000,00€"), (52, "101,50€"), (72, "0,00€"), (92, "4\u00a0898,50€")),
        "Operações da conta de 1 de novembro de 2026 a 15 de novembro de 2026",
        _r(" Data", (16, "Descrição"), (52, "Dinheiro retirado"), (72, "Dinheiro recebido"), (92, "Saldo")),
        _r(" 10/11/2026", (16, "Synthetic Cafe"), (52, "101,50€"), (92, "4 898,50€")),
        _r("", (16, "Taxa Revolut 1,00€ = 1,0842$ (taxa ECB *")),
        _r("", (16, "1,00€ = 1,0850$) 110,00$")),
        _r("", (16, "Comissão: 1,40€")),
        _r("", (16, "IS: 0,10€")),
        _r("", (16, "Cartão: 400000******5678")),
        _r("", (16, "Para: Synthetic Cafe")),
        "Revertido de 1 de novembro de 2026 para 15 de novembro de 2026",
        _r(" Data de início", (20, "Descrição"), (52, "Dinheiro retirado"), (72, "Dinheiro recebido")),
        _r(" 12/11/2026", (20, "Synthetic Reverted Out"), (52, "10,00€")),
        _r(" 13/11/2026", (20, "Synthetic Reverted In"), (72, "15,00€")),
        "Página 1 de 2",
        "Gerado a 01/12/2026",
    ]
    page2 = [
        _r("", (70, "Extrato de EUR")),
        _r("", (60, "Revolut Bank UAB Sucursal em Portugal")),
        _r("SYNTHETIC HOLDER", (55, f"IBAN {pt_iban}")),
        "Resumo de saldo",
        _r(" Produto", (34, "Saldo inicial"), (48, "Dinheiro retirado"), (64, "Dinheiro recebido"), (82, "Saldo final")),
        _r(" Conta (Conta Corrente)", (34, "4 898,50€"), (48, "50,00€"), (64, "0,00€"), (82, "4 848,50€")),
        "Operações da conta de 16 de novembro de 2026 a 30 de novembro de 2026",
        " Data",
        _r(" Lançamento", (14, "Data-Valor"), (28, "Descrição"), (80, "Dinheiro retirado"), (100, "Dinheiro recebido"), (120, "Saldo contabilístico")),
        _r(" 20/11/2026", (14, "21/11/2026"), (28, "Synthetic Shop made 10 rue 75001 - 12 rue 75002"), (80, "50,00€"), (120, "4 848,50€")),
        _r("", (28, "Taxa Revolut 1,00€ = 1 600,5025 KRW (taxa ECB * 1,00€ = 1 605,00 KRW)    80 025,00 KRW")),
        _r("", (28, "Cartão: 400000******5678")),
        "Página  de 2 2",
        "© 2026 Revolut Bank UAB",
    ]
    pdf = build_synthetic_pdf([page1, page2], positioned=True)
    assert detect_revolut_statement_pdf(pdf, {}) is True
    e = decode_revolut_statement_pdf(pdf, {}, {})
    assert e["period"] == {"start": "2026-11-01", "end": "2026-11-30"}
    assert [(a["ref"], a["iban"]) for a in e["accounts"]] == [("current-eur", pt_iban)]
    assert [(b["kind"], b["amount"]) for b in e["balances"]] == [("opening", "5000.00"), ("closing", "4848.50")]
    assert [r["ok"] for r in reconcile(e)] == [True]

    booked = [x for x in e["entries"] if x["status"] == "booked"]
    reversed_rows = [x for x in e["entries"] if x["status"] == "reversed"]
    assert len(booked) == 2
    assert [(r["description"], r["amount"]) for r in reversed_rows] == [
        ("Synthetic Reverted Out", "-10.00"),
        ("Synthetic Reverted In", "15.00"),
    ]

    lt_row, pt_row = booked
    assert (lt_row["date"], lt_row["booking_date"], lt_row["transaction_date"]) == ("2026-11-10", "2026-11-10", "")
    assert (lt_row["amount"], lt_row["fee"], lt_row["original_amount"], lt_row["original_currency"], lt_row["fx_rate"]) == (
        "-101.50", "1.50", "-110.00", "USD", "1.0842")
    assert lt_row["counterparty"] == "Synthetic Cafe"
    assert lt_row["meta"] == {"card_last4": "5678"}

    assert (pt_row["date"], pt_row["booking_date"], pt_row["transaction_date"]) == ("2026-11-21", "2026-11-21", "2026-11-20")
    assert (pt_row["amount"], pt_row["running_balance"], pt_row["fx_rate"], pt_row["original_amount"], pt_row["original_currency"]) == (
        "-50.00", "4848.50", "1600.5025", "-80025.00", "KRW")
    assert pt_row["meta"] == {"card_last4": "5678"}


def test_pt_single_space_columns_inline_rate_pending_and_counterparty():
    page = [
        _r("", (70, "Extrato de EUR")),
        _r("", (60, "Revolut Bank UAB Sucursal em Portugal")),
        "Período: 01/12/2026 para 31/12/2026",
        _r(" Conta (Conta Corrente)", (34, "1.000,00€"), (52, "100,00€"), (72, "50,00€"), (92, "950,00€")),
        "Pendente de 1 de dezembro de 2026 a 31 de dezembro de 2026",
        _r(" Data", (14, "Data-Valor"), (28, "Descrição"), (56, "Dinheiro retirado"), (76, "Dinheiro recebido")),
        _r(" 30/12/2026 30/12/2026 Synthetic Pending", (56, "12,00€")),
        "Operações da conta de 1 de dezembro de 2026 a 31 de dezembro de 2026",
        _r(" Data Lançamento", (22, "Data-Valor"), (36, "Descrição"), (56, "Dinheiro retirado"), (76, "Dinheiro recebido"), (96, "Saldo contabilístico")),
        " 05/12/2026 06/12/2026 Synthetic Alpine 100,00€ 900,00€",
        _r("", (22, "Taxa Revolut 1,00€ = 0,95 CHF (taxa ECB * 1,00€ = 0,95 CHF)    95,00 CHF")),
        " 10/12/2026 10/12/2026 Transferência recebida 50,00€ 950,00€",
        _r("", (22, "De: Synthetic Sender")),
    ]
    e = _decode([page])
    assert e["period"] == {"start": "2026-12-01", "end": "2026-12-31"}
    assert [r["ok"] for r in reconcile(e)] == [True]
    booked = [x for x in e["entries"] if x["status"] == "booked"]
    pending = [x for x in e["entries"] if x["status"] == "pending"]
    assert len(pending) == 1
    assert (pending[0]["amount"], pending[0]["date"], pending[0]["transaction_date"]) == ("-12.00", "2026-12-30", "2026-12-30")
    fx_row, in_row = booked
    assert (fx_row["date"], fx_row["transaction_date"], fx_row["amount"]) == ("2026-12-06", "2026-12-05", "-100.00")
    assert (fx_row["original_amount"], fx_row["original_currency"], fx_row["fx_rate"]) == ("-95.00", "CHF", "0.95")
    assert (in_row["amount"], in_row["counterparty"]) == ("50.00", "Synthetic Sender")


def test_pt_single_space_wrapped_ecb_rate_lines_and_no_false_rhs():
    page = [
        _r("", (70, "Extrato de EUR")),
        _r("", (60, "Revolut Bank UAB Sucursal em Portugal")),
        "Período: 01/12/2026 a 31/12/2026",
        _r(" Conta (Conta Corrente)", (34, "1.000,00€"), (52, "300,00€"), (72, "0,00€"), (92, "700,00€")),
        "Operações da conta de 1 de dezembro de 2026 a 31 de dezembro de 2026",
        _r(" Data Lançamento", (22, "Data-Valor"), (36, "Descrição"), (56, "Dinheiro retirado"), (76, "Dinheiro recebido"), (96, "Saldo contabilístico")),
        _r(" 02/12/2026 02/12/2026 Synthetic UK Shop", (56, "60,00€"), (96, "940,00€")),
        _r("", (22, "Taxa Revolut 1,00€ = 0,85£ (taxa ECB * 51,00£")),
        _r("", (22, "1,00€ = 0,85£)")),
        _r(" 03/12/2026 03/12/2026 Synthetic HK Shop", (56, "200,00€"), (96, "740,00€")),
        _r("", (22, "Taxa Revolut 1,00€ = 9,00 HKD (taxa ECB 1 800,00 HKD")),
        _r("", (22, "* 1,00€ = 9,00 HKD)")),
        _r(" 04/12/2026 04/12/2026 Synthetic Unwrapped", (56, "40,00€"), (96, "700,00€")),
        _r("", (22, "Taxa Revolut 1,00€ = 0,85£ (taxa ECB* 1,00€ = 0,85£")),
        _r("", (22, ")")),
        _r(" 05/12/2026 05/12/2026 Synthetic Domestic", (56, "10,00€"), (96, "690,00€")),
        _r("", (22, "Payment (Branch 1) 10001 USA")),
    ]
    # Update summary to include the 10,00€ domestic row
    page[3] = _r(" Conta (Conta Corrente)", (34, "1.000,00€"), (52, "310,00€"), (72, "0,00€"), (92, "690,00€"))
    e = _decode([page])
    assert [r["ok"] for r in reconcile(e)] == [True]
    uk, hk, unwrapped, domestic = e["entries"]
    assert (uk["original_amount"], uk["original_currency"], uk["fx_rate"]) == ("-51.00", "GBP", "0.85")
    assert (hk["original_amount"], hk["original_currency"], hk["fx_rate"]) == ("-1800.00", "HKD", "9.00")
    assert (unwrapped["original_amount"], unwrapped["original_currency"], unwrapped["fx_rate"]) == (None, "", "0.85")
    assert (domestic["original_amount"], domestic["original_currency"], domestic["fx_rate"]) == (None, "", None)


def test_zero_decimal_foreign_currencies_en_and_pt():
    en_page = [
        _r("", (70, "EUR Statement")),
        "Generated on 31 Dec 2026",
        "Account (Current Account)   €2,000.00   €1,500.00   €0.00   €500.00",
        "Account transactions from 1 Dec 2026 to 31 Dec 2026",
        _r(" Date", (18, "Description"), (52, "Money out"), (72, "Money in"), (92, "Balance")),
        _r(" 05 Dec 2026", (18, "Synthetic Tokyo"), (52, "€500.00"), (92, "€1,500.00")),
        _r("", (18, "Revolut Rate €1.00 = ¥180 (ECB rate* €1.00 = ¥180)   ¥90,000")),
        _r(" 06 Dec 2026", (18, "Synthetic KRW"), (52, "€20.00"), (92, "€1,480.00")),
        _r("", (18, "Revolut Rate €1.00 = 1,650 KRW (ECB rate* €1.00 = 1,650 KRW)   33,000 KRW")),
        _r(" 07 Dec 2026", (18, "Synthetic Big KRW"), (52, "€970.00"), (92, "€510.00")),
        _r("", (18, "Revolut Rate €1.00 = 1,600 KRW (ECB rate* €1.00 = 1,600 KRW)   1,552,000 KRW")),
        _r(" 08 Dec 2026", (18, "Synthetic Small HUF"), (52, "€10.00"), (92, "€500.00")),
        _r("", (18, "Revolut Rate €1.00 = 400 HUF (ECB rate* €1.00 = 400 HUF)   4,000 HUF")),
    ]
    e_en = _decode([en_page])
    assert [r["ok"] for r in reconcile(e_en)] == [True]
    assert [(x["original_amount"], x["original_currency"]) for x in e_en["entries"]] == [
        ("-90000", "JPY"),
        ("-33000", "KRW"),
        ("-1552000", "KRW"),
        ("-4000", "HUF"),
    ]

    # Non-WinAnsi currency symbols (e.g., ₩, ₹, ฿) cannot be encoded in synthetic Type1 PDFs; verify parser directly.
    from decimal import Decimal

    from accounts_library.decoders.institutions.revolut_statement_pdf import (
        _TRAILING_MONEY_RE,
        _fx_money,
    )
    for line, expected in [
        ("Revolut Rate €1.00 = 1,600 KRW (ECB rate* €1.00 = 1,600 KRW)   ₩16,000", (Decimal("16000"), "KRW")),
        ("Revolut Rate €1.00 = ₹90 (ECB rate* €1.00 = ₹90)   ₹5,000", (Decimal("5000"), "INR")),
        ("Revolut Rate €1.00 = ฿36 (ECB rate* €1.00 = ฿36)   ฿1,200.50", (Decimal("1200.50"), "THB")),
        ("Taxa Revolut 1,00€ = 1 600 KRW (taxa ECB *   16 000₩", (Decimal("16000"), "KRW")),
        ("Taxa Revolut 1,00€ = 90₹ (taxa ECB *   5 000₹", (Decimal("5000"), "INR")),
        ("Taxa Revolut 1,00€ = 36฿ (taxa ECB *   1 200,50฿", (Decimal("1200.50"), "THB")),
    ]:
        m = _TRAILING_MONEY_RE.search(line)
        assert m is not None
        assert _fx_money(m.group("money")) == expected

    pt_page = [
        _r("", (70, "Extrato de EUR")),
        _r("", (60, "Revolut Bank UAB Sucursal em Portugal")),
        "Período: 01/12/2026 a 31/12/2026",
        _r(" Conta (Conta Corrente)", (34, "2.000,00€"), (52, "1.125,00€"), (72, "0,00€"), (92, "875,00€")),
        "Operações da conta de 1 de dezembro de 2026 a 31 de dezembro de 2026",
        _r(" Data Lançamento", (22, "Data-Valor"), (36, "Descrição"), (56, "Dinheiro retirado"), (76, "Dinheiro recebido"), (96, "Saldo contabilístico")),
        _r(" 05/12/2026 05/12/2026 Synthetic Small JPY", (56, "5,00€"), (96, "1.995,00€")),
        _r("", (22, "Taxa Revolut 1,00€ = 180¥ (taxa ECB *   900¥")),
        _r(" 06/12/2026 06/12/2026 Synthetic Space JPY", (56, "120,00€"), (96, "1.875,00€")),
        _r("", (22, "Taxa Revolut 1,00€ = 180¥ (taxa ECB *   21 600¥")),
        _r(" 07/12/2026 07/12/2026 Synthetic Dot KRW", (56, "1.000,00€"), (96, "875,00€")),
        _r("", (22, "Taxa Revolut 1,00€ = 1.600 KRW (taxa ECB *   1.600.000 KRW")),
    ]
    e_pt = _decode([pt_page])
    assert [r["ok"] for r in reconcile(e_pt)] == [True]
    assert [(x["original_amount"], x["original_currency"]) for x in e_pt["entries"]] == [
        ("-900", "JPY"),
        ("-21600", "JPY"),
        ("-1600000", "KRW"),
    ]
