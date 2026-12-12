"""Unit tests, golden fixtures, reconciliation, continuity, and detect exclusivity for Deutsche Bank Kontoauszug."""

from __future__ import annotations

from accounts_library import decode_service
from accounts_library.decode_service import proven_periods
from accounts_library.decoders import (
    build_default_registry,
    is_not_applicable_catalog_id,
    is_statement_catalog_id,
    pdf_layout_text,
)
from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS
from accounts_library.decoders.institutions._common import build_synthetic_pdf
from accounts_library.decoders.institutions.deutsche_bank_csv import decode_deutsche_bank_csv
from accounts_library.decoders.institutions.deutsche_bank_kontoauszug import (
    DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID,
    DEUTSCHE_BANK_KONTOAUSZUG_DECODER,
    DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME,
    DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION,
    DEUTSCHE_BANK_KONTOAUSZUG_FIXTURES,
    decode_deutsche_bank_kontoauszug,
    detect_deutsche_bank_kontoauszug,
)
from accounts_library.extraction import continuity, reconcile, validate_extraction
from accounts_library.official_vs_export import compare


def test_kontoauszug_decoder_metadata_and_fixtures() -> None:
    assert (
        DEUTSCHE_BANK_KONTOAUSZUG_DECODER.name
        == DEUTSCHE_BANK_KONTOAUSZUG_DECODER_NAME
        == "deutsche-bank-kontoauszug"
    )
    assert (
        DEUTSCHE_BANK_KONTOAUSZUG_DECODER.version
        == DEUTSCHE_BANK_KONTOAUSZUG_DECODER_VERSION
        == 1
    )
    assert (
        DEUTSCHE_BANK_KONTOAUSZUG_DECODER.catalog_ids
        == (DEUTSCHE_BANK_KONTOAUSZUG_CATALOG_ID,)
        == ("deutsche-bank/postbox_kontoauszug",)
    )
    assert DEUTSCHE_BANK_KONTOAUSZUG_DECODER.source_kind == "official"
    assert len(DEUTSCHE_BANK_KONTOAUSZUG_FIXTURES) >= 3
    assert DEUTSCHE_BANK_KONTOAUSZUG_DECODER in PUBLIC_INSTITUTION_DECODERS


def test_kontoauszug_golden_fixtures_reconcile_and_detect_exclusivity() -> None:
    reg = build_default_registry()
    for fx in DEUTSCHE_BANK_KONTOAUSZUG_FIXTURES:
        assert fx.data.startswith(b"%PDF-")
        extracted_text = pdf_layout_text(fx.data)
        assert extracted_text.strip()

        status, matched = reg.detect(fx.data, fx.facts)
        assert status == "matched", f"{fx.name}: expected matched, got {status} ({matched})"
        assert matched == [DEUTSCHE_BANK_KONTOAUSZUG_DECODER]

        actual = DEUTSCHE_BANK_KONTOAUSZUG_DECODER.decode(fx.data, fx.facts, fx.hints)
        assert validate_extraction(actual) == actual
        assert actual == fx.expected

        rec = reconcile(actual)
        assert len(rec) == 1
        assert rec[0]["ok"] is True


def test_kontoauszug_detect_rejects_other_deutsche_bank_pdfs() -> None:
    kontoabschluss = build_synthetic_pdf(
        [
            [
                "Deutsche Bank AG",
                "Kontoabschluss",
                "Kontoinhaber: Alex Example",
                "Seite  IBAN  BIC (SWIFT)  Währung  Abrechnungszeitraum",
                "1/2    DE00 0000 0000 0000 0000 01  TESTDEFFXXX  EUR  3. Quartal 2026",
                "Kontosaldo per 30.09.2026",
                "EUR + 138,97",
            ]
        ]
    )
    assert detect_deutsche_bank_kontoauszug(kontoabschluss, {}) is False

    kontostandsmitteilung = build_synthetic_pdf(
        [
            [
                "Deutsche Bank AG",
                "Kontostandsmitteilung: Konto-Nr. 100 1234567 01",
                "Kontostand per 31.12.2025: + 0,00 USD",
            ]
        ]
    )
    assert detect_deutsche_bank_kontoauszug(kontostandsmitteilung, {}) is False

    finanzuebersicht = build_synthetic_pdf(
        [
            [
                "14/05/2026, 09:15 Finanzübersicht | Deutsche Bank",
                "05.05.2026",
                "SEPA-Lastschrift",
                "-10,00 EUR",
            ]
        ]
    )
    assert detect_deutsche_bank_kontoauszug(finanzuebersicht, {}) is False

    for bad in (b"not a pdf", b"%PDF-1.4\ncorrupted\n"):
        assert detect_deutsche_bank_kontoauszug(bad, {}) is False


def test_kontoauszug_continuity_and_compare_against_csv() -> None:
    stmt_june = build_synthetic_pdf(
        [
            [
                "Deutsche Bank AG",
                "Kontoauszug vom 01.06.2026 bis 30.06.2026",
                "Kontoinhaber: Alex Example",
                "Auszug   Seite  von  IBAN                             Alter Saldo per 31.05.2026",
                "6        1      1    DE00 0000 0000 0000 0000 01      EUR                    + 100,00",
                "Buchung  Valuta  Vorgang                                              Soll      Haben",
                "15.06.   15.06.  SEPA Lastschrifteinzug von                         - 25,00",
                "2026     2026    Acme Utilities GmbH",
                "Filialnummer  Kontonummer                                    Neuer Saldo",
                "100           1234567 00",
                "                                                             EUR             + 75,00",
            ]
        ],
        positioned=True,
    )
    stmt_july = build_synthetic_pdf(
        [
            [
                "Deutsche Bank AG",
                "Kontoauszug vom 01.07.2026 bis 31.07.2026",
                "Kontoinhaber: Alex Example",
                "Auszug   Seite  von  IBAN                             Alter Saldo per 30.06.2026",
                "7        1      1    DE00 0000 0000 0000 0000 01      EUR                     + 75,00",
                "Buchung  Valuta  Vorgang                                              Soll      Haben",
                "10.07.   10.07.  SEPA Überweisung von                                         + 50,00",
                "2026     2026    Sam Example",
                "Filialnummer  Kontonummer                                    Neuer Saldo",
                "100           1234567 00",
                "                                                             EUR            + 125,00",
            ]
        ],
        positioned=True,
    )
    ext_june = decode_deutsche_bank_kontoauszug(stmt_june, {}, {})
    ext_july = decode_deutsche_bank_kontoauszug(stmt_july, {}, {})

    cont = continuity([ext_june, ext_july])
    assert len(cont) == 1
    assert cont[0]["ok"] is True

    synth_iban = "".join(("DE", "00", "0000", "0000", "0000", "0000", "01"))
    csv_bytes = (
        "\ufeffUmsätze\r\n"
        "Konto;Filial-/Kontonummer;IBAN;Währung\r\n"
        f"AktivKonto;100 1234567 00;{synth_iban};EUR\r\n"
        "\r\n"
        "1.6.2026 - 31.7.2026\r\n"
        "Letzter Kontostand;;;;100,00;EUR\r\n"
        "Buchungstag;Wert;Umsatzart;Begünstigter / Auftraggeber;Verwendungszweck;"
        "IBAN / Kontonummer;BIC;Kundenreferenz;Mandatsreferenz;Gläubiger ID;"
        "Fremde Gebühren;Betrag;Abweichender Empfänger;Anzahl der Aufträge;"
        "Anzahl der Schecks;Soll;Haben;Währung\r\n"
        "10.7.2026;10.7.2026;SEPA Überweisung;Sam Example;Transfer;;;;;;;"
        "50,00;;;;;50,00;EUR\r\n"
        "15.6.2026;15.6.2026;SEPA Lastschrift;Acme Utilities GmbH;Bill;;;;;;;"
        "-25,00;;;;-25,00;;EUR\r\n"
        "Kontostand;31.7.2026;;;125,00;EUR\r\n"
    ).encode()
    ext_csv = decode_deutsche_bank_csv(csv_bytes, {}, {})

    assert compare(ext_june, [ext_csv]) == []
    assert compare(ext_july, [ext_csv]) == []


def test_kontoauszug_same_day_alter_saldo_proves_month(monkeypatch) -> None:
    stmt_may = build_synthetic_pdf(
        [
            [
                "Deutsche Bank AG",
                "Kontoauszug vom 01.05.2026 bis 29.05.2026",
                "Kontoinhaber: Alex Example",
                "Auszug   Seite  von  IBAN                             Alter Saldo per 30.04.2026",
                "5        1      1    DE00 0000 0000 0000 0000 01      EUR                    + 100,00",
                "Buchung  Valuta  Vorgang                                              Soll      Haben",
                "15.05.   15.05.  SEPA Lastschrifteinzug von                         - 10,00",
                "2026     2026    Acme Utilities GmbH",
                "Filialnummer  Kontonummer                                    Neuer Saldo",
                "100           1234567 00",
                "                                                             EUR             + 90,00",
            ]
        ],
        positioned=True,
    )
    stmt_june = build_synthetic_pdf(
        [
            [
                "Deutsche Bank AG",
                "Kontoauszug vom 30.05.2026 bis 30.06.2026",
                "Kontoinhaber: Alex Example",
                "Auszug   Seite  von  IBAN                             Alter Saldo per 29.05.2026",
                "6        1      1    DE00 0000 0000 0000 0000 01      EUR                     + 90,00",
                "Buchung  Valuta  Vorgang                                              Soll      Haben",
                "15.06.   15.06.  SEPA Überweisung von                                         + 10,00",
                "2026     2026    Sam Example",
                "Filialnummer  Kontonummer                                    Neuer Saldo",
                "100           1234567 00",
                "                                                             EUR            + 100,00",
            ]
        ],
        positioned=True,
    )
    exts = [
        decode_deutsche_bank_kontoauszug(stmt_may, {}, {}),
        decode_deutsche_bank_kontoauszug(stmt_june, {}, {}),
    ]
    monkeypatch.setattr(
        decode_service, "account_promoted_extractions", lambda *_a, **_kw: exts
    )
    assert proven_periods(object(), "deutsche-bank-current") == {"": {"2026-06"}}


def test_deutsche_bank_non_statement_catalog_ids_are_not_applicable() -> None:
    for cid in (
        "deutsche-bank/postbox_kontoabrechnung",
        "deutsche-bank/postbox_kontostandsmitteilung",
        "deutsche-bank/postbox_depot_reports",
    ):
        assert is_not_applicable_catalog_id(cid, category="statement", artifact_family="estatement") is True
        assert is_statement_catalog_id(cid, category="statement", artifact_family="estatement") is False

    assert (
        is_not_applicable_catalog_id(
            "deutsche-bank/postbox_kontoauszug", category="statement", artifact_family="estatement"
        )
        is False
    )
    assert (
        is_statement_catalog_id(
            "deutsche-bank/postbox_kontoauszug", category="statement", artifact_family="estatement"
        )
        is True
    )
