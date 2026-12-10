"""Tests for IBKR Flex window classification, readable titles, extractor cleanup, and backfill."""

from __future__ import annotations

from pathlib import Path

from accounts_library.extractors import ExtractedPart, extract_structured
from accounts_library.sources.base import SourceRunner
from accounts_library.sources.portfolio_flex import (
    PortfolioFlexExportSource,
    classify_flex_window,
    format_flex_title,
)
from accounts_library.store import LibraryStore


def _flex_xml(
    *,
    account_id: str = "U0000001",
    query_name: str = "Portfolio Accounting",
    from_date: str,
    to_date: str,
    period: str = "",
    when_generated: str = "20261205;010000",
    ending_cash: str = "-123456.78901234",
) -> bytes:
    return (
        f'<FlexQueryResponse queryName="{query_name}" type="AF">'
        f'<FlexStatements count="1">'
        f'<FlexStatement accountId="{account_id}" fromDate="{from_date}" toDate="{to_date}" '
        f'period="{period}" whenGenerated="{when_generated}">'
        f'<EquitySummaryInBase>'
        f'<EquitySummaryByReportDateInBase accountId="{account_id}" currency="EUR" '
        f'reportDate="{to_date}" cash="{ending_cash}" />'
        f'</EquitySummaryInBase>'
        f'<FIFOPerformanceSummaryInBase>'
        f'<FIFOPerformanceSummaryUnderlying symbol="VWCE" total="100.123456" />'
        f'</FIFOPerformanceSummaryInBase>'
        f'<StmtFunds>'
        f'<StatementOfFundsLine activityDescription="Dividend" amount="42.50" />'
        f'</StmtFunds>'
        f'</FlexStatement></FlexStatements></FlexQueryResponse>'
    ).encode()


def test_classify_flex_window_and_titles() -> None:
    assert classify_flex_window("2026-12-04", "2026-12-04") == ("daily", "Daily")
    assert classify_flex_window("2026-12-01", "2026-12-04") == ("monthly", "MTD")
    assert classify_flex_window("2026-11-01", "2026-11-30") == ("monthly", "Monthly")
    assert classify_flex_window("2026-01-01", "2026-12-04") == ("ytd", "YTD")
    assert classify_flex_window("2026-01-01", "2026-01-15") == ("monthly", "MTD")
    assert classify_flex_window("2026-01-01", "2026-01-31") == ("monthly", "Monthly")
    assert classify_flex_window("2026-01-01", "2026-02-05") == ("ytd", "YTD")
    assert classify_flex_window("2026-09-10", "2026-09-20") == ("range", "Period")
    assert classify_flex_window("2026-01-01", "2026-11-30", "YTD") == ("YTD", "YTD")

    assert format_flex_title("2026-12-04", "2026-12-04") == "IBKR Flex Daily"
    assert format_flex_title("2026-12-01", "2026-12-04") == "IBKR Flex MTD"
    assert format_flex_title("2026-11-01", "2026-11-30") == "IBKR Flex Monthly"
    assert format_flex_title("2026-01-01", "2026-12-04") == "IBKR Flex YTD"


def test_ibkr_flex_extractor_summary_and_toc_preserve_numeric_precision() -> None:
    xml = _flex_xml(from_date="20261201", to_date="20261204", period="", ending_cash="-123456.78901234")
    parts = extract_structured(xml, "2026-12-04-ibkr-flex-deadbeef00000001.xml", "application/xml")
    by_loc = {p.locator: p for p in parts}

    assert by_loc["summary"].title == "Statement Summary"
    summary_md = by_loc["summary"].markdown
    assert "| Account | U0000001 |" in summary_md
    assert "| Query | Portfolio Accounting |" in summary_md
    assert "| Window | MTD |" in summary_md
    assert "| From | 2026-12-01 |" in summary_md
    assert "| To | 2026-12-04 |" in summary_md
    assert "| period |" not in summary_md.lower()

    assert by_loc["equity-summary-in-base"].title == "Equity Summary (Base)"
    assert by_loc["fifoperformance-summary-in-base"].title == "FIFO Performance (Base)"
    assert by_loc["stmt-funds"].title == "Statement of Funds"
    # Raw numeric audit precision must stay intact in extracted markdown.
    assert "-123456.78901234" in by_loc["equity-summary-in-base"].markdown


def test_portfolio_flex_source_titles_artifact_ids_and_supersession(tmp_path: Path) -> None:
    feed = tmp_path / "feed"
    feed.mkdir()
    store = LibraryStore(tmp_path / "data")
    src = PortfolioFlexExportSource(feed)

    # Day 1: MTD (Nov 27), YTD (Nov 27), Daily (Nov 27)
    (feed / "2026-11-27-ibkr-flex-1111111111111111.xml").write_bytes(
        _flex_xml(from_date="20261101", to_date="20261127", ending_cash="100.0")
    )
    (feed / "2026-11-27-ibkr-flex-2222222222222222.xml").write_bytes(
        _flex_xml(from_date="20260101", to_date="20261127", ending_cash="100.0")
    )
    (feed / "2026-11-27-ibkr-flex-3333333333333333.xml").write_bytes(
        _flex_xml(from_date="20261127", to_date="20261127", ending_cash="100.0")
    )
    SourceRunner(store).run(src)

    # Day 2: Monthly close (Nov 30), YTD (Nov 30), Daily (Nov 30)
    (feed / "2026-11-30-ibkr-flex-4444444444444444.xml").write_bytes(
        _flex_xml(from_date="20261101", to_date="20261130", ending_cash="200.0")
    )
    (feed / "2026-11-30-ibkr-flex-5555555555555555.xml").write_bytes(
        _flex_xml(from_date="20260101", to_date="20261130", ending_cash="200.0")
    )
    (feed / "2026-11-30-ibkr-flex-6666666666666666.xml").write_bytes(
        _flex_xml(from_date="20261130", to_date="20261130", ending_cash="200.0")
    )
    SourceRunner(store).run(src)

    with store._read_conn() as conn:
        rows = conn.execute(
            """
            SELECT d.title, d.period_start, d.period_end, b.is_active
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id
            WHERE d.account_id = 'ibkr'
            ORDER BY d.period_end, d.period_start
            """
        ).fetchall()

    active_rows = {(r["title"], r["period_start"], r["period_end"]) for r in rows if r["is_active"] == 1}
    inactive_rows = {(r["title"], r["period_start"], r["period_end"]) for r in rows if r["is_active"] == 0}

    assert active_rows == {
        ("IBKR Flex Daily", "2026-11-27", "2026-11-27"),
        ("IBKR Flex Monthly", "2026-11-01", "2026-11-30"),
        ("IBKR Flex YTD", "2026-01-01", "2026-11-30"),
        ("IBKR Flex Daily", "2026-11-30", "2026-11-30"),
    }
    assert inactive_rows == {
        ("IBKR Flex MTD", "2026-11-01", "2026-11-27"),
        ("IBKR Flex YTD", "2026-01-01", "2026-11-27"),
    }


def test_maintenance_backfill_repairs_historical_ibkr_flex_idempotently(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "data")

    # Simulate legacy pre-8c51623 IBKR rows: fabricated YYYY-MM-01 period_start,
    # missing artifact_id/rel, opaque hash titles, raw XML section titles.
    legacy_specs = [
        ("2026-12-03-ibkr-flex-aaaaaaaaaaaaaaaa.xml", "20260101", "20261203", "10.0"),
        ("2026-12-04-ibkr-flex-bbbbbbbbbbbbbbbb.xml", "20260101", "20261204", "20.0"),
        ("2026-12-03-ibkr-flex-cccccccccccccccc.xml", "20261201", "20261203", "10.0"),
        ("2026-12-04-ibkr-flex-dddddddddddddddd.xml", "20261201", "20261204", "20.0"),
        ("2026-12-04-ibkr-flex-eeeeeeeeeeeeeeee.xml", "20261204", "20261204", "20.0"),
    ]
    doc_ids: list[str] = []
    for fname, fd, td, cash in legacy_specs:
        raw = _flex_xml(from_date=fd, to_date=td, ending_cash=cash)
        doc, _ = store.ingest_bytes(
            raw,
            filename=fname,
            account_id="ibkr",
            owner_scope="ledger",
            uploaded_by="collector:portfolio_flex_export",
            provider="ibkr",
            channel="portfolio_flex_export",
            artifact_family="broker_report",
            period_start="2026-12-01",
            period_end=f"{td[:4]}-{td[4:6]}-{td[6:8]}",
            period_label="2026-12",
            provenance={"source": "portfolio_flex_export", "rel_path": fname},
            source_allowed_scopes=("ledger",),
        )
        doc_ids.append(doc.document_id)
        # Overwrite sections with legacy raw titles to verify in-place section repair.
        store.store_extracted_sections(
            doc.document_id,
            [
                ExtractedPart(
                    locator="summary",
                    title=f"{fname} — Statement Summary",
                    markdown="| Field | Value |\n| --- | --- |\n| accountId | U0000001 |\n| period |  |",
                ),
                ExtractedPart(
                    locator="equity-summary-in-base",
                    title="EquitySummaryInBase",
                    markdown="| cash |\n| --- |\n| 10.0 |",
                ),
            ],
        )

    res1 = store.maintenance_backfill()
    assert res1["flex_docs_repaired"] == 5
    assert res1["flex_docs_superseded"] == 2

    # Second run must be a strict no-op.
    res2 = store.maintenance_backfill()
    assert res2["flex_docs_repaired"] == 0
    assert res2["flex_docs_superseded"] == 0

    with store._read_conn() as conn:
        active = conn.execute(
            """
            SELECT d.title, d.period_start, d.period_end
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id
            WHERE d.account_id = 'ibkr' AND b.is_active = 1
            """
        ).fetchall()
        secs = conn.execute(
            "SELECT locator, title, markdown FROM sections WHERE document_id = ? ORDER BY ordinal",
            (doc_ids[1],),
        ).fetchall()

    assert {(r["title"], r["period_start"], r["period_end"]) for r in active} == {
        ("IBKR Flex YTD", "2026-01-01", "2026-12-04"),
        ("IBKR Flex MTD", "2026-12-01", "2026-12-04"),
        ("IBKR Flex Daily", "2026-12-04", "2026-12-04"),
    }
    sec_by_loc = {s["locator"]: s for s in secs}
    assert sec_by_loc["summary"]["title"] == "Statement Summary"
    assert "| Window | YTD |" in sec_by_loc["summary"]["markdown"]
    assert "| From | 2026-01-01 |" in sec_by_loc["summary"]["markdown"]
    assert sec_by_loc["equity-summary-in-base"]["title"] == "Equity Summary (Base)"
