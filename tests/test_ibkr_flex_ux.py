"""Tests for IBKR Flex window classification, readable titles, extractor cleanup, and backfill."""

from __future__ import annotations

import fcntl
import hashlib
from pathlib import Path
from typing import Any

import pytest

from accounts_library.extractors import ExtractedPart, extract_structured
from accounts_library.sources import portfolio_flex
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


def _count_parses(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """The content of every XML document parsed from now on."""
    parsed: list[bytes] = []
    real = portfolio_flex.DefusedET.fromstring

    def counting(data: bytes, *args: Any, **kwargs: Any) -> Any:
        parsed.append(data)
        return real(data, *args, **kwargs)

    monkeypatch.setattr(portfolio_flex.DefusedET, "fromstring", counting)
    return parsed


def test_unchanged_flex_files_are_never_parsed_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed = tmp_path / "feed"
    feed.mkdir()
    for day in range(1, 6):
        (feed / f"2026-11-{day:02d}-ibkr-flex.xml").write_bytes(
            _flex_xml(from_date=f"202611{day:02d}", to_date=f"202611{day:02d}", ending_cash=f"{day}.0")
        )
    source = PortfolioFlexExportSource(feed)
    first = source.pull({})
    assert len(first.items) == 5

    parsed = _count_parses(monkeypatch)
    second = source.pull(first.next_checkpoint)
    assert (second.items, len(second.skipped), parsed) == ((), 5, [])
    assert second.next_checkpoint == first.next_checkpoint

    # One changed and one new file: only those two are parsed.
    changed = feed / "2026-11-03-ibkr-flex.xml"
    changed.write_bytes(_flex_xml(from_date="20261103", to_date="20261103", ending_cash="33.0"))
    added = feed / "2026-11-06-ibkr-flex.xml"
    added.write_bytes(_flex_xml(from_date="20261106", to_date="20261106", ending_cash="6.0"))
    third = source.pull(second.next_checkpoint)
    assert [i.filename for i in third.items] == ["2026-11-03-ibkr-flex.xml", "2026-11-06-ibkr-flex.xml"]
    assert third.items[0].data == changed.read_bytes()
    assert set(parsed) == {changed.read_bytes(), added.read_bytes()}
    assert len(third.skipped) == 4


def test_flex_checkpoint_from_an_older_release_is_completed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feed = tmp_path / "feed"
    feed.mkdir()
    path = feed / "2026-11-27-ibkr-flex.xml"
    path.write_bytes(_flex_xml(from_date="20261101", to_date="20261127", ending_cash="100.0"))
    source = PortfolioFlexExportSource(feed)
    current = source.pull({}).next_checkpoint
    older = {"seen_shas": current["seen_shas"]}

    upgraded = source.pull(older)
    assert upgraded.items == ()
    assert upgraded.next_checkpoint == current

    # A plain hash alone never hides a file the library has not taken in.
    assert len(source.pull({"raw_shas": current["raw_shas"]}).items) == 1

    # The same statement generated again has other bytes: parsed once, not ingested, then remembered.
    path.write_bytes(path.read_bytes().replace(b"20261205;010000", b"20261206;020202"))
    parsed = _count_parses(monkeypatch)
    regenerated = source.pull(current)
    assert regenerated.items == () and parsed
    parsed.clear()
    assert source.pull(regenerated.next_checkpoint).items == () and parsed == []


@pytest.mark.parametrize("change", ["removed", "replaced", "directory swapped for a link"])
def test_new_flex_files_wait_when_the_export_changes_while_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    feed = tmp_path / "feed"
    (feed / "sub").mkdir(parents=True)
    known, first, second = (feed / "sub" / f"2026-11-{day}-ibkr-flex.xml" for day in (26, 27, 28))
    known.write_bytes(_flex_xml(from_date="20261126", to_date="20261126", ending_cash="1.0"))
    source = PortfolioFlexExportSource(feed)
    checkpoint = source.pull({}).next_checkpoint
    for path, day in ((first, 27), (second, 28)):
        path.write_bytes(_flex_xml(from_date=f"202611{day}", to_date=f"202611{day}", ending_cash="1.0"))

    real_list = source._hash_files

    def list_then_change() -> dict[str, str]:
        listed = real_list()
        if change == "removed":
            first.unlink()
        elif change == "replaced":
            first.write_bytes(first.read_bytes().replace(b'cash="1.0"', b'cash="2.0"'))
        else:
            outside = tmp_path / "outside"
            (feed / "sub").rename(outside)
            (outside / first.name).write_bytes(b"<Other/>")
            (feed / "sub").symlink_to(outside)
        return listed

    monkeypatch.setattr(source, "_hash_files", list_then_change)
    batch = source.pull(checkpoint)
    assert batch.items == ()
    assert batch.next_checkpoint == checkpoint

    monkeypatch.setattr(source, "_hash_files", real_list)
    expected = {"removed": [second.name], "replaced": [first.name, second.name]}.get(change, [])
    assert [i.filename for i in source.pull(batch.next_checkpoint).items] == expected


def test_an_older_statement_never_replaces_a_newer_one_when_the_export_generation_changes(tmp_path: Path) -> None:
    feed = tmp_path / "feed"

    def statement(hour: str, cash: str) -> bytes:
        return _flex_xml(from_date="20261101", to_date="20261130", when_generated=f"20261130;{hour}0000", ending_cash=cash)

    for gen, files in {
        "gen-1": {"b.xml": statement("09", "110.0")},
        "gen-2": {"b.xml": statement("18", "200.0"), "c.xml": statement("12", "150.0")},
    }.items():
        (feed / "snapshots" / gen).mkdir(parents=True)
        for name, data in files.items():
            (feed / "snapshots" / gen / name).write_bytes(data)
    (feed / "CURRENT").write_text("gen-1")
    source = PortfolioFlexExportSource(feed)
    real_list, flipped = source._hash_files, []

    def list_then_flip() -> dict[str, str]:
        listed = real_list()
        if not flipped:
            (feed / "CURRENT").write_text("gen-2")
            flipped.append(True)
        return listed

    source._hash_files = list_then_flip  # type: ignore[method-assign]
    store = LibraryStore(tmp_path / "data")
    for _ in range(2):
        SourceRunner(store).run(source)
    with store._read_conn() as conn:
        active = conn.execute(
            """
            SELECT d.source_sha256 FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            """
        ).fetchall()
    assert [r["source_sha256"] for r in active] == [hashlib.sha256(statement("18", "200.0")).hexdigest()]


def test_the_export_lock_is_free_while_flex_files_are_parsed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed = tmp_path / "feed"
    feed.mkdir()
    (feed / "input.lock").write_bytes(b"")
    (feed / "a.xml").write_bytes(_flex_xml(from_date="20261127", to_date="20261127"))
    real = portfolio_flex.DefusedET.fromstring
    held: list[bool] = []

    def parse(data: bytes) -> Any:
        with (feed / "input.lock").open("rb") as fh:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(False)
            except BlockingIOError:
                held.append(True)
        return real(data)

    monkeypatch.setattr(portfolio_flex.DefusedET, "fromstring", parse)
    assert len(PortfolioFlexExportSource(feed).pull({}).items) == 1
    assert held and not any(held)
