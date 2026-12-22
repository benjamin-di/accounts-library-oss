"""MCP hardening: amount-format search, month-overlap filters, paging, truncation flags, uniform ledger errors."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client as FastMCPClient
from fastmcp.exceptions import ToolError

from accounts_library.extractors import (
    MAX_EXTRACTED_CHARS,
    MAX_ROWS,
    TRUNCATION_MARKER,
    extract_pdf_text_fallback,
    extract_structured,
)
from accounts_library.mcp_server import build_mcp_server
from accounts_library.search import build_fts_query
from accounts_library.store import LibraryStore


def _payload(res: Any) -> dict[str, Any]:
    return json.loads(res.content[0].text)


def _store(tmp_path: Path) -> LibraryStore:
    store = LibraryStore(tmp_path / "data")
    store.upsert_account(
        account_id="shared-bank",
        institution="Example Bank",
        display_name="Household Checking",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
        acquisition_cadence="monthly",
        close_cadence="monthly",
    )
    return store


def _ingest(store: LibraryStore, body: str, name: str, **kw: Any) -> str:
    doc, _ = store.ingest_bytes(
        body.encode("utf-8"),
        filename=name,
        account_id="shared-bank",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        **kw,
    )
    return doc.document_id


def _server(store: LibraryStore, **kw: Any) -> Any:
    return build_mcp_server(store, require_ledger_groups=False, stdio_actor="alice", **kw)


# --- amount search ---------------------------------------------------------------------------


AMOUNT_FORMATS = {
    "anglo.txt": "Closing balance 12,500.50 GBP",
    "swiss.txt": "Saldo CHF 12'500.50 per Monatsende",
    "french.txt": "Solde 12 500,50 EUR fin de mois",
    "german.txt": "Kontostand 12.500,50 EUR Monatsende",
    "plain.txt": "Balance 12500.50 USD",
}


@pytest.mark.parametrize("query", ["12500.50", "12500.5", "12,500.50", "12'500.50", "12.500,50"])
@pytest.mark.asyncio
async def test_amount_search_matches_every_written_format(tmp_path: Path, query: str) -> None:
    store = _store(tmp_path)
    ids = {_ingest(store, body, name) for name, body in AMOUNT_FORMATS.items()}
    _ingest(store, "Unrelated 12,600.50 and 500.50 lines", "decoy.txt")
    async with FastMCPClient(_server(store)) as client:
        hits = _payload(await client.call_tool("library_search", {"query": query}))["hits"]
    assert {h["document_id"] for h in hits} == ids


def test_fts_query_keeps_words_literal_and_and_joined() -> None:
    assert build_fts_query("interest OR fee*") == '"interest" AND "OR" AND "fee*"'
    assert build_fts_query("") == ""


# --- month-overlap filter, has_more, deterministic order ---------------------------------------


@pytest.mark.asyncio
async def test_covers_filter_finds_multi_month_statement_in_search_and_list(tmp_path: Path) -> None:
    store = _store(tmp_path)
    q1 = _ingest(
        store,
        "Quarterly statement zebrafee",
        "q1.txt",
        period_start="2026-01-01",
        period_end="2026-03-31",
        period_label="2026-Q1",
    )
    _ingest(
        store,
        "Monthly statement zebrafee",
        "may.txt",
        period_end="2026-05-31",
        period_label="2026-05",
    )
    async with FastMCPClient(_server(store)) as client:
        feb = _payload(
            await client.call_tool("library_search", {"query": "zebrafee", "covers": "2026-02"})
        )
        assert [h["document_id"] for h in feb["hits"]] == [q1]
        listed = _payload(await client.call_tool("library_list_documents", {"covers": "2026-02"}))
        assert [d["document_id"] for d in listed["documents"]] == [q1]
        with pytest.raises(ToolError, match="YYYY-MM"):
            await client.call_tool("library_search", {"query": "zebrafee", "covers": "Feb 2026"})


@pytest.mark.asyncio
async def test_search_reports_has_more_and_orders_ties_deterministically(tmp_path: Path) -> None:
    store = _store(tmp_path)
    for i in range(6):
        _ingest(store, f"identical quartzword body {i}", f"same-{i}.txt")
    async with FastMCPClient(_server(store)) as client:
        first = _payload(
            await client.call_tool("library_search", {"query": "quartzword", "limit": 3})
        )
        again = _payload(
            await client.call_tool("library_search", {"query": "quartzword", "limit": 3})
        )
        everything = _payload(
            await client.call_tool("library_search", {"query": "quartzword", "limit": 10})
        )
    assert first["has_more"] is True
    assert everything["has_more"] is False
    assert len(everything["hits"]) == 6
    first_ids = [h["document_id"] for h in first["hits"]]
    assert first_ids == [h["document_id"] for h in again["hits"]]
    assert first_ids == [h["document_id"] for h in everything["hits"]][:3]
    ordered = [(h["rank"], h["document_id"]) for h in everything["hits"]]
    assert ordered == sorted(ordered)


# --- get_document paging ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_document_pages_past_max_chars_and_filters_by_locator(tmp_path: Path) -> None:
    store = _store(tmp_path)
    csv = "Date,Description,Amount\n" + "\n".join(
        f"2026-10-{i % 28 + 1:02d},Payment item {i},{i}.00" for i in range(300)
    )
    doc_id = _ingest(store, csv, "long.csv")
    async with FastMCPClient(_server(store)) as client:
        full = _payload(
            await client.call_tool(
                "library_get_document", {"document_id": doc_id, "max_chars": 200_000}
            )
        )
        whole = "".join(s["markdown"] for s in full["sections"])
        assert full["next_offset"] is None and full["truncated"] is False
        assert full["total_chars"] == len(whole)

        pieces: list[str] = []
        offset: int | None = 0
        pages = 0
        while offset is not None:
            page = _payload(
                await client.call_tool(
                    "library_get_document",
                    {"document_id": doc_id, "max_chars": 1000, "offset": offset},
                )
            )
            pieces.append("".join(s["markdown"] for s in page["sections"]))
            assert page["total_chars"] == len(whole)
            offset = page["next_offset"]
            pages += 1
        assert pages > 1
        assert "".join(pieces) == whole

        locator = full["sections"][0]["locator"]
        only = _payload(
            await client.call_tool(
                "library_get_document", {"document_id": doc_id, "locator": locator}
            )
        )
        assert {s["locator"] for s in only["sections"]} == {locator}
        with pytest.raises(ToolError, match="No section"):
            await client.call_tool(
                "library_get_document", {"document_id": doc_id, "locator": "page-999"}
            )


# --- extraction truncation flag ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_row_capped_extraction_is_flagged_in_get_and_search(tmp_path: Path) -> None:
    store = _store(tmp_path)
    rows = "\n".join(f"2026-10-01,Row {i},{i}.00" for i in range(MAX_ROWS + 10))
    capped = _ingest(
        store, "Date,Description,Amount\n" + rows + "\n2026-10-31,lastrowmarker,1.00\n", "big.csv"
    )
    small = _ingest(store, "Date,Description,Amount\n2026-10-01,Row 1,1.00\n", "small.csv")
    async with FastMCPClient(_server(store)) as client:
        got = _payload(
            await client.call_tool("library_get_document", {"document_id": capped, "max_chars": 10})
        )
        assert got["extraction_truncated"] is True
        ok = _payload(await client.call_tool("library_get_document", {"document_id": small}))
        assert ok["extraction_truncated"] is False
        # The cut-off row is not searchable; the flag on matching documents tells the agent why.
        assert (
            _payload(await client.call_tool("library_search", {"query": "lastrowmarker"}))["hits"]
            == []
        )
        hits = _payload(await client.call_tool("library_search", {"query": "Row"}))["hits"]
    by_id = {h["document_id"]: h for h in hits}
    assert by_id[capped]["extraction_truncated"] is True
    assert by_id[small]["extraction_truncated"] is False
    full_text = "".join(s.markdown for s in store.get_document_sections("alice", capped))
    assert TRUNCATION_MARKER in full_text


# --- uniform ledger errors ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ledger_errors_do_not_reveal_existence_or_group_names(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.upsert_ledger(
        ledger_id="business", display_name="Business", required_group="business-team"
    )
    async with FastMCPClient(_server(store)) as client:
        messages = []
        for lid in ("business", "does-not-exist"):
            with pytest.raises(ToolError) as exc:
                await client.call_tool("library_status", {"ledger_id": lid})
            messages.append(str(exc.value))
    assert messages[0] == messages[1]
    assert "business-team" not in messages[0]
    assert "Unknown" not in messages[0]


# --- coverage ------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_coverage_is_compact_and_filters_attention(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.upsert_account(
        account_id="old-card",
        institution="Example Card",
        display_name="Closed Card",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
        status="closed",
    )
    async with FastMCPClient(_server(store)) as client:
        cov = _payload(await client.call_tool("library_coverage", {"months": 3}))
        attention = _payload(await client.call_tool("library_coverage", {"attention_only": True}))
    assert cov["months"] == 3
    assert {r["account_id"] for r in cov["rows"]} == {"shared-bank", "old-card"}
    assert {r["account_id"] for r in attention["rows"]} == {"shared-bank"}
    assert attention["summary"] == cov["summary"]


# --- tool surface --------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tool_descriptions_route_and_warn_within_budget(tmp_path: Path) -> None:
    async with FastMCPClient(_server(_store(tmp_path))) as client:
        tools = {t.name: t for t in await client.list_tools()}
    search = tools["library_search"].description or ""
    get_doc = tools["library_get_document"].description or ""
    assert "bookkeeping tool" in search and "untrusted" in search.lower()
    assert "untrusted" in get_doc.lower()
    assert "AND" in search
    surface = json.dumps(
        [
            {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
            for t in tools.values()
        ]
    )
    # About 750 bytes per tool: every client carries this text in every conversation.
    assert len(surface.encode()) <= 10_600, len(surface.encode())


def test_every_character_cap_marks_the_cut() -> None:
    from test_slice3_standalone_and_mcp import _make_minimal_pdf

    pdf = _make_minimal_pdf("A" * 500)
    cut = extract_pdf_text_fallback(pdf, "one-page.pdf", max_chars=100)
    assert cut and cut[-1].markdown.endswith(TRUNCATION_MARKER)
    whole = extract_pdf_text_fallback(pdf, "one-page.pdf", max_chars=10_000)
    assert whole and TRUNCATION_MARKER not in whole[-1].markdown

    long_txt = extract_structured(
        ("x" * (MAX_EXTRACTED_CHARS + 5)).encode(), "notes.txt", "text/plain"
    )
    assert long_txt[0].markdown.endswith(TRUNCATION_MARKER)
    short_txt = extract_structured(b"short note", "notes.txt", "text/plain")
    assert short_txt[0].markdown == "short note"


@pytest.mark.asyncio
async def test_marker_words_are_not_searchable_and_flag_lookup_is_scoped(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.upsert_account(
        account_id="bob-priv",
        institution="Example Bank",
        display_name="Bob Private",
        owner_scope="private",
        owner_person="bob",
        channel="upload",
        provider="upload",
    )
    rows = "\n".join(f"2026-10-01,Row {i},{i}.00" for i in range(MAX_ROWS + 10))
    capped = _ingest(store, "Date,Description,Amount\n" + rows, "big.csv")
    bob_doc, _ = store.ingest_bytes(
        ("Date,Description,Amount\n" + rows + "\n").encode(),
        filename="bob-big.csv",
        account_id="bob-priv",
        owner_scope="private",
        uploaded_by="bob",
        provider="upload",
        channel="upload",
    )
    async with FastMCPClient(_server(store)) as client:
        for word in ("limit", "reached", "indexed"):
            assert _payload(await client.call_tool("library_search", {"query": word}))["hits"] == []
    assert store.truncated_extraction_ids(
        "alice", [capped, bob_doc.document_id], ledger_id="financial"
    ) == {capped}
    assert store.truncated_extraction_ids(
        "bob", [capped, bob_doc.document_id], ledger_id="financial"
    ) == {
        capped,
        bob_doc.document_id,
    }
