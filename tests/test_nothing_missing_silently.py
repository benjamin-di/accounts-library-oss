"""Text or matches left out are always announced, so "not found" can be trusted."""

from __future__ import annotations

import io
from pathlib import Path

import openpyxl
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject
from starlette.testclient import TestClient

from accounts_library import extractors
from accounts_library.cli import create_app
from accounts_library.demo import build_minimal_digital_pdf
from accounts_library.extractors import MAX_COLS, TRUNCATION_MARKER, extract_pdf_text_fallback
from accounts_library.store import LibraryStore

WIDE = [f"v{i}" for i in range(MAX_COLS + 1)]
FITS = [*WIDE[:MAX_COLS], "", " "]


def _csv(row: list[str]) -> str:
    return extractors._extract_csv(("a,b\n" + ",".join(row) + "\n").encode(), "x.csv")[0].markdown


def _html(row: list[str]) -> str:
    cells = "".join(f"<td>{c}</td>" for c in row)
    return extractors._extract_html_table(f"<table><tr>{cells}</tr></table>".encode(), "x.html")[0].markdown


def _xlsx(row: list[str]) -> str:
    book = openpyxl.Workbook()
    book.active.append(["a", "b"])
    book.active.append(row)
    buf = io.BytesIO()
    book.save(buf)
    return extractors._extract_xlsx(buf.getvalue(), "x.xlsx")[0].markdown


def test_columns_past_the_limit_are_announced() -> None:
    for extract in (_csv, _html, _xlsx):
        assert TRUNCATION_MARKER in extract(WIDE), extract.__name__
        assert TRUNCATION_MARKER not in extract(FITS), f"{extract.__name__}: blank cells are nothing to announce"
    records = [{name: "1"} for name in WIDE]
    assert TRUNCATION_MARKER in extractors._records_to_gfm(records)
    assert TRUNCATION_MARKER not in extractors._records_to_gfm(records[:MAX_COLS])


def _pdf_with_second_page(*, scanned: bool) -> bytes:
    writer = PdfWriter(clone_from=io.BytesIO(build_minimal_digital_pdf(["Opening balance 100"])))
    page = writer.add_blank_page(200, 200)
    if scanned:
        image = DecodedStreamObject()
        image.set_data(b"\x00")
        for key, value in (("Width", 1), ("Height", 1), ("BitsPerComponent", 8)):
            image[NameObject(f"/{key}")] = NumberObject(value)
        image[NameObject("/Type")] = NameObject("/XObject")
        image[NameObject("/Subtype")] = NameObject("/Image")
        image[NameObject("/ColorSpace")] = NameObject("/DeviceGray")
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/XObject"): DictionaryObject({NameObject("/Im0"): writer._add_object(image)})}
        )
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_a_scanned_page_in_a_text_pdf_is_announced_and_a_blank_one_is_not() -> None:
    scanned = extract_pdf_text_fallback(_pdf_with_second_page(scanned=True), "x.pdf")
    assert [p.locator for p in scanned] == ["page-1"]
    assert TRUNCATION_MARKER in scanned[0].markdown
    blank = extract_pdf_text_fallback(_pdf_with_second_page(scanned=False), "x.pdf")
    assert TRUNCATION_MARKER not in blank[0].markdown


def test_web_search_says_when_there_are_more_matches(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path, external_extractor_configured=False)
    for i in range(4):
        store.ingest_bytes(
            f"Date,Text\n2026-01-0{i + 1},needle {i}\n".encode(), filename=f"f{i}.csv", account_id="unmapped:x",
            owner_scope="private", uploaded_by="alice", provider="x", channel="upload",
        )
    app = create_app(tmp_path, auth_mode="single-user", local_user="alice", worker_enabled=False)
    with TestClient(app) as client:
        for limit, shown, more in ((3, 3, True), (4, 4, False)):
            body = client.get("/api/search", params={"q": "needle", "limit": limit}).json()
            assert (len(body["hits"]), body["has_more"]) == (shown, more)


def test_a_long_export_is_searchable_to_its_last_row(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path, external_extractor_configured=False)
    rows = "".join(f"2026-01-01,row {i} with some text to fill the line\n" for i in range(20_000))
    doc, _ = store.ingest_bytes(
        f"Date,Text\n{rows}2026-01-31,lastneedle\n".encode(), filename="long.csv", account_id="unmapped:x",
        owner_scope="private", uploaded_by="alice", provider="x", channel="upload",
    )
    assert [h.document_id for h in store.search("alice", "lastneedle")] == [doc.document_id]
    assert not any(TRUNCATION_MARKER in s.markdown for s in store.get_document_sections("alice", doc.document_id))


def test_documents_cut_under_an_old_limit_can_be_read_again(tmp_path: Path, monkeypatch) -> None:
    store = LibraryStore(tmp_path, external_extractor_configured=True)

    def add(name: str, data: bytes) -> str:
        return store.ingest_bytes(
            data, filename=name, account_id="unmapped:x", owner_scope="private", uploaded_by="alice", provider="x",
            channel="upload",
        )[0].document_id

    with monkeypatch.context() as m:
        m.setattr(extractors, "MAX_ROWS", 2)
        cut = add("cut.csv", b"Date,Text\n2026-01-01,a\n2026-01-02,b\n2026-01-03,lateneedle\n")
    whole = add("whole.csv", b"Date,Text\n2026-01-01,whole\n")
    pdf = add("scan.pdf", build_minimal_digital_pdf(["page"]))
    with store._tx() as conn:
        conn.execute(
            "INSERT INTO sections(document_id, ordinal, locator, title, markdown) VALUES (?, 0, 'body', 't', ?)",
            (pdf, f"old text {TRUNCATION_MARKER}"),
        )
        conn.execute("UPDATE jobs SET status = 'done', attempts = 1 WHERE document_id = ?", (pdf,))

    assert store.reread_truncated_documents(dry_run=True) == {"truncated": 2, "reread": 1, "queued": 1}
    assert store.search("alice", "lateneedle") == []
    assert store.reread_truncated_documents() == {"truncated": 2, "reread": 1, "queued": 1}
    assert [h.document_id for h in store.search("alice", "lateneedle")] == [cut]
    with store._read_conn() as conn:
        assert conn.execute("SELECT status, attempts FROM jobs WHERE kind = 'extract' AND document_id = ?", (pdf,)).fetchall()[0][:] == ("pending", 0)
        assert conn.execute("SELECT COUNT(*) FROM sections WHERE document_id = ?", (pdf,)).fetchone()[0] == 1
    assert store.get_document("alice", whole) is not None
