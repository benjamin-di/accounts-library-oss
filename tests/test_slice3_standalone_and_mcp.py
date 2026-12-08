"""Slice 3 tests: standalone single-user auth, optional oidc extra, local PDF fallback, and MCP stdio/tools."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client as FastMCPClient
from fastmcp.exceptions import ToolError
from starlette.testclient import TestClient

from accounts_library import cli
from accounts_library.cli import create_app, resolve_auth_mode, resolve_local_user
from accounts_library.mcp_server import build_mcp_server
from accounts_library.store import LibraryStore


def _make_minimal_pdf(text: str) -> bytes:
    """Build a minimal valid single-page PDF with an uncompressed text stream."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n"
        ),
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        (
            f"5 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1")
            + stream
            + b"\nendstream endobj\n"
        ),
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    buf.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(buf)


def _minimal_png() -> bytes:
    """Minimal valid 1x1 PNG header bytes."""
    return (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
        b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )


def test_single_user_auth_mode_allows_docker_client_and_default_oidc_stays_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AL_AUTH_MODE", raising=False)
    monkeypatch.delenv("AL_LOCAL_USER", raising=False)
    monkeypatch.delenv("AL_OIDC_ISSUER", raising=False)
    monkeypatch.delenv("AL_OIDC_CLIENT_ID", raising=False)
    monkeypatch.delenv("AL_EXTRACTION_URL", raising=False)

    # 1. Default OIDC mode (unset AL_AUTH_MODE) remains 100% fail-closed (401)
    oidc_app = create_app(tmp_path / "oidc-default")
    with TestClient(oidc_app, client=("198.51.100.10", 50000)) as client:
        assert client.get("/").status_code == 401
        assert client.get("/api/me").status_code == 401
        assert client.post("/api/upload").status_code == 401

    # 2. Explicit AL_AUTH_MODE=single-user works even from a non-loopback bridge IP
    monkeypatch.setenv("AL_AUTH_MODE", "single-user")
    single_app = create_app(tmp_path / "single-user")
    with TestClient(single_app, client=("198.51.100.10", 50000)) as client:
        r_root = client.get("/")
        assert r_root.status_code == 200
        assert "Local" in r_root.text
        assert 'id="user-label-static"' in r_root.text

        r_me = client.get("/api/me")
        assert r_me.status_code == 200
        me = r_me.json()
        assert me["person_id"] == "local"
        assert me["name"] == "Local"
        assert me["oidc_enabled"] is False
        assert me["ledgers"]

        # Create an account and upload a file cleanly in single-user mode
        r_acct = client.post(
            "/api/accounts",
            json={
                "account_id": "bank-checking",
                "institution": "Test Bank",
                "display_name": "Checking",
                "owner_scope": "ledger",
                "provider": "upload",
            },
        )
        assert r_acct.status_code in (200, 201)

        r_up = client.post(
            "/api/upload",
            data={"account_id": "bank-checking", "provider": "upload", "owner_scope": "ledger"},
            files={"file": ("statement_2026-10.csv", b"Date,Amount\n2026-10-31,1234.56\n", "text/csv")},
        )
        assert r_up.status_code in (200, 201)
        assert r_up.json()["document"]["parse_status"] == "indexed"


def test_single_user_validation_non_loopback_warning_and_no_signin_window_import(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert resolve_auth_mode(None) in ("oidc", "single-user")
    with pytest.raises(ValueError, match="Invalid auth mode"):
        resolve_auth_mode("bogus")

    for bad_user in ("ledger", "private", "system", "all", "bad user!", "../root"):
        with pytest.raises(ValueError, match="Invalid actor/person"):
            resolve_local_user(bad_user)

    assert resolve_local_user("alice") == "alice"

    # Blocking signin_window in sys.modules must not break create_app() in single-user mode
    monkeypatch.setitem(sys.modules, "signin_window", None)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "signin_window.oidc", None)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "signin_window.relay", None)  # type: ignore[arg-type]
    monkeypatch.delenv("AL_OIDC_ISSUER", raising=False)
    monkeypatch.delenv("AL_OIDC_CLIENT_ID", raising=False)
    monkeypatch.delenv("AL_FETCH_LOGIN_URL", raising=False)

    app = create_app(tmp_path / "no-sw", auth_mode="single-user", local_user="alice")
    with TestClient(app) as client:
        r_me = client.get("/api/me")
        assert r_me.status_code == 200
        assert r_me.json()["person_id"] == "alice"
        assert r_me.json()["oidc_enabled"] is False

    # Binding single-user mode to 0.0.0.0 emits a loud WARNING
    called: dict[str, Any] = {}

    def _fake_uvicorn_run(app_obj: Any, *, host: str, port: int, **kwargs: Any) -> None:
        called["host"] = host
        called["port"] = port

    monkeypatch.setattr(cli.uvicorn, "run", _fake_uvicorn_run)
    records: list[logging.LogRecord] = []

    class _CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    cli_logger = logging.getLogger("accounts_library.cli")
    handler = _CaptureHandler(level=logging.WARNING)
    cli_logger.addHandler(handler)
    try:
        rc = cli.main(
            [
                "serve",
                "--host",
                "0.0.0.0",
                "--port",
                "8088",
                "--data-dir",
                str(tmp_path / "cli-serve"),
                "--auth-mode",
                "single-user",
                "--local-user",
                "alice",
            ]
        )
    finally:
        cli_logger.removeHandler(handler)
    assert rc == 0
    assert called == {"host": "0.0.0.0", "port": 8088}
    assert any("single-user" in rec.getMessage() and "0.0.0.0" in rec.getMessage() for rec in records)


def test_local_pdf_auto_extraction_when_extraction_url_unset_and_queued_when_set(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AL_EXTRACTION_URL", raising=False)
    monkeypatch.delenv("AL_OIDC_ISSUER", raising=False)
    monkeypatch.delenv("AL_OIDC_CLIENT_ID", raising=False)

    # 1. AL_EXTRACTION_URL unset: digital PDF indexes immediately via pypdf and is searchable via /api/search
    app = create_app(tmp_path / "local-pdf", auth_mode="single-user")
    with TestClient(app) as client:
        client.post(
            "/api/accounts",
            json={
                "account_id": "bank-pdf",
                "institution": "Local Bank",
                "display_name": "PDF Account",
                "owner_scope": "ledger",
                "provider": "upload",
            },
        )
        pdf_bytes = _make_minimal_pdf("Standalone Statement Ending Balance 98765.43 USD")
        r_pdf = client.post(
            "/api/upload",
            data={"account_id": "bank-pdf", "provider": "upload", "owner_scope": "ledger"},
            files={"file": ("statement_2026-11.pdf", pdf_bytes, "application/pdf")},
        )
        assert r_pdf.status_code in (200, 201)
        pdf_doc = r_pdf.json()["document"]
        assert pdf_doc["parse_status"] == "indexed"
        prov = json.loads(pdf_doc["provenance_json"])
        assert prov["extraction_backend"] == "pypdf_text_layer"

        # Immediately searchable via /api/search
        r_search = client.get("/api/search", params={"q": "98765.43"})
        assert r_search.status_code == 200
        hits = r_search.json()["hits"]
        assert any(h["document_id"] == pdf_doc["document_id"] for h in hits)

        # Uploading a PNG image with AL_EXTRACTION_URL unset sets parse_status="stored" (NOT stuck queued)
        r_png = client.post(
            "/api/upload",
            data={"account_id": "bank-pdf", "provider": "upload", "owner_scope": "ledger"},
            files={"file": ("receipt_2026-11.png", _minimal_png(), "image/png")},
        )
        assert r_png.status_code in (200, 201)
        png_doc = r_png.json()["document"]
        assert png_doc["parse_status"] == "stored"

        # Scanned/empty PDF also sets parse_status="stored" (not queued, not parse_error)
        r_empty_pdf = client.post(
            "/api/upload",
            data={"account_id": "bank-pdf", "provider": "upload", "owner_scope": "ledger"},
            files={"file": ("scan_2026-11.pdf", b"%PDF-1.4\n%%EOF\n", "application/pdf")},
        )
        assert r_empty_pdf.status_code in (200, 201)
        assert r_empty_pdf.json()["document"]["parse_status"] == "stored"

    store_local = LibraryStore(tmp_path / "local-pdf")
    with store_local._read_conn() as conn:
        job_count = conn.execute("SELECT COUNT(*) FROM jobs WHERE kind = 'extract'").fetchone()[0]
    assert job_count == 0

    # 2. AL_EXTRACTION_URL set: PDF still queues parse_status="queued" and creates an extract job
    monkeypatch.setenv("AL_EXTRACTION_URL", "http://extractor.example.test:8080")
    store_ext = LibraryStore(tmp_path / "ext-pdf")
    store_ext.upsert_account(
        account_id="bank-ext",
        institution="Ext Bank",
        display_name="Ext Account",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
    )
    queued_doc, created = store_ext.ingest_bytes(
        _make_minimal_pdf("External OCR Statement 5555.00"),
        filename="ext_2026-11.pdf",
        account_id="bank-ext",
        owner_scope="ledger",
        uploaded_by="local",
        provider="upload",
        channel="upload",
    )
    assert created is True
    assert queued_doc.parse_status == "queued"
    with store_ext._read_conn() as conn:
        job_row = conn.execute(
            "SELECT kind, status FROM jobs WHERE document_id = ?",
            (queued_doc.document_id,),
        ).fetchone()
    assert job_row is not None
    assert job_row["kind"] == "extract"
    assert job_row["status"] == "pending"


@pytest.mark.asyncio
async def test_mcp_stdio_get_document_coverage_and_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AL_EXTRACTION_URL", raising=False)
    store = LibraryStore(tmp_path / "mcp-data")
    store.upsert_account(
        account_id="shared-bank",
        institution="Shared Bank",
        display_name="Household Checking",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
        acquisition_cadence="monthly",
        close_cadence="monthly",
    )
    store.upsert_account(
        account_id="alice-priv",
        institution="Alice Bank",
        display_name="Alice Private",
        owner_scope="private",
        owner_person="alice",
        channel="upload",
        provider="upload",
        acquisition_cadence="monthly",
        close_cadence="monthly",
    )
    store.upsert_account(
        account_id="bob-priv",
        institution="Bob Bank",
        display_name="Bob Private",
        owner_scope="private",
        owner_person="bob",
        channel="upload",
        provider="upload",
        acquisition_cadence="monthly",
        close_cadence="monthly",
    )

    long_csv = "Date,Description,Amount\n" + "\n".join(
        f"2026-10-{i:02d},Payment item {i},{100 + i}.00" for i in range(1, 25)
    )
    shared_doc, _ = store.ingest_bytes(
        long_csv.encode("utf-8"),
        filename="shared_2026-10.csv",
        account_id="shared-bank",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        period_label="2026-10",
    )
    bob_doc, _ = store.ingest_bytes(
        b"Date,Secret\n2026-10-31,BOB_PRIVATE_SECRET_999\n",
        filename="bob_2026-10.csv",
        account_id="bob-priv",
        owner_scope="private",
        uploaded_by="bob",
        provider="upload",
        channel="upload",
        period_label="2026-10",
    )

    mcp_alice = build_mcp_server(
        store,
        require_ledger_groups=False,
        stdio_actor="alice",
    )

    async with FastMCPClient(mcp_alice) as client:
        # 1. library_get_document returns metadata + sections and enforces max_chars truncation
        res_full = await client.call_tool("library_get_document", {"document_id": shared_doc.document_id})
        payload_full = json.loads(res_full.content[0].text)
        assert payload_full["document"]["document_id"] == shared_doc.document_id
        assert payload_full["truncated"] is False
        assert len(payload_full["sections"]) >= 1
        assert "Payment item 1" in payload_full["sections"][0]["markdown"]
        assert "raw_bytes" not in payload_full and "bytes" not in payload_full

        res_trunc = await client.call_tool(
            "library_get_document",
            {"document_id": shared_doc.document_id, "max_chars": 40},
        )
        payload_trunc = json.loads(res_trunc.content[0].text)
        assert payload_trunc["truncated"] is True
        total_len = sum(len(s["markdown"]) for s in payload_trunc["sections"])
        assert total_len <= 40

        # 2. Cross-person private doc is refused fail-closed (not-found error)
        with pytest.raises(ToolError, match="Document not found"):
            await client.call_tool("library_get_document", {"document_id": bob_doc.document_id})

        # 3. library_coverage returns only authorized accounts (shared-bank + alice-priv, NEVER bob-priv)
        res_cov = await client.call_tool("library_coverage", {"months": 6})
        cov = json.loads(res_cov.content[0].text)
        assert cov["ledger_id"] == "financial"
        assert cov["months"] == 6
        acct_ids = {row["account_id"] for row in cov["rows"]}
        assert "shared-bank" in acct_ids
        assert "alice-priv" in acct_ids
        assert "bob-priv" not in acct_ids
        assert cov["summary"]["total"] == 2

    # 4. CLI `accounts-library mcp --stdio` parser & wiring (including --groups for multi-ledger access)
    run_calls: list[dict[str, Any]] = []

    def _fake_mcp_run(self: Any, transport: str | None = None, show_banner: bool | None = None, **kwargs: Any) -> None:
        run_calls.append({"transport": transport, "show_banner": show_banner, "name": self.name})

    monkeypatch.setattr("fastmcp.FastMCP.run", _fake_mcp_run)
    rc = cli.main(
        [
            "mcp",
            "--stdio",
            "--data-dir",
            str(tmp_path / "mcp-data"),
            "--user",
            "alice",
            "--ledger",
            "financial",
            "--groups",
            "accounts-library,business-team",
        ]
    )
    assert rc == 0
    assert run_calls == [{"transport": "stdio", "show_banner": False, "name": "accounts-library"}]

    # 5. stdio_groups grants access to a non-default ledger with required_group
    store.upsert_ledger(
        ledger_id="business",
        display_name="Business",
        required_group="business-team",
    )
    store.upsert_account(
        account_id="biz-checking",
        ledger_id="business",
        institution="Biz Bank",
        display_name="Biz Checking",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
    )
    mcp_biz = build_mcp_server(
        store,
        ledger_id="business",
        require_ledger_groups=False,
        stdio_actor="alice",
        stdio_groups=("business-team",),
    )
    async with FastMCPClient(mcp_biz) as client:
        res_biz = await client.call_tool("library_list_accounts", {})
        biz_accounts = json.loads(res_biz.content[0].text)["accounts"]
        assert any(a["account_id"] == "biz-checking" for a in biz_accounts)
