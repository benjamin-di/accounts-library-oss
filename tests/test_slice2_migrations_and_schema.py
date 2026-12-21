"""Slice 2 tests: v4->v5 transactional migration runner, schema hygiene, opaque IDs, and account_class slugs."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

from accounts_library.catalog import AccountsCatalog, AccountSpec, LedgerSpec
from accounts_library.cli import create_app
from accounts_library.cli import main as cli_main
from accounts_library.store import SCHEMA_VERSION, LibraryStore


def _build_v4_fixture_db(db_path: Path) -> None:
    """Create a realistic v4 SQLite DB with legacy constraints, whx1/queued_whx1 rows, and dead tables."""
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '4');

            CREATE TABLE users (
                person_id TEXT PRIMARY KEY,
                sub TEXT NOT NULL DEFAULT '',
                display_name TEXT NOT NULL DEFAULT '',
                last_seen_at TEXT NOT NULL
            );

            CREATE TABLE ledgers (
                ledger_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL DEFAULT '',
                allowed_scopes_json TEXT NOT NULL DEFAULT '["ledger","private","restricted"]',
                required_group TEXT NOT NULL DEFAULT '',
                consumers_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'active',
                updated_at TEXT NOT NULL
            );
            INSERT INTO ledgers VALUES (
                'financial', 'Financial', '["ledger","private","restricted"]', 'accounts-library',
                '[]', 'active', '2026-12-01T00:00:00Z'
            );

            CREATE TABLE cas_blobs (
                sha256 TEXT PRIMARY KEY,
                byte_size INTEGER NOT NULL,
                mime TEXT NOT NULL DEFAULT 'application/octet-stream',
                first_seen_at TEXT NOT NULL
            );
            INSERT INTO cas_blobs VALUES (
                '1111111111111111111111111111111111111111111111111111111111111111',
                25, 'application/pdf', '2026-12-01T00:00:00Z'
            );

            CREATE TABLE ingest_runs (
                run_id TEXT PRIMARY KEY,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                actor TEXT NOT NULL,
                channel TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT '',
                source_root TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'running',
                document_count INTEGER NOT NULL DEFAULT 0,
                details_json TEXT NOT NULL DEFAULT '{}',
                started_at TEXT NOT NULL,
                finished_at TEXT
            );

            CREATE TABLE accounts (
                account_id TEXT PRIMARY KEY,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                institution TEXT NOT NULL,
                display_name TEXT NOT NULL,
                account_class TEXT NOT NULL DEFAULT 'other'
                    CHECK(account_class IN ('cash', 'brokerage', 'credit', 'loan', 'private_fund', 'other')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'closed')),
                opened_on TEXT,
                closed_on TEXT,
                owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
                owner_person TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT '',
                channel TEXT NOT NULL,
                secondary_channel TEXT,
                acquisition_cadence TEXT NOT NULL DEFAULT 'monthly',
                close_cadence TEXT NOT NULL DEFAULT 'monthly',
                lag_months INTEGER NOT NULL DEFAULT 0,
                between_statements TEXT NOT NULL DEFAULT 'carry' CHECK(between_statements IN ('carry', 'require')),
                consumers_json TEXT NOT NULL DEFAULT '[]',
                currency TEXT NOT NULL DEFAULT '',
                provider TEXT NOT NULL DEFAULT '',
                fetch_profile_json TEXT NOT NULL DEFAULT '{}',
                last_synced_at TEXT,
                updated_at TEXT NOT NULL
            );
            INSERT INTO accounts (
                account_id, ledger_id, institution, display_name, account_class, status,
                owner_scope, created_by, channel, provider, updated_at
            ) VALUES (
                'acct-legacy-cash', 'financial', 'Legacy Bank', 'Legacy Checking', 'cash', 'active',
                'ledger', 'alice', 'upload', 'legacy-bank', '2026-12-01T00:00:00Z'
            );

            CREATE TABLE documents (
                document_id TEXT PRIMARY KEY,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                account_id TEXT NOT NULL REFERENCES accounts(account_id),
                owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
                uploaded_by TEXT NOT NULL,
                provider TEXT NOT NULL,
                channel TEXT NOT NULL,
                artifact_family TEXT NOT NULL,
                filename TEXT NOT NULL,
                title TEXT NOT NULL,
                period_start TEXT,
                period_end TEXT,
                period_label TEXT NOT NULL DEFAULT '',
                source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
                source_mime TEXT NOT NULL,
                source_bytes INTEGER NOT NULL,
                captured_at TEXT NOT NULL,
                accounting_role TEXT NOT NULL DEFAULT 'unmapped' CHECK(accounting_role IN ('bind', 'archive', 'skip', 'unmapped')),
                parse_status TEXT NOT NULL DEFAULT 'pending',
                legacy_vault_path TEXT,
                provenance_json TEXT NOT NULL DEFAULT '{}',
                parent_document_id TEXT REFERENCES documents(document_id) ON DELETE SET NULL,
                parent_sha256 TEXT,
                ingest_run_id TEXT REFERENCES ingest_runs(run_id) ON DELETE SET NULL
            );
            INSERT INTO documents (
                document_id, ledger_id, account_id, owner_scope, uploaded_by, provider, channel,
                artifact_family, filename, title, period_start, period_end, period_label,
                source_sha256, source_mime, source_bytes, captured_at, accounting_role, parse_status
            ) VALUES (
                'doc_0123456789abcdef', 'financial', 'acct-legacy-cash', 'ledger', 'alice', 'legacy-bank', 'upload',
                'estatement', '2026-11-stmt.pdf', '2026-11-stmt', '2026-11-01', '2026-11-30', '2026-11',
                '1111111111111111111111111111111111111111111111111111111111111111',
                'application/pdf', 25, '2026-12-01T00:00:00Z', 'bind', 'queued_whx1'
            );

            CREATE TABLE document_bindings (
                binding_id TEXT PRIMARY KEY,
                document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                account_id TEXT NOT NULL REFERENCES accounts(account_id),
                source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
                owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
                uploaded_by TEXT NOT NULL,
                accounting_role TEXT NOT NULL DEFAULT 'unmapped' CHECK(accounting_role IN ('bind', 'archive', 'skip', 'unmapped')),
                allowed_consumers_json TEXT NOT NULL DEFAULT '[]',
                ingest_run_id TEXT REFERENCES ingest_runs(run_id) ON DELETE SET NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                superseded_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO document_bindings VALUES (
                'bnd_legacy_0001', 'doc_0123456789abcdef', 'financial', 'acct-legacy-cash',
                '1111111111111111111111111111111111111111111111111111111111111111',
                'ledger', 'alice', 'bind', '[]', NULL, 1, NULL,
                '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'
            );

            CREATE TABLE sections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
                locator TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                ordinal INTEGER NOT NULL,
                markdown TEXT NOT NULL,
                ocr_used INTEGER NOT NULL DEFAULT 0,
                UNIQUE(document_id, locator)
            );

            CREATE VIRTUAL TABLE fts_chunks USING fts5(
                title, body, normalized_numbers, document_id UNINDEXED, account_id UNINDEXED, locator UNINDEXED,
                tokenize='unicode61'
            );

            CREATE TABLE capture_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                account_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                channel TEXT NOT NULL,
                actor TEXT NOT NULL,
                owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
                status TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                period_label TEXT NOT NULL DEFAULT '',
                document_count INTEGER NOT NULL DEFAULT 0,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE TABLE path_aliases (
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                legacy_vault_path TEXT NOT NULL,
                source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
                document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
                imported_at TEXT NOT NULL,
                PRIMARY KEY (ledger_id, legacy_vault_path)
            );

            CREATE TABLE jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
                status TEXT NOT NULL DEFAULT 'pending',
                claim_token TEXT NOT NULL DEFAULT '',
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(kind, document_id)
            );
            INSERT INTO jobs (kind, document_id, status, created_at, updated_at)
            VALUES ('whx1', 'doc_0123456789abcdef', 'pending', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');

            CREATE TABLE source_checkpoints (
                source_name TEXT PRIMARY KEY,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                checkpoint_json TEXT NOT NULL DEFAULT '{}',
                last_run_id TEXT REFERENCES ingest_runs(run_id) ON DELETE SET NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE pending_captures (
                window_id TEXT PRIMARY KEY,
                actor TEXT NOT NULL,
                ledger_id TEXT NOT NULL DEFAULT 'financial',
                provider TEXT NOT NULL,
                requested_account_id TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO pending_captures VALUES (
                'win-legacy', 'alice', 'financial', 'legacy-bank', '', 'pending',
                '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'
            );

            CREATE TABLE close_hints (
                window_id TEXT NOT NULL,
                file_id TEXT NOT NULL,
                document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                account_id TEXT NOT NULL REFERENCES accounts(account_id),
                source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
                owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
                close_doc_id TEXT NOT NULL DEFAULT '',
                period_label TEXT NOT NULL DEFAULT '',
                hint_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                PRIMARY KEY (window_id, file_id)
            );
            INSERT INTO close_hints VALUES (
                'win-legacy', 'file-1', 'doc_0123456789abcdef', 'financial', 'acct-legacy-cash',
                '1111111111111111111111111111111111111111111111111111111111111111',
                'ledger', 'D01', '2026-11', '{}', '2026-12-01T00:00:00Z'
            );

            CREATE TABLE routing_rules (
                rule_id TEXT PRIMARY KEY,
                ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
                account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
                rule_json TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT 'system',
                created_at TEXT NOT NULL
            );

            CREATE TABLE coverage_marks (
                ledger_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                artifact_family TEXT NOT NULL,
                period TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('unavailable','beyond_lookback')),
                reason TEXT NOT NULL DEFAULT '',
                run_id TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (ledger_id, account_id, artifact_family, period)
            );

            CREATE TABLE provider_sync_state (
                ledger_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                provider TEXT NOT NULL,
                artifact_id TEXT NOT NULL,
                account_id TEXT NOT NULL DEFAULT '',
                covered_from TEXT NOT NULL DEFAULT '',
                covered_to TEXT NOT NULL DEFAULT '',
                exhausted INTEGER NOT NULL DEFAULT 0,
                last_status TEXT NOT NULL DEFAULT '',
                last_run_at TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (ledger_id, actor, provider, artifact_id, account_id)
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_v4_fixture_migrates_cleanly_to_v5(tmp_path: Path) -> None:
    data_dir = tmp_path / "v4-db"
    data_dir.mkdir(parents=True, exist_ok=True)
    _build_v4_fixture_db(data_dir / "library.db")
    # Add an unrelated user/audit trigger with a trg_ prefix before migration to confirm
    # v4->v5 migration only drops known multiuser compatibility triggers, never unrelated triggers.
    pre_conn = sqlite3.connect(data_dir / "library.db")
    try:
        pre_conn.execute(
            """
            CREATE TRIGGER trg_audit_jobs AFTER INSERT ON jobs
            BEGIN
                SELECT 1;
            END
            """
        )
        pre_conn.commit()
    finally:
        pre_conn.close()

    store = LibraryStore(data_dir)
    assert SCHEMA_VERSION == 5

    # Verify existing legacy doc_* row and binding are preserved and readable.
    doc = store.get_document("alice", "doc_0123456789abcdef")
    assert doc is not None
    assert doc.document_id == "doc_0123456789abcdef"
    assert doc.parse_status == "queued"

    with store._read_conn() as conn:
        ver = conn.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()
        assert ver is not None and int(ver["value"]) == 5

        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "pending_captures" not in tables
        assert "close_hints" not in tables

        triggers = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert "trg_audit_jobs" in triggers, f"unrelated trigger trg_audit_jobs was dropped during v4->v5 migration: {triggers}"

        job = conn.execute("SELECT kind, status FROM jobs WHERE document_id = 'doc_0123456789abcdef'").fetchone()
        assert job is not None and job["kind"] == "extract" and job["status"] == "pending"

        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    # Relaxed account_class works on the migrated DB (CHECK constraint removed).
    acct = store.upsert_account(
        account_id="allianz-policy",
        institution="Allianz",
        display_name="Health Policy",
        account_class="insurance",
        owner_scope="ledger",
        channel="upload",
        provider="allianz",
    )
    assert acct.account_class == "insurance"


def test_opening_newer_schema_version_refuses_fail_closed(tmp_path: Path) -> None:
    data_dir = tmp_path / "future-db"
    data_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(data_dir / "library.db")
    try:
        conn.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("INSERT INTO schema_meta(key, value) VALUES ('schema_version', '99')")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(RuntimeError, match="newer than supported schema"):
        LibraryStore(data_dir)


def test_reclassify_and_reingest_same_bytes_with_opaque_document_ids(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "opaque-db", external_extractor_configured=True)
    store.upsert_account(
        account_id="acct-target",
        institution="Target Bank",
        display_name="Target Account",
        owner_scope="ledger",
        channel="upload",
        provider="target",
    )

    payload = b"%PDF-1.4\nReclassify opaque ID test\n"
    first, created1 = store.ingest_bytes(
        payload,
        filename="stmt.pdf",
        account_id="unmapped:target:alice",
        owner_scope="private",
        uploaded_by="alice",
        provider="target",
        channel="upload",
    )
    assert created1 is True
    assert first.document_id.startswith("doc_")
    assert len(first.document_id) == len("doc_") + 24

    # Reclassify to another slot (restricted) so the original private unmapped slot is free.
    store.upsert_account(
        account_id="acct-restricted",
        institution="Vault",
        display_name="Restricted Vault",
        owner_scope="ledger",
        channel="upload",
        provider="target",
    )
    store.reclassify_document(first.document_id, account_id="acct-restricted", owner_scope="restricted")

    # Re-ingest identical bytes into the original slot -> new opaque doc_<uuid>, no PK collision.
    second, created2 = store.ingest_bytes(
        payload,
        filename="stmt.pdf",
        account_id="unmapped:target:alice",
        owner_scope="private",
        uploaded_by="alice",
        provider="target",
        channel="upload",
    )
    assert created2 is True
    assert second.document_id.startswith("doc_")
    assert len(second.document_id) == len("doc_") + 24
    assert second.document_id != first.document_id
    assert second.parse_status == "queued"

    # Re-ingesting again into the same active slot deduplicates cleanly.
    dup, created3 = store.ingest_bytes(
        payload,
        filename="stmt.pdf",
        account_id="unmapped:target:alice",
        owner_scope="private",
        uploaded_by="alice",
        provider="target",
        channel="upload",
    )
    assert created3 is False
    assert dup.document_id == second.document_id


def test_non_financial_account_class_slugs_in_store_and_catalog(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "slugs-db")
    slugs = ("insurance", "utility", "payroll", "property")
    accounts: dict[str, AccountSpec] = {}
    for slug in slugs:
        acct_id = f"acct-{slug}"
        rec = store.upsert_account(
            account_id=acct_id,
            institution=f"{slug.title()} Co",
            display_name=f"My {slug.title()}",
            account_class=slug,
            owner_scope="ledger",
            channel="upload",
            provider=slug,
        )
        assert rec.account_class == slug
        accounts[acct_id] = AccountSpec(
            account_id=acct_id,
            ledger_id="financial",
            institution=f"{slug.title()} Co",
            display_name=f"My {slug.title()}",
            account_class=slug,
            owner_scope="ledger",
            primary_channel="upload",
            provider=slug,
        )

    catalog = AccountsCatalog(
        version=1,
        ledgers={
            "financial": LedgerSpec(
                ledger_id="financial",
                display_name="Financial",
                allowed_scopes=["ledger", "private", "restricted"],
            )
        },
        accounts=accounts,
    )
    synced = store.sync_catalog(catalog)
    assert synced["accounts"] == len(slugs)

    # Invalid slugs are rejected by both AccountSpec and LibraryStore.
    with pytest.raises(ValueError):
        AccountSpec(
            account_id="bad-acct",
            institution="Bad",
            owner_scope="ledger",
            primary_channel="upload",
            account_class="Invalid Class!",
        )
    with pytest.raises(ValueError):
        store.upsert_account(
            account_id="bad-acct",
            institution="Bad",
            display_name="Bad",
            account_class="has spaces",
            owner_scope="ledger",
            channel="upload",
        )


def test_maintenance_backfill_not_called_on_create_app_startup_and_maintain_cli(tmp_path: Path, capsys) -> None:
    data_dir = tmp_path / "app-data"
    with patch.object(LibraryStore, "maintenance_backfill", side_effect=AssertionError("must not run on startup")):
        app = create_app(
            data_dir=data_dir,
            auth_resolver=lambda _req: {"person_id": "alice", "groups": ["accounts-library"]},
            require_ledger_groups=False,
            worker_enabled=False,
        )
        with TestClient(app) as client:
            resp = client.get("/health")
            assert resp.status_code == 200

    # Explicit `accounts-library maintain --data-dir ...` runs maintenance_backfill() cleanly.
    rc = cli_main(["maintain", "--data-dir", str(data_dir)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload.keys()) == {
        "deduped",
        "reclassified",
        "roles_repaired",
        "periods_updated",
        "fabricated_starts_cleared",
        "sync_states_repaired",
        "flex_docs_repaired",
        "flex_docs_superseded",
        "runner_missing_export_type",
    }


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_zip_dedup_and_reclassify_merge_align_with_v5_active_slot_indexes(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "zip-dedup")
    store.upsert_account(
        account_id="acct-zip",
        institution="Bank Alpha",
        display_name="ZIP Target",
        owner_scope="ledger",
        channel="upload",
        provider="bank-alpha",
    )

    shared_csv = b"Date,Description,Amount\n2026-11-01,Shared Tx,100.00\n"
    member_b_csv = b"Date,Description,Amount\n2026-11-02,Member B,200.00\n"
    member_c_csv = b"Date,Description,Amount\n2026-11-03,Member C,300.00\n"

    # 1. Existing top-level document + ZIP containing the same SHA + a new member:
    #    deduplicates the shared member cleanly without IntegrityError, and still ingests the new member.
    top_doc, created_top = store.ingest_bytes(
        shared_csv,
        filename="shared_2026-11.csv",
        account_id="acct-zip",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="upload",
    )
    assert created_top is True

    zip1 = _make_zip_bytes({"shared_2026-11.csv": shared_csv, "member_b_2026-11.csv": member_b_csv})
    z1_doc, created_z1 = store.ingest_bytes(
        zip1,
        filename="bundle_1_2026-11.zip",
        account_id="acct-zip",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="upload",
    )
    assert created_z1 is True
    docs_after_z1 = store.list_documents("alice", account_id="acct-zip")
    filenames_after_z1 = {d.filename for d in docs_after_z1}
    assert "shared_2026-11.csv" in filenames_after_z1
    assert "member_b_2026-11.csv" in filenames_after_z1
    assert z1_doc.document_id in {d.document_id for d in docs_after_z1}

    # 2. Second overlapping ZIP containing member_b (already ingested as child of zip1) + new member_c:
    #    deduplicates member_b cleanly without IntegrityError and ingests member_c.
    zip2 = _make_zip_bytes({"member_b_2026-11.csv": member_b_csv, "member_c_2026-11.csv": member_c_csv})
    z2_doc, created_z2 = store.ingest_bytes(
        zip2,
        filename="bundle_2_2026-11.zip",
        account_id="acct-zip",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="upload",
    )
    assert created_z2 is True
    docs_after_z2 = store.list_documents("alice", account_id="acct-zip")
    filenames_after_z2 = {d.filename for d in docs_after_z2}
    assert "member_c_2026-11.csv" in filenames_after_z2
    assert z2_doc.document_id in {d.document_id for d in docs_after_z2}

    # 3. Quarantined ZIP child with the same SHA as top_doc reclassified onto acct-zip merges cleanly.
    q_zip = _make_zip_bytes({"quarantined_shared.csv": shared_csv})
    q_parent, created_q = store.ingest_bytes(
        q_zip,
        filename="quarantine_bundle_2026-11.zip",
        account_id="unmapped:bank-alpha:alice",
        owner_scope="private",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="upload",
    )
    assert created_q is True
    q_children = store.list_child_documents(q_parent.document_id, person="alice")
    assert len(q_children) == 1
    q_child = q_children[0]
    assert q_child.parent_document_id == q_parent.document_id

    merged_doc, was_merged = store.reclassify_document_with_merge(
        q_child.document_id,
        account_id="acct-zip",
        owner_scope="ledger",
        actor="alice",
    )
    assert was_merged is True
    assert merged_doc.document_id == top_doc.document_id
    assert store.get_document("alice", q_child.document_id) is None
