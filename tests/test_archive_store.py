"""Real-SQLite tests for isolated archive acceptance storage (LibraryStore.accept_archive)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from accounts_library.models import ACL_REQUIRED_GROUP_SENTINEL
from accounts_library.storage_check import verify_library
from accounts_library.store import (
    _ARCHIVE_ARTIFACT_FAMILY as ARCHIVE_ARTIFACT_FAMILY,
)
from accounts_library.store import (
    _ARCHIVE_CHANNEL as ARCHIVE_CHANNEL,
)
from accounts_library.store import (
    LibraryStore,
)
from accounts_library.store import (
    _archive_triage_account_id as archive_triage_account_id,
)


def _hex64(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _pdf_bytes(label: str) -> bytes:
    return f"%PDF-1.4\n% synthetic archive payload {label}\n%%EOF\n".encode()


def _zip_bytes(member_name: str, payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_name, payload)
    return buf.getvalue()


def _setup_acl_ledger(
    store: LibraryStore,
    ledger_id: str,
    *,
    owner: str = "alice",
    editors: tuple[str, ...] = (),
    viewers: tuple[str, ...] = (),
    consumers: tuple[str, ...] = ("budget",),
) -> None:
    store.upsert_ledger(
        ledger_id=ledger_id,
        display_name=f"Ledger {ledger_id}",
        allowed_scopes=("ledger", "private"),
        required_group=ACL_REQUIRED_GROUP_SENTINEL,
        consumers=consumers,
    )
    store.set_ledger_member(ledger_id, owner, role="owner", granted_by="system")
    for person in editors:
        store.set_ledger_member(ledger_id, person, role="editor", granted_by=owner)
    for person in viewers:
        store.set_ledger_member(ledger_id, person, role="viewer", granted_by=owner)


def _create_account(
    store: LibraryStore,
    account_id: str,
    *,
    ledger_id: str,
    owner_scope: str = "ledger",
    owner_person: str = "",
    created_by: str = "alice",
    status: str = "active",
    consumers: tuple[str, ...] = ("budget",),
    provider: str = "demo-bank",
) -> None:
    store.upsert_account(
        account_id=account_id,
        institution="Demo Bank",
        display_name=f"Account {account_id}",
        owner_scope=owner_scope,
        channel="upload",
        ledger_id=ledger_id,
        status=status,
        consumers=consumers if owner_scope == "ledger" else (),
        provider=provider,
        owner_person=owner_person,
        created_by=created_by,
    )


def _accept(
    store: LibraryStore,
    data: bytes,
    *,
    actor: str = "alice",
    ledger_id: str = "ws_alpha",
    account_id: str | None = "acct_main",
    owner_scope: str = "ledger",
    provider_slug: str = "demo-bank",
    source_seed: str = "src-1",
    record_seed: str = "rec-1",
    component_seed: str = "comp-1",
    delivery_seed: str = "del-1",
    sha256: str | None = None,
    restricted: bool = False,
) -> str:
    return store.accept_archive(
        data,
        actor=actor,
        ledger_id=ledger_id,
        account_id=account_id,
        owner_scope=owner_scope,
        provider_slug=provider_slug,
        source_id=_hex64(source_seed),
        record_id=_hex64(record_seed),
        component_id=_hex64(component_seed),
        delivery_id=_hex64(delivery_seed),
        sha256=sha256 if sha256 is not None else hashlib.sha256(data).hexdigest(),
        restricted=restricted,
    )


def _fetch_all_docs(store: LibraryStore) -> list[dict[str, Any]]:
    with store._read_conn() as conn:
        rows = conn.execute("SELECT * FROM documents ORDER BY captured_at, document_id").fetchall()
        return [dict(r) for r in rows]


def _fetch_acceptances(store: LibraryStore) -> list[dict[str, Any]]:
    with store._read_conn() as conn:
        rows = conn.execute("SELECT * FROM archive_acceptances ORDER BY created_at, delivery_id").fetchall()
        return [dict(r) for r in rows]


def test_accept_archive_created_metadata_and_no_sync_side_effects(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_main", ledger_id="ws_alpha", owner_scope="ledger", consumers=("budget",))

    payload = _pdf_bytes("mapped-1")
    sha = hashlib.sha256(payload).hexdigest()

    result = _accept(store, payload, restricted=True)
    assert result == "created"
    assert store.cas.has(sha)

    docs = _fetch_all_docs(store)
    assert len(docs) == 1
    doc = docs[0]
    assert doc["ledger_id"] == "ws_alpha"
    assert doc["account_id"] == "acct_main"
    assert doc["owner_scope"] == "ledger"  # restricted=True is PDF-locked, unrelated to ownership
    assert doc["uploaded_by"] == "alice"
    assert doc["provider"] == "paperpull:demo-bank"
    assert doc["channel"] == ARCHIVE_CHANNEL
    assert doc["artifact_family"] == ARCHIVE_ARTIFACT_FAMILY
    assert doc["accounting_role"] == "archive"
    assert doc["period_start"] is None
    assert doc["period_end"] is None
    assert doc["period_label"] == ""
    assert doc["parse_status"] == "stored"
    assert doc["filename"].startswith("archive_") and doc["filename"].endswith(".pdf")
    assert doc["ingest_run_id"] is None

    prov = json.loads(doc["provenance_json"])
    assert prov["period_locked"] is True
    assert prov["family_locked"] is True
    assert prov["pdf_restricted"] is True
    assert prov["channel"] == ARCHIVE_CHANNEL

    with store._read_conn() as conn:
        acct = conn.execute("SELECT last_synced_at FROM accounts WHERE account_id = 'acct_main'").fetchone()
        assert acct is not None and acct["last_synced_at"] is None
        bnd = conn.execute(
            "SELECT accounting_role, allowed_consumers_json, is_active FROM document_bindings WHERE document_id = ?",
            (doc["document_id"],),
        ).fetchone()
        assert bnd is not None
        assert bnd["accounting_role"] == "skip"  # deny account-derived consumer grants on downgrade
        assert json.loads(bnd["allowed_consumers_json"]) == []
        assert bnd["is_active"] == 1
        for table in ("jobs", "capture_events", "ingest_runs", "coverage_marks", "provider_sync_state"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0

    assert verify_library(tmp_path)["ok"] is True


def test_accept_archive_zip_unpacking_is_disabled(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_main", ledger_id="ws_alpha")

    payload = _zip_bytes("statement_2026-01.pdf", _pdf_bytes("inner-member"))
    assert _accept(store, payload) == "created"

    docs = _fetch_all_docs(store)
    assert len(docs) == 1
    assert docs[0]["parent_document_id"] is None
    assert docs[0]["filename"].endswith(".pdf")


def test_accept_archive_validation_and_authorization_denials(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice", editors=("bob",), viewers=("carol",))
    _setup_acl_ledger(store, "ws_other", owner="alice")
    _create_account(store, "acct_ledger", ledger_id="ws_alpha", owner_scope="ledger")
    _create_account(store, "acct_alice_priv", ledger_id="ws_alpha", owner_scope="private", owner_person="alice")
    _create_account(store, "acct_closed", ledger_id="ws_alpha", owner_scope="ledger", status="closed")
    _create_account(store, "acct_other_ledger", ledger_id="ws_other", owner_scope="ledger")

    payload = _pdf_bytes("auth-check")
    sha = hashlib.sha256(payload).hexdigest()

    # Non-hex64 / uppercase / digest mismatch / bad inputs -> ValueError
    with pytest.raises(ValueError):
        store.accept_archive(
            payload,
            actor="alice",
            ledger_id="ws_alpha",
            account_id="acct_ledger",
            owner_scope="ledger",
            provider_slug="demo-bank",
            source_id="NOT_HEX64",
            record_id=_hex64("r"),
            component_id=_hex64("c"),
            delivery_id=_hex64("d"),
            sha256=sha,
            restricted=False,
        )
    with pytest.raises(ValueError):
        _accept(store, payload, account_id="acct_ledger", sha256=sha.upper())
    with pytest.raises(ValueError):
        _accept(store, payload, account_id="acct_ledger", sha256=_hex64("wrong-digest"))
    with pytest.raises(ValueError):
        _accept(store, b"", account_id="acct_ledger", sha256=hashlib.sha256(b"").hexdigest())
    with pytest.raises(ValueError):
        _accept(store, payload, account_id="unmapped:foo", owner_scope="private")
    with pytest.raises(ValueError):
        _accept(store, payload, account_id="acct_closed", owner_scope="ledger")
    with pytest.raises(ValueError):
        _accept(store, payload, account_id="acct_ledger", provider_slug="Bad Slug!")

    # Permission denials: viewer, non-member, scope widening, other's private account, cross-ledger account
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="carol", account_id="acct_ledger", owner_scope="ledger")
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="dave", account_id="acct_ledger", owner_scope="ledger")
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="alice", account_id="acct_ledger", owner_scope="restricted")
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="alice", account_id=None, owner_scope="ledger")
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="alice", account_id="acct_alice_priv", owner_scope="ledger")
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="bob", account_id="acct_alice_priv", owner_scope="private")
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="alice", ledger_id="ws_alpha", account_id="acct_other_ledger")

    # Suspended user is denied inside transaction
    with store._tx() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO users(person_id, sub, display_name, last_seen_at, status) "
            "VALUES ('bob', '', 'Bob', '2026-01-01T00:00:00Z', 'suspended')"
        )
    with pytest.raises(PermissionError):
        _accept(store, payload, actor="bob", account_id="acct_ledger", owner_scope="ledger")

    # Narrowing ledger account -> private scope is allowed
    assert _accept(store, payload, actor="alice", account_id="acct_ledger", owner_scope="private") == "created"
    assert len(_fetch_all_docs(store)) == 1


def test_accept_archive_replay_conflict_and_changed_mapping(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_1", ledger_id="ws_alpha")
    _create_account(store, "acct_2", ledger_id="ws_alpha")

    payload_a = _pdf_bytes("doc-a")
    payload_b = _pdf_bytes("doc-b")

    assert _accept(store, payload_a, account_id="acct_1", delivery_seed="del-1") == "created"

    # Exact replay -> already_accepted
    assert _accept(store, payload_a, account_id="acct_1", delivery_seed="del-1") == "already_accepted"

    # Same delivery_id with changed content, identity, or destination -> conflict
    assert _accept(store, payload_b, account_id="acct_1", delivery_seed="del-1") == "conflict"
    assert _accept(store, payload_a, account_id="acct_1", record_seed="rec-other", delivery_seed="del-1") == "conflict"
    assert _accept(store, payload_a, account_id="acct_2", delivery_seed="del-1") == "conflict"
    assert _accept(store, payload_a, account_id="acct_1", owner_scope="private", delivery_seed="del-1") == "conflict"
    assert _accept(store, payload_a, account_id=None, owner_scope="private", delivery_seed="del-1") == "conflict"

    # Different delivery_id for same source component + content (journal loss / changed machine) -> already_accepted
    assert _accept(store, payload_a, account_id="acct_1", delivery_seed="del-2") == "already_accepted"
    assert _accept(store, payload_a, account_id="acct_1", delivery_seed="del-2") == "already_accepted"

    # Different delivery_id + changed mapping (acct_1 -> acct_2): must NOT refile into acct_2
    assert _accept(store, payload_a, account_id="acct_2", delivery_seed="del-3") == "conflict"
    docs = _fetch_all_docs(store)
    assert len(docs) == 1
    assert docs[0]["account_id"] == "acct_1"


def test_accept_archive_sibling_sources_and_actor_ledger_isolation(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice", editors=("bob",))
    _setup_acl_ledger(store, "ws_beta", owner="alice")
    _create_account(store, "acct_alpha", ledger_id="ws_alpha")
    _create_account(store, "acct_beta", ledger_id="ws_beta")

    payload = _pdf_bytes("shared-bytes")

    # Source 1 creates in ws_alpha/acct_alpha
    assert _accept(store, payload, actor="alice", ledger_id="ws_alpha", account_id="acct_alpha", source_seed="s1", delivery_seed="d1") == "created"

    # Sibling source 2 delivers same SHA to same mapped account -> linked (no duplicate doc)
    assert _accept(store, payload, actor="alice", ledger_id="ws_alpha", account_id="acct_alpha", source_seed="s2", delivery_seed="d2") == "linked"
    assert len(_fetch_all_docs(store)) == 1

    # Bob in same ledger with same delivery_id is isolated from Alice's acceptance table -> links to shared ledger doc
    assert _accept(store, payload, actor="bob", ledger_id="ws_alpha", account_id="acct_alpha", source_seed="s1", delivery_seed="d1") == "linked"

    # Alice in ws_beta with same delivery_id is isolated from ws_alpha -> creates independent doc in ws_beta
    assert _accept(store, payload, actor="alice", ledger_id="ws_beta", account_id="acct_beta", source_seed="s1", delivery_seed="d1") == "created"
    assert len(_fetch_all_docs(store)) == 2

    # Sibling sources in private_review get distinct scoped triage accounts
    assert _accept(store, payload, actor="alice", ledger_id="ws_alpha", account_id=None, owner_scope="private", source_seed="priv-s1", delivery_seed="p1") == "private_review"
    assert _accept(store, payload, actor="alice", ledger_id="ws_alpha", account_id=None, owner_scope="private", source_seed="priv-s2", delivery_seed="p2") == "private_review"
    assert _accept(store, payload, actor="bob", ledger_id="ws_alpha", account_id=None, owner_scope="private", source_seed="priv-s1", delivery_seed="p1") == "private_review"

    triage_accounts = {d["account_id"] for d in _fetch_all_docs(store) if d["account_id"].startswith("unmapped:")}
    assert triage_accounts == {
        archive_triage_account_id("ws_alpha", _hex64("priv-s1"), "alice"),
        archive_triage_account_id("ws_alpha", _hex64("priv-s2"), "alice"),
        archive_triage_account_id("ws_alpha", _hex64("priv-s1"), "bob"),
    }


def test_same_sha_native_metadata_preserved_both_orders(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice", consumers=("budget",))
    _create_account(store, "acct_native_first", ledger_id="ws_alpha", consumers=("budget",))
    _create_account(store, "acct_archive_first", ledger_id="ws_alpha", consumers=("budget",))

    # Order 1: Native first -> Archive second
    payload_1 = _pdf_bytes("order-1")
    native_doc_1, created_1 = store.ingest_bytes(
        payload_1,
        filename="statement_2026-01.pdf",
        account_id="acct_native_first",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo-bank",
        channel="laptop",
        ledger_id="ws_alpha",
        artifact_family="estatement",
        period_start="2026-01-01",
        period_end="2026-01-31",
        period_label="2026-01",
        accounting_role="bind",
        allowed_consumers=("budget",),
    )
    assert created_1 is True
    with store._read_conn() as conn:
        before_doc = dict(conn.execute("SELECT * FROM documents WHERE document_id = ?", (native_doc_1.document_id,)).fetchone())
        before_sync = conn.execute("SELECT last_synced_at FROM accounts WHERE account_id = 'acct_native_first'").fetchone()["last_synced_at"]

    assert _accept(store, payload_1, account_id="acct_native_first", delivery_seed="ord1-del") == "linked"

    with store._read_conn() as conn:
        after_doc = dict(conn.execute("SELECT * FROM documents WHERE document_id = ?", (native_doc_1.document_id,)).fetchone())
        after_sync = conn.execute("SELECT last_synced_at FROM accounts WHERE account_id = 'acct_native_first'").fetchone()["last_synced_at"]
    assert after_doc == before_doc
    assert after_sync == before_sync

    # Order 2: Archive first -> Native second
    payload_2 = _pdf_bytes("order-2")
    assert _accept(store, payload_2, account_id="acct_archive_first", source_seed="ord2-src", delivery_seed="ord2-del") == "created"

    native_doc_2, created_2 = store.ingest_bytes(
        payload_2,
        filename="statement_2026-02.pdf",
        account_id="acct_archive_first",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo-bank",
        channel="laptop",
        ledger_id="ws_alpha",
        artifact_family="estatement",
        period_start="2026-02-01",
        period_end="2026-02-28",
        period_label="2026-02",
        accounting_role="bind",
        allowed_consumers=("budget",),
    )
    assert created_2 is True
    assert native_doc_2.channel == "laptop"
    assert native_doc_2.provider == "demo-bank"
    assert native_doc_2.artifact_family == "estatement"
    assert native_doc_2.accounting_role == "bind"
    assert native_doc_2.period_start == "2026-02-01"
    assert native_doc_2.period_end == "2026-02-28"
    assert native_doc_2.period_label == "2026-02"
    assert native_doc_2.filename == "statement_2026-02.pdf"

    with store._read_conn() as conn:
        bnd = conn.execute(
            "SELECT allowed_consumers_json, accounting_role FROM document_bindings WHERE document_id = ? AND is_active = 1",
            (native_doc_2.document_id,),
        ).fetchone()
        assert json.loads(bnd["allowed_consumers_json"]) == ["budget"]
        assert bnd["accounting_role"] == "bind"
        # No leftover archive placeholder row in acct_archive_first
        cnt = conn.execute("SELECT COUNT(*) FROM documents WHERE account_id = 'acct_archive_first'").fetchone()[0]
        assert cnt == 1

    # Archive acceptance was reattached to native_doc_2 so replay is already_accepted
    assert _accept(store, payload_2, account_id="acct_archive_first", source_seed="ord2-src", delivery_seed="ord2-del") == "already_accepted"
    assert verify_library(tmp_path)["ok"] is True


def test_no_implicit_promotion_of_unmapped_both_orders(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_1", ledger_id="ws_alpha")
    _create_account(store, "acct_2", ledger_id="ws_alpha")

    # Forward order: native unmapped exists -> accept_archive mapped does NOT promote it
    payload_fwd = _pdf_bytes("fwd-unmapped")
    native_unmapped, _ = store.ingest_bytes(
        payload_fwd,
        filename="quarantined.pdf",
        account_id="unmapped:ws_alpha:demo-bank:alice",
        owner_scope="private",
        uploaded_by="alice",
        provider="demo-bank",
        channel="laptop",
        ledger_id="ws_alpha",
        accounting_role="unmapped",
    )
    assert _accept(store, payload_fwd, account_id="acct_1", source_seed="fwd-src", delivery_seed="fwd-del") == "created"
    with store._read_conn() as conn:
        row = conn.execute("SELECT account_id, owner_scope FROM documents WHERE document_id = ?", (native_unmapped.document_id,)).fetchone()
        assert row["account_id"] == "unmapped:ws_alpha:demo-bank:alice"
        assert row["owner_scope"] == "private"

    # Reverse order: archive private_review exists -> native ingest_bytes mapped does NOT promote it
    payload_rev = _pdf_bytes("rev-unmapped")
    assert _accept(
        store,
        payload_rev,
        account_id=None,
        owner_scope="private",
        source_seed="rev-src",
        delivery_seed="rev-del",
    ) == "private_review"
    triage_acct = archive_triage_account_id("ws_alpha", _hex64("rev-src"), "alice")

    native_mapped, created = store.ingest_bytes(
        payload_rev,
        filename="statement_2026-03.pdf",
        account_id="acct_2",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo-bank",
        channel="laptop",
        ledger_id="ws_alpha",
        artifact_family="estatement",
        period_end="2026-03-31",
        accounting_role="bind",
    )
    assert created is True
    assert native_mapped.account_id == "acct_2"
    with store._read_conn() as conn:
        triage_doc = conn.execute(
            "SELECT d.document_id, d.account_id, b.is_active FROM documents d "
            "JOIN document_bindings b ON b.document_id = d.document_id "
            "WHERE d.account_id = ?",
            (triage_acct,),
        ).fetchone()
        assert triage_doc is not None
        assert triage_doc["document_id"] != native_mapped.document_id
        assert triage_doc["is_active"] == 1


def test_private_triage_discard_and_auto_reclassify_skip(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_1", ledger_id="ws_alpha")

    payload = _pdf_bytes("triage-discard")
    assert _accept(
        store,
        payload,
        account_id=None,
        owner_scope="private",
        source_seed="triage-src",
        delivery_seed="triage-del-1",
    ) == "private_review"

    docs = _fetch_all_docs(store)
    assert len(docs) == 1
    doc_id = docs[0]["document_id"]
    assert docs[0]["accounting_role"] == "unmapped"
    assert docs[0]["account_id"] == archive_triage_account_id("ws_alpha", _hex64("triage-src"), "alice")

    # Automatic catalog reclassification skips archive_import triage records
    reclass_res = store.reclassify_unmapped_documents(ledger_id="ws_alpha", dry_run=False)
    assert reclass_res["scanned"] == 0

    # Discarding private triage suppresses future replays (same or new delivery_id)
    store.discard_quarantined_document("alice", doc_id, ledger_id="ws_alpha", authorize_actor_ledger=True)
    assert _accept(
        store,
        payload,
        account_id=None,
        owner_scope="private",
        source_seed="triage-src",
        delivery_seed="triage-del-1",
    ) == "suppressed"
    assert _accept(
        store,
        payload,
        account_id=None,
        owner_scope="private",
        source_seed="triage-src",
        delivery_seed="triage-del-2",
    ) == "suppressed"


def test_refile_and_merge_reattaches_without_leaking_current_account(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_1", ledger_id="ws_alpha")
    _create_account(store, "acct_2", ledger_id="ws_alpha")

    # 1. Manual filing of private_review into acct_1 (no duplicate) defaults role to 'archive'
    payload_move = _pdf_bytes("refile-move")
    assert _accept(
        store,
        payload_move,
        account_id=None,
        owner_scope="private",
        source_seed="move-src",
        delivery_seed="move-del",
    ) == "private_review"
    move_doc_id = _fetch_all_docs(store)[0]["document_id"]

    moved, merged = store.reclassify_document_with_merge(
        move_doc_id,
        account_id="acct_1",
        owner_scope="ledger",
        actor="alice",
        allow_scope_widen=True,
    )
    assert merged is False
    assert moved.account_id == "acct_1"
    assert moved.accounting_role == "archive"
    # Original destination stays '' (unmapped) — probing acct_1 with old delivery_id conflicts, no leak
    assert _accept(store, payload_move, account_id=None, owner_scope="private", source_seed="move-src", delivery_seed="move-del") == "already_accepted"
    assert _accept(store, payload_move, account_id="acct_1", owner_scope="ledger", source_seed="move-src", delivery_seed="move-del") == "conflict"

    # 2. Manual merge into existing canonical document in acct_2 reattaches association before delete
    payload_merge = _pdf_bytes("refile-merge")
    canonical_doc, _ = store.ingest_bytes(
        payload_merge,
        filename="canonical_2026-04.pdf",
        account_id="acct_2",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo-bank",
        channel="laptop",
        ledger_id="ws_alpha",
        artifact_family="estatement",
        period_end="2026-04-30",
        accounting_role="bind",
    )
    assert _accept(
        store,
        payload_merge,
        account_id=None,
        owner_scope="private",
        source_seed="merge-src",
        delivery_seed="merge-del",
    ) == "private_review"
    triage_doc_id = [d["document_id"] for d in _fetch_all_docs(store) if d["account_id"].startswith("unmapped:")][0]

    survivor, was_merged = store.reclassify_document_with_merge(
        triage_doc_id,
        account_id="acct_2",
        owner_scope="ledger",
        actor="alice",
        allow_scope_widen=True,
    )
    assert was_merged is True
    assert survivor.document_id == canonical_doc.document_id

    # Association points to canonical_doc, NOT NULL, and still records original target_account_id=''
    acc = [r for r in _fetch_acceptances(store) if r["delivery_id"] == _hex64("merge-del")][0]
    assert acc["document_id"] == canonical_doc.document_id
    assert acc["target_account_id"] == ""
    assert acc["target_owner_scope"] == "private"

    # Replay with original destination succeeds as already_accepted; probing acct_2 conflicts (no leak)
    assert _accept(store, payload_merge, account_id=None, owner_scope="private", source_seed="merge-src", delivery_seed="merge-del") == "already_accepted"
    assert _accept(store, payload_merge, account_id="acct_2", owner_scope="ledger", source_seed="merge-src", delivery_seed="merge-del") == "conflict"


def test_maintenance_backfill_preserves_archive_and_reattaches_merged_duplicates(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_1", ledger_id="ws_alpha")

    payload = _pdf_bytes("maint-doc")
    assert _accept(store, payload, account_id="acct_1", source_seed="m-src", delivery_seed="m-del") == "created"
    arch_doc_id = _fetch_all_docs(store)[0]["document_id"]

    # Simulate a pre-v5 duplicate canonical row in the same slot (drop unique index briefly to test maintenance merge)
    with store._tx() as conn:
        conn.execute("DROP INDEX idx_bindings_active_canonical_slot")
        dup_doc_id = "doc_survivor_000000000000"
        conn.execute(
            """
            INSERT INTO documents (
                document_id, ledger_id, account_id, owner_scope, uploaded_by, provider, channel,
                artifact_family, filename, title, period_start, period_end, period_label,
                source_sha256, source_mime, source_bytes, captured_at, accounting_role,
                parse_status, provenance_json
            ) VALUES (?, 'ws_alpha', 'acct_1', 'ledger', 'alice', 'demo-bank', 'laptop',
                      'estatement', 'stmt.pdf', 'stmt', NULL, NULL, '',
                      ?, 'application/pdf', ?, '2025-01-01T00:00:00Z', 'bind', 'indexed', '{}')
            """,
            (dup_doc_id, hashlib.sha256(payload).hexdigest(), len(payload)),
        )
        conn.execute(
            """
            INSERT INTO document_bindings (
                binding_id, document_id, ledger_id, account_id, source_sha256,
                owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                is_active, created_at, updated_at
            ) VALUES ('bnd_survivor', ?, 'ws_alpha', 'acct_1', ?, 'ledger', 'alice', 'bind', '[]', 1, '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z')
            """,
            (dup_doc_id, hashlib.sha256(payload).hexdigest()),
        )
        # Give dup_doc_id a section so maintenance_backfill picks it as survivor over arch_doc_id
        conn.execute(
            "INSERT INTO sections(document_id, locator, title, ordinal, markdown, ocr_used) VALUES (?, 'p1', 'p1', 0, 'text', 0)",
            (dup_doc_id,),
        )

    res = store.maintenance_backfill()
    assert res["deduped"] == 1
    assert res["reclassified"] == 0

    # Archive acceptance must have been reattached to dup_doc_id (not SET NULL!)
    acc = [r for r in _fetch_acceptances(store) if r["delivery_id"] == _hex64("m-del")][0]
    assert acc["document_id"] == dup_doc_id
    assert acc["document_id"] != arch_doc_id
    assert _accept(store, payload, account_id="acct_1", source_seed="m-src", delivery_seed="m-del") == "already_accepted"

    # Also verify maintenance_backfill does not reclassify standalone archive docs
    payload_2 = _pdf_bytes("maint-standalone")
    assert _accept(store, payload_2, account_id="acct_1", source_seed="m-src-2", delivery_seed="m-del-2") == "created"
    res2 = store.maintenance_backfill()
    assert res2["reclassified"] == 0
    doc2 = [d for d in _fetch_all_docs(store) if d["source_sha256"] == hashlib.sha256(payload_2).hexdigest()][0]
    assert doc2["artifact_family"] == ARCHIVE_ARTIFACT_FAMILY
    assert doc2["accounting_role"] == "archive"


def test_cross_account_trash_and_unrelated_native_trash_do_not_suppress(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_a", ledger_id="ws_alpha")
    _create_account(store, "acct_b", ledger_id="ws_alpha")

    payload = _pdf_bytes("cross-acct-trash")

    # 1. Native doc trashed in acct_b does NOT suppress archive acceptance in acct_a
    doc_b, _ = store.ingest_bytes(
        payload,
        filename="b.pdf",
        account_id="acct_b",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo-bank",
        channel="laptop",
        ledger_id="ws_alpha",
        accounting_role="bind",
    )
    store.trash_document("alice", doc_b.document_id, ledger_id="ws_alpha", authorize_actor_ledger=True)
    assert _accept(store, payload, account_id="acct_a", source_seed="s-a", delivery_seed="d-a") == "created"

    # 2. Unrelated native doc trashed in acct_b does NOT suppress a brand-new archive delivery to acct_b
    assert _accept(store, payload, account_id="acct_b", source_seed="s-b", delivery_seed="d-b") == "created"


def test_v5_confirmed_purge_suppression_across_journal_loss_and_minimized_retention(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path)
    _setup_acl_ledger(store, "ws_alpha", owner="alice")
    _create_account(store, "acct_1", ledger_id="ws_alpha")

    payload = _pdf_bytes("purge-lifecycle")
    sha = hashlib.sha256(payload).hexdigest()

    assert _accept(store, payload, account_id="acct_1", source_seed="s-purge", delivery_seed="d-orig") == "created"
    doc_id = _fetch_all_docs(store)[0]["document_id"]

    # Trash -> suppressed for both exact replay and new delivery_id (journal loss / changed machine)
    store.trash_document("alice", doc_id, ledger_id="ws_alpha", authorize_actor_ledger=True)
    assert _accept(store, payload, account_id="acct_1", source_seed="s-purge", delivery_seed="d-orig") == "suppressed"
    assert _accept(store, payload, account_id="acct_1", source_seed="s-purge", delivery_seed="d-new-machine") == "suppressed"

    # Restore -> live again -> already_accepted
    store.restore_document("alice", doc_id, ledger_id="ws_alpha", authorize_actor_ledger=True)
    assert _accept(store, payload, account_id="acct_1", source_seed="s-purge", delivery_seed="d-orig") == "already_accepted"

    # Trash again and permanently purge using v5.0 confirmed account-wide Trash snapshot
    store.trash_document("alice", doc_id, ledger_id="ws_alpha", authorize_actor_ledger=True)
    snap = store.trash_account_snapshot("alice", "acct_1", ledger_id="ws_alpha", require_ledger_groups=False)
    assert snap["total_count"] == 1
    purged = store.empty_account_trash(
        "alice",
        "acct_1",
        snapshot_id=snap["snapshot_id"],
        ledger_id="ws_alpha",
        require_ledger_groups=False,
    )
    assert purged["deleted"] == 1
    assert purged["kept"] == {}

    # ON DELETE SET NULL survived purge, CAS blob & document rows are gone, library integrity is clean
    assert not store.cas.has(sha)
    assert _fetch_all_docs(store) == []
    accs = _fetch_acceptances(store)
    assert len(accs) == 1
    assert accs[0]["document_id"] is None
    assert verify_library(tmp_path)["ok"] is True

    # Replay with original delivery_id AND new delivery_id (journal loss / changed machine) -> suppressed
    assert _accept(store, payload, account_id="acct_1", source_seed="s-purge", delivery_seed="d-orig") == "suppressed"
    assert _accept(store, payload, account_id="acct_1", source_seed="s-purge", delivery_seed="d-machine-2") == "suppressed"
    # Original delivery_id with wrong payload still returns conflict
    assert _accept(store, _pdf_bytes("wrong"), account_id="acct_1", source_seed="s-purge", delivery_seed="d-orig") == "conflict"

    # Unrelated sibling source is NOT suppressed by s-purge's deletion
    assert _accept(store, payload, account_id="acct_1", source_seed="s-sibling", delivery_seed="d-sib") == "created"
    assert len(_fetch_all_docs(store)) == 1


@pytest.mark.parametrize("from_triage", [False, True])
def test_archive_never_inherits_even_workspace_consumer_access(tmp_path,from_triage):
    from accounts_library.models import WORKSPACES_CONSUMER
    store=LibraryStore(tmp_path)
    _setup_acl_ledger(store,"ws_alpha")
    _create_account(store,"acct_main",ledger_id="ws_alpha")
    store.set_workspace_connection("ws_alpha",enabled=True,actor="alice")
    data=_pdf_bytes("exclusive")
    if from_triage:
        assert _accept(store,data,account_id=None,owner_scope="private")=="private_review"
        doc_id=_fetch_all_docs(store)[0]["document_id"]
        doc,merged=store.reclassify_document_with_merge(doc_id,account_id="acct_main",owner_scope="ledger",
                                                       actor="alice",allow_scope_widen=True)
        assert doc.accounting_role=="archive" and not merged
    else:
        assert _accept(store,data)=="created"
        doc_id=_fetch_all_docs(store)[0]["document_id"]
    store=LibraryStore(tmp_path)
    for consumer in ("budget",WORKSPACES_CONSUMER):
        assert not store.list_bindings_internal(ledger_id="ws_alpha",consumer=consumer)
        assert not store.is_internal_consumer_allowed(hashlib.sha256(data).hexdigest(),ledger_id="ws_alpha",consumer=consumer)
    with pytest.raises(PermissionError):
        store.reclassify_document_with_merge(doc_id,actor="alice",allowed_consumers=["budget"])


def test_ordinary_ingest_rejects_archive_channel(tmp_path):
    store=LibraryStore(tmp_path)
    with pytest.raises(ValueError,match="archive"):
        store.ingest_bytes(b"text",filename="text.txt",uploaded_by="alice",account_id="ordinary",
                           owner_scope="ledger",channel=" ARCHIVE_IMPORT ",provider="demo")
    assert not _fetch_all_docs(store)
