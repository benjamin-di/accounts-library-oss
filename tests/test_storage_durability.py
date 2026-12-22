"""A stored file outlives every committed row that needs it, whatever fails while deleting."""

from __future__ import annotations

import errno
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from accounts_library import storage_check
from accounts_library.cas import ContentAddressedStore
from accounts_library.cli import main
from accounts_library.decode_service import decode_document
from accounts_library.decoders import DecoderSpec
from accounts_library.storage_check import verify_library
from accounts_library.store import LibraryStore

ACCOUNT = "unmapped:bank-alpha"


@pytest.fixture
def store(tmp_path: Path) -> LibraryStore:
    return LibraryStore(tmp_path, external_extractor_configured=False)


def _add(store: LibraryStore, body: str = "statement") -> Any:
    doc, _ = store.ingest_bytes(
        f"Date,Amount\n2026-01-31,{body}\n".encode(), filename=f"{body}.csv", account_id=ACCOUNT,
        owner_scope="private", uploaded_by="alice", provider="bank-alpha", channel="upload",
    )
    return doc


def _trash(store: LibraryStore, doc: Any) -> None:
    with store._tx() as conn:
        conn.execute("UPDATE document_bindings SET account_id = 'checking' WHERE document_id = ?", (doc.document_id,))
        conn.execute("UPDATE documents SET account_id = 'checking' WHERE document_id = ?", (doc.document_id,))
    store.trash_document("alice", doc.document_id)


@pytest.fixture
def trashed(store: LibraryStore) -> Any:
    store.upsert_account(
        account_id="checking", institution="Bank Alpha", display_name="Checking", owner_scope="private",
        owner_person="alice", created_by="alice", channel="upload",
    )
    doc = _add(store)
    _trash(store, doc)
    return doc


class _FailingCommit(sqlite3.Connection):
    """Fails COMMIT once armed, as a full disk does."""

    armed = False

    def execute(self, sql: str, *args: Any) -> sqlite3.Cursor:
        if _FailingCommit.armed and sql == "COMMIT":
            raise sqlite3.OperationalError("database or disk is full")
        return super().execute(sql, *args)


@pytest.mark.parametrize("delete", ["purge", "expire", "gc"])
def test_a_failed_commit_never_costs_the_file(
    store: LibraryStore, trashed: Any, delete: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import UTC, datetime, timedelta

    if delete == "gc":  # an unreferenced file whose cas_blobs row cannot be deleted
        sha = _add(store, "orphan").source_sha256
        with store._tx() as conn:
            conn.execute("DELETE FROM documents WHERE source_sha256 = ?", (sha,))
    else:
        sha = trashed.source_sha256
    connect = sqlite3.connect
    monkeypatch.setattr(
        "accounts_library.store.sqlite3.connect", lambda *a, **k: connect(*a, **{**k, "factory": _FailingCommit})
    )
    monkeypatch.setattr(_FailingCommit, "armed", True)
    with pytest.raises(sqlite3.OperationalError):
        if delete == "purge":
            store.purge_trashed_document("alice", trashed.document_id)
        elif delete == "expire":
            store.purge_expired_trash(now=datetime.now(tz=UTC) + timedelta(days=31))
        else:
            store.gc_unreferenced_cas()
    monkeypatch.setattr(_FailingCommit, "armed", False)
    assert store.cas.has(sha)
    if delete != "gc":
        assert [d.document_id for d, _ in store.list_trashed_documents("alice")] == [trashed.document_id]
    assert verify_library(store.data_dir)["ok"]


def test_a_crash_between_commit_and_unlink_leaves_only_an_unused_file(
    store: LibraryStore, trashed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as m:
        m.setattr(LibraryStore, "_unlink_unreferenced", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            store.purge_trashed_document("alice", trashed.document_id)
    report = verify_library(store.data_dir)
    assert report["ok"] and report["unreferenced_files"] == 1
    assert store.gc_unreferenced_cas()["deleted_blobs"] == 1
    assert not store.cas.has(trashed.source_sha256)


def test_the_same_file_ingested_again_before_the_unlink_is_kept(
    store: LibraryStore, trashed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = LibraryStore._unlink_unreferenced

    def ingest_first(self: LibraryStore, shas: Any) -> tuple[int, int]:
        monkeypatch.setattr(LibraryStore, "_unlink_unreferenced", real)
        assert _add(self).source_sha256 == trashed.source_sha256
        return real(self, shas)

    monkeypatch.setattr(LibraryStore, "_unlink_unreferenced", ingest_first)
    assert store.purge_trashed_document("alice", trashed.document_id)["freed_bytes"] == 0
    assert store.cas.has(trashed.source_sha256)
    assert verify_library(store.data_dir)["ok"]


def test_an_unremovable_file_does_not_fail_the_purge(
    store: LibraryStore, trashed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any) -> int:
        raise OSError(errno.EROFS, "read-only file system")

    with monkeypatch.context() as m:
        m.setattr(ContentAddressedStore, "delete_bytes", refuse)
        res = store.purge_trashed_document("alice", trashed.document_id)
    assert res == {"document_id": trashed.document_id, "purged": True, "freed_bytes": 0}
    assert store.gc_unreferenced_cas()["deleted_blobs"] == 1


@pytest.mark.parametrize(("table", "column"), storage_check.BLOB_REFERENCES)
def test_every_kind_of_reference_keeps_the_file(store: LibraryStore, table: str, column: str) -> None:
    sha = store.cas.put_bytes(table.encode())
    with sqlite3.connect(store.db_path) as conn:
        info = conn.execute(f"PRAGMA table_info({table})").fetchall()
        row = {c[1]: 1 if "INT" in c[2] else "x" for c in info if c[3] or c[5]}
        row[column] = sha
        marks = ",".join("?" for _ in row)
        conn.execute("PRAGMA ignore_check_constraints=ON")
        conn.execute(f"INSERT INTO {table} ({','.join(row)}) VALUES ({marks})", tuple(row.values()))
    store.gc_unreferenced_cas()
    assert store.cas.has(sha)


def test_gc_handles_more_files_than_sqlite_has_variables(
    store: LibraryStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    connect = sqlite3.connect

    def limited(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        conn = connect(*args, **kwargs)
        conn.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 999)
        return conn

    monkeypatch.setattr("accounts_library.store.sqlite3.connect", limited)
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    kept = _add(store)
    for i in range(400):
        store.cas.put_bytes(f"orphan {i}".encode())
    assert store.gc_unreferenced_cas(dry_run=True)["unreferenced_blobs"] == 400
    assert store.gc_unreferenced_cas(batch_size=400)["deleted_blobs"] == 400
    assert store.cas.list_sha256s() == [kept.source_sha256]


def test_nothing_about_a_deleted_document_is_left_behind(store: LibraryStore) -> None:
    doc = _add(store)
    with store._tx() as conn:
        section = conn.execute(
            "INSERT INTO sections(document_id, ordinal, locator, title, markdown) VALUES (?, 9, 'p', 't', 'm') RETURNING id",
            (doc.document_id,),
        ).fetchone()[0]
        conn.execute("INSERT INTO fts_english(rowid, body) VALUES (?, 'translated secret')", (section,))
        conn.execute(
            "INSERT INTO document_subaccounts(ledger_id, account_id, document_id, subaccount_id, source, updated_at) "
            "VALUES ('financial', ?, ?, 'eur', 'manual', 't')", (ACCOUNT, doc.document_id),
        )
    assert store.delete_document(doc.document_id)
    with store._read_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM fts_english WHERE fts_english MATCH 'secret'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM document_subaccounts").fetchone()[0] == 0


def test_a_document_purged_while_decoding_leaves_no_statement_data(store: LibraryStore) -> None:
    doc = _add(store)

    def decode(_raw: bytes, _facts: Any, _hints: Any) -> dict[str, Any]:
        store.delete_document(doc.document_id)
        raise ValueError("irrelevant")

    spec = DecoderSpec(name="slow", version=1, catalog_ids=("bank-alpha/slow",), decode=decode, source_kind="official")
    with pytest.raises(FileNotFoundError):
        decode_document(store, doc.document_id, spec)
    with store._read_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM extractions").fetchone()[0] == 0


def test_a_failing_disk_fails_the_write(store: LibraryStore, monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.fsync

    def fsync(fd: int) -> None:
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            raise OSError(errno.EIO, "I/O error")
        real(fd)

    if not os.path.isdir("/proc/self/fd"):
        pytest.skip("needs /proc")
    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(OSError, match="I/O error"):
        _add(store)
    monkeypatch.undo()
    assert store.list_documents("alice") == []


def test_verify_reports_without_writing(store: LibraryStore, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    lost, damaged = _add(store, "lost"), _add(store, "damaged")
    store.cas.put_bytes(b"unused")
    with sqlite3.connect(store.db_path) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert main(["verify", "--data-dir", str(tmp_path), "--check-hashes"]) == 0
    assert json.loads(capsys.readouterr().out)["unreferenced_files"] == 1

    store.cas.path_for(lost.source_sha256).unlink()
    store.cas.path_for(damaged.source_sha256).write_bytes(b"flipped")
    before = store.db_path.read_bytes()
    assert main(["verify", "--data-dir", str(tmp_path), "--check-hashes", "--immutable"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["missing_files"] == [lost.source_sha256]
    assert report["corrupted_files"] == [damaged.source_sha256]
    assert store.db_path.read_bytes() == before

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["verify", "--data-dir", str(empty)]) == 2
    assert list(empty.iterdir()) == [], "verify never creates a library"


def test_gc_command_only_counts_until_told_to_apply(
    store: LibraryStore, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    sha = store.cas.put_bytes(b"unused")
    assert main(["gc", "--data-dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == {"unreferenced_blobs": 1, "reclaimable_bytes": 6}
    assert store.cas.has(sha)
    assert main(["gc", "--data-dir", str(tmp_path), "--apply"]) == 0
    assert not store.cas.has(sha)
