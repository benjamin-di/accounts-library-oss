"""Taking everything out, and clearing the Trash: complete for the person, and never more than that."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest
from test_decoded_view import Env

from accounts_library.pins import PinnedDocumentError
from accounts_library.store import LibraryStore

ALICE, BOB = {"x-al-user": "alice"}, {"x-al-user": "bob"}
EXPORT = "/api/ledgers/financial/export"


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def _export(env: Env, user: dict[str, str]) -> tuple[zipfile.ZipFile, dict]:
    res = env.client.get(EXPORT, headers=user)
    assert res.status_code == 200 and res.headers["content-type"] == "application/zip"
    archive = zipfile.ZipFile(io.BytesIO(res.content))
    assert archive.testzip() is None
    return archive, json.loads(archive.read("manifest.json"))


def test_export_holds_every_original_the_person_can_see_and_no_other(env: Env) -> None:
    shared, hers, trashed = env.add("shared", "a"), env.add("hers", "b"), env.add("shared", "c")
    env.store.trash_document("alice", trashed.document_id)
    for user, expected in ((ALICE, {shared, hers}), (BOB, {shared})):
        archive, manifest = _export(env, user)
        by_sha = {hashlib.sha256(archive.read(e["path"])).hexdigest(): e for e in manifest["documents"]}
        assert set(by_sha) == {d.source_sha256 for d in expected}
        assert len(archive.namelist()) == len(expected) + 1
        assert manifest["left_out"] == 0
    assert env.client.get(EXPORT).status_code == 401
    assert env.client.get("/api/ledgers/other/export", headers=ALICE).status_code == 404


def test_export_names_are_unique_and_safe_to_unpack(env: Env) -> None:
    env.store.upsert_account(
        account_id="odd", institution="Bank", display_name="../../etc: A/B", owner_scope="ledger", channel="upload",
        created_by="alice",
    )
    for i, name in enumerate(("same.csv", "SAME.csv", "..\\..\\evil.csv", "x" * 300 + ".csv", "...")):
        env.store.ingest_bytes(
            f"a,b\n1,{i}\n".encode(), filename=name, account_id="odd", owner_scope="ledger", uploaded_by="alice",
            provider="bank", channel="upload",
        )
    names = [n for n in _export(env, ALICE)[0].namelist() if n != "manifest.json"]
    assert len({n.casefold() for n in names}) == 5
    for name in names:
        folder, _, leaf = name.partition("/")
        assert folder and leaf and "/" not in leaf and ".." not in name.split("/") and "\\" not in name
        assert len(leaf) <= 140


def test_export_stores_an_archive_once_and_lists_its_files(env: Env) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.csv", "a,b\n1,2\n")
    env.store.ingest_bytes(
        buf.getvalue(), filename="pack.zip", account_id="shared", owner_scope="ledger", uploaded_by="alice",
        provider="bank", channel="upload", accounting_role="bind",
    )
    archive, manifest = _export(env, ALICE)
    inner = next(e for e in manifest["documents"] if e["filename"] == "inner.csv")
    outer = next(e for e in manifest["documents"] if e["filename"] == "pack.zip")
    assert (inner["path"], inner["inside"]) == (None, outer["document_id"])
    assert archive.read(outer["path"]) == buf.getvalue()


def test_export_unpacks_when_an_account_is_called_like_the_manifest(env: Env, tmp_path: Path) -> None:
    for i, name in enumerate(("manifest.json", "MANIFEST.JSON")):
        env.store.upsert_account(
            account_id=f"m{i}", institution="Bank", display_name=name, owner_scope="ledger", channel="upload",
            created_by="alice",
        )
        env.add(f"m{i}", f"doc{i}")
    archive, manifest = _export(env, ALICE)
    top = {n.split("/")[0].casefold() for n in archive.namelist() if "/" in n}
    assert "manifest.json" not in top
    archive.extractall(tmp_path / "out")
    assert all((tmp_path / "out" / e["path"]).is_file() for e in manifest["documents"])


def test_export_stores_an_archives_files_when_the_archive_itself_is_lost(env: Env) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.csv", "a,b\n1,2\n")
    outer, _ = env.store.ingest_bytes(
        buf.getvalue(), filename="pack.zip", account_id="shared", owner_scope="ledger", uploaded_by="alice",
        provider="bank", channel="upload", accounting_role="bind",
    )
    env.store.cas.path_for(outer.source_sha256).unlink()
    archive, manifest = _export(env, ALICE)
    inner = next(e for e in manifest["documents"] if e["filename"] == "inner.csv")
    assert "inside" not in inner and archive.read(inner["path"]) == b"a,b\n1,2\n"
    assert manifest["left_out"] == 1


def test_export_reports_a_missing_file_and_stops_when_access_ends(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    lost, kept = env.add("shared", "a"), env.add("shared", "b")
    env.store.cas.path_for(lost.source_sha256).unlink()
    _, manifest = _export(env, ALICE)
    assert manifest["left_out"] == 1
    assert next(e for e in manifest["documents"] if e["path"] is None)["document_id"] == lost.document_id

    def denied(*_a: object, **_k: object) -> None:
        raise PermissionError("access ended")

    monkeypatch.setattr(LibraryStore, "get_document_raw", denied)
    archive, manifest = _export(env, ALICE)
    assert archive.namelist() == ["manifest.json"] and manifest["left_out"] == 2
    assert kept.document_id in {e["document_id"] for e in manifest["documents"]}


def test_export_keeps_one_file_in_memory_at_a_time() -> None:
    from types import SimpleNamespace

    from accounts_library.export import export_zip

    docs = [
        SimpleNamespace(
            document_id=f"d{i}", account_id="a", title="", filename=f"{i}.bin", artifact_family="other", period_start=None,
            period_end=None, captured_at="", owner_scope="ledger", source_sha256="", parent_document_id=None,
        )
        for i in range(5)
    ]
    chunks = list(export_zip(docs, {}, lambda _id: bytes(1_000_000), ledger_name="x", exported_at="t"))  # type: ignore[arg-type]
    assert len(chunks) == 6 and max(map(len, chunks)) < 1_010_000


def _empty(env: Env, user: dict[str, str], account: str, *, confirm: bool = True):
    payload: dict[str, object] = {"ledger_id": "financial", "account_id": account}
    if confirm and user and account:
        listing = env.client.get(f"/api/trash?ledger_id=financial&account_id={account}", headers=user)
        if listing.status_code == 200 and listing.json().get("snapshot_id"):
            payload["snapshot_id"] = listing.json()["snapshot_id"]
    return env.client.post("/api/trash/empty", headers=user, json=payload)


def test_empty_trash_clears_one_account_and_nothing_else(env: Env) -> None:
    trashed = [env.add("shared", f"t{i}") for i in range(3)]
    live, private = env.add("shared", "live"), env.add("hers", "private")
    for doc in (*trashed, private):
        env.store.trash_document("alice", doc.document_id)
    body = _empty(env, ALICE, "shared").json()
    assert (body["deleted"], body["kept"]) == (3, {}) and body["freed_bytes"] > 0
    assert [env.store.cas.has(d.source_sha256) for d in (*trashed, live, private)] == [False] * 3 + [True] * 2
    assert [d.document_id for d, _ in env.store.list_trashed_documents("alice")] == [private.document_id]


def test_empty_trash_keeps_pinned_documents_and_says_so(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    pinned, other = env.add("shared", "p"), env.add("shared", "o")
    for doc in (pinned, other):
        env.store.trash_document("alice", doc.document_id)
    real = LibraryStore._purge_document_conn

    def refuse(self: LibraryStore, conn, document_id: str, **kwargs):
        if document_id == pinned.document_id:
            raise PinnedDocumentError([{"consumer": "x", "pin_ref": "y", "sha256": pinned.source_sha256}])
        return real(self, conn, document_id, **kwargs)

    monkeypatch.setattr(LibraryStore, "_purge_document_conn", refuse)
    body = _empty(env, ALICE, "shared").json()
    assert (body["deleted"], body["kept"]) == (1, {pinned.document_id: "pinned_by_consumer"})
    assert env.store.cas.has(pinned.source_sha256)


def test_empty_trash_is_refused_for_others(env: Env) -> None:
    doc = env.add("hers")
    env.store.trash_document("alice", doc.document_id)
    assert _empty(env, BOB, "hers").status_code == 404
    assert _empty(env, {}, "hers").status_code == 401
    assert _empty(env, ALICE, "").status_code == 400
    assert env.store.cas.has(doc.source_sha256)


@pytest.mark.parametrize("account", ["hers", "missing"])
def test_hidden_and_missing_trash_accounts_are_indistinguishable(env: Env, account: str) -> None:
    res = env.client.get(f"/api/trash?account_id={account}", headers=BOB)
    assert res.status_code == 404 and res.json() == {"error": "not_found"}
    with pytest.raises(KeyError):
        env.store.list_trashed_documents("bob", account_id=account)
    with pytest.raises(KeyError):
        env.store.trash_account_snapshot("bob", account)


@pytest.mark.parametrize("scope", ["private", "restricted"])
def test_trash_follows_current_account_even_with_a_shared_binding(env: Env, scope: str) -> None:
    doc = env.add("shared", "hidden")
    env.store.trash_document("alice", doc.document_id)
    before = env.client.get("/api/trash?account_id=shared", headers=BOB).json()
    assert before["total_count"] == 1
    env.store.upsert_account(
        account_id="shared", institution="Bank", display_name="Shared", owner_scope=scope,
        owner_person="alice" if scope == "private" else "", created_by="alice", channel="upload",
    )
    scoped = env.client.get("/api/trash?account_id=shared", headers=BOB)
    assert scoped.status_code == 404 and scoped.json() == {"error": "not_found"}
    all_trash = env.client.get("/api/trash", headers=BOB).json()
    assert all_trash["counts"] == {} and all_trash["total_count"] == 0 and all_trash["documents"] == []
    assert env.store.get_trashed_document("bob", doc.document_id) is None
    assert env.store.list_trashed_documents("bob") == []
    assert env.store.count_trashed_documents("bob") == {}
    with pytest.raises(KeyError):
        env.store.list_trashed_documents("bob", account_id="shared")
    with pytest.raises(KeyError):
        env.store.trash_account_snapshot("bob", "shared")
    for media in ("raw", "preview", "clean"):
        assert env.client.get(f"/api/documents/{doc.document_id}/{media}", headers=BOB).status_code == 404
    for operation in (env.store.restore_document, env.store.purge_trashed_document):
        with pytest.raises(FileNotFoundError):
            operation("bob", doc.document_id)
    denied = env.client.post(
        "/api/trash/empty", headers=BOB, json={"account_id": "shared", "snapshot_id": before["snapshot_id"]},
    )
    assert denied.status_code == 404
    assert env.store.cas.has(doc.source_sha256)
    if scope == "private":
        assert env.store.trash_account_snapshot("alice", "shared")["total_count"] == 1
    else:
        assert env.store.count_trashed_documents("alice") == {}
