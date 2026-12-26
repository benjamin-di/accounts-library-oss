"""The change log: every move, share and deletion is there, for exactly the people it concerns."""

from __future__ import annotations

import random
import sqlite3
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_decoded_view import Env

from accounts_library.store import LibraryStore


class Log(Env):
    def changes(self, user: str = "alice", **params: Any) -> list[dict[str, Any]]:
        res = self.client.get("/api/events", headers={"x-al-user": user}, params={"view": "changes", **params})
        assert res.status_code == 200, res.text
        return res.json()["changes"]

    def said(self, user: str = "alice", **params: Any) -> list[tuple[str, str, str]]:
        return [(c["action"], c["subject"], c["account_name"]) for c in self.changes(user, **params)]

    def move(self, doc: Any, account: str, scope: str, actor: str = "alice") -> None:
        self.store.reclassify_document_with_merge(
            doc.document_id, account_id=account, owner_scope=scope, actor=actor, allow_scope_widen=True
        )


@pytest.fixture
def env(tmp_path: Path) -> Log:
    log = Log(tmp_path)
    log.store.upsert_account(
        account_id="second", institution="Bank", display_name="Second", owner_scope="ledger", created_by="alice",
        channel="upload",
    )
    return log


def test_trash_restore_and_permanent_deletion_are_recorded_with_the_person(env: Log) -> None:
    doc = env.add("shared", "may")
    env.store.trash_document("bob", doc.document_id)
    env.store.restore_document("alice", doc.document_id)
    env.store.trash_document("alice", doc.document_id)
    got = [(c["actor"], c["action"], c["subject"], c["openable"]) for c in env.changes("bob")]
    assert got == [
        ("alice", "trashed", doc.title, False), ("alice", "restored", doc.title, False), ("bob", "trashed", doc.title, False),
    ]
    env.store.purge_trashed_document("alice", doc.document_id)
    assert [(c["actor"], c["action"], c["subject"]) for c in env.changes("bob")] == [("alice", "deleted", doc.title)]


def test_the_automatic_purge_is_recorded_as_automatic(env: Log) -> None:
    doc = env.add("shared", "old")
    env.store.trash_document("alice", doc.document_id)
    env.store.purge_expired_trash(now=datetime.now(tz=UTC) + timedelta(days=31))
    assert (env.changes()[0]["actor"], env.changes()[0]["action"]) == ("system", "deleted")


def test_a_failed_change_leaves_no_entry(env: Log, monkeypatch: pytest.MonkeyPatch) -> None:
    doc = env.add("shared", "x")
    env.store.trash_document("alice", doc.document_id)

    def fail(*_a: object, **_k: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(LibraryStore, "_release_blobs_conn", fail)
    with pytest.raises(RuntimeError):
        env.store.purge_trashed_document("alice", doc.document_id)
    assert [c["action"] for c in env.changes()] == ["trashed"]


def test_moves_between_shared_accounts_name_both(env: Log) -> None:
    doc = env.add("shared", "x")
    env.move(doc, "second", "ledger", actor="bob")
    (entry,) = env.changes("alice")
    assert (entry["actor"], entry["action"], entry["detail"], entry["account_name"]) == ("bob", "moved", "Shared", "Second")
    assert env.said(account_id="second") and not env.said(account_id="shared")
    env.move(doc, "second", "ledger")
    assert len(env.changes()) == 1, "saving without a change is not a change"


def test_sharing_a_private_document_does_not_reveal_where_it_came_from(env: Log) -> None:
    doc = env.add("hers", "x")
    env.store.trash_document("alice", doc.document_id)
    env.store.restore_document("alice", doc.document_id)
    assert env.said("bob") == []
    env.move(doc, "shared", "ledger")
    (entry,) = env.changes("bob")
    assert (entry["action"], entry["account_name"], entry["detail"]) == ("shared", "Shared", "")
    assert "hers" not in str(entry).lower()
    assert len(env.changes("alice")) == 3


def test_making_a_document_private_hides_its_name_from_the_others_for_good(env: Log) -> None:
    doc = env.add("shared", "secret-plan")
    env.move(doc, "second", "ledger")
    env.move(doc, "hers", "private")
    assert env.said("bob") == [("made_private", "", "Second")]
    assert doc.title in str(env.changes("alice"))
    env.store.trash_document("alice", doc.document_id)
    env.store.purge_trashed_document("alice", doc.document_id)
    assert env.said("bob") == [("made_private", "", "Second")], "deleting it must not bring its old entries back"


def test_entries_of_an_account_that_became_private_disappear_for_others(env: Log) -> None:
    doc = env.add("second", "x")
    env.store.trash_document("alice", doc.document_id)
    assert env.said("bob")
    with env.store._tx() as conn:
        conn.execute("UPDATE accounts SET owner_scope = 'private', owner_person = 'alice' WHERE account_id = 'second'")
    assert env.said("bob") == [] and env.said("alice")


def test_members_and_household_sharing_are_recorded(env: Log) -> None:
    lid = env.store.create_personal_ledger("alice", display_name="Side")["ledger_id"]
    env.store.set_ledger_member(lid, "bob", "viewer", granted_by="alice")
    env.store.set_workspace_connection(lid, enabled=True, actor="alice")
    env.store.set_workspace_connection(lid, enabled=True, actor="alice")
    env.store.set_workspace_connection(lid, enabled=False, actor="alice")
    env.store.remove_ledger_member(lid, "bob", actor="bob")
    got = [(c["actor"], c["action"], c["subject"], c["detail"]) for c in env.changes(ledger_id=lid)]
    assert got == [
        ("bob", "member_left", "bob", ""), ("alice", "household_disconnected", "", ""),
        ("alice", "household_connected", "", ""), ("alice", "member_role", "bob", "viewer"),
    ]
    assert env.client.get("/api/events", headers={"x-al-user": "bob"}, params={"view": "changes", "ledger_id": lid}).status_code == 403


def test_older_entries_page_without_gaps(env: Log) -> None:
    for i in range(5):
        env.store.trash_document("alice", env.add("shared", f"d{i}").document_id)
    first = env.client.get("/api/events", headers={"x-al-user": "alice"}, params={"view": "changes", "limit": 3}).json()
    rest = env.client.get(
        "/api/events", headers={"x-al-user": "alice"},
        params={"view": "changes", "limit": 3, "before": first["changes"][-1]["id"]},
    ).json()
    ids = [c["id"] for c in (*first["changes"], *rest["changes"])]
    assert (len(ids), ids, first["has_more"], rest["has_more"]) == (5, sorted(ids, reverse=True), True, False)
    assert env.client.get("/api/events", headers={"x-al-user": "alice"}, params={"view": "changes", "before": "x"}).status_code == 400


def test_entries_about_a_restricted_document_are_shown_to_nobody(env: Log) -> None:
    doc = env.add("shared", "one")
    env.store.trash_document("alice", doc.document_id)
    with env.store._tx() as conn:
        conn.execute("UPDATE documents SET owner_scope = 'restricted' WHERE document_id = ?", (doc.document_id,))
    assert env.said("alice") == env.said("bob") == []
    env.store.delete_document(doc.document_id, actor="alice")
    assert env.said("alice") == env.said("bob") == []


def _twice(env: Log, first: str, second: str, scope: str = "ledger", second_scope: str = "", ledger: str = "financial") -> list[Any]:
    """The same file in two accounts: moving the first into the second one's account merges them."""
    env.n = getattr(env, "n", 0) + 1
    return [
        env.store.ingest_bytes(
            f"Date,Amount\n2026-01-31,{env.n}\n".encode(), filename="secret-plan.csv", account_id=account, owner_scope=sc,
            uploaded_by="alice", provider="bank", channel="upload", accounting_role="bind", ledger_id=lid,
        )[0]
        for account, sc, lid in ((first, scope, "financial"), (second, second_scope or scope, ledger))
    ]


def test_restricting_a_document_leaves_no_entry_for_anybody(env: Log) -> None:
    doc, copy = _twice(env, "shared", "second")
    env.store.trash_document("alice", doc.document_id)
    env.store.restore_document("alice", doc.document_id)
    env.move(copy, "second", "restricted")
    env.move(doc, "shared", "restricted")
    assert env.changes("alice") == env.changes("bob") == []
    _, merged = env.store.reclassify_document_with_merge(
        doc.document_id, account_id="second", owner_scope="restricted", actor="alice", allow_scope_widen=True
    )
    assert merged and env.changes("alice") == env.changes("bob") == []


def test_the_store_checks_access_like_the_other_lists(env: Log) -> None:
    with pytest.raises(PermissionError):
        env.store.list_changes("bob", viewer_groups=[], require_ledger_groups=True)


def test_merging_a_private_copy_into_a_shared_one_keeps_the_shared_history(env: Log) -> None:
    mine, shared = _twice(env, "hers", "second", "private", "ledger")
    env.store.trash_document("bob", shared.document_id)
    env.store.restore_document("bob", shared.document_id)
    env.store.trash_document("alice", mine.document_id)
    env.store.restore_document("alice", mine.document_id)
    env.move(mine, "second", "ledger")
    assert [(c["actor"], c["action"]) for c in env.changes("bob")] == [
        ("alice", "shared"), ("bob", "restored"), ("bob", "trashed"),
    ]


def test_a_merged_document_takes_its_history_along(env: Log) -> None:
    gone, kept = _twice(env, "shared", "second")
    env.store.trash_document("alice", gone.document_id)
    env.store.restore_document("alice", gone.document_id)
    env.move(gone, "second", "ledger")
    assert env.store.get_document("alice", gone.document_id) is None
    assert [(c["action"], c["document_id"]) for c in env.changes("bob")] == [
        ("moved", kept.document_id), ("restored", kept.document_id), ("trashed", kept.document_id),
    ]


def test_a_document_that_leaves_for_another_workspace_is_named_only_there(env: Log) -> None:
    lid = env.store.create_personal_ledger("alice", display_name="Side")["ledger_id"]
    env.store.upsert_account(
        account_id="side", ledger_id=lid, institution="Bank", display_name="Side account", owner_scope="ledger",
        created_by="alice", channel="upload",
    )
    doc = env.add("shared", "plan")
    env.store.trash_document("alice", doc.document_id)
    env.store.restore_document("alice", doc.document_id)
    env.store.reclassify_document_with_merge(
        doc.document_id, account_id="side", owner_scope="ledger", ledger_id=lid, actor="alice", allow_scope_widen=True
    )
    assert env.said("bob") == env.said("alice") == [("moved_away", "", "Shared")]
    assert env.said("alice", ledger_id=lid) == [("moved_in", doc.title, "Side account")]


def test_a_deletion_is_named_to_those_who_could_see_the_document_then(env: Log) -> None:
    """It cannot become private any more, so what happens to its account later changes nothing but the account's name."""
    shared, private = env.add("second", "one"), env.add("hers", "two")
    for doc in (shared, private):
        env.store.trash_document("alice", doc.document_id)
        env.store.purge_trashed_document("alice", doc.document_id)
    with env.store._tx() as conn:
        conn.execute("UPDATE accounts SET owner_scope = 'private', owner_person = 'alice' WHERE account_id = 'second'")
    assert env.said("bob") == [("deleted", shared.title, "")]
    assert env.said("bob", account_id="second") == []
    assert env.said("alice") == [("deleted", private.title, "Hers"), ("deleted", shared.title, "Second")]


@pytest.mark.parametrize("seed", range(6))
def test_no_sequence_of_changes_names_anything_the_reader_cannot_see(env: Log, seed: int) -> None:
    """Random moves, merges, uploads, deletions and account edits, checked after every step against the plain rule."""
    rnd, store = random.Random(seed), env.store
    ledgers = {"financial": ["alice", "bob"]}
    for who in ("alice", "bob"):
        ledgers[store.create_personal_ledger(who, display_name=who)["ledger_id"]] = [who]
    accounts = [(f"{lid}-{i}", lid) for lid in ledgers for i in range(4)]
    scopes = [("ledger", ""), ("private", "alice"), ("private", "bob"), ("restricted", "")]

    def set_account(aid: str, lid: str) -> None:
        if rnd.random() < 0.15:  # the account moves to another workspace; its documents stay where they are
            lid = rnd.choice(list(ledgers))
        scope, owner = rnd.choices(scopes, [6, 3, 3, 1 if lid == "financial" else 0])[0]
        store.upsert_account(
            account_id=aid, ledger_id=lid, institution="Bank", display_name=f"account {aid}", owner_scope=scope,
            owner_person=owner, created_by=owner or "alice", channel="upload",
        )

    for aid, lid in accounts:
        set_account(aid, lid)

    def everything(reader: str, lid: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        more = True
        while more:
            page, more = store.list_changes(reader, ledger_id=lid, limit=200, before=out[-1]["id"] if out else None)
            out += page
        return out

    def rows(sql: str) -> list[Any]:
        with store.read_snapshot() as conn:
            return conn.execute(sql).fetchall()

    def visible() -> tuple[dict[tuple[str, str], dict[str, str]], dict[tuple[str, str], set[str]]]:
        def sees(scope: str, owner: str, who: str) -> bool:
            return scope == "ledger" or (scope == "private" and owner == who)

        acc = {r["account_id"]: r for r in rows("SELECT * FROM accounts")}
        docs = rows("SELECT * FROM documents")
        names: dict[tuple[str, str], dict[str, str]] = {}
        titles: dict[tuple[str, str], set[str]] = {}
        for lid, members in ledgers.items():
            for who in members:
                seen = {a for a, r in acc.items() if r["ledger_id"] == lid
                        and sees(r["owner_scope"], r["owner_person"] or r["created_by"], who)}
                names[lid, who] = {acc[a]["display_name"]: a for a in seen}
                titles[lid, who] = {d["title"] for d in docs if d["ledger_id"] == lid and d["account_id"] in seen
                                    and sees(d["owner_scope"], d["uploaded_by"], who)}
        return names, titles

    deleted: dict[tuple[str, str], set[str]] = {(lid, who): set() for lid, members in ledgers.items() for who in members}
    audience: dict[int, set[tuple[str, str]]] = {}
    written: dict[int, dict[str, Any]] = {}
    done: Counter[str] = Counter()
    ops = {"add": 4, "move": 6, "trash": 4, "restore": 4, "purge": 4, "delete": 1, "account": 2, "expire": 0.2, "drop": 1}
    for step in range(250):
        titles_before = visible()[1]
        existing = {r["document_id"]: r for r in rows("SELECT * FROM documents")}
        op = rnd.choices(list(ops), list(ops.values()))[0]
        aid, home = rnd.choice(accounts)
        target = next(iter(rows(f"SELECT * FROM accounts WHERE account_id = '{aid}'")), None)
        # Upload titles include the unique step number. Sorting random UUIDs changes the trace even with a fixed seed.
        doc = rnd.choice(sorted(existing.values(), key=lambda row: row["title"])) if existing else None
        who = rnd.choice(ledgers[doc["ledger_id"] if doc else home])
        try:
            if op == "account":
                set_account(aid, home)
            elif op == "expire":
                store.purge_expired_trash(now=datetime.now(tz=UTC) + timedelta(days=31))
            elif target is None:
                continue
            elif op == "drop":
                store.delete_empty_account(aid, ledger_id=target["ledger_id"])
            elif op == "add":
                store.ingest_bytes(
                    f"Date,Amount\n2026-01-31,{rnd.randrange(5)}\n".encode(), filename="f.csv", title=f"document {step}",
                    account_id=aid, ledger_id=target["ledger_id"], owner_scope=target["owner_scope"],
                    uploaded_by=rnd.choice(ledgers[target["ledger_id"]]), provider="bank", channel="upload", accounting_role="bind",
                )
            elif doc is None:
                continue
            elif op == "move":
                store.reclassify_document_with_merge(
                    doc["document_id"], account_id=aid, ledger_id=target["ledger_id"], owner_scope=target["owner_scope"],
                    actor=rnd.choice([who, who, None]), allow_scope_widen=True,
                )
            elif op == "delete":
                store.delete_document(doc["document_id"], actor=who)
            else:
                call = {"trash": store.trash_document, "restore": store.restore_document, "purge": store.purge_trashed_document}[op]
                call(who, doc["document_id"], ledger_id=doc["ledger_id"])
        except (PermissionError, ValueError, KeyError, FileNotFoundError, RuntimeError, sqlite3.IntegrityError):
            pass
        else:
            done[op] += 1
        names, titles = visible()
        if op in ("purge", "delete", "expire"):
            left = {r["document_id"] for r in rows("SELECT document_id FROM documents")}
            for gone in (r for d, r in existing.items() if d not in left):
                for key, seen in titles_before.items():
                    if key[0] == gone["ledger_id"] and gone["title"] in seen:
                        deleted[key].add(gone["title"])
        remaining = {r["document_id"]: r["title"] for r in rows("SELECT document_id, title FROM documents")}
        log = {r["id"]: dict(r) for r in rows("SELECT * FROM change_log")}
        assert written.keys() <= log.keys(), "an entry was removed"
        for number, row in log.items():
            if number not in written:
                # A deletion, and what left an account, is for those who saw it before; anything else for those who see it now.
                if row["action"] == "deleted":
                    side, title = titles_before, row["subject"]
                elif row["action"] in ("trashed", "restored") or not row["document_id"]:
                    side, title = titles_before, doc["title"] if doc else ""
                else:
                    side, title = titles, remaining[row["document_id"]]
                audience[number] = {key for key, seen in side.items() if key[0] == row["ledger_id"] and title in seen}
                stamped = {(row["ledger_id"], m) for m in ledgers[row["ledger_id"]] if row["visible_to"] in ("", m)}
                assert stamped == audience[number], (step, op, row)
            elif row != written[number]:
                was = written[number]["document_id"]
                assert op == "move" and doc and was == doc["document_id"] and was not in remaining, "an entry was rewritten"
                assert row["document_id"] in remaining and {**row, "document_id": was} == written[number]
        written = log
        for (lid, reader), seen in titles.items():
            changes = everything(reader, lid)
            for c in changes:
                where = (step, op, reader, c)
                assert (lid, reader) in audience[c["id"]], where
                assert c["subject"] in (deleted[lid, reader] if c["action"] == "deleted" else seen | {""}), where
                assert (c["account_name"], c["account_id"]) in {("", ""), *names[lid, reader].items()}, where
                assert c["detail"] in ({*names[lid, reader], ""} if c["action"] == "moved" else {""}), where
            assert {c["subject"] for c in changes if c["action"] == "deleted"} == deleted[lid, reader]
    assert min(done[op] for op in ops if op != "expire") > 0, done


def test_changing_only_the_sharing_of_a_document_nobody_else_saw_is_not_a_move(env: Log) -> None:
    doc = env.add("second", "one")
    with env.store._tx() as conn:
        conn.execute("UPDATE accounts SET owner_scope = 'private', owner_person = 'alice' WHERE account_id = 'second'")
    env.move(doc, "second", "private")
    assert env.changes("alice") == env.changes("bob") == []
