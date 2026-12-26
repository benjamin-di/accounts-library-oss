"""Household Accounts sharing (`household-workspaces`): who may read what, and when it changes."""

from __future__ import annotations

import itertools
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from accounts_library import workspace_access
from accounts_library.decode_service import store_extraction_conn
from accounts_library.models import DEFAULT_LEDGER_ID, WORKSPACES_CONSUMER
from accounts_library.store import LibraryStore
from accounts_library.web_api import build_web_routes

ISSUER = "https://id.example.test"
LEGACY = "bookkeeping-app"
LEGACY_TOKEN = "legacy-tok-synthetic-0001-padding-32chars"
WS_TOKEN = "ws-tok-synthetic-0002-padding-32chars!!!"
WS_HDR = {"Authorization": f"Bearer {WS_TOKEN}"}
ALICE = {"X-AL-User": "alice"}
BOB = {"X-AL-User": "bob"}


def _seed_promoted_extraction(store: LibraryStore, sha256: str) -> None:
    payload = {
        "schema": "extraction/1",
        "decoder": "synthetic-bank",
        "decoder_version": 1,
        "source_sha256": sha256,
        "catalog_id": None,
        "source_kind": "official",
        "status": "decoded",
        "error": "",
        "period": {"start": "2026-01-01", "end": "2026-01-31"},
        "accounts": [
            {
                "ref": "acct1",
                "currency": "EUR",
                "iban": "",
                "number": "",
                "product": "Checking",
                "section": "",
                "holder": "",
            }
        ],
        "entries": [
            {
                "account_ref": "acct1",
                "locator": "p1:1",
                "date": "2026-01-15",
                "booking_date": "2026-01-15",
                "transaction_date": "2026-01-15",
                "value_date": "2026-01-15",
                "timestamp": "",
                "amount": "200.00",
                "currency": "EUR",
                "description": "Salary Deposit",
                "issuer_id": "tx-001",
                "type_raw": "credit",
                "running_balance": "1200.00",
                "status": "booked",
                "fee": "0",
                "original_amount": None,
                "original_currency": "",
                "fx_rate": None,
                "counterparty": "Acme Corp",
                "flags": [],
                "meta": {},
            }
        ],
        "balances": [
            {
                "account_ref": "acct1",
                "date": "2026-01-01",
                "amount": "1000.00",
                "currency": "EUR",
                "kind": "opening",
                "locator": "p1:open",
            },
            {
                "account_ref": "acct1",
                "date": "2026-01-31",
                "amount": "1200.00",
                "currency": "EUR",
                "kind": "closing",
                "locator": "p1:close",
            },
        ],
        "notes": [],
        "feed": None,
    }
    with store._tx() as conn:
        store_extraction_conn(conn, store, payload)
        conn.execute(
            """
            INSERT INTO decoder_promotions (decoder, decoder_version, promoted_at, evidence_sha256, promoted_by, accepted_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("synthetic-bank", 1, "2026-01-31T00:00:00Z", "a" * 64, "tester", "{}"),
        )


class Library:
    """Alice's personal workspace with one shared and one private account, one decoded file in each."""

    def __init__(self, root: Path) -> None:
        self.store = LibraryStore(root, external_extractor_configured=False)
        for person in ("alice", "bob"):
            self.store.resolve_identity(
                issuer=ISSUER, sub=f"sub-{person}", claimed_person_id=person, display_name=person.title()
            )
        self.lid = self.store.ensure_personal_ledger("alice", display_name="Alice")["ledger_id"]
        self.store.set_ledger_member(self.lid, "bob", "editor", granted_by="alice")
        self.shared = self.add_account("shared")
        self.private = self.add_account("private", owner_scope="private")
        self.doc = self.add_document(self.shared, "shared")
        self.private_doc = self.add_document(self.private, "private", owner_scope="private")

        def _auth(request: Any) -> dict[str, Any] | None:
            user = (request.headers.get("x-al-user") or "").strip().lower()
            return {"person_id": user, "name": user, "groups": ["accounts-library"]} if user else None

        self.client = TestClient(
            Starlette(
                routes=build_web_routes(
                    self.store,
                    auth_resolver=_auth,
                    internal_consumer_tokens=f"{LEGACY}:{LEGACY_TOKEN},{WORKSPACES_CONSUMER}:{WS_TOKEN}",
                    allowed_persons=frozenset({"alice", "bob"}),
                    require_ledger_groups=False,
                )
            )
        )

    def add_account(self, slug: str, *, owner_scope: str = "ledger") -> str:
        aid = f"{self.lid}:{slug}"
        self.store.upsert_account(
            account_id=aid,
            ledger_id=self.lid,
            institution="Nord Bank",
            display_name=slug.title(),
            account_class="cash",
            owner_scope=owner_scope,
            owner_person="alice" if owner_scope == "private" else "",
            created_by="alice",
            channel="upload",
            currency="EUR",
        )
        return aid

    def add_document(self, account_id: str, body: str, *, owner_scope: str = "ledger") -> Any:
        doc, _ = self.store.ingest_bytes(
            f"%PDF-1.4\n%{body}\n".encode(),
            filename=f"{body}.pdf",
            account_id=account_id,
            owner_scope=owner_scope,
            uploaded_by="alice",
            provider="nord-bank",
            channel="upload",
            ledger_id=self.lid,
            accounting_role="bind",
        )
        _seed_promoted_extraction(self.store, doc.source_sha256)
        return doc

    def toggle(self, enabled: bool, account_id: str | None = None, headers: dict[str, str] = ALICE) -> Any:
        body: dict[str, Any] = {"enabled": enabled}
        if account_id is not None:
            body["account_id"] = account_id
        return self.client.post(f"/api/ledgers/{self.lid}/household-connect", headers=headers, json=body)

    def internal(self, route: str, **params: Any) -> Any:
        return self.client.get(
            route, headers=WS_HDR, params={"consumer": WORKSPACES_CONSUMER, "ledger_id": self.lid, **params}
        )

    def extractions(self, **params: Any) -> dict[str, Any]:
        res = self.internal("/internal/v1/extractions", **params)
        assert res.status_code == 200, res.text
        return res.json()

    def epoch(self) -> int:
        return int(self.extractions()["promotion_epoch"])

    def discovered(self, person: str = "alice") -> list[dict[str, Any]]:
        res = self.client.get(
            "/internal/ledgers/for-owner",
            headers=WS_HDR,
            params={"consumer": WORKSPACES_CONSUMER, "issuer": ISSUER, "sub": f"sub-{person}"},
        )
        assert res.status_code == 200
        return res.json()["ledgers"]

    def readable(self, sha256: str) -> set[str]:
        """Internal routes that currently hand this file (or its data) to household-workspaces."""
        routes = set()
        if any(b["sha256"] == sha256 for b in self.internal("/internal/bindings").json()["bindings"]):
            routes.add("bindings")
        if any(e["source_sha256"] == sha256 for e in self.extractions()["extractions"]):
            routes.add("extractions")
        if self.internal(f"/internal/cas/{sha256}").status_code == 200:
            routes.add("cas")
        return routes

    def sql(self, statement: str, *params: Any) -> None:
        with self.store._tx() as conn:
            conn.execute(statement, params)


ALL_ROUTES = {"bindings", "extractions", "cas"}


@pytest.fixture
def lib(tmp_path: Path) -> Library:
    return Library(tmp_path)


def test_nothing_is_readable_until_the_owner_connects(lib: Library) -> None:
    assert lib.readable(lib.doc.source_sha256) == set()
    assert lib.discovered() == []
    assert lib.internal("/internal/accounts").json()["accounts"] == []

    assert lib.toggle(True, headers=BOB).status_code == 403
    assert lib.client.get(f"/api/ledgers/{lib.lid}/household-connect", headers=BOB).status_code == 403
    assert lib.discovered() == []

    state = lib.toggle(True).json()
    assert state["connected"] and state["has_consent"] and state["can_manage"]
    assert [a["account_id"] for a in state["accounts"]] == [lib.shared], "private accounts are never listed"
    assert lib.readable(lib.doc.source_sha256) == ALL_ROUTES
    assert lib.readable(lib.private_doc.source_sha256) == set()
    assert [a["account_id"] for a in lib.internal("/internal/accounts").json()["accounts"]] == [lib.shared]
    assert [a["account_id"] for a in lib.internal("/internal/coverage").json()["accounts"]] == [lib.shared]
    (found,) = lib.discovered()
    assert (found["account_count"], found["total_document_count"], found["decoded_document_count"]) == (1, 1, 1)
    assert lib.discovered("bob") == [], "an editor does not own the workspace"


def test_group_managed_household_ledger_can_never_be_connected(lib: Library) -> None:
    store = lib.store
    store.upsert_ledger(
        ledger_id=DEFAULT_LEDGER_ID, display_name="Household", consumers=[LEGACY, WORKSPACES_CONSUMER]
    )
    store.upsert_account(
        account_id="household-checking", institution="Nord Bank", display_name="Checking",
        owner_scope="ledger", channel="upload", consumers=[LEGACY, WORKSPACES_CONSUMER],
    )
    res = lib.client.post(
        f"/api/ledgers/{DEFAULT_LEDGER_ID}/household-connect", headers=ALICE, json={"enabled": True}
    )
    assert res.status_code == 403
    # Not even with the name in consumers_json and a grant row forced into the database.
    lib.sql("INSERT INTO workspace_grants VALUES (?, 'alice', '2026-01-01T00:00:00Z')", DEFAULT_LEDGER_ID)
    for path in ("/internal/accounts", "/internal/bindings", "/internal/coverage", "/internal/v1/extractions"):
        payload = lib.internal(path, ledger_id=DEFAULT_LEDGER_ID).json()
        assert next(v for v in payload.values() if isinstance(v, list)) == [], path


def test_visibility_rule_holds_on_every_route_for_every_combination(lib: Library) -> None:
    """The rule in workspace_access's docstring, checked as an oracle over all 256 states."""
    lib.toggle(True)
    sha, doc_id = lib.doc.source_sha256, lib.doc.document_id
    flags = ("acl", "active", "granted", "acct_shared", "included", "doc_shared", "bnd_shared", "bound")
    for values in itertools.product((True, False), repeat=len(flags)):
        f = dict(zip(flags, values, strict=True))
        with lib.store._tx() as conn:
            conn.execute(
                "UPDATE ledgers SET required_group = ?, status = ? WHERE ledger_id = ?",
                ("__al_acl__" if f["acl"] else "some-group", "active" if f["active"] else "archived", lib.lid),
            )
            workspace_access.set_ledger_grant(conn, lib.lid, enabled=f["granted"], actor="alice", now="t")
            conn.execute(
                "UPDATE accounts SET owner_scope = ? WHERE account_id = ?",
                ("ledger" if f["acct_shared"] else "private", lib.shared),
            )
            workspace_access.set_account_excluded(
                conn, lib.lid, lib.shared, excluded=not f["included"], actor="alice", now="t"
            )
            conn.execute(
                "UPDATE documents SET owner_scope = ? WHERE document_id = ?",
                ("ledger" if f["doc_shared"] else "private", doc_id),
            )
            conn.execute(
                "UPDATE document_bindings SET owner_scope = ?, accounting_role = ? WHERE document_id = ?",
                ("ledger" if f["bnd_shared"] else "private", "bind" if f["bound"] else "skip", doc_id),
            )
        expected = ALL_ROUTES if all(values) else set()
        assert lib.readable(sha) == expected, f
        counted = sum(entry["total_document_count"] for entry in lib.discovered())
        assert counted == (1 if all(values) else 0), f


def test_excluding_an_account_survives_reconnecting(lib: Library) -> None:
    lib.toggle(True)
    state = lib.toggle(False, lib.shared).json()
    assert state["connected"] and not state["accounts"][0]["connected"]
    assert lib.readable(lib.doc.source_sha256) == set()

    lib.toggle(False)
    assert lib.discovered() == []
    assert not lib.toggle(True).json()["accounts"][0]["connected"], "reconnecting must not widen access"
    assert lib.readable(lib.doc.source_sha256) == set()

    assert lib.toggle(True, lib.shared).json()["accounts"][0]["connected"]
    assert lib.readable(lib.doc.source_sha256) == ALL_ROUTES


def test_accounts_added_after_connecting_are_shared_and_private_ones_are_not(lib: Library) -> None:
    lib.toggle(True)
    later = lib.add_document(lib.add_account("later"), "later")
    secret = lib.add_document(lib.add_account("secret", owner_scope="private"), "secret", owner_scope="private")
    assert lib.readable(later.source_sha256) == ALL_ROUTES
    assert lib.readable(secret.source_sha256) == set()


def test_moving_trashing_and_restoring_a_document_need_no_propagation(lib: Library) -> None:
    lib.toggle(True)
    sha, doc_id = lib.doc.source_sha256, lib.doc.document_id
    lib.store.trash_document("alice", doc_id, ledger_id=lib.lid)
    assert lib.readable(sha) == set()
    lib.store.restore_document("alice", doc_id, ledger_id=lib.lid)
    assert lib.readable(sha) == ALL_ROUTES
    lib.store.reclassify_document_with_merge(
        doc_id, account_id=lib.private, owner_scope="private", ledger_id=lib.lid, actor="alice"
    )
    assert lib.readable(sha) == set()


def test_toggle_validation(lib: Library) -> None:
    url = f"/api/ledgers/{lib.lid}/household-connect"
    assert lib.client.post(url, headers=ALICE, json={"enabled": "yes"}).status_code == 400
    assert lib.client.post(url, headers=ALICE, json={"enabled": True, "account_id": " "}).status_code == 400
    assert lib.toggle(True, lib.shared).json()["error"] == "ledger_not_connected"
    lib.toggle(True)
    assert lib.toggle(False, lib.private).status_code == 404, "existence of a private account is not disclosed"
    assert lib.toggle(False, "no-such-account").status_code == 404
    lib.sql("UPDATE ledgers SET status = 'archived' WHERE ledger_id = ?", lib.lid)
    assert lib.toggle(True).json()["error"] == "ledger_not_active"
    assert lib.toggle(False).json()["has_consent"] is False, "an archived workspace can still be disconnected"


def test_epoch_changes_with_anything_the_consumer_can_see_and_only_then(lib: Library) -> None:
    lib.toggle(True)
    seen = [lib.epoch()]
    assert lib.epoch() == seen[0]
    lib.add_document(lib.private, "private-2", owner_scope="private")
    # Promoting a decoder version is itself a change for every consumer; ignore that row here.
    lib.sql("DELETE FROM decoder_promotions WHERE id > 2")
    assert lib.epoch() == seen[0], "a private document must not be noticeable"

    def changed(label: str) -> None:
        now = lib.epoch()
        assert now not in seen, label
        seen.append(now)

    lib.sql("UPDATE documents SET period_end = '2026-02-28' WHERE document_id = ?", lib.doc.document_id)
    changed("period edited")
    lib.store.set_account_subaccounts(
        lib.shared, [{"subaccount_id": "eur", "label": "EUR", "currency": "EUR"}], ledger_id=lib.lid
    )
    changed("sub-accounts edited")
    lib.toggle(False, lib.shared)
    changed("account excluded")
    lib.toggle(True, lib.shared)
    assert lib.epoch() == seen[-2], "same content, same epoch"


def test_paging_walks_every_row_once_with_a_stable_epoch(lib: Library) -> None:
    lib.toggle(True)
    expected = {lib.doc.source_sha256} | {lib.add_document(lib.shared, f"n{i}").source_sha256 for i in range(6)}
    walked: list[str] = []
    epochs = set()
    cursor = None
    while True:
        page = lib.extractions(limit=2, **({"after": cursor} if cursor else {}))
        walked += [e["source_sha256"] for e in page["extractions"]]
        epochs.add(page["promotion_epoch"])
        cursor = page["next_cursor"]
        if not page["has_more"]:
            break
    assert sorted(walked) == sorted(expected)
    assert len(epochs) == 1
    before = epochs.pop()
    lib.toggle(False)
    after = lib.extractions(after=cursor)
    assert after["extractions"] == [] and after["promotion_epoch"] != before, "a mid-walk revocation is noticed"


def test_internal_routes_need_the_right_token_and_an_explicit_ledger(lib: Library) -> None:
    lib.toggle(True)
    for path in ("/internal/accounts", "/internal/bindings", "/internal/coverage", "/internal/v1/extractions"):
        assert lib.client.get(path, headers=WS_HDR, params={"consumer": WORKSPACES_CONSUMER}).status_code == 400
        wrong = {"Authorization": f"Bearer {LEGACY_TOKEN}"}
        params = {"consumer": WORKSPACES_CONSUMER, "ledger_id": lib.lid}
        assert lib.client.get(path, headers=wrong, params=params).status_code == 401
    legacy = lib.client.get(
        "/internal/bindings",
        headers={"Authorization": f"Bearer {LEGACY_TOKEN}"},
        params={"consumer": LEGACY, "ledger_id": lib.lid},
    )
    assert legacy.json()["bindings"] == [], "connecting shares with household-workspaces alone"
    pin = lib.client.post(
        "/internal/pins", headers=WS_HDR, params={"consumer": WORKSPACES_CONSUMER},
        json={"ledger_id": lib.lid, "ref": "2026-01", "sha256": [lib.doc.source_sha256]},
    )
    assert pin.status_code == 403


def test_household_link_shows_where_the_household_app_has_the_account(
    lib: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = "https://ledger.example.test/"
    monkeypatch.setenv("AL_EXTERNAL_LEDGER_URL", url)

    def link(ledger_id: str) -> str:
        return lib.client.get("/api/me", headers=ALICE, params={"ledger_id": ledger_id}).json()["external_ledger_url"]

    def linked_accounts(ledger_id: str) -> set[str]:
        res = lib.client.get("/api/accounts", headers=ALICE, params={"ledger_id": ledger_id})
        return {a["account_id"] for a in res.json()["accounts"] if a["external_ledger_eligible"]}

    # 4.80.0 dropped the household ledger's links as soon as it had two consumers.
    lib.store.upsert_ledger(
        ledger_id=DEFAULT_LEDGER_ID, display_name="Household", consumers=[LEGACY, "reporting-app"]
    )
    lib.store.upsert_account(
        account_id="household-checking", institution="Nord Bank", display_name="Checking",
        owner_scope="ledger", channel="upload",
    )
    assert link(DEFAULT_LEDGER_ID) == url
    assert linked_accounts(DEFAULT_LEDGER_ID) == {"household-checking"}

    assert link(lib.lid) == "" and linked_accounts(lib.lid) == set()
    lib.toggle(True)
    assert link(lib.lid) == url and linked_accounts(lib.lid) == {lib.shared}


def test_deleting_a_workspace_or_account_forgets_its_sharing(lib: Library) -> None:
    second = lib.store.create_personal_ledger("alice", display_name="Second")["ledger_id"]
    lib.store.set_workspace_connection(second, enabled=True, actor="alice")
    lib.store.delete_empty_ledger(second, "alice")
    empty = lib.add_account("empty")
    lib.toggle(True)
    lib.toggle(False, empty)
    lib.store.delete_empty_account(empty, ledger_id=lib.lid, actor="alice")
    with lib.store._read_conn() as conn:
        assert [r[0] for r in conn.execute("SELECT ledger_id FROM workspace_grants")] == [lib.lid]
        assert conn.execute("SELECT COUNT(*) FROM workspace_account_exclusions").fetchone()[0] == 0


def test_schema_stays_cheap_to_open(tmp_path: Path) -> None:
    """SQLite re-reads the whole schema on every new connection, and the store opens one per call.

    4.80.0 grew it from 22 KB to 290 KB with triggers and made every request about ten times slower.
    """
    LibraryStore(tmp_path)
    with sqlite3.connect(tmp_path / "library.db") as conn:
        kinds = dict(conn.execute("SELECT type, COUNT(*) FROM sqlite_master GROUP BY type"))
        size = conn.execute("SELECT SUM(LENGTH(sql)) FROM sqlite_master").fetchone()[0]
    assert "trigger" not in kinds and "view" not in kinds
    assert size < 40_000


def test_opening_a_4_80_0_database_removes_its_triggers_and_keeps_the_data(lib: Library, tmp_path: Path) -> None:
    db = tmp_path / "library.db"
    with sqlite3.connect(db) as conn:
        for name in workspace_access._V480_TABLES:
            conn.execute(f"CREATE TABLE {name} (ledger_id TEXT)")
        for name in workspace_access._V480_VIEWS:
            conn.execute(f"CREATE VIEW {name} AS SELECT 1 AS one")
        for name in workspace_access._V480_TRIGGERS:
            conn.execute(f"CREATE TRIGGER {name} AFTER UPDATE ON ledgers BEGIN SELECT RAISE(ABORT, 'fired'); END")
        conn.execute("CREATE TRIGGER trg_someone_elses AFTER INSERT ON jobs BEGIN SELECT 1; END")
        conn.execute("DROP TRIGGER trg_ledgers_consumers_bump_epoch_v1")
        for table in ("ledgers", "accounts"):
            for name in workspace_access._V480_TRIGGERS:
                conn.execute(f"DROP TRIGGER IF EXISTS {name}")
            conn.execute(
                f"UPDATE {table} SET consumers_json = ? WHERE ledger_id = ?",
                (json.dumps([LEGACY, "Household-Workspaces"]), lib.lid),
            )
        conn.execute(
            "CREATE TRIGGER trg_ledgers_consumers_bump_epoch_v1 AFTER UPDATE ON ledgers "
            "BEGIN SELECT RAISE(ABORT, 'fired'); END"
        )

    LibraryStore(tmp_path)
    LibraryStore(tmp_path)

    with sqlite3.connect(db) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('trigger', 'view', 'table')")}
        for table in ("ledgers", "accounts"):
            stored = {r[0] for r in conn.execute(f"SELECT consumers_json FROM {table} WHERE ledger_id = ?", (lib.lid,))}
            assert stored == {json.dumps([LEGACY])}
    assert "trg_someone_elses" in names
    assert not names & {
        *workspace_access._V480_TRIGGERS, *workspace_access._V480_VIEWS, *workspace_access._V480_TABLES
    }
    assert lib.readable(lib.doc.source_sha256) == set(), "4.80.0 opt-ins are not carried over"
    assert lib.store.get_document("alice", lib.doc.document_id, ledger_id=lib.lid) is not None


@pytest.mark.parametrize("route", ["cas", "alias"])
def test_a_change_between_two_reads_cannot_combine_into_access(
    lib: Library, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    """Trash a document, then include its account: at no moment were both readable."""
    lib.toggle(True)
    lib.toggle(False, lib.shared)
    lib.sql(
        "INSERT INTO path_aliases(ledger_id, legacy_vault_path, source_sha256, document_id, imported_at) "
        "VALUES (?, 'vault/a.pdf', ?, ?, 't')",
        lib.lid, lib.doc.source_sha256, lib.doc.document_id,
    )
    real = workspace_access.visible_account_ids
    raced: list[bool] = []

    def race(conn: sqlite3.Connection, ledger_id: str) -> set[str]:
        if not raced:
            raced.append(True)
            lib.store.trash_document("alice", lib.doc.document_id, ledger_id=lib.lid)
            lib.store.set_workspace_connection(lib.lid, enabled=True, account_id=lib.shared, actor="alice")
        return real(conn, ledger_id)

    monkeypatch.setattr(workspace_access, "visible_account_ids", race)
    if route == "cas":
        res = lib.internal(f"/internal/cas/{lib.doc.source_sha256}")
    else:
        res = lib.internal("/internal/alias", path="vault/a.pdf")
    assert raced and res.status_code == 404


def test_archive_only_document_never_inherits_account_grant(lib: Library) -> None:
    import hashlib
    lib.toggle(True)
    initial = lib.discovered()[0]["total_document_count"]
    data = b"%PDF-1.4\n% synthetic archive test\n%%EOF"
    digest = hashlib.sha256(data).hexdigest()
    assert lib.store.accept_archive(
        data, actor="alice", ledger_id=lib.lid, account_id=lib.shared, owner_scope="ledger",
        provider_slug="example", source_id="a"*64, record_id="b"*64, component_id="c"*64,
        delivery_id="d"*64, sha256=digest, restricted=False,
    ) == "created"
    _seed_promoted_extraction(lib.store, digest)
    assert not lib.readable(digest)
    assert lib.discovered()[0]["total_document_count"] == initial
    # The channel remains a separate guard even if an older filing tool sets the binding role.
    lib.sql("UPDATE document_bindings SET accounting_role='archive' WHERE source_sha256=?", digest)
    assert not lib.readable(digest)
    assert lib.discovered()[0]["total_document_count"] == initial
    assert lib.readable(lib.doc.source_sha256) == ALL_ROUTES
