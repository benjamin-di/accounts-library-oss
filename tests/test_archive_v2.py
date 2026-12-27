"""Fail-first real HTTP and SQLite tests for archive identity v2 (phase 1)."""

from __future__ import annotations

import hashlib
import io
import json
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
from starlette.applications import Starlette
from starlette.testclient import TestClient

from accounts_library.catalog import load_catalog_data
from accounts_library.models import WORKSPACES_CONSUMER
from accounts_library.storage_check import verify_library
from accounts_library.store import LibraryStore, RuleConflictError
from accounts_library.web_api import build_web_routes

V1_URL = "/internal/ingest/archive/v1"
V2_URL = "/internal/ingest/archive/v2"
RECEIPT_URL = "/internal/ingest/archive/v2/receipt"
ALICE_TOKEN = "test-archive-v2-alice-synthetic-token"
BOB_TOKEN = "test-archive-v2-bob-synthetic-token"
ALICE_AUTH = {"Authorization": "Bearer " + ALICE_TOKEN}
BOB_AUTH = {"Authorization": "Bearer " + BOB_TOKEN}


def _hex64(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _pdf(label: str) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(300, 200)
    writer.add_metadata({"/Title": label})
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _v1_envelope(data: bytes, **override: Any) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": "archive-v1",
        "source_type": "paperpull",
        "actor": "alice",
        "ledger_id": "financial",
        "provider_slug": "ibkr",
        "source_id": _hex64("v1-src"),
        "record_id": _hex64("v1-rec"),
        "component_id": _hex64("v1-comp"),
        "account_ref": _hex64("v1-acct-old-label"),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "restricted": False,
    }
    obj.update(override)
    values = [
        obj[k]
        for k in (
            "schema_version",
            "actor",
            "ledger_id",
            "provider_slug",
            "source_id",
            "record_id",
            "component_id",
            "account_ref",
            "sha256",
        )
    ]
    obj.setdefault(
        "delivery_id",
        hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest(),
    )
    return obj


def _v2_envelope(data: bytes, **override: Any) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": "archive-v2",
        "source_type": "paperpull",
        "actor": "alice",
        "ledger_id": "financial",
        "provider_slug": "ibkr",
        "source_id": _hex64("v2-src"),
        "record_id": _hex64("v2-rec"),
        "component_id": _hex64("v2-comp"),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "restricted": False,
        "identity_strength": "strong",
        "evidence": "verified",
        "legacy": None,
    }
    obj.update(override)
    values = [
        "archive-v2",
        obj["actor"],
        obj["ledger_id"],
        obj["provider_slug"],
        obj["source_id"],
        obj["record_id"],
        obj["component_id"],
        obj["sha256"],
    ]
    obj.setdefault(
        "delivery_id",
        hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest(),
    )
    return obj


def _build_app(tmp_path: Path, *, with_route: bool = True) -> tuple[LibraryStore, TestClient]:
    rules: list[dict[str, Any]] = []
    if with_route:
        rules.append(
            {
                "provider": "paperpull:ibkr",
                "channel": "archive_import",
                "person": "alice",
                "rel": _hex64("v1-src") + ":" + _hex64("v1-acct-old-label"),
                "accounting_role": "archive",
            }
        )
    cat = load_catalog_data(
        {
            "version": 1,
            "ledgers": {
                "financial": {
                    "display_name": "Financial",
                    "allowed_scopes": ["ledger", "private"],
                },
                "secondary": {
                    "display_name": "Secondary",
                    "allowed_scopes": ["ledger", "private"],
                },
            },
            "accounts": [
                {
                    "account_id": "acct_one",
                    "ledger_id": "financial",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "routing_rules": rules,
                },
                {
                    "account_id": "acct_two",
                    "ledger_id": "financial",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "routing_rules": [],
                },
                {
                    "account_id": "acct_sec",
                    "ledger_id": "secondary",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "routing_rules": [],
                },
            ],
        }
    )
    store = LibraryStore(tmp_path)
    store.sync_catalog(cat)
    for rule in rules:
        store.add_routing_rule("acct_one", rule, created_by="alice", ledger_id="financial")
    client = TestClient(
        Starlette(
            routes=build_web_routes(
                store,
                ingest_tokens=f"alice:{ALICE_TOKEN},bob:{BOB_TOKEN}",
                allowed_persons=frozenset({"alice", "bob"}),
                require_ledger_groups=False,
            )
        )
    )
    return store, client


def _seed_v1_in_store(
    store: LibraryStore,
    data: bytes,
    v1_env: dict[str, Any],
    *,
    account_id: str | None = "acct_one",
    owner_scope: str = "ledger",
) -> str:
    scoped_sid = hashlib.sha256(
        json.dumps(
            [v1_env["provider_slug"], v1_env["source_id"], v1_env["account_ref"]],
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return store.accept_archive(
        data,
        actor=v1_env["actor"],
        ledger_id=v1_env["ledger_id"],
        account_id=account_id,
        owner_scope=owner_scope,
        provider_slug=v1_env["provider_slug"],
        source_id=scoped_sid,
        record_id=v1_env["record_id"],
        component_id=v1_env["component_id"],
        delivery_id=v1_env["delivery_id"],
        sha256=v1_env["sha256"],
        restricted=v1_env["restricted"],
    )


def _post_v2(
    client: TestClient,
    data: bytes,
    env: dict[str, Any],
    *,
    headers: dict[str, str] = ALICE_AUTH,
):
    return client.post(
        V2_URL,
        headers=headers,
        data={"archive": json.dumps(env)},
        files={"file": ("unsafe-display-name.pdf", data, "application/pdf")},
    )


def _post_v1(
    client: TestClient,
    data: bytes,
    env: dict[str, Any],
    *,
    headers: dict[str, str] = ALICE_AUTH,
):
    return client.post(
        V1_URL,
        headers=headers,
        data={"archive": json.dumps(env)},
        files={"file": ("unsafe-display-name.pdf", data, "application/pdf")},
    )


def _post_receipt(
    client: TestClient,
    env: dict[str, Any],
    *,
    headers: dict[str, str] = ALICE_AUTH,
):
    return client.post(RECEIPT_URL, headers=headers, json=env)


def test_v2_fresh_private_review_and_receipt_negotiation(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)
    data = _pdf("v2-fresh-1")
    env = _v2_envelope(data)

    with client:
        # Unseen -> receipt returns 200 absent (capability negotiation) with no disclosure
        r0 = _post_receipt(client, env)
        assert r0.status_code == 200, r0.text
        assert r0.json() == {
            "schema_version": "archive-v2",
            "actor": "alice",
            "ledger_id": "financial",
            "delivery_id": env["delivery_id"],
            "sha256": env["sha256"],
            "disposition": "absent",
        }

        # New v2 always lands in private review for phase 1 (even if catalog has rules)
        r1 = _post_v2(client, data, env)
        assert r1.status_code == 200, r1.text
        assert r1.json() == {
            "schema_version": "archive-v2",
            "actor": "alice",
            "ledger_id": "financial",
            "delivery_id": env["delivery_id"],
            "sha256": env["sha256"],
            "disposition": "private_review",
        }

        # Receipt and replay both return 200 already_accepted without account/doc disclosure
        r2 = _post_receipt(client, env)
        assert r2.status_code == 200, r2.text
        assert r2.json()["disposition"] == "already_accepted"
        assert set(r2.json().keys()) == {
            "schema_version",
            "actor",
            "ledger_id",
            "delivery_id",
            "sha256",
            "disposition",
        }

        r3 = _post_v2(client, data, env)
        assert r3.status_code == 200, r3.text
        assert r3.json()["disposition"] == "already_accepted"

    with store._read_conn() as conn:
        docs = conn.execute("SELECT * FROM documents").fetchall()
        assert len(docs) == 1
        assert docs[0]["owner_scope"] == "private"
        assert docs[0]["account_id"].startswith("unmapped:")
        assert docs[0]["accounting_role"] == "unmapped"
        assert "unsafe-display" not in docs[0]["filename"]
        assert conn.execute("SELECT COUNT(*) FROM provider_sync_state").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM coverage_marks").fetchone()[0] == 0
    assert verify_library(tmp_path)["ok"] is True


def test_v1_http_write_fenced_409_while_exact_v1_replay_preserved(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)
    data_new = _pdf("v1-new-fenced")
    env_new = _v1_envelope(data_new, record_id=_hex64("v1-new-rec"))

    data_existing = _pdf("v1-existing")
    env_existing = _v1_envelope(data_existing, record_id=_hex64("v1-existing-rec"))
    assert _seed_v1_in_store(store, data_existing, env_existing) == "created"

    with client:
        # New v1 HTTP write is fenced with 409
        r_new = _post_v1(client, data_new, env_new)
        assert r_new.status_code == 409, r_new.text

        # Exact v1 HTTP replay is preserved (200 already_accepted)
        r_rep = _post_v1(client, data_existing, env_existing)
        assert r_rep.status_code == 200, r_rep.text
        assert r_rep.json()["disposition"] == "already_accepted"

    with store._read_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 1


def test_changed_route_after_lost_ack_succeeds_via_receipt_without_route_dependence(
    tmp_path: Path,
) -> None:
    store, client = _build_app(tmp_path, with_route=True)
    data = _pdf("lost-ack-route-changed")
    env_v1 = _v1_envelope(data, record_id=_hex64("lost-ack-rec"))
    assert _seed_v1_in_store(store, data, env_v1, account_id="acct_one", owner_scope="ledger") == "created"

    # Change routing rule after acceptance (remove old route, add new route to acct_two)
    with store._tx() as conn:
        conn.execute("DELETE FROM routing_rules WHERE account_id = 'acct_one'")
    store.add_routing_rule(
        "acct_two",
        {
            "provider": "paperpull:ibkr",
            "channel": "archive_import",
            "person": "alice",
            "rel": env_v1["source_id"] + ":" + env_v1["account_ref"],
            "accounting_role": "archive",
        },
        created_by="alice",
        ledger_id="financial",
    )

    with client:
        # V1 HTTP replay conflicts because route changed
        r_v1 = _post_v1(client, data, env_v1)
        assert r_v1.status_code == 409, r_v1.text

        # /v2/receipt with v1 envelope has NO route dependence -> 200 already_accepted
        r_rcpt_v1 = _post_receipt(client, env_v1)
        assert r_rcpt_v1.status_code == 200, r_rcpt_v1.text
        assert r_rcpt_v1.json()["disposition"] == "already_accepted"
        assert "account_id" not in r_rcpt_v1.json()
        assert "document_id" not in r_rcpt_v1.json()

        # /v2/receipt with strong v2 + exact legacy also succeeds with no route dependence
        env_v2 = _v2_envelope(data, source_id=_hex64("stable-sid"), legacy=env_v1)
        r_rcpt_v2 = _post_receipt(client, env_v2)
        assert r_rcpt_v2.status_code == 200, r_rcpt_v2.text
        assert r_rcpt_v2.json()["disposition"] == "already_accepted"


def test_purge_and_rename_alias_preserves_tombstone_and_suppresses(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path, with_route=True)
    data = _pdf("purge-then-rename-v2")
    env_v1 = _v1_envelope(data, account_ref=_hex64("old-mutable-label"))
    assert _seed_v1_in_store(store, data, env_v1, account_id="acct_one", owner_scope="ledger") == "created"

    with store._read_conn() as conn:
        doc_id = conn.execute("SELECT document_id FROM documents").fetchone()[0]

    # Trash and permanently purge the v1 document
    store.trash_document("alice", doc_id, ledger_id="financial", authorize_actor_ledger=True)
    snap = store.trash_account_snapshot("alice", "acct_one", ledger_id="financial", require_ledger_groups=False)
    purged = store.empty_account_trash(
        "alice",
        "acct_one",
        snapshot_id=snap["snapshot_id"],
        ledger_id="financial",
        require_ledger_groups=False,
    )
    assert purged["deleted"] == 1

    # Now account is renamed (new mutable selector / new v2 source_id) and v2 presents exact legacy
    env_v2 = _v2_envelope(
        data,
        source_id=_hex64("stable-raw-source-after-rename"),
        record_id=_hex64("stable-record-after-rename"),
        component_id=_hex64("stable-comp-after-rename"),
        legacy=env_v1,
    )
    env_v2_no_legacy = _v2_envelope(
        data,
        source_id=_hex64("stable-raw-source-after-rename"),
        record_id=_hex64("stable-record-after-rename"),
        component_id=_hex64("stable-comp-after-rename"),
        legacy=None,
    )

    with client:
        # Receipt sees suppressed tombstone via legacy
        r0 = _post_receipt(client, env_v2)
        assert r0.status_code == 200, r0.text
        assert r0.json()["disposition"] == "suppressed"

        # A successful receipt lookup ends the wire exchange. No upload follows.
        assert _post_receipt(client, env_v2_no_legacy).json()["disposition"] == "suppressed"

        # A late upload must preserve the same tombstone.
        r1 = _post_v2(client, data, env_v2)
        assert r1.status_code == 200, r1.text
        assert r1.json()["disposition"] == "suppressed"

        # Subsequent v2 replay WITHOUT legacy still returns suppressed
        r2 = _post_v2(client, data, env_v2_no_legacy)
        assert r2.status_code == 200, r2.text
        assert r2.json()["disposition"] == "suppressed"

        r3 = _post_receipt(client, env_v2_no_legacy)
        assert r3.status_code == 200, r3.text
        assert r3.json()["disposition"] == "suppressed"

    with store._read_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM archive_acceptances").fetchone()[0] == 1
        assert conn.execute("SELECT document_id FROM archive_acceptances").fetchone()[0] is None
        assert conn.execute("SELECT COUNT(*) FROM archive_v2_acceptances").fetchone()[0] == 1
        assert conn.execute("SELECT document_id FROM archive_v2_acceptances").fetchone()[0] is None
        assert conn.execute("SELECT COUNT(*) FROM archive_v2_legacy_aliases").fetchone()[0] == 1


def test_uncertain_v1_same_digest_blocked_409_before_creation(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)
    data = _pdf("uncertain-v1-same-digest")
    env_v1 = _v1_envelope(data)
    assert _seed_v1_in_store(store, data, env_v1, account_id="acct_one", owner_scope="ledger") == "created"

    # Strong v2 with NO legacy (or wrong/unseen legacy) for same digest must be blocked 409
    env_v2_no_legacy = _v2_envelope(data, source_id=_hex64("v2-other-src"), legacy=None)
    wrong_legacy = _v1_envelope(data, source_id=_hex64("wrong-v1-src"))
    env_v2_wrong_legacy = _v2_envelope(data, source_id=_hex64("v2-other-src"), legacy=wrong_legacy)

    with client:
        assert _post_receipt(client, env_v2_no_legacy).status_code == 409
        assert _post_v2(client, data, env_v2_no_legacy).status_code == 409
        assert _post_receipt(client, env_v2_wrong_legacy).status_code == 409
        assert _post_v2(client, data, env_v2_wrong_legacy).status_code == 409

    with store._read_conn() as conn:
        # No private review duplicate was created
        assert conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 1


def test_strong_siblings_not_merged_while_weak_possible_duplicates_blocked_409(
    tmp_path: Path,
) -> None:
    store, client = _build_app(tmp_path)
    shared_pdf = _pdf("shared-sibling-statement")

    sib_a = _v2_envelope(shared_pdf, source_id=_hex64("sibling-a"), identity_strength="strong")
    sib_b = _v2_envelope(shared_pdf, source_id=_hex64("sibling-b"), identity_strength="strong")
    weak_c = _v2_envelope(shared_pdf, source_id=_hex64("weak-c"), identity_strength="weak")

    with client:
        # Two distinct strong siblings with same digest -> both created separately, NOT merged
        ra = _post_v2(client, shared_pdf, sib_a)
        assert ra.status_code == 200, ra.text
        assert ra.json()["disposition"] == "private_review"

        rb = _post_v2(client, shared_pdf, sib_b)
        assert rb.status_code == 200, rb.text
        assert rb.json()["disposition"] == "private_review"

        # Weak delivery with same digest -> blocked 409 before creation
        rc = _post_v2(client, shared_pdf, weak_c)
        assert rc.status_code == 409, rc.text
        assert _post_receipt(client, weak_c).status_code == 409

    with store._read_conn() as conn:
        docs = conn.execute("SELECT document_id, account_id FROM documents").fetchall()
        assert len(docs) == 2
        assert len({d["account_id"] for d in docs}) == 2

    # Separate PDF: first weak delivery succeeds once in private_review, then weak replay -> 409
    weak_pdf = _pdf("weak-only-statement")
    weak_1 = _v2_envelope(weak_pdf, source_id=_hex64("weak-1"), identity_strength="weak", evidence="none")
    weak_2 = _v2_envelope(weak_pdf, source_id=_hex64("weak-2"), identity_strength="weak", evidence="none")
    strong_after_weak = _v2_envelope(weak_pdf, source_id=_hex64("strong-after-weak"), identity_strength="strong")

    with client:
        assert _post_receipt(client, weak_1).json()["disposition"] == "absent"
        r_w1 = _post_v2(client, weak_pdf, weak_1)
        assert r_w1.status_code == 200, r_w1.text
        assert r_w1.json()["disposition"] == "private_review"

        # Weak replay (same delivery_id) -> 409 on both receipt and v2
        assert _post_receipt(client, weak_1).status_code == 409
        assert _post_v2(client, weak_pdf, weak_1).status_code == 409

        # Different weak or strong delivery with same digest as existing weak -> 409
        assert _post_v2(client, weak_pdf, weak_2).status_code == 409
        assert _post_v2(client, weak_pdf, strong_after_weak).status_code == 409
        assert _post_receipt(client, strong_after_weak).status_code == 409


def test_tamper_and_authorization_rejections(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)
    data = _pdf("tamper-check")
    env = _v2_envelope(data)

    with client:
        # Unauthenticated
        assert _post_v2(client, data, env, headers={}).status_code == 401
        assert _post_receipt(client, env, headers={}).status_code == 401

        # Wrong actor token
        assert _post_v2(client, data, env, headers=BOB_AUTH).status_code == 403
        assert _post_receipt(client, env, headers=BOB_AUTH).status_code == 403

        # Missing/forbidden ledger
        env_bad_ledger = _v2_envelope(data, ledger_id="nonexistent")
        assert _post_v2(client, data, env_bad_ledger).status_code == 403
        assert _post_receipt(client, env_bad_ledger).status_code == 403

        # Tampered delivery_id, invalid strength/evidence, extra field, mismatched legacy scope
        bad_legacy_actor = _v1_envelope(data, actor="bob")
        bad_legacy_provider = _v1_envelope(data, provider_slug="otherbank")
        bad_legacy_hash = _v1_envelope(_pdf("other-bytes"))
        bad_legacy_delivery = _v1_envelope(data, delivery_id="0" * 64)

        for bad in (
            _v2_envelope(data, delivery_id="f" * 64),
            {**env, "identity_strength": "medium"},
            {**env, "evidence": "guessed"},
            {**env, "account_id": "acct_one"},
            _v2_envelope(data, legacy=bad_legacy_actor),
            _v2_envelope(data, legacy=bad_legacy_provider),
            _v2_envelope(data, legacy=bad_legacy_hash),
            _v2_envelope(data, legacy=bad_legacy_delivery),
        ):
            assert _post_v2(client, data, bad).status_code == 400, bad
            assert _post_receipt(client, bad).status_code == 400, bad

        # Suspended actor loses authorization even for receipt
        assert _post_v2(client, data, env).status_code == 200
        with store._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO users(person_id, sub, display_name, last_seen_at, status) "
                "VALUES ('alice', '', 'Alice', '2026-01-01T00:00:00Z', 'suspended')"
            )
        assert _post_receipt(client, env).status_code == 403
        assert _post_v2(client, data, env).status_code == 403


def test_actor_and_ledger_isolation(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)
    data = _pdf("isolation-shared-bytes")

    alice_fin = _v2_envelope(data, actor="alice", ledger_id="financial")
    bob_fin = _v2_envelope(data, actor="bob", ledger_id="financial")
    alice_sec = _v2_envelope(data, actor="alice", ledger_id="secondary")

    # Seed v1 for Alice in financial; Bob in financial and Alice in secondary must be unaffected
    v1_alice = _v1_envelope(data, actor="alice", ledger_id="financial")
    assert _seed_v1_in_store(store, data, v1_alice, account_id="acct_one", owner_scope="ledger") == "created"

    with client:
        # Alice in financial without legacy is blocked by her own v1 row
        assert _post_v2(client, data, alice_fin, headers=ALICE_AUTH).status_code == 409

        # Bob in financial is completely isolated from Alice's v1 row -> absent then private_review
        assert _post_receipt(client, bob_fin, headers=BOB_AUTH).json()["disposition"] == "absent"
        assert _post_v2(client, data, bob_fin, headers=BOB_AUTH).json()["disposition"] == "private_review"

        # Alice in secondary is isolated from Alice in financial -> absent then private_review
        assert _post_receipt(client, alice_sec, headers=ALICE_AUTH).json()["disposition"] == "absent"
        assert _post_v2(client, data, alice_sec, headers=ALICE_AUTH).json()["disposition"] == "private_review"


def test_v2_concurrency_same_delivery_and_weak_race(tmp_path: Path) -> None:
    store, _ = _build_app(tmp_path)
    data_strong = _pdf("concurrent-strong")
    env_strong = _v2_envelope(data_strong, source_id=_hex64("conc-strong-src"))

    def _call_strong(_: int) -> str:
        return store.accept_archive_v2(
            data_strong,
            actor="alice",
            ledger_id="financial",
            provider_slug="ibkr",
            source_id=env_strong["source_id"],
            record_id=env_strong["record_id"],
            component_id=env_strong["component_id"],
            delivery_id=env_strong["delivery_id"],
            sha256=env_strong["sha256"],
            restricted=False,
            identity_strength="strong",
            evidence="verified",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_call_strong, range(4)))
    assert results.count("private_review") == 1
    assert results.count("already_accepted") == 3

    data_weak = _pdf("concurrent-weak")

    def _call_weak(i: int) -> str:
        sid = _hex64(f"conc-weak-src-{i}")
        env = _v2_envelope(data_weak, source_id=sid, identity_strength="weak", evidence="none")
        return store.accept_archive_v2(
            data_weak,
            actor="alice",
            ledger_id="financial",
            provider_slug="ibkr",
            source_id=env["source_id"],
            record_id=env["record_id"],
            component_id=env["component_id"],
            delivery_id=env["delivery_id"],
            sha256=env["sha256"],
            restricted=False,
            identity_strength="weak",
            evidence="none",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        weak_results = list(pool.map(_call_weak, range(4)))
    assert weak_results.count("private_review") == 1
    assert weak_results.count("conflict") == 3
    assert verify_library(tmp_path)["ok"] is True


def test_read_only_legacy_inventory_outcomes(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)

    # 1. Exact: v1 doc aliased cleanly to a strong v2 delivery
    d_exact = _pdf("inv-exact")
    v1_exact = _v1_envelope(d_exact, source_id=_hex64("inv-s-exact"), record_id=_hex64("inv-r-exact"))
    assert _seed_v1_in_store(store, d_exact, v1_exact, account_id="acct_one", owner_scope="ledger") == "created"
    v2_exact = _v2_envelope(d_exact, source_id=_hex64("inv-v2-exact"), legacy=v1_exact)
    with client:
        assert _post_v2(client, d_exact, v2_exact).json()["disposition"] == "already_accepted"

    # 2. Unknown: live v1 doc with no v2 alias and no digest ambiguity
    d_unknown = _pdf("inv-unknown")
    v1_unknown = _v1_envelope(d_unknown, source_id=_hex64("inv-s-unknown"), record_id=_hex64("inv-r-unknown"))
    assert _seed_v1_in_store(store, d_unknown, v1_unknown, account_id="acct_one", owner_scope="ledger") == "created"

    # 3. Ambiguous: two distinct unaliased v1 rows sharing the same digest
    d_ambig = _pdf("inv-ambig")
    v1_ambig_1 = _v1_envelope(d_ambig, source_id=_hex64("inv-s-amb1"), record_id=_hex64("inv-r-amb1"))
    v1_ambig_2 = _v1_envelope(d_ambig, source_id=_hex64("inv-s-amb2"), record_id=_hex64("inv-r-amb2"))
    assert _seed_v1_in_store(store, d_ambig, v1_ambig_1, account_id="acct_one", owner_scope="ledger") == "created"
    assert _seed_v1_in_store(store, d_ambig, v1_ambig_2, account_id="acct_two", owner_scope="ledger") == "created"

    # 4. Purged: v1 doc permanently purged via Trash
    d_purged = _pdf("inv-purged")
    v1_purged = _v1_envelope(d_purged, source_id=_hex64("inv-s-purged"), record_id=_hex64("inv-r-purged"))
    assert _seed_v1_in_store(store, d_purged, v1_purged, account_id=None, owner_scope="private") == "private_review"
    with store._read_conn() as conn:
        pdoc_id = conn.execute(
            "SELECT document_id FROM documents WHERE source_sha256 = ?",
            (v1_purged["sha256"],),
        ).fetchone()[0]
    store.discard_quarantined_document("alice", pdoc_id, ledger_id="financial", authorize_actor_ledger=True)

    inv = store.archive_legacy_inventory("alice", ledger_id="financial")
    assert inv["counts"] == {
        "exact": 1,
        "unknown": 1,
        "ambiguous": 2,
        "purged": 1,
    }
    assert inv["total"] == 5
    by_del = {item["legacy_delivery_id"]: item for item in inv["items"]}
    assert by_del[v1_exact["delivery_id"]]["outcome"] == "exact"
    assert by_del[v1_exact["delivery_id"]]["aliased"] is True
    assert by_del[v1_unknown["delivery_id"]]["outcome"] == "unknown"
    assert by_del[v1_ambig_1["delivery_id"]]["outcome"] == "ambiguous"
    assert by_del[v1_ambig_2["delivery_id"]]["outcome"] == "ambiguous"
    assert by_del[v1_purged["delivery_id"]]["outcome"] == "purged"
    # No account_id or document_id disclosure in inventory items
    for item in inv["items"]:
        assert "account_id" not in item
        assert "document_id" not in item


def _ibkr_account_ref(source_id: str, ibkr_id: str) -> str:
    return hashlib.sha256(
        json.dumps(["ibkr-account-v1", source_id, ibkr_id], separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _text_pdf(pages: list[list[str]], *, password: str | None = None) -> bytes:
    """Create a real synthetic PDF with extractable text on each page."""
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_ref = writer._add_object(font)
    for lines in pages:
        page = writer.add_blank_page(612, 792)
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
        )
        ops = ["BT", "/F1 12 Tf", "72 720 Td", "16 TL"]
        for line in lines:
            escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            ops.append(f"({escaped}) Tj T*")
        ops.append("ET")
        stream = DecodedStreamObject()
        stream.set_data("\n".join(ops).encode("latin-1"))
        stream_ref = writer._add_object(stream)
        page[NameObject("/Contents")] = stream_ref
    if password is not None:
        writer.encrypt(password)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _v2_ibkr_rule(source_id: str, account_ref: str, *, person: str = "alice") -> dict[str, Any]:
    return {
        "provider": "paperpull:ibkr",
        "channel": "archive_import",
        "person": person,
        "rel": f"v2:{source_id}:{account_ref}",
        "accounting_role": "archive",
    }


def _build_phase2_app(tmp_path: Path) -> tuple[LibraryStore, TestClient]:
    cat = load_catalog_data(
        {
            "version": 1,
            "ledgers": {
                "financial": {
                    "display_name": "Financial",
                    "allowed_scopes": ["ledger", "private", "restricted"],
                    "consumers": ["budget"],
                },
            },
            "accounts": [
                {
                    "account_id": "acct_one",
                    "ledger_id": "financial",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "consumers": ["budget"],
                    "routing_rules": [],
                },
                {
                    "account_id": "acct_two",
                    "ledger_id": "financial",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "consumers": ["budget"],
                    "routing_rules": [],
                },
                {
                    "account_id": "acct_alice_priv",
                    "ledger_id": "financial",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "owner_scope": "private",
                    "owner_person": "alice",
                    "primary_channel": "vnc",
                    "routing_rules": [],
                },
                {
                    "account_id": "acct_closed",
                    "ledger_id": "financial",
                    "institution": "Demo Broker",
                    "provider": "ibkr",
                    "status": "closed",
                    "closed_on": "2025-12-31",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "routing_rules": [],
                },
            ],
        }
    )
    store = LibraryStore(tmp_path)
    store.sync_catalog(cat)
    client = TestClient(
        Starlette(
            routes=build_web_routes(
                store,
                ingest_tokens=f"alice:{ALICE_TOKEN},bob:{BOB_TOKEN}",
                allowed_persons=frozenset({"alice", "bob"}),
                require_ledger_groups=False,
            )
        )
    )
    return store, client


def test_archive_pdf_worker_returns_no_raw_account_id_or_text() -> None:
    sid = _hex64("worker-src")
    ref = _ibkr_account_ref(sid, "U1234567")
    good_pdf = _text_pdf([["Interactive Brokers", "Activity Statement", "Account ID: U1234567"]])
    bad_pdf = _text_pdf([["Interactive Brokers", "Activity Statement", "Account ID: U9999999"]])
    worker = Path(__file__).resolve().parents[1] / "src" / "accounts_library" / "archive_pdf.py"

    ok = subprocess.run(
        [sys.executable, "-I", str(worker), "--ibkr-proof", sid, ref],
        input=good_pdf,
        capture_output=True,
        timeout=12,
        check=True,
    )
    assert ok.stdout == b"valid:ibkr_verified"
    assert b"U1234567" not in ok.stdout and b"U1234567" not in ok.stderr
    assert b"Activity Statement" not in ok.stdout and b"Activity Statement" not in ok.stderr

    mismatch = subprocess.run(
        [sys.executable, "-I", str(worker), "--ibkr-proof", sid, ref],
        input=bad_pdf,
        capture_output=True,
        timeout=12,
        check=True,
    )
    assert mismatch.stdout == b"valid"
    assert b"U9999999" not in mismatch.stdout and b"U9999999" not in mismatch.stderr


def test_v2_ibkr_verified_auto_filing_and_no_consumer_or_portal_coverage(tmp_path: Path) -> None:
    store, client = _build_phase2_app(tmp_path)
    sid = _hex64("ibkr-auto-src")
    ref_1 = _ibkr_account_ref(sid, "U1234567")
    ref_2 = _ibkr_account_ref(sid, "DU7654321")
    store.add_routing_rule("acct_one", _v2_ibkr_rule(sid, ref_1), created_by="alice", ledger_id="financial")
    store.add_routing_rule("acct_two", _v2_ibkr_rule(sid, ref_2), created_by="alice", ledger_id="financial")

    pdf_1 = _text_pdf([["Activity Statement", "January 2026", "Account ID: U1234567"]])
    env_1 = _v2_envelope(pdf_1, source_id=sid, record_id=_hex64("rec-1"), account_ref=ref_1)

    pdf_2 = _text_pdf([["Activity Statement", "February 2026", "  Account DU7654321  "]])
    env_2 = _v2_envelope(pdf_2, source_id=sid, record_id=_hex64("rec-2"), account_ref=ref_2)

    with client:
        r1 = _post_v2(client, pdf_1, env_1)
        assert r1.status_code == 201, r1.text
        assert r1.json() == {
            "schema_version": "archive-v2",
            "actor": "alice",
            "ledger_id": "financial",
            "delivery_id": env_1["delivery_id"],
            "sha256": env_1["sha256"],
            "disposition": "created",
        }

        r2 = _post_v2(client, pdf_2, env_2)
        assert r2.status_code == 201, r2.text
        assert r2.json()["disposition"] == "created"

        # Replay and receipt are idempotent with no account/doc disclosure
        r1_rep = _post_v2(client, pdf_1, env_1)
        assert r1_rep.status_code == 200 and r1_rep.json()["disposition"] == "already_accepted"
        r1_rcpt = _post_receipt(client, env_1)
        assert r1_rcpt.status_code == 200 and r1_rcpt.json()["disposition"] == "already_accepted"
        assert "account_id" not in r1_rcpt.json() and "document_id" not in r1_rcpt.json()

    with store._read_conn() as conn:
        docs = conn.execute(
            "SELECT document_id, account_id, owner_scope, accounting_role, channel, provider, provenance_json "
            "FROM documents ORDER BY account_id"
        ).fetchall()
        assert len(docs) == 2
        assert docs[0]["account_id"] == "acct_one"
        assert docs[0]["owner_scope"] == "ledger"
        assert docs[0]["accounting_role"] == "archive"
        assert docs[0]["channel"] == "archive_import"
        assert docs[0]["provider"] == "paperpull:ibkr"
        assert "quarantine_reason" not in json.loads(docs[0]["provenance_json"])
        assert docs[1]["account_id"] == "acct_two"

        acc = conn.execute(
            "SELECT target_account_id, target_owner_scope FROM archive_v2_acceptances WHERE delivery_id = ?",
            (env_1["delivery_id"],),
        ).fetchone()
        assert acc["target_account_id"] == "acct_one"
        assert acc["target_owner_scope"] == "ledger"

        bnd = conn.execute(
            "SELECT accounting_role, allowed_consumers_json FROM document_bindings WHERE document_id = ? AND is_active = 1",
            (docs[0]["document_id"],),
        ).fetchone()
        assert bnd["accounting_role"] == "skip"
        assert json.loads(bnd["allowed_consumers_json"]) == []

        assert conn.execute("SELECT last_synced_at FROM accounts WHERE account_id = 'acct_one'").fetchone()[0] is None
        assert conn.execute("SELECT COUNT(*) FROM provider_sync_state").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM coverage_marks").fetchone()[0] == 0

    for consumer in ("budget", WORKSPACES_CONSUMER):
        assert not store.list_bindings_internal(ledger_id="financial", consumer=consumer)
        assert not store.is_internal_consumer_allowed(env_1["sha256"], ledger_id="financial", consumer=consumer)
    assert verify_library(tmp_path)["ok"] is True


def test_v2_ibkr_proof_mismatch_ambiguous_restricted_and_other_providers_land_in_private_review(
    tmp_path: Path,
) -> None:
    store, client = _build_phase2_app(tmp_path)
    sid = _hex64("ibkr-fallback-src")
    ref = _ibkr_account_ref(sid, "U1234567")
    store.add_routing_rule("acct_one", _v2_ibkr_rule(sid, ref), created_by="alice", ledger_id="financial")

    cases: list[tuple[str, bytes, dict[str, Any]]] = [
        ("title_in_prose", _text_pdf([["Your Activity Statement is unavailable", "Account U1234567"]]), {"account_ref": ref}),
        (
            "wrong_account_id",
            _text_pdf([["Activity Statement", "Account ID: U9999999"]]),
            {"account_ref": ref},
        ),
        (
            "missing_title",
            _text_pdf([["Monthly Report", "Account ID: U1234567"]]),
            {"account_ref": ref},
        ),
        (
            "unlabelled_id",
            _text_pdf([["Activity Statement", "Client U1234567 summary"]]),
            {"account_ref": ref},
        ),
        (
            "multiple_distinct_ids",
            _text_pdf([["Activity Statement", "Account ID: U1234567", "Linked U7654321"]]),
            {"account_ref": ref},
        ),
        (
            "page_two_only",
            _text_pdf([["Cover Page"], ["Activity Statement", "Account ID: U1234567"]]),
            {"account_ref": ref},
        ),
        (
            "label_evidence",
            _text_pdf([["Activity Statement", "Account ID: U1234567", "Case label"]]),
            {"account_ref": ref, "evidence": "label"},
        ),
        (
            "weak_strength",
            _text_pdf([["Activity Statement", "Account ID: U1234567", "Case weak"]]),
            {"account_ref": ref, "identity_strength": "weak"},
        ),
        (
            "empty_account_ref",
            _text_pdf([["Activity Statement", "Account ID: U1234567", "Case empty ref"]]),
            {"account_ref": ""},
        ),
        (
            "restricted_pdf",
            _text_pdf([["Activity Statement", "Account ID: U1234567", "Locked"]], password=secrets.token_urlsafe(16)),
            {"account_ref": ref, "restricted": True},
        ),
        (
            "other_provider",
            _text_pdf([["Activity Statement", "Account ID: U1234567", "Other bank"]]),
            {"account_ref": ref, "provider_slug": "otherbank"},
        ),
    ]

    with client:
        for idx, (label, data, overrides) in enumerate(cases):
            env = _v2_envelope(
                data,
                source_id=sid,
                record_id=_hex64(f"fallback-rec-{idx}-{label}"),
                **overrides,
            )
            resp = _post_v2(client, data, env)
            assert resp.status_code == 200, (label, resp.status_code, resp.text)
            assert resp.json()["disposition"] == "private_review", (label, resp.json())

    with store._read_conn() as conn:
        rows = conn.execute("SELECT account_id, owner_scope, accounting_role FROM documents").fetchall()
        assert len(rows) == len(cases)
        assert all(r["account_id"].startswith("unmapped:") for r in rows)
        assert all(r["owner_scope"] == "private" and r["accounting_role"] == "unmapped" for r in rows)
        accs = conn.execute("SELECT target_account_id, target_owner_scope FROM archive_v2_acceptances").fetchall()
        assert all(a["target_account_id"] == "" and a["target_owner_scope"] == "private" for a in accs)

    # Broad legacy selector only -> private_review (no mapping)
    sid_broad = _hex64("ibkr-broad-only-src")
    ref_broad = _ibkr_account_ref(sid_broad, "U2222222")
    with store._tx() as conn:
        conn.execute("DELETE FROM routing_rules")
        conn.execute(
            "INSERT INTO routing_rules(rule_id, ledger_id, account_id, rule_json, created_by, created_at) "
            "VALUES ('r_broad', 'financial', 'acct_one', ?, 'alice', '2026-01-01T00:00:00Z')",
            (json.dumps({"provider": "paperpull:ibkr"}),),
        )
    pdf_broad = _text_pdf([["Activity Statement", "Account ID: U2222222"]])
    env_broad = _v2_envelope(pdf_broad, source_id=sid_broad, record_id=_hex64("rec-broad"), account_ref=ref_broad)
    with client:
        rb = _post_v2(client, pdf_broad, env_broad)
        assert rb.status_code == 200 and rb.json()["disposition"] == "private_review"

    # Ambiguous duplicate exact v2 rules across two active accounts in historical catalog -> private_review
    rule_json = json.dumps(_v2_ibkr_rule(sid_broad, ref_broad))
    with store._tx() as conn:
        conn.execute("DELETE FROM routing_rules")
        conn.execute(
            "INSERT INTO routing_rules(rule_id, ledger_id, account_id, rule_json, created_by, created_at) "
            "VALUES ('r_dup1', 'financial', 'acct_one', ?, 'alice', '2026-01-01T00:00:00Z')",
            (rule_json,),
        )
        conn.execute(
            "INSERT INTO routing_rules(rule_id, ledger_id, account_id, rule_json, created_by, created_at) "
            "VALUES ('r_dup2', 'financial', 'acct_two', ?, 'alice', '2026-01-01T00:00:00Z')",
            (rule_json,),
        )
    pdf_ambig = _text_pdf([["Activity Statement", "Account ID: U2222222", "Ambiguous"]])
    env_ambig = _v2_envelope(pdf_ambig, source_id=sid_broad, record_id=_hex64("rec-ambig"), account_ref=ref_broad)
    with client:
        ra = _post_v2(client, pdf_ambig, env_ambig)
        assert ra.status_code == 200 and ra.json()["disposition"] == "private_review"


def test_v2_visibility_actor_isolation_and_private_account_filing(tmp_path: Path) -> None:
    store, client = _build_phase2_app(tmp_path)
    sid = _hex64("ibkr-priv-src")
    ref = _ibkr_account_ref(sid, "U3333333")
    store.add_routing_rule("acct_alice_priv", _v2_ibkr_rule(sid, ref, person="alice"), created_by="alice", ledger_id="financial")

    pdf_priv = _text_pdf([["Activity Statement", "Account U3333333"]])
    env_alice = _v2_envelope(pdf_priv, actor="alice", source_id=sid, record_id=_hex64("priv-rec-a"), account_ref=ref)
    env_bob = _v2_envelope(pdf_priv, actor="bob", source_id=sid, record_id=_hex64("priv-rec-b"), account_ref=ref)

    with client:
        ra = _post_v2(client, pdf_priv, env_alice, headers=ALICE_AUTH)
        assert ra.status_code == 201, ra.text
        assert ra.json()["disposition"] == "created"

        # Bob has no rule -> lands in Bob's private review, isolated from Alice
        rb = _post_v2(client, pdf_priv, env_bob, headers=BOB_AUTH)
        assert rb.status_code == 200, rb.text
        assert rb.json()["disposition"] == "private_review"

    alice_docs = store.list_documents("alice", ledger_id="financial", account_id="acct_alice_priv")
    bob_docs = store.list_documents("bob", ledger_id="financial", account_id="acct_alice_priv")
    assert len(alice_docs) == 1
    assert alice_docs[0].owner_scope == "private"
    assert bob_docs == []

    # Historical catalog rule pointing Bob at Alice's private account -> 403 forbidden_destination
    with store._tx() as conn:
        conn.execute(
            "INSERT INTO routing_rules(rule_id, ledger_id, account_id, rule_json, created_by, created_at) "
            "VALUES ('r_bad_priv', 'financial', 'acct_alice_priv', ?, 'system', '2026-01-01T00:00:00Z')",
            (json.dumps(_v2_ibkr_rule(sid, ref, person="bob")),),
        )
    env_bob_2 = _v2_envelope(pdf_priv, actor="bob", source_id=sid, record_id=_hex64("priv-rec-b2"), account_ref=ref)
    with client:
        assert _post_v2(client, pdf_priv, env_bob_2, headers=BOB_AUTH).status_code == 403

    # Historical catalog rule pointing Alice at closed account -> 403 forbidden_destination
    sid_closed = _hex64("ibkr-closed-src")
    ref_closed = _ibkr_account_ref(sid_closed, "U4444444")
    with store._tx() as conn:
        conn.execute(
            "INSERT INTO routing_rules(rule_id, ledger_id, account_id, rule_json, created_by, created_at) "
            "VALUES ('r_closed', 'financial', 'acct_closed', ?, 'system', '2026-01-01T00:00:00Z')",
            (json.dumps(_v2_ibkr_rule(sid_closed, ref_closed, person="alice")),),
        )
    pdf_closed = _text_pdf([["Activity Statement", "Account U4444444"]])
    env_closed = _v2_envelope(pdf_closed, source_id=sid_closed, record_id=_hex64("closed-rec"), account_ref=ref_closed)
    with client:
        assert _post_v2(client, pdf_closed, env_closed, headers=ALICE_AUTH).status_code == 403


def test_v2_route_removal_change_refile_and_concurrent_route_fence(tmp_path: Path) -> None:
    store, client = _build_phase2_app(tmp_path)
    sid = _hex64("ibkr-route-chg-src")
    ref = _ibkr_account_ref(sid, "U5555555")
    added = store.add_routing_rule("acct_one", _v2_ibkr_rule(sid, ref), created_by="alice", ledger_id="financial")

    pdf_1 = _text_pdf([["Activity Statement", "Account ID: U5555555", "Stmt 1"]])
    env_1 = _v2_envelope(pdf_1, source_id=sid, record_id=_hex64("chg-rec-1"), account_ref=ref)

    with client:
        r1 = _post_v2(client, pdf_1, env_1)
        assert r1.status_code == 201 and r1.json()["disposition"] == "created"

    # Remove route -> replay of env_1 stays already_accepted with no silent refiling; new doc goes to private_review
    assert store.delete_routing_rule("acct_one", added["rule_id"], ledger_id="financial") is True

    pdf_2 = _text_pdf([["Activity Statement", "Account ID: U5555555", "Stmt 2"]])
    env_2 = _v2_envelope(pdf_2, source_id=sid, record_id=_hex64("chg-rec-2"), account_ref=ref)
    with client:
        assert _post_v2(client, pdf_1, env_1).json()["disposition"] == "already_accepted"
        assert _post_receipt(client, env_1).json()["disposition"] == "already_accepted"
        r2 = _post_v2(client, pdf_2, env_2)
        assert r2.status_code == 200 and r2.json()["disposition"] == "private_review"

    # Add route on acct_two -> env_1 and env_2 are NOT silently refiled; new doc goes to acct_two
    store.add_routing_rule("acct_two", _v2_ibkr_rule(sid, ref), created_by="alice", ledger_id="financial")
    pdf_3 = _text_pdf([["Activity Statement", "Account ID: U5555555", "Stmt 3"]])
    env_3 = _v2_envelope(pdf_3, source_id=sid, record_id=_hex64("chg-rec-3"), account_ref=ref)
    with client:
        assert _post_v2(client, pdf_1, env_1).json()["disposition"] == "already_accepted"
        assert _post_v2(client, pdf_2, env_2).json()["disposition"] == "already_accepted"
        r3 = _post_v2(client, pdf_3, env_3)
        assert r3.status_code == 201 and r3.json()["disposition"] == "created"

    with store._read_conn() as conn:
        doc_by_sha = {
            r["source_sha256"]: r["account_id"]
            for r in conn.execute("SELECT source_sha256, account_id FROM documents").fetchall()
        }
        assert doc_by_sha[env_1["sha256"]] == "acct_one"
        assert doc_by_sha[env_2["sha256"]].startswith("unmapped:")
        assert doc_by_sha[env_3["sha256"]] == "acct_two"

        # Manual refile of env_1 from acct_one -> acct_two preserves original target_account_id
        doc_1_id = conn.execute(
            "SELECT document_id FROM documents WHERE source_sha256 = ?", (env_1["sha256"],)
        ).fetchone()[0]
    store.reclassify_document_with_merge(doc_1_id, account_id="acct_two", owner_scope="ledger", actor="alice")
    with client:
        assert _post_v2(client, pdf_1, env_1).json()["disposition"] == "already_accepted"
    with store._read_conn() as conn:
        orig_target = conn.execute(
            "SELECT target_account_id FROM archive_v2_acceptances WHERE delivery_id = ?",
            (env_1["delivery_id"],),
        ).fetchone()[0]
        assert orig_target == "acct_one"

    # Concurrent route drift inside transaction is fenced with conflict (no doc created)
    pdf_4 = _text_pdf([["Activity Statement", "Account ID: U5555555", "Stmt 4"]])
    env_4 = _v2_envelope(pdf_4, source_id=sid, record_id=_hex64("chg-rec-4"), account_ref=ref)
    drift_res = store.accept_archive_v2(
        pdf_4,
        actor="alice",
        ledger_id="financial",
        account_id="acct_two",
        owner_scope="ledger",
        provider_slug="ibkr",
        source_id=env_4["source_id"],
        record_id=env_4["record_id"],
        component_id=env_4["component_id"],
        delivery_id=env_4["delivery_id"],
        sha256=env_4["sha256"],
        restricted=False,
        identity_strength="strong",
        evidence="verified",
        current_route=lambda: (None, "private"),
    )
    assert drift_res == "conflict"
    with store._read_conn() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM documents WHERE source_sha256 = ?", (env_4["sha256"],)
        ).fetchone()[0] == 0


def test_v2_native_linked_and_binding_preservation_both_orders(tmp_path: Path) -> None:
    store, client = _build_phase2_app(tmp_path)
    sid = _hex64("ibkr-native-src")
    ref_1 = _ibkr_account_ref(sid, "U6666666")
    ref_2 = _ibkr_account_ref(sid, "U7777777")
    store.add_routing_rule("acct_one", _v2_ibkr_rule(sid, ref_1), created_by="alice", ledger_id="financial")
    store.add_routing_rule("acct_two", _v2_ibkr_rule(sid, ref_2), created_by="alice", ledger_id="financial")

    # Order 1: Native first -> v2 IBKR second -> linked with zero native mutation
    pdf_1 = _text_pdf([["Activity Statement", "Account ID: U6666666"]])
    native_1, created_1 = store.ingest_bytes(
        pdf_1,
        filename="ibkr_2026-01.pdf",
        account_id="acct_one",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="ibkr",
        channel="laptop",
        ledger_id="financial",
        artifact_family="estatement",
        period_start="2026-01-01",
        period_end="2026-01-31",
        period_label="2026-01",
        accounting_role="bind",
        allowed_consumers=("budget",),
    )
    assert created_1 is True
    with store._read_conn() as conn:
        before_doc = dict(conn.execute("SELECT * FROM documents WHERE document_id = ?", (native_1.document_id,)).fetchone())
        before_bnd = dict(conn.execute("SELECT * FROM document_bindings WHERE document_id = ? AND is_active = 1", (native_1.document_id,)).fetchone())

    env_1 = _v2_envelope(pdf_1, source_id=sid, record_id=_hex64("nat-rec-1"), account_ref=ref_1)
    with client:
        r1 = _post_v2(client, pdf_1, env_1)
        assert r1.status_code == 200, r1.text
        assert r1.json()["disposition"] == "linked"

    with store._read_conn() as conn:
        after_doc = dict(conn.execute("SELECT * FROM documents WHERE document_id = ?", (native_1.document_id,)).fetchone())
        after_bnd = dict(conn.execute("SELECT * FROM document_bindings WHERE document_id = ? AND is_active = 1", (native_1.document_id,)).fetchone())
        assert after_doc == before_doc
        assert after_bnd == before_bnd
        acc = conn.execute(
            "SELECT target_account_id, target_owner_scope, document_id FROM archive_v2_acceptances WHERE delivery_id = ?",
            (env_1["delivery_id"],),
        ).fetchone()
        assert acc["target_account_id"] == "acct_one"
        assert acc["target_owner_scope"] == "ledger"
        assert acc["document_id"] == native_1.document_id

    # Order 2: v2 IBKR first -> Native second -> native supersedes placeholder and reattaches v2 acceptance
    pdf_2 = _text_pdf([["Activity Statement", "Account ID: U7777777"]])
    env_2 = _v2_envelope(pdf_2, source_id=sid, record_id=_hex64("nat-rec-2"), account_ref=ref_2)
    with client:
        r2 = _post_v2(client, pdf_2, env_2)
        assert r2.status_code == 201 and r2.json()["disposition"] == "created"

    native_2, created_2 = store.ingest_bytes(
        pdf_2,
        filename="ibkr_2026-02.pdf",
        account_id="acct_two",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="ibkr",
        channel="laptop",
        ledger_id="financial",
        artifact_family="estatement",
        period_start="2026-02-01",
        period_end="2026-02-28",
        period_label="2026-02",
        accounting_role="bind",
        allowed_consumers=("budget",),
    )
    assert created_2 is True
    with store._read_conn() as conn:
        bnd_2 = conn.execute(
            "SELECT accounting_role, allowed_consumers_json FROM document_bindings WHERE document_id = ? AND is_active = 1",
            (native_2.document_id,),
        ).fetchone()
        assert bnd_2["accounting_role"] == "bind"
        assert json.loads(bnd_2["allowed_consumers_json"]) == ["budget"]
        assert conn.execute("SELECT COUNT(*) FROM documents WHERE account_id = 'acct_two'").fetchone()[0] == 1
    with client:
        assert _post_v2(client, pdf_2, env_2).json()["disposition"] == "already_accepted"
        assert _post_receipt(client, env_2).json()["disposition"] == "already_accepted"
    assert verify_library(tmp_path)["ok"] is True


def test_v2_rule_validation_conflicts_and_historical_catalog_loading(tmp_path: Path) -> None:
    store, _ = _build_phase2_app(tmp_path)
    sid = _hex64("rule-val-src")
    ref = _ibkr_account_ref(sid, "U8888888")
    valid_rule = _v2_ibkr_rule(sid, ref, person="alice")

    # Reject invalid / forbidden accounts and scope mismatches for new v2 rules
    with pytest.raises(ValueError):
        store.add_routing_rule("acct_closed", valid_rule, created_by="alice", ledger_id="financial")
    with pytest.raises(PermissionError):
        store.add_routing_rule(
            "acct_one",
            {**valid_rule, "owner_scope": "private"},
            created_by="alice",
            ledger_id="financial",
        )
    with pytest.raises(PermissionError):
        store.add_routing_rule(
            "acct_alice_priv",
            _v2_ibkr_rule(sid, ref, person="bob"),
            created_by="bob",
            ledger_id="financial",
        )

    # Reject malformed or broad v2 / archive_import rules
    for bad_rule in (
        {**valid_rule, "provider": "paperpull:otherbank"},
        {**valid_rule, "rel": f"v2:{sid}:single"},
        {**valid_rule, "rel": "v2:not-a-digest"},
        {**valid_rule, "accounting_role": "bind"},
        {**valid_rule, "filename_regex": ".*"},
        {"provider": "paperpull:ibkr", "channel": "archive_import", "person": "alice", "accounting_role": "archive"},
    ):
        with pytest.raises(ValueError):
            store.add_routing_rule("acct_one", bad_rule, created_by="alice", ledger_id="financial")

    # Add valid v2 rule on acct_one -> conflicts with same v2 rule or broad overlapping legacy rule on acct_two
    store.add_routing_rule("acct_one", valid_rule, created_by="alice", ledger_id="financial")
    with pytest.raises(RuleConflictError):
        store.add_routing_rule("acct_two", valid_rule, created_by="alice", ledger_id="financial")
    with pytest.raises(RuleConflictError):
        store.add_routing_rule("acct_two", {"provider": "paperpull:ibkr"}, created_by="alice", ledger_id="financial")

    # Conversely, existing broad legacy rule on acct_two blocks new v2 rule on acct_one
    with store._tx() as conn:
        conn.execute("DELETE FROM routing_rules")
    store.add_routing_rule("acct_two", {"provider": "paperpull:ibkr"}, created_by="alice", ledger_id="financial")
    with pytest.raises(RuleConflictError):
        store.add_routing_rule("acct_one", valid_rule, created_by="alice", ledger_id="financial")

    # Historical catalogs with legacy broad / v1 / closed-account rules still load cleanly
    hist = load_catalog_data(
        {
            "version": 1,
            "ledgers": {"financial": {"display_name": "Financial", "allowed_scopes": ["ledger", "private"]}},
            "accounts": [
                {
                    "account_id": "hist_closed",
                    "ledger_id": "financial",
                    "institution": "Demo",
                    "provider": "ibkr",
                    "status": "closed",
                    "closed_on": "2024-12-31",
                    "owner_scope": "ledger",
                    "primary_channel": "vnc",
                    "routing_rules": [
                        {"provider": "paperpull:ibkr"},
                        {
                            "provider": "paperpull:ibkr",
                            "channel": "archive_import",
                            "person": "alice",
                            "rel": sid + ":single",
                            "accounting_role": "archive",
                        },
                    ],
                }
            ],
        }
    )
    assert "hist_closed" in hist.accounts
    store.sync_catalog(hist)


def test_same_source_private_siblings_survive_independent_purge(tmp_path: Path) -> None:
    store, client = _build_app(tmp_path)
    data = _pdf("two-private-originals")
    first, second = [
        _v2_envelope(data, record_id=_hex64(record), component_id=_hex64(record + "-part"))
        for record in ("first", "second")
    ]
    with client:
        for item in (first, second):
            assert _post_v2(client, data, item).json()["disposition"] == "private_review"
        with store._read_conn() as conn:
            rows = conn.execute(
                "SELECT a.delivery_id, a.document_id, d.account_id, a.evidence, d.provenance_json "
                "FROM archive_v2_acceptances a JOIN documents d USING(document_id)"
            ).fetchall()
        assert len({row["document_id"] for row in rows}) == 2
        assert all(row["evidence"] == "none" for row in rows)
        assert all(json.loads(row["provenance_json"])["archive_evidence"] == "none" for row in rows)
        row = next(row for row in rows if row["delivery_id"] == first["delivery_id"])
        store.reclassify_document_with_merge(
            row["document_id"], account_id="acct_one", owner_scope="ledger", actor="alice"
        )
        store.trash_document("alice", row["document_id"], ledger_id="financial", authorize_actor_ledger=True)
        snap = store.trash_account_snapshot("alice", "acct_one", ledger_id="financial", require_ledger_groups=False)
        assert store.empty_account_trash(
            "alice", "acct_one", snapshot_id=snap["snapshot_id"],
            ledger_id="financial", require_ledger_groups=False,
        )["deleted"] == 1
        assert _post_receipt(client, first).json()["disposition"] == "suppressed"
        assert _post_receipt(client, second).json()["disposition"] == "already_accepted"


def test_replay_after_account_closure_only_accepts_prior_delivery(tmp_path: Path) -> None:
    store, client = _build_phase2_app(tmp_path)
    sid = _hex64("closed-source")
    ref = _ibkr_account_ref(sid, "U5555555")
    store.add_routing_rule("acct_one", _v2_ibkr_rule(sid, ref), created_by="alice", ledger_id="financial")
    pdf = _text_pdf([["Activity Statement", "Account ID: U5555555"]])
    original = _v2_envelope(pdf, source_id=sid, account_ref=ref)
    new = _v2_envelope(pdf, source_id=sid, account_ref=ref, record_id=_hex64("other"))
    with client:
        assert _post_v2(client, pdf, original).status_code == 201
        with store._tx() as conn:
            conn.execute("UPDATE accounts SET status='closed',closed_on='2026-01-01' WHERE account_id='acct_one'")
        assert _post_v2(client, pdf, original).json()["disposition"] == "already_accepted"
        assert _post_v2(client, pdf, new).status_code == 403
