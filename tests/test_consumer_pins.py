"""Tests for consumer document pins, destructive/narrowing guards, HTTP API, CLI, and rollback."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from accounts_library.catalog import AccountsCatalog, AccountSpec, LedgerSpec
from accounts_library.cli import main as cli_main
from accounts_library.pins import (
    PinnedDocumentError,
    normalize_pin_ref,
    normalize_sha256_list,
)
from accounts_library.store import DEFAULT_LEDGER_ID, SCHEMA_VERSION, LibraryStore
from accounts_library.web_api import build_web_routes

LEDGER = "household"
OTHER_LEDGER = "archive"
ACCOUNT_A = "atlas-bank-main"
ACCOUNT_B = "atlas-bank-savings"
ACCOUNT_CONSUMER_B = "meridian-broker"
PRIVATE_ACCOUNT = "atlas-private-vault"
RESTRICTED_ACCOUNT = "atlas-restricted-vault"
ARCHIVE_ACCOUNT = "archive-bank-1"

CONSUMER_A = "consumer-alpha"
CONSUMER_B = "consumer-beta"
TOKEN_A = "tok-alpha-synthetic-0001-padding-32chars"
TOKEN_B = "tok-beta-synthetic-0002-padding-32chars!"


def _store(tmp_path: Path) -> LibraryStore:
    store = LibraryStore(tmp_path, external_extractor_configured=False)
    store.upsert_ledger(
        ledger_id=LEDGER,
        display_name="Household",
        consumers=[CONSUMER_A, CONSUMER_B],
    )
    store.upsert_ledger(
        ledger_id=OTHER_LEDGER,
        display_name="Archive",
        consumers=[CONSUMER_A],
    )
    store.upsert_account(
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Main",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_A, CONSUMER_B],
    )
    store.upsert_account(
        account_id=ACCOUNT_B,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Savings",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_A],
    )
    store.upsert_account(
        account_id=ACCOUNT_CONSUMER_B,
        ledger_id=LEDGER,
        institution="Meridian Broker",
        display_name="Meridian Main",
        account_class="brokerage",
        owner_scope="ledger",
        channel="upload",
        currency="USD",
        provider="meridian-broker",
        consumers=[CONSUMER_B],
    )
    store.upsert_account(
        account_id=PRIVATE_ACCOUNT,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Private",
        account_class="cash",
        owner_scope="private",
        owner_person="alice",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_A],
    )
    store.upsert_account(
        account_id=RESTRICTED_ACCOUNT,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Restricted",
        account_class="cash",
        owner_scope="restricted",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_A],
    )
    store.upsert_account(
        account_id=ARCHIVE_ACCOUNT,
        ledger_id=OTHER_LEDGER,
        institution="Archive Bank",
        display_name="Archive Account",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="CHF",
        provider="archive-bank",
        consumers=[CONSUMER_A],
    )
    return store


def _ingest(
    store: LibraryStore,
    filename: str,
    *,
    account_id: str = ACCOUNT_A,
    ledger_id: str = LEDGER,
    owner_scope: str = "ledger",
    accounting_role: str = "bind",
    consumers: list[str] | None = None,
    uploaded_by: str = "alice",
    source_allowed_scopes: list[str] | None = None,
    body: bytes | None = None,
) -> tuple[str, str]:
    payload = body if body is not None else f"synthetic statement body for {filename}\n".encode()
    doc, _ = store.ingest_bytes(
        payload,
        filename=filename,
        ledger_id=ledger_id,
        account_id=account_id,
        owner_scope=owner_scope,
        uploaded_by=uploaded_by,
        provider="atlas-bank",
        channel="upload",
        artifact_family="estatement",
        accounting_role=accounting_role,
        allowed_consumers=consumers if consumers is not None else [CONSUMER_A],
        source_allowed_scopes=source_allowed_scopes,
        provenance={},
    )
    return doc.document_id, doc.source_sha256


def _client(store: LibraryStore) -> TestClient:
    app = Starlette(
        routes=build_web_routes(
            store,
            auth_resolver=lambda _req: {"person_id": "alice", "name": "Alice", "groups": ["household"]},
            require_ledger_groups=False,
            internal_consumer_tokens=f"{CONSUMER_A}:{TOKEN_A},{CONSUMER_B}:{TOKEN_B}",
        )
    )
    return TestClient(app)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_pin_helpers_validation() -> None:
    assert normalize_pin_ref("close:2026-10") == "close:2026-10"
    assert normalize_pin_ref("  CLOSE:2026.10_v1-a  ") == "close:2026.10_v1-a"
    assert normalize_pin_ref("a") == "a"
    assert normalize_pin_ref("a" * 64) == "a" * 64

    for bad_ref in ("", "   ", "-lead", ".lead", ":lead", "a" * 65, "bad/ref", "bad ref", 123, None):
        with pytest.raises(ValueError):
            normalize_pin_ref(bad_ref)

    sha1 = hashlib.sha256(b"one").hexdigest()
    sha2 = hashlib.sha256(b"two").hexdigest()
    assert normalize_sha256_list([sha1.upper(), sha2, sha1]) == [sha1, sha2]
    assert normalize_sha256_list([]) == []

    for bad_list in (None, sha1, b"bytes", {"a": sha1}, ["not-a-sha"], [123]):
        with pytest.raises(ValueError):
            normalize_sha256_list(bad_list)

    too_many = [f"{i:064x}" for i in range(1001)]
    with pytest.raises(ValueError):
        normalize_sha256_list(too_many)
    assert len(normalize_sha256_list(too_many[:1000])) == 1000


def test_pin_readability_idempotency_and_consumer_isolation(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _, sha_shared = _ingest(store, "shared.pdf", consumers=[CONSUMER_A, CONSUMER_B])
    _, sha_private = _ingest(
        store,
        "priv.pdf",
        account_id=PRIVATE_ACCOUNT,
        owner_scope="private",
        consumers=[],
    )
    _, sha_restricted = _ingest(
        store,
        "restr.pdf",
        account_id=RESTRICTED_ACCOUNT,
        owner_scope="restricted",
        uploaded_by="system",
        consumers=[],
        source_allowed_scopes=["restricted"],
    )
    _, sha_other_ledger = _ingest(
        store,
        "arch.pdf",
        account_id=ARCHIVE_ACCOUNT,
        ledger_id=OTHER_LEDGER,
        consumers=[CONSUMER_A],
    )
    _, sha_ungranted = _ingest(
        store,
        "beta-only.pdf",
        account_id=ACCOUNT_CONSUMER_B,
        consumers=[CONSUMER_B],
    )
    sha_missing = hashlib.sha256(b"never-ingested").hexdigest()

    res = store.pin_documents(
        ledger_id=LEDGER,
        consumer=CONSUMER_A,
        pin_ref="close:2026-10",
        sha256s=[sha_shared, sha_private, sha_restricted, sha_other_ledger, sha_ungranted, sha_missing],
    )
    assert res["pinned"] == [sha_shared]
    assert res["rejected"] == [
        {"sha256": sha_private, "reason": "not_readable"},
        {"sha256": sha_restricted, "reason": "not_readable"},
        {"sha256": sha_other_ledger, "reason": "not_readable"},
        {"sha256": sha_ungranted, "reason": "not_readable"},
        {"sha256": sha_missing, "reason": "not_readable"},
    ]

    # Idempotent re-pin produces a single row.
    res_again = store.pin_documents(
        ledger_id=LEDGER,
        consumer=CONSUMER_A,
        pin_ref="close:2026-10",
        sha256s=[sha_shared],
    )
    assert res_again == {"pinned": [sha_shared], "rejected": []}
    pins_a = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert len(pins_a) == 1
    assert pins_a[0]["sha256"] == sha_shared
    assert pins_a[0]["pin_ref"] == "close:2026-10"
    assert pins_a[0]["available"] is True
    assert pins_a[0]["overrides"] == []

    # Second consumer pins the same hash; isolation holds for list and unpin.
    res_b = store.pin_documents(
        ledger_id=LEDGER,
        consumer=CONSUMER_B,
        pin_ref="close:2026-10",
        sha256s=[sha_shared],
    )
    assert res_b == {"pinned": [sha_shared], "rejected": []}

    assert len(store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)) == 1
    assert len(store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_B)) == 1
    assert len(store.pins_for_sha256(sha_shared)) == 2

    removed = store.unpin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")
    assert removed == 1
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A) == []
    pins_b = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_B)
    assert len(pins_b) == 1
    assert pins_b[0]["sha256"] == sha_shared


def test_delete_guard_and_gc_protection(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_id, sha = _ingest(store, "oct-2026.pdf", consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    # Blocked without force_reason (and with whitespace-only force_reason).
    with pytest.raises(PinnedDocumentError) as exc_info:
        store.delete_document(doc_id)
    assert exc_info.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]

    with pytest.raises(PinnedDocumentError):
        store.delete_document(doc_id, force_reason="   ")

    # Forced delete records override, keeps pin row, and marks available=False.
    assert store.delete_document(doc_id, force_reason="duplicate corrected statement", actor="admin") is True
    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert len(pins) == 1
    assert pins[0]["available"] is False
    assert len(pins[0]["overrides"]) == 1
    assert pins[0]["overrides"][0]["action"] == "delete"
    assert pins[0]["overrides"][0]["actor"] == "admin"
    assert pins[0]["overrides"][0]["reason"] == "duplicate corrected statement"
    assert pins[0]["overrides"][0]["created_at"]

    # GC keeps the CAS blob while the pin exists.
    gc_while_pinned = store.gc_unreferenced_cas()
    assert gc_while_pinned["deleted_blobs"] == 0
    assert store.cas.has(sha) is True

    # Once unpinned, GC collects the blob.
    assert store.unpin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha]) == 1
    gc_after_unpin = store.gc_unreferenced_cas()
    assert gc_after_unpin["deleted_blobs"] == 1
    assert store.cas.has(sha) is False


def test_reclassify_guards_and_access_preserving_reclassify(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_id, sha = _ingest(store, "reclass.pdf", consumers=[CONSUMER_A, CONSUMER_B])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    # Access-preserving reclassify (move to ACCOUNT_B which still allows CONSUMER_A, or update period) is allowed.
    updated, merged = store.reclassify_document_with_merge(
        doc_id,
        account_id=ACCOUNT_B,
        owner_scope="ledger",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        period_end="2026-10-31",
        actor="alice",
    )
    assert merged is False
    assert updated.account_id == ACCOUNT_B
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["available"] is True

    # Narrowing to non-ledger scope (private) is blocked.
    with pytest.raises(PinnedDocumentError) as exc_priv:
        store.reclassify_document_with_merge(
            doc_id,
            account_id=PRIVATE_ACCOUNT,
            owner_scope="private",
            actor="alice",
        )
    assert exc_priv.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]

    # Moving to another ledger is blocked.
    with pytest.raises(PinnedDocumentError):
        store.reclassify_document_with_merge(
            doc_id,
            ledger_id=OTHER_LEDGER,
            account_id=ARCHIVE_ACCOUNT,
            owner_scope="ledger",
            allowed_consumers=[CONSUMER_A],
            actor="alice",
        )

    # Changing role outside bind/archive (skip) is blocked.
    with pytest.raises(PinnedDocumentError):
        store.reclassify_document_with_merge(
            doc_id,
            accounting_role="skip",
            actor="alice",
        )

    # Removing the pinning consumer from allowed_consumers is blocked.
    with pytest.raises(PinnedDocumentError):
        store.reclassify_document_with_merge(
            doc_id,
            account_id=ACCOUNT_CONSUMER_B,
            allowed_consumers=[CONSUMER_B],
            actor="alice",
        )

    # Forced narrowing succeeds and records override with action="reclassify".
    store.reclassify_document_with_merge(
        doc_id,
        account_id=PRIVATE_ACCOUNT,
        owner_scope="private",
        actor="alice",
        force_reason="reclassified to personal vault",
    )
    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins[0]["available"] is False
    assert pins[0]["overrides"][-1]["action"] == "reclassify"
    assert pins[0]["overrides"][-1]["actor"] == "alice"
    assert pins[0]["overrides"][-1]["reason"] == "reclassified to personal vault"


def test_discard_quarantined_document_never_blocked_by_pin_or_leaks_pin_info(tmp_path: Path) -> None:
    store = _store(tmp_path)
    # 1. Unpinned quarantined document discards normally.
    unpinned_id, _ = _ingest(
        store,
        "unpinned-q.pdf",
        account_id="unmapped:atlas-bank",
        owner_scope="private",
        accounting_role="unmapped",
        consumers=[],
        uploaded_by="alice",
    )
    discarded = store.discard_quarantined_document("alice", unpinned_id, ledger_id=LEDGER)
    assert discarded == {"discarded": True, "document_id": unpinned_id}

    # 2. Cross-ledger scenario: consumer A pins hash H in LEDGER; a user with no access
    # to LEDGER uploads the same bytes privately in OTHER_LEDGER and discards via HTTP DELETE.
    shared_body = b"shared-payload-quarantined-and-ledger\n"
    _, sha = _ingest(store, "ledger-copy.pdf", body=shared_body, consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    q_other_id, _ = _ingest(
        store,
        "private-upload-other-ledger.pdf",
        ledger_id=OTHER_LEDGER,
        account_id="unmapped:archive-bank",
        owner_scope="private",
        accounting_role="unmapped",
        consumers=[],
        uploaded_by="bob",
        body=shared_body,
    )
    bob_app = Starlette(
        routes=build_web_routes(
            store,
            auth_resolver=lambda _req: {"person_id": "bob", "name": "Bob", "groups": ["archive"]},
            require_ledger_groups=False,
            internal_consumer_tokens=f"{CONSUMER_A}:{TOKEN_A},{CONSUMER_B}:{TOKEN_B}",
        )
    )
    bob_client = TestClient(bob_app)
    resp = bob_client.delete(f"/api/documents/{q_other_id}?ledger_id={OTHER_LEDGER}")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload == {"discarded": True, "document_id": q_other_id}
    assert CONSUMER_A not in json.dumps(payload)
    assert "close:2026-10" not in json.dumps(payload)

    # Pin in LEDGER remains available with zero overrides.
    pins_a = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert len(pins_a) == 1
    assert pins_a[0]["available"] is True
    assert pins_a[0]["overrides"] == []

    # Same-ledger private quarantined copy also discards cleanly without override.
    q_same_id, _ = _ingest(
        store,
        "quarantined-copy.pdf",
        account_id="unmapped:atlas-bank",
        owner_scope="private",
        accounting_role="unmapped",
        consumers=[],
        uploaded_by="alice",
        body=shared_body,
    )
    assert store.discard_quarantined_document("alice", q_same_id, ledger_id=LEDGER) == {
        "discarded": True,
        "document_id": q_same_id,
    }
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["overrides"] == []


def test_catalog_narrowing_guard(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _, sha = _ingest(store, "cat-narrow.pdf", account_id=ACCOUNT_B, consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    narrowed_catalog = AccountsCatalog(
        version=1,
        ledgers={
            LEDGER: LedgerSpec(
                ledger_id=LEDGER,
                display_name="Household",
                allowed_scopes=("ledger", "private", "restricted"),
                required_group="",
                consumers=(CONSUMER_A,),
            )
        },
        accounts={
            ACCOUNT_B: AccountSpec(
                account_id=ACCOUNT_B,
                ledger_id=LEDGER,
                institution="Atlas Bank",
                display_name="Atlas Savings",
                account_class="cash",
                status="active",
                owner_scope="private",
                owner_person="alice",
                primary_channel="upload",
                consumers=(CONSUMER_A,),
            )
        },
    )

    with pytest.raises(PinnedDocumentError) as exc_info:
        store.sync_catalog(narrowed_catalog)
    assert exc_info.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]
    assert store.is_internal_consumer_allowed(sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True

    store.sync_catalog(narrowed_catalog, force_reason="account moved to private", actor="admin")
    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins[0]["available"] is False
    assert pins[0]["overrides"][-1]["action"] == "catalog_narrow"
    assert pins[0]["overrides"][-1]["reason"] == "account moved to private"


def test_superseded_pinned_document_stays_available_and_served(tmp_path: Path) -> None:
    store = _store(tmp_path)
    raw_v1 = b"statement v1 bytes\n"
    doc_v1, sha_v1 = _ingest(store, "stmt-v1.pdf", body=raw_v1, consumers=[CONSUMER_A])
    doc_v2, _ = _ingest(store, "stmt-v2.pdf", body=b"statement v2 bytes\n", consumers=[CONSUMER_A])

    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha_v1])
    sup = store.supersede_documents(doc_v2, [doc_v1], dry_run=False)
    assert sup["updated_count"] == 1

    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert len(pins) == 1
    assert pins[0]["sha256"] == sha_v1
    assert pins[0]["available"] is True
    assert pins[0]["overrides"] == []

    client = _client(store)
    resp = client.get(
        f"/internal/cas/{sha_v1}?ledger_id={LEDGER}&consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
    )
    assert resp.status_code == 200
    assert resp.content == raw_v1


def test_http_internal_pins_auth_validation_and_web_409(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_id, sha = _ingest(store, "api-doc.pdf", consumers=[CONSUMER_A, CONSUMER_B])
    client = _client(store)

    # 401 on missing, wrong, or mismatched consumer bearer.
    for method, kwargs in (
        ("GET", {"url": f"/internal/pins?ledger_id={LEDGER}&consumer={CONSUMER_A}"}),
        ("POST", {"url": f"/internal/pins?consumer={CONSUMER_A}", "json": {"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [sha]}}),
        ("DELETE", {"url": f"/internal/pins?consumer={CONSUMER_A}", "json": {"ledger_id": LEDGER, "ref": "close:2026-10"}}),
    ):
        assert client.request(method, **kwargs).status_code == 401
        assert client.request(method, headers=_auth("wrong-token-padding-32chars-00000"), **kwargs).status_code == 401
        assert client.request(method, headers=_auth(TOKEN_B), **kwargs).status_code == 401

    # 400 validation errors: malformed ref, malformed sha, >1000 hashes.
    r_bad_ref = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "BAD/REF", "sha256": [sha]},
    )
    assert r_bad_ref.status_code == 400

    r_bad_sha = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": ["not-a-sha"]},
    )
    assert r_bad_sha.status_code == 400

    r_too_many = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [f"{i:064x}" for i in range(1001)]},
    )
    assert r_too_many.status_code == 400

    r_bad_get_ref = client.get(
        f"/internal/pins?ledger_id={LEDGER}&consumer={CONSUMER_A}&ref=../bad",
        headers=_auth(TOKEN_A),
    )
    assert r_bad_get_ref.status_code == 400

    # Successful POST / GET / DELETE round-trip.
    r_post = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [sha]},
    )
    assert r_post.status_code == 200
    assert r_post.json()["pinned"] == [sha]

    r_get_a = client.get(
        f"/internal/pins?ledger_id={LEDGER}&consumer={CONSUMER_A}&ref=close:2026-10",
        headers=_auth(TOKEN_A),
    )
    assert r_get_a.status_code == 200
    assert len(r_get_a.json()["pins"]) == 1

    # Consumer B cannot see Consumer A's pins.
    r_get_b = client.get(
        f"/internal/pins?ledger_id={LEDGER}&consumer={CONSUMER_B}",
        headers=_auth(TOKEN_B),
    )
    assert r_get_b.status_code == 200
    assert r_get_b.json()["pins"] == []

    # Web PATCH /api/documents/{id} returns 409 when narrowing a pinned document.
    r_patch_409 = client.patch(
        f"/api/documents/{doc_id}",
        json={"account_id": PRIVATE_ACCOUNT, "owner_scope": "private"},
    )
    assert r_patch_409.status_code == 409
    assert r_patch_409.json() == {
        "error": "pinned_by_consumer",
        "pins": [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10"}],
    }

    # Access-preserving PATCH /api/documents/{id} succeeds.
    r_patch_ok = client.patch(
        f"/api/documents/{doc_id}",
        json={"period_end": "2026-10-31"},
    )
    assert r_patch_ok.status_code == 200

    # DELETE /internal/pins removes the pin for Consumer A.
    r_del = client.request(
        "DELETE",
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10"},
    )
    assert r_del.status_code == 200
    assert r_del.json()["removed"] == 1


def test_cli_delete_document_force_pinned_and_pins_list(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = _store(tmp_path)
    doc_id, sha = _ingest(store, "cli-pinned.pdf", consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    # CLI `pins` lists active pins.
    rc_list = cli_main(["pins", "--data-dir", str(tmp_path), "--consumer", CONSUMER_A, "--ref", "close:2026-10"])
    assert rc_list == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["pins"]) == 1
    assert listed["pins"][0]["sha256"] == sha
    assert listed["pins"][0]["consumer"] == CONSUMER_A
    assert listed["pins"][0]["pin_ref"] == "close:2026-10"

    # CLI `delete-document` without --force-pinned exits with code 2 exactly and prints pins as JSON.
    rc_blocked = cli_main(["delete-document", doc_id, "--data-dir", str(tmp_path)])
    assert rc_blocked == 2
    blocked_payload = json.loads(capsys.readouterr().out)
    assert blocked_payload["deleted"] is False
    assert blocked_payload["error"] == "pinned_by_consumer"
    assert blocked_payload["pins"] == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]

    # CLI `delete-document --force-pinned ""` / whitespace is rejected as a usage error.
    for empty_reason in ("", "   "):
        with pytest.raises(SystemExit) as sys_exc:
            cli_main(["delete-document", doc_id, "--data-dir", str(tmp_path), "--force-pinned", empty_reason])
        assert sys_exc.value.code == 2
        capsys.readouterr()
    assert store.get_document("alice", doc_id, ledger_id=LEDGER) is not None

    # CLI `delete-document --force-pinned` deletes and records override with actor="cli".
    rc_forced = cli_main(
        ["delete-document", doc_id, "--data-dir", str(tmp_path), "--force-pinned", "superseded externally"]
    )
    assert rc_forced == 0
    forced_payload = json.loads(capsys.readouterr().out)
    assert forced_payload["deleted"] is True

    pins_after = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins_after[0]["available"] is False
    assert pins_after[0]["overrides"][0]["action"] == "delete"
    assert pins_after[0]["overrides"][0]["actor"] == "cli"
    assert pins_after[0]["overrides"][0]["reason"] == "superseded externally"

    # CLI `pins` also exposes actor on overrides.
    rc_list_after = cli_main(["pins", "--data-dir", str(tmp_path), "--consumer", CONSUMER_A])
    assert rc_list_after == 0
    listed_after = json.loads(capsys.readouterr().out)
    assert listed_after["pins"][0]["overrides"][0]["actor"] == "cli"


def test_rollback_shape_additive_tables_without_schema_bump(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_id, sha = _ingest(store, "rollback.pdf", consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    db_path = tmp_path / "library.db"
    with sqlite3.connect(db_path) as conn:
        ver = conn.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()
        assert ver is not None and int(ver[0]) == SCHEMA_VERSION == 5
        conn.execute("DROP TABLE consumer_pins")
        conn.execute("DROP TABLE consumer_pin_overrides")
        conn.commit()

    # Reopening recreates both tables and leaves existing documents intact.
    reopened = LibraryStore(tmp_path, external_extractor_configured=False)
    assert reopened.get_document("alice", doc_id, ledger_id=LEDGER) is not None
    assert reopened.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A) == []
    res = reopened.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])
    assert res == {"pinned": [sha], "rejected": []}


def test_shared_hash_and_unreadable_documents_not_blocked_and_no_override(tmp_path: Path) -> None:
    store = _store(tmp_path)
    shared_body = b"shared-statement-two-accounts\n"
    doc_a, sha = _ingest(store, "acct-a.pdf", account_id=ACCOUNT_A, body=shared_body, consumers=[CONSUMER_A])
    doc_b, _ = _ingest(store, "acct-b.pdf", account_id=ACCOUNT_B, body=shared_body, consumers=[CONSUMER_A])
    doc_priv, _ = _ingest(
        store,
        "priv-copy.pdf",
        account_id=PRIVATE_ACCOUNT,
        owner_scope="private",
        consumers=[],
        body=shared_body,
    )
    doc_other_ledger, _ = _ingest(
        store,
        "other-ledger-copy.pdf",
        ledger_id=OTHER_LEDGER,
        account_id=ARCHIVE_ACCOUNT,
        consumers=[CONSUMER_A],
        body=shared_body,
    )
    doc_consumer_b, _ = _ingest(
        store,
        "consumer-b-copy.pdf",
        account_id=ACCOUNT_CONSUMER_B,
        consumers=[CONSUMER_B],
        body=shared_body,
    )

    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    # Deleting private, other-ledger, and consumer-B-only copies: never blocked, no override.
    assert store.delete_document(doc_priv) is True
    assert store.delete_document(doc_other_ledger) is True
    assert store.delete_document(doc_consumer_b) is True
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["overrides"] == []

    # Reclassifying one of two readable copies to private: consumer still has doc_b -> allowed, no override.
    store.reclassify_document_with_merge(doc_a, account_id=PRIVATE_ACCOUNT, owner_scope="private", actor="alice")
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["available"] is True
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["overrides"] == []

    # Re-ingest a second readable copy and delete doc_b: still readable via doc_a2 -> allowed, no override.
    doc_a2, _ = _ingest(store, "acct-a2.pdf", account_id=ACCOUNT_A, body=shared_body, consumers=[CONSUMER_A])
    assert store.delete_document(doc_b) is True
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["available"] is True
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["overrides"] == []

    # Now doc_a2 is the LAST readable copy -> deleting it is blocked.
    with pytest.raises(PinnedDocumentError) as exc_info:
        store.delete_document(doc_a2)
    assert exc_info.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]


def test_reclassify_canonical_merge_blocked_and_allowed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    body = b"canonical-merge-shared-bytes\n"

    # Case 1: Canonical target does NOT allow CONSUMER_A -> merge is blocked without force, succeeds with force.
    doc_src, sha = _ingest(store, "src-a.pdf", account_id=ACCOUNT_A, body=body, consumers=[CONSUMER_A])
    doc_target_b, _ = _ingest(store, "tgt-b.pdf", account_id=ACCOUNT_CONSUMER_B, body=body, consumers=[CONSUMER_B])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    with pytest.raises(PinnedDocumentError) as exc_blocked:
        store.reclassify_document_with_merge(
            doc_src,
            account_id=ACCOUNT_CONSUMER_B,
            owner_scope="ledger",
            allowed_consumers=[CONSUMER_B],
            actor="alice",
        )
    assert exc_blocked.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]
    # Source doc still exists after rollback.
    assert store.get_document("alice", doc_src, ledger_id=LEDGER) is not None

    # Forced canonical merge succeeds and records override with actor.
    merged_rec, was_merged = store.reclassify_document_with_merge(
        doc_src,
        account_id=ACCOUNT_CONSUMER_B,
        owner_scope="ledger",
        allowed_consumers=[CONSUMER_B],
        actor="alice",
        force_reason="dedup into beta account",
    )
    assert was_merged is True
    assert merged_rec.document_id == doc_target_b
    pins_after = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins_after[0]["available"] is False
    assert pins_after[0]["overrides"][-1]["action"] == "reclassify"
    assert pins_after[0]["overrides"][-1]["actor"] == "alice"

    # Case 2: Canonical target DOES allow CONSUMER_A -> merge allowed with no override.
    body2 = b"canonical-merge-allowed-bytes\n"
    doc_src2, sha2 = _ingest(store, "src-a2.pdf", account_id=ACCOUNT_A, body=body2, consumers=[CONSUMER_A])
    doc_tgt_a, _ = _ingest(store, "tgt-a2.pdf", account_id=ACCOUNT_B, body=body2, consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11", sha256s=[sha2])

    merged_rec2, was_merged2 = store.reclassify_document_with_merge(
        doc_src2,
        account_id=ACCOUNT_B,
        owner_scope="ledger",
        allowed_consumers=[CONSUMER_A],
        actor="alice",
    )
    assert was_merged2 is True
    assert merged_rec2.document_id == doc_tgt_a
    pins2 = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11")
    assert pins2[0]["available"] is True
    assert pins2[0]["overrides"] == []

    # Case 3: Canonical target does not allow CONSUMER_A, BUT another active binding keeps CONSUMER_A -> allowed.
    body3 = b"canonical-merge-kept-by-third-binding\n"
    doc_src3, sha3 = _ingest(store, "src-a3.pdf", account_id=ACCOUNT_A, body=body3, consumers=[CONSUMER_A])
    _doc_keeper, _ = _ingest(store, "keep-b3.pdf", account_id=ACCOUNT_B, body=body3, consumers=[CONSUMER_A])
    doc_tgt_b3, _ = _ingest(store, "tgt-c3.pdf", account_id=ACCOUNT_CONSUMER_B, body=body3, consumers=[CONSUMER_B])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-12", sha256s=[sha3])

    merged_rec3, was_merged3 = store.reclassify_document_with_merge(
        doc_src3,
        account_id=ACCOUNT_CONSUMER_B,
        owner_scope="ledger",
        allowed_consumers=[CONSUMER_B],
        actor="alice",
    )
    assert was_merged3 is True
    assert merged_rec3.document_id == doc_tgt_b3
    pins3 = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-12")
    assert pins3[0]["available"] is True
    assert pins3[0]["overrides"] == []


def test_reingest_reactivation_blocked_and_http_409(tmp_path: Path) -> None:
    store = _store(tmp_path)
    raw_d1 = b"reactivation-statement-v1\n"
    doc_d1, sha_d1 = _ingest(store, "stmt-2026-10.pdf", body=raw_d1, consumers=[CONSUMER_A])
    doc_d2, _ = _ingest(store, "stmt-2026-10-v2.pdf", body=b"reactivation-statement-v2\n", consumers=[CONSUMER_A])

    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha_d1])
    store.supersede_documents(doc_d2, [doc_d1], dry_run=False)
    assert store.delete_document(doc_d2) is True

    # Re-ingesting d1's bytes with allowed_consumers=[CONSUMER_B] would strip CONSUMER_A -> blocked and rolled back.
    with pytest.raises(PinnedDocumentError) as exc_cons:
        _ingest(store, "stmt-2026-10.pdf", body=raw_d1, consumers=[CONSUMER_B])
    assert exc_cons.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha_d1}]
    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins[0]["available"] is True
    assert pins[0]["overrides"] == []

    # Re-ingesting d1's bytes with accounting_role="skip" -> blocked and rolled back.
    with pytest.raises(PinnedDocumentError) as exc_role:
        _ingest(store, "stmt-2026-10.pdf", body=raw_d1, consumers=[CONSUMER_A], accounting_role="skip")
    assert exc_role.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha_d1}]
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["available"] is True

    # HTTP upload (/api/upload) and internal ingest (/internal/ingest) both map reactivation violation to 409.
    ingest_token = "tok-alice-ingest-synthetic-0001-32ch"
    app = Starlette(
        routes=build_web_routes(
            store,
            auth_resolver=lambda _req: {"person_id": "alice", "name": "Alice", "groups": ["household"]},
            require_ledger_groups=False,
            internal_consumer_tokens=f"{CONSUMER_A}:{TOKEN_A},{CONSUMER_B}:{TOKEN_B}",
            ingest_tokens=f"alice:{ingest_token}",
        )
    )
    client = TestClient(app)

    r_upload = client.post(
        "/api/upload",
        data={
            "ledger_id": LEDGER,
            "account_id": ACCOUNT_A,
            "owner_scope": "ledger",
            "accounting_role": "skip",
        },
        files={"file": ("stmt-2026-10.pdf", raw_d1, "application/pdf")},
    )
    assert r_upload.status_code == 409
    assert r_upload.json() == {
        "error": "pinned_by_consumer",
        "pins": [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10"}],
    }

    # Add a routing rule so /internal/ingest (which uses force_catalog_routing=True)
    # routes stmt-2026-10.pdf to ACCOUNT_A with accounting_role="skip" and hits reactivation.
    store.add_routing_rule(
        ACCOUNT_A,
        {"provider": "atlas-bank", "accounting_role": "skip"},
        ledger_id=LEDGER,
        created_by="alice",
    )
    r_internal = client.post(
        "/internal/ingest",
        headers=_auth(ingest_token),
        data={
            "ledger_id": LEDGER,
            "provider": "atlas-bank",
        },
        files={"file": ("stmt-2026-10.pdf", raw_d1, "application/pdf")},
    )
    assert r_internal.status_code == 409
    assert r_internal.json() == {
        "error": "pinned_by_consumer",
        "pins": [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10"}],
    }

    # Re-ingesting with access preserved (CONSUMER_A + bind) succeeds.
    reactivated_id, _ = _ingest(store, "stmt-2026-10.pdf", body=raw_d1, consumers=[CONSUMER_A], accounting_role="bind")
    assert reactivated_id == doc_d1
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["available"] is True


def test_sync_catalog_atomicity_and_narrowing_to_private_and_restricted(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _, sha = _ingest(store, "cat-atomic.pdf", account_id=ACCOUNT_B, consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    def _db_snapshot() -> tuple[dict[str, str], dict[str, str]]:
        with sqlite3.connect(tmp_path / "library.db") as conn:
            conn.row_factory = sqlite3.Row
            l_row = dict(conn.execute("SELECT display_name, consumers_json FROM ledgers WHERE ledger_id = ?", (LEDGER,)).fetchone())
            a_row = dict(conn.execute("SELECT owner_scope, display_name, consumers_json FROM accounts WHERE account_id = ?", (ACCOUNT_B,)).fetchone())
            return l_row, a_row

    before_ledger, before_account = _db_snapshot()

    # 1. Blocked narrowing to private leaves BOTH ledger and account rows untouched.
    private_catalog = AccountsCatalog(
        version=1,
        ledgers={
            LEDGER: LedgerSpec(
                ledger_id=LEDGER,
                display_name="Household Renamed",
                allowed_scopes=("ledger", "private", "restricted"),
                required_group="",
                consumers=(CONSUMER_A, CONSUMER_B),
            )
        },
        accounts={
            ACCOUNT_B: AccountSpec(
                account_id=ACCOUNT_B,
                ledger_id=LEDGER,
                institution="Atlas Bank",
                display_name="Atlas Savings Renamed",
                account_class="cash",
                status="active",
                owner_scope="private",
                owner_person="alice",
                primary_channel="upload",
                consumers=(CONSUMER_A,),
            )
        },
    )
    with pytest.raises(PinnedDocumentError) as exc_priv:
        store.sync_catalog(private_catalog)
    assert exc_priv.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]
    assert _db_snapshot() == (before_ledger, before_account)

    # 2. Blocked narrowing to restricted also leaves BOTH ledger and account rows untouched.
    restricted_catalog = AccountsCatalog(
        version=1,
        ledgers={
            LEDGER: LedgerSpec(
                ledger_id=LEDGER,
                display_name="Household Restricted",
                allowed_scopes=("ledger", "private", "restricted"),
                required_group="",
                consumers=(CONSUMER_A, CONSUMER_B),
            )
        },
        accounts={
            ACCOUNT_B: AccountSpec.model_construct(
                account_id=ACCOUNT_B,
                ledger_id=LEDGER,
                institution="Atlas Bank",
                display_name="Atlas Savings Restricted",
                account_class="cash",
                status="active",
                opened_on=None,
                closed_on=None,
                owner_scope="restricted",
                owner_person="",
                primary_channel="upload",
                secondary_channel=None,
                acquisition_cadence="monthly",
                close_cadence="monthly",
                lag_months=0,
                between_statements="carry",
                consumers=(CONSUMER_A,),
                currency="EUR",
                provider="atlas-bank",
                routing_rules=(),
            )
        },
    )
    with pytest.raises(PinnedDocumentError) as exc_restr:
        store.sync_catalog(restricted_catalog)
    assert exc_restr.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]
    assert _db_snapshot() == (before_ledger, before_account)

    # 3. Forced narrowing to restricted commits and records override with actor.
    store.sync_catalog(restricted_catalog, force_reason="moved to restricted", actor="ops-admin")
    after_ledger, after_account = _db_snapshot()
    assert after_ledger["display_name"] == "Household Restricted"
    assert after_account["owner_scope"] == "restricted"
    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins[0]["available"] is False
    assert pins[0]["overrides"][-1]["action"] == "catalog_narrow"
    assert pins[0]["overrides"][-1]["actor"] == "ops-admin"
    assert pins[0]["overrides"][-1]["reason"] == "moved to restricted"


def test_ledger_and_account_consumer_revocation_predicate_and_guard(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_unpinned, sha_unpinned = _ingest(store, "unpinned-rev.pdf", consumers=[CONSUMER_A, CONSUMER_B])
    doc_alias, _ = store.ingest_bytes(
        b"alias-revocation-bytes\n",
        filename="alias-rev.pdf",
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        uploaded_by="alice",
        provider="atlas-bank",
        channel="upload",
        artifact_family="estatement",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A, CONSUMER_B],
        legacy_vault_path="atlas/alias-rev.pdf",
        provenance={},
    )
    sha_alias = doc_alias.source_sha256
    client = _client(store)

    # Before revocation: /internal/cas, /internal/alias, /internal/bindings, and /internal/pins all allow CONSUMER_A.
    assert client.get(f"/internal/cas/{sha_unpinned}?ledger_id={LEDGER}&consumer={CONSUMER_A}", headers=_auth(TOKEN_A)).status_code == 200
    assert client.get(f"/internal/alias?ledger_id={LEDGER}&consumer={CONSUMER_A}&path=atlas/alias-rev.pdf", headers=_auth(TOKEN_A)).status_code == 200
    assert len(store.list_bindings_internal(ledger_id=LEDGER, consumer=CONSUMER_A)) >= 2

    # Drop CONSUMER_A from LEDGER (no pins yet -> succeeds).
    store.upsert_ledger(ledger_id=LEDGER, display_name="Household", consumers=[CONSUMER_B])

    # After ledger drops CONSUMER_A: /internal/cas, /internal/alias, /internal/bindings, and /internal/pins ALL deny.
    assert client.get(f"/internal/cas/{sha_unpinned}?ledger_id={LEDGER}&consumer={CONSUMER_A}", headers=_auth(TOKEN_A)).status_code == 404
    assert client.get(f"/internal/alias?ledger_id={LEDGER}&consumer={CONSUMER_A}&path=atlas/alias-rev.pdf", headers=_auth(TOKEN_A)).status_code == 404
    assert store.list_bindings_internal(ledger_id=LEDGER, consumer=CONSUMER_A) == []
    r_pin_denied = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [sha_unpinned, sha_alias]},
    )
    assert r_pin_denied.status_code == 200
    assert r_pin_denied.json()["pinned"] == []
    assert len(r_pin_denied.json()["rejected"]) == 2
    assert doc_unpinned  # keep referenced

    # Re-add CONSUMER_A to LEDGER, pin sha_unpinned, and test guarded ledger-level revocation.
    store.upsert_ledger(ledger_id=LEDGER, display_name="Household", consumers=[CONSUMER_A, CONSUMER_B])
    assert store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha_unpinned]) == {
        "pinned": [sha_unpinned],
        "rejected": [],
    }

    with pytest.raises(PinnedDocumentError) as exc_ledger:
        store.upsert_ledger(ledger_id=LEDGER, display_name="Household", consumers=[CONSUMER_B])
    assert exc_ledger.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha_unpinned}]
    # Ledger row is unchanged after blocked drop.
    assert store.is_internal_consumer_allowed(sha_unpinned, ledger_id=LEDGER, consumer=CONSUMER_A) is True

    # Guarded account-level consumer removal: blocked without force, succeeds with force.
    with pytest.raises(PinnedDocumentError) as exc_acct:
        store.upsert_account(
            account_id=ACCOUNT_A,
            ledger_id=LEDGER,
            institution="Atlas Bank",
            display_name="Atlas Main",
            account_class="cash",
            owner_scope="ledger",
            channel="upload",
            currency="EUR",
            provider="atlas-bank",
            consumers=[CONSUMER_B],
        )
    assert exc_acct.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha_unpinned}]
    assert store.is_internal_consumer_allowed(sha_unpinned, ledger_id=LEDGER, consumer=CONSUMER_A) is True

    store.upsert_account(
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Main",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_B],
        force_reason="consumer-alpha decommissioned on main account",
        actor="sec-admin",
    )
    pins_after_acct = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins_after_acct[0]["available"] is False
    assert pins_after_acct[0]["overrides"][-1]["action"] == "account_update"
    assert pins_after_acct[0]["overrides"][-1]["actor"] == "sec-admin"

    # Re-ingest on ACCOUNT_B and test forced ledger-level drop via upsert_ledger.
    _, sha_b = _ingest(store, "ledger-drop-b.pdf", account_id=ACCOUNT_B, consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11", sha256s=[sha_b])
    store.upsert_ledger(
        ledger_id=LEDGER,
        display_name="Household",
        consumers=[CONSUMER_B],
        force_reason="consumer-alpha retired from ledger",
        actor="ledger-admin",
    )
    pins_after_ledger = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11")
    assert pins_after_ledger[0]["available"] is False
    assert pins_after_ledger[0]["overrides"][-1]["action"] == "ledger_update"
    assert pins_after_ledger[0]["overrides"][-1]["actor"] == "ledger-admin"
    assert client.get(f"/internal/cas/{sha_b}?ledger_id={LEDGER}&consumer={CONSUMER_A}", headers=_auth(TOKEN_A)).status_code == 404


def test_routing_rule_apply_skips_pinned_documents_without_500(tmp_path: Path) -> None:
    store = _store(tmp_path)
    # One pinned unmapped doc (ledger-scoped bind) and one unpinned unmapped doc matching the same filename pattern.
    pinned_udoc, sha_pinned = _ingest(
        store,
        "atlas-routed-pinned.pdf",
        account_id="unmapped:atlas-bank",
        owner_scope="ledger",
        accounting_role="bind",
        consumers=[CONSUMER_A],
    )
    unpinned_udoc, _ = _ingest(
        store,
        "atlas-routed-unpinned.pdf",
        account_id="unmapped:atlas-bank",
        owner_scope="private",
        accounting_role="unmapped",
        consumers=[],
    )
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha_pinned])

    client = _client(store)
    resp = client.post(
        f"/api/accounts/{PRIVATE_ACCOUNT}/rules",
        json={
            "ledger_id": LEDGER,
            "provider": "atlas-bank",
            "owner_scope": "private",
            "accounting_role": "bind",
            "apply_to_unmapped": True,
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["applied_count"] == 1
    assert body["applied_document_ids"] == [unpinned_udoc]
    assert body["skipped_pinned_count"] == 1
    assert body["skipped_pinned_document_ids"] == [pinned_udoc]
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)[0]["available"] is True


def test_consumer_name_case_normalization(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _, sha = _ingest(store, "case-norm.pdf", consumers=[CONSUMER_A])
    client = _client(store)

    r_post = client.post(
        "/internal/pins?consumer=Consumer-Alpha",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [sha]},
    )
    assert r_post.status_code == 200
    assert r_post.json()["consumer"] == CONSUMER_A
    assert r_post.json()["pinned"] == [sha]

    r_get = client.get(
        f"/internal/pins?ledger_id={LEDGER}&consumer=CONSUMER-ALPHA",
        headers=_auth(TOKEN_A),
    )
    assert r_get.status_code == 200
    assert r_get.json()["consumer"] == CONSUMER_A
    assert len(r_get.json()["pins"]) == 1

    assert len(store.list_pins(ledger_id=LEDGER, consumer="  Consumer-Alpha  ")) == 1
    assert len(store.list_all_pins(consumer="CONSUMER-ALPHA")) == 1

    r_del = client.request(
        "DELETE",
        "/internal/pins?consumer=CONSUMER-ALPHA",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10"},
    )
    assert r_del.status_code == 200
    assert r_del.json()["removed"] == 1
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A) == []


def test_409_body_lists_only_violated_pins(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_id, sha = _ingest(store, "dual-pin.pdf", consumers=[CONSUMER_A, CONSUMER_B])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_B, pin_ref="audit:2026-10", sha256s=[sha])

    client = _client(store)
    # Moving to ACCOUNT_CONSUMER_B keeps CONSUMER_B and only violates CONSUMER_A.
    r_patch = client.patch(
        f"/api/documents/{doc_id}",
        json={"account_id": ACCOUNT_CONSUMER_B, "owner_scope": "ledger"},
    )
    assert r_patch.status_code == 409
    assert r_patch.json() == {
        "error": "pinned_by_consumer",
        "pins": [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10"}],
    }


def test_internal_pins_malformed_json_oversized_body_and_subset_unpin(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _, sha1 = _ingest(store, "subset-1.pdf", consumers=[CONSUMER_A])
    _, sha2 = _ingest(store, "subset-2.pdf", consumers=[CONSUMER_A])
    client = _client(store)

    # Malformed JSON -> 400.
    r_bad_post = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers={**_auth(TOKEN_A), "Content-Type": "application/json"},
        content=b"{not-valid-json",
    )
    assert r_bad_post.status_code == 400

    r_bad_del = client.request(
        "DELETE",
        f"/internal/pins?consumer={CONSUMER_A}",
        headers={**_auth(TOKEN_A), "Content-Type": "application/json"},
        content=b"[]",
    )
    assert r_bad_del.status_code == 400

    # Oversized body (>512 KiB) -> 413.
    oversized = json.dumps({"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [], "pad": "x" * (600 * 1024)}).encode()
    r_big = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers={**_auth(TOKEN_A), "Content-Type": "application/json"},
        content=oversized,
    )
    assert r_big.status_code == 413

    # Pin two hashes, unpin only sha1 -> sha2 remains pinned.
    r_pin = client.post(
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [sha1, sha2]},
    )
    assert r_pin.status_code == 200
    assert r_pin.json()["pinned"] == [sha1, sha2]

    r_unpin_sub = client.request(
        "DELETE",
        f"/internal/pins?consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-10", "sha256": [sha1]},
    )
    assert r_unpin_sub.status_code == 200
    assert r_unpin_sub.json()["removed"] == 1

    remaining = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")
    assert [p["sha256"] for p in remaining] == [sha2]


def test_reingest_force_deleted_pinned_doc_restores_available_and_keeps_override(tmp_path: Path) -> None:
    store = _store(tmp_path)
    body = b"force-delete-then-reingest-bytes\n"
    doc_id, sha = _ingest(store, "reingest-after-force.pdf", body=body, consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    assert store.delete_document(doc_id, force_reason="temporary removal", actor="admin") is True
    pins_deleted = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins_deleted[0]["available"] is False
    assert len(pins_deleted[0]["overrides"]) == 1
    assert pins_deleted[0]["overrides"][0]["actor"] == "admin"

    # Re-ingest the same bytes -> available becomes True again while the earlier override stays listed.
    _ingest(store, "reingest-after-force.pdf", body=body, consumers=[CONSUMER_A])
    pins_restored = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A)
    assert pins_restored[0]["available"] is True
    assert len(pins_restored[0]["overrides"]) == 1
    assert pins_restored[0]["overrides"][0]["action"] == "delete"
    assert pins_restored[0]["overrides"][0]["actor"] == "admin"
    assert pins_restored[0]["overrides"][0]["reason"] == "temporary removal"


def test_concurrent_pin_and_delete_never_leaves_unreadable_pin_without_override(tmp_path: Path) -> None:
    store_main = _store(tmp_path)
    store_pin = LibraryStore(tmp_path, external_extractor_configured=False)
    store_del = LibraryStore(tmp_path, external_extractor_configured=False)

    for idx in range(20):
        doc_id, sha = _ingest(
            store_main,
            f"race-{idx}.pdf",
            body=f"concurrent-race-payload-{idx}\n".encode(),
            consumers=[CONSUMER_A],
        )
        pin_ref = f"race:{idx}"
        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def _do_pin(
            target_sha: str = sha,
            ref: str = pin_ref,
            b: threading.Barrier = barrier,
            errs: list[BaseException] = errors,
        ) -> None:
            try:
                b.wait(timeout=5)
                store_pin.pin_documents(
                    ledger_id=LEDGER,
                    consumer=CONSUMER_A,
                    pin_ref=ref,
                    sha256s=[target_sha],
                )
            except BaseException as exc:  # noqa: BLE001
                errs.append(exc)

        def _do_delete(
            target_doc: str = doc_id,
            b: threading.Barrier = barrier,
            errs: list[BaseException] = errors,
        ) -> None:
            try:
                b.wait(timeout=5)
                try:
                    store_del.delete_document(target_doc)
                except PinnedDocumentError:
                    pass
            except BaseException as exc:  # noqa: BLE001
                errs.append(exc)

        t1 = threading.Thread(target=_do_pin)
        t2 = threading.Thread(target=_do_delete)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert not errors

        pins = store_main.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref=pin_ref)
        for p in pins:
            # Invariant: never a pinned, unreadable hash without an override.
            assert p["available"] is True or len(p["overrides"]) > 0


def test_cross_ledger_account_move_dropping_consumer_blocked_by_pin(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.upsert_ledger(
        ledger_id="ledger_b",
        display_name="Ledger B",
        consumers=[CONSUMER_B],
    )
    _doc_id, sha = _ingest(
        store,
        "cross-ledger-pin.pdf",
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        consumers=[CONSUMER_A, CONSUMER_B],
    )
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha])

    # Direct upsert_account moving ACCOUNT_A from LEDGER -> ledger_b while dropping CONSUMER_A.
    with pytest.raises(PinnedDocumentError) as exc_info:
        store.upsert_account(
            account_id=ACCOUNT_A,
            ledger_id="ledger_b",
            institution="Atlas Bank",
            display_name="Atlas Main",
            account_class="cash",
            owner_scope="ledger",
            channel="upload",
            currency="EUR",
            provider="atlas-bank",
            consumers=[CONSUMER_B],
        )
    assert exc_info.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]
    assert store.is_internal_consumer_allowed(sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True
    acct_after = store.get_account_row(ACCOUNT_A)
    assert acct_after is not None and acct_after["ledger_id"] == LEDGER

    # sync_catalog omitting LEDGER entirely and moving ACCOUNT_A to ledger_b dropping CONSUMER_A.
    partial_catalog = AccountsCatalog(
        version=1,
        ledgers={
            "ledger_b": LedgerSpec(
                ledger_id="ledger_b",
                display_name="Ledger B",
                allowed_scopes=["ledger", "private", "restricted"],
                consumers=[CONSUMER_B],
            ),
        },
        accounts={
            ACCOUNT_A: AccountSpec(
                account_id=ACCOUNT_A,
                ledger_id="ledger_b",
                institution="Atlas Bank",
                display_name="Atlas Main",
                account_class="cash",
                owner_scope="ledger",
                primary_channel="upload",
                currency="EUR",
                provider="atlas-bank",
                consumers=[CONSUMER_B],
            ),
        },
    )
    with pytest.raises(PinnedDocumentError) as exc_cat:
        store.sync_catalog(partial_catalog)
    assert exc_cat.value.pins == [{"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": sha}]
    assert store.is_internal_consumer_allowed(sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True
    acct_after_cat = store.get_account_row(ACCOUNT_A)
    assert acct_after_cat is not None and acct_after_cat["ledger_id"] == LEDGER

    # Forced cross-ledger move succeeds and records override on the previous ledger.
    store.sync_catalog(partial_catalog, force_reason="planned migration", actor="admin")
    assert store.is_internal_consumer_allowed(sha, ledger_id=LEDGER, consumer=CONSUMER_A) is False
    pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")
    assert len(pins) == 1 and pins[0]["available"] is False
    assert len(pins[0]["overrides"]) == 1
    assert pins[0]["overrides"][0]["action"] == "catalog_narrow"
    assert pins[0]["overrides"][0]["actor"] == "admin"


def test_account_consumer_drop_does_not_bump_dead_binding_updated_at(tmp_path: Path) -> None:
    consumer_gamma = "consumer-gamma"
    store = LibraryStore(tmp_path, external_extractor_configured=False)
    store.upsert_ledger(
        ledger_id=LEDGER,
        display_name="Household",
        consumers=[CONSUMER_A, CONSUMER_B, consumer_gamma],
    )
    store.upsert_account(
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Main",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_A, CONSUMER_B, consumer_gamma],
    )

    # 1. Ingest d1 with all three consumers (creates active binding b1).
    d1_id, d1_sha = _ingest(
        store,
        "statement-oct-v1.pdf",
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        consumers=[CONSUMER_A, CONSUMER_B, consumer_gamma],
    )
    # 2. Reclassify d1 to narrower consumers [alpha, beta] (b1 becomes dead row: is_active=0, superseded_by IS NULL;
    #    b2 becomes active row with [alpha, beta]).
    store.reclassify_document_with_merge(
        d1_id,
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A, CONSUMER_B],
        actor="alice",
    )
    # 3. Ingest d2 and supersede d1 with d2 (b2 becomes is_active=0, superseded_by=d2).
    d2_id, _d2_sha = _ingest(
        store,
        "statement-oct-v2.pdf",
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        consumers=[CONSUMER_A, CONSUMER_B],
    )
    store.supersede_documents(d2_id, [d1_id], dry_run=False)

    # Backdate b1 and b2 deterministically so now > b2.updated_at > b1.updated_at.
    with sqlite3.connect(store.db_path) as conn:
        conn.execute(
            "UPDATE document_bindings SET updated_at = '2026-10-01T00:00:00Z' "
            "WHERE document_id = ? AND is_active = 0 AND superseded_by IS NULL",
            (d1_id,),
        )
        conn.execute(
            "UPDATE document_bindings SET updated_at = '2026-10-02T00:00:00Z' "
            "WHERE document_id = ? AND is_active = 0 AND superseded_by IS NOT NULL",
            (d1_id,),
        )
        conn.commit()

    # Pin d1 for remaining consumer CONSUMER_A.
    pin_res = store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[d1_sha])
    assert pin_res["pinned"] == [d1_sha]

    # 4. Drop unrelated consumer_gamma from ACCOUNT_A.
    #    Must NOT raise PinnedDocumentError and must keep d1 readable for CONSUMER_A and CONSUMER_B.
    store.upsert_account(
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Main",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=[CONSUMER_A, CONSUMER_B],
    )

    assert store.is_internal_consumer_allowed(d1_sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True
    assert store.is_internal_consumer_allowed(d1_sha, ledger_id=LEDGER, consumer=CONSUMER_B) is True
    assert store.is_internal_consumer_allowed(d1_sha, ledger_id=LEDGER, consumer=consumer_gamma) is False
    listed = store.list_bindings_internal(
        ledger_id=LEDGER,
        consumer=CONSUMER_A,
        include_superseded=True,
    )
    assert d1_id in {b["document_id"] for b in listed}

    # Verify dead row's updated_at was NOT bumped while consumer_gamma was scrubbed.
    with sqlite3.connect(store.db_path) as conn:
        conn.row_factory = sqlite3.Row
        dead_row = conn.execute(
            "SELECT updated_at, allowed_consumers_json FROM document_bindings "
            "WHERE document_id = ? AND is_active = 0 AND superseded_by IS NULL",
            (d1_id,),
        ).fetchone()
    assert dead_row is not None
    assert dead_row["updated_at"] == "2026-10-01T00:00:00Z"
    assert consumer_gamma not in json.loads(dead_row["allowed_consumers_json"])


def test_mixed_case_consumer_pin_list_unpin_store_and_http(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path, external_extractor_configured=False)
    store.upsert_ledger(
        ledger_id=LEDGER,
        display_name="Household",
        consumers=["Consumer-Alpha", CONSUMER_B],
    )
    store.upsert_account(
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        institution="Atlas Bank",
        display_name="Atlas Main",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        currency="EUR",
        provider="atlas-bank",
        consumers=["Consumer-Alpha"],
    )
    _doc_id, sha = _ingest(
        store,
        "mixed-case-pin.pdf",
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        consumers=["Consumer-Alpha"],
    )

    # Store methods with mixed-case consumer names.
    res = store.pin_documents(ledger_id=LEDGER, consumer="  Consumer-Alpha  ", pin_ref="close:2026-10", sha256s=[sha])
    assert res == {"pinned": [sha], "rejected": []}
    listed = store.list_pins(ledger_id=LEDGER, consumer="CONSUMER-ALPHA")
    assert len(listed) == 1 and listed[0]["sha256"] == sha and listed[0]["available"] is True
    all_listed = store.list_all_pins(ledger_id=LEDGER, consumer="Consumer-Alpha")
    assert len(all_listed) == 1 and all_listed[0]["consumer"] == CONSUMER_A
    removed = store.unpin_documents(ledger_id=LEDGER, consumer="CONSUMER-ALPHA", pin_ref="close:2026-10", sha256s=[sha])
    assert removed == 1

    # HTTP /internal/pins endpoints with mixed-case consumer query param.
    client = _client(store)
    r_post = client.post(
        "/internal/pins",
        params={"consumer": "Consumer-Alpha"},
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-11", "sha256": [sha]},
    )
    assert r_post.status_code == 200
    assert r_post.json()["consumer"] == CONSUMER_A
    assert r_post.json()["pinned"] == [sha]

    r_get = client.get(
        "/internal/pins",
        params={"ledger_id": LEDGER, "consumer": "CONSUMER-ALPHA"},
        headers=_auth(TOKEN_A),
    )
    assert r_get.status_code == 200
    assert r_get.json()["consumer"] == CONSUMER_A
    assert len(r_get.json()["pins"]) == 1
    assert r_get.json()["pins"][0]["available"] is True

    r_del = client.request(
        "DELETE",
        "/internal/pins",
        params={"consumer": "Consumer-Alpha"},
        headers=_auth(TOKEN_A),
        json={"ledger_id": LEDGER, "ref": "close:2026-11", "sha256": [sha]},
    )
    assert r_del.status_code == 200
    assert r_del.json()["consumer"] == CONSUMER_A
    assert r_del.json()["removed"] == 1


def test_quarantine_promotion_pin_guard_blocks_narrowing_and_allows_preserving(tmp_path: Path) -> None:
    store = _store(tmp_path)
    payload = b"quarantined-statement-bytes-2026-10\n"
    q_doc, _ = store.ingest_bytes(
        payload,
        filename="unmapped-doc.pdf",
        ledger_id=LEDGER,
        account_id="unmapped:inbox",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="atlas-bank",
        channel="upload",
        artifact_family="estatement",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        provenance={},
    )
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[q_doc.source_sha256])

    # Promoting into an account that drops CONSUMER_A must be blocked and rolled back.
    with pytest.raises(PinnedDocumentError) as exc_info:
        store.ingest_bytes(
            payload,
            filename="unmapped-doc.pdf",
            ledger_id=LEDGER,
            account_id=ACCOUNT_CONSUMER_B,
            owner_scope="ledger",
            uploaded_by="alice",
            provider="meridian-broker",
            channel="upload",
            artifact_family="estatement",
            accounting_role="bind",
            allowed_consumers=[CONSUMER_B],
            provenance={},
        )
    assert exc_info.value.pins == [
        {"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": q_doc.source_sha256}
    ]
    assert store.is_internal_consumer_allowed(q_doc.source_sha256, ledger_id=LEDGER, consumer=CONSUMER_A) is True
    q_after = store.get_document("alice", q_doc.document_id)
    assert q_after is not None and q_after.account_id == "unmapped:inbox"

    # Promoting into ACCOUNT_A while preserving CONSUMER_A succeeds.
    promoted, _ = store.ingest_bytes(
        payload,
        filename="unmapped-doc.pdf",
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        uploaded_by="alice",
        provider="atlas-bank",
        channel="upload",
        artifact_family="estatement",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        provenance={},
    )
    assert promoted.document_id == q_doc.document_id
    assert promoted.account_id == ACCOUNT_A
    assert store.is_internal_consumer_allowed(q_doc.source_sha256, ledger_id=LEDGER, consumer=CONSUMER_A) is True


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_zip_child_cascade_pin_guard_preserves_and_guards_pinned_child(tmp_path: Path) -> None:
    store = _store(tmp_path)
    zip_v1 = _make_zip_bytes(
        {
            "child_a.csv": b"date,amount\n2026-10-01,10.00\n",
            "child_b.csv": b"date,amount\n2026-10-02,20.00\n",
        }
    )
    parent_v1, _ = store.ingest_bytes(
        zip_v1,
        filename="bundle-2026-10.zip",
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        uploaded_by="system",
        provider="atlas-bank",
        channel="runner",
        artifact_family="estatement",
        period_start="2026-10-01",
        period_end="2026-10-31",
        period_label="2026-10",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        source_allowed_scopes=["ledger"],
        provenance={"content_addressed": False},
        unpack_zip=True,
    )
    with sqlite3.connect(store.db_path) as conn:
        conn.row_factory = sqlite3.Row
        child_a = conn.execute(
            "SELECT document_id, source_sha256 FROM documents WHERE parent_document_id = ? AND filename = 'child_a.csv'",
            (parent_v1.document_id,),
        ).fetchone()
    assert child_a is not None
    child_a_id = str(child_a["document_id"])
    child_a_sha = str(child_a["source_sha256"])

    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[child_a_sha])

    # Ingest a newer ZIP v2 for the same period without child_a.csv; child_a is superseded (not revoked) and stays readable.
    zip_v2 = _make_zip_bytes(
        {
            "child_c.csv": b"date,amount\n2026-10-03,30.00\n",
        }
    )
    parent_v2, _ = store.ingest_bytes(
        zip_v2,
        filename="bundle-2026-10.zip",
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        uploaded_by="system",
        provider="atlas-bank",
        channel="runner",
        artifact_family="estatement",
        period_start="2026-10-01",
        period_end="2026-10-31",
        period_label="2026-10",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        source_allowed_scopes=["ledger"],
        provenance={"content_addressed": False},
        unpack_zip=True,
    )
    assert parent_v2.document_id != parent_v1.document_id
    assert store.is_internal_consumer_allowed(child_a_sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True
    with sqlite3.connect(store.db_path) as conn:
        conn.row_factory = sqlite3.Row
        cb = conn.execute(
            "SELECT is_active, superseded_by FROM document_bindings WHERE document_id = ?",
            (child_a_id,),
        ).fetchone()
    assert cb is not None and cb["is_active"] == 0 and cb["superseded_by"] == parent_v2.document_id


def test_explicit_supersede_paths_guarded_against_pin_loss(tmp_path: Path) -> None:
    store = _store(tmp_path)
    doc_v1, _ = store.ingest_bytes(
        b"date,amount\n2026-10-01,100.00\n",
        filename="export-2026-10.csv",
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        uploaded_by="system",
        provider="atlas-bank",
        channel="runner",
        artifact_family="estatement",
        period_start="2026-10-01",
        period_end="2026-10-31",
        period_label="2026-10",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        source_allowed_scopes=["ledger"],
        provenance={},
    )
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[doc_v1.source_sha256])

    # supersede_period_binding with new_doc_id=None would turn the active binding into a dead/revoked row -> must raise.
    with pytest.raises(PinnedDocumentError) as exc_info:
        store.supersede_period_binding(
            ledger_id=LEDGER,
            account_id=ACCOUNT_A,
            artifact_family="estatement",
            period_start="2026-10-01",
            period_end="2026-10-31",
            new_source_sha256="f" * 64,
            new_doc_id=None,
            owner_scope="ledger",
        )
    assert exc_info.value.pins == [
        {"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": doc_v1.source_sha256}
    ]
    assert store.is_internal_consumer_allowed(doc_v1.source_sha256, ledger_id=LEDGER, consumer=CONSUMER_A) is True

    # supersede_documents with a valid successor preserves readability and succeeds.
    doc_v2_id, _ = _ingest(
        store,
        "export-2026-10-v2.csv",
        account_id=ACCOUNT_A,
        ledger_id=LEDGER,
        consumers=[CONSUMER_A],
    )
    res = store.supersede_documents(doc_v2_id, [doc_v1.document_id], dry_run=False)
    assert res["updated_count"] == 1
    assert store.is_internal_consumer_allowed(doc_v1.source_sha256, ledger_id=LEDGER, consumer=CONSUMER_A) is True


def test_unpin_documents_chunks_over_sqlite_in_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import accounts_library.store as store_mod

    store = _store(tmp_path)
    shas = [_ingest(store, f"chunked-unpin-{i}.pdf", consumers=[CONSUMER_A])[1] for i in range(5)]
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=shas)

    # Force multi-chunk execution via _SQLITE_IN_CHUNK=2 and verify exact summed rowcount.
    monkeypatch.setattr(store_mod, "_SQLITE_IN_CHUNK", 2)
    removed = store.unpin_documents(
        ledger_id=LEDGER,
        consumer=CONSUMER_A,
        pin_ref="close:2026-10",
        sha256s=shas,
    )
    assert removed == 5
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10") == []

    # Also verify >500 items with default chunk size succeeds.
    monkeypatch.undo()
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[shas[0]])
    filler = [hashlib.sha256(f"synthetic-chunk-{i}".encode()).hexdigest() for i in range(649)]
    batch = [*filler[:550], shas[0], *filler[550:]]
    removed_large = store.unpin_documents(
        ledger_id=LEDGER,
        consumer=CONSUMER_A,
        pin_ref="close:2026-10",
        sha256s=batch,
    )
    assert removed_large == 1
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10") == []


def test_list_pins_and_list_all_pins_use_consistent_read_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    other_store = LibraryStore(store.data_dir)
    doc_a_id, sha_a = _ingest(store, "snap-pin-a.pdf", consumers=[CONSUMER_A])
    doc_b_id, sha_b = _ingest(store, "snap-pin-b.pdf", consumers=[CONSUMER_A])
    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10", sha256s=[sha_a, sha_b])

    # 1. list_pins: another connection commits a forced delete between reading overrides and checking availability.
    orig_allowed = store._is_internal_consumer_allowed_conn
    fired_list_pins = False

    def _racy_allowed_for_list_pins(conn: Any, sha256: str, *, ledger_id: str, consumer: str) -> bool:
        nonlocal fired_list_pins
        if not fired_list_pins and sha256 == sha_a:
            fired_list_pins = True
            assert other_store.delete_document(
                doc_a_id,
                force_reason="concurrent-forced-delete-a",
                actor="ops-test",
            )
        return orig_allowed(conn, sha256, ledger_id=ledger_id, consumer=consumer)

    monkeypatch.setattr(store, "_is_internal_consumer_allowed_conn", _racy_allowed_for_list_pins)
    snap_pins = store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")
    assert fired_list_pins is True
    by_sha = {p["sha256"]: p for p in snap_pins}
    for pin in snap_pins:
        assert pin["available"] is True or len(pin["overrides"]) > 0
    assert by_sha[sha_a]["available"] is True
    assert by_sha[sha_a]["overrides"] == []
    monkeypatch.setattr(store, "_is_internal_consumer_allowed_conn", orig_allowed)

    # Subsequent read sees both the unavailability and the recorded override together.
    after_pins = {p["sha256"]: p for p in store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")}
    assert after_pins[sha_a]["available"] is False
    assert [ov["reason"] for ov in after_pins[sha_a]["overrides"]] == ["concurrent-forced-delete-a"]

    # 2. list_all_pins: another connection commits a forced delete between reading overrides and checking availability.
    fired_list_all = False

    def _racy_allowed_for_list_all(conn: Any, sha256: str, *, ledger_id: str, consumer: str) -> bool:
        nonlocal fired_list_all
        if not fired_list_all and sha256 == sha_b:
            fired_list_all = True
            assert other_store.delete_document(
                doc_b_id,
                force_reason="concurrent-forced-delete-b",
                actor="ops-test",
            )
        return orig_allowed(conn, sha256, ledger_id=ledger_id, consumer=consumer)

    monkeypatch.setattr(store, "_is_internal_consumer_allowed_conn", _racy_allowed_for_list_all)
    snap_all = store.list_all_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")
    assert fired_list_all is True
    all_by_sha = {p["sha256"]: p for p in snap_all}
    for pin in snap_all:
        assert pin["available"] is True or len(pin["overrides"]) > 0
    assert all_by_sha[sha_b]["available"] is True
    assert all_by_sha[sha_b]["overrides"] == []
    monkeypatch.setattr(store, "_is_internal_consumer_allowed_conn", orig_allowed)

    after_all = {p["sha256"]: p for p in store.list_all_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-10")}
    assert after_all[sha_b]["available"] is False
    assert [ov["reason"] for ov in after_all[sha_b]["overrides"]] == ["concurrent-forced-delete-b"]


def test_zip_child_cascade_pin_guard_blocks_when_child_would_be_revoked(tmp_path: Path) -> None:
    store = _store(tmp_path)
    zip_v1 = _make_zip_bytes(
        {
            "child_a.csv": b"date,amount\n2026-11-01,10.00\n",
            "child_b.csv": b"date,amount\n2026-11-02,20.00\n",
        }
    )
    parent_v1, _ = store.ingest_bytes(
        zip_v1,
        filename="bundle-2026-11.zip",
        ledger_id=LEDGER,
        account_id=ACCOUNT_A,
        owner_scope="ledger",
        uploaded_by="system",
        provider="atlas-bank",
        channel="runner",
        artifact_family="estatement",
        period_start="2026-11-01",
        period_end="2026-11-30",
        period_label="2026-11",
        accounting_role="bind",
        allowed_consumers=[CONSUMER_A],
        source_allowed_scopes=["ledger"],
        provenance={"content_addressed": False},
        unpack_zip=True,
    )
    with sqlite3.connect(store.db_path) as conn:
        conn.row_factory = sqlite3.Row
        child_a = conn.execute(
            "SELECT document_id, source_sha256 FROM documents WHERE parent_document_id = ? AND filename = 'child_a.csv'",
            (parent_v1.document_id,),
        ).fetchone()
    assert child_a is not None
    child_a_id = str(child_a["document_id"])
    child_a_sha = str(child_a["source_sha256"])

    store.pin_documents(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11", sha256s=[child_a_sha])

    # Seed a future-dated dead binding (is_active=0, superseded_by IS NULL) on child_a's sha256.
    # While child_a's active binding exists it remains readable, but once the ZIP cascade demotes
    # child_a to superseded, the revoked-later check treats it as revoked and blocks the ingest.
    with sqlite3.connect(store.db_path) as conn:
        conn.execute(
            """
            INSERT INTO document_bindings (
                binding_id, document_id, ledger_id, account_id, source_sha256,
                owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                ingest_run_id, is_active, superseded_by, created_at, updated_at
            ) VALUES (
                'bnd_future_dead_zip_child', ?, ?, ?, ?,
                'ledger', 'system', 'bind', ?,
                NULL, 0, NULL, '2099-01-01T00:00:00Z', '2099-01-01T00:00:00Z'
            )
            """,
            (child_a_id, LEDGER, ACCOUNT_A, child_a_sha, json.dumps([CONSUMER_A])),
        )
        conn.commit()

    assert store.is_internal_consumer_allowed(child_a_sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True

    child_c_bytes = b"date,amount\n2026-11-03,30.00\n"
    zip_v2 = _make_zip_bytes({"child_c.csv": child_c_bytes})
    zip_v2_sha = hashlib.sha256(zip_v2).hexdigest()
    child_c_sha = hashlib.sha256(child_c_bytes).hexdigest()

    with pytest.raises(PinnedDocumentError) as exc_info:
        store.ingest_bytes(
            zip_v2,
            filename="bundle-2026-11.zip",
            ledger_id=LEDGER,
            account_id=ACCOUNT_A,
            owner_scope="ledger",
            uploaded_by="system",
            provider="atlas-bank",
            channel="runner",
            artifact_family="estatement",
            period_start="2026-11-01",
            period_end="2026-11-30",
            period_label="2026-11",
            accounting_role="bind",
            allowed_consumers=[CONSUMER_A],
            source_allowed_scopes=["ledger"],
            provenance={"content_addressed": False},
            unpack_zip=True,
        )

    assert exc_info.value.pins == [
        {"consumer": CONSUMER_A, "pin_ref": "close:2026-11", "sha256": child_a_sha}
    ]
    # Transactional rollback: neither the new parent ZIP nor its children committed, and v1 + child_a remain active.
    with sqlite3.connect(store.db_path) as conn:
        conn.row_factory = sqlite3.Row
        assert conn.execute(
            "SELECT COUNT(*) FROM documents WHERE source_sha256 IN (?, ?)",
            (zip_v2_sha, child_c_sha),
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM document_bindings WHERE source_sha256 IN (?, ?)",
            (zip_v2_sha, child_c_sha),
        ).fetchone()[0] == 0
        p1_bnd = conn.execute(
            "SELECT is_active, superseded_by FROM document_bindings WHERE document_id = ? AND binding_id != 'bnd_future_dead_zip_child'",
            (parent_v1.document_id,),
        ).fetchone()
        ca_bnd = conn.execute(
            "SELECT is_active, superseded_by FROM document_bindings WHERE document_id = ? AND binding_id != 'bnd_future_dead_zip_child'",
            (child_a_id,),
        ).fetchone()
    assert p1_bnd is not None and p1_bnd["is_active"] == 1 and p1_bnd["superseded_by"] is None
    assert ca_bnd is not None and ca_bnd["is_active"] == 1 and ca_bnd["superseded_by"] is None
    assert store.is_internal_consumer_allowed(child_a_sha, ledger_id=LEDGER, consumer=CONSUMER_A) is True


def test_internal_pins_whitespace_ledger_fallback_and_list_all_pins_rejects_blank_consumer(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _, sha = _ingest(store, "ws-ledger-pin.pdf", consumers=[CONSUMER_A])
    client = _client(store)

    # POST with whitespace-only body ledger_id falls back to query param ledger_id.
    resp = client.post(
        f"/internal/pins?ledger_id={LEDGER}&consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": "   ", "ref": "close:2026-11", "sha256": [sha]},
    )
    assert resp.status_code == 200
    assert resp.json()["ledger_id"] == LEDGER
    assert len(store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11")) == 1

    # DELETE with whitespace-only body ledger_id falls back to query param ledger_id.
    resp = client.request(
        "DELETE",
        f"/internal/pins?ledger_id={LEDGER}&consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": "   ", "ref": "close:2026-11", "sha256": [sha]},
    )
    assert resp.status_code == 200
    assert resp.json()["ledger_id"] == LEDGER
    assert resp.json()["removed"] == 1
    assert store.list_pins(ledger_id=LEDGER, consumer=CONSUMER_A, pin_ref="close:2026-11") == []

    # When both body and query ledger_id are whitespace-only, POST/DELETE fall back to DEFAULT_LEDGER_ID.
    resp = client.post(
        f"/internal/pins?ledger_id=%20%20&consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": "   ", "ref": "close:2026-11", "sha256": [sha]},
    )
    assert resp.status_code == 200
    assert resp.json()["ledger_id"] == DEFAULT_LEDGER_ID
    resp = client.request(
        "DELETE",
        f"/internal/pins?ledger_id=%20%20&consumer={CONSUMER_A}",
        headers=_auth(TOKEN_A),
        json={"ledger_id": "   ", "ref": "close:2026-11", "sha256": [sha]},
    )
    assert resp.status_code == 200
    assert resp.json()["ledger_id"] == DEFAULT_LEDGER_ID

    # list_all_pins rejects empty and whitespace-only consumer, matching pin_ref.
    for bad in ("", "   "):
        with pytest.raises(ValueError):
            store.list_all_pins(consumer=bad)
        with pytest.raises(ValueError):
            store.list_all_pins(pin_ref=bad)


@pytest.mark.parametrize(
    ("method", "argv"),
    [
        ("supersede_documents", ["supersede-documents", "--superseded-by", "doc-new", "doc-old", "--apply"]),
        ("import_catalog_yaml", ["catalog", "import", "catalog.yaml"]),
    ],
)
def test_cli_reports_pin_conflicts_as_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], method: str, argv: list[str]
) -> None:
    from accounts_library.cli import main as cli_main
    from accounts_library.store import LibraryStore

    pin = {"consumer": CONSUMER_A, "pin_ref": "close:2026-10", "sha256": "a" * 64}

    def _blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise PinnedDocumentError([pin])

    monkeypatch.setattr(LibraryStore, method, _blocked)
    rc = cli_main([*argv, "--data-dir", str(tmp_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert out["error"] == "pinned_by_consumer"
    assert out["pins"] == [pin]
