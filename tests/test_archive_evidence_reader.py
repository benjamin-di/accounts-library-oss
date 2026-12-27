"""Focused server & API tests for actor-visible reader archive evidence (Phase 6)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

from pypdf import PdfWriter
from starlette.applications import Starlette
from starlette.testclient import TestClient

from accounts_library.store import LibraryStore
from accounts_library.web_api import build_web_routes

ORIGIN = "https://accounts.example.test"
ALICE = {"Origin": ORIGIN, "x-test-user": "alice"}
BOB = {"Origin": ORIGIN, "x-test-user": "bob"}


def _hex64(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _pdf(label: str) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(300, 200)
    writer.add_metadata({"/Title": label})
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_app(tmp_path: Path) -> tuple[LibraryStore, TestClient]:
    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir, external_extractor_configured=False)
    store.upsert_account(
        ledger_id="financial",
        account_id="ibkr-main",
        institution="IBKR",
        display_name="IBKR Main",
        owner_scope="ledger",
        provider="ibkr",
        channel="vnc",
        close_cadence="monthly",
    )
    store.upsert_account(
        ledger_id="financial",
        account_id="nordbank-main",
        institution="Nordbank",
        display_name="Nordbank Main",
        owner_scope="ledger",
        provider="nordbank",
        channel="vnc",
        close_cadence="monthly",
    )
    def _auth(request: Any) -> dict[str, Any]:
        return {"person_id": request.headers.get("x-test-user", "alice"), "groups": ["accounts-library", "financial"]}

    routes = build_web_routes(
        store,
        auth_resolver=_auth,
        allowed_persons=frozenset({"alice", "bob"}),
        public_url=ORIGIN,
        require_ledger_groups=False,
    )
    app = Starlette(routes=routes)
    return store, TestClient(app)


def _assert_no_private_leaks(payload: Any, forbidden: list[str]) -> None:
    raw = json.dumps(payload, sort_keys=True)
    for token in forbidden:
        assert token not in raw, f"Forbidden token {token!r} leaked in archive_evidence: {raw}"


def test_archive_evidence_v1_v2_manual_legacy_and_linked_native(tmp_path: Path) -> None:
    store, client = _make_app(tmp_path)

    # 1. Ordinary native document has NO archive_evidence.
    native_plain, _ = store.ingest_bytes(
        _pdf("Plain Native Statement"),
        filename="plain-2026-01.pdf",
        account_id="nordbank-main",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="nordbank",
        channel="vnc",
        artifact_family="estatement",
        title="Plain Statement",
        period_start="2026-01-01",
        period_end="2026-01-31",
        period_label="2026-01",
        accounting_role="bind",
    )
    resp_plain = client.get(f"/api/documents/{native_plain.document_id}?ledger_id=financial", headers=ALICE)
    assert resp_plain.status_code == 200
    assert resp_plain.json().get("archive_evidence") is None

    # 2. v1 archive import auto-filed to mapped account (2 versions of same component) + v2 legacy alias.
    v1_src = _hex64("secret-v1-source-selector")
    v1_rec = _hex64("secret-v1-record-selector")
    v1_comp = _hex64("secret-v1-component-selector")
    v1_bytes_1 = _pdf("V1 Archive Version 1")
    v1_sha_1 = hashlib.sha256(v1_bytes_1).hexdigest()
    v1_del_1 = _hex64("secret-v1-delivery-1")
    assert (
        store.accept_archive(
            v1_bytes_1,
            actor="alice",
            ledger_id="financial",
            account_id="nordbank-main",
            owner_scope="ledger",
            provider_slug="nordbank",
            source_id=v1_src,
            record_id=v1_rec,
            component_id=v1_comp,
            delivery_id=v1_del_1,
            sha256=v1_sha_1,
            restricted=False,
        )
        == "created"
    )
    v1_bytes_2 = _pdf("V1 Archive Version 2")
    v1_sha_2 = hashlib.sha256(v1_bytes_2).hexdigest()
    v1_del_2 = _hex64("secret-v1-delivery-2")
    assert (
        store.accept_archive(
            v1_bytes_2,
            actor="alice",
            ledger_id="financial",
            account_id="nordbank-main",
            owner_scope="ledger",
            provider_slug="nordbank",
            source_id=v1_src,
            record_id=v1_rec,
            component_id=v1_comp,
            delivery_id=v1_del_2,
            sha256=v1_sha_2,
            restricted=False,
        )
        == "created"
    )
    # Alias v1_del_1 with a v2 receipt so legacy alias is proven on doc 1.
    v2_alias_del = _hex64("secret-v2-alias-delivery")
    v2_alias_src = _hex64("secret-v2-alias-src")
    v2_alias_rec = _hex64("secret-v2-alias-rec")
    v2_alias_comp = _hex64("secret-v2-alias-comp")
    assert (
        store.check_archive_v2_receipt(
            actor="alice",
            ledger_id="financial",
            provider_slug="nordbank",
            source_id=v2_alias_src,
            record_id=v2_alias_rec,
            component_id=v2_alias_comp,
            delivery_id=v2_alias_del,
            sha256=v1_sha_1,
            identity_strength="strong",
            evidence="none",
            legacy={
                "delivery_id": v1_del_1,
                "scoped_source_id": v1_src,
                "record_id": v1_rec,
                "component_id": v1_comp,
            },
        )
        == "already_accepted"
    )
    with store._read_conn() as conn:
        v1_doc_1_id = conn.execute(
            "SELECT document_id FROM archive_acceptances WHERE delivery_id = ?", (v1_del_1,)
        ).fetchone()[0]
        v1_doc_2_id = conn.execute(
            "SELECT document_id FROM archive_acceptances WHERE delivery_id = ?", (v1_del_2,)
        ).fetchone()[0]

    # Alice sees full v1 + proven legacy alias + 2 visible versions.
    resp_v1 = client.get(f"/api/documents/{v1_doc_1_id}?ledger_id=financial", headers=ALICE)
    assert resp_v1.status_code == 200
    ev_v1 = resp_v1.json()["archive_evidence"]
    assert ev_v1["record_kind"] == "archive_import"
    assert "archive-v1" in ev_v1["schema_versions"]
    assert "archive-v2" in ev_v1["schema_versions"]
    assert ev_v1["legacy_aliased"] is True
    assert ev_v1["origin_provider_slug"] == "nordbank"
    assert ev_v1["filing_reason"] == "exact_selector_route"
    assert ev_v1["validation"]["pdf_validated"] is True
    assert ev_v1["validation"]["pdf_restricted"] is False
    assert ev_v1["validation"]["period_inferred"] is False
    assert ev_v1["validation"]["period_recorded"] is False
    assert ev_v1["counts"] == {
        "scope": "visible_document_and_versions",
        "separate_from_portal_sync": True,
        "expected": None,
        "observed": 2,
        "held": 0,
        "missing": None,
    }
    assert ev_v1["recovery"]["upstream_local_state"] == "unavailable"
    assert ev_v1["recovery"]["trashed_sibling_count"] == 0
    assert ev_v1["recovery"]["suppressed_sibling_count"] == 0
    _assert_no_private_leaks(
        ev_v1,
        [v1_src, v1_rec, v1_comp, v1_del_1, v2_alias_del, v2_alias_src, v2_alias_rec, v2_alias_comp, "alice", "paperpull:"],
    )

    # Bob viewing Alice's ledger-scoped v1 doc does NOT see Alice's actor-private receipt/alias/sibling counts.
    resp_v1_bob = client.get(f"/api/documents/{v1_doc_1_id}?ledger_id=financial", headers=BOB)
    assert resp_v1_bob.status_code == 200
    ev_v1_bob = resp_v1_bob.json()["archive_evidence"]
    assert ev_v1_bob["record_kind"] == "archive_import"
    assert ev_v1_bob["schema_versions"] == ["archive-v1"]
    assert ev_v1_bob["legacy_aliased"] is False
    assert ev_v1_bob["counts"]["observed"] == 2
    assert ev_v1_bob["counts"]["expected"] is None
    assert ev_v1_bob["counts"]["missing"] is None
    assert ev_v1_bob["recovery"]["trashed_sibling_count"] is None
    assert ev_v1_bob["recovery"]["suppressed_sibling_count"] is None
    _assert_no_private_leaks(
        ev_v1_bob,
        [v1_src, v1_rec, v1_comp, v1_del_1, v2_alias_del, "alice", "paperpull:"],
    )

    # Trash v1_doc_2 -> Alice sees 1 observed visible version and 1 trashed sibling on v1_doc_1.
    store.trash_document("alice", v1_doc_2_id, ledger_id="financial")
    resp_after_trash = client.get(f"/api/documents/{v1_doc_1_id}?ledger_id=financial", headers=ALICE)
    ev_after_trash = resp_after_trash.json()["archive_evidence"]
    assert ev_after_trash["counts"]["observed"] == 1
    assert ev_after_trash["recovery"]["trashed_sibling_count"] == 1
    # Restore v1_doc_2 -> v1_doc_2 shows restored_from_trash=True.
    store.restore_document("alice", v1_doc_2_id, ledger_id="financial")
    resp_restored = client.get(f"/api/documents/{v1_doc_2_id}?ledger_id=financial", headers=ALICE)
    assert resp_restored.json()["archive_evidence"]["recovery"]["restored_from_trash"] is True

    # 3. v2 verified unique route.
    v2_bytes = _pdf("IBKR Verified Activity Statement")
    v2_sha = hashlib.sha256(v2_bytes).hexdigest()
    v2_del = _hex64("secret-v2-verified-del")
    assert (
        store.accept_archive_v2(
            v2_bytes,
            actor="alice",
            ledger_id="financial",
            account_id="ibkr-main",
            owner_scope="ledger",
            provider_slug="ibkr",
            source_id=_hex64("v2-ibkr-src"),
            record_id=_hex64("v2-ibkr-rec"),
            component_id=_hex64("v2-ibkr-comp"),
            delivery_id=v2_del,
            sha256=v2_sha,
            restricted=False,
            identity_strength="strong",
            evidence="verified",
        )
        == "created"
    )
    with store._read_conn() as conn:
        v2_doc_id = conn.execute(
            "SELECT document_id FROM archive_v2_acceptances WHERE delivery_id = ?", (v2_del,)
        ).fetchone()[0]
    ev_v2 = client.get(f"/api/documents/{v2_doc_id}?ledger_id=financial", headers=ALICE).json()["archive_evidence"]
    assert ev_v2["schema_versions"] == ["archive-v2"]
    assert ev_v2["origin_provider_slug"] == "ibkr"
    assert ev_v2["filing_reason"] == "verified_unique_route"
    assert ev_v2["validation"]["identity_strength"] == "strong"
    assert ev_v2["validation"]["account_evidence"] == "verified"
    assert ev_v2["validation"]["pdf_restricted"] is False
    assert ev_v2["counts"]["observed"] == 1
    assert ev_v2["counts"]["held"] == 0

    # 4. v2 private review (restricted PDF) -> then manual move into mapped account.
    priv_bytes = _pdf("Restricted Private Review PDF")
    priv_sha = hashlib.sha256(priv_bytes).hexdigest()
    priv_del = _hex64("secret-v2-priv-del")
    assert (
        store.accept_archive_v2(
            priv_bytes,
            actor="alice",
            ledger_id="financial",
            account_id=None,
            owner_scope="private",
            provider_slug="ibkr",
            source_id=_hex64("v2-priv-src"),
            record_id=_hex64("v2-priv-rec"),
            component_id=_hex64("v2-priv-comp"),
            delivery_id=priv_del,
            sha256=priv_sha,
            restricted=True,
            identity_strength="weak",
            evidence="label",
        )
        == "private_review"
    )
    with store._read_conn() as conn:
        priv_doc_id = conn.execute(
            "SELECT document_id FROM archive_v2_acceptances WHERE delivery_id = ?", (priv_del,)
        ).fetchone()[0]
    ev_priv = client.get(f"/api/documents/{priv_doc_id}?ledger_id=financial", headers=ALICE).json()["archive_evidence"]
    assert ev_priv["filing_reason"] == "private_review"
    assert ev_priv["validation"]["pdf_restricted"] is True
    assert ev_priv["validation"]["identity_strength"] == "weak"
    assert ev_priv["validation"]["account_evidence"] == "label"
    assert ev_priv["counts"]["held"] == 1
    assert ev_priv["recovery"]["trash_recoverable"] == "discard_only"
    _assert_no_private_leaks(ev_priv, ["unmapped:", priv_del, "alice"])

    # Bob cannot view Alice's private review doc at all.
    assert client.get(f"/api/documents/{priv_doc_id}?ledger_id=financial", headers=BOB).status_code == 404

    # Alice manually moves the private review doc into nordbank-main (shared ledger).
    store.reclassify_document_with_merge(
        priv_doc_id,
        account_id="nordbank-main",
        owner_scope="ledger",
        accounting_role="archive",
        actor="alice",
        allow_scope_widen=True,
    )
    ev_moved = client.get(f"/api/documents/{priv_doc_id}?ledger_id=financial", headers=ALICE).json()["archive_evidence"]
    assert ev_moved["filing_reason"] == "manual_change"
    assert ev_moved["moved_from_private_review"] is True
    assert ev_moved["counts"]["held"] == 0
    assert ev_moved["recovery"]["trash_recoverable"] == "30_day_trash"

    # Bob sees manual_change without leaking Alice's private triage account or actor name.
    ev_moved_bob = client.get(f"/api/documents/{priv_doc_id}?ledger_id=financial", headers=BOB).json()["archive_evidence"]
    assert ev_moved_bob["filing_reason"] == "manual_change"
    _assert_no_private_leaks(ev_moved_bob, ["unmapped:", priv_del, "alice"])

    # 5. Authorized linked native original: archive v2 delivery matches native_plain's exact bytes.
    native_bytes = store.cas.get_bytes(native_plain.source_sha256)
    link_del = _hex64("secret-v2-link-del")
    assert (
        store.accept_archive_v2(
            native_bytes,
            actor="alice",
            ledger_id="financial",
            account_id="nordbank-main",
            owner_scope="ledger",
            provider_slug="nordbank",
            source_id=_hex64("v2-link-src"),
            record_id=_hex64("v2-link-rec"),
            component_id=_hex64("v2-link-comp"),
            delivery_id=link_del,
            sha256=native_plain.source_sha256,
            restricted=False,
            identity_strength="strong",
            evidence="verified",
        )
        == "linked"
    )
    # Alice sees archive_evidence on the linked native original.
    ev_linked_alice = client.get(
        f"/api/documents/{native_plain.document_id}?ledger_id=financial", headers=ALICE
    ).json()["archive_evidence"]
    assert ev_linked_alice["record_kind"] == "linked_native_original"
    assert ev_linked_alice["filing_reason"] == "duplicate_linked"
    assert ev_linked_alice["schema_versions"] == ["archive-v2"]
    assert ev_linked_alice["origin_provider_slug"] == "nordbank"
    assert ev_linked_alice["validation"]["pdf_restricted"] is None  # not recorded on native original
    assert ev_linked_alice["counts"]["observed"] == 1
    assert ev_linked_alice["counts"]["expected"] is None
    assert ev_linked_alice["counts"]["missing"] is None
    _assert_no_private_leaks(ev_linked_alice, [link_del, "alice", "paperpull:"])

    # Bob does NOT see Alice's private archive linking on the shared native original!
    resp_linked_bob = client.get(f"/api/documents/{native_plain.document_id}?ledger_id=financial", headers=BOB)
    assert resp_linked_bob.status_code == 200
    assert resp_linked_bob.json().get("archive_evidence") is None


def test_later_receipts_cannot_rewrite_legacy_filing_or_double_count_purges(tmp_path: Path) -> None:
    store, client = _make_app(tmp_path)
    docs = []
    for label in ("first", "second"):
        data = _pdf(label)
        common = dict(actor="alice", ledger_id="financial", account_id="nordbank-main", owner_scope="ledger",
                      provider_slug="ibkr", sha256=hashlib.sha256(data).hexdigest(), restricted=False)
        legacy = dict(source_id=_hex64("old"), record_id=_hex64("record"), component_id=_hex64("component"),
                      delivery_id=_hex64("original-" + label))
        assert store.accept_archive(data, **common, **legacy) == "created"
        legacy["scoped_source_id"] = legacy.pop("source_id")
        assert store.accept_archive_v2(
            data, **common, source_id=_hex64("new"), record_id=_hex64("v2-record"),
            component_id=_hex64("v2-component"), delivery_id=_hex64("new-" + label),
            legacy=legacy, identity_strength="strong", evidence="verified",
        ) == "already_accepted"
        with store._read_conn() as conn:
            docs.append(conn.execute("SELECT document_id FROM archive_acceptances WHERE delivery_id = ?",
                                     (legacy["delivery_id"],)).fetchone()[0])
    assert store.delete_document(docs[1], actor="alice")
    evidence = client.get(f"/api/documents/{docs[0]}?ledger_id=financial", headers=ALICE).json()["archive_evidence"]
    assert (evidence["filing_reason"], evidence["recovery"]["suppressed_sibling_count"]) == ("exact_selector_route", 1)
