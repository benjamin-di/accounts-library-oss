"""Public multi-user hardening regression suite.

Exercises fail-closed bootstrap, invite and Synci credential revocation on member
departure/demotion, transactional upload/merge/ingest-complete authorization,
scope-widening provenance scrubbing, cross-tenant CAS GC safety, and routing rule
conflict parity. All identities, institutions, and domains are strictly synthetic.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from accounts_library.catalog import RoutingRule, rules_conflict
from accounts_library.cli import create_app
from accounts_library.secrets import generate_secret_key
from accounts_library.store import LibraryStore


def _multi_tenant_auth(request: Any) -> dict[str, Any] | None:
    sub = (request.headers.get("x-test-sub") or "").strip()
    person = (request.headers.get("x-test-person") or "").strip().lower()
    if not sub and not person:
        return None
    raw_groups = (request.headers.get("x-test-groups") or "").strip()
    groups = [g.strip() for g in raw_groups.split(",") if g.strip()] if raw_groups else []
    return {
        "issuer": "https://id.example.test",
        "sub": sub,
        "person_id": person,
        "name": (request.headers.get("x-test-name") or person or sub).strip(),
        "groups": groups,
    }


def _hdr(person: str, groups: str = "accounts-library", *, sub: str = "") -> dict[str, str]:
    headers = {
        "x-test-person": person,
        "x-test-groups": groups,
        "origin": "https://accounts.example.test",
    }
    if sub:
        headers["x-test-sub"] = sub
    return headers


def test_fail_closed_bootstrap_isolates_user_without_default_ledger_group(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fresh boot with AL_DEFAULT_LEDGER_GROUP + auto-provision must isolate non-group users."""
    monkeypatch.setenv("AL_REQUIRE_LEDGER_GROUPS", "1")
    monkeypatch.setenv("AL_DEFAULT_LEDGER_GROUP", "household")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_account(
        account_id="shared-checking",
        institution="Bank Alpha",
        display_name="Shared Checking",
        owner_scope="ledger",
        channel="upload",
        ledger_id="financial",
        provider="bank-alpha",
    )
    shared_doc, _ = store.ingest_bytes(
        b"%PDF-1.4 household-only statement",
        filename="household-2026-01.pdf",
        account_id="shared-checking",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="upload",
        ledger_id="financial",
    )

    app = create_app(
        data_dir,
        auth_resolver=_multi_tenant_auth,
        public_url="https://accounts.example.test",
        worker_enabled=False,
    )
    with TestClient(app) as client:
        # Carol is admitted to accounts-library, NOT to the shared "household" group.
        carol = _hdr("carol", groups="accounts-library", sub="sub-carol-01")
        r_me = client.get("/api/me", headers=carol)
        assert r_me.status_code == 200, r_me.text
        me = r_me.json()
        ledger_ids = [item["ledger_id"] for item in me["ledgers"]]
        assert "financial" not in ledger_ids
        assert len(ledger_ids) == 1
        assert me["active_ledger_id"] == ledger_ids[0]

        # Direct reads and writes against the shared default ledger fail closed.
        assert client.get("/api/accounts?ledger_id=financial", headers=carol).status_code == 403
        assert client.get("/api/documents?ledger_id=financial", headers=carol).status_code == 403
        assert (
            client.get(f"/api/documents/{shared_doc.document_id}?ledger_id=financial", headers=carol).status_code
            == 403
        )
        assert (
            client.post(
                "/api/upload?ledger_id=financial",
                headers=carol,
                files={"file": ("carol-probe.pdf", b"%PDF-1.4 probe", "application/pdf")},
                data={"account_id": "shared-checking"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/accounts?ledger_id=financial",
                headers=carol,
                json={
                    "account_id": "carol-sneak",
                    "institution": "Bank Sneak",
                    "display_name": "Sneak",
                    "owner_scope": "ledger",
                    "channel": "upload",
                },
            ).status_code
            == 403
        )

        # Alice (in "household") retains full access to the shared ledger, and Carol wrote nothing.
        alice = _hdr("alice", groups="accounts-library,household", sub="sub-alice-01")
        r_alice = client.get("/api/documents?ledger_id=financial", headers=alice)
        assert r_alice.status_code == 200, r_alice.text
        docs = r_alice.json()["documents"]
        assert [d["document_id"] for d in docs] == [shared_doc.document_id]
        r_accts = client.get("/api/accounts?ledger_id=financial", headers=alice)
        assert r_accts.status_code == 200, r_accts.text
        assert all(a["account_id"] != "carol-sneak" for a in r_accts.json()["accounts"])


@pytest.mark.parametrize("default_group_env", [None, "   "])
def test_fail_closed_bootstrap_when_default_ledger_group_unset_or_blank(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    default_group_env: str | None,
) -> None:
    """When auto-provisioning is enabled without a non-blank AL_DEFAULT_LEDGER_GROUP, financial fails closed to ACL-only."""
    monkeypatch.setenv("AL_REQUIRE_LEDGER_GROUPS", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")
    if default_group_env is None:
        monkeypatch.delenv("AL_DEFAULT_LEDGER_GROUP", raising=False)
    else:
        monkeypatch.setenv("AL_DEFAULT_LEDGER_GROUP", default_group_env)

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    with sqlite3.connect(store.db_path) as db:
        row = db.execute("SELECT required_group FROM ledgers WHERE ledger_id = 'financial'").fetchone()
        assert row is not None and row[0] == "__al_acl__"

    app = create_app(
        data_dir,
        auth_resolver=_multi_tenant_auth,
        public_url="https://accounts.example.test",
        worker_enabled=False,
    )
    with TestClient(app) as client:
        carol = _hdr("carol", groups="accounts-library", sub="sub-carol-unset")
        r_me = client.get("/api/me", headers=carol)
        assert r_me.status_code == 200, r_me.text
        ledger_ids = [item["ledger_id"] for item in r_me.json()["ledgers"]]
        assert "financial" not in ledger_ids
        assert len(ledger_ids) == 1

        assert client.get("/api/documents?ledger_id=financial", headers=carol).status_code == 403
        assert (
            client.post(
                "/api/upload?ledger_id=financial",
                headers=carol,
                files={"file": ("probe.pdf", b"%PDF-1.4 probe", "application/pdf")},
            ).status_code
            == 403
        )


def test_oidc_app_startup_with_multi_user_compose_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multi-user OIDC startup must import signin_window.oidc and boot cleanly with compose env vars."""
    monkeypatch.setenv("AL_AUTH_MODE", "oidc")
    monkeypatch.setenv("AL_PUBLIC_URL", "https://accounts.example.test")
    monkeypatch.setenv("AL_OIDC_ISSUER", "https://id.example.test")
    monkeypatch.setenv("AL_OIDC_CLIENT_ID", "accounts-library-web")
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_REQUIRE_LEDGER_GROUPS", "1")
    monkeypatch.setenv("AL_DEFAULT_LEDGER_GROUP", "household")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    app = create_app(tmp_path / "data", worker_enabled=False)
    with TestClient(app) as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200, r_health.text
        r_me = client.get("/api/me")
        assert r_me.status_code == 401, r_me.text


def test_member_removal_and_demotion_revoke_invites_and_wipe_synci_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Departing members lose pending invites and have their personal Synci tokens wiped."""
    monkeypatch.setenv("AL_REQUIRE_LEDGER_GROUPS", "1")
    monkeypatch.setenv("AL_SECRETS_KEY", generate_secret_key())

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    ws = store.create_personal_ledger("alice", display_name="Shared Vault", ledger_id="shared-vault")
    lid = ws["ledger_id"]
    store.set_ledger_member(lid, "bob", "owner", granted_by="alice")

    # Bob creates a pending invite and saves a personal Synci token.
    invite = store.create_ledger_invite(lid, created_by="bob", role="editor", expires_hours=24)
    conn_row = store.create_synci_connection(
        lid,
        display_name="Bob Open Banking",
        token="synci-live-secret-token-bob-9999",
        actor="bob",
    )
    conn_id = conn_row["connection_id"]

    # Demoting Bob from owner -> editor revokes pending invites created by Bob,
    # while leaving his contributed Synci connection active as long as he remains a member.
    store.set_ledger_member(lid, "bob", "editor", granted_by="alice")
    assert store.count_member_active_synci_connections(lid, "bob") == 1
    with sqlite3.connect(store.db_path) as db:
        inv_rows = db.execute(
            "SELECT revoked_at FROM ledger_invites WHERE ledger_id = ? AND LOWER(created_by) = 'bob'",
            (lid,),
        ).fetchall()
        assert len(inv_rows) == 1
        assert inv_rows[0][0] != ""
        synci_after_demote = db.execute(
            "SELECT status, token_enc FROM ledger_synci_connections WHERE connection_id = ?",
            (conn_id,),
        ).fetchone()
        assert synci_after_demote is not None
        assert synci_after_demote[0] == "active"
        assert len(bytes(synci_after_demote[1] or b"")) > 0
    with pytest.raises((ValueError, PermissionError, KeyError)):
        store.accept_ledger_invite(invite["token"], person="carol", groups=("accounts-library",))

    # Removing Bob wipes his encrypted Synci token and disables the connection.
    removed = store.remove_ledger_member(lid, "bob", actor="alice")
    assert removed is True
    assert store.count_member_active_synci_connections(lid, "bob") == 0
    with sqlite3.connect(store.db_path) as db:
        synci_row = db.execute(
            "SELECT status, token_enc, token_hint FROM ledger_synci_connections WHERE connection_id = ?",
            (conn_id,),
        ).fetchone()
        assert synci_row is not None
        assert synci_row[0] == "disabled"
        assert synci_row[1] == b""
        assert synci_row[2] == "revoked"


def test_transactional_ingest_complete_and_viewer_upload_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Demoted editors cannot commit /api/ingest/complete metadata; viewers cannot upload."""
    import accounts_library.web_api as web_api_mod

    monkeypatch.setenv("AL_REQUIRE_LEDGER_GROUPS", "1")
    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    ws = store.create_personal_ledger("alice", display_name="Team Vault", ledger_id="team-vault")
    lid = ws["ledger_id"]
    store.set_ledger_member(lid, "bob", "editor", granted_by="alice")
    acct = store.upsert_account(
        account_id="acct-alpha",
        institution="Bank Alpha",
        display_name="Checking",
        owner_scope="ledger",
        channel="upload",
        ledger_id=lid,
        created_by="alice",
        owner_person="alice",
        provider="bank-alpha",
    )

    app = create_app(
        data_dir,
        auth_resolver=_multi_tenant_auth,
        public_url="https://accounts.example.test",
        worker_enabled=False,
    )

    orig_ric = web_api_mod.record_ingest_completion

    def _demote_bob_before_commit(*args: Any, **kwargs: Any) -> Any:
        store.set_ledger_member(lid, "bob", "viewer", granted_by="alice")
        return orig_ric(*args, **kwargs)

    monkeypatch.setattr(web_api_mod, "record_ingest_completion", _demote_bob_before_commit)
    with TestClient(app) as client:
        r_comp = client.post(
            "/api/ingest/complete",
            headers=_hdr("bob"),
            json={
                "ledger_id": lid,
                "provider": "bank-alpha",
                "account_id": acct.account_id,
                "run_id": "run-demote-check",
                "status": "ok",
                "ingested_count": 0,
            },
        )
        assert r_comp.status_code == 403, r_comp.text
        assert r_comp.json()["error"] == "forbidden_ledger"

        # Now as viewer, Bob cannot upload either.
        r_up = client.post(
            f"/api/upload?ledger_id={lid}",
            headers=_hdr("bob"),
            files={"file": ("stmt.pdf", b"%PDF-1.4 viewer-upload", "application/pdf")},
            data={"account_id": acct.account_id},
        )
        assert r_up.status_code == 403, r_up.text
    monkeypatch.setattr(web_api_mod, "record_ingest_completion", orig_ric)

    # Confirm zero metadata side effects were written by the refused ingest completion.
    with sqlite3.connect(store.db_path) as db:
        synced = db.execute(
            "SELECT last_synced_at FROM accounts WHERE account_id = ?",
            (acct.account_id,),
        ).fetchone()
        assert synced is not None and synced[0] is None
        ev_cnt = db.execute(
            "SELECT COUNT(*) FROM capture_events WHERE ledger_id = ? AND provider = 'bank-alpha'",
            (lid,),
        ).fetchone()[0]
        assert ev_cnt == 0


def test_duplicate_merge_period_label_and_scope_widening_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify confirm_share, provenance scrubbing on widening, merge label preservation, and clearing period_end."""
    monkeypatch.setenv("AL_REQUIRE_LEDGER_GROUPS", "1")
    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    ws = store.create_personal_ledger("alice", display_name="Joint Vault", ledger_id="joint-vault")
    lid = ws["ledger_id"]
    store.set_ledger_member(lid, "bob", "editor", granted_by="alice")

    acct = store.upsert_account(
        account_id="joint-acct",
        institution="Bank Beta",
        display_name="Joint Account",
        owner_scope="ledger",
        channel="upload",
        ledger_id=lid,
        created_by="alice",
        owner_person="alice",
        provider="bank-beta",
    )

    # 1. Private upload moved into shared ledger requires confirm_share=True and scrubs private provenance.
    priv_doc, _ = store.ingest_bytes(
        b"%PDF-1.4 private-to-shared payload",
        filename="jan-2026.pdf",
        account_id="unmapped:triage",
        owner_scope="private",
        uploaded_by="bob",
        provider="upload",
        channel="upload",
        ledger_id=lid,
        provenance={"note": "personal filing note", "source": "manual", "private_memo": "not-for-sharing"},
    )
    app = create_app(
        data_dir,
        auth_resolver=_multi_tenant_auth,
        public_url="https://accounts.example.test",
        worker_enabled=False,
    )
    with TestClient(app) as client:
        r_no_confirm = client.patch(
            f"/api/documents/{priv_doc.document_id}?ledger_id={lid}",
            headers=_hdr("bob"),
            json={"account_id": acct.account_id},
        )
        assert r_no_confirm.status_code == 400, r_no_confirm.text
        assert r_no_confirm.json()["error"] == "confirm_share_required"

        r_confirm = client.patch(
            f"/api/documents/{priv_doc.document_id}?ledger_id={lid}",
            headers=_hdr("bob"),
            json={"account_id": acct.account_id, "confirm_share": True},
        )
        assert r_confirm.status_code == 200, r_confirm.text

        # Non-owner/non-uploader Bob cannot privatize Alice's shared document.
        alice_doc, _ = store.ingest_bytes(
            b"%PDF-1.4 alice shared doc",
            filename="alice-shared.pdf",
            account_id=acct.account_id,
            owner_scope="ledger",
            uploaded_by="alice",
            provider="bank-beta",
            channel="upload",
            ledger_id=lid,
            period_start="2026-01-01",
            period_end="2026-01-31",
            period_label="Q1 draft",
        )
        r_priv = client.patch(
            f"/api/documents/{alice_doc.document_id}?ledger_id={lid}",
            headers=_hdr("bob"),
            json={"account_id": acct.account_id, "owner_scope": "private"},
        )
        assert r_priv.status_code == 403, r_priv.text

        # 2. Unedited duplicate promotion preserves destination period_label.
        priv_dup, _ = store.ingest_bytes(
            b"%PDF-1.4 alice shared doc",
            filename="dup-copy.pdf",
            account_id="unmapped:triage-alice",
            owner_scope="private",
            uploaded_by="alice",
            provider="upload",
            channel="upload",
            ledger_id=lid,
        )
        r_merge = client.patch(
            f"/api/documents/{priv_dup.document_id}?ledger_id={lid}",
            headers=_hdr("alice"),
            json={"account_id": acct.account_id, "confirm_share": True},
        )
        assert r_merge.status_code == 200, r_merge.text
        merged = store.get_document("alice", alice_doc.document_id, ledger_id=lid)
        assert merged is not None
        assert merged.period_label == "Q1 draft"

        # 3. Clearing period_end clears derived period_label as well.
        r_clear = client.patch(
            f"/api/documents/{alice_doc.document_id}?ledger_id={lid}",
            headers=_hdr("alice"),
            json={"period_start": "", "period_end": ""},
        )
        assert r_clear.status_code == 200, r_clear.text
        cleared = store.get_document("alice", alice_doc.document_id, ledger_id=lid)
        assert cleared is not None
        assert cleared.period_end is None
        assert cleared.period_label == ""

    with sqlite3.connect(store.db_path) as db:
        prov_raw = db.execute(
            "SELECT provenance_json FROM documents WHERE document_id = ?",
            (priv_doc.document_id,),
        ).fetchone()
        assert prov_raw is not None
        prov = json.loads(prov_raw[0])
        assert "private_memo" not in prov
        assert "personal filing note" not in json.dumps(prov)


def test_cross_tenant_cas_gc_safety_and_rule_conflict_parity(tmp_path: Path) -> None:
    """Purging tenant A's copy of shared CAS bytes must not break tenant B; artifact rules conflict conservatively."""
    store = LibraryStore(tmp_path / "data")
    a_ws = store.create_personal_ledger("alice", display_name="Alice Vault")
    b_ws = store.create_personal_ledger("bob", display_name="Bob Vault")
    a_acct = store.upsert_account(
        account_id="alice-bank",
        institution="Bank Alpha",
        display_name="Alice Checking",
        owner_scope="ledger",
        channel="upload",
        ledger_id=a_ws["ledger_id"],
        created_by="alice",
        owner_person="alice",
    )
    b_acct = store.upsert_account(
        account_id="bob-bank",
        institution="Bank Alpha",
        display_name="Bob Checking",
        owner_scope="ledger",
        channel="upload",
        ledger_id=b_ws["ledger_id"],
        created_by="bob",
        owner_person="bob",
    )

    shared_bytes = b"%PDF-1.4 identical-statement-bytes"
    doc_a, _ = store.ingest_bytes(
        shared_bytes,
        filename="stmt.pdf",
        account_id=a_acct.account_id,
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        ledger_id=a_ws["ledger_id"],
    )
    doc_b, _ = store.ingest_bytes(
        shared_bytes,
        filename="stmt.pdf",
        account_id=b_acct.account_id,
        owner_scope="ledger",
        uploaded_by="bob",
        provider="upload",
        channel="upload",
        ledger_id=b_ws["ledger_id"],
    )
    assert doc_a.document_id != doc_b.document_id
    assert doc_a.source_sha256 == doc_b.source_sha256

    store.trash_document("alice", doc_a.document_id, ledger_id=a_ws["ledger_id"])
    store.purge_trashed_document("alice", doc_a.document_id, ledger_id=a_ws["ledger_id"])
    store.gc_unreferenced_cas()

    assert store.cas.get_bytes(doc_b.source_sha256) == shared_bytes
    assert store.get_document("bob", doc_b.document_id, ledger_id=b_ws["ledger_id"]) is not None

    # Distinct artifact matchers overlap conservatively because runtime matching accepts
    # either provenance artifact or filename extension.
    r1 = RoutingRule(provider="bank-alpha", artifact="statement")
    r2 = RoutingRule(provider="bank-alpha", artifact="pdf")
    assert rules_conflict(r1, r2) is True
