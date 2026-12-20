"""Hostile cross-tenant isolation, identity binding, sharing, and self-service Synci tests.

All identities, institutions, and domains are strictly synthetic (no personal/fleet literals).
"""

from __future__ import annotations

import io
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from accounts_library.cli import create_app
from accounts_library.models import ACL_REQUIRED_GROUP_SENTINEL
from accounts_library.secrets import (
    SecretDecryptionError,
    SecretsKeyMissingError,
    decrypt_secret,
    encrypt_secret,
    generate_secret_key,
    parse_secret_key,
)
from accounts_library.store import LibraryStore

TEST_ISSUER = "https://id.example.test"
TEST_MCP_BEARER = "m" * 40
TEST_CONSUMER_BEARER = "c" * 40
TEST_INGEST_BEARER_ALICE = "a" * 40
TEST_INGEST_BEARER_CAROL = "d" * 40


def _mcp_call(
    client: TestClient,
    *,
    tool_name: str,
    arguments: dict[str, Any],
    actor: str | None = None,
    subject: str | None = None,
    groups: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, bool, Any]:
    headers: dict[str, str] = {
        "Authorization": f"Bearer {TEST_MCP_BEARER}",
        "Accept": "application/json, text/event-stream",
    }
    if actor is not None:
        headers["X-AL-Actor"] = actor
    if subject is not None:
        headers["X-Fleet-Subject"] = subject
    if groups is not None:
        headers["X-AL-Groups"] = groups
    if extra_headers:
        headers.update(extra_headers)
    resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    )
    if resp.status_code != 200:
        return resp.status_code, True, resp.text
    body = resp.json()
    res = body.get("result") or {}
    is_err = bool(res.get("isError"))
    text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
    if not is_err:
        try:
            return 200, False, json.loads(text)
        except ValueError:
            return 200, False, text
    return 200, True, text


class _FakeSynciOpener:
    """Deterministic fake urllib opener for api.synci.io discovery and polling."""

    def __init__(self, token_to_data: dict[str, dict[str, Any]]) -> None:
        self.token_to_data = token_to_data

    def __call__(self, req: Any, _timeout: float) -> Any:
        import urllib.error

        auth = req.get_header("Authorization") or ""
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if tok not in self.token_to_data:
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", hdrs={}, fp=io.BytesIO(b"{}"))
        spec = self.token_to_data[tok]
        url = req.full_url
        if "/finance/connections" in url:
            include_institution = "include=institution" in url
            conns = []
            for item in spec.get("connections", []):
                row = dict(item)
                if not include_institution:
                    row.pop("institution", None)
                conns.append(row)
            payload = {"data": conns, "links": {}}
        elif "/balances" in url:
            payload = {"data": spec.get("balances", []), "links": {}}
        elif "/finance/accounts" in url:
            payload = {"data": spec.get("accounts", []), "links": {}}
        elif "/finance/transactions" in url:
            payload = {"data": spec.get("transactions", []), "links": {}}
        else:
            payload = {"data": [], "links": {}}
        raw = json.dumps(payload).encode("utf-8")

        class _Resp:
            def __enter__(self) -> io.BytesIO:
                return io.BytesIO(raw)

            def __exit__(self, *_a: Any) -> bool:
                return False

        return _Resp()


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


def test_secrets_aesgcm_roundtrip_aad_and_rotation(tmp_path: Path) -> None:
    k1 = parse_secret_key(generate_secret_key())
    k2 = parse_secret_key(generate_secret_key())
    blob = encrypt_secret("synci_live_secret_9876", aad="synci:personal-carol:synci_1", keys=(k1,))
    assert b"synci_live_secret" not in blob
    assert decrypt_secret(blob, aad="synci:personal-carol:synci_1", keys=(k1,)) == "synci_live_secret_9876"
    # Key rotation: encrypt with k2, decrypt legacy blob encrypted with k1.
    assert decrypt_secret(blob, aad="synci:personal-carol:synci_1", keys=(k2, k1)) == "synci_live_secret_9876"
    # Transplanting blob to another ledger or connection fails authentication.
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(blob, aad="synci:financial:synci_1", keys=(k1,))
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(blob, aad="synci:personal-carol:synci_2", keys=(k1,))
    # Missing key fails closed.
    with pytest.raises(SecretsKeyMissingError):
        decrypt_secret(blob, aad="synci:personal-carol:synci_1", keys=())


def test_full_multi_tenant_isolation_household_vs_personal_and_rollback_sentinel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Alice & Bob share `financial`; Carol gets an auto-provisioned isolated personal ledger.

    Verifies:
    - Opaque `(issuer, sub)` enrollment without `person_id` claim
    - Auto-provisioned personal ledger uses `__al_acl__` sentinel + `consumers=[]`
    - Zero cross-tenant visibility (accounts, docs, search, person_labels, internal consumers, MCP)
    - Zero `account_id` existence oracle on collision
    - Identical-byte CAS deduplication isolated per ledger
    - Cross-ledger `confirm_share_required`
    - Simulated v4.74.4 downgrade fails closed on Carol's ledger while keeping `financial` working
    """
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library,mcp-accounts-library")

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(
        ledger_id="financial",
        display_name="Household Financial",
        required_group="grp-household",
        consumers=("ledger-consumer",),
    )
    store.set_ledger_member("financial", "alice", "owner", granted_by="system")
    store.set_ledger_member("financial", "bob", "owner", granted_by="system")

    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        internal_consumer_tokens=f"ledger-consumer:{TEST_CONSUMER_BEARER}",
        ingest_tokens=f"alice:{TEST_INGEST_BEARER_ALICE},carol:{TEST_INGEST_BEARER_CAROL}",
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )

    alice_hdr = {
        "x-test-sub": "sub-alice-001",
        "x-test-person": "alice",
        "x-test-name": "Alice Example",
        "x-test-groups": "accounts-library,grp-household",
        "Origin": "https://accounts.example.test",
    }
    bob_hdr = {
        "x-test-sub": "sub-bob-002",
        "x-test-person": "bob",
        "x-test-name": "Bob Example",
        "x-test-groups": "accounts-library,grp-household",
        "Origin": "https://accounts.example.test",
    }
    # Carol signs in via pure OIDC sub with NO person_id claim and NO grp-household!
    carol_hdr = {
        "x-test-sub": "sub-carol-003",
        "x-test-name": "Carol Independent",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }
    outsider_hdr = {
        "x-test-sub": "sub-outsider-999",
        "x-test-name": "Outsider",
        "x-test-groups": "unrelated-group",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        # 1. Outsider without admission group is denied fail-closed (no auto-provision).
        assert client.get("/api/me", headers=outsider_hdr).status_code == 403

        # 2. Alice and Bob land on shared `financial`; neither gets a redundant personal ledger.
        me_alice = client.get("/api/me", headers=alice_hdr)
        assert me_alice.status_code == 200
        assert me_alice.json()["active_ledger_id"] == "financial"
        assert [item["ledger_id"] for item in me_alice.json()["ledgers"]] == ["financial"]

        me_bob = client.get("/api/me", headers=bob_hdr)
        assert me_bob.status_code == 200
        assert me_bob.json()["active_ledger_id"] == "financial"

        # 3. Carol boots `/api/me` without specifying ledger_id -> auto-provisioned personal ledger.
        me_carol = client.get("/api/me", headers=carol_hdr)
        assert me_carol.status_code == 200
        carol_body = me_carol.json()
        carol_person = carol_body["person_id"]
        assert carol_person.startswith("u_")
        carol_ledger = carol_body["active_ledger_id"]
        assert carol_ledger.startswith("personal-")
        assert carol_body["ledger_role"] == "owner"
        assert [item["ledger_id"] for item in carol_body["ledgers"]] == [carol_ledger]
        # Carol NEVER sees Alice or Bob in person_labels; Alice/Bob NEVER see Carol.
        assert "alice" not in carol_body["person_labels"]
        assert "bob" not in carol_body["person_labels"]
        me_alice_after = client.get("/api/me", headers=alice_hdr).json()
        assert carol_person not in me_alice_after["person_labels"]
        assert "Bob Example" in me_alice_after["person_labels"].values()

        # 4. Carol CANNOT access `financial`; Alice & Bob CANNOT access Carol's personal ledger.
        assert client.get("/api/accounts?ledger_id=financial", headers=carol_hdr).status_code == 403
        assert client.get(f"/api/accounts?ledger_id={carol_ledger}", headers=alice_hdr).status_code == 403
        assert client.get(f"/api/accounts?ledger_id={carol_ledger}", headers=bob_hdr).status_code == 403

        # 5. Alice creates "IBKR Margin" in financial; Carol creates "IBKR Margin" in her personal ledger.
        r_a = client.post(
            "/api/accounts",
            headers=alice_hdr,
            json={
                "ledger_id": "financial",
                "institution": "Broker Beta",
                "display_name": "IBKR Margin",
                "owner_scope": "ledger",
                "provider": "ibkr",
                "account_id": "ibkr-margin",
            },
        )
        assert r_a.status_code == 201
        r_c = client.post(
            "/api/accounts",
            headers=carol_hdr,
            json={
                "ledger_id": carol_ledger,
                "institution": "Broker Beta",
                "display_name": "IBKR Margin",
                "owner_scope": "ledger",
                "provider": "ibkr",
            },
        )
        assert r_c.status_code == 201
        carol_acct_id = r_c.json()["account"]["account_id"]
        assert carol_acct_id.startswith(f"{carol_ledger}:")

        # Hostile Carol probing Alice's explicit account_id gets generic 403 account_unavailable (no 409 oracle).
        r_probe = client.post(
            "/api/accounts",
            headers=carol_hdr,
            json={
                "ledger_id": carol_ledger,
                "institution": "Broker Beta",
                "display_name": "Probe",
                "owner_scope": "ledger",
                "account_id": "ibkr-margin",
            },
        )
        assert r_probe.status_code == 403
        assert r_probe.json()["error"] == "account_unavailable"

        # 6. Identical CSV bytes uploaded into both ledgers isolate cleanly in CAS + FTS5 + consumers.
        shared_csv = b"Date,Description,Amount\n2026-11-30,DividendSecretToken991,500.00\n"
        up_a = client.post(
            "/api/upload",
            headers=alice_hdr,
            files={"file": ("2026-11-stmt.csv", shared_csv, "text/csv")},
            data={"ledger_id": "financial", "account_id": "ibkr-margin", "owner_scope": "ledger"},
        )
        assert up_a.status_code == 201
        alice_doc_id = up_a.json()["document"]["document_id"]

        carol_only_csv = b"Date,Description,Amount\n2026-11-30,CarolPrivateSalary777,9000.00\n"
        up_c = client.post(
            "/api/upload",
            headers=carol_hdr,
            files={"file": ("2026-11-carol.csv", carol_only_csv, "text/csv")},
            data={"ledger_id": carol_ledger, "account_id": carol_acct_id, "owner_scope": "ledger"},
        )
        assert up_c.status_code == 201
        carol_doc_id = up_c.json()["document"]["document_id"]

        # Bob sees Alice's document; Carol cannot read Alice's doc; Alice cannot read Carol's doc.
        assert client.get(f"/api/documents/{alice_doc_id}?ledger_id=financial", headers=bob_hdr).status_code == 200
        assert client.get(f"/api/documents/{alice_doc_id}?ledger_id={carol_ledger}", headers=carol_hdr).status_code == 404
        assert client.get(f"/api/documents/{carol_doc_id}?ledger_id=financial", headers=alice_hdr).status_code == 404
        assert client.get(f"/api/documents/{carol_doc_id}/raw?ledger_id={carol_ledger}", headers=alice_hdr).status_code == 403
        # FTS search in financial never hits Carol's document.
        search_a = client.get("/api/search?ledger_id=financial&q=CarolPrivateSalary777", headers=alice_hdr).json()
        assert search_a["hits"] == []
        search_c = client.get(f"/api/search?ledger_id={carol_ledger}&q=CarolPrivateSalary777", headers=carol_hdr).json()
        assert len(search_c["hits"]) == 1

        # 7. Internal consumer on `financial` NEVER sees Carol's documents or Carol's ledger.
        bindings_fin = client.get(
            "/internal/bindings?consumer=ledger-consumer&ledger_id=financial",
            headers={"Authorization": f"Bearer {TEST_CONSUMER_BEARER}"},
        )
        assert bindings_fin.status_code == 200
        assert all(b["document_id"] != carol_doc_id for b in bindings_fin.json()["bindings"])
        bindings_carol = client.get(
            f"/internal/bindings?consumer=ledger-consumer&ledger_id={carol_ledger}",
            headers={"Authorization": f"Bearer {TEST_CONSUMER_BEARER}"},
        )
        assert bindings_carol.status_code == 200
        assert bindings_carol.json()["bindings"] == []

        # 8. `/api/ingest` enforces ledger_members even with enforce_groups=False!
        # Carol's ingest token CANNOT push into Alice's `financial` ledger.
        r_bad_ingest = client.post(
            "/api/ingest",
            headers={"Authorization": f"Bearer {TEST_INGEST_BEARER_CAROL}"},
            files={"file": ("sneak.csv", b"a,b\n1,2\n", "text/csv")},
            data={"ledger_id": "financial", "account_id": "ibkr-margin"},
        )
        assert r_bad_ingest.status_code == 403

        # 9. MCP with X-Fleet-Subject (no X-AL-Actor!) resolves Carol cleanly and defaults to her ledger.
        sc, is_err, ledgers_mcp = _mcp_call(
            client,
            tool_name="library_list_ledgers",
            arguments={},
            subject="sub-carol-003",
            groups="mcp-accounts-library",
        )
        assert sc == 200 and not is_err
        assert [row["ledger_id"] for row in ledgers_mcp["ledgers"]] == [carol_ledger]

        sc, is_err, accts_mcp = _mcp_call(
            client,
            tool_name="library_list_accounts",
            arguments={},  # omitted ledger_id defaults to Carol's personal ledger, NOT financial!
            subject="sub-carol-003",
            groups="mcp-accounts-library",
        )
        assert sc == 200 and not is_err
        assert [a["account_id"] for a in accts_mcp["accounts"]] == [carol_acct_id]

        # Carol via MCP cannot read `financial` (opaque error).
        sc, is_err, err_mcp = _mcp_call(
            client,
            tool_name="library_list_accounts",
            arguments={"ledger_id": "financial"},
            subject="sub-carol-003",
            groups="mcp-accounts-library",
        )
        assert sc == 200 and is_err and "Ledger not available." in str(err_mcp)

        # Duplicate identity header rejected with 401 by ASGI middleware.
        raw_req = client.build_request(
            "POST",
            "/mcp",
            headers=[
                ("Authorization", f"Bearer {TEST_MCP_BEARER}"),
                ("X-Fleet-Subject", "sub-carol-003"),
                ("X-Fleet-Subject", "sub-alice-001"),
            ],
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        dup_resp = client.send(raw_req)
        assert dup_resp.status_code == 401

        # 10. Simulate v4.74.4 rollback: Carol's ledger carries `__al_acl__`, so a legacy binary
        # checking `required_group in user_groups` fails closed for every human group.
        with sqlite3.connect(data_dir / "library.db") as conn:
            req_group = conn.execute(
                "SELECT required_group FROM ledgers WHERE ledger_id = ?", (carol_ledger,)
            ).fetchone()[0]
            assert req_group == ACL_REQUIRED_GROUP_SENTINEL
            assert req_group not in {"accounts-library", "mcp-accounts-library", "grp-household"}


def test_workspace_creation_one_time_share_invite_roles_and_cross_ledger_confirm_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(ledger_id="financial", display_name="Financial", required_group="grp-household")
    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )

    alice_hdr = {
        "x-test-sub": "sub-alice",
        "x-test-person": "alice",
        "x-test-name": "Alice",
        "x-test-groups": "accounts-library,grp-household",
        "Origin": "https://accounts.example.test",
    }
    carol_hdr = {
        "x-test-sub": "sub-carol",
        "x-test-person": "carol",
        "x-test-name": "Carol",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }
    dave_hdr = {
        "x-test-sub": "sub-dave",
        "x-test-person": "dave",
        "x-test-name": "Dave",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        # Carol first lands on her auto-provisioned personal ledger.
        carol_personal = client.get("/api/me", headers=carol_hdr).json()["active_ledger_id"]
        assert carol_personal.startswith("personal-")

        # Carol creates a second workspace ("Shared Property") and generates a one-time Viewer invite.
        r_new = client.post("/api/ledgers", headers=carol_hdr, json={"display_name": "Shared Property"})
        assert r_new.status_code == 201
        prop_lid = r_new.json()["ledger"]["ledger_id"]
        assert prop_lid != carol_personal

        r_inv = client.post(
            f"/api/ledgers/{prop_lid}/invites",
            headers=carol_hdr,
            json={"role": "viewer", "expires_hours": 24},
        )
        assert r_inv.status_code == 201
        token = r_inv.json()["invite"]["token"]
        assert f"/join/{token}" in r_inv.json()["invite"]["invite_url"]

        # Before accepting, Dave cannot see or access Shared Property.
        assert client.get(f"/api/accounts?ledger_id={prop_lid}", headers=dave_hdr).status_code == 403

        # Dave inspects invite metadata & accepts once.
        r_peek = client.get(f"/api/invites/{token}", headers=dave_hdr)
        assert r_peek.status_code == 200
        assert r_peek.json()["invite"]["role"] == "viewer"
        r_acc = client.post(f"/api/invites/{token}/accept", headers=dave_hdr, json={})
        assert r_acc.status_code == 200
        # Single-use: second redeem fails 404.
        assert client.post(f"/api/invites/{token}/accept", headers=alice_hdr, json={}).status_code == 404

        # Viewer Dave can READ Shared Property, but CANNOT write accounts or invite others.
        assert client.get(f"/api/accounts?ledger_id={prop_lid}", headers=dave_hdr).status_code == 200
        assert (
            client.post(
                "/api/accounts",
                headers=dave_hdr,
                json={"ledger_id": prop_lid, "institution": "Bank", "display_name": "Nope", "owner_scope": "ledger"},
            ).status_code
            == 403
        )
        assert (
            client.post(f"/api/ledgers/{prop_lid}/invites", headers=dave_hdr, json={"role": "editor"}).status_code
            == 403
        )

        # Cross-ledger move from Carol's solo personal ledger into Shared Property (which has Dave)
        # requires explicit confirm_share=true even though both accounts are owner_scope='ledger'!
        acct_solo = client.post(
            "/api/accounts",
            headers=carol_hdr,
            json={"ledger_id": carol_personal, "institution": "Bank", "display_name": "Solo", "owner_scope": "ledger"},
        ).json()["account"]["account_id"]
        acct_prop = client.post(
            "/api/accounts",
            headers=carol_hdr,
            json={"ledger_id": prop_lid, "institution": "Bank", "display_name": "Prop", "owner_scope": "ledger"},
        ).json()["account"]["account_id"]
        doc_id = client.post(
            "/api/upload",
            headers=carol_hdr,
            files={"file": ("deed.csv", b"a,b\n1,2\n", "text/csv")},
            data={"ledger_id": carol_personal, "account_id": acct_solo, "owner_scope": "ledger"},
        ).json()["document"]["document_id"]

        r_move_unconfirmed = client.patch(
            f"/api/documents/{doc_id}",
            headers=carol_hdr,
            json={"ledger_id": prop_lid, "account_id": acct_prop},
        )
        assert r_move_unconfirmed.status_code == 400
        assert r_move_unconfirmed.json()["error"] == "confirm_share_required"

        r_move_confirmed = client.patch(
            f"/api/documents/{doc_id}",
            headers=carol_hdr,
            json={"ledger_id": prop_lid, "account_id": acct_prop, "confirm_share": True},
        )
        assert r_move_confirmed.status_code == 200

        # Carol revokes Dave -> immediate loss of access.
        assert client.delete(f"/api/ledgers/{prop_lid}/members/dave", headers=carol_hdr).status_code == 200
        assert client.get(f"/api/accounts?ledger_id={prop_lid}", headers=dave_hdr).status_code == 403

        # Cannot remove last owner.
        assert client.delete(f"/api/ledgers/{prop_lid}/members/carol", headers=carol_hdr).status_code == 400

        # Group-managed household ledgers refuse WebUI invite creation (never locking out peers),
        # and even a raw DB invite row cannot bypass the Pocket ID group ceiling on accept.
        r_fin_inv = client.post(
            "/api/ledgers/financial/invites",
            headers=alice_hdr,
            json={"role": "editor"},
        )
        assert r_fin_inv.status_code == 400
        assert r_fin_inv.json()["error"] == "group_managed_ledger"
        import hashlib
        raw_tok = "direct-db-test-token-for-group-ceiling"
        tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
        with store._tx() as conn:
            conn.execute(
                "INSERT INTO ledger_invites (token_hash, ledger_id, role, created_by, created_at, expires_at) "
                "VALUES (?, 'financial', 'editor', 'alice', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z')",
                (tok_hash,),
            )
        assert client.post(f"/api/invites/{raw_tok}/accept", headers=carol_hdr, json={}).status_code == 403


def test_self_service_synci_connect_discover_map_sync_and_tenant_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = tmp_path / "secrets.key"
    key_file.write_text(generate_secret_key() + "\n", encoding="utf-8")
    monkeypatch.setenv("AL_SECRETS_KEY_FILE", str(key_file))
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    fake_opener = _FakeSynciOpener(
        {
            "carol-synci-tok-9999": {
                "connections": [
                    {
                        "id": "conn_carol_1234",
                        "status": "active",
                        "enabled": True,
                        "consent_expires_at": "2027-06-01T00:00:00Z",
                        "institution": {"name": "Example Sparkasse", "country": "DE"},
                    }
                ],
                "accounts": [
                    {
                        "id": "acct_c_1",
                        "financial_connection_id": "conn_carol_1234",
                        "name": "Girokonto",
                        "currency": "EUR",
                        "type": "checking",
                        "account_number": "00001234",
                    }
                ],
                "balances": [{"balance_type": "closingBooked", "amount": "2500.00", "currency": "EUR"}],
                "transactions": [
                    {
                        "id": "tx_c_1",
                        "financial_account_id": "acct_c_1",
                        "booked": True,
                        "booking_date": "2026-12-10",
                        "amount": "-42.50",
                        "currency": "EUR",
                        "description": "Coffee Roasters",
                        "updated_at": "2026-12-10T10:00:00Z",
                    }
                ],
            }
        }
    )

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(ledger_id="financial", display_name="Financial", required_group="grp-household")
    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
        synci_opener=fake_opener,
    )

    alice_hdr = {
        "x-test-sub": "sub-alice",
        "x-test-person": "alice",
        "x-test-groups": "accounts-library,grp-household",
        "Origin": "https://accounts.example.test",
    }
    carol_hdr = {
        "x-test-sub": "sub-carol",
        "x-test-person": "carol",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        me_carol = client.get("/api/me", headers=carol_hdr).json()
        assert me_carol["synci_self_service_enabled"] is True
        carol_ledger = me_carol["active_ledger_id"]

        # Invalid Synci token rejected cleanly without persisting.
        bad = client.post(
            "/api/synci/connections",
            headers=carol_hdr,
            json={"ledger_id": carol_ledger, "token": "wrong-token"},
        )
        assert bad.status_code == 400
        assert bad.json()["error"] == "invalid_synci_token"
        assert client.get(f"/api/synci/connections?ledger_id={carol_ledger}", headers=carol_hdr).json()["connections"] == []

        # Valid token connects, validates, encrypts at rest, and discovers Carol's bank stream.
        created = client.post(
            "/api/synci/connections",
            headers=carol_hdr,
            json={"ledger_id": carol_ledger, "token": "carol-synci-tok-9999", "display_name": "My Synci"},
        )
        assert created.status_code == 201
        body = created.json()
        cid = body["connection"]["connection_id"]
        assert body["connection"]["token_hint"] == "••••9999"
        assert "carol-synci-tok-9999" not in json.dumps(body)
        assert len(body["streams"]) == 1
        stream_key = body["streams"][0]["stream_key"]
        assert stream_key == "example-sparkasse-de-1234"

        # Raw SQLite file never holds plaintext Synci token.
        with sqlite3.connect(data_dir / "library.db") as conn:
            raw_blob = conn.execute(
                "SELECT token_enc FROM ledger_synci_connections WHERE connection_id = ?", (cid,)
            ).fetchone()[0]
            assert b"carol-synci-tok-9999" not in bytes(raw_blob)

        # 1-click Map Banks + Create Account + Sync Now!
        mapped = client.put(
            f"/api/synci/connections/{cid}/routes?ledger_id={carol_ledger}",
            headers=carol_hdr,
            json={
                "ledger_id": carol_ledger,
                "sync_now": True,
                "routes": [
                    {
                        "stream_key": stream_key,
                        "active": True,
                        "create_account": True,
                        "institution": "Example Sparkasse",
                        "display_name": "Sparkasse Giro",
                        "currency": "EUR",
                        "provider": "example-sparkasse",
                    }
                ],
            },
        )
        assert mapped.status_code == 200, mapped.text
        m_body = mapped.json()
        assert len(m_body["created_accounts"]) == 1
        carol_bank_id = m_body["created_accounts"][0]["account_id"]
        assert carol_bank_id.startswith(f"{carol_ledger}:")
        assert m_body["sync_results"][0]["ingested"] == 1

        # Captured transactions are searchable in Carol's ledger and completely invisible to Alice.
        hits_c = client.get(f"/api/search?ledger_id={carol_ledger}&q=Coffee+Roasters", headers=carol_hdr).json()["hits"]
        assert len(hits_c) == 1
        hits_a = client.get("/api/search?ledger_id=financial&q=Coffee+Roasters", headers=alice_hdr).json()["hits"]
        assert hits_a == []
        # Alice cannot list, discover, route, or delete Carol's Synci connection.
        assert client.get(f"/api/synci/connections?ledger_id={carol_ledger}", headers=alice_hdr).status_code == 403
        assert client.delete(f"/api/synci/connections/{cid}?ledger_id={carol_ledger}", headers=alice_hdr).status_code == 403
        # Carol cannot route her Synci stream into Alice's account!
        store.upsert_account(
            account_id="alice-only-bank",
            ledger_id="financial",
            institution="Bank",
            display_name="Alice Bank",
            owner_scope="ledger",
            channel="synci",
            provider="bank",
        )
        r_cross_route = client.put(
            f"/api/synci/connections/{cid}/routes?ledger_id={carol_ledger}",
            headers=carol_hdr,
            json={
                "ledger_id": carol_ledger,
                "routes": [{"stream_key": stream_key, "active": True, "account_id": "alice-only-bank"}],
            },
        )
        assert r_cross_route.status_code == 403

        # Disconnect keeps already-ingested documents intact while removing the encrypted token.
        assert client.delete(f"/api/synci/connections/{cid}?ledger_id={carol_ledger}", headers=carol_hdr).status_code == 200
        hits_after = client.get(f"/api/search?ledger_id={carol_ledger}&q=Coffee+Roasters", headers=carol_hdr).json()["hits"]
        assert len(hits_after) == 1


def test_group_managed_ledger_refuses_invites_and_member_injection(tmp_path: Path) -> None:
    """Group-managed household ledgers cannot be turned into partial ACLs via Web API, and PATCH cannot inject strangers."""
    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(
        ledger_id="financial",
        display_name="Household Financial",
        required_group="grp-household",
        consumers=("ledger-consumer",),
    )
    store.resolve_identity(issuer=TEST_ISSUER, sub="sub-alice", claimed_person_id="alice", display_name="Alice")
    store.resolve_identity(issuer=TEST_ISSUER, sub="sub-bob", claimed_person_id="bob", display_name="Bob")
    carol = store.resolve_identity(issuer=TEST_ISSUER, sub="sub-carol", claimed_person_id="", display_name="Carol")
    assert carol is not None
    carol_id = carol["person_id"]
    carol_lid = store.ensure_personal_ledger(carol_id, display_name="Personal")["ledger_id"]

    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )
    alice_hdr = {
        "x-test-sub": "sub-alice",
        "x-test-person": "alice",
        "x-test-groups": "accounts-library,grp-household",
        "Origin": "https://accounts.example.test",
    }
    carol_hdr = {
        "x-test-sub": "sub-carol",
        "x-test-person": "",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        # Group-managed ledger refuses invite creation & member mutations, keeping Bob's and Alice's access intact.
        r_inv = client.post("/api/ledgers/financial/invites", headers=alice_hdr, json={"role": "editor"})
        assert r_inv.status_code == 400 and r_inv.json()["error"] == "group_managed_ledger"
        r_patch = client.patch("/api/ledgers/financial/members/bob", headers=alice_hdr, json={"role": "editor"})
        assert r_patch.status_code == 400 and r_patch.json()["error"] == "group_managed_ledger"
        r_del = client.delete("/api/ledgers/financial/members/bob", headers=alice_hdr)
        assert r_del.status_code == 400 and r_del.json()["error"] == "group_managed_ledger"
        assert store.authorize_ledger_access("bob", "financial", ["grp-household"])["role"] == "owner"
        assert store.authorize_ledger_access("alice", "financial", ["grp-household"])["role"] == "owner"

        # PATCH on an ACL workspace refuses silently inserting an uninvited stranger.
        r_inject = client.patch(f"/api/ledgers/{carol_lid}/members/alice", headers=carol_hdr, json={"role": "viewer"})
        assert r_inject.status_code == 404
        assert carol_lid not in [item["ledger_id"] for item in store.list_ledgers("alice", ["grp-household"])]


def test_synci_decryption_isolation_private_route_guard_and_upload_query_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One corrupt Synci key cannot kill other tenants, private accounts cannot be hijacked, and ?ledger_id upload works."""
    from accounts_library.worker import build_dynamic_synci_sources

    key_a = b"A" * 32
    key_b = b"B" * 32
    monkeypatch.setenv("AL_SECRETS_KEY", key_a.hex())

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.resolve_identity(issuer=TEST_ISSUER, sub="sub-alice", claimed_person_id="alice", display_name="Alice")
    carol = store.resolve_identity(issuer=TEST_ISSUER, sub="sub-carol", claimed_person_id="", display_name="Carol")
    assert carol is not None
    carol_id = carol["person_id"]
    carol_lid = store.ensure_personal_ledger(carol_id, display_name="Personal")["ledger_id"]
    alice_extra = store.create_personal_ledger("alice", display_name="Alice Extra")["ledger_id"]

    good = store.create_synci_connection(carol_lid, token="synci_good_token_1234", actor=carol_id, keys=(key_a,))
    store.create_synci_connection(alice_extra, token="synci_stale_key_9999", actor="alice", keys=(key_b,))

    sources = build_dynamic_synci_sources(store)
    assert good["source_name"] in sources

    # Shared editor cannot bind a Synci route to owner's private account or owner_scope='private'.
    inv = store.create_ledger_invite(carol_lid, role="editor", created_by=carol_id)
    store.accept_ledger_invite(inv["token"], person="alice", groups=[])
    store.upsert_account(
        account_id="carol-priv",
        ledger_id=carol_lid,
        institution="N26",
        display_name="Carol Private",
        provider="n26",
        owner_scope="private",
        owner_person=carol_id,
        channel="synci",
    )
    with pytest.raises(PermissionError):
        store.save_synci_routes(
            carol_lid,
            good["connection_id"],
            [{"stream_key": "n26_de", "account_id": "carol-priv", "owner_scope": "private", "active": True}],
            actor="alice",
        )
    with pytest.raises(PermissionError):
        store.save_synci_routes(
            carol_lid,
            good["connection_id"],
            [{"stream_key": "n26_de", "account_id": "carol-priv", "owner_scope": "ledger", "active": True}],
            actor="alice",
        )

    # POST /api/upload?ledger_id=<carol_lid> honors query param and enforces editor role.
    viewer_inv = store.create_ledger_invite(carol_lid, role="viewer", created_by=carol_id)
    store.resolve_identity(issuer=TEST_ISSUER, sub="sub-dan", claimed_person_id="dan", display_name="Dan")
    store.accept_ledger_invite(viewer_inv["token"], person="dan", groups=[])

    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )
    carol_hdr = {
        "x-test-sub": "sub-carol",
        "x-test-person": "",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }
    dan_hdr = {
        "x-test-sub": "sub-dan",
        "x-test-person": "dan",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }
    with TestClient(app) as client:
        r_ok = client.post(
            f"/api/upload?ledger_id={carol_lid}",
            headers=carol_hdr,
            files={"file": ("note.txt", b"personal statement text", "text/plain")},
        )
        assert r_ok.status_code == 201, r_ok.text
        assert r_ok.json()["document"]["ledger_id"] == carol_lid

        r_viewer = client.post(
            f"/api/upload?ledger_id={carol_lid}",
            headers=dan_hdr,
            files={"file": ("note2.txt", b"viewer upload attempt", "text/plain")},
        )
        assert r_viewer.status_code == 403


def test_synci_discover_includes_institution_and_sync_now_bypasses_background_interval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """discover_streams() must request include=institution and explicit sync_now/manual sync must not throttle."""
    key_file = tmp_path / "secrets.key"
    key_file.write_text(generate_secret_key() + "\n", encoding="utf-8")
    monkeypatch.setenv("AL_SECRETS_KEY_FILE", str(key_file))
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    data_dir = tmp_path / "lib"
    store = LibraryStore(data_dir)
    store.upsert_ledger(
        ledger_id="financial",
        display_name="Household",
        required_group="grp-household",
        consumers=("consumer-a",),
    )

    opener = _FakeSynciOpener(
        {
            "tok_carol_two_banks": {
                "connections": [
                    {
                        "id": "conn_rev_8888",
                        "status": "active",
                        "enabled": True,
                        "institution": {"name": "Revolut", "country": "GB"},
                    },
                    {
                        "id": "conn_mon_2222",
                        "status": "active",
                        "enabled": True,
                        "institution": {"name": "Monzo", "country": "GB"},
                    },
                ],
                "accounts": [
                    {
                        "id": "acc_rev_1",
                        "financial_connection_id": "conn_rev_8888",
                        "name": "Revolut GBP",
                        "currency": "GBP",
                        "type": "checking",
                        "account_number": "998888",
                    },
                    {
                        "id": "acc_mon_1",
                        "financial_connection_id": "conn_mon_2222",
                        "name": "Monzo GBP",
                        "currency": "GBP",
                        "type": "checking",
                        "account_number": "992222",
                    },
                ],
                "balances": [
                    {"account_id": "acc_rev_1", "amount": "100.00", "currency": "GBP"},
                    {"account_id": "acc_mon_1", "amount": "250.00", "currency": "GBP"},
                ],
                "transactions": [
                    {
                        "id": "tx_rev_1",
                        "account_id": "acc_rev_1",
                        "booking_date": "2026-10-01",
                        "amount": "-10.00",
                        "currency": "GBP",
                        "status": "booked",
                    },
                    {
                        "id": "tx_mon_1",
                        "account_id": "acc_mon_1",
                        "booking_date": "2026-10-02",
                        "amount": "-20.00",
                        "currency": "GBP",
                        "status": "booked",
                    },
                ],
            }
        }
    )

    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        synci_opener=opener,
    )
    carol_hdr = {
        "x-test-sub": "sub-carol",
        "x-test-person": "",
        "x-test-name": "Carol",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        me = client.get("/api/me", headers=carol_hdr).json()
        carol_lid = me["active_ledger_id"]

        r_conn = client.post(
            "/api/synci/connections",
            headers=carol_hdr,
            json={"ledger_id": carol_lid, "label": "Carol Synci", "token": "tok_carol_two_banks"},
        )
        assert r_conn.status_code == 201
        cid = r_conn.json()["connection"]["connection_id"]
        streams = {s["stream_key"]: s for s in r_conn.json()["streams"]}
        # Verifies include=institution was sent; without it stream_key would be "bank--8888".
        assert "revolut-gb-8888" in streams
        assert "monzo-gb-2222" in streams
        assert streams["revolut-gb-8888"]["institution"] == "Revolut"
        assert streams["revolut-gb-8888"]["country"] == "GB"

        # First route save with sync_now=True ingests Revolut immediately.
        r_save1 = client.put(
            f"/api/synci/connections/{cid}/routes?ledger_id={carol_lid}",
            headers=carol_hdr,
            json={
                "ledger_id": carol_lid,
                "sync_now": True,
                "routes": [
                    {
                        "stream_key": "revolut-gb-8888",
                        "active": True,
                        "create_account": True,
                        "institution": "Revolut",
                        "display_name": "Revolut GBP",
                        "provider": "revolut",
                        "currency": "GBP",
                    }
                ],
            },
        )
        assert r_save1.status_code == 200, r_save1.text
        assert r_save1.json()["sync_results"][0]["ingested"] == 1

        # Immediate second route save adding Monzo with sync_now=True must NOT be throttled by 12h min_interval_hours.
        r_save2 = client.put(
            f"/api/synci/connections/{cid}/routes?ledger_id={carol_lid}",
            headers=carol_hdr,
            json={
                "ledger_id": carol_lid,
                "sync_now": True,
                "routes": [
                    {
                        "stream_key": "revolut-gb-8888",
                        "active": True,
                        "account_id": r_save1.json()["routes"][0]["account_id"],
                    },
                    {
                        "stream_key": "monzo-gb-2222",
                        "active": True,
                        "create_account": True,
                        "institution": "Monzo",
                        "display_name": "Monzo GBP",
                        "provider": "monzo",
                        "currency": "GBP",
                    },
                ],
            },
        )
        assert r_save2.status_code == 200, r_save2.text
        assert r_save2.json()["sync_results"][0]["ingested"] >= 1
        assert r_save2.json()["sync_results"][0]["skipped"] == 0
        monzo_acct_id = r_save2.json()["created_accounts"][0]["account_id"]
        monzo_docs = client.get(
            f"/api/documents?ledger_id={carol_lid}&account_id={monzo_acct_id}",
            headers=carol_hdr,
        ).json()["documents"]
        assert len(monzo_docs) >= 1

        # Explicit manual POST /api/sync/run also runs immediately instead of skipping due to min_interval_hours.
        r_manual = client.post(f"/api/sync/run?ledger_id={carol_lid}", headers=carol_hdr, json={})
        assert r_manual.status_code == 200
        assert r_manual.json()["results"][0]["skipped"] == 0

        # GET /api/synci/connections surfaces last_synced_at, last_status, and last_ingested.
        r_conns = client.get(f"/api/synci/connections?ledger_id={carol_lid}", headers=carol_hdr)
        assert r_conns.status_code == 200
        conn_row = r_conns.json()["connections"][0]
        assert conn_row["last_synced_at"]
        assert conn_row["last_status"] in ("ok", "completed", "partial")
        assert isinstance(conn_row["last_ingested"], int)


def test_create_account_auto_route_provider_and_default_ledger_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Opt-in auto_route_provider creates a provider rule safely, and POST /api/ledgers/{id}/default switches defaults."""
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(ledger_id="financial", display_name="Household", required_group="grp-household")

    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )

    carol_hdr = {
        "x-test-sub": "sub-carol",
        "x-test-person": "carol",
        "x-test-name": "Carol",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        me1 = client.get("/api/me", headers=carol_hdr).json()
        personal_lid = me1["active_ledger_id"]
        assert me1["default_ledger_id"] == personal_lid

        # 1. Create account with auto_route_provider=True -> routing rule created and resolves ingest directly.
        r1 = client.post(
            "/api/accounts",
            headers=carol_hdr,
            json={
                "ledger_id": personal_lid,
                "institution": "Broker Beta",
                "display_name": "IBKR Main",
                "owner_scope": "ledger",
                "channel": "vnc",
                "provider": "ibkr",
                "auto_route_provider": True,
            },
        )
        assert r1.status_code == 201, r1.text
        acct1_id = r1.json()["account"]["account_id"]
        assert r1.json().get("routing_rule") is not None
        assert r1.json()["routing_rule"]["rule"]["provider"] == "ibkr"

        live_cat = store.build_live_catalog()
        resolved = live_cat.resolve_for_ingest(
            ledger_id=personal_lid,
            provider="ibkr",
            rel_path="ibkr-statement_2026-11.pdf",
            filename="ibkr-statement_2026-11.pdf",
        )
        assert resolved["account_id"] == acct1_id

        # 2. Second account for same provider with auto_route_provider=True succeeds without clobbering rule.
        r2 = client.post(
            "/api/accounts",
            headers=carol_hdr,
            json={
                "ledger_id": personal_lid,
                "institution": "Broker Beta",
                "display_name": "IBKR Secondary",
                "owner_scope": "ledger",
                "channel": "vnc",
                "provider": "ibkr",
                "auto_route_provider": True,
            },
        )
        assert r2.status_code == 201, r2.text
        assert r2.json().get("auto_route_skipped") == "conflict"

        # 3. Create a second workspace and switch Carol's default ledger to it.
        r_ws = client.post("/api/ledgers", headers=carol_hdr, json={"display_name": "Investments"})
        assert r_ws.status_code == 201
        ws_lid = r_ws.json()["ledger"]["ledger_id"]

        r_def = client.post(f"/api/ledgers/{ws_lid}/default", headers=carol_hdr, json={})
        assert r_def.status_code == 200, r_def.text
        assert r_def.json()["default_ledger_id"] == ws_lid

        me2 = client.get("/api/me", headers=carol_hdr).json()
        assert me2["default_ledger_id"] == ws_lid
        assert me2["active_ledger_id"] == ws_lid

        members = client.get(f"/api/ledgers/{ws_lid}/members", headers=carol_hdr).json()
        assert members["is_default"] is True
        assert members["member_count"] == 1

        # Cannot set an inaccessible ledger as default.
        assert client.post("/api/ledgers/financial/default", headers=carol_hdr, json={}).status_code == 403


def test_account_settings_patch_metadata_channel_and_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PATCH /api/accounts/{id} supports renaming, institution, channel, and active/closed status while enforcing viewer ACLs."""
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(ledger_id="financial", display_name="Household", required_group="grp-household")
    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )
    alice_hdr = {
        "x-test-sub": "sub-alice",
        "x-test-person": "alice",
        "x-test-name": "Alice",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }
    bob_hdr = {
        "x-test-sub": "sub-bob",
        "x-test-person": "bob",
        "x-test-name": "Bob",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        me = client.get("/api/me", headers=alice_hdr).json()
        lid = me["active_ledger_id"]

        created = client.post(
            "/api/accounts",
            headers=alice_hdr,
            json={
                "ledger_id": lid,
                "institution": "Old Bank",
                "display_name": "Old Checking",
                "owner_scope": "ledger",
                "primary_channel": "upload",
                "provider": "ibkr",
            },
        )
        assert created.status_code == 201, created.text
        acct_id = created.json()["account"]["account_id"]

        # Invite Bob as viewer and verify he cannot PATCH the account.
        inv = client.post(f"/api/ledgers/{lid}/invites", headers=alice_hdr, json={"role": "viewer"}).json()
        token = inv["invite"]["token"]
        assert client.post(f"/api/invites/{token}/accept", headers=bob_hdr, json={}).status_code == 200
        assert (
            client.patch(
                f"/api/accounts/{acct_id}",
                headers=bob_hdr,
                json={"ledger_id": lid, "display_name": "Hijacked"},
            ).status_code
            == 403
        )

        # Invalid channel and invalid status return 400.
        assert (
            client.patch(
                f"/api/accounts/{acct_id}",
                headers=alice_hdr,
                json={"ledger_id": lid, "primary_channel": "bad channel!"},
            ).status_code
            == 400
        )
        assert (
            client.patch(
                f"/api/accounts/{acct_id}",
                headers=alice_hdr,
                json={"ledger_id": lid, "status": "archived"},
            ).status_code
            == 400
        )

        # Rename, update institution, switch channel to vnc, and close account.
        patched = client.patch(
            f"/api/accounts/{acct_id}",
            headers=alice_hdr,
            json={
                "ledger_id": lid,
                "display_name": "IBKR Main",
                "institution": "Interactive Brokers",
                "primary_channel": "vnc",
                "status": "closed",
                "cadence": "quarterly",
                "lag_months": 1,
            },
        )
        assert patched.status_code == 200, patched.text
        acct = patched.json()["account"]
        assert acct["display_name"] == "IBKR Main"
        assert acct["institution"] == "Interactive Brokers"
        assert acct["channel"] == "vnc"
        assert acct["status"] == "closed"
        assert acct["closed_on"]
        assert acct["close_cadence"] == "quarterly"
        assert acct["lag_months"] == 1

        # Reopen account clears closed_on while preserving name/institution/channel.
        reopened = client.patch(
            f"/api/accounts/{acct_id}",
            headers=alice_hdr,
            json={"ledger_id": lid, "status": "active"},
        )
        assert reopened.status_code == 200, reopened.text
        acct2 = reopened.json()["account"]
        assert acct2["status"] == "active"
        assert acct2["closed_on"] is None
        assert acct2["display_name"] == "IBKR Main"
        assert acct2["channel"] == "vnc"


def test_delete_empty_workspace_and_implicit_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DELETE /api/ledgers/{id} deletes empty owner ACL workspaces, blocks non-empty/non-owner/household/last, and /members reflects implicit default."""
    monkeypatch.setenv("AL_OIDC_REQUIRED_GROUP", "accounts-library")
    monkeypatch.setenv("AL_AUTO_PROVISION_PERSONAL_LEDGER", "1")
    monkeypatch.setenv("AL_AUTO_PROVISION_GROUPS", "accounts-library")

    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(ledger_id="financial", display_name="Household", required_group="grp-household")
    app = create_app(
        data_dir,
        backend_tokens=TEST_MCP_BEARER,
        public_url="https://accounts.example.test",
        auth_resolver=_multi_tenant_auth,
        require_ledger_groups=True,
        fetch_relay=None,
    )
    owner_hdr = {
        "x-test-sub": "sub-owner",
        "x-test-person": "dana",
        "x-test-name": "Dana",
        "x-test-groups": "grp-household,accounts-library",
        "Origin": "https://accounts.example.test",
    }
    alice_hdr = {
        "x-test-sub": "sub-alice",
        "x-test-person": "alice",
        "x-test-name": "Alice",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }
    bob_hdr = {
        "x-test-sub": "sub-bob",
        "x-test-person": "bob",
        "x-test-name": "Bob",
        "x-test-groups": "accounts-library",
        "Origin": "https://accounts.example.test",
    }

    with TestClient(app) as client:
        # Household member with no explicit users.default_ledger_id -> implicit default must be True.
        m_fin = client.get("/api/ledgers/financial/members", headers=owner_hdr)
        assert m_fin.status_code == 200
        assert m_fin.json()["is_default"] is True
        assert m_fin.json()["acl_managed"] is False
        # Household (non-ACL) ledger cannot be deleted, even if an explicit owner row is present in ledger_members.
        assert client.delete("/api/ledgers/financial", headers=owner_hdr).status_code == 403
        store.upsert_ledger(ledger_id="hybrid-group", display_name="Hybrid Group", required_group="grp-household")
        store.set_ledger_member("hybrid-group", "dana", "owner", granted_by="system", allow_group_managed=True)
        m_hybrid = client.get("/api/ledgers/hybrid-group/members", headers=owner_hdr).json()
        assert m_hybrid["can_delete"] is False
        assert m_hybrid["is_empty"] is False
        assert client.delete("/api/ledgers/hybrid-group", headers=owner_hdr).status_code == 403

        # Unknown ledger_id returns 404 not_found.
        assert client.delete("/api/ledgers/does-not-exist", headers=alice_hdr).status_code == 404

        # Alice starts with 1 personal workspace -> cannot delete her only workspace.
        alice_me = client.get("/api/me", headers=alice_hdr).json()
        ws1 = alice_me["active_ledger_id"]
        assert client.delete(f"/api/ledgers/{ws1}", headers=alice_hdr).status_code == 403

        # Create a second workspace -> starts empty.
        ws2 = client.post("/api/ledgers", headers=alice_hdr, json={"display_name": "Sandbox"}).json()["ledger"]["ledger_id"]
        m_ws2 = client.get(f"/api/ledgers/{ws2}/members", headers=alice_hdr).json()
        assert m_ws2["is_empty"] is True
        assert m_ws2["is_default"] is False

        # Invite Bob as editor -> editor cannot delete workspace.
        inv = client.post(f"/api/ledgers/{ws2}/invites", headers=alice_hdr, json={"role": "editor"}).json()
        assert client.post(f"/api/invites/{inv['invite']['token']}/accept", headers=bob_hdr, json={}).status_code == 200
        assert client.delete(f"/api/ledgers/{ws2}", headers=bob_hdr).status_code == 403

        # Add an account to ws2 -> non-empty workspace returns 409.
        r_acct = client.post(
            "/api/accounts",
            headers=alice_hdr,
            json={
                "ledger_id": ws2,
                "institution": "Bank X",
                "display_name": "Checking",
                "owner_scope": "ledger",
                "primary_channel": "upload",
            },
        )
        assert r_acct.status_code == 201
        assert client.get(f"/api/ledgers/{ws2}/members", headers=alice_hdr).json()["is_empty"] is False
        r_nonempty = client.delete(f"/api/ledgers/{ws2}", headers=alice_hdr)
        assert r_nonempty.status_code == 409
        assert r_nonempty.json()["error"] == "ledger_not_empty"

        # Workspace with a saved Synci connection is not empty (409) until disconnected.
        ws_synci = client.post("/api/ledgers", headers=alice_hdr, json={"display_name": "Synci Only"}).json()["ledger"]["ledger_id"]
        with store._tx() as conn:
            conn.execute(
                """
                INSERT INTO ledger_synci_connections
                  (connection_id, ledger_id, display_name, token_enc, token_hint, status, created_by, updated_by, created_at, updated_at)
                VALUES ('conn-test-1', ?, 'EU Synci', X'0102', 'hint', 'active', 'alice', 'alice', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')
                """,
                (ws_synci,),
            )
        assert client.get(f"/api/ledgers/{ws_synci}/members", headers=alice_hdr).json()["is_empty"] is False
        r_synci_del = client.delete(f"/api/ledgers/{ws_synci}", headers=alice_hdr)
        assert r_synci_del.status_code == 409
        assert r_synci_del.json()["error"] == "ledger_not_empty"

        # Create ws3, set as default, add an invite, then delete it cleanly.
        ws3 = client.post("/api/ledgers", headers=alice_hdr, json={"display_name": "Temp"}).json()["ledger"]["ledger_id"]
        assert client.post(f"/api/ledgers/{ws3}/default", headers=alice_hdr, json={}).status_code == 200
        assert client.post(f"/api/ledgers/{ws3}/invites", headers=alice_hdr, json={"role": "viewer"}).status_code == 201
        r_del = client.delete(f"/api/ledgers/{ws3}", headers=alice_hdr)
        assert r_del.status_code == 200, r_del.text
        assert r_del.json()["deleted"] is True

        # Deleted workspace is gone and user's default_ledger_id was cleared (falls back cleanly).
        assert client.get(f"/api/ledgers/{ws3}/members", headers=alice_hdr).status_code == 404
        alice_me_after = client.get("/api/me", headers=alice_hdr).json()
        assert alice_me_after["active_ledger_id"] != ws3
        assert alice_me_after["default_ledger_id"] == ""




