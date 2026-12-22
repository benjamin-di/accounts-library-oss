"""MCP write tools and shared library_service tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client as FastMCPClient
from fastmcp.exceptions import ToolError
from starlette.testclient import TestClient

from accounts_library.cli import create_app
from accounts_library.library_service import MAX_UPLOAD_BYTES
from accounts_library.mcp_server import build_mcp_server
from accounts_library.store import LibraryStore

TEST_BEARER = "t" * 48


def _payload(res: Any) -> dict[str, Any]:
    return json.loads(res.content[0].text)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _mcp_http_call(
    client: TestClient,
    *,
    actor: str,
    groups: str | None,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, Any]:
    headers = {
        "Authorization": f"Bearer {TEST_BEARER}",
        "X-AL-Actor": actor,
        "Accept": "application/json, text/event-stream",
    }
    if groups is not None:
        headers["X-AL-Groups"] = groups
    init_resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        },
        headers=headers,
        follow_redirects=False,
    )
    assert init_resp.status_code == 200, init_resp.text
    session_id = init_resp.headers.get("mcp-session-id")
    if session_id:
        headers["mcp-session-id"] = session_id

    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers=headers,
        follow_redirects=False,
    )
    assert resp.status_code == 200, resp.text
    # FastMCP streamable HTTP may respond as JSON or SSE `data: {...}`
    body_text = resp.text.strip()
    if body_text.startswith("event:") or "\ndata:" in body_text or body_text.startswith("data:"):
        data_lines = [line[5:].strip() for line in body_text.splitlines() if line.startswith("data:")]
        rpc = json.loads(data_lines[-1])
    else:
        rpc = resp.json()
    result = rpc["result"]
    is_error = bool(result.get("isError"))
    text = result["content"][0]["text"]
    if is_error:
        return True, text
    return False, json.loads(text)


def _setup_store(tmp_path: Path) -> LibraryStore:
    store = LibraryStore(tmp_path / "data")
    store.upsert_ledger(
        ledger_id="financial",
        display_name="Household Financial",
        required_group="grp-financial",
    )
    store.upsert_ledger(
        ledger_id="business",
        display_name="Business Ops",
        required_group="grp-business",
    )
    return store


@pytest.mark.asyncio
async def test_annotations_and_instructions(tmp_path: Path) -> None:
    store = _setup_store(tmp_path)
    mcp = build_mcp_server(store, require_ledger_groups=False, stdio_actor="alice")
    assert "Read-only" not in (mcp.instructions or "")

    async with FastMCPClient(mcp) as client:
        tools = {t.name: t for t in await client.list_tools()}

    assert tools["library_list_ledgers"].annotations.read_only_hint is True
    assert tools["library_list_ledgers"].annotations.destructive_hint is False
    assert tools["library_list_ledgers"].annotations.open_world_hint is False

    write_tools = (
        "library_create_account",
        "library_update_account",
        "library_add_document",
        "library_update_document",
        "library_trash_document",
        "library_restore_document",
    )
    for name in write_tools:
        ann = tools[name].annotations
        assert ann is not None, name
        assert ann.read_only_hint is False, name
        assert ann.destructive_hint is False, name
        assert ann.open_world_hint is False, name
        assert ann.idempotent_hint is True, name


def test_http_gateway_headers_ledger_errors_and_list_ledgers(tmp_path: Path) -> None:
    """(a) Unknown/forbidden ledger and missing groups header refuse with identical message;
    (i) library_list_ledgers hides ledgers whose group caller lacks and omits required_group."""
    data_dir = tmp_path / "data"
    store = LibraryStore(data_dir)
    store.upsert_ledger(
        ledger_id="financial",
        display_name="Household Financial",
        required_group="grp-financial",
    )
    store.upsert_ledger(
        ledger_id="business",
        display_name="Business Ops",
        required_group="grp-business",
    )
    app = create_app(
        data_dir,
        backend_tokens=TEST_BEARER,
        require_ledger_groups=True,
    )
    with TestClient(app) as client:
        # Caller with only grp-financial sees only financial ledger and never sees required_group.
        is_err, res = _mcp_http_call(
            client,
            actor="alice",
            groups="grp-financial",
            tool_name="library_list_ledgers",
            arguments={},
        )
        assert not is_err
        assert [row["ledger_id"] for row in res["ledgers"]] == ["financial"]
        for row in res["ledgers"]:
            assert "required_group" not in row
            assert "grp-financial" not in json.dumps(row)

        # Caller with missing groups header sees no group-protected ledgers.
        is_err, res_none = _mcp_http_call(
            client,
            actor="alice",
            groups=None,
            tool_name="library_list_ledgers",
            arguments={},
        )
        assert not is_err
        assert res_none["ledgers"] == []

        # Unknown ledger, forbidden ledger, and missing groups header all fail with identical message.
        err_unknown_flag, err_unknown = _mcp_http_call(
            client,
            actor="alice",
            groups="grp-financial",
            tool_name="library_create_account",
            arguments={
                "ledger_id": "nonexistent-ledger",
                "institution": "Example Bank",
                "display_name": "Checking",
            },
        )
        err_forbidden_flag, err_forbidden = _mcp_http_call(
            client,
            actor="alice",
            groups="grp-financial",
            tool_name="library_create_account",
            arguments={
                "ledger_id": "business",
                "institution": "Example Bank",
                "display_name": "Checking",
            },
        )
        err_missing_groups_flag, err_missing_groups = _mcp_http_call(
            client,
            actor="alice",
            groups=None,
            tool_name="library_create_account",
            arguments={
                "ledger_id": "financial",
                "institution": "Example Bank",
                "display_name": "Checking",
            },
        )
        assert err_unknown_flag and err_forbidden_flag and err_missing_groups_flag
        assert err_unknown == err_forbidden == err_missing_groups
        assert "grp-business" not in err_forbidden
        assert "grp-financial" not in err_missing_groups


@pytest.mark.asyncio
async def test_private_account_isolation_across_all_write_tools(tmp_path: Path) -> None:
    """(b) Another person's private account cannot be written or discovered via create/update/add/trash/restore."""
    store = _setup_store(tmp_path)
    store.upsert_account(
        account_id="bob-secret-acct",
        ledger_id="financial",
        institution="Example Bank",
        display_name="Bob Private Savings",
        owner_scope="private",
        owner_person="bob",
        created_by="bob",
        channel="upload",
        provider="upload",
    )
    bob_doc, _ = store.ingest_bytes(
        b"Date,Amount\n2026-10-01,99.00\n",
        filename="bob-private.csv",
        account_id="bob-secret-acct",
        owner_scope="private",
        uploaded_by="bob",
        provider="upload",
        channel="upload",
        ledger_id="financial",
    )

    mcp_alice = build_mcp_server(
        store,
        require_ledger_groups=True,
        stdio_actor="alice",
        stdio_groups=("grp-financial",),
    )
    mcp_bob = build_mcp_server(
        store,
        require_ledger_groups=True,
        stdio_actor="bob",
        stdio_groups=("grp-financial",),
    )

    async with FastMCPClient(mcp_alice) as alice:
        # create_account colliding with Bob's private account fails generically without revealing existence
        with pytest.raises(ToolError) as exc_create:
            await alice.call_tool(
                "library_create_account",
                {
                    "ledger_id": "financial",
                    "account_id": "bob-secret-acct",
                    "institution": "Example Bank",
                    "display_name": "Attempted Clobber",
                },
            )
        assert "bob" not in str(exc_create.value).lower()
        assert "exists" not in str(exc_create.value).lower()
        assert store.get_account_row("bob-secret-acct")["display_name"] == "Bob Private Savings"

        # update_account: same error for Bob's private account as for nonexistent account
        with pytest.raises(ToolError) as exc_upd_priv:
            await alice.call_tool(
                "library_update_account",
                {"account_id": "bob-secret-acct", "ledger_id": "financial", "display_name": "Hacked"},
            )
        with pytest.raises(ToolError) as exc_upd_missing:
            await alice.call_tool(
                "library_update_account",
                {"account_id": "no-such-account", "ledger_id": "financial", "display_name": "Hacked"},
            )
        assert str(exc_upd_priv.value) == str(exc_upd_missing.value)

        # add_document: same error for Bob's private account as for nonexistent account
        with pytest.raises(ToolError) as exc_add_priv:
            await alice.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": "bob-secret-acct",
                    "filename": "probe.txt",
                    "content_base64": _b64(b"probe"),
                },
            )
        with pytest.raises(ToolError) as exc_add_missing:
            await alice.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": "no-such-account",
                    "filename": "probe.txt",
                    "content_base64": _b64(b"probe"),
                },
            )
        assert str(exc_add_priv.value) == str(exc_add_missing.value)

        # trash_document: same error for Bob's private document as for nonexistent document
        with pytest.raises(ToolError) as exc_trash_priv:
            await alice.call_tool(
                "library_trash_document",
                {"document_id": bob_doc.document_id, "ledger_id": "financial"},
            )
        with pytest.raises(ToolError) as exc_trash_missing:
            await alice.call_tool(
                "library_trash_document",
                {"document_id": "doc_nonexistent", "ledger_id": "financial"},
            )
        assert str(exc_trash_priv.value) == str(exc_trash_missing.value)

    # Bob trashes his own doc; Alice still cannot restore or discover it
    async with FastMCPClient(mcp_bob) as bob:
        trashed = _payload(
            await bob.call_tool(
                "library_trash_document",
                {"document_id": bob_doc.document_id, "ledger_id": "financial"},
            )
        )
        assert trashed == {"document_id": bob_doc.document_id, "trashed": True}

    async with FastMCPClient(mcp_alice) as alice:
        with pytest.raises(ToolError) as exc_rest_priv:
            await alice.call_tool(
                "library_restore_document",
                {"document_id": bob_doc.document_id, "ledger_id": "financial"},
            )
        with pytest.raises(ToolError) as exc_rest_missing:
            await alice.call_tool(
                "library_restore_document",
                {"document_id": "doc_nonexistent", "ledger_id": "financial"},
            )
        assert str(exc_rest_priv.value) == str(exc_rest_missing.value)


@pytest.mark.asyncio
async def test_restricted_scope_and_provenance_escalation_refused(tmp_path: Path) -> None:
    """(c) Restricted scope is refused and provenance cannot escalate channel or ledger."""
    store = _setup_store(tmp_path)
    store.upsert_account(
        account_id="shared-checking",
        ledger_id="financial",
        institution="Example Bank",
        display_name="Shared Checking",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
    )
    mcp = build_mcp_server(
        store,
        require_ledger_groups=True,
        stdio_actor="alice",
        stdio_groups=("grp-financial",),
    )

    async with FastMCPClient(mcp) as client:
        with pytest.raises(ToolError, match="forbidden_scope"):
            await client.call_tool(
                "library_create_account",
                {
                    "ledger_id": "financial",
                    "institution": "Example Bank",
                    "display_name": "Restricted Acct",
                    "owner_scope": "restricted",
                },
            )

        # Scope-steering provenance keys are dropped, never honoured: the document keeps the account's scope.
        for idx, bad_prov in enumerate((
            {"owner": "restricted"},
            {"owner_scope": "restricted"},
            {"meta": {"owner": "restricted"}},
            {"meta": {"owner_scope": "restricted"}},
        )):
            filed = _payload(
                await client.call_tool(
                    "library_add_document",
                    {
                        "ledger_id": "financial",
                        "account_id": "shared-checking",
                        "filename": f"note-{idx}.txt",
                        "content_base64": _b64(f"hello {idx}".encode()),
                        "provenance": bad_prov,
                    },
                )
            )
            assert filed["document"]["owner_scope"] == "ledger"
            assert filed["document"]["account_id"] == "shared-checking"

        # Provenance trying to select a runner/bridge channel or another ledger is neutralized.
        added = _payload(
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": "shared-checking",
                    "filename": "statement_2026-10.txt",
                    "content_base64": _b64(b"Balance 100.00 USD"),
                    "provenance": {
                        "source": "assistant",
                        "via": "email",
                        "provider": "some-runner-provider",
                        "runner": "laptop",
                        "channel": "push",
                        "ledger_id": "business",
                    },
                },
            )
        )
        assert added["created"] is True
        assert added["placement"] == "account"
        assert added["document"]["channel"] == "upload"
        assert added["document"]["ledger_id"] == "financial"


@pytest.mark.asyncio
async def test_web_and_mcp_create_account_produce_identical_rows(tmp_path: Path) -> None:
    """(d) Web create and MCP create with identical inputs produce identical SQLite account rows."""
    web_dir = tmp_path / "web"
    mcp_dir = tmp_path / "mcp"

    web_app = create_app(web_dir, auth_mode="single-user", local_user="alice")
    mcp_store = LibraryStore(mcp_dir)
    mcp_server = build_mcp_server(mcp_store, require_ledger_groups=False, stdio_actor="alice")

    inputs = {
        "ledger_id": "financial",
        "institution": "Example Credit",
        "display_name": "Everyday Card",
        "account_class": "credit_card",
        "currency": "usd",
        "owner_scope": "ledger",
        "provider": "upload",
        "cadence": "monthly",
        "lag_months": 1,
        "primary_channel": "upload",
    }

    with TestClient(web_app) as web_client:
        r = web_client.post("/api/accounts", json=inputs)
        assert r.status_code == 201, r.text
        web_acct_id = r.json()["account"]["account_id"]

    async with FastMCPClient(mcp_server) as mcp_client:
        mcp_res = _payload(await mcp_client.call_tool("library_create_account", inputs))
        assert mcp_res["created"] is True
        mcp_acct_id = mcp_res["account"]["account_id"]

        # Second call is idempotent: returns existing account unmodified with created=False.
        mcp_res2 = _payload(await mcp_client.call_tool("library_create_account", inputs))
        assert mcp_res2["created"] is False
        assert mcp_res2["account"]["account_id"] == mcp_acct_id

    assert web_acct_id == mcp_acct_id
    web_row = LibraryStore(web_dir).get_account_row(web_acct_id)
    mcp_row = mcp_store.get_account_row(mcp_acct_id)
    assert web_row is not None and mcp_row is not None
    web_row.pop("updated_at", None)
    mcp_row.pop("updated_at", None)
    assert web_row == mcp_row


@pytest.mark.asyncio
async def test_add_document_dedup_triage_validation_and_trash_restore(tmp_path: Path) -> None:
    """(e) CAS dedup; (f) omitted account_id -> triage; (g) invalid/oversize base64; (h) trash/restore round-trip."""
    store = _setup_store(tmp_path)
    mcp = build_mcp_server(
        store,
        require_ledger_groups=True,
        stdio_actor="alice",
        stdio_groups=("grp-financial",),
    )

    async with FastMCPClient(mcp) as client:
        acct = _payload(
            await client.call_tool(
                "library_create_account",
                {
                    "ledger_id": "financial",
                    "institution": "Example Bank",
                    "display_name": "Main Checking",
                    "owner_scope": "private",
                },
            )
        )
        assert acct["created"] is True
        acct_id = acct["account"]["account_id"]

        # Update account metadata and archive/reopen via status ('closed' <-> 'active').
        updated = _payload(
            await client.call_tool(
                "library_update_account",
                {
                    "account_id": acct_id,
                    "ledger_id": "financial",
                    "display_name": "Main Checking Renamed",
                    "status": "closed",
                },
            )
        )
        assert updated["account"]["display_name"] == "Main Checking Renamed"
        assert updated["account"]["status"] == "closed"

        reopened = _payload(
            await client.call_tool(
                "library_update_account",
                {"account_id": acct_id, "ledger_id": "financial", "status": "active"},
            )
        )
        assert reopened["account"]["status"] == "active"

        with pytest.raises(ToolError, match="Invalid status"):
            await client.call_tool(
                "library_update_account",
                {"account_id": acct_id, "ledger_id": "financial", "status": "archived"},
            )

        # (e) Add document twice with identical bytes -> one document, second created=False.
        body = b"Date,Description,Amount\n2026-10-31,Salary,4200.00\n"
        first = _payload(
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": acct_id,
                    "filename": "statement_2026-10.csv",
                    "content_base64": _b64(body),
                    "title": "October Statement",
                    "period": "2026-10",
                },
            )
        )
        assert first["created"] is True
        assert first["placement"] == "account"
        assert first["document"]["account_id"] == acct_id
        assert first["document"]["owner_scope"] == "private"

        second = _payload(
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": acct_id,
                    "filename": "statement_2026-10-copy.csv",
                    "content_base64": _b64(body),
                },
            )
        )
        assert second["created"] is False
        assert second["placement"] == "account"
        assert second["document"]["document_id"] == first["document"]["document_id"]

        # (f) Omitting account_id routes to triage placement.
        triaged = _payload(
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "filename": "mystery_receipt.txt",
                    "content_base64": _b64(b"Receipt #12345"),
                },
            )
        )
        assert triaged["created"] is True
        assert triaged["placement"] == "triage"
        assert triaged["document"]["account_id"].startswith("unmapped:")

        # The uploader can undo a triage filing: soft discard, same rule as the web DELETE.
        triaged_id = triaged["document"]["document_id"]
        discarded = _payload(
            await client.call_tool("library_trash_document", {"document_id": triaged_id, "ledger_id": "financial"})
        )
        assert discarded == {"document_id": triaged_id, "trashed": True, "discarded": True}
        assert store.get_document("alice", triaged_id, ledger_id="financial") is None

        # (g) Invalid, empty, and oversize base64 are rejected.
        for bad_b64 in ("", "   ", "not-valid-base64!!!"):
            with pytest.raises(ToolError):
                await client.call_tool(
                    "library_add_document",
                    {
                        "ledger_id": "financial",
                        "account_id": acct_id,
                        "filename": "bad.txt",
                        "content_base64": bad_b64,
                    },
                )
        oversize_b64 = "A" * ((((MAX_UPLOAD_BYTES + 1) + 2) // 3) * 4)
        with pytest.raises(ToolError, match="maximum size"):
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": acct_id,
                    "filename": "huge.bin",
                    "content_base64": oversize_b64,
                },
            )

        # (h) Trash then restore round-trip (including idempotent repeat calls).
        doc_id = first["document"]["document_id"]
        t1 = _payload(
            await client.call_tool("library_trash_document", {"document_id": doc_id, "ledger_id": "financial"})
        )
        assert t1 == {"document_id": doc_id, "trashed": True}
        assert store.get_document("alice", doc_id, ledger_id="financial") is None

        # Trashing an already-trashed document is idempotent.
        t2 = _payload(
            await client.call_tool("library_trash_document", {"document_id": doc_id, "ledger_id": "financial"})
        )
        assert t2 == {"document_id": doc_id, "trashed": True}

        r1 = _payload(
            await client.call_tool("library_restore_document", {"document_id": doc_id, "ledger_id": "financial"})
        )
        assert r1 == {"document_id": doc_id, "trashed": False}
        assert store.get_document("alice", doc_id, ledger_id="financial") is not None

        # Restoring an already-active document is idempotent.
        r2 = _payload(
            await client.call_tool("library_restore_document", {"document_id": doc_id, "ledger_id": "financial"})
        )
        assert r2 == {"document_id": doc_id, "trashed": False}


@pytest.mark.asyncio
async def test_private_create_never_returns_a_shared_account_with_the_same_id(tmp_path: Path) -> None:
    """Review P1: an idempotent private create must not hand back a household-visible account."""
    store = _setup_store(tmp_path)
    mcp = build_mcp_server(store, require_ledger_groups=True, stdio_actor="alice", stdio_groups=("grp-financial",))
    async with FastMCPClient(mcp) as client:
        shared = _payload(
            await client.call_tool(
                "library_create_account",
                {"ledger_id": "financial", "institution": "Example Bank", "display_name": "Savings"},
            )
        )
        assert shared["created"] is True and shared["account"]["owner_scope"] == "ledger"
        with pytest.raises(ToolError, match="cannot be created"):
            await client.call_tool(
                "library_create_account",
                {
                    "ledger_id": "financial",
                    "institution": "Example Bank",
                    "display_name": "Savings",
                    "owner_scope": "private",
                },
            )
        again = _payload(
            await client.call_tool(
                "library_create_account",
                {"ledger_id": "financial", "institution": "Example Bank", "display_name": "Savings"},
            )
        )
        assert again["created"] is False
        assert again["account"]["account_id"] == shared["account"]["account_id"]


@pytest.mark.asyncio
async def test_add_document_routing_cannot_be_steered_into_private_or_restricted_accounts(tmp_path: Path) -> None:
    """Review P1: provenance cannot pick an account, and a restricted rule match goes to triage silently."""
    store = _setup_store(tmp_path)
    store.upsert_account(
        account_id="bob-private",
        ledger_id="financial",
        institution="Example Bank",
        display_name="Bob Private",
        owner_scope="private",
        owner_person="bob",
        created_by="bob",
        channel="upload",
        provider="upload",
    )
    # Restricted accounts never enter the live catalog; a restricted *rule* on a shared account does.
    store.upsert_account(
        account_id="vault-shared",
        ledger_id="financial",
        institution="Vault Co",
        display_name="Vault",
        owner_scope="ledger",
        channel="upload",
        provider="vaultco",
    )
    store.add_routing_rule(
        "vault-shared", {"filename_regex": r"^vault-.*", "owner_scope": "restricted"}, ledger_id="financial"
    )
    mcp = build_mcp_server(store, require_ledger_groups=True, stdio_actor="alice", stdio_groups=("grp-financial",))
    async with FastMCPClient(mcp) as client:
        steered = _payload(
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "filename": "letter.txt",
                    "content_base64": _b64(b"steer me"),
                    "provenance": {"account_id": "bob-private", "owner": "bob", "sender": "someone@example.com"},
                },
            )
        )
        assert steered["placement"] == "triage"
        assert steered["document"]["account_id"].startswith("unmapped:")

        restricted_match = _payload(
            await client.call_tool(
                "library_add_document",
                {"ledger_id": "financial", "filename": "vault-2026.txt", "content_base64": _b64(b"vault doc")},
            )
        )
        assert restricted_match["placement"] == "triage"
        assert restricted_match["document"]["owner_scope"] == "private"
        assert restricted_match["document"]["account_id"].startswith("unmapped:")


@pytest.mark.asyncio
async def test_list_accounts_exposes_masked_subaccounts_and_add_document_assigns_them(tmp_path: Path) -> None:
    store = _setup_store(tmp_path)
    store.upsert_account(
        account_id="example-consolidated",
        ledger_id="financial",
        institution="Example Bank",
        display_name="Example Bank Consolidated",
        owner_scope="ledger",
        channel="upload",
        provider="examplebank",
    )
    store.set_account_subaccounts(
        "example-consolidated",
        [
            {
                "subaccount_id": "current",
                "label": "Current EUR",
                "kind": "checking",
                "currency": "EUR",
                "refs": [{"type": "account_number", "value": "111122223333"}],
            },
            {
                "subaccount_id": "mortgage",
                "label": "Construction Loan",
                "kind": "loan",
                "currency": "EUR",
                "refs": [{"type": "account_number", "value": "999988887777"}],
            },
        ],
        ledger_id="financial",
    )
    mcp = build_mcp_server(store, require_ledger_groups=True, stdio_actor="alice", stdio_groups=("grp-financial",))
    async with FastMCPClient(mcp) as client:
        listed = _payload(await client.call_tool("library_list_accounts", {"ledger_id": "financial"}))
        acct = next(a for a in listed["accounts"] if a["account_id"] == "example-consolidated")
        subs = acct["subaccounts"]
        assert [s["subaccount_id"] for s in subs] == ["current", "mortgage"]
        # Raw unmasked account numbers must not leak over MCP.
        assert "111122223333" not in json.dumps(subs)
        assert "999988887777" not in json.dumps(subs)

        # Unknown or reserved subaccount_ids rejected before ingesting.
        with pytest.raises(ToolError, match="Unknown subaccount_id"):
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": "example-consolidated",
                    "subaccount_ids": ["nonexistent"],
                    "filename": "bad-sub.pdf",
                    "content_base64": _b64(b"bad sub"),
                },
            )
        with pytest.raises(ToolError, match="account_id is required"):
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "subaccount_ids": ["mortgage"],
                    "filename": "no-acct.pdf",
                    "content_base64": _b64(b"no acct"),
                },
            )

        with pytest.raises(ToolError, match="Unknown subaccount_id"):
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": "example-consolidated",
                    "subaccount_ids": ["all"],
                    "filename": "reserved-sub.pdf",
                    "content_base64": _b64(b"reserved sub"),
                },
            )
        # Rejected calls must persist zero orphan documents.
        assert store.list_documents("alice", ledger_id="financial") == []

        added = _payload(
            await client.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "account_id": "example-consolidated",
                    "subaccount_ids": ["mortgage"],
                    "filename": "drawdown-2026-12.pdf",
                    "content_base64": _b64(b"drawdown letter"),
                },
            )
        )
        assert added["placement"] == "account"
        assert added["subaccount_ids"] == ["mortgage"]


@pytest.mark.asyncio
async def test_update_document_privacy_gate_subaccounts_and_hostile_boundaries(tmp_path: Path) -> None:
    store = _setup_store(tmp_path)
    store.upsert_account(
        account_id="example-consolidated",
        ledger_id="financial",
        institution="Example Bank",
        display_name="Example Bank Consolidated",
        owner_scope="ledger",
        channel="upload",
        provider="examplebank",
    )
    store.set_account_subaccounts(
        "example-consolidated",
        [{"subaccount_id": "mortgage", "label": "Mortgage", "kind": "loan", "currency": "EUR"}],
        ledger_id="financial",
    )
    store.upsert_account(
        account_id="bob-private",
        ledger_id="financial",
        institution="Example Bank",
        display_name="Bob Private",
        owner_scope="private",
        owner_person="bob",
        created_by="bob",
        channel="upload",
        provider="upload",
    )
    alice_mcp = build_mcp_server(store, require_ledger_groups=True, stdio_actor="alice", stdio_groups=("grp-financial",))
    bob_mcp = build_mcp_server(store, require_ledger_groups=True, stdio_actor="bob", stdio_groups=("grp-financial",))

    async with FastMCPClient(alice_mcp) as alice:
        # 1. File into triage (private).
        triage = _payload(
            await alice.call_tool(
                "library_add_document",
                {
                    "ledger_id": "financial",
                    "filename": "loan-release-signed.pdf",
                    "content_base64": _b64(b"signed release form"),
                },
            )
        )
        doc_id = triage["document"]["document_id"]
        assert triage["placement"] == "triage"
        assert triage["document"]["owner_scope"] == "private"

        # 2. Moving private triage doc to shared account without confirm_share MUST fail.
        with pytest.raises(ToolError, match="confirm_share_required"):
            await alice.call_tool(
                "library_update_document",
                {
                    "document_id": doc_id,
                    "ledger_id": "financial",
                    "account_id": "example-consolidated",
                    "subaccount_ids": ["mortgage"],
                },
            )

        # 3. Bob cannot move Alice's private triage doc.
        async with FastMCPClient(bob_mcp) as bob:
            with pytest.raises(ToolError, match="Document not found"):
                await bob.call_tool(
                    "library_update_document",
                    {
                        "document_id": doc_id,
                        "ledger_id": "financial",
                        "account_id": "example-consolidated",
                        "confirm_share": True,
                    },
                )

        # 4. Alice moves triage doc to example-consolidated + mortgage with confirm_share=True.
        moved = _payload(
            await alice.call_tool(
                "library_update_document",
                {
                    "document_id": doc_id,
                    "ledger_id": "financial",
                    "account_id": "example-consolidated",
                    "subaccount_ids": ["mortgage"],
                    "confirm_share": True,
                },
            )
        )
        assert moved["placement"] == "account"
        assert moved["document"]["account_id"] == "example-consolidated"
        assert moved["document"]["owner_scope"] == "ledger"
        assert moved["document"]["accounting_role"] == "bind"
        assert moved["subaccount_ids"] == ["mortgage"]

        # 4b. Alice cannot move a document into Bob's private account.
        with pytest.raises(ToolError, match="Account not found"):
            await alice.call_tool(
                "library_update_document",
                {"document_id": doc_id, "ledger_id": "financial", "account_id": "bob-private"},
            )

        # 4c. Invalid or empty period is rejected without wiping dates; valid period updates cleanly.
        with pytest.raises(ToolError, match="Invalid period"):
            await alice.call_tool(
                "library_update_document",
                {"document_id": doc_id, "ledger_id": "financial", "period": "not-a-date"},
            )
        with pytest.raises(ToolError, match="period cannot be empty"):
            await alice.call_tool(
                "library_update_document",
                {"document_id": doc_id, "ledger_id": "financial", "period": ""},
            )
        updated_period = _payload(
            await alice.call_tool(
                "library_update_document",
                {"document_id": doc_id, "ledger_id": "financial", "period": "2026-11"},
            )
        )
        assert updated_period["document"]["period_label"] == "2026-11"
        assert updated_period["document"]["period_end"] == "2026-11-30"

        # 4d. Cross-ledger existence oracle: unauthorized ledger returns "Document not found."
        store.upsert_ledger(ledger_id="business", display_name="Business", required_group="grp-business")
        store.upsert_account(
            account_id="biz-acct",
            ledger_id="business",
            institution="Biz Bank",
            display_name="Biz Checking",
            owner_scope="ledger",
            channel="upload",
            provider="bizbank",
        )
        biz_doc, _ = store.ingest_bytes(
            b"biz statement",
            filename="biz.pdf",
            account_id="biz-acct",
            owner_scope="ledger",
            uploaded_by="bob",
            provider="bizbank",
            channel="upload",
            ledger_id="business",
        )
        with pytest.raises(ToolError, match="Document not found"):
            await alice.call_tool(
                "library_update_document",
                {"document_id": biz_doc.document_id, "ledger_id": "financial", "account_id": "example-consolidated"},
            )
        with pytest.raises(ToolError, match="Document not found"):
            await alice.call_tool(
                "library_update_document",
                {"document_id": biz_doc.document_id, "account_id": "example-consolidated"},
            )

        # 5. Pinned document cannot be moved to a private account (consumer would lose read access).
        store.upsert_ledger(
            ledger_id="financial",
            display_name="Household Financial",
            required_group="grp-financial",
            consumers=["example-consumer"],
        )
        store.upsert_account(
            account_id="alice-private",
            ledger_id="financial",
            institution="Example Bank",
            display_name="Alice Private",
            owner_scope="private",
            owner_person="alice",
            created_by="alice",
            channel="upload",
            provider="examplebank",
        )
        pinned_doc, _ = store.ingest_bytes(
            b"closed-month statement",
            filename="2026-12-statement.pdf",
            account_id="example-consolidated",
            owner_scope="ledger",
            uploaded_by="alice",
            provider="examplebank",
            channel="upload",
            ledger_id="financial",
            accounting_role="bind",
            allowed_consumers=["example-consumer"],
        )
        pin_res = store.pin_documents(
            ledger_id="financial",
            consumer="example-consumer",
            pin_ref="2026-12",
            sha256s=[pinned_doc.source_sha256],
        )
        assert pin_res["pinned"] == [pinned_doc.source_sha256]
        with pytest.raises(ToolError, match="pinned"):
            await alice.call_tool(
                "library_update_document",
                {
                    "document_id": pinned_doc.document_id,
                    "ledger_id": "financial",
                    "account_id": "alice-private",
                },
            )


@pytest.mark.asyncio
async def test_add_document_files_everything_or_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A sub-account removed while a document is being filed must not leave the document half filed."""
    store = _setup_store(tmp_path)
    store.upsert_account(
        account_id="with-subs", institution="Bank", display_name="With subs", owner_scope="ledger", channel="upload",
        created_by="alice",
    )
    store.set_account_subaccounts("with-subs", [{"subaccount_id": "eur", "label": "EUR", "currency": "EUR"}])
    real = LibraryStore.ingest_bytes

    def remove_first(self: LibraryStore, *args: Any, **kwargs: Any) -> Any:
        self.set_account_subaccounts("with-subs", [])
        return real(self, *args, **kwargs)

    args = {
        "ledger_id": "financial", "account_id": "with-subs", "filename": "a.csv", "content_base64": _b64(b"a,b\n1,2\n"),
        "subaccount_ids": ["eur"],
    }
    async with FastMCPClient(build_mcp_server(store, require_ledger_groups=False, stdio_actor="alice")) as client:
        with monkeypatch.context() as m:
            m.setattr(LibraryStore, "ingest_bytes", remove_first)
            with pytest.raises(ToolError, match="Unknown subaccount_id: eur"):
                await client.call_tool("library_add_document", args)
        assert store.list_documents("alice", account_id="with-subs") == []
        assert store.cas.list_sha256s() == []
        store.set_account_subaccounts("with-subs", [{"subaccount_id": "eur", "label": "EUR", "currency": "EUR"}])
        added = _payload(await client.call_tool("library_add_document", args))
        assert (added["created"], added["subaccount_ids"]) == (True, ["eur"])
