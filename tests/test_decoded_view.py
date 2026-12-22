"""The decoded view: what one file states, for the people who may read that file."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from starlette.applications import Starlette
from starlette.testclient import TestClient

from accounts_library.decode_service import store_extraction_conn
from accounts_library.extraction import make_failed_extraction
from accounts_library.mcp_server import build_mcp_server
from accounts_library.store import LibraryStore
from accounts_library.web_api import build_web_routes

SAMPLE_IBAN = "synthetic-iban-0001"


def _entry(i: int, amount: str = "-10.00") -> dict[str, Any]:
    return {
        "account_ref": "cur", "locator": f"p1:{i}", "date": "2026-01-15", "booking_date": "2026-01-15",
        "transaction_date": "", "value_date": "", "timestamp": "", "amount": amount, "currency": "EUR",
        "description": f"Shop {i}", "issuer_id": "", "type_raw": "", "running_balance": None, "status": "booked",
        "fee": "0", "original_amount": None, "original_currency": "", "fx_rate": None, "counterparty": "",
        "flags": [], "meta": {},
    }


def _payload(sha: str, *, version: int = 1, closing: str = "70.00", status: str = "decoded", entries: int = 3) -> dict[str, Any]:
    return {
        "schema": "extraction/1", "decoder": "synthetic-bank", "decoder_version": version, "source_sha256": sha,
        "catalog_id": None, "source_kind": "official", "status": status, "error": "",
        "period": {"start": "2026-01-01", "end": "2026-01-31"},
        "accounts": [{"ref": "cur", "currency": "EUR", "iban": SAMPLE_IBAN, "number": "12345678", "product": "Current",
                      "section": "", "holder": "Synthetic Holder"}],
        "entries": [_entry(i) for i in range(entries)],
        "balances": [
            {"account_ref": "cur", "date": "2026-01-01", "amount": "100.00", "currency": "EUR", "kind": "opening", "locator": "a"},
            {"account_ref": "cur", "date": "2026-01-31", "amount": closing, "currency": "EUR", "kind": "closing", "locator": "b"},
        ],
        "notes": [], "feed": None,
    }


class Env:
    def __init__(self, root: Path) -> None:
        self.store = LibraryStore(root, external_extractor_configured=False)
        for aid, scope, owner in (("shared", "ledger", ""), ("hers", "private", "alice")):
            self.store.upsert_account(
                account_id=aid, institution="Bank", display_name=aid.title(), owner_scope=scope, owner_person=owner,
                created_by="alice", channel="upload",
            )

        def _auth(request: Any) -> dict[str, Any] | None:
            user = request.headers.get("x-al-user")
            return {"person_id": user, "name": user, "groups": ["accounts-library"]} if user else None

        self.client = TestClient(Starlette(routes=build_web_routes(
            self.store, auth_resolver=_auth, allowed_persons=frozenset({"alice", "bob"}), require_ledger_groups=False,
        )))

    def add(self, account: str, body: str = "x") -> Any:
        scope = "private" if account == "hers" else "ledger"
        doc, _ = self.store.ingest_bytes(
            f"Date,Amount\n2026-01-31,{body}\n".encode(), filename=f"{body}.csv", account_id=account, owner_scope=scope,
            uploaded_by="alice", provider="bank", channel="upload", accounting_role="bind",
        )
        return doc

    def decode(self, payload: dict[str, Any], *, promote: bool = True) -> None:
        with self.store._tx() as conn:
            store_extraction_conn(conn, self.store, payload)
            if promote:
                conn.execute(
                    "INSERT INTO decoder_promotions(decoder, decoder_version, promoted_at, evidence_sha256, promoted_by, "
                    "accepted_json) VALUES (?, ?, 't', ?, 'tester', '{}')",
                    (payload["decoder"], payload["decoder_version"], "a" * 64),
                )

    def get(self, doc: Any, user: str = "alice", **params: Any) -> Any:
        return self.client.get(f"/api/documents/{doc.document_id}/extraction", headers={"x-al-user": user}, params=params)

    async def tool(self, user: str, **args: Any) -> dict[str, Any]:
        async with Client(build_mcp_server(self.store, require_ledger_groups=False, stdio_actor=user)) as client:
            return json.loads((await client.call_tool("library_get_extraction", args)).content[0].text)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_a_statement_that_adds_up_says_so_without_identifiers(env: Env) -> None:
    doc = env.add("shared")
    env.decode(_payload(doc.source_sha256))
    res = env.get(doc)
    body = res.json()
    assert (body["status"], body["in_use"], body["entry_count"]) == ("decoded", True, 3)
    (statement,) = body["accounts"][0]["statements"]
    assert statement["check"]["ok"] and statement["check"]["booked_sum"] == "-30.00"
    for secret in (SAMPLE_IBAN, "12345678", "Synthetic Holder"):
        assert secret not in res.text


def test_a_statement_that_does_not_add_up_shows_the_difference(env: Env) -> None:
    doc = env.add("shared")
    env.decode(_payload(doc.source_sha256, closing="65.00", status="unreconciled"))
    body = env.get(doc).json()
    assert body["status"] == "unreconciled"
    assert body["accounts"][0]["statements"][0]["check"]["diff"] == "-5.00"
    listed = env.client.get("/api/documents", headers={"x-al-user": "alice"}).json()["documents"]
    assert [d["decode_status"] for d in listed] == ["unreconciled"]


def test_without_both_balances_nothing_is_claimed(env: Env) -> None:
    doc = env.add("shared")
    payload = _payload(doc.source_sha256)
    payload["balances"] = payload["balances"][:1]
    env.decode(payload)
    assert env.get(doc).json()["accounts"][0]["statements"][0]["check"] is None


def test_the_version_in_use_wins_over_a_newer_trial(env: Env) -> None:
    doc = env.add("shared")
    env.decode(_payload(doc.source_sha256, version=1))
    env.decode(_payload(doc.source_sha256, version=2, entries=1, closing="90.00"), promote=False)
    body = env.get(doc).json()
    assert (body["decoder_version"], body["in_use"]) == (1, True)


def test_a_newer_trial_that_works_is_shown_when_the_version_in_use_failed(env: Env) -> None:
    doc = env.add("shared")
    env.decode(make_failed_extraction(
        decoder="synthetic-bank", decoder_version=1, source_sha256=doc.source_sha256, catalog_id=None,
        source_kind="official", error="decoder_exception:valueerror",
    ))
    env.decode(_payload(doc.source_sha256, version=2), promote=False)
    body = env.get(doc).json()
    assert (body["status"], body["decoder_version"], body["in_use"]) == ("decoded", 2, False)


def test_a_failure_is_reported_and_an_untouched_file_is_not_found(env: Env) -> None:
    failed, untouched = env.add("shared", "a"), env.add("shared", "b")
    env.decode(make_failed_extraction(
        decoder="synthetic-bank", decoder_version=1, source_sha256=failed.source_sha256, catalog_id=None,
        source_kind="official", error="decoder_exception:valueerror",
    ))
    body = env.get(failed).json()
    assert (body["status"], body["error"], body["entries"]) == ("failed", "decoder_exception:valueerror", [])
    assert env.get(untouched).status_code == 404


def test_entries_page_and_filter_by_account(env: Env) -> None:
    doc = env.add("shared")
    env.decode(_payload(doc.source_sha256, entries=5, closing="50.00"))
    first = env.get(doc, limit=2).json()
    assert (len(first["entries"]), first["next_offset"], first["entry_count"]) == (2, 2, 5)
    last = env.get(doc, limit=2, offset=4).json()
    assert ([e["description"] for e in last["entries"]], last["next_offset"]) == (["Shop 4"], None)
    assert env.get(doc, account_ref="other").json()["entry_count"] == 0
    for bad in ({"limit": "x"}, {"offset": "x"}):
        assert env.get(doc, **bad).status_code == 400


@pytest.mark.asyncio
async def test_access_is_exactly_the_documents_own(env: Env) -> None:
    hers = env.add("hers")
    env.decode(_payload(hers.source_sha256))
    assert env.get(hers, "alice").status_code == 200
    assert env.get(hers, "bob").status_code == 404
    assert env.get(hers, "").status_code == 401
    assert (await env.tool("alice", document_id=hers.document_id))["entry_count"] == 3
    with pytest.raises(ToolError, match="not found"):
        await env.tool("bob", document_id=hers.document_id)
    env.store.trash_document("alice", hers.document_id)
    assert env.get(hers, "alice").status_code == 404
