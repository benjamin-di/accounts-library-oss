"""Tests for Slice 1 (#25): atomic ZIP ingest, auth/grant cleanup, neutral headers, and PII/fleet decoupling."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from accounts_library.cli import DEFAULT_OIDC_REQUIRED_GROUP, create_app
from accounts_library.mcp_server import resolve_gateway_identity
from accounts_library.policy import DEFAULT_CAPTURE_POLICIES, get_capture_policies
from accounts_library.store import (
    DEFAULT_CONSUMER,
    LibraryStore,
    _normalize_scope,
)
from accounts_library.web_api import (
    DEFAULT_FETCH_PROVIDERS,
    _build_secure_host_regex,
    verify_internal_consumer_bearer,
)


def _make_zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_zip_ingest_atomic_rollback_and_clean_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Mid-ZIP child failure must roll back parent + prior children so retry ingests all 3 children cleanly."""
    store = LibraryStore(tmp_path / "data")
    zip_bytes = _make_zip_bytes(
        {
            "child_1_2026-10.csv": b"Date,Amount\n2026-10-01,10.00\n",
            "child_2_2026-11.csv": b"Date,Amount\n2026-11-01,20.00\n",
            "child_3_2026-12.csv": b"Date,Amount\n2026-12-01,30.00\n",
        }
    )

    orig_write_sections = store._write_sections_conn
    fail_once = {"armed": True}

    def _flaky_write_sections(conn, doc_id, account_id, title, filename, parts):
        if fail_once["armed"] and filename == "child_2_2026-11.csv":
            fail_once["armed"] = False
            raise RuntimeError("simulated mid-ZIP child 2 failure")
        return orig_write_sections(conn, doc_id, account_id, title, filename, parts)

    monkeypatch.setattr(store, "_write_sections_conn", _flaky_write_sections)

    with pytest.raises(RuntimeError, match="simulated mid-ZIP child 2 failure"):
        store.ingest_bytes(
            zip_bytes,
            filename="bundle_2026-12.zip",
            account_id="acct-alpha",
            owner_scope="ledger",
            uploaded_by="alice",
            provider="bank-alpha",
            channel="upload",
            accounting_role="bind",
        )

    # Parent and child 1 must have been rolled back cleanly.
    assert store.list_documents("alice") == []

    # Retry succeeds and ingests parent + all 3 children.
    parent_doc, created = store.ingest_bytes(
        zip_bytes,
        filename="bundle_2026-12.zip",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="upload",
        accounting_role="bind",
    )
    assert created is True
    children = store.list_child_documents(parent_doc.document_id, person="alice")
    assert sorted(c.filename for c in children) == [
        "child_1_2026-10.csv",
        "child_2_2026-11.csv",
        "child_3_2026-12.csv",
    ]


def test_no_hardcoded_boot_grants_or_personal_scope_aliases(tmp_path: Path) -> None:
    assert DEFAULT_CONSUMER == ""
    assert DEFAULT_CAPTURE_POLICIES == {}
    assert frozenset() == DEFAULT_FETCH_PROVIDERS
    assert DEFAULT_OIDC_REQUIRED_GROUP == "accounts-library"

    # Person-free scopes only: arbitrary person names must NOT map to ledger.
    assert _normalize_scope("ledger") == "ledger"
    assert _normalize_scope("joint") == "ledger"
    assert _normalize_scope("shared") == "ledger"
    assert _normalize_scope("private") == "private"
    assert _normalize_scope("personal") == "private"
    assert _normalize_scope("private_unscoped") == "private"
    assert _normalize_scope("restricted") == "restricted"
    assert _normalize_scope("alice") == "private"
    assert _normalize_scope("bob") == "private"

    # maintenance_backfill() must NEVER silently grant undeclared consumers on broker accounts.
    store = LibraryStore(tmp_path / "data")
    store.upsert_account(
        account_id="broker-gamma",
        institution="Broker",
        display_name="Broker",
        owner_scope="ledger",
        channel="upload",
        provider="broker",
        consumers=[],
    )
    doc, _ = store.ingest_bytes(
        b"Date,Amt\n2026-11-30,10.00\n",
        filename="stmt_2026-11.csv",
        account_id="broker-gamma",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="broker",
        channel="upload",
        accounting_role="bind",
    )
    store.maintenance_backfill()
    assert store.is_internal_consumer_allowed(doc.source_sha256, consumer="analytics-consumer") is False
    assert store.list_bindings_internal(consumer="analytics-consumer") == []


def test_list_bindings_internal_any_ledger_and_explicit_exclude_channels(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "data")
    store.upsert_ledger(
        ledger_id="business",
        display_name="Business Ledger",
        allowed_scopes=["ledger", "private"],
        required_group="business-team",
        consumers=["erp-sync"],
    )
    d_push, _ = store.ingest_bytes(
        b"Date,Amt\n2026-11-30,100.00\n",
        filename="push_2026-11.csv",
        account_id="biz-checking",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="push",
        ledger_id="business",
        accounting_role="bind",
        allowed_consumers=["erp-sync"],
    )
    d_synci, _ = store.ingest_bytes(
        b'{"schema":"synci-capture/1","accounts":[]}',
        filename="2026-11-30_synci.json",
        account_id="biz-checking",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-alpha",
        channel="synci",
        ledger_id="business",
        accounting_role="bind",
        allowed_consumers=["erp-sync"],
    )

    # Without exclude_channels, both channels are returned for non-financial ledger `business`.
    all_items = store.list_bindings_internal(ledger_id="business", consumer="erp-sync")
    assert {b["document_id"] for b in all_items} == {d_push.document_id, d_synci.document_id}

    # With explicit exclude_channels, synci is excluded.
    filtered = store.list_bindings_internal(
        ledger_id="business",
        consumer="erp-sync",
        exclude_channels=("synci",),
    )
    assert [b["document_id"] for b in filtered] == [d_push.document_id]

    # Undeclared consumer on `business` is denied fail-closed.
    assert store.list_bindings_internal(ledger_id="business", consumer="other-consumer") == []

    # HTTP /internal/bindings requires consumer:token (bare token rejected) and honors exclude_channels.
    tok = "z" * 40
    assert verify_internal_consumer_bearer(f"Bearer {tok}", tok, "erp-sync") is False
    assert verify_internal_consumer_bearer(f"Bearer {tok}", f"erp-sync:{tok}", "erp-sync") is True

    app = create_app(
        tmp_path / "data",
        backend_tokens="m" * 40,
        internal_consumer_tokens=f"erp-sync:{tok}",
    )
    client = TestClient(app)
    r_http = client.get(
        "/internal/bindings",
        params={"ledger_id": "business", "consumer": "erp-sync", "exclude_channels": "synci"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_http.status_code == 200
    assert [b["document_id"] for b in r_http.json()["bindings"]] == [d_push.document_id]


def test_neutral_identity_headers_secure_hosts_and_external_ledger_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tok = "k" * 40
    monkeypatch.delenv("AL_IDENTITY_ACTOR_HEADER", raising=False)
    monkeypatch.delenv("AL_IDENTITY_GROUPS_HEADER", raising=False)

    # Default single-header contract trusts only X-AL-Actor / X-AL-Groups (unconfigured X-Fleet-Person ignored).
    person, groups = resolve_gateway_identity(
        {
            "Authorization": f"Bearer {tok}",
            "X-AL-Actor": "alice",
            "X-AL-Groups": "accounts-library,finance",
            "X-Fleet-Person": "spoofed-user",
            "X-Fleet-Groups": "spoofed-group",
        },
        tok,
    )
    assert person == "alice"
    assert groups == ("accounts-library", "finance")

    # Unconfigured X-Fleet-Person alone is rejected (never accepted simultaneously with default X-AL-Actor).
    with pytest.raises(PermissionError):
        resolve_gateway_identity(
            {
                "Authorization": f"Bearer {tok}",
                "X-Fleet-Person": "bob",
                "X-Fleet-Groups": "mcp-ledger-team",
            },
            tok,
        )

    # Malformed actor slugs and collector:* prefixes are rejected at the gateway middleware boundary.
    for bad_actor in ("collector:synci", "bad actor!", "../escape", "all", "system"):
        with pytest.raises(PermissionError):
            resolve_gateway_identity(
                {
                    "Authorization": f"Bearer {tok}",
                    "X-AL-Actor": bad_actor,
                },
                tok,
            )

    # Explicit AL_IDENTITY_ACTOR_HEADER / AL_IDENTITY_GROUPS_HEADER switches the single trusted header pair.
    monkeypatch.setenv("AL_IDENTITY_ACTOR_HEADER", "X-Fleet-Person")
    monkeypatch.setenv("AL_IDENTITY_GROUPS_HEADER", "X-Fleet-Groups")
    p_cfg, g_cfg = resolve_gateway_identity(
        {
            "Authorization": f"Bearer {tok}",
            "X-Fleet-Person": "bob",
            "X-Fleet-Groups": "mcp-ledger-team",
            "X-AL-Actor": "spoofed-default",
            "X-AL-Groups": "spoofed-default-group",
        },
        tok,
    )
    assert p_cfg == "bob"
    assert g_cfg == ("mcp-ledger-team",)

    with pytest.raises(PermissionError):
        resolve_gateway_identity(
            {
                "Authorization": f"Bearer {tok}",
                "X-AL-Actor": "alice",
            },
            tok,
        )
    monkeypatch.delenv("AL_IDENTITY_ACTOR_HEADER", raising=False)
    monkeypatch.delenv("AL_IDENTITY_GROUPS_HEADER", raising=False)

    # _parse_fetch_providers() returns None when AL_FETCH_PROVIDERS is unset, and a parsed frozenset when set.
    from accounts_library.cli import _parse_fetch_providers

    monkeypatch.delenv("AL_FETCH_PROVIDERS", raising=False)
    assert _parse_fetch_providers() is None
    monkeypatch.setenv("AL_FETCH_PROVIDERS", "Bank-Alpha, broker-beta , ")
    assert _parse_fetch_providers() == frozenset({"bank-alpha", "broker-beta"})
    monkeypatch.delenv("AL_FETCH_PROVIDERS", raising=False)

    # Secure host regex defaults to ^$ (no personal bank domains), configurable via AL_FETCH_SECURE_HOSTS.
    monkeypatch.delenv("AL_FETCH_SECURE_HOSTS", raising=False)
    assert _build_secure_host_regex(None) == r"^$"
    monkeypatch.setenv("AL_FETCH_SECURE_HOSTS", "portal.bank-alpha.example,api.bank-beta.example")
    re_str = _build_secure_host_regex(None)
    import re
    pat = re.compile(re_str)
    assert pat.fullmatch("portal.bank-alpha.example")
    assert pat.fullmatch("sub.api.bank-beta.example")
    assert not pat.fullmatch("evil.example")

    # AL_CAPTURE_POLICIES_PATH defaults empty when unset.
    monkeypatch.delenv("AL_CAPTURE_POLICIES_PATH", raising=False)
    assert get_capture_policies() == {}

    # /api/me surfaces AL_EXTERNAL_LEDGER_URL when set, empty string when unset.
    monkeypatch.setenv("AL_EXTERNAL_LEDGER_URL", "https://ledger.example.test")
    app = create_app(
        tmp_path / "web",
        auth_resolver=lambda _req: {"person_id": "alice", "name": "Alice", "groups": ["accounts-library"]},
        fetch_relay=None,
    )
    client = TestClient(app)
    assert client.get("/api/me").json()["external_ledger_url"] == "https://ledger.example.test"

    monkeypatch.delenv("AL_EXTERNAL_LEDGER_URL", raising=False)
    assert client.get("/api/me").json()["external_ledger_url"] == ""
