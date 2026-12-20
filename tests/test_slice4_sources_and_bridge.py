"""Slice 4 verification tests: sources.yaml isolation, optional bridge split, multi-account IBKR Flex, SynciApiTransport, and slug channels."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from accounts_library.catalog import RoutingRule, load_catalog_data
from accounts_library.cli import create_app
from accounts_library.models import validate_channel
from accounts_library.sources.base import SourceRunner
from accounts_library.sources.portfolio_flex import (
    PortfolioFlexExportSource,
    parse_flex_statement_metadata,
)
from accounts_library.sources.synci import (
    SYNCI_USER_AGENT,
    SynciAccountRoute,
    SynciApiTransport,
    SynciSource,
)
from accounts_library.sources_config import load_sources_config
from accounts_library.store import LibraryStore


def test_sources_yaml_isolated_from_catalog_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    flex_dir = tmp_path / "flex-archive"
    flex_dir.mkdir()
    (flex_dir / "2026-09-08-ibkr-flex-0123456789abcdef.xml").write_bytes(
        b'<FlexQueryResponse><FlexStatements><FlexStatement accountId="U1111111" fromDate="20260901" toDate="20260908">'
        b'<OpenPositions><OpenPosition symbol="VWCE" position="10"/></OpenPositions>'
        b"</FlexStatement></FlexStatements></FlexQueryResponse>"
    )

    sources_yaml = data_dir / "sources.yaml"
    original_sources_text = (
        "sources:\n"
        "  - name: ibkr-flex\n"
        "    type: portfolio_flex_export\n"
        f"    directory: {flex_dir}\n"
        "    account_map:\n"
        "      U1111111: broker-alpha\n"
    )
    sources_yaml.write_text(original_sources_text, encoding="utf-8")
    monkeypatch.setenv("AL_SOURCES_CONFIG", str(sources_yaml))

    store = LibraryStore(data_dir)
    store.upsert_account(
        account_id="broker-alpha",
        institution="Broker Alpha",
        display_name="Broker Alpha Margin",
        owner_scope="ledger",
        channel="portfolio_flex_export",
        provider="ibkr",
    )
    # WebUI rule mutation triggers export_catalog_yaml() -> must NOT touch sources.yaml!
    store.add_routing_rule(
        "broker-alpha",
        RoutingRule(provider="ibkr", accounting_role="bind"),
        created_by="alice",
        ledger_id="financial",
    )
    assert sources_yaml.read_text(encoding="utf-8") == original_sources_text
    assert (data_dir / "accounts-index.yaml").is_file()
    assert "sources:" not in (data_dir / "accounts-index.yaml").read_text(encoding="utf-8")

    loaded = load_sources_config(sources_yaml)
    assert "ibkr-flex" in loaded
    runner = SourceRunner(store)
    res = runner.run(loaded["ibkr-flex"])
    assert res.ingested == 1
    docs = store.list_documents("alice", account_id="broker-alpha")
    assert len(docs) == 1
    assert docs[0].period_start == "2026-09-01"
    assert docs[0].period_end == "2026-09-08"


def test_portfolio_flex_multi_account_metadata_and_routing(tmp_path: Path) -> None:
    archive = tmp_path / "archive"
    archive.mkdir()
    xml_a = (
        b'<FlexQueryResponse><FlexStatements>'
        b'<FlexStatement accountId="U1000001" fromDate="20260101" toDate="20260331">'
        b'<OpenPositions><OpenPosition symbol="AAPL" position="5"/></OpenPositions>'
        b"</FlexStatement></FlexStatements></FlexQueryResponse>"
    )
    xml_b = (
        b'<FlexQueryResponse><FlexStatements>'
        b'<FlexStatement accountId="U2000002" fromDate="20260401" toDate="20260630">'
        b'<OpenPositions><OpenPosition symbol="MSFT" position="3"/></OpenPositions>'
        b"</FlexStatement></FlexStatements></FlexQueryResponse>"
    )
    (archive / "2026-03-31-ibkr-flex-aaaaaaaaaaaaaaaa.xml").write_bytes(xml_a)
    (archive / "2026-06-30-ibkr-flex-bbbbbbbbbbbbbbbb.xml").write_bytes(xml_b)

    meta_a = parse_flex_statement_metadata(xml_a)
    assert meta_a == {"account_id": "U1000001", "from_date": "2026-01-01", "to_date": "2026-03-31"}

    src = PortfolioFlexExportSource(
        archive,
        account_map={"U1000001": "ibkr-main", "U2000002": "ibkr-ira"},
    )
    batch = src.pull({})
    assert len(batch.items) == 2
    by_acct = {item.account_id: item for item in batch.items}
    assert set(by_acct) == {"ibkr-main", "ibkr-ira"}
    assert by_acct["ibkr-main"].period_start == "2026-01-01"
    assert by_acct["ibkr-main"].period_end == "2026-03-31"
    assert by_acct["ibkr-ira"].period_start == "2026-04-01"
    assert by_acct["ibkr-ira"].period_end == "2026-06-30"
    assert by_acct["ibkr-main"].allowed_consumers is None


def test_synci_api_transport_unified_checkpoint_and_neutral_user_agent(tmp_path: Path) -> None:
    assert SYNCI_USER_AGENT == "accounts-library (read-only)"

    calls: list[tuple[str, dict[str, Any]]] = []

    class _FakeClient:
        def get(self, path: str, **params: Any) -> dict[str, Any]:
            calls.append((path, params))
            if path == "/connections":
                return {
                    "data": [
                        {
                            "id": "conn_1001",
                            "institution": {"name": "Bank Alpha", "country": "DE"},
                            "status": "active",
                        }
                    ]
                }
            if path == "/accounts":
                return {
                    "data": [
                        {
                            "id": "acct_1",
                            "name": "Checking",
                            "currency": "EUR",
                            "owner_address": "123 Private St",
                            "updated_at": "2026-12-06T00:00:00Z",
                        }
                    ]
                }
            if path == "/balances":
                return {"data": [{"account_id": "acct_1", "amount": "1500.00", "currency": "EUR"}]}
            if path == "/transactions":
                return {
                    "data": [
                        {
                            "id": "tx_1",
                            "account_id": "acct_1",
                            "amount": "-12.50",
                            "currency": "EUR",
                            "updated_at": "2026-12-05T10:00:00Z",
                        }
                    ],
                    "meta": {"current_page": 1, "last_page": 1},
                }
            return {"data": []}

    import io
    import urllib.parse

    seen_uas: list[str] = []

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()
            return False

    def _fake_opener(req, _timeout):
        seen_uas.append(req.get_header("User-agent") or req.get_header("User-Agent") or "")
        parsed = urllib.parse.urlsplit(req.full_url)
        path = parsed.path.removeprefix("/api/v1")
        if path == "/finance/connections":
            body = {
                "data": [
                    {
                        "id": "conn_1001",
                        "status": "active",
                        "enabled": True,
                        "institution": {"name": "Bank Alpha", "country": "DE"},
                        "updated_at": "2026-12-06T00:00:00Z",
                    }
                ],
                "links": {"next": None},
            }
        elif path == "/finance/accounts":
            body = {
                "data": [
                    {
                        "id": "acct_1",
                        "financial_connection_id": "conn_1001",
                        "name": "Checking",
                        "currency": "EUR",
                        "owner_address": "123 Private St",
                        "updated_at": "2026-12-06T00:00:00Z",
                    }
                ],
                "links": {"next": None},
            }
        elif path == "/finance/accounts/acct_1/balances":
            body = {"data": [{"account_id": "acct_1", "amount": "1500.00", "currency": "EUR"}], "links": {"next": None}}
        elif path == "/finance/transactions":
            body = {
                "data": [
                    {
                        "id": "tx_1",
                        "account_id": "acct_1",
                        "amount": "-12.50",
                        "currency": "EUR",
                        "updated_at": "2026-12-05T10:00:00Z",
                    }
                ],
                "links": {"next": None},
            }
        else:
            body = {"data": [], "links": {"next": None}}
        return _FakeResp(json.dumps(body).encode("utf-8"))

    fixed_now = datetime(2026, 12, 6, 8, 0, 0, tzinfo=UTC)
    transport = SynciApiTransport("dummy-token", opener=_fake_opener, now_fn=lambda: fixed_now)
    routes = {
        "bank-alpha-de-1001": SynciAccountRoute("bank-alpha-checking", "ledger", "bank-alpha", active=True),
    }
    src = SynciSource(transport, routes=routes, min_interval_hours=0.0, now_fn=lambda: fixed_now)
    store = LibraryStore(tmp_path / "data")
    runner = SourceRunner(store)

    r1 = runner.run(src)
    assert r1.status == "ok"
    assert r1.ingested == 1
    assert seen_uas and all(ua == SYNCI_USER_AGENT for ua in seen_uas)
    docs = store.list_documents("alice", account_id="bank-alpha-checking")
    assert len(docs) == 1
    raw = store.get_document_raw("alice", docs[0].document_id)
    assert raw is not None
    payload = json.loads(raw[1].decode("utf-8"))
    assert payload["schema"] == "synci-capture/1"
    assert "owner_address" not in payload["accounts"][0]

    # Re-running with identical financial content skips creating a duplicate capture.
    r2 = runner.run(src)
    assert r2.status == "ok"
    assert r2.ingested == 0

    # Connection-id route key (e.g. "conn_1001") matches in live API mode and stores API watermarks
    # & content_hashes under connection id so SynciApiTransport deduplicates on subsequent runs.
    cid_routes = {
        "conn_1001": SynciAccountRoute("bank-alpha-checking", "ledger", "bank-alpha", active=True),
    }
    cid_src = SynciSource(transport, routes=cid_routes, min_interval_hours=0.0, now_fn=lambda: fixed_now)
    cid_store = LibraryStore(tmp_path / "data-cid")
    cid_runner = SourceRunner(cid_store)
    ar1 = cid_runner.run(cid_src)
    assert ar1.status == "ok"
    assert ar1.ingested == 1
    cp = cid_store.get_checkpoint(cid_src.name)
    assert "conn_1001" in cp["watermarks"]
    assert "conn_1001" in cp["content_hashes"]
    ar2 = cid_runner.run(cid_src)
    assert ar2.status == "ok"
    assert ar2.ingested == 0


def test_custom_channel_slugs_and_dynamic_api_me_metadata(tmp_path: Path) -> None:
    assert validate_channel("insurer-postbox") == "insurer-postbox"
    assert validate_channel("cloud_billing") == "cloud_billing"
    with pytest.raises(ValueError, match="Invalid channel"):
        validate_channel("Bad Channel!")

    cat = load_catalog_data(
        {
            "ledgers": {"documents": {"allowed_scopes": ["ledger", "private"], "consumers": []}},
            "accounts": [
                {
                    "account_id": "insurer-alpha:policy",
                    "ledger_id": "documents",
                    "institution": "Insurer Alpha",
                    "account_class": "insurance",
                    "owner_scope": "ledger",
                    "primary_channel": "insurer-postbox",
                    "provider": "insurer-alpha",
                }
            ],
        }
    )
    assert cat.accounts["insurer-alpha:policy"].primary_channel == "insurer-postbox"

    # Without bridge/relay configured, /api/me exposes dynamic channels/providers/account_classes and no fetch bridge routes.
    app = create_app(
        tmp_path / "web",
        auth_resolver=lambda _req: {"person_id": "alice", "name": "Alice", "groups": ["accounts-library"]},
        fetch_relay=None,
    )
    client = TestClient(app)
    me = client.get("/api/me").json()
    assert "upload" in me["channels"]
    assert "insurance" in me["account_classes"]
    assert isinstance(me["policies"], dict)
    assert isinstance(me["fetch_providers"], list)
    assert me["fetch_enabled"] is False
