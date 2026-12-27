import hashlib
import io
import json

import pytest
from pypdf import PdfWriter
from starlette.applications import Starlette
from starlette.testclient import TestClient

from accounts_library import archive_ingest
from accounts_library.catalog import load_catalog_data
from accounts_library.freshness import is_automated_channel
from accounts_library.library_service import ServiceError, ingest_document_bytes
from accounts_library.store import LibraryStore
from accounts_library.web_api import build_web_routes

URL = "/internal/ingest/archive/v1"
TOKEN = "test-archive-only-synthetic-credential"
AUTH = {"Authorization": "Bearer " + TOKEN}
SID = "a" * 64


def pdf():
    writer = PdfWriter()
    writer.add_blank_page(300, 200)
    f = io.BytesIO()
    writer.write(f)
    return f.getvalue()


def envelope(data, **override):
    obj = dict(
        schema_version="archive-v1",
        actor="alice",
        ledger_id="financial",
        source_type="paperpull",
        source_id=SID,
        provider_slug="ibkr",
        component_id="c" * 64,
        record_id="d" * 64,
        account_ref="",
        sha256=hashlib.sha256(data).hexdigest(),
        bytes=len(data),
        restricted=False,
    )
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


def app(tmp_path, mapped=True, *, with_web_auth=False):
    rules = [{"provider": "ibkr", "filename_regex": ".*"}]
    if mapped:
        rules.append(
            dict(
                provider="paperpull:ibkr",
                channel="archive_import",
                person="alice",
                rel=SID + ":single",
                accounting_role="archive",
            )
        )
    cat = load_catalog_data(
        dict(
            version=1,
            ledgers={
                "financial": dict(display_name="Financial", allowed_scopes=["ledger", "private"])
            },
            accounts=[
                dict(
                    account_id="one",
                    institution="Demo",
                    provider="ibkr",
                    owner_scope="ledger",
                    primary_channel="vnc",
                    routing_rules=rules,
                )
            ],
        )
    )
    store = LibraryStore(tmp_path)
    store.sync_catalog(cat)
    for rule in rules:
        store.add_routing_rule("one",rule,created_by="alice")
    auth_resolver = (
        (lambda _req: {"person_id": "alice", "sub": "alice", "name": "Alice", "groups": []})
        if with_web_auth
        else None
    )
    return store, TestClient(
        Starlette(
            routes=build_web_routes(
                store,
                auth_resolver=auth_resolver,
                ingest_tokens="alice:" + TOKEN,
                allowed_persons=frozenset({"alice"}),
                require_ledger_groups=False,
            )
        )
    )


def push(client, data, headers=AUTH, **override):
    return client.post(
        URL,
        headers=headers,
        data={"archive": json.dumps(envelope(data, **override))},
        files={"file": ("unsafe-display-name.pdf", data, "application/pdf")},
    )


def test_archive_wire_is_not_a_live_channel(tmp_path):
    _, client = app(tmp_path, False)
    assert not is_automated_channel("archive_import")
    with client:
        data = pdf()
        assert push(client, data, headers={}).status_code == 401
        assert push(client, data, actor="other").status_code == 403
        for invalid in (
            dict(coverage={}),
            dict(account_id="one"),
            dict(sha256="a" * 64),
            dict(delivery_id="a" * 64),
            dict(bytes=1),
            dict(restricted=True),
        ):
            assert push(client, data, **invalid).status_code == 400
        assert push(client, b"%PDF-1.4 bad\n%%EOF").status_code == 400
        # New v1 HTTP writes are fenced (409) in phase 1 while exact v1 replay stays preserved.
        fenced = push(client, data)
        assert fenced.status_code == 409, fenced.text
        assert fenced.json()["error"] == "archive_v1_write_fenced"


def test_archive_wire_receipt_and_no_native_side_effects(tmp_path):
    store, client = app(tmp_path)
    data = pdf()
    # Direct store/service v1 caller seeds the historical acceptance; HTTP v1 preserves exact replay.
    item = archive_ingest.Envelope.model_validate(envelope(data))
    assert archive_ingest.accept(store, store.build_live_catalog, item, data) == "created"
    with client:
        r = push(client, data)
        assert r.status_code == 200, r.text
        reply = r.json()
        assert reply["disposition"] == "already_accepted"
        for k in ("schema_version", "actor", "ledger_id", "delivery_id", "sha256"):
            assert reply[k] == envelope(data)[k]
        assert push(client, data, source_id="f" * 64).status_code == 409
        assert push(client, pdf(), account_ref="f" * 64).status_code == 409
    with store._read_conn() as db:
        assert (
            db.execute("select last_synced_at from accounts where account_id='one'").fetchone()[0]
            is None
        )
        assert not db.execute("select 1 from provider_sync_state").fetchall()
        assert not db.execute("select 1 from coverage_marks").fetchall()
        assert not db.execute(
            "select 1 from documents where filename like '%unsafe-display%'"
        ).fetchall()


def test_archive_rule_cannot_be_set_on_behalf_of_another_importer(tmp_path):
    store, _ = app(tmp_path,False)
    with pytest.raises(PermissionError,match="importing actor"):
        store.add_routing_rule("one",dict(provider="paperpull:ibkr",channel="archive_import",
            person="other",rel=SID+":single",accounting_role="archive"),created_by="alice",
            authorize_actor_ledger=True,ledger_id="financial")


@pytest.mark.parametrize(
    ("endpoint", "headers", "form_data"),
    [
        ("/api/upload", {}, {"channel": " ARCHIVE_IMPORT "}),
        ("/api/upload", {}, {"channel": "Archive_Import"}),
        ("/api/upload", {}, {"runner": " ARCHIVE_IMPORT "}),
        ("/api/upload", {}, {"provenance": json.dumps({"channel": "Archive_Import"})}),
        ("/api/upload", {}, {"provenance": json.dumps({"runner": " ARCHIVE_IMPORT "})}),
        ("/internal/ingest", AUTH, {"channel": " ARCHIVE_IMPORT "}),
        ("/internal/ingest", AUTH, {"channel": "Archive_Import"}),
        ("/internal/ingest", AUTH, {"runner": " ARCHIVE_IMPORT "}),
        ("/internal/ingest", AUTH, {"provenance": json.dumps({"channel": "Archive_Import"})}),
        ("/api/ingest", AUTH, {"channel": " ARCHIVE_IMPORT "}),
    ],
)
def test_generic_upload_and_ingest_reject_normalized_archive_import(
    tmp_path, endpoint, headers, form_data
):
    store, client = app(tmp_path, mapped=False, with_web_auth=True)
    data = pdf()
    with client:
        resp = client.post(
            endpoint,
            headers=headers,
            data=form_data,
            files={"file": ("statement.pdf", data, "application/pdf")},
        )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "archive_route_required"
    with store._read_conn() as db:
        assert db.execute("select count(*) from documents").fetchone()[0] == 0
        assert db.execute("select count(*) from ingest_runs").fetchone()[0] == 0


@pytest.mark.parametrize(
    ("endpoint", "headers", "payload"),
    [
        ("/internal/ingest/complete", AUTH, {"provider": "ibkr", "channel": " ARCHIVE_IMPORT ", "status": "ok"}),
        ("/internal/ingest/complete", AUTH, {"provider": "ibkr", "channel": "push", "runner": " ARCHIVE_IMPORT ", "status": "ok"}),
        ("/api/ingest/complete", {}, {"provider": "ibkr", "channel": "Archive_Import", "status": "ok"}),
        ("/api/ingest/complete", {}, {"provider": "ibkr", "runner": " ARCHIVE_IMPORT ", "status": "ok"}),
    ],
)
def test_ingest_complete_rejects_archive_import_channel_and_runner_alias(
    tmp_path, endpoint, headers, payload
):
    store, client = app(tmp_path, mapped=False, with_web_auth=True)
    with client:
        resp = client.post(endpoint, headers=headers, json=payload)
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "archive_route_required"
    with store._read_conn() as db:
        assert db.execute("select count(*) from provider_sync_state").fetchone()[0] == 0
        assert db.execute("select count(*) from coverage_marks").fetchone()[0] == 0
        assert db.execute("select count(*) from ingest_runs").fetchone()[0] == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"channel": " ARCHIVE_IMPORT "},
        {"channel": "Archive_Import"},
        {"default_channel": " ARCHIVE_IMPORT "},
        {"provenance": {"channel": "Archive_Import"}},
        {"provenance": {"runner": " ARCHIVE_IMPORT "}},
        {"provenance": {"meta": {"channel": "archive_import"}}},
    ],
)
def test_library_service_ingest_document_bytes_disallows_archive_import(tmp_path, kwargs):
    store, _ = app(tmp_path, mapped=False)
    data = pdf()
    with pytest.raises(ServiceError) as exc_info:
        ingest_document_bytes(
            store,
            person="alice",
            raw=data,
            filename="statement.pdf",
            ledger_id="financial",
            **kwargs,
        )
    assert exc_info.value.code == "archive_route_required"
    assert exc_info.value.status_code == 400
    with store._read_conn() as db:
        assert db.execute("select count(*) from documents").fetchone()[0] == 0


def test_rule_scan_and_apply_to_unmapped_never_move_archive_import_docs(tmp_path):
    store, client = app(tmp_path, mapped=False, with_web_auth=True)
    data = pdf()
    with client:
        # Land an unmapped archive_import record in private review via v2.
        v2_obj = {
            "schema_version": "archive-v2",
            "actor": "alice",
            "ledger_id": "financial",
            "source_type": "paperpull",
            "source_id": SID,
            "provider_slug": "ibkr",
            "component_id": "c" * 64,
            "record_id": "d" * 64,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "restricted": False,
            "identity_strength": "strong",
            "evidence": "verified",
            "legacy": None,
        }
        v2_obj["delivery_id"] = hashlib.sha256(
            json.dumps(
                [
                    "archive-v2",
                    v2_obj["actor"],
                    v2_obj["ledger_id"],
                    v2_obj["provider_slug"],
                    v2_obj["source_id"],
                    v2_obj["record_id"],
                    v2_obj["component_id"],
                    v2_obj["sha256"],
                ],
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        arc = client.post(
            "/internal/ingest/archive/v2",
            headers=AUTH,
            data={"archive": json.dumps(v2_obj)},
            files={"file": ("unsafe-display-name.pdf", data, "application/pdf")},
        )
        assert arc.status_code == 200, arc.text
        assert arc.json()["disposition"] == "private_review"

        with store._read_conn() as db:
            arc_row = db.execute(
                "select document_id, account_id, owner_scope, channel from documents"
            ).fetchone()
        assert arc_row is not None
        assert arc_row["channel"] == "archive_import"
        assert arc_row["account_id"].startswith("unmapped:")
        assert arc_row["owner_scope"] == "private"
        arc_doc_id = arc_row["document_id"]

        # 1) A broad ordinary rule with dry_run=True and apply_to_unmapped=True must skip archive_import docs.
        broad_rule = {
            "provider": "paperpull:ibkr",
            "ledger_id": "financial",
            "dry_run": True,
        }
        dry = client.post("/api/accounts/one/rules", json=broad_rule)
        assert dry.status_code == 200, dry.text
        assert dry.json()["matching_count"] == 0
        assert dry.json()["private_promote_count"] == 0

        applied = client.post(
            "/api/accounts/one/rules",
            json={
                "provider": "paperpull:ibkr",
                "ledger_id": "financial",
                "apply_to_unmapped": True,
                "confirm_share": True,
            },
        )
        assert applied.status_code in (200, 201), applied.text
        assert applied.json()["applied_count"] == 0
        assert applied.json()["merged_count"] == 0

        # 2) An archive rule with apply_to_unmapped=True must never bulk-move any unmapped doc.
        archive_rule = {
            "provider": "paperpull:ibkr",
            "channel": " ARCHIVE_IMPORT ",
            "person": "alice",
            "rel": SID + ":single",
            "accounting_role": "archive",
            "ledger_id": "financial",
        }
        dry_arc = client.post("/api/accounts/one/rules", json={**archive_rule, "dry_run": True})
        assert dry_arc.status_code == 200, dry_arc.text
        assert dry_arc.json()["matching_count"] == 0
        assert dry_arc.json()["private_promote_count"] == 0

        apply_arc = client.post(
            "/api/accounts/one/rules",
            json={**archive_rule, "apply_to_unmapped": True, "confirm_share": True},
        )
        assert apply_arc.status_code in (200, 201), apply_arc.text
        assert apply_arc.json()["applied_count"] == 0
        assert apply_arc.json()["merged_count"] == 0

    with store._read_conn() as db:
        after = db.execute(
            "select account_id, owner_scope, channel from documents where document_id = ?",
            (arc_doc_id,),
        ).fetchone()
    assert after is not None
    assert after["account_id"].startswith("unmapped:")
    assert after["owner_scope"] == "private"
    assert after["channel"] == "archive_import"


def test_archive_missing_ledger_normalizes_to_permission_error_and_403(tmp_path, monkeypatch):
    store, client = app(tmp_path, mapped=False)
    data = pdf()
    with client:
        resp = push(client, data, ledger_id="missing-ledger")
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"] == "forbidden_destination"

    # Also verify direct KeyError from authorize_ledger_access normalizes to PermissionError.
    item = archive_ingest.Envelope.model_validate(envelope(data, ledger_id="missing-ledger"))
    monkeypatch.setattr(
        store,
        "authorize_ledger_access",
        lambda *_a, **_kw: (_ for _ in ()).throw(KeyError("missing-ledger")),
    )
    with pytest.raises(PermissionError):
        archive_ingest.accept(store, store.build_live_catalog, item, data)
