"""Tests for extraction/1 contract, decoders registry, decode queue, promotion gate, and internal extractions API."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from accounts_library.cli import create_app
from accounts_library.cli import main as cli_main
from accounts_library.decode_service import (
    PromotionRefusedError,
    build_promotion_evidence,
    decode_document,
    decode_documents,
    get_extraction_row,
    list_decoder_registry_status,
    list_extractions_internal,
    load_extraction_payload,
    process_pending_decode_once,
    promote_decoder,
    stamp_unstamped_documents,
)
from accounts_library.decoders import (
    DecoderFixture,
    DecoderRegistry,
    DecoderSpec,
    is_not_applicable_catalog_id,
    resolve_catalog_id,
)
from accounts_library.decoders.demo import DEMO_DECODER, DEMO_FIXTURES
from accounts_library.extraction import (
    ExtractionValidationError,
    canonical_json,
    continuity,
    reconcile,
    validate_extraction,
)
from accounts_library.store import LibraryStore

DEMO_SAMPLE_CSV = DEMO_FIXTURES[0].data

_SAMPLE_SHA = "a" * 64
_SAMPLE_SHA_2 = "b" * 64
_SAMPLE_SHA_3 = "c" * 64


def _valid_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": "extraction/1",
        "decoder": "demo-transactions-csv",
        "decoder_version": 1,
        "source_sha256": _SAMPLE_SHA,
        "catalog_id": "demo/transactions_csv",
        "source_kind": "export",
        "status": "decoded",
        "error": "",
        "period": {"start": "2026-01-01", "end": "2026-01-31"},
        "accounts": [
            {
                "ref": "a1",
                "currency": "EUR",
                "iban": "",
                "number": "",
                "product": "checking",
                "section": "",
                "holder": "",
            }
        ],
        "entries": [
            {
                "account_ref": "a1",
                "locator": "csv row 2",
                "date": "2026-01-10",
                "booking_date": "2026-01-10",
                "transaction_date": "",
                "value_date": "",
                "timestamp": "2026-01-10T09:30:00+00:00",
                "amount": "-42.10",
                "currency": "EUR",
                "description": "Nordic Grid",
                "issuer_id": "tx-1",
                "type_raw": "debit",
                "running_balance": "957.90",
                "status": "booked",
                "fee": "0",
                "original_amount": None,
                "original_currency": "",
                "fx_rate": None,
                "counterparty": "Nordic Grid",
                "flags": [],
                "meta": {},
            }
        ],
        "balances": [
            {
                "account_ref": "a1",
                "kind": "opening",
                "date": "2026-01-01",
                "amount": "1000.00",
                "currency": "EUR",
                "locator": "line 1",
            },
            {
                "account_ref": "a1",
                "kind": "closing",
                "date": "2026-01-31",
                "amount": "957.90",
                "currency": "EUR",
                "locator": "line 2",
            },
        ],
        "notes": [],
        "feed": None,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# 1. Contract validation & canonical JSON
# ---------------------------------------------------------------------------


def test_extraction_contract_validation_and_canonical_json() -> None:
    good = _valid_payload()
    validated = validate_extraction(good)
    assert validated["schema"] == "extraction/1"

    # Canonical encoding is deterministic regardless of dict insertion order.
    reordered = {k: good[k] for k in reversed(list(good.keys()))}
    assert canonical_json(good) == canonical_json(reordered)
    assert b": " not in canonical_json(good)

    # Reject unknown status
    with pytest.raises(ExtractionValidationError):
        validate_extraction(_valid_payload(status="mystery"))

    # Reject unknown source_kind
    with pytest.raises(ExtractionValidationError):
        validate_extraction(_valid_payload(source_kind="scrape"))

    # Reject float money in entry amount
    bad_amt = _valid_payload()
    bad_amt["entries"][0]["amount"] = -42.10
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_amt)

    # Reject float running_balance
    bad_rb = _valid_payload()
    bad_rb["entries"][0]["running_balance"] = 957.9
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_rb)

    # Reject float fx_rate
    bad_fx = _valid_payload()
    bad_fx["entries"][0]["fx_rate"] = 1.08
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_fx)

    # Reject NaN decimal string
    bad_nan = _valid_payload()
    bad_nan["entries"][0]["amount"] = "NaN"
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_nan)

    # Reject bad ISO date
    bad_date = _valid_payload()
    bad_date["entries"][0]["date"] = "2026-02-30"
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_date)

    # Reject timestamp without timezone offset
    bad_ts = _valid_payload()
    bad_ts["entries"][0]["timestamp"] = "2026-01-10T09:30:00"
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_ts)

    # Reject inverted period
    with pytest.raises(ExtractionValidationError):
        validate_extraction(_valid_payload(period={"start": "2026-02-01", "end": "2026-01-01"}))

    # Reject unknown balance kind
    bad_bal = _valid_payload()
    bad_bal["balances"][0]["kind"] = "anchor"
    with pytest.raises(ExtractionValidationError):
        validate_extraction(bad_bal)

    # Reject unknown top-level field
    extra = _valid_payload()
    extra["policy_since"] = "2026-01-01"
    with pytest.raises(ExtractionValidationError):
        validate_extraction(extra)


# ---------------------------------------------------------------------------
# 2. Reconcile and continuity
# ---------------------------------------------------------------------------


def test_reconcile_ok_mismatch_and_single_sided() -> None:
    good = _valid_payload()
    # Add a pending entry: must NOT affect booked reconciliation.
    good["entries"].append(
        {
            **good["entries"][0],
            "locator": "csv row 3",
            "amount": "-10.00",
            "status": "pending",
        }
    )
    res = reconcile(good)
    assert len(res) == 1
    assert res[0]["ok"] is True
    assert res[0]["diff"] == "0.00"

    # Mismatch
    broken = _valid_payload()
    broken["balances"][1]["amount"] = "950.00"
    res_bad = reconcile(broken)
    assert len(res_bad) == 1
    assert res_bad[0]["ok"] is False
    assert res_bad[0]["diff"] == "-7.90"

    # Single-sided balance (closing only) -> skipped
    single = _valid_payload()
    single["balances"] = [single["balances"][1]]
    assert reconcile(single) == []


def test_continuity_joined_broken_and_single_sided() -> None:
    jan = _valid_payload(source_sha256=_SAMPLE_SHA)
    feb = _valid_payload(
        source_sha256=_SAMPLE_SHA_2,
        period={"start": "2026-02-01", "end": "2026-02-28"},
        balances=[
            {
                "account_ref": "a1",
                "kind": "opening",
                "date": "2026-02-01",
                "amount": "957.90",
                "currency": "EUR",
                "locator": "line 1",
            },
            {
                "account_ref": "a1",
                "kind": "closing",
                "date": "2026-02-28",
                "amount": "900.00",
                "currency": "EUR",
                "locator": "line 2",
            },
        ],
    )
    mar_broken = _valid_payload(
        source_sha256=_SAMPLE_SHA_3,
        period={"start": "2026-03-01", "end": "2026-03-31"},
        balances=[
            {
                "account_ref": "a1",
                "kind": "opening",
                "date": "2026-03-01",
                "amount": "910.00",
                "currency": "EUR",
                "locator": "line 1",
            },
        ],
    )

    checks = continuity([jan, feb, mar_broken])
    assert len(checks) == 2
    assert checks[0]["ok"] is True
    assert checks[0]["diff"] == "0.00"
    assert checks[1]["ok"] is False
    assert checks[1]["diff"] == "10.00"

    # Single-sided: if feb has no opening balance, jan->feb is skipped.
    feb_no_open = _valid_payload(
        source_sha256=_SAMPLE_SHA_2,
        balances=[feb["balances"][1]],
    )
    checks_single = continuity([jan, feb_no_open])
    assert checks_single == []


# ---------------------------------------------------------------------------
# 3. Demo decoder fixtures
# ---------------------------------------------------------------------------


def test_demo_decoder_fixtures_and_detect() -> None:
    assert len(DEMO_FIXTURES) >= 1
    for fx in DEMO_FIXTURES:
        out = DEMO_DECODER.decode(fx.data, dict(fx.facts), dict(fx.hints))
        validated = validate_extraction(out)
        assert validated["status"] == "decoded"
        rec = reconcile(validated)
        assert rec and all(r["ok"] for r in rec)
        assert DEMO_DECODER.detect is not None
        assert DEMO_DECODER.detect(fx.data, dict(fx.facts)) is True

    assert DEMO_DECODER.detect is not None
    assert DEMO_DECODER.detect(b"not,a,demo,header\n1,2,3,4\n", {}) is False


# ---------------------------------------------------------------------------
# 4. Append-only store, failed decode, GC & purge
# ---------------------------------------------------------------------------


def test_append_only_store_failed_decode_and_gc(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "lib", external_extractor_configured=False)
    doc, created = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="jan.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )
    assert created is True

    # First decode stores row
    r1 = decode_document(store, doc.document_id, DEMO_DECODER)
    assert r1["skipped"] is False
    assert r1["status"] == "decoded"

    # Second decode of same (sha, decoder, version) is a no-op
    r2 = decode_document(store, doc.document_id, DEMO_DECODER)
    assert r2["skipped"] is True
    assert r2["payload_sha256"] == r1["payload_sha256"]

    # Decoder exception yields a `failed` extraction row and does not raise
    def _boom(_data: bytes, _facts: dict[str, Any], _hints: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("corrupt layout")

    bad_spec = DecoderSpec(
        name="broken-dec",
        version=1,
        catalog_ids=("demo/transactions_csv",),
        source_kind="export",
        decode=_boom,
    )
    rf = decode_document(store, doc.document_id, bad_spec)
    assert rf["skipped"] is False
    assert rf["status"] == "failed"
    row = get_extraction_row(store, doc.source_sha256, "broken-dec", 1)
    assert row is not None and row["status"] == "failed"
    failed_payload = load_extraction_payload(store, row["payload_sha256"])
    assert failed_payload["error"] == "decoder_exception:runtimeerror"
    assert "corrupt layout" not in failed_payload["error"]

    # GC must preserve extraction payload blobs
    gc_res = store.gc_unreferenced_cas()
    assert gc_res["deleted_blobs"] == 0
    assert store.cas.has(r1["payload_sha256"]) is True
    assert store.cas.has(rf["payload_sha256"]) is True

    # Purging the document removes its extraction rows once source blob is purged
    store.trash_document("alice", doc.document_id)
    store.purge_trashed_document("alice", doc.document_id)
    assert get_extraction_row(store, doc.source_sha256, DEMO_DECODER.name, 1) is None


# ---------------------------------------------------------------------------
# 5. Decode queue on ingest (catalog id, detect-stamping, ambiguity)
# ---------------------------------------------------------------------------


def test_decode_queue_on_ingest_and_detect_stamping(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "lib", external_extractor_configured=False)

    # Upload with NO catalog_id -> unique detect matches DEMO_DECODER and enqueues decode job.
    doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="uploaded_without_catalog.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
    )
    processed = process_pending_decode_once(store)
    assert processed == 1

    row = get_extraction_row(store, doc.source_sha256, DEMO_DECODER.name, 1)
    assert row is not None
    assert row["status"] == "decoded"
    payload = load_extraction_payload(store, row["payload_sha256"])
    assert payload["catalog_id"] == "demo/transactions_csv"


def test_decode_queue_detect_ambiguity_blocks_decode_and_is_visible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)
    twin = DecoderSpec(
        name="demo-twin-csv",
        version=1,
        catalog_ids=("demo/twin_csv",),
        source_kind="export",
        decode=DEMO_DECODER.decode,
        detect=DEMO_DECODER.detect,
    )
    reg.register(twin)
    monkeypatch.setattr("accounts_library.decode_service.get_default_registry", lambda: reg)

    store = LibraryStore(tmp_path / "lib", external_extractor_configured=False)
    doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="ambiguous.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
    )

    # Worker runs detection, records ambiguity on provenance, and creates no extraction rows
    assert process_pending_decode_once(store, registry=reg) == 1
    assert get_extraction_row(store, doc.source_sha256, DEMO_DECODER.name, 1) is None
    assert get_extraction_row(store, doc.source_sha256, "demo-twin-csv", 1) is None

    # Ambiguity is visible on the document's provenance
    with store._read_conn() as conn:
        prov = json.loads(
            conn.execute(
                "SELECT provenance_json FROM documents WHERE document_id = ?",
                (doc.document_id,),
            ).fetchone()[0]
        )
    assert prov["decode_detect_status"] == "ambiguous"
    assert sorted(prov["decode_detect_candidates"]) == ["demo-transactions-csv", "demo-twin-csv"]


# ---------------------------------------------------------------------------
# 6. Promotion gate (refusals and success) + CLI
# ---------------------------------------------------------------------------


def test_promotion_gate_refusals_and_success(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "lib", external_extractor_configured=False)
    store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="jan.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )

    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)

    # v2 produces a slightly different description -> non-empty diff vs v1
    def _decode_v2(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        out = DEMO_DECODER.decode(data, facts, hints)
        out["decoder_version"] = 2
        out["notes"] = ["v2 note"]
        return out

    v2_fixture = DecoderFixture(
        name="demo-v2-fixture",
        data=DEMO_FIXTURES[0].data,
        facts=DEMO_FIXTURES[0].facts,
        hints=DEMO_FIXTURES[0].hints,
        expected={**DEMO_FIXTURES[0].expected, "decoder_version": 2, "notes": ["v2 note"]},
    )
    v2_spec = DecoderSpec(
        name=DEMO_DECODER.name,
        version=2,
        catalog_ids=DEMO_DECODER.catalog_ids,
        source_kind=DEMO_DECODER.source_kind,
        decode=_decode_v2,
        detect=DEMO_DECODER.detect,
        fixtures=(v2_fixture,),
    )
    reg.register(v2_spec)

    # 1. Build v1 evidence & promote v1
    ev1_sha, ev1 = build_promotion_evidence(store, DEMO_DECODER.name, 1, registry=reg)
    assert ev1["all_fixtures_passed"] is True
    assert ev1["document_count"] == 1
    assert ev1["counts_by_status"]["decoded"] == 1
    assert ev1["diffs"] == []

    # Refusal: wrong version
    with pytest.raises(PromotionRefusedError):
        promote_decoder(store, DEMO_DECODER.name, 2, evidence_sha=ev1_sha, registry=reg)

    # Refusal: failing fixture
    bad_fx = DecoderFixture(
        name="bad-fixture",
        data=b"not a valid csv",
        facts={"source_sha256": _SAMPLE_SHA, "catalog_id": "demo/transactions_csv"},
        hints={},
    )
    ev_bad_sha, ev_bad = build_promotion_evidence(
        store, DEMO_DECODER.name, 1, registry=reg, fixtures=(bad_fx,)
    )
    assert ev_bad["all_fixtures_passed"] is False
    with pytest.raises(PromotionRefusedError):
        promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_bad_sha, registry=reg)

    # Success: promote v1
    prom1 = promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev1_sha, registry=reg)
    assert prom1["decoder_version"] == 1

    # 2. Build v2 evidence -> non-empty diff vs promoted v1
    ev2_sha, ev2 = build_promotion_evidence(store, DEMO_DECODER.name, 2, registry=reg)
    assert len(ev2["diffs"]) == 1

    # Refusal: unaccepted diff
    with pytest.raises(PromotionRefusedError):
        promote_decoder(store, DEMO_DECODER.name, 2, evidence_sha=ev2_sha, accept_diff=False, registry=reg)

    # Success: with accept_diff=True
    prom2 = promote_decoder(store, DEMO_DECODER.name, 2, evidence_sha=ev2_sha, accept_diff=True, registry=reg)
    assert prom2["decoder_version"] == 2
    assert prom2["accepted_diffs"] == 1


def test_cli_decode_and_decoders_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data_dir = tmp_path / "cli-lib"
    store = LibraryStore(data_dir, external_extractor_configured=False)
    doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="jan.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )

    rc = cli_main(["decode", "--data-dir", str(data_dir), "--decoder", DEMO_DECODER.name, "--document", doc.document_id])
    assert rc == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["decoded"] == 1

    # Idempotent re-run via --all skips already decoded doc
    rc2 = cli_main(["decode", "--data-dir", str(data_dir), "--decoder", DEMO_DECODER.name, "--all"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["skipped"] == 1

    # Evidence + promote + list
    rc_ev = cli_main(["decoders", "evidence", DEMO_DECODER.name, "1", "--data-dir", str(data_dir)])
    assert rc_ev == 0
    ev_out = json.loads(capsys.readouterr().out)
    ev_sha = ev_out["evidence_sha256"]

    rc_pr = cli_main(["decoders", "promote", DEMO_DECODER.name, "1", "--evidence", ev_sha, "--data-dir", str(data_dir)])
    assert rc_pr == 0
    assert json.loads(capsys.readouterr().out)["promoted"] is True

    rc_ls = cli_main(["decoders", "list", "--data-dir", str(data_dir)])
    assert rc_ls == 0
    ls_out = json.loads(capsys.readouterr().out)
    assert ls_out["catalog_ids"][0]["catalog_id"] == "demo/transactions_csv"
    assert ls_out["catalog_ids"][0]["status"] == "decoded"


# ---------------------------------------------------------------------------
# 7. Registry statuses & public catalog id mapping
# ---------------------------------------------------------------------------


def test_registry_statuses_and_statement_ordering(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "lib", external_extractor_configured=False)

    # 1. Statement with registered decoder (pending until promoted)
    store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="s1.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        artifact_family="transactions_csv",
        provenance={"provider": "demo", "artifact_id": "transactions_csv", "category": "statement"},
    )
    # 2. Missing statement (no decoder)
    store.ingest_bytes(
        b"%PDF-1.4\nmissing\n",
        filename="m1.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-beta",
        channel="statement_fetch",
        artifact_family="estatement",
        provenance={"provider": "bank-beta", "artifact_id": "monthly_pdf", "category": "statement"},
    )
    # 3. Not applicable (legal)
    store.ingest_bytes(
        b"%PDF-1.4\nterms\n",
        filename="terms.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-beta",
        channel="statement_fetch",
        artifact_family="other",
        provenance={"provider": "bank-beta", "artifact_id": "terms", "category": "legal"},
    )

    before = list_decoder_registry_status(store)
    by_cat = {item["catalog_id"]: item for item in before["catalog_ids"]}
    assert by_cat["demo/transactions_csv"]["status"] == "pending"
    assert by_cat["bank-beta/monthly_pdf"]["status"] == "missing"
    assert by_cat["bank-beta/terms"]["status"] == "not_applicable"
    # Statements come before non-statements
    assert before["catalog_ids"][-1]["catalog_id"] == "bank-beta/terms"

    # Public catalog id resolution helpers
    assert resolve_catalog_id(channel="synci", provider="synci", provenance={}) == "synci/capture"
    assert resolve_catalog_id(channel="portfolio_flex_export", provider="ibkr", provenance={}) == "ibkr/flex"
    assert is_not_applicable_catalog_id("bank-beta/terms", category="legal") is True
    assert is_not_applicable_catalog_id("bank-beta/screenshot", artifact_family="screenshot") is True


# ---------------------------------------------------------------------------
# 8. Internal API: scoping, promotion gate, PII stripping, read-time subaccounts, cursor
# ---------------------------------------------------------------------------


def _make_csv_with_pii(iban: str, number: str, holder: str, day: str, amount: str, closing: str) -> bytes:
    return (
        "# opening_balance: a1 2026-01-01 1000.00 EUR\n"
        f"# closing_balance: a1 2026-01-31 {closing} EUR\n"
        f"# account: ref=a1 currency=EUR product=checking iban={iban} number={number} holder={holder}\n"
        "date,description,amount,currency,running_balance,account_ref\n"
        f"{day},Nordic Grid,{amount},EUR,{closing},a1\n"
    ).encode()


def test_internal_extractions_scoping_pii_subaccounts_and_cursor(tmp_path: Path) -> None:
    data_dir = tmp_path / "api-lib"
    app = create_app(
        data_dir,
        auth_mode="single-user",
        local_user="alice",
        internal_consumer_tokens="bookkeeper:tok-secret-0123456789abcdef0123456789abcdef",
        worker_enabled=False,
    )
    store = LibraryStore(data_dir, external_extractor_configured=False)

    # Configure ledger + accounts: acct-granted is granted to bookkeeper; acct-ungranted is NOT.
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    store.upsert_account(
        account_id="acct-granted",
        institution="Bank Alpha",
        display_name="Granted Checking",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=["bookkeeper"],
    )
    store.upsert_account(
        account_id="acct-ungranted",
        institution="Bank Alpha",
        display_name="Ungranted Savings",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=[],
    )
    # Explicitly clear consumers_json on acct-ungranted so it is NOT granted to bookkeeper
    with store._tx() as conn:
        conn.execute(
            "UPDATE accounts SET consumers_json = '[\"other-consumer\"]' WHERE account_id = 'acct-ungranted'"
        )

    synthetic_iban = "EX" + "00" + "1234567890123456"
    csv1 = _make_csv_with_pii(synthetic_iban, "99887766", "Alice Example", "2026-01-10", "-42.10", "957.90")
    csv2 = _make_csv_with_pii(synthetic_iban, "99887766", "Alice Example", "2026-01-12", "-10.00", "990.00")
    csv3 = _make_csv_with_pii(synthetic_iban, "11223344", "Bob Example", "2026-01-15", "-5.00", "995.00")

    d1, _ = store.ingest_bytes(
        csv1,
        filename="d1.csv",
        account_id="acct-granted",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    d2, _ = store.ingest_bytes(
        csv2,
        filename="d2.csv",
        account_id="acct-granted",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    d_ungranted, _ = store.ingest_bytes(
        csv3,
        filename="d3.csv",
        account_id="acct-ungranted",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )

    # Decode all 3 documents, but DO NOT promote yet.
    assert process_pending_decode_once(store) == 3

    client = TestClient(app)
    headers = {"Authorization": "Bearer tok-secret-0123456789abcdef0123456789abcdef"}

    # Unauthorized request -> 401
    assert client.get("/internal/v1/extractions?consumer=bookkeeper").status_code == 401

    # Unpromoted decoder -> 0 extractions served
    res_unprom = client.get("/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper", headers=headers)
    assert res_unprom.status_code == 200
    assert res_unprom.json()["extractions"] == []

    # Promote DEMO_DECODER v1 (csv1/csv2 are independent statements with different closing/opening)
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha, accept_findings=True)

    # Now served: only the 2 docs from acct-granted (d_ungranted must NEVER appear)
    res1 = client.get("/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper", headers=headers)
    assert res1.status_code == 200
    body1 = res1.json()
    served_shas = [e["source_sha256"] for e in body1["extractions"]]
    assert set(served_shas) == {d1.source_sha256, d2.source_sha256}
    assert d_ungranted.source_sha256 not in served_shas

    # Explicit request for ungranted account -> empty
    res_ungr = client.get(
        "/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&account_id=acct-ungranted",
        headers=headers,
    )
    assert res_ungr.status_code == 200
    assert res_ungr.json()["extractions"] == []

    # PII stripped (no iban, number, holder anywhere in response)
    raw_json = res1.text
    assert synthetic_iban not in raw_json
    assert "99887766" not in raw_json
    assert "Alice Example" not in raw_json
    for ext in body1["extractions"]:
        for acc in ext["accounts"]:
            assert "iban" not in acc
            assert "number" not in acc
            assert "holder" not in acc

    # Before subaccount declaration: 0-subaccount account stays account-level "decoded"
    for ext in body1["extractions"]:
        assert ext["status"] == "decoded"
        assert ext["entries"][0]["subaccount_id"] is None

    # Declare a sub-account on acct-granted matching by account_number (NO re-decode!)
    store.set_account_subaccounts(
        "acct-granted",
        [
            {
                "subaccount_id": "eur-main",
                "label": "EUR Main",
                "kind": "checking",
                "currency": "EUR",
                "refs": [{"type": "account_number", "value": "99887766"}],
                "status": "active",
            }
        ],
        ledger_id="financial",
    )

    # Re-query without re-decoding -> now resolved to eur-main and status is decoded!
    res2 = client.get(
        f"/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&sha256={d1.source_sha256}",
        headers=headers,
    )
    assert res2.status_code == 200
    ext_after = res2.json()["extractions"][0]
    assert ext_after["status"] == "decoded"
    assert ext_after["entries"][0]["subaccount_id"] == "eur-main"
    assert ext_after["balances"][0]["subaccount_id"] == "eur-main"

    # Cursor pagination with limit=1
    page1 = client.get(
        "/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&account_id=acct-granted&limit=1",
        headers=headers,
    )
    assert page1.status_code == 200
    p1 = page1.json()
    assert len(p1["extractions"]) == 1
    assert p1["has_more"] is True
    assert p1["next_cursor"]

    page2 = client.get(
        f"/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&account_id=acct-granted&limit=1&after={p1['next_cursor']}",
        headers=headers,
    )
    assert page2.status_code == 200
    p2 = page2.json()
    assert len(p2["extractions"]) == 1
    assert p2["has_more"] is False
    assert p2["next_cursor"] is not None
    assert {p1["extractions"][0]["source_sha256"], p2["extractions"][0]["source_sha256"]} == {
        d1.source_sha256,
        d2.source_sha256,
    }

    # An extraction stored AFTER the consumer's cursor must be delivered on the next incremental read even
    # when its document was captured long before (an old document decoded later, e.g. a backfill).
    assert p2["promotion_epoch"] >= 1
    csv_late = _make_csv_with_pii(synthetic_iban, "99887766", "Alice Example", "2026-01-20", "-1.00", "999.00")
    d_late, _ = store.ingest_bytes(
        csv_late,
        filename="d-late.csv",
        account_id="acct-granted",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    with store._tx() as conn:
        conn.execute(
            "UPDATE documents SET captured_at = '2020-01-01T00:00:00Z' WHERE document_id = ?",
            (d_late.document_id,),
        )
    assert process_pending_decode_once(store) == 1
    end_cursor = p2["next_cursor"]
    tail = client.get(
        f"/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&account_id=acct-granted&after={end_cursor}",
        headers=headers,
    ).json()
    tail_shas = [e["source_sha256"] for e in tail["extractions"]]
    assert tail_shas == [d_late.source_sha256]

    # Invalid cursor -> 400
    assert (
        client.get(
            "/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&after=!!!not-a-cursor!!!",
            headers=headers,
        ).status_code
        == 400
    )

    # Authenticated owner API GET /api/decoders
    dec_res = client.get("/api/decoders?ledger_id=financial")
    assert dec_res.status_code == 200
    dec_body = dec_res.json()
    assert dec_body["catalog_ids"][0]["catalog_id"] == "demo/transactions_csv"
    assert dec_body["catalog_ids"][0]["status"] == "decoded"


def test_read_time_subaccount_product_currency_and_unique_currency_fallback(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "sub-lib", external_extractor_configured=False)
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    store.upsert_account(
        account_id="acct-multi",
        institution="Bank Alpha",
        display_name="Multi",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=["bookkeeper"],
    )
    csv_prod = (
        b"# opening_balance: a1 2026-01-01 100.00 EUR\n"
        b"# closing_balance: a1 2026-01-31 90.00 EUR\n"
        b"# account: ref=a1 currency=EUR product=savings\n"
        b"date,description,amount,currency,running_balance,account_ref\n"
        b"2026-01-10,Transfer,-10.00,EUR,90.00,a1\n"
    )
    doc, _ = store.ingest_bytes(
        csv_prod,
        filename="multi.csv",
        account_id="acct-multi",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    process_pending_decode_once(store)
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha)

    # Two EUR sub-accounts distinguished by kind (product): checking vs savings
    store.set_account_subaccounts(
        "acct-multi",
        [
            {"subaccount_id": "eur-checking", "label": "EUR Checking", "kind": "checking", "currency": "EUR", "refs": []},
            {"subaccount_id": "eur-savings", "label": "EUR Savings", "kind": "savings", "currency": "EUR", "refs": []},
        ],
        ledger_id="financial",
    )
    res = list_extractions_internal(store, ledger_id="financial", consumer="bookkeeper", sha256=doc.source_sha256)
    assert res["extractions"][0]["entries"][0]["subaccount_id"] == "eur-savings"
    assert res["extractions"][0]["status"] == "decoded"


# ---------------------------------------------------------------------------
# 9. Promotion gate hardening (1a, 1b, 1c, 1d)
# ---------------------------------------------------------------------------


def test_promotion_refuses_stale_evidence_when_promoted_version_changed(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "stale-lib", external_extractor_configured=False)
    store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="jan.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )

    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)

    def _decode_v2(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        out = DEMO_DECODER.decode(data, facts, hints)
        out["decoder_version"] = 2
        out["notes"] = ["v2"]
        return out

    v2_fixture = DecoderFixture(
        name="demo-v2-fixture",
        data=DEMO_FIXTURES[0].data,
        facts=DEMO_FIXTURES[0].facts,
        hints=DEMO_FIXTURES[0].hints,
        expected={**DEMO_FIXTURES[0].expected, "decoder_version": 2, "notes": ["v2"]},
    )
    reg.register(
        DecoderSpec(
            name=DEMO_DECODER.name,
            version=2,
            catalog_ids=DEMO_DECODER.catalog_ids,
            source_kind=DEMO_DECODER.source_kind,
            decode=_decode_v2,
            detect=DEMO_DECODER.detect,
            fixtures=(v2_fixture,),
        )
    )

    # Build v2 evidence BEFORE v1 is promoted (previous_promoted_version is None)
    ev2_stale_sha, ev2_stale = build_promotion_evidence(store, DEMO_DECODER.name, 2, registry=reg)
    assert ev2_stale["previous_promoted_version"] is None

    # Build v1 evidence and promote v1
    ev1_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1, registry=reg)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev1_sha, registry=reg)

    # Promoting v2 with stale evidence must be refused
    with pytest.raises(PromotionRefusedError, match="stale"):
        promote_decoder(store, DEMO_DECODER.name, 2, evidence_sha=ev2_stale_sha, accept_diff=True, registry=reg)


def test_promotion_refuses_missing_mismatched_or_ungoldened_fixtures_and_unexpected_failed_status(
    tmp_path: Path,
) -> None:
    store = LibraryStore(tmp_path / "fx-lib", external_extractor_configured=False)
    reg = DecoderRegistry()

    # Zero fixtures -> refused
    no_fx_spec = DecoderSpec(
        name="no-fx-dec",
        version=1,
        catalog_ids=("demo/no_fx",),
        source_kind="export",
        decode=DEMO_DECODER.decode,
        fixtures=(),
    )
    reg.register(no_fx_spec)
    ev_nofx_sha, _ = build_promotion_evidence(store, "no-fx-dec", 1, registry=reg)
    with pytest.raises(PromotionRefusedError, match="zero fixtures"):
        promote_decoder(store, "no-fx-dec", 1, evidence_sha=ev_nofx_sha, registry=reg)

    # Fixture without expected golden -> fails fixture run & promotion refused
    ungoldened_fx = DecoderFixture(
        name="ungoldened",
        data=DEMO_FIXTURES[0].data,
        facts=DEMO_FIXTURES[0].facts,
        hints={},
        expected=None,
    )
    ungoldened_spec = DecoderSpec(
        name="ungoldened-dec",
        version=1,
        catalog_ids=("demo/ungoldened",),
        source_kind="export",
        decode=DEMO_DECODER.decode,
        fixtures=(ungoldened_fx,),
    )
    reg.register(ungoldened_spec)
    ev_ug_sha, ev_ug = build_promotion_evidence(store, "ungoldened-dec", 1, registry=reg)
    assert ev_ug["all_fixtures_passed"] is False
    with pytest.raises(PromotionRefusedError):
        promote_decoder(store, "ungoldened-dec", 1, evidence_sha=ev_ug_sha, registry=reg)

    # Mismatched fixtures in evidence (different fixture id/count vs spec) -> refused
    reg.register(DEMO_DECODER)
    other_fx = DecoderFixture(
        name="different_fixture_id",
        data=DEMO_FIXTURES[0].data,
        facts=DEMO_FIXTURES[0].facts,
        hints={},
        expected=DEMO_FIXTURES[0].expected,
    )
    ev_mismatch_sha, ev_mismatch = build_promotion_evidence(
        store, DEMO_DECODER.name, 1, registry=reg, fixtures=(other_fx,)
    )
    assert ev_mismatch["all_fixtures_passed"] is True
    with pytest.raises(PromotionRefusedError, match="do not match"):
        promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_mismatch_sha, registry=reg)

    # Fixture returning status='failed' when golden says 'decoded' -> fails; when golden says 'failed' -> passes
    def _returns_failed(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        _ = (data, facts, hints)
        return {
            "schema": "extraction/1",
            "decoder": "fail-status-dec",
            "decoder_version": 1,
            "source_sha256": _SAMPLE_SHA,
            "catalog_id": "demo/fail_status",
            "source_kind": "export",
            "status": "failed",
            "error": "unsupported_layout",
            "period": {"start": None, "end": None},
            "accounts": [],
            "entries": [],
            "balances": [],
            "notes": [],
            "feed": None,
        }

    expected_failed = _returns_failed(b"", {}, {})
    fail_spec_matching = DecoderSpec(
        name="fail-status-dec",
        version=1,
        catalog_ids=("demo/fail_status",),
        source_kind="export",
        decode=_returns_failed,
        fixtures=(
            DecoderFixture(
                name="explicit_failed_golden",
                data=b"bad",
                facts={},
                hints={},
                expected=expected_failed,
            ),
        ),
    )
    reg.register(fail_spec_matching)
    _, ev_ok_fail = build_promotion_evidence(store, "fail-status-dec", 1, registry=reg)
    assert ev_ok_fail["all_fixtures_passed"] is True

    # If golden expects decoded, failed output must NOT pass
    fail_spec_mismatch = DecoderSpec(
        name="fail-status-mismatch",
        version=1,
        catalog_ids=("demo/fail_status_m",),
        source_kind="export",
        decode=_returns_failed,
        fixtures=(
            DecoderFixture(
                name="expects_decoded",
                data=b"bad",
                facts={},
                hints={},
                expected={**expected_failed, "decoder": "fail-status-mismatch", "status": "decoded", "error": ""},
            ),
        ),
    )
    reg.register(fail_spec_mismatch)
    _, ev_bad_fail = build_promotion_evidence(store, "fail-status-mismatch", 1, registry=reg)
    assert ev_bad_fail["all_fixtures_passed"] is False


def test_promotion_refuses_findings_unless_accepted_and_records_accepted_json(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "findings-lib", external_extractor_configured=False)
    # Ingest a CSV with a reconcile failure (closing balance != opening + entries)
    broken_csv = (
        b"# account: checking-eur EUR product=checking\n"
        b"# opening_balance: checking-eur 2026-10-01 1000.00 EUR\n"
        b"# closing_balance: checking-eur 2026-10-31 9999.00 EUR\n"
        b"date,description,amount,currency,running_balance,account_ref\n"
        b"2026-10-05,Nordic Grid Utility,-50.00,EUR,950.00,checking-eur\n"
    )
    store.ingest_bytes(
        broken_csv,
        filename="broken.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )
    # Also ingest a corrupt CSV that causes a `failed` decode
    store.ingest_bytes(
        b"not,the,right,header\n1,2,3,4\n",
        filename="corrupt.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )

    ev_sha, ev = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    assert ev["counts_by_status"]["failed"] == 1
    assert len(ev["reconcile_failures"]) == 1

    # Refused without accept_findings (even if accept_diff=True)
    with pytest.raises(PromotionRefusedError, match="accept-findings"):
        promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha, accept_diff=True)

    # Accepted with accept_findings=True, and accepted_json recorded in decoder_promotions
    prom = promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha, accept_findings=True)
    assert prom["decoder_version"] == 1
    with store._read_conn() as conn:
        row = conn.execute(
            "SELECT accepted_json FROM decoder_promotions WHERE decoder = ? ORDER BY id DESC LIMIT 1",
            (DEMO_DECODER.name,),
        ).fetchone()
    assert row is not None
    accepted = json.loads(row["accepted_json"])
    assert accepted["accept_findings"] is True
    assert accepted["failed_count"] == 1
    assert len(accepted["reconcile_failures"]) == 1


def test_promotion_evidence_survives_gc_before_promotion(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "ev-gc-lib", external_extractor_configured=False)
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    assert store.cas.has(ev_sha) is True

    # GC BEFORE promotion must keep the evidence blob
    gc_res = store.gc_unreferenced_cas()
    assert gc_res["deleted_blobs"] == 0
    assert store.cas.has(ev_sha) is True

    # Promotion succeeds using the surviving evidence
    prom = promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha)
    assert prom["evidence_sha256"] == ev_sha


# ---------------------------------------------------------------------------
# 10. Privacy of served payloads (2a, 2b, 2c)
# ---------------------------------------------------------------------------


def test_failed_extraction_uses_machine_error_code_and_never_leaks_pii_input(tmp_path: Path) -> None:
    # validate_extraction rejects raw exception text / spaces / long strings
    with pytest.raises(ExtractionValidationError):
        validate_extraction(_valid_payload(status="failed", error="ValueError: # account: iban=EX00123"))
    with pytest.raises(ExtractionValidationError):
        validate_extraction(_valid_payload(status="failed", error="a" * 65))

    # Repro from review: malformed `# account: iban=... number=... holder=...` line
    data_dir = tmp_path / "pii-err-lib"
    app = create_app(
        data_dir,
        auth_mode="single-user",
        local_user="alice",
        internal_consumer_tokens="bookkeeper:tok-secret-0123456789abcdef0123456789abcdef",
        worker_enabled=False,
    )
    store = LibraryStore(data_dir, external_extractor_configured=False)
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    store.upsert_account(
        account_id="acct-granted",
        institution="Bank Alpha",
        display_name="Granted",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=["bookkeeper"],
    )
    malformed_iban = "EX" + "99" + "0000111122223333"
    malformed_csv = (
        f"# account: iban={malformed_iban} number=77665544 holder=SecretHolderName\n"
        "date,description,amount,currency,running_balance,account_ref\n"
    ).encode()
    doc, _ = store.ingest_bytes(
        malformed_csv,
        filename="bad_account_line.csv",
        account_id="acct-granted",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    assert process_pending_decode_once(store) == 1
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha, accept_findings=True)

    client = TestClient(app)
    headers = {"Authorization": "Bearer tok-secret-0123456789abcdef0123456789abcdef"}
    res = client.get(
        f"/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&sha256={doc.source_sha256}",
        headers=headers,
    )
    assert res.status_code == 200
    assert malformed_iban not in res.text
    assert "77665544" not in res.text
    assert "SecretHolderName" not in res.text
    assert "# account:" not in res.text
    ext = res.json()["extractions"][0]
    assert ext["status"] == "failed"
    assert ext["error"] == "decoder_exception:valueerror"


def test_account_ref_is_payload_local_key_and_not_used_for_subaccount_matching(tmp_path: Path) -> None:
    # Reject invalid account ref (too long, uppercase, spaces, IBAN-like)
    for bad_ref in ("EX" + "00" + "1234567890123456", "ACCT-UPPER", "has space", "a" * 17):
        bad = _valid_payload()
        bad["accounts"][0]["ref"] = bad_ref
        bad["entries"][0]["account_ref"] = bad_ref
        bad["balances"][0]["account_ref"] = bad_ref
        bad["balances"][1]["account_ref"] = bad_ref
        with pytest.raises(ExtractionValidationError):
            validate_extraction(bad)

    # Sub-account resolution must NOT match on `accounts[].ref`
    store = LibraryStore(tmp_path / "ref-lib", external_extractor_configured=False)
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    store.upsert_account(
        account_id="acct-ref",
        institution="Bank Alpha",
        display_name="Ref Test",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=["bookkeeper"],
    )
    # Two EUR checking subaccounts, one with ref matching `a1`; extraction has no iban/number
    store.set_account_subaccounts(
        "acct-ref",
        [
            {
                "subaccount_id": "sub-one",
                "label": "One",
                "kind": "checking",
                "currency": "EUR",
                "refs": [{"type": "feed_account", "value": "a1"}],
            },
            {
                "subaccount_id": "sub-two",
                "label": "Two",
                "kind": "checking",
                "currency": "EUR",
                "refs": [],
            },
        ],
        ledger_id="financial",
    )
    csv_no_id = (
        b"# opening_balance: a1 2026-01-01 100.00 EUR\n"
        b"# closing_balance: a1 2026-01-31 90.00 EUR\n"
        b"# account: ref=a1 currency=EUR product=checking\n"
        b"date,description,amount,currency,running_balance,account_ref\n"
        b"2026-01-10,Coffee,-10.00,EUR,90.00,a1\n"
    )
    doc, _ = store.ingest_bytes(
        csv_no_id,
        filename="noid.csv",
        account_id="acct-ref",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    process_pending_decode_once(store)
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha)

    res = list_extractions_internal(store, ledger_id="financial", consumer="bookkeeper", sha256=doc.source_sha256)
    ext = res["extractions"][0]
    # Because ref is payload-local and there are 2 EUR checking subaccounts, it must stay unassigned!
    assert ext["status"] == "unassigned"
    assert ext["entries"][0]["subaccount_id"] is None


def test_privacy_boundary_strips_own_account_pii_and_preserves_transaction_content(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "priv-boundary-lib", external_extractor_configured=False)
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    store.upsert_account(
        account_id="acct-priv",
        institution="Bank Alpha",
        display_name="Priv Test",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=["bookkeeper"],
    )
    reg = DecoderRegistry()

    own_iban = "EX" + "00" + "OWNIBAN123456"
    cpty_iban = "EX" + "00" + "CPTY99990000"

    def _decode_rich(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        _ = (data, facts, hints)
        return _valid_payload(
            decoder="rich-dec",
            source_sha256=doc.source_sha256 if "doc" in locals() else _SAMPLE_SHA,
            catalog_id="demo/rich",
            accounts=[
                {
                    "ref": "a1",
                    "currency": "EUR",
                    "iban": own_iban,
                    "number": "OWN-NUM-999",
                    "product": "checking",
                    "section": "",
                    "holder": "Own Holder",
                }
            ],
            entries=[
                {
                    **_valid_payload()["entries"][0],
                    "description": f"Transfer to counterparty {cpty_iban}",
                    "counterparty": "Counterparty Utility GmbH",
                    "meta": {"counterparty_iban": cpty_iban},
                }
            ],
        )

    rich_fx_expected = _decode_rich(b"x", {}, {})
    rich_spec = DecoderSpec(
        name="rich-dec",
        version=1,
        catalog_ids=("demo/rich",),
        source_kind="export",
        decode=lambda d, f, h: {**_decode_rich(d, f, h), "source_sha256": f.get("source_sha256", _SAMPLE_SHA)},
        fixtures=(
            DecoderFixture(
                name="rich_fx",
                data=b"x",
                facts={"source_sha256": _SAMPLE_SHA},
                hints={},
                expected=rich_fx_expected,
            ),
        ),
    )
    reg.register(rich_spec)
    doc, _ = store.ingest_bytes(
        b"rich-content",
        filename="rich.bin",
        account_id="acct-priv",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "rich"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    ev_sha, _ = build_promotion_evidence(store, "rich-dec", 1, registry=reg)
    promote_decoder(store, "rich-dec", 1, evidence_sha=ev_sha, registry=reg)

    res = list_extractions_internal(store, ledger_id="financial", consumer="bookkeeper", sha256=doc.source_sha256)
    raw_text = json.dumps(res)
    # Own-account identifiers stripped
    assert own_iban not in raw_text
    assert "OWN-NUM-999" not in raw_text
    assert "Own Holder" not in raw_text
    # Transaction content preserved as stated
    ent = res["extractions"][0]["entries"][0]
    assert ent["description"] == f"Transfer to counterparty {cpty_iban}"
    assert ent["counterparty"] == "Counterparty Utility GmbH"
    assert ent["meta"] == {"counterparty_iban": cpty_iban}


# ---------------------------------------------------------------------------
# 11. Cursor: AUTOINCREMENT seq, multi-account bindings, tail polling (3a, 3b, 3c)
# ---------------------------------------------------------------------------


def test_cursor_autoincrement_prevents_reuse_after_purge(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "autoinc-lib", external_extractor_configured=False)
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    store.upsert_account(
        account_id="acct-a",
        institution="Bank Alpha",
        display_name="A",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="demo",
        consumers=["bookkeeper"],
    )
    csv1 = _make_csv_with_pii("", "111", "", "2026-01-10", "-10.00", "990.00")
    csv2 = _make_csv_with_pii("", "111", "", "2026-01-11", "-20.00", "980.00")
    d1, _ = store.ingest_bytes(
        csv1,
        filename="d1.csv",
        account_id="acct-a",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    assert process_pending_decode_once(store) == 1
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha)

    p1 = list_extractions_internal(store, ledger_id="financial", consumer="bookkeeper")
    assert len(p1["extractions"]) == 1
    tail_cursor = p1["next_cursor"]
    assert tail_cursor is not None

    # Purge d1 (deletes the only row in `extractions`)
    store.trash_document("alice", d1.document_id)
    store.purge_trashed_document("alice", d1.document_id)

    # Ingest and decode d2 -> AUTOINCREMENT must NOT reuse seq=1
    d2, _ = store.ingest_bytes(
        csv2,
        filename="d2.csv",
        account_id="acct-a",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    assert process_pending_decode_once(store) == 1

    p2 = list_extractions_internal(store, ledger_id="financial", consumer="bookkeeper", after=tail_cursor)
    assert [e["source_sha256"] for e in p2["extractions"]] == [d2.source_sha256]


def test_cursor_multi_account_binding_across_page_boundary_and_tail_polling(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "multi-bind-lib", external_extractor_configured=False)
    with store._tx() as conn:
        conn.execute(
            "UPDATE ledgers SET consumers_json = ? WHERE ledger_id = 'financial'",
            (json.dumps(["bookkeeper"]),),
        )
    for acct_id in ("acct-1", "acct-2"):
        store.upsert_account(
            account_id=acct_id,
            institution="Bank Alpha",
            display_name=acct_id,
            account_class="cash",
            owner_scope="ledger",
            channel="statement_fetch",
            provider="demo",
            consumers=["bookkeeper"],
        )
    store.set_account_subaccounts(
        "acct-1",
        [{"subaccount_id": "sub-a1", "label": "A1", "kind": "checking", "currency": "EUR", "refs": []}],
        ledger_id="financial",
    )
    store.set_account_subaccounts(
        "acct-2",
        [{"subaccount_id": "sub-a2", "label": "A2", "kind": "checking", "currency": "EUR", "refs": []}],
        ledger_id="financial",
    )

    shared_csv = _make_csv_with_pii("", "", "", "2026-01-10", "-10.00", "990.00")
    d1, _ = store.ingest_bytes(
        shared_csv,
        filename="shared.csv",
        account_id="acct-1",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    d2, _ = store.ingest_bytes(
        shared_csv,
        filename="shared.csv",
        account_id="acct-2",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    assert d1.source_sha256 == d2.source_sha256
    assert process_pending_decode_once(store) >= 1
    ev_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev_sha)

    # Page with limit=1 across the two bindings of the same sha
    page1 = list_extractions_internal(store, ledger_id="financial", consumer="bookkeeper", limit=1)
    assert len(page1["extractions"]) == 1
    assert page1["has_more"] is True
    assert page1["next_cursor"] is not None
    assert page1["extractions"][0]["account_id"] == "acct-1"
    assert page1["extractions"][0]["document_id"] == d1.document_id
    assert page1["extractions"][0]["entries"][0]["subaccount_id"] == "sub-a1"

    page2 = list_extractions_internal(
        store, ledger_id="financial", consumer="bookkeeper", limit=1, after=page1["next_cursor"]
    )
    assert len(page2["extractions"]) == 1
    assert page2["has_more"] is False
    assert page2["next_cursor"] is not None
    assert page2["extractions"][0]["account_id"] == "acct-2"
    assert page2["extractions"][0]["document_id"] == d2.document_id
    assert page2["extractions"][0]["entries"][0]["subaccount_id"] == "sub-a2"

    # Empty tail poll echoes the request cursor
    empty_tail = list_extractions_internal(
        store, ledger_id="financial", consumer="bookkeeper", after=page2["next_cursor"]
    )
    assert empty_tail["extractions"] == []
    assert empty_tail["has_more"] is False
    assert empty_tail["next_cursor"] == page2["next_cursor"]

    # Later decode is picked up from the tail without re-serving earlier items
    late_csv = _make_csv_with_pii("", "", "", "2026-01-15", "-5.00", "995.00")
    d3, _ = store.ingest_bytes(
        late_csv,
        filename="late.csv",
        account_id="acct-1",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        accounting_role="bind",
        allowed_consumers=["bookkeeper"],
    )
    assert process_pending_decode_once(store) == 1
    next_tail = list_extractions_internal(
        store, ledger_id="financial", consumer="bookkeeper", after=empty_tail["next_cursor"]
    )
    assert [e["source_sha256"] for e in next_tail["extractions"]] == [d3.source_sha256]


# ---------------------------------------------------------------------------
# 12. Orphans on delete_document + GC (4) & No detect under write lock (5)
# ---------------------------------------------------------------------------


def test_delete_document_followed_by_gc_leaves_no_orphan_extractions(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "orphan-lib", external_extractor_configured=False)
    doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="jan.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
    )
    res = decode_document(store, doc.document_id, DEMO_DECODER)
    payload_sha = res["payload_sha256"]
    assert get_extraction_row(store, doc.source_sha256, DEMO_DECODER.name, 1) is not None
    assert store.cas.has(payload_sha) is True

    assert store.delete_document(doc.document_id) is True
    store.gc_unreferenced_cas()

    assert get_extraction_row(store, doc.source_sha256, DEMO_DECODER.name, 1) is None
    assert store.cas.has(doc.source_sha256) is False
    assert store.cas.has(payload_sha) is False


def test_ingest_never_calls_detect_under_write_lock_and_worker_handles_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detect_calls: list[str] = []

    def _spy_detect(data: bytes, facts: dict[str, Any]) -> bool | None:
        detect_calls.append(str(facts.get("source_sha256") or ""))
        return DEMO_DECODER.detect(data, facts) if DEMO_DECODER.detect else False

    spy_spec = DecoderSpec(
        name=DEMO_DECODER.name,
        version=DEMO_DECODER.version,
        catalog_ids=DEMO_DECODER.catalog_ids,
        source_kind=DEMO_DECODER.source_kind,
        decode=DEMO_DECODER.decode,
        detect=_spy_detect,
        fixtures=DEMO_DECODER.fixtures,
    )
    reg = DecoderRegistry()
    reg.register(spy_spec)
    monkeypatch.setattr("accounts_library.decode_service.get_default_registry", lambda: reg)

    store = LibraryStore(tmp_path / "no-detect-lock-lib", external_extractor_configured=False)
    doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="manual.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
    )
    # Ingest must NOT have called detect()
    assert detect_calls == []

    # Worker runs detect(), stamps catalog_id, and decodes
    assert process_pending_decode_once(store, registry=reg) == 1
    assert len(detect_calls) == 1
    row = get_extraction_row(store, doc.source_sha256, DEMO_DECODER.name, 1)
    assert row is not None and row["status"] == "decoded"
    with store._read_conn() as conn:
        prov = json.loads(
            conn.execute("SELECT provenance_json FROM documents WHERE document_id = ?", (doc.document_id,)).fetchone()[0]
        )
    assert prov["decode_detect_status"] == "matched"
    assert prov["decode_stamped_catalog_id"] == "demo/transactions_csv"


# ---------------------------------------------------------------------------
# 13. Nits (6): literal demo golden, ledger_id in evidence, cursor-only 400
# ---------------------------------------------------------------------------


def test_demo_fixture_golden_is_literal_and_not_computed() -> None:
    import inspect

    from accounts_library.decoders import demo as demo_mod

    src = inspect.getsource(demo_mod)
    assert "expected=decode_demo_transactions_csv(" not in src


def test_build_promotion_evidence_accepts_ledger_id(tmp_path: Path) -> None:
    import inspect

    sig = inspect.signature(build_promotion_evidence)
    assert "ledger_id" in sig.parameters
    store = LibraryStore(tmp_path / "ledger-ev-lib", external_extractor_configured=False)
    ev_sha, ev = build_promotion_evidence(store, DEMO_DECODER.name, 1, ledger_id="financial")
    assert ev_sha
    assert ev["all_fixtures_passed"] is True


def test_internal_extractions_only_maps_cursor_errors_to_400(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_dir = tmp_path / "err-map-lib"
    app = create_app(
        data_dir,
        auth_mode="single-user",
        local_user="alice",
        internal_consumer_tokens="bookkeeper:tok-secret-0123456789abcdef0123456789abcdef",
        worker_enabled=False,
    )
    client = TestClient(app, raise_server_exceptions=False)
    headers = {"Authorization": "Bearer tok-secret-0123456789abcdef0123456789abcdef"}

    # Malformed cursor -> 400 invalid_cursor without detail leak
    r_bad = client.get(
        "/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper&after=!!!bad!!!",
        headers=headers,
    )
    assert r_bad.status_code == 400
    assert r_bad.json() == {"error": "invalid_cursor"}

    # Non-cursor ValueError -> 500 without leaking secret detail
    def _boom(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ValueError("internal secret detail")

    monkeypatch.setattr("accounts_library.web_api.list_extractions_internal", _boom)
    r_500 = client.get(
        "/internal/v1/extractions?ledger_id=financial&consumer=bookkeeper",
        headers=headers,
    )
    assert r_500.status_code == 500
    assert "internal secret detail" not in r_500.text


# ---------------------------------------------------------------------------
# Re-review fixes (round 2)
# ---------------------------------------------------------------------------


def _ingest_demo(store: LibraryStore, data: bytes, name: str, **kw: Any) -> Any:
    doc, _ = store.ingest_bytes(
        data,
        filename=name,
        account_id=kw.pop("account_id", "acct-alpha"),
        owner_scope=kw.pop("owner_scope", "ledger"),
        uploaded_by=kw.pop("uploaded_by", "alice"),
        provider="demo",
        channel="statement_fetch",
        provenance={"provider": "demo", "artifact_id": "transactions_csv"},
        **kw,
    )
    return doc


def test_registry_status_is_scoped_to_the_caller(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "scope-lib", external_extractor_configured=False)
    _ingest_demo(store, DEMO_SAMPLE_CSV, "ledger.csv")
    _ingest_demo(store, DEMO_SAMPLE_CSV + b"\n", "alice-private.csv", owner_scope="private", uploaded_by="alice")

    def count(**kw: Any) -> int:
        status = list_decoder_registry_status(store, ledger_id="financial", **kw)
        return sum(i["document_count"] for i in status["catalog_ids"] if i["catalog_id"] == "demo/transactions_csv")

    assert count() == 2  # operator CLI view
    assert count(person="alice") == 2  # own private document included
    assert count(person="bob") == 1  # never another person's private document


def test_promotion_refuses_unregistered_evidence_and_unreconciled_status(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "forged-lib", external_extractor_configured=False)
    _ingest_demo(store, DEMO_SAMPLE_CSV, "jan.csv")
    ev_sha, ev = build_promotion_evidence(store, DEMO_DECODER.name, 1)

    # A blob with identical evidence content that `decoders evidence` did not register is refused.
    forged = dict(ev)
    forged["document_count"] = 0
    forged_bytes = canonical_json(forged)
    forged_doc = _ingest_demo(store, forged_bytes, "forged.json")
    with pytest.raises(PromotionRefusedError, match="not produced by"):
        promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=forged_doc.source_sha256)

    # Registered evidence whose decodes were `unreconciled` is a finding.
    reg = DecoderRegistry()

    def _unreconciled(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        out = DEMO_DECODER.decode(data, facts, hints)
        out["status"] = "unreconciled"
        return out

    fixture = DecoderFixture(
        name="unreconciled-fixture",
        data=DEMO_FIXTURES[0].data,
        facts=DEMO_FIXTURES[0].facts,
        hints=DEMO_FIXTURES[0].hints,
        expected={**DEMO_FIXTURES[0].expected, "status": "unreconciled"},
    )
    reg.register(
        DecoderSpec(
            name=DEMO_DECODER.name,
            version=1,
            catalog_ids=DEMO_DECODER.catalog_ids,
            source_kind=DEMO_DECODER.source_kind,
            decode=_unreconciled,
            detect=DEMO_DECODER.detect,
            fixtures=(fixture,),
        )
    )
    store2 = LibraryStore(tmp_path / "unrec-lib", external_extractor_configured=False)
    _ingest_demo(store2, DEMO_SAMPLE_CSV, "jan.csv")
    ev2_sha, ev2 = build_promotion_evidence(store2, DEMO_DECODER.name, 1, registry=reg)
    assert ev2["counts_by_status"]["unreconciled"] == 1
    with pytest.raises(PromotionRefusedError, match="unreconciled=1"):
        promote_decoder(store2, DEMO_DECODER.name, 1, evidence_sha=ev2_sha, registry=reg)
    promote_decoder(store2, DEMO_DECODER.name, 1, evidence_sha=ev2_sha, accept_findings=True, registry=reg)


def test_promotion_refuses_evidence_reused_after_rollback(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "rollback-lib", external_extractor_configured=False)
    _ingest_demo(store, DEMO_SAMPLE_CSV, "jan.csv")
    ev1_sha, _ = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev1_sha)
    # Re-promoting v1 with fresh evidence records a new promotion; the old evidence is now stale
    # even though the promoted *version* is unchanged.
    ev1b_sha, ev1b = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    assert ev1b["previous_promoted_version"] == 1
    promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev1b_sha)
    with pytest.raises(PromotionRefusedError, match="stale"):
        promote_decoder(store, DEMO_DECODER.name, 1, evidence_sha=ev1b_sha)


def test_conflicting_stated_refs_never_fall_through_to_currency() -> None:
    from accounts_library.decode_service import resolve_extraction_account_subaccount

    subs = [
        {"subaccount_id": "sub-a", "currency": "EUR", "kind": "checking", "status": "active",
         "refs": [{"type": "iban", "value": "EX00111"}]},
        {"subaccount_id": "sub-b", "currency": "EUR", "kind": "checking", "status": "closed",
         "refs": [{"type": "account_number", "value": "9999"}]},
    ]
    conflicting = {"ref": "a1", "currency": "EUR", "product": "checking", "iban": "EX00111", "number": "9999"}
    assert resolve_extraction_account_subaccount(subs, conflicting) is None
    assert resolve_extraction_account_subaccount(subs, {**conflicting, "number": ""}) == "sub-a"
    assert resolve_extraction_account_subaccount(subs, {**conflicting, "iban": ""}) == "sub-b"

    from accounts_library.subaccounts import match_subaccount_refs

    both = {"iban": "EX00111", "account_number": "9999"}
    assert match_subaccount_refs((s for s in subs), both) == {"sub-a", "sub-b"}  # generators are materialized


def test_entry_account_ref_must_be_declared_even_when_accounts_is_empty() -> None:
    payload = _valid_payload()
    payload["accounts"] = []
    with pytest.raises(ExtractionValidationError, match="not declared"):
        validate_extraction(payload)


def test_evidence_continuity_follows_stated_period_not_upload_order(tmp_path: Path) -> None:
    def month(opening: str, closing: str, start: str, end: str) -> bytes:
        return (
            "# account: a1 EUR product=checking\n"
            f"# period: {start} {end}\n"
            f"# opening_balance: a1 {start} {opening} EUR\n"
            f"# closing_balance: a1 {end} {closing} EUR\n"
            "date,description,amount,currency,running_balance,account_ref\n"
            f"{start},Nordic Grid Utility,{Decimal(closing) - Decimal(opening):.2f},EUR,{closing},a1\n"
        ).encode()

    from decimal import Decimal

    store = LibraryStore(tmp_path / "order-lib", external_extractor_configured=False)
    # The catalog's period metadata is wrong (as for an upload filed under the wrong month):
    # continuity must follow the period each document states, joining Oct -> Nov.
    nov = _ingest_demo(store, month("900.00", "800.00", "2026-11-01", "2026-11-30"), "b.csv")
    _ingest_demo(store, month("1000.00", "900.00", "2026-10-01", "2026-10-31"), "a.csv")
    with store._tx() as conn:
        conn.execute(
            "UPDATE documents SET period_start = '2026-09-01', period_end = '2026-09-30' WHERE document_id = ?",
            (nov.document_id,),
        )
    _, ev = build_promotion_evidence(store, DEMO_DECODER.name, 1)
    assert ev["counts_by_status"]["decoded"] == 2
    assert ev["reconcile_failures"] == []
    assert ev["continuity_breaks"] == []


def test_registry_lists_catalogless_uploads_and_uses_provider_catalog_categories(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "unstamped-lib", external_extractor_configured=False)
    store.upsert_account(
        account_id="acct-alpha",
        institution="Bank Beta",
        display_name="Alpha Checking",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="bank-beta",
    )
    store.upsert_provider_catalog(
        {
            "bank-beta": {
                "id": "bank-beta",
                "artifacts": [
                    {"id": "terms_doc", "category": "legal"},
                    {"id": "monthly_pdf", "category": "statement"},
                ],
            }
        },
        source="collector",
    )

    # Unstamped manual upload (no provenance artifact_id, no decode_stamped_catalog_id)
    store.ingest_bytes(
        b"%PDF-1.4\nmanual statement\n",
        filename="manual-statement.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        artifact_family="statement",
        provenance={},
    )
    # Private unstamped upload belonging to alice (must not leak to bob)
    store.ingest_bytes(
        b"%PDF-1.4\nalice private statement\n",
        filename="alice-private.pdf",
        account_id="acct-alpha",
        owner_scope="private",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        artifact_family="statement",
        provenance={},
    )
    # Collector doc whose category comes only from stored provider_catalog (not provenance)
    store.ingest_bytes(
        b"%PDF-1.4\nlegal terms\n",
        filename="terms-2026.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="bank-beta",
        channel="statement_fetch",
        artifact_family="other",
        provenance={"provider": "bank-beta", "artifact_id": "terms_doc"},
    )

    status_all = list_decoder_registry_status(store, ledger_id="financial")
    by_cat = {i["catalog_id"]: i for i in status_all["catalog_ids"]}
    assert by_cat["upload/unstamped"]["status"] == "missing"
    assert by_cat["upload/unstamped"]["document_count"] == 2
    assert by_cat["upload/unstamped"]["is_statement"] is True
    assert by_cat["bank-beta/terms_doc"]["status"] == "not_applicable"

    status_bob = list_decoder_registry_status(store, ledger_id="financial", person="bob")
    by_cat_bob = {i["catalog_id"]: i for i in status_bob["catalog_ids"]}
    assert by_cat_bob["upload/unstamped"]["document_count"] == 1

    # Mixed screenshot + statement unstamped uploads on the same channel split into
    # `<channel>/unstamped` (`missing`) for statement-like docs and `<channel>/not_applicable`
    # (`not_applicable`) for non-statement docs.
    store.ingest_bytes(
        b"\x89PNG\r\n\x1a\nfake-shot",
        filename="000-screen.png",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        artifact_family="screenshot",
        provenance={},
    )
    mixed = list_decoder_registry_status(store, ledger_id="financial")
    by_cat_mixed = {i["catalog_id"]: i for i in mixed["catalog_ids"]}
    assert by_cat_mixed["upload/unstamped"]["status"] == "missing"
    assert by_cat_mixed["upload/unstamped"]["document_count"] == 2
    assert by_cat_mixed["upload/unstamped"]["is_statement"] is True
    assert by_cat_mixed["upload/not_applicable"]["status"] == "not_applicable"
    assert by_cat_mixed["upload/not_applicable"]["document_count"] == 1
    assert by_cat_mixed["upload/not_applicable"]["is_statement"] is False

    # A channel containing ONLY non-applicable unstamped uploads reports `<channel>/not_applicable`.
    store.ingest_bytes(
        b"just a note",
        filename="note.txt",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="manual_note",
        channel="manual_note",
        artifact_family="note",
        provenance={},
    )
    mixed2 = list_decoder_registry_status(store, ledger_id="financial")
    by_cat_mixed2 = {i["catalog_id"]: i for i in mixed2["catalog_ids"]}
    assert "manual_note/unstamped" not in by_cat_mixed2
    assert by_cat_mixed2["manual_note/not_applicable"]["status"] == "not_applicable"
    assert by_cat_mixed2["manual_note/not_applicable"]["document_count"] == 1


def test_decoder_registry_hygiene_zip_inheritance_and_not_applicable_categories(tmp_path: Path) -> None:
    import io
    import zipfile

    store = LibraryStore(tmp_path / "hygiene-lib", external_extractor_configured=False)
    store.upsert_account(
        account_id="acct-alpha",
        institution="Synth Bank",
        display_name="Alpha Account",
        account_class="cash",
        owner_scope="ledger",
        channel="statement_fetch",
        provider="synth-bank",
    )
    store.upsert_provider_catalog(
        {
            "synth-bank": {
                "id": "synth-bank",
                "artifacts": [
                    {"id": "tax-cert", "category": "tax"},
                    {"id": "transfer-advice", "category": "advice"},
                    {"id": "decoded-advice", "category": "advice"},
                    {"id": "fund-audit", "category": "statement"},
                    {"id": "monthly-bundle", "category": "statement"},
                ],
            }
        },
        source="collector",
    )

    # 1. ZIP bundle with artifact_id="monthly-bundle" containing 2 child PDFs:
    #    children must inherit `synth-bank/monthly-bundle`, never appear in `laptop/unstamped`,
    #    and be skipped by stamp_unstamped_documents.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("transactions-2026-01.pdf", b"%PDF-1.4\nchild-1\n")
        zf.writestr("holdings-2026-01.pdf", b"%PDF-1.4\nchild-2\n")
    store.ingest_bytes(
        buf.getvalue(),
        filename="synth-bank-monthly_2026-01.zip",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="synth-bank",
        channel="laptop",
        artifact_family="estatement",
        provenance={"provider": "synth-bank", "artifact_id": "monthly-bundle"},
    )

    # 2. Tax, advice, and fund-audit catalog families -> not_applicable
    store.ingest_bytes(
        b"%PDF-1.4\ntax cert\n",
        filename="tax-2025.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="synth-bank",
        channel="statement_fetch",
        artifact_family="tax",
        provenance={"provider": "synth-bank", "artifact_id": "tax-cert"},
    )
    store.ingest_bytes(
        b"%PDF-1.4\ntransfer advice\n",
        filename="advice-2026.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="synth-bank",
        channel="statement_fetch",
        artifact_family="advice",
        provenance={"provider": "synth-bank", "artifact_id": "transfer-advice"},
    )
    store.ingest_bytes(
        b"%PDF-1.4\nfund audit\n",
        filename="audit-2025.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="synth-bank",
        channel="statement_fetch",
        artifact_family="audit",
        provenance={"provider": "synth-bank", "artifact_id": "fund-audit"},
    )
    # 3. Advice catalog family WITH a registered decoder -> must remain `pending`, not `not_applicable`
    store.ingest_bytes(
        b"%PDF-1.4\ndecoded advice\n",
        filename="decoded-advice-2026.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="synth-bank",
        channel="statement_fetch",
        artifact_family="advice",
        provenance={"provider": "synth-bank", "artifact_id": "decoded-advice"},
    )
    # 4. Explicit non-statement manual upload -> skipped by stamp_unstamped_documents
    store.ingest_bytes(
        b"%PDF-1.4\nsigned contract\n",
        filename="contract.pdf",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        artifact_family="legal",
        provenance={},
    )
    # 5. Unclassified `other` manual upload matching DEMO_DECODER -> still scanned and stamped!
    store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="raw-drop.bin",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        artifact_family="other",
        provenance={},
    )

    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)
    reg.register(
        DecoderSpec(
            name="synth-advice-dec",
            version=1,
            catalog_ids=("synth-bank/decoded-advice",),
            source_kind="official",
            decode=lambda raw, facts, hints: _valid_payload(source_sha256=facts["source_sha256"]),
        )
    )

    status = list_decoder_registry_status(store, ledger_id="financial", registry=reg)
    by_cat = {i["catalog_id"]: i for i in status["catalog_ids"]}
    assert "laptop/unstamped" not in by_cat
    assert by_cat["synth-bank/monthly-bundle"]["status"] == "missing"
    # Unpacked parent ZIP container is not double-counted; only its 2 active child PDFs count.
    assert by_cat["synth-bank/monthly-bundle"]["document_count"] == 2
    # Untriaged `tax` fails closed as `missing`; `advice` and `audit` families are `not_applicable`.
    assert by_cat["synth-bank/tax-cert"]["status"] == "missing"
    assert by_cat["synth-bank/transfer-advice"]["status"] == "not_applicable"
    assert by_cat["synth-bank/fund-audit"]["status"] == "not_applicable"
    assert by_cat["synth-bank/decoded-advice"]["status"] == "pending"
    assert by_cat["upload/not_applicable"]["status"] == "not_applicable"
    assert by_cat["upload/not_applicable"]["document_count"] == 2  # legal + unstamped `other`

    # stamp_unstamped_documents skips ZIP children + explicit `legal`, but scans `other` and stamps it.
    dry = stamp_unstamped_documents(store, registry=reg, dry_run=True)
    assert dry["scanned"] == 1
    assert dry["stamped"] == 1
    assert dry["skipped_not_applicable"] == 1
    assert dry["by_catalog_id"] == {"demo/transactions_csv": 1}

    # decode_documents(decode_all=True) must agree with registry counts: decode the 2 child PDFs
    # of `synth-bank/monthly-bundle`, never the parent ZIP container.
    seen_mimes: list[str] = []

    def _decode_bundle_child(raw: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        _ = raw, hints
        seen_mimes.append(str(facts.get("mime") or ""))
        return _valid_payload(source_sha256=facts["source_sha256"])

    reg.register(
        DecoderSpec(
            name="synth-bundle-dec",
            version=1,
            catalog_ids=("synth-bank/monthly-bundle",),
            source_kind="official",
            decode=_decode_bundle_child,
        )
    )
    decoded_summary = decode_documents(store, "synth-bundle-dec", decode_all=True, registry=reg)
    assert decoded_summary["decoded"] == 2
    assert seen_mimes == ["application/pdf", "application/pdf"]


def test_other_family_never_masks_statement_or_export_category_and_detect_memoizes_pdftotext(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    from accounts_library.decoders import pdf_layout_text

    # 1. `artifact_family="other"` must not mask explicit financial catalog categories.
    for fin_cat in ("statement", "statements", "feed", "export", "data_export", "holdings"):
        assert is_not_applicable_catalog_id("synth-bank/raw-item", category=fin_cat, artifact_family="other") is False
    assert is_not_applicable_catalog_id("upload/raw-item", category="", artifact_family="other") is True
    assert is_not_applicable_catalog_id("synth-bank/misc", category="other", artifact_family="other") is True

    # 2. DecoderRegistry.detect() memoizes pdf_layout_text() so N PDF decoders spawn pdftotext once.
    calls = 0

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        nonlocal calls
        calls += 1
        return subprocess.CompletedProcess(cmd, 0, stdout=b"SYNTHETIC PDF BODY\n", stderr=b"")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    reg = DecoderRegistry()
    for idx in range(3):
        reg.register(
            DecoderSpec(
                name=f"pdf-det-{idx}",
                version=1,
                catalog_ids=(f"synth/pdf_{idx}",),
                source_kind="official",
                decode=lambda raw, facts, hints: _valid_payload(source_sha256=facts["source_sha256"]),
                detect=lambda raw, _facts, target=f"MATCH_{idx}": target in pdf_layout_text(raw),
            )
        )

    status, matched = reg.detect(b"%PDF-1.4\nfake-bytes\n", {})
    assert status == "none"
    assert matched == []
    assert calls == 1

    # Outside reg.detect(), pdf_layout_text() does not retain stale cached state.
    _ = pdf_layout_text(b"%PDF-1.4\nfake-bytes\n")
    assert calls == 2


def _read_doc_provenance(store: LibraryStore, document_id: str) -> dict[str, Any]:
    with store._read_conn() as conn:
        row = conn.execute(
            "SELECT provenance_json FROM documents WHERE document_id = ?",
            (document_id,),
        ).fetchone()
    assert row is not None
    return json.loads(row["provenance_json"])


def test_stamp_unstamped_documents_and_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = LibraryStore(tmp_path / "stamp-lib", external_extractor_configured=False)

    # 1. Cataloged document -> skipped by stamp
    _ingest_demo(store, DEMO_SAMPLE_CSV, "cataloged.csv")

    # 2. Already-stamped upload -> skipped by stamp
    already_stamped, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV + b"\n# already stamped\n",
        filename="already-stamped.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"decode_stamped_catalog_id": "demo/transactions_csv", "note": "keep"},
    )

    # 3. Unstamped upload matching DEMO_DECODER
    match_doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV + b"\n# unstamped match\n",
        filename="unstamped-match.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"origin": "manual"},
    )

    # 4. Unstamped upload matching two detectors (ambiguous)
    ambig_doc, _ = store.ingest_bytes(
        b"AMBIG_MARKER\n1,2,3\n",
        filename="ambig.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"origin": "manual"},
    )

    # 5. Unstamped upload matching no detector
    none_doc, _ = store.ingest_bytes(
        b"UNRECOGNIZED_CONTENT\n",
        filename="unknown.txt",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"origin": "manual"},
    )

    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)
    for idx in (1, 2):
        reg.register(
            DecoderSpec(
                name=f"ambig-dec-{idx}",
                version=1,
                catalog_ids=(f"ambig/cat_{idx}",),
                source_kind="export",
                decode=lambda raw, facts, hints: _valid_payload(source_sha256=facts["source_sha256"]),
                detect=lambda raw, _facts: raw.startswith(b"AMBIG_MARKER"),
            )
        )

    # Dry-run must report counts without mutating provenance
    dry = stamp_unstamped_documents(store, registry=reg, dry_run=True)
    assert dry["dry_run"] is True
    assert dry["scanned"] == 3
    assert dry["stamped"] == 1
    assert dry["ambiguous"] == 1
    assert dry["none"] == 1
    assert "decode_stamped_catalog_id" not in _read_doc_provenance(store, match_doc.document_id)

    # Real run stamps matched doc and preserves existing provenance keys
    applied = stamp_unstamped_documents(store, registry=reg, dry_run=False)
    assert applied["dry_run"] is False
    assert applied["scanned"] == 3
    assert applied["stamped"] == 1
    assert applied["ambiguous"] == 1
    assert applied["none"] == 1

    match_prov = _read_doc_provenance(store, match_doc.document_id)
    assert match_prov["origin"] == "manual"
    assert match_prov["decode_stamped_catalog_id"] == "demo/transactions_csv"
    assert match_prov["decode_detect_status"] == "matched"
    assert match_prov["decode_detect_decoder"] == DEMO_DECODER.name

    # Ambiguous and unmatched docs remain unstamped
    assert "decode_stamped_catalog_id" not in _read_doc_provenance(store, ambig_doc.document_id)
    assert "decode_stamped_catalog_id" not in _read_doc_provenance(store, none_doc.document_id)
    assert _read_doc_provenance(store, already_stamped.document_id)["note"] == "keep"

    # Re-running skips the newly stamped document
    rerun = stamp_unstamped_documents(store, registry=reg, dry_run=False)
    assert rerun["scanned"] == 2
    assert rerun["stamped"] == 0
    assert rerun["ambiguous"] == 1
    assert rerun["none"] == 1

    # CLI: `accounts-library decoders stamp --dry-run` and `stamp`
    cli_store_dir = tmp_path / "stamp-cli-lib"
    cli_store = LibraryStore(cli_store_dir, external_extractor_configured=False)
    cli_doc, _ = cli_store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="cli-unstamped.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={},
    )

    rc_dry = cli_main(["decoders", "stamp", "--dry-run", "--data-dir", str(cli_store_dir)])
    assert rc_dry == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert dry_out["scanned"] == 1
    assert dry_out["stamped"] == 1
    assert "decode_stamped_catalog_id" not in _read_doc_provenance(cli_store, cli_doc.document_id)

    rc_apply = cli_main(["decoders", "stamp", "--data-dir", str(cli_store_dir)])
    assert rc_apply == 0
    apply_out = json.loads(capsys.readouterr().out)
    assert apply_out["dry_run"] is False
    assert apply_out["scanned"] == 1
    assert apply_out["stamped"] == 1
    assert _read_doc_provenance(cli_store, cli_doc.document_id)["decode_stamped_catalog_id"] == "demo/transactions_csv"


def test_decode_documents_all_persists_stamped_catalog_id_on_detect(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "decode-all-stamp-lib", external_extractor_configured=False)
    doc, _ = store.ingest_bytes(
        DEMO_SAMPLE_CSV,
        filename="backfill-unstamped.csv",
        account_id="acct-alpha",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"source_note": "keep-me"},
    )
    assert "decode_stamped_catalog_id" not in _read_doc_provenance(store, doc.document_id)

    summary = decode_documents(store, DEMO_DECODER.name, decode_all=True)
    assert summary["decoded"] == 1

    prov = _read_doc_provenance(store, doc.document_id)
    assert prov["source_note"] == "keep-me"
    assert prov["decode_stamped_catalog_id"] == "demo/transactions_csv"
    assert prov["decode_detect_status"] == "matched"
    assert prov["decode_detect_decoder"] == DEMO_DECODER.name


def test_decode_facts_include_sorted_subaccount_ids_across_all_paths(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "subaccounts-facts-lib", external_extractor_configured=False)
    store.upsert_account(
        account_id="acct-multi",
        institution="Bank Alpha",
        display_name="Multi Currency",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
    )
    store.set_account_subaccounts(
        "acct-multi",
        [
            {"subaccount_id": "sub-z", "currency": "USD", "kind": "checking", "status": "active"},
            {"subaccount_id": "sub-a", "currency": "EUR", "kind": "checking", "status": "active"},
        ],
    )

    seen_detect: list[dict[str, Any]] = []
    seen_decode: list[dict[str, Any]] = []

    def _detect(raw: bytes, facts: dict[str, Any]) -> bool:
        seen_detect.append(dict(facts))
        return raw.startswith(b"SUB_TEST_MAGIC")

    def _decode(raw: bytes, facts: dict[str, Any], _hints: dict[str, Any]) -> dict[str, Any]:
        seen_decode.append(dict(facts))
        return _valid_payload(
            decoder="sub-facts-dec",
            decoder_version=1,
            source_sha256=facts["source_sha256"],
            catalog_id=facts["catalog_id"] or "test/sub_csv",
        )

    spec = DecoderSpec(
        name="sub-facts-dec",
        version=1,
        catalog_ids=("test/sub_csv",),
        source_kind="export",
        decode=_decode,
        detect=_detect,
    )
    reg = DecoderRegistry()
    reg.register(spec)

    # 1. decode_document path
    doc1, _ = store.ingest_bytes(
        b"SUB_TEST_MAGIC\ndoc1\n",
        filename="secret-filename-1.csv",
        account_id="acct-multi",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
    )
    store.assign_document_subaccounts("acct-multi", [doc1.document_id], ["sub-z", "sub-a"])
    res1 = decode_document(store, doc1.document_id, spec)
    assert res1["status"] == "decoded"
    assert len(seen_decode) == 1
    assert seen_decode[-1]["subaccount_ids"] == ["sub-a", "sub-z"]
    assert "filename" not in seen_decode[-1]

    # 2. stamp_unstamped_documents path (dry_run=True so doc stays unstamped for next checks)
    seen_detect.clear()
    stamp_res = stamp_unstamped_documents(store, registry=reg, dry_run=True)
    assert stamp_res["stamped"] == 1
    assert len(seen_detect) == 1
    assert seen_detect[-1]["subaccount_ids"] == ["sub-a", "sub-z"]
    assert "filename" not in seen_detect[-1]

    # 3. _iter_active_documents_for_decoder via decode_documents(decode_all=True)
    seen_detect.clear()
    decode_documents(store, spec.name, decode_all=True, registry=reg)
    assert len(seen_detect) == 1
    assert seen_detect[-1]["subaccount_ids"] == ["sub-a", "sub-z"]
    assert "filename" not in seen_detect[-1]

    # 4. process_pending_decode_once path (fresh unstamped doc with pending decode job)
    doc2, _ = store.ingest_bytes(
        b"SUB_TEST_MAGIC\ndoc2\n",
        filename="secret-filename-2.csv",
        account_id="acct-multi",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
    )
    store.assign_document_subaccounts("acct-multi", [doc2.document_id], ["sub-z"])
    seen_detect.clear()
    seen_decode.clear()
    processed = process_pending_decode_once(store, registry=reg)
    assert processed >= 1
    assert any(f["source_sha256"] == doc2.source_sha256 and f["subaccount_ids"] == ["sub-z"] for f in seen_detect)
    assert any(f["source_sha256"] == doc2.source_sha256 and f["subaccount_ids"] == ["sub-z"] for f in seen_decode)
    assert all("filename" not in f for f in seen_detect + seen_decode)


def test_decode_all_does_not_redetect_or_overwrite_existing_stamp_and_clears_candidates(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "stamp-preserve-lib", external_extractor_configured=False)
    store.upsert_account(
        account_id="acct-stamp",
        institution="Bank Alpha",
        display_name="Stamp",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
    )
    detect_calls: list[str] = []

    def _detect(data: bytes, facts: dict[str, Any]) -> bool:
        detect_calls.append(str(facts.get("source_sha256") or ""))
        return data.startswith(b"STAMP_MAGIC")

    def _decode(data: bytes, facts: dict[str, Any], hints: dict[str, Any]) -> dict[str, Any]:
        _ = (data, hints)
        return _valid_payload(
            decoder="stamp-dec",
            source_sha256=facts["source_sha256"],
            catalog_id="demo/stamp",
        )

    reg = DecoderRegistry()
    reg.register(
        DecoderSpec(
            name="stamp-dec",
            version=1,
            catalog_ids=("demo/stamp",),
            source_kind="export",
            decode=_decode,
            detect=_detect,
        )
    )

    # Doc 1 already stamped with another catalog id must never be re-detected or overwritten.
    doc_other, _ = store.ingest_bytes(
        b"STAMP_MAGIC\nother\n",
        filename="other.csv",
        account_id="acct-stamp",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"decode_stamped_catalog_id": "other/catalog"},
    )
    # Doc 2 was previously ambiguous (stale candidates), now matches uniquely.
    doc_ambig, _ = store.ingest_bytes(
        b"STAMP_MAGIC\nambig\n",
        filename="ambig.csv",
        account_id="acct-stamp",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"decode_detect_status": "ambiguous", "decode_detect_candidates": ["a", "b"]},
    )

    res = decode_documents(store, "stamp-dec", decode_all=True, registry=reg)
    assert res["total"] == 1
    assert doc_other.source_sha256 not in detect_calls

    with store._read_conn() as conn:
        prov_other = json.loads(
            conn.execute("SELECT provenance_json FROM documents WHERE document_id = ?", (doc_other.document_id,)).fetchone()[0]
        )
        prov_ambig = json.loads(
            conn.execute("SELECT provenance_json FROM documents WHERE document_id = ?", (doc_ambig.document_id,)).fetchone()[0]
        )
    assert prov_other["decode_stamped_catalog_id"] == "other/catalog"
    assert prov_ambig["decode_stamped_catalog_id"] == "demo/stamp"
    assert prov_ambig["decode_detect_status"] == "matched"
    assert "decode_detect_candidates" not in prov_ambig


def test_decode_documents_all_does_not_overwrite_existing_stamp(tmp_path: Path) -> None:
    store = LibraryStore(tmp_path / "no-overwrite-stamp", external_extractor_configured=False)
    store.upsert_account(
        account_id="acct-stamp-guard",
        institution="Bank Alpha",
        display_name="Stamp Guard",
        account_class="cash",
        owner_scope="ledger",
        channel="upload",
        provider="upload",
    )
    csv_bytes = _make_csv_with_pii("", "111", "", "2026-01-10", "-10.00", "990.00")
    doc, _ = store.ingest_bytes(
        csv_bytes,
        filename="manual.csv",
        account_id="acct-stamp-guard",
        owner_scope="ledger",
        uploaded_by="alice",
        provider="upload",
        channel="upload",
        provenance={"decode_stamped_catalog_id": "other/catalog"},
    )
    res = decode_documents(store, DEMO_DECODER.name, decode_all=True)
    assert res["total"] == 0
    with store._read_conn() as conn:
        row = conn.execute("SELECT provenance_json FROM documents WHERE document_id = ?", (doc.document_id,)).fetchone()
    prov = json.loads(row["provenance_json"])
    assert prov["decode_stamped_catalog_id"] == "other/catalog"
