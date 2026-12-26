"""Decode queue, append-only extraction store, promotion gate, registry status, and internal API query."""

from __future__ import annotations

import base64
import copy
import json
import logging
import re
import sqlite3
import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from accounts_library.cas import validate_sha256
from accounts_library.decoders import (
    DecoderFixture,
    DecoderRegistry,
    DecoderSpec,
    get_catalog_disposition,
    get_default_registry,
    is_not_applicable_catalog_id,
    is_statement_catalog_id,
    resolve_catalog_id,
)
from accounts_library.extraction import (
    NO_HOLDINGS_NOTE,
    canonical_json,
    continuity,
    make_failed_extraction,
    reconcile,
    validate_extraction,
)
from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.subaccounts import place_document
from accounts_library.workspace_access import content_epoch, is_workspaces_consumer

if TYPE_CHECKING:
    from accounts_library.store import LibraryStore

log = logging.getLogger("accounts_library.decode_service")

EVIDENCE_SCHEMA = "decoder-evidence/1"
_PII_ACCOUNT_FIELDS = frozenset({"iban", "number", "holder", "feed_account"})


class PromotionRefusedError(ValueError):
    """Raised when a decoder promotion fails validation or diff acceptance."""


class InvalidExtractionCursorError(ValueError):
    """Raised when an extraction pagination cursor is malformed."""


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_provenance(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _load_document_subaccount_ids(
    conn: sqlite3.Connection,
    document_id: str,
) -> list[str]:
    rows = conn.execute(
        "SELECT DISTINCT subaccount_id FROM document_subaccounts WHERE document_id = ? ORDER BY subaccount_id ASC",
        (document_id,),
    ).fetchall()
    return [str(r["subaccount_id"]).strip() for r in rows if str(r["subaccount_id"]).strip()]


def _load_document_subaccount_ids_map(
    conn: sqlite3.Connection,
    document_ids: Sequence[str],
) -> dict[str, list[str]]:
    ids = sorted({str(d) for d in document_ids if d})
    if not ids:
        return {}
    out: dict[str, list[str]] = {}
    for idx in range(0, len(ids), 500):
        chunk = ids[idx : idx + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"""
            SELECT DISTINCT document_id, subaccount_id
            FROM document_subaccounts
            WHERE document_id IN ({placeholders})
            ORDER BY document_id ASC, subaccount_id ASC
            """,
            chunk,
        ).fetchall()
        for r in rows:
            sub = str(r["subaccount_id"]).strip()
            if sub:
                out.setdefault(str(r["document_id"]), []).append(sub)
    return out


def _build_decode_facts(
    *,
    source_sha256: str,
    catalog_id: str | None,
    provider: str,
    channel: str,
    period_start: str | None,
    period_end: str | None,
    period_label: str,
    mime: str,
    provenance: Mapping[str, Any],
    subaccount_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Build facts passed to a decoder or detector (never includes filename)."""
    return {
        "source_sha256": source_sha256,
        "catalog_id": catalog_id,
        "provider": provider,
        "channel": channel,
        "period_start": period_start,
        "period_end": period_end,
        "period_label": period_label,
        "mime": mime,
        "provenance": dict(provenance),
        "subaccount_ids": sorted({str(s).strip() for s in subaccount_ids if str(s).strip()}),
    }


def plan_ingest_decode(
    *,
    channel: str,
    provider: str,
    artifact_family: str,
    filename: str,
    prov_dict: Mapping[str, Any],
    registry: DecoderRegistry | None = None,
) -> bool:
    """Decide whether a newly ingested document should enqueue a decode job.

    Never runs content `detect()` under the ingest write lock; detection runs
    in the decode worker.
    """
    reg = registry if registry is not None else get_default_registry()
    catalog_id = resolve_catalog_id(
        channel=channel,
        provider=provider,
        provenance=prov_dict,
        artifact_family=artifact_family,
        filename=filename,
    )
    if catalog_id is not None:
        return bool(reg.for_catalog_id(catalog_id))
    return any(spec.detect is not None for spec in reg.latest_specs())


def store_extraction_conn(
    conn: sqlite3.Connection,
    store: LibraryStore,
    payload: Mapping[str, Any],
    *,
    created_at: str | None = None,
) -> tuple[str, bool]:
    """Validate and append-only store an extraction payload in CAS + SQLite.

    Returns ``(payload_sha256, inserted)``. Never updates an existing
    ``(source_sha256, decoder, decoder_version)`` row.
    """
    validated = validate_extraction(payload)
    raw_bytes = canonical_json(validated)
    payload_sha = store.cas.put_bytes(raw_bytes)
    now = created_at or _utc_now_iso()
    conn.execute(
        "INSERT OR IGNORE INTO cas_blobs(sha256, byte_size, mime, first_seen_at) VALUES (?, ?, 'application/json', ?)",
        (payload_sha, len(raw_bytes), now),
    )
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO extractions (
            source_sha256, decoder, decoder_version, status, payload_sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            validated["source_sha256"],
            validated["decoder"],
            int(validated["decoder_version"]),
            validated["status"],
            payload_sha,
            now,
        ),
    )
    return payload_sha, cur.rowcount > 0


def get_extraction_row(
    store: LibraryStore,
    source_sha256: str,
    decoder: str,
    decoder_version: int,
) -> dict[str, Any] | None:
    """Fetch a single extraction metadata row, or None."""
    with store._read_conn() as conn:
        row = conn.execute(
            """
            SELECT source_sha256, decoder, decoder_version, status, payload_sha256, created_at
            FROM extractions
            WHERE source_sha256 = ? AND decoder = ? AND decoder_version = ?
            """,
            (source_sha256, decoder, int(decoder_version)),
        ).fetchone()
        return dict(row) if row is not None else None


def load_extraction_payload(store: LibraryStore, payload_sha256: str) -> dict[str, Any]:
    """Read and parse a stored extraction JSON payload from CAS."""
    raw = store.cas.get_bytes(payload_sha256)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Stored extraction payload {payload_sha256} is not a JSON object.")
    return parsed


def get_promoted_versions(store: LibraryStore, conn: sqlite3.Connection | None = None) -> dict[str, dict[str, Any]]:
    """Return ``{decoder: {decoder, decoder_version, promoted_at, evidence_sha256, promoted_by}}`` for latest promotions."""

    def _query(c: sqlite3.Connection) -> dict[str, dict[str, Any]]:
        rows = c.execute(
            """
            SELECT p.id AS promotion_id, p.decoder, p.decoder_version, p.promoted_at, p.evidence_sha256,
                   p.promoted_by
            FROM decoder_promotions p
            JOIN (
                SELECT decoder, MAX(id) AS max_id
                FROM decoder_promotions
                GROUP BY decoder
            ) latest ON latest.max_id = p.id
            ORDER BY p.decoder ASC
            """
        ).fetchall()
        return {str(r["decoder"]): dict(r) for r in rows}

    if conn is not None:
        return _query(conn)
    with store._read_conn() as read_conn:
        return _query(read_conn)


def decode_document(
    store: LibraryStore,
    document_id: str,
    spec: DecoderSpec,
    *,
    stamped_catalog_id: str | None = None,
    hints: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Decode one document with `spec` and store the extraction append-only.

    Idempotent: if ``(source_sha256, spec.name, spec.version)`` already exists,
    skips decoding and returns ``skipped=True``.
    """
    with store._read_conn() as conn:
        doc = conn.execute(
            """
            SELECT d.document_id, d.source_sha256, d.provider, d.channel, d.artifact_family, d.filename,
                   d.period_start, d.period_end, d.period_label, d.source_mime, d.provenance_json,
                   d.parent_document_id,
                   p.provider AS parent_provider, p.channel AS parent_channel,
                   p.artifact_family AS parent_artifact_family, p.filename AS parent_filename,
                   p.provenance_json AS parent_provenance_json
            FROM documents d
            LEFT JOIN documents p ON p.document_id = d.parent_document_id
            WHERE d.document_id = ?
            """,
            (document_id,),
        ).fetchone()
        if doc is None:
            raise FileNotFoundError(f"Document not found: {document_id}")
        sha = str(doc["source_sha256"])
        existing = conn.execute(
            """
            SELECT status, payload_sha256
            FROM extractions
            WHERE source_sha256 = ? AND decoder = ? AND decoder_version = ?
            """,
            (sha, spec.name, int(spec.version)),
        ).fetchone()
        if existing is not None:
            return {
                "document_id": document_id,
                "source_sha256": sha,
                "decoder": spec.name,
                "decoder_version": int(spec.version),
                "status": str(existing["status"]),
                "payload_sha256": str(existing["payload_sha256"]),
                "skipped": True,
            }
        subaccount_ids = _load_document_subaccount_ids(conn, document_id)

    prov = _parse_provenance(doc["provenance_json"])
    resolved_cat = _resolve_document_or_parent_catalog_id(doc, prov, include_stamped=True)
    effective_cat = (
        stamped_catalog_id
        or resolved_cat
        or (spec.catalog_ids[0] if spec.catalog_ids else None)
    )
    facts = _build_decode_facts(
        source_sha256=sha,
        catalog_id=effective_cat,
        provider=str(doc["provider"] or ""),
        channel=str(doc["channel"] or ""),
        period_start=doc["period_start"],
        period_end=doc["period_end"],
        period_label=str(doc["period_label"] or ""),
        mime=str(doc["source_mime"] or ""),
        provenance=prov,
        subaccount_ids=subaccount_ids,
    )
    raw = store.cas.get_bytes(sha)
    try:
        raw_payload = spec.decode(raw, facts, dict(hints or {}))
        if not isinstance(raw_payload, dict):
            raise TypeError(f"Decoder {spec.name} returned {type(raw_payload).__name__}, expected dict")
        payload = copy.deepcopy(raw_payload)
        payload.setdefault("schema", "extraction/1")
        payload["decoder"] = spec.name
        payload["decoder_version"] = int(spec.version)
        payload["source_sha256"] = sha
        payload.setdefault("source_kind", spec.source_kind)
        if not payload.get("catalog_id"):
            payload["catalog_id"] = effective_cat
        validated = validate_extraction(payload)
        if validated["status"] == "decoded":
            rec_results = reconcile(validated)
            if any(not r["ok"] for r in rec_results):
                validated["status"] = "unreconciled"
    except Exception as exc:
        exc_name = re.sub(r"[^a-z0-9_.-]", "_", type(exc).__name__.lower()) or "error"
        err_code = f"decoder_exception:{exc_name}"[:64]
        log.warning(
            "Decoder %s v%s failed for document %s (%s): %s",
            spec.name,
            spec.version,
            document_id,
            sha[:12],
            exc,
        )
        validated = make_failed_extraction(
            decoder=spec.name,
            decoder_version=int(spec.version),
            source_sha256=sha,
            catalog_id=effective_cat,
            source_kind=spec.source_kind,
            error=err_code,
        )

    with store._tx() as conn:
        # Decoding ran outside the lock: do not store statement data of a file purged meanwhile.
        if conn.execute("SELECT 1 FROM documents WHERE source_sha256 = ? LIMIT 1", (sha,)).fetchone() is None:
            raise FileNotFoundError(f"Document not found: {document_id}")
        payload_sha, inserted = store_extraction_conn(conn, store, validated)
        if not inserted:
            row = conn.execute(
                """
                SELECT status, payload_sha256
                FROM extractions
                WHERE source_sha256 = ? AND decoder = ? AND decoder_version = ?
                """,
                (sha, spec.name, int(spec.version)),
            ).fetchone()
            return {
                "document_id": document_id,
                "source_sha256": sha,
                "decoder": spec.name,
                "decoder_version": int(spec.version),
                "status": str(row["status"]) if row else validated["status"],
                "payload_sha256": str(row["payload_sha256"]) if row else payload_sha,
                "skipped": True,
            }

    return {
        "document_id": document_id,
        "source_sha256": sha,
        "decoder": spec.name,
        "decoder_version": int(spec.version),
        "status": validated["status"],
        "payload_sha256": payload_sha,
        "skipped": False,
    }


def _iter_active_documents_for_decoder(
    store: LibraryStore,
    spec: DecoderSpec,
    *,
    registry: DecoderRegistry,
) -> list[dict[str, Any]]:
    """Return active documents matching `spec.catalog_ids` or uniquely detected by `spec`."""
    target_cats = {c.strip().lower() for c in spec.catalog_ids if c and c.strip()}
    with store._read_conn() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT d.document_id, d.account_id, d.source_sha256, d.provider, d.channel,
                   d.artifact_family, d.filename, d.period_start, d.period_end, d.period_label,
                   d.source_mime, d.captured_at, d.provenance_json, d.parent_document_id,
                   p.provider AS parent_provider, p.channel AS parent_channel,
                   p.artifact_family AS parent_artifact_family, p.filename AS parent_filename,
                   p.provenance_json AS parent_provenance_json
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            LEFT JOIN documents p ON p.document_id = d.parent_document_id
            WHERE NOT EXISTS (
                SELECT 1
                FROM documents zc
                JOIN document_bindings zcb ON zcb.document_id = zc.document_id AND zcb.is_active = 1
                WHERE zc.parent_document_id = d.document_id
            )
            ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end ASC,
                     d.captured_at ASC, d.document_id ASC
            """
        ).fetchall()
        subaccounts_by_doc = _load_document_subaccount_ids_map(conn, [str(r["document_id"]) for r in rows])

    matched: list[dict[str, Any]] = []
    for r in rows:
        prov = _parse_provenance(r["provenance_json"])
        cat = _resolve_document_or_parent_catalog_id(r, prov, include_stamped=True)
        if cat is not None:
            if cat.strip().lower() in target_cats:
                item = dict(r)
                item["_resolved_catalog_id"] = cat
                matched.append(item)
            continue

        if spec.detect is not None:
            try:
                raw = store.cas.get_bytes(str(r["source_sha256"]))
            except Exception:
                continue
            facts = _build_decode_facts(
                source_sha256=str(r["source_sha256"]),
                catalog_id=None,
                provider=str(r["provider"] or ""),
                channel=str(r["channel"] or ""),
                period_start=r["period_start"],
                period_end=r["period_end"],
                period_label=str(r["period_label"] or ""),
                mime=str(r["source_mime"] or ""),
                provenance=prov,
                subaccount_ids=subaccounts_by_doc.get(str(r["document_id"]), []),
            )
            status, det_specs = registry.detect(raw, facts)
            if status == "matched" and det_specs[0].name == spec.name:
                item = dict(r)
                item["_resolved_catalog_id"] = spec.catalog_ids[0] if spec.catalog_ids else None
                item["_detected_unstamped"] = True
                matched.append(item)
    return matched


def decode_documents(
    store: LibraryStore,
    decoder_name: str,
    *,
    version: int | None = None,
    document_id: str | None = None,
    decode_all: bool = False,
    registry: DecoderRegistry | None = None,
) -> dict[str, Any]:
    """Run a named decoder on one document or all matching documents in the store."""
    reg = registry if registry is not None else get_default_registry()
    spec = reg.get(decoder_name, version)
    if spec is None:
        raise KeyError(
            f"Unknown decoder: {decoder_name!r}" + (f" version {version}" if version is not None else "")
        )
    if not document_id and not decode_all:
        raise ValueError("Pass either document_id or decode_all=True.")

    results: list[dict[str, Any]] = []
    if document_id:
        results.append(decode_document(store, document_id, spec))
    else:
        for doc in _iter_active_documents_for_decoder(store, spec, registry=reg):
            doc_id = str(doc["document_id"])
            resolved_cat = doc.get("_resolved_catalog_id")
            if doc.get("_detected_unstamped"):
                detect_update: dict[str, Any] = {
                    "decode_detect_status": "matched",
                    "decode_detect_decoder": spec.name,
                }
                if resolved_cat:
                    detect_update["decode_stamped_catalog_id"] = resolved_cat
                _merge_document_provenance(store, doc_id, detect_update, skip_if_stamped=True)
            results.append(
                decode_document(
                    store,
                    doc_id,
                    spec,
                    stamped_catalog_id=resolved_cat,
                )
            )

    counts = {"decoded": 0, "unassigned": 0, "unreconciled": 0, "failed": 0, "unsupported": 0, "skipped": 0}
    for res in results:
        if res["skipped"]:
            counts["skipped"] += 1
        else:
            st = res["status"]
            if st in counts:
                counts[st] += 1
    return {
        "decoder": spec.name,
        "version": int(spec.version),
        "total": len(results),
        **counts,
        "results": results,
    }


def claim_next_decode_job(
    store: LibraryStore,
    *,
    stale_minutes: int = 15,
    exclude_ids: set[int] | None = None,
) -> dict[str, Any] | None:
    """Atomically claim one pending decode job newest-first."""
    now_dt = datetime.now(tz=UTC)
    now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_cutoff = (now_dt - timedelta(minutes=stale_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    token = uuid.uuid4().hex
    with store._tx() as conn:
        conn.execute(
            """
            UPDATE jobs
            SET attempts = attempts + 1,
                status = CASE WHEN attempts + 1 >= max_attempts THEN 'failed' ELSE 'pending' END,
                last_error = CASE
                    WHEN attempts + 1 >= max_attempts THEN 'stale_running_attempts_exhausted'
                    ELSE last_error
                END,
                claim_token = '',
                updated_at = ?
            WHERE kind = 'decode' AND status = 'running' AND updated_at < ?
            """,
            (now, stale_cutoff),
        )
        excl_sql = ""
        params: list[Any] = []
        if exclude_ids:
            placeholders = ",".join("?" for _ in exclude_ids)
            excl_sql = f"AND j.id NOT IN ({placeholders})"
            params.extend(int(i) for i in sorted(exclude_ids))
        row = conn.execute(
            f"""
            SELECT j.id, j.document_id, j.attempts, d.source_sha256, d.provider, d.channel,
                   d.artifact_family, d.filename, d.period_start, d.period_end, d.period_label,
                   d.source_mime, d.provenance_json, d.parent_document_id,
                   p.provider AS parent_provider, p.channel AS parent_channel,
                   p.artifact_family AS parent_artifact_family, p.filename AS parent_filename,
                   p.provenance_json AS parent_provenance_json
            FROM jobs j
            JOIN documents d ON d.document_id = j.document_id
            LEFT JOIN documents p ON p.document_id = d.parent_document_id
            WHERE j.kind = 'decode' AND j.status = 'pending' AND j.attempts < j.max_attempts
              AND EXISTS (SELECT 1 FROM document_bindings b WHERE b.document_id = d.document_id AND b.is_active = 1)
              {excl_sql}
            ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end DESC, j.created_at DESC
            LIMIT 1
            """,
            params,
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE jobs SET status = 'running', claim_token = ?, updated_at = ? WHERE id = ?",
            (token, now, int(row["id"])),
        )
        out = dict(row)
        out["claim_token"] = token
        return out


def _finish_decode_job(store: LibraryStore, job_id: int, claim_token: str, *, status: str = "done", error: str | None = None) -> None:
    now = _utc_now_iso()
    with store._tx() as conn:
        conn.execute(
            """
            UPDATE jobs
            SET status = ?, last_error = ?, claim_token = '', updated_at = ?
            WHERE id = ? AND status = 'running' AND claim_token = ?
            """,
            (status, (error[:1000] if error else None), now, int(job_id), claim_token),
        )


def _merge_document_provenance(
    store: LibraryStore,
    document_id: str,
    update: Mapping[str, Any],
    *,
    skip_if_stamped: bool = False,
) -> bool:
    """Merge detection keys into a document's provenance, re-reading it under the write lock.

    Detection runs unlocked, so the provenance read when the job was claimed may be stale (a concurrent
    reclassify or period repair); only the given keys are replaced. When ``skip_if_stamped`` is True,
    never overwrite an existing non-empty ``decode_stamped_catalog_id``.
    """
    with store._tx() as conn:
        row = conn.execute("SELECT provenance_json FROM documents WHERE document_id = ?", (document_id,)).fetchone()
        if row is None:
            return False
        current = _parse_provenance(row["provenance_json"])
        if skip_if_stamped and str(current.get("decode_stamped_catalog_id") or "").strip():
            return False
        current.update(update)
        if update.get("decode_detect_status") == "matched":
            current.pop("decode_detect_candidates", None)
        conn.execute(
            "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
            (json.dumps(current, sort_keys=True), document_id),
        )
        return True


def _resolve_document_or_parent_catalog_id(
    row: Mapping[str, Any],
    prov: Mapping[str, Any],
    *,
    include_stamped: bool = True,
) -> str | None:
    """Resolve catalog_id from a document, its stamped provenance, or its parent ZIP document."""
    cat = resolve_catalog_id(
        channel=str(row["channel"] or ""),
        provider=str(row["provider"] or ""),
        provenance=prov,
        artifact_family=str(row["artifact_family"] or ""),
        filename=str(row["filename"] or ""),
    )
    if cat is not None:
        return cat
    if include_stamped:
        stamped = str(prov.get("decode_stamped_catalog_id") or "").strip().lower()
        if stamped:
            return stamped
    if row["parent_document_id"]:
        parent_prov = _parse_provenance(row["parent_provenance_json"])
        parent_cat = resolve_catalog_id(
            channel=str(row["parent_channel"] or ""),
            provider=str(row["parent_provider"] or ""),
            provenance=parent_prov,
            artifact_family=str(row["parent_artifact_family"] or ""),
            filename=str(row["parent_filename"] or ""),
        )
        if parent_cat is not None:
            return parent_cat
        if include_stamped:
            parent_stamped = str(parent_prov.get("decode_stamped_catalog_id") or "").strip().lower()
            if parent_stamped:
                return parent_stamped
    return None


def stamp_unstamped_documents(
    store: LibraryStore,
    *,
    registry: DecoderRegistry | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run content detection on unstamped active documents and persist `decode_stamped_catalog_id`."""
    reg = registry if registry is not None else get_default_registry()
    with store._read_conn() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT d.document_id, d.source_sha256, d.provider, d.channel,
                   d.artifact_family, d.filename, d.period_start, d.period_end, d.period_label,
                   d.source_mime, d.captured_at, d.provenance_json, d.parent_document_id,
                   p.provider AS parent_provider, p.channel AS parent_channel,
                   p.artifact_family AS parent_artifact_family, p.filename AS parent_filename,
                   p.provenance_json AS parent_provenance_json
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            LEFT JOIN documents p ON p.document_id = d.parent_document_id
            WHERE NOT EXISTS (
                SELECT 1
                FROM documents zc
                JOIN document_bindings zcb ON zcb.document_id = zc.document_id AND zcb.is_active = 1
                WHERE zc.parent_document_id = d.document_id
            )
            ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end ASC,
                     d.captured_at ASC, d.document_id ASC
            """
        ).fetchall()
        subaccounts_by_doc = _load_document_subaccount_ids_map(conn, [str(r["document_id"]) for r in rows])

    scanned = 0
    stamped = 0
    ambiguous = 0
    none_count = 0
    skipped_not_applicable = 0
    by_catalog_id: dict[str, int] = {}

    for r in rows:
        prov = _parse_provenance(r["provenance_json"])
        if _resolve_document_or_parent_catalog_id(r, prov, include_stamped=True) is not None:
            continue
        meta = prov.get("meta") if isinstance(prov.get("meta"), Mapping) else {}
        category = str(prov.get("category") or meta.get("category") or "").strip().lower()
        fam = str(r["artifact_family"] or "").strip().lower()
        if is_not_applicable_catalog_id("", category=category, artifact_family=fam, include_other=False):
            skipped_not_applicable += 1
            continue

        scanned += 1
        doc_id = str(r["document_id"])
        sha = str(r["source_sha256"])
        try:
            raw = store.cas.get_bytes(sha)
        except Exception:
            none_count += 1
            continue

        facts = _build_decode_facts(
            source_sha256=sha,
            catalog_id=None,
            provider=str(r["provider"] or ""),
            channel=str(r["channel"] or ""),
            period_start=r["period_start"],
            period_end=r["period_end"],
            period_label=str(r["period_label"] or ""),
            mime=str(r["source_mime"] or ""),
            provenance=prov,
            subaccount_ids=subaccounts_by_doc.get(doc_id, []),
        )
        det_status, det_specs = reg.detect(raw, facts)
        if det_status == "matched":
            spec = det_specs[0]
            stamped_cat = spec.catalog_ids[0] if spec.catalog_ids else None
            stamped += 1
            if stamped_cat:
                by_catalog_id[stamped_cat] = by_catalog_id.get(stamped_cat, 0) + 1
            if not dry_run:
                detect_update: dict[str, Any] = {
                    "decode_detect_status": "matched",
                    "decode_detect_decoder": spec.name,
                }
                if stamped_cat:
                    detect_update["decode_stamped_catalog_id"] = stamped_cat
                if not _merge_document_provenance(store, doc_id, detect_update, skip_if_stamped=True):
                    stamped -= 1
                    if stamped_cat:
                        by_catalog_id[stamped_cat] = by_catalog_id.get(stamped_cat, 1) - 1
                        if by_catalog_id[stamped_cat] <= 0:
                            by_catalog_id.pop(stamped_cat, None)
        elif det_status == "ambiguous":
            ambiguous += 1
        else:
            none_count += 1

    return {
        "dry_run": bool(dry_run),
        "scanned": scanned,
        "stamped": stamped,
        "ambiguous": ambiguous,
        "none": none_count,
        "skipped_not_applicable": skipped_not_applicable,
        "by_catalog_id": dict(sorted(by_catalog_id.items())),
    }


def process_pending_decode_once(
    store: LibraryStore,
    *,
    batch_size: int = 20,
    stale_minutes: int = 15,
    registry: DecoderRegistry | None = None,
) -> int:
    """Claim and run up to `batch_size` pending `kind='decode'` jobs synchronously.

    A decoder exception yields a `failed` extraction row and marks the job done;
    it never crashes the worker.
    """
    reg = registry if registry is not None else get_default_registry()
    processed = 0
    seen_ids: set[int] = set()
    for _ in range(max(1, min(int(batch_size), 500))):
        job = claim_next_decode_job(store, stale_minutes=stale_minutes, exclude_ids=seen_ids)
        if job is None:
            break
        job_id = int(job["id"])
        seen_ids.add(job_id)
        claim_token = str(job["claim_token"])
        doc_id = str(job["document_id"])
        try:
            prov = _parse_provenance(job["provenance_json"])
            cat = _resolve_document_or_parent_catalog_id(job, prov, include_stamped=True)
            specs: list[DecoderSpec] = []
            stamped_cat: str | None = None
            if cat is not None:
                specs = reg.for_catalog_id(cat)
                stamped_cat = cat
            else:
                raw = store.cas.get_bytes(str(job["source_sha256"]))
                with store._read_conn() as conn:
                    subaccount_ids = _load_document_subaccount_ids(conn, doc_id)
                facts = _build_decode_facts(
                    source_sha256=str(job["source_sha256"]),
                    catalog_id=None,
                    provider=str(job["provider"] or ""),
                    channel=str(job["channel"] or ""),
                    period_start=job["period_start"],
                    period_end=job["period_end"],
                    period_label=str(job["period_label"] or ""),
                    mime=str(job["source_mime"] or ""),
                    provenance=prov,
                    subaccount_ids=subaccount_ids,
                )
                det_status, det_specs = reg.detect(raw, facts)
                if det_status == "matched":
                    specs = det_specs
                    stamped_cat = det_specs[0].catalog_ids[0] if det_specs[0].catalog_ids else None
                    detect_update: dict[str, Any] = {
                        "decode_detect_status": "matched",
                        "decode_detect_decoder": det_specs[0].name,
                    }
                    if stamped_cat:
                        detect_update["decode_stamped_catalog_id"] = stamped_cat
                    _merge_document_provenance(store, doc_id, detect_update)
                elif det_status == "ambiguous":
                    candidates = [s.name for s in det_specs]
                    log.warning(
                        "Ambiguous decoder detection for doc=%s sha=%s: candidates=%s",
                        doc_id,
                        str(job["source_sha256"])[:12],
                        candidates,
                    )
                    _merge_document_provenance(
                        store,
                        doc_id,
                        {"decode_detect_status": "ambiguous", "decode_detect_candidates": candidates},
                    )
                else:
                    _merge_document_provenance(store, doc_id, {"decode_detect_status": "none"})

            promoted = get_promoted_versions(store)
            targets: list[DecoderSpec] = []
            seen_target: set[tuple[str, int]] = set()
            for spec in specs:
                key = (spec.name, int(spec.version))
                if key not in seen_target:
                    seen_target.add(key)
                    targets.append(spec)
                prom_info = promoted.get(spec.name)
                if prom_info is not None:
                    pver = int(prom_info["decoder_version"])
                    if (spec.name, pver) not in seen_target:
                        pspec = reg.get(spec.name, pver)
                        if pspec is not None:
                            seen_target.add((spec.name, pver))
                            targets.append(pspec)

            for target in targets:
                decode_document(store, doc_id, target, stamped_catalog_id=stamped_cat)
            _finish_decode_job(store, job_id, claim_token, status="done")
            processed += 1
        except Exception as exc:
            log.warning("Decode job %s failed unexpectedly for %s: %s", job_id, doc_id, exc, exc_info=True)
            _finish_decode_job(store, job_id, claim_token, status="failed", error=f"{type(exc).__name__}: {exc}")
    return processed


def _run_fixtures(spec: DecoderSpec, fixtures: Sequence[DecoderFixture]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for fx in fixtures:
        if fx.expected is None:
            results.append(
                {
                    "name": fx.name,
                    "passed": False,
                    "error": "missing expected golden payload",
                }
            )
            continue
        try:
            expected_val = validate_extraction(fx.expected)
            payload = spec.decode(fx.data, dict(fx.facts), dict(fx.hints))
            validated = validate_extraction(payload)
            if validated["status"] in ("failed", "unsupported"):
                if expected_val["status"] != validated["status"]:
                    results.append(
                        {
                            "name": fx.name,
                            "passed": False,
                            "error": f"unexpected fixture status {validated['status']!r}",
                        }
                    )
                    continue
            else:
                rec = reconcile(validated)
                rec_bad = [r for r in rec if not r["ok"]]
                if rec_bad:
                    results.append(
                        {
                            "name": fx.name,
                            "passed": False,
                            "error": f"reconcile failed: {rec_bad}",
                        }
                    )
                    continue
            if canonical_json(validated) != canonical_json(expected_val):
                results.append(
                    {
                        "name": fx.name,
                        "passed": False,
                        "error": "output differs from expected fixture payload",
                    }
                )
                continue
            results.append({"name": fx.name, "passed": True, "error": ""})
        except Exception as exc:
            results.append({"name": fx.name, "passed": False, "error": f"{type(exc).__name__}: {exc}"})
    return results


def _normalize_for_diff(payload: Mapping[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(dict(payload))
    out.pop("decoder_version", None)
    return out


def _diff_payloads(prev_payload: Mapping[str, Any] | None, new_payload: Mapping[str, Any]) -> dict[str, Any] | None:
    if prev_payload is None:
        return {"kind": "new_extraction"}
    a = _normalize_for_diff(prev_payload)
    b = _normalize_for_diff(new_payload)
    if canonical_json(a) == canonical_json(b):
        return None
    changed_fields = sorted(k for k in (set(a) | set(b)) if a.get(k) != b.get(k))
    return {
        "kind": "changed",
        "changed_fields": changed_fields,
        "prev_status": a.get("status"),
        "new_status": b.get("status"),
        "prev_entry_count": len(a.get("entries") or ()),
        "new_entry_count": len(b.get("entries") or ()),
    }


def _order_by_stated_period(payloads: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Order extractions for continuity by the period each document states, not by catalog metadata.

    Payloads without a stated period keep their relative order after the dated ones (stable sort).
    """

    def key(p: Mapping[str, Any]) -> tuple[int, str, str]:
        period = p.get("period") if isinstance(p.get("period"), Mapping) else {}
        end = str(period.get("end") or "")
        start = str(period.get("start") or "")
        return (0 if end else 1, end, start)

    return sorted(payloads, key=key)


def build_promotion_evidence(
    store: LibraryStore,
    decoder_name: str,
    decoder_version: int,
    *,
    ledger_id: str = DEFAULT_LEDGER_ID,
    registry: DecoderRegistry | None = None,
    fixtures: Sequence[DecoderFixture] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Run decoder over all stored documents of its catalog ids and store evidence JSON in CAS."""
    reg = registry if registry is not None else get_default_registry()
    spec = reg.get(decoder_name, int(decoder_version))
    if spec is None:
        raise KeyError(f"Unknown decoder {decoder_name!r} version {decoder_version}")
    lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()

    fx_list = tuple(fixtures) if fixtures is not None else spec.fixtures
    fixture_results = _run_fixtures(spec, fx_list)

    promoted = get_promoted_versions(store)
    prev_prom = promoted.get(spec.name)
    prev_version: int | None = int(prev_prom["decoder_version"]) if prev_prom is not None else None
    prev_promotion_id: int | None = int(prev_prom["promotion_id"]) if prev_prom is not None else None
    diff_prev_version: int | None = prev_version if prev_version != int(spec.version) else None

    docs = _iter_active_documents_for_decoder(store, spec, registry=reg)
    counts_by_status: dict[str, int] = {
        "decoded": 0,
        "unassigned": 0,
        "unreconciled": 0,
        "failed": 0,
        "unsupported": 0,
    }
    failed_documents: list[dict[str, Any]] = []
    reconcile_failures: list[dict[str, Any]] = []
    diffs: list[dict[str, Any]] = []
    subaccount_diffs: list[dict[str, Any]] = []
    by_account: dict[str, list[dict[str, Any]]] = {}

    doc_account_ids = sorted({str(d["account_id"]) for d in docs})
    with store._read_conn() as conn:
        sub_map = store._load_account_subaccounts(conn, lid, doc_account_ids)

    for doc in docs:
        doc_id = str(doc["document_id"])
        sha = str(doc["source_sha256"])
        acct_id = str(doc["account_id"])
        acct_subs = sub_map.get(acct_id, [])
        res = decode_document(
            store,
            doc_id,
            spec,
            stamped_catalog_id=doc.get("_resolved_catalog_id"),
        )
        st = res["status"]
        if st in counts_by_status:
            counts_by_status[st] += 1
        payload = load_extraction_payload(store, res["payload_sha256"])
        by_account.setdefault(acct_id, []).append(payload)

        if st == "failed":
            failed_documents.append(
                {
                    "document_id": doc_id,
                    "source_sha256": sha,
                    "error": str(payload.get("error") or ""),
                }
            )

        if st in ("decoded", "unreconciled", "unassigned"):
            rec = reconcile(payload)
            bad = [r for r in rec if not r["ok"]]
            if bad:
                reconcile_failures.append(
                    {
                        "document_id": doc_id,
                        "source_sha256": sha,
                        "failures": bad,
                    }
                )

        if diff_prev_version is not None:
            prev_row = get_extraction_row(store, sha, spec.name, diff_prev_version)
            prev_payload = (
                load_extraction_payload(store, str(prev_row["payload_sha256"]))
                if prev_row is not None
                else None
            )
            diff_entry = _diff_payloads(prev_payload, payload)
            if diff_entry is not None:
                diffs.append(
                    {
                        "document_id": doc_id,
                        "source_sha256": sha,
                        "prev_version": diff_prev_version,
                        "new_version": int(spec.version),
                        **diff_entry,
                    }
                )
            prev_subaccounts = (
                {
                    str(acc.get("ref") or ""): resolve_extraction_account_subaccount(acct_subs, acc)
                    for acc in (prev_payload.get("accounts") or ())
                    if isinstance(acc, Mapping)
                }
                if prev_payload is not None
                else {}
            )
            new_subaccounts = {
                str(acc.get("ref") or ""): resolve_extraction_account_subaccount(acct_subs, acc)
                for acc in (payload.get("accounts") or ())
                if isinstance(acc, Mapping)
            }
            if prev_subaccounts != new_subaccounts:
                subaccount_diffs.append(
                    {
                        "document_id": doc_id,
                        "account_id": acct_id,
                        "source_sha256": sha,
                        "prev_version": diff_prev_version,
                        "new_version": int(spec.version),
                        "prev_subaccounts": prev_subaccounts,
                        "new_subaccounts": new_subaccounts,
                    }
                )

    continuity_breaks: list[dict[str, Any]] = []
    for acct_id, acct_payloads_raw in sorted(by_account.items()):
        acct_subs = sub_map.get(acct_id, [])
        acct_payloads = _order_by_stated_period(acct_payloads_raw)

        def _resolver(ext: Mapping[str, Any], ref: str, _subs: list[dict[str, Any]] = acct_subs) -> str | None:
            for acc in ext.get("accounts") or ():
                if isinstance(acc, Mapping) and str(acc.get("ref") or "") == ref:
                    return resolve_extraction_account_subaccount(_subs, acc)
            return None

        cont = continuity(acct_payloads, account_resolver=_resolver if acct_subs else None)
        breaks = [c for c in cont if not c["ok"]]
        if breaks:
            continuity_breaks.append({"account_id": acct_id, "breaks": breaks})

    evidence = {
        "schema": EVIDENCE_SCHEMA,
        "decoder": spec.name,
        "decoder_version": int(spec.version),
        "previous_promoted_version": prev_version,
        "previous_promotion_id": prev_promotion_id,
        "catalog_ids": list(spec.catalog_ids),
        "document_count": len(docs),
        "counts_by_status": counts_by_status,
        "failed_documents": failed_documents,
        "reconcile_failures": reconcile_failures,
        "continuity_breaks": continuity_breaks,
        "diffs": diffs,
        "subaccount_diffs": subaccount_diffs,
        "fixtures": fixture_results,
        "all_fixtures_passed": bool(fixture_results) and all(r["passed"] for r in fixture_results),
    }
    raw_bytes = canonical_json(evidence)
    now = _utc_now_iso()
    with store._tx() as conn:
        evidence_sha = store.cas.put_bytes(raw_bytes)
        conn.execute(
            "INSERT OR IGNORE INTO cas_blobs(sha256, byte_size, mime, first_seen_at) VALUES (?, ?, 'application/json', ?)",
            (evidence_sha, len(raw_bytes), now),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO decoder_evidence (
                evidence_sha256, decoder, decoder_version, created_at
            ) VALUES (?, ?, ?, ?)
            """,
            (evidence_sha, spec.name, int(spec.version), now),
        )
    return evidence_sha, evidence


def promote_decoder(
    store: LibraryStore,
    decoder_name: str,
    decoder_version: int,
    *,
    evidence_sha: str,
    accept_diff: bool = False,
    accept_findings: bool = False,
    promoted_by: str = "cli",
    registry: DecoderRegistry | None = None,
) -> dict[str, Any]:
    """Gate and record a decoder promotion in append-only `decoder_promotions`."""
    reg = registry if registry is not None else get_default_registry()
    spec = reg.get(decoder_name, int(decoder_version))
    if spec is None:
        raise PromotionRefusedError(f"Unknown decoder {decoder_name!r} version {decoder_version}.")

    if not spec.fixtures:
        raise PromotionRefusedError(f"Promotion refused: decoder {decoder_name!r} declares zero fixtures.")
    missing_golden = [fx.name for fx in spec.fixtures if fx.expected is None]
    if missing_golden:
        raise PromotionRefusedError(
            f"Promotion refused: fixture(s) missing expected golden: {', '.join(missing_golden)}."
        )

    try:
        clean_sha = validate_sha256(evidence_sha.strip().lower())
    except ValueError as exc:
        raise PromotionRefusedError(f"Invalid evidence SHA-256: {evidence_sha!r}") from exc

    try:
        raw = store.cas.get_bytes(clean_sha)
        evidence = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise PromotionRefusedError(f"Evidence object {clean_sha} not readable from CAS: {exc}") from exc

    if not isinstance(evidence, dict) or evidence.get("schema") != EVIDENCE_SCHEMA:
        raise PromotionRefusedError(f"Evidence {clean_sha} does not match schema {EVIDENCE_SCHEMA!r}.")

    if evidence.get("decoder") != decoder_name or evidence.get("decoder_version") != int(decoder_version):
        raise PromotionRefusedError(
            f"Evidence {clean_sha} is for {evidence.get('decoder')} v{evidence.get('decoder_version')}, "
            f"not {decoder_name} v{decoder_version}."
        )

    if "previous_promoted_version" not in evidence:
        raise PromotionRefusedError(f"Evidence {clean_sha} is missing previous_promoted_version.")
    ev_prev_version = evidence["previous_promoted_version"]
    if ev_prev_version is not None and (isinstance(ev_prev_version, bool) or not isinstance(ev_prev_version, int)):
        raise PromotionRefusedError(f"Evidence {clean_sha} has invalid previous_promoted_version.")

    fixture_results = evidence.get("fixtures")
    if not isinstance(fixture_results, list):
        raise PromotionRefusedError(f"Evidence {clean_sha} is missing fixtures list.")
    expected_fixture_names = [fx.name for fx in spec.fixtures]
    evidence_fixture_names = [str(f.get("name") or "") for f in fixture_results if isinstance(f, dict)]
    if len(fixture_results) != len(spec.fixtures) or evidence_fixture_names != expected_fixture_names:
        raise PromotionRefusedError(
            f"Promotion refused: evidence fixtures {evidence_fixture_names!r} do not match spec fixtures "
            f"{expected_fixture_names!r}."
        )
    failing_fixtures = [f for f in fixture_results if not isinstance(f, dict) or not f.get("passed")]
    if failing_fixtures or not evidence.get("all_fixtures_passed", False):
        names = [str(f.get("name") or "?") for f in failing_fixtures]
        raise PromotionRefusedError(f"Promotion refused: failing fixture(s): {', '.join(names) or 'unknown'}.")

    counts_by_status = evidence.get("counts_by_status") if isinstance(evidence.get("counts_by_status"), Mapping) else {}
    failed_count = int(counts_by_status.get("failed") or 0)
    failed_documents = evidence.get("failed_documents") or []
    reconcile_failures = evidence.get("reconcile_failures") or []
    continuity_breaks = evidence.get("continuity_breaks") or []
    unreconciled_count = int(counts_by_status.get("unreconciled") or 0)
    has_findings = failed_count > 0 or unreconciled_count > 0 or bool(reconcile_failures) or bool(continuity_breaks)
    if has_findings and not accept_findings:
        raise PromotionRefusedError(
            "Promotion refused: evidence contains findings "
            f"(failed={failed_count}, unreconciled={unreconciled_count}, reconcile_failures={len(reconcile_failures)}, "
            f"continuity_breaks={len(continuity_breaks)}); pass --accept-findings to accept."
        )

    diffs = evidence.get("diffs") or []
    subaccount_diffs = evidence.get("subaccount_diffs") or []
    if (diffs or subaccount_diffs) and not accept_diff:
        raise PromotionRefusedError(
            f"Promotion refused: {len(diffs)} document diff(s) and {len(subaccount_diffs)} "
            f"sub-account resolution diff(s) vs promoted version; pass --accept-diff to accept."
        )

    accepted = {
        "accept_diff": bool(accept_diff),
        "accept_findings": bool(accept_findings),
        "diffs": diffs if diffs else [],
        "subaccount_diffs": subaccount_diffs if subaccount_diffs else [],
        "failed_count": failed_count,
        "unreconciled_count": unreconciled_count,
        "failed_documents": failed_documents if failed_documents else [],
        "reconcile_failures": reconcile_failures if reconcile_failures else [],
        "continuity_breaks": continuity_breaks if continuity_breaks else [],
    }
    accepted_json = json.dumps(accepted, sort_keys=True, separators=(",", ":"))

    now = _utc_now_iso()
    who = (promoted_by or "cli").strip() or "cli"
    with store._tx() as conn:
        registered = conn.execute(
            "SELECT 1 FROM decoder_evidence WHERE evidence_sha256 = ? AND decoder = ? AND decoder_version = ?",
            (clean_sha, spec.name, int(spec.version)),
        ).fetchone()
        if registered is None:
            raise PromotionRefusedError(
                f"Promotion refused: {clean_sha} was not produced by `decoders evidence` for "
                f"{spec.name} v{int(spec.version)}."
            )
        current_prom = get_promoted_versions(store, conn=conn).get(spec.name)
        current_version = int(current_prom["decoder_version"]) if current_prom is not None else None
        current_promotion_id = int(current_prom["promotion_id"]) if current_prom is not None else None
        if current_promotion_id != evidence.get("previous_promotion_id"):
            raise PromotionRefusedError(
                f"Promotion refused: stale evidence (built against promotion {evidence.get('previous_promotion_id')!r}, "
                f"current promotion is {current_promotion_id!r})."
            )
        if current_version != ev_prev_version:
            raise PromotionRefusedError(
                f"Promotion refused: stale evidence (built against promoted version {ev_prev_version!r}, "
                f"currently promoted version is {current_version!r})."
            )
        conn.execute(
            """
            INSERT INTO decoder_promotions (
                decoder, decoder_version, promoted_at, evidence_sha256, promoted_by, accepted_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (spec.name, int(spec.version), now, clean_sha, who, accepted_json),
        )
    return {
        "decoder": spec.name,
        "decoder_version": int(spec.version),
        "promoted_at": now,
        "evidence_sha256": clean_sha,
        "promoted_by": who,
        "accepted_diffs": len(diffs),
        "accepted_subaccount_diffs": len(subaccount_diffs),
        "accepted": accepted,
    }


def list_decoder_registry_status(
    store: LibraryStore,
    *,
    ledger_id: str | None = None,
    registry: DecoderRegistry | None = None,
    person: str | None = None,
) -> dict[str, Any]:
    """Compute per-catalog-id decode status over all active documents seen in the store.

    ``person`` scopes counts to what that WebUI/MCP caller may see (ledger documents plus their own
    private ones; never ``restricted``). ``None`` is the operator CLI view over every binding.

    Statuses: ``decoded``, ``pending``, ``read_elsewhere``, ``not_applicable``, ``missing``.
    Ordered with statements first, then descending document count, then catalog_id.
    """
    reg = registry if registry is not None else get_default_registry()
    with store._read_conn() as conn:
        promoted = get_promoted_versions(store, conn=conn)
        clauses = ["b.is_active = 1"]
        params: list[Any] = []
        if ledger_id is not None and ledger_id.strip():
            clauses.append("b.ledger_id = ?")
            params.append(ledger_id.strip().lower())
        if person is not None:
            clauses.append(store._binding_scope_sql("b"))
            params.append(person.strip().lower())
        rows = conn.execute(
            f"""
            SELECT DISTINCT d.document_id, d.provider, d.channel, d.artifact_family,
                   d.filename, d.provenance_json, d.parent_document_id, b.ledger_id,
                   p.provider AS parent_provider, p.channel AS parent_channel,
                   p.artifact_family AS parent_artifact_family, p.filename AS parent_filename,
                   p.provenance_json AS parent_provenance_json
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id
            LEFT JOIN documents p ON p.document_id = d.parent_document_id
            WHERE {' AND '.join(clauses)}
              AND NOT EXISTS (
                  SELECT 1
                  FROM documents zc
                  JOIN document_bindings zcb ON zcb.document_id = zc.document_id AND zcb.is_active = 1
                  WHERE zc.parent_document_id = d.document_id
              )
            """,
            params,
        ).fetchall()

    catalog_categories: dict[str, str] = {}
    for pid, pentry in store.get_provider_catalog().items():
        for art in pentry.get("artifacts") or ():
            if isinstance(art, Mapping):
                aid = str(art.get("id") or "").strip().lower()
                acat = str(art.get("category") or "").strip().lower()
                if aid and acat:
                    catalog_categories[f"{pid}/{aid}"] = acat

    grouped: dict[str, dict[str, Any]] = {}
    for r in rows:
        prov = _parse_provenance(r["provenance_json"])
        cat = _resolve_document_or_parent_catalog_id(r, prov, include_stamped=True)
        meta = prov.get("meta") if isinstance(prov.get("meta"), Mapping) else {}
        category = str(
            prov.get("category")
            or meta.get("category")
            or (catalog_categories.get(cat.lower()) if cat else "")
            or ""
        ).strip().lower()
        fam = str(r["artifact_family"] or "").strip().lower()
        row_ledger = str(r["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower() or DEFAULT_LEDGER_ID
        doc_non_financial = row_ledger != DEFAULT_LEDGER_ID
        doc_not_applicable = doc_non_financial or is_not_applicable_catalog_id(
            cat or "", category=category, artifact_family=fam
        )
        if cat is None:
            norm_ch = str(r["channel"] or "").strip().lower() or "upload"
            cat = f"{norm_ch}/not_applicable" if doc_not_applicable else f"{norm_ch}/unstamped"
        doc_is_statement = (
            False if doc_not_applicable else is_statement_catalog_id(cat, category=category, artifact_family=fam)
        )
        entry = grouped.get(cat)
        if entry is None:
            entry = {
                "catalog_id": cat,
                "document_count": 0,
                "all_not_applicable": doc_not_applicable,
                "all_non_financial": doc_non_financial,
                "is_statement": doc_is_statement,
            }
            grouped[cat] = entry
        else:
            entry["all_not_applicable"] = entry["all_not_applicable"] and doc_not_applicable
            entry["all_non_financial"] = entry["all_non_financial"] and doc_non_financial
            if not entry["is_statement"] and doc_is_statement:
                entry["is_statement"] = True
        entry["document_count"] += 1

    items: list[dict[str, Any]] = []
    for cat, info in grouped.items():
        matching_specs = reg.for_catalog_id(cat)
        promoted_match = None
        for spec in matching_specs:
            if spec.name in promoted:
                promoted_match = promoted[spec.name]
                break
        disp = get_catalog_disposition(cat)
        reason: str | None = None
        consumer: str | None = None
        if promoted_match is not None:
            status = "decoded"
            dec_name = str(promoted_match["decoder"])
            dec_ver = int(promoted_match["decoder_version"])
        elif matching_specs:
            status = "pending"
            dec_name = matching_specs[0].name
            dec_ver = int(matching_specs[0].version)
        elif disp is not None and disp.status == "read_elsewhere":
            status = "read_elsewhere"
            dec_name = None
            dec_ver = None
            reason = disp.reason
            consumer = disp.consumer or None
        elif disp is not None and disp.status == "not_applicable":
            status = "not_applicable"
            dec_name = None
            dec_ver = None
            reason = disp.reason
        elif info["all_non_financial"]:
            status = "not_applicable"
            dec_name = None
            dec_ver = None
            reason = "non-financial ledger"
        elif info["all_not_applicable"]:
            status = "not_applicable"
            dec_name = None
            dec_ver = None
            reason = "non-statement artifact"
        else:
            status = "missing"
            dec_name = None
            dec_ver = None
        items.append(
            {
                "catalog_id": cat,
                "status": status,
                "decoder": dec_name,
                "decoder_version": dec_ver,
                "document_count": int(info["document_count"]),
                "is_statement": bool(info["is_statement"]),
                "reason": reason,
                "consumer": consumer,
            }
        )

    items.sort(key=lambda x: (not x["is_statement"], -x["document_count"], x["catalog_id"]))
    return {
        "catalog_ids": items,
        "decoders": [
            {
                "decoder": spec.name,
                "version": int(spec.version),
                "catalog_ids": list(spec.catalog_ids),
                "source_kind": spec.source_kind,
                "promoted_version": (
                    int(promoted[spec.name]["decoder_version"]) if spec.name in promoted else None
                ),
            }
            for spec in reg.all_specs()
        ],
    }


def resolve_extraction_account_subaccount(
    subaccounts: Sequence[Mapping[str, Any]],
    acc: Mapping[str, Any],
) -> str | None:
    """Resolve one extraction `accounts[]` item to a subaccount_id at read time.

    Delegates to the unified narrowing resolver (``subaccounts.place_document``).
    `accounts[].ref` is a payload-local key only and is never used for matching.
    """
    if not subaccounts:
        return None
    facts = {
        "iban": str(acc.get("iban") or "").strip(),
        "account_number": str(acc.get("number") or "").strip(),
        "feed_account": str(acc.get("feed_account") or "").strip(),
        "product": str(acc.get("product") or "").strip().lower(),
        "currency": str(acc.get("currency") or "").strip().upper(),
    }
    placed = place_document(subaccounts, facts)
    ids = placed["subaccount_ids"]
    return ids[0] if len(ids) == 1 else None


def encode_extraction_cursor(seq: int, account_id: str, binding_id: str | None = None) -> str:
    """Opaque cursor over ``(extractions.seq, account_id, binding_id)`` (never-reused AUTOINCREMENT seq)."""
    payload: dict[str, Any] = {"seq": int(seq), "account_id": str(account_id)}
    if binding_id is not None:
        payload["binding_id"] = str(binding_id)
    raw = json.dumps(
        payload,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_extraction_cursor(cursor: str) -> tuple[int, str, str | None]:
    text = (cursor or "").strip()
    if not text:
        raise InvalidExtractionCursorError("empty cursor")
    padded = text + ("=" * ((4 - len(text) % 4) % 4))
    try:
        parsed = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise InvalidExtractionCursorError(f"invalid cursor: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InvalidExtractionCursorError("invalid cursor payload")
    seq = parsed.get("seq")
    acct = parsed.get("account_id")
    binding_id = parsed.get("binding_id")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise InvalidExtractionCursorError("invalid cursor seq")
    if not isinstance(acct, str):
        raise InvalidExtractionCursorError("invalid cursor account_id")
    if binding_id is not None and not isinstance(binding_id, str):
        raise InvalidExtractionCursorError("invalid cursor binding_id")
    return seq, acct, binding_id


def list_extractions_internal(
    store: LibraryStore,
    *,
    ledger_id: str = DEFAULT_LEDGER_ID,
    consumer: str = "",
    sha256: str | None = None,
    account_id: str | None = None,
    after: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Serve promoted extractions to an internal consumer with fail-closed scoping and read-time subaccounts."""
    lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    clean_consumer = (consumer or "").strip().lower()
    if not lid or not clean_consumer:
        return {"extractions": [], "next_cursor": None, "has_more": False, "promotion_epoch": 0}

    clean_sha: str | None = None
    if sha256 is not None and sha256.strip():
        clean_sha = validate_sha256(sha256.strip().lower())

    cursor_tuple: tuple[int, str, str | None] | None = None
    clean_after: str | None = None
    if after is not None and after.strip():
        clean_after = after.strip()
        cursor_tuple = decode_extraction_cursor(clean_after)

    safe_limit = max(1, min(int(limit), 1000))

    with store._read_snapshot() as conn:
        if not store._ledger_allows_consumer(conn, lid, clean_consumer):
            return {"extractions": [], "next_cursor": None, "has_more": False, "promotion_epoch": 0}
        granted_accounts = store._list_consumer_account_ids_conn(conn, lid, clean_consumer)
        if not granted_accounts:
            return {"extractions": [], "next_cursor": None, "has_more": False, "promotion_epoch": 0}
        if account_id is not None and account_id.strip():
            target_acct = account_id.strip()
            if target_acct not in granted_accounts:
                return {"extractions": [], "next_cursor": None, "has_more": False, "promotion_epoch": 0}
            scoped_accounts = {target_acct}
        else:
            scoped_accounts = granted_accounts

        promoted = get_promoted_versions(store, conn=conn)
        # Bumps on every promotion: a consumer paging by cursor re-reads from the start when it changes,
        # because a newly promoted version serves extraction rows that were stored before the cursor.
        promotion_epoch = int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM decoder_promotions").fetchone()[0])
        if not promoted:
            return {
                "extractions": [],
                "next_cursor": clean_after,
                "has_more": False,
                "promotion_epoch": promotion_epoch,
            }

        clauses = [
            "b.is_active = 1",
            "b.ledger_id = ?",
            "b.owner_scope = 'ledger'",
            "b.accounting_role IN ('bind', 'archive')",
            "LOWER(b.account_id) NOT LIKE 'unmapped:%'",
            "d.owner_scope = 'ledger'",
            "d.ledger_id = b.ledger_id",
            "d.accounting_role IN ('bind', 'archive')",
            "LOWER(d.channel) != 'archive_import'",
        ]
        params: list[Any] = [lid]
        acct_placeholders = ",".join("?" for _ in scoped_accounts)
        clauses.append(f"b.account_id IN ({acct_placeholders})")
        params.extend(sorted(scoped_accounts))

        if clean_sha is not None:
            clauses.append("d.source_sha256 = ?")
            params.append(clean_sha)

        # household-workspaces has no stored change counter: its epoch is a digest of every row it may
        # read, so that listing is read whole and the cursor applied afterwards.
        whole_listing = is_workspaces_consumer(clean_consumer)
        if cursor_tuple is not None and not whole_listing:
            cursor_seq, cursor_acct, cursor_binding = cursor_tuple
            if cursor_binding is not None:
                clauses.append(
                    "(e.seq > ? OR (e.seq = ? AND b.account_id > ?) "
                    "OR (e.seq = ? AND b.account_id = ? AND b.binding_id > ?))"
                )
                params.extend([cursor_seq, cursor_seq, cursor_acct, cursor_seq, cursor_acct, cursor_binding])
            else:
                clauses.append("(e.seq > ? OR (e.seq = ? AND b.account_id > ?))")
                params.extend([cursor_seq, cursor_seq, cursor_acct])

        prom_clauses = []
        for dec_name, pinfo in sorted(promoted.items()):
            prom_clauses.append("(e.decoder = ? AND e.decoder_version = ?)")
            params.extend([dec_name, int(pinfo["decoder_version"])])
        clauses.append("(" + " OR ".join(prom_clauses) + ")")

        rows = conn.execute(
            f"""
            SELECT b.binding_id, b.account_id, b.allowed_consumers_json, b.owner_scope, b.accounting_role,
                   d.document_id, d.source_sha256, d.captured_at,
                   d.period_start, d.period_end, d.period_label,
                   e.seq AS seq, e.decoder, e.decoder_version, e.status, e.payload_sha256, e.created_at
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id
            JOIN extractions e ON e.source_sha256 = d.source_sha256
            WHERE {' AND '.join(clauses)}
            ORDER BY e.seq ASC, b.account_id ASC, b.binding_id ASC
            """,
            params,
        ).fetchall()

        if whole_listing:
            promotion_epoch = content_epoch(
                [
                    promotion_epoch,
                    store._load_account_subaccounts(conn, lid, scoped_accounts),
                    *(tuple(r) for r in rows),
                ]
            )
            if cursor_tuple is not None:
                after_seq, after_acct, after_binding = cursor_tuple
                rows = [
                    r
                    for r in rows
                    if (int(r["seq"]), str(r["account_id"])) > (after_seq, after_acct)
                    or (
                        after_binding is not None
                        and (int(r["seq"]), str(r["account_id"])) == (after_seq, after_acct)
                        and str(r["binding_id"]) > after_binding
                    )
                ]

        allowed_rows: list[sqlite3.Row] = []
        seen_keys: set[tuple[int, str, str]] = set()
        for r in rows:
            if not store._binding_allows_consumer(r, clean_consumer, granted_accounts):
                continue
            dedup_key = (int(r["seq"]), str(r["account_id"]), str(r["binding_id"]))
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            allowed_rows.append(r)
            if len(allowed_rows) > safe_limit:
                break

        has_more = len(allowed_rows) > safe_limit
        page_rows = allowed_rows[:safe_limit]
        page_accounts = {str(r["account_id"]) for r in page_rows}
        subaccounts_by_account = store._load_account_subaccounts(conn, lid, page_accounts)

    items: list[dict[str, Any]] = []
    for r in page_rows:
        acct_id = str(r["account_id"])
        acct_subs = subaccounts_by_account.get(acct_id, [])
        payload = load_extraction_payload(store, str(r["payload_sha256"]))

        ref_to_sub: dict[str, str | None] = {}
        sanitized_accounts: list[dict[str, Any]] = []
        for acc in payload.get("accounts") or ():
            if not isinstance(acc, Mapping):
                continue
            ref = str(acc.get("ref") or "")
            sub_id = resolve_extraction_account_subaccount(acct_subs, acc)
            ref_to_sub[ref] = sub_id
            sanitized = {k: v for k, v in acc.items() if k not in _PII_ACCOUNT_FIELDS}
            sanitized["subaccount_id"] = sub_id
            sanitized_accounts.append(sanitized)

        resolved_entries: list[dict[str, Any]] = []
        any_unassigned = False
        for ent in payload.get("entries") or ():
            if not isinstance(ent, Mapping):
                continue
            ent_copy = dict(ent)
            sub_id = ref_to_sub.get(str(ent.get("account_ref") or ""))
            ent_copy["subaccount_id"] = sub_id
            if sub_id is None:
                any_unassigned = True
            resolved_entries.append(ent_copy)

        if not resolved_entries and sanitized_accounts:
            if any(a["subaccount_id"] is None for a in sanitized_accounts):
                any_unassigned = True

        resolved_balances: list[dict[str, Any]] = []
        for bal in payload.get("balances") or ():
            if not isinstance(bal, Mapping):
                continue
            bal_copy = dict(bal)
            bal_copy["subaccount_id"] = ref_to_sub.get(str(bal.get("account_ref") or ""))
            resolved_balances.append(bal_copy)

        eff_status = str(payload.get("status") or r["status"])
        if eff_status == "decoded" and any_unassigned and acct_subs:
            eff_status = "unassigned"

        out_payload = dict(payload)
        out_payload["status"] = eff_status
        out_payload["accounts"] = sanitized_accounts
        out_payload["entries"] = resolved_entries
        out_payload["balances"] = resolved_balances
        out_payload["account_id"] = acct_id
        out_payload["binding_id"] = str(r["binding_id"])
        out_payload["document_id"] = str(r["document_id"])
        out_payload["payload_sha256"] = str(r["payload_sha256"])
        out_payload["captured_at"] = str(r["captured_at"])
        out_payload["period_start"] = r["period_start"]
        out_payload["period_end"] = r["period_end"]
        out_payload["period_label"] = str(r["period_label"] or "")
        out_payload["delivery_window"] = {
            "start": r["period_start"],
            "end": r["period_end"],
            "label": str(r["period_label"] or ""),
        }
        items.append(out_payload)

    next_cursor: str | None
    if page_rows:
        last = page_rows[-1]
        next_cursor = encode_extraction_cursor(
            int(last["seq"]),
            str(last["account_id"]),
            str(last["binding_id"]),
        )
    elif clean_after is not None:
        next_cursor = clean_after
    else:
        next_cursor = None
    return {
        "extractions": items,
        "next_cursor": next_cursor,
        "has_more": has_more,
        "promotion_epoch": promotion_epoch,
    }


def account_promoted_extractions(store: LibraryStore, account_id: str, *, ledger_id: str = DEFAULT_LEDGER_ID,
                                 month: str | None = None, same_provider: bool = False,
                                 source_kinds: Sequence[str] | None = None,
                                 viewer: str | None = None) -> list[dict[str, Any]]:
    """The promoted extraction of every active document bound to an account (operator view when
    ``viewer`` is None, otherwise restricted to bindings visible to ``viewer``), optionally
    only documents whose stated period touches `month` (YYYY-MM). With `same_provider`, also every other
    account of the same provider in the ledger (an official statement can state several of them)."""
    promoted = get_promoted_versions(store)
    if not promoted:
        return []
    lid = ledger_id.strip().lower()
    who = viewer.strip().lower() if isinstance(viewer, str) and viewer.strip() else None
    with store._read_conn() as conn:
        accounts = [account_id.strip()]
        if same_provider:
            row = conn.execute("SELECT provider FROM accounts WHERE account_id = ? AND ledger_id = ?",
                               (account_id.strip(), lid)).fetchone()
            if row is not None and row["provider"]:
                if who is not None:
                    accounts = [
                        r["account_id"]
                        for r in conn.execute(
                            """
                            SELECT account_id FROM accounts
                            WHERE ledger_id = ? AND provider = ?
                              AND (owner_scope = 'ledger' OR (owner_scope = 'private' AND LOWER(owner_person) = ?))
                            """,
                            (lid, row["provider"], who),
                        )
                    ]
                else:
                    accounts = [r["account_id"] for r in conn.execute(
                        "SELECT account_id FROM accounts WHERE ledger_id = ? AND provider = ?", (lid, row["provider"]))]
        if not accounts:
            return []
        marks = ",".join("?" for _ in accounts)
        scope_clause = f" AND {store._binding_scope_sql('b')}" if who is not None else ""
        params: list[Any] = [lid, *accounts]
        if who is not None:
            params.append(who)
        rows = conn.execute(
            f"""
            SELECT DISTINCT d.source_sha256, e.decoder, e.decoder_version, e.payload_sha256
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id
            JOIN extractions e ON e.source_sha256 = d.source_sha256
            WHERE b.is_active = 1 AND b.ledger_id = ? AND b.account_id IN ({marks}) AND e.status = 'decoded'{scope_clause}
            """,
            params,
        ).fetchall()
    out: list[dict[str, Any]] = []
    kinds_by_decoder: dict[str, str] = {}
    if source_kinds is not None:
        kinds_by_decoder = {spec.name: spec.source_kind for spec in get_default_registry().latest_specs()}
    for r in rows:
        pinfo = promoted.get(str(r["decoder"]))
        if pinfo is None or int(pinfo["decoder_version"]) != int(r["decoder_version"]):
            continue
        if source_kinds is not None and kinds_by_decoder.get(str(r["decoder"])) not in source_kinds:
            continue  # decided from the registry, before any payload is read
        payload = load_extraction_payload(store, str(r["payload_sha256"]))
        period = payload.get("period") or {}
        if month and not (str(period.get("start") or "")[:7] <= month <= str(period.get("end") or "")[:7]):
            continue
        out.append(payload)
    return out


# Statements of these accounts state holdings: once they are gone, nothing is left to report.
_HOLDINGS_CLASSES = frozenset({"brokerage"})


def _closed_empty(payload: Mapping[str, Any], day: str) -> bool:
    """True when an official statement ending on ``day`` says that nothing is held and every value is zero."""
    if (
        payload.get("status") != "decoded"
        or payload.get("source_kind") != "official"
        or NO_HOLDINGS_NOTE not in (payload.get("notes") or ())
        or str((payload.get("period") or {}).get("end") or "") != day
    ):
        return False
    stated = [b for b in payload.get("balances") or () if b.get("kind") != "opening" and str(b.get("date")) == day]
    named = {(str(b["account_ref"]), str(b["currency"])) for b in stated}
    held = {(str(a["ref"]), str(a["currency"])) for a in payload.get("accounts") or ()}
    return bool(stated) and named >= held and all(Decimal(str(b["amount"])) == 0 for b in stated)


def empty_spans(
    store: LibraryStore,
    accounts: Iterable[Mapping[str, Any]],
    *,
    ledger_id: str = DEFAULT_LEDGER_ID,
    viewer: str,
) -> dict[str, list[tuple[str, str | None]]]:
    """Per brokerage account, its spells without holdings: ``(statement date, next document or None)``.

    A spell starts at an official statement without holdings and ends at the next document of any kind,
    since a trade advice already shows activity. Every file name of that day needs a reading that says
    so and none that says otherwise; a further copy of a file may be unread. Only spells that skip a
    calendar month are returned.
    """
    wanted = [str(a["account_id"]) for a in accounts
              if str(a.get("account_class") or "").strip().lower() in _HOLDINGS_CLASSES]
    promoted = get_promoted_versions(store) if wanted else {}
    if not promoted:
        return {}
    versions = {name: int(row["decoder_version"]) for name, row in promoted.items()}
    out: dict[str, list[tuple[str, str | None]]] = {}
    with store._read_conn() as conn:
        for account_id in wanted:
            rows = conn.execute(
                f"""
                SELECT DISTINCT substr(COALESCE(NULLIF(d.period_end, ''), d.period_start), 1, 10) AS day,
                       d.filename, d.source_sha256
                FROM document_bindings b JOIN documents d ON d.document_id = b.document_id
                WHERE b.is_active = 1 AND b.ledger_id = ? AND b.account_id = ? AND {store._binding_scope_sql('b')}
                  AND COALESCE(b.accounting_role, '') != 'skip'
                  AND COALESCE(NULLIF(d.period_end, ''), d.period_start, '') != ''
                ORDER BY day
                """,
                (ledger_id.strip().lower(), account_id, viewer.strip().lower()),
            ).fetchall()
            files: dict[str, dict[str, set[str]]] = {}
            for r in rows:
                files.setdefault(str(r["day"]), {}).setdefault(str(r["filename"]), set()).add(str(r["source_sha256"]))
            days = sorted(files)
            for day, following in zip(days, [*days[1:], None], strict=True):
                if following is not None and len(_months_between(day, following)) <= 2:
                    continue
                readings = {
                    name: [
                        _closed_empty(load_extraction_payload(store, str(e["payload_sha256"])), day)
                        for sha in shas
                        for e in conn.execute(
                            "SELECT decoder, decoder_version, payload_sha256 FROM extractions WHERE source_sha256 = ?",
                            (sha,),
                        )
                        if versions.get(str(e["decoder"])) == int(e["decoder_version"])
                    ]
                    for name, shas in files[day].items()
                }
                if all(found and all(found) for found in readings.values()):
                    out.setdefault(account_id, []).append((day, following))
    return out


def proven_periods(store: LibraryStore, account_id: str, *, ledger_id: str = DEFAULT_LEDGER_ID,
                   subaccounts: Sequence[Mapping[str, Any]] = (),
                   viewer: str | None = None) -> dict[str, set[str]]:
    """Months the account's decoded official statements prove, per sub-account (``""``: the whole account).

    Statements are grouped by the account they state (IBAN or number, else the statement's own ref;
    product, section, currency). A statement is joined when its booked entries take its stated opening
    to its stated closing and that opening equals the closing stated for the day before (or, as some
    providers date it, the same day). A statement that states only a closing (an account without
    movements) is a statement whose opening is its closing. An account's first statement joins only
    when it opens at zero (a new account); otherwise it proves nothing and blocks nothing. A month is
    proven for an account when joined statements cover every day of it, and for the whole account when
    every account expected in it proves it: an account is expected in the months from its first
    statement to its last, except a gap between a zero closing and a zero opening (an emptied account
    with no statement).
    """
    from accounts_library.extraction import reconcile

    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for payload in account_promoted_extractions(
        store, account_id, ledger_id=ledger_id, source_kinds=("official",), viewer=viewer
    ):
        recon = {(r["account_ref"], r["currency"]): r["ok"] for r in reconcile(payload)}
        period_start = str((payload.get("period") or {}).get("start") or "")
        for acc in payload.get("accounts") or ():
            bal = {b["kind"]: b for b in payload.get("balances") or ()
                   if b.get("account_ref") == acc["ref"] and b.get("kind") in ("opening", "closing")}
            if "closing" not in bal:
                continue
            closing = Decimal(str(bal["closing"]["amount"]))
            c_day = str(bal["closing"]["date"])
            if "opening" in bal:
                o_day, opening = str(bal["opening"]["date"]), Decimal(str(bal["opening"]["amount"]))
                ok = bool(recon.get((acc["ref"], acc["currency"]), False))
            else:
                moved = any(e.get("account_ref") == acc["ref"] and e.get("status") == "booked"
                            for e in payload.get("entries") or ())
                o_day, opening, ok = (period_start or c_day), closing, not moved
            name = str(acc.get("iban") or acc.get("number") or "") or f"ref:{acc.get('ref')}"
            ident = (name, str(acc.get("product") or ""), str(acc.get("section") or ""), str(acc.get("currency") or ""))
            group = groups.setdefault(ident, {"acc": acc, "closings": {}, "statements": []})
            group["closings"].setdefault(c_day, set()).add(closing)
            group["statements"].append((o_day, c_day, opening, closing, ok))

    proven_by_group: dict[tuple[str, ...], set[str]] = {}
    expected_by_group: dict[tuple[str, ...], set[str]] = {}
    for ident, group in groups.items():
        rows = sorted(group["statements"])
        days_ok: set[str] = set()
        for idx, (o_day, c_day, opening, _closing, ok) in enumerate(rows):
            day_before = (date.fromisoformat(o_day) - timedelta(days=1)).isoformat()
            stated = group["closings"].get(day_before, set()) | group["closings"].get(o_day, set())
            earlier = [r for r in rows[:idx] if r[1] < o_day]
            if stated:
                joins = opening in stated
            else:  # nothing closes the day before: a new account, or one back after an empty spell
                joins = opening == 0 and (not earlier or earlier[-1][3] == 0)
            if ok and joins:
                day = date.fromisoformat(o_day)
                if idx == 0 and opening == 0 and day.day > 1:
                    day = day.replace(day=1)
                while day.isoformat() <= c_day:
                    days_ok.add(day.isoformat())
                    day += timedelta(days=1)
        proven_by_group[ident] = {ym for ym in {d[:7] for d in days_ok} if _whole_month(ym, days_ok)}
        covered = set().union(*(_months_between(o, c) for o, c, *_ in rows))
        lo, hi = min(covered), max(covered)
        expected = _months_between(lo + "-01", hi + "-01")
        for prev, nxt in zip(rows, rows[1:], strict=False):  # an emptied account with no statement
            if prev[3] == 0 and nxt[2] == 0:
                expected -= _months_between(prev[1], nxt[0]) - _months_between(prev[0], prev[1]) \
                    - _months_between(nxt[0], nxt[1])
        first_o, _c, first_open, *_ = rows[0]
        if first_open != 0 and first_o[:7] not in proven_by_group[ident]:
            expected.discard(first_o[:7])  # nothing before it to join: unknown, not a break
        expected_by_group[ident] = expected

    def every_account_proves(idents: list[tuple[str, ...]]) -> set[str]:
        candidates = set().union(*(proven_by_group[i] for i in idents)) if idents else set()
        return {ym for ym in candidates if all(ym in proven_by_group[i] for i in idents if ym in expected_by_group[i])}

    out: dict[str, set[str]] = {}
    if subaccounts:
        by_sub: dict[str, list[tuple[str, ...]]] = {}
        for ident in groups:
            sub = resolve_extraction_account_subaccount(subaccounts, groups[ident]["acc"])
            if sub:
                by_sub.setdefault(sub, []).append(ident)
        out = {sub: every_account_proves(idents) for sub, idents in by_sub.items()}
    out[""] = every_account_proves(list(groups))
    return out


def _whole_month(ym: str, days: set[str]) -> bool:
    y, m = int(ym[:4]), int(ym[5:7])
    first = date(y, m, 1)
    nxt = date(y + (m == 12), m % 12 + 1, 1)
    return all((first + timedelta(days=i)).isoformat() in days for i in range((nxt - first).days))


def _months_between(start: str, end: str) -> set[str]:
    y, m = int(start[:4]), int(start[5:7])
    out = set()
    while f"{y:04d}-{m:02d}" <= end[:7]:
        out.add(f"{y:04d}-{m:02d}")
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out
