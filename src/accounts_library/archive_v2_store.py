"""Additive SQLite storage, receipt proof, and read-only legacy inventory for archive v2."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from typing import Any

ARCHIVE_V2_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS archive_v2_acceptances (
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    provider_slug TEXT NOT NULL,
    source_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    component_id TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    identity_strength TEXT NOT NULL CHECK(identity_strength IN ('strong', 'weak')),
    evidence TEXT NOT NULL CHECK(evidence IN ('none', 'label', 'verified')),
    target_account_id TEXT NOT NULL DEFAULT '',
    target_owner_scope TEXT NOT NULL CHECK(target_owner_scope IN ('ledger', 'private')),
    -- Only a v2-aware writer can distinguish promotion from a purge.
    -- A rollback writer must abort an unhandled replacement atomically.
    document_id TEXT REFERENCES documents(document_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, actor, delivery_id)
);
CREATE INDEX IF NOT EXISTS idx_archive_v2_identity
    ON archive_v2_acceptances(ledger_id, actor, provider_slug, source_id, record_id, component_id, source_sha256);
CREATE INDEX IF NOT EXISTS idx_archive_v2_sha
    ON archive_v2_acceptances(ledger_id, actor, provider_slug, source_sha256);
CREATE INDEX IF NOT EXISTS idx_archive_v2_doc
    ON archive_v2_acceptances(document_id);

CREATE TABLE IF NOT EXISTS archive_v2_legacy_aliases (
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    v2_delivery_id TEXT NOT NULL,
    legacy_delivery_id TEXT NOT NULL,
    provider_slug TEXT NOT NULL,
    legacy_source_id TEXT NOT NULL,
    legacy_record_id TEXT NOT NULL,
    legacy_component_id TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, actor, v2_delivery_id, legacy_delivery_id),
    FOREIGN KEY (ledger_id, actor, v2_delivery_id)
        REFERENCES archive_v2_acceptances(ledger_id, actor, delivery_id) ON DELETE CASCADE,
    FOREIGN KEY (ledger_id, actor, legacy_delivery_id)
        REFERENCES archive_acceptances(ledger_id, actor, delivery_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_archive_v2_legacy_by_v1
    ON archive_v2_legacy_aliases(ledger_id, actor, legacy_delivery_id);
"""

_ARCHIVE_CHANNEL = "archive_import"
_ARCHIVE_ARTIFACT_FAMILY = "archive"
_ARCHIVE_PROVIDER_PREFIX = "paperpull:"
_VALID_STRENGTHS = frozenset({"strong", "weak"})
_VALID_EVIDENCE = frozenset({"none", "label", "verified"})


def archive_v2_triage_account_id(
    ledger_id: str,
    provider_slug: str,
    source_id: str,
    actor: str,
    record_id: str,
    component_id: str,
) -> str:
    # Bindings are unique per private account and digest. Partition by logical
    # component so identical originals can be filed and deleted independently.
    scope = hashlib.sha256(json.dumps([source_id, record_id, component_id]).encode()).hexdigest()
    return f"unmapped:archive:v2:{ledger_id}:{provider_slug}:{scope}:{actor}"


def reattach_archive_v2_acceptances_conn(
    conn: sqlite3.Connection,
    *,
    old_document_id: str,
    new_document_id: str,
) -> int:
    if not old_document_id or not new_document_id or old_document_id == new_document_id:
        return 0
    return conn.execute(
        "UPDATE archive_v2_acceptances SET document_id = ? WHERE document_id = ?",
        (new_document_id, old_document_id),
    ).rowcount


def _doc_suppression_state(conn: sqlite3.Connection, document_id: str | None) -> str:
    if not document_id:
        return "suppressed"
    active = conn.execute(
        "SELECT 1 FROM document_bindings WHERE document_id = ? AND is_active = 1 LIMIT 1",
        (document_id,),
    ).fetchone()
    if active is not None:
        return "live"
    superseded = conn.execute(
        """
        SELECT 1 FROM document_bindings
        WHERE document_id = ? AND is_active = 0 AND superseded_by IS NOT NULL
        LIMIT 1
        """,
        (document_id,),
    ).fetchone()
    if superseded is not None:
        in_trash = conn.execute(
            "SELECT 1 FROM document_trash WHERE document_id = ? LIMIT 1",
            (document_id,),
        ).fetchone()
        if in_trash is None:
            return "live"
    return "suppressed"


def _has_uncertain_v1_same_digest(
    conn: sqlite3.Connection,
    *,
    ledger_id: str,
    actor: str,
    provider_slug: str,
    sha256: str,
) -> bool:
    rows = conn.execute(
        """
        SELECT a.delivery_id, a.document_id, d.provider AS doc_provider
        FROM archive_acceptances a
        LEFT JOIN documents d ON d.document_id = a.document_id
        WHERE a.ledger_id = ? AND a.actor = ? AND a.source_sha256 = ?
          AND NOT EXISTS (
              SELECT 1
              FROM archive_v2_legacy_aliases la
              JOIN archive_v2_acceptances v2
                ON v2.ledger_id = la.ledger_id
               AND v2.actor = la.actor
               AND v2.delivery_id = la.v2_delivery_id
              WHERE la.ledger_id = a.ledger_id
                AND la.actor = a.actor
                AND la.legacy_delivery_id = a.delivery_id
                AND v2.identity_strength = 'strong'
          )
        """,
        (ledger_id, actor, sha256),
    ).fetchall()
    expected_provider = f"{_ARCHIVE_PROVIDER_PREFIX}{provider_slug}"
    for row in rows:
        doc_provider = str(row["doc_provider"] or "")
        if (
            row["document_id"] is not None
            and doc_provider.startswith(_ARCHIVE_PROVIDER_PREFIX)
            and doc_provider != expected_provider
        ):
            continue
        return True
    return False


def _resolve_legacy_v1_match(
    conn: sqlite3.Connection,
    *,
    ledger_id: str,
    actor: str,
    v2_delivery_id: str,
    legacy_delivery_id: str,
    legacy_scoped_source_id: str,
    legacy_record_id: str,
    legacy_component_id: str,
    sha256: str,
) -> tuple[str, dict[str, Any] | None]:
    exact = conn.execute(
        """
        SELECT delivery_id, source_id, record_id, component_id, source_sha256,
               target_account_id, target_owner_scope, document_id
        FROM archive_acceptances
        WHERE ledger_id = ? AND actor = ? AND delivery_id = ?
        """,
        (ledger_id, actor, legacy_delivery_id),
    ).fetchone()
    if exact is not None:
        if (
            str(exact["source_id"]) != legacy_scoped_source_id
            or str(exact["record_id"]) != legacy_record_id
            or str(exact["component_id"]) != legacy_component_id
            or str(exact["source_sha256"]) != sha256
        ):
            return ("conflict", None)
        other_alias = conn.execute(
            """
            SELECT 1 FROM archive_v2_legacy_aliases
            WHERE ledger_id = ? AND actor = ? AND legacy_delivery_id = ?
              AND v2_delivery_id != ?
            LIMIT 1
            """,
            (ledger_id, actor, legacy_delivery_id, v2_delivery_id),
        ).fetchone()
        if other_alias is not None:
            return ("conflict", None)
        return ("matched", dict(exact))

    component_rows = conn.execute(
        """
        SELECT delivery_id, source_id, record_id, component_id, source_sha256,
               target_account_id, target_owner_scope, document_id
        FROM archive_acceptances
        WHERE ledger_id = ? AND actor = ?
          AND source_id = ? AND record_id = ? AND component_id = ? AND source_sha256 = ?
        ORDER BY created_at DESC, rowid DESC
        """,
        (
            ledger_id,
            actor,
            legacy_scoped_source_id,
            legacy_record_id,
            legacy_component_id,
            sha256,
        ),
    ).fetchall()
    if not component_rows:
        return ("absent", None)

    for row in component_rows:
        other_alias = conn.execute(
            """
            SELECT 1 FROM archive_v2_legacy_aliases
            WHERE ledger_id = ? AND actor = ? AND legacy_delivery_id = ?
              AND v2_delivery_id != ?
            LIMIT 1
            """,
            (ledger_id, actor, str(row["delivery_id"]), v2_delivery_id),
        ).fetchone()
        if other_alias is not None:
            return ("conflict", None)

    states = [_doc_suppression_state(conn, r["document_id"]) for r in component_rows]
    if all(s == "suppressed" for s in states):
        return ("matched", dict(component_rows[0]))
    if all(s == "live" for s in states):
        doc_ids = {str(r["document_id"]) for r in component_rows}
        if len(doc_ids) == 1:
            return ("matched", dict(component_rows[0]))
    return ("conflict", None)


def accept_archive_v2_conn(
    store: Any,
    conn: sqlite3.Connection,
    *,
    data: bytes,
    actor: str,
    ledger_id: str,
    account_id: str | None = None,
    owner_scope: str = "private",
    provider_slug: str,
    source_id: str,
    record_id: str,
    component_id: str,
    delivery_id: str,
    sha256: str,
    restricted: bool,
    identity_strength: str,
    evidence: str,
    legacy: dict[str, str] | None,
    current_route: Callable[[], tuple[str | None, str]] | None = None,
    now: str,
    safe_filename: str,
    new_document_id: str,
) -> str:
    if identity_strength not in _VALID_STRENGTHS:
        raise ValueError(f"Invalid identity_strength: {identity_strength!r}")
    if evidence not in _VALID_EVIDENCE:
        raise ValueError(f"Invalid evidence: {evidence!r}")

    replay = check_archive_v2_receipt_conn(
        store, conn, actor=actor, ledger_id=ledger_id, provider_slug=provider_slug,
        source_id=source_id, record_id=record_id, component_id=component_id,
        delivery_id=delivery_id, sha256=sha256, identity_strength=identity_strength,
        evidence=evidence, legacy=legacy, now=now,
    )
    if replay != "absent":
        return replay

    # Revalidate route inside BEGIN IMMEDIATE to fence concurrent mapping edits before creating a new acceptance.
    if current_route is not None and current_route() != (account_id, owner_scope):
        return "conflict"

    target_account_key, effective_account_id, effective_role = store._authorize_archive_destination_conn(
        conn,
        actor=actor,
        ledger_id=ledger_id,
        account_id=account_id,
        owner_scope=owner_scope,
        triage_account_id=archive_v2_triage_account_id(ledger_id, provider_slug, source_id, actor, record_id, component_id),
    )

    # A private inbox can hold unrelated accounts from one installation.
    # Only a proven destination allows linking by digest to an existing binding.
    active_dup_id = None
    if account_id is not None:
        active_dup_id = store._find_active_archive_duplicate_conn(
            conn,
            ledger_id=ledger_id,
            effective_account_id=effective_account_id,
            owner_scope=owner_scope,
            actor=actor,
            sha256=sha256,
        )
    if active_dup_id is not None:
        conn.execute(
            """
            INSERT INTO archive_v2_acceptances (
                ledger_id, actor, delivery_id, provider_slug, source_id, record_id,
                component_id, source_sha256, identity_strength, evidence,
                target_account_id, target_owner_scope, document_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ledger_id,
                actor,
                delivery_id,
                provider_slug,
                source_id,
                record_id,
                component_id,
                sha256,
                identity_strength,
                evidence,
                target_account_key,
                owner_scope,
                active_dup_id,
                now,
            ),
        )
        return "linked"

    provider = f"{_ARCHIVE_PROVIDER_PREFIX}{provider_slug}"
    prov_dict: dict[str, Any] = {
        "channel": _ARCHIVE_CHANNEL,
        "provider": provider,
        "period_locked": True,
        "family_locked": True,
        "pdf_restricted": bool(restricted),
        "archive_schema_version": "archive-v2",
        "archive_identity_strength": identity_strength,
        "archive_evidence": evidence,
        "archive_version_key": hashlib.sha256(
            json.dumps(
                [
                    "archive-v2",
                    ledger_id,
                    actor,
                    provider_slug,
                    source_id,
                    record_id,
                    component_id,
                ],
                separators=(",", ":"),
            ).encode()
        ).hexdigest(),
    }
    if account_id is None:
        prov_dict["quarantine_reason"] = "unmapped"

    store._create_archive_document_conn(
        conn,
        data=data,
        actor=actor,
        ledger_id=ledger_id,
        account_id=account_id,
        effective_account_id=effective_account_id,
        owner_scope=owner_scope,
        effective_role=effective_role,
        provider_slug=provider_slug,
        sha256=sha256,
        filename=safe_filename,
        doc_id=new_document_id,
        prov_dict=prov_dict,
        now=now,
    )
    conn.execute(
        """
        INSERT INTO archive_v2_acceptances (
            ledger_id, actor, delivery_id, provider_slug, source_id, record_id,
            component_id, source_sha256, identity_strength, evidence,
            target_account_id, target_owner_scope, document_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ledger_id,
            actor,
            delivery_id,
            provider_slug,
            source_id,
            record_id,
            component_id,
            sha256,
            identity_strength,
            evidence,
            target_account_key,
            owner_scope,
            new_document_id,
            now,
        ),
    )
    return "private_review" if account_id is None else "created"


def check_archive_v1_receipt_conn(
    store: Any,
    conn: sqlite3.Connection,
    *,
    actor: str,
    ledger_id: str,
    scoped_source_id: str,
    record_id: str,
    component_id: str,
    delivery_id: str,
    sha256: str,
) -> str:
    store._require_ledger_editor_conn(
        conn,
        actor,
        ledger_id,
        require_groups=False,
        min_role="editor",
    )
    exact = conn.execute(
        """
        SELECT source_id, record_id, component_id, source_sha256, document_id
        FROM archive_acceptances
        WHERE ledger_id = ? AND actor = ? AND delivery_id = ?
        """,
        (ledger_id, actor, delivery_id),
    ).fetchone()
    if exact is not None:
        if (
            str(exact["source_id"]) != scoped_source_id
            or str(exact["record_id"]) != record_id
            or str(exact["component_id"]) != component_id
            or str(exact["source_sha256"]) != sha256
        ):
            return "conflict"
        state = _doc_suppression_state(conn, exact["document_id"])
        return "suppressed" if state == "suppressed" else "already_accepted"

    component_rows = conn.execute(
        """
        SELECT document_id
        FROM archive_acceptances
        WHERE ledger_id = ? AND actor = ?
          AND source_id = ? AND record_id = ? AND component_id = ? AND source_sha256 = ?
        """,
        (ledger_id, actor, scoped_source_id, record_id, component_id, sha256),
    ).fetchall()
    if not component_rows:
        return "absent"
    states = [_doc_suppression_state(conn, r["document_id"]) for r in component_rows]
    if all(s == "suppressed" for s in states):
        return "suppressed"
    if all(s == "live" for s in states):
        doc_ids = {str(r["document_id"]) for r in component_rows}
        if len(doc_ids) == 1:
            return "already_accepted"
    return "conflict"


def check_archive_v2_receipt_conn(
    store: Any,
    conn: sqlite3.Connection,
    *,
    actor: str,
    ledger_id: str,
    provider_slug: str,
    source_id: str,
    record_id: str,
    component_id: str,
    delivery_id: str,
    sha256: str,
    identity_strength: str,
    evidence: str,
    now: str,
    legacy: dict[str, str] | None,
) -> str:
    if identity_strength not in _VALID_STRENGTHS:
        raise ValueError(f"Invalid identity_strength: {identity_strength!r}")
    store._require_ledger_editor_conn(
        conn,
        actor,
        ledger_id,
        require_groups=False,
        min_role="editor",
    )

    # 1. Exact v2 delivery_id replay check (scoped to actor + ledger).
    existing = conn.execute(
        """
        SELECT provider_slug, source_id, record_id, component_id, source_sha256,
               identity_strength, document_id
        FROM archive_v2_acceptances
        WHERE ledger_id = ? AND actor = ? AND delivery_id = ?
        """,
        (ledger_id, actor, delivery_id),
    ).fetchone()
    if existing is not None:
        identity_matches = (
            str(existing["provider_slug"]) == provider_slug
            and str(existing["source_id"]) == source_id
            and str(existing["record_id"]) == record_id
            and str(existing["component_id"]) == component_id
            and str(existing["source_sha256"]) == sha256
        )
        if not identity_matches:
            return "conflict"
        if identity_strength == "weak" or str(existing["identity_strength"]) == "weak":
            return "conflict"
        state = _doc_suppression_state(conn, existing["document_id"])
        return "suppressed" if state == "suppressed" else "already_accepted"

    # 2. Same-digest v2 check: block weak possible duplicates; never merge distinct strong siblings.
    same_sha_v2 = conn.execute(
        """
        SELECT delivery_id, identity_strength
        FROM archive_v2_acceptances
        WHERE ledger_id = ? AND actor = ? AND provider_slug = ? AND source_sha256 = ?
        """,
        (ledger_id, actor, provider_slug, sha256),
    ).fetchall()
    if same_sha_v2 and (
        identity_strength == "weak"
        or any(str(r["identity_strength"]) == "weak" for r in same_sha_v2)
    ):
        return "conflict"

    # 3. Validate and transactionally alias exact historical v1 envelope if supplied.
    if legacy is not None:
        status, matched = _resolve_legacy_v1_match(
            conn,
            ledger_id=ledger_id,
            actor=actor,
            v2_delivery_id=delivery_id,
            legacy_delivery_id=legacy["delivery_id"],
            legacy_scoped_source_id=legacy["scoped_source_id"],
            legacy_record_id=legacy["record_id"],
            legacy_component_id=legacy["component_id"],
            sha256=sha256,
        )
        if status == "conflict":
            return "conflict"
        if status == "matched" and matched is not None:
            if identity_strength == "weak":
                return "conflict"
            conn.execute(
                """
                INSERT INTO archive_v2_acceptances (
                    ledger_id, actor, delivery_id, provider_slug, source_id, record_id,
                    component_id, source_sha256, identity_strength, evidence,
                    target_account_id, target_owner_scope, document_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    actor,
                    delivery_id,
                    provider_slug,
                    source_id,
                    record_id,
                    component_id,
                    sha256,
                    identity_strength,
                    evidence,
                    matched["target_account_id"],
                    matched["target_owner_scope"],
                    matched["document_id"],
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO archive_v2_legacy_aliases (
                    ledger_id, actor, v2_delivery_id, legacy_delivery_id, provider_slug,
                    legacy_source_id, legacy_record_id, legacy_component_id,
                    source_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    actor,
                    delivery_id,
                    str(matched["delivery_id"]),
                    provider_slug,
                    str(matched["source_id"]),
                    str(matched["record_id"]),
                    str(matched["component_id"]),
                    sha256,
                    now,
                ),
            )
            state = _doc_suppression_state(conn, matched["document_id"])
            return "suppressed" if state == "suppressed" else "already_accepted"

    # 4. Block uncertain unaliased v1 same-digest rows before creation (even private).
    if _has_uncertain_v1_same_digest(
        conn,
        ledger_id=ledger_id,
        actor=actor,
        provider_slug=provider_slug,
        sha256=sha256,
    ):
        return "conflict"

    return "absent"


def archive_legacy_inventory_conn(
    store: Any,
    conn: sqlite3.Connection,
    *,
    actor: str,
    ledger_id: str,
) -> dict[str, Any]:
    store._require_ledger_editor_conn(
        conn,
        actor,
        ledger_id,
        require_groups=False,
        min_role="viewer",
    )
    v1_rows = conn.execute(
        """
        SELECT delivery_id, source_id, record_id, component_id, source_sha256, document_id, created_at
        FROM archive_acceptances
        WHERE ledger_id = ? AND actor = ?
        ORDER BY created_at ASC, delivery_id ASC
        """,
        (ledger_id, actor),
    ).fetchall()

    alias_rows = conn.execute(
        """
        SELECT legacy_delivery_id, v2_delivery_id
        FROM archive_v2_legacy_aliases
        WHERE ledger_id = ? AND actor = ?
        ORDER BY v2_delivery_id ASC
        """,
        (ledger_id, actor),
    ).fetchall()
    aliases_by_v1: dict[str, list[str]] = {}
    for ar in alias_rows:
        aliases_by_v1.setdefault(str(ar["legacy_delivery_id"]), []).append(str(ar["v2_delivery_id"]))

    weak_v2_shas = {
        str(r["source_sha256"])
        for r in conn.execute(
            """
            SELECT DISTINCT source_sha256
            FROM archive_v2_acceptances
            WHERE ledger_id = ? AND actor = ? AND identity_strength = 'weak'
            """,
            (ledger_id, actor),
        ).fetchall()
    }

    row_states: dict[str, str] = {
        str(row["delivery_id"]): _doc_suppression_state(conn, row["document_id"])
        for row in v1_rows
    }

    unaliased_by_sha: dict[str, list[sqlite3.Row]] = {}
    for row in v1_rows:
        del_id = str(row["delivery_id"])
        if row_states[del_id] == "live" and not aliases_by_v1.get(del_id):
            unaliased_by_sha.setdefault(str(row["source_sha256"]), []).append(row)

    counts = {"exact": 0, "ambiguous": 0, "unknown": 0, "purged": 0}
    aliased_count = 0
    items: list[dict[str, Any]] = []

    for row in v1_rows:
        del_id = str(row["delivery_id"])
        sha = str(row["source_sha256"])
        v2_ids = aliases_by_v1.get(del_id, [])
        aliased = bool(v2_ids)
        if aliased:
            aliased_count += 1
        suppression_state = row_states[del_id]

        if row["document_id"] is None or suppression_state == "suppressed":
            outcome = "purged"
        elif len(v2_ids) > 1:
            outcome = "ambiguous"
        elif len(v2_ids) == 1:
            outcome = "exact"
        elif sha in weak_v2_shas or len(unaliased_by_sha.get(sha, ())) > 1:
            outcome = "ambiguous"
        else:
            outcome = "unknown"

        counts[outcome] += 1
        items.append(
            {
                "legacy_delivery_id": del_id,
                "source_sha256": sha,
                "outcome": outcome,
                "aliased": aliased,
                "v2_delivery_ids": v2_ids,
                "suppression_state": suppression_state,
            }
        )

    return {
        "ledger_id": ledger_id,
        "actor": actor,
        "total": len(items),
        "counts": counts,
        "aliased_count": aliased_count,
        "items": items,
    }


_SAFE_PROVIDER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_MANUAL_CHANGE_ACTIONS = frozenset({"filed", "moved", "moved_in", "shared", "made_private"})


def _clean_archive_provider_slug(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if s.lower().startswith(_ARCHIVE_PROVIDER_PREFIX):
        s = s[len(_ARCHIVE_PROVIDER_PREFIX) :].strip()
    slug = s.lower()
    if not slug or slug in ("upload", _ARCHIVE_CHANNEL):
        return ""
    if not _SAFE_PROVIDER_SLUG_RE.fullmatch(slug):
        return ""
    return slug


def document_archive_evidence_conn(
    store: Any,
    conn: sqlite3.Connection,
    *,
    actor: str,
    doc: Any,
) -> dict[str, Any] | None:
    """Build actor-scoped archive evidence for a visible archive import or linked native original.

    Never exposes hidden actors, private account IDs, raw delivery/source/record/component selectors,
    filesystem paths, or inferred periods. Upstream importer-only counts/recovery/sign-ins are
    explicitly reported as unavailable/None.
    """
    ledger_id = str(doc.ledger_id or "").strip().lower()
    doc_id = str(doc.document_id or "")
    account_id = str(doc.account_id or "")
    owner_scope = str(doc.owner_scope or "").strip().lower()
    is_archive_doc = str(doc.channel or "").strip().lower() == _ARCHIVE_CHANNEL
    is_unmapped = account_id.lower().startswith("unmapped:")

    prov: dict[str, Any] = {}
    if isinstance(doc.provenance_json, str) and doc.provenance_json.strip():
        try:
            parsed = json.loads(doc.provenance_json)
            if isinstance(parsed, dict):
                prov = parsed
        except ValueError:
            prov = {}

    v2_rows = conn.execute(
        """
        SELECT delivery_id, provider_slug, source_id, record_id, component_id,
               identity_strength, evidence, target_account_id, target_owner_scope, created_at
        FROM archive_v2_acceptances
        WHERE ledger_id = ? AND actor = ? AND document_id = ?
        ORDER BY created_at ASC, delivery_id ASC
        """,
        (ledger_id, actor, doc_id),
    ).fetchall()

    v1_rows = conn.execute(
        """
        SELECT delivery_id, source_id, record_id, component_id,
               target_account_id, target_owner_scope, created_at
        FROM archive_acceptances
        WHERE ledger_id = ? AND actor = ? AND document_id = ?
        ORDER BY created_at ASC, delivery_id ASC
        """,
        (ledger_id, actor, doc_id),
    ).fetchall()

    # Eligibility gate: ordinary native documents (or native originals linked only by another actor)
    # return None so no archive panel is rendered and no other actor's private linking is leaked.
    if not is_archive_doc and not v2_rows and not v1_rows:
        return None

    # Check whether any of THIS actor's receipts for this document have a proven v1<->v2 legacy alias.
    legacy_aliased = False
    v2_del_ids = [str(r["delivery_id"]) for r in v2_rows]
    v1_del_ids = [str(r["delivery_id"]) for r in v1_rows]
    if v2_del_ids:
        placeholders = ",".join("?" for _ in v2_del_ids)
        if (
            conn.execute(
                f"""
                SELECT 1 FROM archive_v2_legacy_aliases
                WHERE ledger_id = ? AND actor = ? AND v2_delivery_id IN ({placeholders})
                LIMIT 1
                """,
                (ledger_id, actor, *v2_del_ids),
            ).fetchone()
            is not None
        ):
            legacy_aliased = True
    if not legacy_aliased and v1_del_ids:
        placeholders = ",".join("?" for _ in v1_del_ids)
        if (
            conn.execute(
                f"""
                SELECT 1 FROM archive_v2_legacy_aliases
                WHERE ledger_id = ? AND actor = ? AND legacy_delivery_id IN ({placeholders})
                LIMIT 1
                """,
                (ledger_id, actor, *v1_del_ids),
            ).fetchone()
            is not None
        ):
            legacy_aliased = True

    schema_versions: list[str] = []
    if v2_rows or (is_archive_doc and str(prov.get("archive_schema_version") or "") == "archive-v2"):
        schema_versions.append("archive-v2")
    if v1_rows or legacy_aliased or (is_archive_doc and str(prov.get("archive_schema_version") or "") != "archive-v2"):
        schema_versions.append("archive-v1")

    origin_provider_slug = ""
    if is_archive_doc:
        origin_provider_slug = _clean_archive_provider_slug(doc.provider or prov.get("provider"))
    elif v2_rows:
        origin_provider_slug = _clean_archive_provider_slug(v2_rows[0]["provider_slug"])

    # Visible change_log entries for this document only (never read actor or detail).
    cl_rows = conn.execute(
        """
        SELECT action
        FROM change_log
        WHERE ledger_id = ? AND document_id = ?
          AND (visible_to = '' OR visible_to = ?)
        """,
        (ledger_id, doc_id, actor),
    ).fetchall()
    cl_actions = {str(r["action"] or "") for r in cl_rows}
    has_visible_manual_change = bool(cl_actions & _MANUAL_CHANGE_ACTIONS)
    restored_from_trash = "restored" in cl_actions

    actor_rows = list(v2_rows) + list(v1_rows)
    originally_private_review = any(str(r["target_account_id"] or "") == "" for r in actor_rows)
    originally_different_dest = any(
        (str(r["target_account_id"] or "") != "" and str(r["target_account_id"]) != account_id)
        or (str(r["target_account_id"] or "") == "" and not is_unmapped)
        or (str(r["target_owner_scope"] or "") != "" and str(r["target_owner_scope"]) != owner_scope)
        for r in actor_rows
    )
    manual_change_proven = has_visible_manual_change or (is_archive_doc and originally_different_dest)
    moved_from_private_review = bool(
        manual_change_proven and (originally_private_review or "filed" in cl_actions)
    )

    # Validation & restriction (strictly evidenced; never guessed).
    pdf_restricted: bool | None = (
        bool(prov["pdf_restricted"]) if (is_archive_doc and "pdf_restricted" in prov) else None
    )
    if v2_rows:
        identity_strength = str(v2_rows[0]["identity_strength"])
        account_evidence = str(v2_rows[0]["evidence"])
    elif is_archive_doc and str(prov.get("archive_identity_strength") or "") in _VALID_STRENGTHS:
        identity_strength = str(prov["archive_identity_strength"])
        raw_ev = str(prov.get("archive_evidence") or "")
        account_evidence = raw_ev if raw_ev in _VALID_EVIDENCE else "unavailable"
    else:
        identity_strength = "unavailable"
        account_evidence = "unavailable"

    if not is_archive_doc:
        filing_reason = "duplicate_linked"
    elif is_unmapped:
        filing_reason = "private_review"
    elif manual_change_proven:
        filing_reason = "manual_change"
    elif (
        prov.get("archive_schema_version") == "archive-v2"
        and account_evidence == "verified"
        and identity_strength == "strong"
        and pdf_restricted is False
    ):
        filing_reason = "verified_unique_route"
    elif "archive-v1" in schema_versions and not prov.get("quarantine_reason"):
        filing_reason = "exact_selector_route"
    else:
        filing_reason = "unknown"

    # Visible versions count scoped strictly to this visible document and its authorized versions
    # in the same mapped account sharing the exact opaque archive_version_key.
    visible_version_count = 1
    doc_version_key = str(prov.get("archive_version_key") or "")
    if is_archive_doc and not is_unmapped and _HEX64_RE.fullmatch(doc_version_key):
        cand_rows = conn.execute(
            f"""
            SELECT DISTINCT d.document_id, d.provenance_json
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            WHERE b.ledger_id = ? AND b.account_id = ?
              AND LOWER(d.channel) = ?
              AND {store._binding_scope_sql('b')}
            """,
            (ledger_id, account_id, _ARCHIVE_CHANNEL, actor),
        ).fetchall()
        matched_ids: set[str] = {doc_id}
        for cr in cand_rows:
            cid = str(cr["document_id"])
            if cid == doc_id:
                continue
            raw_p = cr["provenance_json"]
            if not isinstance(raw_p, str) or doc_version_key not in raw_p:
                continue
            try:
                cp = json.loads(raw_p)
            except ValueError:
                continue
            if isinstance(cp, dict) and cp.get("archive_version_key") == doc_version_key:
                matched_ids.add(cid)
        visible_version_count = len(matched_ids)

    # Actor-scoped sibling trash/suppression counts for THIS exact component only.
    trashed_sibling_count: int | None = None
    suppressed_sibling_count: int | None = None
    if actor_rows:
        sibling_doc_ids: set[str] = set()
        # A legacy and a current receipt can describe one purged version.
        # Collapse only proven aliases, never two equal digests.
        suppressed: set[tuple[str, str]] = set()
        for r in v2_rows:
            sibs = conn.execute(
                """
                SELECT document_id, delivery_id
                FROM archive_v2_acceptances
                WHERE ledger_id = ? AND actor = ?
                  AND provider_slug = ? AND source_id = ? AND record_id = ? AND component_id = ?
                """,
                (
                    ledger_id,
                    actor,
                    str(r["provider_slug"]),
                    str(r["source_id"]),
                    str(r["record_id"]),
                    str(r["component_id"]),
                ),
            ).fetchall()
            for s in sibs:
                sid = s["document_id"]
                if sid is None:
                    suppressed.add(("v2", s["delivery_id"]))
                elif str(sid) != doc_id:
                    sibling_doc_ids.add(str(sid))
        for r in v1_rows:
            sibs = conn.execute(
                """
                SELECT a.document_id, a.delivery_id, l.v2_delivery_id
                FROM archive_acceptances a
                LEFT JOIN archive_v2_legacy_aliases l
                  ON l.ledger_id=a.ledger_id AND l.actor=a.actor AND l.legacy_delivery_id=a.delivery_id
                WHERE a.ledger_id = ? AND a.actor = ?
                  AND a.source_id = ? AND a.record_id = ? AND a.component_id = ?
                """,
                (
                    ledger_id,
                    actor,
                    str(r["source_id"]),
                    str(r["record_id"]),
                    str(r["component_id"]),
                ),
            ).fetchall()
            for s in sibs:
                sid = s["document_id"]
                if sid is None:
                    if s["v2_delivery_id"] is not None:
                        suppressed.add(("v2", s["v2_delivery_id"]))
                    else:
                        suppressed.add(("v1", s["delivery_id"]))
                elif str(sid) != doc_id:
                    sibling_doc_ids.add(str(sid))

        trashed_count = 0
        for sid in sibling_doc_ids:
            in_trash = conn.execute(
                """
                SELECT 1 FROM document_trash
                WHERE ledger_id = ? AND document_id = ?
                  AND (owner_scope = 'ledger' OR (owner_scope = 'private' AND uploaded_by = ?))
                LIMIT 1
                """,
                (ledger_id, sid, actor),
            ).fetchone()
            if in_trash is not None:
                trashed_count += 1
            # A sibling outside the visible trash may be private to someone
            # else. Only null acceptance links prove a permanent deletion.
        trashed_sibling_count = trashed_count
        suppressed_sibling_count = len(suppressed)

    return {
        "record_kind": "archive_import" if is_archive_doc else "linked_native_original",
        "schema_versions": schema_versions,
        "origin_provider_slug": origin_provider_slug,
        "filing_reason": filing_reason,
        "moved_from_private_review": moved_from_private_review,
        "legacy_aliased": legacy_aliased,
        "validation": {
            "pdf_validated": True,
            "pdf_restricted": pdf_restricted,
            "identity_strength": identity_strength,
            "account_evidence": account_evidence,
            "period_inferred": False,
            "period_recorded": bool(doc.period_label or doc.period_start or doc.period_end),
        },
        "recovery": {
            "binding_status": "active",
            "restored_from_trash": restored_from_trash,
            "trash_recoverable": "discard_only" if is_unmapped else "30_day_trash",
            "trashed_sibling_count": trashed_sibling_count,
            "suppressed_sibling_count": suppressed_sibling_count,
            "upstream_local_state": "unavailable",
        },
        "counts": {
            "scope": "visible_document_and_versions",
            "separate_from_portal_sync": True,
            "expected": None,
            "observed": visible_version_count,
            "held": 1 if is_unmapped else 0,
            "missing": None,
        },
    }
