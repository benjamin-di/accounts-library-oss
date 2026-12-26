"""Opt-in read access for the ``household-workspaces`` consumer.

An owner opts a personal (ACL-managed) ledger in, and may exclude single accounts. Nothing is
copied onto accounts or documents: every read derives visibility from the current rows, so moving,
trashing or privatising a document needs no propagation and no trigger.

Visible means: the ledger is ACL-managed, active and opted in; the account is shared and not
excluded; and the document and its binding are shared ``bind``/``archive`` rows. The legacy
``consumers_json`` columns never grant this consumer anything, and builds before 4.81 know neither
table, so they deny it too.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable
from typing import Any

from accounts_library.models import ACL_REQUIRED_GROUP_SENTINEL, WORKSPACES_CONSUMER

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS workspace_grants (
    ledger_id TEXT PRIMARY KEY REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_account_exclusions (
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    account_id TEXT NOT NULL,
    excluded_by TEXT NOT NULL,
    excluded_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, account_id)
);
"""

# Objects only 4.80.0 created. It kept grants consistent with ~250 KB of trigger SQL that SQLite
# re-parsed on every connection.
_V480_TRIGGERS = (
    "trg_accounts_block_legacy_ws_grant_update_v1",
    "trg_accounts_cleanup_consumer_exclusions_del_v1",
    "trg_accounts_consumers_bump_epoch_v1",
    "trg_accounts_enforce_consumer_exclusions_insert_v1",
    "trg_accounts_enforce_consumer_exclusions_update_v1",
    "trg_account_subaccounts_bump_epoch_del_v1",
    "trg_account_subaccounts_bump_epoch_ins_v1",
    "trg_account_subaccounts_bump_epoch_upd_v1",
    "trg_bindings_deleted_bump_consumer_epoch_v1",
    "trg_bindings_enforce_consumer_exclusions_update_v1",
    "trg_bindings_preserve_explicit_scope_insert_v1",
    "trg_bindings_preserve_explicit_scope_reactivate_v1",
    "trg_bindings_preserve_explicit_scope_update_v1",
    "trg_bindings_visibility_bump_consumer_epoch_v1",
    "trg_document_subaccounts_bump_epoch_del_v1",
    "trg_document_subaccounts_bump_epoch_ins_v1",
    "trg_document_subaccounts_bump_epoch_upd_v1",
    "trg_documents_deleted_bump_consumer_epoch_v1",
    "trg_documents_period_bump_consumer_epoch_v1",
    "trg_documents_visibility_bump_consumer_epoch_v1",
    "trg_extractions_insert_bump_consumer_epoch_v1",
    "trg_ledgers_consumers_bump_epoch_v1",
    "trg_ledgers_enforce_consumer_revocation_insert_v1",
    "trg_ledgers_enforce_consumer_revocation_update_v1",
    "trg_ledgers_preserve_acl_required_group_insert_v1",
    "trg_ledgers_preserve_acl_required_group_update_v1",
    "trg_ledgers_record_acl_provenance_insert_v1",
    "trg_ledgers_record_acl_provenance_update_v1",
    "trg_ledgers_record_consumer_revocation_insert_v1",
    "trg_ledgers_record_consumer_revocation_update_v1",
)
_V480_VIEWS = (
    "v_binding_effective_consumers_v1",
    "v_binding_consumers_base_v1",
    "v_account_consumers_norm_v1",
    "v_ledger_consumers_granted_v1",
    "v_ledger_consumers_norm_v1",
    "v_account_exclusions_norm_v1",
    "v_documents_norm_v1",
    "v_ledgers_norm_v1",
)
_V480_TABLES = ("account_consumer_exclusions", "unicode_lower_map")


def is_workspaces_consumer(consumer: str) -> bool:
    return (consumer or "").strip().lower() == WORKSPACES_CONSUMER


def remove_v480_objects(conn: sqlite3.Connection) -> bool:
    """Drop what 4.80.0 added to the schema; True when there was anything to drop.

    Its opt-ins are not carried over: owners opt in again, so nothing is shared by a guess.
    """
    known = {*_V480_TRIGGERS, *_V480_VIEWS, *_V480_TABLES}
    present = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('trigger', 'view', 'table')")
    } & known
    if not present:
        return False
    conn.execute("BEGIN IMMEDIATE")
    try:
        for kind, names in (("TRIGGER", _V480_TRIGGERS), ("VIEW", _V480_VIEWS), ("TABLE", _V480_TABLES)):
            for name in names:
                conn.execute(f"DROP {kind} IF EXISTS {name}")
        for table, key in (("ledgers", "ledger_id"), ("accounts", "account_id")):
            for row in conn.execute(
                f"SELECT {key} AS k, consumers_json FROM {table} WHERE instr(lower(consumers_json), ?) > 0",
                (WORKSPACES_CONSUMER,),
            ).fetchall():
                try:
                    listed = json.loads(row["consumers_json"])
                except ValueError:
                    continue
                if not isinstance(listed, list):
                    continue
                kept = [c for c in listed if not (isinstance(c, str) and is_workspaces_consumer(c))]
                conn.execute(f"UPDATE {table} SET consumers_json = ? WHERE {key} = ?", (json.dumps(kept), row["k"]))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return True


def ledger_connected(conn: sqlite3.Connection, ledger_id: str) -> bool:
    """True when the ledger is ACL-managed, active and its owner opted in."""
    return (
        conn.execute(
            """
            SELECT 1 FROM workspace_grants g
            JOIN ledgers l ON l.ledger_id = g.ledger_id
            WHERE g.ledger_id = ? AND l.required_group = ? AND l.status = 'active'
            """,
            (ledger_id, ACL_REQUIRED_GROUP_SENTINEL),
        ).fetchone()
        is not None
    )


def visible_account_ids(conn: sqlite3.Connection, ledger_id: str) -> set[str]:
    """Shared, non-excluded accounts of a connected ledger."""
    if not ledger_connected(conn, ledger_id):
        return set()
    return {
        str(r["account_id"])
        for r in conn.execute(
            """
            SELECT a.account_id FROM accounts a
            WHERE a.ledger_id = ?
              AND a.owner_scope = 'ledger'
              AND lower(a.account_id) NOT LIKE 'unmapped:%'
              AND NOT EXISTS (
                  SELECT 1 FROM workspace_account_exclusions x
                  WHERE x.ledger_id = a.ledger_id AND x.account_id = a.account_id
              )
            """,
            (ledger_id,),
        )
    }


def set_ledger_grant(conn: sqlite3.Connection, ledger_id: str, *, enabled: bool, actor: str, now: str) -> None:
    """Record or withdraw the opt-in. Account exclusions survive, so reconnecting never widens access."""
    if enabled:
        conn.execute(
            "INSERT OR IGNORE INTO workspace_grants(ledger_id, granted_by, granted_at) VALUES (?, ?, ?)",
            (ledger_id, actor, now),
        )
    else:
        conn.execute("DELETE FROM workspace_grants WHERE ledger_id = ?", (ledger_id,))


def set_account_excluded(
    conn: sqlite3.Connection, ledger_id: str, account_id: str, *, excluded: bool, actor: str, now: str
) -> None:
    if excluded:
        conn.execute(
            """
            INSERT OR IGNORE INTO workspace_account_exclusions(ledger_id, account_id, excluded_by, excluded_at)
            VALUES (?, ?, ?, ?)
            """,
            (ledger_id, account_id, actor, now),
        )
    else:
        conn.execute(
            "DELETE FROM workspace_account_exclusions WHERE ledger_id = ? AND account_id = ?",
            (ledger_id, account_id),
        )


def connection_state(conn: sqlite3.Connection, ledger: sqlite3.Row) -> dict[str, Any]:
    """What the workspace sharing panel shows for one ledger."""
    lid = str(ledger["ledger_id"])
    acl_managed = str(ledger["required_group"] or "").strip() == ACL_REQUIRED_GROUP_SENTINEL
    active = str(ledger["status"] or "").strip().lower() == "active"
    consent = conn.execute("SELECT 1 FROM workspace_grants WHERE ledger_id = ?", (lid,)).fetchone() is not None
    visible = visible_account_ids(conn, lid)
    return {
        "ledger_id": lid,
        "display_name": str(ledger["display_name"] or lid),
        "acl_managed": acl_managed,
        "ledger_active": active,
        "has_consent": acl_managed and consent,
        "connected": acl_managed and active and consent,
        "accounts": [
            {
                "account_id": str(a["account_id"]),
                "display_name": str(a["display_name"] or ""),
                "institution": str(a["institution"] or ""),
                "currency": str(a["currency"] or ""),
                "account_class": str(a["account_class"] or ""),
                "owner_scope": str(a["owner_scope"]),
                "status": str(a["status"] or "active"),
                "eligible": acl_managed and active,
                "connected": str(a["account_id"]) in visible,
            }
            for a in conn.execute(
                """
                SELECT account_id, display_name, institution, currency, account_class, owner_scope, status
                FROM accounts
                WHERE ledger_id = ? AND owner_scope = 'ledger' AND lower(account_id) NOT LIKE 'unmapped:%'
                ORDER BY display_name COLLATE NOCASE, account_id
                """,
                (lid,),
            )
        ],
    }


def owner_ledgers(conn: sqlite3.Connection, *, issuer: str, subject: str) -> list[dict[str, Any]]:
    """Connected ledgers owned by the OIDC identity, with document counts over what the consumer sees."""
    out: list[dict[str, Any]] = []
    for row in conn.execute(
        """
        SELECT l.ledger_id, l.display_name, l.updated_at
        FROM users u
        JOIN ledger_members m ON m.person_id = u.person_id AND m.role = 'owner'
        JOIN ledgers l ON l.ledger_id = m.ledger_id
        JOIN workspace_grants g ON g.ledger_id = l.ledger_id
        WHERE u.issuer = ? AND u.sub = ? AND u.status = 'active'
          AND l.required_group = ? AND l.status = 'active'
        ORDER BY l.updated_at DESC, l.ledger_id
        """,
        (issuer, subject, ACL_REQUIRED_GROUP_SENTINEL),
    ).fetchall():
        lid = str(row["ledger_id"])
        total, decoded = conn.execute(
            """
            SELECT COUNT(*), COALESCE(SUM(EXISTS (
                SELECT 1 FROM extractions e
                JOIN decoder_promotions p ON p.decoder = e.decoder AND p.decoder_version = e.decoder_version
                WHERE e.source_sha256 = b.source_sha256
                  AND e.status IN ('decoded', 'unassigned')
                  AND p.id = (SELECT MAX(id) FROM decoder_promotions WHERE decoder = p.decoder)
            )), 0)
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id AND d.ledger_id = b.ledger_id
            JOIN accounts a ON a.account_id = b.account_id AND a.ledger_id = b.ledger_id
            WHERE b.ledger_id = ? AND b.is_active = 1
              AND b.owner_scope = 'ledger' AND b.accounting_role IN ('bind', 'archive')
              AND d.owner_scope = 'ledger' AND d.accounting_role IN ('bind', 'archive')
              AND d.owner_scope = 'ledger' AND LOWER(d.channel) != 'archive_import'
              AND a.owner_scope = 'ledger' AND lower(a.account_id) NOT LIKE 'unmapped:%'
              AND NOT EXISTS (
                  SELECT 1 FROM workspace_account_exclusions x
                  WHERE x.ledger_id = a.ledger_id AND x.account_id = a.account_id
              )
            """,
            (lid,),
        ).fetchone()
        out.append(
            {
                "ledger_id": lid,
                "display_name": str(row["display_name"] or lid),
                "account_count": len(visible_account_ids(conn, lid)),
                "decoded_document_count": int(decoded),
                "total_document_count": int(total),
                "updated_at": str(row["updated_at"] or ""),
            }
        )
    return out


def content_epoch(parts: Iterable[Any]) -> int:
    """A number that changes whenever the listed content does (48 bits, exact in JSON and SQLite)."""
    digest = hashlib.sha256()
    for part in parts:
        digest.update(json.dumps(part, ensure_ascii=True, sort_keys=True, default=str).encode("ascii"))
        digest.update(b"\n")
    return int.from_bytes(digest.digest()[:6], "big")
