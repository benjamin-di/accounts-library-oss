"""Who moved, shared, trashed or permanently deleted something, and when.

Separate from ``capture_events``, which records deliveries and drives feed health.

Entries are written once and never rewritten. Two things decide who reads one, and both must hold:

* ``visible_to``, fixed when it is written: everybody in the workspace, or the one person it was private to;
* the document or account it is about can be seen by the reader, in this workspace, now. Its name is looked up
  then and not stored, so nothing has to be taken back when something becomes private, moves or changes owner.

A permanent deletion is the exception to the second: it keeps the document's name, for the people who could see
the document at that moment. Nothing is written about restricted documents.
"""

from __future__ import annotations

import sqlite3
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS change_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    document_id TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    visible_to TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_change_log_ledger ON change_log(ledger_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_change_log_document ON change_log(document_id);
"""


def record(
    conn: sqlite3.Connection,
    *,
    ledger_id: str,
    actor: str,
    action: str,
    now: str,
    account_id: str = "",
    document_id: str = "",
    subject: str = "",
    detail: str = "",
    visible_to: str = "",
) -> int:
    """Add an entry in the transaction that makes the change. ``visible_to`` "" means the whole workspace.

    ``subject`` is a person, or the name of a document that is gone; a document that exists is named when read.
    """
    cur = conn.execute(
        """
        INSERT INTO change_log(ledger_id, at, actor, action, account_id, document_id, subject, detail, visible_to)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (ledger_id, now, actor, action, account_id, document_id, subject, detail, visible_to),
    )
    return int(cur.lastrowid or 0)


def _audience(conn: sqlite3.Connection, document: Any) -> str | None:
    """Who can see this document in its workspace: "" for everybody, one person, or None for nobody.

    Its account decides too: a shared document in a private account, or in one that has left the workspace,
    is not shared.
    """
    account = conn.execute(
        "SELECT owner_scope, CASE WHEN owner_person != '' THEN owner_person ELSE created_by END AS owner "
        "FROM accounts WHERE account_id = ? AND ledger_id = ?", (document["account_id"], document["ledger_id"]),
    ).fetchone()
    if account is None:
        return None
    readers = set()
    for scope, owner in ((document["owner_scope"], document["uploaded_by"]), (account["owner_scope"], account["owner"])):
        if scope == "private" and owner:
            readers.add(str(owner).strip().lower())
        elif scope != "ledger":
            return None
    return None if len(readers) > 1 else next(iter(readers), "")


def record_document(conn: sqlite3.Connection, *, action: str, actor: str, now: str, document: Any) -> int | None:
    """An entry about one document, for whoever can see it at this moment."""
    audience = _audience(conn, document)
    if audience is not None:
        return record(
            conn, ledger_id=document["ledger_id"], actor=actor, action=action, now=now, account_id=document["account_id"],
            document_id=document["document_id"],
            subject=str(document["title"] or document["filename"]) if action == "deleted" else "", visible_to=audience,
        )
    return None


def merged(conn: sqlite3.Connection, document_id: str, into: str) -> None:
    """A document that turned out to be a copy: its history follows the one that remains."""
    conn.execute("UPDATE change_log SET document_id = ? WHERE document_id = ?", (into, document_id))


def record_move(conn: sqlite3.Connection, *, actor: str, now: str, was: Any, document_id: str) -> None:
    """A person gave a document another account, sharing or workspace; ``was`` is its row before that.

    Those who lose sight of the document learn that one left the account they see, not which one.
    """
    document = conn.execute("SELECT * FROM documents WHERE document_id = ?", (document_id,)).fetchone()
    before, after = _audience(conn, was), _audience(conn, document)
    changed = any(was[key] != document[key] for key in ("ledger_id", "account_id", "owner_scope"))
    if before is None or after is None or not changed:
        return

    def left(action: str) -> None:
        record(conn, ledger_id=was["ledger_id"], action=action, account_id=was["account_id"], actor=actor, now=now,
               visible_to=before or "")

    def named(action: str, detail: str = "") -> None:
        record(conn, ledger_id=document["ledger_id"], action=action, account_id=document["account_id"],
               document_id=document_id, detail=detail, actor=actor, now=now, visible_to=after or "")

    if was["ledger_id"] != document["ledger_id"]:
        left("moved_away")
        named("moved_in")
    elif before == after:
        filed = was["account_id"].lower().startswith("unmapped:")
        if was["account_id"] != document["account_id"]:
            named("filed" if filed else "moved", "" if filed else was["account_id"])
    elif after:
        named("made_private")
        left("made_private")
    else:
        named("shared")


def _sees_account(alias: str) -> str:
    return (
        f"({alias}.owner_scope = 'ledger' OR ({alias}.owner_scope = 'private' AND "
        f"CASE WHEN {alias}.owner_person != '' THEN {alias}.owner_person ELSE {alias}.created_by END = :who))"
    )


def entries(
    conn: sqlite3.Connection, *, ledger_id: str, person: str, account_id: str | None = None, before: int | None = None,
    limit: int = 50,
) -> tuple[list[dict[str, Any]], bool]:
    """Newest first, and whether there are more. The caller has authorised ``person`` for the ledger."""
    rows = conn.execute(
        f"""
        SELECT c.id, c.at, c.actor, c.action, c.document_id,
               COALESCE(a.account_id, '') AS account_id, COALESCE(a.display_name, '') AS account_name,
               CASE WHEN d.document_id IS NULL THEN c.subject WHEN d.title != '' THEN d.title ELSE d.filename END AS subject,
               CASE WHEN c.action != 'moved' THEN c.detail ELSE COALESCE((
                   SELECT f.display_name FROM accounts f WHERE f.account_id = c.detail AND f.ledger_id = c.ledger_id
                     AND {_sees_account("f")}), '') END AS detail,
               d.document_id IS NOT NULL AND EXISTS (
                   SELECT 1 FROM document_bindings b WHERE b.document_id = d.document_id AND b.is_active = 1
                     AND b.ledger_id = c.ledger_id
               ) AS openable
        FROM change_log c
        LEFT JOIN accounts a ON a.account_id = c.account_id AND a.ledger_id = c.ledger_id AND {_sees_account("a")}
        LEFT JOIN (documents d JOIN accounts da ON da.account_id = d.account_id AND da.ledger_id = d.ledger_id)
          ON d.document_id = c.document_id AND d.ledger_id = c.ledger_id AND {_sees_account("da")}
             AND (d.owner_scope = 'ledger' OR (d.owner_scope = 'private' AND d.uploaded_by = :who))
        WHERE c.ledger_id = :ledger
          AND c.visible_to IN ('', :who)
          AND CASE WHEN c.action = 'deleted' THEN 1
                   WHEN c.document_id != '' THEN d.document_id IS NOT NULL
                   WHEN c.account_id != '' THEN a.account_id IS NOT NULL
                   ELSE 1 END
          AND (:account IS NULL OR a.account_id = :account)
          AND (:before IS NULL OR c.id < :before)
        ORDER BY c.id DESC LIMIT :limit
        """,
        {"ledger": ledger_id, "who": person, "account": account_id, "before": before, "limit": limit + 1},
    ).fetchall()
    return [{**dict(r), "openable": bool(r["openable"])} for r in rows[:limit]], len(rows) > limit
