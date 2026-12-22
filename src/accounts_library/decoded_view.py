"""What a bank or broker file states, as decoded: balances, entries and whether they add up.

For people and agents who may already read the file itself. Nothing here is a ledger: every figure is
what one document says, and overlapping documents are never added together.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Collection, Mapping
from typing import TYPE_CHECKING, Any

from accounts_library.decode_service import (
    _PII_ACCOUNT_FIELDS,
    get_promoted_versions,
    load_extraction_payload,
    resolve_extraction_account_subaccount,
)
from accounts_library.extraction import reconcile
from accounts_library.storage_check import chunks

if TYPE_CHECKING:
    from accounts_library.models import DocumentRecord
    from accounts_library.store import LibraryStore

MAX_ENTRIES = 500
# A file can have several decodes (versions, or two decoders). Prefer one with figures over a failure,
# then the version in use, then the one that got furthest, then the newest.
_STATUS_RANK = {"decoded": 4, "unassigned": 3, "unreconciled": 2, "failed": 1, "unsupported": 0}


def _in_use(row: sqlite3.Row, promoted: Mapping[str, Mapping[str, Any]]) -> bool:
    info = promoted.get(str(row["decoder"]))
    return info is not None and int(info["decoder_version"]) == int(row["decoder_version"])


def _best_rows(store: LibraryStore, conn: sqlite3.Connection, shas: Collection[str]) -> dict[str, tuple[sqlite3.Row, bool]]:
    promoted = get_promoted_versions(store, conn=conn)
    best: dict[str, tuple[tuple[bool, bool, int, int], sqlite3.Row]] = {}
    for chunk in chunks({s for s in shas if s}):
        for row in conn.execute(
            f"""
            SELECT seq, source_sha256, decoder, decoder_version, status, payload_sha256
            FROM extractions WHERE source_sha256 IN ({",".join("?" for _ in chunk)})
            """,
            chunk,
        ):
            rank = _STATUS_RANK.get(str(row["status"]), -1)
            key = (rank >= _STATUS_RANK["unreconciled"], _in_use(row, promoted), rank, int(row["seq"]))
            sha = str(row["source_sha256"])
            if sha not in best or key > best[sha][0]:
                best[sha] = (key, row)
    return {sha: (row, key[1]) for sha, (key, row) in best.items()}


def decode_statuses(store: LibraryStore, shas: Collection[str]) -> dict[str, str]:
    """``{sha256: status}`` for the files that have been decoded at all."""
    with store.read_snapshot() as conn:
        return {sha: str(row["status"]) for sha, (row, _) in _best_rows(store, conn, shas).items()}


def decoded_document(
    store: LibraryStore,
    doc: DocumentRecord,
    *,
    offset: int = 0,
    limit: int = MAX_ENTRIES,
    account_ref: str | None = None,
) -> dict[str, Any] | None:
    """The decoded content of a document the caller is already authorised to read; None when never decoded.

    Account numbers, IBANs and holder names are left out: they identify, and the original shows them.
    """
    with store.read_snapshot() as conn:
        found = _best_rows(store, conn, [doc.source_sha256]).get(doc.source_sha256)
        if found is None:
            return None
        row, in_use = found
        subaccounts = store._load_account_subaccounts(conn, doc.ledger_id, [doc.account_id]).get(doc.account_id, [])
    payload = load_extraction_payload(store, str(row["payload_sha256"]))
    labels = {str(s["subaccount_id"]): str(s.get("label") or s["subaccount_id"]) for s in subaccounts}
    entries = list(payload.get("entries") or ())
    checks = {(c["account_ref"], c["currency"]): c for c in reconcile(payload)}

    accounts = []
    for acc in payload.get("accounts") or ():
        ref = str(acc.get("ref") or "")
        sub_id = resolve_extraction_account_subaccount(subaccounts, acc)
        currencies = {str(x["currency"]) for x in (*entries, *(payload.get("balances") or ())) if x["account_ref"] == ref}
        accounts.append(
            {
                **{k: v for k, v in acc.items() if k not in _PII_ACCOUNT_FIELDS},
                "subaccount_id": sub_id,
                "label": labels.get(sub_id or "") or str(acc.get("product") or acc.get("section") or ref),
                "statements": [
                    {
                        "currency": ccy,
                        "entry_count": sum(1 for e in entries if e["account_ref"] == ref and e["currency"] == ccy),
                        # None: the file does not state both balances, so there is nothing to prove.
                        "check": checks.get((ref, ccy)),
                    }
                    for ccy in sorted(currencies)
                ],
            }
        )

    wanted = [e for e in entries if account_ref is None or e["account_ref"] == account_ref]
    start = max(0, int(offset))
    stop = start + max(1, min(int(limit), MAX_ENTRIES))
    return {
        "status": str(row["status"]),
        "error": str(payload.get("error") or ""),
        "decoder": str(row["decoder"]),
        "decoder_version": int(row["decoder_version"]),
        "in_use": in_use,
        "source_kind": str(payload.get("source_kind") or ""),
        "period": payload.get("period") or {"start": None, "end": None},
        "accounts": accounts,
        "balances": list(payload.get("balances") or ()),
        "notes": list(payload.get("notes") or ()),
        "entry_count": len(wanted),
        "entries": wanted[start:stop],
        "next_offset": stop if stop < len(wanted) else None,
    }
