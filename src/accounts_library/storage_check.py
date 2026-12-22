"""Which stored files the database still needs, and a read-only check that they are all there."""

from __future__ import annotations

import sqlite3
from collections.abc import Collection, Iterator
from pathlib import Path
from typing import Any

from accounts_library.cas import ContentAddressedStore, CorruptedObjectError, SymlinkRejectedError

# Every column that keeps a file in the content-addressed store alive.
BLOB_REFERENCES = (
    ("documents", "source_sha256"),
    ("document_bindings", "source_sha256"),
    ("path_aliases", "source_sha256"),
    ("consumer_pins", "source_sha256"),
    ("extractions", "payload_sha256"),
    ("decoder_promotions", "evidence_sha256"),
    ("decoder_evidence", "evidence_sha256"),
)
# One query binds each SHA once per reference; SQLite builds may allow as few as 999 variables.
SHA_CHUNK = 100


def chunks(shas: Collection[str]) -> Iterator[list[str]]:
    ordered = sorted(shas)
    for i in range(0, len(ordered), SHA_CHUNK):
        yield ordered[i : i + SHA_CHUNK]


def referenced_blobs(conn: sqlite3.Connection, shas: Collection[str]) -> set[str]:
    """The subset of ``shas`` some row still refers to."""
    found: set[str] = set()
    for chunk in chunks(shas):
        marks = ",".join("?" for _ in chunk)
        query = " UNION ".join(f"SELECT {col} FROM {table} WHERE {col} IN ({marks})" for table, col in BLOB_REFERENCES)
        found.update(str(r[0]) for r in conn.execute(query, chunk * len(BLOB_REFERENCES)))
    return found


def verify_library(data_dir: Path | str, *, immutable: bool = False, check_hashes: bool = False) -> dict[str, Any]:
    """Check a library or a restored backup without writing to it.

    ``immutable`` skips SQLite locking and any WAL: only for a snapshot nothing else has open.
    """
    root = Path(data_dir)
    db_path = root / "library.db"
    if not db_path.is_file():
        raise FileNotFoundError(f"No library.db in {root}")
    uri = f"{db_path.resolve().as_uri()}?mode=ro{'&immutable=1' if immutable else ''}"
    conn = sqlite3.connect(uri, uri=True, timeout=30.0)
    try:
        integrity = [str(r[0]) for r in conn.execute("PRAGMA integrity_check")]
        foreign_keys = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        wanted: set[str] = set()
        for table, col in BLOB_REFERENCES:
            if table in tables:
                wanted.update(str(r[0]) for r in conn.execute(f"SELECT DISTINCT {col} FROM {table}") if r[0])
    finally:
        conn.close()

    cas = ContentAddressedStore(root / "cas", readonly=True)
    on_disk = set(cas.list_sha256s())
    missing = sorted(wanted - on_disk)
    corrupted: list[str] = []
    if check_hashes:
        for sha in sorted(on_disk):
            try:
                cas.get_bytes(sha)
            except (CorruptedObjectError, SymlinkRejectedError):
                corrupted.append(sha)
            except FileNotFoundError:
                if sha in wanted:
                    missing.append(sha)
    return {
        "ok": integrity == ["ok"] and not foreign_keys and not missing and not corrupted,
        "integrity_check": integrity,
        "foreign_key_violations": foreign_keys,
        "referenced_files": len(wanted),
        "files_on_disk": len(on_disk),
        "missing_files": missing,
        "unreferenced_files": len(on_disk - wanted),
        "hashes_checked": check_hashes,
        "corrupted_files": corrupted,
    }
