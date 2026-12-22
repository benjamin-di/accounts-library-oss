"""One ZIP with every original file a person can see in a workspace, plus a manifest.

Written straight to the network: one file is in memory at a time and nothing is written to disk.
"""

from __future__ import annotations

import io
import json
import logging
import re
import zipfile
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any

from accounts_library.cas import CorruptedObjectError, SymlinkRejectedError

if TYPE_CHECKING:
    from accounts_library.models import DocumentRecord

log = logging.getLogger("accounts_library.export")

_UNSAFE = re.compile(r'[\x00-\x1f\x7f/\\:*?"<>|]+')
# ZIP stores no earlier date; a fixed one makes two exports of the same files identical.
_EPOCH = (1980, 1, 1, 0, 0, 0)


class _Pipe(io.RawIOBase):
    """Collects what zipfile writes until the response takes it. Not seekable, so sizes follow each file."""

    def __init__(self) -> None:
        self._parts: list[bytes] = []

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        self._parts.append(bytes(data))
        return len(data)

    def take(self) -> bytes:
        out = b"".join(self._parts)
        self._parts.clear()
        return out


def _name(text: str, fallback: str, *, limit: int = 120) -> str:
    """A name every common file system accepts, never empty, hidden or a path."""
    clean = _UNSAFE.sub(" ", text or "").strip(" .")
    if len(clean) > limit:
        stem, dot, ext = clean.rpartition(".")
        clean = f"{stem[: limit - len(ext) - 1]}.{ext}" if dot and len(ext) <= 8 else clean[:limit]
    return clean.strip(" .") or fallback


def _unique(path: str, used: set[str]) -> str:
    stem, dot, ext = path.rpartition(".")
    if not dot or "/" in ext:
        stem, ext, dot = path, "", ""
    candidate, n = path, 2
    while candidate.casefold() in used:
        candidate, n = f"{stem} ({n}){dot}{ext}", n + 1
    used.add(candidate.casefold())
    return candidate


def export_zip(
    documents: list[DocumentRecord],
    account_names: dict[str, str],
    read: Callable[[str], bytes | None],
    *,
    ledger_name: str,
    exported_at: str,
) -> Iterator[bytes]:
    """Yield the ZIP. ``read(document_id)`` returns the bytes, or None when access has ended meanwhile.

    A file unpacked from an archive that is itself exported is listed, not stored twice.
    """
    pipe = _Pipe()
    used: set[str] = {"manifest.json"}
    # An archive comes before the files unpacked from it, so each file knows whether it is carried.
    parents = {d.document_id: d.parent_document_id for d in documents}

    def depth(document_id: str | None) -> int:
        seen: set[str] = set()
        while document_id in parents and document_id not in seen:
            seen.add(document_id)
            document_id = parents[document_id]
        return len(seen)

    carried: set[str] = set()
    manifest: list[dict[str, Any]] = []
    with zipfile.ZipFile(pipe, "w", zipfile.ZIP_STORED) as zf:
        for doc in sorted(documents, key=lambda d: depth(d.document_id)):
            triage = doc.account_id.lower().startswith("unmapped:")
            entry: dict[str, Any] = {
                "document_id": doc.document_id,
                "account_id": "" if triage else doc.account_id,
                "account": "Needs triage" if triage else account_names.get(doc.account_id, doc.account_id),
                "title": doc.title,
                "filename": doc.filename,
                "type": doc.artifact_family,
                "period_start": doc.period_start,
                "period_end": doc.period_end,
                "captured_at": doc.captured_at,
                "sharing": "private" if doc.owner_scope == "private" else "shared",
                "sha256": doc.source_sha256,
                "path": None,
            }
            manifest.append(entry)
            if doc.parent_document_id in carried:
                entry["inside"] = doc.parent_document_id
                carried.add(doc.document_id)
                continue
            try:
                data = read(doc.document_id)
            except (FileNotFoundError, CorruptedObjectError, SymlinkRejectedError) as exc:
                log.error("Export left out %s: %s", doc.document_id, exc)
                entry["error"] = "The stored file is missing or damaged."
                continue
            if data is None:
                entry["error"] = "No longer available."
                continue
            when = (doc.period_end or "")[:10] or "undated"
            folder = _name(entry["account"], "Account")
            if folder.casefold() == "manifest.json":
                folder = f"{folder} (account)"
            path = f"{folder}/{when} {_name(doc.filename, doc.document_id)}"
            entry["path"] = _unique(path, used)
            zf.writestr(zipfile.ZipInfo(entry["path"], _EPOCH), data)
            carried.add(doc.document_id)
            yield pipe.take()
        summary = {
            "workspace": ledger_name,
            "exported_at": exported_at,
            "documents": manifest,
            "left_out": sum(1 for e in manifest if "error" in e),
        }
        zf.writestr(zipfile.ZipInfo("manifest.json", _EPOCH), json.dumps(summary, ensure_ascii=False, indent=2))
    yield pipe.take()
