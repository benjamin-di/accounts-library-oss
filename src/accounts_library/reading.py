"""Reading photographed documents through the shared document reader, and their clean copies.

When ``AL_READER_URL`` is set, the extraction worker first offers every queued image and PDF to the
reader (``POST /v1/read``). The reader decides what it reads: photos, screenshots and PDFs whose pages are
each one embedded photo go to the configured model, which transcribes them verbatim as Markdown (one
``## Page N`` section per page) and reports the document kind, a title, its date and each page's corners.
Anything else (a PDF with real text, a spreadsheet, ...) is answered ``none`` and never reaches the model.

A model reading becomes the document's sections (one per page, locator ``page-N``) and its READING is
stored on the document (``documents.reading_json``). ``none``, a busy reader (429), any reader error or an
unset ``AL_READER_URL`` leave the existing extraction to run exactly as before, so an ingest is never lost
to the reader.

The clean copy is never stored: ``POST /v1/clean`` rebuilds it from the original and the reading whenever
someone opens it, so the original stays the only file of record.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from accounts_library.extractors import MAX_EXTRACTED_CHARS, ExtractedPart

log = logging.getLogger(__name__)

READER_URL_ENV = "AL_READER_URL"
#: File holding this app's caller token for the reader; unset or unreadable means no reader.
READER_TOKEN_FILE_ENV = "AL_READER_TOKEN_FILE"
#: Decoded request bodies above this are never sent; the normal extraction reads them.
MAX_READER_BYTES = 32 * 1024 * 1024
#: Shown with every model reading: the transcription is a copy, the original is the record.
TRANSCRIPT_NOTE = "Model transcription; verify against the preserved original."
_PAGE_HEADING_RE = re.compile(r"^##[ \t]+Page[ \t]+(\d+)[ \t]*$", re.M)
_READER_SUFFIXES = frozenset({".pdf", ".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".gif", ".tif", ".tiff"})
_NAME_UNSAFE = re.compile(r"[^\w .,()&'+-]+", re.UNICODE)
_READ_TIMEOUT = httpx.Timeout(connect=10.0, read=315.0, write=60.0, pool=10.0)


class ReaderBusyError(RuntimeError):
    """The reader answered 429: its extractor or the model is busy."""


class ReaderError(RuntimeError):
    """The reader failed or answered something unusable."""


class ReaderUnauthorizedError(ReaderError):
    """The reader refused this app's caller token (401)."""


_unauthorized_logged = False


def _note_unauthorized() -> None:
    global _unauthorized_logged
    if not _unauthorized_logged:
        _unauthorized_logged = True
        log.warning("Document reader refused the caller token (401); check %s", READER_TOKEN_FILE_ENV)


@dataclass(frozen=True)
class ModelReading:
    """A model reading: the verbatim page Markdown and the READING to store."""

    markdown: str
    reading: dict[str, Any]


def reader_url(explicit: str | None = None) -> str:
    """The configured reader endpoint (``AL_READER_URL``), or ``""`` when reading through it is off."""
    raw = explicit if explicit is not None else os.environ.get(READER_URL_ENV, "")
    return (raw or "").strip().rstrip("/")


def reader_token(explicit: str | None = None) -> str:
    """This app's caller token: ``explicit``, else the first line of ``AL_READER_TOKEN_FILE``. ``""`` when
    the file is unset, unreadable or empty, which leaves the reader unconfigured."""
    if explicit is not None:
        return explicit.strip()
    path = os.environ.get(READER_TOKEN_FILE_ENV, "").strip()
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as fh:
            first = fh.readline(4096)
    except (OSError, UnicodeDecodeError):
        return ""
    return first.strip()


def pdf_may_be_photo_only(data: bytes) -> bool:
    """A cheap byte scan, no parsing or decompression: a PDF at most 32 MiB whose raw bytes name no font.
    A PDF with text (a statement) names a font; fonts hidden in compressed object streams still reach the
    reader, which answers ``none``."""
    return len(data) <= MAX_READER_BYTES and b"/Font" not in data


def is_reader_candidate(filename: str, mime: str, data: bytes | None = None) -> bool:
    """True for files the reader may be asked about: images, and PDFs that may be photo-only (when
    ``data`` is given, which also must fit 32 MiB). The reader decides the rest; ``none`` stays on OCR."""
    if data is not None and len(data) > MAX_READER_BYTES:
        return False
    lower = (mime or "").split(";")[0].strip().lower()
    suffix = Path(filename or "").suffix.lower()
    if lower == "application/pdf" or suffix == ".pdf":
        return data is None or pdf_may_be_photo_only(data)
    if lower.startswith("image/"):
        return True
    return suffix in _READER_SUFFIXES


def storable(text: str) -> str:
    """Model output made safe to store: unpaired surrogates and NULs (which SQLite cannot bind) replaced."""
    return text.encode("utf-8", "replace").decode("utf-8").replace("\x00", "\ufffd")


def _storable_value(value: Any) -> Any:
    if isinstance(value, str):
        return storable(value)
    if isinstance(value, list):
        return [_storable_value(v) for v in value]
    if isinstance(value, dict):
        return {storable(str(k)): _storable_value(v) for k, v in value.items()}
    return value


def _page_bodies(markdown: str) -> dict[int, list[str]]:
    """The text under each ``## Page N`` heading (without the heading), per page number."""
    marks = list(_PAGE_HEADING_RE.finditer(markdown))
    out: dict[int, list[str]] = {}
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(markdown)
        out.setdefault(int(m.group(1)), []).append(markdown[m.end() : end])
    return out


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def complete_reading(markdown: Any, reading: Any) -> bool:
    """A model answer is accepted only when ``reading.pages`` is a non-empty list of objects with positive
    integer width and height, and the Markdown has exactly one non-empty ``## Page N`` section for each
    page 1..len(pages) and no other page sections (contract Amendment 1)."""
    if not isinstance(markdown, str) or not isinstance(reading, dict) or reading.get("reader") != "model":
        return False
    pages = reading.get("pages")
    if not isinstance(pages, list) or not pages:
        return False
    for page in pages:
        if not isinstance(page, dict) or not _is_positive_int(page.get("width")) or not _is_positive_int(page.get("height")):
            return False
    bodies = _page_bodies(markdown)
    if list(bodies) != list(range(1, len(pages) + 1)):  # every page once, in order
        return False
    return all(len(texts) == 1 and texts[0].strip() for texts in bodies.values())


def _request_body(data: bytes, filename: str, mime: str) -> dict[str, Any]:
    return {
        "filename": Path(filename or "document").name or "document",
        "mime_type": (mime or "application/octet-stream").split(";")[0].strip().lower(),
        "content_base64": base64.b64encode(data).decode("ascii"),
    }


def parse_reading(raw: Any) -> dict[str, Any] | None:
    """A stored ``reading_json`` value as a dict, or None."""
    if not raw:
        return None
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


async def read_via_reader(
    data: bytes,
    filename: str,
    mime: str,
    endpoint: str,
    *,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ModelReading | None:
    """Ask the reader to read one file. Returns the model reading, or None when the reader is not
    configured (no endpoint or no token) or answers ``none`` (not a photo, over its limits). Raises
    ReaderBusyError on 429 and ReaderError on any other failure, including an incomplete answer; callers
    fall back to the normal extraction for all of them. The returned strings are storable."""
    resolved_token = reader_token(token)
    if not endpoint or not resolved_token or len(data) > MAX_READER_BYTES:
        return None
    try:
        async with httpx.AsyncClient(transport=transport, timeout=_READ_TIMEOUT, trust_env=False) as client:
            resp = await client.post(
                f"{endpoint.rstrip('/')}/v1/read",
                json=_request_body(data, filename, mime),
                headers={"Authorization": f"Bearer {resolved_token}"},
            )
    except httpx.HTTPError as exc:
        raise ReaderError(f"reader unreachable: {type(exc).__name__}") from exc
    if resp.status_code == 429:
        raise ReaderBusyError("reader busy")
    if resp.status_code == 401:
        _note_unauthorized()
        raise ReaderUnauthorizedError("reader refused the caller token")
    if resp.status_code != 200:
        raise ReaderError(f"reader failed (HTTP {resp.status_code})")
    try:
        body = resp.json()
    except ValueError as exc:
        raise ReaderError("reader answered invalid JSON") from exc
    if not isinstance(body, dict):
        raise ReaderError("reader answered a non-object")
    if body.get("reader") == "none":
        return None
    if body.get("reader") != "model":
        raise ReaderError("reader answered an unknown kind")
    markdown, reading = body.get("markdown"), body.get("reading")
    if not complete_reading(markdown, reading):
        raise ReaderError("reader answered an incomplete model reading")
    return ModelReading(markdown=storable(markdown), reading=_storable_value(reading))


async def clean_via_reader(
    data: bytes,
    filename: str,
    mime: str,
    reading: dict[str, Any],
    endpoint: str,
    *,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> bytes | None:
    """The clean PDF copy of a model-read file, or None when the reader has none for it (404).
    Raises ReaderBusyError on 429, ReaderUnauthorizedError on 401 or without a token, and ReaderError
    on any other failure."""
    resolved_token = reader_token(token)
    if not endpoint or not resolved_token:
        raise ReaderUnauthorizedError("reader not configured")
    body = {**_request_body(data, filename, mime), "reading": reading}
    try:
        async with httpx.AsyncClient(transport=transport, timeout=_READ_TIMEOUT, trust_env=False) as client:
            resp = await client.post(
                f"{endpoint.rstrip('/')}/v1/clean", json=body, headers={"Authorization": f"Bearer {resolved_token}"}
            )
    except httpx.HTTPError as exc:
        raise ReaderError(f"reader unreachable: {type(exc).__name__}") from exc
    if resp.status_code == 429:
        raise ReaderBusyError("reader busy")
    if resp.status_code == 401:
        _note_unauthorized()
        raise ReaderUnauthorizedError("reader refused the caller token")
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise ReaderError(f"reader clean failed (HTTP {resp.status_code})")
    if not resp.content.startswith(b"%PDF-"):
        raise ReaderError("reader clean copy is not a PDF")
    return resp.content


def page_sections(markdown: str) -> list[ExtractedPart]:
    """A model transcription as sections: one per ``## Page N`` heading (locator ``page-N``). Text before
    the first heading belongs to page 1; a transcription without headings is one ``page-1`` section."""
    text = markdown or ""
    marks = list(_PAGE_HEADING_RE.finditer(text))
    if not marks:
        body = text.strip()
        return [ExtractedPart(locator="page-1", title="Page 1", markdown=body[:MAX_EXTRACTED_CHARS])] if body else []
    out: list[ExtractedPart] = []
    seen: set[str] = set()
    lead = text[: marks[0].start()].strip()
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        body = text[m.start() : end].strip()
        if i == 0 and lead:
            body = f"{lead}\n\n{body}"
        locator = f"page-{int(m.group(1))}"
        if locator in seen:  # sections are unique per locator; a repeated heading joins its page
            prev = out.pop()
            out.append(ExtractedPart(locator=prev.locator, title=prev.title, markdown=f"{prev.markdown}\n\n{body}"))
            continue
        seen.add(locator)
        out.append(ExtractedPart(locator=locator, title=f"Page {int(m.group(1))}", markdown=body[:MAX_EXTRACTED_CHARS]))
    return out


def reading_summary(raw: Any) -> dict[str, Any] | None:
    """What a document shows about its model reading (kind, title, date, pages, clean copy)."""
    reading = parse_reading(raw)
    if not reading:
        return None
    pages = reading.get("pages") if isinstance(reading.get("pages"), list) else []
    return {
        "doc_kind": reading.get("doc_kind"),
        "title": str(reading.get("title") or ""),
        "doc_date": reading.get("doc_date"),
        "pages": len(pages),
        "clean": bool(pages),
        "extraction": TRANSCRIPT_NOTE,
    }


def download_stem(reading: dict[str, Any] | None, filename: str) -> str:
    """A readable file name stem: '<date> <title>' from the reading, else the stored name's stem."""
    parts: list[str] = []
    if reading:
        if reading.get("doc_date"):
            parts.append(str(reading["doc_date"]))
        if reading.get("title"):
            parts.append(str(reading["title"]))
    stem = " ".join(parts) if parts else Path(filename or "document").stem
    stem = " ".join(_NAME_UNSAFE.sub(" ", stem).split())[:120].strip(" .")
    return stem or "document"


async def reread_photos(
    store: Any,
    endpoint: str,
    *,
    document_ids: set[str] | None = None,
    force: bool = False,
    dry_run: bool = False,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Re-read stored images and PDFs through the reader: a model reading replaces the document's
    sections with its page transcription and stores its READING. Documents already read are skipped
    unless ``force``; documents still queued for extraction are left to the worker. Account
    assignment, periods and every other document field are never changed. A busy reader stops the
    run; rerunning continues where it stopped. An answer that fails the completeness check, or any
    error storing it, leaves the document's existing text untouched. Without an endpoint and a caller
    token nothing is read (``reader_unconfigured``)."""
    out: dict[str, Any] = {
        "candidates": 0,
        "read": 0,
        "already_read": 0,
        "queued": 0,
        "not_photo": 0,
        "failed": 0,
        "busy_stopped": False,
        "dry_run": bool(dry_run),
        "reader_unconfigured": False,
        "document_ids": [],
    }
    resolved_token = reader_token(token)
    if not dry_run and not (endpoint and resolved_token):
        out["reader_unconfigured"] = True
        return out
    for row in await asyncio.to_thread(store.list_reader_candidates):
        doc_id = str(row["document_id"])
        if document_ids is not None and doc_id not in document_ids:
            continue
        if not is_reader_candidate(str(row["filename"]), str(row["source_mime"])):
            continue
        if row["queued"]:
            out["queued"] += 1
            continue
        if row["model_read"] and not force:
            out["already_read"] += 1
            continue
        if int(row["source_bytes"] or 0) > MAX_READER_BYTES:
            continue  # never loaded, never sent
        try:
            data = await asyncio.to_thread(store.cas.get_bytes, str(row["source_sha256"]))
        except Exception as exc:  # a missing blob must not stop the others
            log.warning("Re-reading %s: original unavailable: %s", doc_id, exc)
            out["failed"] += 1
            continue
        if not is_reader_candidate(str(row["filename"]), str(row["source_mime"]), data):
            continue  # a PDF naming a font (a statement) never goes to the reader
        out["candidates"] += 1
        if dry_run:
            out["document_ids"].append(doc_id)
            continue
        try:
            result = await read_via_reader(
                data, str(row["filename"]), str(row["source_mime"]), endpoint, token=resolved_token, transport=transport
            )
        except ReaderBusyError:
            out["busy_stopped"] = True
            break
        except ReaderError as exc:
            log.warning("Re-reading %s failed: %s", doc_id, exc)
            out["failed"] += 1
            continue
        if result is None:
            out["not_photo"] += 1
            continue
        try:
            stored = await asyncio.to_thread(
                store.store_extracted_sections, doc_id, page_sections(result.markdown), reading=result.reading
            )
        except Exception as exc:  # the existing text stays (the write rolled back)
            log.warning("Storing the reading of %s failed: %s", doc_id, exc)
            stored = False
        if not stored:
            out["failed"] += 1
            continue
        out["read"] += 1
        out["document_ids"].append(doc_id)
    return out
