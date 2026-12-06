"""Structured in-process extractors (CSV, JSON, XML, XLS/XLSX, ZIP) and shared WHX1 client."""

from __future__ import annotations

import asyncio
import csv
import datetime as dt
import hashlib
import io
import json
import mimetypes
import re
import time
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx
import openpyxl
import xlrd
from defusedxml import DefusedXmlException
from defusedxml import ElementTree as defused_et
from lxml import etree as lxml_etree
from lxml import html as lxml_html
from pypdf import PdfReader

MAX_EXTRACTED_CHARS = 500_000
MAX_PDF_FALLBACK_PAGES = 200
MAX_ZIP_MEMBERS = 32
MAX_XLSX_ENTRIES = 512
MAX_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 32 * 1024 * 1024
MAX_ZIP_DEPTH = 2
MAX_SHEETS = 20
MAX_COLS = 200
MAX_ROWS = 5000
PREVIEW_DEFAULT_ROWS = 250
PREVIEW_MAX_ROWS = 500
PREVIEW_MAX_JSON_BYTES = 262_144
_NUMERIC_CELL_RE = re.compile(
    r"^[(\s+-]*(?:[€$£¥]|CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD)?\s*"
    r"(?:\d{1,3}(?:[.,'\s]\d{3})+|\d+)(?:[.,]\d+)?\s*(?:%|CR|DR|[€$£¥])?[)\s]*$",
    re.IGNORECASE,
)
WHX1_MAGIC = b"WHX1"
WHX1_END = b"WHX1-END"
WHX1_MAX_BYTES = 64 * 1024 * 1024
_SAFE_SUFFIX_RE = re.compile(r"^\.[a-z0-9]{1,8}$")

WHX1_SUFFIXES = frozenset({
    ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".heic", ".heif", ".tif", ".tiff", ".bmp",
    ".docx", ".pptx", ".eml",
})

_RECORD_TAG_HINTS = frozenset({
    "position",
    "holding",
    "transaction",
    "booking",
    "movement",
    "entry",
    "valuation",
    "asset",
    "row",
    "record",
    "item",
    "trade",
    "cashflow",
})


@dataclass(frozen=True)
class ExtractedPart:
    locator: str
    title: str
    markdown: str
    ocr_used: bool = False


@dataclass(frozen=True)
class UnpackedMember:
    member_path: str
    filename: str
    data: bytes
    mime: str
    depth: int


class ExtractionError(RuntimeError):
    """Raised when WHX1 or local structured extraction fails."""


class ExtractorBusyError(ExtractionError):
    """Raised when the shared WHX1 extractor stays busy (HTTP 429) past the wait window."""


class PermanentExtractionError(ExtractionError):
    """Raised for deterministic WHX1 errors that will not succeed on retry."""

    def __init__(self, message: str, *, allow_pdf_text_fallback: bool = False) -> None:
        super().__init__(message)
        self.allow_pdf_text_fallback = allow_pdf_text_fallback


_WHX1_PERMANENT_NO_FALLBACK_RE = re.compile(
    r"(?:\bno\s+registered\s+mime\b|\bencrypted\b|\bpassword\b)",
    re.IGNORECASE,
)
_WHX1_PERMANENT_FALLBACK_RE = re.compile(
    r"(?:\b(?:part|page|image)s?\s+limit\b|-(?:part|page|image)\s+limit\b|\btoo\s+large\b|\btime\s+budget\b|\bexceeds\s+32\s*mib\b)",
    re.IGNORECASE,
)


def classify_whx1_error(message: str) -> PermanentExtractionError | None:
    """Return a `PermanentExtractionError` if `message` is a deterministic WHX1 failure."""
    text = (message or "").strip()
    if not text:
        return None
    if _WHX1_PERMANENT_NO_FALLBACK_RE.search(text):
        return PermanentExtractionError(text, allow_pdf_text_fallback=False)
    if _WHX1_PERMANENT_FALLBACK_RE.search(text):
        return PermanentExtractionError(text, allow_pdf_text_fallback=True)
    return None


def extract_pdf_text_fallback(
    data: bytes,
    filename: str,
    *,
    max_chars: int = MAX_EXTRACTED_CHARS,
    max_pages: int = MAX_PDF_FALLBACK_PAGES,
) -> list[ExtractedPart]:
    """Bounded pure-Python PDF text-layer extraction fallback using `pypdf`."""
    budget = max(0, int(max_chars))
    page_cap = max(0, int(max_pages))
    if budget == 0 or page_cap == 0:
        return []
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                if not reader.decrypt(""):
                    return []
            except Exception:
                return []
        parts: list[ExtractedPart] = []
        remaining = budget
        for idx, page in enumerate(reader.pages):
            if idx >= page_cap or remaining <= 0:
                break
            try:
                raw_text = page.extract_text() or ""
            except Exception:
                continue
            cleaned = raw_text.strip()
            if not cleaned:
                continue
            chunk = cleaned[:remaining]
            remaining -= len(chunk)
            parts.append(
                ExtractedPart(
                    locator=f"page-{idx + 1}",
                    title=filename,
                    markdown=chunk,
                    ocr_used=False,
                )
            )
        return parts
    except Exception:
        return []


def _clean_gfm_cell(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().replace("|", "\\|")


def format_gfm_table(headers: list[str], rows: list[list[str]], *, max_chars: int = MAX_EXTRACTED_CHARS) -> str:
    """Format tabular data as a GitHub-Flavored Markdown table."""
    if not headers and not rows:
        return ""
    width = max(len(headers), max((len(r) for r in rows), default=0))
    if width == 0:
        return ""
    norm_headers = [_clean_gfm_cell(headers[i]) if i < len(headers) else f"Col {i + 1}" for i in range(width)]
    lines = [
        "| " + " | ".join(norm_headers) + " |",
        "| " + " | ".join("---" for _ in range(width)) + " |",
    ]
    total_len = sum(len(line) + 1 for line in lines)
    for row in rows:
        padded = [_clean_gfm_cell(row[i]) if i < len(row) else "" for i in range(width)]
        line = "| " + " | ".join(padded) + " |"
        if total_len + len(line) + 1 > max_chars:
            break
        lines.append(line)
        total_len += len(line) + 1
    return "\n".join(lines)[:max_chars]


def _rows_to_gfm_table(rows: list[list[str]]) -> str:
    if not rows:
        return ""
    if len(rows) == 1:
        return format_gfm_table(rows[0], [])
    return format_gfm_table(rows[0], rows[1:])


def guess_mime(filename: str, data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "application/vnd.ms-excel"
    if data.startswith(b"PK\x03\x04"):
        suffix = Path(filename).suffix.lower()
        if suffix == ".xlsx":
            return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        if suffix == ".docx":
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        return "application/zip"
    guessed, _ = mimetypes.guess_type(filename)
    if guessed == "application/pdf" and not data.startswith(b"%PDF-"):
        return "application/octet-stream"
    return guessed or "application/octet-stream"


def needs_whx1(filename: str, mime: str) -> bool:
    suffix = Path(filename).suffix.lower()
    if suffix in WHX1_SUFFIXES:
        return True
    lower = (mime or "").lower()
    return lower == "application/pdf" or lower.startswith("image/")


def _decode_text(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _extract_csv(data: bytes, filename: str) -> list[ExtractedPart]:
    text = _decode_text(data)
    sample = text[:4096]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows: list[list[str]] = []
    for idx, row in enumerate(reader):
        if idx >= MAX_ROWS:
            break
        cleaned = [cell.strip() for cell in row[:MAX_COLS]]
        if any(cleaned):
            rows.append(cleaned)
    body = _rows_to_gfm_table(rows)
    return [ExtractedPart(locator="table", title=filename, markdown=body)]


def _extract_json(data: bytes, filename: str) -> list[ExtractedPart]:
    text = _decode_text(data)
    try:
        parsed = json.loads(text)
    except ValueError:
        return [ExtractedPart(locator="body", title=filename, markdown=text[:MAX_EXTRACTED_CHARS])]

    if isinstance(parsed, dict) and parsed.get("schema") == "synci-capture/1":
        parts: list[ExtractedPart] = []
        accounts = parsed.get("accounts") or []
        balances = parsed.get("balances") or {}
        acct_lines: list[str] = []
        for acct in accounts:
            if not isinstance(acct, dict):
                continue
            aid = str(acct.get("id") or "")
            name = str(acct.get("name") or acct.get("iban") or aid)
            ccy = str(acct.get("currency") or "")
            acct_bals = balances.get(aid) or []
            bal_str = ", ".join(
                f"{b.get('type') or b.get('balance_type') or ''}: {b.get('amount', '')} {b.get('currency', ccy)} ({b.get('reference_date', '')})"
                for b in acct_bals
                if isinstance(b, dict)
            )
            acct_lines.append(f"- {name} ({ccy}): {bal_str}")
        if acct_lines:
            parts.append(ExtractedPart(locator="accounts", title="Accounts & Balances", markdown="\n".join(acct_lines)))
        txns = parsed.get("transactions") or parsed.get("updated") or []
        if isinstance(txns, list) and txns:
            tx_rows: list[list[str]] = []
            for tx in txns[:MAX_ROWS]:
                if not isinstance(tx, dict):
                    continue
                dt = str(tx.get("booking_date") or tx.get("value_date") or "")
                amt = str(tx.get("amount") or "")
                ccy = str(tx.get("currency") or "")
                desc = str(tx.get("description") or tx.get("remittance_information") or tx.get("creditor_name") or "")
                tx_rows.append([dt, amt, ccy, desc])
            parts.append(
                ExtractedPart(
                    locator="transactions",
                    title="Transactions",
                    markdown=format_gfm_table(["Date", "Amount", "Currency", "Description"], tx_rows),
                )
            )
        if parts:
            return parts

    pretty = json.dumps(parsed, indent=2, ensure_ascii=False)[:MAX_EXTRACTED_CHARS]
    return [ExtractedPart(locator="json", title=filename, markdown=pretty)]


def _local_tag(el: lxml_etree._Element) -> str:
    tag = el.tag
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _flatten_element_record(el: lxml_etree._Element, prefix: str = "") -> dict[str, str]:
    """Flatten an XML record element's attributes and nested leaf elements into column->value pairs."""
    record: dict[str, str] = {}
    for k, v in el.attrib.items():
        col = f"{prefix}{k}" if prefix else str(k)
        record[col] = str(v).strip()
    children = [c for c in el if isinstance(c.tag, str)]
    if not children:
        txt = (el.text or "").strip()
        if txt and prefix:
            record[prefix.rstrip(".")] = txt
        return record
    for child in children:
        name = _local_tag(child)
        grand = [g for g in child if isinstance(g.tag, str)]
        if not grand and not child.attrib:
            col = f"{prefix}{name}"
            val = (child.text or "").strip()
            if col in record and val:
                record[col] = f"{record[col]}; {val}"
            else:
                record[col] = val
        else:
            sub = _flatten_element_record(child, prefix=f"{prefix}{name}.")
            record.update(sub)
    return record


def _records_to_gfm(records: list[dict[str, str]]) -> str:
    if not records:
        return ""
    columns: list[str] = []
    seen: set[str] = set()
    for rec in records[:MAX_ROWS]:
        for col in rec:
            if col not in seen and len(columns) < MAX_COLS:
                seen.add(col)
                columns.append(col)
    rows = [[rec.get(col, "") for col in columns] for rec in records[:MAX_ROWS]]
    return format_gfm_table(columns, rows)


def _extract_ibkr_flex_xml(root: lxml_etree._Element, filename: str) -> list[ExtractedPart]:
    """Extract IBKR Flex Query XML sections into structured GFM Markdown tables."""
    parts: list[ExtractedPart] = []
    statements = [el for el in root.iter() if _local_tag(el) == "FlexStatement"]
    if not statements:
        statements = [root]

    for stmt_idx, stmt in enumerate(statements):
        stmt_meta = {k: str(v) for k, v in stmt.attrib.items() if k in ("accountId", "fromDate", "toDate", "period")}
        prefix = f"stmt-{stmt_idx + 1}:" if len(statements) > 1 else ""
        if stmt_meta:
            meta_md = format_gfm_table(["Field", "Value"], [[k, v] for k, v in stmt_meta.items()])
            parts.append(
                ExtractedPart(
                    locator=f"{prefix}summary",
                    title=f"{filename} — Statement Summary",
                    markdown=meta_md,
                )
            )
        for section in stmt:
            if not isinstance(section.tag, str):
                continue
            sec_name = _local_tag(section)
            items = [c for c in section if isinstance(c.tag, str)]
            if not items:
                continue
            records = [_flatten_element_record(item) for item in items[:MAX_ROWS]]
            records = [r for r in records if any(v for v in r.values())]
            if not records:
                continue
            kebab = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", sec_name)
            slug = re.sub(r"[^a-z0-9]+", "-", kebab.lower()).strip("-") or "section"
            parts.append(
                ExtractedPart(
                    locator=f"{prefix}{slug}",
                    title=sec_name,
                    markdown=_records_to_gfm(records),
                )
            )
    return parts


def _extract_tabular_xml(root: lxml_etree._Element, filename: str) -> list[ExtractedPart]:
    """Extract repeated-record tabular XML into structured GFM Markdown tables."""
    parts: list[ExtractedPart] = []
    seen_containers: set[int] = set()

    # Walk the tree to find container elements holding repeated structured records (e.g. Positions/Position, Transactions/Transaction).
    for container in root.iter():
        if not isinstance(container.tag, str) or id(container) in seen_containers:
            continue
        children = [c for c in container if isinstance(c.tag, str)]
        if not children:
            continue
        # Group direct children by local tag name
        groups: dict[str, list[lxml_etree._Element]] = {}
        for child in children:
            tag = _local_tag(child)
            groups.setdefault(tag, []).append(child)

        for tag, elems in groups.items():
            # Treat as a structured table if there are >= 2 repeated siblings with fields/attrs,
            # OR >= 1 child whose tag is a known POS/TRX record hint and has structured sub-elements/attrs.
            structured = [
                e for e in elems if (any(isinstance(g.tag, str) for g in e) or bool(e.attrib))
            ]
            if not structured:
                continue
            is_known_record = tag.lower() in _RECORD_TAG_HINTS
            if len(structured) == 1 and is_known_record:
                # Don't treat a wrapper whose children are themselves repeated records as a single record.
                sub_tags = [_local_tag(g) for g in structured[0] if isinstance(g.tag, str)]
                if len(sub_tags) >= 2 and len(set(sub_tags)) == 1:
                    continue
            if len(structured) >= 2 or (len(structured) == 1 and is_known_record):
                records = [_flatten_element_record(e) for e in structured[:MAX_ROWS]]
                records = [r for r in records if any(v for v in r.values())]
                if records:
                    seen_containers.add(id(container))
                    for e in structured:
                        for desc in e.iter():
                            seen_containers.add(id(desc))
                    slug = re.sub(r"[^a-z0-9]+", "-", tag.lower()).strip("-") or "records"
                    locator = f"xml-{slug}-{len(parts) + 1}" if len(parts) > 0 else f"xml-{slug}"
                    parts.append(
                        ExtractedPart(
                            locator=locator,
                            title=f"{_local_tag(container)} / {tag}",
                            markdown=_records_to_gfm(records),
                        )
                    )

    if parts:
        return parts

    # Key-value fallback for flat XML envelopes like <Report><Balance>98,765.43</Balance></Report>
    flat = _flatten_element_record(root)
    flat_rows = [[k, v] for k, v in flat.items() if v]
    if flat_rows:
        return [
            ExtractedPart(
                locator="xml",
                title=filename,
                markdown=format_gfm_table(["Field", "Value"], flat_rows),
            )
        ]

    text = re.sub(r"\s+", " ", " ".join(root.itertext())).strip()
    return [ExtractedPart(locator="xml", title=filename, markdown=text[:MAX_EXTRACTED_CHARS])]


def _extract_xml(data: bytes, filename: str) -> list[ExtractedPart]:
    try:
        defused_et.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise ExtractionError(f"Unsafe XML construct rejected: {type(exc).__name__}") from exc
    except Exception:
        # Allow lxml recover=True to handle non-well-formed bank XML that has no DTD/entities.
        if b"<!DOCTYPE" in data[:65536].upper() or b"<!ENTITY" in data[:65536].upper():
            raise ExtractionError("Unsafe XML DTD/entity declaration rejected.") from None
    parser = lxml_etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
        recover=True,
    )
    root = lxml_etree.fromstring(data, parser=parser)
    if root is None:
        return [ExtractedPart(locator="xml", title=filename, markdown="")]
    root_tag = _local_tag(root)
    if root_tag in ("FlexQueryResponse", "FlexStatements", "FlexStatement"):
        ibkr_parts = _extract_ibkr_flex_xml(root, filename)
        if ibkr_parts:
            return ibkr_parts
    return _extract_tabular_xml(root, filename)


def _extract_html_table_rows(data: bytes) -> tuple[list[list[str]], str]:
    parser = lxml_html.HTMLParser(no_network=True)
    doc = lxml_html.fromstring(data, parser=parser)
    rows: list[list[str]] = []
    for tr in doc.xpath("//tr[not(.//table)]")[:MAX_ROWS]:
        cells = [re.sub(r"\s+", " ", td.text_content()).strip() for td in tr.xpath("./th|./td")[:MAX_COLS]]
        if any(cells):
            rows.append(cells)
    fallback_text = re.sub(r"\s+", " ", doc.text_content()).strip()[:MAX_EXTRACTED_CHARS] if not rows else ""
    return rows, fallback_text


def _extract_html_table(data: bytes, filename: str) -> list[ExtractedPart]:
    if Path(filename).suffix.lower() == ".xml" or data.lstrip().startswith(b"<?xml"):
        return _extract_xml(data, filename)
    rows, fallback_text = _extract_html_table_rows(data)
    body = _rows_to_gfm_table(rows) if rows else fallback_text
    return [ExtractedPart(locator="table", title=filename, markdown=body)]


def _format_xlrd_cell(sheet: xlrd.sheet.Sheet, book: xlrd.Book, r: int, c: int) -> str:
    cell = sheet.cell(r, c)
    if cell.ctype == xlrd.XL_CELL_EMPTY:
        return ""
    if cell.ctype == xlrd.XL_CELL_DATE:
        try:
            dval = xlrd.xldate_as_datetime(cell.value, book.datemode)
            if dval.hour == 0 and dval.minute == 0 and dval.second == 0:
                return dval.strftime("%Y-%m-%d")
            return dval.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return str(cell.value).strip()
    if cell.ctype == xlrd.XL_CELL_NUMBER and isinstance(cell.value, float) and cell.value.is_integer():
        return str(int(cell.value))
    if cell.ctype == xlrd.XL_CELL_BOOLEAN:
        return "TRUE" if cell.value else "FALSE"
    return str(cell.value).strip()


def _format_openpyxl_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dt.datetime):
        if value.hour == 0 and value.minute == 0 and value.second == 0:
            return value.strftime("%Y-%m-%d")
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    return str(value).strip()


def _extract_xls(data: bytes, filename: str) -> list[ExtractedPart]:
    if not data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _extract_html_table(data, filename)
    book = xlrd.open_workbook(file_contents=data)
    parts: list[ExtractedPart] = []
    for idx in range(min(book.nsheets, MAX_SHEETS)):
        sheet = book.sheet_by_index(idx)
        rows: list[list[str]] = []
        ncols = min(sheet.ncols, MAX_COLS)
        for r in range(min(sheet.nrows, MAX_ROWS)):
            vals = [_format_xlrd_cell(sheet, book, r, c) for c in range(ncols)]
            if any(vals):
                rows.append(vals)
        parts.append(
            ExtractedPart(
                locator=f"sheet-{idx + 1}",
                title=sheet.name or f"Sheet {idx + 1}",
                markdown=_rows_to_gfm_table(rows),
            )
        )
    return parts or [ExtractedPart(locator="sheet-1", title=filename, markdown="")]


def _check_xlsx_zip_budget(data: bytes, budget: list[int] | None = None) -> None:
    limit = budget[0] if budget is not None else MAX_ZIP_TOTAL_BYTES
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_XLSX_ENTRIES:
            raise ExtractionError("XLSX archive exceeded maximum entry count.")
        for info in infos:
            if info.is_dir():
                continue
            with zf.open(info, "r") as handle:
                chunk_sum = 0
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    chunk_sum += len(chunk)
                    total += len(chunk)
                    if total > limit or chunk_sum > MAX_ZIP_MEMBER_BYTES:
                        raise ExtractionError("XLSX archive exceeded safe decompression budget.")
    if budget is not None:
        budget[0] = max(0, budget[0] - total)


def _extract_xlsx(data: bytes, filename: str, *, _budget: list[int] | None = None) -> list[ExtractedPart]:
    _check_xlsx_zip_budget(data, _budget)
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    parts: list[ExtractedPart] = []
    try:
        for idx, name in enumerate(wb.sheetnames[:MAX_SHEETS]):
            ws = wb[name]
            rows: list[list[str]] = []
            for r_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if r_idx >= MAX_ROWS:
                    break
                vals = [_format_openpyxl_cell(v) for v in row[:MAX_COLS]]
                if any(vals):
                    rows.append(vals)
            parts.append(
                ExtractedPart(
                    locator=f"sheet-{idx + 1}",
                    title=name,
                    markdown=_rows_to_gfm_table(rows),
                )
            )
    finally:
        wb.close()
    return parts or [ExtractedPart(locator="sheet-1", title=filename, markdown="")]


def _sanitize_zip_member_path(raw_name: str) -> str | None:
    normalized = raw_name.replace("\\", "/").strip("/")
    if not normalized:
        return None
    parts = [p for p in PurePosixPath(normalized).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    if any(p.startswith(".") or p == "__MACOSX" for p in parts):
        return None
    return "/".join(parts)


def unpack_zip_members(
    data: bytes,
    filename: str,
    *,
    max_depth: int = MAX_ZIP_DEPTH,
    max_members: int = MAX_ZIP_MEMBERS,
    max_member_bytes: int = MAX_ZIP_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TOTAL_BYTES,
) -> list[UnpackedMember]:
    """Recursively unpack `.zip` members (including PDFs) with strict depth, member, and byte budgets.

    Raises `ExtractionError` if depth, total member count, per-member byte size,
    or cumulative expanded byte budget is exceeded.
    """
    unpacked: list[UnpackedMember] = []
    remaining_bytes = [max_total_bytes]
    seen_members = [0]

    def _walk(archive_bytes: bytes, prefix: str, depth: int) -> None:
        if depth > max_depth:
            raise ExtractionError(f"ZIP archive exceeded maximum nesting depth ({max_depth}).")
        try:
            zf_cm = zipfile.ZipFile(io.BytesIO(archive_bytes))
        except zipfile.BadZipFile as exc:
            raise ExtractionError(f"Invalid ZIP archive {prefix or filename}: {exc}") from exc
        with zf_cm as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                clean_rel = _sanitize_zip_member_path(info.filename)
                if clean_rel is None:
                    continue
                seen_members[0] += 1
                if seen_members[0] > max_members:
                    raise ExtractionError(f"ZIP archive exceeded maximum member budget ({max_members}).")
                member_limit = min(max_member_bytes, remaining_bytes[0])
                if member_limit <= 0:
                    raise ExtractionError("ZIP archive exceeded cumulative expanded byte budget.")
                with zf.open(info, "r") as handle:
                    member_bytes = handle.read(member_limit + 1)
                if len(member_bytes) > member_limit:
                    raise ExtractionError("ZIP member exceeded safe decompression budget.")
                remaining_bytes[0] -= len(member_bytes)
                full_member_path = f"{prefix}/{clean_rel}" if prefix else clean_rel
                member_name = PurePosixPath(clean_rel).name
                member_mime = guess_mime(member_name, member_bytes)
                if Path(member_name).suffix.lower() == ".zip" or member_mime == "application/zip":
                    _walk(member_bytes, full_member_path, depth + 1)
                else:
                    unpacked.append(
                        UnpackedMember(
                            member_path=full_member_path,
                            filename=member_name,
                            data=member_bytes,
                            mime=member_mime,
                            depth=depth,
                        )
                    )

    _walk(data, "", 1)
    return unpacked


def extract_structured(
    data: bytes,
    filename: str,
    mime: str,
    *,
    _depth: int = 0,
    _budget: list[int] | None = None,
) -> list[ExtractedPart]:
    """Extract searchable text/tables in-process for non-PDF/image primary formats."""
    suffix = Path(filename).suffix.lower()
    if suffix == ".csv" or mime == "text/csv":
        return _extract_csv(data, filename)
    if suffix == ".json" or mime == "application/json":
        return _extract_json(data, filename)
    if suffix == ".xls":
        return _extract_xls(data, filename)
    if suffix == ".xlsx":
        return _extract_xlsx(data, filename, _budget=_budget)
    if suffix in (".html", ".htm", ".xml"):
        return _extract_html_table(data, filename)
    if suffix == ".zip" or mime == "application/zip":
        if _depth >= MAX_ZIP_DEPTH:
            return [ExtractedPart(locator="zip", title=filename, markdown="[Nested archive depth limit reached]")]
        parts: list[ExtractedPart] = []
        budget = _budget if _budget is not None else [MAX_ZIP_TOTAL_BYTES]
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            file_infos = [info for info in zf.infolist() if not info.is_dir()]
            if len(file_infos) > MAX_ZIP_MEMBERS:
                raise ExtractionError(f"ZIP archive exceeded maximum member budget ({MAX_ZIP_MEMBERS}).")
            for idx, info in enumerate(file_infos):
                if budget[0] <= 0:
                    raise ExtractionError("ZIP archive exceeded cumulative expanded byte budget.")
                member_limit = min(MAX_ZIP_MEMBER_BYTES, budget[0])
                with zf.open(info, "r") as handle:
                    member_bytes = handle.read(member_limit + 1)
                if len(member_bytes) > member_limit:
                    raise ExtractionError("ZIP member exceeded safe decompression budget.")
                budget[0] -= len(member_bytes)
                member_name = Path(info.filename).name
                member_mime = guess_mime(member_name, member_bytes)
                if needs_whx1(member_name, member_mime):
                    parts.append(
                        ExtractedPart(
                            locator=f"zip-{idx + 1}",
                            title=member_name,
                            markdown=f"[Archived member: {member_name} ({len(member_bytes)} bytes)]",
                        )
                    )
                else:
                    sub = extract_structured(member_bytes, member_name, member_mime, _depth=_depth + 1, _budget=budget)
                    for s in sub:
                        parts.append(
                            ExtractedPart(
                                locator=f"zip-{idx + 1}:{s.locator}",
                                title=f"{member_name} — {s.title}",
                                markdown=s.markdown,
                            )
                        )
        return parts or [ExtractedPart(locator="zip", title=filename, markdown="")]
    if suffix in (".txt", ".md", ".yaml", ".yml"):
        return [ExtractedPart(locator="body", title=filename, markdown=_decode_text(data)[:MAX_EXTRACTED_CHARS])]
    return []


async def extract_via_whx1(
    data: bytes,
    filename: str,
    endpoint: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    busy_wait_seconds: float = 60.0,
    busy_retry_interval: float = 0.5,
) -> list[ExtractedPart]:
    """Call the configured external document-extractor service with bounded 429 Busy retry."""
    if len(data) > 32 * 1024 * 1024:
        raise PermanentExtractionError(
            "Document exceeds 32 MiB WHX1 extraction limit.",
            allow_pdf_text_fallback=True,
        )
    base_url = endpoint.rstrip("/")
    identifier = uuid.uuid4().hex
    raw_suffix = Path(filename).suffix.lower()
    suffix = raw_suffix if _SAFE_SUFFIX_RE.fullmatch(raw_suffix) else ".bin"
    part_name = f"raw/{identifier}-document{suffix}"
    digest = hashlib.sha256(data).hexdigest()
    header_bytes = json.dumps(
        {
            "request": {"kind": "ingest", "identifier": identifier, "parts": [part_name]},
            "sources": [{"bytes": len(data), "sha256": digest}],
        }
    ).encode("utf-8")

    whx1_timeout = httpx.Timeout(connect=10.0, read=315.0, write=30.0, pool=10.0)
    async with httpx.AsyncClient(transport=transport, timeout=whx1_timeout, trust_env=False) as client:
        deadline = time.monotonic() + max(0.0, busy_wait_seconds)
        delay = max(0.01, busy_retry_interval)
        reserved = False
        try:
            while True:
                resp = await client.put(f"{base_url}/v1/runs/{identifier}", timeout=10.0)
                if resp.status_code == 429:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ExtractorBusyError("WHX1 extractor remained busy.")
                    await asyncio.sleep(min(delay, remaining))
                    delay = min(delay * 2.0, 2.0)
                    continue
                if resp.status_code != 201 or resp.json() != {"reserved": True}:
                    raise ExtractionError(f"WHX1 reservation failed (HTTP {resp.status_code}).")
                reserved = True
                break

            payload = WHX1_MAGIC + len(header_bytes).to_bytes(4, "big") + header_bytes + data
            chunks: list[bytes] = []
            received = 0
            async with client.stream("POST", f"{base_url}/v1/extract/{identifier}", content=payload) as post:
                if post.status_code != 200:
                    err_body = (await post.aread())[:500].decode("utf-8", errors="replace").strip()
                    err_msg = (
                        f"WHX1 extraction failed (HTTP {post.status_code}): {err_body}"
                        if err_body
                        else f"WHX1 extraction failed (HTTP {post.status_code})."
                    )
                    perm = classify_whx1_error(err_msg)
                    if perm is not None:
                        raise perm
                    raise ExtractionError(err_msg)
                async for chunk in post.aiter_bytes(65536):
                    received += len(chunk)
                    if received > WHX1_MAX_BYTES:
                        raise ExtractionError("WHX1 response exceeded byte limit.")
                    chunks.append(chunk)
            stream = io.BytesIO(b"".join(chunks))
            if stream.read(4) != WHX1_MAGIC:
                raise ExtractionError("Invalid WHX1 response magic.")
            size_bytes = stream.read(4)
            if len(size_bytes) != 4:
                raise ExtractionError("Truncated WHX1 metadata length.")
            meta_len = int.from_bytes(size_bytes, "big")
            if not 0 < meta_len <= 4_000_000:
                raise ExtractionError("Invalid WHX1 metadata size.")
            meta_bytes = stream.read(meta_len)
            if len(meta_bytes) != meta_len:
                raise ExtractionError("Truncated WHX1 metadata.")
            meta = json.loads(meta_bytes)
            if not isinstance(meta, dict):
                raise ExtractionError("Invalid WHX1 metadata envelope.")
            if meta.get("outcome") != "extracted":
                err_msg = str(meta.get("error") or "WHX1 extraction failed.")
                perm = classify_whx1_error(err_msg)
                if perm is not None:
                    raise perm
                raise ExtractionError(err_msg)
            texts: list[str] = []
            for item in meta.get("texts") or []:
                if not isinstance(item, dict) or not isinstance(item.get("bytes"), int) or isinstance(item.get("bytes"), bool):
                    raise ExtractionError("Invalid WHX1 text descriptor.")
                count = item["bytes"]
                if not 0 <= count <= WHX1_MAX_BYTES:
                    raise ExtractionError("Invalid WHX1 text size.")
                blob = stream.read(count)
                if len(blob) != count or hashlib.sha256(blob).hexdigest() != item.get("sha256"):
                    raise ExtractionError("WHX1 text integrity mismatch.")
                texts.append(blob.decode("utf-8", errors="replace"))
            for item in meta.get("files") or []:
                if not isinstance(item, dict) or not isinstance(item.get("bytes"), int) or isinstance(item.get("bytes"), bool):
                    raise ExtractionError("Invalid WHX1 file descriptor.")
                count = item["bytes"]
                if not 0 <= count <= WHX1_MAX_BYTES:
                    raise ExtractionError("Invalid WHX1 file size.")
                blob = stream.read(count)
                if len(blob) != count or hashlib.sha256(blob).hexdigest() != item.get("sha256"):
                    raise ExtractionError("WHX1 file integrity mismatch.")
            if stream.read() != WHX1_END:
                raise ExtractionError("Incomplete WHX1 response.")
            reserved = False
            parts: list[ExtractedPart] = []
            for idx, txt in enumerate(texts):
                ocr_used = any(marker in txt for marker in ("[Page OCR]", "[Image OCR]", "[OCR]"))
                parts.append(
                    ExtractedPart(
                        locator=f"page-{idx + 1}" if len(texts) > 1 else "document",
                        title=filename,
                        markdown=txt[:MAX_EXTRACTED_CHARS],
                        ocr_used=ocr_used,
                    )
                )
            return parts
        finally:
            if reserved:
                try:
                    await asyncio.shield(client.delete(f"{base_url}/v1/runs/{identifier}", timeout=5.0))
                except (httpx.HTTPError, asyncio.CancelledError):
                    pass


def _split_table_preamble(rows: list[list[str]]) -> tuple[list[str], list[str], list[list[str]]]:
    """Separate top metadata/banner rows from the real header row and data rows."""
    if not rows:
        return [], [], []
    if len(rows) == 1:
        return [], rows[0], []
    sample = rows[:20]
    widths = [sum(1 for c in r if c.strip()) for r in sample]
    max_w = max(widths, default=0)
    if max_w <= 1:
        return [], rows[0], rows[1:]
    threshold = max(2, int(max_w * 0.6))
    header_idx = 0
    for idx, w in enumerate(widths):
        first_non_empty = next((c.strip() for c in sample[idx] if c.strip()), "")
        if first_non_empty.startswith("#") and idx + 1 < len(sample):
            continue
        if w >= threshold:
            header_idx = idx
            break
    preamble = [" · ".join(c.strip() for c in r if c.strip()) for r in rows[:header_idx]]
    preamble = [p for p in preamble if p]
    header = rows[header_idx]
    data_rows = rows[header_idx + 1 :]
    width = max(len(header), max((len(r) for r in data_rows), default=0))
    norm_headers = [header[i].strip() if i < len(header) and header[i].strip() else f"Col {i + 1}" for i in range(width)]
    norm_rows = [[r[i] if i < len(r) else "" for i in range(width)] for r in data_rows]
    return preamble, norm_headers, norm_rows


def _detect_numeric_columns(headers: list[str], rows: list[list[str]]) -> list[bool]:
    """Return per-column booleans indicating whether a column is predominantly numeric."""
    flags: list[bool] = []
    sample = rows[:100]
    for col_idx in range(len(headers)):
        non_empty = [r[col_idx].strip() for r in sample if col_idx < len(r) and r[col_idx].strip()]
        if not non_empty:
            flags.append(False)
            continue
        numeric_hits = sum(1 for v in non_empty if _NUMERIC_CELL_RE.match(v))
        flags.append(numeric_hits / len(non_empty) >= 0.7)
    return flags


def _parse_table_sheets(data: bytes, filename: str, mime: str) -> list[tuple[str, list[list[str]]]] | None:
    """Parse CSV, XLS, HTML-XLS, or XLSX into `(sheet_name, rows)` tuples."""
    suffix = Path(filename).suffix.lower()
    mime_l = (mime or "").split(";")[0].strip().lower()
    if suffix == ".csv" or mime_l == "text/csv":
        text = _decode_text(data)
        sample = text[:8192]
        delimiter = ";" if sample.count(";") > sample.count(",") else ","
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        rows: list[list[str]] = []
        for idx, row in enumerate(reader):
            if idx >= MAX_ROWS:
                break
            cleaned = [cell.strip() for cell in row[:MAX_COLS]]
            if any(cleaned):
                rows.append(cleaned)
        return [(Path(filename).stem or "CSV", rows)]
    if suffix == ".xls" or mime_l == "application/vnd.ms-excel":
        if not data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            rows, _ = _extract_html_table_rows(data)
            return [(Path(filename).stem or "Sheet 1", rows)]
        book = xlrd.open_workbook(file_contents=data)
        sheets: list[tuple[str, list[list[str]]]] = []
        for idx in range(min(book.nsheets, MAX_SHEETS)):
            sheet = book.sheet_by_index(idx)
            s_rows: list[list[str]] = []
            ncols = min(sheet.ncols, MAX_COLS)
            for r in range(min(sheet.nrows, MAX_ROWS)):
                vals = [_format_xlrd_cell(sheet, book, r, c) for c in range(ncols)]
                if any(vals):
                    s_rows.append(vals)
            sheets.append((sheet.name or f"Sheet {idx + 1}", s_rows))
        return sheets or [("Sheet 1", [])]
    if suffix == ".xlsx" or mime_l == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
        _check_xlsx_zip_budget(data)
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        sheets = []
        try:
            for idx, name in enumerate(wb.sheetnames[:MAX_SHEETS]):
                ws = wb[name]
                s_rows = []
                for r_idx, row in enumerate(ws.iter_rows(values_only=True)):
                    if r_idx >= MAX_ROWS:
                        break
                    vals = [_format_openpyxl_cell(v) for v in row[:MAX_COLS]]
                    if any(vals):
                        s_rows.append(vals)
                sheets.append((name or f"Sheet {idx + 1}", s_rows))
        finally:
            wb.close()
        return sheets or [("Sheet 1", [])]
    return None


def _build_json_summary(parsed: Any, *, offset: int, limit: int) -> dict[str, Any] | None:
    """Build a structured balance/transaction summary for financial JSON captures."""
    if not isinstance(parsed, dict):
        return None
    raw_balances = parsed.get("balances")
    raw_accounts = parsed.get("accounts")
    raw_txs = parsed.get("transactions") or parsed.get("updated") or parsed.get("movements")
    balances: list[dict[str, Any]] = []
    if isinstance(raw_balances, list):
        balances = [b for b in raw_balances[:20] if isinstance(b, dict)]
    elif isinstance(raw_balances, dict):
        acct_by_id = {
            str(a.get("id") or ""): a
            for a in (raw_accounts or [])
            if isinstance(a, dict)
        }
        for aid, bal_list in raw_balances.items():
            acct = acct_by_id.get(str(aid), {})
            acct_label = str(acct.get("name") or acct.get("iban") or aid)
            if isinstance(bal_list, list):
                for b in bal_list:
                    if isinstance(b, dict) and len(balances) < 20:
                        balances.append({"account": acct_label, **b})
    elif isinstance(raw_accounts, list) and raw_accounts and isinstance(raw_accounts[0], dict):
        balances = [a for a in raw_accounts[:20] if isinstance(a, dict)]

    txs = [t for t in raw_txs if isinstance(t, dict)] if isinstance(raw_txs, list) else []
    if not balances and not txs:
        return None
    total_tx = len(txs)
    page_tx = txs[offset : offset + limit]
    return {
        "schema": str(parsed.get("schema") or ""),
        "balances": balances,
        "transactions": page_tx,
        "total_transactions": total_tx,
        "offset": offset,
        "limit": limit,
        "has_more": (offset + len(page_tx)) < total_tx,
    }


def build_document_preview(
    data: bytes,
    filename: str,
    mime: str,
    *,
    sheet: int = 0,
    offset: int = 0,
    limit: int = PREVIEW_DEFAULT_ROWS,
) -> dict[str, Any] | None:
    """Build a bounded structured preview payload for CSV, XLS/XLSX, or JSON documents."""
    safe_offset = max(0, int(offset))
    safe_limit = max(1, min(int(limit), PREVIEW_MAX_ROWS))
    suffix = Path(filename).suffix.lower()
    mime_l = (mime or "").split(";")[0].strip().lower()

    if suffix == ".json" or mime_l == "application/json":
        text = _decode_text(data)

        def _reject_nonfinite(tok: str) -> Any:
            raise ValueError(f"Non-finite JSON constant: {tok}")

        try:
            parsed = json.loads(text, parse_constant=_reject_nonfinite)
        except ValueError as exc:
            raise ExtractionError(f"Invalid JSON document: {exc}") from exc
        summary = _build_json_summary(parsed, offset=safe_offset, limit=safe_limit)
        encoded_size = len(data)
        truncated = encoded_size > PREVIEW_MAX_JSON_BYTES
        json_value: Any = None if truncated else parsed
        pretty_sample = text[:PREVIEW_MAX_JSON_BYTES] if truncated else None
        return {
            "kind": "json",
            "filename": filename,
            "byte_size": encoded_size,
            "truncated": truncated,
            "data": json_value,
            "pretty_sample": pretty_sample,
            "summary": summary,
        }

    sheets = _parse_table_sheets(data, filename, mime)
    if sheets is None:
        return None

    sheet_summaries: list[dict[str, Any]] = []
    parsed_sheets: list[tuple[str, list[str], list[str], list[list[str]]]] = []
    for name, raw_rows in sheets:
        preamble, headers, body_rows = _split_table_preamble(raw_rows)
        parsed_sheets.append((name, preamble, headers, body_rows))
        sheet_summaries.append({"name": name, "row_count": len(body_rows), "col_count": len(headers)})

    active_idx = max(0, min(int(sheet), len(parsed_sheets) - 1))
    active_name, preamble, headers, body_rows = parsed_sheets[active_idx]
    total_rows = len(body_rows)
    page_rows = body_rows[safe_offset : safe_offset + safe_limit]
    numeric_cols = _detect_numeric_columns(headers, body_rows)

    return {
        "kind": "table",
        "filename": filename,
        "sheets": sheet_summaries,
        "active_sheet": active_idx,
        "sheet_name": active_name,
        "preamble": preamble,
        "headers": headers,
        "numeric_cols": numeric_cols,
        "rows": page_rows,
        "offset": safe_offset,
        "limit": safe_limit,
        "total_rows": total_rows,
        "has_more": (safe_offset + len(page_rows)) < total_rows,
    }
