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
from collections.abc import Sequence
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

# Search over ten 4 MB documents takes ~0.1 s, so these bound a runaway file, not a long statement.
MAX_EXTRACTED_CHARS = 5_000_000
MAX_PDF_FALLBACK_PAGES = 200
MAX_ZIP_MEMBERS = 32
MAX_XLSX_ENTRIES = 512
MAX_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 32 * 1024 * 1024
MAX_ZIP_DEPTH = 2
MAX_SHEETS = 20
MAX_COLS = 200
MAX_ROWS = 100_000
# Appended where a size cap cut extraction short; readers (MCP) flag such documents.
TRUNCATION_MARKER = "[accounts-library: extraction limit reached; later content is not indexed]"
PREVIEW_DEFAULT_ROWS = 250
PREVIEW_MAX_ROWS = 500
PREVIEW_MAX_JSON_BYTES = 262_144
_NUMERIC_CELL_RE = re.compile(
    r"^[(\s+-]*(?:[€$£¥]|CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD|CZK|NZD)?\s*"
    r"(?:\d{1,3}(?:[.,'\s]\d{3})+|\d+)(?:[.,]\d+)?\s*"
    r"(?:%|CR|DR|pcs?|[€$£¥]|CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD|CZK|NZD)?[)\s]*$",
    re.IGNORECASE,
)
_DATE_LIKE_CELL_RE = re.compile(
    r"^(?:\d{1,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{2,4})"
)
_LEADING_DIGIT_RE = re.compile(r"^[+-]?\d")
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


def _mark_truncated(text: str) -> str:
    return f"{text}\n\n{TRUNCATION_MARKER}" if text else TRUNCATION_MARKER


def _cap_text(text: str, limit: int = MAX_EXTRACTED_CHARS) -> str:
    return _mark_truncated(text[:limit]) if len(text) > limit else text


def strip_truncation_marker(text: str) -> str:
    """Section text without the marker, for the search index (its words must not match queries)."""
    return text.replace(TRUNCATION_MARKER, "") if TRUNCATION_MARKER in text else text


def _page_draws_images(page: Any) -> bool:
    try:
        resources = page.get("/Resources")
        xobjects = resources.get_object().get("/XObject") if resources is not None else None
        return any(
            obj.get_object().get("/Subtype") in ("/Image", "/Form")
            for obj in (xobjects.get_object().values() if xobjects is not None else ())
        )
    except Exception:
        return True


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
        cut = False
        unread = False  # a page whose content this reader cannot see (a scan, a photo)
        for idx, page in enumerate(reader.pages):
            if idx >= page_cap:
                cut = True
                break
            try:
                raw_text = page.extract_text() or ""
            except Exception:
                unread = True
                continue
            cleaned = raw_text.strip()
            if not cleaned:
                unread = unread or _page_draws_images(page)
                continue
            if remaining <= 0:
                cut = True
                break
            chunk = cleaned[:remaining]
            remaining -= len(chunk)
            if len(chunk) < len(cleaned):
                cut = True
            parts.append(
                ExtractedPart(
                    locator=f"page-{idx + 1}",
                    title=filename,
                    markdown=chunk,
                    ocr_used=False,
                )
            )
            if cut:
                break
        if (cut or unread) and parts:
            last = parts[-1]
            parts[-1] = ExtractedPart(
                locator=last.locator, title=last.title, markdown=_mark_truncated(last.markdown), ocr_used=last.ocr_used
            )
        return parts
    except Exception:
        return []


def _has_unread_columns(row: Sequence[Any]) -> bool:
    """True when a row holds values past MAX_COLS, which no table keeps."""
    return any(cell is not None and str(cell).strip() for cell in row[MAX_COLS:])


def _clean_gfm_cell(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().replace("|", "\\|")


def format_gfm_table(
    headers: list[str],
    rows: list[list[str]],
    *,
    max_chars: int = MAX_EXTRACTED_CHARS,
    truncated: bool = False,
) -> str:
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
            truncated = True
            break
        lines.append(line)
        total_len += len(line) + 1
    table = "\n".join(lines)[:max_chars]
    return _mark_truncated(table) if truncated else table


def _rows_to_gfm_table(rows: list[list[str]], *, truncated: bool = False) -> str:
    if not rows:
        return TRUNCATION_MARKER if truncated else ""
    if len(rows) == 1:
        return format_gfm_table(rows[0], [], truncated=truncated)
    return format_gfm_table(rows[0], rows[1:], truncated=truncated)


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
    capped = False
    for idx, row in enumerate(reader):
        if idx >= MAX_ROWS:
            capped = True
            break
        capped = capped or _has_unread_columns(row)
        cleaned = [cell.strip() for cell in row[:MAX_COLS]]
        if any(cleaned):
            rows.append(cleaned)
    body = _rows_to_gfm_table(rows, truncated=capped)
    return [ExtractedPart(locator="table", title=filename, markdown=body)]


def _synci_balance_sort_key(bal: dict[str, Any]) -> tuple[str, str, int, str]:
    """Order Synci balance entries by (created_at, reference_date, numeric_id, str_id)."""
    created = str(bal.get("created_at") or "")
    ref = str(bal.get("reference_date") or "")
    raw_id = str(bal.get("id") or "")
    num_id = int(raw_id) if raw_id.isdigit() else -1
    return (created, ref, num_id, raw_id)


def _dedup_synci_balances(
    raw_accounts: Any,
    raw_balances: Any,
) -> list[dict[str, Any]]:
    """Return the latest balance per (account_id, currency, balance_type) preserving account order."""
    if not isinstance(raw_balances, dict):
        return []
    acct_list = [a for a in (raw_accounts or []) if isinstance(a, dict)]
    acct_by_id = {str(a.get("id") or ""): a for a in acct_list}
    ordered_aids: list[str] = [str(a.get("id") or "") for a in acct_list if str(a.get("id") or "") in raw_balances]
    for aid in raw_balances:
        s_aid = str(aid)
        if s_aid not in ordered_aids:
            ordered_aids.append(s_aid)

    out: list[dict[str, Any]] = []
    for aid in ordered_aids:
        bal_list = raw_balances.get(aid)
        if not isinstance(bal_list, list):
            continue
        acct = acct_by_id.get(aid, {})
        acct_label = str(acct.get("name") or acct.get("iban") or aid)
        acct_ccy = str(acct.get("currency") or "")
        latest_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        key_order: list[tuple[str, str]] = []
        for b in bal_list:
            if not isinstance(b, dict):
                continue
            ccy = str(b.get("currency") or acct_ccy)
            btype = str(b.get("type") or b.get("balance_type") or "")
            k = (ccy, btype)
            prev = latest_by_key.get(k)
            if prev is None:
                latest_by_key[k] = b
                key_order.append(k)
            elif _synci_balance_sort_key(b) >= _synci_balance_sort_key(prev):
                latest_by_key[k] = b
        for k in key_order:
            b = latest_by_key[k]
            out.append({"account": acct_label, "account_id": aid, "currency": k[0], **b})
    return out


_ISO_CCY_RE = re.compile(r"^[A-Z]{3}$")


def _parse_balance_amount(raw: Any) -> float | None:
    if isinstance(raw, dict):
        raw = raw.get("amount")
    try:
        return float(str(raw).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def synci_zero_balance_currencies(parsed: Any) -> set[str]:
    """Currencies whose latest Synci balance (per account and balance type) is exactly zero.

    Captures carry the full balance history per account, so only the newest row of each
    (account, currency, balance_type) series counts.
    """
    if not isinstance(parsed, dict):
        return set()
    raw = parsed.get("balances")
    if isinstance(raw, dict):
        latest = _dedup_synci_balances(parsed.get("accounts"), raw)
    elif isinstance(raw, list):
        latest = [b for b in raw if isinstance(b, dict)]
    else:
        return set()
    zero: dict[str, bool] = {}
    for b in latest:
        code = str(b.get("currency") or "").strip().upper()
        value = _parse_balance_amount(b.get("amount"))
        if not _ISO_CCY_RE.fullmatch(code) or value is None:
            continue
        zero[code] = zero.get(code, True) and value == 0
    return {c for c, is_zero in zero.items() if is_zero}


def _format_synci_tx_description(tx: dict[str, Any]) -> str:
    """Extract clean human-readable description from a synci-capture/1 transaction record."""
    parts: list[str] = []
    # Counterparty name (creditor for outflows, debtor for inflows, or either if present)
    for role_key in ("creditor", "debtor"):
        party = tx.get(role_key)
        if isinstance(party, dict):
            pname = str(party.get("name") or "").strip()
            if pname:
                parts.append(pname)
    for flat_key in ("creditor_name", "debtor_name", "description"):
        val = str(tx.get(flat_key) or "").strip()
        if val:
            parts.append(val)
    ri = tx.get("remittance_information")
    if isinstance(ri, dict):
        for rk in ("unstructured", "unstructured_array"):
            rv = ri.get(rk)
            if isinstance(rv, list):
                for item in rv:
                    s = str(item or "").strip()
                    if s:
                        parts.append(s)
            elif rv is not None:
                s = str(rv).strip()
                if s:
                    parts.append(s)
    elif isinstance(ri, list):
        for item in ri:
            s = str(item or "").strip()
            if s:
                parts.append(s)
    elif isinstance(ri, str) and ri.strip():
        parts.append(ri.strip())
    add_info = str(tx.get("additional_information") or "").strip()
    if add_info:
        parts.append(add_info)
    # Deduplicate preserving order
    seen: set[str] = set()
    uniq: list[str] = []
    for p in parts:
        pl = p.lower()
        if pl not in seen:
            seen.add(pl)
            uniq.append(p)
    return " · ".join(uniq)


def extract_synci_provenance(payload: dict[str, Any] | bytes) -> dict[str, Any]:
    """Extract rich capture provenance metadata from a parsed `synci-capture/1` dict or raw JSON bytes."""
    if isinstance(payload, (bytes, bytearray)):
        try:
            parsed = json.loads(_decode_text(bytes(payload)))
        except ValueError:
            return {}
    else:
        parsed = payload
    if not isinstance(parsed, dict) or parsed.get("schema") != "synci-capture/1":
        return {}
    req = parsed.get("request") if isinstance(parsed.get("request"), dict) else {}
    txns = parsed.get("transactions") or parsed.get("updated") or []
    pending = parsed.get("pending") or []
    balances = parsed.get("balances") or {}
    bal_count = (
        sum(len(v) for v in balances.values() if isinstance(v, list))
        if isinstance(balances, dict)
        else (len(balances) if isinstance(balances, list) else 0)
    )
    tx_dates = sorted(
        str(t.get("booking_date") or t.get("value_date") or "")[:10]
        for t in (txns if isinstance(txns, list) else ())
        if isinstance(t, dict) and (t.get("booking_date") or t.get("value_date"))
    )
    meta: dict[str, Any] = {}
    fetched_at = str(parsed.get("fetched_at") or parsed.get("captured_at") or "").strip()
    if fetched_at:
        meta["fetched_at"] = fetched_at
    if req.get("updated_since"):
        meta["updated_since"] = str(req["updated_since"])
    if req.get("window_from"):
        meta["window_from"] = str(req["window_from"])
    if tx_dates:
        meta["min_tx_date"] = tx_dates[0]
        meta["max_tx_date"] = tx_dates[-1]
    meta["tx_count"] = len(txns) if isinstance(txns, list) else 0
    meta["pending_count"] = len(pending) if isinstance(pending, list) else 0
    meta["balance_count"] = bal_count
    return meta


def _extract_json(data: bytes, filename: str) -> list[ExtractedPart]:
    text = _decode_text(data)
    try:
        parsed = json.loads(text)
    except ValueError:
        return [ExtractedPart(locator="body", title=filename, markdown=_cap_text(text))]

    if isinstance(parsed, dict) and parsed.get("schema") == "synci-capture/1":
        parts: list[ExtractedPart] = []
        accounts = parsed.get("accounts") or []
        balances = parsed.get("balances") or {}
        deduped_bals = _dedup_synci_balances(accounts, balances)
        by_aid: dict[str, list[dict[str, Any]]] = {}
        for b in deduped_bals:
            by_aid.setdefault(str(b.get("account_id") or ""), []).append(b)
        acct_lines: list[str] = []
        for acct in accounts:
            if not isinstance(acct, dict):
                continue
            aid = str(acct.get("id") or "")
            name = str(acct.get("name") or acct.get("iban") or aid)
            ccy = str(acct.get("currency") or "")
            acct_bals = by_aid.get(aid) or []
            bal_parts: list[str] = []
            for b in acct_bals:
                btype = str(b.get("type") or b.get("balance_type") or "")
                amt = b.get("amount", "")
                bccy = str(b.get("currency") or ccy)
                ref = str(b.get("reference_date") or "").strip()
                ref_suffix = f" ({ref[:10]})" if ref else ""
                prefix = f"{btype}: " if btype else ""
                bal_parts.append(f"{prefix}{amt} {bccy}{ref_suffix}")
            bal_str = ", ".join(bal_parts)
            acct_lines.append(f"- {name} ({ccy}): {bal_str}" if bal_str else f"- {name} ({ccy})")
        if acct_lines:
            parts.append(ExtractedPart(locator="accounts", title="Accounts & Balances", markdown="\n".join(acct_lines)))
        txns = parsed.get("transactions") or parsed.get("updated") or []
        if isinstance(txns, list) and txns:
            tx_rows: list[list[str]] = []
            for tx in txns[:MAX_ROWS]:
                if not isinstance(tx, dict):
                    continue
                dt = str(tx.get("booking_date") or tx.get("value_date") or "")[:10]
                amt = str(tx.get("amount") or "")
                ccy = str(tx.get("currency") or "")
                desc = _format_synci_tx_description(tx)
                tx_rows.append([dt, amt, ccy, desc])
            parts.append(
                ExtractedPart(
                    locator="transactions",
                    title="Transactions",
                    markdown=format_gfm_table(
                        ["Date", "Amount", "Currency", "Description"], tx_rows, truncated=len(txns) > MAX_ROWS
                    ),
                )
            )
        pending = parsed.get("pending") or []
        if isinstance(pending, list) and pending:
            pend_rows: list[list[str]] = []
            for tx in pending[:MAX_ROWS]:
                if not isinstance(tx, dict):
                    continue
                dt = str(tx.get("booking_date") or tx.get("value_date") or "")[:10]
                amt = str(tx.get("amount") or "")
                ccy = str(tx.get("currency") or "")
                desc = _format_synci_tx_description(tx)
                pend_rows.append([dt, amt, ccy, desc])
            parts.append(
                ExtractedPart(
                    locator="pending",
                    title="Pending Transactions",
                    markdown=format_gfm_table(
                        ["Date", "Amount", "Currency", "Description"], pend_rows, truncated=len(pending) > MAX_ROWS
                    ),
                )
            )
        if parts:
            return parts

    pretty = _cap_text(json.dumps(parsed, indent=2, ensure_ascii=False))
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


def _records_to_gfm(records: list[dict[str, str]], *, truncated: bool = False) -> str:
    if not records:
        return ""
    columns: list[str] = []
    seen: set[str] = set()
    for rec in records[:MAX_ROWS]:
        for col in rec:
            if col not in seen:
                seen.add(col)
                columns.append(col)
    truncated = truncated or len(columns) > MAX_COLS
    columns = columns[:MAX_COLS]
    rows = [[rec.get(col, "") for col in columns] for rec in records[:MAX_ROWS]]
    return format_gfm_table(columns, rows, truncated=truncated or len(records) > MAX_ROWS)


_FLEX_SECTION_LABELS: dict[str, str] = {
    "EquitySummaryInBase": "Equity Summary (Base)",
    "FIFOPerformanceSummaryInBase": "FIFO Performance (Base)",
    "MTMPerformanceSummaryInBase": "MTM Performance (Base)",
    "CashReport": "Cash Report",
    "StmtFunds": "Statement of Funds",
    "OpenPositions": "Open Positions",
    "FxPositions": "FX Positions",
    "FxTransactions": "FX Transactions",
    "CashTransactions": "Cash Transactions",
    "InterestAccruals": "Interest Accruals",
    "TierInterestDetails": "Tier Interest Details",
    "ChangeInDividendAccruals": "Dividend Accruals Change",
    "OpenDividendAccruals": "Open Dividend Accruals",
    "SecuritiesInfo": "Securities Info",
    "ConversionRates": "Conversion Rates",
}


def humanize_flex_section_name(sec_name: str) -> str:
    """Convert an IBKR Flex XML section tag into a readable TOC label."""
    if sec_name in _FLEX_SECTION_LABELS:
        return _FLEX_SECTION_LABELS[sec_name]
    if " " in sec_name:
        return sec_name
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", sec_name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return spaced.strip() or sec_name


def _format_flex_iso_date(raw: str | None) -> str:
    text = (raw or "").strip()
    if len(text) == 8 and text.isdigit():
        return f"{text[:4]}-{text[4:6]}-{text[6:8]}"
    return text


def build_flex_summary_markdown(
    *,
    account_id: str | None = None,
    query_name: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    period: str | None = None,
) -> str:
    """Build a clean Statement Summary GFM table for an IBKR Flex statement."""
    from accounts_library.sources.portfolio_flex import classify_flex_window

    acct_id = (account_id or "").strip()
    qn = (query_name or "").strip()
    from_iso = _format_flex_iso_date(from_date)
    to_iso = _format_flex_iso_date(to_date)
    period_val = (period or "").strip()
    _slot, window_label = classify_flex_window(from_iso or None, to_iso or None, period_val or None)

    summary_rows: list[list[str]] = []
    if acct_id:
        summary_rows.append(["Account", acct_id])
    if qn:
        summary_rows.append(["Query", qn])
    if window_label:
        summary_rows.append(["Window", window_label])
    if from_iso:
        summary_rows.append(["From", from_iso])
    if to_iso:
        summary_rows.append(["To", to_iso])
    if period_val and period_val != window_label:
        summary_rows.append(["Period", period_val])
    if not summary_rows:
        return ""
    return format_gfm_table(["Field", "Value"], summary_rows)


def _extract_ibkr_flex_xml(root: lxml_etree._Element, filename: str) -> list[ExtractedPart]:
    """Extract IBKR Flex Query XML sections into structured GFM Markdown tables."""
    parts: list[ExtractedPart] = []
    query_name = ""
    if _local_tag(root) == "FlexQueryResponse":
        query_name = str(root.attrib.get("queryName") or "").strip()
    statements = [el for el in root.iter() if _local_tag(el) == "FlexStatement"]
    if not statements:
        statements = [root]

    for stmt_idx, stmt in enumerate(statements):
        meta_md = build_flex_summary_markdown(
            account_id=stmt.attrib.get("accountId"),
            query_name=query_name,
            from_date=stmt.attrib.get("fromDate"),
            to_date=stmt.attrib.get("toDate"),
            period=stmt.attrib.get("period"),
        )
        prefix = f"stmt-{stmt_idx + 1}:" if len(statements) > 1 else ""
        if meta_md:
            parts.append(
                ExtractedPart(
                    locator=f"{prefix}summary",
                    title="Statement Summary",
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
                    title=humanize_flex_section_name(sec_name),
                    markdown=_records_to_gfm(records, truncated=len(items) > MAX_ROWS),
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
                            markdown=_records_to_gfm(records, truncated=len(structured) > MAX_ROWS),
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
    return [ExtractedPart(locator="xml", title=filename, markdown=_cap_text(text))]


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
    rows, fallback_text, _ = _extract_html_table_rows_capped(data)
    return rows, fallback_text


def _extract_html_table_rows_capped(data: bytes) -> tuple[list[list[str]], str, bool]:
    parser = lxml_html.HTMLParser(no_network=True)
    doc = lxml_html.fromstring(data, parser=parser)
    rows: list[list[str]] = []
    all_rows = doc.xpath("//tr[not(.//table)]")
    capped = len(all_rows) > MAX_ROWS
    for tr in all_rows[:MAX_ROWS]:
        tds = tr.xpath("./th|./td")
        capped = capped or _has_unread_columns([td.text_content() for td in tds])
        cells = [re.sub(r"\s+", " ", td.text_content()).strip() for td in tds[:MAX_COLS]]
        if any(cells):
            rows.append(cells)
    fallback_text = _cap_text(re.sub(r"\s+", " ", doc.text_content()).strip()) if not rows else ""
    return rows, fallback_text, capped


def _extract_html_table(data: bytes, filename: str) -> list[ExtractedPart]:
    if Path(filename).suffix.lower() == ".xml" or data.lstrip().startswith(b"<?xml"):
        return _extract_xml(data, filename)
    rows, fallback_text, capped = _extract_html_table_rows_capped(data)
    body = _rows_to_gfm_table(rows, truncated=capped) if rows else fallback_text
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
        capped = sheet.nrows > MAX_ROWS or sheet.ncols > MAX_COLS or (idx == MAX_SHEETS - 1 and book.nsheets > MAX_SHEETS)
        parts.append(
            ExtractedPart(
                locator=f"sheet-{idx + 1}",
                title=sheet.name or f"Sheet {idx + 1}",
                markdown=_rows_to_gfm_table(rows, truncated=capped),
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
            capped = idx == MAX_SHEETS - 1 and len(wb.sheetnames) > MAX_SHEETS
            for r_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if r_idx >= MAX_ROWS:
                    capped = True
                    break
                capped = capped or _has_unread_columns(row)
                vals = [_format_openpyxl_cell(v) for v in row[:MAX_COLS]]
                if any(vals):
                    rows.append(vals)
            parts.append(
                ExtractedPart(
                    locator=f"sheet-{idx + 1}",
                    title=name,
                    markdown=_rows_to_gfm_table(rows, truncated=capped),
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
        return [ExtractedPart(locator="body", title=filename, markdown=_cap_text(_decode_text(data)))]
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
    part_name = f"document{suffix}"
    digest = hashlib.sha256(data).hexdigest()
    header_bytes = json.dumps(
        {
            "request": {"kind": "preview", "identifier": None, "parts": [part_name]},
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
                        markdown=_cap_text(txt),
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


def _looks_like_data_row(row: list[str]) -> bool:
    """Return True if any non-empty cell looks like a date or numeric value."""
    return any(
        _DATE_LIKE_CELL_RE.match(c) or _LEADING_DIGIT_RE.match(c) or _NUMERIC_CELL_RE.match(c)
        for c in row
        if c
    )


def _normalize_table_block(
    rows: list[list[str]],
    *,
    title: str | None = None,
) -> dict[str, Any]:
    """Normalize a single table chunk into header, data rows, subtotal rows, and trailing footnotes."""
    widths = [sum(1 for c in r if c.strip()) for r in rows]
    max_w = max(widths, default=0)
    threshold = max(2, int(max_w * 0.6)) if max_w > 1 else 1
    hdr_idx = 0
    for idx, w in enumerate(widths):
        first_non_empty = next((c.strip() for c in rows[idx] if c.strip()), "")
        if first_non_empty.startswith("#") and idx + 1 < len(rows):
            continue
        if w >= threshold:
            hdr_idx = idx
            break
    in_preamble = [" · ".join(c.strip() for c in r if c.strip()) for r in rows[:hdr_idx]]
    in_preamble = [p for p in in_preamble if p]
    header = rows[hdr_idx]
    body = list(rows[hdr_idx + 1 :])

    footnotes: list[str] = []
    # Strip trailing summary/footer rows whose raw column count drops sharply (e.g. closing-balance footers),
    # never triggering on sparse full-width rows (e.g. wide sparse custodian exports).
    while body and len(header) >= 6:
        last = body[-1]
        if len(last) < len(header) * 0.6 and last and last[0].strip():
            line = " · ".join(c.strip() for c in last if c.strip())
            if line:
                footnotes.insert(0, line)
            body.pop()
        else:
            break

    # Strip trailing leading-empty-cell subtotal rows (e.g. summary/holdings total rows).
    totals: list[list[str]] = []
    while body and len(header) >= 3:
        last = body[-1]
        if last and not last[0].strip() and any(c.strip() for c in last[1:]):
            totals.insert(0, last)
            body.pop()
        else:
            break

    width = max(
        len(header),
        max((len(r) for r in body), default=0),
        max((len(r) for r in totals), default=0),
    )
    norm_headers = [header[i].strip() if i < len(header) and header[i].strip() else f"Col {i + 1}" for i in range(width)]
    norm_rows = [[r[i] if i < len(r) else "" for i in range(width)] for r in body]
    norm_totals = [[r[i] if i < len(r) else "" for i in range(width)] for r in totals]
    numeric_cols = _detect_numeric_columns(norm_headers, norm_rows or norm_totals)
    return {
        "type": "table",
        "title": title,
        "preamble": in_preamble,
        "headers": norm_headers,
        "numeric_cols": numeric_cols,
        "rows": norm_rows,
        "totals": norm_totals,
        "footnotes": footnotes,
    }


def _parse_sheet_sections(raw_rows: list[list[str]]) -> tuple[list[str], list[dict[str, Any]]]:
    """Split a raw sheet (preserving blank rows) into top preamble lines and typed sections."""
    chunks: list[list[list[str]]] = []
    cur: list[list[str]] = []
    for r in raw_rows:
        if any(c.strip() for c in r):
            cur.append(r)
        elif cur:
            chunks.append(cur)
            cur = []
    if cur:
        chunks.append(cur)

    if not chunks:
        return [], []

    # Merge consecutive blank-separated chunks that belong to the same table (same raw width, starts with data).
    merged: list[list[list[str]]] = []
    for ch in chunks:
        if merged:
            prev = merged[-1]
            prev_w = len(prev[-1])
            if prev_w >= 2 and len(ch[0]) == prev_w and _looks_like_data_row(ch[0]):
                merged[-1] = prev + ch
                continue
        merged.append(ch)

    # Coalesce leading 1-cell banner chunks into the sheet preamble (e.g. statement header banners).
    preamble: list[str] = []
    idx = 0
    while idx < len(merged):
        ch = merged[idx]
        if all(sum(1 for c in r if c.strip()) == 1 for r in ch):
            preamble.extend(next(c.strip() for c in r if c.strip()) for r in ch)
            idx += 1
        else:
            break
    rest = merged[idx:]

    sections: list[dict[str, Any]] = []
    for ch_idx, ch in enumerate(rest):
        title: str | None = None
        rows = ch
        if len(rows) >= 2:
            ne0 = [c.strip() for c in rows[0] if c.strip()]
            ne1 = [c.strip() for c in rows[1] if c.strip()]
            if len(ne0) == 1 and len(ne1) >= 2:
                title = ne0[0]
                rows = rows[1:]

        widths = [sum(1 for c in r if c.strip()) for r in rows]
        max_w = max(widths, default=0)

        if len(rows) == 1:
            ne_cells = [c.strip() for c in rows[0] if c.strip()]
            if max_w == 1:
                sections.append({"type": "notes", "title": title, "lines": ne_cells})
                continue
            has_following = ch_idx + 1 < len(rest)
            if has_following and not _looks_like_data_row(rows[0]):
                # Empty repeated-header-only chunk before another section (e.g. multi-vault exports).
                continue
            if sections:
                sections.append({"type": "notes", "title": title, "lines": [" · ".join(ne_cells)]})
                continue
            # Standalone 1-row header-only sheet (e.g. empty-day custodian export): keep as 0-row table.
            sections.append(_normalize_table_block(rows, title=title))
            continue

        if max_w == 1:
            lines = [next(c.strip() for c in r if c.strip()) for r in rows]
            if title is None and len(lines) >= 2 and len(lines[0]) <= 48 and not lines[0].endswith("."):
                title = lines[0]
                lines = lines[1:]
            sections.append({"type": "notes", "title": title, "lines": lines})
            continue

        if max_w == 2 and all(w == 2 for w in widths):
            pairs = [[c.strip() for c in r if c.strip()] for r in rows]
            avg_def = sum(len(p[1]) for p in pairs) / len(pairs)
            if avg_def > 45:
                sections.append({
                    "type": "glossary",
                    "title": title,
                    "items": [{"term": p[0], "definition": p[1]} for p in pairs],
                })
                continue

        if (
            len(rest) >= 2
            and len(rows) == 2
            and 2 <= widths[0] <= 5
            and widths[0] == widths[1]
            and not _looks_like_data_row(rows[0])
        ):
            labels = [c.strip() for c in rows[0] if c.strip()]
            values = [c.strip() for c in rows[1] if c.strip()]
            sections.append({
                "type": "summary",
                "title": title,
                "items": [{"label": lbl, "value": val} for lbl, val in zip(labels, values, strict=True)],
            })
            continue

        sections.append(_normalize_table_block(rows, title=title))

    return preamble, sections


def _split_table_preamble(rows: list[list[str]]) -> tuple[list[str], list[str], list[list[str]]]:
    """Separate top metadata/banner rows from the real header row and data rows."""
    non_empty = [r for r in rows if any(c.strip() for c in r)]
    if not non_empty:
        return [], [], []
    if len(non_empty) == 1:
        return [], non_empty[0], []
    sample = non_empty[:20]
    widths = [sum(1 for c in r if c.strip()) for r in sample]
    max_w = max(widths, default=0)
    if max_w <= 1:
        return [], non_empty[0], non_empty[1:]
    threshold = max(2, int(max_w * 0.6))
    header_idx = 0
    for idx, w in enumerate(widths):
        first_non_empty = next((c.strip() for c in sample[idx] if c.strip()), "")
        if first_non_empty.startswith("#") and idx + 1 < len(sample):
            continue
        if w >= threshold:
            header_idx = idx
            break
    preamble = [" · ".join(c.strip() for c in r if c.strip()) for r in non_empty[:header_idx]]
    preamble = [p for p in preamble if p]
    header = non_empty[header_idx]
    data_rows = non_empty[header_idx + 1 :]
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
            rows.append([cell.strip() for cell in row[:MAX_COLS]])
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
        balances = _dedup_synci_balances(raw_accounts, raw_balances)[:50]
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
    section: int | None = None,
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
    parsed_sheets: list[tuple[str, list[str], list[dict[str, Any]]]] = []
    for name, raw_rows in sheets:
        preamble, sections = _parse_sheet_sections(raw_rows)
        parsed_sheets.append((name, preamble, sections))
        table_secs = [s for s in sections if s["type"] == "table"]
        total_sheet_rows = sum(len(t["rows"]) for t in table_secs)
        max_cols = max((len(t["headers"]) for t in table_secs), default=0)
        sheet_summaries.append({"name": name, "row_count": total_sheet_rows, "col_count": max_cols})

    active_idx = max(0, min(int(sheet), len(parsed_sheets) - 1))
    active_name, sheet_preamble, sections = parsed_sheets[active_idx]
    table_secs = [s for s in sections if s["type"] == "table"]
    has_structured_extras = any(s["type"] in ("summary", "glossary") for s in sections)
    is_multi_section = len(table_secs) >= 2 or (has_structured_extras and bool(sections))

    if section is not None:
        sec_idx = max(0, min(int(section), len(sections) - 1)) if sections else 0
        target = sections[sec_idx] if sections else None
        if target is None or target["type"] != "table":
            return {
                "kind": "table_section",
                "active_sheet": active_idx,
                "section": sec_idx,
                "rows": [],
                "offset": safe_offset,
                "limit": safe_limit,
                "total_rows": 0,
                "has_more": False,
            }
        all_rows = target["rows"]
        page_rows = all_rows[safe_offset : safe_offset + safe_limit]
        return {
            "kind": "table_section",
            "active_sheet": active_idx,
            "section": sec_idx,
            "rows": page_rows,
            "offset": safe_offset,
            "limit": safe_limit,
            "total_rows": len(all_rows),
            "has_more": (safe_offset + len(page_rows)) < len(all_rows),
        }

    if not is_multi_section:
        primary = table_secs[0] if table_secs else None
        extra_notes: list[str] = []
        for s in sections:
            if s["type"] == "notes":
                if s.get("title"):
                    extra_notes.append(str(s["title"]))
                extra_notes.extend(s["lines"])
        if primary is None:
            return {
                "kind": "table",
                "filename": filename,
                "sheets": sheet_summaries,
                "active_sheet": active_idx,
                "sheet_name": active_name,
                "preamble": sheet_preamble,
                "headers": [],
                "numeric_cols": [],
                "rows": [],
                "totals": [],
                "footnotes": extra_notes,
                "offset": safe_offset,
                "limit": safe_limit,
                "total_rows": 0,
                "has_more": False,
            }
        title_prefix = [str(primary["title"])] if primary.get("title") else []
        combined_preamble = [*sheet_preamble, *title_prefix, *primary["preamble"]]
        combined_footnotes = [*primary["footnotes"], *extra_notes]
        body_rows = primary["rows"]
        total_rows = len(body_rows)
        page_rows = body_rows[safe_offset : safe_offset + safe_limit]
        return {
            "kind": "table",
            "filename": filename,
            "sheets": sheet_summaries,
            "active_sheet": active_idx,
            "sheet_name": active_name,
            "preamble": combined_preamble,
            "headers": primary["headers"],
            "numeric_cols": primary["numeric_cols"],
            "rows": page_rows,
            "totals": primary["totals"],
            "footnotes": combined_footnotes,
            "offset": safe_offset,
            "limit": safe_limit,
            "total_rows": total_rows,
            "has_more": (safe_offset + len(page_rows)) < total_rows,
        }

    # Multi-section report: serialize typed sections (each table paginated to safe_limit)
    # while keeping top-level fields populated from the primary (largest) table for compatibility.
    serialized_sections: list[dict[str, Any]] = []
    for sec_idx, s in enumerate(sections):
        if s["type"] == "table":
            all_rows = s["rows"]
            page = all_rows[:safe_limit]
            serialized_sections.append({
                "type": "table",
                "index": sec_idx,
                "title": s["title"],
                "preamble": s["preamble"],
                "headers": s["headers"],
                "numeric_cols": s["numeric_cols"],
                "rows": page,
                "totals": s["totals"],
                "footnotes": s["footnotes"],
                "offset": 0,
                "limit": safe_limit,
                "total_rows": len(all_rows),
                "has_more": len(page) < len(all_rows),
            })
        else:
            serialized_sections.append({"index": sec_idx, **s})

    primary_table = max(table_secs, key=lambda t: (len(t["rows"]), len(t["headers"]))) if table_secs else None
    top_headers = primary_table["headers"] if primary_table else []
    top_numeric = primary_table["numeric_cols"] if primary_table else []
    top_body = primary_table["rows"] if primary_table else []
    top_page = top_body[safe_offset : safe_offset + safe_limit]
    return {
        "kind": "table",
        "filename": filename,
        "sheets": sheet_summaries,
        "active_sheet": active_idx,
        "sheet_name": active_name,
        "preamble": sheet_preamble,
        "headers": top_headers,
        "numeric_cols": top_numeric,
        "rows": top_page,
        "totals": primary_table["totals"] if primary_table else [],
        "footnotes": primary_table["footnotes"] if primary_table else [],
        "sections": serialized_sections,
        "offset": safe_offset,
        "limit": safe_limit,
        "total_rows": len(top_body),
        "has_more": (safe_offset + len(top_page)) < len(top_body),
    }


def compute_structural_equivalence_hash(
    data: bytes,
    *,
    filename: str = "",
    mime: str = "",
) -> str | None:
    """Compute a narrow structural content hash for in-slot deduplication, or None (fail open).

    Supports:
    - PDFs: hashes page count + decompressed non-empty page content streams via `pypdf`.
      Returns None (fails open) for encrypted, unparseable, or empty-stream/scanned PDFs.
    - HTML-wrapped tables (e.g. HTML-as-XLS portal exports): hashes `<tr>` cell text tuples
      via `lxml.html`, ignoring volatile script/CSRF tokens outside table cells.
    """
    if not data:
        return None
    suffix = Path(filename).suffix.lower() if filename else ""
    mime_l = (mime or "").split(";")[0].strip().lower()

    is_pdf = data.startswith(b"%PDF-") or suffix == ".pdf" or mime_l == "application/pdf"
    if is_pdf:
        try:
            reader = PdfReader(io.BytesIO(data), strict=False)
            if reader.is_encrypted:
                return None
            pages = reader.pages
            if not pages:
                return None
            h = hashlib.sha256()
            h.update(f"pdf:pages={len(pages)}\n".encode("ascii"))
            non_empty_streams = 0
            for idx, page in enumerate(pages):
                contents = page.get_contents()
                stream_bytes = contents.get_data() if contents is not None else b""
                if not isinstance(stream_bytes, bytes):
                    return None
                if stream_bytes.strip():
                    non_empty_streams += 1
                h.update(f"p{idx}:{len(stream_bytes)}:".encode("ascii"))
                h.update(stream_bytes)
            if non_empty_streams == 0:
                return None
            return h.hexdigest()
        except Exception:
            return None

    head_lower = data[:8192].lower()
    if b"<html" in head_lower or b"<table" in head_lower:
        try:
            root = lxml_html.fromstring(data)
            tr_nodes = root.xpath("//tr")
            if not tr_nodes:
                return None
            rows: list[list[str]] = []
            has_text = False
            for tr in tr_nodes:
                cells = [
                    " ".join(cell.itertext()).strip()
                    for cell in tr.xpath("./th|./td")
                ]
                if any(cells):
                    has_text = True
                rows.append(cells)
            if not has_text:
                return None
            payload = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return hashlib.sha256(b"html-table:" + payload).hexdigest()
        except Exception:
            return None

    return None
