"""Shared decoder parsing and synthetic-PDF utilities."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime
from decimal import Decimal
from typing import Any

_CURRENCY_SIGN_RE = re.compile(r"[€£$¥+]")


def parse_money(raw: str, *, eu: bool = False) -> Decimal:
    """Parse a non-empty signed decimal amount."""
    s = (
        str(raw)
        .strip()
        .replace("\u00a0", "")
        .replace(" ", "")
        .replace("'", "")
        .replace("\u2212", "-")
    )
    s = _CURRENCY_SIGN_RE.sub("", s)
    s = s.replace(".", "").replace(",", ".") if eu else s.replace(",", "")
    return Decimal(s)


def parse_money_opt(raw: Any, *, eu: bool = False) -> Decimal | None:
    """Parse an optional signed decimal amount; returns None on blank or None input."""
    if raw is None or str(raw).strip() == "":
        return None
    return parse_money(str(raw), eu=eu)


def fmt_decimal(value: Decimal) -> str:
    """Format a Decimal without scientific notation."""
    return format(value, "f")


def iso_date(raw: Any, fmt: str | None = None) -> str:
    """Normalize a date string to ISO `YYYY-MM-DD`."""
    if not raw:
        return ""
    val = str(raw).strip().replace("Sept", "Sep")
    if not val:
        return ""
    return datetime.strptime(val, fmt).date().isoformat() if fmt else val[:10]


def iso_dmy(raw: str) -> str:
    """Parse a `DD.MM.YYYY` date string to ISO `YYYY-MM-DD`."""
    val = str(raw).strip()
    if not val:
        return ""
    return datetime.strptime(val, "%d.%m.%Y").date().isoformat()


def decode_head_text(data: bytes, encoding: str = "utf-8-sig", limit: int = 8192) -> str | None:
    """Decode the leading slice of `data` for content detection; None on binary or decode error."""
    head = data[:limit]
    if b"\x00" in head:
        return None
    try:
        return head.decode(encoding)
    except UnicodeDecodeError:
        if len(data) <= limit:
            return None
        return head.decode(encoding, errors="ignore")


def _pdf_escape_cp1252(text: str) -> bytes:
    """Escape a PDF literal string in WinAnsi/cp1252 encoding."""
    raw = text.encode("cp1252", errors="replace")
    out = bytearray()
    for b in raw:
        if b in (ord("\\"), ord("("), ord(")")):
            out.append(ord("\\"))
            out.append(b)
        elif 32 <= b <= 126:
            out.append(b)
        else:
            out.extend(f"\\{b:03o}".encode("ascii"))
    return bytes(out)


def build_synthetic_pdf(
    pages: Sequence[Sequence[str]],
    *,
    positioned: bool = False,
) -> bytes:
    """Build a minimal deterministic multi-page PDF 1.4 with monospace WinAnsi text.

    When `positioned=True`, each line uses an explicit `1 0 0 1 20 y Tm` text matrix
    at 7pt Courier (used by column-layout PDFs under `pdftotext -layout`).
    """
    page_ids: list[int] = []
    page_objs: list[tuple[int, int, bytes]] = []
    next_id = 4
    for lines in pages:
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)
        if positioned:
            parts: list[bytes] = [b"BT\n/F1 7 Tf\n"]
            y = 760
            for line in lines:
                if line:
                    parts.append(
                        f"1 0 0 1 20 {y} Tm (".encode("ascii")
                        + _pdf_escape_cp1252(line)
                        + b") Tj\n"
                    )
                y -= 11
            parts.append(b"ET\n")
            stream = b"".join(parts)
        else:
            parts = [b"BT\n/F1 9 Tf\n36 756 Td\n12 TL\n"]
            for idx, line in enumerate(lines):
                esc = _pdf_escape_cp1252(line)
                if idx == 0:
                    parts.append(b"(" + esc + b") Tj\n")
                else:
                    parts.append(b"T* (" + esc + b") Tj\n")
            parts.append(b"ET")
            stream = b"".join(parts)
        page_objs.append((page_id, content_id, stream))

    media_box = "[0 0 612 792]" if positioned else "[0 0 842 792]"
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii"),
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
    ]
    for pid, cid, stream in page_objs:
        objects.append(
            f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox {media_box} "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {cid} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{cid} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        )

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)
