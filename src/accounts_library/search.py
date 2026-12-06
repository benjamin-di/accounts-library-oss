"""FTS5 query building, normalized-number extraction, and redline diff helpers."""

from __future__ import annotations

import difflib
import re
from typing import Any

_COMMA_NUMBER_RE = re.compile(r"(?<!\d)\d{1,3}(?:[,.]\d{3})+(?:[.,]\d+)?(?!\d)")
_QUOTED_OR_WORD_RE = re.compile(r'"([^"]+)"|(\S+)')
_FORMATTED_NUM_TOKEN_RE = re.compile(r"^[($€£¥]*(\d{1,3}(?:,\d{3})+(?:\.\d+)?)[)%]*$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def extract_normalized_numbers(text: str) -> str:
    """Return space-separated normalized tokens for formatted numbers in `text`.

    Example: "Balance EUR 12,500.50" -> "12500.50 12500".
    Also handles European thousands separators like "12.500,50" -> "12500.50 12500".
    """
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _COMMA_NUMBER_RE.finditer(text):
        raw = match.group(0)
        if "," in raw and "." in raw:
            if raw.rfind(",") > raw.rfind("."):
                # European format: 12.500,50
                normalized = raw.replace(".", "").replace(",", ".")
            else:
                # Anglo format: 12,500.50
                normalized = raw.replace(",", "")
        elif raw.count(",") == 1 and len(raw.split(",")[1]) == 2:
            normalized = raw.replace(",", ".")
        else:
            normalized = raw.replace(",", "").replace(".", "")
        if normalized and normalized not in seen:
            seen.add(normalized)
            tokens.append(normalized)
        if "." in normalized:
            int_part = normalized.split(".", 1)[0]
            if int_part and int_part not in seen:
                seen.add(int_part)
                tokens.append(int_part)
    return " ".join(tokens)


def build_fts_query(raw_query: str) -> str:
    """Convert a user query string into a safe SQLite FTS5 MATCH expression."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw_query or "").strip()
    if not cleaned:
        return ""
    parts: list[str] = []
    for match in _QUOTED_OR_WORD_RE.finditer(cleaned):
        quoted, bare = match.group(1), match.group(2)
        if quoted is not None:
            inner = quoted.replace('"', '""').strip()
            if inner:
                parts.append(f'"{inner}"')
            continue
        if not bare:
            continue
        num_match = _FORMATTED_NUM_TOKEN_RE.match(bare)
        if num_match:
            plain = num_match.group(1).replace(",", "")
            safe_bare = bare.replace('"', '""')
            parts.append(f'("{safe_bare}" OR "{plain}")')
        else:
            safe = bare.replace('"', '""')
            if safe:
                parts.append(f'"{safe}"')
    return " AND ".join(parts)


def compute_section_diff(
    old_text: str,
    new_text: str,
    *,
    changes_only: bool = True,
    context_lines: int = 3,
) -> dict[str, Any]:
    """Compute a line-level redline diff between two document sections."""
    ctx = max(0, int(context_lines))
    old_lines = (old_text or "").splitlines()
    new_lines = (new_text or "").splitlines()
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    hunks: list[dict[str, Any]] = []
    added = 0
    removed = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            lines = old_lines[i1:i2]
            leading = ctx if hunks else 0
            if changes_only and len(lines) > leading + ctx:
                if leading:
                    hunks.append({"type": "equal", "lines": lines[:leading]})
                hunks.append({"type": "collapsed", "count": len(lines) - leading - ctx})
                if ctx > 0:
                    hunks.append({"type": "equal", "lines": lines[-ctx:]})
            else:
                hunks.append({"type": "equal", "lines": lines})
        elif tag == "insert":
            added += j2 - j1
            hunks.append({"type": "added", "lines": new_lines[j1:j2]})
        elif tag == "delete":
            removed += i2 - i1
            hunks.append({"type": "removed", "lines": old_lines[i1:i2]})
        elif tag == "replace":
            removed += i2 - i1
            added += j2 - j1
            hunks.append({"type": "removed", "lines": old_lines[i1:i2]})
            hunks.append({"type": "added", "lines": new_lines[j1:j2]})
    return {
        "added_lines": added,
        "removed_lines": removed,
        "hunks": hunks,
    }
