"""Read-only IBKR Flex export consumer (shared flock on portfolio-producer's input.lock)."""

from __future__ import annotations

import calendar
import fcntl
import hashlib
import logging
import re
import xml.etree.ElementTree as stdlib_et
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Any

import defusedxml.ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.policy import parse_period_range
from accounts_library.sources.base import IngestBatch, IngestItem

if TYPE_CHECKING:
    from accounts_library.catalog import AccountsCatalog

log = logging.getLogger("accounts_library.sources.portfolio_flex")

_DATE_ONLY_TOKEN_RE = re.compile(r"^\d{4}(?:[-_]?\d{2}(?:[-_]?\d{2})?)?$")
_HEADER_ATTR_RE = {
    "query_name": re.compile(r"<FlexQueryResponse\b[^>]*\bqueryName=['\"]([^'\"]+)['\"]"),
    "account_id": re.compile(r"<FlexStatement\b[^>]*\baccountId=['\"]([^'\"]+)['\"]"),
    "from_date": re.compile(r"<FlexStatement\b[^>]*\bfromDate=['\"]([^'\"]+)['\"]"),
    "to_date": re.compile(r"<FlexStatement\b[^>]*\btoDate=['\"]([^'\"]+)['\"]"),
    "period": re.compile(r"<FlexStatement\b[^>]*\bperiod=['\"]([^'\"]*)['\"]"),
    "when_generated": re.compile(r"<FlexStatement\b[^>]*\bwhenGenerated=['\"]([^'\"]+)['\"]"),
}


def classify_flex_window(
    from_date: str | None,
    to_date: str | None,
    stmt_period: str | None = None,
) -> tuple[str, str]:
    """Derive ``(slot_slug, display_label)`` for an IBKR Flex statement window.

    When ``stmt_period`` is explicitly set in the XML, preserve it as both the
    slot token and display label. Otherwise derive from ISO ``(from_date, to_date)``:
    MTD and full-month share ``slot_slug='monthly'`` so a month-end export cleanly
    supersedes earlier MTD snapshots in the same month.
    """
    explicit = (stmt_period or "").strip()
    if explicit:
        return explicit, explicit
    fd = _parse_flex_date(from_date)
    td = _parse_flex_date(to_date)
    if not fd or not td:
        return "", ""
    if fd == td:
        return "daily", "Daily"
    if fd.endswith("-01-01") and fd[:4] == td[:4] and td[5:7] != "01":
        return "ytd", "YTD"
    if fd.endswith("-01") and fd[:7] == td[:7]:
        try:
            year, month, day = (int(part) for part in td.split("-"))
            last_day = calendar.monthrange(year, month)[1]
            if day == last_day:
                return "monthly", "Monthly"
        except ValueError:
            pass
        return "monthly", "MTD"
    return "range", "Period"


def format_flex_title(
    from_date: str | None,
    to_date: str | None,
    *,
    stmt_period: str | None = None,
    filename: str = "",
) -> str:
    """Build a concise, human-readable document title for an IBKR Flex XML export."""
    fd = _parse_flex_date(from_date)
    td = _parse_flex_date(to_date)
    _slot, label = classify_flex_window(fd, td, stmt_period)
    if label:
        return f"IBKR Flex {label}"
    return Path(filename).stem or filename or "IBKR Flex"


def parse_flex_header_bytes(head: bytes) -> dict[str, str | None]:
    """Fast, bounded header-only parser for IBKR Flex XML (safe for large archives)."""
    text = head[:4096].decode("utf-8", errors="ignore")
    out: dict[str, str | None] = {
        "account_id": None,
        "from_date": None,
        "to_date": None,
        "query_name": None,
        "period": None,
        "when_generated": None,
    }
    for key, pat in _HEADER_ATTR_RE.items():
        m = pat.search(text)
        if not m:
            continue
        val = m.group(1).strip()
        if not val:
            continue
        if key in ("from_date", "to_date"):
            out[key] = _parse_flex_date(val)
        else:
            out[key] = val
    return out


def _parse_flex_date(raw: str | None) -> str | None:
    """Normalize IBKR Flex date (YYYYMMDD or YYYY-MM-DD) to canonical ISO YYYY-MM-DD."""
    text = (raw or "").strip()
    if not text:
        return None
    if len(text) == 8 and text.isdigit():
        iso = f"{text[:4]}-{text[4:6]}-{text[6:8]}"
    elif len(text) == 10 and text[4:5] == "-" and text[7:8] == "-":
        iso = text
    else:
        return None
    try:
        return date.fromisoformat(iso).isoformat()
    except ValueError:
        return None


def canonical_flex_xml_sha256(data: bytes) -> str:
    """Compute SHA-256 over C14N canonicalized Flex XML with volatile `whenGenerated` stripped.

    Rejects unsafe XML via ``defusedxml`` (raises ``ValueError``). Falls back to raw byte
    SHA-256 only if the payload is not well-formed XML.
    """
    try:
        root = DefusedET.fromstring(data)
    except DefusedXmlException as exc:
        raise ValueError(f"Unsafe IBKR Flex XML rejected: {exc}") from exc
    except Exception:
        return hashlib.sha256(data).hexdigest()

    for elem in root.iter():
        if "whenGenerated" in elem.attrib:
            del elem.attrib["whenGenerated"]
    try:
        serialized = DefusedET.tostring(root, encoding="unicode")
        canonical = stdlib_et.canonicalize(serialized)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except Exception:
        return hashlib.sha256(data).hexdigest()


def _parse_flex_full_metadata(data: bytes) -> dict[str, str | None]:
    """Safely parse `<FlexQueryResponse>` / `<FlexStatement>` metadata from IBKR Flex XML.

    Uses ``defusedxml`` to reject DTDs, external entities, and XML entity expansion attacks.
    Returns ``{"account_id", "from_date", "to_date", "query_name", "period", "when_generated"}``.
    """
    empty: dict[str, str | None] = {
        "account_id": None,
        "from_date": None,
        "to_date": None,
        "query_name": None,
        "period": None,
        "when_generated": None,
    }
    try:
        root = DefusedET.fromstring(data)
    except DefusedXmlException as exc:
        raise ValueError(f"Unsafe IBKR Flex XML rejected: {exc}") from exc
    except Exception:
        return empty

    statements: list[Any] = []
    query_name: str | None = None
    when_generated_vals: list[str] = []
    root_tag = root.tag.rsplit("}", 1)[-1] if isinstance(root.tag, str) else ""
    if root_tag == "FlexQueryResponse":
        qn = str(root.attrib.get("queryName") or "").strip()
        if qn:
            query_name = qn
        wg = str(root.attrib.get("whenGenerated") or "").strip()
        if wg:
            when_generated_vals.append(wg)
    if root_tag == "FlexStatement":
        statements.append(root)
    else:
        for elem in root.iter():
            tag = elem.tag.rsplit("}", 1)[-1] if isinstance(elem.tag, str) else ""
            if tag == "FlexQueryResponse" and query_name is None:
                qn = str(elem.attrib.get("queryName") or "").strip()
                if qn:
                    query_name = qn
            elif tag == "FlexStatement":
                statements.append(elem)

    if not statements:
        return {
            **empty,
            "query_name": query_name,
            "when_generated": max(when_generated_vals) if when_generated_vals else None,
        }

    account_id: str | None = None
    period: str | None = None
    from_dates: list[str] = []
    to_dates: list[str] = []
    for stmt in statements:
        acct = str(stmt.attrib.get("accountId") or "").strip()
        if acct and account_id is None:
            account_id = acct
        per = str(stmt.attrib.get("period") or "").strip()
        if per and period is None:
            period = per
        wg = str(stmt.attrib.get("whenGenerated") or "").strip()
        if wg:
            when_generated_vals.append(wg)
        fd = _parse_flex_date(stmt.attrib.get("fromDate"))
        td = _parse_flex_date(stmt.attrib.get("toDate"))
        if fd:
            from_dates.append(fd)
        if td:
            to_dates.append(td)

    return {
        "account_id": account_id,
        "from_date": min(from_dates) if from_dates else None,
        "to_date": max(to_dates) if to_dates else None,
        "query_name": query_name,
        "period": period,
        "when_generated": max(when_generated_vals) if when_generated_vals else None,
    }


def parse_flex_statement_metadata(data: bytes) -> dict[str, str | None]:
    """Safely parse `<FlexStatement accountId="..." fromDate="..." toDate="...">` from IBKR Flex XML.

    Uses ``defusedxml`` to reject DTDs, external entities, and XML entity expansion attacks.
    Returns ``{"account_id": ..., "from_date": ..., "to_date": ...}``.
    """
    full = _parse_flex_full_metadata(data)
    return {
        "account_id": full["account_id"],
        "from_date": full["from_date"],
        "to_date": full["to_date"],
    }


class PortfolioFlexExportSource:
    """Read-only consumer of an IBKR Flex XML export directory.

    Acquires a shared ``LOCK_SH`` on ``<export_root>/input.lock`` strictly around the read
    phase and releases it before returning ``IngestBatch`` — never nested with
    ``accounts-library``'s own export lock. Refuses symlinks.
    """

    name: str = "portfolio_flex_export"
    ledger_id: str = DEFAULT_LEDGER_ID
    channel: str = "portfolio_flex_export"
    allowed_scopes: frozenset[str] = frozenset({"ledger", "private"})

    def __init__(
        self,
        export_root: Path | str,
        *,
        lock_filename: str = "input.lock",
        ledger_id: str = DEFAULT_LEDGER_ID,
        vault_prefix: str = "ibkr-flex",
        default_account_id: str = "ibkr",
        account_map: dict[str, str] | None = None,
        owner_scope: str = "ledger",
        catalog: AccountsCatalog | None = None,
        name: str | None = None,
    ) -> None:
        self.export_root = Path(export_root)
        self.lock_filename = lock_filename
        self.ledger_id = ledger_id.strip().lower()
        self.vault_prefix = vault_prefix.rstrip("/")
        self.default_account_id = (default_account_id or "ibkr").strip()
        self.account_map: dict[str, str] = {
            str(k).strip(): str(v).strip()
            for k, v in (account_map or {}).items()
            if str(k).strip() and str(v).strip()
        }
        self._account_map_lower: dict[str, str] = {
            k.lower(): v for k, v in self.account_map.items()
        }
        self.owner_scope = (owner_scope or "ledger").strip().lower()
        self.catalog = catalog
        if name:
            self.name = name.strip()

    def _read_snapshot_files(self) -> list[tuple[str, str, bytes]]:
        if not self.export_root.is_dir() or self.export_root.is_symlink():
            return []
        lock_path = self.export_root / self.lock_filename
        if lock_path.is_symlink():
            raise PermissionError(f"Symlink refused at portfolio Flex lock path: {lock_path}")

        def _scan() -> list[tuple[str, str, bytes]]:
            # Support optional CURRENT pointer file (generation directory) or direct XML files.
            scan_root = self.export_root
            current_file = self.export_root / "CURRENT"
            if current_file.is_symlink():
                raise PermissionError(f"Symlink refused at portfolio Flex CURRENT pointer: {current_file}")
            if current_file.exists():
                if not current_file.is_file():
                    raise FileNotFoundError(f"Invalid portfolio Flex CURRENT pointer: {current_file}")
                gen = current_file.read_text(encoding="utf-8").strip()
                if not gen or "/" in gen or "\\" in gen or ".." in gen:
                    raise ValueError(f"Invalid portfolio Flex CURRENT generation: {gen!r}")
                candidate = self.export_root / "snapshots" / gen
                if candidate.is_symlink():
                    raise PermissionError(f"Symlink refused at portfolio Flex snapshot: {candidate}")
                if not candidate.is_dir():
                    raise FileNotFoundError(f"Dangling portfolio Flex CURRENT snapshot: {candidate}")
                scan_root = candidate

            results: list[tuple[str, str, bytes]] = []
            for path in sorted(scan_root.rglob("*.xml")):
                if not path.is_file() or path.is_symlink():
                    continue
                rel = path.relative_to(scan_root)
                if any(part.startswith(".") for part in rel.parts):
                    continue
                results.append((rel.as_posix(), path.name, path.read_bytes()))
            return results

        if lock_path.is_file():
            with lock_path.open("rb") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_SH)
                try:
                    return _scan()
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        return _scan()

    def _resolve_target_account(
        self,
        *,
        flex_account_id: str | None,
        rel_path: str,
        filename: str,
    ) -> tuple[str, str]:
        """Resolve `(account_id, owner_scope)` from `account_map`, optional catalog rules, or `default_account_id`."""
        if flex_account_id:
            mapped = self.account_map.get(flex_account_id) or self._account_map_lower.get(flex_account_id.lower())
            if mapped:
                return mapped, self.owner_scope
        if self.catalog is not None:
            resolved = self.catalog.resolve_for_ingest(
                rel_path=f"{self.vault_prefix}/{rel_path}" if self.vault_prefix else rel_path,
                filename=filename,
                provider="ibkr",
                rel=flex_account_id or "",
                channel=self.channel,
                ledger_id=self.ledger_id,
            )
            if resolved.get("status") == "matched" and resolved.get("account_id"):
                return str(resolved["account_id"]), str(resolved.get("owner_scope") or self.owner_scope)
        return self.default_account_id, self.owner_scope

    def pull(self, checkpoint: dict[str, Any]) -> IngestBatch:
        seen_shas: dict[str, str] = dict(checkpoint.get("seen_shas") or {})
        items: list[IngestItem] = []
        skipped: list[dict[str, Any]] = []

        # Read all bytes under LOCK_SH and release lock BEFORE returning IngestBatch.
        raw_files = self._read_snapshot_files()
        parsed_entries: list[tuple[str, str, str, str, str, bytes, dict[str, str | None], str, str]] = []
        for rel_path, filename, data in raw_files:
            meta = _parse_flex_full_metadata(data)
            p_start = meta["from_date"]
            p_end = meta["to_date"]
            if p_end is None:
                fn_start, fn_end = parse_period_range(filename)
                if fn_end is None:
                    fn_start, fn_end = parse_period_range(rel_path)
                p_start = p_start or fn_start
                p_end = fn_end
            raw_sha = hashlib.sha256(data).hexdigest()
            canon_sha = canonical_flex_xml_sha256(data)
            parsed_entries.append(
                (
                    p_start or "",
                    p_end or "",
                    meta["when_generated"] or "",
                    rel_path,
                    filename,
                    data,
                    {**meta, "from_date": p_start, "to_date": p_end},
                    raw_sha,
                    canon_sha,
                )
            )

        # Sort snapshot files chronologically by (from_date, to_date, when_generated, rel_path).
        parsed_entries.sort(key=lambda entry: (entry[0], entry[1], entry[2], entry[3]))

        for _sort_ps, _sort_pe, _sort_wg, rel_path, filename, data, meta, raw_sha, canon_sha in parsed_entries:
            prev_sha = seen_shas.get(rel_path)
            if prev_sha in (canon_sha, raw_sha):
                seen_shas[rel_path] = canon_sha
                skipped.append({"rel_path": rel_path, "reason": "unchanged_sha256"})
                continue

            flex_acct = meta["account_id"]
            p_start = meta["from_date"]
            p_end = meta["to_date"]
            query_name = meta["query_name"]
            stmt_period = meta["period"]

            target_account_id, target_scope = self._resolve_target_account(
                flex_account_id=flex_acct,
                rel_path=rel_path,
                filename=filename,
            )
            prov: dict[str, Any] = {
                "source": self.name,
                "rel_path": rel_path,
                "content_addressed": False,
            }
            if flex_acct:
                prov["ibkr_account_id"] = flex_acct
                prov["rel"] = flex_acct

            slot_window, display_window = classify_flex_window(p_start, p_end, stmt_period)
            if display_window:
                prov["flex_window"] = display_window.lower()

            artifact_parts: list[str] = []
            if query_name:
                artifact_parts.append(query_name)
            if stmt_period:
                artifact_parts.append(stmt_period)
            elif slot_window:
                artifact_parts.append(slot_window)
            if not artifact_parts:
                rel_parts = Path(rel_path).parts
                if len(rel_parts) > 1 and not _DATE_ONLY_TOKEN_RE.fullmatch(rel_parts[0]):
                    artifact_parts.append(rel_parts[0])
            if artifact_parts:
                prov["artifact_id"] = ":".join(artifact_parts)

            legacy_path = f"{self.vault_prefix}/{rel_path}" if self.vault_prefix else rel_path
            doc_title = format_flex_title(
                p_start,
                p_end,
                stmt_period=stmt_period,
                filename=filename,
            )
            items.append(
                IngestItem(
                    data=data,
                    filename=filename,
                    account_id=target_account_id,
                    owner_scope=target_scope,
                    provider="ibkr",
                    channel=self.channel,
                    ledger_id=self.ledger_id,
                    artifact_family="broker_report",
                    title=doc_title,
                    period_start=p_start,
                    period_end=p_end,
                    period_label=(p_end or "")[:7],
                    accounting_role="bind",
                    legacy_vault_path=legacy_path,
                    provenance=prov,
                    mime="application/xml",
                    allowed_consumers=None,
                )
            )
            seen_shas[rel_path] = canon_sha

        return IngestBatch(
            items=tuple(items),
            next_checkpoint={"seen_shas": seen_shas},
            skipped=tuple(skipped),
        )
