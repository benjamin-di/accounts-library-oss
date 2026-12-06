"""Read-only IBKR Flex export consumer (shared flock on portfolio-producer's input.lock)."""

from __future__ import annotations

import fcntl
import hashlib
import logging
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


def parse_flex_statement_metadata(data: bytes) -> dict[str, str | None]:
    """Safely parse `<FlexStatement accountId="..." fromDate="..." toDate="...">` from IBKR Flex XML.

    Uses ``defusedxml`` to reject DTDs, external entities, and XML entity expansion attacks.
    Returns ``{"account_id": ..., "from_date": ..., "to_date": ...}``.
    """
    try:
        root = DefusedET.fromstring(data)
    except DefusedXmlException as exc:
        raise ValueError(f"Unsafe IBKR Flex XML rejected: {exc}") from exc
    except Exception:
        return {"account_id": None, "from_date": None, "to_date": None}

    statements: list[Any] = []
    root_tag = root.tag.rsplit("}", 1)[-1] if isinstance(root.tag, str) else ""
    if root_tag == "FlexStatement":
        statements.append(root)
    else:
        for elem in root.iter():
            tag = elem.tag.rsplit("}", 1)[-1] if isinstance(elem.tag, str) else ""
            if tag == "FlexStatement":
                statements.append(elem)

    if not statements:
        return {"account_id": None, "from_date": None, "to_date": None}

    account_id: str | None = None
    from_dates: list[str] = []
    to_dates: list[str] = []
    for stmt in statements:
        acct = str(stmt.attrib.get("accountId") or "").strip()
        if acct and account_id is None:
            account_id = acct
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
        for rel_path, filename, data in self._read_snapshot_files():
            sha = hashlib.sha256(data).hexdigest()
            if seen_shas.get(rel_path) == sha:
                skipped.append({"rel_path": rel_path, "reason": "unchanged_sha256"})
                continue

            meta = parse_flex_statement_metadata(data)
            flex_acct = meta["account_id"]
            p_start = meta["from_date"]
            p_end = meta["to_date"]
            if p_end is None:
                fn_start, fn_end = parse_period_range(filename)
                if fn_end is None:
                    fn_start, fn_end = parse_period_range(rel_path)
                p_start = p_start or fn_start
                p_end = fn_end

            target_account_id, target_scope = self._resolve_target_account(
                flex_account_id=flex_acct,
                rel_path=rel_path,
                filename=filename,
            )
            prov: dict[str, Any] = {
                "source": self.name,
                "rel_path": rel_path,
            }
            if flex_acct:
                prov["ibkr_account_id"] = flex_acct
                prov["rel"] = flex_acct

            legacy_path = f"{self.vault_prefix}/{rel_path}" if self.vault_prefix else rel_path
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
            seen_shas[rel_path] = sha

        return IngestBatch(
            items=tuple(items),
            next_checkpoint={"seen_shas": seen_shas},
            skipped=tuple(skipped),
        )
