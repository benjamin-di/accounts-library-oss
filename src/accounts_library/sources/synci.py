"""Synci AccountSource plugin with SynciApiTransport, per-account routing, seeded watermarks, and MAX_QUIET guard.

Shadow mode compares cumulative settled booked transactions (by transaction id and greatest
``updated_at``) between emitted API captures and a read-only ``compare_dir``. Balances and
``booked_ids`` lists are not compared.
"""

from __future__ import annotations

import email.utils
import hashlib
import http.client
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import yaml

from accounts_library.extractors import extract_synci_provenance
from accounts_library.ingest import sanitize_error_text
from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.policy import parse_period_range
from accounts_library.sources.base import IngestBatch, IngestItem
from accounts_library.store import SynciTokenRevokedError

log = logging.getLogger("accounts_library.sources.synci")

SYNCI_API_BASE = "https://api.synci.io/api/v1"
# Cloudflare in front of the Synci API rejects urllib's default User-Agent (error 1010).
SYNCI_USER_AGENT = "accounts-library (read-only)"
SYNCI_CAPTURE_SCHEMA = "synci-capture/1"
SYNCI_WINDOW_DAYS = 45
SYNCI_STATE_VERSION = 2
SYNCI_OVERLAP = timedelta(days=1)
SYNCI_MAX_QUIET = timedelta(days=3)
SYNCI_CAPTURE_LATE = timedelta(hours=36)
SYNCI_SYNC_LATE = timedelta(days=2)
SYNCI_CONSENT_SOON_DAYS = 14
SYNCI_CONSENT_URGENT_DAYS = 3
SYNCI_DEFAULT_MIN_INTERVAL_HOURS = 6.0
SYNCI_SHADOW_SAMPLE_LIMIT = 20
SYNCI_SHADOW_SETTLE = timedelta(hours=48)
SYNCI_SHADOW_RETENTION = timedelta(days=30)
SYNCI_SHADOW_CAPTURE_SLACK = timedelta(days=2)
SYNCI_FINDING_COOLDOWN = timedelta(hours=24)
SYNCI_SEEN_SHAS_RETENTION = timedelta(days=90)
SYNCI_MAX_PAGES = 500
SYNCI_MAX_PAGES_UPPER = 10_000
_CAPTURE_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})_")
_API_CAPTURE_TS_RE = re.compile(r"(?:^|/)(\d{4}-\d{2}-\d{2})_synci-.*-(\d{6})z\.json$")
SYNCI_REDACTED_FIELDS: tuple[str, ...] = ("owner_address",)
# Fields that change with every Synci sync without reflecting financial content changes.
SYNCI_VOLATILE_FIELDS: frozenset[str] = frozenset(
    {
        "health",
        "updated_at",
        "balances_last_synced_at",
        "transactions_last_synced_at",
        "details_last_synced_at",
        "accounts_last_synced_at",
        "transactions_backfill_cursor",
        "integrator_last_changed_at",
        "created_at",
        "status_message",
    }
)


class SynciError(RuntimeError):
    """Raised when the Synci API returns an unrecoverable error or inconsistent pagination."""

    def __init__(self, message: str, *, error_class: str | None = None) -> None:
        super().__init__(message)
        self.error_class = error_class


def _error_class_for_exception(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP_{exc.code}"
    if isinstance(exc, SynciError) and exc.error_class:
        return exc.error_class
    return type(exc).__name__


def _booked(tx: dict[str, Any]) -> bool:
    return tx.get("booked") in (True, 1, "1", "true")


def validate_synci_max_pages(raw: Any, *, source_name: str = "") -> int:
    """Validate per-source `max_pages` as a positive integer up to `SYNCI_MAX_PAGES_UPPER`."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1 or raw > SYNCI_MAX_PAGES_UPPER:
        prefix = f"Synci source {source_name!r} " if source_name else ""
        raise ValueError(
            f"{prefix}'max_pages' must be an integer between 1 and {SYNCI_MAX_PAGES_UPPER}, got {raw!r}."
        )
    return raw


def _parse_api_capture_dt(capture_id: str) -> datetime | None:
    m = _API_CAPTURE_TS_RE.search(capture_id)
    if m:
        try:
            return datetime.strptime(f"{m.group(1)}T{m.group(2)}", "%Y-%m-%dT%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            return None
    basename = capture_id.rsplit("/", 1)[-1]
    m_date = _CAPTURE_DATE_PREFIX_RE.match(basename)
    if m_date:
        try:
            return datetime.fromisoformat(f"{m_date.group(1)}T00:00:00+00:00")
        except ValueError:
            return None
    return None


def _prune_api_seen_shas(entries: dict[str, str], *, cutoff_dt: datetime) -> dict[str, str]:
    pruned: dict[str, str] = {}
    for cap_id, sha in entries.items():
        cap_dt = _parse_api_capture_dt(cap_id)
        if cap_dt is not None and cap_dt >= cutoff_dt:
            pruned[cap_id] = sha
    return pruned


def _api_route_for(
    slug: str,
    conn_id: str,
    routes: dict[str, SynciAccountRoute],
) -> tuple[str, SynciAccountRoute] | None:
    """Resolve the unique Synci route for an API connection by exact case-insensitive slug or conn_id.

    Fails closed (returns None) when zero or more than one distinct route key matches.
    """
    if not routes:
        return None
    slug_norm = (slug or "").strip().lower()
    cid_norm = (conn_id or "").strip().lower()
    if re.fullmatch(r"token-\d+", slug_norm):
        return None
    candidates = {c for c in (slug_norm, cid_norm) if c}
    if not candidates:
        return None
    matches: list[tuple[str, SynciAccountRoute]] = []
    for key, route in routes.items():
        if key.strip().lower() in candidates:
            matches.append((key, route))
    if len(matches) != 1:
        return None
    return matches[0]


def _resolve_connection_owner_scope(
    slug: str,
    routes: dict[str, SynciAccountRoute],
    *,
    conn_id: str = "",
) -> str:
    """Resolve finding owner_scope from configured routes; fail closed to 'private'."""
    matched = _api_route_for(slug, conn_id, routes)
    if matched is None or not matched[1].active:
        return "private"
    return "ledger" if matched[1].owner_scope == "ledger" else "private"


@dataclass(frozen=True)
class SynciAccountRoute:
    account_id: str
    owner_scope: str
    provider: str
    active: bool = True


# Routes are declarative and configured via sources.yaml or AL_SYNCI_ROUTES_PATH.
DEFAULT_SYNCI_ROUTES: dict[str, SynciAccountRoute] = {}


def parse_synci_routes(raw: Any) -> dict[str, SynciAccountRoute]:
    """Parse a mapping of `stream_key -> {account_id, owner_scope, provider, active}` into `SynciAccountRoute`s."""
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("routes") if isinstance(raw.get("routes"), dict) else raw
    routes: dict[str, SynciAccountRoute] = {}
    for key, val in entries.items():
        stream_key = str(key or "").strip()
        if not stream_key or not isinstance(val, dict):
            continue
        account_id = str(val.get("account_id") or "").strip()
        owner_scope = str(val.get("owner_scope") or "ledger").strip().lower()
        provider = str(val.get("provider") or "synci").strip().lower()
        active = bool(val.get("active", True))
        if not account_id:
            raise ValueError(f"Synci route {stream_key!r} is missing account_id")
        routes[stream_key] = SynciAccountRoute(
            account_id=account_id,
            owner_scope=owner_scope,
            provider=provider,
            active=active,
        )
    return routes


def load_synci_routes_file(path: Path | str) -> dict[str, SynciAccountRoute]:
    """Load declarative Synci routes from a YAML or JSON file."""
    p = Path(path)
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    return parse_synci_routes(raw)


@dataclass(frozen=True)
class SynciCapture:
    capture_id: str
    filename: str
    data: bytes
    stream_key: str = ""
    captured_at: str = ""
    content_hash: str = ""
    watermark: str = ""
    file_stat: tuple[int, int] | None = None
    provenance_extra: dict[str, Any] | None = None
    conn_id: str = ""


class SynciTransport(Protocol):
    def fetch_captures(self, *, watermarks: dict[str, str]) -> list[SynciCapture]: ...


def _retry_delay(header: str | None, attempt: int) -> float:
    default = float(2 ** (attempt + 2))
    if not header:
        return default
    try:
        seconds = float(header.strip())
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(header)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            seconds = (dt - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError):
            return default
    return max(0.0, min(seconds, 60.0))


def _dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def synci_connection_slug(conn: dict[str, Any]) -> str:
    """Compute a deterministic stream slug `<bank>-<cc>-<last4>` for a Synci connection."""
    inst = conn.get("institution") or {}
    name = re.sub(r"[^a-z0-9]+", "-", str(inst.get("name") or "bank").lower()).strip("-") or "bank"
    country = re.sub(r"[^a-z0-9]+", "", str(inst.get("country") or "").lower())
    suffix = re.sub(r"[^a-z0-9]+", "", str(conn["id"])[-4:].lower()) or "0000"
    return f"{name}-{country}-{suffix}"


def _strip_volatile(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items() if k not in SYNCI_VOLATILE_FIELDS}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


def synci_content_hash(doc: dict[str, Any]) -> str:
    """Hash a capture's financial content excluding volatile sync timestamps and transaction list."""
    body: dict[str, Any] = {k: doc[k] for k in ("accounts", "balances", "pending", "booked_ids")}
    conn = doc.get("connection") or {}
    body["connection"] = {
        k: conn.get(k) for k in ("id", "status", "consent_expires_at", "enabled")
    }
    return hashlib.sha256(json.dumps(_strip_volatile(body), sort_keys=True).encode("utf-8")).hexdigest()


def synci_new_transactions(doc: dict[str, Any], watermark: str | None) -> list[dict[str, Any]]:
    """Return transactions updated strictly after `watermark` (beyond the overlap window)."""
    txs = doc.get("transactions") or []
    return [t for t in txs if not watermark or (t.get("updated_at") or "") > watermark]


@dataclass(frozen=True)
class SynciPollResult:
    captures: tuple[SynciCapture, ...] = ()
    fetched_docs: tuple[tuple[str, dict[str, Any]], ...] = ()
    findings: tuple[dict[str, Any], ...] = ()
    polled_slugs: tuple[str, ...] = ()
    failed_slugs: tuple[str, ...] = ()
    polled_conn_ids: tuple[str, ...] = ()
    failed_conn_ids: tuple[str, ...] = ()
    failed_tokens: tuple[str, ...] = ()
    polled_raw_slugs: tuple[str, ...] = ()
    failed_raw_slugs: tuple[str, ...] = ()


def evaluate_synci_connection_health(
    slug: str,
    doc: dict[str, Any],
    now: datetime,
    *,
    owner_scope: str = "private",
) -> list[dict[str, Any]]:
    """Evaluate API feed-health findings for one connection using slug and status only."""
    now_utc = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
    findings: list[dict[str, Any]] = []
    conn = doc.get("connection") or {}
    conn_id = str(conn.get("id") or "").strip()
    conn_status = conn.get("status")
    raw_health = conn.get("health")
    health_status = raw_health.get("status") if isinstance(raw_health, dict) else raw_health

    if conn_status not in (None, "CONNECTED") or health_status in ("FAILING", "DEAD"):
        reported_status = str(conn_status or health_status or "unhealthy")
        findings.append(
            {
                "kind": "synci_connection_unhealthy",
                "account_id": f"synci:{slug}",
                "provider": "synci",
                "owner_scope": owner_scope,
                "connection_id": conn_id,
                "connection_slug": slug,
                "stream_key": slug,
                "status": reported_status,
                "connection_status": conn_status,
                "health_status": health_status,
                "reason": f"{slug}: status={conn_status}, health={health_status}",
            }
        )

    accounts = doc.get("accounts") or []
    synced_pairs: list[tuple[datetime, str]] = []
    for acct in accounts:
        if not isinstance(acct, dict) or not acct.get("enabled", True):
            continue
        raw_synced = acct.get("transactions_last_synced_at")
        if not raw_synced:
            continue
        dt_val = _parse_watermark_dt(str(raw_synced))
        if dt_val is not None:
            synced_pairs.append((dt_val, str(raw_synced)))
    if synced_pairs:
        oldest_dt, oldest_raw = min(synced_pairs, key=lambda p: p[0])
        if (now_utc - oldest_dt) > SYNCI_SYNC_LATE:
            days_stale = (now_utc - oldest_dt).days
            findings.append(
                {
                    "kind": "synci_connection_stale",
                    "account_id": f"synci:{slug}",
                    "provider": "synci",
                    "owner_scope": owner_scope,
                    "connection_id": conn_id,
                    "connection_slug": slug,
                    "stream_key": slug,
                    "status": "stale",
                    "synced_at": oldest_raw,
                    "days_since_sync": days_stale,
                    "reason": f"{slug}: last synced {oldest_raw} (> 2 days)",
                }
            )

    exp_raw = conn.get("consent_expires_at")
    if exp_raw:
        exp_dt = _parse_watermark_dt(str(exp_raw))
        if exp_dt is not None:
            days_left = (exp_dt - now_utc).days
            if days_left <= SYNCI_CONSENT_SOON_DAYS:
                consent_status = (
                    "expired"
                    if days_left < 0
                    else "urgent"
                    if days_left <= SYNCI_CONSENT_URGENT_DAYS
                    else "expiring"
                )
                findings.append(
                    {
                        "kind": "synci_consent_expiring",
                        "account_id": f"synci:{slug}",
                        "provider": "synci",
                        "owner_scope": owner_scope,
                        "connection_id": conn_id,
                        "connection_slug": slug,
                        "stream_key": slug,
                        "status": consent_status,
                        "days_left": days_left,
                        "reason": f"{slug}: consent {consent_status} ({days_left} days left)",
                    }
                )

    rules = doc.get("rules_attached") or []
    if rules:
        findings.append(
            {
                "kind": "synci_rules_attached",
                "account_id": f"synci:{slug}",
                "provider": "synci",
                "owner_scope": owner_scope,
                "connection_id": conn_id,
                "connection_slug": slug,
                "stream_key": slug,
                "status": "rules_attached",
                "rule_account_count": len(rules),
                "reason": f"{slug}: {len(rules)} account(s) have rules attached",
            }
        )

    return findings


def _capture_timestamp(doc: dict[str, Any], fallback_mtime: float | None = None) -> datetime | None:
    for key in ("fetched_at", "captured_at", "generated_at"):
        raw = doc.get(key)
        if raw:
            parsed = _parse_watermark_dt(str(raw))
            if parsed is not None:
                return parsed
    if fallback_mtime is not None:
        return datetime.fromtimestamp(fallback_mtime, tz=UTC)
    return None


def _iso_utc(dt: datetime) -> str:
    dt_utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return dt_utc.isoformat().replace("+00:00", "Z")


def _count_booked_ids(doc: dict[str, Any]) -> int:
    raw = doc.get("booked_ids")
    if not isinstance(raw, dict):
        return 0
    return sum(len(ids) for ids in raw.values() if isinstance(ids, (list, tuple, set)))


def _merge_tx_timestamps(
    target: dict[str, str],
    doc: dict[str, Any],
    *,
    min_dt: datetime,
) -> None:
    for tx in doc.get("transactions") or ():
        if not isinstance(tx, dict) or not _booked(tx):
            continue
        tx_id = tx.get("id")
        if tx_id is None:
            continue
        tid = str(tx_id).strip()
        if not tid:
            continue
        raw_updated = tx.get("updated_at")
        if not raw_updated:
            continue
        tx_dt = _parse_watermark_dt(str(raw_updated))
        if tx_dt is None or tx_dt < min_dt:
            continue
        existing_raw = target.get(tid)
        existing_dt = _parse_watermark_dt(existing_raw) if existing_raw else None
        if existing_dt is None or tx_dt > existing_dt:
            target[tid] = _iso_utc(tx_dt)


def _prune_tx_timestamps(entries: dict[str, str], *, cutoff_dt: datetime) -> dict[str, str]:
    pruned: dict[str, str] = {}
    for tid, raw_ts in entries.items():
        dt_val = _parse_watermark_dt(raw_ts)
        if dt_val is not None and dt_val >= cutoff_dt:
            pruned[tid] = _iso_utc(dt_val)
    return pruned


@dataclass(frozen=True)
class _DirectoryShadowView:
    conn_id: str
    slug: str
    newest_doc: dict[str, Any] | None
    newest_at: datetime | None
    captures_read: int
    tx_timestamps: dict[str, str]


def _file_older_than_prefilter(path: Path, st_mtime: float, cutoff_dt: datetime) -> bool:
    """Performance prefilter: skip capture files older than `cutoff_dt` without parsing them."""
    m = _CAPTURE_DATE_PREFIX_RE.match(path.name)
    if m:
        try:
            file_date = date.fromisoformat(m.group(1))
            return file_date < cutoff_dt.date()
        except ValueError:
            pass
    mtime_dt = datetime.fromtimestamp(st_mtime, tz=UTC)
    return mtime_dt < cutoff_dt


def _scan_directory_captures(
    compare_dir: Path,
    *,
    window_min_dt: datetime,
    slack: timedelta = SYNCI_SHADOW_CAPTURE_SLACK,
) -> dict[str, _DirectoryShadowView]:
    """Scan `compare_dir` once (read-only), parse each candidate once, and group by connection id."""
    if not compare_dir.is_dir() or compare_dir.is_symlink():
        return {}
    # Verify directory readability up front; Path.rglob() silently ignores PermissionError on scandir.
    with os.scandir(compare_dir):
        pass

    prefilter_cutoff = window_min_dt - slack
    grouped: dict[str, dict[str, Any]] = {}

    for path in sorted(compare_dir.rglob("*.json")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(compare_dir)
        if any(part.startswith(".") for part in rel.parts):
            continue
        try:
            st = path.stat()
            if st.st_size > LocalDirectorySynciTransport.MAX_FILE_BYTES:
                continue
            if _file_older_than_prefilter(path, st.st_mtime, prefilter_cutoff):
                continue
            parsed = json.loads(path.read_bytes().decode("utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(parsed, dict):
            continue

        conn = parsed.get("connection")
        conn_id = ""
        dir_slug = ""
        if isinstance(conn, dict):
            conn_id = str(conn.get("id") or "").strip()
            if conn.get("id") is not None:
                try:
                    dir_slug = synci_connection_slug(conn)
                except Exception:
                    dir_slug = ""
        if not dir_slug:
            dir_slug = str(parsed.get("stream_key") or "").strip()
        group_key = conn_id or dir_slug
        if not group_key:
            continue

        ts = _capture_timestamp(parsed, fallback_mtime=st.st_mtime)
        if ts is None:
            continue

        acc = grouped.get(group_key)
        if acc is None:
            acc = {
                "conn_id": conn_id,
                "slug": dir_slug or group_key,
                "newest_doc": None,
                "newest_at": None,
                "captures_read": 0,
                "tx_timestamps": {},
            }
            grouped[group_key] = acc

        if acc["newest_at"] is None or ts > acc["newest_at"]:
            acc["newest_at"] = ts
            acc["newest_doc"] = parsed
            if dir_slug:
                acc["slug"] = dir_slug
        acc["captures_read"] += 1
        _merge_tx_timestamps(acc["tx_timestamps"], parsed, min_dt=window_min_dt)

    return {
        key: _DirectoryShadowView(
            conn_id=acc["conn_id"],
            slug=acc["slug"],
            newest_doc=acc["newest_doc"],
            newest_at=acc["newest_at"],
            captures_read=acc["captures_read"],
            tx_timestamps=acc["tx_timestamps"],
        )
        for key, acc in grouped.items()
    }


def _compare_synci_shadow(
    slug: str,
    *,
    conn_id: str = "",
    owner_scope: str = "private",
    api_doc: dict[str, Any],
    api_tx: dict[str, str],
    dir_view: _DirectoryShadowView,
    shadow_started_at: str,
    now: datetime,
) -> dict[str, Any]:
    """Compare cumulative settled booked transactions (ids and greatest updated_at) without PII."""
    now_utc = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
    settle_cutoff = now_utc - SYNCI_SHADOW_SETTLE

    api_parsed: dict[str, datetime] = {}
    for tid, raw_ts in api_tx.items():
        dt_val = _parse_watermark_dt(raw_ts)
        if dt_val is not None:
            api_parsed[tid] = dt_val

    dir_parsed: dict[str, datetime] = {}
    for tid, raw_ts in dir_view.tx_timestamps.items():
        dt_val = _parse_watermark_dt(raw_ts)
        if dt_val is not None:
            dir_parsed[tid] = dt_val

    settled_api = {tid for tid, dt_val in api_parsed.items() if dt_val <= settle_cutoff}
    settled_dir = {tid for tid, dt_val in dir_parsed.items() if dt_val <= settle_cutoff}
    pending_api = {tid for tid, dt_val in api_parsed.items() if dt_val > settle_cutoff}
    pending_dir = {tid for tid, dt_val in dir_parsed.items() if dt_val > settle_cutoff}

    only_api = sorted(tid for tid in settled_api if tid not in dir_parsed)
    only_dir = sorted(tid for tid in settled_dir if tid not in api_parsed)
    common = (settled_api & set(dir_parsed)) | (settled_dir & set(api_parsed))

    stale_api = sorted(tid for tid in (settled_api & settled_dir) if dir_parsed[tid] > api_parsed[tid])
    stale_directory = sorted(tid for tid in (settled_api & settled_dir) if api_parsed[tid] > dir_parsed[tid])

    is_match = not only_api and not only_dir and not stale_api and not stale_directory
    kind = "synci_shadow_match" if is_match else "synci_shadow_mismatch"
    api_booked_count = _count_booked_ids(api_doc)
    dir_booked_count = _count_booked_ids(dir_view.newest_doc) if dir_view.newest_doc is not None else 0

    return {
        "kind": kind,
        "account_id": f"synci:{slug}",
        "provider": "synci",
        "owner_scope": owner_scope,
        "connection_id": conn_id,
        "connection_slug": slug,
        "stream_key": slug,
        "status": "ok" if is_match else "mismatch",
        "only_api": len(only_api),
        "only_directory": len(only_dir),
        "stale_api": len(stale_api),
        "stale_directory": len(stale_directory),
        "common": len(common),
        "pending_api": len(pending_api),
        "pending_directory": len(pending_dir),
        "sample_only_api": only_api[:SYNCI_SHADOW_SAMPLE_LIMIT],
        "sample_only_directory": only_dir[:SYNCI_SHADOW_SAMPLE_LIMIT],
        "shadow_started_at": shadow_started_at,
        "directory_captures_read": dir_view.captures_read,
        "api_booked_ids_count": api_booked_count,
        "directory_booked_ids_count": dir_booked_count,
        "reason": (
            f"{slug}: shadow match ({len(common)} common, {len(pending_api)} pending_api, {len(pending_dir)} pending_directory)"
            if is_match
            else f"{slug}: shadow mismatch (only_api={len(only_api)}, only_directory={len(only_dir)}, stale_api={len(stale_api)}, stale_directory={len(stale_directory)}, common={len(common)})"
        ),
    }


def _finding_throttle_signature(finding: dict[str, Any]) -> str:
    kind = str(finding.get("kind") or "")
    status = str(finding.get("status") or "")
    if kind == "synci_connection_unhealthy":
        return f"{status}:{finding.get('connection_status') or ''}:{finding.get('health_status') or ''}"
    if kind in ("synci_connection_error", "synci_shadow_compare_failed"):
        return f"{status}:{finding.get('error_class') or ''}"
    if kind == "synci_rules_attached":
        return f"{status}:{int(finding.get('rule_account_count', 0))}"
    if kind in ("synci_shadow_match", "synci_shadow_mismatch"):
        return (
            f"{status}:{int(finding.get('only_api', 0))}:{int(finding.get('only_directory', 0))}"
            f":{int(finding.get('stale_api', 0))}:{int(finding.get('stale_directory', 0))}"
        )
    return status


def _throttle_api_findings(
    raw_findings: Sequence[dict[str, Any]],
    *,
    last_alerts: dict[str, dict[str, str]],
    polled_keys: set[str],
    now_dt: datetime,
    now_iso: str,
    cooldown: timedelta = SYNCI_FINDING_COOLDOWN,
    retention: timedelta = SYNCI_SHADOW_RETENTION,
    preserve_kind_prefixes: tuple[str, ...] = (),
) -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    updated: dict[str, dict[str, str]] = {k: dict(v) for k, v in last_alerts.items()}
    active_keys: set[str] = set()
    emitted: list[dict[str, Any]] = []

    for finding in raw_findings:
        entity = str(
            finding.get("connection_id")
            or finding.get("connection_slug")
            or finding.get("stream_key")
            or ""
        ).strip()
        kind = str(finding.get("kind") or "").strip()
        if not entity or not kind:
            emitted.append(finding)
            continue
        key = f"{entity}:{kind}"
        active_keys.add(key)
        sig = _finding_throttle_signature(finding)
        prev = updated.get(key)
        should_emit = True
        if isinstance(prev, dict) and prev.get("signature") == sig:
            prev_dt = _parse_watermark_dt(prev.get("emitted_at"))
            if prev_dt is not None and timedelta(0) <= (now_dt - prev_dt) < cooldown:
                should_emit = False
        if should_emit:
            emitted.append(finding)
            updated[key] = {"emitted_at": now_iso, "signature": sig}

    stale_cutoff = now_dt - retention
    cleaned: dict[str, dict[str, str]] = {}
    for key, entry in updated.items():
        if key in active_keys:
            cleaned[key] = entry
            continue
        entity, sep, kind = key.rpartition(":")
        if sep and entity in polled_keys and not (
            preserve_kind_prefixes and kind.startswith(preserve_kind_prefixes)
        ):
            continue
        entry_dt = _parse_watermark_dt(entry.get("emitted_at"))
        if entry_dt is not None and entry_dt >= stale_cutoff:
            cleaned[key] = entry
    return emitted, cleaned


class SynciApiTransport:
    """Pure-stdlib read-only Synci API v1 transport emitting `synci-capture/1` JSON captures."""

    def __init__(
        self,
        token: str | Sequence[str],
        *,
        base_url: str = SYNCI_API_BASE,
        user_agent: str = SYNCI_USER_AGENT,
        timeout: float = 60.0,
        window_days: int = SYNCI_WINDOW_DAYS,
        overlap_days: int = 1,
        max_quiet_days: int = 3,
        max_pages: int = SYNCI_MAX_PAGES,
        sleep_fn: Callable[[float], None] = time.sleep,
        now_fn: Callable[[], datetime] | None = None,
        opener: Callable[[urllib.request.Request, float], Any] | None = None,
        check_active: Callable[[], None] | None = None,
    ) -> None:
        if isinstance(token, str):
            tokens = [token.strip()] if token.strip() else []
        else:
            tokens = [str(t).strip() for t in token if str(t or "").strip()]
        if not tokens:
            raise ValueError("SynciApiTransport requires at least one non-empty API token.")
        self._tokens: tuple[str, ...] = tuple(tokens)
        self.base_url = (base_url or SYNCI_API_BASE).rstrip("/")
        self.user_agent = user_agent or SYNCI_USER_AGENT
        self.timeout = float(timeout)
        self.window_days = max(1, int(window_days))
        self.overlap = timedelta(days=max(0, int(overlap_days)))
        self.max_quiet = timedelta(days=max(0, int(max_quiet_days)))
        self.max_pages = validate_synci_max_pages(max_pages)
        self.sleep = sleep_fn
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._opener = opener
        self._check_active = check_active

    @property
    def token(self) -> str:
        return self._tokens[0]

    @property
    def token_count(self) -> int:
        return len(self._tokens)

    def __repr__(self) -> str:
        return f"SynciApiTransport(base_url={self.base_url!r}, tokens={len(self._tokens)})"

    def get(self, path: str, *, token: str | None = None, **params: Any) -> dict[str, Any]:
        active_token = token or self._tokens[0]
        clean_path = urllib.parse.urlsplit(path).path or path.split("?", 1)[0]
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params, safe="[],-")
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {active_token}",
                "Accept": "application/json",
                "User-Agent": self.user_agent,
            },
        )
        for attempt in range(5):
            if self._check_active is not None:
                self._check_active()
            try:
                if self._opener is not None:
                    resp_ctx = self._opener(req, self.timeout)
                else:
                    resp_ctx = urllib.request.urlopen(req, timeout=self.timeout)
                with resp_ctx as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as exc:
                if exc.code == 429 or exc.code >= 500:
                    if attempt == 4:
                        raise SynciError(
                            f"HTTP {exc.code} on {clean_path}", error_class=f"HTTP_{exc.code}"
                        ) from None
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    self.sleep(_retry_delay(retry_after, attempt))
                    continue
                raise SynciError(f"HTTP {exc.code} on {clean_path}", error_class=f"HTTP_{exc.code}") from None
            except (
                urllib.error.URLError,
                TimeoutError,
                http.client.HTTPException,
                OSError,
                json.JSONDecodeError,
            ) as exc:
                if attempt == 4:
                    reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
                    raise SynciError(f"{reason} on {clean_path}", error_class=type(exc).__name__) from None
                self.sleep(float(2 ** (attempt + 2)))
        raise SynciError(f"gave up on {clean_path}")

    def pages(
        self,
        path: str,
        stop: Callable[[dict[str, Any]], bool] | None = None,
        *,
        token: str | None = None,
        **params: Any,
    ):
        """Walk every record of a paginated list endpoint (100/page); `stop(rec)` halts early."""
        clean_path = urllib.parse.urlsplit(path).path or path
        page_num = 1
        seen_next_links: set[str] = set()
        while True:
            payload = self.get(path, token=token, **params, **{"page[size]": 100, "page[number]": page_num})
            data = payload.get("data") or ()
            for rec in data:
                if stop and stop(rec):
                    return
                yield rec
            next_link = (payload.get("links") or {}).get("next")
            if not next_link:
                return
            if not data:
                raise SynciError(f"empty page {page_num} with next link on {clean_path}")
            next_link_str = str(next_link)
            if next_link_str in seen_next_links:
                raise SynciError(f"repeated next link on {clean_path} at page {page_num}")
            seen_next_links.add(next_link_str)
            if page_num >= self.max_pages:
                raise SynciError(
                    f"pagination limit ({self.max_pages} pages) exceeded on {clean_path}",
                    error_class="PaginationLimitError",
                )
            page_num += 1

    def capture_connection(
        self,
        conn: dict[str, Any],
        *,
        watermark: str | None,
        now: datetime,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Fetch one connection's complete `synci-capture/1` document with `owner_address` redacted."""
        cid = conn["id"]
        accounts = [
            dict(a)
            for a in self.pages("/finance/accounts", token=token)
            if a.get("financial_connection_id") == cid
        ]
        for acct in accounts:
            for field_name in SYNCI_REDACTED_FIELDS:
                acct.pop(field_name, None)

        mark_dt = _parse_watermark_dt(watermark) if watermark else None
        floor = (mark_dt - self.overlap) if mark_dt is not None else None
        since = (now.date() - timedelta(days=self.window_days)).isoformat()

        balances: dict[str, list[dict[str, Any]]] = {}
        updated: list[dict[str, Any]] = []
        pending: list[dict[str, Any]] = []
        window: dict[str, list[Any]] = {}

        for acct in accounts:
            aid = str(acct["id"])
            one = {"filter[financial_account_id]": aid}
            balances[aid] = list(self.pages(f"/finance/accounts/{aid}/balances", token=token))
            updated.extend(
                self.pages(
                    "/finance/transactions",
                    stop=lambda r, _fl=floor: _fl is not None and _dt(r["updated_at"]) < _fl,
                    token=token,
                    sort="-updated_at,-id",
                    **one,
                )
            )
            pending.extend(
                self.pages(
                    "/finance/transactions",
                    token=token,
                    sort="-id",
                    **{"filter[booked]": "0", **one},
                )
            )
            window[aid] = [
                r["id"]
                for r in self.pages(
                    "/finance/transactions",
                    token=token,
                    sort="booking_date,id",
                    **{
                        "filter[booked]": "1",
                        "filter[booking_date_after]": since,
                        **one,
                    },
                )
            ]

        for label, recs in (("transactions", updated), ("pending", pending)):
            ids = [r["id"] for r in recs]
            if len(ids) != len(set(ids)):
                raise SynciError(f"connection {cid}: {label} repeat ids across pages; nothing landed")

        stream_slug = synci_connection_slug(conn)
        fetched_iso = now.isoformat().replace("+00:00", "Z")
        return {
            "schema": SYNCI_CAPTURE_SCHEMA,
            "stream_key": stream_slug,
            "fetched_at": fetched_iso,
            "captured_at": fetched_iso,
            "request": {
                "api": self.base_url,
                "updated_since": floor.isoformat() if floor else None,
                "window_from": since,
                "redacted": list(SYNCI_REDACTED_FIELDS),
            },
            "connection": conn,
            "accounts": accounts,
            "balances": balances,
            "transactions": updated,
            "pending": pending,
            "booked_ids": window,
            "rules_attached": sorted(str(a["id"]) for a in accounts if a.get("rules")),
        }

    @staticmethod
    def _seed_slug_to_cids(
        known_conn_slugs: dict[str, str] | None,
        known_slug_history: dict[str, Sequence[str]] | None,
    ) -> dict[str, set[str]]:
        slug_to_cids: dict[str, set[str]] = {}
        for known_cid, known_slug in (known_conn_slugs or {}).items():
            k_cid_l = str(known_cid or "").strip().lower()
            k_slug_l = str(known_slug or "").strip().lower()
            if k_cid_l and k_slug_l:
                slug_to_cids.setdefault(k_slug_l, set()).add(k_cid_l)
        for hist_slug, hist_cids in (known_slug_history or {}).items():
            h_slug_l = str(hist_slug or "").strip().lower()
            if not h_slug_l or not hist_cids:
                continue
            for hist_cid in hist_cids:
                h_cid_l = str(hist_cid or "").strip().lower()
                if h_cid_l:
                    slug_to_cids.setdefault(h_slug_l, set()).add(h_cid_l)
        return slug_to_cids

    def discover_streams(
        self,
        *,
        token: str | None = None,
        known_conn_slugs: dict[str, str] | None = None,
        known_slug_history: dict[str, Sequence[str]] | None = None,
    ) -> list[dict[str, Any]]:
        """Discover bank connections and redacted account summaries for self-service stream mapping."""
        active_token = token or self._tokens[0]
        connections = list(self.pages("/finance/connections", include="institution", token=active_token))
        accounts_by_conn: dict[str, list[dict[str, Any]]] = {}
        if connections:
            try:
                for acct in self.pages("/finance/accounts", token=active_token):
                    cid = str(acct.get("financial_connection_id") or "").strip()
                    if not cid:
                        continue
                    iban_or_num = str(acct.get("iban") or acct.get("account_number") or "").strip()
                    masked_suffix = f"••••{iban_or_num[-4:]}" if len(iban_or_num) >= 4 else ""
                    accounts_by_conn.setdefault(cid, []).append(
                        {
                            "name": str(acct.get("name") or acct.get("display_name") or "").strip(),
                            "currency": str(acct.get("currency") or "").strip().upper(),
                            "type": str(acct.get("type") or "").strip().lower(),
                            "masked_ref": masked_suffix,
                        }
                    )
            except SynciError:
                pass
        streams: list[dict[str, Any]] = []
        for conn in connections:
            cid = str(conn.get("id") or "").strip()
            if not cid:
                continue
            slug = synci_connection_slug(conn)
            inst = conn.get("institution") if isinstance(conn.get("institution"), dict) else {}
            inst_name = str(inst.get("name") or "Bank").strip() or "Bank"
            country = str(inst.get("country") or "").strip().upper()
            provider_slug = re.sub(r"[^a-z0-9]+", "-", inst_name.lower()).strip("-") or "synci"
            accts = accounts_by_conn.get(cid, [])
            currencies = sorted({a["currency"] for a in accts if a.get("currency")})
            base_suggested = f"{inst_name} ({country})" if country else inst_name
            suffix_m = re.search(r"-([a-z0-9]{4})$", slug)
            conn_suffix = suffix_m.group(1) if suffix_m else cid[-4:]
            streams.append(
                {
                    "stream_key": slug,
                    "synci_connection_id": cid,
                    "connection_suffix": conn_suffix,
                    "institution": inst_name,
                    "country": country,
                    "provider": provider_slug,
                    "status": str(conn.get("status") or "").strip().lower(),
                    "enabled": bool(conn.get("enabled", True)),
                    "consent_expires_at": conn.get("consent_expires_at"),
                    "currencies": currencies,
                    "suggested_display_name": base_suggested,
                    "accounts": accts,
                }
            )
        # If two connections for the same bank & country happen to share the same 4-char trailing
        # suffix (either in the current batch or against historically recorded checkpoint
        # conn_slugs / slug_history), disambiguate their stream_key using their stable Synci
        # connection ID so discovery and polling agree and routes never collide or overwrite.
        slug_to_cids = self._seed_slug_to_cids(known_conn_slugs, known_slug_history)
        for s in streams:
            sk = str(s["stream_key"]).lower()
            cid_l = str(s.get("synci_connection_id") or "").strip().lower()
            if sk and cid_l:
                slug_to_cids.setdefault(sk, set()).add(cid_l)
        for s in streams:
            if len(slug_to_cids.get(str(s["stream_key"]).lower(), set())) > 1 and s.get("synci_connection_id"):
                old_slug = str(s["stream_key"])
                cid_val = str(s["synci_connection_id"])
                s["legacy_stream_key"] = old_slug
                s["stream_key"] = cid_val
                s["connection_suffix"] = hashlib.sha256(cid_val.encode("utf-8")).hexdigest()[:6]
        # Disambiguate suggested names when multiple Synci connections share the same bank & country.
        name_counts: dict[str, int] = {}
        for s in streams:
            key = str(s["suggested_display_name"]).lower()
            name_counts[key] = name_counts.get(key, 0) + 1
        for s in streams:
            if name_counts.get(str(s["suggested_display_name"]).lower(), 0) > 1 and s.get("connection_suffix"):
                s["suggested_display_name"] = f"{s['suggested_display_name']} · {s['connection_suffix']}"
        streams.sort(key=lambda s: s["stream_key"])
        return streams

    def poll(
        self,
        *,
        watermarks: dict[str, str],
        content_hashes: dict[str, str] | None = None,
        written_at: dict[str, str] | None = None,
        state_versions: dict[str, int] | None = None,
        force_full_check: Callable[[str, str], bool] | None = None,
        known_conn_slugs: dict[str, str] | None = None,
        known_slug_history: dict[str, Sequence[str]] | None = None,
    ) -> SynciPollResult:
        """Poll all configured tokens with per-connection isolation, MAX_QUIET, and feed health."""
        now = self._now_fn()
        now = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)

        captures: list[SynciCapture] = []
        fetched_docs: list[tuple[str, dict[str, Any]]] = []
        findings: list[dict[str, Any]] = []
        polled_slugs: list[str] = []
        failed_slugs: list[str] = []
        polled_raw_slugs: list[str] = []
        failed_raw_slugs: list[str] = []
        polled_conn_ids: list[str] = []
        failed_conn_ids: list[str] = []
        failed_tokens: list[str] = []
        seen_conn_ids: set[str] = set()

        # Gather all unique connections across tokens first so colliding 4-char slugs
        # are detected across both the current poll batch and previously seen checkpoint
        # connections (preventing alternating same-suffix banks from sharing a suffix slug).
        discovered_conns: list[tuple[str, dict[str, Any], str, str]] = []
        for tok_idx, tok in enumerate(self._tokens):
            try:
                connections = list(self.pages("/finance/connections", include="institution", token=tok))
            except SynciTokenRevokedError:
                raise
            except Exception as exc:
                tok_slug = f"token-{tok_idx + 1}"
                failed_tokens.append(tok_slug)
                findings.append(
                    {
                        "kind": "synci_connection_error",
                        "token_error": True,
                        "account_id": f"synci:{tok_slug}",
                        "provider": "synci",
                        "owner_scope": "private",
                        "connection_id": tok_slug,
                        "connection_slug": tok_slug,
                        "stream_key": tok_slug,
                        "status": "error",
                        "error_class": _error_class_for_exception(exc),
                        "reason": sanitize_error_text(
                            f"Synci connection list failed for token #{tok_idx + 1}: {exc}"
                        ),
                    }
                )
                continue

            for conn in connections:
                cid = str(conn.get("id") or "").strip()
                if cid and cid in seen_conn_ids:
                    continue
                if cid:
                    seen_conn_ids.add(cid)
                raw_slug = synci_connection_slug(conn)
                discovered_conns.append((tok, conn, cid, raw_slug))

        slug_to_cids = self._seed_slug_to_cids(known_conn_slugs, known_slug_history)
        for _tok, _conn, cid, raw_slug in discovered_conns:
            if cid:
                slug_to_cids.setdefault(raw_slug.lower(), set()).add(cid.lower())

        for tok, conn, cid, raw_slug in discovered_conns:
            is_colliding = len(slug_to_cids.get(raw_slug.lower(), set())) > 1 and bool(cid)
            s = cid if is_colliding else raw_slug
            state_key = cid or raw_slug
            cap_stem = (
                f"{raw_slug}-{hashlib.sha256(cid.encode('utf-8')).hexdigest()[:6]}"
                if is_colliding
                else raw_slug
            )
            force_full = bool(force_full_check is not None and force_full_check(s, state_key))
            sv_map = state_versions or {}
            conn_v = sv_map[state_key] if state_key in sv_map else sv_map.get(s)
            version_ok = conn_v == SYNCI_STATE_VERSION
            wm_raw = watermarks.get(state_key)
            if not wm_raw and s != state_key:
                wm_raw = watermarks.get(s)
            mark = None if force_full else ((wm_raw or None) if version_ok else None)
            try:
                doc = self.capture_connection(conn, watermark=mark, now=now, token=tok)
            except SynciTokenRevokedError:
                raise
            except Exception as exc:
                failed_slugs.append(s)
                failed_raw_slugs.append(raw_slug)
                failed_conn_ids.append(state_key)
                findings.append(
                    {
                        "kind": "synci_connection_error",
                        "account_id": f"synci:{s}",
                        "provider": "synci",
                        "owner_scope": "private",
                        "connection_id": state_key,
                        "connection_slug": s,
                        "stream_key": s,
                        "status": "error",
                        "error_class": _error_class_for_exception(exc),
                        "reason": sanitize_error_text(f"Synci capture failed for {s}: {exc}"),
                    }
                )
                continue

            polled_slugs.append(s)
            polled_raw_slugs.append(raw_slug)
            polled_conn_ids.append(state_key)
            fetched_docs.append((s, doc))
            findings.extend(evaluate_synci_connection_health(s, doc, now, owner_scope="private"))

            h = synci_content_hash(doc)
            wa_map = written_at or {}
            last_written_raw = wa_map.get(state_key)
            if not last_written_raw and s != state_key:
                last_written_raw = wa_map.get(s)
            last_written_dt = _parse_watermark_dt(last_written_raw) if last_written_raw else None
            quiet = last_written_dt is None or (now - last_written_dt) >= self.max_quiet
            prev_hash = None
            if content_hashes is not None:
                prev_hash = content_hashes.get(state_key)
                if not prev_hash and s != state_key:
                    prev_hash = content_hashes.get(s)
            if (
                not force_full
                and version_ok
                and content_hashes is not None
                and prev_hash == h
                and not synci_new_transactions(doc, mark)
                and not quiet
            ):
                continue

            filename = f"{now:%Y-%m-%d}_synci-{cap_stem}-{now:%H%M%S}z.json"
            capture_id = f"{cap_stem}/{filename}"
            raw = (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            newest_tx = max(
                (str(t["updated_at"]) for t in doc["transactions"] if t.get("updated_at")),
                default=mark or "",
            )
            captures.append(
                SynciCapture(
                    capture_id=capture_id,
                    filename=filename,
                    data=raw,
                    stream_key=s,
                    captured_at=doc["fetched_at"],
                    content_hash=h,
                    watermark=newest_tx,
                    conn_id=state_key,
                )
            )

        return SynciPollResult(
            captures=tuple(captures),
            fetched_docs=tuple(fetched_docs),
            findings=tuple(findings),
            polled_slugs=tuple(polled_slugs),
            failed_slugs=tuple(failed_slugs),
            polled_conn_ids=tuple(polled_conn_ids),
            failed_conn_ids=tuple(failed_conn_ids),
            failed_tokens=tuple(failed_tokens),
            polled_raw_slugs=tuple(polled_raw_slugs),
            failed_raw_slugs=tuple(failed_raw_slugs),
        )

    def fetch_captures(
        self,
        *,
        watermarks: dict[str, str],
        content_hashes: dict[str, str] | None = None,
        written_at: dict[str, str] | None = None,
        state_versions: dict[str, int] | None = None,
    ) -> list[SynciCapture]:
        result = self.poll(
            watermarks=watermarks,
            content_hashes=content_hashes,
            written_at=written_at,
            state_versions=state_versions,
        )
        return list(result.captures)


class LocalDirectorySynciTransport:
    """Read synci-capture/1 JSON files from a local capture directory."""

    MAX_FILE_BYTES = 32 * 1024 * 1024

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)

    def iter_captures(
        self,
        *,
        watermarks: dict[str, str],  # noqa: ARG002
        seen_stats: dict[str, list[int]] | None = None,
    ):
        if not self.root.is_dir():
            return
        for path in sorted(self.root.rglob("*.json")):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(self.root)
            if any(part.startswith(".") for part in rel.parts):
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            if st.st_size > self.MAX_FILE_BYTES:
                continue
            cap_id = rel.as_posix()
            cur_stat = (int(st.st_size), int(st.st_mtime_ns))
            if seen_stats is not None:
                prev = seen_stats.get(cap_id)
                if isinstance(prev, (list, tuple)) and len(prev) == 2 and prev[0] == cur_stat[0] and prev[1] == cur_stat[1]:
                    continue
            raw = path.read_bytes()
            stream_key = ""
            captured_at = ""
            prov_extra: dict[str, Any] | None = None
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    stream_key = str(parsed.get("stream_key") or parsed.get("connection_id") or "")
                    captured_at = str(
                        parsed.get("captured_at")
                        or parsed.get("fetched_at")
                        or parsed.get("generated_at")
                        or ""
                    )
                    prov_extra = extract_synci_provenance(parsed) or None
            except ValueError:
                pass
            yield SynciCapture(
                capture_id=cap_id,
                filename=path.name,
                data=raw,
                stream_key=stream_key,
                captured_at=captured_at,
                file_stat=cur_stat,
                provenance_extra=prov_extra,
            )

    def fetch_captures(self, *, watermarks: dict[str, str]) -> list[SynciCapture]:
        return list(self.iter_captures(watermarks=watermarks))


def _match_synci_route(
    capture: SynciCapture,
    routes: dict[str, SynciAccountRoute],
    *,
    exact_api: bool = False,
) -> tuple[str, SynciAccountRoute] | None:
    if exact_api:
        return _api_route_for(capture.stream_key, capture.conn_id, routes)
    haystack = f"{capture.stream_key} {capture.capture_id} {capture.filename}".lower()
    for key, route in routes.items():
        if key.lower() in haystack:
            return key, route
    return None


def _unmapped_stream_key(capture: SynciCapture) -> str:
    """Name the stream an unroutable capture belongs to: its `stream_key`, else its folder.

    Captures written by an external collector carry no `stream_key`; keying alerts by the
    capture file would raise one finding and keep one checkpoint entry per file.
    """
    stream = (capture.stream_key or "").strip()
    if not stream:
        folder, sep, _name = (capture.capture_id or "").rpartition("/")
        stream = folder if sep else (capture.capture_id or capture.filename or "")
    return stream.strip().lower() or "unknown"


NO_ROUTES_PROBLEM = (
    "No Synci routes are configured (AL_SYNCI_ROUTES_PATH or the source's `routes` in sources.yaml); "
    "no capture can be ingested"
)

SELF_SERVICE_NO_ROUTES_PROBLEM = (
    "No Synci bank routes are mapped yet. "
    "Open Synci Open Banking → Map Banks to map your banks"
)


def _parse_watermark_dt(raw: str | None) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if len(text) == 10 and text[4:5] == "-" and text[7:8] == "-":
        try:
            return datetime.fromisoformat(f"{text}T23:59:59+00:00")
        except ValueError:
            return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


class SynciSource:
    """AccountSource for Synci daily captures with seeded watermarks and MAX_QUIET protection."""

    name: str = "synci"
    ledger_id: str = DEFAULT_LEDGER_ID
    channel: str = "synci"
    allowed_scopes: frozenset[str] = frozenset({"ledger", "private"})

    def __init__(
        self,
        transport: SynciTransport,
        *,
        routes: dict[str, SynciAccountRoute] | None = None,
        ledger_id: str = DEFAULT_LEDGER_ID,
        include_closed: bool = False,
        max_quiet_runs: int = 3,
        max_quiet_hours: float = 72.0,
        quiet_alert_cooldown_hours: float = 24.0,
        min_interval_hours: float | None = None,
        shadow: bool = False,
        compare_dir: Path | str | None = None,
        now_fn: Callable[[], datetime] | None = None,
        vault_prefix: str = "synci-captures",
        name: str | None = None,
        check_active: Callable[[], None] | None = None,
        expected_token_enc_sha256: str | None = None,
    ) -> None:
        self.transport = transport
        self.routes = dict(routes) if routes is not None else dict(DEFAULT_SYNCI_ROUTES)
        self.ledger_id = ledger_id.strip().lower()
        self.include_closed = include_closed
        self.max_quiet_runs = max(1, int(max_quiet_runs))
        self.max_quiet_hours = max(0.0, float(max_quiet_hours))
        self.quiet_alert_cooldown_hours = max(0.0, float(quiet_alert_cooldown_hours))
        if min_interval_hours is None:
            self.min_interval_hours = (
                SYNCI_DEFAULT_MIN_INTERVAL_HOURS if isinstance(transport, SynciApiTransport) else 0.0
            )
        else:
            self.min_interval_hours = max(0.0, float(min_interval_hours))
        if not isinstance(shadow, bool):
            raise ValueError(f"SynciSource 'shadow' must be a boolean, not {type(shadow).__name__}.")
        self.shadow = shadow
        self.compare_dir: Path | None = None
        if self.shadow:
            if not isinstance(transport, SynciApiTransport):
                raise ValueError("SynciSource shadow mode requires SynciApiTransport.")
            if compare_dir is None or not str(compare_dir).strip():
                raise ValueError("SynciSource shadow mode requires compare_dir.")
            self.compare_dir = Path(compare_dir)
        elif compare_dir is not None and str(compare_dir).strip():
            self.compare_dir = Path(compare_dir)
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self.vault_prefix = vault_prefix.rstrip("/")
        self.check_active = check_active
        self.expected_token_enc_sha256 = expected_token_enc_sha256
        if name:
            self.name = name.strip()
        if not self.routes and not self.shadow:
            log.error("%s.", self._no_routes_problem())

    @property
    def _is_self_service(self) -> bool:
        return self.name.startswith("synci-conn:")

    def _no_routes_problem(self) -> str:
        return SELF_SERVICE_NO_ROUTES_PROBLEM if self._is_self_service else NO_ROUTES_PROBLEM

    def pull(self, checkpoint: dict[str, Any]) -> IngestBatch:
        watermarks: dict[str, str] = dict(checkpoint.get("watermarks") or {})
        seen_shas: dict[str, str] = dict(checkpoint.get("seen_shas") or {})
        seen_stats: dict[str, list[int]] = {
            str(k): [int(v[0]), int(v[1])]
            for k, v in (checkpoint.get("seen_stats") or {}).items()
            if isinstance(v, (list, tuple)) and len(v) == 2
        }
        content_hashes: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("content_hashes") or {}).items() if v
        }
        written_at: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("written_at") or {}).items() if v
        }
        state_versions: dict[str, int] = {
            str(k): int(v) for k, v in (checkpoint.get("state_versions") or {}).items() if v is not None
        }
        conn_slugs: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("conn_slugs") or {}).items() if k and v
        }
        slug_history: dict[str, set[str]] = {}
        raw_slug_hist = checkpoint.get("slug_history")
        if isinstance(raw_slug_hist, dict):
            for h_slug, h_cids in raw_slug_hist.items():
                hs_l = str(h_slug or "").strip().lower()
                if hs_l and isinstance(h_cids, list):
                    for hc in h_cids:
                        hc_l = str(hc or "").strip().lower()
                        if hc_l:
                            slug_history.setdefault(hs_l, set()).add(hc_l)
        for e_cid, e_slug in conn_slugs.items():
            ec_l = e_cid.strip().lower()
            es_l = e_slug.strip().lower()
            if ec_l and es_l:
                slug_history.setdefault(es_l, set()).add(ec_l)
        route_seed_rev = int(checkpoint.get("route_seed_rev") or 0)
        has_routed_conns_tracking = "routed_conns" in checkpoint and isinstance(checkpoint.get("routed_conns"), dict)
        routed_conns: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("routed_conns") or {}).items() if k and v
        }
        pending_full_pull: set[str] = {
            str(k).strip().lower() for k in (checkpoint.get("pending_full_pull") or []) if str(k).strip()
        }
        last_poll_at = str(checkpoint.get("last_poll_at") or "").strip()
        quiet_counts: dict[str, int] = {str(k): int(v) for k, v in (checkpoint.get("quiet_counts") or {}).items()}
        last_quiet_alert_at: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("last_quiet_alert_at") or {}).items() if v
        }
        last_unmapped_alert_at: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("last_unmapped_alert_at") or {}).items() if v
        }
        last_finding_alerts: dict[str, dict[str, str]] = {}
        raw_finding_alerts = checkpoint.get("last_finding_alerts")
        if isinstance(raw_finding_alerts, dict):
            for k, v in raw_finding_alerts.items():
                if isinstance(v, dict) and v.get("emitted_at"):
                    last_finding_alerts[str(k)] = {
                        "emitted_at": str(v["emitted_at"]),
                        "signature": str(v.get("signature") or ""),
                    }

        now_dt = self._now_fn()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=UTC)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")

        items: list[IngestItem] = []
        findings: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        touched_streams: set[str] = set()
        unmapped_captures: dict[str, int] = {}

        is_api = isinstance(self.transport, SynciApiTransport)
        if is_api and self.min_interval_hours > 0.0 and last_poll_at:
            last_poll_dt = _parse_watermark_dt(last_poll_at)
            if last_poll_dt is not None:
                elapsed_s = (now_dt - last_poll_dt).total_seconds()
                if 0.0 <= elapsed_s < self.min_interval_hours * 3600.0:
                    return IngestBatch(
                        items=(),
                        next_checkpoint=dict(checkpoint),
                        findings=(),
                        skipped=({"reason": "min_interval_not_elapsed", "last_poll_at": last_poll_at},),
                        problem="",
                    )

        poll_result: SynciPollResult | None = None
        if is_api:
            assert isinstance(self.transport, SynciApiTransport)
            unmapped_lower = {k.strip().lower() for k in last_unmapped_alert_at}

            def _needs_full_pull(slug_val: str, state_key: str) -> bool:
                if self.shadow or not self.routes:
                    return False
                matched_r = _api_route_for(slug_val, state_key, self.routes)
                if matched_r is None:
                    return False
                rkey, route_obj = matched_r
                if not route_obj.active:
                    return False
                slug_l = slug_val.strip().lower()
                sk_l = state_key.strip().lower()
                rk_l = rkey.strip().lower()
                if slug_l in pending_full_pull or sk_l in pending_full_pull or rk_l in pending_full_pull:
                    return True
                prev_acct = routed_conns.get(state_key) or routed_conns.get(slug_val)
                was_unmapped = slug_l in unmapped_lower or sk_l in unmapped_lower
                return bool(
                    (has_routed_conns_tracking and prev_acct != route_obj.account_id)
                    or (was_unmapped and prev_acct != route_obj.account_id)
                )

            poll_result = self.transport.poll(
                watermarks=watermarks,
                content_hashes=content_hashes,
                written_at=written_at,
                state_versions=state_versions,
                force_full_check=_needs_full_pull,
                known_conn_slugs=conn_slugs,
                known_slug_history={k: sorted(v) for k, v in slug_history.items()},
            )
            if not (poll_result.failed_tokens and not poll_result.polled_conn_ids):
                last_poll_at = now_iso

            def _migrate_state_key(mapping: dict[str, Any], state_key: str, slug: str) -> None:
                if slug and slug != state_key:
                    legacy_val = mapping.pop(slug, None)
                    if state_key not in mapping and legacy_val is not None:
                        mapping[state_key] = legacy_val

            p_raw = poll_result.polled_raw_slugs or poll_result.polled_slugs
            for s_slug, s_cid in zip(p_raw, poll_result.polled_conn_ids, strict=True):
                if s_cid and s_slug:
                    conn_slugs[s_cid] = s_slug
                    slug_history.setdefault(s_slug.strip().lower(), set()).add(s_cid.strip().lower())
            f_raw = poll_result.failed_raw_slugs or poll_result.failed_slugs
            for f_slug, f_cid in zip(f_raw, poll_result.failed_conn_ids, strict=True):
                if f_cid and f_slug:
                    conn_slugs[f_cid] = f_slug
                    slug_history.setdefault(f_slug.strip().lower(), set()).add(f_cid.strip().lower())

            # Save and migrate full per-connection transport state keyed by connection id for every
            # connection polled successfully, whether or not its capture is ingested.
            for polled_slug, doc in poll_result.fetched_docs:
                cid = str((doc.get("connection") or {}).get("id") or "").strip()
                state_key = cid or polled_slug
                if state_key:
                    _migrate_state_key(watermarks, state_key, polled_slug)
                    _migrate_state_key(content_hashes, state_key, polled_slug)
                    _migrate_state_key(written_at, state_key, polled_slug)
                    _migrate_state_key(state_versions, state_key, polled_slug)
                    _migrate_state_key(routed_conns, state_key, polled_slug)
                    state_versions[state_key] = SYNCI_STATE_VERSION
                    if not self.shadow and self.routes and not has_routed_conns_tracking and state_key not in routed_conns:
                        matched_r = _api_route_for(polled_slug, state_key, self.routes)
                        if matched_r is not None and matched_r[1].active and not _needs_full_pull(polled_slug, state_key):
                            routed_conns[state_key] = matched_r[1].account_id

            for cap in poll_result.captures:
                cap_slug = (cap.stream_key or "").strip()
                state_key = (cap.conn_id or "").strip() or cap_slug
                if not state_key:
                    continue
                _migrate_state_key(watermarks, state_key, cap_slug)
                _migrate_state_key(content_hashes, state_key, cap_slug)
                _migrate_state_key(written_at, state_key, cap_slug)
                _migrate_state_key(state_versions, state_key, cap_slug)
                if cap.watermark:
                    existing_wm = watermarks.get(state_key, "")
                    cand_dt = _parse_watermark_dt(cap.watermark)
                    existing_dt = _parse_watermark_dt(existing_wm)
                    if cand_dt is not None and existing_dt is not None:
                        if cand_dt > existing_dt:
                            watermarks[state_key] = cap.watermark
                    elif cap.watermark > existing_wm:
                        watermarks[state_key] = cap.watermark
                if cap.content_hash:
                    content_hashes[state_key] = cap.content_hash
                if cap.captured_at:
                    written_at[state_key] = cap.captured_at
                state_versions[state_key] = SYNCI_STATE_VERSION

            raw_api_findings: list[dict[str, Any]] = []
            for finding in poll_result.findings:
                scoped = dict(finding)
                f_slug = str(scoped.get("connection_slug") or scoped.get("stream_key") or "").strip()
                f_cid = str(scoped.get("connection_id") or "").strip()
                resolved_scope = _resolve_connection_owner_scope(f_slug, self.routes, conn_id=f_cid)
                if (
                    self._is_self_service
                    and scoped.get("kind") == "synci_connection_error"
                    and bool(scoped.get("token_error"))
                ):
                    resolved_scope = "ledger"
                scoped["owner_scope"] = resolved_scope
                raw_api_findings.append(scoped)

            polled_conn_set = set(poll_result.polled_conn_ids)
            failed_conn_set = set(poll_result.failed_conn_ids)
            polled_slug_set = set(poll_result.polled_slugs)
            failed_slug_set = set(poll_result.failed_slugs)
            polled_key_set = set(polled_conn_set)
            errored_tokens = set(poll_result.failed_tokens)
            for tok_idx in range(self.transport.token_count):
                tok_slug = f"token-{tok_idx + 1}"
                if tok_slug not in errored_tokens:
                    polled_key_set.add(tok_slug)

            if not poll_result.failed_tokens and (conn_slugs or slug_history):
                slug_cutoff = now_dt - SYNCI_SEEN_SHAS_RETENTION
                active_cids = polled_conn_set | failed_conn_set
                active_cids_l = {c.strip().lower() for c in active_cids if c}
                routed_keys = {k.strip().lower() for k in self.routes if k and k.strip()}
                recent_cids_l = {
                    cid.strip().lower()
                    for cid, ts in written_at.items()
                    if (wa_dt := _parse_watermark_dt(ts)) is not None and wa_dt >= slug_cutoff
                }
                kept_history: dict[str, set[str]] = {}
                for h_slug, h_cids in slug_history.items():
                    if (
                        h_slug in routed_keys
                        or bool(h_cids & routed_keys)
                        or bool(h_cids & active_cids_l)
                        or bool(h_cids & recent_cids_l)
                    ):
                        kept_history[h_slug] = set(h_cids)
                slug_history = kept_history
                routed_slugs = set(slug_history.keys())
                conn_slugs = {
                    cid: slug
                    for cid, slug in conn_slugs.items()
                    if cid in active_cids
                    or slug.strip().lower() in routed_keys
                    or cid.strip().lower() in routed_keys
                    or slug.strip().lower() in routed_slugs
                    or cid.strip().lower() in recent_cids_l
                }

            if self.shadow:
                raw_started = str(checkpoint.get("shadow_started_at") or "").strip()
                shadow_started_dt = _parse_watermark_dt(raw_started) if raw_started else None
                if shadow_started_dt is None:
                    shadow_started_dt = now_dt
                    shadow_started_at = now_iso
                else:
                    shadow_started_at = _iso_utc(shadow_started_dt)

                seen_tx: dict[str, dict[str, str]] = {}
                raw_seen_tx = checkpoint.get("seen_tx")
                if isinstance(raw_seen_tx, dict):
                    for c_key, tx_map in raw_seen_tx.items():
                        if isinstance(tx_map, dict):
                            seen_tx[str(c_key)] = {
                                str(tid): str(ts)
                                for tid, ts in tx_map.items()
                                if tid is not None and ts
                            }

                prune_cutoff = now_dt - SYNCI_SHADOW_RETENTION
                tx_min_dt = max(shadow_started_dt, prune_cutoff)

                for cap in poll_result.captures:
                    # Record seen_tx ONLY from captures actually emitted by poll.
                    try:
                        cap_doc = json.loads(cap.data.decode("utf-8"))
                    except ValueError:
                        continue
                    if not isinstance(cap_doc, dict):
                        continue
                    tx_key = (
                        cap.conn_id
                        or str((cap_doc.get("connection") or {}).get("id") or "")
                        or cap.stream_key
                    ).strip()
                    if tx_key:
                        conn_tx = seen_tx.setdefault(tx_key, {})
                        _merge_tx_timestamps(conn_tx, cap_doc, min_dt=tx_min_dt)

                for slug, doc in poll_result.fetched_docs:
                    conn_id = str((doc.get("connection") or {}).get("id") or "").strip() or slug
                    seen_tx.setdefault(conn_id, {})

                for c_key in list(seen_tx):
                    pruned_tx = _prune_tx_timestamps(seen_tx[c_key], cutoff_dt=prune_cutoff)
                    if pruned_tx or c_key in polled_conn_set:
                        seen_tx[c_key] = pruned_tx
                    else:
                        seen_tx.pop(c_key, None)

                assert self.compare_dir is not None
                compare_failed_globally = False
                try:
                    dir_views = _scan_directory_captures(self.compare_dir, window_min_dt=tx_min_dt)
                    matched_dir_keys: set[str] = set()

                    for slug, doc in poll_result.fetched_docs:
                        conn_id = str((doc.get("connection") or {}).get("id") or "").strip()
                        lookup_key = conn_id or slug
                        owner_scope = _resolve_connection_owner_scope(slug, self.routes, conn_id=conn_id)
                        try:
                            if lookup_key in dir_views:
                                dir_view = dir_views[lookup_key]
                                matched_dir_keys.add(lookup_key)
                            elif slug != lookup_key and slug in dir_views:
                                dir_view = dir_views[slug]
                                matched_dir_keys.add(slug)
                            else:
                                dir_view = None
                            if dir_view is None or dir_view.newest_doc is None or dir_view.newest_at is None:
                                raw_api_findings.append(
                                    {
                                        "kind": "synci_shadow_no_recent_directory_capture",
                                        "account_id": f"synci:{slug}",
                                        "provider": "synci",
                                        "owner_scope": owner_scope,
                                        "connection_id": lookup_key,
                                        "connection_slug": slug,
                                        "stream_key": slug,
                                        "status": "missing",
                                        "latest_directory_capture_at": None,
                                        "age_hours": None,
                                        "reason": f"{slug}: no directory capture found in compare_dir",
                                    }
                                )
                                continue
                            age_delta = now_dt - dir_view.newest_at
                            if age_delta > SYNCI_CAPTURE_LATE:
                                age_hours = round(age_delta.total_seconds() / 3600.0, 2)
                                raw_api_findings.append(
                                    {
                                        "kind": "synci_shadow_no_recent_directory_capture",
                                        "account_id": f"synci:{slug}",
                                        "provider": "synci",
                                        "owner_scope": owner_scope,
                                        "connection_id": lookup_key,
                                        "connection_slug": slug,
                                        "stream_key": slug,
                                        "status": "stale",
                                        "latest_directory_capture_at": _iso_utc(dir_view.newest_at),
                                        "age_hours": age_hours,
                                        "reason": f"{slug}: latest directory capture is {age_hours:.1f}h old (> 36h)",
                                    }
                                )
                            raw_api_findings.append(
                                _compare_synci_shadow(
                                    slug,
                                    conn_id=lookup_key,
                                    owner_scope=owner_scope,
                                    api_doc=doc,
                                    api_tx=seen_tx.get(lookup_key, {}),
                                    dir_view=dir_view,
                                    shadow_started_at=shadow_started_at,
                                    now=now_dt,
                                )
                            )
                        except Exception as exc:
                            exc_class = type(exc).__name__
                            raw_api_findings.append(
                                {
                                    "kind": "synci_shadow_compare_failed",
                                    "account_id": f"synci:{slug}",
                                    "provider": "synci",
                                    "owner_scope": owner_scope,
                                    "connection_id": lookup_key,
                                    "connection_slug": slug,
                                    "stream_key": slug,
                                    "status": "error",
                                    "error_class": exc_class,
                                    "reason": f"{slug}: shadow compare failed ({exc_class})",
                                }
                            )

                    # Report connections present in compare_dir since shadow_started_at but not polled by API.
                    # Suppress when any token-level connection-list call failed in this run.
                    if not poll_result.failed_tokens:
                        for dir_key, dir_view in sorted(dir_views.items()):
                            if (
                                dir_key in matched_dir_keys
                                or dir_key in polled_conn_set
                                or dir_key in failed_conn_set
                                or dir_key in polled_slug_set
                                or dir_key in failed_slug_set
                                or (
                                    dir_view.slug
                                    and (dir_view.slug in polled_slug_set or dir_view.slug in failed_slug_set)
                                )
                            ):
                                continue
                            if dir_view.newest_at is None or dir_view.newest_at < shadow_started_dt:
                                continue
                            dir_slug = dir_view.slug or dir_key
                            dir_cid = dir_view.conn_id or dir_key
                            dir_scope = _resolve_connection_owner_scope(dir_slug, self.routes, conn_id=dir_cid)
                            raw_api_findings.append(
                                {
                                    "kind": "synci_shadow_directory_only_connection",
                                    "account_id": f"synci:{dir_slug}",
                                    "provider": "synci",
                                    "owner_scope": dir_scope,
                                    "connection_id": dir_cid,
                                    "connection_slug": dir_slug,
                                    "stream_key": dir_slug,
                                    "status": "missing_from_api",
                                    "latest_directory_capture_at": _iso_utc(dir_view.newest_at),
                                    "directory_captures_read": dir_view.captures_read,
                                    "shadow_started_at": shadow_started_at,
                                    "reason": f"{dir_slug}: directory captures present since {shadow_started_at} but not polled by API",
                                }
                            )
                except Exception as exc:
                    compare_failed_globally = True
                    exc_class = type(exc).__name__
                    raw_api_findings.append(
                        {
                            "kind": "synci_shadow_compare_failed",
                            "account_id": f"synci:{self.name}",
                            "provider": "synci",
                            "owner_scope": "private",
                            "connection_id": self.name,
                            "connection_slug": self.name,
                            "stream_key": self.name,
                            "status": "error",
                            "error_class": exc_class,
                            "reason": f"shadow compare failed ({exc_class})",
                        }
                    )

                if not compare_failed_globally:
                    polled_key_set.add(self.name)

                throttled_findings, last_finding_alerts = _throttle_api_findings(
                    raw_api_findings,
                    last_alerts=last_finding_alerts,
                    polled_keys=polled_key_set,
                    now_dt=now_dt,
                    now_iso=now_iso,
                    preserve_kind_prefixes=("synci_shadow_",) if compare_failed_globally else (),
                )
                findings.extend(throttled_findings)

                shadow_cp: dict[str, Any] = {
                    "last_poll_at": last_poll_at,
                    "shadow_started_at": shadow_started_at,
                    "seen_tx": seen_tx,
                    "watermarks": watermarks,
                    "content_hashes": content_hashes,
                    "written_at": written_at,
                    "state_versions": state_versions,
                }
                if last_finding_alerts:
                    shadow_cp["last_finding_alerts"] = last_finding_alerts
                if conn_slugs:
                    shadow_cp["conn_slugs"] = conn_slugs
                return IngestBatch(
                    items=(),
                    next_checkpoint=shadow_cp,
                    findings=tuple(findings),
                    skipped=tuple(skipped),
                    problem="",
                )

            throttled_findings, last_finding_alerts = _throttle_api_findings(
                raw_api_findings,
                last_alerts=last_finding_alerts,
                polled_keys=polled_key_set,
                now_dt=now_dt,
                now_iso=now_iso,
            )
            findings.extend(throttled_findings)
            cap_iter: Any = poll_result.captures
        elif hasattr(self.transport, "iter_captures"):
            if isinstance(self.transport, LocalDirectorySynciTransport):
                all_active_have_wm = all(
                    bool(watermarks.get(sk)) or any(v and sk.lower() in k.lower() for k, v in watermarks.items())
                    for sk, rt in self.routes.items()
                    if rt.active
                )
                cap_iter = self.transport.iter_captures(
                    watermarks=watermarks,
                    seen_stats=seen_stats if all_active_have_wm else None,
                )
            else:
                cap_iter = self.transport.iter_captures(watermarks=watermarks)
        else:
            cap_iter = self.transport.fetch_captures(watermarks=watermarks)

        for cap in cap_iter:
            matched = _match_synci_route(cap, self.routes, exact_api=is_api)
            if matched is None:
                unmapped_key = _unmapped_stream_key(cap)
                first_of_stream = unmapped_key not in unmapped_captures
                unmapped_captures[unmapped_key] = unmapped_captures.get(unmapped_key, 0) + 1
                skipped.append({"capture_id": cap.capture_id, "reason": "unmapped_synci_stream"})
                if not first_of_stream:
                    continue
                log.warning(
                    "Unmapped Synci stream %r (first capture_id=%s); skipping its captures",
                    unmapped_key,
                    cap.capture_id,
                )
                last_alert_dt = _parse_watermark_dt(last_unmapped_alert_at.get(unmapped_key, ""))
                in_cooldown = (
                    last_alert_dt is not None
                    and self.quiet_alert_cooldown_hours > 0.0
                    and 0.0 <= (now_dt - last_alert_dt).total_seconds() < self.quiet_alert_cooldown_hours * 3600.0
                )
                if not in_cooldown:
                    last_unmapped_alert_at[unmapped_key] = now_iso
                    if self._is_self_service:
                        # Keep the actionable alert visible to workspace members while
                        # omitting bank slugs, full connection IDs, and capture filenames
                        # so unmapped banks are never disclosed to shared workspace viewers.
                        findings.append(
                            {
                                "kind": "synci_unmapped_stream",
                                "account_id": self.name,
                                "provider": "synci",
                                "owner_scope": "ledger",
                                "status": "unmapped_warning",
                                "reason": (
                                    "New Synci bank is not mapped yet — open Synci Open Banking → Map Banks to map or ignore it."
                                ),
                            }
                        )
                    else:
                        findings.append(
                            {
                                "kind": "synci_unmapped_stream",
                                "account_id": f"unmapped:synci:{unmapped_key}",
                                "provider": "synci",
                                "owner_scope": "private",
                                "status": "unmapped_warning",
                                "stream_key": unmapped_key,
                                "capture_id": cap.capture_id,
                                "filename": cap.filename,
                                "reason": f"Unmapped Synci stream {unmapped_key}",
                            }
                        )
                continue
            stream_key, route = matched
            wm_key = (cap.stream_key or "").strip() or stream_key
            if not route.active and not self.include_closed:
                skipped.append({"capture_id": cap.capture_id, "stream_key": stream_key, "reason": "closed_account"})
                continue

            p_start, p_end = parse_period_range(cap.filename)
            if p_end is None and cap.captured_at:
                p_start, p_end = parse_period_range(cap.captured_at)
            if not is_api:
                wm_candidate = cap.watermark or cap.captured_at or p_end or ""
                if wm_candidate:
                    existing_wm = watermarks.get(wm_key) or watermarks.get(stream_key, "")
                    cand_dt = _parse_watermark_dt(wm_candidate)
                    existing_dt = _parse_watermark_dt(existing_wm)
                    if cand_dt is not None and existing_dt is not None:
                        if cand_dt > existing_dt:
                            watermarks[wm_key] = wm_candidate
                    elif wm_candidate > existing_wm:
                        watermarks[wm_key] = wm_candidate

            sha = hashlib.sha256(cap.data).hexdigest()
            if seen_shas.get(cap.capture_id) == sha:
                if cap.file_stat is not None:
                    seen_stats[cap.capture_id] = [cap.file_stat[0], cap.file_stat[1]]
                skipped.append({"capture_id": cap.capture_id, "reason": "unchanged_sha256"})
                continue

            legacy_path = f"{self.vault_prefix}/{cap.capture_id}" if self.vault_prefix else cap.capture_id
            prov_extra = cap.provenance_extra
            if prov_extra is None:
                try:
                    parsed_doc = json.loads(cap.data.decode("utf-8", errors="replace"))
                    if isinstance(parsed_doc, dict):
                        prov_extra = extract_synci_provenance(parsed_doc)
                except ValueError:
                    prov_extra = {}
            provenance: dict[str, Any] = {
                "source": self.name,
                "stream_key": stream_key,
                "capture_id": cap.capture_id,
                "captured_at": cap.captured_at,
                "scope": "account",
                **({"synci_connection_id": cap.conn_id} if (cap.conn_id or "").strip() else {}),
                **(prov_extra or {}),
            }
            items.append(
                IngestItem(
                    data=cap.data,
                    filename=cap.filename,
                    account_id=route.account_id,
                    owner_scope=route.owner_scope,
                    provider=route.provider,
                    channel=self.channel,
                    ledger_id=self.ledger_id,
                    artifact_family="synci_capture",
                    period_start=p_start,
                    period_end=p_end,
                    period_label=(p_end or "")[:7],
                    accounting_role="bind" if route.active else "archive",
                    legacy_vault_path=legacy_path,
                    provenance=provenance,
                    mime="application/json",
                    allowed_consumers=None,
                )
            )
            seen_shas[cap.capture_id] = sha
            if is_api and not self.shadow and route.active:
                routed_key = (cap.conn_id or "").strip() or (cap.stream_key or "").strip() or stream_key
                if routed_key:
                    routed_conns[routed_key] = route.account_id
                for clear_k in (routed_key, stream_key, (cap.stream_key or "").strip()):
                    if clear_k:
                        pending_full_pull.discard(clear_k.lower())
            if cap.file_stat is not None:
                seen_stats[cap.capture_id] = [cap.file_stat[0], cap.file_stat[1]]
            if not is_api and cap.content_hash:
                content_hashes[wm_key] = cap.content_hash
            touched_streams.add(stream_key)

        # MAX_QUIET tracking for active streams: only count a run as quiet when
        # no watermark exists yet or the latest watermark is older than max_quiet_hours,
        # and throttle repeated alerts per stream to at most once per quiet_alert_cooldown_hours.
        api_route_written_at: dict[str, str] = {}
        if is_api:
            cp_slug_cids: dict[str, set[str]] = {k: set(v) for k, v in slug_history.items()}
            for c_id, c_slug in conn_slugs.items():
                if c_id and c_slug:
                    cp_slug_cids.setdefault(c_slug.strip().lower(), set()).add(c_id.strip().lower())
            for state_key, ts in written_at.items():
                if not ts:
                    continue
                raw_slug_for_key = conn_slugs.get(state_key, state_key)
                slug_for_key = (
                    state_key
                    if len(cp_slug_cids.get(raw_slug_for_key.strip().lower(), set())) > 1
                    else raw_slug_for_key
                )
                matched_route = _api_route_for(slug_for_key, state_key, self.routes)
                if matched_route is None:
                    continue
                r_key = matched_route[0]
                prev_ts = api_route_written_at.get(r_key, "")
                if not prev_ts:
                    api_route_written_at[r_key] = ts
                else:
                    cand_dt = _parse_watermark_dt(ts)
                    prev_dt = _parse_watermark_dt(prev_ts)
                    if cand_dt is not None and prev_dt is not None:
                        if cand_dt > prev_dt:
                            api_route_written_at[r_key] = ts
                    elif ts > prev_ts:
                        api_route_written_at[r_key] = ts

        for stream_key, route in self.routes.items():
            if not route.active:
                continue
            if stream_key in touched_streams:
                quiet_counts[stream_key] = 0
                last_quiet_alert_at.pop(stream_key, None)
            else:
                if is_api:
                    wm_raw = api_route_written_at.get(stream_key, "")
                    if not wm_raw and poll_result is not None and poll_result.failed_tokens:
                        continue
                else:
                    wm_raw = watermarks.get(stream_key, "")
                    if not wm_raw:
                        key_lower = stream_key.lower()
                        for k, v in watermarks.items():
                            if v and key_lower in k.lower():
                                wm_raw = v
                                break
                wm_dt = _parse_watermark_dt(wm_raw)
                if (
                    wm_dt is not None
                    and self.max_quiet_hours > 0.0
                    and (now_dt - wm_dt).total_seconds() < self.max_quiet_hours * 3600.0
                ):
                    quiet_counts[stream_key] = 0
                    last_quiet_alert_at.pop(stream_key, None)
                    continue
                quiet_counts[stream_key] = quiet_counts.get(stream_key, 0) + 1
                if quiet_counts[stream_key] >= self.max_quiet_runs:
                    last_alert_dt = _parse_watermark_dt(last_quiet_alert_at.get(stream_key, ""))
                    if (
                        last_alert_dt is not None
                        and self.quiet_alert_cooldown_hours > 0.0
                        and 0.0 <= (now_dt - last_alert_dt).total_seconds() < self.quiet_alert_cooldown_hours * 3600.0
                    ):
                        continue
                    last_quiet_alert_at[stream_key] = now_iso
                    since_part = f" since {wm_raw}" if wm_raw else ""
                    findings.append(
                        {
                            "kind": "synci_max_quiet_exceeded",
                            "account_id": route.account_id,
                            "provider": route.provider,
                            "owner_scope": route.owner_scope,
                            "status": "quiet_warning",
                            "stream_key": stream_key,
                            "quiet_runs": quiet_counts[stream_key],
                            **({"since": wm_raw} if wm_raw else {}),
                            "reason": f"No new Synci captures for {stream_key}{since_part} ({quiet_counts[stream_key]} runs)",
                        }
                    )

        # Unroutable captures are never marked seen, so every run meets them again and this
        # state holds for as long as the condition does, whatever the alert cooldown says.
        # In API mode, unchanged captures are suppressed by poll(); still check every polled
        # connection against self.routes so an unmapped bank never flips back to healthy
        # (while leaving unmapped_captures untouched so cooldown stamps still expire on time).
        unmapped_problem_streams: dict[str, int] = dict(unmapped_captures)
        if is_api and not self.shadow and poll_result is not None:
            for p_slug, p_cid in zip(poll_result.polled_slugs, poll_result.polled_conn_ids, strict=False):
                if _api_route_for(p_slug, p_cid, self.routes) is None:
                    unmapped_key = (p_slug or p_cid or "").strip().lower() or "unknown"
                    unmapped_problem_streams.setdefault(unmapped_key, 0)
        problem = ""
        if is_api and not self.shadow and poll_result is not None and (poll_result.failed_tokens or poll_result.failed_conn_ids):
            conn_errors = [f for f in poll_result.findings if f.get("kind") == "synci_connection_error"]
            auth_errors = [f for f in conn_errors if str(f.get("error_class") or "") in ("HTTP_401", "HTTP_403")]
            if auth_errors:
                err_cls = str(auth_errors[0].get("error_class") or "HTTP_401")
                problem = (
                    f"Synci authentication failed ({err_cls}) — rotate or reconnect your Synci API token."
                )
            elif poll_result.failed_tokens:
                problem = "Synci API token request failed."
            else:
                # Keep the shared run summary generic; per-connection slugs/reasons remain on
                # the appropriately scoped synci_connection_error findings so private bank names
                # never leak through ledger-visible summary events.
                problem = f"Synci capture failed for {len(poll_result.failed_conn_ids)} connection(s)."
        if unmapped_problem_streams:
            n_caps = sum(unmapped_problem_streams.values())
            n_streams = len(unmapped_problem_streams)
            caps_note = f" ({n_caps} capture{'' if n_caps == 1 else 's'})" if n_caps > 0 else ""
            if self._is_self_service:
                unmapped_msg = (
                    f"{n_streams} linked Synci bank{'' if n_streams == 1 else 's'}"
                    f"{caps_note} "
                    f"{'is' if n_streams == 1 else 'are'} not mapped yet. "
                    + (
                        f"{self._no_routes_problem()}."
                        if not self.routes
                        else "Open Synci Open Banking → Map Banks to map or ignore new bank streams."
                    )
                )
            else:
                if n_caps > 0:
                    unmapped_msg = (
                        f"{n_caps} capture{'' if n_caps == 1 else 's'} in {n_streams} stream "
                        f"folder{'' if n_streams == 1 else 's'} have no route and were not ingested. "
                    )
                else:
                    unmapped_msg = (
                        f"{n_streams} Synci stream{'' if n_streams == 1 else 's'} "
                        f"{'has' if n_streams == 1 else 'have'} no route and {'was' if n_streams == 1 else 'were'} not ingested. "
                    )
                unmapped_msg += (
                    f"{NO_ROUTES_PROBLEM}."
                    if not self.routes
                    else "Add a route for each (set `active: false` to ignore a stream on purpose) "
                    "in AL_SYNCI_ROUTES_PATH or the source's `routes`."
                )
            problem = f"{problem} {unmapped_msg}".strip() if problem else unmapped_msg
        elif not self.routes and not problem:
            problem = f"{self._no_routes_problem()}."
        # Keep cooldown stamps only for streams that are still unroutable.
        # In API mode an unchanged poll suppresses captures, so keep stamps until routed or expired.
        if is_api:
            slug_to_cids: dict[str, set[str]] = {k: set(v) for k, v in slug_history.items()}
            for cid, cslug in conn_slugs.items():
                slug_to_cids.setdefault(cslug.strip().lower(), set()).add(cid)
            cooldown_s = self.quiet_alert_cooldown_hours * 3600.0
            kept_unmapped: dict[str, str] = {}
            for k, ts in last_unmapped_alert_at.items():
                if k not in unmapped_captures:
                    cids = slug_to_cids.get(k.strip().lower(), [])
                    if cids:
                        ambiguous = len(set(c.lower() for c in cids)) > 1
                        if all(
                            _api_route_for(cid if ambiguous else k, cid, self.routes) is not None
                            for cid in cids
                        ):
                            continue
                    elif _api_route_for(k, "", self.routes) is not None:
                        continue
                ts_dt = _parse_watermark_dt(ts)
                if ts_dt is None:
                    continue
                if k in unmapped_captures or (
                    cooldown_s > 0.0 and 0.0 <= (now_dt - ts_dt).total_seconds() < cooldown_s
                ):
                    kept_unmapped[k] = ts
            last_unmapped_alert_at = kept_unmapped
        else:
            last_unmapped_alert_at = {k: v for k, v in last_unmapped_alert_at.items() if k in unmapped_captures}
        if is_api and seen_shas:
            seen_shas = _prune_api_seen_shas(seen_shas, cutoff_dt=now_dt - SYNCI_SEEN_SHAS_RETENTION)

        next_cp: dict[str, Any] = {
            "watermarks": watermarks,
            "seen_shas": seen_shas,
            "quiet_counts": quiet_counts,
            "last_quiet_alert_at": last_quiet_alert_at,
            "last_unmapped_alert_at": last_unmapped_alert_at,
        }
        if seen_stats:
            next_cp["seen_stats"] = seen_stats
        if content_hashes:
            next_cp["content_hashes"] = content_hashes
        if written_at:
            next_cp["written_at"] = written_at
        if state_versions:
            next_cp["state_versions"] = state_versions
        if conn_slugs:
            next_cp["conn_slugs"] = conn_slugs
        if slug_history:
            next_cp["slug_history"] = {k: sorted(v) for k, v in sorted(slug_history.items()) if v}
        if route_seed_rev > 0:
            next_cp["route_seed_rev"] = route_seed_rev
        if is_api and not self.shadow:
            next_cp["routed_conns"] = routed_conns
            if pending_full_pull:
                next_cp["pending_full_pull"] = sorted(pending_full_pull)
        if last_poll_at:
            next_cp["last_poll_at"] = last_poll_at
        if last_finding_alerts:
            next_cp["last_finding_alerts"] = last_finding_alerts

        return IngestBatch(
            items=tuple(items),
            next_checkpoint=next_cp,
            findings=tuple(findings),
            skipped=tuple(skipped),
            problem=problem,
        )
