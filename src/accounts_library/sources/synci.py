"""Synci AccountSource plugin with SynciApiTransport, per-account routing, seeded watermarks, and MAX_QUIET guard."""

from __future__ import annotations

import email.utils
import hashlib
import http.client
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import yaml

from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.policy import parse_period_range
from accounts_library.sources.base import IngestBatch, IngestItem

log = logging.getLogger("accounts_library.sources.synci")

SYNCI_API_BASE = "https://api.synci.io/api/v1"
# Cloudflare in front of the Synci API rejects urllib's default User-Agent (error 1010).
SYNCI_USER_AGENT = "accounts-library (read-only)"
SYNCI_CAPTURE_SCHEMA = "synci-capture/1"
SYNCI_WINDOW_DAYS = 45
SYNCI_OVERLAP = timedelta(days=1)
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


class SynciApiTransport:
    """Pure-stdlib read-only Synci API v1 transport emitting `synci-capture/1` JSON captures."""

    def __init__(
        self,
        token: str,
        *,
        base_url: str = SYNCI_API_BASE,
        user_agent: str = SYNCI_USER_AGENT,
        timeout: float = 60.0,
        window_days: int = SYNCI_WINDOW_DAYS,
        overlap_days: int = 1,
        sleep_fn: Callable[[float], None] = time.sleep,
        now_fn: Callable[[], datetime] | None = None,
        opener: Callable[[urllib.request.Request, float], Any] | None = None,
    ) -> None:
        if not (token or "").strip():
            raise ValueError("SynciApiTransport requires a non-empty API token.")
        self.token = token.strip()
        self.base_url = (base_url or SYNCI_API_BASE).rstrip("/")
        self.user_agent = user_agent or SYNCI_USER_AGENT
        self.timeout = float(timeout)
        self.window_days = max(1, int(window_days))
        self.overlap = timedelta(days=max(0, int(overlap_days)))
        self.sleep = sleep_fn
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._opener = opener

    def get(self, path: str, **params: Any) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params, safe="[],-")
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "User-Agent": self.user_agent,
            },
        )
        for attempt in range(5):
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
                        raise SynciError(f"HTTP {exc.code} on {path}") from None
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    self.sleep(_retry_delay(retry_after, attempt))
                    continue
                raise SynciError(f"HTTP {exc.code} on {path}") from None
            except (
                urllib.error.URLError,
                TimeoutError,
                http.client.HTTPException,
                OSError,
                json.JSONDecodeError,
            ) as exc:
                if attempt == 4:
                    reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
                    raise SynciError(f"{reason} on {path}") from None
                self.sleep(float(2 ** (attempt + 2)))
        raise SynciError(f"gave up on {path}")

    def pages(
        self,
        path: str,
        stop: Callable[[dict[str, Any]], bool] | None = None,
        **params: Any,
    ):
        """Walk every record of a paginated list endpoint (100/page); `stop(rec)` halts early."""
        page_num = 1
        while True:
            payload = self.get(path, **params, **{"page[size]": 100, "page[number]": page_num})
            for rec in payload.get("data") or ():
                if stop and stop(rec):
                    return
                yield rec
            if not (payload.get("links") or {}).get("next"):
                return
            page_num += 1

    def capture_connection(
        self,
        conn: dict[str, Any],
        *,
        watermark: str | None,
        now: datetime,
    ) -> dict[str, Any]:
        """Fetch one connection's complete `synci-capture/1` document with `owner_address` redacted."""
        cid = conn["id"]
        accounts = [
            dict(a)
            for a in self.pages("/finance/accounts")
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
            balances[aid] = list(self.pages(f"/finance/accounts/{aid}/balances"))
            updated.extend(
                self.pages(
                    "/finance/transactions",
                    stop=lambda r, _fl=floor: _fl is not None and _dt(r["updated_at"]) < _fl,
                    sort="-updated_at,-id",
                    **one,
                )
            )
            pending.extend(
                self.pages(
                    "/finance/transactions",
                    sort="-id",
                    **{"filter[booked]": "0", **one},
                )
            )
            window[aid] = [
                r["id"]
                for r in self.pages(
                    "/finance/transactions",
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

    def fetch_captures(
        self,
        *,
        watermarks: dict[str, str],
        content_hashes: dict[str, str] | None = None,
    ) -> list[SynciCapture]:
        now = self._now_fn()
        now = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)

        captures: list[SynciCapture] = []
        for conn in self.pages("/finance/connections", include="institution"):
            s = synci_connection_slug(conn)
            mark = watermarks.get(s) or watermarks.get(str(conn.get("id") or "")) or None
            doc = self.capture_connection(conn, watermark=mark, now=now)
            h = synci_content_hash(doc)
            if (
                content_hashes is not None
                and content_hashes.get(s) == h
                and not synci_new_transactions(doc, mark)
            ):
                continue
            filename = f"{now:%Y-%m-%d}_synci-{s}-{now:%H%M%S}z.json"
            capture_id = f"{s}/{filename}"
            raw = (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            newest_tx = max(
                (str(t["updated_at"]) for t in doc["transactions"] if t.get("updated_at")),
                default="",
            )
            captures.append(
                SynciCapture(
                    capture_id=capture_id,
                    filename=filename,
                    data=raw,
                    stream_key=s,
                    captured_at=doc["fetched_at"],
                    content_hash=h,
                    watermark=newest_tx or doc["fetched_at"],
                )
            )
        return captures


class LocalDirectorySynciTransport:
    """Read synci-capture/1 JSON files from a local capture directory."""

    MAX_FILE_BYTES = 32 * 1024 * 1024

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)

    def iter_captures(self, *, watermarks: dict[str, str]):  # noqa: ARG002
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
            raw = path.read_bytes()
            stream_key = ""
            captured_at = ""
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
            except ValueError:
                pass
            yield SynciCapture(
                capture_id=rel.as_posix(),
                filename=path.name,
                data=raw,
                stream_key=stream_key,
                captured_at=captured_at,
            )

    def fetch_captures(self, *, watermarks: dict[str, str]) -> list[SynciCapture]:
        return list(self.iter_captures(watermarks=watermarks))


def _match_synci_route(
    capture: SynciCapture,
    routes: dict[str, SynciAccountRoute],
) -> tuple[str, SynciAccountRoute] | None:
    haystack = f"{capture.stream_key} {capture.capture_id} {capture.filename}".lower()
    for key, route in routes.items():
        if key.lower() in haystack:
            return key, route
    return None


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
        now_fn: Callable[[], datetime] | None = None,
        vault_prefix: str = "synci-captures",
        name: str | None = None,
    ) -> None:
        self.transport = transport
        self.routes = dict(routes) if routes is not None else dict(DEFAULT_SYNCI_ROUTES)
        self.ledger_id = ledger_id.strip().lower()
        self.include_closed = include_closed
        self.max_quiet_runs = max(1, int(max_quiet_runs))
        self.max_quiet_hours = max(0.0, float(max_quiet_hours))
        self.quiet_alert_cooldown_hours = max(0.0, float(quiet_alert_cooldown_hours))
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self.vault_prefix = vault_prefix.rstrip("/")
        if name:
            self.name = name.strip()

    def pull(self, checkpoint: dict[str, Any]) -> IngestBatch:
        watermarks: dict[str, str] = dict(checkpoint.get("watermarks") or {})
        seen_shas: dict[str, str] = dict(checkpoint.get("seen_shas") or {})
        content_hashes: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("content_hashes") or {}).items() if v
        }
        quiet_counts: dict[str, int] = {str(k): int(v) for k, v in (checkpoint.get("quiet_counts") or {}).items()}
        last_quiet_alert_at: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("last_quiet_alert_at") or {}).items() if v
        }
        last_unmapped_alert_at: dict[str, str] = {
            str(k): str(v) for k, v in (checkpoint.get("last_unmapped_alert_at") or {}).items() if v
        }

        now_dt = self._now_fn()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=UTC)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")

        items: list[IngestItem] = []
        findings: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        touched_streams: set[str] = set()

        if isinstance(self.transport, SynciApiTransport):
            cap_iter: Any = self.transport.fetch_captures(
                watermarks=watermarks,
                content_hashes=content_hashes,
            )
        elif hasattr(self.transport, "iter_captures"):
            cap_iter = self.transport.iter_captures(watermarks=watermarks)
        else:
            cap_iter = self.transport.fetch_captures(watermarks=watermarks)

        for cap in cap_iter:
            matched = _match_synci_route(cap, self.routes)
            if matched is None:
                unmapped_key = (cap.stream_key or cap.capture_id or cap.filename).strip().lower() or "unknown"
                log.warning(
                    "Unmapped Synci stream %r (capture_id=%s, filename=%s); skipping",
                    unmapped_key,
                    cap.capture_id,
                    cap.filename,
                )
                skipped.append({"capture_id": cap.capture_id, "reason": "unmapped_synci_stream"})
                last_alert_dt = _parse_watermark_dt(last_unmapped_alert_at.get(unmapped_key, ""))
                in_cooldown = (
                    last_alert_dt is not None
                    and self.quiet_alert_cooldown_hours > 0.0
                    and (now_dt - last_alert_dt).total_seconds() < self.quiet_alert_cooldown_hours * 3600.0
                )
                if not in_cooldown:
                    last_unmapped_alert_at[unmapped_key] = now_iso
                    findings.append(
                        {
                            "kind": "synci_unmapped_stream",
                            "account_id": f"unmapped:synci:{unmapped_key}",
                            "provider": "synci",
                            "owner_scope": "private",
                            "status": "unmapped_warning",
                            "stream_key": cap.stream_key or unmapped_key,
                            "capture_id": cap.capture_id,
                            "filename": cap.filename,
                            "reason": f"Unmapped Synci stream {cap.stream_key or cap.capture_id}",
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
                skipped.append({"capture_id": cap.capture_id, "reason": "unchanged_sha256"})
                continue

            legacy_path = f"{self.vault_prefix}/{cap.capture_id}" if self.vault_prefix else cap.capture_id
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
                    provenance={
                        "source": self.name,
                        "stream_key": stream_key,
                        "capture_id": cap.capture_id,
                        "captured_at": cap.captured_at,
                    },
                    mime="application/json",
                    allowed_consumers=None,
                )
            )
            seen_shas[cap.capture_id] = sha
            if cap.content_hash:
                content_hashes[wm_key] = cap.content_hash
            touched_streams.add(stream_key)

        # MAX_QUIET tracking for active streams: only count a run as quiet when
        # no watermark exists yet or the latest watermark is older than max_quiet_hours,
        # and throttle repeated alerts per stream to at most once per quiet_alert_cooldown_hours.
        for stream_key, route in self.routes.items():
            if not route.active:
                continue
            if stream_key in touched_streams:
                quiet_counts[stream_key] = 0
                last_quiet_alert_at.pop(stream_key, None)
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
                        and (now_dt - last_alert_dt).total_seconds() < self.quiet_alert_cooldown_hours * 3600.0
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
                            "reason": f"No new Synci captures for {stream_key}{since_part} ({quiet_counts[stream_key]} runs)",
                        }
                    )

        next_cp: dict[str, Any] = {
            "watermarks": watermarks,
            "seen_shas": seen_shas,
            "quiet_counts": quiet_counts,
            "last_quiet_alert_at": last_quiet_alert_at,
            "last_unmapped_alert_at": last_unmapped_alert_at,
        }
        if content_hashes:
            next_cp["content_hashes"] = content_hashes

        return IngestBatch(
            items=tuple(items),
            next_checkpoint=next_cp,
            findings=tuple(findings),
            skipped=tuple(skipped),
        )
