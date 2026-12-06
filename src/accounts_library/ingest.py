"""Unified Manifest v1 + legacy sidecar custody commit pipeline.

Shared by:
- Direct `web_api.py` hosted noVNC handoff
- Phase 2 `collector_api.py` `/collector/vnc/commit`
- Hardened actor-bound `POST /internal/ingest` (laptop Chrome `AccountsLibrarySink` push)

Custody invariants enforced in one place:
1. Account routing and `owner_scope` come exclusively from `AccountsCatalog` (never from
   fetcher-supplied `provenance.owner` or `provenance.account_id`).
2. Unmatched or ambiguous files quarantine per-actor to `unmapped:<provider>:<actor>`
   (`owner_scope='private'`, `accounting_role='unmapped'`, `consumers=[]`) with zero
   auto-creation of fake real accounts.
3. Dual-reads Manifest v1 (`artifacts[]`, `artifact_id`) and legacy sidecar (`files[]`),
   verifies SHA-256 and byte caps, propagates `manifest["errors"]` / `manifest["skipped"]`,
   and records capture events under the account's `owner_scope` (never leaking private
   captures under `owner_scope='ledger'`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from accounts_library.catalog import AccountsCatalog
from accounts_library.models import DEFAULT_LEDGER_ID, DocumentRecord
from accounts_library.policy import classify_artifact_family, parse_period_range
from accounts_library.store import LibraryStore

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_MAX_FILES = 250
DEFAULT_MAX_FILE_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_DIAGNOSTICS_BYTES = 4096

_ALLOWED_COMPLETION_STATUSES = frozenset(
    {
        "ok",
        "empty",
        "partial",
        "error",
        "skipped",
        "cancelled",
        "timed_out",
        "login_timeout",
    }
)

_AUTH_HEADER_RE = re.compile(
    r"""(?i)(?:"|')?authorization(?:"|')?\s*[:=]\s*(?:"|')?(?:bearer\s+|basic\s+)?[^\s,;\"'}\]]+(?:"|')?"""
)
_BEARER_RE = re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_COOKIE_HEADER_RE = re.compile(r"""(?i)(?<![A-Za-z0-9_-])(?:"|')?(?:set-)?cookie(?:"|')?\s*[:=][^\r\n]+""")
_SECRET_KV_RE = re.compile(
    r"""(?i)(?:"|')?(\b[A-Za-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|session(?:[_-]?id)?))(?:"|')?\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;\"'}\]]+)"""
)
_JSESSIONID_RE = re.compile(r"(?i);jsessionid=[^/?#\s;\"'<>]+")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:[\\/][^\s\"'<>|;,]+")
_UNC_PATH_RE = re.compile(r"\\\\[^\s\"'<>|;,]+")
_POSIX_PATH_RE = re.compile(r"(?<!://)(?<![A-Za-z0-9_./}>-])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_CARD_NUMBER_RE = re.compile(r"(?<!\d)(?:\d{4}[-\s]?){3}\d{4}(?!\d)")
_LONG_DIGITS_RE = re.compile(r"(?<!\d)\d{8,}(?!\d)")

_UUID_SEG_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_SEG_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_DIGITS_SEG_RE = re.compile(r"^\d{4,}$")
_CARD_LIKE_SEG_RE = re.compile(r"^(?:\d{4}[-xX*]?){3,4}\d{2,4}$")
_OPAQUE_ID_SEG_RE = re.compile(r"^(?=.*\d)[A-Za-z0-9_-]{12,}$")

_SENSITIVE_DIAG_KEY_PARTS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "jsessionid",
    "session_id",
)
_OK_DIAG_SUMMARY_KEYS = frozenset(
    {
        "stage",
        "last_stage",
        "last_step",
        "url_host_path",
        "steps_count",
        "pages",
        "total_s",
        "runner",
        "window_state",
        "exit_code",
        "summary",
    }
)


def _collapse_url_path_segment(seg: str) -> str:
    if not seg:
        return seg
    stem, dot, ext = seg.rpartition(".") if "." in seg else (seg, "", "")
    if ext and len(ext) <= 8 and ext.isalnum():
        target = stem
        suffix = f".{ext}"
    else:
        target = seg
        suffix = ""
    if (
        _DIGITS_SEG_RE.fullmatch(target)
        or _UUID_SEG_RE.fullmatch(target)
        or _HEX_SEG_RE.fullmatch(target)
        or _CARD_LIKE_SEG_RE.fullmatch(target)
        or _OPAQUE_ID_SEG_RE.fullmatch(target)
    ):
        return f"<id>{suffix}"
    return seg


def _sanitize_url_match(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    trailing = ""
    while raw_url and raw_url[-1] in ".,;:)]}":
        trailing = raw_url[-1] + trailing
        raw_url = raw_url[:-1]
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return "[url]" + trailing
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]
    clean_path = _JSESSIONID_RE.sub("", parts.path or "")
    # Strip any remaining matrix params like ;foo=bar on path segments.
    clean_path = re.sub(r";[^/?#]+", "", clean_path)
    if clean_path:
        collapsed = "/".join(_collapse_url_path_segment(s) for s in clean_path.split("/"))
    else:
        collapsed = ""
    rebuilt = urlunsplit((parts.scheme, netloc, collapsed, "", ""))
    return rebuilt + trailing


def sanitize_error_text(raw_message: Any, *, max_len: int = 240) -> str:
    """Scrub auth headers, cookies, tokens, URL secrets/IDs, and local paths from text."""
    msg = str(raw_message or "")
    if not msg.strip():
        return ""
    msg = _AUTH_HEADER_RE.sub("[redacted]", msg)
    msg = _BEARER_RE.sub("[redacted]", msg)
    msg = _COOKIE_HEADER_RE.sub("[redacted]", msg)
    msg = _URL_RE.sub(_sanitize_url_match, msg)
    msg = _JSESSIONID_RE.sub("", msg)
    msg = _SECRET_KV_RE.sub(r"\1=[redacted]", msg)
    msg = _IBAN_RE.sub("<iban>", msg)
    msg = _CARD_NUMBER_RE.sub("<id>", msg)
    msg = _LONG_DIGITS_RE.sub("<id>", msg)
    msg = _WIN_PATH_RE.sub("[path]", msg)
    msg = _UNC_PATH_RE.sub("[path]", msg)
    msg = _POSIX_PATH_RE.sub("[path]", msg)
    msg = re.sub(r"\s+", " ", msg).strip()
    if max_len > 3 and len(msg) > max_len:
        msg = msg[: max_len - 3].rstrip() + "..."
    elif len(msg) > max_len:
        msg = msg[:max_len]
    return msg


def sanitize_stderr_tail(raw_stderr: Any, *, max_lines: int = 5, max_chars: int = 512) -> str:
    """Return a bounded, sanitized tail of the last non-empty stderr lines."""
    if isinstance(raw_stderr, list):
        lines = [str(line) for line in raw_stderr if line is not None]
    elif isinstance(raw_stderr, str):
        lines = raw_stderr.splitlines()
    else:
        return ""
    non_empty = [line for line in lines if line.strip()]
    if not non_empty:
        return ""
    tail = non_empty[-max(1, max_lines) :]
    cleaned_lines = [c for line in tail if (c := sanitize_error_text(line, max_len=240))]
    joined = "\n".join(cleaned_lines)
    if len(joined) > max_chars:
        joined = joined[-max_chars:]
        if "\n" in joined and len(joined) > 64:
            joined = joined.split("\n", 1)[-1]
        if len(joined) > max_chars:
            joined = joined[: max_chars - 3].rstrip() + "..."
    return joined


def sanitize_timings(raw: Any) -> dict[str, float]:
    """Sanitize a timings_s dict to bounded finite float seconds."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, float] = {}
    for idx, (k, v) in enumerate(raw.items()):
        if idx >= 32:
            break
        key = str(k or "").strip()[:64]
        if not key:
            continue
        try:
            num = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(num) and num >= 0.0:
            out[key] = round(num, 3)
    return out


def _is_sensitive_diag_key(key: str) -> bool:
    low = key.lower()
    return any(part in low for part in _SENSITIVE_DIAG_KEY_PARTS)


def _sanitize_diag_value(key: str, val: Any, *, depth: int = 0) -> Any:
    if _is_sensitive_diag_key(key):
        return "[redacted]"
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return round(val, 4) if math.isfinite(val) else None
    if isinstance(val, str):
        if key == "stderr_tail":
            return sanitize_stderr_tail(val, max_lines=5, max_chars=512)
        return sanitize_error_text(val, max_len=512)
    if depth >= 4:
        return sanitize_error_text(val, max_len=160)
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for idx, (sub_k, sub_v) in enumerate(val.items()):
            if idx >= 50:
                out["_truncated_keys"] = True
                break
            clean_k = sanitize_error_text(str(sub_k or ""), max_len=64)
            if not clean_k:
                continue
            out[clean_k] = _sanitize_diag_value(clean_k, sub_v, depth=depth + 1)
        return out
    if isinstance(val, (list, tuple)):
        items = [_sanitize_diag_value(key, item, depth=depth + 1) for item in list(val)[:50]]
        return items
    return sanitize_error_text(val, max_len=240)


def _serialized_byte_len(obj: Any) -> int:
    return len(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def sanitize_diagnostics(
    raw: dict[str, Any] | None,
    *,
    max_bytes: int = DEFAULT_MAX_DIAGNOSTICS_BYTES,
) -> dict[str, Any]:
    """Sanitize a diagnostics dict and enforce a strict serialized UTF-8 byte cap."""
    if not isinstance(raw, dict) or not raw:
        return {}
    cleaned = _sanitize_diag_value("", raw, depth=0)
    if not isinstance(cleaned, dict):
        return {}
    if _serialized_byte_len(cleaned) <= max_bytes:
        return cleaned

    # Pass 1: shrink large string/list/dict values while keeping core fields intact.
    priority_keys = (
        "error_code",
        "exc_type",
        "stage",
        "last_stage",
        "last_step",
        "url_host_path",
        "window_state",
        "exit_code",
        "error",
        "stderr_tail",
    )
    trimmed: dict[str, Any] = dict(cleaned)
    for k in list(trimmed.keys()):
        v = trimmed[k]
        if isinstance(v, str) and len(v) > 256:
            trimmed[k] = v[:253].rstrip() + "..."
        elif isinstance(v, list) and len(v) > 10:
            trimmed[k] = v[-10:]
    trimmed["_truncated"] = True
    if _serialized_byte_len(trimmed) <= max_bytes:
        return trimmed

    # Pass 2: drop non-priority keys largest-first until under cap.
    non_priority = [k for k in trimmed if k not in priority_keys and k != "_truncated"]
    non_priority.sort(key=lambda k: _serialized_byte_len({k: trimmed[k]}), reverse=True)
    for k in non_priority:
        trimmed.pop(k, None)
        if _serialized_byte_len(trimmed) <= max_bytes:
            return trimmed

    # Pass 3: shrink remaining priority values if still oversized.
    for k in reversed(priority_keys):
        if k not in trimmed:
            continue
        v = trimmed[k]
        if isinstance(v, str) and len(v) > 128:
            trimmed[k] = v[:125].rstrip() + "..."
        elif not isinstance(v, (int, float, bool, type(None), str)):
            trimmed.pop(k, None)
        if _serialized_byte_len(trimmed) <= max_bytes:
            return trimmed

    while _serialized_byte_len(trimmed) > max_bytes and len(trimmed) > 1:
        drop_k = next((k for k in reversed(list(trimmed.keys())) if k != "_truncated"), None)
        if drop_k is None:
            break
        trimmed.pop(drop_k, None)
    return trimmed


def _diagnostics_for_status(clean_diag: dict[str, Any], status: str) -> dict[str, Any]:
    if not clean_diag:
        return {}
    if status != "ok":
        return clean_diag
    summary = {
        k: v
        for k, v in clean_diag.items()
        if k in _OK_DIAG_SUMMARY_KEYS and isinstance(v, (str, int, float, bool))
    }
    return summary


def _sanitize_skipped_entry(entry: dict[str, Any]) -> dict[str, Any]:
    cleaned = _sanitize_diag_value("", entry, depth=0)
    return cleaned if isinstance(cleaned, dict) else {}


@dataclass(frozen=True)
class CommitReceipt:
    status: str  # "ok" | "empty" | "partial" | "error"
    ingested: int = 0
    duplicates: int = 0
    matched_count: int = 0
    triage_count: int = 0
    document_ids: tuple[str, ...] = ()
    documents: tuple[dict[str, Any], ...] = ()
    account_ids: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    provider_errors: tuple[str, ...] = ()
    commit_errors: tuple[str, ...] = ()
    skipped: tuple[dict[str, Any], ...] = ()
    owner_scope: str = "private"
    run_id: str = ""
    runner: str = "vnc"
    timings_s: dict[str, float] = field(default_factory=dict)
    diagnostics: dict[str, Any] = field(default_factory=dict)


def extract_routing_facts(prov: dict[str, Any]) -> dict[str, str]:
    """Extract normalized facts-only routing fields from a provenance dict (and optional nested `meta`)."""
    meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}
    return {
        "rel": str(prov.get("rel") or meta.get("rel") or "").strip(),
        "artifact": str(
            prov.get("artifact_id")
            or prov.get("artifact")
            or meta.get("artifact_id")
            or meta.get("artifact")
            or ""
        ).strip(),
        "kind": str(prov.get("kind") or meta.get("kind") or "").strip(),
        "doc_type": str(prov.get("doc_type") or meta.get("doc_type") or "").strip(),
        "owner": str(prov.get("owner") or meta.get("owner") or "").strip(),
    }


def _extract_manifest_items(manifest: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Dual-read Manifest v1 `artifacts[]` (preferred) or legacy sidecar `files[]`."""
    raw_artifacts = manifest.get("artifacts")
    if isinstance(raw_artifacts, list):
        return raw_artifacts
    raw_files = manifest.get("files")
    if isinstance(raw_files, list):
        return raw_files
    return None


def _normalize_item(item: dict[str, Any]) -> tuple[str, str, str, dict[str, Any]]:
    file_id = str(item.get("file_id") or item.get("id") or "").strip()
    filename = Path(str(item.get("filename") or item.get("name") or "")).name
    expected_sha = str(item.get("sha256") or "").strip().lower()
    if isinstance(item.get("provenance"), dict):
        prov = dict(item["provenance"])
        if item.get("artifact_id"):
            prov.setdefault("artifact_id", item["artifact_id"])
    else:
        prov = {
            k: v
            for k, v in item.items()
            if k not in ("file_id", "bytes", "size_bytes", "path")
        }
        meta = item.get("meta")
        if isinstance(meta, dict):
            for mk, mv in meta.items():
                prov.setdefault(mk, mv)
    return file_id, filename, expected_sha, prov


def route_capture_file(
    catalog: AccountsCatalog | None,
    *,
    filename: str,
    provider: str,
    rel: str = "",
    artifact: str = "",
    kind: str = "",
    doc_type: str = "",
    owner: str = "",
    channel: str,
    ledger_id: str,
    actor: str,
    requested_account_id: str | None = None,
) -> dict[str, Any]:
    """Resolve account, owner_scope, accounting_role, and consumers exclusively via catalog or per-actor quarantine."""
    if catalog is not None:
        return catalog.resolve_for_ingest(
            rel_path=filename,
            filename=filename,
            provider=provider,
            rel=rel,
            artifact=artifact,
            kind=kind,
            doc_type=doc_type,
            owner=owner,
            channel=channel,
            ledger_id=ledger_id,
            actor=actor,
            requested_account_id=requested_account_id,
        )
    clean_actor = (actor or "").strip().lower()
    slug = (provider or channel or "unknown").strip().lower()
    quarantine_id = (
        f"unmapped:{slug}:{clean_actor}"
        if clean_actor and clean_actor != "system"
        else f"unmapped:{slug}"
    )
    return {
        "status": "unmapped",
        "candidates": [],
        "quarantine_reason": "no_catalog",
        "account_id": quarantine_id,
        "ledger_id": ledger_id,
        "owner_scope": "private",
        "accounting_role": "unmapped",
        "artifact_family": None,
        "provider": provider or "unknown",
        "channel": channel or "vnc",
        "consumers": [],
    }


def commit_manifest(
    store: LibraryStore,
    catalog: AccountsCatalog | None,
    *,
    actor: str,
    ledger_id: str = DEFAULT_LEDGER_ID,
    provider: str,
    channel: str = "vnc",
    manifest: dict[str, Any],
    fetch_bytes: Callable[[str], bytes],
    requested_account_id: str | None = None,
    window_id: str = "",
    close_doc_id: str = "",
    run_id: str = "",
    runner: str = "vnc",
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    on_file_committed: Callable[[str, DocumentRecord], None] | None = None,
    raise_on_fetch_error: bool = False,
) -> CommitReceipt:
    """Verify, route through catalog, durably commit to SQLite/CAS, and record scoped capture events."""
    clean_actor = (actor or "").strip().lower()
    clean_provider = (provider or manifest.get("provider") or "unknown").strip().lower()
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    clean_run_id = (run_id or str(manifest.get("run_id") or "")).strip()
    clean_runner = (runner or "vnc").strip().lower() or "vnc"
    clean_timings = sanitize_timings(manifest.get("timings_s"))
    raw_diag = manifest.get("diagnostics") if isinstance(manifest.get("diagnostics"), dict) else None
    clean_diagnostics = sanitize_diagnostics(raw_diag)
    items = _extract_manifest_items(manifest)
    if items is None:
        raise ValueError("invalid_manifest_items")
    if len(items) > max_files:
        raise ValueError(f"manifest_too_many_files:{len(items)}>{max_files}")

    provider_errors: list[str] = [
        cleaned
        for e in (manifest.get("errors") or [])
        if str(e).strip() and (cleaned := sanitize_error_text(e))
    ]
    commit_errors: list[str] = []
    skipped: list[dict[str, Any]] = [
        _sanitize_skipped_entry(s) for s in (manifest.get("skipped") or []) if isinstance(s, dict)
    ]
    ingested = 0
    duplicates = 0
    matched_count = 0
    triage_count = 0
    committed_ids: list[str] = []
    committed_docs: list[dict[str, Any]] = []
    touched_accounts: list[str] = []
    touched_scopes: list[str] = []
    total_bytes = 0

    for item in items:
        if not isinstance(item, dict):
            commit_errors.append("invalid_entry")
            continue
        file_id, filename, expected_sha, prov = _normalize_item(item)
        if (
            not file_id
            or not filename
            or not _SAFE_ID_RE.fullmatch(file_id)
            or ".." in file_id
            or not _SHA256_RE.fullmatch(expected_sha)
        ):
            commit_errors.append(f"invalid_metadata:{filename or file_id}")
            continue

        try:
            raw_bytes = fetch_bytes(file_id)
        except FileNotFoundError:
            # Idempotent retry after a prior partial ACK in two-phase collector flow:
            # match an existing active document by (ledger_id, source_sha256) and provenance window_id/file_id.
            if window_id:
                existing_doc_id = store.find_committed_window_file(
                    ledger_id=clean_ledger,
                    window_id=window_id,
                    file_id=file_id,
                    source_sha256=expected_sha,
                )
                if existing_doc_id:
                    duplicates += 1
                    committed_ids.append(existing_doc_id)
                    continue
            commit_errors.append(f"file_missing:{filename}")
            continue
        except Exception as exc:
            if raise_on_fetch_error:
                raise
            commit_errors.append(f"pull_failed:{filename}:{type(exc).__name__}")
            continue

        if not raw_bytes or len(raw_bytes) > max_file_bytes:
            commit_errors.append(f"size_error:{filename}")
            continue
        total_bytes += len(raw_bytes)
        if total_bytes > max_total_bytes:
            commit_errors.append(f"batch_size_exceeded:{filename}")
            break
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha):
            commit_errors.append(f"sha_mismatch:{filename}")
            continue

        facts = extract_routing_facts(prov)
        routed = route_capture_file(
            catalog,
            filename=filename,
            provider=clean_provider,
            rel=facts["rel"],
            artifact=facts["artifact"],
            kind=facts["kind"],
            doc_type=facts["doc_type"],
            owner=facts["owner"],
            channel=channel,
            ledger_id=clean_ledger,
            actor=clean_actor,
            requested_account_id=requested_account_id,
        )
        account_id = str(routed["account_id"])
        scope = str(routed["owner_scope"])
        accounting_role = str(routed["accounting_role"])
        if close_doc_id and routed["status"] == "matched":
            accounting_role = "bind"
        allowed_consumers = list(routed.get("consumers") or [])
        family = str(routed.get("artifact_family") or classify_artifact_family(prov, filename))

        if "period" in prov:
            period_label = str(prov.get("period") or "").strip()
        else:
            period_label = str(manifest.get("month") or "").strip()
        p_start, p_end = parse_period_range(period_label)
        if p_end is None:
            fn_s, fn_e = parse_period_range(filename)
            p_start = p_start or fn_s
            p_end = fn_e

        enriched_prov: dict[str, Any] = {
            **prov,
            "tool": str(prov.get("tool") or "statement-fetch"),
        }
        if window_id:
            enriched_prov["window_id"] = window_id
            enriched_prov["file_id"] = file_id
        if routed.get("quarantine_reason"):
            enriched_prov["quarantine_reason"] = routed["quarantine_reason"]
            if routed.get("candidates"):
                enriched_prov["quarantine_candidates"] = list(routed["candidates"])

        try:
            doc, created = store.ingest_bytes(
                raw_bytes,
                filename=filename,
                account_id=account_id,
                owner_scope=scope,
                uploaded_by=clean_actor,
                provider=clean_provider,
                channel=channel,
                ledger_id=clean_ledger,
                artifact_family=family,
                period_start=p_start,
                period_end=p_end,
                period_label=period_label,
                accounting_role=accounting_role,
                allowed_consumers=allowed_consumers,
                provenance=enriched_prov,
            )
            if created:
                ingested += 1
            else:
                duplicates += 1
            if doc.account_id.startswith("unmapped:"):
                triage_count += 1
            else:
                matched_count += 1
            committed_ids.append(doc.document_id)
            committed_docs.append(
                {
                    "document_id": doc.document_id,
                    "filename": doc.filename,
                    "account_id": doc.account_id,
                    "owner_scope": doc.owner_scope,
                    "artifact_family": doc.artifact_family,
                    "created": bool(created),
                }
            )
            if account_id not in touched_accounts:
                touched_accounts.append(account_id)
            touched_scopes.append(scope)
            if on_file_committed is not None:
                on_file_committed(file_id, doc)
        except Exception as exc:
            commit_errors.append(f"ingest_failed:{filename}:{type(exc).__name__}")

    errors: list[str] = [*provider_errors, *commit_errors]

    # Determine capture event account & owner_scope fail-closed:
    # - Attribute to the single touched account when exactly 1 account received docs.
    # - Never attribute multi-account batch events to an unrelated requested_account_id when 0 docs landed there.
    # - Only 'ledger' if every touched account is 'ledger' (or requested_account_id is a catalog 'ledger' account when 0 files landed); otherwise 'private'.
    if len(touched_accounts) == 1:
        event_account = touched_accounts[0]
    elif requested_account_id and (not touched_accounts or requested_account_id in touched_accounts):
        event_account = requested_account_id
    else:
        event_account = f"unmapped:{clean_provider}:{clean_actor}"
    if touched_scopes:
        event_scope = "ledger" if all(s == "ledger" for s in touched_scopes) else "private"
    elif requested_account_id and catalog is not None:
        req_spec = catalog.get_account(requested_account_id)
        event_scope = req_spec.owner_scope if req_spec is not None and req_spec.owner_scope == "ledger" else "private"
    else:
        event_scope = "private"

    for skip in skipped:
        store.record_capture_event(
            account_id=event_account,
            provider=clean_provider,
            channel=channel,
            actor=clean_actor,
            owner_scope=event_scope,
            ledger_id=clean_ledger,
            status="skipped",
            reason=sanitize_error_text(skip.get("reason") or "skipped"),
            details=skip,
        )

    raw_coverage = manifest.get("coverage")
    has_unexhausted_coverage = False
    if isinstance(raw_coverage, dict):
        has_unexhausted_coverage = any(
            isinstance(v, dict) and (v.get("exhausted") is False or bool(v.get("truncated_reason")))
            for v in raw_coverage.values()
        )
    elif isinstance(raw_coverage, list):
        has_unexhausted_coverage = any(
            isinstance(v, dict) and (v.get("exhausted") is False or bool(v.get("truncated_reason")))
            for v in raw_coverage
        )
    producer_status = str(manifest.get("status") or "").strip().lower()

    total_committed = ingested + duplicates
    if errors and total_committed > 0:
        status = "partial"
    elif errors or (producer_status == "error" and total_committed == 0):
        status = "error"
    elif producer_status in ("partial", "error") or has_unexhausted_coverage:
        status = "partial"
    elif total_committed == 0:
        status = "empty"
    else:
        status = "ok"

    sanitized_commit_errors = [sanitize_error_text(e) for e in commit_errors if sanitize_error_text(e)]
    sanitized_errors = [*provider_errors, *sanitized_commit_errors]
    stored_diagnostics = _diagnostics_for_status(clean_diagnostics, status)

    details: dict[str, Any] = {"runner": clean_runner}
    if clean_run_id:
        details["run_id"] = clean_run_id
    if window_id:
        details["window_id"] = window_id
    if sanitized_errors:
        details["errors"] = sanitized_errors
    if touched_accounts:
        details["accounts"] = touched_accounts
    if committed_docs:
        details["documents"] = committed_docs
    if skipped:
        details["skipped"] = skipped
    if clean_timings:
        details["timings_s"] = clean_timings
    if stored_diagnostics:
        details["diagnostics"] = stored_diagnostics

    store.record_capture_event(
        account_id=event_account,
        provider=clean_provider,
        channel=channel,
        actor=clean_actor,
        owner_scope=event_scope,
        ledger_id=clean_ledger,
        status=status,
        reason=sanitize_error_text("; ".join(sanitized_errors[:5]), max_len=500),
        document_count=total_committed,
        details=details,
    )

    target_account_ids = _resolve_target_accounts(
        store,
        catalog,
        ledger_id=clean_ledger,
        actor=clean_actor,
        provider=clean_provider,
        requested_account_id=requested_account_id,
        touched_accounts=touched_accounts,
    )
    validated_touched = _resolve_target_accounts(
        store,
        catalog,
        ledger_id=clean_ledger,
        actor=clean_actor,
        provider=clean_provider,
        touched_accounts=touched_accounts,
    )

    raw_coverage = manifest.get("coverage")
    if isinstance(raw_coverage, (dict, list)) and raw_coverage:
        apply_coverage_updates(
            store,
            catalog=catalog,
            ledger_id=clean_ledger,
            actor=clean_actor,
            provider=clean_provider,
            coverage=raw_coverage,
            requested_from=str(
                manifest.get("requested_from") or manifest.get("from_date") or manifest.get("period_start") or ""
            ).strip(),
            requested_to=str(
                manifest.get("requested_to") or manifest.get("to_date") or manifest.get("period_end") or ""
            ).strip(),
            status=status,
            run_id=clean_run_id or window_id,
            default_account_ids=target_account_ids,
        )

    if status in ("ok", "empty") and target_account_ids:
        store.touch_accounts_last_synced(target_account_ids, ledger_id=clean_ledger, actor=clean_actor)
    elif status == "partial" and validated_touched:
        store.touch_accounts_last_synced(validated_touched, ledger_id=clean_ledger, actor=clean_actor)

    return CommitReceipt(
        status=status,
        ingested=ingested,
        duplicates=duplicates,
        matched_count=matched_count,
        triage_count=triage_count,
        document_ids=tuple(committed_ids),
        documents=tuple(committed_docs),
        account_ids=tuple(touched_accounts),
        errors=tuple(sanitized_errors),
        provider_errors=tuple(provider_errors),
        commit_errors=tuple(sanitized_commit_errors),
        skipped=tuple(skipped),
        owner_scope=event_scope,
        run_id=clean_run_id,
        runner=clean_runner,
        timings_s=clean_timings,
        diagnostics=stored_diagnostics,
    )


def _resolve_target_accounts(
    store: LibraryStore,
    catalog: AccountsCatalog | None,
    *,
    ledger_id: str,
    actor: str,
    provider: str,
    requested_account_id: str | None = None,
    touched_accounts: Iterable[str] = (),
    explicit_account_ids: Iterable[str] = (),
) -> list[str]:
    """Resolve validated, actor-writable, provider-matching, non-unmapped target accounts from run evidence."""
    candidates: list[str] = []
    seen: set[str] = set()
    raw_items: list[str | None] = [requested_account_id, *touched_accounts, *explicit_account_ids]
    for raw in raw_items:
        aid = str(raw or "").strip()
        if not aid or aid.lower().startswith("unmapped:") or aid in seen:
            continue
        seen.add(aid)
        candidates.append(aid)
    if not candidates:
        return []

    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    clean_actor = (actor or "").strip().lower()
    clean_provider = (provider or "").strip().lower()
    if not clean_actor:
        return []

    resolved: list[str] = []
    for aid in candidates:
        acct = store.get_account_row(aid)
        if acct is not None:
            acct_ledger = str(acct.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
            acct_scope = str(acct.get("owner_scope") or "").strip().lower()
            effective_owner = str(acct.get("owner_person") or acct.get("created_by") or "").strip().lower()
            writable = (
                clean_actor == "system"
                or acct_scope == "ledger"
                or (acct_scope == "private" and effective_owner == clean_actor)
            )
            acct_prov = str(acct.get("provider") or "").strip().lower()
            prov_ok = not clean_provider or acct_prov == clean_provider
            if acct_ledger == clean_ledger and writable and prov_ok:
                resolved.append(aid)
            continue

        if catalog is not None:
            spec = catalog.get_account(aid)
            if spec is not None:
                spec_ledger = str(getattr(spec, "ledger_id", DEFAULT_LEDGER_ID) or DEFAULT_LEDGER_ID).strip().lower()
                spec_scope = str(getattr(spec, "owner_scope", "") or "").strip().lower()
                spec_owner = str(getattr(spec, "owner_person", "") or "").strip().lower()
                writable = (
                    clean_actor == "system"
                    or spec_scope == "ledger"
                    or (spec_scope == "private" and spec_owner == clean_actor)
                )
                spec_prov = str(getattr(spec, "provider", "") or "").strip().lower()
                prov_ok = not clean_provider or spec_prov == clean_provider
                if spec_ledger == clean_ledger and writable and prov_ok:
                    resolved.append(aid)
    return resolved


def apply_coverage_updates(
    store: LibraryStore,
    *,
    catalog: AccountsCatalog | None = None,
    ledger_id: str = DEFAULT_LEDGER_ID,
    actor: str,
    provider: str,
    coverage: dict[str, Any] | list[dict[str, Any]],
    requested_from: str = "",
    requested_to: str = "",
    status: str = "ok",
    run_id: str = "",
    default_account_id: str = "",
    default_account_ids: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Persist `provider_sync_state` (and any explicit `coverage_marks`) from a completion/manifest `coverage` payload.

    Shared by BOTH Hosted VNC `commit_manifest()` and Laptop Chrome `record_ingest_completion()`
    so both runners update `provider_sync_state` identically.
    """
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    clean_actor = (actor or "").strip().lower()
    clean_provider = (provider or "").strip().lower()
    if not clean_actor or not clean_provider:
        return []

    resolved_defaults: list[str] = []
    for raw_aid in default_account_ids or ():
        clean_aid = str(raw_aid or "").strip()
        if clean_aid and clean_aid not in resolved_defaults:
            resolved_defaults.append(clean_aid)
    if not resolved_defaults and (default_account_id or "").strip():
        resolved_defaults.append(default_account_id.strip())
    single_mark_default = (default_account_id or "").strip() or (
        resolved_defaults[0] if len(resolved_defaults) == 1 else ""
    )

    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(coverage, dict):
        # Support either `{artifact_id: {...}}` or `{"artifacts": {...}, "marks": [...]}`
        if isinstance(coverage.get("artifacts"), dict):
            for aid, info in coverage["artifacts"].items():
                if isinstance(info, dict):
                    entries.append((str(aid).strip(), info))
        elif isinstance(coverage.get("artifacts"), list):
            for info in coverage["artifacts"]:
                if isinstance(info, dict):
                    aid = str(info.get("artifact_id") or info.get("artifact") or info.get("id") or "").strip()
                    if aid:
                        entries.append((aid, info))
        else:
            for k, v in coverage.items():
                if k in ("marks", "coverage_marks"):
                    continue
                if isinstance(v, dict):
                    entries.append((str(k).strip(), v))
        raw_marks = coverage.get("marks") or coverage.get("coverage_marks")
        if isinstance(raw_marks, list):
            for m in raw_marks:
                if not isinstance(m, dict):
                    continue
                m_acct_raw = str(m.get("account_id") or single_mark_default or "").strip()
                m_fam = str(m.get("artifact_family") or m.get("artifact_id") or "").strip()
                m_period = str(m.get("period") or "").strip()
                m_state = str(m.get("state") or "").strip().lower()
                if not (m_acct_raw and m_fam and m_period and m_state in ("unavailable", "beyond_lookback")):
                    continue
                allowed_mark_accts = _resolve_target_accounts(
                    store,
                    catalog,
                    ledger_id=clean_ledger,
                    actor=clean_actor,
                    provider=clean_provider,
                    explicit_account_ids=[m_acct_raw],
                )
                if not allowed_mark_accts:
                    continue
                try:
                    store.upsert_coverage_mark(
                        ledger_id=clean_ledger,
                        account_id=allowed_mark_accts[0],
                        artifact_family=m_fam,
                        period=m_period,
                        state=m_state,
                        reason=sanitize_error_text(str(m.get("reason") or "")),
                        run_id=run_id,
                        actor=clean_actor,
                    )
                except PermissionError:
                    continue
    elif isinstance(coverage, list):
        for info in coverage:
            if isinstance(info, dict):
                aid = str(info.get("artifact_id") or info.get("artifact") or info.get("id") or "").strip()
                if aid:
                    entries.append((aid, info))

    updated: list[dict[str, Any]] = []
    for aid, info in entries:
        if not aid:
            continue
        exhausted = bool(info.get("exhausted", False))
        raw_cf = str(info.get("covered_from") or "").strip()
        raw_ct = str(info.get("covered_to") or "").strip()
        cf = raw_cf or (requested_from if (exhausted or "covered_from" not in info) else "")
        ct = raw_ct or (requested_to if (exhausted or "covered_to" not in info) else "")
        art_status = str(info.get("status") or status or "ok").strip()

        raw_explicit_ids: list[str] = []
        raw_entry_ids = info.get("account_ids")
        if isinstance(raw_entry_ids, (list, tuple)):
            for raw_aid in raw_entry_ids:
                clean_aid = str(raw_aid or "").strip()
                if clean_aid and clean_aid not in raw_explicit_ids:
                    raw_explicit_ids.append(clean_aid)
        if not raw_explicit_ids:
            single_aid = str(info.get("account_id") or "").strip()
            if single_aid:
                raw_explicit_ids = [single_aid]

        if raw_explicit_ids:
            entry_account_ids = _resolve_target_accounts(
                store,
                catalog,
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                explicit_account_ids=raw_explicit_ids,
            )
            if not entry_account_ids:
                continue
        elif resolved_defaults:
            entry_account_ids = _resolve_target_accounts(
                store,
                catalog,
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                explicit_account_ids=resolved_defaults,
            )
            if not entry_account_ids:
                continue
        else:
            entry_account_ids = [""]

        extra_details = {
            k: v
            for k, v in info.items()
            if k
            not in (
                "artifact_id",
                "artifact",
                "id",
                "account_id",
                "account_ids",
                "covered_from",
                "covered_to",
                "exhausted",
                "status",
            )
        }
        if run_id:
            extra_details["last_run_id"] = run_id
        for entry_acct in entry_account_ids:
            rec = store.upsert_provider_sync_state(
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                artifact_id=aid,
                account_id=entry_acct,
                covered_from=cf,
                covered_to=ct,
                exhausted=exhausted,
                last_status=art_status,
                details=extra_details,
            )
            updated.append(rec)
    return updated


def record_ingest_completion(
    store: LibraryStore,
    catalog: AccountsCatalog | None,
    *,
    actor: str,
    ledger_id: str = DEFAULT_LEDGER_ID,
    provider: str,
    channel: str = "push",
    run_id: str = "",
    requested_from: str = "",
    requested_to: str = "",
    artifacts: list[str] | tuple[str, ...] = (),
    status: str = "ok",
    ingested_count: int = 0,
    coverage: dict[str, Any] | list[dict[str, Any]] | None = None,
    errors: list[str] | tuple[str, ...] = (),
    skipped: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    account_id: str | None = None,
    documents: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    account_ids: list[str] | tuple[str, ...] = (),
    timings_s: dict[str, Any] | None = None,
    diagnostics: dict[str, Any] | None = None,
    runner: str = "",
    window_id: str = "",
) -> dict[str, Any]:
    """Unified completion handler for Laptop Chrome (`POST /api/ingest/complete`, `/internal/ingest/complete`, `/collector/ingest/complete`)."""
    clean_actor = (actor or "").strip().lower()
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    clean_provider = (provider or "").strip().lower()
    clean_runner = (runner or "").strip().lower()
    clean_window_id = (window_id or "").strip()
    clean_status = (status or "ok").strip().lower()
    if clean_status not in _ALLOWED_COMPLETION_STATUSES:
        clean_status = "error" if errors else ("ok" if ingested_count > 0 else "empty")

    clean_errors = [
        cleaned
        for e in (errors or ())
        if str(e).strip() and (cleaned := sanitize_error_text(e))
    ]
    clean_skipped = [_sanitize_skipped_entry(s) for s in (skipped or ()) if isinstance(s, dict)]
    clean_artifacts = [str(a).strip() for a in (artifacts or ()) if str(a).strip()]
    clean_timings = sanitize_timings(timings_s)
    clean_diagnostics = sanitize_diagnostics(diagnostics)
    stored_diagnostics = _diagnostics_for_status(clean_diagnostics, clean_status)

    doc_account_ids: list[str] = []
    for doc_entry in documents or ():
        if isinstance(doc_entry, dict):
            da = str(doc_entry.get("account_id") or "").strip()
            if da and da not in doc_account_ids:
                doc_account_ids.append(da)
    explicit_account_ids = [str(a).strip() for a in (account_ids or ()) if str(a).strip()]

    target_account_ids = _resolve_target_accounts(
        store,
        catalog,
        ledger_id=clean_ledger,
        actor=clean_actor,
        provider=clean_provider,
        requested_account_id=account_id,
        touched_accounts=doc_account_ids,
        explicit_account_ids=explicit_account_ids,
    )
    validated_doc_accounts = _resolve_target_accounts(
        store,
        catalog,
        ledger_id=clean_ledger,
        actor=clean_actor,
        provider=clean_provider,
        touched_accounts=doc_account_ids,
    )

    updated_states: list[dict[str, Any]] = []
    if coverage:
        updated_states = apply_coverage_updates(
            store,
            catalog=catalog,
            ledger_id=clean_ledger,
            actor=clean_actor,
            provider=clean_provider,
            coverage=coverage,
            requested_from=requested_from,
            requested_to=requested_to,
            status=clean_status,
            run_id=run_id,
            default_account_ids=target_account_ids,
        )

    # Determine scoped account & owner_scope fail-closed across all touched/target/coverage accounts.
    coverage_account_ids: list[str] = []
    for st in updated_states:
        st_aid = str(st.get("account_id") or "").strip()
        if st_aid and st_aid not in coverage_account_ids:
            coverage_account_ids.append(st_aid)
    if isinstance(coverage, dict):
        raw_marks = coverage.get("marks") or coverage.get("coverage_marks")
        if isinstance(raw_marks, list):
            for raw_m in raw_marks:
                if isinstance(raw_m, dict):
                    m_aid = str(raw_m.get("account_id") or "").strip()
                    if m_aid and m_aid not in coverage_account_ids:
                        coverage_account_ids.append(m_aid)

    all_candidate_accounts: list[str] = []
    for aid in [*target_account_ids, *explicit_account_ids, *doc_account_ids, *coverage_account_ids]:
        if aid and aid not in all_candidate_accounts:
            all_candidate_accounts.append(aid)

    touched_scopes: list[str] = []
    for aid in all_candidate_accounts:
        if aid.lower().startswith("unmapped:"):
            touched_scopes.append("private")
            continue
        spec = catalog.get_account(aid) if catalog is not None else None
        if spec is not None and spec.ledger_id == clean_ledger:
            touched_scopes.append(spec.owner_scope)
        else:
            row = store.get_account_row(aid, ledger_id=clean_ledger)
            touched_scopes.append(str(row["owner_scope"]) if row is not None else "private")
    event_scope = "ledger" if (touched_scopes and all(s == "ledger" for s in touched_scopes)) else "private"

    req_clean = (account_id or "").strip()
    if req_clean and req_clean in target_account_ids and (len(all_candidate_accounts) <= 1 or event_scope == "ledger"):
        event_account = req_clean
    elif len(target_account_ids) == 1 and len(all_candidate_accounts) <= 1:
        event_account = target_account_ids[0]
    else:
        event_account = f"unmapped:{clean_provider}:{clean_actor}"

    if clean_status in ("ok", "empty") and target_account_ids:
        store.touch_accounts_last_synced(target_account_ids, ledger_id=clean_ledger, actor=clean_actor)
    elif clean_status == "partial" and validated_doc_accounts:
        store.touch_accounts_last_synced(validated_doc_accounts, ledger_id=clean_ledger, actor=clean_actor)

    period_label = ""
    if requested_from and requested_to:
        period_label = f"{requested_from}_to_{requested_to}"
    elif requested_to:
        period_label = requested_to

    details: dict[str, Any] = {
        "run_id": run_id,
        "requested_from": requested_from,
        "requested_to": requested_to,
        "artifacts": clean_artifacts,
    }
    if clean_runner:
        details["runner"] = clean_runner
    if clean_window_id:
        details["window_id"] = clean_window_id
    if clean_errors:
        details["errors"] = clean_errors
    if clean_skipped:
        details["skipped"] = clean_skipped
    if coverage:
        details["coverage"] = sanitize_diagnostics(
            coverage if isinstance(coverage, dict) else {"entries": coverage}
        )
    if clean_timings:
        details["timings_s"] = clean_timings
    if stored_diagnostics:
        details["diagnostics"] = stored_diagnostics

    event_rec = store.record_capture_event(
        account_id=event_account,
        provider=clean_provider,
        channel=channel,
        actor=clean_actor,
        owner_scope=event_scope,
        ledger_id=clean_ledger,
        status=clean_status,
        reason=sanitize_error_text("; ".join(clean_errors[:5]), max_len=500),
        period_label=period_label,
        document_count=max(0, int(ingested_count or 0)),
        details=details,
    )

    return {
        "ok": True,
        "run_id": run_id,
        "runner": clean_runner,
        "provider": clean_provider,
        "status": clean_status,
        "ingested_count": max(0, int(ingested_count or 0)),
        "event_id": event_rec.id,
        "sync_states": updated_states,
        "errors": clean_errors,
        "skipped": clean_skipped,
        "timings_s": clean_timings,
        "diagnostics": stored_diagnostics,
    }
