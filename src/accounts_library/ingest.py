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
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from accounts_library.catalog import AccountsCatalog, quarantine_account_id
from accounts_library.channels import NON_PRIMARY_CHANNELS, RUNNER_DELIVERY_CHANNELS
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
_FATAL_COVERAGE_STATUSES = frozenset(
    {
        "error",
        "failed",
        "cancelled",
        "timed_out",
        "login_timeout",
    }
)
_AMBIGUOUS_DELIVERY_ERROR_RE = re.compile(
    r"(?i)\b(?:sink|upload|deliver(?:y|ed)?|ingest(?:_failed)?|sha_mismatch|file_missing|"
    r"sha256\s*mismatch|urlopen|timed?\s*out|remote\s+end\s+closed|connection\s+(?:reset|refused|aborted)|"
    r"redirect|pull_failed|size_error|batch_size_exceeded|commit_failed|http\s*[345]\d\d|status\s*[45]\d\d)\b"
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
    "account_ref",
    "by_account",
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
        "milestones",
        "ui_probes",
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
    #: Full-listing runs only: the accounts the login showed when none of them is the requested one.
    other_accounts: tuple[str, ...] = ()
    #: Full-listing runs only: per account, how many documents the portal listed and how many were new.
    account_checks: dict[str, dict[str, int]] = field(default_factory=dict)


ALREADY_HELD_PREFIX = "already_held:"


def held_filenames(skipped: Any) -> list[str]:
    """Filenames a runner skipped because the library already holds them (``already_held:<name>``)."""
    out: list[str] = []
    for entry in skipped if isinstance(skipped, list) else ():
        reason = str(entry.get("reason") or "") if isinstance(entry, dict) else ""
        if not reason.startswith(ALREADY_HELD_PREFIX):
            continue
        name = Path(reason[len(ALREADY_HELD_PREFIX):].strip().replace("\\", "/")).name.strip()
        if name and len(name) <= 256 and name not in out:
            out.append(name)
    return out


def summarize_full_listing(
    store: LibraryStore,
    catalog: AccountsCatalog | None = None,
    *,
    actor: str,
    ledger_id: str,
    provider: str,
    requested_account_id: str | None,
    committed_docs: Sequence[dict[str, Any]],
    skipped: Any,
) -> tuple[dict[str, dict[str, int]], tuple[str, ...]]:
    """What a whole-history listing showed: per-account counts, and the other accounts on a wrong login.

    Every document the portal listed was either committed now or skipped as already held, so the
    two together are the portal's whole list for each account the login can see. When the account
    the run was started for is not among them, the person signed in with another account's login.
    """
    seen: dict[str, int] = {}
    new: dict[str, int] = {}
    for doc in committed_docs:
        aid = str(doc.get("account_id") or "")
        if not aid or aid.startswith("unmapped:"):
            continue
        seen[aid] = seen.get(aid, 0) + 1
        if doc.get("created"):
            new[aid] = new.get(aid, 0) + 1
    names = held_filenames(skipped)
    if names:
        held = store.account_ids_for_filenames(actor, provider=provider, filenames=names, ledger_id=ledger_id)
        for name in names:
            aid = held.get(name, "")
            if aid and not aid.startswith("unmapped:"):
                seen[aid] = seen.get(aid, 0) + 1
    # Name and count only accounts the person may see (a ledger account, or their own private one),
    # judged fail-closed across the stored account and the live catalog.
    clean_actor = (actor or "").strip().lower()
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    for aid in list(seen):
        meta = _lookup_account_meta(store, catalog, aid, ledger_id=clean_ledger)
        scope, owner = (meta[0], meta[1]) if meta is not None else ("", "")
        if not (scope == "ledger" or (scope == "private" and owner == clean_actor)):
            seen.pop(aid)
    requested = (requested_account_id or "").strip()
    others = tuple(sorted(seen)) if requested and seen and requested not in seen else ()
    checks = {aid: {"seen": n, "new": new.get(aid, 0)} for aid, n in sorted(seen.items())}
    return checks, others


def extract_routing_facts(prov: dict[str, Any]) -> dict[str, str]:
    """Extract normalized facts-only routing fields from a provenance dict (and optional nested `meta`)."""
    meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}

    def _str_or_empty(*vals: Any) -> str:
        for v in vals:
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    return {
        "rel": _str_or_empty(prov.get("rel"), meta.get("rel")),
        "artifact": _str_or_empty(
            prov.get("artifact_id"),
            prov.get("artifact"),
            meta.get("artifact_id"),
            meta.get("artifact"),
        ),
        "kind": _str_or_empty(prov.get("kind"), meta.get("kind")),
        "doc_type": _str_or_empty(prov.get("doc_type"), meta.get("doc_type")),
        "owner": _str_or_empty(prov.get("owner"), meta.get("owner")),
    }


def extract_routing_rel_path(
    filename: str,
    prov: dict[str, Any] | None = None,
    *,
    legacy_vault_path: str | None = None,
) -> str:
    """Resolve the canonical relative path used for catalog routing."""
    prov_dict = prov if isinstance(prov, dict) else {}
    meta = prov_dict.get("meta") if isinstance(prov_dict.get("meta"), dict) else {}
    for val in (
        legacy_vault_path,
        prov_dict.get("relative_path"),
        meta.get("relative_path"),
        filename,
    ):
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def extract_document_routing_inputs(
    doc: Any, prov: dict[str, Any] | None = None
) -> dict[str, str]:
    """Extract consistent routing inputs (`rel_path`, `filename`, `provider`, and facts) for a stored document."""
    if prov is None:
        try:
            parsed_prov = json.loads(getattr(doc, "provenance_json", None) or "{}")
            prov = parsed_prov if isinstance(parsed_prov, dict) else {}
        except ValueError:
            prov = {}
    meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}

    def _str_or_empty(*vals: Any) -> str:
        for v in vals:
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    filename = _str_or_empty(getattr(doc, "filename", None))
    rel_path = extract_routing_rel_path(
        filename,
        prov,
        legacy_vault_path=getattr(doc, "legacy_vault_path", None),
    )
    provider = _str_or_empty(
        getattr(doc, "provider", None),
        prov.get("provider"),
        meta.get("provider"),
    )
    facts = extract_routing_facts(prov)
    return {
        "rel_path": rel_path,
        "filename": filename,
        "provider": provider,
        **facts,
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
        if item.get("relative_path"):
            prov.setdefault("relative_path", item["relative_path"])
        sibling_meta = item.get("meta")
        if isinstance(sibling_meta, dict) and sibling_meta:
            existing_meta = prov.get("meta")
            if isinstance(existing_meta, dict):
                merged_meta = dict(sibling_meta)
                merged_meta.update(existing_meta)
                prov["meta"] = merged_meta
            else:
                prov["meta"] = dict(sibling_meta)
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
    rel_path: str | None = None,
    rel: str = "",
    artifact: str = "",
    kind: str = "",
    doc_type: str = "",
    owner: str = "",
    channel: str,
    ledger_id: str,
    actor: str,
    requested_account_id: str | None = None,
    exclude_restricted: bool = False,
) -> dict[str, Any]:
    """Resolve account, owner_scope, accounting_role, and consumers exclusively via catalog or per-actor quarantine."""
    if catalog is not None:
        return catalog.resolve_for_ingest(
            rel_path=(rel_path or filename),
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
            exclude_restricted=exclude_restricted,
        )
    clean_actor = (actor or "").strip().lower()
    slug = (provider or channel or "unknown").strip().lower()
    quarantine_id = quarantine_account_id(slug, clean_actor, ledger_id=ledger_id)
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


DOC_TITLE_MAX = 160


def clean_doc_title(raw: Any) -> str | None:
    """A producer-supplied display title: single line, printable, bounded; None when absent."""
    if not isinstance(raw, str):
        return None
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in raw).split())
    if not text:
        return None
    return text if len(text) <= DOC_TITLE_MAX else text[: DOC_TITLE_MAX - 1].rstrip() + "…"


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
    full_listing: bool = False,
    authorize_background_actor: bool = False,
) -> CommitReceipt:
    """Verify, route through catalog, durably commit to SQLite/CAS, and record scoped capture events.

    ``full_listing`` marks a run that listed the portal's whole history (an on-demand postbox check):
    its event then records per-account counts, and a login that showed only other accounts is named
    instead of marking the requested account checked.
    """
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
    blocked_artifacts: set[str] = set()
    blocked_families: set[str] = set()
    block_all_coverage = False
    unknown_family = False

    def _route_item(filename: str, prov: dict[str, Any]) -> tuple[dict[str, Any], str]:
        facts = extract_routing_facts(prov)
        routed = route_capture_file(
            catalog,
            filename=filename,
            rel_path=extract_routing_rel_path(filename, prov),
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
        family = str(routed.get("artifact_family") or classify_artifact_family(prov, filename))
        return routed, family

    def _mark_item_unsupported(item_obj: Any, family_name: str = "") -> None:
        nonlocal block_all_coverage, unknown_family
        if not isinstance(item_obj, dict):
            block_all_coverage = True
            return
        # Batch cutoffs include unvisited items. Resolve their family just as
        # for a fetched file so family-only marks cannot hide a failed month.
        _, filename, _, prov = _normalize_item(item_obj)
        art = _item_reliable_artifact_id(item_obj, prov)
        if not art:
            block_all_coverage = True
            return
        blocked_artifacts.add(art.lower())
        if not family_name and filename:
            _, family_name = _route_item(filename, prov)
        if family_name:
            blocked_families.add(family_name.strip().lower())
        else:
            # Without a filename we cannot attribute family-only marks. Keep
            # independent evidence explicitly keyed by a different artifact.
            unknown_family = True

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            commit_errors.append("invalid_entry")
            block_all_coverage = True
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
            _mark_item_unsupported(item)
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
                    existing_binding = store.get_active_binding(existing_doc_id)
                    if existing_binding is not None:
                        if existing_binding.account_id.startswith("unmapped:"):
                            triage_count += 1
                            _mark_item_unsupported(item)
                        else:
                            matched_count += 1
                            if existing_binding.account_id not in touched_accounts:
                                touched_accounts.append(existing_binding.account_id)
                            touched_scopes.append(existing_binding.owner_scope)
                    continue
            commit_errors.append(f"file_missing:{filename}")
            _mark_item_unsupported(item)
            continue
        except Exception as exc:
            if raise_on_fetch_error:
                raise
            commit_errors.append(f"pull_failed:{filename}:{type(exc).__name__}")
            _mark_item_unsupported(item)
            continue

        if not raw_bytes or len(raw_bytes) > max_file_bytes:
            commit_errors.append(f"size_error:{filename}")
            _mark_item_unsupported(item)
            continue
        total_bytes += len(raw_bytes)
        if total_bytes > max_total_bytes:
            commit_errors.append(f"batch_size_exceeded:{filename}")
            for remaining_item in items[idx:]:
                _mark_item_unsupported(remaining_item)
            break
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha):
            commit_errors.append(f"sha_mismatch:{filename}")
            _mark_item_unsupported(item)
            continue

        routed, family = _route_item(filename, prov)
        account_id = str(routed["account_id"])
        scope = str(routed["owner_scope"])
        accounting_role = str(routed["accounting_role"])
        allowed_consumers = list(routed.get("consumers") or [])
        primary_channel = str(routed.get("primary_channel") or "").strip().lower()
        if (
            routed["status"] == "matched"
            and not close_doc_id
            and not routed.get("explicit_accounting_role")
            and channel.strip().lower() in RUNNER_DELIVERY_CHANNELS
            and family == "credit_card_statement"
            and primary_channel
            and primary_channel not in NON_PRIMARY_CHANNELS
        ):
            accounting_role = "archive"
        if close_doc_id and routed["status"] == "matched":
            accounting_role = "bind"

        prov_meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}
        if "period" in prov:
            period_label = prov["period"].strip() if isinstance(prov.get("period"), str) else ""
        elif "period" in prov_meta:
            period_label = prov_meta["period"].strip() if isinstance(prov_meta.get("period"), str) else ""
        else:
            raw_month = manifest.get("month")
            period_label = raw_month.strip() if isinstance(raw_month, str) else ""
        p_start, p_end = parse_period_range(period_label)
        if p_end is None:
            fn_s, fn_e = parse_period_range(filename)
            p_start = p_start or fn_s
            p_end = fn_e

        raw_tool = prov.get("tool")
        enriched_prov: dict[str, Any] = {
            **prov,
            "tool": raw_tool.strip() if isinstance(raw_tool, str) and raw_tool.strip() else "statement-fetch",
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
                title=clean_doc_title(prov.get("title")) or clean_doc_title(prov_meta.get("title")),
                accounting_role=accounting_role,
                allowed_consumers=allowed_consumers,
                provenance=enriched_prov,
                authorize_background_actor=authorize_background_actor,
            )
            if created:
                ingested += 1
            else:
                duplicates += 1
            if doc.account_id.startswith("unmapped:"):
                triage_count += 1
                _mark_item_unsupported(item, doc.artifact_family)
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
        except PermissionError as exc:
            if authorize_background_actor and str(exc).startswith("forbidden_ledger:"):
                raise
            commit_errors.append(f"ingest_failed:{filename}:{type(exc).__name__}")
            _mark_item_unsupported(item, family)
        except Exception as exc:
            commit_errors.append(f"ingest_failed:{filename}:{type(exc).__name__}")
            _mark_item_unsupported(item, family)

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
        event_account = quarantine_account_id(clean_provider, clean_actor, ledger_id=clean_ledger)
    if touched_scopes:
        if any(s == "restricted" for s in touched_scopes):
            event_scope = "restricted"
        else:
            event_scope = "ledger" if all(s == "ledger" for s in touched_scopes) else "private"
    elif requested_account_id:
        req_meta = _lookup_account_meta(store, catalog, requested_account_id, ledger_id=clean_ledger)
        if req_meta is not None and req_meta[0] == "restricted":
            event_scope = "restricted"
        elif req_meta is not None and req_meta[0] == "ledger":
            event_scope = "ledger"
        else:
            event_scope = "private"
    else:
        event_scope = "private"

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

    account_checks: dict[str, dict[str, int]] = {}
    other_accounts: tuple[str, ...] = ()
    if full_listing and status in ("ok", "empty"):
        account_checks, other_accounts = summarize_full_listing(
            store,
            catalog,
            actor=clean_actor,
            ledger_id=clean_ledger,
            provider=clean_provider,
            requested_account_id=requested_account_id,
            committed_docs=committed_docs,
            skipped=manifest.get("skipped"),
        )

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
    if account_checks:
        details["account_checks"] = account_checks
        # The event is only as shared as the most private account it counts.
        check_scopes = {
            (meta[0] if meta is not None else "restricted")
            for aid in account_checks
            for meta in [_lookup_account_meta(store, catalog, aid, ledger_id=clean_ledger)]
        }
        if "restricted" in check_scopes:
            event_scope = "restricted"
        elif "private" in check_scopes and event_scope != "restricted":
            event_scope = "private"
    if other_accounts:
        details["other_accounts"] = list(other_accounts)
        if not touched_accounts:
            # Nothing landed and the requested account was not shown: the run belongs to what it saw.
            event_account = (
                next(iter(account_checks))
                if len(account_checks) == 1
                else quarantine_account_id(clean_provider, clean_actor, ledger_id=clean_ledger)
            )

    target_account_ids = _resolve_target_accounts(
        store,
        catalog,
        ledger_id=clean_ledger,
        actor=clean_actor,
        provider=clean_provider,
        requested_account_id=None if other_accounts else requested_account_id,
        touched_accounts=touched_accounts,
        explicit_account_ids=tuple(account_checks),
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
    gated_coverage = (
        gate_coverage_updates(
            raw_coverage,
            status=status,
            blocked_artifacts=blocked_artifacts,
            blocked_families=blocked_families,
            unknown_family=unknown_family,
            block_all=block_all_coverage,
        )
        if isinstance(raw_coverage, (dict, list)) and raw_coverage
        else None
    )
    raw_observed = manifest.get("observed")

    with store.atomic_write(
        actor=clean_actor,
        ledger_id=clean_ledger,
        authorize_background_actor=authorize_background_actor,
    ) as tx_conn:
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
            _conn=tx_conn,
        )

        if gated_coverage:
            apply_coverage_updates(
                store,
                catalog=catalog,
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                coverage=gated_coverage,
                requested_from=str(
                    manifest.get("requested_from") or manifest.get("from_date") or manifest.get("period_start") or ""
                ).strip(),
                requested_to=str(
                    manifest.get("requested_to") or manifest.get("to_date") or manifest.get("period_end") or ""
                ).strip(),
                status=status,
                run_id=clean_run_id or window_id,
                default_account_ids=target_account_ids,
                _conn=tx_conn,
            )

        if isinstance(raw_observed, dict) and raw_observed:
            store.record_observed_portal(
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                observed=raw_observed,
                run_id=clean_run_id or window_id,
                runner=clean_runner,
                _conn=tx_conn,
            )

        if status in ("ok", "empty") and not block_all_coverage and triage_count == 0 and not blocked_artifacts and target_account_ids:
            store.touch_accounts_last_synced(
                target_account_ids,
                ledger_id=clean_ledger,
                actor=clean_actor,
                _conn=tx_conn,
            )
        elif status in ("ok", "partial") and not block_all_coverage and validated_touched:
            store.touch_accounts_last_synced(
                validated_touched,
                ledger_id=clean_ledger,
                actor=clean_actor,
                _conn=tx_conn,
            )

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
        other_accounts=other_accounts,
        account_checks=account_checks,
    )


def _lookup_account_meta(
    store: LibraryStore,
    catalog: AccountsCatalog | None,
    account_id: str,
    *,
    ledger_id: str,
) -> tuple[str, str, str] | None:
    """Resolve (owner_scope, effective_owner, provider) fail-closed across store and catalog."""
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    store_meta: tuple[str, str, str] | None = None
    acct = store.get_account_row(account_id)
    if acct is not None:
        acct_ledger = str(acct.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if acct_ledger != clean_ledger:
            return None
        store_meta = (
            str(acct.get("owner_scope") or "").strip().lower(),
            str(acct.get("owner_person") or acct.get("created_by") or "").strip().lower(),
            str(acct.get("provider") or "").strip().lower(),
        )

    cat_meta: tuple[str, str, str] | None = None
    if catalog is not None:
        spec = catalog.get_account(account_id)
        if spec is not None:
            spec_ledger = str(getattr(spec, "ledger_id", DEFAULT_LEDGER_ID) or DEFAULT_LEDGER_ID).strip().lower()
            if spec_ledger != clean_ledger:
                return None
            cat_meta = (
                str(getattr(spec, "owner_scope", "") or "").strip().lower(),
                str(getattr(spec, "owner_person", "") or "").strip().lower(),
                str(getattr(spec, "provider", "") or "").strip().lower(),
            )

    if store_meta is None:
        return cat_meta
    if cat_meta is None:
        return store_meta

    scope_rank = {"restricted": 0, "private": 1, "ledger": 2}
    s_scope, s_owner, s_prov = store_meta
    c_scope, c_owner, c_prov = cat_meta
    s_rank = scope_rank.get(s_scope, 0)
    c_rank = scope_rank.get(c_scope, 0)
    prov = s_prov or c_prov
    if s_rank == 0 or c_rank == 0:
        return ("restricted", "", prov)
    if s_rank < c_rank:
        return (s_scope, s_owner, prov)
    if c_rank < s_rank:
        return (c_scope, c_owner, prov)
    if s_scope == "private":
        if s_owner and c_owner and s_owner != c_owner:
            return ("restricted", "", prov)
        return ("private", s_owner or c_owner, prov)
    return ("ledger", s_owner or c_owner, prov)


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
        meta = _lookup_account_meta(store, catalog, aid, ledger_id=clean_ledger)
        if meta is None:
            continue
        acct_scope, effective_owner, acct_prov = meta
        writable = (
            clean_actor == "system"
            or acct_scope == "ledger"
            or (acct_scope == "private" and effective_owner == clean_actor)
        )
        prov_ok = not clean_provider or acct_prov == clean_provider
        if writable and prov_ok:
            resolved.append(aid)
    return resolved


def _resolve_accounts_from_refs(
    store: LibraryStore,
    catalog: AccountsCatalog | None,
    *,
    ledger_id: str,
    actor: str,
    provider: str,
    raw_refs: Iterable[str],
) -> tuple[bool, list[str]]:
    """Resolve provider-level `account_refs` strictly within actor-writable, same-provider accounts.

    Matches against both seeded `account_subaccounts` refs and explicit `routing_rules.rel`
    matchers so sibling accounts without sub-accounts (e.g. a single-account container paired
    with a multi-subaccount sibling on the same portal) still receive sync-state attribution.

    Returns ``(has_visible_ref_selectors, matched_account_ids)``.
    Because only actor-writable, same-provider accounts are inspected, an unresolvable ref
    and another user's private ref behave identically (no cross-owner existence oracle, and
    no cross-provider 4-digit mask collision).
    """
    from accounts_library.subaccounts import match_subaccount_refs

    refs = [str(r or "").strip() for r in raw_refs if str(r or "").strip()]
    if not refs:
        return False, []
    subs_by_acct = store.list_account_subaccounts(ledger_id=ledger_id)
    rule_rels_by_acct: dict[str, set[str]] = {}
    clean_prov = provider.strip().lower()
    if catalog is not None:
        acct_iter = catalog.accounts.values() if isinstance(catalog.accounts, dict) else catalog.accounts
        for acct in acct_iter:
            if acct.ledger_id != ledger_id:
                continue
            acct_rels: set[str] = set()
            for rule in acct.routing_rules:
                rule_rel = str(getattr(rule, "rel", "") or "").strip().lower()
                if not rule_rel:
                    continue
                rule_prov = str(getattr(rule, "provider", "") or "").strip().lower()
                if rule_prov and clean_prov and rule_prov != clean_prov:
                    continue
                acct_rels.add(rule_rel)
            if acct_rels:
                rule_rels_by_acct[acct.account_id] = acct_rels

    candidate_aids = sorted(set(subs_by_acct.keys()) | set(rule_rels_by_acct.keys()))
    if not candidate_aids:
        return False, []
    allowed_candidates = _resolve_target_accounts(
        store,
        catalog,
        ledger_id=ledger_id,
        actor=actor,
        provider=provider,
        explicit_account_ids=candidate_aids,
    )
    visible_subs = {aid: subs_by_acct[aid] for aid in allowed_candidates if subs_by_acct.get(aid)}
    visible_rule_rels = {aid: rule_rels_by_acct[aid] for aid in allowed_candidates if rule_rels_by_acct.get(aid)}
    if not visible_subs and not visible_rule_rels:
        return False, []
    matched_aids: list[str] = []
    for aid in allowed_candidates:
        sub_list = visible_subs.get(aid)
        rel_set = visible_rule_rels.get(aid)
        if not sub_list and not rel_set:
            continue
        for ref in refs:
            if (rel_set and ref.lower() in rel_set) or (
                sub_list and match_subaccount_refs(sub_list, {"account_ref": ref, "mask": ref})
            ):
                matched_aids.append(aid)
                break
    return True, matched_aids


def _months_beyond_portal_history(
    requested_from: str,
    requested_to: str,
    covered_from: str,
    *,
    max_months: int = 120,
) -> list[str]:
    """Return `YYYY-MM` periods in `[requested_from, requested_to]` strictly before `covered_from` (or all if empty).

    Fails closed (returns `[]`) on malformed non-empty bounds or reversed windows.
    """
    def _parse_ym(raw: str) -> tuple[int, int] | None:
        s = (raw or "").strip()
        if not s:
            return None
        if len(s) == 7 and s[4] == "-" and s[:4].isascii() and s[:4].isdigit() and s[5:7].isascii() and s[5:7].isdigit():
            y, m = int(s[:4]), int(s[5:7])
            return (y, m) if (1900 <= y <= 2200 and 1 <= m <= 12) else None
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            from datetime import date

            try:
                parsed = date.fromisoformat(s)
            except ValueError:
                return None
            return (parsed.year, parsed.month) if 1900 <= parsed.year <= 2200 else None
        return None

    req_from_s = (requested_from or "").strip()
    req_to_s = (requested_to or "").strip()
    cov_from_s = (covered_from or "").strip()

    start_ym = _parse_ym(req_from_s)
    if start_ym is None:
        return []
    end_ym = _parse_ym(req_to_s) if req_to_s else None
    if req_to_s and end_ym is None:
        return []
    cov_ym = _parse_ym(cov_from_s) if cov_from_s else None
    if cov_from_s and cov_ym is None:
        return []
    if cov_ym is None and end_ym is None:
        return []
    if end_ym is not None and start_ym > end_ym:
        return []

    y, m = start_ym
    out: list[str] = []
    while len(out) < max_months:
        cur = (y, m)
        if end_ym is not None and cur > end_ym:
            break
        if cov_ym is not None and cur >= cov_ym:
            break
        out.append(f"{y:04d}-{m:02d}")
        m += 1
        if m > 12:
            y += 1
            m = 1
    return out


def _item_reliable_artifact_id(item: Any, prov: dict[str, Any] | None = None) -> str:
    """Return an item's explicit artifact_id when reliably present, else empty string."""
    if isinstance(prov, dict):
        art = extract_routing_facts(prov)["artifact"]
        if art:
            return art
    if not isinstance(item, dict):
        return ""
    direct = str(item.get("artifact_id") or item.get("artifact") or "").strip()
    if direct:
        return direct
    for nested_key in ("provenance", "meta"):
        nested = item.get(nested_key)
        if isinstance(nested, dict):
            art = extract_routing_facts(nested)["artifact"]
            if art:
                return art
    return ""


def _coverage_artifact_entries(
    coverage: dict[str, Any] | list[dict[str, Any]] | None,
) -> list[tuple[str, dict[str, Any]]]:
    """Extract normalized `(artifact_id, info)` pairs from any supported coverage payload shape."""
    items = coverage
    if isinstance(coverage, dict) and isinstance(coverage.get("artifacts"), (dict, list)):
        items = coverage["artifacts"]
    if isinstance(items, dict):
        return [
            (str(key).strip(), info) for key, info in items.items()
            if key not in ("marks", "coverage_marks") and str(key).strip() and isinstance(info, dict)
        ]
    entries = []
    for info in items or ():
        if isinstance(info, dict):
            aid = str(info.get("artifact_id") or info.get("artifact") or info.get("id") or "").strip()
            if aid:
                entries.append((aid, info))
    return entries


def gate_coverage_updates(
    coverage: dict[str, Any] | list[dict[str, Any]] | None,
    *,
    status: str,
    blocked_artifacts: Iterable[str] = (),
    blocked_families: Iterable[str] = (),
    unknown_family: bool = False,
    block_all: bool = False,
) -> dict[str, Any] | list[dict[str, Any]] | None:
    """Filter out unsupported coverage entries and marks before `apply_coverage_updates`.

    Withholds new bounds, `verified_intervals`, `exhausted`, coverage marks, and clean dates
    for failed/triaged/unverified artifacts (or all artifacts when `block_all=True` or the run
    status is fatal), while preserving clean siblings, legitimate empty runs, and `session_budget`
    verified chunks.
    """
    if not coverage or block_all:
        return None
    clean_status = (status or "").strip().lower()
    if clean_status in _FATAL_COVERAGE_STATUSES:
        return None

    blocked_arts = {str(a).strip().lower() for a in (blocked_artifacts or ()) if str(a).strip()}
    blocked_marks = blocked_arts | {
        str(f).strip().lower() for f in (blocked_families or ()) if str(f).strip()
    }

    def _entry_allowed(aid: str, info: dict[str, Any]) -> bool:
        if not aid:
            return False
        if aid.strip().lower() in blocked_arts:
            return False
        entry_status = str(info.get("status") or "").strip().lower()
        return entry_status not in _FATAL_COVERAGE_STATUSES

    def _filter_marks(raw_marks: Any) -> list[dict[str, Any]]:
        if not isinstance(raw_marks, list):
            return []
        kept: list[dict[str, Any]] = []
        for m in raw_marks:
            if not isinstance(m, dict):
                continue
            m_aid = str(m.get("artifact_id") or "").strip().lower()
            m_fam = str(m.get("artifact_family") or "").strip().lower()
            if unknown_family and not m_aid:
                continue
            if blocked_marks:
                if (m_aid and m_aid in blocked_marks) or (m_fam and m_fam in blocked_marks):
                    continue
                if not m_aid and not m_fam:
                    continue
            kept.append(m)
        return kept

    # Normalize all wire formats once. Retain duplicate artifact IDs with
    # independent account selectors rather than collapsing them into a map.
    out: dict[str, Any] = {}
    kept = [
        dict(info, artifact_id=aid)
        for aid, info in _coverage_artifact_entries(coverage)
        if _entry_allowed(aid, info)
    ]
    if kept:
        out["artifacts"] = kept
    if isinstance(coverage, dict):
        marks = _filter_marks(coverage.get("marks") or coverage.get("coverage_marks"))
        if marks:
            out["marks"] = marks
    return out or None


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
    authorize_background_actor: bool = False,
    _conn: Any = None,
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

    if _conn is None:
        with store.atomic_write(
            actor=clean_actor,
            ledger_id=clean_ledger,
            authorize_background_actor=authorize_background_actor,
        ) as tx_conn:
            return apply_coverage_updates(
                store,
                catalog=catalog,
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                coverage=coverage,
                requested_from=requested_from,
                requested_to=requested_to,
                status=status,
                run_id=run_id,
                default_account_id=default_account_id,
                default_account_ids=default_account_ids,
                authorize_background_actor=False,
                _conn=tx_conn,
            )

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

    entries = _coverage_artifact_entries(coverage)
    if isinstance(coverage, dict):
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
                        authorize_background_actor=authorize_background_actor,
                        _conn=_conn,
                    )
                except PermissionError as exc:
                    if authorize_background_actor and str(exc).startswith("forbidden_ledger:"):
                        raise
                    continue

    # Resolve each scoped row before projecting it into legacy per-account state.
    # Never propagate unknown selectors to requested accounts or persist raw refs.
    scoped_entries: list[tuple[str, dict[str, Any]]] = []
    for aid, info in entries:
        if "by_account" not in info:
            scoped_entries.append((aid, info))
            continue
        if not isinstance(info["by_account"], list):
            continue
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in info["by_account"]:
            if not isinstance(row, dict) or not str(row.get("account_ref") or "").strip():
                continue
            _, matches = _resolve_accounts_from_refs(
                store, catalog, ledger_id=clean_ledger, actor=clean_actor,
                provider=clean_provider, raw_refs=[row["account_ref"]],
            )
            if len(matches) != 1:
                continue
            grouped.setdefault(matches[0], []).append(row)
        for account, rows in grouped.items():
            # Different subaccounts can share a parent. Only project identical
            # coverage; never let the last subaccount certify all its siblings.
            fields = (
                "covered_from",
                "covered_to",
                "exhausted",
                "truncated_reason",
                "verified_intervals",
                "unresolved_intervals",
            )
            claims = [{key: row[key] for key in fields if key in row} for row in rows]
            if all(claim == claims[0] for claim in claims):
                scoped_entries.append((aid, dict(claims[0], account_id=account, account_scoped=True)))
            elif any(
                str(claim.get("truncated_reason") or "").strip().lower() == "unresolved_row"
                or bool(claim.get("unresolved_intervals"))
                for claim in claims
            ):
                unres_union: list[Any] = []
                for claim in claims:
                    if isinstance(claim.get("unresolved_intervals"), list):
                        unres_union.extend(claim["unresolved_intervals"])
                proj: dict[str, Any] = {
                    "covered_from": "",
                    "covered_to": "",
                    "exhausted": False,
                    "truncated_reason": "unresolved_row",
                    "account_id": account,
                    "account_scoped": True,
                }
                if unres_union:
                    proj["unresolved_intervals"] = unres_union
                scoped_entries.append((aid, proj))

    from accounts_library.coverage_timeline import _coalesce_unresolved_intervals
    from accounts_library.periods import parse_iso_date

    updated: list[dict[str, Any]] = []
    for aid, info in scoped_entries:
        if not aid:
            continue
        exhausted = bool(info.get("exhausted", False))
        raw_cf = str(info.get("covered_from") or "").strip()
        raw_ct = str(info.get("covered_to") or "").strip()
        trunc_reason = str(info.get("truncated_reason") or "").strip()
        is_unresolved_row = trunc_reason.lower() == "unresolved_row" and not exhausted
        cf = raw_cf or (requested_from if (exhausted or ("covered_from" not in info and not is_unresolved_row)) else "")
        ct = raw_ct or (requested_to if (exhausted or ("covered_to" not in info and not is_unresolved_row)) else "")
        raw_art_status = str(info.get("status") or "").strip()
        if raw_art_status:
            art_status = raw_art_status
        elif exhausted and not trunc_reason:
            art_status = "empty" if str(status or "").strip().lower() == "empty" else "ok"
        elif str(status or "").strip().lower() == "error":
            art_status = "error"
        else:
            art_status = "partial"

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

        raw_account_refs: list[str] = []
        raw_entry_refs = info.get("account_refs")
        if isinstance(raw_entry_refs, (list, tuple)):
            for raw_ref in raw_entry_refs:
                clean_ref = str(raw_ref or "").strip()
                if clean_ref and clean_ref not in raw_account_refs:
                    raw_account_refs.append(clean_ref)
        if not raw_account_refs:
            single_ref = str(info.get("account_ref") or "").strip()
            if single_ref:
                raw_account_refs = [single_ref]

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
        elif raw_account_refs:
            matched_any, resolved_by_ref = _resolve_accounts_from_refs(
                store,
                catalog,
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                raw_refs=raw_account_refs,
            )
            if matched_any:
                if not resolved_by_ref:
                    continue
                entry_account_ids = resolved_by_ref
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
            continue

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
                "account_ref",
                "account_refs",
                "covered_from",
                "covered_to",
                "exhausted",
                "status",
            )
        }
        if raw_account_refs:
            extra_details["account_scoped"] = True
        if run_id:
            extra_details["last_run_id"] = run_id
        if is_unresolved_row:
            explicit_unres = _coalesce_unresolved_intervals(
                info.get("unresolved_intervals") if isinstance(info.get("unresolved_intervals"), list) else ()
            )
            if explicit_unres:
                extra_details["unresolved_intervals"] = explicit_unres
            else:
                cand_s = parse_iso_date(raw_cf)
                cand_e = parse_iso_date(raw_ct)
                if cand_s is not None and cand_e is not None and cand_s <= cand_e:
                    extra_details["unresolved_intervals"] = [[cand_s.isoformat(), cand_e.isoformat()]]
                else:
                    req_s = parse_iso_date(requested_from)
                    req_e = parse_iso_date(requested_to)
                    if req_s is not None and req_e is not None and req_s <= req_e:
                        extra_details["unresolved_intervals"] = [[req_s.isoformat(), req_e.isoformat()]]
                    else:
                        fb_s = cand_s or req_s
                        fb_e = cand_e or req_e
                        if fb_s is not None and fb_e is not None and fb_s <= fb_e:
                            extra_details["unresolved_intervals"] = [[fb_s.isoformat(), fb_e.isoformat()]]
        beyond_months = (
            _months_beyond_portal_history(requested_from, requested_to, cf)
            if trunc_reason.lower() == "beyond-portal-history"
            else []
        )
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
                authorize_background_actor=authorize_background_actor,
                _conn=_conn,
            )
            updated.append(rec)
            if entry_acct and beyond_months:
                for ym in beyond_months:
                    try:
                        store.upsert_coverage_mark(
                            ledger_id=clean_ledger,
                            account_id=entry_acct,
                            artifact_family=aid,
                            period=ym,
                            state="beyond_lookback",
                            reason="beyond-portal-history",
                            run_id=run_id,
                            actor=clean_actor,
                            authorize_background_actor=authorize_background_actor,
                            _conn=_conn,
                        )
                    except PermissionError as exc:
                        if authorize_background_actor and str(exc).startswith("forbidden_ledger:"):
                            raise
                        break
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
    observed: dict[str, Any] | None = None,
    runner: str = "",
    window_id: str = "",
    failed_artifacts: list[str] | tuple[str, ...] = (),
    delivery_failed: bool = False,
    created_count: int | None = None,
    authorize_background_actor: bool = False,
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
    clean_failed_artifacts = [str(a).strip() for a in (failed_artifacts or ()) if str(a).strip()]
    clean_delivery_failed = bool(delivery_failed)
    clean_timings = sanitize_timings(timings_s)
    clean_diagnostics = sanitize_diagnostics(diagnostics)

    blocked_artifacts: set[str] = {a.lower() for a in clean_failed_artifacts}
    blocked_families: set[str] = set()
    block_all_coverage = False
    has_triage_failure = False

    def _block_scope(art_id: str, family_name: str = "") -> None:
        nonlocal block_all_coverage
        clean_art = (art_id or "").strip().lower()
        if clean_art:
            blocked_artifacts.add(clean_art)
            if family_name:
                blocked_families.add(family_name.strip().lower())
        else:
            block_all_coverage = True

    doc_account_ids: list[str] = []
    for doc_entry in documents or ():
        if isinstance(doc_entry, dict):
            da = str(doc_entry.get("account_id") or "").strip()
            if da and da not in doc_account_ids:
                doc_account_ids.append(da)
            if da.lower().startswith("unmapped:"):
                has_triage_failure = True
                _block_scope(
                    _item_reliable_artifact_id(doc_entry),
                    str(doc_entry.get("artifact_family") or ""),
                )

    run_candidate_accounts: list[str] = []
    run_binding_scopes: list[str] = []
    run_binding_details: list[dict[str, Any]] = []
    if (run_id or "").strip():
        _, run_binding_details = store.list_run_binding_details(
            run_id,
            ledger_id=clean_ledger,
            actor=clean_actor,
            provider=clean_provider,
        )
        for rb in run_binding_details:
            ra = rb["account_id"]
            b_scope = rb["owner_scope"]
            is_active = rb["is_active"]
            if ra not in run_candidate_accounts:
                run_candidate_accounts.append(ra)
            if b_scope:
                run_binding_scopes.append(b_scope)
            if is_active and ra not in doc_account_ids:
                doc_account_ids.append(ra)

    # A missing run is an empty set of receipts. A duplicate may belong
    # to an earlier run, but must still be visible to this actor and ledger.
    verified_created: set[str] = set()
    active_any_by_doc_id: dict[str, dict[str, Any]] = {}
    for rb in run_binding_details:
        if not rb["is_active"]:
            continue
        active_any_by_doc_id[rb["document_id"]] = rb
        if rb["account_id"].lower().startswith("unmapped:"):
            has_triage_failure = True
            _block_scope(
                extract_routing_facts(rb["provenance"])["artifact"],
                rb["artifact_family"],
            )
        else:
            verified_created.add(rb["document_id"])

    for doc_entry in documents or ():
        if not isinstance(doc_entry, dict):
            continue
        claimed_doc_id = str(doc_entry.get("document_id") or "").strip()
        if not claimed_doc_id:
            continue
        claimed_art = _item_reliable_artifact_id(doc_entry)
        claimed_fam = str(doc_entry.get("artifact_family") or "").strip()
        created = doc_entry.get("created", True)
        if created and (run_id or "").strip():
            if claimed_doc_id not in verified_created:
                raw_rb = active_any_by_doc_id.get(claimed_doc_id)
                stored_art = extract_routing_facts(raw_rb["provenance"])["artifact"] if raw_rb else ""
                _block_scope(claimed_art or stored_art, claimed_fam or (raw_rb["artifact_family"] if raw_rb else ""))
        else:
            existing = store.get_document(clean_actor, claimed_doc_id, ledger_id=clean_ledger)
            if (
                existing is None or existing.account_id.lower().startswith("unmapped:")
                or existing.provider.strip().lower() != clean_provider
                or (created and existing.uploaded_by != clean_actor)
            ):
                _block_scope(claimed_art, claimed_fam)
            elif created:
                # Standalone collectors may omit run_id. Count only distinct
                # receipts for visible documents uploaded by this actor.
                verified_created.add(claimed_doc_id)

    if created_count is not None and created_count > len(verified_created):
        block_all_coverage = True

    if clean_delivery_failed and not clean_failed_artifacts:
        block_all_coverage = True

    if clean_delivery_failed or clean_failed_artifacts:
        if clean_status in ("ok", "empty"):
            probe_gated = gate_coverage_updates(
                coverage,
                status="partial",
                blocked_artifacts=blocked_artifacts,
                blocked_families=blocked_families,
                block_all=block_all_coverage,
            )
            if not block_all_coverage and (ingested_count > 0 or bool(probe_gated)):
                clean_status = "partial"
            else:
                clean_status = "error"
    else:
        # Legacy payloads without explicit delivery_failed/failed_artifacts: fail closed on fatal
        # status or ambiguous upload/delivery errors.
        if clean_status in _FATAL_COVERAGE_STATUSES:
            block_all_coverage = True
        elif clean_errors:
            if clean_status in ("ok", "empty") or any(_AMBIGUOUS_DELIVERY_ERROR_RE.search(e) for e in clean_errors):
                block_all_coverage = True
            else:
                # Legacy sinks prefix transport errors with a filename. Only
                # an exact artifact prefix can limit the failure to one claim.
                cov_aids = {aid.lower() for aid, _ in _coverage_artifact_entries(coverage)}
                for error in clean_errors:
                    prefix, sep, _ = error.partition(":")
                    aid = prefix.strip().lower()
                    if sep and aid in cov_aids:
                        blocked_artifacts.add(aid)
                    elif coverage:
                        block_all_coverage = True
                        break

    stored_diagnostics = _diagnostics_for_status(clean_diagnostics, clean_status)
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
    gated_coverage = (
        gate_coverage_updates(
            coverage,
            status=clean_status,
            blocked_artifacts=blocked_artifacts,
            blocked_families=blocked_families,
            block_all=block_all_coverage,
        )
        if coverage
        else None
    )

    with store.atomic_write(
        actor=clean_actor,
        ledger_id=clean_ledger,
        authorize_background_actor=authorize_background_actor,
    ) as tx_conn:
        if gated_coverage:
            updated_states = apply_coverage_updates(
                store,
                catalog=catalog,
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                coverage=gated_coverage,
                requested_from=requested_from,
                requested_to=requested_to,
                status=clean_status,
                run_id=run_id,
                default_account_ids=target_account_ids,
                _conn=tx_conn,
            )

        if isinstance(observed, dict) and observed:
            store.record_observed_portal(
                ledger_id=clean_ledger,
                actor=clean_actor,
                provider=clean_provider,
                observed=observed,
                run_id=run_id,
                runner=clean_runner,
                _conn=tx_conn,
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
            raw_entries: list[Any] = []
            if isinstance(coverage.get("artifacts"), dict):
                raw_entries.extend(coverage["artifacts"].values())
            elif isinstance(coverage.get("artifacts"), list):
                raw_entries.extend(coverage["artifacts"])
            else:
                raw_entries.extend(v for k, v in coverage.items() if k not in ("marks", "coverage_marks"))
            for entry in raw_entries:
                if isinstance(entry, dict):
                    e_aid = str(entry.get("account_id") or "").strip()
                    if e_aid and e_aid not in coverage_account_ids:
                        coverage_account_ids.append(e_aid)
                    if isinstance(entry.get("account_ids"), (list, tuple)):
                        for ea in entry["account_ids"]:
                            clean_ea = str(ea or "").strip()
                            if clean_ea and clean_ea not in coverage_account_ids:
                                coverage_account_ids.append(clean_ea)
        elif isinstance(coverage, list):
            for entry in coverage:
                if isinstance(entry, dict):
                    e_aid = str(entry.get("account_id") or "").strip()
                    if e_aid and e_aid not in coverage_account_ids:
                        coverage_account_ids.append(e_aid)
                    if isinstance(entry.get("account_ids"), (list, tuple)):
                        for ea in entry["account_ids"]:
                            clean_ea = str(ea or "").strip()
                            if clean_ea and clean_ea not in coverage_account_ids:
                                coverage_account_ids.append(clean_ea)

        all_candidate_accounts: list[str] = []
        for aid in [*target_account_ids, *explicit_account_ids, *doc_account_ids, *run_candidate_accounts, *coverage_account_ids]:
            if aid and aid not in all_candidate_accounts:
                all_candidate_accounts.append(aid)

        touched_scopes: list[str] = list(run_binding_scopes)
        for aid in all_candidate_accounts:
            if aid.lower().startswith("unmapped:"):
                touched_scopes.append("private")
                continue
            meta = _lookup_account_meta(store, catalog, aid, ledger_id=clean_ledger)
            touched_scopes.append(meta[0] if meta is not None else "private")
        if any(s == "restricted" for s in touched_scopes):
            event_scope = "restricted"
        else:
            event_scope = "ledger" if (touched_scopes and all(s == "ledger" for s in touched_scopes)) else "private"

        req_clean = (account_id or "").strip()
        if req_clean and req_clean in target_account_ids and (len(all_candidate_accounts) <= 1 or event_scope == "ledger"):
            event_account = req_clean
        elif len(target_account_ids) == 1 and len(all_candidate_accounts) <= 1:
            event_account = target_account_ids[0]
        else:
            event_account = quarantine_account_id(clean_provider, clean_actor, ledger_id=clean_ledger)

        if (
            clean_status in ("ok", "empty")
            and not block_all_coverage
            and not has_triage_failure
            and not blocked_artifacts
            and target_account_ids
        ):
            store.touch_accounts_last_synced(
                target_account_ids,
                ledger_id=clean_ledger,
                actor=clean_actor,
                _conn=tx_conn,
            )
        elif clean_status in ("ok", "partial") and not block_all_coverage and validated_doc_accounts:
            store.touch_accounts_last_synced(
                validated_doc_accounts,
                ledger_id=clean_ledger,
                actor=clean_actor,
                _conn=tx_conn,
            )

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
        if target_account_ids:
            details["accounts"] = list(target_account_ids)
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
            _conn=tx_conn,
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
