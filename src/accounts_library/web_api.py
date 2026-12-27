"""WebUI HTTP API, strict-CSP document viewer, and embedded signin-window noVNC relay."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import threading
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import anyio
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import BaseRoute, Route

from accounts_library import __version__, archive_ingest
from accounts_library.cas import CorruptedObjectError, SymlinkRejectedError, validate_sha256
from accounts_library.catalog import AccountsCatalog, RoutingRule
from accounts_library.channels import (
    BRIDGE_CHANNELS,
    MANUAL_CHANNELS,
)
from accounts_library.decode_service import (
    InvalidExtractionCursorError,
    list_decoder_registry_status,
    list_extractions_internal,
)
from accounts_library.decoded_view import MAX_ENTRIES, decode_statuses, decoded_document
from accounts_library.export import export_zip
from accounts_library.extractors import (
    PREVIEW_DEFAULT_ROWS,
    PREVIEW_MAX_ROWS,
    ExtractionError,
    build_document_preview,
)
from accounts_library.fetch_jobs import FetchJobManager, RelayHandle
from accounts_library.freshness import build_consumer_coverage, build_ledger_coverage
from accounts_library.image_variants import VALID_IMAGE_VARIANTS, render_image_variant
from accounts_library.ingest import (
    extract_document_routing_inputs,
    record_ingest_completion,
    sanitize_diagnostics,
    sanitize_timings,
)
from accounts_library.library_service import (
    MAX_UPLOAD_BYTES,
    ServiceError,
    can_view_account,
    can_write_account,
    create_account,
    ingest_document_bytes,
    slugify_account_id,
)
from accounts_library.mcp_server import (
    DEFAULT_ALLOWED_PERSONS,
    caller_eligible_for_auto_provision,
    get_identity_actor_header,
)
from accounts_library.models import (
    DEFAULT_ACCOUNT_CLASSES,
    DEFAULT_CHANNELS,
    DEFAULT_LEDGER_ID,
    VALID_ACCOUNT_STATUSES,
    WORKSPACES_CONSUMER,
    DocumentRecord,
    scope_is_subset,
    validate_account_class,
    validate_channel,
)
from accounts_library.observed_inventory import build_observed_provider_panel
from accounts_library.pins import (
    PinnedDocumentError,
    normalize_pin_ref,
    normalize_sha256_list,
)
from accounts_library.policy import get_capture_policies
from accounts_library.reading import (
    ReaderBusyError,
    ReaderError,
    ReaderUnauthorizedError,
    clean_via_reader,
    download_stem,
    parse_reading,
    reading_summary,
)
from accounts_library.reading import reader_token as resolve_reader_token
from accounts_library.reading import reader_url as resolve_reader_url
from accounts_library.search import compute_section_diff
from accounts_library.secrets import (
    SecretDecryptionError,
    SecretsKeyMissingError,
    secrets_key_configured,
)
from accounts_library.sources.synci import SynciApiTransport, SynciError
from accounts_library.store import (
    DEFAULT_CONSUMER,
    TRASH_RETENTION_DAYS,
    AccountExistsError,
    AccountNotEmptyError,
    DocumentInTrashError,
    LedgerNotEmptyError,
    LibraryStore,
    RuleConflictError,
    SynciTokenRevokedError,
    TrashRestoreConflictError,
    TrashSnapshotMismatchError,
    is_month_key,
    sanitize_fetch_options,
    sanitize_period_repair_history,
    validate_provenance_scalar,
)
from accounts_library.subaccounts import RESERVED_SUBACCOUNT_IDS
from accounts_library.sync_plan import (
    compute_sync_plan,
    resolve_account_routing_artifacts,
    resolve_artifact_capabilities,
)
from accounts_library.translation import LABEL as TRANSLATION_LABEL
from accounts_library.translation import section_english

try:
    from accounts_library.web_bridge import (  # noqa: F401
        DEFAULT_FETCH_PROVIDERS,
        TERMINAL_JOB_STATES,
        BridgeJobPoller,
        _build_secure_host_regex,
        _CapabilitiesCache,
        _extract_bridge_failure_note,
        _extract_laptop_failure_note,
        _FetchBackendProxy,
        _map_bridge_state,
        _map_laptop_state,
        _sanitize_laptop_error,
        build_bridge_routes,
        build_fetch_relay,
        resolve_fetch_ledger,
    )
except ImportError:
    DEFAULT_FETCH_PROVIDERS: frozenset[str] = frozenset()

    def resolve_fetch_ledger(catalog: Any, provider: str) -> str | None:  # type: ignore[misc]
        return DEFAULT_LEDGER_ID

    TERMINAL_JOB_STATES: frozenset[str] = frozenset({"completed", "failed", "cancelled", "timed_out"})
    BridgeJobPoller = Any  # type: ignore[assignment,misc]
    _CapabilitiesCache = Any  # type: ignore[assignment,misc]

    def _build_secure_host_regex(providers: dict[str, dict[str, Any]] | None) -> str:
        raw = os.environ.get("AL_FETCH_SECURE_HOSTS", "")
        hosts: list[str] = []
        for entry in raw.split(","):
            clean = entry.strip().lower().strip(".")
            if clean and clean not in hosts:
                hosts.append(clean)
        for spec in (providers or {}).values():
            for h in spec.get("allowed_hosts") or ():
                clean = str(h).strip().lower().strip(".")
                if clean and clean not in hosts:
                    hosts.append(clean)
        if not hosts:
            return r"^$"
        escaped = "|".join(re.escape(h) for h in sorted(hosts))
        return rf"^(?:[a-z0-9-]+\.)*(?:{escaped})$"

    def _sanitize_laptop_error(value: Any) -> str:
        return str(value or "")

    def build_bridge_routes(*_args: Any, **_kwargs: Any) -> list[BaseRoute]:
        return []

    def build_fetch_relay(*_args: Any, **_kwargs: Any) -> Any:
        return None

log = logging.getLogger("accounts_library.web")

WEB_STATIC_DIR = Path(__file__).resolve().parent / "web_static"
MAX_MULTIPART_BODY_BYTES = MAX_UPLOAD_BYTES + 262_144
MAX_JSON_BODY_BYTES = 512 * 1024
_ISO_DATE_STRICT_RE = re.compile(r"^20\d{2}-\d{2}-\d{2}$")
_HEX_REV_RE = re.compile(r"^[0-9a-f]{7,64}$")


def _build_identity() -> dict[str, str]:
    raw_rev = os.environ.get("AL_BUILD_REVISION", "").strip().lower()
    if _HEX_REV_RE.fullmatch(raw_rev) and set(raw_rev) != {"0"}:
        revision = raw_rev
        short_rev = raw_rev[:7]
    else:
        revision = ""
        short_rev = ""
    return {
        "service": "accounts-library",
        "version": __version__,
        "revision": revision,
        "short_revision": short_rev,
    }


def _validate_strict_iso_date(raw: Any) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if not _ISO_DATE_STRICT_RE.fullmatch(text):
        raise ValueError(f"invalid_date:{text}")
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError as exc:
        raise ValueError(f"invalid_date:{text}") from exc
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")
_RESERVED_PERSONS = frozenset({"ledger", "private", "restricted", "joint", "private_unscoped", "all", "system"})


def _parse_byte_range(range_header: str, total_size: int) -> tuple[int, int] | None:
    """Parse a single HTTP ``Range: bytes=start-end`` header; return inclusive ``(start, end)`` or None."""
    m = _RANGE_RE.fullmatch(range_header.strip())
    if not m or total_size <= 0:
        return None
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        return None
    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            return None
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        start = int(start_s)
        end = int(end_s) if end_s else total_size - 1
    if start < 0 or start >= total_size or end < start:
        return None
    return start, min(end, total_size - 1)

PAGE_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "strict-origin",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; frame-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    ),
}

API_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}

WebAuthResolver = Callable[[Request], dict[str, Any] | None]



def _json(payload: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(payload, status_code=status_code, headers=API_SECURITY_HEADERS)


def _safe_inline_image_mime(mime: str, payload: bytes) -> str | None:
    """Return a validated raster image MIME type when magic bytes match (never SVG)."""
    if payload.startswith(b"\x89PNG\r\n\x1a\n") and mime in ("image/png", "application/octet-stream", ""):
        return "image/png"
    if payload.startswith(b"\xff\xd8\xff") and mime in ("image/jpeg", "image/jpg", "application/octet-stream", ""):
        return "image/jpeg"
    if len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP" and mime in ("image/webp", "application/octet-stream", ""):
        return "image/webp"
    if payload.startswith((b"GIF87a", b"GIF89a")) and mime in ("image/gif", "application/octet-stream", ""):
        return "image/gif"
    return None


def _sanitize_download_filename(filename: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(filename).name)
    return (safe or "document.bin")[:120]


def _content_disposition(kind: str, name: str) -> str:
    """A Content-Disposition with an ASCII fallback name and the full UTF-8 name (RFC 6266/5987)."""
    fallback = _sanitize_download_filename(name)
    return f"{kind}; filename=\"{fallback}\"; filename*=UTF-8''{quote(name, safe='')}"


_DOC_JSON_SAFE_PROVENANCE_KEYS: frozenset[str] = frozenset(
    {
        "tool",
        "runner",
        "target_kind",
        "provider",
        "channel",
        "artifact_id",
        "artifact",
        "doc_type",
        "kind",
        "category",
        "period",
        "period_locked",
        "family_locked",
        "content_addressed",
        "flex_window",
        "scope",
        "placement_scope",
        "extraction_backend",
        "extraction_fallback",
        "statement_issue_date",
        "decode_stamped_catalog_id",
    }
)
_DOC_JSON_SAFE_META_KEYS: frozenset[str] = frozenset(
    {
        "provider",
        "channel",
        "artifact_id",
        "artifact",
        "doc_type",
        "kind",
        "category",
        "currency",
        "period",
        "scope",
        "placement_scope",
    }
)
_DOC_JSON_PRIVATE_TRIAGE_META_KEYS: frozenset[str] = _DOC_JSON_SAFE_META_KEYS | frozenset({"rel", "owner"})
_ZIP_BUDGET_ERR_RE = re.compile(r"^ZIP (?:archive|member) exceeded [a-z ]+(?: \(\d+\))?\.$")
_XLSX_BUDGET_ERR_RE = re.compile(r"^XLSX archive exceeded [a-z ]+\.$")


def _sanitize_extraction_error(raw_err: Any, *, is_private_triage: bool = False) -> str:
    msg = str(raw_err or "").strip()
    if not msg:
        return ""
    if is_private_triage:
        return msg
    if msg.startswith("Invalid ZIP archive"):
        return "Invalid ZIP archive."
    if _ZIP_BUDGET_ERR_RE.match(msg) or _XLSX_BUDGET_ERR_RE.match(msg):
        return msg
    if msg.startswith("Unsafe XML "):
        return "Unsafe XML construct rejected."
    if msg.startswith("Invalid JSON document"):
        return "Invalid JSON document."
    lowered = msg.lower()
    if "password" in lowered or "encrypted" in lowered:
        return "Document is password-protected or encrypted."
    return "Document could not be extracted."


def _doc_json(doc: DocumentRecord, *, parent_visible: bool = False) -> dict[str, Any]:
    """A document as the WebUI sees it: its fields, with the stored READING reduced to its summary."""
    payload = asdict(doc)
    payload["reading"] = reading_summary(payload.pop("reading_json", ""))
    # Never expose host/vault filesystem paths, internal ingest run IDs, or inaccessible parent archive identifiers to the WebUI.
    payload["legacy_vault_path"] = ""
    payload["ingest_run_id"] = None
    if not parent_visible:
        payload["parent_document_id"] = None
        payload["parent_sha256"] = None
    raw_prov = payload.get("provenance_json")
    payload["provenance_json"] = "{}"
    if isinstance(raw_prov, str) and raw_prov.strip():
        try:
            prov_obj = json.loads(raw_prov)
        except ValueError:
            prov_obj = None
        if isinstance(prov_obj, dict):
            if doc.channel == "archive_import" and re.fullmatch("[a-f0-9]{64}", str(prov_obj.get("archive_version_key", ""))):
                payload["archive_version_key"] = prov_obj["archive_version_key"]
            doc_lid = str(doc.ledger_id or "").strip().lower()
            doc_period_label = str(doc.period_label or "").strip()
            is_unmapped = str(doc.account_id or "").strip().lower().startswith("unmapped:")
            is_private_triage = is_unmapped and str(doc.owner_scope or "").strip().lower() == "private"
            allowed_keys = set(_DOC_JSON_SAFE_PROVENANCE_KEYS)
            if parent_visible:
                allowed_keys.update({"parent_document_id", "parent_sha256", "zip_member_path"})
            if is_unmapped:
                allowed_keys.add("quarantine_reason")
            if is_private_triage:
                allowed_keys.update({"rel", "owner"})
            safe_prov: dict[str, Any] = {}
            for k, v in prov_obj.items():
                if k not in allowed_keys:
                    continue
                ok, clean_v = validate_provenance_scalar(k, v, is_private_triage=is_private_triage)
                if not ok:
                    continue
                if k == "period" and doc_period_label and clean_v != doc_period_label:
                    continue
                safe_prov[k] = clean_v
            if (
                "ledger_id" in prov_obj
                and isinstance(prov_obj.get("ledger_id"), str)
                and str(prov_obj.get("ledger_id") or "").strip().lower() == doc_lid
            ):
                safe_prov["ledger_id"] = str(prov_obj["ledger_id"]).strip()
            if (
                not is_unmapped
                and "account_id" in prov_obj
                and isinstance(prov_obj.get("account_id"), str)
                and str(prov_obj.get("account_id") or "").strip() == str(doc.account_id or "").strip()
            ):
                safe_prov["account_id"] = str(prov_obj["account_id"]).strip()
            if str(doc.parse_status or "").strip().lower() in ("parse_error", "failed") and "extraction_error" in prov_obj:
                clean_err = _sanitize_extraction_error(
                    prov_obj.get("extraction_error"), is_private_triage=is_private_triage
                )
                if clean_err:
                    safe_prov["extraction_error"] = clean_err
            safe_prh = sanitize_period_repair_history(prov_obj.get("period_repair_history"))
            if safe_prh:
                safe_prov["period_repair_history"] = safe_prh
            raw_meta = prov_obj.get("meta")
            if isinstance(raw_meta, dict):
                meta_allowed = set(_DOC_JSON_PRIVATE_TRIAGE_META_KEYS if is_private_triage else _DOC_JSON_SAFE_META_KEYS)
                if parent_visible:
                    meta_allowed.update({"parent_document_id", "parent_sha256", "zip_member_path"})
                safe_meta: dict[str, Any] = {}
                for mk, mv in raw_meta.items():
                    if mk not in meta_allowed:
                        continue
                    ok, clean_mv = validate_provenance_scalar(mk, mv, is_private_triage=is_private_triage)
                    if not ok:
                        continue
                    if mk == "period" and doc_period_label and clean_mv != doc_period_label:
                        continue
                    safe_meta[mk] = clean_mv
                if safe_meta:
                    safe_prov["meta"] = safe_meta
            payload["provenance_json"] = json.dumps(safe_prov, sort_keys=True)
    return payload


def _parse_int_param(raw: str | None, default: int, *, minimum: int = 1, maximum: int = 200) -> int | None:
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
    except ValueError:
        return None
    return max(minimum, min(val, maximum))


def _origin_matches(request: Request, *, browser_auth: Any = None, public_url: str = "") -> bool:
    if browser_auth is not None:
        return bool(browser_auth.origin_ok(request))
    origin = (request.headers.get("origin") or "").strip()
    if not origin:
        # Allow same-origin non-browser test clients when no public_url is enforced.
        return not public_url
    if not public_url:
        req_host = request.headers.get("host") or ""
        parsed_origin = urlsplit(origin)
        return bool(req_host and parsed_origin.netloc.lower() == req_host.lower())
    expected = urlsplit(public_url)
    got = urlsplit(origin)
    return (
        got.scheme.lower() == expected.scheme.lower()
        and got.netloc.lower() == expected.netloc.lower()
    )


def verify_internal_consumer_bearer(
    auth_header: str | None,
    configured_tokens: str,
    consumer: str,
) -> bool:
    """Verify internal consumer bearer token, strictly enforcing `consumer:token` binding."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return False
    presented = auth_header[7:].strip()
    if not presented:
        return False
    clean_consumer = (consumer or "").strip().lower()
    if not clean_consumer:
        return False
    for entry in (configured_tokens or "").split(","):
        item = entry.strip()
        if not item or ":" not in item:
            continue
        bound_consumer, tok = item.split(":", 1)
        if bound_consumer.strip().lower() != clean_consumer:
            continue
        tok = tok.strip()
        if len(tok) >= 32 and hmac.compare_digest(presented, tok):
            return True
    return False


def resolve_ingest_actor(
    auth_header: str | None,
    configured_tokens: str,
    *,
    allowed_persons: frozenset[str] | None = DEFAULT_ALLOWED_PERSONS,
) -> str | None:
    """Verify an actor-bound ingest bearer (`person:<32+char-token>,...`) and return its bound person."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    presented = auth_header[7:].strip()
    if not presented:
        return None
    matched_actor: str | None = None
    for raw_entry in configured_tokens.split(","):
        entry = raw_entry.strip()
        if not entry or ":" not in entry:
            continue
        person_raw, token = entry.split(":", 1)
        person = person_raw.strip().lower()
        tok = token.strip()
        if (
            not person
            or person in _RESERVED_PERSONS
            or (allowed_persons is not None and person not in allowed_persons)
            or len(tok) < 32
        ):
            continue
        if hmac.compare_digest(presented, tok):
            matched_actor = person
    return matched_actor


def _identity_from_browser_auth(
    browser_auth: Any,
    conn: Any,
    *,
    allowed_persons: frozenset[str] | None = DEFAULT_ALLOWED_PERSONS,
    store: LibraryStore | None = None,
) -> dict[str, Any] | None:
    ident = browser_auth.identity(conn)
    if not isinstance(ident, dict):
        return None
    claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
    raw_person = str(claims.get("person_id") or "").strip().lower()
    raw_sub = str(ident.get("sub") or "").strip()
    raw_issuer = str(
        ident.get("issuer")
        or getattr(getattr(browser_auth, "config", None), "issuer", "")
        or ""
    ).strip()
    live_name = str(ident.get("name") or "").strip()
    raw_groups = ident.get("groups")
    if not isinstance(raw_groups, (list, tuple, set)):
        raw_groups = claims.get("groups")
    groups = (
        tuple(str(g).strip() for g in raw_groups if isinstance(g, str) and g.strip())
        if isinstance(raw_groups, (list, tuple, set))
        else ()
    )
    if store is not None:
        resolved = store.resolve_identity(
            issuer=raw_issuer,
            sub=raw_sub,
            claimed_person_id=raw_person,
            display_name=live_name,
            allowed_persons=allowed_persons,
            enroll=bool(raw_sub or raw_person),
        )
        if resolved is None:
            return None
        return {
            "sub": resolved["sub"],
            "issuer": resolved["issuer"],
            "person_id": resolved["person_id"],
            "name": resolved["name"],
            "groups": list(groups),
        }
    person = raw_person
    if not person or person in _RESERVED_PERSONS or (allowed_persons is not None and person not in allowed_persons):
        return None
    return {
        "sub": raw_sub,
        "issuer": raw_issuer,
        "person_id": person,
        "name": live_name or person,
        "groups": list(groups),
    }


def build_web_routes(
    store: LibraryStore,
    *,
    catalog: AccountsCatalog | None = None,
    auth_resolver: WebAuthResolver | None = None,
    browser_auth: Any = None,
    internal_consumer_tokens: str = "",
    ingest_tokens: str = "",
    fetch_relay: Any = None,
    fetch_providers: frozenset[str] | None = None,
    allowed_persons: frozenset[str] | None = DEFAULT_ALLOWED_PERSONS,
    public_url: str = "",
    static_dir: Path | None = None,
    require_ledger_groups: bool = True,
    configured_sources: dict[str, Any] | None = None,
    person_labels: dict[str, str] | None = None,
    capabilities_cache: _CapabilitiesCache | None = None,
    laptop_bridge: Any = None,
    android_bridge: Any = None,
    job_poller: BridgeJobPoller | None = None,
    reader_url: str | None = None,
    reader_transport: Any = None,
    reader_caller_token: str | None = None,
    synci_opener: Any = None,
) -> list[BaseRoute]:
    resolved_static = static_dir or WEB_STATIC_DIR
    resolved_reader_url = resolve_reader_url(reader_url)
    enabled_fetch_providers = fetch_providers if fetch_providers is not None else DEFAULT_FETCH_PROVIDERS
    live_sources = dict(configured_sources or {})
    resolved_person_labels = dict(person_labels or {})
    resolved_caps = capabilities_cache or (
        fetch_relay.capabilities_cache
        if isinstance(fetch_relay, RelayHandle)
        else getattr(fetch_relay, "_al_capabilities_cache", None)
    )
    requested_accounts_map: dict[str, tuple[str, float]] | None = (
        fetch_relay.requested_accounts
        if isinstance(fetch_relay, RelayHandle)
        else getattr(fetch_relay, "_al_requested_accounts", None)
    )
    completed_receipts_map: dict[str, tuple[dict[str, Any], float]] | None = (
        fetch_relay.completed_receipts
        if isinstance(fetch_relay, RelayHandle)
        else getattr(fetch_relay, "_al_completed_receipts", None)
    )
    link_meta_map: dict[str, tuple[dict[str, Any], float]] | None = (
        fetch_relay.link_meta
        if isinstance(fetch_relay, RelayHandle)
        else getattr(fetch_relay, "_al_link_meta", None)
    )
    relay_state_lock: threading.Lock = (
        fetch_relay.state_lock
        if isinstance(fetch_relay, RelayHandle)
        else (getattr(fetch_relay, "_al_state_lock", None) or threading.Lock())
    )
    job_manager = FetchJobManager(max_jobs=20)
    laptop_jobs_lock = job_manager.lock
    laptop_jobs = job_manager.raw_jobs
    outbound_limiter = anyio.CapacityLimiter(8)

    def _bridge_for_runner(runner_id: str) -> Any | None:
        if runner_id == "laptop":
            return laptop_bridge
        if runner_id == "android":
            return android_bridge
        return None

    def _resolve_bridge_runner(owner: str, run_id: str) -> str:
        clean_run = (run_id or "").strip()
        if not clean_run:
            return ""
        clean_owner = (owner or "").strip().lower()
        with laptop_jobs_lock:
            for job in laptop_jobs.values():
                if (
                    str(job.get("owner") or "").strip().lower() == clean_owner
                    and (job.get("run_id") == clean_run or job.get("job_id") == clean_run)
                ):
                    j_runner = str(job.get("runner") or "").strip().lower()
                    if j_runner in BRIDGE_CHANNELS:
                        return j_runner
        if clean_run.startswith("run_laptop_"):
            return "laptop"
        if clean_run.startswith("run_android_"):
            return "android"
        return ""

    def _build_job_interaction(
        runner_id: str,
        *,
        url: str = "",
        bridge: Any = None,
        person: str = "",
        reopened: bool = False,
    ) -> dict[str, Any]:
        if runner_id == "android":
            live_url = (
                bridge.live_view_url
                if (bridge is not None and person == bridge.allowed_person and bridge.live_view_url)
                else ""
            )
            return {
                "kind": "device",
                "url": live_url,
                "label": "Continue on mobile device",
                "note": "Continue on mobile device — approve sign-in or 2FA on the device.",
            }
        if runner_id == "laptop":
            return {
                "kind": "focus",
                "url": "",
                "label": "Focus Chrome tab",
                "note": "Waiting for sign-in in Chrome — switch to the Chrome tab and click Continue after signing in.",
            }
        if reopened:
            return {
                "kind": "popup",
                "url": url,
                "label": "Complete confirmation",
                "note": (
                    "The bank asks for one more confirmation (for example an SMS code). "
                    "Complete it in the sign-in window; the download continues afterwards."
                ),
            }
        return {
            "kind": "popup",
            "url": url,
            "label": "Open sign-in",
            "note": "Complete sign-in in the popup window — it will close automatically once signed in.",
        }

    def _doc_run_id(doc: Any) -> str:
        if isinstance(doc, dict):
            direct = str(doc.get("ingest_run_id") or doc.get("run_id") or "").strip()
            if direct:
                return direct
            raw_prov = doc.get("provenance") if isinstance(doc.get("provenance"), dict) else doc.get("provenance_json")
        else:
            direct = str(getattr(doc, "ingest_run_id", None) or "").strip()
            if direct:
                return direct
            raw_prov = getattr(doc, "provenance_json", None)
        if isinstance(raw_prov, dict):
            raw_rid = raw_prov.get("run_id")
            return raw_rid.strip() if isinstance(raw_rid, str) else ""
        if isinstance(raw_prov, str) and raw_prov.strip():
            try:
                parsed = json.loads(raw_prov)
                if isinstance(parsed, dict):
                    return str(parsed.get("run_id") or "").strip()
            except ValueError:
                return ""
        return ""

    def _call_with_allow_stale(fn: Callable[..., Any], *, allow_stale: bool) -> Any:
        if not allow_stale:
            return fn()
        try:
            return fn(allow_stale=True)
        except TypeError:
            return fn()

    _catalog_persist_lock = threading.Lock()
    _last_catalog_persist_sig: list[str] = [""]

    def _effective_fetch_capabilities(*, allow_stale: bool = False) -> tuple[dict[str, dict[str, Any]], frozenset[str], bool]:
        def stored_catalog() -> dict[str, dict[str, Any]]:
            # Persisted capabilities describe history; they never authorize starting a job.
            try:
                return store.get_provider_catalog(include_policy_fallback=False)
            except Exception:
                log.warning("Could not read stored provider catalog", exc_info=True)
                return {}

        if fetch_relay is None:
            return stored_catalog(), frozenset(), False
        if resolved_caps is None or not resolved_caps.configured():
            return stored_catalog(), enabled_fetch_providers, True
        enabled_caps, available = _call_with_allow_stale(resolved_caps.get, allow_stale=allow_stale)
        catalog_caps: dict[str, dict[str, Any]] | None = None
        if hasattr(resolved_caps, "get_catalog"):
            catalog_caps, _ = _call_with_allow_stale(resolved_caps.get_catalog, allow_stale=allow_stale)
        caps_by_id: dict[str, dict[str, Any]] = {}
        if catalog_caps:
            caps_by_id.update(catalog_caps)
        if enabled_caps:
            for pid, spec in enabled_caps.items():
                caps_by_id.setdefault(pid, spec)
        if caps_by_id:
            if available:
                sig = json.dumps(caps_by_id, sort_keys=True, separators=(",", ":"))
                with _catalog_persist_lock:
                    should_persist = sig != _last_catalog_persist_sig[0]
                    if should_persist:
                        _last_catalog_persist_sig[0] = sig
                if should_persist:
                    try:
                        store.upsert_provider_catalog(caps_by_id, source="sidecar")
                    except Exception:
                        with _catalog_persist_lock:
                            _last_catalog_persist_sig[0] = ""
            enabled_keys = frozenset(enabled_caps or ())
            if fetch_providers is not None:
                eff_ids = enabled_keys & enabled_fetch_providers
            else:
                eff_ids = enabled_keys
            return caps_by_id, eff_ids, available
        if not available:
            stored_caps = stored_catalog()
            if stored_caps:
                return stored_caps, frozenset(), False
        return {}, enabled_fetch_providers if available else frozenset(), available

    def _resolve_person(request: Request) -> dict[str, Any] | None:
        if auth_resolver is not None:
            who = auth_resolver(request)
            if not isinstance(who, dict):
                return None
            raw_person = str(who.get("person_id") or "").strip().lower()
            raw_sub = str(who.get("sub") or "").strip()
            raw_issuer = str(who.get("issuer") or "").strip()
            raw_name = str(who.get("name") or "").strip()
            if raw_sub:
                resolved = store.resolve_identity(
                    issuer=raw_issuer,
                    sub=raw_sub,
                    claimed_person_id=raw_person,
                    display_name=raw_name,
                    allowed_persons=allowed_persons,
                    enroll=True,
                )
                if resolved is None:
                    return None
                return {**who, **resolved}
            if not raw_person or raw_person in _RESERVED_PERSONS or (allowed_persons is not None and raw_person not in allowed_persons):
                return None
            existing_user = store.get_user(raw_person)
            if existing_user is not None and str(existing_user.get("status") or "active").lower() != "active":
                return None
            return {**who, "person_id": raw_person}
        if browser_auth is not None:
            return _identity_from_browser_auth(browser_auth, request, allowed_persons=allowed_persons, store=store)
        return None

    def _who_groups(who: dict[str, Any] | None) -> tuple[str, ...] | None:
        if not isinstance(who, dict):
            return None
        raw = who.get("groups")
        if raw is None:
            return None
        if isinstance(raw, (list, tuple, set)):
            return tuple(str(g).strip() for g in raw if isinstance(g, str) and g.strip())
        return None

    def _require_actor(request: Request) -> tuple[str | None, tuple[str, ...] | None, Response | None]:
        who = _resolve_person(request)
        person = str((who or {}).get("person_id") or "").strip().lower()
        if not person or person in _RESERVED_PERSONS or (allowed_persons is not None and person not in allowed_persons):
            return None, None, _json({"error": "unauthorized"}, 401)
        return person, _who_groups(who), None

    def _authorize_local_ledger(
        person: str,
        ledger_id: str,
        groups: tuple[str, ...] | None,
        *,
        min_role: str = "viewer",
        allow_inactive: bool = False,
    ) -> Response | None:
        try:
            store.authorize_ledger_access(
                person,
                ledger_id,
                groups,
                require_groups=require_ledger_groups,
                min_role=min_role,
                allow_inactive=allow_inactive,
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return None

    async def _authorize_default_ledger(person: str, groups: tuple[str, ...] | None) -> Response | None:
        return _authorize_local_ledger(person, DEFAULT_LEDGER_ID, groups)

    async def _authorize_ledger(
        person: str,
        ledger_id: str,
        groups: tuple[str, ...] | None,
        *,
        min_role: str = "viewer",
    ) -> Response | None:
        return _authorize_local_ledger(person, ledger_id, groups, min_role=min_role)

    async def _health(_request: Request) -> Response:
        ident = _build_identity()
        return _json({
            "status": "ok",
            "service": ident["service"],
            "version": ident["version"],
            "revision": ident["revision"] or "unknown",
            "mode": "direct",
        })

    async def _api_ledgers(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err

        def _load_ledgers() -> list[dict[str, Any]]:
            rows = store.list_ledgers(person, groups, require_groups=require_ledger_groups)  # type: ignore[arg-type]
            if not rows and caller_eligible_for_auto_provision(groups):
                store.ensure_personal_ledger(person)  # type: ignore[arg-type]
                rows = store.list_ledgers(person, groups, require_groups=require_ledger_groups)  # type: ignore[arg-type]
            return rows

        ledgers = await anyio.to_thread.run_sync(_load_ledgers)
        return _json({"ledgers": ledgers})

    async def _api_ledgers_create(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        # Require caller to already have an accessible ledger OR be admitted for auto-provisioning.
        def _create_ledger() -> dict[str, Any]:
            existing = store.list_ledgers(person, groups, require_groups=require_ledger_groups)  # type: ignore[arg-type]
            if not existing and not caller_eligible_for_auto_provision(groups):
                raise PermissionError("forbidden_ledger")
            display_name = str(body.get("display_name") or "").strip()
            req_id = str(body.get("ledger_id") or "").strip() or None
            created = store.create_personal_ledger(
                person,  # type: ignore[arg-type]
                display_name=display_name,
                ledger_id=req_id,
            )
            store.export_catalog_yaml()
            return created

        try:
            created = await anyio.to_thread.run_sync(_create_ledger)
        except PermissionError as exc:
            code = str(exc) if str(exc) in ("forbidden_ledger", "ledger_unavailable") else "ledger_limit_reached"
            return _json({"error": code, "detail": str(exc)}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        return _json({"ledger": created}, 201)

    async def _api_ledger_patch(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        display_name = str(body.get("display_name") or "").strip()
        try:
            updated = await anyio.to_thread.run_sync(
                lambda: store.update_ledger_display_name(
                    ledger_id,
                    display_name,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
            await anyio.to_thread.run_sync(store.export_catalog_yaml)
        except PermissionError as exc:
            msg = str(exc)
            detail = msg.split(":", 1)[1].strip() if msg.startswith("forbidden_ledger:") else msg
            return _json({"error": "forbidden_ledger", "detail": detail}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        return _json({"ledger": updated})

    async def _api_ledger_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()

        def _delete() -> dict[str, Any]:
            res = store.delete_empty_ledger(
                ledger_id, person, groups, require_groups=require_ledger_groups  # type: ignore[arg-type]
            )
            store.export_catalog_yaml()
            return res

        try:
            deleted = await anyio.to_thread.run_sync(_delete)
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except LedgerNotEmptyError as exc:
            return _json({"error": "ledger_not_empty", "detail": str(exc)}, 409)
        except PermissionError as exc:
            return _json({"error": "forbidden_ledger", "detail": str(exc)}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        return _json(deleted)

    async def _api_ledger_set_default(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        try:
            info = await anyio.to_thread.run_sync(
                lambda: store.set_default_ledger(
                    person, ledger_id, groups, require_groups=require_ledger_groups  # type: ignore[arg-type]
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"default_ledger_id": ledger_id, "ledger": info})

    async def _api_ledger_household_connect_get(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        try:
            state_data = await anyio.to_thread.run_sync(
                lambda: store.get_workspace_connection(
                    ledger_id,
                    actor=person,  # type: ignore[arg-type]
                    groups=groups,
                    require_groups=require_ledger_groups,
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        raw_ext_ledger = os.environ.get("AL_EXTERNAL_LEDGER_URL", "").strip()
        ext_url = (
            raw_ext_ledger
            if (raw_ext_ledger.startswith(("https://", "http://")) and state_data.get("connected"))
            else ""
        )
        return _json(
            {
                **state_data,
                "external_ledger_url": ext_url,
            }
        )

    async def _api_ledger_household_connect_post(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        if lerr := _authorize_local_ledger(
            person, ledger_id, groups, min_role="owner", allow_inactive=True
        ):  # type: ignore[arg-type]
            return lerr
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        raw_enabled = body.get("enabled")
        if not isinstance(raw_enabled, bool):
            return _json({"error": "invalid_request", "detail": "enabled must be a boolean"}, 400)
        if "account_id" in body:
            raw_account_id = body["account_id"]
            if not isinstance(raw_account_id, str) or not raw_account_id.strip():
                return _json({"error": "invalid_request", "detail": "account_id must be a non-empty string"}, 400)
            account_id: str | None = raw_account_id.strip()
        else:
            account_id = None

        def _toggle() -> dict[str, Any]:
            return store.set_workspace_connection(
                ledger_id,
                enabled=raw_enabled,
                account_id=account_id,
                actor=person,  # type: ignore[arg-type]
                groups=groups,
                require_groups=require_ledger_groups,
            )

        try:
            state_data = await anyio.to_thread.run_sync(_toggle)
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            return _json({"error": "forbidden_ledger", "detail": str(exc)}, 403)
        except ValueError as exc:
            return _json({"error": str(exc) or "invalid_request"}, 400)

        raw_ext_ledger = os.environ.get("AL_EXTERNAL_LEDGER_URL", "").strip()
        ext_url = (
            raw_ext_ledger
            if (raw_ext_ledger.startswith(("https://", "http://")) and state_data.get("connected"))
            else ""
        )
        return _json(
            {
                **state_data,
                "external_ledger_url": ext_url,
            }
        )

    async def _api_ledger_members(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()

        def _load_members() -> dict[str, Any]:
            with store.read_snapshot():
                info = store.authorize_ledger_access(
                    person, ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                )
                members = store.list_ledger_members(ledger_id)
                synci_conns = store.list_synci_connections(
                    ledger_id,
                    viewer_person=person,
                    viewer_role=str(info.get("role") or "viewer"),
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                active_synci_by_person: dict[str, int] = {}
                for sc in synci_conns:
                    if not sc.get("token_revoked"):
                        creator = str(sc.get("created_by") or "").strip().lower()
                        if creator:
                            active_synci_by_person[creator] = active_synci_by_person.get(creator, 0) + 1
                members_out = [
                    {
                        **m,
                        "active_synci_connections": active_synci_by_person.get(
                            str(m.get("person_id") or "").strip().lower(), 0
                        ),
                    }
                    for m in members
                ]
                invites = store.list_ledger_invites(ledger_id) if info.get("role") == "owner" else []
                user_row = store.get_user(person)  # type: ignore[arg-type]
                default_lid = str((user_row or {}).get("default_ledger_id") or "").strip().lower()
                effective_default = store.resolve_default_ledger(
                    person, groups, require_groups=require_ledger_groups  # type: ignore[arg-type]
                )
                can_delete, is_empty = (
                    store.ledger_delete_eligibility(ledger_id)
                    if info.get("role") == "owner"
                    else (False, False)
                )
                return {
                    "ledger_id": ledger_id,
                    "display_name": info["display_name"],
                    "role": info["role"],
                    "acl_managed": bool(info.get("acl_managed")),
                    "member_count": int(info.get("member_count") or len(members_out)),
                    "is_default": (effective_default or default_lid) == ledger_id,
                    "default_ledger_id": default_lid,
                    "can_delete": can_delete,
                    "is_empty": is_empty,
                    "members": members_out,
                    "invites": invites,
                }

        try:
            payload = await anyio.to_thread.run_sync(_load_members)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json(payload)

    async def _api_ledger_member_patch(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        target_person = str(request.path_params["person_id"]).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        role = str(body.get("role") or "").strip().lower()
        try:
            updated = await anyio.to_thread.run_sync(
                lambda: store.set_ledger_member(
                    ledger_id,
                    target_person,
                    role,
                    granted_by=person,  # type: ignore[arg-type]
                    require_existing=True,
                    allow_group_managed=False,
                )
            )
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except ValueError as exc:
            return _json({"error": str(exc) or "invalid_request"}, 400)
        except PermissionError as exc:
            if str(exc) == "group_managed_ledger":
                return _json({"error": "group_managed_ledger"}, 400)
            return _json({"error": "forbidden"}, 403)
        return _json({"member": updated})

    async def _api_ledger_member_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        target_person = str(request.path_params["person_id"]).strip().lower()
        min_role = "viewer" if target_person == person else "owner"
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role=min_role):  # type: ignore[arg-type]
            return lerr
        def _remove_member() -> tuple[bool, int]:
            active_before = store.count_member_active_synci_connections(ledger_id, target_person)
            did_remove = store.remove_ledger_member(
                ledger_id, target_person, allow_group_managed=False, actor=person
            )
            return did_remove, (active_before if did_remove else 0)

        try:
            removed, paused_synci = await anyio.to_thread.run_sync(_remove_member)
        except ValueError as exc:
            return _json({"error": str(exc) or "invalid_request"}, 400)
        except PermissionError as exc:
            if str(exc) == "group_managed_ledger":
                return _json({"error": "group_managed_ledger"}, 400)
            return _json({"error": "forbidden"}, 403)
        if not removed:
            return _json({"error": "not_found"}, 404)
        return _json({"removed": True, "person_id": target_person, "paused_synci_connections": paused_synci})

    async def _api_ledger_invites_create(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        role = str(body.get("role") or "editor").strip().lower()
        try:
            expires_hours = int(body.get("expires_hours", 72))
        except (TypeError, ValueError):
            return _json({"error": "invalid_expires_hours"}, 400)
        try:
            invite = await anyio.to_thread.run_sync(
                lambda: store.create_ledger_invite(
                    ledger_id, role=role, created_by=person, expires_hours=expires_hours  # type: ignore[arg-type]
                )
            )
        except PermissionError as exc:
            if str(exc) == "group_managed_ledger":
                return _json({"error": "group_managed_ledger"}, 400)
            return _json({"error": "forbidden"}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        base = (public_url or "").strip().rstrip("/")
        invite_path = f"/join/{quote(invite['token'], safe='')}"
        invite_url = f"{base}{invite_path}" if base else invite_path
        return _json({"invite": {**invite, "invite_url": invite_url}}, 201)

    async def _api_ledger_invites_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        invite_id = str(request.path_params["invite_id"]).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        try:
            revoked = await anyio.to_thread.run_sync(
                lambda: store.revoke_ledger_invite(ledger_id, invite_id, actor=person)  # type: ignore[arg-type]
            )
        except PermissionError:
            return _json({"error": "forbidden"}, 403)
        if not revoked:
            return _json({"error": "not_found"}, 404)
        return _json({"revoked": True, "invite_id": invite_id})

    async def _api_invite_detail(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        token = str(request.path_params["token"]).strip()
        invite = await anyio.to_thread.run_sync(
            lambda: store.get_ledger_invite_by_token(
                token, person=person, groups=groups, require_groups=require_ledger_groups
            )
        )
        if invite is None:
            return _json({"error": "invite_not_found"}, 404)
        return _json({"invite": invite})

    async def _api_invite_accept(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        token = str(request.path_params["token"]).strip()
        try:
            joined = await anyio.to_thread.run_sync(
                lambda: store.accept_ledger_invite(
                    token, person=person, groups=groups, require_groups=require_ledger_groups  # type: ignore[arg-type]
                )
            )
        except KeyError:
            return _json({"error": "invite_not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"joined": joined})

    async def _api_synci_connections_list(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        raw_ledger_id = (request.query_params.get("ledger_id") or "").strip().lower()

        def _load_synci_connections() -> tuple[str, str, list[dict[str, Any]]]:
            with store.read_snapshot():
                lid = raw_ledger_id or (
                    store.resolve_default_ledger(
                        person, groups, require_groups=require_ledger_groups  # type: ignore[arg-type]
                    )
                    or DEFAULT_LEDGER_ID
                )
                info = store.authorize_ledger_access(
                    person, lid, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                )
                snap_role = str(info.get("role") or "viewer")
                snap_conns = store.list_synci_connections(
                    lid,
                    viewer_person=person,
                    viewer_role=snap_role,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                return lid, snap_role, snap_conns

        try:
            ledger_id, role, conns = await anyio.to_thread.run_sync(_load_synci_connections)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json(
            {
                "ledger_id": ledger_id,
                "role": role,
                "can_manage": role == "owner",
                "can_sync": role in ("owner", "editor"),
                "secrets_configured": secrets_key_configured(),
                "connections": conns,
            }
        )

    async def _api_synci_connections_create(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        ledger_id = str(body.get("ledger_id") or request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        if not secrets_key_configured():
            return _json(
                {
                    "error": "secrets_key_not_configured",
                    "detail": "Server encryption key is not configured for self-service Synci connections.",
                },
                503,
            )
        token = str(body.get("token") or "").strip()
        if not token:
            return _json({"error": "missing_token", "detail": "Synci API token is required."}, 400)
        display_name = str(body.get("display_name") or "Synci").strip() or "Synci"
        try:
            min_interval_hours = float(body.get("min_interval_hours", 12.0))
        except (TypeError, ValueError):
            return _json({"error": "invalid_interval"}, 400)

        def _validate_and_discover() -> list[dict[str, Any]]:
            transport = SynciApiTransport(token, timeout=20.0, opener=synci_opener)
            return transport.discover_streams()

        try:
            streams = await anyio.to_thread.run_sync(_validate_and_discover, limiter=outbound_limiter)
        except SynciError as exc:
            status = 400 if exc.error_class in ("HTTP_401", "HTTP_403") else 502
            return _json(
                {
                    "error": "invalid_synci_token" if status == 400 else "synci_unreachable",
                    "detail": f"Synci API check failed ({exc.error_class or 'error'}).",
                },
                status,
            )
        try:
            conn_rec = await anyio.to_thread.run_sync(
                lambda: store.create_synci_connection(
                    ledger_id,
                    token=token,
                    display_name=display_name,
                    min_interval_hours=min_interval_hours,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except SecretsKeyMissingError:
            return _json({"error": "secrets_key_not_configured"}, 503)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        return _json({"connection": conn_rec, "streams": streams}, 201)

    async def _api_synci_connection_patch(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        cid = str(request.path_params["connection_id"]).strip()
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        ledger_id = str(body.get("ledger_id") or request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        new_token = str(body["token"]).strip() if isinstance(body.get("token"), str) and body["token"].strip() else None
        discovered: list[dict[str, Any]] | None = None
        if new_token is not None:
            if not secrets_key_configured():
                return _json({"error": "secrets_key_not_configured"}, 503)
            try:
                def _discover_rotated() -> list[dict[str, Any]]:
                    cp = store.get_checkpoint(f"synci-conn:{cid}")
                    known = cp.get("conn_slugs") if isinstance(cp, dict) and isinstance(cp.get("conn_slugs"), dict) else None
                    hist = cp.get("slug_history") if isinstance(cp, dict) and isinstance(cp.get("slug_history"), dict) else None
                    return SynciApiTransport(new_token, timeout=20.0, opener=synci_opener).discover_streams(
                        known_conn_slugs=known,
                        known_slug_history=hist,
                    )

                discovered = await anyio.to_thread.run_sync(
                    _discover_rotated,
                    limiter=outbound_limiter,
                )
            except SynciError as exc:
                status = 400 if exc.error_class in ("HTTP_401", "HTTP_403") else 502
                return _json(
                    {
                        "error": "invalid_synci_token" if status == 400 else "synci_unreachable",
                        "detail": f"Synci API check failed ({exc.error_class or 'error'}).",
                    },
                    status,
                )
        display_name = str(body["display_name"]).strip() if "display_name" in body and body["display_name"] is not None else None
        status_val = str(body["status"]).strip().lower() if "status" in body and body["status"] is not None else None
        min_interval: float | None = None
        if "min_interval_hours" in body and body["min_interval_hours"] is not None:
            try:
                min_interval = float(body["min_interval_hours"])
            except (TypeError, ValueError):
                return _json({"error": "invalid_interval"}, 400)
        try:
            updated = await anyio.to_thread.run_sync(
                lambda: store.update_synci_connection(
                    ledger_id,
                    cid,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                    display_name=display_name,
                    token=new_token,
                    min_interval_hours=min_interval,
                    status=status_val,
                )
            )
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except SecretsKeyMissingError:
            return _json({"error": "secrets_key_not_configured"}, 503)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        resp_payload: dict[str, Any] = {"connection": updated}
        if discovered is not None:
            resp_payload["streams"] = discovered
        return _json(resp_payload)

    async def _api_synci_connection_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        cid = str(request.path_params["connection_id"]).strip()
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        try:
            deleted = await anyio.to_thread.run_sync(
                lambda: store.delete_synci_connection(
                    ledger_id,
                    cid,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if not deleted:
            return _json({"error": "not_found"}, 404)
        return _json({"deleted": True, "connection_id": cid})

    async def _api_synci_connection_discover(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        cid = str(request.path_params["connection_id"]).strip()
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        def _discover_live() -> tuple[dict[str, Any], list[dict[str, Any]]]:
            # Retrieve and revalidate contributor/actor eligibility inside the outbound worker
            # slot before every request AND after the final response so queued or in-flight
            # discovery calls never return bank details if membership or token state changed.
            token = store.get_synci_connection_token(
                cid,
                ledger_id,
                actor=person,  # type: ignore[arg-type]
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
                enforce_ledger_access=True,
            )
            cp = store.get_checkpoint(f"synci-conn:{cid}")
            known = cp.get("conn_slugs") if isinstance(cp, dict) and isinstance(cp.get("conn_slugs"), dict) else None
            hist = cp.get("slug_history") if isinstance(cp, dict) and isinstance(cp.get("slug_history"), dict) else None

            def _check_discover_active() -> None:
                cur_token = store.get_synci_connection_token(
                    cid,
                    ledger_id,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                if cur_token != token:
                    raise SynciTokenRevokedError(
                        "Synci API token was rotated or revoked during discovery."
                    )

            discovered_streams = SynciApiTransport(
                token,
                timeout=20.0,
                opener=synci_opener,
                check_active=_check_discover_active,
            ).discover_streams(
                known_conn_slugs=known,
                known_slug_history=hist,
            )
            _check_discover_active()
            rec = store.get_synci_connection(
                cid,
                ledger_id=ledger_id,
                actor=person,  # type: ignore[arg-type]
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
                require_owner=True,
            )
            if rec is None:
                raise KeyError(cid)
            return rec, discovered_streams

        try:
            conn_rec, streams = await anyio.to_thread.run_sync(_discover_live, limiter=outbound_limiter)
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        except SynciTokenRevokedError as exc:
            return _json({"error": "synci_token_revoked", "detail": str(exc)}, 409)
        except (SecretsKeyMissingError, SecretDecryptionError):
            return _json({"error": "secrets_key_not_configured"}, 503)
        except SynciError as exc:
            status = 400 if exc.error_class in ("HTTP_401", "HTTP_403") else 502
            return _json(
                {
                    "error": "invalid_synci_token" if status == 400 else "synci_unreachable",
                    "detail": f"Synci API discovery failed ({exc.error_class or 'error'}).",
                },
                status,
            )
        return _json({"connection": conn_rec, "streams": streams})

    async def _api_synci_connection_routes_put(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        cid = str(request.path_params["connection_id"]).strip()
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        ledger_id = str(body.get("ledger_id") or request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="owner"):  # type: ignore[arg-type]
            return lerr
        raw_routes = body.get("routes")
        if not isinstance(raw_routes, list) or not raw_routes:
            return _json({"error": "invalid_routes", "detail": "routes must be a non-empty list."}, 400)
        sync_now = body.get("sync_now") is True

        def _fit_account_id(prefix: str, base: str, suffix: str = "") -> str:
            tail = f"-{suffix}" if suffix else ""
            max_base = max(1, 120 - len(prefix) - len(tail))
            trimmed = base[:max_base].rstrip("-:.") or "acct"
            return f"{prefix}{trimmed}{tail}".rstrip("-:.")

        def _apply_routes() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            if store.get_synci_connection(cid, ledger_id=ledger_id) is None:
                raise KeyError(cid)
            # Pre-validate every route and account-creation input before committing anything,
            # then create new accounts and save routes in one atomic SQLite transaction.
            parsed_items: list[dict[str, Any]] = []
            seen_stream_keys: set[str] = set()
            for item in raw_routes:
                if not isinstance(item, dict):
                    raise ValueError("Each route must be an object.")
                stream_key = str(item.get("stream_key") or "").strip().lower()
                if not stream_key or len(stream_key) > 128:
                    raise ValueError(f"Invalid stream_key: {stream_key!r}")
                if stream_key in seen_stream_keys:
                    raise ValueError(f"Duplicate stream_key in routes payload: {stream_key!r}")
                seen_stream_keys.add(stream_key)
                replaces_stream_key = str(item.get("replaces_stream_key") or "").strip().lower()
                synci_connection_id = str(item.get("synci_connection_id") or "").strip().lower()
                active = bool(item.get("active", True))
                provider = str(item.get("provider") or "synci").strip().lower() or "synci"
                owner_scope = str(item.get("owner_scope") or "ledger").strip().lower()
                if owner_scope != "ledger":
                    raise PermissionError("DB-backed Synci routes must use owner_scope='ledger'.")
                create_flag = active and item.get("create_account") is True
                account_id = str(item.get("account_id") or "").strip()
                create_spec: dict[str, Any] | None = None
                if create_flag:
                    inst = str(item.get("institution") or provider.replace("-", " ").title()).strip() or "Bank"
                    disp = str(item.get("display_name") or inst).strip() or inst
                    ccy = str(item.get("currency") or "").strip().upper()
                    acct_class = validate_account_class(str(item.get("account_class") or "cash").strip().lower())
                    create_spec = {
                        "institution": inst,
                        "display_name": disp,
                        "currency": ccy,
                        "account_class": acct_class,
                    }
                elif active:
                    if not account_id or account_id.lower().startswith("unmapped:"):
                        raise ValueError(f"Active route {stream_key!r} requires a valid account_id.")
                    acct_row = store.get_account_row(account_id, ledger_id=ledger_id)
                    if acct_row is None or str(acct_row.get("ledger_id") or "").strip().lower() != ledger_id:
                        raise PermissionError(f"Account {account_id!r} is not in ledger {ledger_id!r}.")
                    if str(acct_row.get("owner_scope") or "").strip().lower() != "ledger":
                        raise PermissionError(
                            f"Account {account_id!r} is not ledger-scoped and cannot be bound to a shared Synci route."
                        )
                parsed_items.append(
                    {
                        "stream_key": stream_key,
                        "replaces_stream_key": replaces_stream_key,
                        "synci_connection_id": synci_connection_id,
                        "active": active,
                        "provider": provider,
                        "owner_scope": owner_scope,
                        "create_spec": create_spec,
                        "account_id": account_id,
                    }
                )

            ledger_info = store.authorize_ledger_access(
                person, ledger_id, groups, require_groups=require_ledger_groups, min_role="owner"  # type: ignore[arg-type]
            )
            is_acl_ledger = bool(ledger_info.get("acl_managed"))
            new_account_specs: list[dict[str, Any]] = []
            resolved_routes: list[dict[str, Any]] = []
            reserved_ids: set[str] = set()
            for entry in parsed_items:
                stream_key = entry["stream_key"]
                active = entry["active"]
                provider = entry["provider"]
                owner_scope = entry["owner_scope"]
                account_id = entry["account_id"]
                cspec = entry["create_spec"]
                if cspec is not None:
                    base_slug = slugify_account_id(provider, cspec["institution"], cspec["display_name"]) or "synci-account"
                    prefix_ns = f"{ledger_id}:" if is_acl_ledger else ""
                    cand_id = _fit_account_id(prefix_ns, base_slug)
                    if cand_id in reserved_ids or store.get_account_row(cand_id) is not None:
                        suf_m = re.search(r"-([a-z0-9]{4})$", stream_key)
                        stream_suf = (
                            suf_m.group(1)
                            if suf_m
                            else hashlib.sha256(stream_key.encode("utf-8")).hexdigest()[:6]
                        )
                        cand_id = _fit_account_id(prefix_ns, base_slug, stream_suf)
                        seq = 2
                        while cand_id in reserved_ids or store.get_account_row(cand_id) is not None:
                            cand_id = _fit_account_id(prefix_ns, base_slug, f"{stream_suf}-{seq}")
                            seq += 1
                    account_id = cand_id
                    reserved_ids.add(account_id)
                    new_account_specs.append(
                        {
                            "account_id": account_id,
                            "institution": cspec["institution"],
                            "display_name": cspec["display_name"],
                            "owner_scope": owner_scope,
                            "account_class": cspec["account_class"],
                            "channel": "synci",
                            "currency": cspec["currency"],
                            "provider": provider,
                            "cadence": "monthly",
                            "acquisition_cadence": "daily",
                            "lag_months": 0,
                        }
                    )
                resolved_routes.append(
                    {
                        "stream_key": stream_key,
                        **({"replaces_stream_key": entry["replaces_stream_key"]} if entry.get("replaces_stream_key") else {}),
                        **({"synci_connection_id": entry["synci_connection_id"]} if entry.get("synci_connection_id") else {}),
                        "account_id": account_id,
                        "provider": provider,
                        "owner_scope": owner_scope,
                        "active": active,
                    }
                )
            saved = store.save_synci_routes(
                ledger_id,
                cid,
                resolved_routes,
                actor=person,  # type: ignore[arg-type]
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
                enforce_ledger_access=True,
                new_accounts=new_account_specs,
            )
            created_accounts = [
                acct
                for spec in new_account_specs
                if (acct := store.get_account_row(spec["account_id"], ledger_id=ledger_id)) is not None
            ]
            return saved, created_accounts

        try:
            saved_routes, created_accounts = await anyio.to_thread.run_sync(_apply_routes)
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except AccountExistsError as exc:
            return _json({"error": "account_exists", "detail": str(exc)}, 409)
        except ServiceError as exc:
            return _json(exc.to_http_payload(), exc.status_code)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_account", "detail": msg}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)

        sync_results: list[dict[str, Any]] | None = None
        if sync_now:
            from accounts_library.worker import build_dynamic_synci_sources, run_feed_sync_once

            def _run_now() -> list[dict[str, Any]]:
                dyn = build_dynamic_synci_sources(
                    store,
                    ledger_id=ledger_id,
                    opener=synci_opener,
                    min_interval_hours_override=0.0,
                )
                src_name = f"synci-conn:{cid}"
                if src_name not in dyn:
                    return [
                        {
                            "source": src_name,
                            "status": "error",
                            "ingested": 0,
                            "error": "Synci connection is paused, revoked, or cannot be decrypted with the active encryption key.",
                        }
                    ]
                return run_feed_sync_once(
                    store,
                    dyn,
                    source_name=src_name,
                    include_dynamic_synci=False,
                    requesting_actor=person,  # type: ignore[arg-type]
                    requesting_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    requesting_min_role="owner",
                )

            try:
                raw_res = await anyio.to_thread.run_sync(_run_now, limiter=outbound_limiter)
            except PermissionError as exc:
                msg = str(exc)
                detail = msg.split(":", 1)[1].strip() if msg.startswith("forbidden_ledger:") else msg
                return _json({"error": "forbidden_ledger", "detail": detail}, 403)
            sync_results = [{k: v for k, v in r.items() if k != "checkpoint"} for r in raw_res]

        try:
            conn_rec = await anyio.to_thread.run_sync(
                lambda: store.get_synci_connection(
                    cid,
                    ledger_id=ledger_id,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    require_owner=True,
                )
            )
        except PermissionError as exc:
            msg = str(exc)
            detail = msg.split(":", 1)[1].strip() if msg.startswith("forbidden_ledger:") else msg
            return _json({"error": "forbidden_ledger", "detail": detail}, 403)
        payload: dict[str, Any] = {
            "connection": conn_rec,
            "routes": saved_routes,
            "created_accounts": created_accounts,
        }
        if sync_results is not None:
            payload["sync_results"] = sync_results
        return _json(payload)

    async def _api_me(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        who = _resolve_person(request) or {}
        requested_ledger = (request.query_params.get("ledger_id") or "").strip().lower()
        auto_prov = caller_eligible_for_auto_provision(groups)
        if requested_ledger:
            ledger_id = requested_ledger
        else:
            resolved_default = await anyio.to_thread.run_sync(
                lambda: store.resolve_default_ledger(
                    person,  # type: ignore[arg-type]
                    groups,
                    require_groups=require_ledger_groups,
                    auto_provision=auto_prov,
                )
            )
            ledger_id = resolved_default or DEFAULT_LEDGER_ID
        try:
            active_ledger_info = await anyio.to_thread.run_sync(
                lambda: store.authorize_ledger_access(
                    person,  # type: ignore[arg-type]
                    ledger_id,
                    groups,
                    require_groups=require_ledger_groups,
                    min_role="viewer",
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        live_name = str(who.get("name") or "").strip()

        def _load_me_db() -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, str], set[str], set[str], list[dict[str, Any]], str]:
            if live_name and person:
                store.upsert_user(
                    person,
                    sub=str(who.get("sub") or ""),
                    issuer=str(who.get("issuer") or ""),
                    display_name=live_name,
                )
            with store.read_snapshot():
                snap_ledger_info = store.assert_ledger_access_in_snapshot(
                    person,  # type: ignore[arg-type]
                    ledger_id,
                    groups,
                    require_groups=require_ledger_groups,
                    min_role="viewer",
                )
                st = store.stats(person, ledger_id=ledger_id)  # type: ignore[arg-type]
                ld = store.list_ledgers(person, groups, require_groups=require_ledger_groups)  # type: ignore[arg-type]
                urow = store.get_user(person) if person else None
                def_lid = str((urow or {}).get("default_ledger_id") or "").strip().lower()
                labels = store.list_user_labels(ledger_id=ledger_id)
                ch_set, cls_set = store.list_account_facets(person, ledger_id=ledger_id)  # type: ignore[arg-type]
                active_role = str(snap_ledger_info.get("role") or "viewer")
                synci_conns = store.list_synci_connections(
                    ledger_id,
                    viewer_person=person,
                    viewer_role=active_role,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                return snap_ledger_info, st, ld, labels, ch_set, cls_set, synci_conns, def_lid

        try:
            active_ledger_info, stats, ledgers, cached_labels, acct_channels, acct_classes, synci_conns, default_ledger_id = await anyio.to_thread.run_sync(_load_me_db)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)

        caps_by_id: dict[str, dict[str, Any]] = {}
        eff_fetch_providers: frozenset[str] = frozenset()
        fetch_available: bool = False
        laptop_status: dict[str, Any] = {}
        laptop_available = False
        android_status: dict[str, Any] = {}
        android_available = False

        want_laptop = bool(laptop_bridge is not None and laptop_bridge.configured() and person == laptop_bridge.allowed_person)
        want_android = bool(android_bridge is not None and android_bridge.configured() and person == android_bridge.allowed_person)

        async def _probe_caps() -> None:
            nonlocal caps_by_id, eff_fetch_providers, fetch_available
            caps_by_id, eff_fetch_providers, fetch_available = await anyio.to_thread.run_sync(
                lambda: _effective_fetch_capabilities(allow_stale=True), limiter=outbound_limiter
            )
            if fetch_relay is None and resolved_caps is not None and resolved_caps.configured():
                await anyio.to_thread.run_sync(
                    lambda: _call_with_allow_stale(resolved_caps.get, allow_stale=True),
                    limiter=outbound_limiter,
                )

        async def _probe_laptop() -> None:
            nonlocal laptop_status, laptop_available
            laptop_status = await anyio.to_thread.run_sync(
                lambda: _call_with_allow_stale(laptop_bridge.status, allow_stale=True),
                limiter=outbound_limiter,
            )
            laptop_available = bool(laptop_status.get("available"))

        async def _probe_android() -> None:
            nonlocal android_status, android_available
            android_status = await anyio.to_thread.run_sync(
                lambda: _call_with_allow_stale(android_bridge.status, allow_stale=True),
                limiter=outbound_limiter,
            )
            android_available = bool(android_status.get("available"))

        async with anyio.create_task_group() as tg:
            tg.start_soon(_probe_caps)
            if want_laptop:
                tg.start_soon(_probe_laptop)
            if want_android:
                tg.start_soon(_probe_android)

        if caps_by_id and fetch_relay is not None and hasattr(fetch_relay, "text"):
            try:
                from dataclasses import replace as _dc_replace

                enabled_only_caps = {pid: spec for pid, spec in caps_by_id.items() if pid in eff_fetch_providers}
                new_re = _build_secure_host_regex(enabled_only_caps)
                if getattr(fetch_relay.text, "secure_host", None) != new_re:
                    fetch_relay.text = _dc_replace(fetch_relay.text, secure_host=new_re)
            except Exception:
                pass
        expected_version = ""
        if resolved_caps is not None:
            expected_version = str(getattr(resolved_caps, "sidecar_version", "") or "").strip()

        def _runner_drift_fields(bridge: Any, bstatus: dict[str, Any]) -> dict[str, Any]:
            tool_version = str(bstatus.get("tool_version") or "").strip()
            agent_version = str(bstatus.get("agent_version") or "").strip()
            raw_tasks = bstatus.get("tasks") if isinstance(bstatus.get("tasks"), dict) else {}
            task_name = str(getattr(bridge, "task_name", "") or "").strip()
            health_task = str(getattr(bridge, "health_task", "") or "").strip()
            version_drift = bool(tool_version and expected_version and tool_version != expected_version)
            if raw_tasks:
                task_args = raw_tasks.get(task_name)
                has_existing_keys = isinstance(task_args, (list, tuple)) and "existing_keys" in task_args
                has_health_task = (not health_task) or (health_task in raw_tasks)
                tasks_drift = (not has_existing_keys) or (not has_health_task)
            else:
                tasks_drift = False
            return {
                "tool_version": tool_version,
                "expected_version": expected_version,
                "version_drift": version_drift,
                "agent_version": agent_version,
                "tasks_drift": tasks_drift,
            }

        runners: dict[str, dict[str, Any]] = {
            "vnc": {
                "available": bool(fetch_relay is not None and fetch_available),
                "label": "Hosted VNC",
                "target_kinds": ["web"],
                "live_view_url": "",
            },
        }
        if want_laptop:
            runners["laptop"] = {
                "available": laptop_available,
                "label": laptop_bridge.label,
                "target_kinds": list(laptop_bridge.target_kinds),
                "live_view_url": laptop_bridge.live_view_url,
                **_runner_drift_fields(laptop_bridge, laptop_status),
            }
        if want_android:
            runners["android"] = {
                "available": android_available,
                "label": android_bridge.label,
                "target_kinds": list(android_bridge.target_kinds),
                "live_view_url": android_bridge.live_view_url,
                "device_ready": bool(android_status.get("device_ready", android_available)),
                "device_error": str(android_status.get("device_error") or ""),
                "device_serial": str(android_status.get("device_serial") or ""),
                **_runner_drift_fields(android_bridge, android_status),
            }

        live_catalog_for_runners = await anyio.to_thread.run_sync(_resolve_live_catalog)
        accessible_ledger_ids = {str(item["ledger_id"]).strip().lower() for item in ledgers if item.get("ledger_id")}

        def _available_runners_for(pid: str, target_kind: str) -> list[str]:
            eligible: list[str] = []
            try:
                pid_ledger = resolve_fetch_ledger(
                    live_catalog_for_runners,
                    pid,
                    requested_ledger=ledger_id,
                    accessible_ledgers=accessible_ledger_ids,
                )
            except TypeError:
                pid_ledger = resolve_fetch_ledger(live_catalog_for_runners, pid)
            if pid_ledger is None:
                return eligible
            if (
                target_kind in runners["vnc"]["target_kinds"]
                and fetch_relay is not None
                and fetch_available
                and pid in eff_fetch_providers
            ):
                eligible.append("vnc")
            for rid in ("laptop", "android"):
                if pid_ledger != DEFAULT_LEDGER_ID:
                    # Bridge deliveries cannot carry a non-default ledger (see /api/fetch/start).
                    break
                rinfo = runners.get(rid)
                bridge = _bridge_for_runner(rid)
                if (
                    rinfo
                    and rinfo.get("available")
                    and target_kind in (rinfo.get("target_kinds") or [])
                    and (bridge is None or bridge.supports_provider(pid))
                ):
                    eligible.append(rid)
            return eligible

        capture_policies = get_capture_policies()
        policies = {
            k: {
                **asdict(v),
                "has_archive_mode": v.has_archive_mode(),
                "fetch_enabled": fetch_relay is not None and fetch_available and k in eff_fetch_providers,
                "target_kind": v.target_kind,
                "available_runners": _available_runners_for(k, v.target_kind),
            }
            for k, v in capture_policies.items()
        }
        for pid, spec in caps_by_id.items():
            if pid not in policies:
                spec_tk = str(spec.get("target_kind") or "web").strip().lower() or "web"
                spec_arts = [a for a in (spec.get("artifacts") or []) if isinstance(a, dict) and a.get("id")]
                archive_arts = [str(a["id"]) for a in spec_arts if a.get("archive")]
                policies[pid] = {
                    "provider": pid,
                    "display_name": str(spec.get("display_name") or pid),
                    "default_artifacts": [str(a["id"]) for a in spec_arts if a.get("default")],
                    "opt_in_artifacts": [str(a["id"]) for a in spec_arts if not a.get("default")],
                    "archive_artifacts": archive_arts,
                    "has_archive_mode": bool(archive_arts),
                    "default_cadence": "monthly",
                    "target_kind": spec_tk,
                    "notes": "",
                    "fetch_enabled": fetch_relay is not None and fetch_available and pid in eff_fetch_providers,
                    "available_runners": _available_runners_for(pid, spec_tk),
                }
        effective_labels = {} if active_ledger_info.get("acl_managed") else dict(resolved_person_labels)
        effective_labels.update(cached_labels)
        if live_name and person:
            effective_labels[person] = live_name
        suite_items: list[dict[str, Any]] = []
        if browser_auth is not None and hasattr(browser_auth, "suite"):
            try:
                raw_suite = browser_auth.suite(request)
                raw_links = getattr(raw_suite, "links", None) if raw_suite is not None else None
                seq = raw_links if isinstance(raw_links, (list, tuple)) else (raw_suite if isinstance(raw_suite, (list, tuple)) else ())
                for item in seq:
                    if isinstance(item, dict):
                        suite_items.append(dict(item))
                    elif hasattr(item, "__dict__"):
                        suite_items.append(
                            {
                                "label": str(getattr(item, "label", "") or getattr(item, "name", "")),
                                "url": str(getattr(item, "url", "") or getattr(item, "href", "")),
                                "section": str(getattr(item, "section", "") or ""),
                                "description": str(getattr(item, "description", "") or ""),
                                "current": bool(getattr(item, "current", False)),
                            }
                        )
            except Exception:
                suite_items = []
        ledger_feeds = sorted(
            {
                *(
                    name
                    for name, src in live_sources.items()
                    if str(getattr(src, "ledger_id", DEFAULT_LEDGER_ID) or DEFAULT_LEDGER_ID).strip().lower() == ledger_id
                ),
                *(
                    str(c["source_name"])
                    for c in synci_conns
                    if str(c.get("status") or "active") == "active"
                ),
            }
        )
        raw_ext_ledger = os.environ.get("AL_EXTERNAL_LEDGER_URL", "").strip()
        ext_ledger_allowed = ledger_id == DEFAULT_LEDGER_ID or await anyio.to_thread.run_sync(
            store.is_workspace_connected, ledger_id
        )
        external_ledger_url = (
            raw_ext_ledger
            if (raw_ext_ledger.startswith(("https://", "http://")) and ext_ledger_allowed)
            else ""
        )
        known_channels: set[str] = set(DEFAULT_CHANNELS) | acct_channels
        known_classes: set[str] = set(DEFAULT_ACCOUNT_CLASSES) | acct_classes
        for src in live_sources.values():
            ch = str(getattr(src, "channel", "") or "").strip().lower()
            if ch:
                known_channels.add(ch)
        return _json(
            {
                "person_id": person,
                "name": live_name or person,
                "groups": list(groups) if groups is not None else [],
                "active_ledger_id": ledger_id,
                "default_ledger_id": default_ledger_id,
                "ledger_role": active_ledger_info.get("role", "owner"),
                "ledger_status": str(active_ledger_info.get("status") or "active").strip().lower(),
                "ledger_acl_managed": bool(active_ledger_info.get("acl_managed")),
                "ledger_member_count": int(active_ledger_info.get("member_count") or 0),
                "ledgers": ledgers,
                "stats": stats,
                "policies": policies,
                "capture_policies": policies,
                "channels": sorted(known_channels),
                "manual_channels": sorted(MANUAL_CHANNELS),
                "account_classes": sorted(known_classes),
                "runners": runners,
                "fetch_enabled": fetch_relay is not None,
                "fetch_available": fetch_available,
                "fetch_providers": sorted(eff_fetch_providers) if (fetch_relay is not None and fetch_available) else [],
                "fetch_capabilities": caps_by_id,
                "laptop_available": laptop_available,
                "laptop_status": laptop_status,
                "automated_feeds": ledger_feeds,
                "synci_self_service_enabled": secrets_key_configured(),
                "synci_connections_count": len(synci_conns),
                "person_labels": effective_labels,
                "suite": suite_items,
                "external_ledger_url": external_ledger_url,
                "oidc_enabled": browser_auth is not None,
            }
        )

    def _resolve_live_catalog() -> AccountsCatalog:
        if catalog is not None:
            return catalog
        return store.build_live_catalog()

    def _can_view_account(acct: dict[str, Any], person: str) -> bool:
        return can_view_account(acct, person)

    def _can_write_account(acct: dict[str, Any], person: str) -> bool:
        return can_write_account(acct, person)

    async def _api_accounts_create(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body

        ledger_id = str(body.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr

        raw_secondary = body.get("secondary_channel")
        secondary_channel = raw_secondary if isinstance(raw_secondary, str) else None
        raw_fetch_options = body.get("fetch_options")
        auto_route_provider = body.get("auto_route_provider") is True

        def _create() -> tuple[dict[str, Any], dict[str, Any] | None, str]:
            acct, _ = create_account(
                store,  # type: ignore[arg-type]
                person=person,  # type: ignore[arg-type]
                ledger_id=ledger_id,
                institution=str(body.get("institution") or ""),
                display_name=str(body.get("display_name") or ""),
                owner_scope=str(body.get("owner_scope") or "private"),
                account_class=str(body.get("account_class") or "other"),
                primary_channel=str(body.get("primary_channel") or "vnc"),
                secondary_channel=secondary_channel,
                currency=str(body.get("currency") or ""),
                provider=str(body.get("provider") or ""),
                account_id=str(body.get("account_id") or "") or None,
                cadence=str(body.get("cadence") or body.get("close_cadence") or "monthly"),
                acquisition_cadence=str(body.get("acquisition_cadence") or "") or None,
                lag_months=body.get("lag_months", 0),
                fetch_options=raw_fetch_options,
                idempotent=False,
                authorize_actor_ledger=True,
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
            )
            created_rule: dict[str, Any] | None = None
            auto_route_note = ""
            clean_prov = str(acct.get("provider") or "").strip().lower()
            if auto_route_provider and clean_prov and clean_prov != "upload":
                try:
                    parsed_rule = RoutingRule(provider=clean_prov)
                    created_rule = store.add_routing_rule(  # type: ignore[union-attr]
                        str(acct["account_id"]),
                        parsed_rule,
                        created_by=person,  # type: ignore[arg-type]
                        ledger_id=ledger_id,
                        authorize_actor_ledger=True,
                        actor_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                    )
                    store.export_catalog_yaml()
                except RuleConflictError:
                    auto_route_note = "conflict"
                except (KeyError, PermissionError, ValueError):
                    auto_route_note = "skipped"
            return acct, created_rule, auto_route_note

        try:
            rec_dict, created_rule, auto_route_note = await anyio.to_thread.run_sync(_create)
        except ServiceError as exc:
            return _json(exc.to_http_payload(), exc.status_code)
        resp_payload: dict[str, Any] = {"account": rec_dict}
        if created_rule is not None:
            resp_payload["routing_rule"] = created_rule
        if auto_route_note:
            resp_payload["auto_route_skipped"] = auto_route_note
        return _json(resp_payload, 201)

    async def _api_account_patch(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        account_id = str(request.path_params["account_id"]).strip()
        if not account_id or account_id.lower().startswith("unmapped:"):
            return _json({"error": "invalid_account_id"}, 400)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body

        ledger_id = str(body.get("ledger_id") or request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr

        acct = await anyio.to_thread.run_sync(
            lambda: store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
        )
        if acct is None or not _can_view_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "not_found"}, 404)
        if not _can_write_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "forbidden_scope"}, 403)

        req_cad: str | None = None
        raw_cad_in = body.get("cadence") if "cadence" in body else body.get("close_cadence")
        if raw_cad_in is not None and str(raw_cad_in).strip() != "":
            raw_cad = str(raw_cad_in).strip().lower()
            if raw_cad in ("ad_hoc", "none"):
                req_cad = "on_demand"
            elif raw_cad in ("monthly", "quarterly", "annual", "on_demand"):
                req_cad = raw_cad
            else:
                return _json({"error": "invalid_cadence"}, 400)

        req_lag: int | None = None
        if "lag_months" in body:
            raw_lag = body.get("lag_months")
            if raw_lag is None or raw_lag == "":
                req_lag = 0
            elif isinstance(raw_lag, (bool, float)):
                return _json({"error": "invalid_lag_months"}, 400)
            else:
                try:
                    req_lag = int(raw_lag)
                except (TypeError, ValueError):
                    return _json({"error": "invalid_lag_months"}, 400)
                if not (0 <= req_lag <= 36):
                    return _json({"error": "invalid_lag_months"}, 400)

        has_fetch_options = "fetch_options" in body
        raw_fetch_options = body.get("fetch_options") if has_fetch_options else None
        if has_fetch_options and raw_fetch_options is not None:
            try:
                raw_fetch_options = sanitize_fetch_options(raw_fetch_options)
            except ValueError as exc:
                return _json({"error": "invalid_request", "detail": str(exc)}, 400)

        new_display_name: str | None = None
        if "display_name" in body and body.get("display_name") is not None:
            cand_name = str(body.get("display_name") or "").strip()
            if not cand_name:
                return _json({"error": "invalid_request", "detail": "display_name must not be empty."}, 400)
            new_display_name = cand_name

        new_institution: str | None = None
        if "institution" in body and body.get("institution") is not None:
            cand_inst = str(body.get("institution") or "").strip()
            if not cand_inst:
                return _json({"error": "invalid_request", "detail": "institution must not be empty."}, 400)
            new_institution = cand_inst

        new_channel: str | None = None
        if "primary_channel" in body or "channel" in body:
            raw_ch = body.get("primary_channel") if "primary_channel" in body else body.get("channel")
            if raw_ch is not None:
                try:
                    new_channel = validate_channel(str(raw_ch))
                except ValueError as exc:
                    return _json({"error": "invalid_channel", "detail": str(exc)}, 400)

        new_status: str | None = None
        if "status" in body and body.get("status") is not None:
            cand_status = str(body.get("status") or "").strip().lower()
            if cand_status not in VALID_ACCOUNT_STATUSES:
                return _json(
                    {
                        "error": "invalid_status",
                        "detail": f"Invalid status {cand_status!r}; expected one of {sorted(VALID_ACCOUNT_STATUSES)}.",
                    },
                    400,
                )
            new_status = cand_status

        dry_run = bool(body.get("dry_run"))
        if dry_run:
            def _preview() -> tuple[str, int, dict[str, Any] | None]:
                with store.read_snapshot():  # type: ignore[union-attr]
                    store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, ledger_id, groups, require_groups=require_ledger_groups, min_role="editor"  # type: ignore[arg-type]
                    )
                    live_acct = store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
                    if live_acct is None or not _can_view_account(live_acct, person):  # type: ignore[arg-type]
                        raise KeyError("not_found")
                    if not _can_write_account(live_acct, person):  # type: ignore[arg-type]
                        raise PermissionError("forbidden_account")
                    live_raw_cad = str(live_acct.get("close_cadence") or "monthly").strip().lower()
                    if req_cad is not None:
                        eff_cad = req_cad
                        eff_lag = 0 if eff_cad == "on_demand" else (
                            req_lag if req_lag is not None else int(live_acct.get("lag_months") or 0)
                        )
                    elif req_lag is not None:
                        eff_cad = live_raw_cad
                        eff_lag = 0 if live_raw_cad in ("on_demand", "ad_hoc", "none") else req_lag
                    else:
                        eff_cad = live_raw_cad
                        eff_lag = int(live_acct.get("lag_months") or 0)

                    def _override(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
                        out = []
                        for r in rows:
                            if r.get("account_id") == account_id:
                                patched = {**r, "close_cadence": eff_cad, "lag_months": eff_lag}
                                if req_cad is not None:
                                    cur_acq = str(r.get("acquisition_cadence") or "").strip().lower()
                                    patched["acquisition_cadence"] = (
                                        cur_acq if cur_acq in ("daily", "archive_only") else eff_cad
                                    )
                                if new_display_name is not None:
                                    patched["display_name"] = new_display_name
                                if new_institution is not None:
                                    patched["institution"] = new_institution
                                if new_channel is not None:
                                    patched["channel"] = new_channel
                                if new_status is not None:
                                    patched["status"] = new_status
                                    if new_status == "active":
                                        patched["closed_on"] = None
                                    elif new_status == "closed" and not r.get("closed_on"):
                                        patched["closed_on"] = date.today().isoformat()
                                r = patched
                            out.append(r)
                        return out

                    matrix = build_ledger_coverage(
                        store,  # type: ignore[arg-type]
                        person,  # type: ignore[arg-type]
                        ledger_id=ledger_id,
                        account_override=_override,
                    )
                    return eff_cad, eff_lag, next((r for r in matrix["rows"] if r.get("account_id") == account_id), None)

            try:
                eff_cad, eff_lag, cov_row = await anyio.to_thread.run_sync(_preview)
            except KeyError:
                return _json({"error": "not_found"}, 404)
            except PermissionError as exc:
                msg = str(exc)
                if msg.startswith("forbidden_account"):
                    return _json({"error": "forbidden_account"}, 403)
                return _json({"error": "forbidden_ledger"}, 403)
            return _json(
                {
                    "dry_run": True,
                    "account_id": account_id,
                    "cadence": eff_cad,
                    "lag_months": eff_lag,
                    "coverage": cov_row,
                }
            )

        def _update():
            updated = store.update_account_schedule(  # type: ignore[union-attr]
                account_id,
                ledger_id=ledger_id,
                cadence=req_cad,
                lag_months=req_lag,
                fetch_options=raw_fetch_options if has_fetch_options else None,
                display_name=new_display_name,
                institution=new_institution,
                channel=new_channel,
                status=new_status,
                actor=person,  # type: ignore[arg-type]
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
            )
            store.export_catalog_yaml()  # type: ignore[union-attr]
            cov_row = None
            try:
                with store.read_snapshot():  # type: ignore[union-attr]
                    store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                    )
                    live_acct = store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
                    if live_acct is not None and _can_view_account(live_acct, person):  # type: ignore[arg-type]
                        matrix = build_ledger_coverage(
                            store,  # type: ignore[arg-type]
                            person,  # type: ignore[arg-type]
                            ledger_id=ledger_id,
                            enrich_hook=lambda rows: _attach_sync_plans_sync(person, ledger_id, rows, groups=groups),  # type: ignore[arg-type]
                        )
                        cov_row = next((r for r in matrix["rows"] if r.get("account_id") == account_id), None)
            except (KeyError, PermissionError):
                cov_row = None
            return updated, cov_row

        try:
            updated_acct, cov_row = await anyio.to_thread.run_sync(_update)
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_account", "detail": msg}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        return _json({"account": updated_acct, "coverage": cov_row})

    async def _api_account_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        account_id = str(request.path_params["account_id"]).strip()
        if not account_id or account_id.lower().startswith("unmapped:"):
            return _json({"error": "invalid_account_id"}, 400)
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        acct = await anyio.to_thread.run_sync(
            lambda: store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
        )
        if acct is None or not _can_view_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "not_found"}, 404)
        if not _can_write_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "forbidden_scope"}, 403)

        def _delete() -> dict[str, Any]:
            res = store.delete_empty_account(
                account_id,
                ledger_id=ledger_id,
                actor=person,  # type: ignore[arg-type]
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
            )  # type: ignore[union-attr]
            store.export_catalog_yaml()  # type: ignore[union-attr]
            return res

        try:
            result = await anyio.to_thread.run_sync(_delete)
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_account", "detail": msg}, 403)
        except AccountNotEmptyError as exc:
            return _json({"error": "account_not_empty", "detail": str(exc)}, 409)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        return _json(result)

    async def _api_account_rules_list(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        account_id = request.path_params["account_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr

        def _load_rules() -> list[dict[str, Any]] | None:
            with store.read_snapshot():
                store.assert_ledger_access_in_snapshot(
                    person, ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                )
                acct = store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
                if acct is None or not _can_view_account(acct, person):  # type: ignore[arg-type]
                    return None
                return store.list_routing_rules(account_id=account_id, ledger_id=ledger_id)  # type: ignore[union-attr]

        try:
            rules = await anyio.to_thread.run_sync(_load_rules)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if rules is None:
            return _json({"error": "not_found"}, 404)
        return _json({"account_id": account_id, "rules": rules})

    async def _api_account_rules_create(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        account_id = request.path_params["account_id"]
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body

        ledger_id = str(body.get("ledger_id") or request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr

        raw_rule_scope = body.get("owner_scope")
        if isinstance(raw_rule_scope, str) and raw_rule_scope.strip().lower() == "restricted":
            return _json({"error": "forbidden_scope"}, 403)

        acct = await anyio.to_thread.run_sync(
            lambda: store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
        )
        if acct is None or not _can_view_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "not_found"}, 404)
        if not _can_write_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "forbidden_account"}, 403)

        rule_fields = {
            k: body[k]
            for k in (
                "provider",
                "rel",
                "artifact",
                "kind",
                "kind_prefix",
                "doc_type",
                "owner",
                "channel",
                "person",
                "path_glob",
                "filename_regex",
                "artifact_family",
                "accounting_role",
                "owner_scope",
            )
            if k in body and body[k] is not None
        }
        if "accounting_role" in rule_fields and str(rule_fields["accounting_role"]).strip().lower() not in ("bind", "archive", "skip"):
            return _json({"error": "invalid_accounting_role"}, 400)
        try:
            parsed_rule = RoutingRule(**rule_fields)
        except Exception as exc:
            return _json({"error": "invalid_rule", "detail": str(exc)}, 400)

        acct_scope = str(acct["owner_scope"])
        if parsed_rule.owner_scope is not None and not scope_is_subset(parsed_rule.owner_scope, acct_scope):
            return _json({"error": "forbidden_scope"}, 403)

        is_archive_rule = (parsed_rule.channel or "").strip().lower() == "archive_import"
        apply_to_unmapped = body.get("apply_to_unmapped") is True and not is_archive_rule
        dry_run = body.get("dry_run") is True
        confirm_share = body.get("confirm_share") is True
        eff_scope = parsed_rule.owner_scope or acct_scope

        def _scan_unmapped_in_tx() -> list[Any]:
            if is_archive_rule:
                return []
            matched: list[Any] = []
            offset = 0
            page_size = 500
            while True:
                batch = store.list_documents(
                    person, ledger_id=ledger_id, triage_only=True, limit=page_size, offset=offset  # type: ignore[arg-type]
                )
                if not batch:
                    break
                for udoc in batch:
                    if str(getattr(udoc, "channel", "") or "").strip().lower() == "archive_import":
                        continue
                    urouting = extract_document_routing_inputs(udoc)
                    if parsed_rule.matches(
                        rel_path=urouting["rel_path"],
                        filename=urouting["filename"],
                        provider=urouting["provider"],
                        rel=urouting["rel"],
                        artifact=urouting["artifact"],
                        kind=urouting["kind"],
                        doc_type=urouting["doc_type"],
                        owner=urouting["owner"],
                        channel=udoc.channel,
                        actor=person,  # type: ignore[arg-type]
                    ):
                        matched.append(udoc)
                if len(batch) < page_size:
                    break
                offset += page_size
            return matched

        if dry_run:
            def _preview_rule_snapshot() -> dict[str, Any]:
                with store.read_snapshot():  # type: ignore[union-attr]
                    snap_ledger_info = store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, ledger_id, groups, require_groups=require_ledger_groups, min_role="editor"  # type: ignore[arg-type]
                    )
                    live_acct = store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
                    if live_acct is None or not _can_view_account(live_acct, person):  # type: ignore[arg-type]
                        raise KeyError("not_found")
                    if not _can_write_account(live_acct, person):  # type: ignore[arg-type]
                        raise PermissionError("forbidden_account")
                    live_scope = str(live_acct["owner_scope"])
                    snap_allowed_scopes = set(snap_ledger_info.get("allowed_scopes") or ())
                    if parsed_rule.owner_scope is not None:
                        if not scope_is_subset(parsed_rule.owner_scope, live_scope):
                            raise PermissionError("forbidden_scope")
                        if parsed_rule.owner_scope not in snap_allowed_scopes:
                            raise PermissionError("forbidden_scope")
                    live_eff_scope = parsed_rule.owner_scope or live_scope
                    snap_matches = _scan_unmapped_in_tx()
                    private_promote_count = (
                        sum(1 for d in snap_matches if d.owner_scope == "private")
                        if live_eff_scope == "ledger"
                        else 0
                    )
                    raw_conflict = store.check_routing_rule_conflict(account_id, parsed_rule, ledger_id=ledger_id)  # type: ignore[union-attr]
                    conflict_out: dict[str, str] | None = None
                    if raw_conflict is not None:
                        c_id = raw_conflict["conflicting_account_id"]
                        c_acct = store.get_account_row(c_id, ledger_id=ledger_id)  # type: ignore[union-attr]
                        can_see = c_acct is not None and _can_view_account(c_acct, person)  # type: ignore[arg-type]
                        conflict_out = {
                            "conflicting_account_id": c_id if can_see else "",
                            "detail": (
                                raw_conflict["detail"]
                                if can_see
                                else "Routing rule overlaps an existing routing rule in this ledger."
                            ),
                        }
                    return {
                        "dry_run": True,
                        "matching_count": len(snap_matches),
                        "private_promote_count": private_promote_count,
                        "conflict": conflict_out,
                    }

            try:
                preview_payload = await anyio.to_thread.run_sync(_preview_rule_snapshot)
            except KeyError:
                return _json({"error": "not_found"}, 404)
            except PermissionError as exc:
                msg = str(exc)
                if msg == "forbidden_account":
                    return _json({"error": "forbidden_account"}, 403)
                if msg == "forbidden_scope":
                    return _json({"error": "forbidden_scope"}, 403)
                return _json({"error": "forbidden_ledger"}, 403)
            except ValueError as exc:
                return _json({"error": "invalid_rule", "detail": str(exc)}, 400)
            return _json(preview_payload)

        matching_unmapped: list[Any] = []
        if apply_to_unmapped:
            def _scan_apply_snapshot() -> list[Any]:
                with store.read_snapshot():  # type: ignore[union-attr]
                    store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, ledger_id, groups, require_groups=require_ledger_groups, min_role="editor"  # type: ignore[arg-type]
                    )
                    return _scan_unmapped_in_tx()

            try:
                matching_unmapped = await anyio.to_thread.run_sync(_scan_apply_snapshot)
            except (KeyError, ValueError):
                return _json({"error": "not_found"}, 404)
            except PermissionError:
                return _json({"error": "forbidden_ledger"}, 403)

        if apply_to_unmapped and eff_scope == "ledger" and any(d.owner_scope == "private" for d in matching_unmapped) and not confirm_share:
            return _json({"error": "confirm_share_required"}, 400)

        try:
            created_rule = await anyio.to_thread.run_sync(
                lambda: store.add_routing_rule(  # type: ignore[union-attr]
                    account_id,
                    parsed_rule,
                    created_by=person,  # type: ignore[arg-type]
                    ledger_id=ledger_id,
                    authorize_actor_ledger=True,
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except RuleConflictError as exc:
            conflict_id = exc.conflicting_account_id
            conflict_detail = str(exc)

            def _check_conflict_visibility() -> bool:
                with store.read_snapshot():  # type: ignore[union-attr]
                    store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, ledger_id, groups, require_groups=require_ledger_groups, min_role="editor"  # type: ignore[arg-type]
                    )
                    conflict_acct = store.get_account_row(conflict_id, ledger_id=ledger_id)  # type: ignore[union-attr]
                    return conflict_acct is not None and _can_view_account(conflict_acct, person)  # type: ignore[arg-type]

            try:
                can_see_conflict = await anyio.to_thread.run_sync(_check_conflict_visibility)
            except (KeyError, PermissionError, ValueError):
                return _json({"error": "forbidden_ledger"}, 403)
            return _json(
                {
                    "error": "rule_conflict",
                    "detail": (
                        conflict_detail
                        if can_see_conflict
                        else "Routing rule overlaps an existing routing rule in this ledger."
                    ),
                    "conflicting_account_id": conflict_id if can_see_conflict else "",
                },
                409,
            )
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_scope"}, 403)
        except ValueError as exc:
            return _json({"error": "invalid_rule", "detail": str(exc)}, 400)

        applied_doc_ids: list[str] = []
        merged_doc_ids: list[str] = []
        merged_source_doc_ids: list[str] = []
        merged_doc_map: dict[str, str] = {}
        skipped_pinned_doc_ids: list[str] = []
        target_account_missing = False
        if matching_unmapped:
            def _apply_docs() -> tuple[list[str], list[str], list[str], dict[str, str], list[str], bool]:
                applied_ids: list[str] = []
                merged_ids: list[str] = []
                merged_src_ids: list[str] = []
                merged_map: dict[str, str] = {}
                skipped_pinned_ids: list[str] = []
                missing_target = False
                for udoc in matching_unmapped:
                    try:
                        rec, was_merged = store.reclassify_document_with_merge(  # type: ignore[union-attr]
                            udoc.document_id,
                            account_id=account_id,
                            owner_scope=eff_scope,
                            accounting_role=parsed_rule.accounting_role,
                            ledger_id=ledger_id,
                            artifact_family=parsed_rule.artifact_family,
                            actor=person,  # type: ignore[arg-type]
                            expected_source_ledger_id=ledger_id,
                            require_unmapped_source=True,
                            actor_groups=groups,
                            require_ledger_groups=require_ledger_groups,
                        )
                    except (PinnedDocumentError, PermissionError, FileNotFoundError):
                        skipped_pinned_ids.append(udoc.document_id)
                        continue
                    except ValueError as exc:
                        if "target account not found" in str(exc).lower() or store.get_account_row(account_id, ledger_id=ledger_id) is None:  # type: ignore[union-attr]
                            missing_target = True
                            try:
                                store.delete_routing_rule(  # type: ignore[union-attr]
                                    created_rule["rule_id"],
                                    ledger_id=ledger_id,
                                    actor=person,  # type: ignore[arg-type]
                                    actor_groups=groups,
                                    require_ledger_groups=require_ledger_groups,
                                )
                            except Exception:
                                pass
                            break
                        skipped_pinned_ids.append(udoc.document_id)
                        continue
                    if was_merged:
                        merged_ids.append(rec.document_id)
                        merged_src_ids.append(udoc.document_id)
                        merged_map[udoc.document_id] = rec.document_id
                    else:
                        applied_ids.append(rec.document_id)
                return applied_ids, merged_ids, merged_src_ids, merged_map, skipped_pinned_ids, missing_target

            (
                applied_doc_ids,
                merged_doc_ids,
                merged_source_doc_ids,
                merged_doc_map,
                skipped_pinned_doc_ids,
                target_account_missing,
            ) = await anyio.to_thread.run_sync(_apply_docs)

        if target_account_missing:
            return _json(
                {
                    "error": "not_found",
                    "detail": "Target account was deleted during rule application.",
                    "applied_count": len(applied_doc_ids),
                    "merged_count": len(merged_doc_ids),
                },
                404,
            )

        return _json(
            {
                "rule": created_rule,
                "applied_count": len(applied_doc_ids),
                "merged_count": len(merged_doc_ids),
                "skipped_pinned_count": len(skipped_pinned_doc_ids),
                "applied_document_ids": applied_doc_ids,
                "merged_document_ids": merged_doc_ids,
                "merged_source_document_ids": merged_source_doc_ids,
                "merged_document_map": merged_doc_map,
                "skipped_pinned_document_ids": skipped_pinned_doc_ids,
                "skipped_document_ids": skipped_pinned_doc_ids,
            },
            201,
        )

    async def _api_account_rules_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        account_id = request.path_params["account_id"]
        rule_id = request.path_params["rule_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        acct = await anyio.to_thread.run_sync(
            lambda: store.get_account_row(account_id, ledger_id=ledger_id)  # type: ignore[union-attr]
        )
        if acct is None or not _can_view_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "not_found"}, 404)
        if not _can_write_account(acct, person):  # type: ignore[arg-type]
            return _json({"error": "forbidden_account"}, 403)
        try:
            deleted = await anyio.to_thread.run_sync(
                lambda: store.delete_routing_rule(
                    account_id,
                    rule_id,
                    ledger_id=ledger_id,
                    actor=person,  # type: ignore[arg-type]
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )  # type: ignore[union-attr]
            )
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_account"}, 403)
        if not deleted:
            return _json({"error": "not_found"}, 404)
        return _json({"deleted": True, "rule_id": rule_id})

    async def _api_document_patch(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        doc_id = request.path_params["document_id"]
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body

        doc = await anyio.to_thread.run_sync(lambda: store.get_document(person, doc_id))  # type: ignore[arg-type]
        if doc is None:
            return _json({"error": "not_found"}, 404)

        raw_expected_src_ledger = body.get("expected_source_ledger_id")
        expected_src_ledger: str | None = None
        if raw_expected_src_ledger is not None and str(raw_expected_src_ledger).strip():
            expected_src_ledger = str(raw_expected_src_ledger).strip().lower()
            if doc.ledger_id != expected_src_ledger:
                return _json(
                    {
                        "error": "forbidden_ledger",
                        "detail": f"Document {doc_id!r} is no longer in ledger {expected_src_ledger!r}.",
                    },
                    403,
                )

        require_unmapped = bool(body.get("require_unmapped"))
        if require_unmapped and not doc.account_id.lower().startswith("unmapped:"):
            return _json(
                {
                    "error": "forbidden_move",
                    "detail": f"Document {doc_id!r} is no longer unmapped.",
                },
                403,
            )

        raw_expected_src_acct = body.get("expected_source_account_id")
        expected_src_acct: str | None = None
        if raw_expected_src_acct is not None and str(raw_expected_src_acct).strip():
            expected_src_acct = str(raw_expected_src_acct).strip()
            if doc.account_id != expected_src_acct:
                return _json(
                    {
                        "error": "forbidden_move",
                        "detail": f"Document {doc_id!r} is no longer in account {expected_src_acct!r}.",
                    },
                    403,
                )

        try:
            src_ledger_info = await anyio.to_thread.run_sync(
                lambda: store.authorize_ledger_access(
                    person, doc.ledger_id, groups, require_groups=require_ledger_groups, min_role="editor"  # type: ignore[arg-type]
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        src_role = str(src_ledger_info.get("role") or "").strip().lower()

        if not doc.account_id.lower().startswith("unmapped:"):
            src_acct = await anyio.to_thread.run_sync(
                lambda: store.get_account_row(doc.account_id, ledger_id=doc.ledger_id)
            )
            if src_acct is None or not _can_write_account(src_acct, person):  # type: ignore[arg-type]
                return _json({"error": "forbidden_account"}, 403)

        target_ledger = str(body.get("ledger_id") or doc.ledger_id).strip().lower()
        if target_ledger != doc.ledger_id:
            if lerr := _authorize_local_ledger(person, target_ledger, groups, min_role="editor"):  # type: ignore[arg-type]
                return lerr

        target_account = str(body.get("account_id") or doc.account_id).strip()
        target_acct = await anyio.to_thread.run_sync(
            lambda: store.get_account_row(target_account, ledger_id=target_ledger)  # type: ignore[union-attr]
        )
        if target_acct is None or not _can_view_account(target_acct, person):  # type: ignore[arg-type]
            return _json({"error": "not_found"}, 404)
        if not _can_write_account(target_acct, person):  # type: ignore[arg-type]
            return _json({"error": "forbidden_account"}, 403)

        raw_scope = body.get("owner_scope")
        if isinstance(raw_scope, str) and raw_scope.strip():
            target_scope = raw_scope.strip().lower()
            if target_scope == "restricted":
                return _json({"error": "forbidden_scope"}, 403)
            if target_scope not in ("ledger", "private"):
                return _json({"error": "invalid_scope"}, 400)
        elif target_account != doc.account_id:
            target_scope = str(target_acct["owner_scope"])
        else:
            target_scope = doc.owner_scope

        if not scope_is_subset(target_scope, str(target_acct["owner_scope"])):
            return _json({"error": "forbidden_scope"}, 403)

        # Prevent non-owner editors from privatizing another member's shared document or
        # silently moving a shared document out of a multi-member workspace.
        src_is_uploader = (doc.uploaded_by or "").strip().lower() == person
        if doc.owner_scope == "ledger" and target_scope == "private":
            if src_role != "owner" and not src_is_uploader:
                return _json(
                    {
                        "error": "forbidden_scope",
                        "detail": "Only a workspace owner or the original uploader can make a shared document private.",
                    },
                    403,
                )
        src_has_other_members = (
            target_ledger != doc.ledger_id
            and doc.owner_scope == "ledger"
            and await anyio.to_thread.run_sync(lambda: store.ledger_has_other_members(doc.ledger_id, person))  # type: ignore[arg-type]
        )
        if src_has_other_members and src_role != "owner" and not src_is_uploader:
            return _json(
                {
                    "error": "forbidden_move",
                    "detail": "Only a workspace owner or the original uploader can move a shared document out of a shared workspace.",
                },
                403,
            )

        confirm_share = body.get("confirm_share") is True
        widens_private = doc.owner_scope == "private" and target_scope == "ledger"
        widens_cross_ledger = (
            target_ledger != doc.ledger_id
            and target_scope == "ledger"
            and await anyio.to_thread.run_sync(lambda: store.ledger_has_other_members(target_ledger, person))  # type: ignore[arg-type]
        )
        if (widens_private or widens_cross_ledger) and not confirm_share:
            return _json({"error": "confirm_share_required"}, 400)

        raw_role = body.get("accounting_role")
        target_role = str(raw_role).strip().lower() if isinstance(raw_role, str) and raw_role.strip() else None
        raw_family = body.get("artifact_family")
        target_family = str(raw_family).strip() if isinstance(raw_family, str) and raw_family.strip() else None

        period_kwargs: dict[str, Any] = {}
        if "period_start" in body or "period_end" in body or "period_label" in body:
            from datetime import date as _iso_date

            def _validate_iso_date(val: Any, field: str) -> str | None:
                if val is None or (isinstance(val, str) and not val.strip()):
                    return None
                if not isinstance(val, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", val.strip()):
                    raise ValueError(f"Invalid ISO date for {field}")
                cleaned = val.strip()
                _iso_date.fromisoformat(cleaned)
                return cleaned

            try:
                if "period_start" in body:
                    period_kwargs["period_start"] = _validate_iso_date(body.get("period_start"), "period_start")
                if "period_end" in body:
                    period_kwargs["period_end"] = _validate_iso_date(body.get("period_end"), "period_end")
                if "period_start" in period_kwargs:
                    eff_ps = period_kwargs["period_start"]
                elif "period_end" in period_kwargs and period_kwargs["period_end"] != doc.period_end:
                    eff_ps = None
                else:
                    eff_ps = doc.period_start
                eff_pe = period_kwargs.get("period_end", doc.period_end)
                if eff_ps and eff_pe and str(eff_ps) > str(eff_pe):
                    raise ValueError(f"Invalid period bounds: period_start ({eff_ps}) > period_end ({eff_pe})")
                raw_pl = body.get("period_label")
                if raw_pl is not None and not isinstance(raw_pl, str):
                    raise ValueError("Invalid period_label")
                if isinstance(raw_pl, str) and raw_pl.strip():
                    period_kwargs["period_label"] = raw_pl.strip()[:32]
                elif period_kwargs.get("period_end"):
                    period_kwargs["period_label"] = str(period_kwargs["period_end"])[:7]
            except ValueError as exc:
                return _json({"error": "invalid_period", "detail": str(exc)}, 400)

        has_subaccount_ids = "subaccount_ids" in body
        parsed_subaccount_ids: list[str] = []
        if has_subaccount_ids:
            raw_subs = body.get("subaccount_ids")
            if not isinstance(raw_subs, list) or any(not isinstance(x, str) or not x.strip() for x in raw_subs):
                return _json({"error": "invalid_subaccount_ids", "detail": "subaccount_ids must be a list of non-empty strings"}, 400)
            parsed_subaccount_ids = sorted({x.strip().lower() for x in raw_subs})

        has_placement_scope = "placement_scope" in body
        target_placement_scope = ""
        if has_placement_scope:
            raw_ps = body.get("placement_scope")
            if raw_ps is None:
                target_placement_scope = ""
            elif isinstance(raw_ps, str) and raw_ps.strip().lower() in ("", "account"):
                target_placement_scope = raw_ps.strip().lower()
            else:
                return _json(
                    {"error": "invalid_placement_scope", "detail": "placement_scope must be 'account' or empty"},
                    400,
                )

        if target_placement_scope == "account" and parsed_subaccount_ids:
            return _json(
                {
                    "error": "invalid_placement",
                    "detail": "Cannot specify both placement_scope='account' and non-empty subaccount_ids",
                },
                400,
            )

        if parsed_subaccount_ids:
            target_subs = await anyio.to_thread.run_sync(
                lambda: store.list_account_subaccounts(
                    ledger_id=target_ledger, account_ids=[target_account]
                ).get(target_account, [])
            )
            known_sub_ids = {str(s["subaccount_id"]) for s in target_subs}
            unknown = [sid for sid in parsed_subaccount_ids if sid not in known_sub_ids or sid in RESERVED_SUBACCOUNT_IDS]
            if unknown:
                return _json(
                    {"error": "unknown_subaccount", "detail": f"Unknown subaccount_id(s): {', '.join(unknown)}"},
                    400,
                )

        reclassify_fields_present = any(
            k in body
            for k in (
                "account_id",
                "owner_scope",
                "accounting_role",
                "artifact_family",
                "period_start",
                "period_end",
                "period_label",
            )
        ) or (target_ledger != doc.ledger_id)
        needs_reclassify = reclassify_fields_present or not (has_subaccount_ids or has_placement_scope)

        try:
            placement_kwargs: dict[str, Any] = {}
            if has_placement_scope:
                placement_kwargs["placement_scope"] = target_placement_scope
            if has_subaccount_ids:
                placement_kwargs["subaccount_ids"] = parsed_subaccount_ids

            if needs_reclassify:
                updated_doc, merged = await anyio.to_thread.run_sync(
                    lambda: store.reclassify_document_with_merge(  # type: ignore[union-attr]
                        doc_id,
                        account_id=target_account,
                        owner_scope=target_scope,
                        accounting_role=target_role,
                        ledger_id=target_ledger,
                        artifact_family=target_family,
                        actor=person,  # type: ignore[arg-type]
                        actor_role=src_role,
                        allow_scope_widen=confirm_share,
                        record_move_audit_channel="web_reclassify",
                        enforce_cross_ledger_share_confirm=True,
                        expected_source_ledger_id=expected_src_ledger or doc.ledger_id,
                        expected_source_account_id=expected_src_acct or doc.account_id,
                        require_unmapped_source=require_unmapped,
                        actor_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                        **period_kwargs,
                        **placement_kwargs,
                    )
                )
            else:
                def _apply_placement_only() -> Any:
                    return store.update_document_placement(
                        doc.account_id,
                        doc.document_id,
                        ledger_id=doc.ledger_id,
                        source="manual",
                        actor=person,  # type: ignore[arg-type]
                        actor_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                        **placement_kwargs,
                    )

                refreshed = await anyio.to_thread.run_sync(_apply_placement_only)
                updated_doc, merged = (refreshed or doc), False
        except FileNotFoundError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("confirm_share_required:"):
                return _json({"error": "confirm_share_required"}, 400)
            if msg.startswith("forbidden_move:"):
                return _json({"error": "forbidden_move", "detail": msg.split(":", 1)[1].strip()}, 403)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            if msg.startswith("forbidden_account:"):
                return _json({"error": "forbidden_account", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_scope"}, 403)
        except PinnedDocumentError as exc:
            return _json(
                {
                    "error": "pinned_by_consumer",
                    "pins": [{"consumer": p["consumer"], "pin_ref": p["pin_ref"]} for p in exc.pins],
                },
                409,
            )
        except KeyError as exc:
            return _json({"error": "unknown_subaccount", "detail": str(exc)}, 400)
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)

        def _load_placement() -> tuple[dict[str, Any], bool]:
            try:
                with store.read_snapshot():  # type: ignore[union-attr]
                    store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, updated_doc.ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                    )
                    parent_ok = bool(
                        updated_doc.parent_document_id
                        and updated_doc.parent_document_id
                        in store.visible_document_ids(person, [updated_doc.parent_document_id], ledger_id=updated_doc.ledger_id)  # type: ignore[arg-type]
                    )
                    if updated_doc.account_id.lower().startswith("unmapped:"):
                        return {"subaccount_ids": [], "scope": "none", "via": None}, parent_ok
                    _, placements = store.account_document_placement(
                        person,  # type: ignore[arg-type]
                        updated_doc.account_id,
                        ledger_id=updated_doc.ledger_id,
                        document_id=updated_doc.document_id,
                    )
                    return placements.get(updated_doc.document_id) or {"subaccount_ids": [], "scope": "none", "via": None}, parent_ok
            except (KeyError, PermissionError):
                return {"subaccount_ids": [], "scope": "none", "via": None}, False

        placement, parent_visible = await anyio.to_thread.run_sync(_load_placement)
        sub_ids = list(placement.get("subaccount_ids") or ())
        p_scope = str(placement.get("scope") or "none")
        doc_payload = _doc_json(updated_doc, parent_visible=parent_visible)
        doc_payload["subaccount_ids"] = sub_ids
        doc_payload["placement_scope"] = p_scope
        return _json(
            {
                "document": doc_payload,
                "merged": merged,
                "subaccount_ids": sub_ids,
                "placement_scope": p_scope,
            }
        )

    async def _api_document_delete(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        doc_id = request.path_params["document_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        permanent = (request.query_params.get("permanent") or "").strip().lower() in ("1", "true", "yes")
        if permanent:
            return await _purge_trashed(person, doc_id, ledger_id, groups=groups)  # type: ignore[arg-type]

        doc = await anyio.to_thread.run_sync(
            lambda: store.get_document(person, doc_id, ledger_id=ledger_id)  # type: ignore[arg-type]
        )
        if doc is None:
            return _json({"error": "not_found"}, 404)
        if doc.account_id.lower().startswith("unmapped:"):
            try:
                res = await anyio.to_thread.run_sync(
                    lambda: store.discard_quarantined_document(
                        person,  # type: ignore[arg-type]
                        doc_id,
                        ledger_id=ledger_id,
                        authorize_actor_ledger=True,
                        actor_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                    )
                )
            except FileNotFoundError:
                return _json({"error": "not_found"}, 404)
            except PermissionError as exc:
                msg = str(exc)
                if msg.startswith("forbidden_ledger:"):
                    return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
                return _json({"error": "forbidden_discard", "detail": msg}, 403)
            except PinnedDocumentError as exc:
                return _json(
                    {
                        "error": "pinned_by_consumer",
                        "pins": [{"consumer": p["consumer"], "pin_ref": p["pin_ref"]} for p in exc.pins],
                    },
                    409,
                )
            return _json(res)

        if ferr := await _require_writable_account(doc.account_id, ledger_id, person):  # type: ignore[arg-type]
            return ferr
        try:
            res = await anyio.to_thread.run_sync(
                lambda: store.trash_document(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    authorize_actor_ledger=True,
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except FileNotFoundError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "cannot_trash", "detail": msg}, 409)
        except PinnedDocumentError as exc:
            return _json(
                {
                    "error": "pinned_by_consumer",
                    "pins": [{"consumer": p["consumer"], "pin_ref": p["pin_ref"]} for p in exc.pins],
                },
                409,
            )
        return _json({"status": "trashed", **res})

    async def _require_writable_account(account_id: str, ledger_id: str, person: str) -> Response | None:
        acct = await anyio.to_thread.run_sync(lambda: store.get_account_row(account_id, ledger_id=ledger_id))
        if acct is None or not _can_view_account(acct, person):
            return _json({"error": "not_found"}, 404)
        if not _can_write_account(acct, person):
            return _json({"error": "forbidden_account"}, 403)
        return None

    async def _trashed_for_write(
        person: str, doc_id: str, ledger_id: str, groups: tuple[str, ...] | None
    ) -> Response | None:
        try:
            found = await anyio.to_thread.run_sync(
                lambda: store.get_trashed_document(
                    person, doc_id, ledger_id=ledger_id, viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except ValueError:
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if found is None:
            active = await anyio.to_thread.run_sync(
                lambda: store.get_document(person, doc_id, ledger_id=ledger_id)
            )
            if active is not None:
                return _json({"error": "not_in_trash", "detail": "Move the document to Trash first."}, 409)
            return _json({"error": "not_found"}, 404)
        return await _require_writable_account(found[1]["account_id"], ledger_id, person)

    async def _purge_trashed(
        person: str, doc_id: str, ledger_id: str, *, groups: tuple[str, ...] | None = None
    ) -> Response:
        if ferr := await _trashed_for_write(person, doc_id, ledger_id, groups):
            return ferr
        try:
            res = await anyio.to_thread.run_sync(
                lambda: store.purge_trashed_document(
                    person,
                    doc_id,
                    ledger_id=ledger_id,
                    authorize_actor_ledger=True,
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except FileNotFoundError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "cannot_purge", "detail": msg}, 409)
        except PinnedDocumentError as exc:
            return _json(
                {
                    "error": "pinned_by_consumer",
                    "pins": [{"consumer": p["consumer"], "pin_ref": p["pin_ref"]} for p in exc.pins],
                },
                409,
            )
        return _json({"status": "purged", "document_id": doc_id, "freed_bytes": res.get("freed_bytes", 0)})

    async def _api_trash_empty(request: Request) -> Response:
        """Delete forever the confirmed Trash snapshot for one account; report any kept items."""
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        ledger_id = str(body.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        account_id = body.get("account_id")
        if not isinstance(account_id, str) or not account_id.strip():
            return _json({"error": "invalid_request", "detail": "account_id is required"}, 400)
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        if aerr := await _require_writable_account(account_id.strip(), ledger_id, person):  # type: ignore[arg-type]
            return aerr
        snapshot_id = body.get("snapshot_id")
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            return _json(
                {
                    "error": "confirmation_required",
                    "detail": "Refresh Trash and confirm the current items before emptying.",
                },
                428,
            )

        def _empty() -> dict[str, Any]:
            return store.empty_account_trash(
                person,  # type: ignore[arg-type]
                account_id.strip(),
                snapshot_id=snapshot_id.strip(),
                ledger_id=ledger_id,
                actor_groups=groups,
                require_ledger_groups=require_ledger_groups,
            )

        try:
            return _json(await anyio.to_thread.run_sync(_empty))
        except TrashSnapshotMismatchError as exc:
            return _json(
                {
                    "error": "trash_snapshot_changed",
                    "detail": "Trash changed since you loaded it. Refresh and confirm again.",
                    "snapshot_id": exc.current_snapshot_id,
                    "total_count": exc.current_count,
                },
                409,
            )
        except KeyError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            if str(exc).startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger"}, 403)
            raise

    async def _api_ledger_export(request: Request) -> Response:
        """Every original this person can see in the workspace, as one streamed ZIP."""
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = str(request.path_params["ledger_id"]).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        access: dict[str, Any] = {
            "ledger_id": ledger_id,
            "viewer_groups": groups,
            "require_ledger_groups": require_ledger_groups,
        }

        def _plan() -> tuple[list[DocumentRecord], dict[str, str], str]:
            with store.read_snapshot():
                docs: list[DocumentRecord] = []
                while page := store.list_documents(person, **access, enforce_ledger_access=True, limit=1000, offset=len(docs)):  # type: ignore[arg-type]
                    docs += page
                accounts = store.list_accounts(person, **access, enforce_ledger_access=True)  # type: ignore[arg-type]
                names = {str(a["account_id"]): str(a["display_name"]) for a in accounts}
                info = store.assert_ledger_access_in_snapshot(
                    person, ledger_id, groups, require_groups=require_ledger_groups  # type: ignore[arg-type]
                )
                return docs, names, str(info.get("display_name") or ledger_id)

        def _read(document_id: str) -> bytes | None:
            # Checked again per file: a long download must not outlive the person's access.
            try:
                loaded = store.get_document_raw(person, document_id, **access, enforce_ledger_access=True)  # type: ignore[arg-type]
            except (PermissionError, KeyError, ValueError):
                return None
            return loaded[1] if loaded is not None else None

        try:
            docs, names, ledger_name = await anyio.to_thread.run_sync(_plan)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        now = datetime.now(UTC)
        return StreamingResponse(
            export_zip(docs, names, _read, ledger_name=ledger_name, exported_at=now.isoformat(timespec="seconds")),
            media_type="application/zip",
            headers={
                **API_SECURITY_HEADERS,
                "Content-Disposition": f'attachment; filename="accounts-library-{now:%Y-%m-%d}.zip"',
            },
        )

    async def _api_document_restore(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        doc_id = request.path_params["document_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        if ferr := await _trashed_for_write(person, doc_id, ledger_id, groups):  # type: ignore[arg-type]
            return ferr
        try:
            restored = await anyio.to_thread.run_sync(
                lambda: store.restore_document(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    authorize_actor_ledger=True,
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except FileNotFoundError:
            return _json({"error": "not_found"}, 404)
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("forbidden_ledger:"):
                return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
            return _json({"error": "forbidden_scope", "detail": msg}, 403)
        except TrashRestoreConflictError as exc:
            return _json({"error": "restore_conflict", "document_id": exc.document_id, "detail": str(exc)}, 409)
        def _restored_parent_visible() -> bool:
            if not restored.parent_document_id:
                return False
            try:
                with store.read_snapshot():  # type: ignore[union-attr]
                    store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                        person, restored.ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                    )
                    return restored.parent_document_id in store.visible_document_ids(
                        person, [restored.parent_document_id], ledger_id=restored.ledger_id  # type: ignore[arg-type]
                    )
            except (KeyError, PermissionError):
                return False

        parent_visible = await anyio.to_thread.run_sync(_restored_parent_visible)
        return _json({"status": "restored", "document": _doc_json(restored, parent_visible=parent_visible)})

    async def _api_trash(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        account_id = (request.query_params.get("account_id") or "").strip() or None

        def _load_trash() -> tuple[
            list[tuple[DocumentRecord, dict[str, Any]]], set[str], dict[str, int], dict[str, Any] | None
        ]:
            with store.read_snapshot():
                rows = store.list_trashed_documents(
                    person,  # type: ignore[arg-type]
                    ledger_id=ledger_id,
                    account_id=account_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                visible_parents = store.visible_document_ids(
                    person,
                    [doc.parent_document_id for doc, _ in rows if doc.parent_document_id],
                    ledger_id=ledger_id,  # type: ignore[arg-type]
                )
                counts = store.count_trashed_documents(
                    person, ledger_id=ledger_id, viewer_groups=groups,  # type: ignore[arg-type]
                    require_ledger_groups=require_ledger_groups,
                )
                snapshot = (
                    store.trash_account_snapshot(
                        person,  # type: ignore[arg-type]
                        account_id,
                        ledger_id=ledger_id,
                        viewer_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                        enforce_ledger_access=True,
                    )
                    if account_id is not None
                    else None
                )
                return rows, visible_parents, counts, snapshot

        try:
            rows, visible_parents, counts, snapshot = await anyio.to_thread.run_sync(_load_trash)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        total_count = int(snapshot["total_count"]) if snapshot is not None else sum(counts.values())
        return _json(
            {
                "ledger_id": ledger_id,
                "retention_days": TRASH_RETENTION_DAYS,
                "counts": counts,
                "total_count": total_count,
                "snapshot_id": snapshot["snapshot_id"] if snapshot is not None else None,
                "documents": [
                    {**_doc_json(doc, parent_visible=bool(doc.parent_document_id and doc.parent_document_id in visible_parents)), **meta}
                    for doc, meta in rows
                ],
            }
        )

    async def _api_ocr_requeue(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        ledger_id = str(body.get("ledger_id") or request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        raw_ids = body.get("document_ids")
        doc_ids: list[str] | None = None
        if raw_ids is not None:
            if not isinstance(raw_ids, list):
                return _json({"error": "invalid_document_ids"}, 400)
            doc_ids = [str(x).strip() for x in raw_ids if str(x).strip()]
        try:
            res = await anyio.to_thread.run_sync(
                lambda: store.requeue_failed_whx1_jobs_for_actor(
                    person,  # type: ignore[arg-type]
                    ledger_id=ledger_id,
                    document_ids=doc_ids,
                    authorize_actor_ledger=True,
                    actor_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except PermissionError as exc:
            msg = str(exc)
            detail = msg.split(":", 1)[1].strip() if msg.startswith("forbidden_ledger:") else msg
            return _json({"error": "forbidden_ledger", "detail": detail}, 403)
        return _json(res)

    def _attach_sync_plans_sync(
        person: str,
        ledger_id: str,
        accts: list[dict[str, Any]],
        groups: tuple[str, ...] | None = None,
    ) -> list[dict[str, Any]]:
        caps_by_id, _eff_providers, _avail = _effective_fetch_capabilities(allow_stale=True)
        capture_policies = get_capture_policies()
        try:
            sync_states = store.list_provider_sync_state(ledger_id=ledger_id, actor=person)
            coverage_marks = store.list_coverage_marks(ledger_id=ledger_id, actor=person)
        except Exception:
            sync_states = []
            coverage_marks = []
        try:
            routing_arts_by_acct = store.list_account_routing_artifacts(person, ledger_id=ledger_id)
        except Exception:
            routing_arts_by_acct = {}

        states_by_prov: dict[str, list[dict[str, Any]]] = {}
        for st in sync_states:
            p = str(st.get("provider") or "").strip().lower()
            if p:
                states_by_prov.setdefault(p, []).append(st)
        marks_by_acct: dict[str, list[dict[str, Any]]] = {}
        for mk in coverage_marks:
            aid = str(mk.get("account_id") or "").strip()
            if aid:
                marks_by_acct.setdefault(aid, []).append(mk)

        # Pre-compute artifact capabilities and batch-fetch portal document periods in one query (no N+1).
        prepared: list[
            tuple[dict[str, Any], str, str, bool, list[Any] | None, dict[str, Any] | None, list[str] | None]
        ] = []
        range_acct_ids: list[str] = []
        for acct in accts:
            row = dict(acct)
            acct_id = str(row.get("account_id") or "")
            status = str(row.get("status") or "active").strip().lower()
            prov = str(row.get("provider") or "").strip().lower()
            is_portal = (
                row.get("channel") == "vnc"
                or row.get("secondary_channel") == "vnc"
                or (bool(prov) and (prov in caps_by_id or prov in capture_policies))
            )
            acct_marks = marks_by_acct.get(acct_id, ())
            if status != "closed" and not acct_id.startswith("unmapped:"):
                unavail_periods = sorted(
                    {
                        str(mk.get("period") or "").strip()[:7]
                        for mk in acct_marks
                        if str(mk.get("state") or "").strip().lower() in ("unavailable", "beyond_lookback")
                        and len(str(mk.get("period") or "").strip()) >= 7
                    }
                )
                if unavail_periods:
                    row["covered_unavailable_periods"] = unavail_periods
            art_caps = None
            cap_spec = None
            acct_req_arts: list[str] | None = None
            if status != "closed" and not acct_id.startswith("unmapped:") and is_portal and prov:
                cap_spec = caps_by_id.get(prov)
                acct_req_arts = resolve_account_routing_artifacts(
                    prov,
                    routing_arts_by_acct.get(acct_id, ()),
                    capabilities=cap_spec,
                )
                art_caps = resolve_artifact_capabilities(
                    prov,
                    account_class=str(row.get("account_class") or "other"),
                    acquisition_cadence=str(row.get("close_cadence") or row.get("acquisition_cadence") or "monthly"),
                    capabilities=cap_spec,
                    mode="standard",
                    requested_artifacts=acct_req_arts,
                )
                if art_caps:
                    range_acct_ids.append(acct_id)
            prepared.append((row, acct_id, prov, bool(art_caps is not None), art_caps, cap_spec, acct_req_arts))

        portal_docs_by_acct: dict[str, list[dict[str, Any]]] = {}
        inactive_by_acct: dict[str, tuple[set[tuple[str, str]], set[tuple[str, str]]]] = {}
        if range_acct_ids:
            try:
                portal_docs_by_acct = store.list_portal_document_periods(
                    person,
                    ledger_id=ledger_id,
                    account_ids=range_acct_ids,
                )
            except Exception:
                portal_docs_by_acct = {}
            try:
                inactive_by_acct = store.list_inactive_document_periods_by_account(
                    person,
                    ledger_id=ledger_id,
                    account_ids=range_acct_ids,
                )
            except Exception:
                inactive_by_acct = {}

        out: list[dict[str, Any]] = []
        full_listing_ids: list[str] = []
        for row, acct_id, prov, has_portal_plan, art_caps, cap_spec, acct_req_arts in prepared:
            if has_portal_plan and art_caps is not None:
                docs_for_plan = portal_docs_by_acct.get(acct_id, [])
                inact_p, trashed_p = inactive_by_acct.get(acct_id, ((), ()))
                acct_marks = marks_by_acct.get(acct_id, ())
                prov_states = states_by_prov.get(prov, ())
                plan = compute_sync_plan(
                    account=row,
                    provider=prov,
                    capabilities=cap_spec,
                    sync_states=prov_states,
                    documents=docs_for_plan,
                    coverage_marks=acct_marks,
                    inactive_doc_periods=inact_p,
                    user_trashed_periods=trashed_p,
                    mode="standard",
                    requested_artifacts=acct_req_arts,
                )
                row["sync_plan"] = plan.to_dict()
                if plan.full_listing:
                    full_listing_ids.append(acct_id)
            out.append(row)
        if full_listing_ids:
            # "In sync with the portal": the newest whole-postbox check of each on-demand account.
            try:
                checks = store.latest_account_checks(person, ledger_id=ledger_id, account_ids=full_listing_ids)
            except Exception:
                checks = {}
            for row in out:
                check = checks.get(str(row.get("account_id") or ""))
                if check is not None:
                    row["last_check"] = check
        return out

    async def _api_accounts(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        try:
            accts = await anyio.to_thread.run_sync(
                lambda: store.list_accounts(
                    person,  # type: ignore[arg-type]
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"accounts": accts})

    async def _api_decoders(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr

        def _load_decoders() -> dict[str, Any]:
            with store.read_snapshot():
                store.assert_ledger_access_in_snapshot(
                    person, ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                )
                return list_decoder_registry_status(store, ledger_id=ledger_id, person=person)

        try:
            status = await anyio.to_thread.run_sync(_load_decoders)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"ledger_id": ledger_id, **status})

    async def _api_coverage(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr

        def _load_coverage() -> dict[str, Any]:
            with store.read_snapshot():
                store.assert_ledger_access_in_snapshot(
                    person, ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                )
                return build_ledger_coverage(
                    store,  # type: ignore[arg-type]
                    person,  # type: ignore[arg-type]
                    ledger_id=ledger_id,
                    enrich_hook=lambda rows: _attach_sync_plans_sync(person, ledger_id, rows, groups=groups),  # type: ignore[arg-type]
                )

        try:
            matrix = await anyio.to_thread.run_sync(_load_coverage)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"ledger_id": ledger_id, **matrix})

    async def _api_observed(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        try:
            live_catalog = await anyio.to_thread.run_sync(_resolve_live_catalog)

            def _load_observed() -> list[dict[str, Any]]:
                with store.read_snapshot():
                    store.assert_ledger_access_in_snapshot(
                        person, ledger_id, groups, require_groups=require_ledger_groups, min_role="viewer"  # type: ignore[arg-type]
                    )
                    return build_observed_provider_panel(
                        store,  # type: ignore[arg-type]
                        live_catalog,
                        ledger_id=ledger_id,
                        actor=person,  # type: ignore[arg-type]
                    )

            providers = await anyio.to_thread.run_sync(_load_observed)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"ledger_id": ledger_id, "actor": person, "providers": providers})

    async def _api_account_data(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        account_id = request.path_params["account_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        include_preview = (request.query_params.get("include_preview") or "1").strip().lower() not in ("0", "false", "no")
        period = (request.query_params.get("period") or "").strip() or None
        covers = (request.query_params.get("covers") or "").strip() or None
        if covers is not None and not is_month_key(covers):
            return _json({"error": "invalid_covers", "message": "covers must be a YYYY-MM month"}, 400)

        def _load_account_data() -> dict[str, Any] | None:
            with store.read_snapshot():
                data = store.get_account_data_overview(
                    person,  # type: ignore[arg-type]
                    account_id,
                    ledger_id=ledger_id,
                    include_preview=include_preview,
                    period=period,
                    covers=covers,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                if data is None:
                    return None
                try:
                    from accounts_library.coverage_timeline import compute_account_coverage_grid

                    acct_row = store.get_visible_account_row(person, account_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                    if acct_row is not None:
                        prov = str(acct_row.get("provider") or "").strip().lower()
                        stored_catalog = store.get_provider_catalog()
                        caps = stored_catalog.get(prov) if prov else None
                        portal_wide = isinstance(caps, dict) and caps.get("supports_accounts") is False
                        acct_scope = str(acct_row.get("owner_scope") or "").strip().lower()
                        if prov:
                            if acct_scope == "ledger":
                                vi_by_acct = store.list_ledger_verified_intervals(
                                    person,  # type: ignore[arg-type]
                                    ledger_id=ledger_id,
                                    account_ids=None if portal_wide else [account_id],
                                    portal_provider=prov if portal_wide else None,
                                )
                                sync_states = [row for rows in vi_by_acct.values() for row in rows]
                            else:
                                sync_states = store.list_provider_sync_state(
                                    ledger_id=ledger_id, actor=person, provider=prov  # type: ignore[arg-type]
                                )
                        else:
                            sync_states = []
                        marks = store.list_coverage_marks(ledger_id=ledger_id, account_id=account_id, actor=person)  # type: ignore[arg-type]
                        docs = store.list_account_period_documents(person, account_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                        subs = store.list_account_subaccounts(ledger_id=ledger_id, account_ids=[account_id]).get(account_id, [])
                        inactive_p, trashed_p = store.list_inactive_document_periods(person, account_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                        routing_arts = store.list_account_routing_artifacts(
                            person, ledger_id=ledger_id, account_id=account_id  # type: ignore[arg-type]
                        ).get(account_id, ())
                        req_arts = resolve_account_routing_artifacts(prov, routing_arts, capabilities=caps) if prov else None
                        try:
                            from accounts_library.decode_service import proven_periods

                            proven = proven_periods(store, account_id, ledger_id=ledger_id, subaccounts=subs, viewer=person)
                        except Exception:  # extractions are additive evidence: coverage stands without them
                            logging.getLogger(__name__).exception("proven periods unavailable for %s", account_id)
                            proven = {}
                        try:
                            from accounts_library.decode_service import empty_spans

                            spans = empty_spans(store, [acct_row], ledger_id=ledger_id, viewer=person)
                            acct_row = {**acct_row, "empty_spans": spans.get(account_id, [])}
                        except Exception:
                            logging.getLogger(__name__).exception("empty months unavailable for %s", account_id)
                        tl_dict = compute_account_coverage_grid(
                            proven_periods=proven,
                            account=acct_row,
                            subaccounts=subs,
                            capabilities=caps,
                            documents=docs,
                            sync_states=sync_states,
                            coverage_marks=marks,
                            inactive_doc_periods=inactive_p,
                            user_trashed_periods=trashed_p,
                            requested_artifacts=req_arts,
                        )
                        if tl_dict is not None:
                            data["coverage_timeline"] = tl_dict
                except Exception:
                    logging.getLogger(__name__).exception("Failed to build coverage_timeline for account %s", account_id)
                return data

        try:
            data = await anyio.to_thread.run_sync(_load_account_data)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if data is None:
            return _json({"error": "not_found"}, 404)
        return _json(data)

    async def _api_feeds(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr

        def _load_feeds() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
            with store.read_snapshot():
                synci_conns = store.list_synci_connections(
                    ledger_id,
                    viewer_person=person,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                checkpoints = store.list_checkpoints(ledger_id=ledger_id)  # type: ignore[arg-type]
                raw_runs = store.list_ingest_runs(ledger_id=ledger_id, actor=person, limit=50)  # type: ignore[arg-type]
                return synci_conns, checkpoints, raw_runs

        try:
            synci_conns, checkpoints, raw_runs = await anyio.to_thread.run_sync(_load_feeds)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        runs = [{k: v for k, v in r.items() if k != "source_root"} for r in raw_runs]
        cp_by_name = {c["source_name"]: c for c in checkpoints}
        latest_run_by_src: dict[str, dict[str, Any]] = {}
        for r in runs:
            key = r.get("provider") or r.get("channel") or ""
            if key and key not in latest_run_by_src:
                latest_run_by_src[key] = r

        def _cp_synced_at(cp_row: dict[str, Any] | None) -> str | None:
            if not cp_row:
                return None
            inner = cp_row.get("checkpoint")
            if isinstance(inner, dict):
                lp = str(inner.get("last_poll_at") or "").strip()
                if lp:
                    return lp
            return cp_row.get("updated_at")

        feed_cards = []
        for name in sorted(live_sources):
            src = live_sources[name]
            if str(getattr(src, "ledger_id", DEFAULT_LEDGER_ID) or DEFAULT_LEDGER_ID).strip().lower() != ledger_id:
                continue
            cp = cp_by_name.get(name)
            lr = latest_run_by_src.get(name)
            feed_cards.append(
                {
                    "source_name": name,
                    "channel": getattr(src, "channel", name),
                    "last_synced_at": _cp_synced_at(cp) or (lr or {}).get("finished_at"),
                    "last_status": (lr or {}).get("status") or ("ok" if cp else "pending"),
                    "last_ingested": (lr or {}).get("document_count", 0),
                    "last_details": (lr or {}).get("details") or {},
                }
            )
        for sc in synci_conns:
            sname = str(sc["source_name"])
            last_details = dict(sc.get("last_details") or {})
            if sc.get("last_error"):
                last_details["error"] = sc["last_error"]
            feed_cards.append(
                {
                    "source_name": sname,
                    "connection_id": sc["connection_id"],
                    "display_name": sc["display_name"],
                    "channel": "synci",
                    "status": sc["status"],
                    "token_revoked": bool(sc.get("token_revoked")),
                    "last_synced_at": sc.get("last_synced_at"),
                    "last_status": sc.get("last_status") or "pending",
                    "last_ingested": int(sc.get("last_ingested") or 0),
                    "last_details": last_details,
                }
            )
        return _json(
            {
                "ledger_id": ledger_id,
                "sources": feed_cards,
                "runs": runs,
            }
        )

    async def _api_documents(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        qp = request.query_params
        limit = _parse_int_param(qp.get("limit"), 100)
        if limit is None:
            return _json({"error": "invalid_limit"}, 400)
        raw_offset = qp.get("offset")
        offset = 0
        if raw_offset is not None and raw_offset.strip() != "":
            try:
                offset = max(0, int(raw_offset))
            except ValueError:
                return _json({"error": "invalid_offset"}, 400)
        ledger_id = (qp.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        raw_covers = (qp.get("covers") or "").strip()
        if raw_covers and not is_month_key(raw_covers):
            return _json({"error": "invalid_covers", "message": "covers must be a YYYY-MM month"}, 400)
        raw_sort = (qp.get("sort") or "period").strip().lower()
        if raw_sort not in ("period", "arrived"):
            return _json({"error": "invalid_sort", "message": "sort must be period or arrived"}, 400)
        try:
            kwargs: dict[str, Any] = {
                "sort": raw_sort,
                "ledger_id": ledger_id,
                "account_id": qp.get("account_id") or None,
                "provider": qp.get("provider") or None,
                "channel": qp.get("channel") or None,
                "artifact_family": qp.get("family") or None,
                "exclude_family": qp.get("exclude_family") or None,
                "period": qp.get("period") or None,
                "covers": (qp.get("covers") or "").strip() or None,
                "limit": limit,
                "offset": offset,
            }
            raw_scope = (qp.get("scope") or "").strip().lower()
            if raw_scope in ("ledger", "private", "solo", "joint", "shared"):
                kwargs["scope_filter"] = raw_scope
            raw_triage = (qp.get("triage") or "").strip().lower()
            if raw_triage in ("1", "true", "yes"):
                kwargs["triage_only"] = True
            # Browsing shows the files a ZIP held instead of the ZIP. A ZIP comes back once its files leave
            # the account (so triage can still clear it); Activity asks for archives to group files under them.
            include_archives = (qp.get("include_archives") or "").strip().lower() in ("1", "true", "yes")
            kwargs["hide_archive_containers"] = not include_archives
            raw_failed_ocr = (qp.get("failed_ocr") or "").strip().lower()
            if raw_failed_ocr in ("1", "true", "yes") or (qp.get("parse_status") or "").strip().lower() == "failed_ocr":
                kwargs["failed_ocr_only"] = True
            raw_leg = qp.get("leg")
            if raw_leg and raw_leg.strip() and kwargs["account_id"]:
                kwargs["leg_id"] = raw_leg

            def _load_docs() -> tuple[list[Any], list[dict[str, str]], dict[str, str | None], list[dict[str, Any]], dict[str, dict[str, Any]], set[str], dict[str, str]]:
                with store.read_snapshot():
                    docs = store.list_documents(
                        person,  # type: ignore[arg-type]
                        **kwargs,
                        viewer_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                        enforce_ledger_access=True,
                    )
                    if kwargs["account_id"]:
                        tags, doc_tags = store.account_document_tags(person, kwargs["account_id"], ledger_id=ledger_id)  # type: ignore[arg-type]
                        subs, placements = store.account_document_placement(person, kwargs["account_id"], ledger_id=ledger_id)  # type: ignore[arg-type]
                    else:
                        tags, doc_tags, subs, placements = [], {}, [], {}
                    visible_parents = store.visible_document_ids(
                        person,
                        [d.parent_document_id for d in docs if d.parent_document_id],
                        ledger_id=ledger_id,  # type: ignore[arg-type]
                    )
                    states = decode_statuses(store, [d.source_sha256 for d in docs])
                    return docs, tags, doc_tags, subs, placements, visible_parents, states

            docs, acct_tags, doc_tags, acct_subs, placements, visible_parents, decode_states = await anyio.to_thread.run_sync(_load_docs)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        payload = []
        for d in docs:
            item = _doc_json(d, parent_visible=bool(d.parent_document_id and d.parent_document_id in visible_parents))
            item["decode_status"] = decode_states.get(d.source_sha256)
            if kwargs["account_id"]:
                p = placements.get(d.document_id) or {"subaccount_ids": [], "scope": "none", "via": None}
                sub_ids = list(p["subaccount_ids"])
                item["subaccount_ids"] = sub_ids
                item["placement_scope"] = p["scope"]
                if acct_tags:
                    item["leg_id"] = doc_tags.get(d.document_id)
                elif acct_subs:
                    item["leg_id"] = sub_ids[0] if len(sub_ids) == 1 else None
            payload.append(item)
        return _json({"documents": payload, "offset": offset, "has_more": len(docs) == limit})

    async def _api_document_detail(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        doc_id = request.path_params["document_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr

        def _load():
            with store.read_snapshot():
                doc = store.get_document(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                if doc is None:
                    return None
                sections = store.get_document_sections(person, doc_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                prev_doc = store.get_previous_document(person, doc_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                placement = {"subaccount_ids": [], "scope": "none", "via": None}
                if doc.account_id and not doc.account_id.lower().startswith("unmapped:"):
                    _, placements = store.account_document_placement(
                        person,  # type: ignore[arg-type]
                        doc.account_id,
                        ledger_id=doc.ledger_id,
                        document_id=doc.document_id,
                    )
                    placement = placements.get(doc.document_id) or placement
                acct_name = (
                    store.account_display_name(person, doc.account_id, ledger_id=doc.ledger_id)  # type: ignore[arg-type]
                    if doc.account_id
                    else None
                )
                archive = store.get_archive_view(person, doc)  # type: ignore[arg-type]
                parent_visible = bool(
                    doc.parent_document_id
                    and doc.parent_document_id
                    in store.visible_document_ids(person, [doc.parent_document_id], ledger_id=doc.ledger_id)  # type: ignore[arg-type]
                )
                english = section_english(store, person, doc_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                decode_state = decode_statuses(store, [doc.source_sha256]).get(doc.source_sha256)
                archive_evidence = store.get_document_archive_evidence(person, doc)  # type: ignore[arg-type]
                return (
                    doc,
                    sections,
                    prev_doc,
                    placement,
                    acct_name,
                    archive,
                    parent_visible,
                    english,
                    decode_state,
                    archive_evidence,
                )

        try:
            loaded = await anyio.to_thread.run_sync(_load)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if loaded is None:
            return _json({"error": "not_found"}, 404)
        (
            doc,
            sections,
            prev_doc,
            placement,
            acct_name,
            archive,
            parent_visible,
            english,
            decode_state,
            archive_evidence,
        ) = loaded
        doc_payload = _doc_json(doc, parent_visible=parent_visible)
        doc_payload["decode_status"] = decode_state
        # A direct /d/<id> link renders before /api/accounts arrives; this keeps the header off the raw id.
        if acct_name:
            doc_payload["account_display_name"] = acct_name
        doc_payload["subaccount_ids"] = list(placement.get("subaccount_ids") or ())
        doc_payload["placement_scope"] = str(placement.get("scope") or "none")
        section_payload = [asdict(s) for s in sections]
        # Translated sections carry their English (untrusted machine translation) beside the original.
        for sec in section_payload:
            if sec["locator"] in english:
                sec["markdown_en"] = english[sec["locator"]]
        payload: dict[str, Any] = {
            "document": doc_payload,
            "sections": section_payload,
            "previous_document_id": prev_doc.document_id if prev_doc else None,
            "archive": archive,
        }
        if archive_evidence is not None:
            payload["archive_evidence"] = archive_evidence
        if english:
            payload["translation_label"] = TRANSLATION_LABEL
        return _json(payload)

    async def _api_document_extraction(request: Request) -> Response:
        """What the file states, decoded. Access is exactly the document's own."""
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        qp = request.query_params
        doc_id = request.path_params["document_id"]
        ledger_id = (qp.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        offset = _parse_int_param(qp.get("offset"), 0, minimum=0)
        if offset is None:
            return _json({"error": "invalid_offset"}, 400)
        limit = _parse_int_param(qp.get("limit"), MAX_ENTRIES, minimum=1, maximum=MAX_ENTRIES)
        if limit is None:
            return _json({"error": "invalid_limit"}, 400)

        def _load() -> dict[str, Any] | None:
            with store.read_snapshot():
                doc = store.get_document(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                if doc is None:
                    return None
                return decoded_document(
                    store, doc, offset=offset, limit=limit, account_ref=qp.get("account_ref") or None
                )

        try:
            payload = await anyio.to_thread.run_sync(_load)
        except (CorruptedObjectError, SymlinkRejectedError) as exc:
            log.error("CAS integrity/symlink failure for the extraction of %s: %s", doc_id, exc)
            return _json({"error": "storage_integrity_error"}, 500)
        except (FileNotFoundError, KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if payload is None:
            return _json({"error": "not_found"}, 404)
        return _json(payload)

    async def _api_document_raw(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        doc_id = request.path_params["document_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        variant = (request.query_params.get("variant") or "").strip().lower()
        if variant and variant not in VALID_IMAGE_VARIANTS:
            return _json({"error": "invalid_variant"}, 400)
        range_hdr = request.headers.get("range")

        try:
            loaded = await anyio.to_thread.run_sync(
                lambda: store.get_document_raw(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except (CorruptedObjectError, SymlinkRejectedError) as exc:
            log.error("CAS integrity/symlink failure for %s: %s", doc_id, exc)
            return _json({"error": "storage_integrity_error"}, 500)
        except (FileNotFoundError, KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if loaded is None:
            return _json({"error": "not_found"}, 404)
        doc, payload = loaded
        mime = (doc.source_mime or "application/octet-stream").split(";")[0].strip().lower()
        filename = _sanitize_download_filename(doc.filename)
        headers = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Accept-Ranges": "bytes",
        }
        inline_img_mime = _safe_inline_image_mime(mime, payload)
        if variant and inline_img_mime is not None:
            rendered = await anyio.to_thread.run_sync(
                lambda: render_image_variant(payload, doc.source_sha256, inline_img_mime, variant)
            )
            if rendered is not None:
                payload = rendered
                inline_img_mime = "image/webp"
                filename = _sanitize_download_filename(f"{Path(filename).stem or 'image'}.webp")
        if mime == "application/pdf" and payload.startswith(b"%PDF-"):
            headers["Content-Disposition"] = f'inline; filename="{filename}"'
            headers["Content-Security-Policy"] = (
                "default-src 'none'; object-src 'self'; frame-ancestors 'self'; form-action 'none'"
            )
            media_type = "application/pdf"
        elif inline_img_mime is not None:
            headers["Content-Disposition"] = f'inline; filename="{filename}"'
            headers["Content-Security-Policy"] = (
                "default-src 'none'; img-src 'self'; frame-ancestors 'self'; form-action 'none'"
            )
            media_type = inline_img_mime
        else:
            headers["Content-Disposition"] = f'attachment; filename="{filename}"'
            headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
            media_type = "application/octet-stream"
        if range_hdr:
            parsed = _parse_byte_range(range_hdr, len(payload))
            if parsed is None:
                return Response(status_code=416, headers={**headers, "Content-Range": f"bytes */{len(payload)}"})
            start, end = parsed
            chunk = payload[start : end + 1]
            headers["Content-Range"] = f"bytes {start}-{end}/{len(payload)}"
            return Response(content=chunk, status_code=206, media_type=media_type, headers=headers)
        return Response(content=payload, media_type=media_type, headers=headers)

    async def _api_document_clean(request: Request) -> Response:
        """The clean copy of a photographed document (pages upright, cropped and straightened) as a PDF,
        rebuilt by the document reader from the original and its stored reading. Access is exactly the
        original file's (`/raw`): another person's or another ledger's document is not found."""
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        doc_id = request.path_params["document_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        try:
            loaded = await anyio.to_thread.run_sync(
                lambda: store.get_document_raw(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except (CorruptedObjectError, SymlinkRejectedError) as exc:
            log.error("CAS integrity/symlink failure for %s: %s", doc_id, exc)
            return _json({"error": "storage_integrity_error"}, 500)
        except (FileNotFoundError, KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if loaded is None:
            return _json({"error": "not_found"}, 404)
        doc, payload = loaded
        reading = parse_reading(doc.reading_json)
        if not reading or not reading.get("pages"):
            return _json({"error": "no_reading"}, 404)
        token = resolve_reader_token(reader_caller_token)  # read per request, so a rotated file applies
        if not resolved_reader_url or not token:
            return _json({"error": "reader_unavailable"}, 503)
        try:
            pdf = await clean_via_reader(
                payload,
                doc.filename,
                doc.source_mime,
                reading,
                resolved_reader_url,
                token=token,
                transport=reader_transport,
            )
        except ReaderUnauthorizedError:
            return _json({"error": "reader_unavailable"}, 503)
        except ReaderBusyError:
            return JSONResponse(
                {"error": "reader_busy"}, status_code=503, headers={**API_SECURITY_HEADERS, "Retry-After": "30"}
            )
        except ReaderError as exc:
            log.warning("Clean copy of %s failed: %s", doc_id, exc)
            return _json({"error": "reader_failed"}, 502)
        if pdf is None:
            return _json({"error": "no_clean_copy"}, 404)
        kind = "attachment" if request.query_params.get("download") == "1" else "inline"
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Disposition": _content_disposition(kind, f"{download_stem(reading, doc.filename)}.pdf"),
                "Content-Security-Policy": (
                    "default-src 'none'; object-src 'self'; frame-ancestors 'self'; form-action 'none'"
                ),
            },
        )

    async def _api_document_preview(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        doc_id = request.path_params["document_id"]
        qp = request.query_params
        ledger_id = (qp.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        sheet = _parse_int_param(qp.get("sheet"), 0, minimum=0, maximum=100)
        if sheet is None:
            return _json({"error": "invalid_sheet"}, 400)
        offset = _parse_int_param(qp.get("offset"), 0, minimum=0, maximum=100_000)
        if offset is None:
            return _json({"error": "invalid_offset"}, 400)
        limit = _parse_int_param(qp.get("limit"), PREVIEW_DEFAULT_ROWS, minimum=1, maximum=PREVIEW_MAX_ROWS)
        if limit is None:
            return _json({"error": "invalid_limit"}, 400)
        section: int | None = None
        if qp.get("section") is not None:
            section = _parse_int_param(qp.get("section"), 0, minimum=0, maximum=100)
            if section is None:
                return _json({"error": "invalid_section"}, 400)

        try:
            loaded = await anyio.to_thread.run_sync(
                lambda: store.get_document_raw(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except (CorruptedObjectError, SymlinkRejectedError) as exc:
            log.error("CAS integrity/symlink failure for %s: %s", doc_id, exc)
            return _json({"error": "storage_integrity_error"}, 500)
        except (FileNotFoundError, KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if loaded is None:
            return _json({"error": "not_found"}, 404)
        doc, payload = loaded
        mime = (doc.source_mime or "application/octet-stream").split(";")[0].strip().lower()
        filename = doc.filename

        try:
            preview = await anyio.to_thread.run_sync(
                lambda: build_document_preview(
                    payload, filename, mime, sheet=sheet, offset=offset, limit=limit, section=section
                )
            )
        except ExtractionError as exc:
            return _json({"error": "preview_failed", "detail": str(exc)}, 422)
        except Exception as exc:
            log.warning("Failed to build preview for %s (%s): %s", doc_id, filename, exc)
            return _json({"error": "preview_failed", "detail": "Unable to parse document for preview."}, 422)

        if preview is None:
            return _json({"error": "preview_unsupported", "detail": "Structured preview is only available for CSV, XLS/XLSX, and JSON files."}, 415)
        return _json({"document_id": doc_id, **preview})

    async def _api_document_diff(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        doc_id = request.path_params["document_id"]
        other_id = request.path_params["other_id"]
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr

        def _compute():
            with store.read_snapshot():
                cur = store.get_document(
                    person,  # type: ignore[arg-type]
                    doc_id,
                    ledger_id=ledger_id,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
                other = store.get_document(person, other_id, ledger_id=ledger_id)  # type: ignore[arg-type]
                if cur is None or other is None:
                    return None
                cur_meta = {"document_id": cur.document_id, "filename": cur.filename, "period_end": cur.period_end}
                prev_meta = {"document_id": other.document_id, "filename": other.filename, "period_end": other.period_end}
                cur_text = "\n\n".join(s.markdown for s in store.get_document_sections(person, doc_id, ledger_id=ledger_id))  # type: ignore[arg-type]
                other_text = "\n\n".join(s.markdown for s in store.get_document_sections(person, other_id, ledger_id=ledger_id))  # type: ignore[arg-type]
                if not cur_text.strip() or not other_text.strip():
                    missing_side = (
                        "both documents"
                        if (not cur_text.strip() and not other_text.strip())
                        else ("the current document" if not cur_text.strip() else "the previous document")
                    )
                    return {
                        "unavailable": True,
                        "reason": f"Redline unavailable: extracted text is missing or failed for {missing_side}. Open Original PDF to compare.",
                        "current": cur_meta,
                        "previous": prev_meta,
                        "added_lines": 0,
                        "removed_lines": 0,
                        "hunks": [],
                    }
                return {
                    "unavailable": False,
                    "current": cur_meta,
                    "previous": prev_meta,
                    **compute_section_diff(other_text, cur_text),
                }

        try:
            diff = await anyio.to_thread.run_sync(_compute)
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        if diff is None:
            return _json({"error": "not_found"}, 404)
        return _json({"document_id": doc_id, "other_id": other_id, **diff})

    async def _api_search(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        qp = request.query_params
        limit = _parse_int_param(qp.get("limit"), 30, maximum=100)
        if limit is None:
            return _json({"error": "invalid_limit"}, 400)
        ledger_id = (qp.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        try:
            kwargs: dict[str, Any] = {
                "ledger_id": ledger_id,
                "account_id": qp.get("account_id") or None,
                "provider": qp.get("provider") or None,
                "artifact_family": qp.get("family") or None,
                "exclude_synci": (qp.get("exclude_synci") or "").strip().lower() in ("1", "true", "yes"),
                "limit": limit + 1,
                "hide_archive_containers": True,
                "highlight_start": "\x01",
                "highlight_end": "\x02",
            }
            hits = await anyio.to_thread.run_sync(
                lambda: store.search(
                    person,  # type: ignore[arg-type]
                    qp.get("q") or "",
                    **kwargs,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)
        return _json({"hits": [asdict(h) for h in hits[:limit]], "has_more": len(hits) > limit})

    async def _api_events(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        qp = request.query_params
        ledger_id = (qp.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups):  # type: ignore[arg-type]
            return lerr
        provider = (qp.get("provider") or "").strip() or None
        account_id = (qp.get("account_id") or "").strip() or None
        limit = _parse_int_param(qp.get("limit"), 50, minimum=1, maximum=200)
        if limit is None:
            return _json({"error": "invalid_limit"}, 400)
        if qp.get("view") == "changes":
            before = _parse_int_param(qp.get("before"), 0, minimum=0)
            if before is None:
                return _json({"error": "invalid_before"}, 400)
            try:
                changes, has_more = await anyio.to_thread.run_sync(
                    lambda: store.list_changes(
                        person,  # type: ignore[arg-type]
                        ledger_id=ledger_id,
                        account_id=account_id,
                        before=before or None,
                        limit=limit,
                        viewer_groups=groups,
                        require_ledger_groups=require_ledger_groups,
                        enforce_ledger_access=True,
                    )
                )
            except (KeyError, ValueError):
                return _json({"error": "not_found"}, 404)
            except PermissionError:
                return _json({"error": "forbidden_ledger"}, 403)
            return _json({"changes": changes, "has_more": has_more})
        try:
            events = await anyio.to_thread.run_sync(
                lambda: store.list_capture_events(
                    person,  # type: ignore[arg-type]
                    ledger_id=ledger_id,
                    provider=provider,
                    account_id=account_id,
                    limit=limit,
                    viewer_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=True,
                )
            )
            return _json({"events": [asdict(e) for e in events]})
        except (KeyError, ValueError):
            return _json({"error": "not_found"}, 404)
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)

    async def _ingest_multipart(
        request: Request,
        person: str,
        *,
        default_channel: str,
        groups: tuple[str, ...] | None = None,
        enforce_groups: bool = True,
        force_catalog_routing: bool = False,
        require_existing_writable_account: bool = False,
        restricted_route_to_triage: bool = False,
    ) -> Response:
        q_ledger = (request.query_params.get("ledger_id") or "").strip().lower()
        if q_ledger:
            if enforce_groups:
                if lerr := _authorize_local_ledger(person, q_ledger, groups, min_role="editor"):
                    return lerr
            else:
                try:
                    store.authorize_ledger_access(person, q_ledger, groups, require_groups=False, min_role="editor")
                except (KeyError, ValueError):
                    return _json({"error": "not_found"}, 404)
                except PermissionError:
                    return _json({"error": "forbidden_ledger"}, 403)
        raw_cl = (request.headers.get("content-length") or "").strip()
        if raw_cl:
            try:
                if int(raw_cl) > MAX_MULTIPART_BODY_BYTES:
                    return _json({"error": "file_too_large"}, 413)
            except ValueError:
                return _json({"error": "invalid_content_length"}, 400)
        form = await request.form(max_files=1, max_fields=20)
        try:
            norm_default_channel = default_channel.strip().lower()
            form_channels = [
                v.strip().lower()
                for key in ("channel", "runner")
                for v in form.getlist(key)
                if isinstance(v, str) and v.strip()
            ]
            if (
                "archive" in form
                or norm_default_channel == "archive_import"
                or "archive_import" in form_channels
            ):
                return _json({"error": "archive_route_required"}, 400)
            upload = form.get("file")
            if upload is None or not hasattr(upload, "read"):
                return _json({"error": "missing_file"}, 400)
            # Bounded streaming read to avoid OOM on oversized uploads.
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = await upload.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    return _json({"error": "file_too_large"}, 413)
                chunks.append(chunk)
            raw = b"".join(chunks)
            if not raw:
                return _json({"error": "empty_file"}, 400)
            filename = str(getattr(upload, "filename", None) or "upload.bin")
            raw_prov = form.get("provenance")
            prov: dict[str, Any] = {}
            if isinstance(raw_prov, str) and raw_prov.strip():
                try:
                    parsed = json.loads(raw_prov)
                    if not isinstance(parsed, dict):
                        return _json({"error": "invalid_provenance"}, 400)
                    prov = parsed
                except ValueError:
                    return _json({"error": "invalid_provenance"}, 400)
            prov_meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}
            if any(
                isinstance(v, str) and v.strip().lower() == "archive_import"
                for v in (
                    prov.get("channel"),
                    prov.get("runner"),
                    prov_meta.get("channel"),
                    prov_meta.get("runner"),
                )
            ):
                return _json({"error": "archive_route_required"}, 400)
            raw_run_id = form.get("run_id")
            run_id_str = raw_run_id.strip() if isinstance(raw_run_id, str) and raw_run_id.strip() else None
            raw_prov_run_id = prov.get("run_id")
            if run_id_str and not (isinstance(raw_prov_run_id, str) and raw_prov_run_id.strip()):
                prov = {**prov, "run_id": run_id_str}
                raw_prov_run_id = run_id_str
            effective_run_id = raw_prov_run_id.strip() if isinstance(raw_prov_run_id, str) else ""
            resolved_channel: str | None = None
            if force_catalog_routing:
                inferred_runner = _resolve_bridge_runner(person, effective_run_id)
                if inferred_runner in BRIDGE_CHANNELS:
                    resolved_channel = inferred_runner
                    if not prov.get("runner"):
                        prov = {**prov, "runner": inferred_runner}
                else:
                    resolved_channel = norm_default_channel
            else:
                raw_ch = form.get("channel")
                if isinstance(raw_ch, str) and raw_ch.strip():
                    resolved_channel = raw_ch.strip().lower()

            raw_scope = form.get("owner_scope")
            owner_scope_str = raw_scope if isinstance(raw_scope, str) else None
            raw_acct = form.get("account_id")
            explicit_acct = raw_acct if isinstance(raw_acct, str) else None
            raw_prov_field = form.get("provider")
            provider_str = raw_prov_field if isinstance(raw_prov_field, str) else None
            raw_ledger_field = form.get("ledger_id")
            ledger_field = (
                raw_ledger_field.strip()
                if isinstance(raw_ledger_field, str) and raw_ledger_field.strip()
                else (q_ledger or None)
            )
            raw_role = form.get("accounting_role")
            role_str = raw_role if isinstance(raw_role, str) else None
            raw_period = form.get("period")
            period_str = raw_period if isinstance(raw_period, str) else None
            raw_title = form.get("title")
            title_str = raw_title if isinstance(raw_title, str) else None

            ledger_auth_err: list[Response] = []

            def _check_ledger(eff_lid: str) -> None:
                if enforce_groups:
                    if lerr := _authorize_local_ledger(person, eff_lid, groups, min_role="editor"):
                        ledger_auth_err.append(lerr)
                        raise ServiceError("ledger_auth_failed", lerr.status_code)
                else:
                    try:
                        store.authorize_ledger_access(
                            person, eff_lid, groups, require_groups=False, min_role="editor"
                        )
                    except (KeyError, ValueError) as exc:
                        raise ServiceError("not_found", 404) from exc
                    except PermissionError as exc:
                        raise ServiceError("forbidden_ledger", 403) from exc

            try:
                doc, created = await anyio.to_thread.run_sync(
                    lambda: ingest_document_bytes(
                        store,  # type: ignore[arg-type]
                        person=person,
                        raw=raw,
                        filename=filename,
                        ledger_id=ledger_field,
                        default_channel=default_channel,
                        channel=resolved_channel,
                        provider=provider_str,
                        owner_scope=owner_scope_str,
                        account_id=explicit_acct,
                        title=title_str,
                        period=period_str,
                        accounting_role=role_str,
                        provenance=prov,
                        run_id=run_id_str,
                        catalog=_resolve_live_catalog(),
                        force_catalog_routing=force_catalog_routing,
                        require_existing_writable_account=require_existing_writable_account,
                        restricted_route_to_triage=restricted_route_to_triage,
                        allow_provenance_channel_override=not force_catalog_routing,
                        allow_provenance_ledger_override=True,
                        authorize_ledger=_check_ledger,
                        authorize_actor_ledger=True,
                        actor_groups=groups,
                        require_ledger_groups=bool(enforce_groups and require_ledger_groups),
                    )
                )
            except ServiceError as exc:
                if ledger_auth_err:
                    return ledger_auth_err[0]
                return _json(exc.to_http_payload(), exc.status_code)
            except PinnedDocumentError as exc:
                return _json(
                    {
                        "error": "pinned_by_consumer",
                        "pins": [{"consumer": p["consumer"], "pin_ref": p["pin_ref"]} for p in exc.pins],
                    },
                    409,
                )
            except PermissionError as exc:
                msg = str(exc)
                if msg.startswith("forbidden_ledger:"):
                    return _json({"error": "forbidden_ledger", "detail": msg.split(":", 1)[1].strip()}, 403)
                return _json({"error": "forbidden_account"}, 403)
            except DocumentInTrashError as exc:
                return _json(
                    {
                        "error": "in_trash",
                        "document_id": exc.document_id,
                        "detail": "This file is in Trash; restore it or delete it forever first.",
                    },
                    409,
                )
            except ValueError:
                return _json({"error": "invalid_request"}, 400)
            def _upload_parent_visible() -> bool:
                if not doc.parent_document_id:
                    return False
                try:
                    with store.read_snapshot():  # type: ignore[union-attr]
                        store.assert_ledger_access_in_snapshot(  # type: ignore[union-attr]
                            person,
                            doc.ledger_id,
                            groups,
                            require_groups=bool(enforce_groups and require_ledger_groups),
                            min_role="viewer",
                        )
                        return doc.parent_document_id in store.visible_document_ids(
                            person, [doc.parent_document_id], ledger_id=doc.ledger_id
                        )
                except (KeyError, PermissionError):
                    return False

            parent_visible = await anyio.to_thread.run_sync(_upload_parent_visible)
            return _json(
                {"status": "created" if created else "duplicate", "document": _doc_json(doc, parent_visible=parent_visible)},
                201 if created else 200,
            )
        finally:
            await form.close()

    async def _api_upload(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        return await _ingest_multipart(
            request,
            person,  # type: ignore[arg-type]
            default_channel="upload",
            groups=groups,
            require_existing_writable_account=True,
            restricted_route_to_triage=True,
        )

    async def _archive_ingest(request: Request) -> Response:
        person = resolve_ingest_actor(request.headers.get("authorization"), ingest_tokens, allowed_persons=allowed_persons)
        if person is None:
            return _json({"error": "unauthorized"}, 401)
        asserted = (request.headers.get(get_identity_actor_header()) or "").strip().lower()
        if asserted and asserted != person:
            return _json({"error": "actor_mismatch"}, 403)
        try:
            length = int(request.headers.get("content-length", "0"))
            if not 0 < length <= MAX_MULTIPART_BODY_BYTES:
                return _json({"error": "invalid_archive_size"}, 413)
            async with request.form(max_files=1, max_fields=1, max_part_size=8192) as form:
                raw = form.get("archive")
                upload = form.get("file")
                if not isinstance(raw, str) or not isinstance(upload, UploadFile):
                    return _json({"error": "invalid_archive_form"}, 400)
                item = archive_ingest.Envelope.model_validate_json(raw)
                if item.actor != person:
                    return _json({"error": "actor_mismatch"}, 403)
                data = await upload.read(MAX_UPLOAD_BYTES + 1)
            disposition = await anyio.to_thread.run_sync(
                lambda: archive_ingest.accept(
                    store, _resolve_live_catalog, item, data, allow_new=False
                )
            )
        except PermissionError:
            return _json({"error": "forbidden_destination"}, 403)
        except (ValueError, KeyError):
            return _json({"error": "invalid_archive_delivery"}, 400)
        if disposition == "v1_fenced":
            return _json({"error": "archive_v1_write_fenced"}, 409)
        if disposition == "conflict":
            return _json({"error": "delivery_conflict"}, 409)
        return _json({"schema_version": item.schema_version, "actor": person, "ledger_id": item.ledger_id,
                      "delivery_id": item.delivery_id, "sha256": item.sha256, "disposition": disposition},
                     201 if disposition == "created" else 200)

    async def _archive_ingest_v2(request: Request) -> Response:
        person = resolve_ingest_actor(request.headers.get("authorization"), ingest_tokens, allowed_persons=allowed_persons)
        if person is None:
            return _json({"error": "unauthorized"}, 401)
        asserted = (request.headers.get(get_identity_actor_header()) or "").strip().lower()
        if asserted and asserted != person:
            return _json({"error": "actor_mismatch"}, 403)
        try:
            length = int(request.headers.get("content-length", "0"))
            if not 0 < length <= MAX_MULTIPART_BODY_BYTES:
                return _json({"error": "invalid_archive_size"}, 413)
            async with request.form(max_files=1, max_fields=1, max_part_size=16384) as form:
                raw = form.get("archive")
                upload = form.get("file")
                if not isinstance(raw, str) or not isinstance(upload, UploadFile):
                    return _json({"error": "invalid_archive_form"}, 400)
                item = archive_ingest.EnvelopeV2.model_validate_json(raw)
                if item.actor != person:
                    return _json({"error": "actor_mismatch"}, 403)
                data = await upload.read(MAX_UPLOAD_BYTES + 1)
            disposition = await anyio.to_thread.run_sync(
                lambda: archive_ingest.accept_v2(store, _resolve_live_catalog, item, data)
            )
        except PermissionError:
            return _json({"error": "forbidden_destination"}, 403)
        except (ValueError, KeyError):
            return _json({"error": "invalid_archive_delivery"}, 400)
        if disposition == "conflict":
            return _json({"error": "delivery_conflict"}, 409)
        return _json(
            {
                "schema_version": item.schema_version,
                "actor": person,
                "ledger_id": item.ledger_id,
                "delivery_id": item.delivery_id,
                "sha256": item.sha256,
                "disposition": disposition,
            },
            201 if disposition == "created" else 200,
        )

    async def _archive_receipt_v2(request: Request) -> Response:
        person = resolve_ingest_actor(request.headers.get("authorization"), ingest_tokens, allowed_persons=allowed_persons)
        if person is None:
            return _json({"error": "unauthorized"}, 401)
        asserted = (request.headers.get(get_identity_actor_header()) or "").strip().lower()
        if asserted and asserted != person:
            return _json({"error": "actor_mismatch"}, 403)
        try:
            raw_len = request.headers.get("content-length")
            if raw_len is not None and not 0 < int(raw_len) <= 65536:
                return _json({"error": "invalid_archive_size"}, 413)
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > 65536:
                    return _json({"error": "invalid_archive_size"}, 413)
                body.extend(chunk)
            if not body:
                return _json({"error": "invalid_archive_size"}, 413)
            item = archive_ingest.parse_receipt_envelope(bytes(body))
            if item.actor != person:
                return _json({"error": "actor_mismatch"}, 403)
            disposition = await anyio.to_thread.run_sync(archive_ingest.receipt, store, item)
        except PermissionError:
            return _json({"error": "forbidden_destination"}, 403)
        except (ValueError, KeyError):
            return _json({"error": "invalid_archive_delivery"}, 400)
        if disposition == "conflict":
            return _json({"error": "delivery_conflict"}, 409)
        return _json(
            {
                "schema_version": item.schema_version,
                "actor": person,
                "ledger_id": item.ledger_id,
                "delivery_id": item.delivery_id,
                "sha256": item.sha256,
                "disposition": disposition,
            },
            200,
        )

    async def _internal_ingest(request: Request) -> Response:
        bound_person = resolve_ingest_actor(
            request.headers.get("authorization"),
            ingest_tokens,
            allowed_persons=allowed_persons,
        )
        if bound_person is None:
            return _json({"error": "unauthorized"}, 401)
        asserted_person = (request.headers.get(get_identity_actor_header()) or "").strip().lower()
        if asserted_person and asserted_person != bound_person:
            return _json({"error": "actor_mismatch"}, 403)
        return await _ingest_multipart(
            request,
            bound_person,
            default_channel="push",
            enforce_groups=False,
            force_catalog_routing=True,
        )

    def _sanitize_skipped_items(raw_items: list[Any]) -> list[dict[str, Any]]:
        cleaned_items: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            copy_item = dict(item)
            for key in ("reason", "message"):
                val = copy_item.get(key)
                if isinstance(val, str) and val.strip():
                    copy_item[key] = _sanitize_laptop_error(val)
            cleaned_items.append(copy_item)
        return cleaned_items

    def _normalize_completion_documents(raw_docs: list[Any]) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for d in raw_docs:
            if not isinstance(d, dict):
                continue
            doc_id = str(d.get("document_id") or "").strip()
            if not doc_id:
                continue
            normalized.append(
                {
                    "document_id": doc_id,
                    "filename": str(d.get("filename") or ""),
                    "account_id": str(d.get("account_id") or ""),
                    "owner_scope": str(d.get("owner_scope") or ""),
                    "artifact_family": str(d.get("artifact_family") or ""),
                    "created": bool(d.get("created", True)),
                }
            )
        return normalized

    def _update_laptop_job_from_completion(
        *,
        owner: str,
        provider: str,
        run_id: str,
        status: str,
        ingested_count: int,
        errors: list[str],
        skipped: list[dict[str, Any]],
        created_count: int | None = None,
        duplicate_count: int | None = None,
        documents: list[dict[str, Any]] | None = None,
        timings_s: dict[str, Any] | None = None,
        diagnostics: dict[str, Any] | None = None,
    ) -> None:
        now_iso = datetime.now(UTC).isoformat(timespec="seconds")
        mapped = {
            "ok": "connected",
            "empty": "empty",
            "partial": "partial",
            "error": "failed",
            "cancelled": "cancelled",
            "timed_out": "timed_out",
            "login_timeout": "failed",
        }.get(status, "connected" if not errors else "failed")
        clean_timings = sanitize_timings(timings_s)
        clean_diag = sanitize_diagnostics(diagnostics)
        with laptop_jobs_lock:
            target: dict[str, Any] | None = None
            if run_id:
                for j in laptop_jobs.values():
                    if j.get("owner") == owner and (j.get("run_id") == run_id or j.get("job_id") == run_id):
                        target = j
                        break
            if target is None:
                # Match most recent active job for (owner, provider).
                candidates = [
                    j
                    for j in laptop_jobs.values()
                    if j.get("owner") == owner
                    and j.get("provider") == provider
                    and str(j.get("state") or "") not in TERMINAL_JOB_STATES
                ]
                if candidates:
                    candidates.sort(key=lambda x: str(x.get("started_at") or ""), reverse=True)
                    target = candidates[0]
            if target is not None:
                target["state"] = mapped
                target["finished_at"] = now_iso
                if created_count is not None:
                    target["ingested"] = max(int(target.get("ingested") or 0), max(0, int(created_count)))
                    if duplicate_count is not None:
                        target["duplicates"] = max(int(target.get("duplicates") or 0), max(0, int(duplicate_count)))
                else:
                    target["ingested"] = max(int(target.get("ingested") or 0), int(ingested_count or 0))
                if documents is not None:
                    norm_docs = _normalize_completion_documents(documents)
                    if norm_docs:
                        target["documents"] = norm_docs
                sanitized_errors = (
                    [cleaned for cleaned in (_sanitize_laptop_error(e) for e in errors) if cleaned]
                    if errors
                    else []
                )
                if sanitized_errors:
                    target["errors"] = sanitized_errors
                if skipped:
                    target["skipped"] = _sanitize_skipped_items(skipped)
                if clean_timings:
                    target["timings_s"] = clean_timings
                if clean_diag:
                    target["diagnostics"] = clean_diag
                target["_completion_applied"] = True
                target["_needs_doc_refresh"] = documents is None
                is_android = target.get("runner") == "android"
                target["status_note"] = (
                    ("Finished on Android device." if is_android else "Finished in Laptop Chrome.")
                    if mapped in ("connected", "empty")
                    else (
                        "Backfill paused at session budget — click Sync to resume."
                        if mapped == "partial" and not sanitized_errors
                        else (
                            sanitized_errors[0]
                            if sanitized_errors
                            else ("Android fetch finished with warnings." if is_android else "Laptop Chrome fetch finished with warnings.")
                        )
                    )
                )

    async def _read_json_dict(
        request: Request,
        *,
        max_bytes: int = MAX_JSON_BODY_BYTES,
    ) -> dict[str, Any] | Response:
        raw_cl = (request.headers.get("content-length") or "").strip()
        if raw_cl:
            try:
                if int(raw_cl) > max_bytes:
                    return _json({"error": "payload_too_large"}, 413)
            except ValueError:
                return _json({"error": "invalid_json"}, 400)
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                return _json({"error": "payload_too_large"}, 413)
            chunks.append(chunk)
        try:
            body = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return _json({"error": "invalid_json"}, 400)
        if not isinstance(body, dict):
            return _json({"error": "invalid_json"}, 400)
        return body

    async def _internal_ingest_complete(request: Request) -> Response:
        auth_hdr = request.headers.get("authorization")
        groups: tuple[str, ...] | None = None
        is_bearer = bool(auth_hdr and auth_hdr.startswith("Bearer "))
        if is_bearer:
            bound_person = resolve_ingest_actor(
                auth_hdr,
                ingest_tokens,
                allowed_persons=allowed_persons,
            )
            if bound_person is None:
                return _json({"error": "unauthorized"}, 401)
            asserted_person = (request.headers.get(get_identity_actor_header()) or "").strip().lower()
            if asserted_person and asserted_person != bound_person:
                return _json({"error": "actor_mismatch"}, 403)
        else:
            person, groups, err = _require_actor(request)
            if err is not None:
                return err
            if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
                return _json({"error": "forbidden_origin"}, 403)
            bound_person = person  # type: ignore[assignment]

        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body

        provider = str(body.get("provider") or "").strip().lower()
        if not provider:
            return _json({"error": "missing_provider"}, 400)
        ledger_id = str(body.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        enforce_groups = not is_bearer
        if enforce_groups:
            if lerr := _authorize_local_ledger(bound_person, ledger_id, groups, min_role="editor"):
                return lerr
        else:
            try:
                store.authorize_ledger_access(
                    bound_person, ledger_id, groups, require_groups=False, min_role="editor"
                )
            except (KeyError, ValueError):
                return _json({"error": "not_found"}, 404)
            except PermissionError:
                return _json({"error": "forbidden_ledger"}, 403)

        run_id = str(body.get("run_id") or "").strip()
        requested_from = str(body.get("requested_from") or body.get("period_start") or "").strip()
        requested_to = str(body.get("requested_to") or body.get("period_end") or "").strip()
        artifacts = body.get("artifacts") if isinstance(body.get("artifacts"), list) else []
        status = str(body.get("status") or "ok").strip().lower()
        try:
            ingested_count = max(0, int(body.get("ingested_count") or 0))
        except (TypeError, ValueError):
            ingested_count = 0
        created_count: int | None = None
        if body.get("created_count") is not None:
            try:
                created_count = max(0, int(body["created_count"]))
            except (TypeError, ValueError):
                created_count = None
        duplicate_count: int | None = None
        if body.get("duplicate_count") is not None:
            try:
                duplicate_count = max(0, int(body["duplicate_count"]))
            except (TypeError, ValueError):
                duplicate_count = None
        completion_documents = body.get("documents") if isinstance(body.get("documents"), list) else None
        completion_account_ids = (
            [str(a).strip() for a in body["account_ids"] if str(a).strip()]
            if isinstance(body.get("account_ids"), list)
            else None
        )
        coverage = body.get("coverage") if isinstance(body.get("coverage"), (dict, list)) else None
        errors = [str(e) for e in (body.get("errors") or []) if str(e).strip()] if isinstance(body.get("errors"), list) else []
        skipped = [s for s in (body.get("skipped") or []) if isinstance(s, dict)] if isinstance(body.get("skipped"), list) else []
        failed_artifacts = (
            [str(a).strip() for a in body["failed_artifacts"] if str(a).strip()]
            if isinstance(body.get("failed_artifacts"), list)
            else []
        )
        delivery_failed = bool(body.get("delivery_failed", False))
        account_id = str(body.get("account_id") or "").strip() or None
        channel = str(body.get("channel") or "push").strip().lower() or "push"
        runner = str(body.get("runner") or "").strip().lower()
        if channel == "archive_import" or runner == "archive_import":
            return _json({"error": "archive_route_required"}, 400)
        inferred_runner = _resolve_bridge_runner(bound_person, run_id)
        if not runner and inferred_runner:
            runner = inferred_runner
        if channel == "push" and runner in BRIDGE_CHANNELS:
            channel = runner
        timings_s = body.get("timings_s") if isinstance(body.get("timings_s"), dict) else None
        diagnostics = body.get("diagnostics") if isinstance(body.get("diagnostics"), dict) else None
        observed = body.get("observed") if isinstance(body.get("observed"), dict) else None

        payload: dict[str, Any] = {
            "ledger_id": ledger_id,
            "run_id": run_id,
            "provider": provider,
            "channel": channel,
            "runner": runner,
            "requested_from": requested_from,
            "requested_to": requested_to,
            "artifacts": artifacts,
            "status": status,
            "ingested_count": ingested_count,
            "coverage": coverage,
            "errors": errors,
            "skipped": skipped,
            "account_id": account_id,
            "timings_s": timings_s,
            "diagnostics": diagnostics,
        }
        if failed_artifacts:
            payload["failed_artifacts"] = failed_artifacts
        if delivery_failed:
            payload["delivery_failed"] = True
        if completion_documents is not None:
            payload["documents"] = completion_documents
        if completion_account_ids is not None:
            payload["account_ids"] = completion_account_ids
        try:
            live_catalog = await anyio.to_thread.run_sync(_resolve_live_catalog)
            res = await anyio.to_thread.run_sync(
                lambda: record_ingest_completion(
                    store,
                    live_catalog,
                    actor=bound_person,
                    ledger_id=ledger_id,
                    provider=provider,
                    channel=channel,
                    run_id=run_id,
                    requested_from=requested_from,
                    requested_to=requested_to,
                    artifacts=artifacts,
                    status=status,
                    ingested_count=ingested_count,
                    coverage=coverage,
                    errors=errors,
                    skipped=skipped,
                    account_id=account_id,
                    documents=completion_documents or (),
                    account_ids=completion_account_ids or (),
                    timings_s=timings_s,
                    diagnostics=diagnostics,
                    observed=observed,
                    runner=runner,
                    failed_artifacts=failed_artifacts,
                    delivery_failed=delivery_failed,
                    created_count=created_count,
                    authorize_background_actor=True,
                )
            )
        except PermissionError:
            return _json({"error": "forbidden_ledger"}, 403)

        _update_laptop_job_from_completion(
            owner=bound_person,
            provider=provider,
            run_id=run_id,
            status=str(res.get("status") or status),
            ingested_count=ingested_count,
            errors=list(res.get("errors") or errors),
            skipped=skipped,
            created_count=created_count,
            duplicate_count=duplicate_count,
            documents=completion_documents,
            timings_s=res.get("timings_s") if isinstance(res.get("timings_s"), dict) else timings_s,
            diagnostics=res.get("diagnostics") if isinstance(res.get("diagnostics"), dict) else diagnostics,
        )
        return _json(res)

    async def _api_sync_run(request: Request) -> Response:
        person, groups, err = _require_actor(request)
        if err is not None:
            return err
        if not _origin_matches(request, browser_auth=browser_auth, public_url=public_url):
            return _json({"error": "forbidden_origin"}, 403)
        ledger_id = (request.query_params.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
        if lerr := _authorize_local_ledger(person, ledger_id, groups, min_role="editor"):  # type: ignore[arg-type]
            return lerr
        from accounts_library.worker import build_dynamic_synci_sources, run_feed_sync_once

        dynamic_sources = await anyio.to_thread.run_sync(
            lambda: build_dynamic_synci_sources(
                store,
                ledger_id=ledger_id,
                opener=synci_opener,
                min_interval_hours_override=0.0,
            )
        )
        ledger_sources = {
            name: src
            for name, src in live_sources.items()
            if str(getattr(src, "ledger_id", DEFAULT_LEDGER_ID) or DEFAULT_LEDGER_ID).strip().lower() == ledger_id
        }
        ledger_sources.update(dynamic_sources)
        if not ledger_sources:
            return _json({"error": "no_automated_feeds_configured", "sources": []}, 404)
        source_name: str | None = None
        if (request.headers.get("content-type") or "").split(";")[0].strip().lower() == "application/json":
            parsed_body = await _read_json_dict(request)
            if isinstance(parsed_body, Response):
                return parsed_body
            if parsed_body.get("source"):
                source_name = str(parsed_body["source"]).strip()
        if source_name is not None and source_name not in ledger_sources:
            return _json(
                {
                    "error": "unknown_source",
                    "source": source_name,
                    "available_sources": sorted(ledger_sources),
                },
                404,
            )

        try:
            results = await anyio.to_thread.run_sync(
                lambda: run_feed_sync_once(
                    store,
                    ledger_sources,
                    source_name=source_name,
                    include_dynamic_synci=False,
                    requesting_actor=person,  # type: ignore[arg-type]
                    requesting_groups=groups,
                    require_ledger_groups=require_ledger_groups,
                )
            )
        except PermissionError as exc:
            msg = str(exc)
            detail = msg.split(":", 1)[1].strip() if msg.startswith("forbidden_ledger:") else msg
            return _json({"error": "forbidden_ledger", "detail": detail}, 403)
        sanitized_results = [{k: v for k, v in r.items() if k != "checkpoint"} for r in results]
        return _json({"ok": True, "actor": person, "results": sanitized_results})

    def _resolve_internal_ledger_id(raw_ledger: str | None, consumer: str) -> tuple[str, Response | None]:
        cleaned = (raw_ledger or "").strip().lower()
        if consumer == WORKSPACES_CONSUMER:
            if not cleaned:
                return "", _json({"error": "ledger_id_required"}, 400)
            return cleaned, None
        return (cleaned or DEFAULT_LEDGER_ID), None

    async def _internal_cas(request: Request) -> Response:
        consumer = (request.query_params.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(request.query_params.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        try:
            digest = validate_sha256(request.path_params["sha256"])
        except ValueError:
            return _json({"error": "invalid_sha256"}, 400)
        try:
            data = await anyio.to_thread.run_sync(
                lambda: store.get_bytes_by_sha256_internal(digest, ledger_id=ledger_id, consumer=consumer)
            )
        except (CorruptedObjectError, SymlinkRejectedError) as exc:
            log.error("CAS integrity/symlink failure for %s: %s", digest, exc)
            return _json({"error": "storage_integrity_error"}, 500)
        except FileNotFoundError:
            return _json({"error": "not_found"}, 404)
        if data is None:
            return _json({"error": "not_found"}, 404)
        return Response(content=data, media_type="application/octet-stream", headers=API_SECURITY_HEADERS)

    async def _internal_alias(request: Request) -> Response:
        consumer = (request.query_params.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(request.query_params.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        legacy_path = (request.query_params.get("path") or "").strip()
        if not legacy_path:
            return _json({"error": "missing_path"}, 400)
        sha256 = await anyio.to_thread.run_sync(
            lambda: store.resolve_alias(legacy_path, ledger_id=ledger_id, consumer=consumer)
        )
        if sha256 is None:
            return _json({"error": "not_found"}, 404)
        return _json({"legacy_vault_path": legacy_path, "sha256": sha256})

    async def _internal_bindings(request: Request) -> Response:
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(qp.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        since = (qp.get("since") or "").strip() or None
        account_id = (qp.get("account_id") or "").strip() or None
        raw_exclude = qp.getlist("exclude_channels") if hasattr(qp, "getlist") else ([qp.get("exclude_channels")] if qp.get("exclude_channels") else [])
        exclude_channels = [
            c.strip().lower()
            for item in raw_exclude
            if item
            for c in str(item).split(",")
            if c.strip()
        ] or None
        limit = _parse_int_param(qp.get("limit"), 500, minimum=1, maximum=1000)
        offset = _parse_int_param(qp.get("offset"), 0, minimum=0, maximum=100_000)
        if limit is None or offset is None:
            return _json({"error": "invalid_pagination"}, 400)
        raw_inc_sup = qp.get("include_superseded")
        if raw_inc_sup is None or raw_inc_sup.strip() == "":
            include_superseded = False
        elif raw_inc_sup.strip().lower() in ("1", "true"):
            include_superseded = True
        elif raw_inc_sup.strip().lower() in ("0", "false"):
            include_superseded = False
        else:
            return _json({"error": "invalid_include_superseded"}, 400)
        items = await anyio.to_thread.run_sync(
            lambda: store.list_bindings_internal(
                ledger_id=ledger_id,
                consumer=consumer,
                since=since,
                account_id=account_id,
                exclude_channels=exclude_channels,
                include_superseded=include_superseded,
                limit=limit,
                offset=offset,
            )
        )
        return _json({"ledger_id": ledger_id, "consumer": consumer, "bindings": items})

    async def _internal_extractions(request: Request) -> Response:
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(qp.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        raw_sha = (qp.get("sha256") or "").strip().lower() or None
        if raw_sha is not None:
            try:
                raw_sha = validate_sha256(raw_sha)
            except ValueError:
                return _json({"error": "invalid_sha256"}, 400)
        account_id = (qp.get("account_id") or "").strip() or None
        after = (qp.get("after") or "").strip() or None
        limit = _parse_int_param(qp.get("limit"), 100, minimum=1, maximum=1000)
        if limit is None:
            return _json({"error": "invalid_pagination"}, 400)
        try:
            payload = await anyio.to_thread.run_sync(
                lambda: list_extractions_internal(
                    store,
                    ledger_id=ledger_id,
                    consumer=consumer,
                    sha256=raw_sha,
                    account_id=account_id,
                    after=after,
                    limit=limit,
                )
            )
        except InvalidExtractionCursorError:
            return _json({"error": "invalid_cursor"}, 400)
        return _json({"ledger_id": ledger_id, "consumer": consumer, **payload})

    async def _internal_ledgers_for_owner(request: Request) -> Response:
        """Cross-ledger discovery endpoint exclusively for the `household-workspaces` consumer.

        By design this is the sole `/internal/*` route that operates across ledgers (returning only
        ACL-managed ledgers owned by `(issuer, sub)` that have opted into `household-workspaces`);
        every other `/internal/*` route requires an explicit `ledger_id`.
        """
        qp = request.query_params
        consumer = (qp.get("consumer") or WORKSPACES_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        if consumer != WORKSPACES_CONSUMER:
            return _json({"error": "forbidden_consumer"}, 403)
        if "ledger_id" in qp:
            return _json({"error": "invalid_request", "detail": "ledger_id is not supported on discovery"}, 400)
        issuer = (qp.get("issuer") or "").strip().rstrip("/")
        subject = (qp.get("sub") or "").strip()
        if not issuer or not subject:
            return _json({"error": "invalid_request", "detail": "issuer and sub are required"}, 400)
        ledgers = await anyio.to_thread.run_sync(
            lambda: store.list_workspace_owner_ledgers(issuer=issuer, subject=subject)
        )
        return _json({"consumer": consumer, "ledgers": ledgers})

    async def _internal_accounts(request: Request) -> Response:
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(qp.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        accounts = await anyio.to_thread.run_sync(
            lambda: store.list_accounts_internal(ledger_id=ledger_id, consumer=consumer)
        )
        return _json({"ledger_id": ledger_id, "consumer": consumer, "accounts": accounts})

    async def _internal_coverage(request: Request) -> Response:
        """Statement coverage per account and requirement for one internal consumer (read-only)."""
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(qp.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        raw_as_of = (qp.get("as_of") or "").strip()
        as_of: date | None = None
        if raw_as_of:
            try:
                as_of = date.fromisoformat(raw_as_of)
            except ValueError:
                return _json({"error": "invalid_as_of"}, 400)
        payload = await anyio.to_thread.run_sync(
            lambda: build_consumer_coverage(store, ledger_id=ledger_id, consumer=consumer, as_of=as_of)
        )
        return _json(payload)

    async def _internal_pins_list(request: Request) -> Response:
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        ledger_id, lerr = _resolve_internal_ledger_id(qp.get("ledger_id"), consumer)
        if lerr is not None:
            return lerr
        raw_ref = (qp.get("ref") or "").strip()
        pin_ref: str | None = None
        if raw_ref:
            try:
                pin_ref = normalize_pin_ref(raw_ref)
            except ValueError as exc:
                return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        pins = await anyio.to_thread.run_sync(
            lambda: store.list_pins(ledger_id=ledger_id, consumer=consumer, pin_ref=pin_ref)
        )
        return _json({"ledger_id": ledger_id, "consumer": consumer, "pins": pins})

    async def _internal_pins_create(request: Request) -> Response:
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        if consumer == WORKSPACES_CONSUMER:
            # Its access is the user's to withdraw at any time, so it may not hold documents in place.
            return _json({"error": "forbidden_consumer"}, 403)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        raw_ledger = body.get("ledger_id")
        if raw_ledger is not None and not isinstance(raw_ledger, str):
            return _json({"error": "invalid_request", "detail": "ledger_id must be a string"}, 400)
        body_ledger = raw_ledger.strip() if isinstance(raw_ledger, str) else ""
        qp_ledger = (qp.get("ledger_id") or "").strip()
        ledger_id, lerr = _resolve_internal_ledger_id(body_ledger or qp_ledger, consumer)
        if lerr is not None:
            return lerr
        try:
            pin_ref = normalize_pin_ref(body.get("ref"))
            sha256s = normalize_sha256_list(body.get("sha256"))
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        result = await anyio.to_thread.run_sync(
            lambda: store.pin_documents(
                ledger_id=ledger_id,
                consumer=consumer,
                pin_ref=pin_ref,
                sha256s=sha256s,
            )
        )
        return _json({"ledger_id": ledger_id, "consumer": consumer, "ref": pin_ref, **result})

    async def _internal_pins_delete(request: Request) -> Response:
        qp = request.query_params
        consumer = (qp.get("consumer") or DEFAULT_CONSUMER).strip().lower()
        if not verify_internal_consumer_bearer(request.headers.get("authorization"), internal_consumer_tokens, consumer):
            return _json({"error": "unauthorized"}, 401)
        body = await _read_json_dict(request)
        if isinstance(body, Response):
            return body
        raw_ledger = body.get("ledger_id")
        if raw_ledger is not None and not isinstance(raw_ledger, str):
            return _json({"error": "invalid_request", "detail": "ledger_id must be a string"}, 400)
        body_ledger = raw_ledger.strip() if isinstance(raw_ledger, str) else ""
        qp_ledger = (qp.get("ledger_id") or "").strip()
        ledger_id, lerr = _resolve_internal_ledger_id(body_ledger or qp_ledger, consumer)
        if lerr is not None:
            return lerr
        try:
            pin_ref = normalize_pin_ref(body.get("ref"))
            raw_shas = body.get("sha256")
            sha256s = normalize_sha256_list(raw_shas) if raw_shas is not None else None
        except ValueError as exc:
            return _json({"error": "invalid_request", "detail": str(exc)}, 400)
        removed = await anyio.to_thread.run_sync(
            lambda: store.unpin_documents(
                ledger_id=ledger_id,
                consumer=consumer,
                pin_ref=pin_ref,
                sha256s=sha256s,
            )
        )
        return _json({"ledger_id": ledger_id, "consumer": consumer, "ref": pin_ref, "removed": removed})

    dev_assets = os.environ.get("AL_DEV_ASSETS", "").strip().lower() in ("1", "true", "yes")
    asset_media_types = {
        ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".svg": "image/svg+xml",
    }

    def _build_asset_manifest() -> tuple[str, dict[str, tuple[bytes, str, str]], str | None]:
        assets_root = (resolved_static / "assets").resolve()
        files: dict[str, tuple[bytes, str, str]] = {}
        h_bundle = hashlib.sha256()
        if assets_root.is_dir():
            for p in sorted(assets_root.iterdir()):
                if not p.is_file() or p.is_symlink():
                    continue
                suffix = p.suffix.lower()
                if suffix not in asset_media_types:
                    continue
                raw = p.read_bytes()
                etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
                files[p.name] = (raw, etag, asset_media_types[suffix])
                h_bundle.update(p.name.encode("utf-8"))
                h_bundle.update(b":")
                h_bundle.update(etag.encode("utf-8"))
                h_bundle.update(b"\n")
        ver = h_bundle.hexdigest()[:12]
        idx_file = resolved_static / "index.html"
        idx_html = idx_file.read_text(encoding="utf-8") if idx_file.is_file() else None
        return ver, files, idx_html

    asset_version, asset_files, cached_index_html = _build_asset_manifest()

    async def _serve_spa(request: Request) -> Response:
        who = _resolve_person(request)
        if not who or not who.get("person_id"):
            if browser_auth is not None:
                if browser_auth.identity(request) is not None:
                    return _json({"error": "access denied"}, 403)
                return browser_auth.entry(request, next=request.url.path)
            return _json({"error": "unauthorized"}, 401)
        if dev_assets:
            cur_ver, _cur_files, content = await anyio.to_thread.run_sync(_build_asset_manifest)
        else:
            cur_ver, content = asset_version, cached_index_html
        if content is None:
            return HTMLResponse("<h1>Accounts Library</h1><p>Static assets missing.</p>", status_code=503, headers=PAGE_SECURITY_HEADERS)
        person_label = html.escape(str(who.get("name") or who.get("person_id") or ""), quote=True)
        ident = _build_identity()
        base_label = f"{ident['service']} {ident['version']}"
        build_label = f"{base_label} · {ident['short_revision']}" if ident["short_revision"] else base_label
        build_title = f"{base_label} ({ident['revision']})" if ident["revision"] else base_label
        rendered = (
            content.replace("{{USER_LABEL}}", person_label)
            .replace("{{ASSET_VER}}", cur_ver)
            .replace("{{BUILD_LABEL}}", html.escape(build_label, quote=True))
            .replace("{{BUILD_TITLE}}", html.escape(build_title, quote=True))
        )
        return HTMLResponse(content=rendered, headers=PAGE_SECURITY_HEADERS)

    async def _serve_versioned_asset(request: Request) -> Response:
        ver = request.path_params["ver"]
        rel = request.path_params["asset_path"]
        if dev_assets:
            cur_ver, cur_files, _ = await anyio.to_thread.run_sync(_build_asset_manifest)
        else:
            cur_ver, cur_files = asset_version, asset_files
        if ver != cur_ver or "/" in rel or "\\" in rel or rel not in cur_files:
            return Response(status_code=404, headers=API_SECURITY_HEADERS)
        raw, etag, media_type = cur_files[rel]
        cache_ctrl = "no-cache" if dev_assets else "public, max-age=31536000, immutable"
        headers = {"Cache-Control": cache_ctrl, "ETag": etag, "X-Content-Type-Options": "nosniff"}
        if rel.lower().endswith(".svg"):
            headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers=headers)
        return Response(content=raw, media_type=media_type, headers=headers)

    routes: list[BaseRoute] = [
        Route("/health", _health, methods=["GET"]),
        Route("/api/me", _api_me, methods=["GET"]),
        Route("/api/ledgers", _api_ledgers, methods=["GET"]),
        Route("/api/ledgers", _api_ledgers_create, methods=["POST"]),
        Route("/api/ledgers/{ledger_id}", _api_ledger_patch, methods=["PATCH"]),
        Route("/api/ledgers/{ledger_id}", _api_ledger_delete, methods=["DELETE"]),
        Route("/api/ledgers/{ledger_id}/default", _api_ledger_set_default, methods=["POST"]),
        Route("/api/ledgers/{ledger_id}/household-connect", _api_ledger_household_connect_get, methods=["GET"]),
        Route("/api/ledgers/{ledger_id}/household-connect", _api_ledger_household_connect_post, methods=["POST"]),
        Route("/api/ledgers/{ledger_id}/members", _api_ledger_members, methods=["GET"]),
        Route("/api/ledgers/{ledger_id}/members/{person_id}", _api_ledger_member_patch, methods=["PATCH"]),
        Route("/api/ledgers/{ledger_id}/members/{person_id}", _api_ledger_member_delete, methods=["DELETE"]),
        Route("/api/ledgers/{ledger_id}/invites", _api_ledger_invites_create, methods=["POST"]),
        Route("/api/ledgers/{ledger_id}/invites/{invite_id}", _api_ledger_invites_delete, methods=["DELETE"]),
        Route("/api/invites/{token}", _api_invite_detail, methods=["GET"]),
        Route("/api/invites/{token}/accept", _api_invite_accept, methods=["POST"]),
        Route("/api/synci/connections", _api_synci_connections_list, methods=["GET"]),
        Route("/api/synci/connections", _api_synci_connections_create, methods=["POST"]),
        Route("/api/synci/connections/{connection_id}", _api_synci_connection_patch, methods=["PATCH"]),
        Route("/api/synci/connections/{connection_id}", _api_synci_connection_delete, methods=["DELETE"]),
        Route("/api/synci/connections/{connection_id}/discover", _api_synci_connection_discover, methods=["POST"]),
        Route("/api/synci/connections/{connection_id}/routes", _api_synci_connection_routes_put, methods=["PUT"]),
        Route("/api/accounts", _api_accounts, methods=["GET"]),
        Route("/api/accounts", _api_accounts_create, methods=["POST"]),
        Route("/api/accounts/{account_id}", _api_account_patch, methods=["PATCH"]),
        Route("/api/accounts/{account_id}", _api_account_delete, methods=["DELETE"]),
        Route("/api/accounts/{account_id}/data", _api_account_data, methods=["GET"]),
        Route("/api/accounts/{account_id}/rules", _api_account_rules_list, methods=["GET"]),
        Route("/api/accounts/{account_id}/rules", _api_account_rules_create, methods=["POST"]),
        Route("/api/accounts/{account_id}/rules/{rule_id}", _api_account_rules_delete, methods=["DELETE"]),
        Route("/api/coverage", _api_coverage, methods=["GET"]),
        Route("/api/observed", _api_observed, methods=["GET"]),
        Route("/api/decoders", _api_decoders, methods=["GET"]),
        Route("/api/feeds", _api_feeds, methods=["GET"]),
        Route("/api/documents", _api_documents, methods=["GET"]),
        Route("/api/documents/{document_id}", _api_document_detail, methods=["GET"]),
        Route("/api/documents/{document_id}", _api_document_patch, methods=["PATCH"]),
        Route("/api/documents/{document_id}", _api_document_delete, methods=["DELETE"]),
        Route("/api/documents/{document_id}/restore", _api_document_restore, methods=["POST"]),
        Route("/api/trash", _api_trash, methods=["GET"]),
        Route("/api/trash/empty", _api_trash_empty, methods=["POST"]),
        Route("/api/ledgers/{ledger_id}/export", _api_ledger_export, methods=["GET"]),
        Route("/api/ocr/requeue", _api_ocr_requeue, methods=["POST"]),
        Route("/api/documents/{document_id}/raw", _api_document_raw, methods=["GET"]),
        Route("/api/documents/{document_id}/clean", _api_document_clean, methods=["GET"]),
        Route("/api/documents/{document_id}/extraction", _api_document_extraction, methods=["GET"]),
        Route("/api/documents/{document_id}/preview", _api_document_preview, methods=["GET"]),
        Route("/api/documents/{document_id}/diff/{other_id}", _api_document_diff, methods=["GET"]),
        Route("/api/search", _api_search, methods=["GET"]),
        Route("/api/events", _api_events, methods=["GET"]),
        Route("/api/upload", _api_upload, methods=["POST"]),
        Route("/api/ingest", _internal_ingest, methods=["POST"]),
        Route("/api/ingest/complete", _internal_ingest_complete, methods=["POST"]),
        Route("/api/sync/run", _api_sync_run, methods=["POST"]),
        Route("/internal/cas/{sha256}", _internal_cas, methods=["GET"]),
        Route("/internal/alias", _internal_alias, methods=["GET"]),
        Route("/internal/bindings", _internal_bindings, methods=["GET"]),
        Route("/internal/v1/extractions", _internal_extractions, methods=["GET"]),
        Route("/internal/ledgers/for-owner", _internal_ledgers_for_owner, methods=["GET"]),
        Route("/internal/accounts", _internal_accounts, methods=["GET"]),
        Route("/internal/coverage", _internal_coverage, methods=["GET"]),
        Route("/internal/pins", _internal_pins_list, methods=["GET"]),
        Route("/internal/pins", _internal_pins_create, methods=["POST"]),
        Route("/internal/pins", _internal_pins_delete, methods=["DELETE"]),
        Route("/internal/ingest/archive/v1", _archive_ingest, methods=["POST"]),
        Route("/internal/ingest/archive/v2", _archive_ingest_v2, methods=["POST"]),
        Route("/internal/ingest/archive/v2/receipt", _archive_receipt_v2, methods=["POST"]),
        Route("/internal/ingest", _internal_ingest, methods=["POST"]),
        Route("/internal/ingest/complete", _internal_ingest_complete, methods=["POST"]),
        Route("/assets/{ver}/{asset_path:path}", _serve_versioned_asset, methods=["GET"]),
        Route("/coverage", _serve_spa, methods=["GET"]),
        Route("/d/{document_id}", _serve_spa, methods=["GET"]),
        Route("/join/{token}", _serve_spa, methods=["GET"]),
        Route("/", _serve_spa, methods=["GET"]),
    ]
    bridge_routes = build_bridge_routes(
        store,
        browser_auth=browser_auth,
        public_url=public_url,
        fetch_relay=fetch_relay,
        laptop_bridge=laptop_bridge,
        android_bridge=android_bridge,
        job_poller=job_poller,
        job_manager=job_manager,
        outbound_limiter=outbound_limiter,
        requested_accounts_map=requested_accounts_map,
        completed_receipts_map=completed_receipts_map,
        link_meta_map=link_meta_map,
        relay_state_lock=relay_state_lock,
        require_actor=_require_actor,
        authorize_default_ledger=_authorize_default_ledger,
        authorize_ledger=_authorize_ledger,
        require_ledger_groups=require_ledger_groups,
        origin_matches=_origin_matches,
        read_json_dict=_read_json_dict,
        resolve_live_catalog=_resolve_live_catalog,
        effective_fetch_capabilities=_effective_fetch_capabilities,
        bridge_for_runner=_bridge_for_runner,
        build_job_interaction=_build_job_interaction,
        doc_run_id=_doc_run_id,
        can_view_account=_can_view_account,
        validate_strict_iso_date=_validate_strict_iso_date,
    )
    routes.extend(bridge_routes)
    if browser_auth is not None:
        routes.extend(browser_auth.routes("/connections"))
    return routes

