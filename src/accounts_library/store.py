"""Single SQLite WAL + FTS5 metadata store (v2 schema) paired with immutable SHA-256 CAS.

Every read query enforces `owner_scope` AND `ledger_id` isolation via active
`document_bindings` at the SQL boundary before any document metadata, snippet,
or raw byte leaves the service — never authorizing by bare SHA-256 alone.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from accounts_library import archive_v2_store, change_log, workspace_access
from accounts_library.cas import ContentAddressedStore, validate_sha256
from accounts_library.channels import (
    MANUAL_CHANNELS,
    MANUAL_CHANNELS_SQL,
    RUNNER_DELIVERY_CHANNELS_SQL,
    STATEMENT_RUNNER_CHANNELS,
)
from accounts_library.extractors import (
    TRUNCATION_MARKER,
    ExtractedPart,
    ExtractionError,
    compute_structural_equivalence_hash,
    extract_pdf_text_fallback,
    extract_structured,
    guess_mime,
    needs_whx1,
    strip_truncation_marker,
    synci_zero_balance_currencies,
    unpack_zip_members,
)
from accounts_library.models import (
    ACCOUNT_OWNER_SCOPES,
    ACL_REQUIRED_GROUP_SENTINEL,
    CONSUMER_READABLE_SCOPES,
    DEFAULT_LEDGER_ID,
    LEDGER_ROLE_RANK,
    VALID_ACCOUNT_STATUSES,
    VALID_ACCOUNTING_ROLES,
    VALID_COVERAGE_MARK_STATES,
    VALID_LEDGER_ROLES,
    VALID_OWNER_SCOPES,
    AccountRecord,
    CaptureEventRecord,
    DocumentBindingRecord,
    DocumentRecord,
    LedgerRecord,
    OwnerScope,
    SearchHit,
    SectionRecord,
    scope_is_subset,
    validate_account_class,
    validate_channel,
)
from accounts_library.periods import document_closings, parse_iso_date
from accounts_library.pins import (
    PinnedDocumentError,
    normalize_consumer_name,
    normalize_pin_ref,
    normalize_sha256_list,
)
from accounts_library.policy import (
    classify_artifact_family,
    get_capture_policies,
    normalize_first_of_month_statement_period,
    parse_period_range,
)
from accounts_library.requirements import (
    MAX_ASSIGN_DOCUMENTS,
    REQUIREMENT_STORAGE_KEYS,
    RESERVED_REQUIREMENT_IDS,
    UNREADABLE_REQUIREMENT,
    derive_requirement_evidence_modes,
    document_facts,
    normalize_evidence,
    normalize_requirements,
    requirement_currency,
    requirement_evidence,
    resolve_documents,
    suggest_requirements,
    zero_balance_currency,
)
from accounts_library.search import build_fts_query, extract_normalized_numbers
from accounts_library.secrets import (
    SecretDecryptionError,
    SecretsKeyMissingError,
    decrypt_secret,
    encrypt_secret,
    mask_secret_hint,
    secrets_key_configured,
)
from accounts_library.storage_check import chunks as sha_chunks
from accounts_library.storage_check import referenced_blobs
from accounts_library.subaccounts import (
    MAX_LABEL_LEN,
    MAX_REF_VALUE_LEN,
    MAX_SUBACCOUNTS,
    RESERVED_SUBACCOUNT_IDS,
    SUBACCOUNT_ASSIGNMENT_SOURCES,
    mask_subaccount_refs,
    normalize_subaccounts,
    place_document,
    resolve_subaccounts,
    subaccount_facts,
)
from accounts_library.translation import audience_sql as translation_audience_sql

_SQLITE_IN_CHUNK = 500

if TYPE_CHECKING:
    from accounts_library.catalog import AccountsCatalog, RoutingRule


class RuleConflictError(ValueError):
    """Raised when a routing rule conflicts with another account's rule in the same ledger."""

    def __init__(self, message: str, *, conflicting_account_id: str, conflicting_rule_id: str = "") -> None:
        super().__init__(message)
        self.conflicting_account_id = conflicting_account_id
        self.conflicting_rule_id = conflicting_rule_id

class DocumentInTrashError(ValueError):
    """Raised when a manual upload matches a document that is currently in Trash."""

    def __init__(self, document_id: str) -> None:
        super().__init__(f"Matching document {document_id} is in Trash; restore it or delete it forever first.")
        self.document_id = document_id


class TrashRestoreConflictError(ValueError):
    """Raised when restoring a trashed document would collide with an active copy of the same bytes."""

    def __init__(self, document_id: str) -> None:
        super().__init__(f"An active document with the same file already exists ({document_id}).")
        self.document_id = document_id


class TrashSnapshotMismatchError(ValueError):
    """Raised when an account's Trash membership changed after the caller's confirmation snapshot."""

    def __init__(self, *, current_snapshot_id: str, current_count: int) -> None:
        super().__init__("Trash changed since it was loaded; refresh and confirm again.")
        self.current_snapshot_id = current_snapshot_id
        self.current_count = current_count


class LedgerNotEmptyError(ValueError):
    """Raised when attempting to delete a workspace/ledger that still contains accounts or documents."""


class AccountNotEmptyError(ValueError):
    """Raised when attempting to delete an account that still has documents, trash, pins, or active Synci routes."""


class AccountExistsError(ValueError):
    """Raised when an insert-only account creation hits an existing account_id."""

    def __init__(self, account_id: str, *, existing: dict[str, Any]) -> None:
        super().__init__(f"Account {account_id!r} already exists.")
        self.account_id = account_id
        self.existing = dict(existing)


class SynciTokenRevokedError(ValueError):
    """Raised when attempting to use a Synci connection whose token was revoked."""


class SynciRouteObsoleteError(RuntimeError):
    """Raised when a Synci route was disabled, removed, or retargeted during an in-flight sync."""


_LAST_SEEN_THROTTLE_SECONDS = 300.0

_SAFE_SHARED_SYNC_ERROR_HEADS = (
    re.compile(r"^Source sync failed(?:\s+\([A-Za-z0-9_]+\))?\.?$"),
    re.compile(r"^Synci authentication failed \(HTTP_40[13]\) — rotate or reconnect your Synci API token\.?$"),
    re.compile(r"^Synci API token request failed\.?$"),
    re.compile(r"^Synci capture failed for \d+ connection\(s\)\.?$"),
)

_SAFE_SHARED_SYNC_ERROR_TAILS = (
    re.compile(
        r"^\d+ linked Synci banks?(?: \(\d+ captures?\))? (?:is|are) not mapped yet\. "
        r"(?:No Synci bank routes are mapped yet\. Open Synci Open Banking → Map Banks to map your banks\.|"
        r"Open Synci Open Banking → Map Banks to map or ignore new bank streams\.)$"
    ),
    re.compile(
        r"^\d+ captures? in \d+ stream folders? have no route and were not ingested\. "
        r"(?:No Synci routes are configured \(AL_SYNCI_ROUTES_PATH or the source's `routes` in sources\.yaml\); no capture can be ingested\.|"
        r"Add a route for each \(set `active: false` to ignore a stream on purpose\) in AL_SYNCI_ROUTES_PATH or the source's `routes`\.)$"
    ),
    re.compile(
        r"^\d+ Synci streams? (?:has|have) no route and (?:was|were) not ingested\. "
        r"(?:No Synci routes are configured \(AL_SYNCI_ROUTES_PATH or the source's `routes` in sources\.yaml\); no capture can be ingested\.|"
        r"Add a route for each \(set `active: false` to ignore a stream on purpose\) in AL_SYNCI_ROUTES_PATH or the source's `routes`\.)$"
    ),
)

_SAFE_SHARED_SYNC_ERROR_EXACT = (
    *_SAFE_SHARED_SYNC_ERROR_HEADS,
    *_SAFE_SHARED_SYNC_ERROR_TAILS,
    re.compile(r"^No Synci bank routes are mapped yet\. Open Synci Open Banking → Map Banks to map your banks\.?$"),
    re.compile(r"^No Synci routes are configured \(AL_SYNCI_ROUTES_PATH or the source's `routes` in sources\.yaml\); no capture can be ingested\.?$"),
    re.compile(r"^Synci connection is inactive or revoked\.?$"),
    re.compile(
        r"^Token revoked when its contributor left the workspace — "
        r"open Edit / Rotate and enter a new Synci API token to resume\.?$"
    ),
    re.compile(
        r"^Stored Synci token cannot be decrypted with the active encryption key — "
        r"open Edit / Rotate and re-enter your Synci API token\.?$"
    ),
    re.compile(
        r"^Synci connection is paused, revoked, or cannot be decrypted with the active encryption key\.?$"
    ),
    re.compile(
        r"^One or more linked Synci banks are not mapped yet\. "
        r"Open Synci Open Banking → Map Banks to map or ignore new bank streams\.?$"
    ),
    re.compile(r"^One or more Synci streams have no route and were not ingested\.?$"),
)

_SYNCED_PREFIX_RE = re.compile(r"^(Synced \d+ new, \d+ unchanged, \d+ skipped)\.\s*(.+)$", re.DOTALL)
_SYNCED_COMPLETE_RE = re.compile(r"^Synced \d+ new, \d+ unchanged, \d+ skipped\.?$")


def _sanitize_shared_event_reason(raw: str) -> str:
    """Allowlist only the exact numeric Synced summary or sanitized sync error text."""
    text = str(raw or "").strip()
    if not text:
        return ""
    m_sync = _SYNCED_PREFIX_RE.match(text)
    if m_sync:
        return f"{m_sync.group(1)}. {_sanitize_shared_sync_error(m_sync.group(2))}"
    if _SYNCED_COMPLETE_RE.fullmatch(text):
        return text
    return _sanitize_shared_sync_error(text)


def _sanitize_shared_sync_error(err: str) -> str:
    """Allowlist safe generic sync errors so legacy raw exceptions/slugs cannot leak on read."""
    text = str(err or "").strip()
    if not text:
        return ""
    if any(p.match(text) for p in _SAFE_SHARED_SYNC_ERROR_EXACT):
        return text
    if ". " in text:
        head, tail = text.split(". ", 1)
        if any(p.match(head + ".") for p in _SAFE_SHARED_SYNC_ERROR_HEADS) and any(
            p.match(tail) for p in _SAFE_SHARED_SYNC_ERROR_TAILS
        ):
            return text
    if "HTTP_401" in text:
        return "Synci authentication failed (HTTP_401) — rotate or reconnect your Synci API token."
    if "HTTP_403" in text:
        return "Synci authentication failed (HTTP_403) — rotate or reconnect your Synci API token."
    if "Map Banks" in text or "not mapped yet" in text:
        return (
            "One or more linked Synci banks are not mapped yet. "
            "Open Synci Open Banking → Map Banks to map or ignore new bank streams."
        )
    if "AL_SYNCI_ROUTES_PATH" in text or "no route" in text.lower():
        return "One or more Synci streams have no route and were not ingested."
    return "Source sync failed."


def _iso_age_seconds(prev_iso: str, now_iso: str) -> float:
    """Return elapsed seconds between two ISO-8601 UTC timestamps, or +inf if invalid/future."""
    if not prev_iso or not now_iso:
        return math.inf
    try:
        prev_dt = datetime.fromisoformat(prev_iso.replace("Z", "+00:00"))
        now_dt = datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
        if prev_dt.tzinfo is None:
            prev_dt = prev_dt.replace(tzinfo=UTC)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=UTC)
        delta = (now_dt - prev_dt).total_seconds()
        if delta < -5.0:
            return math.inf
        return max(0.0, delta)
    except ValueError:
        return math.inf


log = logging.getLogger(__name__)

TRASH_RETENTION_DAYS = 30
# A trash row is live only while its recorded binding is still the revoked (inactive, not superseded)
# binding it was trashed from, the document has no active binding, and no newer superseded binding exists
# (which a rollback build could create by reclassifying and then superseding the document). Rows left
# behind by other code paths are ignored and swept by `purge_expired_trash`.
_LIVE_TRASH_FROM_SQL = """
    FROM document_trash t
    JOIN documents d ON d.document_id = t.document_id
    JOIN document_bindings b ON b.binding_id = t.binding_id AND b.document_id = t.document_id
        AND b.is_active = 0 AND b.superseded_by IS NULL
    WHERE NOT EXISTS (
        SELECT 1 FROM document_bindings ba
        WHERE ba.document_id = t.document_id
          AND (
              ba.is_active = 1
              OR (
                  ba.superseded_by IS NOT NULL
                  AND (ba.updated_at > b.updated_at OR (ba.updated_at = b.updated_at AND ba.rowid > b.rowid))
              )
          )
    )
"""

SCHEMA_VERSION = 5


def _row_reading_json(row: sqlite3.Row) -> str:
    """``documents.reading_json`` of a row, or '' for rows selected without it."""
    try:
        return str(row["reading_json"] or "")
    except (IndexError, KeyError):
        return ""


_FETCH_OPTION_KEY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")


def sanitize_fetch_options(raw: Any) -> dict[str, str]:
    """Validate and normalize per-account fetch options (string key -> non-empty string value)."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("fetch_options must be a JSON object.")
    if len(raw) > 20:
        raise ValueError("fetch_options may have at most 20 keys.")
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str):
            raise ValueError("fetch_options keys must be strings.")
        ck = k.strip()
        if not _FETCH_OPTION_KEY_RE.fullmatch(ck):
            raise ValueError(f"Invalid fetch_options key: {k!r}")
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            raise ValueError(f"fetch_options[{ck!r}] must be a scalar value.")
        cv = str(v).strip()
        if not cv:
            continue
        if len(cv) > 256:
            raise ValueError(f"fetch_options[{ck!r}] exceeds 256 characters.")
        out[ck] = cv
    return out


def extract_fetch_options(raw_profile: Any) -> dict[str, str]:
    """Extract normalized `fetch_options` dict from `fetch_profile_json` or parsed dict."""
    parsed: Any = raw_profile
    if isinstance(raw_profile, str):
        try:
            parsed = json.loads(raw_profile or "{}")
        except ValueError:
            return {}
    if not isinstance(parsed, dict):
        return {}
    raw_opts = parsed.get("options")
    if not isinstance(raw_opts, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw_opts.items():
        if not isinstance(k, str) or not _FETCH_OPTION_KEY_RE.fullmatch(k.strip()):
            continue
        if v is None or isinstance(v, (dict, list)):
            continue
        cv = str(v).strip()
        if cv:
            out[k.strip()] = cv[:256]
    return out


def merge_fetch_profile_options(existing_json: str, options: dict[str, str]) -> str:
    """Return updated `fetch_profile_json` storing `options` without clobbering other profile keys."""
    try:
        profile = json.loads(existing_json or "{}")
    except ValueError:
        profile = {}
    if not isinstance(profile, dict):
        profile = {}
    if options:
        profile["options"] = dict(sorted(options.items()))
    else:
        profile.pop("options", None)
    return json.dumps(profile, sort_keys=True)

#: Capture-event detail keys holding per-account check results; event listings never return them.
_ACCOUNT_CHECK_KEYS = ("account_checks", "other_accounts")
DEFAULT_CONSUMER = ""
# Viewer for internal-consumer reads: person-scoped queries then return ledger-scope rows only.
# It is a bytes value on purpose. Every person, uploader and owner in the database is text, and
# SQLite never treats text as equal to a blob, so no stored row and no presented identity (always a
# string) can match it, whatever characters they contain. It is accepted only as this exact object.
LEDGER_ONLY_VIEWER: Any = b"ledger-only-viewer"

_RESERVED_PERSONS = frozenset({"ledger", "private", "restricted", "joint", "private_unscoped", "all", "system"})


def default_consumers() -> list[str]:
    raw = os.environ.get("AL_DEFAULT_CONSUMERS", "").strip()
    if not raw:
        return []
    return [c.strip() for c in raw.split(",") if c.strip()]


DEFAULT_OIDC_REQUIRED_GROUP = "accounts-library"


def default_oidc_required_group() -> str:
    raw = os.environ.get("AL_OIDC_REQUIRED_GROUP")
    return DEFAULT_OIDC_REQUIRED_GROUP if raw is None else raw.strip()


def default_financial_ledger_group() -> str:
    """Return the bootstrap required_group for the default `financial` ledger.

    When multi-user personal workspace auto-provisioning is enabled (via
    ``AL_AUTO_PROVISION_PERSONAL_LEDGER=1``) and no non-blank
    ``AL_DEFAULT_LEDGER_GROUP`` is configured, fail closed to ACL-only
    (``__al_acl__``) so newly admitted members are isolated into auto-provisioned
    personal workspaces instead of becoming implicit owners of ``financial``.
    """
    explicit = (os.environ.get("AL_DEFAULT_LEDGER_GROUP") or "").strip()
    if explicit:
        return explicit
    auto_enabled = os.environ.get("AL_AUTO_PROVISION_PERSONAL_LEDGER", "").strip().lower() in ("1", "true", "yes")
    if auto_enabled:
        return ACL_REQUIRED_GROUP_SENTINEL
    return default_oidc_required_group()


_EXPORT_TS_TOKEN_RE = re.compile(
    r"(?:exported_\d{4}-\d{2}-\d{2}(?:[T_]\d{2}[-:]\d{2}[-:]\d{2})?(?:UTC|Z)?|\d{4}-\d{2}-\d{2}[T_]\d{2}[-:]\d{2}[-:]\d{2}(?:UTC|Z)?)",
    re.IGNORECASE,
)
_PERIOD_TOKEN_RE = re.compile(
    r"(?<![0-9])(?:\d{4}[-_.]?(?:q[1-4]|\d{2})(?:[-_.]?\d{2})?|q[1-4][-_.]?\d{4})(?![0-9])",
    re.IGNORECASE,
)


def _zip_document_sql(alias: str = "d") -> str:
    return (
        f"(LOWER(COALESCE({alias}.source_mime, '')) IN ('application/zip', 'application/x-zip-compressed')"
        f" OR LOWER(COALESCE({alias}.filename, '')) LIKE '%.zip')"
    )


def _is_zip_document(doc: DocumentRecord) -> bool:
    mime = (doc.source_mime or "").split(";", 1)[0].strip().lower()
    return mime in ("application/zip", "application/x-zip-compressed") or (doc.filename or "").lower().endswith(".zip")


def document_kind_key(filename: str) -> str:
    """Name a file by what it is, not when it was made: ``transactions-export-exported_2026-12-06…UTC.pdf``
    and ``transactions-export_2026-10.pdf`` both become ``transactions-export.pdf``."""
    stem, ext = os.path.splitext((filename or "").lower())
    stem = _PERIOD_TOKEN_RE.sub(" ", _EXPORT_TS_TOKEN_RE.sub(" ", stem))
    return "-".join(re.findall(r"[a-z0-9]+", stem)) + ext

IMMUTABLE_KEY_ARTIFACT_FAMILIES: frozenset[str] = frozenset({
    "estatement",
    "correspondence",
    "credit_card_statement",
    "holdings",
    "tax",
    "distribution",
    "capital_call",
    "audit",
    "quarterly",
})

# Periodic export families that are mutable only during the open current calendar month
# and immutable once the period has closed (`period_end < YYYY-MM-01` of current month).
COMPLETED_PERIOD_IMMUTABLE_FAMILIES: frozenset[str] = frozenset({
    "transactions_csv",
    "broker_report",
})


def _prov_get(prov: dict[str, Any], key: str, *aliases: str) -> Any:
    """Read `key` (or fallback aliases) from top-level `prov` or nested `prov['meta']`."""
    meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}
    for k in (key, *aliases):
        val = prov.get(k)
        if val is not None and val != "":
            return val
        mval = meta.get(k)
        if mval is not None and mval != "":
            return mval
    return None


_CONTENT_FINGERPRINT_RE = re.compile(r"^[A-Za-z0-9:_-]{16,128}$")


def _valid_content_fingerprint(prov: dict[str, Any] | None) -> str:
    """Return a validated provider-emitted content_fingerprint, or empty string if absent/invalid."""
    if not prov:
        return ""
    raw = _prov_get(prov, "content_fingerprint")
    if not isinstance(raw, str):
        return ""
    val = raw.strip()
    if not _CONTENT_FINGERPRINT_RE.match(val):
        return ""
    return val


_DEDUP_PLACEMENT_ALLOWLIST: tuple[str, ...] = (
    "scope",
    "product",
    "currency",
    "rel",
    "mask",
    "account_ref",
    "iban",
    "account_number",
    "card",
    "feed_account",
)
_DEDUP_VALID_SCOPES = frozenset({"account", "multi", "one"})


def _prov_nonempty_str(prov: Mapping[str, Any] | None, key: str) -> str:
    """Read a non-empty string for ``key`` from top-level ``prov`` or ``prov['meta']``."""
    if not isinstance(prov, Mapping):
        return ""
    raw = prov.get(key)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    meta = prov.get("meta")
    if isinstance(meta, Mapping):
        mraw = meta.get(key)
        if isinstance(mraw, str) and mraw.strip():
            return mraw.strip()
    return ""


_PROV_BOOL_KEYS: frozenset[str] = frozenset({"period_locked", "family_locked", "content_addressed"})
_PROV_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_PROV_CHANNEL_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
_PROV_ARTIFACT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_PROV_KIND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$")
_PROV_CURRENCY_RE = re.compile(r"^[A-Za-z]{3,6}$")
_PROV_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PROV_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$")
_PROV_PERIOD_DAY_RANGE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})(?:_to_|-to-|\.\.|\s+to\s+)(\d{4}-\d{2}-\d{2})$",
    re.IGNORECASE,
)
_PROV_PERIOD_MONTH_RANGE_RE = re.compile(
    r"^(\d{4}-\d{2})(?:_to_|-to-|\.\.|\s+to\s+)(\d{4}-\d{2})$",
    re.IGNORECASE,
)
_PROV_PERIOD_SINGLE_RE = re.compile(r"^(\d{4})(?:-(\d{2})(?:-(\d{2}))?|-[Qq]([1-4]))?$")
_PROV_PERIOD_COMPACT_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})$")


def _normalize_period_scalar(raw: str) -> str | None:
    """Validate and normalize a complete supported period representation.

    Supports YYYY, YYYY-MM, YYYY-MM-DD, YYYYMMDD, YYYY-Q[1-4], and same-granularity
    ranges (YYYY-MM-DD or YYYY-MM) joined by ``_to_``, ``-to-``, ``..``, or
    whitespace-padded ``to``; normalizes ranges to canonical ``<start>_to_<end>``
    and quarters to uppercase ``YYYY-Q[1-4]``.
    """
    s = raw.strip()
    if not s or any(ord(ch) < 32 for ch in s):
        return None

    def _valid_ymd_tok(tok: str) -> str | None:
        parts = tok.split("-")
        try:
            y, mo, d = int(parts[0]), int(parts[1]), int(parts[2])
            if not (1990 <= y <= 2099):
                return None
            return date(y, mo, d).isoformat()
        except ValueError:
            return None

    def _valid_ym_tok(tok: str) -> str | None:
        parts = tok.split("-")
        try:
            y, mo = int(parts[0]), int(parts[1])
            if not (1990 <= y <= 2099 and 1 <= mo <= 12):
                return None
            return f"{y:04d}-{mo:02d}"
        except ValueError:
            return None

    drm = _PROV_PERIOD_DAY_RANGE_RE.match(s)
    if drm:
        left = _valid_ymd_tok(drm.group(1))
        right = _valid_ymd_tok(drm.group(2))
        if left is None or right is None or left > right:
            return None
        return f"{left}_to_{right}"

    mrm = _PROV_PERIOD_MONTH_RANGE_RE.match(s)
    if mrm:
        left = _valid_ym_tok(mrm.group(1))
        right = _valid_ym_tok(mrm.group(2))
        if left is None or right is None or left > right:
            return None
        return f"{left}_to_{right}"

    cm = _PROV_PERIOD_COMPACT_RE.match(s)
    if cm:
        try:
            y, mo, d = int(cm.group(1)), int(cm.group(2)), int(cm.group(3))
            if not (1990 <= y <= 2099):
                return None
            return date(y, mo, d).isoformat()
        except ValueError:
            return None

    sm = _PROV_PERIOD_SINGLE_RE.match(s)
    if sm:
        y = int(sm.group(1))
        if not (1990 <= y <= 2099):
            return None
        if sm.group(4):
            return f"{y:04d}-Q{sm.group(4)}"
        if sm.group(2):
            mo = int(sm.group(2))
            if not (1 <= mo <= 12):
                return None
            if sm.group(3):
                try:
                    return date(y, mo, int(sm.group(3))).isoformat()
                except ValueError:
                    return None
            return f"{y:04d}-{mo:02d}"
        return f"{y:04d}"

    return None
_PROV_DOC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PROV_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_PROV_SCOPES: frozenset[str] = frozenset({"account", "subaccount", "ledger", "private"})
_PROV_TARGET_KINDS: frozenset[str] = frozenset({"web", "android", "desktop", "mobile", "api"})

_WIDENING_SAFE_PROVENANCE_KEYS: frozenset[str] = frozenset(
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
_WIDENING_SAFE_META_KEYS: frozenset[str] = frozenset(
    {
        "provider",
        "channel",
        "artifact_id",
        "artifact",
        "doc_type",
        "kind",
        "category",
        "currency",
        "scope",
        "placement_scope",
    }
)
_PARENT_PROVENANCE_KEYS: frozenset[str] = frozenset(
    {"parent_document_id", "parent_sha256", "zip_member_path"}
)
_SAFE_QUARANTINE_REASONS: frozenset[str] = frozenset(
    {"unmatched", "ambiguous", "restricted", "no_matching_rule", "unmapped"}
)


def validate_provenance_scalar(
    key: str,
    value: Any,
    *,
    is_private_triage: bool = False,
) -> tuple[bool, Any]:
    """Validate type and permitted value for a single allowlisted provenance field.

    Rejects nested objects/arrays and unexpected types so private metadata cannot ride
    inside permitted provenance keys.
    """
    if isinstance(value, (dict, list, tuple, set)):
        return False, None
    if key in _PROV_BOOL_KEYS:
        return (True, value) if isinstance(value, bool) else (False, None)
    if not isinstance(value, str):
        return False, None
    s = value.strip()
    if not s or any(ord(ch) < 32 for ch in s):
        return False, None
    if key in ("tool", "runner", "provider", "flex_window", "extraction_backend", "extraction_fallback"):
        return (True, s) if _PROV_SLUG_RE.match(s.lower()) else (False, None)
    if key == "target_kind":
        low = s.lower()
        return (True, low) if low in _PROV_TARGET_KINDS else (False, None)
    if key == "channel":
        return (True, s) if _PROV_CHANNEL_RE.match(s.lower()) else (False, None)
    if key in ("artifact_id", "artifact", "decode_stamped_catalog_id"):
        return (True, s) if _PROV_ARTIFACT_RE.match(s) else (False, None)
    if key in ("doc_type", "kind", "category"):
        return (True, s) if _PROV_KIND_RE.match(s) else (False, None)
    if key == "currency":
        return (True, s.upper()) if _PROV_CURRENCY_RE.match(s) else (False, None)
    if key in ("scope", "placement_scope"):
        low = s.lower()
        return (True, low) if low in _PROV_SCOPES else (False, None)
    if key == "statement_issue_date":
        return (True, s) if _PROV_ISO_DATE_RE.match(s) else (False, None)
    if key == "period":
        norm_p = _normalize_period_scalar(s)
        return (True, norm_p) if norm_p is not None else (False, None)
    if key == "quarantine_reason":
        low = s.lower()
        return (True, low) if low in _SAFE_QUARANTINE_REASONS else (False, None)
    if key == "parent_document_id":
        return (True, s) if _PROV_DOC_ID_RE.match(s) else (False, None)
    if key == "parent_sha256":
        return (True, s.lower()) if _PROV_SHA256_RE.match(s) else (False, None)
    if key == "zip_member_path":
        return (True, s) if len(s) <= 512 else (False, None)
    if key in ("rel", "owner"):
        return (True, s) if (is_private_triage and len(s) <= 256) else (False, None)
    return False, None


def sanitize_period_repair_history(raw_prh: Any) -> list[dict[str, Any]]:
    """Sanitize period_repair_history to strictly validated ISO dates/periods and timestamps."""
    if not isinstance(raw_prh, list):
        return []

    def _valid_date_or_none(v: Any) -> tuple[bool, Any]:
        if v is None:
            return True, None
        if isinstance(v, str) and _PROV_ISO_DATE_RE.match(v.strip()):
            return True, v.strip()
        return False, None

    def _valid_period_or_empty(v: Any) -> tuple[bool, Any]:
        if v is None:
            return True, None
        if isinstance(v, str):
            s = v.strip()
            if s == "":
                return True, ""
            norm_p = _normalize_period_scalar(s)
            if norm_p is not None:
                return True, norm_p
        return False, None

    safe_prh: list[dict[str, Any]] = []
    for entry in raw_prh:
        if not isinstance(entry, dict):
            continue
        clean_entry: dict[str, Any] = {}
        raw_at = entry.get("at")
        if isinstance(raw_at, str) and _PROV_ISO_TS_RE.match(raw_at.strip()):
            clean_entry["at"] = raw_at.strip()
        for dk in ("old_start", "old_end", "new_start", "new_end"):
            if dk in entry:
                ok, val = _valid_date_or_none(entry[dk])
                if ok:
                    clean_entry[dk] = val
        for lk in ("old_label", "new_label"):
            if lk in entry:
                ok, val = _valid_period_or_empty(entry[lk])
                if ok:
                    clean_entry[lk] = val
        raw_changes = entry.get("changes")
        if isinstance(raw_changes, dict):
            safe_changes: dict[str, Any] = {}
            for ck in ("period_start", "period_end", "period_label"):
                if ck not in raw_changes:
                    continue
                validator = _valid_period_or_empty if ck == "period_label" else _valid_date_or_none
                cv = raw_changes[ck]
                if isinstance(cv, dict):
                    pair: dict[str, Any] = {}
                    for side in ("old", "new"):
                        if side in cv:
                            ok, val = validator(cv[side])
                            if ok:
                                pair[side] = val
                    if pair:
                        safe_changes[ck] = pair
                else:
                    ok, val = validator(cv)
                    if ok:
                        safe_changes[ck] = val
            if safe_changes:
                clean_entry["changes"] = safe_changes
        if any(k != "at" for k in clean_entry):
            safe_prh.append(clean_entry)
    return safe_prh


def _filter_provenance_for_widening(
    prov: dict[str, Any],
    *,
    keep_parent: bool = False,
    keep_quarantine_reason: bool = False,
) -> dict[str, Any]:
    """Allowlist and type-validate structural provenance retained across visibility/workspace changes."""
    allowed = set(_WIDENING_SAFE_PROVENANCE_KEYS)
    if keep_parent:
        allowed.update(_PARENT_PROVENANCE_KEYS)
    if keep_quarantine_reason:
        allowed.add("quarantine_reason")
    cleaned: dict[str, Any] = {}
    for k, v in prov.items():
        if k not in allowed:
            continue
        ok, clean_v = validate_provenance_scalar(k, v)
        if ok:
            cleaned[k] = clean_v
    raw_meta = prov.get("meta")
    if isinstance(raw_meta, dict):
        meta_allowed = set(_WIDENING_SAFE_META_KEYS)
        if keep_parent:
            meta_allowed.update(_PARENT_PROVENANCE_KEYS)
        cleaned_meta: dict[str, Any] = {}
        for mk, mv in raw_meta.items():
            if mk not in meta_allowed:
                continue
            ok, clean_mv = validate_provenance_scalar(mk, mv)
            if ok:
                cleaned_meta[mk] = clean_mv
        if cleaned_meta:
            cleaned["meta"] = cleaned_meta
    return cleaned


def _merge_provenance(existing_raw: str | None, incoming: dict[str, Any] | None) -> str:
    """Merge incoming provenance keys onto an existing JSON object without dropping prior keys."""
    try:
        existing = json.loads(existing_raw or "{}")
    except ValueError:
        existing = {}
    if not isinstance(existing, dict):
        existing = {}
    if not incoming:
        return json.dumps(existing, sort_keys=True)
    merged = {**existing, **incoming}
    if isinstance(existing.get("meta"), dict) and isinstance(incoming.get("meta"), dict):
        merged["meta"] = {**existing["meta"], **incoming["meta"]}
    return json.dumps(merged, sort_keys=True)


def _consumer_listed(values: Any, consumer: str) -> bool:
    """True when `consumer` appears in a stored consumer list, compared case-insensitively."""
    if not isinstance(values, list):
        return False
    wanted = (consumer or "").strip().lower()
    return bool(wanted) and any(isinstance(v, str) and v.strip().lower() == wanted for v in values)


def _slot_identity_tuple(prov: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Fields that tell two deliveries of one account apart as different streams.

    Only discriminators belong here. Descriptive labels such as ``doc_type``, ``category``
    or ``title`` follow from the artifact and are added by collectors over time; counting
    them would split a stream the day a collector starts sending one, leaving the older
    copy active beside the newer one.
    """
    art = str(_prov_get(prov, "artifact_id", "artifact") or "").strip()
    cur = str(_prov_get(prov, "currency") or "").strip().upper()
    rel = str(_prov_get(prov, "rel") or "").strip()
    owner = str(_prov_get(prov, "owner") or "").strip().lower()
    kind = str(_prov_get(prov, "kind") or "").strip().lower()
    return (art, cur, rel, owner, kind)

# Additive v5 tables: applied on every open (new or existing DB) without a schema bump,
# so older v5 builds simply ignore them on rollback.
_ADDITIVE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS account_legs (
    ledger_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    legs_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, account_id)
);
CREATE TABLE IF NOT EXISTS account_requirements (
    ledger_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    requirements_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, account_id)
);
CREATE TABLE IF NOT EXISTS account_requirement_settings (
    ledger_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    requirement_id TEXT NOT NULL,
    evidence TEXT NOT NULL CHECK(evidence IN ('official', 'export')),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, account_id, requirement_id)
);
CREATE TABLE IF NOT EXISTS document_requirement_assignments (
    ledger_id TEXT NOT NULL,
    document_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    requirement_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, document_id)
);
CREATE INDEX IF NOT EXISTS idx_requirement_assignments_account
    ON document_requirement_assignments(ledger_id, account_id);
CREATE TABLE IF NOT EXISTS account_subaccounts (
    ledger_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    subaccount_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    currency TEXT NOT NULL DEFAULT '',
    refs_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    cadence TEXT,
    lag_months INTEGER,
    evidence_mode TEXT,
    quiet_evidence_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, account_id, subaccount_id)
);
CREATE TABLE IF NOT EXISTS document_subaccounts (
    ledger_id TEXT NOT NULL,
    document_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    subaccount_id TEXT NOT NULL,
    source TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, document_id, subaccount_id)
);
CREATE INDEX IF NOT EXISTS idx_document_subaccounts_account
    ON document_subaccounts(ledger_id, account_id);
CREATE INDEX IF NOT EXISTS idx_bindings_document
    ON document_bindings(document_id, is_active);
CREATE INDEX IF NOT EXISTS idx_bindings_ledger_account
    ON document_bindings(ledger_id, account_id) WHERE is_active = 1;
CREATE INDEX IF NOT EXISTS idx_bindings_inactive_ledger_account
    ON document_bindings(ledger_id, account_id) WHERE is_active = 0 AND superseded_by IS NULL;
CREATE TABLE IF NOT EXISTS consumer_pins (
    ledger_id TEXT NOT NULL,
    consumer TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    pin_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, consumer, source_sha256, pin_ref)
);
CREATE INDEX IF NOT EXISTS idx_consumer_pins_sha ON consumer_pins(source_sha256);
CREATE TABLE IF NOT EXISTS consumer_pin_overrides (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ledger_id TEXT NOT NULL,
    consumer TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    pin_ref TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS document_trash (
    document_id TEXT PRIMARY KEY,
    binding_id TEXT NOT NULL,
    ledger_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    owner_scope TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    trashed_at TEXT NOT NULL,
    trashed_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_document_trash_sha ON document_trash(ledger_id, source_sha256);
CREATE INDEX IF NOT EXISTS idx_document_trash_account ON document_trash(ledger_id, account_id, trashed_at);
CREATE TABLE IF NOT EXISTS extractions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    source_sha256 TEXT NOT NULL,
    decoder TEXT NOT NULL,
    decoder_version INTEGER NOT NULL,
    status TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (source_sha256, decoder, decoder_version)
);
CREATE INDEX IF NOT EXISTS idx_extractions_payload ON extractions(payload_sha256);
CREATE INDEX IF NOT EXISTS idx_extractions_decoder ON extractions(decoder, decoder_version);
CREATE TABLE IF NOT EXISTS decoder_evidence (
    evidence_sha256 TEXT PRIMARY KEY,
    decoder TEXT NOT NULL,
    decoder_version INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decoder_evidence_decoder
    ON decoder_evidence(decoder, decoder_version);
CREATE TABLE IF NOT EXISTS decoder_promotions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    decoder TEXT NOT NULL,
    decoder_version INTEGER NOT NULL,
    promoted_at TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    promoted_by TEXT NOT NULL,
    accepted_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_decoder_promotions_decoder
    ON decoder_promotions(decoder, id DESC);
CREATE TABLE IF NOT EXISTS provider_catalog (
    provider TEXT PRIMARY KEY,
    catalog_json TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'sidecar',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observed_portal_providers (
    ledger_id TEXT NOT NULL DEFAULT 'financial',
    actor TEXT NOT NULL,
    provider TEXT NOT NULL,
    window_from TEXT NOT NULL DEFAULT '',
    window_to TEXT NOT NULL DEFAULT '',
    complete INTEGER NOT NULL DEFAULT 0,
    accounts_json TEXT NOT NULL DEFAULT '[]',
    unrecognized_json TEXT NOT NULL DEFAULT '{}',
    confirmations_json TEXT NOT NULL DEFAULT '[]',
    run_id TEXT NOT NULL DEFAULT '',
    runner TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, actor, provider)
);
CREATE INDEX IF NOT EXISTS idx_observed_portal_providers_actor
    ON observed_portal_providers(ledger_id, actor);
CREATE TABLE IF NOT EXISTS observed_portal_artifacts (
    ledger_id TEXT NOT NULL DEFAULT 'financial',
    actor TEXT NOT NULL,
    provider TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL DEFAULT '[]',
    item_count INTEGER NOT NULL DEFAULT 0,
    run_id TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, actor, provider, artifact_id)
);
CREATE INDEX IF NOT EXISTS idx_observed_portal_artifacts_actor
    ON observed_portal_artifacts(ledger_id, actor, provider);
CREATE TABLE IF NOT EXISTS pending_fetch_windows (
    window_id TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    provider TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    link_id TEXT NOT NULL DEFAULT '',
    from_date TEXT NOT NULL DEFAULT '',
    to_date TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
-- English translation lane (accounts_library.translation). Unit cache keyed by prompt version, audience
-- (who can read the source) and masked unit, so a reply is reused only within one audience.
CREATE TABLE IF NOT EXISTS translation_units (
    unit_hash TEXT PRIMARY KEY,
    english_masked TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ok','kept')),
    model TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
-- One row per processed section; rewritten sections get new ids and lose their row by cascade.
-- 'pending' rows carry per-unit miss counts (unit_misses) between runs; audience is the binding
-- audience the English was made for (shown only while it still matches).
CREATE TABLE IF NOT EXISTS section_translations (
    section_id INTEGER PRIMARY KEY REFERENCES sections(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('translated','not_foreign','failed','pending')),
    source_sha256 TEXT NOT NULL,
    markdown_en TEXT NOT NULL DEFAULT '',
    units_total INTEGER NOT NULL DEFAULT 0,
    units_kept INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    audience TEXT NOT NULL DEFAULT '',
    unit_misses TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_section_translations_status ON section_translations(status);
-- English full-text index; rowid = sections.id. Rows are visible only through a 'translated' row.
CREATE VIRTUAL TABLE IF NOT EXISTS fts_english USING fts5(body, tokenize='porter unicode61');
-- Multi-user ledger membership, one-time share invites, and per-ledger encrypted Synci feeds.
CREATE TABLE IF NOT EXISTS ledger_members (
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    person_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner', 'editor', 'viewer')),
    granted_by TEXT NOT NULL DEFAULT '',
    granted_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, person_id)
);
CREATE INDEX IF NOT EXISTS idx_ledger_members_person ON ledger_members(person_id);
CREATE TABLE IF NOT EXISTS ledger_invites (
    token_hash TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('owner', 'editor', 'viewer')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    redeemed_by TEXT NOT NULL DEFAULT '',
    redeemed_at TEXT NOT NULL DEFAULT '',
    revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ledger_invites_ledger ON ledger_invites(ledger_id, created_at DESC);
CREATE TABLE IF NOT EXISTS ledger_synci_connections (
    connection_id TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    display_name TEXT NOT NULL DEFAULT 'Synci',
    token_enc BLOB NOT NULL,
    token_hint TEXT NOT NULL DEFAULT '',
    min_interval_hours REAL NOT NULL DEFAULT 12.0,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'disabled')),
    created_by TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_synci_connections_ledger ON ledger_synci_connections(ledger_id);
CREATE TABLE IF NOT EXISTS ledger_synci_routes (
    connection_id TEXT NOT NULL REFERENCES ledger_synci_connections(connection_id) ON DELETE CASCADE,
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    stream_key TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    owner_scope TEXT NOT NULL DEFAULT 'ledger' CHECK(owner_scope IN ('ledger', 'private')),
    active INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (connection_id, stream_key)
);
CREATE INDEX IF NOT EXISTS idx_ledger_synci_routes_ledger ON ledger_synci_routes(ledger_id);
"""

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    person_id TEXT PRIMARY KEY,
    sub TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledgers (
    ledger_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    allowed_scopes_json TEXT NOT NULL DEFAULT '["ledger","private","restricted"]',
    required_group TEXT NOT NULL DEFAULT '',
    consumers_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cas_blobs (
    sha256 TEXT PRIMARY KEY,
    byte_size INTEGER NOT NULL,
    mime TEXT NOT NULL DEFAULT 'application/octet-stream',
    first_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_runs (
    run_id TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    actor TEXT NOT NULL,
    channel TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    source_root TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    document_count INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    institution TEXT NOT NULL,
    display_name TEXT NOT NULL,
    account_class TEXT NOT NULL DEFAULT 'other',
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'closed')),
    opened_on TEXT,
    closed_on TEXT,
    owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
    owner_person TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    channel TEXT NOT NULL,
    secondary_channel TEXT,
    acquisition_cadence TEXT NOT NULL DEFAULT 'monthly',
    close_cadence TEXT NOT NULL DEFAULT 'monthly',
    lag_months INTEGER NOT NULL DEFAULT 0,
    between_statements TEXT NOT NULL DEFAULT 'carry' CHECK(between_statements IN ('carry', 'require')),
    consumers_json TEXT NOT NULL DEFAULT '[]',
    currency TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    fetch_profile_json TEXT NOT NULL DEFAULT '{}',
    last_synced_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_ledger ON accounts(ledger_id, owner_scope);

CREATE TABLE IF NOT EXISTS documents (
    document_id TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
    uploaded_by TEXT NOT NULL,
    provider TEXT NOT NULL,
    channel TEXT NOT NULL,
    artifact_family TEXT NOT NULL,
    filename TEXT NOT NULL,
    title TEXT NOT NULL,
    period_start TEXT,
    period_end TEXT,
    period_label TEXT NOT NULL DEFAULT '',
    source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
    source_mime TEXT NOT NULL,
    source_bytes INTEGER NOT NULL,
    captured_at TEXT NOT NULL,
    accounting_role TEXT NOT NULL DEFAULT 'unmapped' CHECK(accounting_role IN ('bind', 'archive', 'skip', 'unmapped')),
    parse_status TEXT NOT NULL DEFAULT 'pending',
    legacy_vault_path TEXT,
    provenance_json TEXT NOT NULL DEFAULT '{}',
    parent_document_id TEXT REFERENCES documents(document_id) ON DELETE SET NULL,
    parent_sha256 TEXT,
    ingest_run_id TEXT REFERENCES ingest_runs(run_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_docs_ledger_account_period ON documents(ledger_id, account_id, period_end DESC, captured_at DESC);
CREATE INDEX IF NOT EXISTS idx_docs_sha ON documents(source_sha256);
CREATE INDEX IF NOT EXISTS idx_docs_owner ON documents(ledger_id, owner_scope, uploaded_by);
CREATE INDEX IF NOT EXISTS idx_docs_provider ON documents(ledger_id, provider, artifact_family);
CREATE INDEX IF NOT EXISTS idx_docs_parent ON documents(parent_document_id);

CREATE TABLE IF NOT EXISTS document_bindings (
    binding_id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
    owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
    uploaded_by TEXT NOT NULL,
    accounting_role TEXT NOT NULL DEFAULT 'unmapped' CHECK(accounting_role IN ('bind', 'archive', 'skip', 'unmapped')),
    allowed_consumers_json TEXT NOT NULL DEFAULT '[]',
    ingest_run_id TEXT REFERENCES ingest_runs(run_id) ON DELETE SET NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    superseded_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_active_doc ON document_bindings(document_id) WHERE is_active = 1;
CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_active_private_slot ON document_bindings(ledger_id, account_id, source_sha256, owner_scope, uploaded_by) WHERE is_active = 1 AND owner_scope = 'private';
CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_active_canonical_slot ON document_bindings(ledger_id, account_id, source_sha256, owner_scope) WHERE is_active = 1 AND owner_scope != 'private';
CREATE INDEX IF NOT EXISTS idx_bindings_sha_active ON document_bindings(source_sha256, is_active, ledger_id);
CREATE INDEX IF NOT EXISTS idx_bindings_ledger_scope ON document_bindings(ledger_id, owner_scope, uploaded_by) WHERE is_active = 1;
CREATE INDEX IF NOT EXISTS idx_bindings_inactive_ledger_account ON document_bindings(ledger_id, account_id) WHERE is_active = 0 AND superseded_by IS NULL;

CREATE TABLE IF NOT EXISTS sections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
    locator TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    ordinal INTEGER NOT NULL,
    markdown TEXT NOT NULL,
    ocr_used INTEGER NOT NULL DEFAULT 0,
    UNIQUE(document_id, locator)
);

CREATE INDEX IF NOT EXISTS idx_sections_doc ON sections(document_id, ordinal);

CREATE VIRTUAL TABLE IF NOT EXISTS fts_chunks USING fts5(
    title,
    body,
    normalized_numbers,
    document_id UNINDEXED,
    account_id UNINDEXED,
    locator UNINDEXED,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS capture_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    account_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    channel TEXT NOT NULL,
    actor TEXT NOT NULL,
    owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
    status TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    period_label TEXT NOT NULL DEFAULT '',
    document_count INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_capture_events_provider ON capture_events(ledger_id, provider, created_at DESC);

CREATE TABLE IF NOT EXISTS path_aliases (
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    legacy_vault_path TEXT NOT NULL,
    source_sha256 TEXT NOT NULL REFERENCES cas_blobs(sha256),
    document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
    imported_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, legacy_vault_path)
);

CREATE INDEX IF NOT EXISTS idx_path_aliases_doc ON path_aliases(document_id);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending',
    claim_token TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(kind, document_id)
);

CREATE TABLE IF NOT EXISTS source_checkpoints (
    source_name TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    checkpoint_json TEXT NOT NULL DEFAULT '{}',
    last_run_id TEXT REFERENCES ingest_runs(run_id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS routing_rules (
    rule_id TEXT PRIMARY KEY,
    ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    rule_json TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_routing_rules_ledger ON routing_rules(ledger_id, account_id);

CREATE TABLE IF NOT EXISTS coverage_marks (
    ledger_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    artifact_family TEXT NOT NULL,
    period TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('unavailable','beyond_lookback')),
    reason TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, account_id, artifact_family, period)
);

CREATE INDEX IF NOT EXISTS idx_coverage_marks_ledger_acct ON coverage_marks(ledger_id, account_id);

CREATE TABLE IF NOT EXISTS provider_sync_state (
    ledger_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    provider TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    covered_from TEXT NOT NULL DEFAULT '',
    covered_to TEXT NOT NULL DEFAULT '',
    exhausted INTEGER NOT NULL DEFAULT 0,
    last_status TEXT NOT NULL DEFAULT '',
    last_run_at TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (ledger_id, actor, provider, artifact_id, account_id)
);

CREATE INDEX IF NOT EXISTS idx_provider_sync_state_lookup ON provider_sync_state(ledger_id, actor, provider, account_id);
"""


def utc_now_iso() -> str:
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_system_actor(actor: str) -> bool:
    cleaned = (actor or "").strip().lower()
    return cleaned == "system" or (cleaned.startswith("collector:") and len(cleaned) > len("collector:"))


def _normalize_person(person: str) -> str:
    if person is LEDGER_ONLY_VIEWER:
        return LEDGER_ONLY_VIEWER
    if not isinstance(person, str):
        raise PermissionError("Missing or invalid authenticated person.")
    cleaned = (person or "").strip().lower()
    if not cleaned or cleaned in _RESERVED_PERSONS or cleaned.startswith("collector:"):
        raise PermissionError("Missing or invalid authenticated person.")
    return cleaned


def _normalize_ingest_actor(actor: str) -> tuple[str, bool]:
    """Normalize an ingest actor, returning `(actor_id, is_system)`."""
    if not isinstance(actor, str):
        raise PermissionError("Missing or invalid authenticated person.")
    cleaned = (actor or "").strip().lower()
    if _is_system_actor(cleaned):
        return cleaned, True
    return _normalize_person(cleaned), False


def _clean_observed_actor(actor: str | None) -> str:
    """Return normalized person id for actor-scoped portal observations, or '' if non-personal/invalid."""
    if not isinstance(actor, str) or actor is LEDGER_ONLY_VIEWER:
        return ""
    cleaned = actor.strip().lower()
    if not cleaned or cleaned in _RESERVED_PERSONS or cleaned.startswith("collector:"):
        return ""
    return cleaned


def _sanitize_observed_payload(observed: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate and bound a collector ``observed`` inventory payload before SQLite persistence."""
    if not isinstance(observed, Mapping) or not observed:
        return None
    has_inventory = any(
        k in observed for k in ("window", "complete", "accounts", "artifacts", "unrecognized")
    )
    has_accounts = "accounts" in observed
    has_unrecognized = "unrecognized" in observed
    has_confirmations = "confirmations" in observed
    if not (has_inventory or has_confirmations):
        return None

    win_raw = observed.get("window")
    win: dict[str, str] = {}
    if isinstance(win_raw, Mapping):
        w_from = str(win_raw.get("from") or "").strip()[:10]
        w_to = str(win_raw.get("to") or "").strip()[:10]
        if w_from:
            win["from"] = w_from
        if w_to:
            win["to"] = w_to

    accounts: list[dict[str, str]] = []
    raw_accounts = observed.get("accounts")
    if isinstance(raw_accounts, list):
        for entry in raw_accounts[:200]:
            if not isinstance(entry, Mapping):
                continue
            ref = str(entry.get("ref") or "").strip()[:64]
            if not ref:
                continue
            item: dict[str, str] = {"ref": ref}
            for field in ("kind", "currency", "owner_hint"):
                val = str(entry.get(field) or "").strip()[:64]
                if val:
                    item[field] = val
            accounts.append(item)

    artifacts: dict[str, dict[str, Any]] = {}
    raw_artifacts = observed.get("artifacts")
    if isinstance(raw_artifacts, Mapping):
        for idx, (raw_art_id, raw_art_val) in enumerate(raw_artifacts.items()):
            if idx >= 50:
                break
            art_id = str(raw_art_id or "").strip()[:64]
            if not art_id or not isinstance(raw_art_val, Mapping):
                continue
            art_items: list[dict[str, str]] = []
            raw_items = raw_art_val.get("items")
            if isinstance(raw_items, list):
                for it in raw_items[:1000]:
                    if not isinstance(it, Mapping):
                        continue
                    key = str(it.get("key") or "").strip()[:128]
                    period = str(it.get("period") or "").strip()[:32]
                    account_ref = str(it.get("account_ref") or "").strip()[:64]
                    if not (key or period):
                        continue
                    clean_it: dict[str, str] = {}
                    if key:
                        clean_it["key"] = key
                    if period:
                        clean_it["period"] = period
                    if account_ref:
                        clean_it["account_ref"] = account_ref
                    art_items.append(clean_it)
            artifacts[art_id] = {
                "complete": bool(raw_art_val.get("complete", False)),
                "items": art_items,
            }

    unrecognized: dict[str, int] = {}
    raw_unrec = observed.get("unrecognized")
    if isinstance(raw_unrec, Mapping):
        for idx, (raw_cat, raw_cnt) in enumerate(raw_unrec.items()):
            if idx >= 100:
                break
            cat = str(raw_cat or "").strip()[:64]
            try:
                cnt = int(raw_cnt)
            except (TypeError, ValueError, OverflowError):
                continue
            if cat and cnt > 0:
                unrecognized[cat] = cnt

    confirmations: list[dict[str, Any]] = []
    raw_confs = observed.get("confirmations")
    if isinstance(raw_confs, list):
        for entry in raw_confs[:50]:
            if not isinstance(entry, Mapping):
                continue
            artifact = str(entry.get("artifact") or "").strip()[:64]
            reason = str(entry.get("reason") or "").strip()[:64]
            outcome = str(entry.get("outcome") or "").strip().lower()[:32]
            if not (artifact or reason or outcome):
                continue
            clean_c: dict[str, Any] = {}
            if artifact:
                clean_c["artifact"] = artifact
            if reason:
                clean_c["reason"] = reason
            if outcome:
                clean_c["outcome"] = outcome
            if "waited_s" in entry:
                try:
                    w_val = float(entry["waited_s"])
                    if math.isfinite(w_val):
                        clean_c["waited_s"] = round(max(0.0, w_val), 2)
                except (TypeError, ValueError):
                    pass
            confirmations.append(clean_c)

    return {
        "_has_inventory": has_inventory,
        "_has_window": bool(win),
        "_has_accounts": has_accounts,
        "_has_unrecognized": has_unrecognized,
        "_has_confirmations": has_confirmations,
        "window": win,
        "complete": bool(observed.get("complete", False)),
        "accounts": accounts,
        "artifacts": artifacts,
        "unrecognized": unrecognized,
        "confirmations": confirmations,
    }


def _normalize_scope(scope: str | None) -> OwnerScope:
    raw = (scope or "").strip().lower()
    if raw in VALID_OWNER_SCOPES:
        return raw  # type: ignore[return-value]
    if raw in {"joint", "shared"}:
        return "ledger"
    if raw in {"private_unscoped", "personal"}:
        return "private"
    return "private"


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_MONTH_KEY_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")


def is_month_key(value: object) -> bool:
    """Return True for a ``YYYY-MM`` calendar month key."""
    return isinstance(value, str) and bool(_MONTH_KEY_RE.match(value))


def document_month_span(period_start: object, period_end: object, period_label: object) -> tuple[str, str] | None:
    """Return the ``(first, last)`` calendar months a document's stated period covers.

    A range (``period_start`` .. ``period_end``) covers every month it touches; a document with
    only an end date covers that month; one with neither falls back to a ``YYYY-MM`` label.
    """
    end = str(period_end or "")[:7]
    if is_month_key(end):
        start = str(period_start or "")[:7]
        if not is_month_key(start) or start > end:
            start = end
        return start, end
    label = str(period_label or "")[:7]
    if is_month_key(label):
        return label, label
    return None


def iter_month_keys(first: str, last: str) -> Iterator[str]:
    """Yield ``YYYY-MM`` keys from ``first`` to ``last`` inclusive."""
    y, m = int(first[:4]), int(first[5:7])
    while f"{y:04d}-{m:02d}" <= last:
        yield f"{y:04d}-{m:02d}"
        m += 1
        if m > 12:
            y, m = y + 1, 1


# SQL twin of ``document_month_span`` overlap: the document's months include the ``?`` month (3 params).
_COVERS_MONTH_SQL = (
    "((COALESCE(d.period_end, '') != ''"
    " AND substr(d.period_end, 1, 7) >= ?"
    " AND (CASE WHEN COALESCE(d.period_start, '') != '' AND substr(d.period_start, 1, 7) <= substr(d.period_end, 1, 7)"
    " THEN substr(d.period_start, 1, 7) ELSE substr(d.period_end, 1, 7) END) <= ?)"
    " OR (COALESCE(d.period_end, '') = '' AND substr(COALESCE(d.period_label, ''), 1, 7) = ?))"
)


def _new_document_id() -> str:
    return f"doc_{uuid.uuid4().hex[:24]}"


def _migrate_v4_to_v5(conn: sqlite3.Connection) -> None:
    """Upgrade a v4 SQLite schema to v5 inside an active transaction."""
    # Ensure additive v4 columns exist on older v4 DBs before rebuilding/indexing.
    acct_cols = {r["name"] for r in conn.execute("PRAGMA table_info(accounts)").fetchall()}
    if "owner_person" not in acct_cols:
        conn.execute("ALTER TABLE accounts ADD COLUMN owner_person TEXT NOT NULL DEFAULT ''")
    if "opened_on" not in acct_cols:
        conn.execute("ALTER TABLE accounts ADD COLUMN opened_on TEXT")
    bnd_cols = {r["name"] for r in conn.execute("PRAGMA table_info(document_bindings)").fetchall()}
    if "superseded_by" not in bnd_cols:
        conn.execute("ALTER TABLE document_bindings ADD COLUMN superseded_by TEXT")

    # 1. Rebuild `accounts` without the hardcoded `CHECK(account_class IN (...))` constraint.
    conn.execute("DROP TABLE IF EXISTS accounts_v5_new")
    conn.execute(
        """
        CREATE TABLE accounts_v5_new (
            account_id TEXT PRIMARY KEY,
            ledger_id TEXT NOT NULL DEFAULT 'financial' REFERENCES ledgers(ledger_id),
            institution TEXT NOT NULL,
            display_name TEXT NOT NULL,
            account_class TEXT NOT NULL DEFAULT 'other',
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'closed')),
            opened_on TEXT,
            closed_on TEXT,
            owner_scope TEXT NOT NULL CHECK(owner_scope IN ('ledger', 'private', 'restricted')),
            owner_person TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            channel TEXT NOT NULL,
            secondary_channel TEXT,
            acquisition_cadence TEXT NOT NULL DEFAULT 'monthly',
            close_cadence TEXT NOT NULL DEFAULT 'monthly',
            lag_months INTEGER NOT NULL DEFAULT 0,
            between_statements TEXT NOT NULL DEFAULT 'carry' CHECK(between_statements IN ('carry', 'require')),
            consumers_json TEXT NOT NULL DEFAULT '[]',
            currency TEXT NOT NULL DEFAULT '',
            provider TEXT NOT NULL DEFAULT '',
            fetch_profile_json TEXT NOT NULL DEFAULT '{}',
            last_synced_at TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO accounts_v5_new (
            account_id, ledger_id, institution, display_name, account_class, status, opened_on, closed_on,
            owner_scope, owner_person, created_by, channel, secondary_channel, acquisition_cadence, close_cadence,
            lag_months, between_statements, consumers_json, currency, provider, fetch_profile_json,
            last_synced_at, updated_at
        )
        SELECT
            account_id, ledger_id, institution, display_name, account_class, status, opened_on, closed_on,
            owner_scope, owner_person, created_by, channel, secondary_channel, acquisition_cadence, close_cadence,
            lag_months, between_statements, consumers_json, currency, provider, fetch_profile_json,
            last_synced_at, updated_at
        FROM accounts
        """
    )
    conn.execute("DROP TABLE accounts")
    conn.execute("ALTER TABLE accounts_v5_new RENAME TO accounts")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_accounts_ledger ON accounts(ledger_id, owner_scope)")

    # 2. Rename legacy extraction job kind and parse status.
    conn.execute("UPDATE jobs SET kind = 'extract' WHERE kind = 'whx1'")
    conn.execute("UPDATE documents SET parse_status = 'queued' WHERE parse_status = 'queued_whx1'")

    # 3. Drop dead `pending_captures` and fleet `close_hints` tables.
    conn.execute("DROP TABLE IF EXISTS pending_captures")
    conn.execute("DROP TABLE IF EXISTS close_hints")

    # 4. Deactivate any duplicate active bindings in the same active slot before creating unique partial indexes.
    dup_priv = conn.execute(
        """
        SELECT ledger_id, account_id, source_sha256, owner_scope, uploaded_by
        FROM document_bindings
        WHERE is_active = 1 AND owner_scope = 'private'
        GROUP BY ledger_id, account_id, source_sha256, owner_scope, uploaded_by
        HAVING COUNT(*) > 1
        """
    ).fetchall()
    for g in dup_priv:
        rows = conn.execute(
            """
            SELECT binding_id FROM document_bindings
            WHERE is_active = 1 AND owner_scope = 'private'
              AND ledger_id = ? AND account_id = ? AND source_sha256 = ? AND uploaded_by = ?
            ORDER BY updated_at DESC, rowid DESC
            """,
            (g["ledger_id"], g["account_id"], g["source_sha256"], g["uploaded_by"]),
        ).fetchall()
        for extra in rows[1:]:
            conn.execute("UPDATE document_bindings SET is_active = 0 WHERE binding_id = ?", (extra["binding_id"],))

    dup_canon = conn.execute(
        """
        SELECT ledger_id, account_id, source_sha256, owner_scope
        FROM document_bindings
        WHERE is_active = 1 AND owner_scope != 'private'
        GROUP BY ledger_id, account_id, source_sha256, owner_scope
        HAVING COUNT(*) > 1
        """
    ).fetchall()
    for g in dup_canon:
        rows = conn.execute(
            """
            SELECT binding_id FROM document_bindings
            WHERE is_active = 1 AND owner_scope = ?
              AND ledger_id = ? AND account_id = ? AND source_sha256 = ?
            ORDER BY updated_at DESC, rowid DESC
            """,
            (g["owner_scope"], g["ledger_id"], g["account_id"], g["source_sha256"]),
        ).fetchall()
        for extra in rows[1:]:
            conn.execute("UPDATE document_bindings SET is_active = 0 WHERE binding_id = ?", (extra["binding_id"],))

    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_active_private_slot
        ON document_bindings(ledger_id, account_id, source_sha256, owner_scope, uploaded_by)
        WHERE is_active = 1 AND owner_scope = 'private'
        """
    )
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_active_canonical_slot
        ON document_bindings(ledger_id, account_id, source_sha256, owner_scope)
        WHERE is_active = 1 AND owner_scope != 'private'
        """
    )


MIGRATIONS: dict[int, Callable[[sqlite3.Connection], None]] = {
    5: _migrate_v4_to_v5,
}


_UNSET: Any = object()


CLOSE_ELIGIBLE_ARTIFACT_FAMILIES: tuple[str, ...] = (
    "estatement",
    "credit_card_statement",
    "broker_report",
    "quarterly",
    "nav",
    "holdings",
    "transactions_csv",
    "transactions",
    "csv",
    "mt_message",
)
_CLOSE_ELIGIBLE_FAMILIES_SET: frozenset[str] = frozenset(CLOSE_ELIGIBLE_ARTIFACT_FAMILIES)
_NON_EVIDENCE_FAMILIES: frozenset[str] = frozenset({"screenshot", "note", "legal"})


def _is_valid_iso_date10(val: str) -> bool:
    if len(val) < 10:
        return False
    s = val[:10]
    if s[4] != "-" or s[7] != "-":
        return False
    try:
        date.fromisoformat(s)
    except ValueError:
        return False
    return True


_ARCHIVE_CHANNEL = "archive_import"
_ARCHIVE_ARTIFACT_FAMILY = "archive"
_ARCHIVE_PROVIDER_PREFIX = "paperpull:"
_ARCHIVE_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ARCHIVE_PROVIDER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

_ARCHIVE_ACCEPTANCES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS archive_acceptances (
    ledger_id TEXT NOT NULL REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    component_id TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    target_account_id TEXT NOT NULL DEFAULT '',
    target_owner_scope TEXT NOT NULL CHECK(target_owner_scope IN ('ledger', 'private')),
    document_id TEXT REFERENCES documents(document_id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (ledger_id, actor, delivery_id)
);
CREATE INDEX IF NOT EXISTS idx_archive_acceptances_component
    ON archive_acceptances(ledger_id, actor, source_id, record_id, component_id, source_sha256);
CREATE INDEX IF NOT EXISTS idx_archive_acceptances_doc
    ON archive_acceptances(document_id);
"""


def _validate_archive_hex64(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not _ARCHIVE_HEX64_RE.fullmatch(value):
        raise ValueError(f"Invalid {field}: expected 64-character lowercase hex.")
    return value


def _validate_archive_provider_slug(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid provider_slug: expected string.")
    cleaned = value.strip().lower()
    if not _ARCHIVE_PROVIDER_SLUG_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid provider_slug: {value!r}")
    return cleaned


def _validate_archive_owner_scope(value: Any, *, account_id: str | None) -> OwnerScope:
    if not isinstance(value, str):
        raise ValueError("Invalid owner_scope: expected string.")
    cleaned = value.strip().lower()
    if cleaned == "restricted":
        raise PermissionError("Human actor cannot write owner_scope='restricted'.")
    if cleaned not in ("ledger", "private"):
        raise ValueError(f"Invalid owner_scope: {value!r}")
    if account_id is None and cleaned != "private":
        raise PermissionError("Unmapped archive review requires owner_scope='private'.")
    return cleaned  # type: ignore[return-value]


def _archive_triage_account_id(ledger_id: str, source_id: str, actor: str) -> str:
    return f"unmapped:archive:{ledger_id}:{source_id}:{actor}"


def _archive_safe_filename(component_id: str, sha256: str) -> str:
    return f"archive_{component_id[:16]}_{sha256[:12]}.pdf"


def _reattach_archive_acceptances_conn(
    conn: sqlite3.Connection,
    *,
    old_document_id: str,
    new_document_id: str,
) -> int:
    if not old_document_id or not new_document_id or old_document_id == new_document_id:
        return 0
    changed = conn.execute(
        "UPDATE archive_acceptances SET document_id = ? WHERE document_id = ?",
        (new_document_id, old_document_id),
    ).rowcount
    changed += archive_v2_store.reattach_archive_v2_acceptances_conn(
        conn,
        old_document_id=old_document_id,
        new_document_id=new_document_id,
    )
    return changed


def _archive_doc_suppression_state_conn(conn: sqlite3.Connection, document_id: str | None) -> str:
    if not document_id:
        return "suppressed"
    active = conn.execute(
        "SELECT 1 FROM document_bindings WHERE document_id = ? AND is_active = 1 LIMIT 1",
        (document_id,),
    ).fetchone()
    if active is not None:
        return "live"
    superseded = conn.execute(
        """
        SELECT 1 FROM document_bindings
        WHERE document_id = ? AND is_active = 0 AND superseded_by IS NOT NULL
        LIMIT 1
        """,
        (document_id,),
    ).fetchone()
    if superseded is not None:
        in_trash = conn.execute(
            "SELECT 1 FROM document_trash WHERE document_id = ? LIMIT 1",
            (document_id,),
        ).fetchone()
        if in_trash is None:
            return "live"
    return "suppressed"


def _validate_accept_archive_inputs(
    data: bytes,
    *,
    ledger_id: str,
    account_id: str | None,
    owner_scope: str,
    provider_slug: str,
    source_id: str,
    record_id: str,
    component_id: str,
    delivery_id: str,
    sha256: str,
    restricted: bool,
) -> tuple[str, str | None, OwnerScope, str, str, str, str, str, str]:
    if not isinstance(data, bytes) or not data:
        raise ValueError("Archive payload data must be non-empty bytes.")
    if not isinstance(ledger_id, str) or not ledger_id.strip():
        raise ValueError("ledger_id must be a non-empty string.")
    lid = ledger_id.strip().lower()

    clean_account_id: str | None
    if account_id is None:
        clean_account_id = None
    else:
        if not isinstance(account_id, str) or not account_id.strip():
            raise ValueError("account_id must be a non-empty string or None.")
        clean_account_id = account_id.strip()
        if clean_account_id.lower().startswith("unmapped:"):
            raise ValueError("Unmapped archive review must pass account_id=None.")

    scope = _validate_archive_owner_scope(owner_scope, account_id=clean_account_id)
    clean_slug = _validate_archive_provider_slug(provider_slug)
    clean_source_id = _validate_archive_hex64(source_id, field="source_id")
    clean_record_id = _validate_archive_hex64(record_id, field="record_id")
    clean_component_id = _validate_archive_hex64(component_id, field="component_id")
    clean_delivery_id = _validate_archive_hex64(delivery_id, field="delivery_id")
    clean_sha256 = _validate_archive_hex64(sha256, field="sha256")
    if not isinstance(restricted, bool):
        raise ValueError("restricted must be a bool.")

    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != clean_sha256:
        raise ValueError("Archive sha256 does not match data digest.")

    return (
        lid,
        clean_account_id,
        scope,
        clean_slug,
        clean_source_id,
        clean_record_id,
        clean_component_id,
        clean_delivery_id,
        clean_sha256,
    )


class LibraryStore:
    """Thread-safe SQLite WAL + CAS store (v2) with binding-based per-person and per-ledger isolation."""

    def __init__(
        self,
        data_dir: Path | str,
        *,
        external_extractor_configured: bool | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "library.db"
        self.cas = ContentAddressedStore(self.data_dir / "cas")
        self._catalog_export_lock = threading.Lock()
        self._local = threading.local()
        self.external_extractor_configured = (
            bool(external_extractor_configured)
            if external_extractor_configured is not None
            else bool(os.environ.get("AL_EXTRACTION_URL", "").strip())
        )
        self._init_db()

    def _connect(self, *, autocommit: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=30.0,
            isolation_level=None if autocommit else "",
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        # A committed row must be on disk before the file it stopped referring to is unlinked.
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        active = getattr(self._local, "snapshot_conn", None)
        if active is not None:
            yield active
            return
        with closing(self._connect()) as conn:
            yield conn

    @contextmanager
    def _read_snapshot(self) -> Iterator[sqlite3.Connection]:
        active = getattr(self._local, "snapshot_conn", None)
        if active is not None:
            yield active
            return
        with closing(self._connect(autocommit=True)) as conn:
            conn.execute("BEGIN DEFERRED")
            try:
                yield conn
            finally:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")

    @contextmanager
    def read_snapshot(self) -> Iterator[sqlite3.Connection]:
        """Share a single deferred SQLite read snapshot across nested store reads on this thread."""
        active = getattr(self._local, "snapshot_conn", None)
        if active is not None:
            yield active
            return
        with self._read_snapshot() as conn:
            self._local.snapshot_conn = conn
            try:
                yield conn
            finally:
                self._local.snapshot_conn = None

    def _assert_ledger_access_conn(
        self,
        conn: sqlite3.Connection,
        ledger_id: str,
        person: str,
        viewer_groups: Iterable[str] | None = None,
        *,
        require_ledger_groups: bool = False,
        min_role: str = "viewer",
    ) -> dict[str, Any]:
        lrow = self._get_ledger_row(conn, ledger_id)
        group_set = {g.strip() for g in viewer_groups if g and g.strip()} if viewer_groups is not None else None
        return self._evaluate_ledger_access_conn(
            conn,
            lrow,
            person,
            group_set,
            require_groups=require_ledger_groups,
            min_role=min_role,
        )

    def assert_ledger_access_in_snapshot(
        self,
        person: str,
        ledger_id: str,
        viewer_groups: Iterable[str] | None = None,
        *,
        require_groups: bool = False,
        min_role: str = "viewer",
    ) -> dict[str, Any]:
        """Validate ledger access inside the active (or new) read snapshot."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self.read_snapshot() as conn:
            return self._assert_ledger_access_conn(
                conn,
                lid,
                who,
                viewer_groups,
                require_ledger_groups=require_groups,
                min_role=min_role,
            )

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect(autocommit=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    @contextmanager
    def _tx_or_conn(self, conn: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
        if conn is not None:
            yield conn
            return
        with self._tx() as tx_conn:
            yield tx_conn

    @contextmanager
    def atomic_write(
        self,
        *,
        actor: str | None = None,
        ledger_id: str | None = None,
        authorize_background_actor: bool = False,
        min_role: str = "editor",
    ) -> Iterator[sqlite3.Connection]:
        """Run multiple store writes in a single BEGIN IMMEDIATE transaction with one authorization check."""
        with self._tx() as conn:
            if authorize_background_actor and actor is not None and ledger_id is not None:
                clean_actor, is_system = _normalize_ingest_actor(actor)
                if not is_system:
                    try:
                        self._authorize_background_commit_conn(
                            conn,
                            clean_actor,
                            ledger_id.strip().lower(),
                            min_role=min_role,
                        )
                    except (PermissionError, KeyError, ValueError) as exc:
                        raise PermissionError(f"forbidden_ledger: {exc}") from exc
            yield conn

    def _init_db(self) -> None:
        with closing(self._connect(autocommit=True)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            has_meta = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta'"
            ).fetchone()
            cur_ver: int | None = None
            if has_meta is not None:
                ver_row = conn.execute(
                    "SELECT value FROM schema_meta WHERE key = 'schema_version'"
                ).fetchone()
                if ver_row is not None:
                    cur_ver = int(ver_row["value"])

            if cur_ver is not None:
                if cur_ver > SCHEMA_VERSION:
                    raise RuntimeError(
                        f"Database at {self.db_path} has schema v{cur_ver}, which is newer than "
                        f"supported schema v{SCHEMA_VERSION}; refusing to open."
                    )
                if cur_ver < 4:
                    raise RuntimeError(
                        f"Legacy v{cur_ver} schema detected at {self.db_path}; "
                        f"schema v4 or v{SCHEMA_VERSION} is required (build a fresh staged DB)."
                    )
                if cur_ver < SCHEMA_VERSION:
                    conn.execute("PRAGMA foreign_keys=OFF")
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            for target_ver in range(cur_ver + 1, SCHEMA_VERSION + 1):
                                migrate_fn = MIGRATIONS.get(target_ver)
                                if migrate_fn is None:
                                    raise RuntimeError(f"Missing migration step to schema v{target_ver}.")
                                migrate_fn(conn)
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
                                    (str(target_ver),),
                                )
                            fk_issues = conn.execute("PRAGMA foreign_key_check").fetchall()
                            if fk_issues:
                                raise RuntimeError(f"Foreign key check failed after migration: {fk_issues[:5]!r}")
                            conn.execute("COMMIT")
                        except BaseException:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                    finally:
                        conn.execute("PRAGMA foreign_keys=ON")
            else:
                conn.executescript(_SCHEMA_SQL)
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )

            workspace_access.remove_v480_objects(conn)
            conn.executescript(_ADDITIVE_SCHEMA_SQL)
            conn.executescript(workspace_access.SCHEMA_SQL)
            conn.executescript(change_log.SCHEMA_SQL)
            conn.executescript(_ARCHIVE_ACCEPTANCES_SCHEMA_SQL)
            conn.executescript(archive_v2_store.ARCHIVE_V2_SCHEMA_SQL)
            self._ensure_subaccount_coverage_columns(conn)
            self._ensure_document_reading_column(conn)
            self._ensure_multiuser_columns(conn)
            self._seed_subaccounts_from_legs_once(conn)
            self._scrub_event_account_counts(conn)
            self._backfill_capture_event_accounts(conn)

            now = utc_now_iso()
            conn.execute(
                """
                INSERT OR IGNORE INTO ledgers (
                    ledger_id, display_name, allowed_scopes_json, required_group, consumers_json, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'active', ?)
                """,
                (
                    DEFAULT_LEDGER_ID,
                    "Financial",
                    json.dumps(["ledger", "private", "restricted"]),
                    default_financial_ledger_group(),
                    json.dumps(default_consumers()),
                    now,
                ),
            )

    @staticmethod
    def _binding_scope_sql(alias: str = "b") -> str:
        # `restricted` is NEVER visible to human WebUI/MCP callers.
        return (
            f"({alias}.owner_scope = 'ledger' "
            f"OR ({alias}.owner_scope = 'private' AND {alias}.uploaded_by = ?))"
        )

    @classmethod
    def _visible_archive_container_sql(cls, d: str = "d", b: str = "b") -> str:
        """True for a ZIP whose unpacked files the caller can see in the same account (binds one person ``?``).

        Those files stand in for the archive in lists, counts and search; an archive that failed to
        unpack, or whose files were moved, trashed or hidden from the caller, stays visible on its own.
        """
        return (
            f"({_zip_document_sql(d)} AND EXISTS ("
            " SELECT 1 FROM documents zc"
            " JOIN document_bindings zb ON zb.document_id = zc.document_id AND zb.is_active = 1"
            f" WHERE zc.parent_document_id = {d}.document_id"
            f" AND zb.ledger_id = {b}.ledger_id AND zb.account_id = {b}.account_id"
            f" AND {cls._binding_scope_sql('zb')}))"
        )

    @staticmethod
    def _acct_scope_sql(alias: str = "a") -> str:
        return (
            f"({alias}.owner_scope = 'ledger' "
            f"OR ({alias}.owner_scope = 'private' AND CASE WHEN {alias}.owner_person != '' THEN {alias}.owner_person ELSE {alias}.created_by END = ?))"
        )

    def upsert_user(
        self,
        person_id: str,
        *,
        sub: str = "",
        issuer: str = "",
        display_name: str = "",
    ) -> None:
        who = _normalize_person(person_id)
        now = utc_now_iso()
        clean_sub = (sub or "").strip()
        clean_issuer = (issuer or "").strip()
        clean_name = (display_name or "").strip()
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                VALUES (?, ?, ?, ?, 'active', '', ?)
                ON CONFLICT(person_id) DO UPDATE SET
                    sub = CASE WHEN excluded.sub != '' AND users.sub = '' THEN excluded.sub ELSE users.sub END,
                    issuer = CASE WHEN excluded.issuer != '' AND users.issuer = '' THEN excluded.issuer ELSE users.issuer END,
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE users.display_name END,
                    last_seen_at = excluded.last_seen_at
                """,
                (who, clean_sub, clean_issuer, clean_name, now),
            )

    def get_user(self, person_id: str) -> dict[str, Any] | None:
        who = _normalize_person(person_id)
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at "
                "FROM users WHERE person_id = ?",
                (who,),
            ).fetchone()
            if row is None:
                return None
            return dict(row)

    def set_user_status(self, person_id: str, status: str) -> bool:
        who = _normalize_person(person_id)
        clean_status = (status or "").strip().lower()
        if clean_status not in ("active", "suspended"):
            raise ValueError(f"Invalid user status: {status!r}")
        now = utc_now_iso()
        with self._tx() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                VALUES (?, '', '', '', ?, '', ?)
                ON CONFLICT(person_id) DO UPDATE SET
                    status = excluded.status,
                    last_seen_at = excluded.last_seen_at
                """,
                (who, clean_status, now),
            )
            return cur.rowcount > 0

    def resolve_identity(
        self,
        *,
        issuer: str = "",
        sub: str = "",
        claimed_person_id: str = "",
        display_name: str = "",
        allowed_persons: frozenset[str] | None = None,
        enroll: bool = True,
    ) -> dict[str, Any] | None:
        """Resolve an authenticated caller to a canonical `users` record.

        Precedence:
        1. Exact immutable ``(issuer, sub)`` binding (falling back to bare ``sub`` for rows
           recorded before ``issuer`` existed, upgrading ``issuer`` in place).
        2. Validated ``claimed_person_id`` when no conflicting ``(issuer, sub)`` is bound on
           that person row (preserves legacy person slugs like ``alice`` / ``bob`` on upgrade).
        3. Deterministic opaque slug ``u_<sha256(issuer\\nsub)[:16]>`` for invited OIDC users
           that carry only ``sub`` and no ``person_id`` claim.

        Returns ``None`` (fail closed) if suspended, conflicting, or disallowed by ``allowed_persons``.
        """
        clean_issuer = (issuer or "").strip().rstrip("/")
        clean_sub = (sub or "").strip()
        clean_claimed = (claimed_person_id or "").strip().lower()
        if clean_claimed:
            if (
                clean_claimed in _RESERVED_PERSONS
                or clean_claimed.startswith("collector:")
                or not re.fullmatch(r"^[a-z0-9][a-z0-9._-]{0,63}$", clean_claimed)
            ):
                clean_claimed = ""
        clean_name = (display_name or "").strip()
        now = utc_now_iso()

        # When neither sub nor claimed_person_id is present, fail closed.
        if not clean_sub and not clean_claimed:
            return None

        # Read-only fast path: skip taking SQLite's BEGIN IMMEDIATE write lock on every
        # authenticated request when the active user row already matches and last_seen_at is fresh.
        if clean_sub and clean_issuer:
            with self._read_conn() as rconn:
                fast_row = rconn.execute(
                    "SELECT * FROM users WHERE issuer = ? AND sub = ?",
                    (clean_issuer, clean_sub),
                ).fetchone()
            if fast_row is not None:
                person = str(fast_row["person_id"])
                if str(fast_row["status"] or "active").lower() != "active":
                    return None
                if allowed_persons is not None and person not in allowed_persons:
                    return None
                name_unchanged = (not clean_name) or (clean_name == str(fast_row["display_name"] or ""))
                if name_unchanged and _iso_age_seconds(str(fast_row["last_seen_at"] or ""), now) < _LAST_SEEN_THROTTLE_SECONDS:
                    return {
                        "person_id": person,
                        "sub": clean_sub,
                        "issuer": clean_issuer,
                        "name": clean_name or str(fast_row["display_name"] or "") or person,
                        "default_ledger_id": str(fast_row["default_ledger_id"] or ""),
                    }

        with self._tx() as conn:
            row: sqlite3.Row | None = None
            if clean_sub:
                if clean_issuer:
                    row = conn.execute(
                        "SELECT * FROM users WHERE issuer = ? AND sub = ?",
                        (clean_issuer, clean_sub),
                    ).fetchone()
                if row is None:
                    # Upgrade legacy row that stored sub without issuer.
                    row = conn.execute(
                        "SELECT * FROM users WHERE sub = ? AND (issuer = '' OR ? = '')",
                        (clean_sub, clean_issuer),
                    ).fetchone()
                    if row is not None and clean_issuer and not row["issuer"]:
                        conn.execute(
                            "UPDATE users SET issuer = ?, last_seen_at = ? WHERE person_id = ?",
                            (clean_issuer, now, row["person_id"]),
                        )

            if row is not None:
                person = str(row["person_id"])
                if str(row["status"] or "active").lower() != "active":
                    return None
                if allowed_persons is not None and person not in allowed_persons:
                    return None
                if clean_name and clean_name != str(row["display_name"] or ""):
                    conn.execute(
                        "UPDATE users SET display_name = ?, last_seen_at = ? WHERE person_id = ?",
                        (clean_name, now, person),
                    )
                else:
                    conn.execute("UPDATE users SET last_seen_at = ? WHERE person_id = ?", (now, person))
                return {
                    "person_id": person,
                    "sub": clean_sub or str(row["sub"] or ""),
                    "issuer": clean_issuer or str(row["issuer"] or ""),
                    "name": clean_name or str(row["display_name"] or "") or person,
                    "default_ledger_id": str(row["default_ledger_id"] or ""),
                }

            # No existing (issuer, sub) row: resolve via claimed_person_id or derive opaque slug.
            if clean_claimed:
                existing = conn.execute(
                    "SELECT * FROM users WHERE person_id = ?",
                    (clean_claimed,),
                ).fetchone()
                if existing is not None:
                    if str(existing["status"] or "active").lower() != "active":
                        return None
                    if allowed_persons is not None and clean_claimed not in allowed_persons:
                        return None
                    existing_sub = str(existing["sub"] or "").strip()
                    existing_iss = str(existing["issuer"] or "").strip().rstrip("/")
                    if clean_sub:
                        if existing_sub and existing_sub != clean_sub:
                            return None
                        if existing_sub and existing_iss and clean_issuer and existing_iss != clean_issuer:
                            return None
                        conn.execute(
                            """
                            UPDATE users
                            SET sub = CASE WHEN sub = '' THEN ? ELSE sub END,
                                issuer = CASE WHEN issuer = '' THEN ? ELSE issuer END,
                                display_name = CASE WHEN ? != '' THEN ? ELSE display_name END,
                                last_seen_at = ?
                            WHERE person_id = ?
                            """,
                            (clean_sub, clean_issuer, clean_name, clean_name, now, clean_claimed),
                        )
                    elif clean_name and clean_name != str(existing["display_name"] or ""):
                        conn.execute(
                            "UPDATE users SET display_name = ?, last_seen_at = ? WHERE person_id = ?",
                            (clean_name, now, clean_claimed),
                        )
                    return {
                        "person_id": clean_claimed,
                        "sub": clean_sub or existing_sub,
                        "issuer": clean_issuer or existing_iss,
                        "name": clean_name or str(existing["display_name"] or "") or clean_claimed,
                        "default_ledger_id": str(existing["default_ledger_id"] or ""),
                    }
                if allowed_persons is not None and clean_claimed not in allowed_persons:
                    return None
                if not enroll:
                    return {
                        "person_id": clean_claimed,
                        "sub": clean_sub,
                        "issuer": clean_issuer,
                        "name": clean_name or clean_claimed,
                        "default_ledger_id": "",
                    }
                conn.execute(
                    """
                    INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                    VALUES (?, ?, ?, ?, 'active', '', ?)
                    """,
                    (clean_claimed, clean_sub, clean_issuer, clean_name, now),
                )
                return {
                    "person_id": clean_claimed,
                    "sub": clean_sub,
                    "issuer": clean_issuer,
                    "name": clean_name or clean_claimed,
                    "default_ledger_id": "",
                }

            # Pure (issuer, sub) enrollment without a person_id claim.
            if not clean_sub:
                return None
            derived = "u_" + hashlib.sha256(f"{clean_issuer}\n{clean_sub}".encode()).hexdigest()[:16]
            if allowed_persons is not None and derived not in allowed_persons:
                return None
            if not enroll:
                return None
            existing_derived = conn.execute("SELECT * FROM users WHERE person_id = ?", (derived,)).fetchone()
            if existing_derived is not None:
                if str(existing_derived["sub"] or "") != clean_sub or (
                    existing_derived["issuer"] and clean_issuer and str(existing_derived["issuer"]) != clean_issuer
                ):
                    return None
                if str(existing_derived["status"] or "active").lower() != "active":
                    return None
                return {
                    "person_id": derived,
                    "sub": clean_sub,
                    "issuer": clean_issuer,
                    "name": clean_name or str(existing_derived["display_name"] or "") or derived,
                    "default_ledger_id": str(existing_derived["default_ledger_id"] or ""),
                }
            conn.execute(
                """
                INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                VALUES (?, ?, ?, ?, 'active', '', ?)
                """,
                (derived, clean_sub, clean_issuer, clean_name, now),
            )
            return {
                "person_id": derived,
                "sub": clean_sub,
                "issuer": clean_issuer,
                "name": clean_name or derived,
                "default_ledger_id": "",
            }

    def list_user_labels(self, *, ledger_id: str | None = None) -> dict[str, str]:
        """Return display names scoped to ``ledger_id`` (never leaking isolated tenants' names)."""
        with self._read_conn() as conn:
            if ledger_id is None:
                rows = conn.execute(
                    "SELECT person_id, display_name FROM users WHERE display_name != ''"
                ).fetchall()
                return {str(r["person_id"]): str(r["display_name"]) for r in rows}
            lid = ledger_id.strip().lower()
            lrow = conn.execute("SELECT required_group FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
            has_members = (
                conn.execute("SELECT 1 FROM ledger_members WHERE ledger_id = ? LIMIT 1", (lid,)).fetchone()
                is not None
            )
            is_acl = (lrow is not None and str(lrow["required_group"] or "") == ACL_REQUIRED_GROUP_SENTINEL) or has_members
            if is_acl:
                rows = conn.execute(
                    """
                    SELECT u.person_id, u.display_name
                    FROM users u
                    JOIN ledger_members m ON m.person_id = u.person_id
                    WHERE m.ledger_id = ? AND u.display_name != ''
                    """,
                    (lid,),
                ).fetchall()
            else:
                # Legacy group-gated ledger without explicit member rows: include users who have
                # activity in this ledger or are not auto-provisioned isolated-only tenants, so
                # household members who also join an ACL workspace stay visible while isolated
                # tenants' names never leak into household ledgers.
                rows = conn.execute(
                    """
                    SELECT u.person_id, u.display_name
                    FROM users u
                    WHERE u.display_name != ''
                      AND (
                          EXISTS (
                              SELECT 1 FROM documents d
                              WHERE d.ledger_id = ?
                                AND d.uploaded_by = u.person_id
                          )
                          OR EXISTS (
                              SELECT 1 FROM accounts a
                              WHERE a.ledger_id = ?
                                AND (a.owner_person = u.person_id OR a.created_by = u.person_id)
                          )
                          OR (
                              (u.default_ledger_id = '' OR u.default_ledger_id = ?)
                              AND NOT EXISTS (
                                  SELECT 1 FROM ledger_members m
                                  JOIN ledgers l ON l.ledger_id = m.ledger_id
                                  WHERE m.person_id = u.person_id
                                    AND m.role = 'owner'
                                    AND m.granted_by = 'system'
                                    AND l.required_group = ?
                              )
                          )
                      )
                    """,
                    (lid, lid, lid, ACL_REQUIRED_GROUP_SENTINEL),
                ).fetchall()
            return {str(r["person_id"]): str(r["display_name"]) for r in rows}

    def _get_ledger_row(self, conn: sqlite3.Connection, ledger_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM ledgers WHERE ledger_id = ?", (ledger_id,)).fetchone()
        if row is None:
            raise ValueError(f"Unknown ledger_id: {ledger_id!r}")
        return row

    def _upsert_ledger_conn(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        display_name: str = "",
        allowed_scopes: Iterable[str] = ("ledger", "private", "restricted"),
        required_group: str = "",
        consumers: Iterable[str] = (),
        status: str = "active",
        now: str | None = None,
    ) -> LedgerRecord:
        lid = ledger_id.strip().lower()
        scopes = tuple(dict.fromkeys(s.strip().lower() for s in allowed_scopes))
        invalid = [s for s in scopes if s not in VALID_OWNER_SCOPES]
        if not scopes or invalid:
            raise ValueError(f"Invalid allowed_scopes for ledger {lid!r}: {invalid!r}")
        cons = tuple(dict.fromkeys(c.strip() for c in consumers if c and c.strip()))
        ts = now or utc_now_iso()
        conn.execute(
            """
            INSERT INTO ledgers (
                ledger_id, display_name, allowed_scopes_json, required_group, consumers_json, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ledger_id) DO UPDATE SET
                display_name = excluded.display_name,
                allowed_scopes_json = excluded.allowed_scopes_json,
                required_group = excluded.required_group,
                consumers_json = excluded.consumers_json,
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (lid, display_name or lid.title(), json.dumps(list(scopes)), required_group, json.dumps(list(cons)), status, ts),
        )
        return LedgerRecord(
            ledger_id=lid,
            display_name=display_name or lid.title(),
            allowed_scopes=scopes,
            required_group=required_group,
            consumers=cons,
            status=status,
            updated_at=ts,
        )

    def upsert_ledger(
        self,
        *,
        ledger_id: str,
        display_name: str = "",
        allowed_scopes: Iterable[str] = ("ledger", "private", "restricted"),
        required_group: str = "",
        consumers: Iterable[str] = (),
        status: str = "active",
        force_reason: str | None = None,
        actor: str = "system",
    ) -> LedgerRecord:
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with (
            self._tx() as conn,
            self._guard_consumer_pins_conn(
                conn,
                ledger_ids=[lid],
                action="ledger_update",
                force_reason=force_reason,
                actor=actor,
                now=now,
            ),
        ):
            return self._upsert_ledger_conn(
                conn,
                ledger_id=ledger_id,
                display_name=display_name,
                allowed_scopes=allowed_scopes,
                required_group=required_group,
                consumers=consumers,
                status=status,
                now=now,
            )

    def sync_catalog(
        self,
        catalog: AccountsCatalog,
        *,
        force_reason: str | None = None,
        actor: str = "system",
    ) -> dict[str, int]:
        """Upsert all ledgers and accounts from a validated `AccountsCatalog`."""
        now = utc_now_iso()
        affected_ledgers = {
            ledger.ledger_id.strip().lower() for ledger in catalog.ledgers.values()
        } | {
            acct.ledger_id.strip().lower() for acct in catalog.accounts.values()
        }
        acct_ids = sorted({acct.account_id for acct in catalog.accounts.values() if acct.account_id})
        reconciled_docs = 0
        with self._tx() as conn:
            for i in range(0, len(acct_ids), _SQLITE_IN_CHUNK):
                chunk = acct_ids[i : i + _SQLITE_IN_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                for prev_row in conn.execute(
                    f"SELECT DISTINCT ledger_id FROM accounts WHERE account_id IN ({placeholders})",
                    chunk,
                ):
                    if prev_row["ledger_id"]:
                        affected_ledgers.add(str(prev_row["ledger_id"]).strip().lower())
            with self._guard_consumer_pins_conn(
                conn,
                ledger_ids=affected_ledgers,
                action="catalog_narrow",
                force_reason=force_reason,
                actor=actor,
                now=now,
            ):
                for ledger in catalog.ledgers.values():
                    self._upsert_ledger_conn(
                        conn,
                        ledger_id=ledger.ledger_id,
                        display_name=ledger.display_name,
                        allowed_scopes=ledger.allowed_scopes,
                        required_group=ledger.required_group,
                        consumers=ledger.consumers,
                        status=ledger.status,
                        now=now,
                    )
                for acct in catalog.accounts.values():
                    eff_consumers = catalog.effective_consumers(acct)
                    self._upsert_account_conn(
                        conn,
                        account_id=acct.account_id,
                        ledger_id=acct.ledger_id,
                        institution=acct.institution,
                        display_name=acct.display_name,
                        account_class=acct.account_class,
                        status=acct.status,
                        opened_on=acct.opened_on,
                        closed_on=acct.closed_on,
                        owner_scope=acct.owner_scope,
                        owner_person=acct.owner_person,
                        channel=acct.primary_channel,
                        secondary_channel=acct.secondary_channel,
                        acquisition_cadence=acct.acquisition_cadence,
                        close_cadence=acct.close_cadence,
                        lag_months=acct.lag_months,
                        between_statements=acct.between_statements,
                        consumers=eff_consumers,
                        created_by="system",
                        currency=acct.currency,
                        provider=acct.provider,
                        fetch_profile=({"options": dict(acct.fetch_options)} if acct.fetch_options else None),
                        now=now,
                    )
                for acct in catalog.accounts.values():
                    if acct.owner_scope == "restricted":
                        cur = conn.execute(
                            """
                            UPDATE documents
                            SET owner_scope = 'restricted'
                            WHERE ledger_id = ? AND account_id = ? AND owner_scope IN ('ledger', 'private')
                            """,
                            (acct.ledger_id, acct.account_id),
                        )
                        # Deactivate any active binding that would collide in the destination 'restricted' canonical slot.
                        conn.execute(
                            """
                            UPDATE document_bindings
                            SET is_active = 0, superseded_by = NULL
                            WHERE ledger_id = ? AND account_id = ? AND is_active = 1
                              AND owner_scope IN ('ledger', 'private')
                              AND EXISTS (
                                  SELECT 1 FROM document_bindings b2
                                  WHERE b2.ledger_id = document_bindings.ledger_id
                                    AND b2.account_id = document_bindings.account_id
                                    AND b2.source_sha256 = document_bindings.source_sha256
                                    AND b2.is_active = 1
                                    AND (b2.owner_scope = 'restricted' OR b2.rowid < document_bindings.rowid)
                              )
                            """,
                            (acct.ledger_id, acct.account_id),
                        )
                        conn.execute(
                            """
                            UPDATE document_bindings
                            SET owner_scope = 'restricted', allowed_consumers_json = '[]', superseded_by = NULL
                            WHERE ledger_id = ? AND account_id = ? AND owner_scope IN ('ledger', 'private')
                            """,
                            (acct.ledger_id, acct.account_id),
                        )
                        self._reconcile_narrowed_capture_events(
                            conn,
                            ledger_id=acct.ledger_id,
                            account_id=acct.account_id,
                            target_scope="restricted",
                        )
                        reconciled_docs += cur.rowcount
                        continue
                    if acct.owner_scope == "private":
                        # Narrowing an account to private narrows ledger-scoped docs/bindings/events too (never widening restricted).
                        owner_p = (acct.owner_person or "").strip().lower()
                        if owner_p:
                            cur = conn.execute(
                                """
                                UPDATE documents
                                SET owner_scope = 'private',
                                    uploaded_by = CASE WHEN uploaded_by = 'system' OR uploaded_by LIKE 'collector:%' THEN ? ELSE uploaded_by END
                                WHERE ledger_id = ? AND account_id = ? AND owner_scope = 'ledger'
                                """,
                                (owner_p, acct.ledger_id, acct.account_id),
                            )
                            conn.execute(
                                """
                                UPDATE document_bindings
                                SET is_active = 0, superseded_by = NULL
                                WHERE ledger_id = ? AND account_id = ? AND is_active = 1 AND owner_scope = 'ledger'
                                  AND EXISTS (
                                      SELECT 1 FROM document_bindings b2
                                      WHERE b2.ledger_id = document_bindings.ledger_id
                                        AND b2.account_id = document_bindings.account_id
                                        AND b2.source_sha256 = document_bindings.source_sha256
                                        AND b2.is_active = 1
                                        AND b2.owner_scope = 'private'
                                        AND b2.uploaded_by = CASE
                                            WHEN document_bindings.uploaded_by = 'system' OR document_bindings.uploaded_by LIKE 'collector:%'
                                            THEN ?
                                            ELSE document_bindings.uploaded_by
                                        END
                                  )
                                """,
                                (acct.ledger_id, acct.account_id, owner_p),
                            )
                            conn.execute(
                                """
                                UPDATE document_bindings
                                SET owner_scope = 'private', allowed_consumers_json = '[]', superseded_by = NULL,
                                    uploaded_by = CASE WHEN uploaded_by = 'system' OR uploaded_by LIKE 'collector:%' THEN ? ELSE uploaded_by END
                                WHERE ledger_id = ? AND account_id = ? AND owner_scope = 'ledger'
                                """,
                                (owner_p, acct.ledger_id, acct.account_id),
                            )
                        else:
                            cur = conn.execute(
                                """
                                UPDATE documents
                                SET owner_scope = 'private'
                                WHERE ledger_id = ? AND account_id = ? AND owner_scope = 'ledger'
                                """,
                                (acct.ledger_id, acct.account_id),
                            )
                            conn.execute(
                                """
                                UPDATE document_bindings
                                SET is_active = 0, superseded_by = NULL
                                WHERE ledger_id = ? AND account_id = ? AND is_active = 1 AND owner_scope = 'ledger'
                                  AND EXISTS (
                                      SELECT 1 FROM document_bindings b2
                                      WHERE b2.ledger_id = document_bindings.ledger_id
                                        AND b2.account_id = document_bindings.account_id
                                        AND b2.source_sha256 = document_bindings.source_sha256
                                        AND b2.is_active = 1
                                        AND b2.owner_scope = 'private'
                                        AND b2.uploaded_by = document_bindings.uploaded_by
                                  )
                                """,
                                (acct.ledger_id, acct.account_id),
                            )
                            conn.execute(
                                """
                                UPDATE document_bindings
                                SET owner_scope = 'private', allowed_consumers_json = '[]', superseded_by = NULL
                                WHERE ledger_id = ? AND account_id = ? AND owner_scope = 'ledger'
                                """,
                                (acct.ledger_id, acct.account_id),
                            )
                        self._reconcile_narrowed_capture_events(
                            conn,
                            ledger_id=acct.ledger_id,
                            account_id=acct.account_id,
                            target_scope="private",
                            owner_person=owner_p,
                        )
                        reconciled_docs += cur.rowcount
                        continue
                    cur = conn.execute(
                        """
                        UPDATE documents
                        SET owner_scope = ?
                        WHERE ledger_id = ? AND account_id = ?
                          AND owner_scope NOT IN (?, 'private', 'restricted')
                        """,
                        (acct.owner_scope, acct.ledger_id, acct.account_id, acct.owner_scope),
                    )
                    conn.execute(
                        """
                        UPDATE document_bindings
                        SET owner_scope = ?
                        WHERE ledger_id = ? AND account_id = ? AND is_active = 1
                          AND owner_scope NOT IN (?, 'private', 'restricted')
                        """,
                        (acct.owner_scope, acct.ledger_id, acct.account_id, acct.owner_scope),
                    )
                    reconciled_docs += cur.rowcount
        return {"ledgers": len(catalog.ledgers), "accounts": len(catalog.accounts), "reconciled_docs": reconciled_docs}

    @staticmethod
    def _deterministic_rule_id(ledger_id: str, account_id: str, rule_json: str) -> str:
        digest = hashlib.sha256(f"{ledger_id}|{account_id}|{rule_json}".encode()).hexdigest()[:12]
        return f"rule_{digest}"

    def seed_catalog_once(self, catalog_path: Path | str) -> bool:
        """Seed ledgers, accounts, and routing_rules once from YAML if not yet seeded."""
        p = Path(catalog_path)
        with self._read_conn() as conn:
            seeded = conn.execute(
                "SELECT value FROM schema_meta WHERE key = 'catalog_seeded_v23'"
            ).fetchone()
            if seeded is not None:
                return False
        if not p.is_file():
            return False
        from accounts_library.catalog import load_catalog

        cat = load_catalog(p)
        self.sync_catalog(cat)
        now = utc_now_iso()
        with self._tx() as conn:
            for acct in cat.accounts.values():
                for rule in acct.routing_rules:
                    rule_json = json.dumps(rule.model_dump(exclude_none=True), sort_keys=True)
                    rule_id = self._deterministic_rule_id(acct.ledger_id, acct.account_id, rule_json)
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO routing_rules (
                            rule_id, ledger_id, account_id, rule_json, created_by, created_at
                        ) VALUES (?, ?, ?, ?, 'system', ?)
                        """,
                        (rule_id, acct.ledger_id, acct.account_id, rule_json, now),
                    )
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('catalog_seeded_v23', '1')"
            )
        return True

    def build_live_catalog(self) -> AccountsCatalog:
        """Build a live `AccountsCatalog` from SQLite ledgers, non-unmapped accounts, and routing_rules."""
        from accounts_library.catalog import AccountsCatalog, AccountSpec, LedgerSpec, RoutingRule

        with self._read_conn() as conn:
            ledger_rows = conn.execute("SELECT * FROM ledgers ORDER BY ledger_id").fetchall()
            acct_rows = conn.execute(
                "SELECT * FROM accounts WHERE account_id NOT LIKE 'unmapped:%' ORDER BY ledger_id, account_id"
            ).fetchall()
            rule_rows = conn.execute(
                "SELECT rule_id, ledger_id, account_id, rule_json FROM routing_rules ORDER BY created_at ASC, rule_id ASC"
            ).fetchall()

        rules_by_acct: dict[str, list[RoutingRule]] = {}
        for rr in rule_rows:
            try:
                raw_rule = json.loads(rr["rule_json"])
                parsed_rule = RoutingRule(**raw_rule)
            except Exception:
                continue
            rules_by_acct.setdefault(str(rr["account_id"]), []).append(parsed_rule)

        ledgers: dict[str, LedgerSpec] = {}
        for lr in ledger_rows:
            try:
                allowed_scopes = json.loads(lr["allowed_scopes_json"] or '["ledger","private"]')
            except ValueError:
                allowed_scopes = ["ledger", "private"]
            try:
                consumers = json.loads(lr["consumers_json"] or "[]")
            except ValueError:
                consumers = []
            spec = LedgerSpec(
                ledger_id=str(lr["ledger_id"]),
                display_name=str(lr["display_name"] or ""),
                allowed_scopes=allowed_scopes or ["ledger", "private"],
                required_group=str(lr["required_group"] or ""),
                consumers=consumers,
                status=str(lr["status"] or "active"),
            )
            ledgers[spec.ledger_id] = spec

        accounts: dict[str, AccountSpec] = {}
        for ar in acct_rows:
            if str(ar["owner_scope"]) not in ACCOUNT_OWNER_SCOPES:
                continue
            lid = str(ar["ledger_id"])
            if lid not in ledgers:
                continue
            try:
                consumers = json.loads(ar["consumers_json"] or "[]")
            except ValueError:
                consumers = []
            ledger_consumers = set(ledgers[lid].consumers)
            filtered_consumers = [c for c in consumers if c in ledger_consumers]
            acct_id = str(ar["account_id"])
            owner_person = str(ar["owner_person"] or ar["created_by"] or "").strip().lower() or None
            if owner_person in _RESERVED_PERSONS:
                owner_person = None
            try:
                acct_spec = AccountSpec(
                    account_id=acct_id,
                    ledger_id=lid,
                    institution=str(ar["institution"] or acct_id),
                    display_name=str(ar["display_name"] or acct_id),
                    account_class=str(ar["account_class"] or "other"),
                    status=str(ar["status"] or "active"),
                    opened_on=ar["opened_on"],
                    closed_on=ar["closed_on"],
                    owner_scope=str(ar["owner_scope"]),
                    owner_person=owner_person if str(ar["owner_scope"]) == "private" else None,
                    primary_channel=str(ar["channel"] or "vnc"),
                    secondary_channel=ar["secondary_channel"],
                    acquisition_cadence=str(ar["acquisition_cadence"] or "monthly"),
                    close_cadence=str(ar["close_cadence"] or "monthly"),
                    lag_months=int(ar["lag_months"] or 0),
                    between_statements=str(ar["between_statements"] or "carry"),
                    currency=str(ar["currency"] or ""),
                    provider=str(ar["provider"] or ""),
                    fetch_options=extract_fetch_options(ar["fetch_profile_json"]),
                    consumers=filtered_consumers,
                    routing_rules=rules_by_acct.get(acct_id, []),
                )
            except Exception:
                continue
            accounts[acct_spec.account_id] = acct_spec

        return AccountsCatalog(version=1, ledgers=ledgers, accounts=accounts)

    def export_catalog_yaml(
        self,
        target_path: Path | str | None = None,
    ) -> Path:
        """Atomically write `# AUTO-GENERATED FROM library.db\\n` + lossless live catalog YAML to `target_path`."""
        with self._catalog_export_lock:
            return self._export_catalog_yaml_unlocked(target_path=target_path)

    def _export_catalog_yaml_unlocked(
        self,
        target_path: Path | str | None = None,
    ) -> Path:
        dest = Path(target_path) if target_path is not None else (self.data_dir / "accounts-index.yaml")
        dest.parent.mkdir(parents=True, exist_ok=True)
        cat = self.build_live_catalog()
        payload: dict[str, Any] = {
            "version": cat.version,
            "ledgers": {
                lid: {
                    "display_name": lspec.display_name,
                    "allowed_scopes": list(lspec.allowed_scopes),
                    "required_group": lspec.required_group,
                    "consumers": list(lspec.consumers),
                    "status": lspec.status,
                }
                for lid, lspec in sorted(cat.ledgers.items())
            },
            "accounts": [],
        }
        for acct in sorted(cat.accounts.values(), key=lambda a: (a.ledger_id, a.account_id)):
            exported_rules: list[dict[str, Any]] = [
                r.model_dump(exclude_none=True) for r in acct.routing_rules
            ]
            entry: dict[str, Any] = {
                "account_id": acct.account_id,
                "ledger_id": acct.ledger_id,
                "institution": acct.institution,
                "display_name": acct.display_name,
                "account_class": acct.account_class,
                "status": acct.status,
                "owner_scope": acct.owner_scope,
                "primary_channel": acct.primary_channel,
                "acquisition_cadence": acct.acquisition_cadence,
                "close_cadence": acct.close_cadence,
                "lag_months": acct.lag_months,
                "between_statements": acct.between_statements,
                "currency": acct.currency,
                "provider": acct.provider,
                "consumers": list(acct.consumers),
                "routing_rules": exported_rules,
            }
            if acct.opened_on:
                entry["opened_on"] = acct.opened_on
            if acct.closed_on:
                entry["closed_on"] = acct.closed_on
            if acct.owner_person:
                entry["owner_person"] = acct.owner_person
            if acct.secondary_channel:
                entry["secondary_channel"] = acct.secondary_channel
            if acct.fetch_options:
                entry["fetch_options"] = dict(acct.fetch_options)
            payload["accounts"].append(entry)

        rendered = "# AUTO-GENERATED FROM library.db\n" + yaml.safe_dump(
            payload, sort_keys=False, allow_unicode=True
        )
        fd, tmp_name = tempfile.mkstemp(prefix=".accounts-index-", suffix=".yaml.tmp", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(rendered)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
        return dest

    def import_catalog_yaml(self, source_path: Path | str, *, actor: str = "system") -> dict[str, int]:
        """Load YAML catalog, upsert ledgers/accounts/rules, and atomically mirror to `data_dir/accounts-index.yaml`."""
        from accounts_library.catalog import load_catalog

        cat = load_catalog(source_path)
        sync_res = self.sync_catalog(cat)
        now = utc_now_iso()
        clean_actor = (actor or "system").strip().lower() or "system"
        rules_count = 0
        with self._tx() as conn:
            for acct in cat.accounts.values():
                conn.execute(
                    "DELETE FROM routing_rules WHERE ledger_id = ? AND account_id = ?",
                    (acct.ledger_id, acct.account_id),
                )
                for rule in acct.routing_rules:
                    rule_json = json.dumps(rule.model_dump(exclude_none=True), sort_keys=True)
                    rule_id = self._deterministic_rule_id(acct.ledger_id, acct.account_id, rule_json)
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO routing_rules (
                            rule_id, ledger_id, account_id, rule_json, created_by, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (rule_id, acct.ledger_id, acct.account_id, rule_json, clean_actor, now),
                    )
                    rules_count += 1
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('catalog_seeded_v23', '1')"
            )
        self.export_catalog_yaml(self.data_dir / "accounts-index.yaml")
        return {
            "ledgers": sync_res["ledgers"],
            "accounts": sync_res["accounts"],
            "rules": rules_count,
        }

    def get_account_row(self, account_id: str, *, ledger_id: str | None = None) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            if ledger_id is not None:
                row = conn.execute(
                    "SELECT * FROM accounts WHERE account_id = ? AND ledger_id = ?",
                    (account_id.strip(), ledger_id.strip().lower()),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM accounts WHERE account_id = ?",
                    (account_id.strip(),),
                ).fetchone()
            return dict(row) if row is not None else None

    def list_routing_rules(
        self,
        *,
        account_id: str | None = None,
        ledger_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if ledger_id is not None:
            clauses.append("ledger_id = ?")
            params.append(ledger_id.strip().lower())
        if account_id is not None:
            clauses.append("account_id = ?")
            params.append(account_id.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._read_conn() as conn:
            rows = conn.execute(
                f"SELECT rule_id, ledger_id, account_id, rule_json, created_by, created_at "
                f"FROM routing_rules {where_sql} ORDER BY created_at ASC, rule_id ASC",
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                parsed = json.loads(r["rule_json"])
            except ValueError:
                parsed = {}
            out.append(
                {
                    "rule_id": r["rule_id"],
                    "ledger_id": r["ledger_id"],
                    "account_id": r["account_id"],
                    "rule": parsed,
                    "created_by": r["created_by"],
                    "created_at": r["created_at"],
                }
            )
        return out

    def check_routing_rule_conflict(
        self,
        account_id: str,
        rule: RoutingRule | dict[str, Any],
        *,
        ledger_id: str | None = None,
    ) -> dict[str, str] | None:
        """Read-only cross-account routing-rule conflict check (returns conflict dict or None)."""
        from accounts_library.catalog import RoutingRule as _RoutingRule
        from accounts_library.catalog import rules_conflict, validate_new_archive_routing_rule

        parsed_rule = rule if isinstance(rule, _RoutingRule) else _RoutingRule(**rule)
        validate_new_archive_routing_rule(parsed_rule)
        acct_id = account_id.strip()
        if acct_id.lower().startswith("unmapped:"):
            raise ValueError(f"Cannot attach routing rules to quarantine account: {acct_id!r}")
        with self._read_conn() as conn:
            acct_row = conn.execute(
                "SELECT ledger_id, owner_scope, owner_person, created_by, provider FROM accounts WHERE account_id = ?",
                (acct_id,),
            ).fetchone()
            if acct_row is None:
                raise ValueError(f"Target account not found: {acct_id!r}")
            eff_ledger = str(acct_row["ledger_id"])
            target_scope = str(acct_row["owner_scope"])
            target_owner = str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
            target_provider = str(acct_row["provider"] or "").strip().lower()
            if ledger_id is not None and eff_ledger != ledger_id.strip().lower():
                raise PermissionError(
                    f"Account {acct_id!r} does not belong to ledger {ledger_id.strip().lower()!r}."
                )
            other_rows = conn.execute(
                """
                SELECT r.rule_id, r.account_id, r.rule_json,
                       a.owner_scope AS acct_scope, a.owner_person AS acct_owner_person,
                       a.created_by AS acct_created_by, a.provider AS acct_provider
                FROM routing_rules r
                JOIN accounts a ON a.account_id = r.account_id
                WHERE r.ledger_id = ? AND r.account_id != ?
                """,
                (eff_ledger, acct_id),
            ).fetchall()
            for other in other_rows:
                other_scope = str(other["acct_scope"] or "")
                other_owner = str(other["acct_owner_person"] or other["acct_created_by"] or "").strip().lower()
                other_provider = str(other["acct_provider"] or "").strip().lower()
                if target_scope == "private" and other_scope == "private" and target_owner and other_owner and target_owner != other_owner:
                    continue
                try:
                    other_rule = _RoutingRule(**json.loads(other["rule_json"]))
                except Exception:
                    continue
                if rules_conflict(
                    parsed_rule,
                    other_rule,
                    account_provider_a=target_provider,
                    account_provider_b=other_provider,
                ):
                    return {
                        "conflicting_account_id": str(other["account_id"]),
                        "conflicting_rule_id": str(other["rule_id"]),
                        "detail": f"Routing rule overlaps existing rule {other['rule_id']} on account {other['account_id']!r}.",
                    }
        return None

    def add_routing_rule(
        self,
        account_id: str,
        rule: RoutingRule | dict[str, Any],
        *,
        created_by: str = "system",
        ledger_id: str | None = None,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Validate, check cross-account conflicts in the same ledger, insert rule, and mirror YAML."""
        from accounts_library.catalog import RoutingRule as _RoutingRule
        from accounts_library.catalog import rules_conflict, validate_new_archive_routing_rule

        parsed_rule = rule if isinstance(rule, _RoutingRule) else _RoutingRule(**rule)
        validate_new_archive_routing_rule(parsed_rule)
        if (parsed_rule.channel == "archive_import" and authorize_actor_ledger
                and parsed_rule.person != created_by.strip().lower()):
            raise PermissionError("Archive rules must be created by the importing actor.")
        acct_id = account_id.strip()
        if acct_id.lower().startswith("unmapped:"):
            raise ValueError(f"Cannot attach routing rules to quarantine account: {acct_id!r}")
        now = utc_now_iso()
        clean_actor = (created_by or "system").strip().lower() or "system"
        rule_dict = parsed_rule.model_dump(exclude_none=True)
        rule_json = json.dumps(rule_dict, sort_keys=True)

        with self._tx() as conn:
            if authorize_actor_ledger and ledger_id is not None:
                self._require_ledger_editor_conn(
                    conn,
                    clean_actor,
                    ledger_id,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            acct_row = conn.execute(
                "SELECT account_id, ledger_id, status, owner_scope, owner_person, created_by, provider FROM accounts WHERE account_id = ?",
                (acct_id,),
            ).fetchone()
            if acct_row is None:
                if authorize_actor_ledger:
                    raise KeyError(acct_id)
                raise ValueError(f"Target account not found: {acct_id!r}")
            eff_ledger = str(acct_row["ledger_id"])
            if ledger_id is not None and eff_ledger != ledger_id.strip().lower():
                if authorize_actor_ledger:
                    raise KeyError(acct_id)
                raise PermissionError(
                    f"Account {acct_id!r} does not belong to ledger {ledger_id.strip().lower()!r}."
                )
            if authorize_actor_ledger:
                if ledger_id is None:
                    self._require_ledger_editor_conn(
                        conn,
                        clean_actor,
                        eff_ledger,
                        actor_groups=actor_groups,
                        require_groups=require_ledger_groups,
                    )
                self._require_account_writable_conn(acct_row, clean_actor)
            target_scope = str(acct_row["owner_scope"])
            target_owner = str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
            target_provider = str(acct_row["provider"] or "").strip().lower()
            if parsed_rule.channel == "archive_import":
                if str(acct_row["status"] or "").strip().lower() != "active":
                    raise ValueError(f"Cannot attach archive routing rule to non-active account: {acct_id!r}")
                if target_scope not in ("ledger", "private"):
                    raise PermissionError(
                        f"Archive routing rules require 'ledger' or 'private' account scope, got {target_scope!r}."
                    )
                if parsed_rule.owner_scope is not None and parsed_rule.owner_scope != target_scope:
                    raise PermissionError(
                        f"Archive rule owner_scope={parsed_rule.owner_scope!r} must match account {acct_id!r} scope={target_scope!r}."
                    )
                if target_scope == "private" and target_owner != parsed_rule.person:
                    raise PermissionError(
                        f"Private account {acct_id!r} is not accessible to archive actor {parsed_rule.person!r}."
                    )
            if parsed_rule.owner_scope is not None:
                if not scope_is_subset(parsed_rule.owner_scope, target_scope):
                    raise PermissionError(
                        f"Rule owner_scope={parsed_rule.owner_scope!r} widens account {acct_id!r} scope={target_scope!r}."
                    )
                ledger_row = self._get_ledger_row(conn, eff_ledger)
                ledger_scopes = set(json.loads(ledger_row["allowed_scopes_json"]))
                if parsed_rule.owner_scope not in ledger_scopes:
                    raise PermissionError(
                        f"Rule owner_scope={parsed_rule.owner_scope!r} not allowed in ledger {eff_ledger!r}."
                    )

            other_rows = conn.execute(
                """
                SELECT r.rule_id, r.account_id, r.rule_json,
                       a.owner_scope AS acct_scope, a.owner_person AS acct_owner_person,
                       a.created_by AS acct_created_by, a.provider AS acct_provider
                FROM routing_rules r
                JOIN accounts a ON a.account_id = r.account_id
                WHERE r.ledger_id = ? AND r.account_id != ?
                """,
                (eff_ledger, acct_id),
            ).fetchall()
            for other in other_rows:
                other_scope = str(other["acct_scope"] or "")
                other_owner = str(other["acct_owner_person"] or other["acct_created_by"] or "").strip().lower()
                other_provider = str(other["acct_provider"] or "").strip().lower()
                # Separate users' private accounts never conflict at runtime.
                if target_scope == "private" and other_scope == "private" and target_owner and other_owner and target_owner != other_owner:
                    continue
                try:
                    other_rule = _RoutingRule(**json.loads(other["rule_json"]))
                except Exception:
                    continue
                if rules_conflict(
                    parsed_rule,
                    other_rule,
                    account_provider_a=target_provider,
                    account_provider_b=other_provider,
                ):
                    raise RuleConflictError(
                        f"Routing rule overlaps existing rule {other['rule_id']} on account {other['account_id']!r}.",
                        conflicting_account_id=str(other["account_id"]),
                        conflicting_rule_id=str(other["rule_id"]),
                    )

            rule_id = self._deterministic_rule_id(eff_ledger, acct_id, rule_json)
            existing_rule = conn.execute(
                "SELECT rule_id, ledger_id, account_id, rule_json, created_by, created_at FROM routing_rules WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
            if existing_rule is not None and str(existing_rule["account_id"]) == acct_id and str(existing_rule["ledger_id"]) == eff_ledger:
                return {
                    "rule_id": str(existing_rule["rule_id"]),
                    "ledger_id": eff_ledger,
                    "account_id": acct_id,
                    "rule": json.loads(existing_rule["rule_json"]),
                    "created_by": str(existing_rule["created_by"]),
                    "created_at": str(existing_rule["created_at"]),
                }
            if existing_rule is not None:
                rule_id = f"rule_{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO routing_rules (
                    rule_id, ledger_id, account_id, rule_json, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rule_id, eff_ledger, acct_id, rule_json, clean_actor, now),
            )

        self.export_catalog_yaml(self.data_dir / "accounts-index.yaml")
        return {
            "rule_id": rule_id,
            "ledger_id": eff_ledger,
            "account_id": acct_id,
            "rule": rule_dict,
            "created_by": clean_actor,
            "created_at": now,
        }

    def delete_routing_rule(
        self,
        account_id: str,
        rule_id: str,
        *,
        ledger_id: str | None = None,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> bool:
        acct_id = account_id.strip()
        rid = rule_id.strip()
        with self._tx() as conn:
            if actor is not None:
                if ledger_id is not None:
                    self._require_ledger_editor_conn(
                        conn,
                        actor,
                        ledger_id,
                        actor_groups=actor_groups,
                        require_groups=require_ledger_groups,
                    )
                acct_row = conn.execute(
                    "SELECT account_id, ledger_id, owner_scope, owner_person, created_by FROM accounts WHERE account_id = ?",
                    (acct_id,),
                ).fetchone()
                if acct_row is None:
                    return False
                eff_lid = str(acct_row["ledger_id"] or "").strip().lower()
                if ledger_id is not None and eff_lid != ledger_id.strip().lower():
                    return False
                if ledger_id is None:
                    self._require_ledger_editor_conn(
                        conn,
                        actor,
                        eff_lid,
                        actor_groups=actor_groups,
                        require_groups=require_ledger_groups,
                    )
                try:
                    self._require_account_writable_conn(acct_row, actor)
                except KeyError:
                    return False
            if ledger_id is not None:
                cur = conn.execute(
                    "DELETE FROM routing_rules WHERE rule_id = ? AND account_id = ? AND ledger_id = ?",
                    (rid, acct_id, ledger_id.strip().lower()),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM routing_rules WHERE rule_id = ? AND account_id = ?",
                    (rid, acct_id),
                )
            deleted = cur.rowcount > 0
        if deleted:
            self.export_catalog_yaml(self.data_dir / "accounts-index.yaml")
        return deleted

    def start_ingest_run(
        self,
        *,
        actor: str,
        channel: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        provider: str = "",
        source_root: str = "",
        details: dict[str, Any] | None = None,
    ) -> str:
        if (channel or "").strip().lower() == _ARCHIVE_CHANNEL:
            raise ValueError("Use the dedicated archive acceptance route.")
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        now = utc_now_iso()
        with self._tx() as conn:
            self._get_ledger_row(conn, ledger_id)
            conn.execute(
                """
                INSERT INTO ingest_runs (
                    run_id, ledger_id, actor, channel, provider, source_root, status,
                    document_count, details_json, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'running', 0, ?, ?)
                """,
                (run_id, ledger_id, actor.strip().lower(), channel, provider, source_root, json.dumps(details or {}, sort_keys=True), now),
            )
        return run_id

    def _ensure_ingest_run_conn(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        actor: str,
        channel: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        provider: str = "",
    ) -> str | None:
        """Ensure an ingest_runs row exists inside ``conn``'s transaction for a push/bridge run_id.

        Returns ``None`` if ``run_id``/``actor``/``provider`` is empty or ``run_id`` is already owned
        by a different actor, ledger, or provider. Clamps ``channel`` to MANUAL_CHANNELS and records
        ``status='push'`` so manual push runs never pollute automated feed health or /api/feeds.
        """
        if (channel or "").strip().lower() == _ARCHIVE_CHANNEL:
            raise ValueError("Use the dedicated archive acceptance route.")
        clean_rid = (run_id or "").strip()
        clean_actor = (actor or "").strip().lower()
        clean_lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_prov = (provider or "").strip().lower()
        if not clean_rid or not clean_actor or not clean_prov:
            return None
        existing = conn.execute(
            "SELECT ledger_id, actor, provider FROM ingest_runs WHERE run_id = ?",
            (clean_rid,),
        ).fetchone()
        if existing is not None:
            ex_lid = str(existing["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
            ex_actor = str(existing["actor"] or "").strip().lower()
            ex_prov = str(existing["provider"] or "").strip().lower()
            if ex_lid != clean_lid or ex_actor != clean_actor or ex_prov != clean_prov:
                return None
            return clean_rid
        self._get_ledger_row(conn, clean_lid)
        clean_ch = (channel or "push").strip().lower()
        run_channel = clean_ch if clean_ch in MANUAL_CHANNELS else "push"
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO ingest_runs (
                run_id, ledger_id, actor, channel, provider, source_root, status,
                document_count, details_json, started_at, finished_at
            ) VALUES (?, ?, ?, ?, ?, '', 'push', 0, '{}', ?, ?)
            """,
            (clean_rid, clean_lid, clean_actor, run_channel, clean_prov, now, now),
        )
        return clean_rid

    def list_run_bindings(
        self,
        run_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        provider: str = "",
    ) -> list[tuple[str, str, bool]]:
        """Return ``(account_id, owner_scope, is_active)`` for all bindings of a verified ingest_run_id.

        Includes ``unmapped:*`` and inactive/superseded bindings so callers compute ``event_scope``
        fail-closed across everything the run touched, while filtering active non-unmapped accounts
        for ``details.accounts``.
        """
        clean_rid = (run_id or "").strip()
        clean_lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_actor = (actor or "").strip().lower()
        clean_prov = (provider or "").strip().lower()
        if not clean_rid or not clean_actor:
            return []
        with self._read_conn() as conn:
            ir = conn.execute(
                "SELECT ledger_id, actor, provider FROM ingest_runs WHERE run_id = ?",
                (clean_rid,),
            ).fetchone()
            if ir is None:
                return []
            ir_lid = str(ir["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
            ir_actor = str(ir["actor"] or "").strip().lower()
            ir_prov = str(ir["provider"] or "").strip().lower()
            if ir_lid != clean_lid or ir_actor != clean_actor:
                return []
            if clean_prov and ir_prov and ir_prov != clean_prov:
                return []
            rows = conn.execute(
                """
                SELECT DISTINCT b.account_id, b.owner_scope, b.is_active
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE b.ingest_run_id = ?
                  AND b.ledger_id = ?
                  AND LOWER(TRIM(b.uploaded_by)) = ?
                  AND (? = '' OR LOWER(TRIM(d.provider)) = ?)
                ORDER BY b.account_id, b.owner_scope
                """,
                (clean_rid, clean_lid, clean_actor, clean_prov, clean_prov),
            ).fetchall()
        out: list[tuple[str, str, bool]] = []
        for r in rows:
            aid = str(r["account_id"] or "").strip()
            b_scope = str(r["owner_scope"] or "").strip().lower()
            if aid:
                out.append((aid, b_scope, bool(r["is_active"])))
        return out

    def list_run_binding_details(
        self,
        run_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        provider: str = "",
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Return ``(run_exists, bindings)`` for a verified ``ingest_run_id``.

        Each binding dict contains ``document_id``, ``account_id``, ``owner_scope``,
        ``is_active``, ``artifact_family``, and parsed ``provenance``.
        """
        clean_rid = (run_id or "").strip()
        clean_lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_actor = (actor or "").strip().lower()
        clean_prov = (provider or "").strip().lower()
        if not clean_rid or not clean_actor:
            return False, []
        with self._read_conn() as conn:
            ir = conn.execute(
                "SELECT ledger_id, actor, provider FROM ingest_runs WHERE run_id = ?",
                (clean_rid,),
            ).fetchone()
            if ir is None:
                return False, []
            ir_lid = str(ir["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
            ir_actor = str(ir["actor"] or "").strip().lower()
            ir_prov = str(ir["provider"] or "").strip().lower()
            if ir_lid != clean_lid or ir_actor != clean_actor:
                return False, []
            if clean_prov and ir_prov and ir_prov != clean_prov:
                return False, []
            rows = conn.execute(
                """
                SELECT b.document_id, b.account_id, b.owner_scope, b.is_active,
                       d.artifact_family, d.provenance_json
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE b.ingest_run_id = ?
                  AND b.ledger_id = ?
                  AND LOWER(TRIM(b.uploaded_by)) = ?
                  AND (? = '' OR LOWER(TRIM(d.provider)) = ?)
                ORDER BY b.binding_id
                """,
                (clean_rid, clean_lid, clean_actor, clean_prov, clean_prov),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                prov = json.loads(r["provenance_json"] or "{}")
            except ValueError:
                prov = {}
            out.append(
                {
                    "document_id": str(r["document_id"] or "").strip(),
                    "account_id": str(r["account_id"] or "").strip(),
                    "owner_scope": str(r["owner_scope"] or "").strip().lower(),
                    "is_active": bool(r["is_active"]),
                    "artifact_family": str(r["artifact_family"] or "").strip(),
                    "provenance": prov if isinstance(prov, dict) else {},
                }
            )
        return True, out

    def backfill_capture_event_accounts(self) -> int:
        """Backfill missing details.accounts on existing capture_events strictly from document_bindings.ingest_run_id."""
        with self._tx() as conn:
            return self._backfill_capture_event_accounts(conn)

    @staticmethod
    def _backfill_capture_event_accounts(conn: sqlite3.Connection) -> int:
        rows = conn.execute(
            """
            SELECT id, ledger_id, provider, actor, owner_scope, details_json
            FROM capture_events
            WHERE owner_scope IN ('ledger', 'private')
              AND json_valid(details_json)
              AND COALESCE(json_extract(details_json, '$.run_id'), '') != ''
              AND (
                  json_type(details_json, '$.accounts') IS NULL
                  OR (json_type(details_json, '$.accounts') = 'array' AND json_array_length(details_json, '$.accounts') = 0)
              )
            """
        ).fetchall()
        updated = 0
        for r in rows:
            try:
                parsed = json.loads(r["details_json"] or "{}")
            except ValueError:
                continue
            if not isinstance(parsed, dict):
                continue
            run_id = str(parsed.get("run_id") or "").strip()
            if not run_id:
                continue
            ev_lid = str(r["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
            ev_prov = str(r["provider"] or "").strip().lower()
            ev_actor = str(r["actor"] or "").strip().lower()
            ev_scope = str(r["owner_scope"] or "").strip().lower()
            if not ev_actor:
                continue
            ir = conn.execute(
                "SELECT ledger_id, actor, provider FROM ingest_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if ir is None:
                continue
            ir_lid = str(ir["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
            ir_actor = str(ir["actor"] or "").strip().lower()
            ir_prov = str(ir["provider"] or "").strip().lower()
            if ir_lid != ev_lid or ir_actor != ev_actor:
                continue
            if ev_prov and ir_prov and ir_prov != ev_prov:
                continue
            is_collector_actor = ev_actor == "system" or ev_actor.startswith("collector:")
            brows = conn.execute(
                """
                SELECT DISTINCT b.account_id, b.owner_scope AS b_scope, b.is_active AS b_active,
                       d.provider AS d_provider,
                       a.ledger_id AS a_ledger, a.owner_scope AS a_scope,
                       a.owner_person AS a_owner, a.created_by AS a_created_by
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                LEFT JOIN accounts a ON a.account_id = b.account_id
                WHERE b.ingest_run_id = ?
                  AND b.ledger_id = ?
                  AND (? = 1 OR LOWER(TRIM(b.uploaded_by)) = ?)
                ORDER BY b.account_id
                """,
                (run_id, ev_lid, 1 if is_collector_actor else 0, ev_actor),
            ).fetchall()
            accounts: list[str] = []
            new_scope = ev_scope
            for br in brows:
                if ev_prov and not ir_prov:
                    d_prov = str(br["d_provider"] or "").strip().lower()
                    if d_prov != ev_prov:
                        continue
                aid = str(br["account_id"] or "").strip()
                if not aid:
                    continue
                b_scope = str(br["b_scope"] or "").strip().lower()
                a_ledger = str(br["a_ledger"] or "").strip().lower()
                a_scope = str(br["a_scope"] or "").strip().lower()
                a_owner = str(br["a_owner"] or br["a_created_by"] or "").strip().lower()
                if aid.lower().startswith("unmapped:"):
                    if b_scope == "restricted" or a_scope == "restricted" or (a_ledger and a_ledger != ev_lid):
                        new_scope = "restricted"
                    elif new_scope != "restricted":
                        new_scope = "private"
                    continue
                if (
                    b_scope == "restricted"
                    or a_scope not in ("ledger", "private")
                    or (a_ledger and a_ledger != ev_lid)
                ):
                    new_scope = "restricted"
                elif b_scope != "ledger" or a_scope != "ledger":
                    if new_scope != "restricted":
                        if a_scope == "private" and a_owner != ev_actor and not is_collector_actor:
                            new_scope = "restricted"
                        else:
                            new_scope = "private"
                if bool(br["b_active"]) and aid not in accounts:
                    accounts.append(aid)
            if not accounts:
                continue
            parsed["accounts"] = accounts
            conn.execute(
                "UPDATE capture_events SET details_json = ?, owner_scope = ? WHERE id = ?",
                (json.dumps(parsed, sort_keys=True), new_scope, int(r["id"])),
            )
            updated += 1
        return updated

    def finish_ingest_run(
        self,
        run_id: str,
        *,
        status: str = "completed",
        document_count: int = 0,
        details: dict[str, Any] | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                """
                UPDATE ingest_runs
                SET status = ?, document_count = ?, details_json = ?, finished_at = ?
                WHERE run_id = ?
                """,
                (status, int(document_count), json.dumps(details or {}, sort_keys=True), now, run_id),
            )

    def close_interrupted_collector_runs(self) -> int:
        """Mark feed-collector runs left "running" by a restart as interrupted.

        Collectors only run inside the server process, so at startup none can still be running.
        """
        now = utc_now_iso()
        with self._tx() as conn:
            cur = conn.execute(
                """
                UPDATE ingest_runs
                SET status = 'interrupted', finished_at = ?
                WHERE status = 'running' AND actor LIKE 'collector:%'
                """,
                (now,),
            )
            return int(cur.rowcount or 0)

    def _upsert_account_conn(
        self,
        conn: sqlite3.Connection,
        *,
        account_id: str,
        institution: str,
        display_name: str,
        owner_scope: str,
        channel: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_class: str = "other",
        status: str = "active",
        opened_on: str | None = None,
        closed_on: str | None = None,
        secondary_channel: str | None = None,
        acquisition_cadence: str = "monthly",
        close_cadence: str = "monthly",
        lag_months: int = 0,
        between_statements: str = "carry",
        consumers: Iterable[str] | None = None,
        created_by: str = "",
        owner_person: str | None = None,
        currency: str = "",
        provider: str = "",
        fetch_profile: dict[str, Any] | None = None,
        last_synced_at: str | None = None,
        now: str | None = None,
        insert_only: bool = False,
    ) -> AccountRecord:
        ts = now or utc_now_iso()
        lid = ledger_id.strip().lower()
        clean_account_class = validate_account_class(account_class or "other")
        scope = _normalize_scope(owner_scope)
        owner_person_explicit = owner_person is not None
        clean_owner_person = (owner_person or "").strip().lower()
        opened_on_clear = isinstance(opened_on, str) and not opened_on.strip()
        clean_opened_on = opened_on.strip() if isinstance(opened_on, str) and opened_on.strip() else None
        fetch_profile_explicit = fetch_profile is not None
        profile_json = json.dumps(fetch_profile or {}, sort_keys=True)
        ledger_row = self._get_ledger_row(conn, lid)
        ledger_scopes = set(json.loads(ledger_row["allowed_scopes_json"]))
        if scope not in ledger_scopes:
            raise PermissionError(
                f"Account scope {scope!r} is not allowed in ledger {lid!r} ({sorted(ledger_scopes)})."
            )
        ledger_consumers = json.loads(ledger_row["consumers_json"])
        if consumers is None:
            eff_consumers = ledger_consumers if scope in CONSUMER_READABLE_SCOPES else []
        else:
            eff_consumers = [c.strip() for c in consumers if c and c.strip()]
            disallowed = [c for c in eff_consumers if c not in ledger_consumers]
            if disallowed:
                raise PermissionError(
                    f"Account consumers {disallowed!r} not allowed in ledger {lid!r}."
                )
        prev_acct = conn.execute(
            "SELECT * FROM accounts WHERE account_id = ?",
            (account_id,),
        ).fetchone()
        if insert_only and prev_acct is not None:
            raise AccountExistsError(account_id, existing=dict(prev_acct))
        dropped_consumers: set[str] = set()
        prev_lid = lid
        if prev_acct is not None:
            prev_lid = str(prev_acct["ledger_id"] or lid).strip().lower()
            try:
                old_cons_raw = json.loads(prev_acct["consumers_json"] or "[]")
            except ValueError:
                old_cons_raw = []
            old_cons = {c.strip().lower() for c in old_cons_raw if isinstance(c, str) and c.strip()}
            new_cons = {c.strip().lower() for c in eff_consumers if isinstance(c, str) and c.strip()}
            dropped_consumers = old_cons - new_cons
        consumers_json = json.dumps(eff_consumers)
        conn.execute(
            """
            INSERT INTO accounts (
                account_id, ledger_id, institution, display_name, account_class, status, opened_on, closed_on,
                owner_scope, owner_person, created_by, channel, secondary_channel, acquisition_cadence, close_cadence,
                lag_months, between_statements, consumers_json, currency, provider, fetch_profile_json,
                last_synced_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                ledger_id = excluded.ledger_id,
                institution = excluded.institution,
                display_name = excluded.display_name,
                account_class = excluded.account_class,
                status = excluded.status,
                opened_on = CASE WHEN ? THEN NULL ELSE COALESCE(excluded.opened_on, accounts.opened_on) END,
                closed_on = excluded.closed_on,
                owner_scope = excluded.owner_scope,
                owner_person = CASE WHEN ? THEN excluded.owner_person ELSE accounts.owner_person END,
                channel = excluded.channel,
                secondary_channel = excluded.secondary_channel,
                acquisition_cadence = excluded.acquisition_cadence,
                close_cadence = excluded.close_cadence,
                lag_months = excluded.lag_months,
                between_statements = excluded.between_statements,
                consumers_json = excluded.consumers_json,
                currency = excluded.currency,
                provider = excluded.provider,
                fetch_profile_json = CASE WHEN ? THEN excluded.fetch_profile_json ELSE accounts.fetch_profile_json END,
                last_synced_at = COALESCE(excluded.last_synced_at, accounts.last_synced_at),
                updated_at = excluded.updated_at
            """,
            (
                account_id,
                lid,
                institution,
                display_name,
                clean_account_class,
                status,
                clean_opened_on,
                closed_on,
                scope,
                clean_owner_person,
                created_by.strip().lower(),
                channel,
                secondary_channel,
                acquisition_cadence,
                close_cadence,
                int(lag_months),
                between_statements,
                consumers_json,
                currency,
                provider,
                profile_json,
                last_synced_at,
                ts,
                1 if opened_on_clear else 0,
                1 if owner_person_explicit else 0,
                1 if fetch_profile_explicit else 0,
            ),
        )
        if dropped_consumers:
            bnd_rows = conn.execute(
                """
                SELECT binding_id, allowed_consumers_json, is_active, superseded_by
                FROM document_bindings
                WHERE ledger_id = ? AND account_id = ?
                """,
                (prev_lid, account_id),
            ).fetchall()
            for br in bnd_rows:
                try:
                    cur_list = json.loads(br["allowed_consumers_json"] or "[]")
                except ValueError:
                    cur_list = []
                if not isinstance(cur_list, list):
                    continue
                filtered = [
                    c
                    for c in cur_list
                    if not (isinstance(c, str) and c.strip().lower() in dropped_consumers)
                ]
                if len(filtered) != len(cur_list):
                    # Do not bump updated_at on dead (inactive, non-superseded) bindings:
                    # the "revoked later" predicate compares b_rev.updated_at against superseded
                    # bindings, so bumping a dead row would falsely mark an earlier superseded
                    # document as revoked for remaining consumers.
                    is_dead_row = int(br["is_active"] or 0) == 0 and br["superseded_by"] is None
                    if is_dead_row:
                        conn.execute(
                            "UPDATE document_bindings SET allowed_consumers_json = ? WHERE binding_id = ?",
                            (json.dumps(filtered), br["binding_id"]),
                        )
                    else:
                        conn.execute(
                            "UPDATE document_bindings SET allowed_consumers_json = ?, updated_at = ? WHERE binding_id = ?",
                            (json.dumps(filtered), ts, br["binding_id"]),
                        )
        return AccountRecord(
            account_id=account_id,
            ledger_id=lid,
            institution=institution,
            display_name=display_name,
            account_class=clean_account_class,
            status=status,  # type: ignore[arg-type]
            opened_on=clean_opened_on,
            closed_on=closed_on,
            owner_scope=scope,
            channel=channel,
            secondary_channel=secondary_channel,
            acquisition_cadence=acquisition_cadence,
            close_cadence=close_cadence,
            lag_months=int(lag_months),
            between_statements=between_statements,  # type: ignore[arg-type]
            consumers_json=consumers_json,
            currency=currency,
            provider=provider,
            owner_person=clean_owner_person,
            fetch_profile_json=profile_json,
            last_synced_at=last_synced_at,
            updated_at=ts,
        )

    def upsert_account(
        self,
        *,
        account_id: str,
        institution: str,
        display_name: str,
        owner_scope: str,
        channel: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_class: str = "other",
        status: str = "active",
        opened_on: str | None = None,
        closed_on: str | None = None,
        secondary_channel: str | None = None,
        acquisition_cadence: str = "monthly",
        close_cadence: str = "monthly",
        lag_months: int = 0,
        between_statements: str = "carry",
        consumers: Iterable[str] | None = None,
        created_by: str = "",
        owner_person: str | None = None,
        currency: str = "",
        provider: str = "",
        fetch_profile: dict[str, Any] | None = None,
        last_synced_at: str | None = None,
        force_reason: str | None = None,
        actor: str = "system",
        insert_only: bool = False,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> AccountRecord:
        now = utc_now_iso()
        lid = ledger_id.strip().lower()
        with self._tx() as conn:
            if authorize_actor_ledger:
                self._require_ledger_editor_conn(
                    conn,
                    actor,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            guarded_ledgers = {lid}
            prev_row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ?",
                (account_id,),
            ).fetchone()
            if insert_only and prev_row is not None:
                raise AccountExistsError(account_id, existing=dict(prev_row))
            if prev_row is not None and prev_row["ledger_id"]:
                prev_lid = str(prev_row["ledger_id"]).strip().lower()
                guarded_ledgers.add(prev_lid)
                if authorize_actor_ledger and prev_lid != lid:
                    self._require_ledger_editor_conn(
                        conn,
                        actor,
                        prev_lid,
                        actor_groups=actor_groups,
                        require_groups=require_ledger_groups,
                    )
            with self._guard_consumer_pins_conn(
                conn,
                ledger_ids=guarded_ledgers,
                action="account_update",
                force_reason=force_reason,
                actor=actor,
                now=now,
            ):
                return self._upsert_account_conn(
                    conn,
                    account_id=account_id,
                    institution=institution,
                    display_name=display_name,
                    owner_scope=owner_scope,
                    channel=channel,
                    ledger_id=ledger_id,
                    account_class=account_class,
                    status=status,
                    opened_on=opened_on,
                    closed_on=closed_on,
                    secondary_channel=secondary_channel,
                    acquisition_cadence=acquisition_cadence,
                    close_cadence=close_cadence,
                    lag_months=lag_months,
                    between_statements=between_statements,
                    consumers=consumers,
                    created_by=created_by,
                    owner_person=owner_person,
                    currency=currency,
                    provider=provider,
                    fetch_profile=fetch_profile,
                    last_synced_at=last_synced_at,
                    now=now,
                    insert_only=insert_only,
                )

    def accept_archive(
        self,
        data: bytes,
        *,
        actor: str,
        ledger_id: str,
        account_id: str | None,
        owner_scope: str,
        provider_slug: str,
        source_id: str,
        record_id: str,
        component_id: str,
        delivery_id: str,
        sha256: str,
        restricted: bool,
        current_route: Callable[[], tuple[str | None, str]] | None = None,
        allow_new: bool = True,
    ) -> str:
        """Atomically accept an opaque archive delivery with actor+ledger isolation and suppression."""
        who = _normalize_person(actor)
        (
            lid,
            clean_account_id,
            scope,
            clean_slug,
            clean_source_id,
            clean_record_id,
            clean_component_id,
            clean_delivery_id,
            clean_sha256,
        ) = _validate_accept_archive_inputs(
            data,
            ledger_id=ledger_id,
            account_id=account_id,
            owner_scope=owner_scope,
            provider_slug=provider_slug,
            source_id=source_id,
            record_id=record_id,
            component_id=component_id,
            delivery_id=delivery_id,
            sha256=sha256,
            restricted=restricted,
        )
        now = utc_now_iso()
        with self._tx() as conn:
            # BEGIN IMMEDIATE fences concurrent routing edits through commit.
            if current_route and current_route() != (clean_account_id, scope):
                return "conflict"
            return self._accept_archive_conn(
                conn,
                data=data,
                actor=who,
                ledger_id=lid,
                account_id=clean_account_id,
                owner_scope=scope,
                provider_slug=clean_slug,
                source_id=clean_source_id,
                record_id=clean_record_id,
                component_id=clean_component_id,
                delivery_id=clean_delivery_id,
                sha256=clean_sha256,
                restricted=restricted,
                now=now,
                allow_new=allow_new,
            )

    def _authorize_archive_destination_conn(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        ledger_id: str,
        account_id: str | None,
        owner_scope: OwnerScope,
        triage_account_id: str,
    ) -> tuple[str, str, str]:
        """Authorize archive target inside an active transaction and return (target_key, effective_account_id, role)."""
        ledger_info = self._require_ledger_editor_conn(
            conn,
            actor,
            ledger_id,
            require_groups=False,
            min_role="editor",
        )
        allowed_scopes = set(ledger_info.get("allowed_scopes") or ())
        if owner_scope not in allowed_scopes:
            raise PermissionError(
                f"Scope {owner_scope!r} is not allowed in ledger {ledger_id!r}."
            )

        if account_id is not None:
            acct_row = conn.execute(
                """
                SELECT account_id, ledger_id, status, owner_scope, owner_person, created_by
                FROM accounts
                WHERE account_id = ? AND ledger_id = ?
                """,
                (account_id, ledger_id),
            ).fetchone()
            if acct_row is None:
                raise PermissionError(
                    f"Account {account_id!r} is not accessible in ledger {ledger_id!r}."
                )
            try:
                self._require_account_writable_conn(acct_row, actor)
            except KeyError as exc:
                raise PermissionError(
                    f"Account {account_id!r} is not accessible to {actor!r}."
                ) from exc
            if str(acct_row["status"] or "").strip().lower() != "active":
                raise ValueError(f"Account {account_id!r} is not active.")
            acct_scope = str(acct_row["owner_scope"] or "").strip().lower()
            if not scope_is_subset(owner_scope, acct_scope):
                raise PermissionError(
                    f"Scope {owner_scope!r} widens account {account_id!r} scope {acct_scope!r}."
                )
            return account_id, account_id, "archive"

        if owner_scope != "private":
            raise PermissionError("Unmapped archive review requires owner_scope='private'.")
        return "", triage_account_id, "unmapped"

    def _find_active_archive_duplicate_conn(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        effective_account_id: str,
        owner_scope: OwnerScope,
        actor: str,
        sha256: str,
    ) -> str | None:
        if owner_scope == "private":
            row = conn.execute(
                """
                SELECT d.document_id
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                  AND b.owner_scope = 'private' AND b.uploaded_by = ?
                LIMIT 1
                """,
                (ledger_id, effective_account_id, sha256, actor),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT d.document_id
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                  AND b.owner_scope = 'ledger'
                LIMIT 1
                """,
                (ledger_id, effective_account_id, sha256),
            ).fetchone()
        return str(row["document_id"]) if row is not None else None

    def _create_archive_document_conn(
        self,
        conn: sqlite3.Connection,
        *,
        data: bytes,
        actor: str,
        ledger_id: str,
        account_id: str | None,
        effective_account_id: str,
        owner_scope: OwnerScope,
        effective_role: str,
        provider_slug: str,
        sha256: str,
        filename: str,
        doc_id: str,
        prov_dict: dict[str, Any],
        now: str,
    ) -> None:
        provider = f"{_ARCHIVE_PROVIDER_PREFIX}{provider_slug}"
        if account_id is None:
            conn.execute(
                """
                INSERT OR IGNORE INTO accounts (
                    account_id, ledger_id, institution, display_name, owner_scope, owner_person,
                    created_by, channel, consumers_json, currency, provider, fetch_profile_json,
                    last_synced_at, updated_at
                ) VALUES (?, ?, ?, ?, 'private', ?, ?, ?, '[]', '', ?, '{}', NULL, ?)
                """,
                (
                    effective_account_id,
                    ledger_id,
                    provider,
                    f"Archive triage ({provider_slug})",
                    actor,
                    actor,
                    _ARCHIVE_CHANNEL,
                    provider,
                    now,
                ),
            )

        doc_title = filename[:-4] if filename.endswith(".pdf") else filename
        binding_id = f"bnd_{uuid.uuid4().hex[:16]}"
        prov_json = json.dumps(prov_dict, sort_keys=True)

        conn.execute(
            """
            INSERT OR IGNORE INTO cas_blobs (sha256, byte_size, mime, first_seen_at)
            VALUES (?, ?, 'application/pdf', ?)
            """,
            (sha256, len(data), now),
        )
        conn.execute(
            """
            INSERT INTO documents (
                document_id, ledger_id, account_id, owner_scope, uploaded_by, provider, channel,
                artifact_family, filename, title, period_start, period_end, period_label,
                source_sha256, source_mime, source_bytes, captured_at, accounting_role,
                parse_status, legacy_vault_path, provenance_json, parent_document_id,
                parent_sha256, ingest_run_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, '', ?, 'application/pdf', ?, ?, ?, 'stored', NULL, ?, NULL, NULL, NULL)
            """,
            (
                doc_id,
                ledger_id,
                effective_account_id,
                owner_scope,
                actor,
                provider,
                _ARCHIVE_CHANNEL,
                _ARCHIVE_ARTIFACT_FAMILY,
                filename,
                doc_title,
                sha256,
                len(data),
                now,
                effective_role,
                prov_json,
            ),
        )
        conn.execute(
            """
            INSERT INTO document_bindings (
                binding_id, document_id, ledger_id, account_id, source_sha256,
                owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                ingest_run_id, is_active, superseded_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', NULL, 1, NULL, ?, ?)
            """,
            (
                binding_id,
                doc_id,
                ledger_id,
                effective_account_id,
                sha256,
                owner_scope,
                actor,
                # The document is an archive. The consumer binding must be
                # ineligible even on older readers that grant by account alone.
                "skip" if account_id else "unmapped",
                now,
                now,
            ),
        )
        self._write_metadata_fts_conn(conn, doc_id, effective_account_id, doc_title, filename)

        if not self.cas.has(sha256):
            stored_sha = self.cas.put_bytes(data)
            if stored_sha != sha256:
                raise ValueError("CAS digest mismatch while storing archive bytes.")

    def _accept_archive_conn(
        self,
        conn: sqlite3.Connection,
        *,
        data: bytes,
        actor: str,
        ledger_id: str,
        account_id: str | None,
        owner_scope: OwnerScope,
        provider_slug: str,
        source_id: str,
        record_id: str,
        component_id: str,
        delivery_id: str,
        sha256: str,
        restricted: bool,
        now: str,
        allow_new: bool = True,
    ) -> str:
        """Execute atomic archive acceptance inside an active ``BEGIN IMMEDIATE`` transaction."""
        target_account_key, effective_account_id, effective_role = self._authorize_archive_destination_conn(
            conn,
            actor=actor,
            ledger_id=ledger_id,
            account_id=account_id,
            owner_scope=owner_scope,
            triage_account_id=_archive_triage_account_id(ledger_id, source_id, actor),
        )

        # 1. Exact delivery_id replay check (scoped to actor + ledger).
        existing_delivery = conn.execute(
            """
            SELECT source_id, record_id, component_id, source_sha256,
                   target_account_id, target_owner_scope, document_id
            FROM archive_acceptances
            WHERE ledger_id = ? AND actor = ? AND delivery_id = ?
            """,
            (ledger_id, actor, delivery_id),
        ).fetchone()
        if existing_delivery is not None:
            identity_matches = (
                str(existing_delivery["source_id"]) == source_id
                and str(existing_delivery["record_id"]) == record_id
                and str(existing_delivery["component_id"]) == component_id
                and str(existing_delivery["source_sha256"]) == sha256
            )
            destination_matches = (
                str(existing_delivery["target_account_id"]) == target_account_key
                and str(existing_delivery["target_owner_scope"]) == owner_scope
            )
            if not (identity_matches and destination_matches):
                return "conflict"
            state = _archive_doc_suppression_state_conn(conn, existing_delivery["document_id"])
            return "suppressed" if state == "suppressed" else "already_accepted"

        if not allow_new:
            return "v1_fenced"

        # 2. Same source component + content under a different delivery_id (journal loss,
        #    changed machine, or changed mapping): never refile and preserve suppression.
        component_rows = conn.execute(
            """
            SELECT target_account_id, target_owner_scope, document_id
            FROM archive_acceptances
            WHERE ledger_id = ? AND actor = ?
              AND source_id = ? AND record_id = ? AND component_id = ? AND source_sha256 = ?
            ORDER BY created_at DESC, rowid DESC
            """,
            (ledger_id, actor, source_id, record_id, component_id, sha256),
        ).fetchall()
        if component_rows:
            live_rows = [
                r for r in component_rows
                if _archive_doc_suppression_state_conn(conn, r["document_id"]) == "live"
            ]
            if live_rows:
                same_dest = next(
                    (
                        r for r in live_rows
                        if str(r["target_account_id"]) == target_account_key
                        and str(r["target_owner_scope"]) == owner_scope
                    ),
                    None,
                )
                if same_dest is None:
                    return "conflict"
                conn.execute(
                    """
                    INSERT INTO archive_acceptances (
                        ledger_id, actor, delivery_id, source_id, record_id, component_id,
                        source_sha256, target_account_id, target_owner_scope, document_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ledger_id,
                        actor,
                        delivery_id,
                        source_id,
                        record_id,
                        component_id,
                        sha256,
                        target_account_key,
                        owner_scope,
                        same_dest["document_id"],
                        now,
                    ),
                )
                return "already_accepted"
            return "suppressed"

        # 3. Exact active duplicate in the exact destination slot: link only, zero mutation.
        active_dup_id = self._find_active_archive_duplicate_conn(
            conn,
            ledger_id=ledger_id,
            effective_account_id=effective_account_id,
            owner_scope=owner_scope,
            actor=actor,
            sha256=sha256,
        )
        if active_dup_id is not None:
            conn.execute(
                """
                INSERT INTO archive_acceptances (
                    ledger_id, actor, delivery_id, source_id, record_id, component_id,
                    source_sha256, target_account_id, target_owner_scope, document_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    actor,
                    delivery_id,
                    source_id,
                    record_id,
                    component_id,
                    sha256,
                    target_account_key,
                    owner_scope,
                    active_dup_id,
                    now,
                ),
            )
            return "linked"

        # 4. Create new archive document + binding + CAS + acceptance atomically.
        provider = f"{_ARCHIVE_PROVIDER_PREFIX}{provider_slug}"
        filename = _archive_safe_filename(component_id, sha256)
        doc_id = _new_document_id()
        prov_dict: dict[str, Any] = {
            "channel": _ARCHIVE_CHANNEL,
            "provider": provider,
            "period_locked": True,
            "family_locked": True,
            "pdf_restricted": bool(restricted),
            "archive_version_key": hashlib.sha256(
                json.dumps([ledger_id, actor, source_id, record_id, component_id]).encode()
            ).hexdigest(),
        }
        if account_id is None:
            prov_dict["quarantine_reason"] = "unmapped"

        self._create_archive_document_conn(
            conn,
            data=data,
            actor=actor,
            ledger_id=ledger_id,
            account_id=account_id,
            effective_account_id=effective_account_id,
            owner_scope=owner_scope,
            effective_role=effective_role,
            provider_slug=provider_slug,
            sha256=sha256,
            filename=filename,
            doc_id=doc_id,
            prov_dict=prov_dict,
            now=now,
        )
        conn.execute(
            """
            INSERT INTO archive_acceptances (
                ledger_id, actor, delivery_id, source_id, record_id, component_id,
                source_sha256, target_account_id, target_owner_scope, document_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ledger_id,
                actor,
                delivery_id,
                source_id,
                record_id,
                component_id,
                sha256,
                target_account_key,
                owner_scope,
                doc_id,
                now,
            ),
        )
        return "private_review" if account_id is None else "created"

    def accept_archive_v2(
        self,
        data: bytes,
        *,
        actor: str,
        ledger_id: str,
        account_id: str | None = None,
        owner_scope: str = "private",
        provider_slug: str,
        source_id: str,
        record_id: str,
        component_id: str,
        delivery_id: str,
        sha256: str,
        restricted: bool,
        identity_strength: str,
        evidence: str,
        legacy: dict[str, str] | None = None,
        current_route: Callable[[], tuple[str | None, str]] | None = None,
    ) -> str:
        """Atomically accept an archive-v2 delivery with transactional aliasing, route revalidation, and filing."""
        who = _normalize_person(actor)
        (
            lid,
            clean_account_id,
            scope,
            clean_slug,
            clean_source_id,
            clean_record_id,
            clean_component_id,
            clean_delivery_id,
            clean_sha256,
        ) = _validate_accept_archive_inputs(
            data,
            ledger_id=ledger_id,
            account_id=account_id,
            owner_scope=owner_scope,
            provider_slug=provider_slug,
            source_id=source_id,
            record_id=record_id,
            component_id=component_id,
            delivery_id=delivery_id,
            sha256=sha256,
            restricted=restricted,
        )
        clean_legacy: dict[str, str] | None = None
        if legacy is not None:
            clean_legacy = {
                "delivery_id": _validate_archive_hex64(legacy.get("delivery_id"), field="legacy.delivery_id"),
                "scoped_source_id": _validate_archive_hex64(
                    legacy.get("scoped_source_id"), field="legacy.scoped_source_id"
                ),
                "record_id": _validate_archive_hex64(legacy.get("record_id"), field="legacy.record_id"),
                "component_id": _validate_archive_hex64(
                    legacy.get("component_id"), field="legacy.component_id"
                ),
            }
        now = utc_now_iso()
        with self._tx() as conn:
            return archive_v2_store.accept_archive_v2_conn(
                self,
                conn,
                data=data,
                actor=who,
                ledger_id=lid,
                account_id=clean_account_id,
                owner_scope=scope,
                provider_slug=clean_slug,
                source_id=clean_source_id,
                record_id=clean_record_id,
                component_id=clean_component_id,
                delivery_id=clean_delivery_id,
                sha256=clean_sha256,
                restricted=restricted,
                identity_strength=identity_strength,
                evidence=evidence,
                legacy=clean_legacy,
                current_route=current_route,
                now=now,
                safe_filename=_archive_safe_filename(clean_component_id, clean_sha256),
                new_document_id=_new_document_id(),
            )

    def check_archive_v1_receipt(
        self,
        *,
        actor: str,
        ledger_id: str,
        scoped_source_id: str,
        record_id: str,
        component_id: str,
        delivery_id: str,
        sha256: str,
    ) -> str:
        """Read-only authenticated receipt lookup for a v1 archive envelope (no route dependence)."""
        who = _normalize_person(actor)
        if not isinstance(ledger_id, str) or not ledger_id.strip():
            raise ValueError("ledger_id must be a non-empty string.")
        lid = ledger_id.strip().lower()
        clean_source_id = _validate_archive_hex64(scoped_source_id, field="source_id")
        clean_record_id = _validate_archive_hex64(record_id, field="record_id")
        clean_component_id = _validate_archive_hex64(component_id, field="component_id")
        clean_delivery_id = _validate_archive_hex64(delivery_id, field="delivery_id")
        clean_sha256 = _validate_archive_hex64(sha256, field="sha256")
        with self._read_conn() as conn:
            return archive_v2_store.check_archive_v1_receipt_conn(
                self,
                conn,
                actor=who,
                ledger_id=lid,
                scoped_source_id=clean_source_id,
                record_id=clean_record_id,
                component_id=clean_component_id,
                delivery_id=clean_delivery_id,
                sha256=clean_sha256,
            )

    def check_archive_v2_receipt(
        self,
        *,
        actor: str,
        ledger_id: str,
        provider_slug: str,
        source_id: str,
        record_id: str,
        component_id: str,
        delivery_id: str,
        sha256: str,
        identity_strength: str,
        evidence: str = "none",
        legacy: dict[str, str] | None = None,
    ) -> str:
        """Resolve an authenticated receipt and persist exact legacy equivalence atomically."""
        who = _normalize_person(actor)
        if not isinstance(ledger_id, str) or not ledger_id.strip():
            raise ValueError("ledger_id must be a non-empty string.")
        lid = ledger_id.strip().lower()
        clean_slug = _validate_archive_provider_slug(provider_slug)
        clean_source_id = _validate_archive_hex64(source_id, field="source_id")
        clean_record_id = _validate_archive_hex64(record_id, field="record_id")
        clean_component_id = _validate_archive_hex64(component_id, field="component_id")
        clean_delivery_id = _validate_archive_hex64(delivery_id, field="delivery_id")
        clean_sha256 = _validate_archive_hex64(sha256, field="sha256")
        clean_legacy: dict[str, str] | None = None
        if legacy is not None:
            clean_legacy = {
                "delivery_id": _validate_archive_hex64(legacy.get("delivery_id"), field="legacy.delivery_id"),
                "scoped_source_id": _validate_archive_hex64(
                    legacy.get("scoped_source_id"), field="legacy.scoped_source_id"
                ),
                "record_id": _validate_archive_hex64(legacy.get("record_id"), field="legacy.record_id"),
                "component_id": _validate_archive_hex64(
                    legacy.get("component_id"), field="legacy.component_id"
                ),
            }
        with self._tx() as conn:
            return archive_v2_store.check_archive_v2_receipt_conn(
                self,
                conn,
                actor=who,
                ledger_id=lid,
                provider_slug=clean_slug,
                source_id=clean_source_id,
                record_id=clean_record_id,
                component_id=clean_component_id,
                delivery_id=clean_delivery_id,
                sha256=clean_sha256,
                identity_strength=identity_strength,
                legacy=clean_legacy,
                evidence=evidence,
                now=utc_now_iso(),
            )

    def archive_legacy_inventory(
        self,
        actor: str,
        *,
        ledger_id: str,
    ) -> dict[str, Any]:
        """Read-only inventory of historical v1 archive outcomes (exact/ambiguous/unknown/purged)."""
        who = _normalize_person(actor)
        if not isinstance(ledger_id, str) or not ledger_id.strip():
            raise ValueError("ledger_id must be a non-empty string.")
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            return archive_v2_store.archive_legacy_inventory_conn(
                self,
                conn,
                actor=who,
                ledger_id=lid,
            )

    def get_document_archive_evidence(
        self,
        person: str,
        doc: DocumentRecord,
    ) -> dict[str, Any] | None:
        """Return actor-scoped archive evidence for a visible archive import or linked native original."""
        who = _normalize_person(person)
        with self._read_conn() as conn:
            return archive_v2_store.document_archive_evidence_conn(
                self,
                conn,
                actor=who,
                doc=doc,
            )

    def ingest_bytes(
        self,
        data: bytes,
        *,
        filename: str,
        account_id: str,
        owner_scope: str | None,
        uploaded_by: str,
        provider: str,
        channel: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        artifact_family: str = "other",
        title: str | None = None,
        period_start: str | None = None,
        period_end: str | None = None,
        period_label: str = "",
        accounting_role: str = "unmapped",
        legacy_vault_path: str | None = None,
        provenance: dict[str, Any] | None = None,
        mime: str | None = None,
        parent_document_id: str | None = None,
        parent_sha256: str | None = None,
        ingest_run_id: str | None = None,
        ensure_ingest_run: bool = False,
        allowed_consumers: Iterable[str] | None = None,
        source_allowed_scopes: Iterable[str] | None = None,
        unpack_zip: bool = True,
        require_active_synci_connection_id: str | None = None,
        require_active_synci_token_sha256: str | None = None,
        require_active_synci_stream_key: str | None = None,
        require_active_synci_item_conn_id: str | None = None,
        authorize_actor_ledger: bool = False,
        authorize_background_actor: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        require_existing_writable_account: bool = False,
        subaccount_ids: Sequence[str] | None = None,
    ) -> tuple[DocumentRecord, bool]:
        """Store raw bytes immutably in CAS, enforce ledger/account/scope invariants, and index.

        ``subaccount_ids`` files the document under those sub-accounts in the same transaction.
        """
        if (channel or "").strip().lower() == _ARCHIVE_CHANNEL:
            raise ValueError("Use the dedicated archive acceptance route.")
        uploader, is_system = _normalize_ingest_actor(uploaded_by)
        scope = _normalize_scope(owner_scope)
        lid = ledger_id.strip().lower()
        role = accounting_role.strip().lower()
        if role not in VALID_ACCOUNTING_ROLES:
            raise ValueError(f"Invalid accounting_role: {accounting_role!r}")

        if is_system:
            if source_allowed_scopes is None:
                raise PermissionError(
                    f"System/collector actor {uploader!r} must declare explicit source_allowed_scopes."
                )
            permitted = {s.strip().lower() for s in source_allowed_scopes}
            if scope not in permitted:
                raise PermissionError(
                    f"System/collector actor {uploader!r} is not allowed to ingest scope={scope!r} "
                    f"(allowed: {sorted(permitted)})."
                )
        else:
            if scope == "restricted":
                raise PermissionError(f"Human actor {uploader!r} cannot ingest owner_scope='restricted'.")

        prepared_parent = self._prepare_ingest_payload(
            data=data,
            filename=filename,
            mime=mime,
            title=title,
            period_start=period_start,
            period_end=period_end,
            period_label=period_label,
            artifact_family=artifact_family,
            channel=channel,
            provenance=provenance,
            unpack_zip=unpack_zip,
        )
        parent_role = "skip" if (prepared_parent["zip_children"] and role == "bind") else role

        # Pre-extract and stage all ZIP children (CAS write + structured parsing) BEFORE opening the SQLite write lock,
        # so parent + all children commit atomically inside a single transaction.
        _zip_child_strip_keys = frozenset({
            "kind",
            "doc_type",
            "sha256",
            "bytes",
            "size_bytes",
            "filename",
            "name",
            "file_id",
            "artifact_id",
            "artifact",
        })
        prepared_children: list[dict[str, Any]] = []
        parent_prov_dict = prepared_parent["prov_dict"]
        parent_family = prepared_parent["artifact_family"]
        for member in prepared_parent["zip_children"]:
            child_prov = {
                **{k: v for k, v in parent_prov_dict.items() if k not in _zip_child_strip_keys},
                "parent_sha256": prepared_parent["sha256"],
                "zip_member_path": member.member_path,
            }
            child_family = classify_artifact_family(child_prov, member.filename)
            if child_family == "other" and parent_family != "other":
                child_family = parent_family
            # Prefer child filename's own period over parent ZIP bundle period (multi-month ZIPs),
            # stripping export-timestamp tokens so they never override the statement period.
            cleaned_member_fn = _EXPORT_TS_TOKEN_RE.sub("", member.filename)
            child_ps, child_pe = parse_period_range(cleaned_member_fn)
            if child_pe is None:
                child_ps = prepared_parent["period_start"]
                child_pe = prepared_parent["period_end"]
                child_pl = period_label or (child_pe[:7] if child_pe else "")
            else:
                child_pl = child_pe[:7]
            prepared_children.append(
                self._prepare_ingest_payload(
                    data=member.data,
                    filename=member.filename,
                    mime=member.mime,
                    title=None,
                    period_start=child_ps,
                    period_end=child_pe,
                    period_label=child_pl,
                    artifact_family=child_family,
                    channel=channel,
                    provenance=child_prov,
                    unpack_zip=False,
                )
            )

        with self._tx() as conn:
            if not is_system and authorize_actor_ledger:
                auth_ledger_row = self._get_ledger_row(conn, lid)
                actor_group_set = (
                    {g.strip() for g in actor_groups if g and g.strip()} if actor_groups is not None else None
                )
                try:
                    self._evaluate_ledger_access_conn(
                        conn,
                        auth_ledger_row,
                        uploader,
                        actor_group_set,
                        require_groups=require_ledger_groups,
                        min_role="editor",
                    )
                except PermissionError as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            if not is_system and authorize_background_actor:
                try:
                    self._authorize_background_commit_conn(conn, uploader, lid, min_role="editor")
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            if not is_system and require_existing_writable_account:
                if account_id.lower().startswith("unmapped:"):
                    raise KeyError(account_id)
                req_acct_row = conn.execute(
                    "SELECT account_id, ledger_id, owner_scope, owner_person, created_by "
                    "FROM accounts WHERE account_id = ? AND ledger_id = ?",
                    (account_id, lid),
                ).fetchone()
                if req_acct_row is None:
                    raise KeyError(account_id)
                self._require_account_writable_conn(req_acct_row, uploader)
                if not scope_is_subset(scope, str(req_acct_row["owner_scope"] or "")):
                    raise PermissionError(
                        f"forbidden_scope: Scope {scope!r} widens account {account_id!r} "
                        f"scope {req_acct_row['owner_scope']!r}."
                    )
            if require_active_synci_connection_id:
                if not self._is_synci_connection_active_conn(
                    conn,
                    require_active_synci_connection_id,
                    lid,
                    expected_token_enc_sha256=require_active_synci_token_sha256,
                ):
                    raise SynciTokenRevokedError(
                        f"Synci connection {require_active_synci_connection_id!r} is inactive or revoked."
                    )
                if require_active_synci_stream_key:
                    if not self._is_synci_route_active_conn(
                        conn,
                        require_active_synci_connection_id,
                        lid,
                        require_active_synci_stream_key,
                        expected_account_id=account_id,
                        expected_owner_scope=scope,
                        synci_item_conn_id=require_active_synci_item_conn_id,
                    ):
                        raise SynciRouteObsoleteError(
                            f"Synci route {require_active_synci_stream_key!r} on connection "
                            f"{require_active_synci_connection_id!r} is no longer active for account {account_id!r}."
                        )
            effective_ingest_run_id = ingest_run_id
            if ensure_ingest_run and ingest_run_id:
                effective_ingest_run_id = self._ensure_ingest_run_conn(
                    conn,
                    run_id=ingest_run_id,
                    actor=uploader,
                    channel=channel,
                    ledger_id=lid,
                    provider=provider,
                )
            pending_cas_writes: list[tuple[str, bytes]] = []
            superseded_parent_ids: list[str] = []
            parent_doc, parent_created, parent_inserted = self._ingest_prepared_conn(
                conn,
                prepared=prepared_parent,
                lid=lid,
                account_id=account_id,
                scope=scope,
                uploader=uploader,
                is_system=is_system,
                provider=provider,
                channel=channel,
                role=role,
                effective_role=parent_role,
                legacy_vault_path=legacy_vault_path,
                parent_document_id=parent_document_id,
                parent_sha256=parent_sha256,
                ingest_run_id=effective_ingest_run_id,
                allowed_consumers=allowed_consumers,
                superseded_doc_ids_out=superseded_parent_ids,
                deferred_cas_writes=pending_cas_writes,
            )
            if subaccount_ids and not parent_doc.account_id.lower().startswith("unmapped:"):
                try:
                    self._apply_document_placement_conn(
                        conn,
                        ledger_id=parent_doc.ledger_id,
                        account_id=parent_doc.account_id,
                        document_id=parent_doc.document_id,
                        subaccount_ids=list(subaccount_ids),
                        now=utc_now_iso(),
                    )
                except KeyError as exc:
                    raise ValueError(f"Unknown subaccount_id: {exc.args[0]}") from exc
                placed = conn.execute(
                    "SELECT * FROM documents WHERE document_id = ?", (parent_doc.document_id,)
                ).fetchone()
                parent_doc = self._row_to_doc(placed)
            if not parent_inserted:
                for blob_sha, blob_bytes in pending_cas_writes:
                    if not self.cas.has(blob_sha):
                        self.cas.put_bytes(blob_bytes)
                return parent_doc, parent_created

            reused_or_new_child_ids: set[str] = set()
            for child_prepared in prepared_children:
                child_prepared["prov_dict"]["parent_document_id"] = parent_doc.document_id
                child_prepared["prov_dict"]["parent_sha256"] = parent_doc.source_sha256
                child_doc, _child_created, child_inserted = self._ingest_prepared_conn(
                    conn,
                    prepared=child_prepared,
                    lid=lid,
                    account_id=account_id,
                    scope=scope,
                    uploader=uploader,
                    is_system=is_system,
                    provider=provider,
                    channel=channel,
                    role=role,
                    effective_role=role,
                    legacy_vault_path=None,
                    parent_document_id=parent_doc.document_id,
                    parent_sha256=parent_doc.source_sha256,
                    ingest_run_id=effective_ingest_run_id,
                    allowed_consumers=allowed_consumers,
                    deferred_cas_writes=pending_cas_writes,
                )
                reused_or_new_child_ids.add(child_doc.document_id)
                if not child_inserted and superseded_parent_ids and child_doc.parent_document_id in superseded_parent_ids:
                    conn.execute(
                        "UPDATE documents SET parent_document_id = ?, parent_sha256 = ? WHERE document_id = ?",
                        (parent_doc.document_id, parent_doc.source_sha256, child_doc.document_id),
                    )

            # Safe post-child ZIP supersession cascade: deactivate children of superseded old parent ZIPs
            # EXCEPT any child document_id that was reused/reparented by the new ZIP.
            if superseded_parent_ids:
                cascade_ts = utc_now_iso()
                for old_pid in superseded_parent_ids:
                    if old_pid == parent_doc.document_id:
                        continue
                    old_child_bindings = conn.execute(
                        """
                        SELECT b.binding_id, b.source_sha256, d.document_id
                        FROM document_bindings b
                        JOIN documents d ON d.document_id = b.document_id
                        WHERE d.parent_document_id = ?
                          AND b.ledger_id = ?
                          AND b.account_id = ?
                          AND b.owner_scope = ?
                          AND (? != 'private' OR b.uploaded_by = ?)
                          AND b.is_active = 1
                        """,
                        (old_pid, lid, account_id, scope, scope, uploader),
                    ).fetchall()
                    to_cascade = [
                        cb
                        for cb in old_child_bindings
                        if str(cb["document_id"]) not in reused_or_new_child_ids
                    ]
                    if to_cascade:
                        with self._guard_consumer_pins_conn(
                            conn,
                            sha256s=[str(cb["source_sha256"]) for cb in to_cascade],
                            action="ingest",
                            allow_force=False,
                            now=cascade_ts,
                        ):
                            for cb in to_cascade:
                                conn.execute(
                                    "UPDATE document_bindings SET is_active = 0, superseded_by = ?, updated_at = ? WHERE binding_id = ?",
                                    (parent_doc.document_id, cascade_ts, cb["binding_id"]),
                                )

            # Persist durable CAS blobs only after all transactional authorization, route, trash, and
            # consumer-pin checks succeed, while still holding BEGIN IMMEDIATE so concurrent GC cannot race.
            for blob_sha, blob_bytes in pending_cas_writes:
                if not self.cas.has(blob_sha):
                    self.cas.put_bytes(blob_bytes)

        return parent_doc, True

    def _prepare_ingest_payload(
        self,
        *,
        data: bytes,
        filename: str,
        mime: str | None,
        title: str | None,
        period_start: str | None,
        period_end: str | None,
        period_label: str,
        artifact_family: str,
        channel: str,
        provenance: dict[str, Any] | None,
        unpack_zip: bool,
    ) -> dict[str, Any]:
        """Hash raw bytes and perform structured extraction / ZIP unpacking outside SQLite."""
        sha256 = hashlib.sha256(data).hexdigest()
        resolved_mime = mime or guess_mime(filename, data)
        prov_dict = dict(provenance or {})
        doc_title = (title or Path(filename).stem).strip() or filename

        clean_ps = (period_start or "").strip() or None
        clean_pe = (period_end or "").strip() or None
        if clean_pe is None:
            parsed_start, parsed_end = parse_period_range(period_label)
            if parsed_end is None:
                fn_start, fn_end = parse_period_range(filename)
                parsed_start = parsed_start or fn_start
                parsed_end = fn_end
            resolved_period_start = clean_ps or parsed_start
            resolved_period_end = parsed_end
        else:
            resolved_period_start = clean_ps
            resolved_period_end = clean_pe
        if resolved_period_start and resolved_period_end and resolved_period_start > resolved_period_end:
            raise ValueError(
                f"Invalid period bounds: period_start ({resolved_period_start}) > period_end ({resolved_period_end})"
            )
        resolved_family = artifact_family
        if resolved_family == "other":
            resolved_family = classify_artifact_family(
                {"channel": channel, **prov_dict}, filename
            )
        resolved_period_start, resolved_period_end, issue_date = normalize_first_of_month_statement_period(
            resolved_period_start, resolved_period_end, resolved_family
        )
        if issue_date is not None:
            prov_dict.setdefault("statement_issue_date", issue_date)

        parts: list[ExtractedPart] = []
        zip_children = []
        parse_status = "pending"
        is_zip = Path(filename).suffix.lower() == ".zip" or resolved_mime == "application/zip"
        if needs_whx1(filename, resolved_mime):
            if self.external_extractor_configured:
                parse_status = "queued"
            else:
                is_pdf = (
                    Path(filename).suffix.lower() == ".pdf"
                    or resolved_mime == "application/pdf"
                    or data.startswith(b"%PDF-")
                )
                if is_pdf:
                    parts = extract_pdf_text_fallback(data, filename)
                    if parts:
                        parse_status = "indexed"
                        prov_dict["extraction_backend"] = "pypdf_text_layer"
                    else:
                        parse_status = "stored"
                else:
                    parse_status = "stored"
        else:
            try:
                if is_zip and unpack_zip:
                    zip_children = unpack_zip_members(data, filename)
                parts = extract_structured(data, filename, resolved_mime)
                parse_status = "indexed" if parts else "stored"
            except ExtractionError as exc:
                parse_status = "parse_error"
                prov_dict["extraction_error"] = str(exc)
            except Exception as exc:
                parse_status = "parse_error"
                prov_dict["extraction_error"] = str(exc)

        return {
            "data": data,
            "sha256": sha256,
            "filename": filename,
            "mime": resolved_mime,
            "title": doc_title,
            "period_start": resolved_period_start,
            "period_end": resolved_period_end,
            "period_label": period_label,
            "artifact_family": resolved_family,
            "prov_dict": prov_dict,
            "parts": parts,
            "zip_children": zip_children,
            "parse_status": parse_status,
        }

    def _ingest_prepared_conn(
        self,
        conn: sqlite3.Connection,
        *,
        prepared: dict[str, Any],
        lid: str,
        account_id: str,
        scope: OwnerScope,
        uploader: str,
        is_system: bool,
        provider: str,
        channel: str,
        role: str,
        effective_role: str,
        legacy_vault_path: str | None,
        parent_document_id: str | None,
        parent_sha256: str | None,
        ingest_run_id: str | None,
        allowed_consumers: Iterable[str] | None,
        superseded_doc_ids_out: list[str] | None = None,
        deferred_cas_writes: list[tuple[str, bytes]] | None = None,
    ) -> tuple[DocumentRecord, bool, bool]:
        """Insert or deduplicate a single pre-extracted payload inside an active SQLite transaction."""
        data: bytes = prepared["data"]
        sha256: str = prepared["sha256"]
        filename: str = prepared["filename"]
        resolved_mime: str = prepared["mime"]
        doc_title: str = prepared["title"]
        resolved_period_start: str | None = prepared["period_start"]
        resolved_period_end: str | None = prepared["period_end"]
        period_label: str = prepared["period_label"]
        artifact_family: str = prepared["artifact_family"]
        prov_dict: dict[str, Any] = prepared["prov_dict"]
        parts: list[ExtractedPart] = prepared["parts"]
        parse_status: str = prepared["parse_status"]
        prov_json = json.dumps(prov_dict, sort_keys=True)
        now = utc_now_iso()

        if True:
            ledger_row = self._get_ledger_row(conn, lid)
            ledger_scopes = set(json.loads(ledger_row["allowed_scopes_json"]))
            ledger_consumers = json.loads(ledger_row["consumers_json"])
            if scope not in ledger_scopes:
                raise PermissionError(
                    f"Document scope {scope!r} is not allowed in ledger {lid!r} ({sorted(ledger_scopes)})."
                )

            acct_row = conn.execute(
                "SELECT ledger_id, owner_scope, owner_person, created_by, consumers_json, provider FROM accounts WHERE account_id = ?",
                (account_id,),
            ).fetchone()
            if acct_row is not None:
                if acct_row["ledger_id"] != lid:
                    raise PermissionError(
                        f"Account {account_id!r} does not belong to ledger {lid!r}."
                    )
                acct_scope = acct_row["owner_scope"]
                acct_creator = acct_row["created_by"]
                acct_owner_person = str(acct_row["owner_person"] or "").strip().lower()
                if not scope_is_subset(scope, acct_scope):
                    raise PermissionError(
                        f"Document scope {scope!r} widens account {account_id!r} scope {acct_scope!r}."
                    )
                if not is_system:
                    effective_owner = acct_owner_person or acct_creator
                    allowed = (
                        acct_scope == "ledger"
                        or (acct_scope == "private" and effective_owner == uploader)
                    )
                    if not allowed:
                        raise PermissionError(f"Account {account_id!r} is not accessible to {uploader!r}.")
                acct_consumers = json.loads(acct_row["consumers_json"])
            else:
                acct_consumers = ledger_consumers if scope in CONSUMER_READABLE_SCOPES else []

            # Compute binding's allowed_consumers: NEVER grant internal consumers to private_unscoped or restricted.
            if scope not in CONSUMER_READABLE_SCOPES:
                eff_consumers: list[str] = []
            elif allowed_consumers is not None:
                eff_consumers = [c.strip() for c in allowed_consumers if c and c.strip()]
                disallowed = [c for c in eff_consumers if c not in ledger_consumers]
                if disallowed:
                    raise PermissionError(f"Consumers {disallowed!r} not allowed in ledger {lid!r}.")
            else:
                eff_consumers = list(acct_consumers)

            # Defer durable CAS writes until after trash/authorization/pin checks succeed (flushed
            # inside the same BEGIN IMMEDIATE transaction before commit so concurrent GC cannot race).
            conn.execute(
                """
                INSERT OR IGNORE INTO cas_blobs (sha256, byte_size, mime, first_seen_at)
                VALUES (?, ?, ?, ?)
                """,
                (sha256, len(data), resolved_mime, now),
            )

            if scope == "private":
                existing = conn.execute(
                    """
                    SELECT d.* FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                      AND b.owner_scope = ? AND b.uploaded_by = ?
                    LIMIT 1
                    """,
                    (lid, account_id, sha256, scope, uploader),
                ).fetchone()
            else:
                existing = conn.execute(
                    """
                    SELECT d.* FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                      AND b.owner_scope = ?
                    LIMIT 1
                    """,
                    (lid, account_id, sha256, scope),
                ).fetchone()
            direct_active_match = existing is not None
            replaced_archive_doc_id: str | None = None
            if (
                direct_active_match
                and existing is not None
                and str(existing["channel"] or "").strip().lower() == _ARCHIVE_CHANNEL
                and channel.strip().lower() != _ARCHIVE_CHANNEL
                and not account_id.lower().startswith("unmapped:")
            ):
                replaced_archive_doc_id = str(existing["document_id"])
                existing = None
                direct_active_match = False
            if existing is None and replaced_archive_doc_id is None and scope != "private":
                # Prevent resurrecting a canonical document that was previously moved out of `account_id`
                # via `reclassify_document_with_merge()` (which leaves an inactive binding on the old account).
                existing = conn.execute(
                    """
                    SELECT d.* FROM documents d
                    JOIN document_bindings b_active ON b_active.document_id = d.document_id AND b_active.is_active = 1
                    JOIN document_bindings b_prev ON b_prev.document_id = d.document_id AND b_prev.is_active = 0
                    WHERE b_active.ledger_id = ? AND b_active.source_sha256 = ? AND b_active.owner_scope = ?
                      AND b_prev.ledger_id = ? AND b_prev.account_id = ? AND b_prev.source_sha256 = ?
                    LIMIT 1
                    """,
                    (lid, sha256, scope, lid, account_id, sha256),
                ).fetchone()
            if existing is None and replaced_archive_doc_id is None and account_id.lower().startswith("unmapped:"):
                # Prevent re-quarantining bytes that were already reclassified out of this unmapped:* slot
                # into a real account visible to the uploader (never matching restricted targets).
                existing = conn.execute(
                    """
                    SELECT d.* FROM documents d
                    JOIN document_bindings b_active ON b_active.document_id = d.document_id AND b_active.is_active = 1
                    JOIN document_bindings b_prev ON b_prev.document_id = d.document_id AND b_prev.is_active = 0
                    WHERE b_active.ledger_id = ? AND b_active.source_sha256 = ?
                      AND b_active.account_id NOT LIKE 'unmapped:%'
                      AND (b_active.owner_scope = 'ledger' OR (b_active.owner_scope = 'private' AND b_active.uploaded_by = ?))
                      AND b_prev.ledger_id = ? AND b_prev.account_id = ? AND b_prev.source_sha256 = ?
                      AND (b_prev.owner_scope != 'private' OR b_prev.uploaded_by = ?)
                    LIMIT 1
                    """,
                    (lid, sha256, uploader, lid, account_id, sha256, uploader),
                ).fetchone()
            if existing is None and replaced_archive_doc_id is None and scope != "restricted":
                # Trash guard: identical bytes a person moved to Trash must not be resurrected as a new
                # document by an automated fetch/push. A direct WebUI upload asks to restore instead.
                trashed = conn.execute(
                    f"""
                    SELECT d.* {_LIVE_TRASH_FROM_SQL}
                      AND b.ledger_id = ? AND b.source_sha256 = ?
                      AND ((b.account_id = ? AND b.owner_scope = ?) OR ? LIKE 'unmapped:%')
                      AND {self._binding_scope_sql('b')}
                      AND (? OR {self._trash_account_scope_sql()})
                    ORDER BY (b.account_id = ?) DESC, t.trashed_at DESC
                    LIMIT 1
                    """,
                    (lid, sha256, account_id, scope, account_id.lower(), uploader, is_system, uploader, account_id),
                ).fetchone()
                if trashed is not None:
                    if channel.strip().lower() == "upload" and not is_system and parent_document_id is None:
                        raise DocumentInTrashError(str(trashed["document_id"]))
                    return self._row_to_doc(trashed), False, False
            if deferred_cas_writes is not None:
                deferred_cas_writes.append((sha256, data))
            elif not self.cas.has(sha256):
                self.cas.put_bytes(data)
            if existing is not None:
                if acct_row is not None and not account_id.lower().startswith("unmapped:"):
                    conn.execute(
                        """
                        UPDATE accounts
                        SET last_synced_at = CASE
                                WHEN last_synced_at IS NULL OR last_synced_at = '' OR last_synced_at < ? THEN ?
                                ELSE last_synced_at
                            END,
                            updated_at = ?
                        WHERE account_id = ?
                        """,
                        (now, now, now, account_id),
                    )
                if legacy_vault_path:
                    self._upsert_path_alias_conn(
                        conn,
                        ledger_id=lid,
                        legacy_vault_path=legacy_vault_path,
                        source_sha256=sha256,
                        document_id=str(existing["document_id"]),
                        scope=scope,
                        now=now,
                    )
                if direct_active_match and str(existing["account_id"] or "") == account_id:
                    existing_doc_id = str(existing["document_id"])
                    try:
                        existing_prov = json.loads(existing["provenance_json"] or "{}")
                    except ValueError:
                        existing_prov = {}
                    if not isinstance(existing_prov, dict):
                        existing_prov = {}
                    period_locked = bool(existing_prov.get("period_locked"))
                    family_locked = bool(existing_prov.get("family_locked"))

                    new_ps = existing["period_start"]
                    new_pe = existing["period_end"]
                    new_pl = existing["period_label"]
                    narrowed_range_start = False
                    if not period_locked and (resolved_period_start or resolved_period_end or period_label):
                        ex_ps = str(existing["period_start"] or "").strip() or None
                        ex_pe = str(existing["period_end"] or "").strip() or None
                        unioned = False
                        if ex_ps and ex_pe and resolved_period_start and resolved_period_end:
                            try:
                                ex_s = date.fromisoformat(ex_ps)
                                ex_e = date.fromisoformat(ex_pe)
                                in_s = date.fromisoformat(resolved_period_start)
                                in_e = date.fromisoformat(resolved_period_end)
                                if in_s <= ex_e + timedelta(days=1) and ex_s <= in_e + timedelta(days=1):
                                    u_ps = min(ex_s, in_s).isoformat()
                                    u_pe = max(ex_e, in_e).isoformat()
                                    new_ps = u_ps
                                    new_pe = u_pe
                                    new_pl = f"{u_ps}_to_{u_pe}" if (u_ps != resolved_period_start or u_pe != resolved_period_end) else period_label
                                    narrowed_range_start = in_s > ex_s
                                    unioned = True
                            except ValueError:
                                pass
                        if not unioned:
                            new_ps = resolved_period_start
                            new_pe = resolved_period_end
                            new_pl = period_label

                    new_fn = existing["filename"]
                    new_title = existing["title"]
                    if not period_locked:
                        if filename and filename != existing["filename"] and not narrowed_range_start:
                            new_fn = filename
                        if doc_title and doc_title != existing["title"] and not narrowed_range_start:
                            new_title = doc_title

                    new_fam = existing["artifact_family"]
                    if (
                        not family_locked
                        and artifact_family
                        and artifact_family != "other"
                        and artifact_family != existing["artifact_family"]
                    ):
                        new_fam = artifact_family

                    changed_fields: dict[str, dict[str, Any]] = {}
                    for key, old_v, new_v in (
                        ("period_start", existing["period_start"], new_ps),
                        ("period_end", existing["period_end"], new_pe),
                        ("period_label", existing["period_label"], new_pl),
                        ("filename", existing["filename"], new_fn),
                        ("title", existing["title"], new_title),
                        ("artifact_family", existing["artifact_family"], new_fam),
                    ):
                        if old_v != new_v:
                            changed_fields[key] = {"old": old_v, "new": new_v}

                    placement_filled = self._enrich_unplaced_dedup_provenance_conn(
                        conn,
                        ledger_id=lid,
                        account_id=account_id,
                        existing_row=existing,
                        existing_prov=existing_prov,
                        incoming_prov=prov_dict,
                    )

                    if changed_fields or placement_filled:
                        history = existing_prov.get("duplicate_refresh_history")
                        if not isinstance(history, list):
                            history = []
                        if changed_fields:
                            history.append({"at": now, "changes": changed_fields})
                        if placement_filled:
                            history.append({"at": now, "placement_filled": placement_filled, "channel": channel})
                        existing_prov["duplicate_refresh_history"] = history
                        if "period_label" in changed_fields or "period_end" in changed_fields or "period_start" in changed_fields:
                            existing_prov["period"] = new_pl
                        conn.execute(
                            """
                            UPDATE documents
                            SET period_start = ?,
                                period_end = ?,
                                period_label = ?,
                                filename = ?,
                                title = ?,
                                artifact_family = ?,
                                provenance_json = ?
                            WHERE document_id = ?
                            """,
                            (
                                new_ps,
                                new_pe,
                                new_pl,
                                new_fn,
                                new_title,
                                new_fam,
                                json.dumps(existing_prov, sort_keys=True),
                                existing_doc_id,
                            ),
                        )
                        if "filename" in changed_fields or "title" in changed_fields:
                            old_fn = str(existing["filename"] or "")
                            sec_rows = conn.execute(
                                "SELECT rowid AS _rowid, locator, title, markdown, ocr_used FROM sections WHERE document_id = ? ORDER BY ordinal",
                                (existing_doc_id,),
                            ).fetchall()
                            conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (existing_doc_id,))
                            if sec_rows:
                                for sr in sec_rows:
                                    sec_title = str(sr["title"] or "")
                                    if (
                                        "filename" in changed_fields
                                        and old_fn
                                        and (sec_title == old_fn or sec_title.startswith(f"{old_fn} "))
                                    ):
                                        sec_title = str(new_fn) + sec_title[len(old_fn) :]
                                        conn.execute(
                                            "UPDATE sections SET title = ? WHERE rowid = ?",
                                            (sec_title, sr["_rowid"]),
                                        )
                                    full_title = f"{new_title} {sec_title} {new_fn}".strip()
                                    body = strip_truncation_marker(sr["markdown"])
                                    nums = extract_normalized_numbers(f"{full_title}\n{body}")
                                    conn.execute(
                                        """
                                        INSERT INTO fts_chunks(title, body, normalized_numbers, document_id, account_id, locator)
                                        VALUES (?, ?, ?, ?, ?, ?)
                                        """,
                                        (full_title, body, nums, existing_doc_id, existing["account_id"], sr["locator"]),
                                    )
                            else:
                                self._write_metadata_fts_conn(conn, existing_doc_id, existing["account_id"], str(new_title), str(new_fn))
                        conn.execute(
                            "UPDATE document_bindings SET updated_at = ? WHERE document_id = ? AND is_active = 1",
                            (now, existing_doc_id),
                        )
                        existing = conn.execute(
                            "SELECT * FROM documents WHERE document_id = ?",
                            (existing_doc_id,),
                        ).fetchone()
                existing_doc = self._row_to_doc(existing)
                return existing_doc, False, False

            # Quarantine promotion: when landing onto a real account, promote an existing unmapped:*
            # document with the same (ledger_id, source_sha256) uploaded by the same actor in place.
            # Never implicitly promote archive_import private-review records into a ledger account.
            if replaced_archive_doc_id is None and not account_id.lower().startswith("unmapped:"):
                quarantined = conn.execute(
                    """
                    SELECT d.*, b.binding_id AS cur_binding_id FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.source_sha256 = ?
                      AND b.account_id LIKE 'unmapped:%'
                      AND b.uploaded_by = ?
                      AND (b.owner_scope != 'restricted' OR ? = 'restricted')
                      AND LOWER(d.channel) != 'archive_import'
                    LIMIT 1
                    """,
                    (lid, sha256, uploader, scope),
                ).fetchone()
                if quarantined is not None:
                    q_doc_id = str(quarantined["document_id"])
                    if acct_row is None:
                        conn.execute(
                            """
                            INSERT INTO accounts (
                                account_id, ledger_id, institution, display_name, owner_scope, created_by,
                                channel, consumers_json, currency, provider, fetch_profile_json, last_synced_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, '{}', ?, ?)
                            """,
                            (
                                account_id,
                                lid,
                                provider or channel,
                                account_id,
                                scope,
                                uploader,
                                channel,
                                json.dumps(eff_consumers),
                                provider,
                                now,
                                now,
                            ),
                        )
                    else:
                        conn.execute(
                            "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                            (now, now, account_id),
                        )
                    q_scope = str(quarantined["owner_scope"] or "").strip().lower()
                    q_widening = q_scope != "ledger" and scope == "ledger"
                    q_parent_doc_id = quarantined["parent_document_id"]
                    q_parent_sha256 = quarantined["parent_sha256"]
                    clear_q_parent = False
                    if q_parent_doc_id:
                        q_parent_row = conn.execute(
                            """
                            SELECT ledger_id, owner_scope, uploaded_by
                            FROM document_bindings
                            WHERE document_id = ? AND is_active = 1
                            ORDER BY updated_at DESC, rowid DESC
                            LIMIT 1
                            """,
                            (q_parent_doc_id,),
                        ).fetchone()
                        if q_parent_row is None or str(q_parent_row["ledger_id"] or "").strip().lower() != lid:
                            clear_q_parent = True
                        else:
                            qp_scope = str(q_parent_row["owner_scope"] or "").strip().lower()
                            qp_up = str(q_parent_row["uploaded_by"] or "").strip().lower()
                            if qp_scope == "restricted" or scope == "ledger" and qp_scope != "ledger" or scope == "private" and qp_scope != "ledger" and qp_up != uploader:
                                clear_q_parent = True
                    else:
                        clear_q_parent = True
                    if clear_q_parent:
                        q_parent_doc_id = None
                        q_parent_sha256 = None
                    try:
                        q_prov_base = json.loads(quarantined["provenance_json"] or "{}")
                    except ValueError:
                        q_prov_base = {}
                    if not isinstance(q_prov_base, dict):
                        q_prov_base = {}
                    if q_widening:
                        q_prov_base = _filter_provenance_for_widening(
                            q_prov_base,
                            keep_parent=not clear_q_parent,
                            keep_quarantine_reason=True,
                        )
                    else:
                        q_strip_keys: list[str] = ["quarantine_candidates"]
                        if clear_q_parent:
                            q_strip_keys.extend(["parent_document_id", "parent_sha256", "zip_member_path"])
                        for q_container in (
                            q_prov_base,
                            q_prov_base.get("meta") if isinstance(q_prov_base.get("meta"), dict) else None,
                        ):
                            if not isinstance(q_container, dict):
                                continue
                            for qk in q_strip_keys:
                                q_container.pop(qk, None)
                    promoted_filename = filename or str(quarantined["filename"] or "")
                    promoted_title = doc_title if q_widening else (doc_title or str(quarantined["title"] or ""))
                    clean_in_provider = str(provider or "").strip().lower()
                    acct_provider = str(acct_row["provider"] or "").strip().lower() if acct_row is not None else ""
                    if q_widening:
                        ok_in_p, clean_ok_in_p = validate_provenance_scalar("provider", clean_in_provider)
                        if ok_in_p:
                            promoted_provider = clean_ok_in_p.lower()
                        else:
                            ok_ap, clean_ok_ap = validate_provenance_scalar("provider", acct_provider)
                            promoted_provider = clean_ok_ap.lower() if ok_ap else ""
                        promoted_channel = (channel or "").strip() or str(quarantined["channel"] or "")
                    else:
                        promoted_provider = clean_in_provider or str(quarantined["provider"] or "")
                        promoted_channel = str(quarantined["channel"] or "")
                    incoming_has_period = bool(resolved_period_start or resolved_period_end or period_label)
                    if incoming_has_period:
                        promoted_period_start = resolved_period_start
                        promoted_period_end = resolved_period_end
                        promoted_period_label = period_label
                    else:
                        promoted_period_start = quarantined["period_start"]
                        promoted_period_end = quarantined["period_end"]
                        raw_q_pl = str(quarantined["period_label"] or "").strip()
                        if q_widening:
                            ok_q_pl, clean_q_pl = validate_provenance_scalar("period", raw_q_pl)
                            promoted_period_label = clean_q_pl if ok_q_pl else ""
                        else:
                            promoted_period_label = raw_q_pl
                    if (
                        promoted_period_start
                        and promoted_period_end
                        and str(promoted_period_start) > str(promoted_period_end)
                    ):
                        raise ValueError(
                            f"Invalid period bounds: period_start ({promoted_period_start}) > period_end ({promoted_period_end})"
                        )
                    promoted_ingest_run_id = ingest_run_id if q_widening else (ingest_run_id or quarantined["ingest_run_id"])
                    promoted_legacy_vault_path = (
                        (legacy_vault_path or "") if q_widening else (legacy_vault_path or quarantined["legacy_vault_path"])
                    )
                    with self._guard_consumer_pins_conn(
                        conn,
                        sha256s=[sha256],
                        action="ingest",
                        allow_force=False,
                        now=now,
                    ):
                        conn.execute(
                            "UPDATE document_bindings SET is_active = 0, updated_at = ? WHERE binding_id = ?",
                            (now, quarantined["cur_binding_id"]),
                        )
                        new_binding_id = f"bnd_{uuid.uuid4().hex[:16]}"
                        conn.execute(
                            """
                            INSERT INTO document_bindings (
                                binding_id, document_id, ledger_id, account_id, source_sha256,
                                owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                                ingest_run_id, is_active, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                            """,
                            (
                                new_binding_id,
                                q_doc_id,
                                lid,
                                account_id,
                                sha256,
                                scope,
                                uploader,
                                role,
                                json.dumps(eff_consumers),
                                promoted_ingest_run_id,
                                now,
                                now,
                            ),
                        )
                        merged_q_prov = _merge_provenance(json.dumps(q_prov_base, sort_keys=True), prov_dict)
                        conn.execute(
                            """
                            UPDATE documents
                            SET account_id = ?, owner_scope = ?, accounting_role = ?, artifact_family = ?,
                                provider = ?, channel = ?,
                                filename = ?, title = ?, period_start = ?, period_end = ?, period_label = ?,
                                provenance_json = ?, legacy_vault_path = ?, ingest_run_id = ?,
                                parent_document_id = ?, parent_sha256 = ?
                            WHERE document_id = ?
                            """,
                            (
                                account_id,
                                scope,
                                role,
                                artifact_family,
                                promoted_provider,
                                promoted_channel,
                                promoted_filename,
                                promoted_title,
                                promoted_period_start,
                                promoted_period_end,
                                promoted_period_label,
                                merged_q_prov,
                                promoted_legacy_vault_path,
                                promoted_ingest_run_id,
                                q_parent_doc_id,
                                q_parent_sha256,
                                q_doc_id,
                            ),
                        )
                    if legacy_vault_path:
                        self._upsert_path_alias_conn(
                            conn,
                            ledger_id=lid,
                            legacy_vault_path=legacy_vault_path,
                            source_sha256=sha256,
                            document_id=q_doc_id,
                            scope=scope,
                            now=now,
                        )
                    q_sections = conn.execute(
                        "SELECT locator, title, markdown, ocr_used FROM sections WHERE document_id = ? ORDER BY ordinal",
                        (q_doc_id,),
                    ).fetchall()
                    old_q_fn = str(quarantined["filename"] or "")
                    old_q_title = str(quarantined["title"] or "")
                    if q_sections:
                        q_parts = []
                        for s in q_sections:
                            s_title = str(s["title"] or "")
                            if old_q_fn and promoted_filename and old_q_fn != promoted_filename:
                                if s_title == old_q_fn:
                                    s_title = promoted_filename
                                elif old_q_fn in s_title:
                                    s_title = s_title.replace(old_q_fn, promoted_filename)
                            if old_q_title and old_q_title != promoted_title and s_title == old_q_title:
                                s_title = promoted_title or promoted_filename
                            q_parts.append(
                                ExtractedPart(
                                    locator=s["locator"],
                                    title=s_title,
                                    markdown=s["markdown"],
                                    ocr_used=bool(s["ocr_used"]),
                                )
                            )
                        self._write_sections_conn(
                            conn, q_doc_id, account_id, promoted_title, promoted_filename, q_parts
                        )
                    else:
                        self._write_metadata_fts_conn(
                            conn, q_doc_id, account_id, promoted_title, promoted_filename
                        )
                    promoted_row = conn.execute("SELECT * FROM documents WHERE document_id = ?", (q_doc_id,)).fetchone()
                    return self._row_to_doc(promoted_row), True, False

            ca_val = _prov_get(prov_dict, "content_addressed")
            should_auto_supersede = (
                channel.strip().lower() != "upload"
                and (
                    ca_val is False
                    or (
                        ca_val is None
                        and artifact_family in ("csv", "transactions_csv")
                    )
                )
            )

            # Check for a previously superseded document in the exact same slot (A -> B -> A reactivation
            # or stale A replay guard). Queries by slot instead of a deterministic document_id.
            sup_bnd = conn.execute(
                """
                SELECT b.rowid, b.binding_id, b.document_id, b.superseded_by, b.updated_at
                FROM document_bindings b
                WHERE b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ? AND b.owner_scope = ?
                  AND (b.owner_scope != 'private' OR b.uploaded_by = ?)
                  AND b.is_active = 0 AND b.superseded_by IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM document_bindings ba
                      WHERE ba.document_id = b.document_id AND ba.is_active = 1
                  )
                ORDER BY b.updated_at DESC, b.rowid DESC LIMIT 1
                """,
                (lid, account_id, sha256, scope, uploader),
            ).fetchone()
            if sup_bnd is not None:
                sup_doc_id = str(sup_bnd["document_id"])
                newer_revoked = conn.execute(
                    """
                    SELECT 1 FROM document_bindings
                    WHERE document_id = ?
                      AND is_active = 0
                      AND superseded_by IS NULL
                      AND binding_id != ?
                      AND (updated_at > ? OR (updated_at = ? AND rowid > ?))
                    LIMIT 1
                    """,
                    (
                        sup_doc_id,
                        sup_bnd["binding_id"],
                        sup_bnd["updated_at"],
                        sup_bnd["updated_at"],
                        sup_bnd["rowid"],
                    ),
                ).fetchone()
                if newer_revoked is None:
                    # Walk superseded_by transitively to check if any descendant superseder is active.
                    has_active_descendant = False
                    visited_sup: set[str] = {sup_doc_id}
                    stack_sup: list[str] = []
                    first_sup = str(sup_bnd["superseded_by"] or "").strip()
                    if first_sup:
                        stack_sup.append(first_sup)
                    while stack_sup:
                        cur_sup_doc = stack_sup.pop()
                        if not cur_sup_doc or cur_sup_doc in visited_sup:
                            continue
                        visited_sup.add(cur_sup_doc)
                        desc_rows = conn.execute(
                            "SELECT is_active, superseded_by FROM document_bindings WHERE document_id = ?",
                            (cur_sup_doc,),
                        ).fetchall()
                        for dr in desc_rows:
                            if int(dr["is_active"] or 0) == 1:
                                has_active_descendant = True
                                break
                            nxt = str(dr["superseded_by"] or "").strip()
                            if nxt and nxt not in visited_sup:
                                stack_sup.append(nxt)
                        if has_active_descendant:
                            break

                    can_reactivate = False
                    if (
                        should_auto_supersede
                        and resolved_period_end
                        and parent_document_id is None
                        and not account_id.lower().startswith("unmapped:")
                    ):
                        competing = self._find_stream_active_bindings_conn(
                            conn,
                            ledger_id=lid,
                            account_id=account_id,
                            provider=provider,
                            artifact_family=artifact_family,
                            period_start=resolved_period_start,
                            period_end=resolved_period_end,
                            new_source_sha256=sha256,
                            new_doc_id=sup_doc_id,
                            filename=filename,
                            provenance=prov_dict,
                            owner_scope=scope,
                            uploaded_by=uploader,
                        )
                        if not competing:
                            can_reactivate = not has_active_descendant
                        else:
                            competing_ids = {str(r["binding_id"]) for r in competing}
                            sup_count = self._supersede_period_binding_conn(
                                conn,
                                ledger_id=lid,
                                account_id=account_id,
                                provider=provider,
                                artifact_family=artifact_family,
                                period_start=resolved_period_start,
                                period_end=resolved_period_end,
                                new_source_sha256=sha256,
                                new_doc_id=sup_doc_id,
                                filename=filename,
                                provenance=prov_dict,
                                owner_scope=scope,
                                uploaded_by=uploader,
                                now=now,
                                require_all_binding_ids=competing_ids,
                                superseded_doc_ids_out=superseded_doc_ids_out,
                            )
                            can_reactivate = sup_count == len(competing_ids)
                    else:
                        can_reactivate = not has_active_descendant

                    existing_sup_doc = conn.execute(
                        "SELECT * FROM documents WHERE document_id = ?",
                        (sup_doc_id,),
                    ).fetchone()
                    if can_reactivate and existing_sup_doc is not None:
                        with self._guard_consumer_pins_conn(
                            conn,
                            sha256s=[sha256],
                            action="ingest",
                            allow_force=False,
                            now=now,
                        ):
                            conn.execute(
                                """
                                UPDATE document_bindings
                                SET is_active = 1, superseded_by = NULL, accounting_role = ?,
                                    allowed_consumers_json = ?, updated_at = ?
                                WHERE binding_id = ?
                                """,
                                (role, json.dumps(eff_consumers), now, sup_bnd["binding_id"]),
                            )
                            conn.execute(
                                """
                                UPDATE documents
                                SET period_end = ?, period_label = ?, provenance_json = ?,
                                    filename = ?, accounting_role = ?
                                WHERE document_id = ?
                                """,
                                (
                                    resolved_period_end if resolved_period_end is not None else existing_sup_doc["period_end"],
                                    period_label or existing_sup_doc["period_label"],
                                    _merge_provenance(existing_sup_doc["provenance_json"], prov_dict),
                                    filename or existing_sup_doc["filename"],
                                    role,
                                    sup_doc_id,
                                ),
                            )
                        existing_sup_doc = conn.execute(
                            "SELECT * FROM documents WHERE document_id = ?",
                            (sup_doc_id,),
                        ).fetchone()
                    if existing_sup_doc is not None:
                        if legacy_vault_path:
                            self._upsert_path_alias_conn(
                                conn,
                                ledger_id=lid,
                                legacy_vault_path=legacy_vault_path,
                                source_sha256=sha256,
                                document_id=sup_doc_id,
                                scope=scope,
                                now=now,
                            )
                        return self._row_to_doc(existing_sup_doc), False, False

            stale_superseder_id: str | None = None
            if (
                should_auto_supersede
                and resolved_period_end
                and parent_document_id is None
                and not account_id.lower().startswith("unmapped:")
            ):
                slot_active = self._find_stream_active_bindings_conn(
                    conn,
                    ledger_id=lid,
                    account_id=account_id,
                    provider=provider,
                    artifact_family=artifact_family,
                    period_start=resolved_period_start,
                    period_end=resolved_period_end,
                    new_source_sha256=sha256,
                    filename=filename,
                    provenance=prov_dict,
                    owner_scope=scope,
                    uploaded_by=uploader,
                )
                # Narrow, zero-schema in-slot equivalence check before superseding a single
                # exact-slot active document: first via provider-emitted content_fingerprint
                # (e.g. timestamp-bearing CSV snapshots), otherwise via structural equivalence
                # hash (e.g. re-downloaded PDF with new /CreationDate or HTML-as-XLS).
                exact_slot_rows = [
                    r
                    for r in slot_active
                    if str(r["period_end"] or "") == resolved_period_end
                    and (
                        resolved_period_start is None
                        or str(r["period_start"] or "") == resolved_period_start
                    )
                ]
                if len(exact_slot_rows) == 1:
                    cand = exact_slot_rows[0]
                    slot_equivalent = False
                    new_fp = _valid_content_fingerprint(prov_dict)
                    cand_prov: dict[str, Any] = {}
                    raw_cand_prov = cand["provenance_json"]
                    if isinstance(raw_cand_prov, str) and raw_cand_prov.strip():
                        try:
                            parsed_cand_prov = json.loads(raw_cand_prov)
                            if isinstance(parsed_cand_prov, dict):
                                cand_prov = parsed_cand_prov
                        except ValueError:
                            cand_prov = {}
                    old_fp = _valid_content_fingerprint(cand_prov)
                    if new_fp and old_fp:
                        slot_equivalent = hmac.compare_digest(old_fp, new_fp)
                    else:
                        new_eq = compute_structural_equivalence_hash(
                            data, filename=filename, mime=resolved_mime
                        )
                        if new_eq is not None:
                            try:
                                old_bytes = self.cas.get_bytes(str(cand["source_sha256"]))
                            except (FileNotFoundError, OSError):
                                old_bytes = b""
                            old_eq = (
                                compute_structural_equivalence_hash(
                                    old_bytes,
                                    filename=str(cand["filename"] or ""),
                                    mime=str(cand["source_mime"] or ""),
                                )
                                if old_bytes
                                else None
                            )
                            slot_equivalent = old_eq is not None and old_eq == new_eq
                    if slot_equivalent:
                        if acct_row is not None and not account_id.lower().startswith("unmapped:"):
                            conn.execute(
                                """
                                UPDATE accounts
                                SET last_synced_at = CASE
                                        WHEN last_synced_at IS NULL OR last_synced_at = '' OR last_synced_at < ? THEN ?
                                        ELSE last_synced_at
                                    END,
                                    updated_at = ?
                                WHERE account_id = ?
                                """,
                                (now, now, now, account_id),
                            )
                        if legacy_vault_path:
                            self._upsert_path_alias_conn(
                                conn,
                                ledger_id=lid,
                                legacy_vault_path=legacy_vault_path,
                                source_sha256=str(cand["source_sha256"]),
                                document_id=str(cand["document_id"]),
                                scope=scope,
                                now=now,
                            )
                        existing_eq_row = conn.execute(
                            "SELECT * FROM documents WHERE document_id = ?",
                            (str(cand["document_id"]),),
                        ).fetchone()
                        if existing_eq_row is not None:
                            return self._row_to_doc(existing_eq_row), False, False

                # Stale-incoming guard: when period_start is present and an active binding
                # for the same slot already covers a strictly newer period_end, keep the older
                # incoming document inactive (superseded by the newer doc).
                if resolved_period_start:
                    newer_rows = [
                        r
                        for r in slot_active
                        if str(r["period_end"] or "") > resolved_period_end
                    ]
                    if newer_rows:
                        newest = max(newer_rows, key=lambda r: str(r["period_end"] or ""))
                        stale_superseder_id = str(newest["document_id"])

            doc_id = _new_document_id()

            if acct_row is None:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, ledger_id, institution, display_name, owner_scope, created_by,
                        channel, consumers_json, currency, provider, fetch_profile_json, last_synced_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, '{}', ?, ?)
                    """,
                    (
                        account_id,
                        lid,
                        provider or channel,
                        account_id,
                        scope,
                        uploader,
                        channel,
                        json.dumps(eff_consumers),
                        provider,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                    (now, now, account_id),
                )

            from accounts_library.decode_service import plan_ingest_decode

            should_enqueue_decode = plan_ingest_decode(
                channel=channel,
                provider=provider,
                artifact_family=artifact_family,
                filename=filename,
                prov_dict=prov_dict,
            )

            conn.execute(
                """
                INSERT INTO documents (
                    document_id, ledger_id, account_id, owner_scope, uploaded_by, provider, channel,
                    artifact_family, filename, title, period_start, period_end, period_label,
                    source_sha256, source_mime, source_bytes, captured_at, accounting_role,
                    parse_status, legacy_vault_path, provenance_json, parent_document_id, parent_sha256,
                    ingest_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    lid,
                    account_id,
                    scope,
                    uploader,
                    provider,
                    channel,
                    artifact_family,
                    filename,
                    doc_title,
                    resolved_period_start,
                    resolved_period_end,
                    period_label,
                    sha256,
                    resolved_mime,
                    len(data),
                    now,
                    effective_role,
                    parse_status,
                    legacy_vault_path,
                    prov_json,
                    parent_document_id,
                    parent_sha256,
                    ingest_run_id,
                ),
            )
            # Supersede older active binding for non-content-addressed periodic exports
            # (e.g. calendar-aligned CSV/spreadsheet re-exports for the same period with updated bytes)
            # while keeping the old blob immutable in `cas_blobs`.
            if (
                stale_superseder_id is None
                and should_auto_supersede
                and resolved_period_end
                and parent_document_id is None
                and not account_id.lower().startswith("unmapped:")
            ):
                self._supersede_period_binding_conn(
                    conn,
                    ledger_id=lid,
                    account_id=account_id,
                    provider=provider,
                    artifact_family=artifact_family,
                    period_start=resolved_period_start,
                    period_end=resolved_period_end,
                    new_source_sha256=sha256,
                    new_doc_id=doc_id,
                    filename=filename,
                    provenance=prov_dict,
                    owner_scope=scope,
                    uploaded_by=uploader,
                    now=now,
                    superseded_doc_ids_out=superseded_doc_ids_out,
                )
            if replaced_archive_doc_id is not None:
                _reattach_archive_acceptances_conn(
                    conn,
                    old_document_id=replaced_archive_doc_id,
                    new_document_id=doc_id,
                )
                self._delete_document_rows_conn(conn, replaced_archive_doc_id)
            binding_id = f"bnd_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO document_bindings (
                    binding_id, document_id, ledger_id, account_id, source_sha256,
                    owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                    ingest_run_id, is_active, superseded_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    binding_id,
                    doc_id,
                    lid,
                    account_id,
                    sha256,
                    scope,
                    uploader,
                    effective_role,
                    json.dumps(eff_consumers),
                    ingest_run_id,
                    0 if stale_superseder_id is not None else 1,
                    stale_superseder_id,
                    now,
                    now,
                ),
            )
            if legacy_vault_path:
                self._upsert_path_alias_conn(
                    conn,
                    ledger_id=lid,
                    legacy_vault_path=legacy_vault_path,
                    source_sha256=sha256,
                    document_id=doc_id,
                    scope=scope,
                    now=now,
                )
            if parts:
                self._write_sections_conn(conn, doc_id, account_id, doc_title, filename, parts)
            else:
                self._write_metadata_fts_conn(conn, doc_id, account_id, doc_title, filename)
            if parse_status == "queued":
                conn.execute(
                    "INSERT OR IGNORE INTO jobs(kind, document_id, status, created_at, updated_at) VALUES ('extract', ?, 'pending', ?, ?)",
                    (doc_id, now, now),
                )
            if should_enqueue_decode:
                conn.execute(
                    "INSERT OR IGNORE INTO jobs(kind, document_id, status, created_at, updated_at) VALUES ('decode', ?, 'pending', ?, ?)",
                    (doc_id, now, now),
                )
            row = conn.execute("SELECT * FROM documents WHERE document_id = ?", (doc_id,)).fetchone()
            return self._row_to_doc(row), True, True

    def list_child_documents(
        self,
        parent_document_id: str,
        *,
        person: str,
        ledger_id: str | None = None,
    ) -> list[DocumentRecord]:
        """List active derived/unpacked child documents visible to `person`."""
        who = _normalize_person(person)
        clauses = ["d.parent_document_id = ?", self._binding_scope_sql("b")]
        params: list[Any] = [parent_document_id, who]
        if ledger_id is not None:
            clauses.append("b.ledger_id = ?")
            params.append(ledger_id.strip().lower())
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.* FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE {' AND '.join(clauses)}
                ORDER BY d.filename
                """,
                params,
            ).fetchall()
            return [self._row_to_doc(r) for r in rows]

    def visible_document_ids(
        self,
        person: str,
        document_ids: Iterable[str],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> set[str]:
        """Return the subset of ``document_ids`` with an active binding visible to ``person`` in ``ledger_id``."""
        clean_ids = sorted({str(d).strip() for d in document_ids if str(d or "").strip()})
        if not clean_ids:
            return set()
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        placeholders = ",".join("?" for _ in clean_ids)
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT DISTINCT b.document_id
                FROM document_bindings b
                WHERE b.is_active = 1
                  AND b.ledger_id = ?
                  AND b.document_id IN ({placeholders})
                  AND {self._binding_scope_sql('b')}
                """,
                [lid, *clean_ids, who],
            ).fetchall()
        return {str(r["document_id"]) for r in rows}

    def get_archive_view(self, person: str, doc: DocumentRecord) -> dict[str, Any] | None:
        """The ZIP ``doc`` is, or was unpacked from, with the files inside it, for folder-style browsing.

        Files link only to documents the caller can see. Names the archive recorded at unpack time with
        no visible document (moved elsewhere, private to someone else, or reused from an earlier ZIP)
        are listed without a link; they come from the archive's own index, which the caller can read.
        """
        if _is_zip_document(doc):
            parent: DocumentRecord | None = doc
        elif doc.parent_document_id:
            parent = self.get_document(person, doc.parent_document_id, ledger_id=doc.ledger_id)
            if parent is None or not _is_zip_document(parent):
                return None
        else:
            return None
        members: list[dict[str, Any]] = []
        known_names: set[str] = set()
        for child in self.list_child_documents(parent.document_id, person=person, ledger_id=parent.ledger_id):
            try:
                prov = json.loads(child.provenance_json or "{}")
            except ValueError:
                prov = {}
            raw_path = prov.get("zip_member_path") if isinstance(prov, dict) else None
            ok_path, clean_path = validate_provenance_scalar("zip_member_path", raw_path)
            member_path = clean_path if ok_path else str(child.filename)
            known_names.update(part.lower() for part in member_path.split("/"))
            known_names.add(child.filename.lower())
            members.append(
                {
                    "member_path": member_path,
                    "filename": child.filename,
                    "document_id": child.document_id,
                    "title": child.title,
                    "artifact_family": child.artifact_family,
                    "source_mime": child.source_mime,
                    "source_bytes": child.source_bytes,
                }
            )
        with self._read_conn() as conn:
            section_rows = conn.execute(
                "SELECT locator, title, markdown FROM sections WHERE document_id = ? AND locator LIKE 'zip-%' ORDER BY ordinal",
                (parent.document_id,),
            ).fetchall()
        for row in section_rows:
            name = str(row["title"] or "").split(" \u2014 ", 1)[0].strip()
            if not name or name.lower() in known_names:
                continue
            known_names.add(name.lower())
            size = re.search(r"\((\d+) bytes\)", str(row["markdown"] or ""))
            members.append(
                {
                    "member_path": name,
                    "filename": name,
                    "document_id": None,
                    "title": "",
                    "artifact_family": "",
                    "source_mime": "",
                    "source_bytes": int(size.group(1)) if size else None,
                }
            )
        members.sort(key=lambda m: str(m["member_path"]).lower())
        return {
            "document_id": parent.document_id,
            "filename": parent.filename,
            "title": parent.title,
            "source_bytes": parent.source_bytes,
            "parse_status": parent.parse_status,
            "members": members,
        }

    def reclassify_document(
        self,
        document_id: str,
        *,
        account_id: str | None = None,
        owner_scope: str | None = None,
        accounting_role: str | None = None,
        ledger_id: str | None = None,
        artifact_family: str | None = None,
        allowed_consumers: Iterable[str] | None = None,
        allow_scope_widen: bool = False,
    ) -> DocumentRecord:
        """Reclassify a document's binding while preserving its stable `document_id` (merging if target already exists)."""
        doc, _merged = self.reclassify_document_with_merge(
            document_id,
            account_id=account_id,
            owner_scope=owner_scope,
            accounting_role=accounting_role,
            ledger_id=ledger_id,
            artifact_family=artifact_family,
            allowed_consumers=allowed_consumers,
            allow_scope_widen=allow_scope_widen,
        )
        return doc

    def reclassify_document_with_merge(
        self,
        document_id: str,
        *,
        account_id: str | None = None,
        owner_scope: str | None = None,
        accounting_role: str | None = None,
        ledger_id: str | None = None,
        artifact_family: str | None = None,
        provider: str | None = None,
        period_start: str | None = _UNSET,
        period_end: str | None = _UNSET,
        period_label: Any = _UNSET,
        allowed_consumers: Iterable[str] | None = None,
        actor: str | None = None,
        actor_role: str | None = None,
        allow_scope_widen: bool = False,
        force_reason: str | None = None,
        placement_scope: Any = _UNSET,
        subaccount_ids: Any = _UNSET,
        record_move_audit_channel: str | None = None,
        enforce_cross_ledger_share_confirm: bool = False,
        expected_source_ledger_id: str | None = None,
        expected_source_account_id: str | None = None,
        require_unmapped_source: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> tuple[DocumentRecord, bool]:
        """Reclassify a document's binding, merging into an existing canonical target if same SHA already exists."""
        now = utc_now_iso()
        clean_actor = (actor or "").strip().lower()
        actor_group_set = (
            {g.strip() for g in actor_groups if g and g.strip()} if actor_groups is not None else None
        )
        expected_src_lid = expected_source_ledger_id.strip().lower() if expected_source_ledger_id is not None else None
        expected_src_acct = (
            expected_source_account_id.strip()
            if expected_source_account_id is not None and expected_source_account_id.strip()
            else None
        )
        with self._tx() as conn:
            doc_row = conn.execute("SELECT * FROM documents WHERE document_id = ?", (document_id,)).fetchone()
            if doc_row is None:
                raise FileNotFoundError(f"Document not found: {document_id}")
            if conn.execute(
                f"SELECT 1 {_LIVE_TRASH_FROM_SQL} AND t.document_id = ? LIMIT 1", (document_id,)
            ).fetchone() is not None:
                raise FileNotFoundError(f"Document is in Trash: {document_id}")
            live_binding = conn.execute(
                """
                SELECT binding_id, ledger_id, account_id, is_active
                FROM document_bindings
                WHERE document_id = ? AND (is_active = 1 OR superseded_by IS NOT NULL)
                ORDER BY is_active DESC, updated_at DESC, rowid DESC
                LIMIT 1
                """,
                (document_id,),
            ).fetchone()
            if live_binding is None:
                raise FileNotFoundError(f"Document has no active binding: {document_id}")
            if require_unmapped_source:
                if int(live_binding["is_active"] or 0) != 1:
                    raise PermissionError(
                        f"forbidden_move: Document {document_id!r} no longer has an active binding."
                    )
                if not str(live_binding["account_id"] or "").strip().lower().startswith("unmapped:"):
                    raise PermissionError(
                        f"forbidden_move: Document {document_id!r} is no longer unmapped."
                    )
                if expected_src_lid is not None and str(live_binding["ledger_id"] or "").strip().lower() != expected_src_lid:
                    raise PermissionError(
                        f"forbidden_ledger: Document {document_id!r} moved out of ledger {expected_src_lid!r}."
                    )
            if expected_src_acct is not None:
                if (
                    int(live_binding["is_active"] or 0) != 1
                    or str(live_binding["account_id"] or "").strip() != expected_src_acct
                    or str(doc_row["account_id"] or "").strip() != expected_src_acct
                ):
                    raise PermissionError(
                        f"forbidden_move: Document {document_id!r} moved out of account {expected_src_acct!r}."
                    )

            new_ledger = (ledger_id or doc_row["ledger_id"]).strip().lower()
            new_account = (account_id or doc_row["account_id"]).strip()
            if (
                not str(doc_row["account_id"] or "").lower().startswith("unmapped:")
                and new_account.lower().startswith("unmapped:")
            ):
                raise PermissionError(
                    f"Cannot reclassify mapped document {document_id!r} into quarantine account {new_account!r}."
                )
            new_scope = _normalize_scope(owner_scope) if owner_scope is not None else doc_row["owner_scope"]
            if accounting_role is not None and accounting_role.strip():
                new_role = accounting_role.strip().lower()
            elif (
                str(doc_row["accounting_role"] or "").strip().lower() == "unmapped"
                and not new_account.startswith("unmapped:")
            ):
                new_role = (
                    "archive"
                    if str(doc_row["channel"] or "").strip().lower() == _ARCHIVE_CHANNEL
                    else "bind"
                )
            else:
                new_role = str(doc_row["accounting_role"]).strip().lower()
            new_family = (
                artifact_family.strip() if isinstance(artifact_family, str) and artifact_family.strip() else doc_row["artifact_family"]
            )
            if new_role not in VALID_ACCOUNTING_ROLES:
                raise ValueError(f"Invalid accounting_role: {new_role!r}")

            ledger_row = self._get_ledger_row(conn, new_ledger)
            ledger_scopes = set(json.loads(ledger_row["allowed_scopes_json"]))
            ledger_consumers = json.loads(ledger_row["consumers_json"])
            if new_scope not in ledger_scopes:
                raise PermissionError(f"Scope {new_scope!r} not allowed in ledger {new_ledger!r}.")

            acct_row = conn.execute(
                "SELECT ledger_id, owner_scope, owner_person, created_by, consumers_json, provider FROM accounts WHERE account_id = ?",
                (new_account,),
            ).fetchone()
            if acct_row is None:
                raise ValueError(f"Target account not found: {new_account!r}")
            if acct_row["ledger_id"] != new_ledger:
                raise PermissionError(
                    f"Target account {new_account!r} does not belong to ledger {new_ledger!r}."
                )
            if not scope_is_subset(new_scope, acct_row["owner_scope"]):
                raise PermissionError(
                    f"New scope {new_scope!r} widens target account {new_account!r} scope {acct_row['owner_scope']!r}."
                )
            cur_scope = str(doc_row["owner_scope"] or "").strip().lower()
            cur_ledger = str(doc_row["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
            doc_uploader = str(doc_row["uploaded_by"] or "").strip().lower()
            if cur_scope == "restricted" and new_scope != "restricted":
                raise PermissionError(
                    f"Cannot widen restricted document {document_id!r} to scope {new_scope!r}."
                )
            if not scope_is_subset(new_scope, cur_scope):
                is_unmapped_source = str(doc_row["account_id"] or "").lower().startswith("unmapped:")
                if not (allow_scope_widen or is_unmapped_source):
                    raise PermissionError(
                        f"Widening document {document_id!r} from {cur_scope!r} to {new_scope!r} requires allow_scope_widen=True."
                    )

            # Revalidate live actor status, workspace roles, group eligibility, and provenance
            # inside the write transaction using the exact same access rules as
            # authorize_ledger_access so concurrent demotions, removals, group changes, or
            # ledger moves cannot race past pre-transaction authorization checks.
            if expected_src_lid is not None and cur_ledger != expected_src_lid:
                raise PermissionError(
                    f"forbidden_ledger: Document {document_id!r} moved out of ledger {expected_src_lid!r}."
                )
            if require_unmapped_source and not str(doc_row["account_id"] or "").strip().lower().startswith("unmapped:"):
                raise PermissionError(
                    f"forbidden_move: Document {document_id!r} is no longer unmapped."
                )
            live_src_role = (actor_role or "").strip().lower()
            if clean_actor and clean_actor != "system":
                src_ledger_row = (
                    ledger_row if new_ledger == cur_ledger else self._get_ledger_row(conn, cur_ledger)
                )
                try:
                    src_access = self._evaluate_ledger_access_conn(
                        conn,
                        src_ledger_row,
                        clean_actor,
                        actor_group_set,
                        require_groups=require_ledger_groups,
                        min_role="editor",
                    )
                except PermissionError as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
                live_src_role = str(src_access["role"])
                if new_ledger != cur_ledger:
                    try:
                        dst_access = self._evaluate_ledger_access_conn(
                            conn,
                            ledger_row,
                            clean_actor,
                            actor_group_set,
                            require_groups=require_ledger_groups,
                            min_role="editor",
                        )
                    except PermissionError as exc:
                        raise PermissionError(f"forbidden_ledger: {exc}") from exc
                    dst_is_acl = bool(dst_access["acl_managed"])
                    if (
                        new_scope == "ledger"
                        and not allow_scope_widen
                        and (dst_is_acl or enforce_cross_ledger_share_confirm)
                        and self._ledger_has_other_members_conn(conn, new_ledger, clean_actor)
                    ):
                        raise PermissionError(
                            "confirm_share_required: Moving a document into a shared workspace requires explicit confirmation."
                        )
                if cur_scope == "private" and doc_uploader and doc_uploader != clean_actor:
                    raise PermissionError("forbidden_scope: Cannot modify another member's private document.")
                if str(acct_row["owner_scope"] or "").strip().lower() == "private":
                    target_acct_owner = (
                        str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
                    )
                    if target_acct_owner and target_acct_owner != clean_actor:
                        raise PermissionError(
                            "forbidden_account: Cannot reclassify into another member's private account."
                        )
                if cur_scope == "ledger" and new_scope == "private":
                    if live_src_role != "owner" and doc_uploader != clean_actor:
                        raise PermissionError(
                            "forbidden_scope: Only a workspace owner or the original uploader can make a shared document private."
                        )
                if (
                    new_ledger != cur_ledger
                    and cur_scope == "ledger"
                    and self._ledger_has_other_members_conn(conn, cur_ledger, clean_actor)
                    and live_src_role != "owner"
                    and doc_uploader != clean_actor
                ):
                    raise PermissionError(
                        "forbidden_move: Only a workspace owner or the original uploader can move a shared document out of a shared workspace."
                    )

            if new_scope == "private":
                acct_owner = str(acct_row["owner_person"] or "").strip().lower()
                if acct_row["owner_scope"] == "private":
                    new_uploaded_by = acct_owner or str(acct_row["created_by"] or "").strip().lower() or clean_actor or doc_row["uploaded_by"]
                else:
                    new_uploaded_by = clean_actor or doc_row["uploaded_by"]
            else:
                new_uploaded_by = doc_row["uploaded_by"]

            archive_import = str(doc_row["channel"] or "").strip().lower() == _ARCHIVE_CHANNEL
            binding_role = "skip" if archive_import else new_role
            if archive_import and allowed_consumers and any(allowed_consumers):
                raise PermissionError("Archive imports cannot be released to consumers.")
            if archive_import or new_scope not in CONSUMER_READABLE_SCOPES:
                eff_consumers: list[str] = []
            elif allowed_consumers is not None:
                eff_consumers = [c.strip() for c in allowed_consumers if c and c.strip()]
                disallowed = [c for c in eff_consumers if c not in ledger_consumers]
                if disallowed:
                    raise PermissionError(f"Consumers {disallowed!r} not allowed in ledger {new_ledger!r}.")
            else:
                eff_consumers = json.loads(acct_row["consumers_json"])

            # Check for an existing canonical document in the target (ledger_id, account_id, sha, scope, [uploaded_by]).
            if new_scope == "private":
                canonical = conn.execute(
                    """
                    SELECT d.* FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE d.document_id != ?
                      AND b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                      AND b.owner_scope = ? AND b.uploaded_by = ?
                    LIMIT 1
                    """,
                    (
                        document_id,
                        new_ledger,
                        new_account,
                        doc_row["source_sha256"],
                        new_scope,
                        new_uploaded_by,
                    ),
                ).fetchone()
            else:
                canonical = conn.execute(
                    """
                    SELECT d.* FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE d.document_id != ?
                      AND b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                      AND b.owner_scope = ?
                    LIMIT 1
                    """,
                    (
                        document_id,
                        new_ledger,
                        new_account,
                        doc_row["source_sha256"],
                        new_scope,
                    ),
                ).fetchone()

            sha = str(doc_row["source_sha256"])
            should_audit_move = bool(
                record_move_audit_channel
                and new_ledger != cur_ledger
                and cur_scope == "ledger"
                and self._ledger_has_other_members_conn(conn, cur_ledger, clean_actor or "system")
            )
            if canonical is not None:
                canonical_id = str(canonical["document_id"])
                canon_uploader = str(canonical["uploaded_by"] or "").strip().lower()
                if cur_scope == "ledger" and doc_uploader != canon_uploader:
                    if live_src_role and live_src_role != "owner" and doc_uploader != clean_actor:
                        raise PermissionError(
                            "Only a workspace owner or the original uploader can merge a shared document "
                            "into a duplicate uploaded by another member."
                        )
                canon_period_end = (
                    ((str(period_end).strip() or None) if period_end is not None else None)
                    if period_end is not _UNSET
                    else canonical["period_end"]
                )
                if period_start is not _UNSET:
                    canon_period_start = (str(period_start).strip() or None) if period_start is not None else None
                elif period_end is not _UNSET and canon_period_end != canonical["period_end"]:
                    canon_period_start = None
                else:
                    canon_period_start = canonical["period_start"]
                if canon_period_start and canon_period_end and str(canon_period_start) > str(canon_period_end):
                    raise ValueError(
                        f"Invalid period bounds: period_start ({canon_period_start}) > period_end ({canon_period_end})"
                    )
                crossing_workspace_merge = new_ledger != cur_ledger
                widening_visibility_merge = cur_scope != "ledger" and new_scope == "ledger"
                has_explicit_period_label = isinstance(period_label, str) and bool(period_label.strip())
                if has_explicit_period_label:
                    canon_period_label = period_label.strip()
                    if crossing_workspace_merge or widening_visibility_merge:
                        ok_pl, clean_pl = validate_provenance_scalar("period", canon_period_label)
                        canon_period_label = clean_pl if ok_pl else ""
                elif period_end is not _UNSET:
                    canon_period_label = str(canon_period_end)[:7] if canon_period_end else ""
                    if crossing_workspace_merge or widening_visibility_merge:
                        ok_pl, clean_pl = validate_provenance_scalar("period", canon_period_label)
                        canon_period_label = clean_pl if ok_pl else ""
                else:
                    canon_period_label = canonical["period_label"]
                canon_period_changed = (
                    (period_start is not _UNSET and canon_period_start != canonical["period_start"])
                    or (period_end is not _UNSET and canon_period_end != canonical["period_end"])
                    or (
                        (has_explicit_period_label or period_end is not _UNSET)
                        and canon_period_label != canonical["period_label"]
                    )
                )
                with self._guard_consumer_pins_conn(
                    conn,
                    sha256s=[sha],
                    action="reclassify",
                    force_reason=force_reason,
                    actor=clean_actor or "system",
                    now=now,
                ):
                    if (
                        new_ledger == cur_ledger
                        and cur_scope == "ledger"
                        and new_scope == "ledger"
                        and doc_uploader != canon_uploader
                        and live_src_role == "owner"
                        and clean_actor
                    ):
                        # Only within the SAME workspace: preserve owner provenance on the surviving
                        # canonical copy so a non-owner editor who uploaded the duplicate cannot
                        # subsequently privatize it. Across workspaces, preserve destination provenance.
                        conn.execute(
                            "UPDATE documents SET uploaded_by = ? WHERE document_id = ?",
                            (clean_actor, canonical_id),
                        )
                        conn.execute(
                            "UPDATE document_bindings SET uploaded_by = ? WHERE document_id = ? AND is_active = 1",
                            (clean_actor, canonical_id),
                        )
                    if canon_period_changed:
                        try:
                            canon_prov = json.loads(canonical["provenance_json"] or "{}")
                        except ValueError:
                            canon_prov = {}
                        if not isinstance(canon_prov, dict):
                            canon_prov = {}
                        canon_prov["period_locked"] = True
                        canon_prov.pop("period", None)
                        canon_meta = canon_prov.get("meta") if isinstance(canon_prov.get("meta"), dict) else None
                        if canon_meta is not None:
                            canon_meta.pop("period", None)
                            if not canon_meta:
                                canon_prov.pop("meta", None)
                        conn.execute(
                            """
                            UPDATE documents
                            SET period_start = ?, period_end = ?, period_label = ?, provenance_json = ?
                            WHERE document_id = ?
                            """,
                            (
                                canon_period_start,
                                canon_period_end,
                                canon_period_label,
                                json.dumps(canon_prov, sort_keys=True),
                                canonical_id,
                            ),
                        )
                    conn.execute(
                        "UPDATE OR IGNORE path_aliases SET document_id = ?, ledger_id = ? WHERE document_id = ?",
                        (canonical_id, new_ledger, document_id),
                    )
                    conn.execute(
                        "UPDATE documents SET parent_document_id = ? WHERE parent_document_id = ?",
                        (canonical_id, document_id),
                    )
                    _reattach_archive_acceptances_conn(
                        conn,
                        old_document_id=document_id,
                        new_document_id=canonical_id,
                    )
                    conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
                    conn.execute("DELETE FROM document_subaccounts WHERE document_id = ?", (document_id,))
                    conn.execute("DELETE FROM documents WHERE document_id = ?", (document_id,))
                if placement_scope is not _UNSET or subaccount_ids is not _UNSET:
                    self._apply_document_placement_conn(
                        conn,
                        ledger_id=new_ledger,
                        account_id=new_account,
                        document_id=canonical_id,
                        placement_scope=placement_scope,
                        subaccount_ids=subaccount_ids,
                        source="manual",
                        now=now,
                    )
                if should_audit_move:
                    self._insert_moved_out_event_conn(
                        conn,
                        cur_ledger=cur_ledger,
                        new_ledger=new_ledger,
                        doc_row=doc_row,
                        channel=str(record_move_audit_channel),
                        actor=clean_actor or "system",
                        now=now,
                    )
                change_log.merged(conn, document_id, into=canonical_id)
                if clean_actor and clean_actor != "system":
                    change_log.record_move(
                        conn, actor=clean_actor, now=now, was=doc_row, document_id=canonical_id
                    )
                refreshed = conn.execute("SELECT * FROM documents WHERE document_id = ?", (canonical_id,)).fetchone()
                return self._row_to_doc(refreshed), True

            new_provider = (
                provider.strip().lower() if isinstance(provider, str) and provider.strip() else doc_row["provider"]
            )
            if period_end is not _UNSET:
                new_period_end = (str(period_end).strip() or None) if period_end is not None else None
            else:
                new_period_end = doc_row["period_end"]
            if period_start is not _UNSET:
                new_period_start = (str(period_start).strip() or None) if period_start is not None else None
            elif (
                period_end is not _UNSET
                and new_period_end != doc_row["period_end"]
            ):
                new_period_start = None
            else:
                new_period_start = doc_row["period_start"]
            if new_period_start and new_period_end and str(new_period_start) > str(new_period_end):
                raise ValueError(
                    f"Invalid period bounds: period_start ({new_period_start}) > period_end ({new_period_end})"
                )
            has_explicit_period_label = isinstance(period_label, str) and bool(period_label.strip())
            if has_explicit_period_label:
                new_period_label = period_label.strip()
            elif period_end is not _UNSET:
                new_period_label = str(new_period_end)[:7] if new_period_end else ""
            else:
                new_period_label = doc_row["period_label"]
            try:
                prov_obj = json.loads(doc_row["provenance_json"] or "{}")
            except ValueError:
                prov_obj = {}
            if not isinstance(prov_obj, dict):
                prov_obj = {}
            moving_from_unmapped = str(doc_row["account_id"] or "").strip().lower().startswith("unmapped:")
            crossing_workspace = new_ledger != cur_ledger
            widening_visibility = cur_scope != "ledger" and new_scope == "ledger"
            widening_non_quarantine = (not moving_from_unmapped) and widening_visibility
            new_legacy_vault_path = doc_row["legacy_vault_path"]
            new_ingest_run_id = doc_row["ingest_run_id"]
            new_parent_doc_id = doc_row["parent_document_id"]
            new_parent_sha256 = doc_row["parent_sha256"]
            clear_parent_link = False
            if new_parent_doc_id:
                parent_row = conn.execute(
                    """
                    SELECT ledger_id, owner_scope, uploaded_by
                    FROM document_bindings
                    WHERE document_id = ? AND is_active = 1
                    ORDER BY updated_at DESC, rowid DESC
                    LIMIT 1
                    """,
                    (new_parent_doc_id,),
                ).fetchone()
                if parent_row is None or str(parent_row["ledger_id"] or "").strip().lower() != new_ledger:
                    clear_parent_link = True
                else:
                    p_scope = str(parent_row["owner_scope"] or "").strip().lower()
                    p_up = str(parent_row["uploaded_by"] or "").strip().lower()
                    if p_scope == "restricted" or new_scope == "ledger" and p_scope != "ledger" or new_scope == "private" and p_scope != "ledger" and p_up != str(new_uploaded_by or "").strip().lower():
                        clear_parent_link = True
            else:
                # No active parent document (e.g. parent ZIP was purged and ON DELETE SET NULL
                # cleared parent_document_id): never retain orphaned parent_sha256 or archive provenance.
                clear_parent_link = True
            if clear_parent_link:
                new_parent_doc_id = None
                new_parent_sha256 = None
            if crossing_workspace or widening_visibility:
                new_legacy_vault_path = ""
                new_ingest_run_id = None
                prov_obj = _filter_provenance_for_widening(
                    prov_obj,
                    keep_parent=not clear_parent_link,
                    keep_quarantine_reason=False,
                )
                ok_p, clean_p = validate_provenance_scalar("provider", new_provider)
                if not ok_p:
                    acct_prov = str(acct_row["provider"] or "").strip().lower()
                    ok_ap, clean_ap = validate_provenance_scalar("provider", acct_prov)
                    new_provider = clean_ap.lower() if ok_ap else ""
                else:
                    new_provider = clean_p.lower()
                ok_pl, clean_pl = validate_provenance_scalar("period", new_period_label)
                new_period_label = clean_pl if ok_pl else ""
            period_changed = (
                (period_start is not _UNSET and new_period_start != doc_row["period_start"])
                or (period_end is not _UNSET and new_period_end != doc_row["period_end"])
                or (
                    (has_explicit_period_label or period_end is not _UNSET)
                    and new_period_label != doc_row["period_label"]
                )
            )
            if period_changed:
                prov_obj["period_locked"] = True
                # Remove stale provenance period labels whenever period changes.
                prov_obj.pop("period", None)
                meta_per = prov_obj.get("meta") if isinstance(prov_obj.get("meta"), dict) else None
                if meta_per is not None:
                    meta_per.pop("period", None)
                    if not meta_per:
                        prov_obj.pop("meta", None)
                if not (crossing_workspace or widening_visibility):
                    hist = prov_obj.get("period_repair_history")
                    if not isinstance(hist, list):
                        hist = []
                    hist.append(
                        {
                            "at": now,
                            "actor": clean_actor or "system",
                            "old_start": doc_row["period_start"],
                            "old_end": doc_row["period_end"],
                            "old_label": doc_row["period_label"],
                            "new_start": new_period_start,
                            "new_end": new_period_end,
                            "new_label": new_period_label,
                        }
                    )
                    prov_obj["period_repair_history"] = hist[-20:]
            if isinstance(artifact_family, str) and artifact_family.strip():
                prov_obj["family_locked"] = True
            if crossing_workspace or widening_non_quarantine:
                prov_obj.pop("reclassified_from", None)
                meta_rec = prov_obj.get("meta") if isinstance(prov_obj.get("meta"), dict) else None
                if meta_rec is not None:
                    meta_rec.pop("reclassified_from", None)
            elif new_account != doc_row["account_id"]:
                prov_obj.setdefault("reclassified_from", doc_row["account_id"])
            if clear_parent_link:
                for p_key in ("parent_document_id", "parent_sha256", "zip_member_path"):
                    prov_obj.pop(p_key, None)
                meta_p = prov_obj.get("meta") if isinstance(prov_obj.get("meta"), dict) else None
                if meta_p is not None:
                    for p_key in ("parent_document_id", "parent_sha256", "zip_member_path"):
                        meta_p.pop(p_key, None)
            if not new_account.lower().startswith("unmapped:"):
                for q_key in ("quarantine_candidates", "quarantine_reason"):
                    prov_obj.pop(q_key, None)
                meta_q = prov_obj.get("meta") if isinstance(prov_obj.get("meta"), dict) else None
                if meta_q is not None:
                    for q_key in ("quarantine_candidates", "quarantine_reason"):
                        meta_q.pop(q_key, None)
            if new_account != doc_row["account_id"] or new_ledger != doc_row["ledger_id"]:
                conn.execute(
                    "DELETE FROM document_subaccounts WHERE ledger_id = ? AND document_id = ?",
                    (doc_row["ledger_id"], document_id),
                )
                if not moving_from_unmapped:
                    if str(prov_obj.get("scope") or "").strip().lower() == "account":
                        prov_obj.pop("scope", None)
                    if str(prov_obj.get("placement_scope") or "").strip().lower() == "account":
                        prov_obj.pop("placement_scope", None)
                    meta_obj = prov_obj.get("meta") if isinstance(prov_obj.get("meta"), dict) else None
                    if meta_obj is not None:
                        if str(meta_obj.get("scope") or "").strip().lower() == "account":
                            meta_obj.pop("scope", None)
                        if str(meta_obj.get("placement_scope") or "").strip().lower() == "account":
                            meta_obj.pop("placement_scope", None)
            new_prov_json = json.dumps(prov_obj, sort_keys=True)

            with self._guard_consumer_pins_conn(
                conn,
                sha256s=[sha],
                action="reclassify",
                force_reason=force_reason,
                actor=clean_actor or "system",
                now=now,
            ):
                conn.execute(
                    "UPDATE document_bindings SET is_active = 0, superseded_by = NULL, updated_at = ? WHERE document_id = ?",
                    (now, document_id),
                )
                if (
                    new_scope not in CONSUMER_READABLE_SCOPES
                    or new_ledger != doc_row["ledger_id"]
                    or new_role not in ("bind", "archive")
                    or not eff_consumers
                ):
                    conn.execute(
                        """
                        UPDATE document_bindings
                        SET owner_scope = ?, accounting_role = ?, allowed_consumers_json = '[]',
                            superseded_by = NULL, updated_at = ?
                        WHERE document_id = ?
                        """,
                        (new_scope, binding_role, now, document_id),
                    )
                new_binding_id = f"bnd_{uuid.uuid4().hex[:16]}"
                conn.execute(
                    """
                    INSERT INTO document_bindings (
                        binding_id, document_id, ledger_id, account_id, source_sha256,
                        owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                        ingest_run_id, is_active, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        new_binding_id,
                        document_id,
                        new_ledger,
                        new_account,
                        doc_row["source_sha256"],
                        new_scope,
                        new_uploaded_by,
                        binding_role,
                        json.dumps(eff_consumers),
                        new_ingest_run_id,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE documents
                    SET ledger_id = ?, account_id = ?, owner_scope = ?, uploaded_by = ?, accounting_role = ?,
                        artifact_family = ?, provider = ?, period_start = ?, period_end = ?, period_label = ?,
                        provenance_json = ?, legacy_vault_path = ?, ingest_run_id = ?, parent_document_id = ?, parent_sha256 = ?
                    WHERE document_id = ?
                    """,
                    (
                        new_ledger,
                        new_account,
                        new_scope,
                        new_uploaded_by,
                        new_role,
                        new_family,
                        new_provider,
                        new_period_start,
                        new_period_end,
                        new_period_label,
                        new_prov_json,
                        new_legacy_vault_path,
                        new_ingest_run_id,
                        new_parent_doc_id,
                        new_parent_sha256,
                        document_id,
                    ),
                )
                if new_ledger != doc_row["ledger_id"]:
                    conn.execute(
                        "UPDATE OR IGNORE path_aliases SET ledger_id = ? WHERE document_id = ?",
                        (new_ledger, document_id),
                    )
            # Refresh account_id in FTS chunks
            sections = conn.execute(
                "SELECT locator, title, markdown, ocr_used FROM sections WHERE document_id = ? ORDER BY ordinal",
                (document_id,),
            ).fetchall()
            if sections:
                parts = [
                    ExtractedPart(
                        locator=s["locator"],
                        title=s["title"],
                        markdown=s["markdown"],
                        ocr_used=bool(s["ocr_used"]),
                    )
                    for s in sections
                ]
                self._write_sections_conn(conn, document_id, new_account, doc_row["title"], doc_row["filename"], parts)
            else:
                self._write_metadata_fts_conn(conn, document_id, new_account, doc_row["title"], doc_row["filename"])
            if placement_scope is not _UNSET or subaccount_ids is not _UNSET:
                self._apply_document_placement_conn(
                    conn,
                    ledger_id=new_ledger,
                    account_id=new_account,
                    document_id=document_id,
                    placement_scope=placement_scope,
                    subaccount_ids=subaccount_ids,
                    source="manual",
                    now=now,
                )
            if should_audit_move:
                self._insert_moved_out_event_conn(
                    conn,
                    cur_ledger=cur_ledger,
                    new_ledger=new_ledger,
                    doc_row=doc_row,
                    channel=str(record_move_audit_channel),
                    actor=clean_actor or "system",
                    now=now,
                )
            if clean_actor and clean_actor != "system":
                change_log.record_move(
                    conn, actor=clean_actor, now=now, was=doc_row, document_id=document_id
                )
            updated = conn.execute("SELECT * FROM documents WHERE document_id = ?", (document_id,)).fetchone()
            return self._row_to_doc(updated), False

    def reclassify_unmapped_documents(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        provider: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Re-evaluate unmapped/quarantined documents against the live SQLite catalog."""
        lid = ledger_id.strip().lower()
        clean_provider = (provider or "").strip().lower() or None
        catalog = self.build_live_catalog()

        sql = """
            SELECT d.* FROM documents d
            WHERE d.ledger_id = ?
              AND d.account_id LIKE 'unmapped:%'
              AND d.owner_scope != 'restricted'
              AND LOWER(d.channel) != 'archive_import'
              AND EXISTS (
                  SELECT 1 FROM document_bindings b
                  WHERE b.document_id = d.document_id AND b.is_active = 1
              )
            ORDER BY d.captured_at ASC, d.document_id ASC
        """
        params: list[Any] = [lid]

        with self._read_conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        docs = [self._row_to_doc(r) for r in rows]

        scanned = 0
        matched = 0
        reclassified = 0
        merged_count = 0
        ambiguous = 0
        still_unmapped = 0
        errors: list[dict[str, str]] = []
        items: list[dict[str, Any]] = []

        from accounts_library.ingest import extract_document_routing_inputs

        for doc in docs:
            try:
                parsed_prov = json.loads(doc.provenance_json or "{}")
                prov = parsed_prov if isinstance(parsed_prov, dict) else {}
            except ValueError:
                prov = {}
            routing = extract_document_routing_inputs(doc, prov)
            doc_provider = routing["provider"]
            if clean_provider is not None and doc_provider.lower() != clean_provider:
                continue
            scanned += 1
            clean_uploader = (doc.uploaded_by or "").strip()
            if not clean_uploader:
                still_unmapped += 1
                continue
            res = catalog.match_file(
                rel_path=routing["rel_path"],
                filename=routing["filename"],
                provider=doc_provider,
                rel=routing["rel"],
                artifact=routing["artifact"],
                kind=routing["kind"],
                doc_type=routing["doc_type"],
                owner=routing["owner"],
                channel=doc.channel,
                ledger_id=lid,
                actor=doc.uploaded_by,
            )
            if res.status == "ambiguous":
                ambiguous += 1
                continue
            if res.status != "matched" or res.match is None:
                still_unmapped += 1
                continue

            matched += 1
            acct = res.match.account
            target_family = res.match.artifact_family or (
                doc.artifact_family
                if doc.artifact_family != "other"
                else classify_artifact_family({"channel": doc.channel, **prov}, doc.filename)
            )
            target_provider = acct.provider or doc_provider or acct.institution.lower()
            entry: dict[str, Any] = {
                "document_id": doc.document_id,
                "filename": doc.filename,
                "from_account_id": doc.account_id,
                "to_account_id": acct.account_id,
                "owner_scope": res.match.owner_scope,
                "accounting_role": res.match.accounting_role,
                "artifact_family": target_family,
            }
            if not dry_run:
                try:
                    updated_doc, was_merged = self.reclassify_document_with_merge(
                        doc.document_id,
                        account_id=acct.account_id,
                        owner_scope=res.match.owner_scope,
                        accounting_role=res.match.accounting_role,
                        ledger_id=acct.ledger_id,
                        artifact_family=target_family,
                        provider=target_provider,
                        allowed_consumers=list(catalog.effective_consumers(acct)),
                        actor=doc.uploaded_by,
                        expected_source_ledger_id=lid,
                        require_unmapped_source=True,
                    )
                    reclassified += 1
                    if was_merged:
                        merged_count += 1
                    entry["merged"] = was_merged
                    entry["resolved_document_id"] = updated_doc.document_id
                except Exception as exc:
                    errors.append({"document_id": doc.document_id, "error": str(exc)})
                    continue
            items.append(entry)

        return {
            "dry_run": dry_run,
            "ledger_id": lid,
            "provider": clean_provider,
            "scanned": scanned,
            "matched": matched,
            "reclassified": reclassified,
            "merged": merged_count,
            "ambiguous": ambiguous,
            "still_unmapped": still_unmapped,
            "errors": errors,
            "items": items,
        }

    def delete_document(
        self,
        document_id: str,
        *,
        force_reason: str | None = None,
        actor: str = "system",
    ) -> bool:
        """Delete a document and its bindings/sections/FTS/aliases. Run `gc_unreferenced_cas()` to reclaim CAS bytes."""
        with self._tx() as conn:
            doc_row = conn.execute(
                "SELECT * FROM documents WHERE document_id = ?",
                (document_id,),
            ).fetchone()
            if doc_row is None:
                return False
            sha = str(doc_row["source_sha256"])
            with self._guard_consumer_pins_conn(
                conn,
                sha256s=[sha],
                action="delete",
                force_reason=force_reason,
                actor=actor,
            ):
                self._delete_document_rows_conn(conn, document_id)
                change_log.record_document(conn, action="deleted", actor=actor, now=utc_now_iso(), document=doc_row)
            return True

    def _delete_document_rows_conn(self, conn: sqlite3.Connection, document_id: str) -> None:
        """Delete a document and everything about it, including rows no foreign key cascades to."""
        conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
        conn.execute(
            "DELETE FROM fts_english WHERE rowid IN (SELECT id FROM sections WHERE document_id = ?)", (document_id,)
        )
        conn.execute("DELETE FROM document_requirement_assignments WHERE document_id = ?", (document_id,))
        conn.execute("DELETE FROM document_subaccounts WHERE document_id = ?", (document_id,))
        conn.execute("DELETE FROM document_trash WHERE document_id = ?", (document_id,))
        self._clear_orphaned_parent_links_conn(conn, document_id)
        # Promotions have already moved their links. A real purge leaves
        # durable tombstones and never changes historical delivery identities.
        conn.execute("UPDATE archive_v2_acceptances SET document_id=NULL WHERE document_id=?", (document_id,))
        conn.execute("DELETE FROM documents WHERE document_id = ?", (document_id,))

    @staticmethod
    def _clear_orphaned_parent_links_conn(conn: sqlite3.Connection, parent_document_id: str) -> None:
        """Clear parent_sha256 and archive-parent provenance on children before deleting a parent document."""
        children = conn.execute(
            "SELECT document_id, provenance_json FROM documents WHERE parent_document_id = ?",
            (parent_document_id,),
        ).fetchall()
        for ch in children:
            raw_prov = ch["provenance_json"]
            new_prov_json = raw_prov
            if isinstance(raw_prov, str) and raw_prov.strip():
                try:
                    p_obj = json.loads(raw_prov)
                except ValueError:
                    p_obj = None
                if isinstance(p_obj, dict):
                    changed = False
                    for container in (p_obj, p_obj.get("meta") if isinstance(p_obj.get("meta"), dict) else None):
                        if not isinstance(container, dict):
                            continue
                        for p_key in ("parent_document_id", "parent_sha256", "zip_member_path"):
                            if p_key in container:
                                container.pop(p_key, None)
                                changed = True
                    if changed:
                        new_prov_json = json.dumps(p_obj, sort_keys=True)
            conn.execute(
                "UPDATE documents SET parent_document_id = NULL, parent_sha256 = NULL, provenance_json = ? WHERE document_id = ?",
                (new_prov_json, str(ch["document_id"])),
            )

    # ------------------------------------------------------------------
    # Trash: reversible soft delete with a 30-day retention window
    # ------------------------------------------------------------------

    @staticmethod
    def _trash_meta(trashed_at: str, trashed_by: str, *, now: datetime | None = None) -> dict[str, Any]:
        ref_now = now or datetime.now(tz=UTC)
        try:
            when = datetime.strptime(trashed_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        except ValueError:
            when = ref_now
        purge_after = when + timedelta(days=TRASH_RETENTION_DAYS)
        remaining = purge_after - ref_now
        days_remaining = max(0, math.ceil(remaining.total_seconds() / 86400))
        return {
            "trashed_at": trashed_at,
            "trashed_by": trashed_by,
            "purge_after": purge_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days_remaining": days_remaining,
            "retention_days": TRASH_RETENTION_DAYS,
        }

    def trash_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Move a visible, mapped document into Trash by deactivating its binding (bytes and text are kept)."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with self._tx() as conn:
            if authorize_actor_ledger:
                self._require_ledger_editor_conn(
                    conn,
                    who,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = conn.execute(
                f"""
                SELECT d.document_id, d.title, d.filename, b.binding_id, b.ledger_id, b.account_id, b.source_sha256,
                       b.owner_scope, b.uploaded_by
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE d.document_id = ? AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                LIMIT 1
                """,
                (document_id, lid, who),
            ).fetchone()
            if row is None:
                raise FileNotFoundError(f"Document not found: {document_id}")
            if str(row["account_id"] or "").lower().startswith("unmapped:"):
                raise PermissionError("Quarantined triage documents are discarded from Triage, not moved to Trash.")
            if authorize_actor_ledger:
                acct_row = conn.execute(
                    "SELECT account_id, owner_scope, owner_person, created_by FROM accounts WHERE account_id = ? AND ledger_id = ?",
                    (str(row["account_id"]), lid),
                ).fetchone()
                if acct_row is None:
                    raise FileNotFoundError(f"Document not found: {document_id}")
                try:
                    self._require_account_writable_conn(acct_row, who)
                except KeyError as exc:
                    raise FileNotFoundError(f"Document not found: {document_id}") from exc
            if self._active_children_conn(conn, document_id) > 0:
                raise PermissionError("Move the files inside this archive to Trash first.")
            # Trashing makes the document unreadable to internal consumers: a consumer pin blocks it.
            with self._guard_consumer_pins_conn(
                conn,
                sha256s=[str(row["source_sha256"])],
                action="trash",
                allow_force=False,
                now=now,
            ):
                conn.execute(
                    "UPDATE document_bindings SET is_active = 0, superseded_by = NULL, updated_at = ? WHERE binding_id = ?",
                    (now, row["binding_id"]),
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO document_trash (
                    document_id, binding_id, ledger_id, account_id, source_sha256,
                    owner_scope, uploaded_by, trashed_at, trashed_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    document_id,
                    row["binding_id"],
                    row["ledger_id"],
                    row["account_id"],
                    row["source_sha256"],
                    row["owner_scope"],
                    row["uploaded_by"],
                    now,
                    who,
                ),
            )
            if not change_log.record_document(conn, action="trashed", actor=who, now=now, document=row):
                raise PermissionError("Cannot identify this trash occurrence.")
        return {"trashed": True, "document_id": document_id, **self._trash_meta(now, who)}

    @staticmethod
    def _active_children_conn(conn: sqlite3.Connection, document_id: str) -> int:
        return int(
            conn.execute(
                """
                SELECT COUNT(*) FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE d.parent_document_id = ?
                """,
                (document_id,),
            ).fetchone()[0]
        )

    @classmethod
    def _trash_account_scope_sql(cls) -> str:
        """The binding's current account must still exist in this ledger and admit the viewer."""
        return (
            "EXISTS (SELECT 1 FROM accounts a "
            "WHERE a.ledger_id = b.ledger_id AND a.account_id = b.account_id "
            f"AND {cls._acct_scope_sql('a')})"
        )

    @classmethod
    def _visible_trash_from_sql(cls) -> str:
        # Bind (ledger, viewer, viewer). Retention uses the unfiltered live set, even for orphan rows.
        return (
            f"{_LIVE_TRASH_FROM_SQL} AND b.ledger_id = ? AND {cls._binding_scope_sql('b')} "
            f"AND {cls._trash_account_scope_sql()}"
        )

    def _require_trash_account_conn(
        self, conn: sqlite3.Connection, who: str, lid: str, account_id: str
    ) -> sqlite3.Row:
        # An empty visible account needs a confirmation too. A hidden account must never get one.
        row = conn.execute(
            f"""SELECT a.account_id, a.owner_scope, a.owner_person, a.created_by FROM accounts a
                WHERE a.ledger_id = ? AND a.account_id = ? AND {self._acct_scope_sql('a')}""",
            (lid, account_id, who),
        ).fetchone()
        if row is None:
            raise KeyError(account_id)
        return row

    def _live_trash_row_conn(
        self, conn: sqlite3.Connection, who: str, document_id: str, lid: str
    ) -> sqlite3.Row | None:
        return conn.execute(
            f"""
            SELECT d.*, t.binding_id AS trash_binding_id, t.trashed_at, t.trashed_by,
                   b.account_id AS trash_account_id, b.owner_scope AS trash_owner_scope,
                   b.uploaded_by AS trash_uploaded_by
            {self._visible_trash_from_sql()}
              AND t.document_id = ?
            LIMIT 1
            """,
            (lid, who, who, document_id),
        ).fetchone()

    def get_trashed_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> tuple[DocumentRecord, dict[str, Any]] | None:
        """Return a caller-visible trashed document and its Trash metadata (account_id is the trashed binding's)."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self.read_snapshot() as conn:
            self._assert_ledger_access_conn(
                conn, lid, who, viewer_groups, require_ledger_groups=require_ledger_groups,
            )
            row = self._live_trash_row_conn(conn, who, document_id, lid)
        if row is None:
            return None
        meta = self._trash_meta(str(row["trashed_at"]), str(row["trashed_by"]))
        meta["account_id"] = str(row["trash_account_id"])
        return self._row_to_doc(row), meta

    def list_trashed_documents(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
        limit: int = 200,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = True,
    ) -> list[tuple[DocumentRecord, dict[str, Any]]]:
        """List the caller-visible documents currently in Trash, most recently trashed first."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        account_filter = ""
        params: list[Any] = [lid, who, who]
        if account_id is not None:
            account_filter = "AND b.account_id = ?"
            params.append(account_id)
        params.append(max(1, min(int(limit), 1000)))
        now = datetime.now(tz=UTC)
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            if account_id is not None:
                self._require_trash_account_conn(conn, who, lid, account_id)
            rows = conn.execute(
                f"""
                SELECT d.*, t.trashed_at, t.trashed_by
                {self._visible_trash_from_sql()} {account_filter}
                ORDER BY t.trashed_at DESC, d.document_id
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [
            (self._row_to_doc(r), self._trash_meta(str(r["trashed_at"]), str(r["trashed_by"]), now=now))
            for r in rows
        ]

    def count_trashed_documents(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, int]:
        """Return caller-visible Trash counts per account."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self.read_snapshot() as conn:
            self._assert_ledger_access_conn(
                conn, lid, who, viewer_groups, require_ledger_groups=require_ledger_groups,
            )
            rows = conn.execute(
                f"""
                SELECT b.account_id AS account_id, COUNT(*) AS n
                {self._visible_trash_from_sql()}
                GROUP BY b.account_id
                """,
                (lid, who, who),
            ).fetchall()
        return {str(r["account_id"]): int(r["n"]) for r in rows}

    def _account_trash_snapshot_conn(
        self,
        conn: sqlite3.Connection,
        who: str,
        lid: str,
        account: sqlite3.Row,
    ) -> tuple[list[dict[str, Any]], str]:
        """Compute the full sorted caller-visible live Trash membership and opaque snapshot ID for one account."""
        rows = conn.execute(
            f"""
            SELECT d.document_id,
                   t.binding_id,
                   t.source_sha256,
                   b.owner_scope,
                   b.uploaded_by,
                   t.trashed_at,
                   t.trashed_by,
                   b.updated_at AS binding_updated_at,
                   (
                       SELECT MAX(c.id) FROM change_log c
                       WHERE c.document_id = t.document_id
                         AND c.ledger_id = b.ledger_id
                         AND c.action = 'trashed'
                   ) AS trash_event_id,
                   (
                       SELECT MAX(c.id) FROM change_log c
                       WHERE c.document_id = t.document_id
                         AND c.ledger_id = b.ledger_id
                         AND c.action = 'restored'
                   ) AS restore_event_id
            {self._visible_trash_from_sql()} AND b.account_id = ?
            ORDER BY d.document_id ASC
            """,
            (lid, who, who, account["account_id"]),
        ).fetchall()
        entries: list[dict[str, Any]] = []
        digest_items: list[list[Any]] = []
        for r in rows:
            trash_ev = int(r["trash_event_id"]) if r["trash_event_id"] is not None else None
            restore_ev = int(r["restore_event_id"]) if r["restore_event_id"] is not None else None
            ambiguous = restore_ev is not None and (trash_ev is None or restore_ev > trash_ev)
            doc_id = str(r["document_id"])
            entries.append({"document_id": doc_id, "ambiguous": ambiguous})
            digest_items.append(
                [
                    doc_id,
                    str(r["binding_id"]),
                    str(r["source_sha256"]),
                    str(r["owner_scope"]),
                    str(r["uploaded_by"]),
                    str(r["trashed_at"]),
                    str(r["trashed_by"]),
                    str(r["binding_updated_at"]),
                    trash_ev,
                    restore_ev,
                ]
            )
        payload = json.dumps(
            {
                "v": 1, "actor": who, "ledger_id": lid, "account_id": account["account_id"],
                "account_scope": account["owner_scope"], "items": digest_items,
            },
            separators=(",", ":"),
            sort_keys=False,
        )
        snapshot_id = f"trash-v1:{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"
        return entries, snapshot_id

    def trash_account_snapshot(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = True,
    ) -> dict[str, Any]:
        """Return full visible count and opaque confirmation snapshot for one account's Trash."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        acct_id = account_id.strip()
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            account = self._require_trash_account_conn(conn, who, lid, acct_id)
            entries, snapshot_id = self._account_trash_snapshot_conn(conn, who, lid, account)
        return {"total_count": len(entries), "snapshot_id": snapshot_id}

    def empty_account_trash(
        self,
        person: str,
        account_id: str,
        *,
        snapshot_id: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = True,
    ) -> dict[str, Any]:
        """Permanently delete exactly the confirmed account Trash set in one immediate write transaction."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        acct_id = account_id.strip()
        deleted = 0
        kept: dict[str, str] = {}
        released_shas: set[str] = set()
        with self._tx() as conn:
            self._require_ledger_editor_conn(
                conn, who, lid, actor_groups=actor_groups, require_groups=require_ledger_groups,
            )
            account = self._require_trash_account_conn(conn, who, lid, acct_id)
            self._require_account_writable_conn(account, who)
            entries, current_snapshot_id = self._account_trash_snapshot_conn(conn, who, lid, account)
            if not isinstance(snapshot_id, str) or snapshot_id != current_snapshot_id:
                raise TrashSnapshotMismatchError(
                    current_snapshot_id=current_snapshot_id,
                    current_count=len(entries),
                )

            for entry in entries:
                doc_id = entry["document_id"]
                if entry["ambiguous"]:
                    kept[doc_id] = "ambiguous_trash_state"
                    continue
                if self._active_children_conn(conn, doc_id) > 0:
                    kept[doc_id] = "cannot_purge"
                    continue
                # A pin guard can reject a deletion after rows have changed.
                # Only this expected refusal is local to one document.
                conn.execute("SAVEPOINT purge_item")
                try:
                    result = self._purge_document_conn(conn, doc_id, actor=who)
                except PinnedDocumentError:
                    conn.execute("ROLLBACK TO purge_item")
                    kept[doc_id] = "pinned_by_consumer"
                else:
                    if not result["purged"]:
                        raise RuntimeError("Confirmed document disappeared inside the write transaction")
                    deleted += 1
                    released_shas.update(result["released"])
                conn.execute("RELEASE purge_item")

        _files, freed = self._unlink_unreferenced(released_shas)
        return {"deleted": deleted, "freed_bytes": freed, "kept": kept}

    def restore_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> DocumentRecord:
        """Restore a caller-visible trashed document by reactivating the binding it was trashed from."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with self._tx() as conn:
            if authorize_actor_ledger:
                self._require_ledger_editor_conn(
                    conn,
                    who,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = self._live_trash_row_conn(conn, who, document_id, lid)
            if row is None:
                raise FileNotFoundError(f"Document not in Trash: {document_id}")
            if authorize_actor_ledger:
                acct_row = conn.execute(
                    "SELECT account_id, owner_scope, owner_person, created_by FROM accounts WHERE account_id = ? AND ledger_id = ?",
                    (str(row["trash_account_id"]), lid),
                ).fetchone()
                if acct_row is None:
                    raise FileNotFoundError(f"Document not in Trash: {document_id}")
                try:
                    self._require_account_writable_conn(acct_row, who)
                except KeyError as exc:
                    raise FileNotFoundError(f"Document not in Trash: {document_id}") from exc
            clash = conn.execute(
                """
                SELECT document_id FROM document_bindings
                WHERE is_active = 1 AND ledger_id = ? AND account_id = ? AND source_sha256 = ? AND owner_scope = ?
                  AND (owner_scope != 'private' OR uploaded_by = ?)
                LIMIT 1
                """,
                (lid, row["trash_account_id"], row["source_sha256"], row["trash_owner_scope"], row["trash_uploaded_by"]),
            ).fetchone()
            if clash is not None:
                raise TrashRestoreConflictError(str(clash["document_id"]))
            conn.execute(
                "UPDATE document_bindings SET is_active = 1, updated_at = ? WHERE binding_id = ?",
                (now, row["trash_binding_id"]),
            )
            conn.execute("DELETE FROM document_trash WHERE document_id = ?", (document_id,))
            restored = conn.execute("SELECT * FROM documents WHERE document_id = ?", (document_id,)).fetchone()
            change_log.record_document(conn, action="restored", actor=who, now=now, document=restored)
        return self._row_to_doc(restored)

    def _purge_document_conn(
        self, conn: sqlite3.Connection, document_id: str, *, actor: str = "system"
    ) -> dict[str, Any]:
        """Permanently delete one document (all bindings, text, aliases).

        ``released`` lists the files that became unreferenced. The caller unlinks them with
        `_unlink_unreferenced` once this transaction has committed, never before.
        """
        doc = conn.execute(
            "SELECT * FROM documents WHERE document_id = ?", (document_id,)
        ).fetchone()
        if doc is None:
            conn.execute("DELETE FROM document_trash WHERE document_id = ?", (document_id,))
            return {"document_id": document_id, "purged": False, "released": []}
        sha = str(doc["source_sha256"])
        with self._guard_consumer_pins_conn(conn, sha256s=[sha], action="purge", allow_force=False):
            self._delete_document_rows_conn(conn, document_id)
            change_log.record_document(conn, action="deleted", actor=actor, now=utc_now_iso(), document=doc)
        return {"document_id": document_id, "purged": True, "released": self._release_blobs_conn(conn, [sha])}

    @staticmethod
    def _release_blobs_conn(conn: sqlite3.Connection, shas: Iterable[str]) -> list[str]:
        """Drop the rows derived from files nothing refers to; return the files that may now go."""
        released: list[str] = []
        pending = set(shas)
        while pending:
            free = pending - referenced_blobs(conn, pending)
            pending = set()
            for sha in sorted(free):
                pending.update(
                    str(r[0])
                    for r in conn.execute("SELECT payload_sha256 FROM extractions WHERE source_sha256 = ?", (sha,))
                )
                conn.execute("DELETE FROM extractions WHERE source_sha256 = ?", (sha,))
                conn.execute("DELETE FROM cas_blobs WHERE sha256 = ?", (sha,))
            released.extend(sorted(free))
            pending -= set(released)
        return released

    def _unlink_unreferenced(self, shas: Iterable[str]) -> tuple[int, int]:
        """Unlink files no committed row refers to; returns (files, bytes) removed.

        The write lock is held only to keep ingests out (they put a missing file back under the same
        lock); the transaction changes no row, so there is nothing a rollback could bring back. A file
        that cannot be removed is left for the next `gc_unreferenced_cas`.
        """
        files = freed = 0
        for chunk in sha_chunks(set(shas)):
            with self._tx() as conn:
                for sha in sorted(set(chunk) - referenced_blobs(conn, chunk)):
                    try:
                        if self.cas.has(sha):
                            freed += self.cas.delete_bytes(sha)
                            files += 1
                    except OSError as exc:
                        log.warning("Could not remove unreferenced file %s: %s", sha, exc)
        return files, freed

    def purge_trashed_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Delete a caller-visible trashed document forever (refuses documents that are not in Trash)."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._tx() as conn:
            if authorize_actor_ledger:
                self._require_ledger_editor_conn(
                    conn,
                    who,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = self._live_trash_row_conn(conn, who, document_id, lid)
            if row is None:
                raise FileNotFoundError(f"Document not in Trash: {document_id}")
            if authorize_actor_ledger:
                acct_row = conn.execute(
                    "SELECT account_id, owner_scope, owner_person, created_by FROM accounts WHERE account_id = ? AND ledger_id = ?",
                    (str(row["trash_account_id"]), lid),
                ).fetchone()
                if acct_row is None:
                    raise FileNotFoundError(f"Document not in Trash: {document_id}")
                try:
                    self._require_account_writable_conn(acct_row, who)
                except KeyError as exc:
                    raise FileNotFoundError(f"Document not in Trash: {document_id}") from exc
            if self._active_children_conn(conn, document_id) > 0:
                raise PermissionError("Files from this archive are back in the library; trash them first.")
            res = self._purge_document_conn(conn, document_id, actor=who)
        _files, freed = self._unlink_unreferenced(res.pop("released"))
        return {**res, "freed_bytes": freed}

    def purge_expired_trash(
        self,
        *,
        retention_days: int = TRASH_RETENTION_DAYS,
        now: datetime | None = None,
    ) -> dict[str, int]:
        """Delete forever every document trashed more than `retention_days` ago and sweep stale trash rows."""
        ref_now = now or datetime.now(tz=UTC)
        cutoff = (ref_now - timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._tx() as conn:
            stale = conn.execute(
                f"""
                DELETE FROM document_trash
                WHERE document_id NOT IN (SELECT t.document_id {_LIVE_TRASH_FROM_SQL})
                """
            ).rowcount
        with self._read_conn() as conn:
            expired = [
                str(r["document_id"])
                for r in conn.execute(
                    f"SELECT t.document_id {_LIVE_TRASH_FROM_SQL} AND t.trashed_at <= ? ORDER BY t.trashed_at",
                    (cutoff,),
                ).fetchall()
            ]
        purged = 0
        freed_bytes = 0
        for doc_id in expired:
            try:
                with self._tx() as conn:
                    still = conn.execute(
                        f"SELECT 1 {_LIVE_TRASH_FROM_SQL} AND t.document_id = ? AND t.trashed_at <= ?",
                        (doc_id, cutoff),
                    ).fetchone()
                    if still is None or self._active_children_conn(conn, doc_id) > 0:
                        continue
                    res = self._purge_document_conn(conn, doc_id)
            except PinnedDocumentError:
                log.warning("Trash retention purge skipped pinned document %s", doc_id)
                continue
            if res["purged"]:
                purged += 1
                freed_bytes += self._unlink_unreferenced(res["released"])[1]
        if purged or stale:
            log.info("Trash retention purge: %d documents deleted, %d stale rows swept", purged, stale)
        return {"purged_documents": purged, "freed_bytes": freed_bytes, "stale_rows": int(stale or 0)}

    def gc_unreferenced_cas(self, *, batch_size: int = 50, dry_run: bool = False) -> dict[str, int]:
        """Remove stored files that no document, binding, alias, pin, extraction or decoder evidence needs."""
        candidates = set(self.cas.list_sha256s())
        with self._read_conn() as conn:
            candidates |= {str(r[0]) for r in conn.execute("SELECT sha256 FROM cas_blobs")}
            unreferenced = sorted(candidates - referenced_blobs(conn, candidates))
        if dry_run:
            on_disk = [self.cas.path_for(sha) for sha in unreferenced if self.cas.has(sha)]
            return {"unreferenced_blobs": len(on_disk), "reclaimable_bytes": sum(p.stat().st_size for p in on_disk)}
        deleted = freed = 0
        step = max(1, int(batch_size))
        for i in range(0, len(unreferenced), step):
            with self._tx() as conn:
                released = self._release_blobs_conn(conn, unreferenced[i : i + step])
            files, size = self._unlink_unreferenced(released)
            deleted += files
            freed += size
        return {"deleted_blobs": deleted, "freed_bytes": freed}

    def get_active_binding(self, document_id: str) -> DocumentBindingRecord | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM document_bindings WHERE document_id = ? AND is_active = 1",
                (document_id,),
            ).fetchone()
            if row is None:
                return None
            return DocumentBindingRecord(
                binding_id=row["binding_id"],
                document_id=row["document_id"],
                ledger_id=row["ledger_id"],
                account_id=row["account_id"],
                source_sha256=row["source_sha256"],
                owner_scope=row["owner_scope"],
                uploaded_by=row["uploaded_by"],
                accounting_role=row["accounting_role"],
                allowed_consumers=tuple(json.loads(row["allowed_consumers_json"])),
                ingest_run_id=row["ingest_run_id"],
                is_active=bool(row["is_active"]),
                created_at=row["created_at"],
                updated_at=row["updated_at"],
            )

    def _write_metadata_fts_conn(
        self, conn: sqlite3.Connection, doc_id: str, account_id: str, title: str, filename: str
    ) -> None:
        conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (doc_id,))
        text = f"{title} {filename}"
        conn.execute(
            "INSERT INTO fts_chunks(title, body, normalized_numbers, document_id, account_id, locator) VALUES (?, ?, ?, ?, ?, ?)",
            (title, filename, extract_normalized_numbers(text), doc_id, account_id, "meta"),
        )

    def _upsert_path_alias_conn(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        legacy_vault_path: str,
        source_sha256: str,
        document_id: str,
        scope: str,
        now: str,
    ) -> None:
        """Upsert a legacy path alias without letting a non-ledger upload clobber an active ledger alias."""
        if scope != "ledger":
            existing_alias = conn.execute(
                """
                SELECT b.owner_scope
                FROM path_aliases pa
                JOIN document_bindings b
                  ON b.document_id = pa.document_id
                 AND (b.is_active = 1 OR b.superseded_by IS NOT NULL)
                WHERE pa.ledger_id = ? AND pa.legacy_vault_path = ?
                LIMIT 1
                """,
                (ledger_id, legacy_vault_path),
            ).fetchone()
            if existing_alias is not None and str(existing_alias["owner_scope"]) == "ledger":
                return
        conn.execute(
            """
            INSERT OR REPLACE INTO path_aliases(ledger_id, legacy_vault_path, source_sha256, document_id, imported_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ledger_id, legacy_vault_path, source_sha256, document_id, now),
        )

    def _insert_fts_chunk_conn(
        self,
        conn: sqlite3.Connection,
        doc_id: str,
        account_id: str,
        doc_title: str,
        filename: str,
        locator: str,
        section_title: str,
        markdown: str,
    ) -> None:
        full_title = f"{doc_title} {section_title} {filename}".strip()
        body = strip_truncation_marker(markdown)
        nums = extract_normalized_numbers(f"{full_title}\n{body}")
        conn.execute(
            """
            INSERT INTO fts_chunks(title, body, normalized_numbers, document_id, account_id, locator)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (full_title, body, nums, doc_id, account_id, locator),
        )

    def _rebuild_fts_for_doc_conn(
        self,
        conn: sqlite3.Connection,
        doc_id: str,
        account_id: str,
        doc_title: str,
        filename: str,
        *,
        clear_existing: bool = True,
    ) -> None:
        if clear_existing:
            conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (doc_id,))
        sec_rows = conn.execute(
            """
            SELECT locator, title, markdown
            FROM sections
            WHERE document_id = ?
            ORDER BY ordinal ASC, id ASC
            """,
            (doc_id,),
        ).fetchall()
        if not sec_rows:
            self._write_metadata_fts_conn(conn, doc_id, account_id, doc_title, filename)
            return
        for sec in sec_rows:
            self._insert_fts_chunk_conn(
                conn,
                doc_id,
                account_id,
                doc_title,
                filename,
                str(sec["locator"]),
                str(sec["title"] or ""),
                str(sec["markdown"] or ""),
            )

    def _write_sections_conn(
        self,
        conn: sqlite3.Connection,
        doc_id: str,
        account_id: str,
        doc_title: str,
        filename: str,
        parts: list[ExtractedPart],
    ) -> None:
        conn.execute("DELETE FROM sections WHERE document_id = ?", (doc_id,))
        conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (doc_id,))
        if not parts:
            self._write_metadata_fts_conn(conn, doc_id, account_id, doc_title, filename)
            return
        for idx, part in enumerate(parts):
            conn.execute(
                """
                INSERT INTO sections(document_id, locator, title, ordinal, markdown, ocr_used)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (doc_id, part.locator, part.title, idx, part.markdown, int(part.ocr_used)),
            )
            self._insert_fts_chunk_conn(
                conn,
                doc_id,
                account_id,
                doc_title,
                filename,
                part.locator,
                part.title,
                part.markdown,
            )

    def store_extracted_sections(
        self,
        document_id: str,
        parts: list[ExtractedPart],
        *,
        job_id: int | None = None,
        claim_token: str | None = None,
        reading: dict[str, Any] | None = None,
    ) -> bool:
        """Replace a document's sections. ``reading`` is the shared reader's READING when ``parts`` are its
        page transcription; any other extraction clears a stored reading, since it no longer describes
        the text held. Only sections, search rows, the parse status and the reading change."""
        now = utc_now_iso()
        reading_json = json.dumps(reading, ensure_ascii=False, sort_keys=True) if reading else ""
        with self._tx() as conn:
            if job_id is not None and claim_token is not None:
                cur = conn.execute(
                    "UPDATE jobs SET status = 'done', updated_at = ? WHERE id = ? AND status = 'running' AND claim_token = ?",
                    (now, int(job_id), claim_token),
                )
                if cur.rowcount == 0:
                    return False
            row = conn.execute("SELECT * FROM documents WHERE document_id = ?", (document_id,)).fetchone()
            if row is None:
                return False
            self._write_sections_conn(conn, document_id, row["account_id"], row["title"], row["filename"], parts)
            conn.execute(
                "UPDATE documents SET parse_status = ?, reading_json = ? WHERE document_id = ?",
                ("indexed" if parts else "stored", reading_json, document_id),
            )
            if job_id is None:
                conn.execute(
                    "UPDATE jobs SET status = 'done', updated_at = ? WHERE kind = 'extract' AND document_id = ?",
                    (now, document_id),
                )
            return True

    def claim_next_whx1_job(
        self,
        *,
        stale_minutes: int = 15,
        exclude_ids: set[int] | None = None,
    ) -> dict[str, Any] | None:
        """Atomically claim one pending extraction job newest-first by `period_end` / `captured_at`."""
        now_dt = datetime.now(tz=UTC)
        now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_cutoff = (now_dt - timedelta(minutes=stale_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        token = uuid.uuid4().hex
        with self._tx() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET attempts = attempts + 1,
                    status = CASE WHEN attempts + 1 >= max_attempts THEN 'failed' ELSE 'pending' END,
                    last_error = CASE
                        WHEN attempts + 1 >= max_attempts THEN 'stale_running_attempts_exhausted'
                        ELSE last_error
                    END,
                    claim_token = '',
                    updated_at = ?
                WHERE kind = 'extract' AND status = 'running' AND updated_at < ?
                """,
                (now, stale_cutoff),
            )
            conn.execute(
                """
                UPDATE documents
                SET parse_status = 'parse_error'
                WHERE parse_status IN ('queued', 'queued_whx1')
                  AND document_id IN (
                      SELECT document_id FROM jobs
                      WHERE kind = 'extract' AND status = 'failed' AND last_error = 'stale_running_attempts_exhausted'
                  )
                """
            )
            excl_sql = ""
            params: list[Any] = []
            if exclude_ids:
                placeholders = ",".join("?" for _ in exclude_ids)
                excl_sql = f"AND j.id NOT IN ({placeholders})"
                params.extend(int(i) for i in sorted(exclude_ids))
            row = conn.execute(
                f"""
                SELECT j.id, j.document_id, j.attempts, d.source_sha256, d.filename, d.source_mime, d.period_end
                FROM jobs j
                JOIN documents d ON d.document_id = j.document_id
                WHERE j.kind = 'extract' AND j.status = 'pending' AND j.attempts < j.max_attempts
                  AND EXISTS (SELECT 1 FROM document_bindings b WHERE b.document_id = d.document_id AND b.is_active = 1)
                  {excl_sql}
                ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end DESC, j.created_at DESC
                LIMIT 1
                """,
                params,
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE jobs SET status = 'running', claim_token = ?, updated_at = ? WHERE id = ?",
                (token, now, int(row["id"])),
            )
            out = dict(row)
            out["claim_token"] = token
            return out

    def list_reader_candidates(self) -> list[dict[str, Any]]:
        """Documents with an active binding that ``reread-photos`` may offer to the reader, oldest first:
        their file facts, whether the model already read them, and whether extraction is still queued."""
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT d.document_id, d.filename, d.source_mime, d.source_sha256, d.source_bytes,
                       (d.reading_json != '') AS model_read,
                       EXISTS (
                           SELECT 1 FROM jobs j
                           WHERE j.document_id = d.document_id AND j.kind = 'extract'
                             AND j.status IN ('pending', 'running')
                       ) AS queued
                FROM documents d
                WHERE EXISTS (
                    SELECT 1 FROM document_bindings b WHERE b.document_id = d.document_id AND b.is_active = 1
                )
                  AND (lower(d.source_mime) LIKE 'image/%' OR lower(d.source_mime) = 'application/pdf'
                       OR lower(d.filename) LIKE '%.pdf')
                ORDER BY d.captured_at ASC, d.document_id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def requeue_busy_whx1_job(self, job_id: int, claim_token: str) -> None:
        """Return a busy job to `pending` without incrementing attempts (only if token matches)."""
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                "UPDATE jobs SET status = 'pending', claim_token = '', updated_at = ? WHERE id = ? AND status = 'running' AND claim_token = ?",
                (now, int(job_id), claim_token),
            )

    def fail_whx1_job(
        self,
        job_id: int,
        document_id: str,
        error: str,
        *,
        claim_token: str | None = None,
        permanent: bool = False,
    ) -> bool:
        now = utc_now_iso()
        err_msg = error[:1000]
        with self._tx() as conn:
            if permanent:
                if claim_token is not None:
                    cur = conn.execute(
                        """
                        UPDATE jobs
                        SET attempts = max_attempts,
                            last_error = ?,
                            claim_token = '',
                            status = 'failed',
                            updated_at = ?
                        WHERE id = ? AND status = 'running' AND claim_token = ?
                        """,
                        (err_msg, now, int(job_id), claim_token),
                    )
                    if cur.rowcount == 0:
                        return False
                else:
                    conn.execute(
                        """
                        UPDATE jobs
                        SET attempts = max_attempts,
                            last_error = ?,
                            claim_token = '',
                            status = 'failed',
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (err_msg, now, int(job_id)),
                    )
            else:
                if claim_token is not None:
                    cur = conn.execute(
                        """
                        UPDATE jobs
                        SET attempts = attempts + 1,
                            last_error = ?,
                            claim_token = '',
                            status = CASE WHEN attempts + 1 >= max_attempts THEN 'failed' ELSE 'pending' END,
                            updated_at = ?
                        WHERE id = ? AND status = 'running' AND claim_token = ?
                        """,
                        (err_msg, now, int(job_id), claim_token),
                    )
                    if cur.rowcount == 0:
                        return False
                else:
                    conn.execute(
                        """
                        UPDATE jobs
                        SET attempts = attempts + 1,
                            last_error = ?,
                            claim_token = '',
                            status = CASE WHEN attempts + 1 >= max_attempts THEN 'failed' ELSE 'pending' END,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (err_msg, now, int(job_id)),
                    )
            row = conn.execute("SELECT status FROM jobs WHERE id = ?", (int(job_id),)).fetchone()
            if row is not None and row["status"] == "failed":
                doc_row = conn.execute(
                    "SELECT provenance_json FROM documents WHERE document_id = ?",
                    (document_id,),
                ).fetchone()
                prov: dict[str, Any] = {}
                if doc_row is not None:
                    try:
                        parsed = json.loads(doc_row["provenance_json"] or "{}")
                        if isinstance(parsed, dict):
                            prov = parsed
                    except ValueError:
                        prov = {}
                prov["extraction_error"] = err_msg
                conn.execute(
                    "UPDATE documents SET parse_status = 'failed', provenance_json = ? WHERE document_id = ?",
                    (json.dumps(prov, sort_keys=True), document_id),
                )
            return True

    def record_capture_event(
        self,
        *,
        account_id: str,
        provider: str,
        channel: str,
        actor: str,
        owner_scope: str | None,
        status: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        reason: str = "",
        period_label: str = "",
        document_count: int = 0,
        details: dict[str, Any] | None = None,
        authorize_background_actor: bool = False,
        _conn: sqlite3.Connection | None = None,
    ) -> CaptureEventRecord:
        now = utc_now_iso()
        clean_actor, is_system = _normalize_ingest_actor(actor)
        scope = _normalize_scope(owner_scope)
        lid = ledger_id.strip().lower()
        details_json = json.dumps(details or {}, sort_keys=True)
        with self._tx_or_conn(_conn) as conn:
            self._get_ledger_row(conn, lid)
            if not is_system and authorize_background_actor:
                try:
                    self._authorize_background_commit_conn(conn, clean_actor, lid, min_role="editor")
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            cur = conn.execute(
                """
                INSERT INTO capture_events (
                    ledger_id, account_id, provider, channel, actor, owner_scope, status,
                    reason, period_label, document_count, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lid,
                    account_id,
                    provider,
                    channel,
                    clean_actor,
                    scope,
                    status,
                    reason,
                    period_label,
                    document_count,
                    details_json,
                    now,
                ),
            )
            event_id = int(cur.lastrowid or 0)
        return CaptureEventRecord(
            id=event_id,
            ledger_id=lid,
            account_id=account_id,
            provider=provider,
            channel=channel,
            actor=clean_actor,
            owner_scope=scope,
            status=status,
            reason=reason,
            period_label=period_label,
            document_count=document_count,
            details_json=details_json,
            created_at=now,
        )

    def requeue_failed_whx1_jobs_for_actor(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        document_ids: Iterable[str] | None = None,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Actor- and ledger-scoped requeue of failed WHX1 extraction jobs."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        filter_ids = [d.strip() for d in (document_ids or ()) if d and d.strip()]
        if document_ids is not None and not filter_ids:
            return {"requeued": 0, "document_ids": []}
        requeued_ids: list[str] = []
        with self._tx() as conn:
            if authorize_actor_ledger:
                self._require_ledger_editor_conn(
                    conn,
                    who,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            clauses = [
                "j.kind = 'extract'",
                "j.status = 'failed'",
                "b.ledger_id = ?",
                self._binding_scope_sql("b"),
            ]
            params: list[Any] = [lid, who]
            if filter_ids:
                placeholders = ",".join("?" for _ in filter_ids)
                clauses.append(f"j.document_id IN ({placeholders})")
                params.extend(filter_ids)
            rows = conn.execute(
                f"""
                SELECT j.id, j.document_id
                FROM jobs j
                JOIN documents d ON d.document_id = j.document_id
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE {' AND '.join(clauses)}
                """,
                params,
            ).fetchall()
            for r in rows:
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'pending', attempts = 0, claim_token = '', last_error = '', updated_at = ?
                    WHERE id = ?
                    """,
                    (now, r["id"]),
                )
                conn.execute(
                    "UPDATE documents SET parse_status = 'queued' WHERE document_id = ?",
                    (r["document_id"],),
                )
                requeued_ids.append(str(r["document_id"]))
        return {"requeued": len(requeued_ids), "document_ids": requeued_ids}

    def discard_quarantined_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        authorize_actor_ledger: bool = False,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Custody-safe discard for caller-owned private unmapped:* triage documents with zero aliases/hints."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with self._tx() as conn:
            if authorize_actor_ledger:
                self._require_ledger_editor_conn(
                    conn,
                    who,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = conn.execute(
                f"""
                SELECT d.document_id, d.source_sha256, d.provenance_json, b.binding_id, b.ledger_id,
                       b.account_id, b.owner_scope, b.uploaded_by
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE d.document_id = ? AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                LIMIT 1
                """,
                (document_id, lid, who),
            ).fetchone()
            if row is None:
                raise FileNotFoundError(f"Document not found: {document_id}")
            if (
                not str(row["account_id"] or "").lower().startswith("unmapped:")
                or str(row["owner_scope"] or "").lower() != "private"
                or str(row["uploaded_by"] or "").lower() != who
            ):
                raise PermissionError("Only caller-owned private quarantined documents may be discarded.")
            # Verify no historical binding ever mapped this document outside caller-owned private quarantine.
            non_quarantine_hist = conn.execute(
                """
                SELECT 1 FROM document_bindings
                WHERE document_id = ?
                  AND (account_id NOT LIKE 'unmapped:%' OR owner_scope != 'private' OR uploaded_by != ?)
                LIMIT 1
                """,
                (document_id, who),
            ).fetchone()
            if non_quarantine_hist is not None:
                raise PermissionError("Cannot discard document with prior non-quarantine custody history.")
            active_children = conn.execute(
                """
                SELECT COUNT(*) FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE d.parent_document_id = ?
                """,
                (document_id,),
            ).fetchone()[0]
            if active_children > 0:
                raise PermissionError("Cannot discard quarantined archive with active child documents.")
            alias_cnt = conn.execute(
                "SELECT COUNT(*) FROM path_aliases WHERE document_id = ?",
                (document_id,),
            ).fetchone()[0]
            if alias_cnt > 0:
                raise PermissionError("Cannot discard document with existing path aliases.")
            sha = str(row["source_sha256"])
            try:
                prov_obj = json.loads(row["provenance_json"] or "{}")
            except ValueError:
                prov_obj = {}
            if not isinstance(prov_obj, dict):
                prov_obj = {}
            prov_obj["discarded_at"] = now
            prov_obj["discarded_by"] = who
            # Soft-discard by marking active binding inactive + accounting_role='skip' while keeping CAS immutable.
            with self._guard_consumer_pins_conn(
                conn,
                sha256s=[sha],
                action="discard",
                allow_force=False,
                now=now,
            ):
                conn.execute(
                    """
                    UPDATE document_bindings
                    SET is_active = 0, accounting_role = 'skip', allowed_consumers_json = '[]', updated_at = ?
                    WHERE binding_id = ?
                    """,
                    (now, row["binding_id"]),
                )
                conn.execute(
                    "UPDATE documents SET accounting_role = 'skip', provenance_json = ? WHERE document_id = ?",
                    (json.dumps(prov_obj, sort_keys=True), document_id),
                )
                conn.execute(
                    "UPDATE jobs SET status = 'done', last_error = 'discarded', updated_at = ? WHERE document_id = ? AND status IN ('pending', 'failed')",
                    (now, document_id),
                )
                conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
        return {"discarded": True, "document_id": document_id}

    def requeue_failed_whx1_jobs(self, document_ids: Iterable[str] | None = None) -> dict[str, Any]:
        """Reset exhausted/failed WHX1 extraction jobs back to `pending` so the worker retries them."""
        now = utc_now_iso()
        filter_ids = [d.strip() for d in (document_ids or ()) if d and d.strip()]
        requeued_ids: list[str] = []
        with self._tx() as conn:
            if filter_ids:
                placeholders = ",".join("?" for _ in filter_ids)
                rows = conn.execute(
                    f"""
                    SELECT id, document_id FROM jobs
                    WHERE kind = 'extract' AND status = 'failed' AND document_id IN ({placeholders})
                    """,
                    tuple(filter_ids),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, document_id FROM jobs WHERE kind = 'extract' AND status = 'failed'"
                ).fetchall()
            for r in rows:
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'pending', attempts = 0, claim_token = '', last_error = '', updated_at = ?
                    WHERE id = ?
                    """,
                    (now, r["id"]),
                )
                conn.execute(
                    "UPDATE documents SET parse_status = 'queued' WHERE document_id = ?",
                    (r["document_id"],),
                )
                requeued_ids.append(str(r["document_id"]))
        return {"requeued": len(requeued_ids), "document_ids": requeued_ids}

    def reread_truncated_documents(self, *, dry_run: bool = False) -> dict[str, int]:
        """Extract again every document whose text was cut at a size limit, e.g. after a limit was raised.

        Structured files are read here; PDFs and images go back to the extraction queue and keep their
        present text until the new one arrives.
        """
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT document_id, filename, source_mime FROM documents
                WHERE document_id IN (SELECT document_id FROM sections WHERE instr(markdown, ?) > 0)
                """,
                (TRUNCATION_MARKER,),
            ).fetchall()
        queue = [str(r["document_id"]) for r in rows if needs_whx1(r["filename"], r["source_mime"] or "")]
        direct = [str(r["document_id"]) for r in rows if str(r["document_id"]) not in set(queue)]
        reread = 0
        for doc_id in direct:  # one at a time: each can hold tens of megabytes of rows
            reread += int(self.reindex_documents(document_ids=[doc_id], dry_run=dry_run)["reindexed"])
        if not dry_run and queue:
            now = utc_now_iso()
            with self._tx() as conn:
                for doc_id in queue:
                    conn.execute(
                        "INSERT OR IGNORE INTO jobs(kind, document_id, status, created_at, updated_at) "
                        "VALUES ('extract', ?, 'pending', ?, ?)",
                        (doc_id, now, now),
                    )
                    conn.execute(
                        "UPDATE jobs SET status = 'pending', attempts = 0, claim_token = '', last_error = '', updated_at = ? "
                        "WHERE kind = 'extract' AND document_id = ? AND status != 'running'",
                        (now, doc_id),
                    )
        return {"truncated": len(rows), "reread": reread, "queued": len(queue)}

    def backfill_missing_periods(self) -> dict[str, int]:
        """Converging backfill of `period_start`, `period_end`, and `period_label`."""
        from accounts_library.policy import parse_period_range

        updated = 0
        with self._tx() as conn:
            rows = conn.execute(
                """
                SELECT document_id, filename, title, period_start, period_end, period_label, provenance_json
                FROM documents
                WHERE period_end IS NULL OR period_end = ''
                   OR period_label IS NULL OR period_label = ''
                   OR (
                       (period_start IS NULL OR period_start = '')
                       AND (filename LIKE '%-to-%' OR filename LIKE '%_to_%' OR filename LIKE '%..%')
                   )
                """
            ).fetchall()
            for r in rows:
                try:
                    prov = json.loads(r["provenance_json"] or "{}")
                except ValueError:
                    prov = {}
                if isinstance(prov, dict) and prov.get("period_locked"):
                    continue
                p_start, p_end = parse_period_range(r["filename"])
                if p_end is None and r["title"]:
                    p_start, p_end = parse_period_range(r["title"])
                eff_end = r["period_end"] or p_end
                if r["period_start"]:
                    eff_start = r["period_start"]
                elif p_start and (not r["period_end"] or p_end == eff_end) and (not eff_end or p_start <= eff_end):
                    eff_start = p_start
                else:
                    eff_start = None
                eff_label = r["period_label"] or ((eff_end or "")[:7])
                if (
                    eff_end != r["period_end"]
                    or eff_start != r["period_start"]
                    or eff_label != r["period_label"]
                ):
                    conn.execute(
                        """
                        UPDATE documents
                        SET period_start = ?,
                            period_end = ?,
                            period_label = ?
                        WHERE document_id = ?
                        """,
                        (eff_start, eff_end, eff_label, r["document_id"]),
                    )
                    updated += 1
        return {"updated": updated}

    def update_document_period_metadata(
        self,
        document_id: str,
        *,
        period_start: str | None,
        period_end: str | None,
        period_label: str,
        filename: str | None = None,
        title: str | None = None,
        lock_period: bool = True,
        reason: str = "period_repair",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Idempotently update a document's period and optional filename/title without churning bindings.

        Refreshes FTS entries, records prior metadata in `provenance_json`, sets `period_locked: true`
        when `lock_period` is enabled, and bumps active `document_bindings.updated_at` in place so
        incremental consumers observe the change.
        """
        new_ps = (period_start or "").strip() or None
        new_pe = (period_end or "").strip() or None
        if new_ps and new_pe and new_ps > new_pe:
            raise ValueError(f"Invalid period bounds: period_start ({new_ps}) > period_end ({new_pe})")
        new_pl = (period_label or "").strip()
        now = utc_now_iso()

        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM documents WHERE document_id = ?",
                (document_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown document_id: {document_id}")

            new_fn = (filename or "").strip() or str(row["filename"])
            new_title = (title or "").strip() or (Path(new_fn).stem if filename else str(row["title"]))
            try:
                prov = json.loads(row["provenance_json"] or "{}")
            except ValueError:
                prov = {}
            if not isinstance(prov, dict):
                prov = {}

            changed_fields: dict[str, dict[str, Any]] = {}
            for key, old_v, new_v in (
                ("period_start", row["period_start"], new_ps),
                ("period_end", row["period_end"], new_pe),
                ("period_label", row["period_label"], new_pl),
                ("filename", row["filename"], new_fn),
                ("title", row["title"], new_title),
            ):
                if old_v != new_v:
                    changed_fields[key] = {"old": old_v, "new": new_v}

            needs_lock = bool(lock_period and not prov.get("period_locked"))
            if not changed_fields and not needs_lock:
                return {"document_id": document_id, "changed": False, "changes": {}}

            if dry_run:
                return {"document_id": document_id, "changed": True, "changes": changed_fields, "lock_period": lock_period}

            if changed_fields:
                history = prov.get("period_repair_history")
                if not isinstance(history, list):
                    history = []
                history.append({"at": now, "reason": reason, "changes": changed_fields})
                prov["period_repair_history"] = history
            if lock_period:
                prov["period_locked"] = True
            prov["period"] = new_pl

            conn.execute(
                """
                UPDATE documents
                SET period_start = ?,
                    period_end = ?,
                    period_label = ?,
                    filename = ?,
                    title = ?,
                    provenance_json = ?
                WHERE document_id = ?
                """,
                (new_ps, new_pe, new_pl, new_fn, new_title, json.dumps(prov, sort_keys=True), document_id),
            )

            # Refresh section titles and FTS chunks if filename or title changed so search stays consistent.
            if "filename" in changed_fields or "title" in changed_fields:
                old_fn = str(row["filename"] or "")
                sec_rows = conn.execute(
                    "SELECT rowid AS _rowid, locator, title, markdown, ocr_used FROM sections WHERE document_id = ? ORDER BY ordinal",
                    (document_id,),
                ).fetchall()
                conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
                if sec_rows:
                    for sr in sec_rows:
                        sec_title = str(sr["title"] or "")
                        if (
                            "filename" in changed_fields
                            and old_fn
                            and (sec_title == old_fn or sec_title.startswith(f"{old_fn} "))
                        ):
                            sec_title = new_fn + sec_title[len(old_fn) :]
                            conn.execute(
                                "UPDATE sections SET title = ? WHERE rowid = ?",
                                (sec_title, sr["_rowid"]),
                            )
                        full_title = f"{new_title} {sec_title} {new_fn}".strip()
                        body = strip_truncation_marker(sr["markdown"])
                        nums = extract_normalized_numbers(f"{full_title}\n{body}")
                        conn.execute(
                            """
                            INSERT INTO fts_chunks(title, body, normalized_numbers, document_id, account_id, locator)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (full_title, body, nums, document_id, row["account_id"], sr["locator"]),
                        )
                else:
                    self._write_metadata_fts_conn(conn, document_id, row["account_id"], new_title, new_fn)

            conn.execute(
                "UPDATE document_bindings SET updated_at = ? WHERE document_id = ? AND is_active = 1",
                (now, document_id),
            )
            return {"document_id": document_id, "changed": True, "changes": changed_fields}

    def maintenance_backfill(self) -> dict[str, int]:
        """Idempotent startup maintenance: deduplicate cross-actor canonical rows, backfill periods & families."""
        deduped = 0
        reclassified = 0
        with self._tx() as conn:
            # 1. Collapse cross-actor duplicates for canonical (non-private_unscoped) bindings.
            dup_groups = conn.execute(
                """
                SELECT b.ledger_id, b.account_id, b.source_sha256, b.owner_scope
                FROM document_bindings b
                WHERE b.is_active = 1 AND b.owner_scope != 'private'
                GROUP BY b.ledger_id, b.account_id, b.source_sha256, b.owner_scope
                HAVING COUNT(*) > 1
                """
            ).fetchall()
            for g in dup_groups:
                members = conn.execute(
                    """
                    SELECT d.document_id,
                           (SELECT COUNT(*) FROM sections s WHERE s.document_id = d.document_id) AS sec_cnt,
                           (SELECT COUNT(*) FROM path_aliases pa WHERE pa.document_id = d.document_id) AS alias_cnt,
                           d.captured_at
                    FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.account_id = ? AND b.source_sha256 = ?
                      AND b.owner_scope = ?
                    ORDER BY sec_cnt DESC, alias_cnt DESC, d.captured_at ASC
                    """,
                    (g["ledger_id"], g["account_id"], g["source_sha256"], g["owner_scope"]),
                ).fetchall()
                if len(members) <= 1:
                    continue
                survivor_id = members[0]["document_id"]
                for dup in members[1:]:
                    dup_id = dup["document_id"]
                    conn.execute(
                        "UPDATE OR IGNORE path_aliases SET document_id = ? WHERE document_id = ?",
                        (survivor_id, dup_id),
                    )
                    _reattach_archive_acceptances_conn(
                        conn,
                        old_document_id=dup_id,
                        new_document_id=survivor_id,
                    )
                    conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (dup_id,))
                    conn.execute("DELETE FROM documents WHERE document_id = ?", (dup_id,))
                    change_log.merged(conn, dup_id, into=survivor_id)
                    deduped += 1

            # 2. Re-evaluate artifact_family across documents so classifier fixes heal historical rows
            # idempotently while preserving explicit specialized families (mt_message, edoc).
            # Also normalize legacy imported Synci JSONs from channel='upload' to channel='synci'.
            conn.execute(
                """
                UPDATE documents
                SET channel = 'synci'
                WHERE LOWER(channel) = 'upload'
                  AND LOWER(filename) LIKE '%synci%.json'
                """
            )
            all_rows = conn.execute(
                """
                SELECT document_id, filename, channel, artifact_family, provenance_json
                FROM documents
                """
            ).fetchall()
            for r in all_rows:
                cur_fam = str(r["artifact_family"] or "other")
                if cur_fam in ("mt_message", "edoc"):
                    continue
                if str(r["channel"] or "").strip().lower() == _ARCHIVE_CHANNEL:
                    continue
                try:
                    prov = json.loads(r["provenance_json"] or "{}")
                except ValueError:
                    prov = {}
                if not isinstance(prov, dict):
                    prov = {}
                if prov.get("family_locked"):
                    continue
                prov.setdefault("channel", r["channel"])
                new_fam = classify_artifact_family(prov, r["filename"])
                # Never downgrade a non-'other' family back to 'other' (preserves ZIP child
                # inheritance and explicit catalog routing), and never downgrade
                # transactions_csv back to generic csv.
                if new_fam == "other" and cur_fam != "other":
                    continue
                if cur_fam == "transactions_csv" and new_fam == "csv":
                    continue
                if new_fam != cur_fam:
                    conn.execute(
                        "UPDATE documents SET artifact_family = ? WHERE document_id = ?",
                        (new_fam, r["document_id"]),
                    )
                    reclassified += 1

            # 3. Heal documents already moved onto real (non-unmapped) accounts whose
            # accounting_role remained stuck at 'unmapped', restoring consumer visibility.
            roles_repaired = conn.execute(
                """
                UPDATE documents
                SET accounting_role = 'bind'
                WHERE accounting_role = 'unmapped'
                  AND account_id NOT LIKE 'unmapped:%'
                """
            ).rowcount
            conn.execute(
                """
                UPDATE document_bindings
                SET accounting_role = 'bind', updated_at = ?
                WHERE is_active = 1
                  AND accounting_role = 'unmapped'
                  AND account_id NOT LIKE 'unmapped:%'
                """,
                (utc_now_iso(),),
            )

            # 4. Legacy account_id='' sync rows are retired; no provider-wide merge performed.
            sync_states_repaired = 0

            # 5. Clear fabricated period_start = YYYY-MM-01 on unlocked single-date synci_capture
            # and SFTP feed documents (never touch IBKR Flex or period_locked rows).
            fabricated_starts_cleared = 0
            fab_rows = conn.execute(
                """
                SELECT document_id, filename, period_start, period_end, provenance_json
                FROM documents
                WHERE period_start IS NOT NULL AND period_start != ''
                  AND period_end IS NOT NULL AND period_end != ''
                  AND period_start = substr(period_end, 1, 7) || '-01'
                  AND (
                      artifact_family = 'synci_capture'
                      OR LOWER(channel) LIKE '%_sftp'
                  )
                """
            ).fetchall()
            for r in fab_rows:
                try:
                    prov = json.loads(r["provenance_json"] or "{}")
                except ValueError:
                    prov = {}
                if isinstance(prov, dict) and prov.get("period_locked"):
                    continue
                fn_start, _ = parse_period_range(r["filename"])
                if fn_start is not None:
                    continue
                conn.execute(
                    "UPDATE documents SET period_start = NULL WHERE document_id = ?",
                    (r["document_id"],),
                )
                fabricated_starts_cleared += 1

            # 6. Repair historical IBKR Flex documents from their CAS XML headers
            # (fixes pre-8c51623 fabricated YYYY-MM-01 period_start, missing provenance
            # artifact_id/rel/content_addressed, opaque hash titles, and redundant
            # active YTD/MTD snapshots in the same (artifact_id, period_start) slot).
            from accounts_library.extractors import (
                build_flex_summary_markdown,
                humanize_flex_section_name,
            )
            from accounts_library.sources.portfolio_flex import (
                classify_flex_window,
                format_flex_title,
                parse_flex_header_bytes,
            )

            flex_docs_repaired = 0
            flex_docs_superseded = 0
            flex_rows = conn.execute(
                """
                SELECT document_id, filename, title, period_start, period_end, period_label,
                       source_sha256, provenance_json
                FROM documents
                WHERE LOWER(channel) = 'portfolio_flex_export'
                """
            ).fetchall()
            for r in flex_rows:
                sha = str(r["source_sha256"] or "").strip()
                if not sha:
                    continue
                try:
                    cas_path = self.cas.path_for(sha)
                    if not cas_path.is_file():
                        continue
                    with cas_path.open("rb") as fh:
                        head = fh.read(4096)
                except (OSError, ValueError):
                    continue
                meta = parse_flex_header_bytes(head)
                xml_start = meta["from_date"]
                xml_end = meta["to_date"]
                if not xml_start and not xml_end:
                    continue

                try:
                    prov = json.loads(r["provenance_json"] or "{}")
                except ValueError:
                    prov = {}
                if not isinstance(prov, dict):
                    prov = {}
                period_locked = bool(prov.get("period_locked"))

                eff_start = r["period_start"] if period_locked else (xml_start or r["period_start"])
                eff_end = r["period_end"] if period_locked else (xml_end or r["period_end"])
                eff_label = (
                    r["period_label"]
                    if period_locked
                    else ((eff_end or "")[:7] or r["period_label"])
                )

                slot_window, display_window = classify_flex_window(
                    eff_start, eff_end, meta["period"]
                )
                new_prov = dict(prov)
                new_prov["content_addressed"] = False
                if meta["account_id"]:
                    new_prov["ibkr_account_id"] = meta["account_id"]
                    new_prov["rel"] = meta["account_id"]
                if display_window:
                    new_prov["flex_window"] = display_window.lower()
                artifact_parts: list[str] = []
                if meta["query_name"]:
                    artifact_parts.append(meta["query_name"])
                if meta["period"]:
                    artifact_parts.append(meta["period"])
                elif slot_window:
                    artifact_parts.append(slot_window)
                if artifact_parts:
                    new_prov["artifact_id"] = ":".join(artifact_parts)

                cur_title = str(r["title"] or "").strip()
                stem = Path(str(r["filename"] or "")).stem
                new_title = cur_title
                if not cur_title or cur_title == stem or cur_title.startswith("IBKR Flex "):
                    new_title = format_flex_title(
                        eff_start,
                        eff_end,
                        stmt_period=meta["period"],
                        filename=str(r["filename"] or ""),
                    )

                new_prov_json = json.dumps(new_prov, sort_keys=True)
                if (
                    eff_start != r["period_start"]
                    or eff_end != r["period_end"]
                    or eff_label != r["period_label"]
                    or new_title != cur_title
                    or new_prov_json != (r["provenance_json"] or "")
                ):
                    conn.execute(
                        """
                        UPDATE documents
                        SET title = ?,
                            period_start = ?,
                            period_end = ?,
                            period_label = ?,
                            provenance_json = ?
                        WHERE document_id = ?
                        """,
                        (
                            new_title,
                            eff_start,
                            eff_end,
                            eff_label,
                            new_prov_json,
                            r["document_id"],
                        ),
                    )
                    flex_docs_repaired += 1

                # Refresh Statement Summary & humanize raw XML section TOC titles in place
                # without re-parsing multi-megabyte XML payloads.
                summary_md = build_flex_summary_markdown(
                    account_id=meta["account_id"],
                    query_name=meta["query_name"],
                    from_date=eff_start,
                    to_date=eff_end,
                    period=meta["period"],
                )
                sec_rows = conn.execute(
                    "SELECT id, locator, title, markdown FROM sections WHERE document_id = ?",
                    (r["document_id"],),
                ).fetchall()
                doc_sec_changed = False
                for sr in sec_rows:
                    loc = str(sr["locator"] or "")
                    stitle = str(sr["title"] or "")
                    if loc == "summary" or loc.endswith(":summary"):
                        if summary_md and (stitle != "Statement Summary" or sr["markdown"] != summary_md):
                            conn.execute(
                                "UPDATE sections SET title = ?, markdown = ? WHERE id = ?",
                                ("Statement Summary", summary_md, sr["id"]),
                            )
                            # Changed text in place: the English translation is stale; the lane redoes it.
                            conn.execute("DELETE FROM section_translations WHERE section_id = ?", (sr["id"],))
                            doc_sec_changed = True
                    else:
                        new_stitle = humanize_flex_section_name(stitle)
                        if new_stitle != stitle:
                            conn.execute(
                                "UPDATE sections SET title = ? WHERE id = ?",
                                (new_stitle, sr["id"]),
                            )
                            doc_sec_changed = True
                if doc_sec_changed and (
                    eff_start == r["period_start"]
                    and eff_end == r["period_end"]
                    and eff_label == r["period_label"]
                    and new_title == cur_title
                    and new_prov_json == (r["provenance_json"] or "")
                ):
                    flex_docs_repaired += 1

            # Supersede strictly older active IBKR Flex snapshots sharing the same
            # (ledger_id, account_id, owner_scope, artifact_id, period_start) slot,
            # preserving any SHA pinned by an internal consumer.
            pinned_pairs = {
                (str(pr["ledger_id"]), str(pr["source_sha256"]))
                for pr in conn.execute(
                    "SELECT DISTINCT ledger_id, source_sha256 FROM consumer_pins"
                ).fetchall()
            }
            active_flex = conn.execute(
                """
                SELECT b.binding_id, b.document_id, b.ledger_id, b.account_id, b.owner_scope,
                       b.source_sha256, d.period_start, d.period_end, d.captured_at, d.provenance_json
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE b.is_active = 1
                  AND b.superseded_by IS NULL
                  AND LOWER(d.channel) = 'portfolio_flex_export'
                  AND d.period_start IS NOT NULL AND d.period_start != ''
                  AND d.period_end IS NOT NULL AND d.period_end != ''
                """
            ).fetchall()
            flex_slots: dict[tuple[str, str, str, str, str], list[sqlite3.Row]] = {}
            for fr in active_flex:
                try:
                    fprov = json.loads(fr["provenance_json"] or "{}")
                except ValueError:
                    fprov = {}
                aid = str((fprov.get("artifact_id") if isinstance(fprov, dict) else "") or "").strip()
                if not aid:
                    continue
                slot_key = (
                    str(fr["ledger_id"]),
                    str(fr["account_id"]),
                    str(fr["owner_scope"]),
                    aid,
                    str(fr["period_start"]),
                )
                flex_slots.setdefault(slot_key, []).append(fr)
            now_iso = utc_now_iso()
            for slot_rows in flex_slots.values():
                if len(slot_rows) <= 1:
                    continue
                slot_rows.sort(
                    key=lambda row: (
                        str(row["period_end"] or ""),
                        str(row["captured_at"] or ""),
                        str(row["document_id"] or ""),
                    )
                )
                winner = slot_rows[-1]
                winner_doc_id = str(winner["document_id"])
                for loser in slot_rows[:-1]:
                    if (str(loser["ledger_id"]), str(loser["source_sha256"])) in pinned_pairs:
                        continue
                    conn.execute(
                        """
                        UPDATE document_bindings
                        SET is_active = 0, superseded_by = ?, updated_at = ?
                        WHERE binding_id = ?
                        """,
                        (winner_doc_id, now_iso, loser["binding_id"]),
                    )
                    flex_docs_superseded += 1

        periods = self.backfill_missing_periods()
        runner_missing_export_type = len(self.find_runner_deliveries_missing_export_type())
        return {
            "deduped": deduped,
            "reclassified": reclassified,
            "roles_repaired": roles_repaired,
            "periods_updated": periods["updated"],
            "fabricated_starts_cleared": fabricated_starts_cleared,
            "sync_states_repaired": sync_states_repaired,
            "flex_docs_repaired": flex_docs_repaired,
            "flex_docs_superseded": flex_docs_superseded,
            "runner_missing_export_type": runner_missing_export_type,
        }

    def find_runner_deliveries_missing_export_type(
        self,
        *,
        ledger_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Flag active runner-delivered documents lacking an export type on themselves or their parent.

        A document on ``channel='push'`` is treated as a runner delivery only when it carries an
        ``ingest_run_id`` or a provenance ``tool`` key (excluding legacy raw/manual pushes).
        First-class runner channels (``laptop``, ``android``, ``vnc``, ``statement-fetch``) are
        always checked. Daily feed captures (``synci_capture``) and ``skip`` bindings are excluded.
        """
        clauses = [
            "b.is_active = 1",
            "b.accounting_role != 'skip'",
            "d.artifact_family != 'synci_capture'",
            f"LOWER(d.channel) IN ({RUNNER_DELIVERY_CHANNELS_SQL})",
        ]
        params: list[Any] = []
        if ledger_id is not None and ledger_id.strip():
            clauses.append("b.ledger_id = ?")
            params.append(ledger_id.strip().lower())
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.document_id, b.ledger_id, b.account_id, d.provider, d.channel,
                       d.filename, d.captured_at, d.ingest_run_id,
                       d.provenance_json, p.provenance_json AS parent_provenance_json
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id
                LEFT JOIN documents p ON p.document_id = d.parent_document_id
                WHERE {' AND '.join(clauses)}
                ORDER BY d.captured_at ASC, d.document_id ASC
                """,
                params,
            ).fetchall()
        flagged: list[dict[str, Any]] = []
        for r in rows:
            try:
                prov = json.loads(r["provenance_json"] or "{}")
            except ValueError:
                prov = {}
            if not isinstance(prov, dict):
                prov = {}
            try:
                parent_prov = json.loads(r["parent_provenance_json"] or "{}")
            except ValueError:
                parent_prov = {}
            if not isinstance(parent_prov, dict):
                parent_prov = {}

            ch = str(r["channel"] or "").strip().lower()
            ingest_run_id = str(r["ingest_run_id"] or "").strip()
            tool = str(_prov_get(prov, "tool") or _prov_get(parent_prov, "tool") or "").strip()
            if ch == "push" and not (ingest_run_id or tool):
                continue

            export_type = str(
                _prov_get(prov, "artifact_id", "artifact", "doc_type", "kind")
                or _prov_get(parent_prov, "artifact_id", "artifact", "doc_type", "kind")
                or ""
            ).strip()
            if export_type:
                continue

            flagged.append(
                {
                    "document_id": str(r["document_id"]),
                    "ledger_id": str(r["ledger_id"]),
                    "account_id": str(r["account_id"]),
                    "provider": str(r["provider"] or ""),
                    "channel": ch,
                    "filename": str(r["filename"] or ""),
                    "captured_at": str(r["captured_at"] or ""),
                    "ingest_run_id": ingest_run_id or None,
                    "tool": tool or None,
                }
            )
        return flagged

    def rebuild_fts_from_sections(
        self,
        *,
        artifact_family: str | None = None,
        account_id: str | None = None,
        document_ids: Iterable[str] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Rebuild fts_chunks from stored sections without re-extracting any CAS blobs."""
        return self.reindex_documents(
            artifact_family=artifact_family,
            account_id=account_id,
            document_ids=document_ids,
            dry_run=dry_run,
            fts_only=True,
        )

    def reindex_documents(
        self,
        *,
        artifact_family: str | None = None,
        account_id: str | None = None,
        document_ids: Iterable[str] | None = None,
        dry_run: bool = False,
        fts_only: bool = False,
    ) -> dict[str, Any]:
        """Re-extract in-process sections/FTS5 chunks/Synci provenance, or rebuild FTS5 from stored sections.

        Documents whose text comes from the WHX1 extractor (PDFs, images, etc.) are skipped
        during re-extraction so their stored sections and search hits are never emptied.
        """
        from accounts_library.extractors import extract_structured, extract_synci_provenance

        clauses = ["1=1"]
        params: list[Any] = []
        if artifact_family:
            clauses.append("artifact_family = ?")
            params.append(artifact_family)
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        if document_ids:
            ids = [str(d).strip() for d in document_ids if str(d).strip()]
            if not ids:
                return {
                    "dry_run": dry_run,
                    "fts_only": fts_only,
                    "matched": 0,
                    "reindexed": 0,
                    "skipped": 0,
                    "skipped_whx1": 0,
                }
            clauses.append(f"document_id IN ({','.join('?' for _ in ids)})")
            params.extend(ids)

        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT document_id, account_id, filename, title, source_sha256, source_mime,
                       artifact_family, provenance_json,
                       EXISTS(SELECT 1 FROM sections s WHERE s.document_id = documents.document_id) AS has_sections
                FROM documents
                WHERE {' AND '.join(clauses)}
                ORDER BY captured_at ASC, document_id ASC
                """,
                params,
            ).fetchall()

        if fts_only:
            if dry_run:
                return {
                    "dry_run": True,
                    "fts_only": True,
                    "matched": len(rows),
                    "reindexed": len(rows),
                    "skipped": 0,
                    "skipped_whx1": 0,
                }
            full_rebuild = not artifact_family and not account_id and not document_ids
            with self._tx() as conn:
                if full_rebuild:
                    conn.execute("DELETE FROM fts_chunks")
                for r in rows:
                    self._rebuild_fts_for_doc_conn(
                        conn,
                        r["document_id"],
                        r["account_id"],
                        r["title"] or r["filename"],
                        r["filename"],
                        clear_existing=not full_rebuild,
                    )
            return {
                "dry_run": False,
                "fts_only": True,
                "matched": len(rows),
                "reindexed": len(rows),
                "skipped": 0,
                "skipped_whx1": 0,
            }

        prepared: list[tuple[sqlite3.Row, list[Any], dict[str, Any] | None]] = []
        skipped = 0
        skipped_whx1 = 0
        for r in rows:
            if needs_whx1(r["filename"], r["source_mime"] or ""):
                skipped += 1
                skipped_whx1 += 1
                continue
            try:
                raw = self.cas.get_bytes(r["source_sha256"])
            except Exception:
                skipped += 1
                continue
            parts = extract_structured(raw, r["filename"], r["source_mime"] or "")
            if not parts and bool(r["has_sections"]):
                skipped += 1
                continue
            new_prov: dict[str, Any] | None = None
            if r["artifact_family"] == "synci_capture" or str(r["source_mime"] or "").lower() == "application/json":
                extra = extract_synci_provenance(raw)
                if extra:
                    try:
                        cur_prov = json.loads(r["provenance_json"] or "{}")
                    except ValueError:
                        cur_prov = {}
                    if not isinstance(cur_prov, dict):
                        cur_prov = {}
                    merged = {**cur_prov, **extra}
                    if merged != cur_prov:
                        new_prov = merged
            prepared.append((r, parts, new_prov))

        if dry_run:
            return {
                "dry_run": True,
                "fts_only": False,
                "matched": len(rows),
                "reindexed": len(prepared),
                "skipped": skipped,
                "skipped_whx1": skipped_whx1,
            }

        reindexed = 0
        with self._tx() as conn:
            for r, parts, new_prov in prepared:
                self._write_sections_conn(
                    conn,
                    r["document_id"],
                    r["account_id"],
                    r["title"] or r["filename"],
                    r["filename"],
                    parts,
                )
                if new_prov is not None:
                    conn.execute(
                        "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
                        (json.dumps(new_prov, sort_keys=True), r["document_id"]),
                    )
                reindexed += 1
        return {
            "dry_run": False,
            "fts_only": False,
            "matched": len(rows),
            "reindexed": reindexed,
            "skipped": skipped,
            "skipped_whx1": skipped_whx1,
        }

    def list_ingest_runs(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        lid = ledger_id.strip().lower()
        safe_limit = max(1, min(int(limit), 200))
        clauses = ["ledger_id = ?", "status != 'push'"]
        params: list[Any] = [lid]
        if actor is not None:
            who = _normalize_person(actor)
            clauses.append("(actor = 'system' OR actor LIKE 'collector:%' OR actor = ?)")
            params.append(who)
        params.append(safe_limit)
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT run_id, ledger_id, actor, channel, provider, source_root,
                       status, document_count, started_at, finished_at, details_json
                FROM ingest_runs
                WHERE {' AND '.join(clauses)}
                ORDER BY started_at DESC, rowid DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                try:
                    details = json.loads(item.pop("details_json") or "{}")
                    if isinstance(details, dict):
                        details.pop("checkpoint", None)
                        details.pop("prior_checkpoint", None)
                        details.pop("source_root", None)
                        if isinstance(details.get("error"), str) and details["error"].strip():
                            details["error"] = _sanitize_shared_sync_error(details["error"])
                        if isinstance(details.get("errors"), list):
                            details["errors"] = [
                                _sanitize_shared_sync_error(str(e))
                                for e in details["errors"]
                                if str(e or "").strip()
                            ]
                        elif isinstance(details.get("errors"), str) and details["errors"].strip():
                            details["errors"] = _sanitize_shared_sync_error(details["errors"])
                        if isinstance(details.get("reason"), str) and details["reason"].strip():
                            details["reason"] = _sanitize_shared_sync_error(details["reason"])
                    item["details"] = details if isinstance(details, dict) else {}
                except ValueError:
                    item["details"] = {}
                out.append(item)
            return out

    def account_display_name(self, person: str, account_id: str, *, ledger_id: str = DEFAULT_LEDGER_ID) -> str | None:
        """An account's display name, only when ``person`` may see the account (the rule ``list_accounts`` applies)."""
        with self._read_conn() as conn:
            row = conn.execute(
                f"SELECT a.display_name FROM accounts a WHERE a.account_id = ? AND a.ledger_id = ? AND {self._acct_scope_sql('a')}",
                (account_id.strip(), ledger_id.strip().lower(), _normalize_person(person)),
            ).fetchone()
        return str(row[0]) if row is not None and row[0] else None

    def get_visible_account_row(
        self, person: str, account_id: str, *, ledger_id: str = DEFAULT_LEDGER_ID
    ) -> dict[str, Any] | None:
        """Read one account within the caller's authorized ledger, without document summaries."""
        with self._read_conn() as conn:
            row = conn.execute(
                f"SELECT * FROM accounts a WHERE a.account_id = ? AND a.ledger_id = ? AND {self._acct_scope_sql('a')}",
                (account_id, ledger_id.strip().lower(), _normalize_person(person)),
            ).fetchone()
        return dict(row) if row is not None else None

    def get_account_data_overview(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        include_preview: bool = True,
        period: str | None = None,
        covers: str | None = None,
        today: date | None = None,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> dict[str, Any] | None:
        """Return per-month document coverage, artifact family counts, and structured preview for one account.

        ``covers`` (``YYYY-MM``) scopes the counts to documents whose stated period includes that month;
        ``period`` keeps the older prefix match on the period label or end date.
        """
        import csv
        import io

        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            acct = self.get_visible_account_row(who, account_id, ledger_id=lid)
            if acct is None:
                return None

            docs = conn.execute(
                f"""
                SELECT d.document_id, d.filename, d.title, d.artifact_family, d.channel,
                       d.period_start, d.period_end, d.period_label, d.source_sha256,
                       d.source_mime, d.source_bytes, d.captured_at,
                       b.accounting_role,
                       json_extract(d.provenance_json, '$.runner') AS provenance_runner,
                       json_extract(d.provenance_json, '$.tool') AS provenance_tool,
                       json_extract(d.provenance_json, '$.target_kind') AS provenance_target_kind
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND b.account_id = ? AND {self._binding_scope_sql('b')}
                  AND NOT {self._visible_archive_container_sql()}
                ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end DESC, d.captured_at DESC
                """,
                (lid, account_id, who, who),
            ).fetchall()

        legs, doc_tags = self.account_document_tags(who, account_id, ledger_id=lid)
        subs, placements = self.account_document_placement(who, account_id, ledger_id=lid)
        sub_kind_by_id = {
            str(s["subaccount_id"]): str(s.get("kind") or "").strip().lower()
            for s in subs
        }
        period_map: dict[str, dict[str, Any]] = {}
        unscoped_synci_count = 0
        for d in docs:
            fam = str(d["artifact_family"] or "other")
            if fam == "synci_capture":
                unscoped_synci_count += 1
            p_key = str(d["period_end"] or d["period_label"] or "")[:7]
            if len(p_key) == 7 and p_key[4] == "-" and p_key[:4].isdigit() and p_key[5:7].isdigit():
                slot = period_map.setdefault(p_key, {"period": p_key, "count": 0, "synci_count": 0, "families": []})
                slot["count"] += 1
                if fam == "synci_capture":
                    slot["synci_count"] += 1
                if fam not in slot["families"]:
                    slot["families"].append(fam)
        period_coverage = [period_map[k] for k in sorted(period_map.keys(), reverse=True)]

        # Months each document covers: a range counts in every month it spans, so a two-month export
        # does not leave a false hole. Months after the current one are not shown. evidence_count counts
        # statements and data exports only (the families account status accepts), so an annual tax
        # certificate or audit report does not make twelve months look covered.
        this_month = (today or date.today()).isoformat()[:7]
        month_map: dict[str, dict[str, Any]] = {}
        doc_spans: dict[str, tuple[str, str] | None] = {}
        for d in docs:
            span = document_month_span(d["period_start"], d["period_end"], d["period_label"])
            doc_spans[str(d["document_id"])] = span
            if span is None or span[0] > this_month:
                continue
            fam = str(d["artifact_family"] or "other")
            role = str(d["accounting_role"] or "").strip().lower()
            for ym in iter_month_keys(span[0], min(span[1], this_month)):
                slot = month_map.setdefault(
                    ym, {"period": ym, "count": 0, "evidence_count": 0, "synci_count": 0, "families": []}
                )
                slot["count"] += 1
                if fam == "synci_capture" and role != "skip":
                    slot["synci_count"] += 1
                elif fam in CLOSE_ELIGIBLE_ARTIFACT_FAMILIES and role != "skip":
                    slot["evidence_count"] += 1
                if fam not in slot["families"]:
                    slot["families"].append(fam)
        month_coverage = [month_map[k] for k in sorted(month_map.keys(), reverse=True)]

        subaccount_month_coverage: dict[str, dict[str, str]] = {}
        if subs:
            sub_id_order = [str(s["subaccount_id"]) for s in subs]
            sub_id_set = set(sub_id_order)
            per_sub_counts: dict[str, dict[str, dict[str, int]]] = {sid: {} for sid in sub_id_order}
            for d in docs:
                doc_id_str = str(d["document_id"])
                span = doc_spans.get(doc_id_str)
                if span is None or span[0] > this_month:
                    continue
                fam = str(d["artifact_family"] or "other")
                role = str(d["accounting_role"] or "").strip().lower()
                if role == "skip":
                    continue
                is_synci = fam == "synci_capture"
                is_evidence = (not is_synci) and fam in CLOSE_ELIGIBLE_ARTIFACT_FAMILIES
                if not is_synci and not is_evidence:
                    continue
                p = placements.get(doc_id_str) or {"subaccount_ids": [], "scope": "none"}
                p_scope = str(p.get("scope") or "none")
                if p_scope == "account":
                    target_sids = sub_id_order
                elif p_scope == "subaccounts":
                    target_sids = [sid for sid in (p.get("subaccount_ids") or ()) if sid in sub_id_set]
                else:
                    target_sids = []
                if not target_sids:
                    continue
                span_yms = list(iter_month_keys(span[0], min(span[1], this_month)))
                for sid in target_sids:
                    sub_slots = per_sub_counts[sid]
                    for ym in span_yms:
                        slot = sub_slots.setdefault(ym, {"evidence": 0, "synci": 0})
                        if is_synci:
                            slot["synci"] += 1
                        else:
                            slot["evidence"] += 1
            for sid in sub_id_order:
                sub_slots = per_sub_counts[sid]
                covered_yms = [ym for ym, c in sub_slots.items() if c["evidence"] > 0 or c["synci"] > 0]
                if not covered_yms:
                    subaccount_month_coverage[sid] = {}
                    continue
                first_ym = min(covered_yms)
                states_map: dict[str, str] = {}
                for ym in iter_month_keys(first_ym, this_month):
                    c = sub_slots.get(ym)
                    if c and c["evidence"] > 0:
                        states_map[ym] = "on_file"
                    elif c and c["synci"] > 0:
                        states_map[ym] = "synci_only"
                    elif ym == this_month:
                        states_map[ym] = "current"
                    else:
                        states_map[ym] = "missing"
                subaccount_month_coverage[sid] = states_map

        clean_period = str(period or "").strip()
        clean_covers = str(covers or "").strip()
        if clean_covers:
            scoped_docs = [
                d
                for d in docs
                if (span := doc_spans.get(str(d["document_id"]))) is not None and span[0] <= clean_covers <= span[1]
            ] if is_month_key(clean_covers) else []
        elif clean_period:
            scoped_docs = [
                d
                for d in docs
                if str(d["period_label"] or "").startswith(clean_period)
                or str(d["period_end"] or "").startswith(clean_period)
            ]
        else:
            scoped_docs = docs

        facets: dict[tuple[str, str, str | None, str, tuple[str, ...]], int] = {}
        placement_by_subaccount: dict[str, int] = {str(s["subaccount_id"]): 0 for s in subs}
        placement_by_kind: dict[str, int] = {}
        for k in sub_kind_by_id.values():
            if k:
                placement_by_kind.setdefault(k, 0)
        placement_whole_account = 0
        placement_unassigned = 0
        family_counts: dict[str, int] = {}
        channel_counts: dict[str, int] = {"feeds": 0, "upload": 0}
        source_counts: dict[str, int] = {}
        channel_runners_seen: dict[str, set[str]] = {}
        channel_tools_seen: dict[str, set[str]] = {}
        acct_is_android = (
            str(acct["secondary_channel"] or "").strip().lower() == "android"
            or str(acct["channel"] or "").strip().lower() == "android"
        )
        for d in scoped_docs:
            fam = str(d["artifact_family"] or "other")
            family_counts[fam] = family_counts.get(fam, 0) + 1
            raw_ch = str(d["channel"] or "upload").strip().lower()
            raw_runner = str(d["provenance_runner"] or "").strip().lower()
            raw_tool = str(d["provenance_tool"] or "").strip().lower()
            raw_target_kind = str(d["provenance_target_kind"] or "").strip().lower()
            is_legacy_sf_push = (
                raw_ch == "push"
                and raw_tool == "statement-fetch"
                and raw_runner not in ("laptop", "android")
                and raw_target_kind != "android"
            )
            if raw_ch == "statement-fetch":
                norm_ch = "vnc"
            elif is_legacy_sf_push:
                norm_ch = "android" if acct_is_android else "vnc"
            else:
                norm_ch = raw_ch
            source_counts[norm_ch] = source_counts.get(norm_ch, 0) + 1
            if raw_runner:
                channel_runners_seen.setdefault(norm_ch, set()).add(raw_runner)
            if raw_tool:
                channel_tools_seen.setdefault(norm_ch, set()).add(raw_tool)
            doc_id_str = str(d["document_id"])
            tag_val = doc_tags.get(doc_id_str)
            if subs:
                p = placements.get(doc_id_str) or {"subaccount_ids": [], "scope": "none"}
                p_scope = str(p.get("scope") or "none")
                p_subs = tuple(p.get("subaccount_ids") or ())
                if p_scope == "account":
                    placement_whole_account += 1
                elif p_scope == "subaccounts" and p_subs:
                    seen_kinds: set[str] = set()
                    for sid in p_subs:
                        if sid in placement_by_subaccount:
                            placement_by_subaccount[sid] += 1
                        sk = sub_kind_by_id.get(sid, "")
                        if sk:
                            seen_kinds.add(sk)
                    for sk in seen_kinds:
                        placement_by_kind[sk] = placement_by_kind.get(sk, 0) + 1
                else:
                    placement_unassigned += 1
            elif legs:
                p_scope = "subaccounts" if tag_val else "none"
                p_subs = (tag_val,) if tag_val else ()
            else:
                # Accounts with 0 sub-accounts never have "unassigned" documents.
                p_scope = "account"
                p_subs = ()
                placement_whole_account += 1
            fkey = (fam, norm_ch, tag_val, p_scope, p_subs)
            facets[fkey] = facets.get(fkey, 0) + 1
            if norm_ch in ("upload", "archive_import"):
                channel_counts[norm_ch] = channel_counts.get(norm_ch, 0) + 1
            else:
                channel_counts["feeds"] += 1

        # Build structured preview from the newest machine-readable artifact (Synci JSON -> CSV -> extracted table)
        preview: dict[str, Any] | None = None
        for d in (docs if include_preview else ()):
            mime = str(d["source_mime"] or "").lower()
            fname = str(d["filename"] or "").lower()
            if mime == "application/json" or fname.endswith(".json"):
                try:
                    from accounts_library.extractors import _build_json_summary

                    def _reject_nonfinite(tok: str) -> Any:
                        raise ValueError(f"Non-finite JSON constant: {tok}")

                    raw = self.cas.get_bytes(d["source_sha256"])
                    parsed = json.loads(raw.decode("utf-8", errors="replace"), parse_constant=_reject_nonfinite)
                    if isinstance(parsed, dict):
                        summary = _build_json_summary(parsed, offset=0, limit=25)
                        if summary is not None:
                            balances = summary["balances"][:50]
                            txs = summary["transactions"]
                            tx_count = summary["total_transactions"]
                        else:
                            balances = []
                            txs = []
                            tx_count = 0
                        preview = {
                            "kind": "json",
                            "document_id": d["document_id"],
                            "filename": d["filename"],
                            "period_end": d["period_end"],
                            "captured_at": d["captured_at"],
                            "keys": sorted(parsed.keys())[:20],
                            "balances": balances,
                            "transaction_count": tx_count,
                            "transactions": txs,
                        }
                        break
                except Exception:
                    continue
            if mime == "text/csv" or fname.endswith(".csv"):
                try:
                    raw = self.cas.get_bytes(d["source_sha256"])
                    text = raw.decode("utf-8-sig", errors="replace")
                    sample = text[:8192]
                    delim = ";" if sample.count(";") > sample.count(",") else ","
                    reader = csv.reader(io.StringIO(text), delimiter=delim)
                    all_rows = [row for row in reader if any(c.strip() for c in row)]
                    if all_rows:
                        preview = {
                            "kind": "csv",
                            "document_id": d["document_id"],
                            "filename": d["filename"],
                            "period_end": d["period_end"],
                            "captured_at": d["captured_at"],
                            "headers": all_rows[0][:12],
                            "rows": [r[:12] for r in all_rows[1:31]],
                            "total_rows": max(0, len(all_rows) - 1),
                        }
                        break
                except Exception:
                    continue

        if include_preview and preview is None:
            for d in docs[:10]:
                secs = self.get_document_sections(who, d["document_id"], ledger_id=lid)
                if secs:
                    preview = {
                        "kind": "sections",
                        "document_id": d["document_id"],
                        "filename": d["filename"],
                        "period_end": d["period_end"],
                        "captured_at": d["captured_at"],
                        "sections": [
                            {"locator": s.locator, "title": s.title, "markdown": s.markdown[:6000]}
                            for s in secs[:3]
                        ],
                    }
                    break

        channel_runners = {
            ch: next(iter(vals))
            for ch, vals in channel_runners_seen.items()
            if len(vals) == 1
        }
        channel_tools = {
            ch: next(iter(vals))
            for ch, vals in channel_tools_seen.items()
            if len(vals) == 1
        }
        return {
            "account_id": account_id,
            "ledger_id": lid,
            "total_documents": len(scoped_docs),
            "unscoped_total_documents": len(docs),
            "unscoped_non_synci_documents": max(0, len(docs) - unscoped_synci_count),
            "family_counts": family_counts,
            "channel_counts": channel_counts,
            "source_counts": source_counts,
            "channel_runners": channel_runners,
            "channel_tools": channel_tools,
            "facet_counts": [
                {
                    "family": f,
                    "channel": c,
                    "leg_id": leg,
                    "placement_scope": p_scope,
                    "subaccount_ids": list(p_subs),
                    "count": n,
                }
                for (f, c, leg, p_scope, p_subs), n in facets.items()
            ],
            "legs": legs,
            "subaccounts": [mask_subaccount_refs(s, peers=subs) for s in subs],
            "placement_counts": {
                "subaccounts": placement_by_subaccount,
                "kinds": placement_by_kind,
                "account": placement_whole_account,
                "unassigned": placement_unassigned,
            },
            "period_coverage": period_coverage[:36],
            "month_coverage": month_coverage,
            "subaccount_month_coverage": subaccount_month_coverage,
            "this_month": this_month,
            "preview": preview,
        }

    def update_account_schedule(
        self,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        cadence: str | None = None,
        lag_months: int | None = None,
        fetch_options: dict[str, Any] | None = None,
        display_name: str | None = None,
        institution: str | None = None,
        channel: str | None = None,
        status: str | None = None,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Update schedule fields (`close_cadence`, `lag_months`) and optionally `fetch_options` and metadata without clobbering other fields."""
        clean_id = (account_id or "").strip()
        lid = ledger_id.strip().lower()
        norm_cad: str | None = None
        if cadence is not None:
            raw_cad = (cadence or "").strip().lower()
            if raw_cad in ("ad_hoc", "none"):
                norm_cad = "on_demand"
            elif raw_cad in ("monthly", "quarterly", "annual", "on_demand"):
                norm_cad = raw_cad
            else:
                raise ValueError(f"Invalid schedule cadence: {cadence!r}")
        if lag_months is not None:
            if isinstance(lag_months, bool) or not isinstance(lag_months, int) or not (0 <= lag_months <= 36):
                raise ValueError(f"lag_months must be an integer between 0 and 36, got {lag_months!r}")
        clean_opts = sanitize_fetch_options(fetch_options) if fetch_options is not None else None
        extra_sets: list[str] = []
        extra_params: list[Any] = []
        if display_name is not None:
            clean_name = display_name.strip()
            if not clean_name:
                raise ValueError("display_name must not be empty.")
            extra_sets.append("display_name = ?")
            extra_params.append(clean_name)
        if institution is not None:
            clean_inst = institution.strip()
            if not clean_inst:
                raise ValueError("institution must not be empty.")
            extra_sets.append("institution = ?")
            extra_params.append(clean_inst)
        if channel is not None:
            clean_channel = validate_channel(channel)
            extra_sets.append("channel = ?")
            extra_params.append(clean_channel)
        clean_status: str | None = None
        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in VALID_ACCOUNT_STATUSES:
                raise ValueError(
                    f"Invalid account status: {status!r}; expected one of {sorted(VALID_ACCOUNT_STATUSES)}."
                )
        now = utc_now_iso()
        with self._tx() as conn:
            if actor is not None:
                self._require_ledger_editor_conn(
                    conn,
                    actor,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = conn.execute(
                "SELECT account_id, owner_scope, owner_person, created_by, close_cadence, lag_months, acquisition_cadence, fetch_profile_json, closed_on "
                "FROM accounts WHERE account_id = ? AND ledger_id = ?",
                (clean_id, lid),
            ).fetchone()
            if row is None:
                raise KeyError(clean_id)
            if actor is not None:
                self._require_account_writable_conn(row, actor)
            set_clauses: list[str] = []
            params: list[Any] = []
            if norm_cad is not None:
                eff_lag = 0 if norm_cad == "on_demand" else (
                    lag_months if lag_months is not None else int(row["lag_months"] or 0)
                )
                cur_acq = str(row["acquisition_cadence"] or "").strip().lower()
                new_acq = cur_acq if cur_acq in ("daily", "archive_only") else norm_cad
                set_clauses.extend(["close_cadence = ?", "acquisition_cadence = ?", "lag_months = ?"])
                params.extend([norm_cad, new_acq, eff_lag])
            elif lag_months is not None:
                live_raw_cad = str(row["close_cadence"] or "monthly").strip().lower()
                eff_lag = 0 if live_raw_cad in ("on_demand", "ad_hoc", "none") else lag_months
                set_clauses.append("lag_months = ?")
                params.append(eff_lag)
            if clean_opts is not None:
                new_profile_json = merge_fetch_profile_options(
                    str(row["fetch_profile_json"] or "{}"), clean_opts
                )
                set_clauses.append("fetch_profile_json = ?")
                params.append(new_profile_json)
            if extra_sets:
                set_clauses.extend(extra_sets)
                params.extend(extra_params)
            if clean_status is not None:
                set_clauses.append("status = ?")
                params.append(clean_status)
                if clean_status == "active":
                    set_clauses.append("closed_on = NULL")
                elif clean_status == "closed" and not row["closed_on"]:
                    set_clauses.append("closed_on = ?")
                    params.append(date.today().isoformat())
            set_clauses.append("updated_at = ?")
            params.extend([now, clean_id, lid])
            conn.execute(
                f"UPDATE accounts SET {', '.join(set_clauses)} WHERE account_id = ? AND ledger_id = ?",
                params,
            )
            updated = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ? AND ledger_id = ?",
                (clean_id, lid),
            ).fetchone()
        if updated is None:
            return {}
        out = dict(updated)
        out["fetch_options"] = extract_fetch_options(out.get("fetch_profile_json"))
        return out

    def update_account_metadata(
        self,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        display_name: str | None = None,
        institution: str | None = None,
        channel: str | None = None,
        status: str | None = None,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Update selected account metadata fields (`display_name`, `institution`, `channel`, `status`) without clobbering others."""
        clean_id = (account_id or "").strip()
        lid = ledger_id.strip().lower()
        updates: list[str] = []
        params: list[Any] = []
        if display_name is not None:
            clean_name = display_name.strip()
            if not clean_name:
                raise ValueError("display_name must not be empty.")
            updates.append("display_name = ?")
            params.append(clean_name)
        if institution is not None:
            clean_inst = institution.strip()
            if not clean_inst:
                raise ValueError("institution must not be empty.")
            updates.append("institution = ?")
            params.append(clean_inst)
        if channel is not None:
            clean_channel = validate_channel(channel)
            updates.append("channel = ?")
            params.append(clean_channel)
        clean_status: str | None = None
        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in VALID_ACCOUNT_STATUSES:
                raise ValueError(
                    f"Invalid account status: {status!r}; expected one of {sorted(VALID_ACCOUNT_STATUSES)}."
                )
        now = utc_now_iso()
        with self._tx() as conn:
            if actor is not None:
                self._require_ledger_editor_conn(
                    conn,
                    actor,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ? AND ledger_id = ?",
                (clean_id, lid),
            ).fetchone()
            if row is None:
                raise KeyError(clean_id)
            if actor is not None:
                self._require_account_writable_conn(row, actor)
            if clean_status is not None:
                updates.append("status = ?")
                params.append(clean_status)
                if clean_status == "active":
                    updates.append("closed_on = NULL")
                elif clean_status == "closed" and not row["closed_on"]:
                    updates.append("closed_on = ?")
                    params.append(date.today().isoformat())
            if updates:
                updates.append("updated_at = ?")
                params.extend([now, clean_id, lid])
                conn.execute(
                    f"UPDATE accounts SET {', '.join(updates)} WHERE account_id = ? AND ledger_id = ?",
                    params,
                )
                updated = conn.execute(
                    "SELECT * FROM accounts WHERE account_id = ? AND ledger_id = ?",
                    (clean_id, lid),
                ).fetchone()
                return dict(updated) if updated is not None else {}
            return dict(row)

    def delete_empty_account(
        self,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        """Delete an account only when it has 0 documents, 0 trash, 0 active bindings, 0 pins, and 0 active Synci routes."""
        clean_id = (account_id or "").strip()
        lid = ledger_id.strip().lower()
        if not clean_id or clean_id.lower().startswith("unmapped:"):
            raise ValueError("Invalid account_id.")
        with self._tx() as conn:
            if actor is not None:
                self._require_ledger_editor_conn(
                    conn,
                    actor,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                )
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ? AND ledger_id = ?",
                (clean_id, lid),
            ).fetchone()
            if row is None:
                raise KeyError(clean_id)
            if actor is not None:
                self._require_account_writable_conn(row, actor)
            active_bindings = int(
                conn.execute(
                    "SELECT COUNT(*) FROM document_bindings WHERE ledger_id = ? AND account_id = ? AND is_active = 1",
                    (lid, clean_id),
                ).fetchone()[0]
            )
            if active_bindings > 0:
                raise AccountNotEmptyError(
                    f"Cannot delete account: it still contains {active_bindings} document(s)."
                )
            trash_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM document_trash WHERE ledger_id = ? AND account_id = ?",
                    (lid, clean_id),
                ).fetchone()[0]
            )
            if trash_count > 0:
                raise AccountNotEmptyError(
                    f"Cannot delete account: it still has {trash_count} document(s) in Trash."
                )
            doc_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM documents WHERE ledger_id = ? AND account_id = ?",
                    (lid, clean_id),
                ).fetchone()[0]
            )
            if doc_count > 0:
                raise AccountNotEmptyError(
                    f"Cannot delete account: it still contains {doc_count} document(s)."
                )
            pin_count = int(
                conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM document_bindings b
                    JOIN consumer_pins p
                      ON p.ledger_id = b.ledger_id AND p.source_sha256 = b.source_sha256
                    WHERE b.ledger_id = ? AND b.account_id = ?
                    """,
                    (lid, clean_id),
                ).fetchone()[0]
            )
            if pin_count > 0:
                raise AccountNotEmptyError(
                    f"Cannot delete account: it still has {pin_count} consumer pin(s)."
                )
            active_synci = int(
                conn.execute(
                    "SELECT COUNT(*) FROM ledger_synci_routes WHERE ledger_id = ? AND account_id = ? AND active = 1",
                    (lid, clean_id),
                ).fetchone()[0]
            )
            if active_synci > 0:
                raise AccountNotEmptyError(
                    "Cannot delete account: it is mapped to an active Synci bank route "
                    "(remap or ignore it in Synci Open Banking → Map Banks first)."
                )
            # Preserve intentionally ignored (active=0) Synci routes while detaching the deleted account_id.
            conn.execute(
                "UPDATE ledger_synci_routes SET account_id = '' WHERE ledger_id = ? AND account_id = ? AND active = 0",
                (lid, clean_id),
            )
            conn.execute(
                "DELETE FROM document_bindings WHERE ledger_id = ? AND account_id = ? AND is_active = 0",
                (lid, clean_id),
            )
            conn.execute("DELETE FROM routing_rules WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            conn.execute("DELETE FROM account_legs WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            conn.execute("DELETE FROM account_requirements WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            conn.execute(
                "DELETE FROM account_requirement_settings WHERE ledger_id = ? AND account_id = ?", (lid, clean_id)
            )
            conn.execute(
                "DELETE FROM document_requirement_assignments WHERE ledger_id = ? AND account_id = ?", (lid, clean_id)
            )
            conn.execute("DELETE FROM account_subaccounts WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            conn.execute("DELETE FROM document_subaccounts WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            conn.execute("DELETE FROM coverage_marks WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            conn.execute("DELETE FROM provider_sync_state WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
            workspace_access.set_account_excluded(
                conn, lid, clean_id, excluded=False, actor=actor or "system", now=utc_now_iso()
            )
            conn.execute("DELETE FROM accounts WHERE ledger_id = ? AND account_id = ?", (lid, clean_id))
        return {"deleted": True, "account_id": clean_id, "ledger_id": lid}

    def list_accounts(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        as_of: date | None = None,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
        account_override: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
        with_closings: bool = False,
    ) -> list[dict[str, Any]]:
        """Accounts visible to ``person`` with their newest document.

        ``with_closings`` adds ``document_closings``, the last day covered in each month by a
        statement or export, which coverage uses to tell a late statement from a quiet month.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        until = as_of or date.today()
        today_iso = until.isoformat()
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            acct_rows = conn.execute(
                f"""
                SELECT a.*
                FROM accounts a
                WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')}
                ORDER BY a.institution, a.display_name
                """,
                (lid, who),
            ).fetchall()
            if not acct_rows:
                return []
            doc_rows = conn.execute(
                f"""
                SELECT b.account_id, b.accounting_role, d.document_id, d.filename,
                       d.artifact_family, d.period_start, d.period_end, d.captured_at,
                       {self._visible_archive_container_sql()} AS archive_container
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND {self._binding_scope_sql('b')}
                """,
                (who, lid, who),
            ).fetchall()
            external_ids = (
                None if lid == DEFAULT_LEDGER_ID else workspace_access.visible_account_ids(conn, lid)
            )

        accounts: list[dict[str, Any]] = []
        acct_by_id: dict[str, dict[str, Any]] = {}
        synci_close_ok: dict[str, bool] = {}
        base_accounts = [dict(r) for r in acct_rows]
        if account_override is not None:
            base_accounts = account_override(base_accounts)
        for acct in base_accounts:
            acct = dict(acct)
            acct["fetch_options"] = extract_fetch_options(acct.get("fetch_profile_json"))
            aid = str(acct["account_id"])
            # Whether the bookkeeping app linked from this ledger shows the account.
            acct["external_ledger_eligible"] = (
                acct.get("owner_scope") == "ledger" if external_ids is None else aid in external_ids
            )
            acct["document_count"] = 0
            acct["synci_count"] = 0
            acct["latest_close_period_end"] = None
            acct["latest_period_end"] = None
            acct["latest_document_id"] = None
            acct["latest_document_filename"] = None
            acct["latest_evidence_end"] = None
            acct["latest_evidence_document_id"] = None
            acct["latest_evidence_filename"] = None
            accounts.append(acct)
            acct_by_id[aid] = acct
            sec = acct.get("secondary_channel")
            synci_close_ok[aid] = acct.get("channel") == "synci" and (
                sec is None or sec not in STATEMENT_RUNNER_CHANNELS
            )

        closings_by_acct: dict[str, set[str]] = {}
        best_close: dict[str, tuple[str, str, str]] = {}
        best_latest: dict[str, tuple[int, str, str, str]] = {}
        best_evidence: dict[str, tuple[int, str, str, str]] = {}

        for row in doc_rows:
            aid = row["account_id"]
            acct = acct_by_id.get(aid)
            if acct is None:
                continue
            if not row["archive_container"]:
                acct["document_count"] += 1
            fam = row["artifact_family"] or ""
            is_synci = fam == "synci_capture"
            if is_synci:
                acct["synci_count"] += 1

            role = row["accounting_role"] or ""
            pe = row["period_end"]
            if not pe or role == "skip":
                continue

            pe10 = pe[:10]
            captured_at = row["captured_at"] or ""
            doc_id = row["document_id"] or ""
            is_bind = role == "bind"
            valid_pe = is_bind and _is_valid_iso_date10(pe) and pe10 <= today_iso
            in_close_fam = fam in _CLOSE_ELIGIBLE_FAMILIES_SET

            if with_closings and valid_pe and in_close_fam:
                closed = document_closings(parse_iso_date(row["period_start"]), parse_iso_date(pe), until=until)
                closings_by_acct.setdefault(aid, set()).update(d.isoformat() for d in closed)

            if valid_pe and (in_close_fam or (is_synci and synci_close_ok[aid])):
                close_key = (pe, captured_at, doc_id)
                prev_close = best_close.get(aid)
                if prev_close is None or close_key > prev_close:
                    best_close[aid] = close_key
                    acct["latest_close_period_end"] = pe

            if valid_pe and in_close_fam:
                latest_rank = 0
            elif valid_pe and fam not in _NON_EVIDENCE_FAMILIES:
                latest_rank = -1
            else:
                latest_rank = -2
            latest_key = (latest_rank, pe10, captured_at, doc_id)
            prev_latest = best_latest.get(aid)
            if prev_latest is None or latest_key > prev_latest:
                best_latest[aid] = latest_key
                acct["latest_period_end"] = pe
                acct["latest_document_id"] = row["document_id"]
                acct["latest_document_filename"] = row["filename"]

            if valid_pe and (in_close_fam or is_synci):
                ev_rank = 0
            elif valid_pe and fam not in _NON_EVIDENCE_FAMILIES:
                ev_rank = -1
            else:
                ev_rank = -2
            ev_key = (ev_rank, pe10, captured_at, doc_id)
            prev_ev = best_evidence.get(aid)
            if prev_ev is None or ev_key > prev_ev:
                best_evidence[aid] = ev_key
                acct["latest_evidence_end"] = pe
                acct["latest_evidence_document_id"] = row["document_id"]
                acct["latest_evidence_filename"] = row["filename"]

        if with_closings:
            for acct in accounts:
                acct["document_closings"] = sorted(closings_by_acct.get(str(acct["account_id"]), ()))
        return accounts

    # ------------------------------------------------------------------ zero-balance quiet evidence
    def _latest_zero_balance_currencies(
        self, conn: sqlite3.Connection, lid: str, account_id: str, who: str, today_iso: str
    ) -> tuple[set[str], str | None]:
        """Currencies with a zero balance in the newest bound feed capture, and that capture's date."""
        synci = conn.execute(
            f"""
            SELECT d.source_sha256, d.period_end FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            WHERE b.ledger_id = ? AND b.account_id = ? AND {self._binding_scope_sql('b')}
              AND d.artifact_family = 'synci_capture' AND b.accounting_role = 'bind'
              AND d.period_end IS NOT NULL AND d.period_end != '' AND d.period_end <= ?
            ORDER BY d.period_end DESC, d.captured_at DESC LIMIT 1
            """,
            (lid, account_id, who, today_iso),
        ).fetchone()
        if synci is None:
            return set(), None
        try:
            parsed = json.loads(self.cas.get_bytes(synci["source_sha256"]).decode("utf-8", errors="replace"))
        except Exception:
            parsed = None
        return synci_zero_balance_currencies(parsed), synci["period_end"]

    # ------------------------------------------------------------------ sub-accounts
    @staticmethod
    def _ensure_subaccount_coverage_columns(conn: sqlite3.Connection) -> None:
        """Idempotently add optional coverage obligation columns to account_subaccounts."""
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(account_subaccounts)").fetchall()}
        additions = (
            ("cadence", "TEXT"),
            ("lag_months", "INTEGER"),
            ("evidence_mode", "TEXT"),
            ("quiet_evidence_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("artifact_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
        )
        for col_name, col_ddl in additions:
            if col_name not in cols:
                conn.execute(f"ALTER TABLE account_subaccounts ADD COLUMN {col_name} {col_ddl}")

    @staticmethod
    def _ensure_document_reading_column(conn: sqlite3.Connection) -> None:
        """Idempotently add ``documents.reading_json``: the shared reader's READING of a photographed
        document (``''`` when it was not read by the model). Additive; older builds ignore it."""
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(documents)").fetchall()}
        if "reading_json" not in cols:
            conn.execute("ALTER TABLE documents ADD COLUMN reading_json TEXT NOT NULL DEFAULT ''")

    @staticmethod
    def _ensure_multiuser_columns(conn: sqlite3.Connection) -> None:
        """Idempotently add multi-user identity columns on ``users`` (additive; ignored by older builds)."""
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        additions = (
            ("issuer", "TEXT NOT NULL DEFAULT ''"),
            ("status", "TEXT NOT NULL DEFAULT 'active'"),
            ("default_ledger_id", "TEXT NOT NULL DEFAULT ''"),
        )
        for col_name, col_ddl in additions:
            if col_name not in cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_ddl}")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_issuer_sub ON users(issuer, sub) WHERE sub != ''"
        )

    @staticmethod
    def _scrub_event_account_counts(conn: sqlite3.Connection) -> None:
        """Remove per-account sync counts an earlier release stored untrimmed in event details."""
        conn.execute(
            "UPDATE capture_events SET details_json = json_remove(details_json, '$.account_counts') "
            "WHERE details_json LIKE '%\"account_counts\"%' "
            "AND CASE WHEN json_valid(details_json) THEN json_type(details_json, '$.account_counts') IS NOT NULL ELSE 0 END"
        )

    @staticmethod
    def _seed_subaccounts_from_legs_once(conn: sqlite3.Connection) -> None:
        """One-time seed of sub-accounts from legacy account_legs (never modifies account_legs)."""
        own_tx = not conn.in_transaction
        if own_tx:
            conn.execute("BEGIN IMMEDIATE")
        try:
            seeded = conn.execute(
                "SELECT value FROM schema_meta WHERE key = 'subaccounts_seeded_from_legs_v1'"
            ).fetchone()
            if seeded is not None:
                if own_tx:
                    conn.execute("COMMIT")
                return
            has_legs_table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'account_legs'"
            ).fetchone()
            if has_legs_table is None:
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('subaccounts_seeded_from_legs_v1', '1')"
                )
                if own_tx:
                    conn.execute("COMMIT")
                return
            now = utc_now_iso()
            leg_rows = conn.execute(
                "SELECT ledger_id, account_id, legs_json FROM account_legs"
            ).fetchall()
            for row in leg_rows:
                lid = str(row["ledger_id"])
                acct_id = str(row["account_id"])
                existing = conn.execute(
                    "SELECT 1 FROM account_subaccounts WHERE ledger_id = ? AND account_id = ? LIMIT 1",
                    (lid, acct_id),
                ).fetchone()
                if existing is not None:
                    continue
                try:
                    raw_legs = json.loads(row["legs_json"] or "[]")
                except ValueError:
                    continue
                if not isinstance(raw_legs, list) or not raw_legs:
                    continue
                clean: list[dict[str, Any]] = []
                seen_ids: set[str] = set()
                for raw_leg in raw_legs:
                    if not isinstance(raw_leg, dict):
                        continue
                    raw_ccy = str(raw_leg.get("currency") or "").strip().upper()
                    sub_id = str(raw_leg.get("leg_id") or raw_ccy).strip().lower()
                    if not sub_id or sub_id in RESERVED_SUBACCOUNT_IDS or sub_id in seen_ids:
                        continue
                    raw_num = re.sub(r"[\s-]+", "", str(raw_leg.get("account_number") or ""))
                    if raw_num and raw_num.isdigit() and 4 <= len(raw_num) <= MAX_REF_VALUE_LEN:
                        refs = [{"type": "account_number", "value": raw_num}]
                        valid_num = raw_num
                    else:
                        refs = []
                        valid_num = ""
                    raw_label = str(raw_leg.get("label") or "").strip()
                    label = raw_label or (f"{raw_ccy} ·{valid_num[-4:]}" if valid_num and raw_ccy else raw_ccy)
                    cand: dict[str, Any] = {
                        "subaccount_id": sub_id,
                        "label": label[:MAX_LABEL_LEN],
                        "kind": "",
                        "currency": raw_ccy,
                        "refs": refs,
                        "status": "active",
                    }
                    try:
                        norm = normalize_subaccounts([cand])
                    except ValueError:
                        if refs:
                            cand["refs"] = []
                            try:
                                norm = normalize_subaccounts([cand])
                            except ValueError:
                                continue
                        else:
                            continue
                    seen_ids.add(sub_id)
                    clean.append(norm[0])
                    if len(clean) >= MAX_SUBACCOUNTS:
                        break
                if not clean:
                    continue
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO account_subaccounts (
                        ledger_id, account_id, subaccount_id, label, kind, currency,
                        refs_json, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            lid,
                            acct_id,
                            s["subaccount_id"],
                            s["label"],
                            s["kind"],
                            s["currency"],
                            json.dumps(s["refs"]),
                            s["status"],
                            now,
                            now,
                        )
                        for s in clean
                    ],
                )
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('subaccounts_seeded_from_legs_v1', '1')"
            )
            if own_tx:
                conn.execute("COMMIT")
        except BaseException:
            if own_tx and conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def set_account_subaccounts(
        self,
        account_id: str,
        items: Any,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> list[dict[str, Any]]:
        """Replace the sub-accounts of one account (empty list removes them).

        Explicit document assignments to sub-accounts that no longer exist are dropped.
        """
        clean = normalize_subaccounts(items)
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with self._tx() as conn:
            exists = conn.execute(
                "SELECT 1 FROM accounts WHERE account_id = ? AND ledger_id = ?", (account_id, lid)
            ).fetchone()
            if exists is None:
                raise KeyError(account_id)
            if clean:
                conn.executemany(
                    """
                    INSERT INTO account_subaccounts (
                        ledger_id, account_id, subaccount_id, label, kind, currency,
                        refs_json, status, cadence, lag_months, evidence_mode,
                        quiet_evidence_json, artifact_ids_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ledger_id, account_id, subaccount_id) DO UPDATE SET
                        label = excluded.label,
                        kind = excluded.kind,
                        currency = excluded.currency,
                        refs_json = excluded.refs_json,
                        status = excluded.status,
                        cadence = excluded.cadence,
                        lag_months = excluded.lag_months,
                        evidence_mode = excluded.evidence_mode,
                        quiet_evidence_json = excluded.quiet_evidence_json,
                        artifact_ids_json = excluded.artifact_ids_json,
                        updated_at = excluded.updated_at
                    """,
                    [
                        (
                            lid,
                            account_id,
                            s["subaccount_id"],
                            s["label"],
                            s["kind"],
                            s["currency"],
                            json.dumps(s["refs"]),
                            s["status"],
                            s.get("cadence"),
                            s.get("lag_months"),
                            s.get("evidence_mode"),
                            json.dumps(s.get("quiet_evidence") or {}, sort_keys=True),
                            json.dumps(s.get("artifact_ids") or []),
                            now,
                            now,
                        )
                        for s in clean
                    ],
                )
                keep = [s["subaccount_id"] for s in clean]
                placeholders = ", ".join("?" for _ in keep)
                conn.execute(
                    f"""
                    DELETE FROM account_subaccounts
                    WHERE ledger_id = ? AND account_id = ? AND subaccount_id NOT IN ({placeholders})
                    """,
                    (lid, account_id, *keep),
                )
                conn.execute(
                    f"""
                    DELETE FROM document_subaccounts
                    WHERE ledger_id = ? AND account_id = ? AND subaccount_id NOT IN ({placeholders})
                    """,
                    (lid, account_id, *keep),
                )
            else:
                conn.execute(
                    "DELETE FROM account_subaccounts WHERE ledger_id = ? AND account_id = ?",
                    (lid, account_id),
                )
                conn.execute(
                    "DELETE FROM document_subaccounts WHERE ledger_id = ? AND account_id = ?",
                    (lid, account_id),
                )
        return clean

    def _enrich_unplaced_dedup_provenance_conn(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        account_id: str,
        existing_row: sqlite3.Row,
        existing_prov: dict[str, Any],
        incoming_prov: Mapping[str, Any] | None,
    ) -> list[str]:
        """Fill missing allowlisted placement keys on an unplaced deduped document.

        Outcome-gated: only writes when the existing document currently resolves to
        ``scope == "none"`` and the filled candidate resolves to ``scope != "none"``.
        """
        if not incoming_prov:
            return []
        subs = self._load_account_subaccounts(conn, ledger_id, [account_id]).get(account_id, [])
        if not subs:
            return []
        existing_doc_id = str(existing_row["document_id"])
        explicit = [
            str(r["subaccount_id"])
            for r in conn.execute(
                "SELECT subaccount_id FROM document_subaccounts WHERE ledger_id = ? AND document_id = ?",
                (ledger_id, existing_doc_id),
            )
        ]
        parent_prov: dict[str, Any] | None = None
        parent_id = str(dict(existing_row).get("parent_document_id") or "").strip()
        if parent_id:
            prow = conn.execute(
                "SELECT provenance_json FROM documents WHERE document_id = ?",
                (parent_id,),
            ).fetchone()
            if prow is not None:
                try:
                    parsed_p = json.loads(prow["provenance_json"] or "{}")
                    if isinstance(parsed_p, dict):
                        parent_prov = parsed_p
                except ValueError:
                    parent_prov = None

        before = place_document(subs, subaccount_facts(existing_prov, parent_prov), explicit)
        if before.get("scope") != "none":
            return []

        filled: dict[str, str] = {}
        for key in _DEDUP_PLACEMENT_ALLOWLIST:
            if _prov_nonempty_str(existing_prov, key):
                continue
            val = _prov_nonempty_str(incoming_prov, key)
            if not val:
                continue
            if key == "scope":
                norm_scope = val.lower()
                if norm_scope not in _DEDUP_VALID_SCOPES:
                    continue
                val = norm_scope
            filled[key] = val

        if not filled:
            return []

        candidate_prov = {**existing_prov, **filled}
        after = place_document(subs, subaccount_facts(candidate_prov, parent_prov), explicit)
        if after.get("scope") == "none":
            return []

        existing_prov.update(filled)
        return sorted(filled.keys())

    @staticmethod
    def _load_account_subaccounts(
        conn: sqlite3.Connection,
        lid: str,
        account_ids: Iterable[str] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        rows: list[sqlite3.Row] = []
        if account_ids is not None:
            wanted = sorted({str(a).strip() for a in account_ids if str(a).strip()})
            if not wanted:
                return {}
            for i in range(0, len(wanted), _SQLITE_IN_CHUNK):
                chunk = wanted[i : i + _SQLITE_IN_CHUNK]
                placeholders = ", ".join("?" for _ in chunk)
                rows.extend(
                    conn.execute(
                        f"""
                        SELECT account_id, subaccount_id, label, kind, currency, refs_json, status,
                               cadence, lag_months, evidence_mode, quiet_evidence_json, artifact_ids_json
                        FROM account_subaccounts
                        WHERE ledger_id = ? AND account_id IN ({placeholders})
                        ORDER BY account_id ASC, subaccount_id ASC
                        """,
                        (lid, *chunk),
                    ).fetchall()
                )
        else:
            rows = conn.execute(
                """
                SELECT account_id, subaccount_id, label, kind, currency, refs_json, status,
                       cadence, lag_months, evidence_mode, quiet_evidence_json, artifact_ids_json
                FROM account_subaccounts
                WHERE ledger_id = ?
                ORDER BY account_id ASC, subaccount_id ASC
                """,
                (lid,),
            ).fetchall()
        out: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            try:
                refs = json.loads(r["refs_json"] or "[]")
                if not isinstance(refs, list):
                    refs = []
            except ValueError:
                refs = []
            item: dict[str, Any] = {
                "subaccount_id": str(r["subaccount_id"]),
                "label": str(r["label"] or ""),
                "kind": str(r["kind"] or ""),
                "currency": str(r["currency"] or ""),
                "refs": refs,
                "status": str(r["status"] or "active"),
            }
            if r["cadence"]:
                item["cadence"] = str(r["cadence"])
            if r["lag_months"] is not None:
                item["lag_months"] = int(r["lag_months"])
            if r["evidence_mode"]:
                item["evidence_mode"] = str(r["evidence_mode"])
            try:
                qe = json.loads(r["quiet_evidence_json"] or "{}")
            except ValueError:
                qe = {}
            if isinstance(qe, dict) and qe:
                item["quiet_evidence"] = qe
            try:
                aids = json.loads(r["artifact_ids_json"] or "[]")
            except ValueError:
                aids = []
            if isinstance(aids, list) and aids:
                item["artifact_ids"] = [str(a) for a in aids if str(a).strip()]
            out.setdefault(str(r["account_id"]), []).append(item)
        return out

    def list_account_subaccounts(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_ids: Iterable[str] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return declared sub-accounts keyed by account_id (accounts without any are absent)."""
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            return self._load_account_subaccounts(conn, lid, account_ids)

    def assign_document_subaccounts(
        self,
        account_id: str,
        document_ids: Iterable[str],
        subaccount_ids: Iterable[str],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        source: str = "manual",
    ) -> int:
        """Assign documents of one account to sub-accounts (empty ``subaccount_ids`` clears)."""
        lid = ledger_id.strip().lower()
        clean_source = (source or "").strip().lower()
        if clean_source not in SUBACCOUNT_ASSIGNMENT_SOURCES:
            raise ValueError(f"invalid subaccount assignment source: {source!r}")
        sub_ids = sorted({str(s).strip().lower() for s in (subaccount_ids or ()) if str(s).strip()})
        doc_ids = sorted({str(d).strip() for d in (document_ids or ()) if str(d).strip()})
        if len(doc_ids) > MAX_ASSIGN_DOCUMENTS:
            raise ValueError(f"at most {MAX_ASSIGN_DOCUMENTS} documents per assignment")
        if not doc_ids and not sub_ids:
            return 0
        now = utc_now_iso()
        with self._tx() as conn:
            if sub_ids:
                known = {
                    str(r["subaccount_id"])
                    for r in conn.execute(
                        "SELECT subaccount_id FROM account_subaccounts WHERE ledger_id = ? AND account_id = ?",
                        (lid, account_id),
                    )
                }
                for sub_id in sub_ids:
                    if sub_id not in known or sub_id in RESERVED_SUBACCOUNT_IDS:
                        raise KeyError(sub_id)
            if not doc_ids:
                return 0
            bound: set[str] = set()
            for i in range(0, len(doc_ids), _SQLITE_IN_CHUNK):
                chunk = doc_ids[i : i + _SQLITE_IN_CHUNK]
                placeholders = ", ".join("?" for _ in chunk)
                for r in conn.execute(
                    f"""
                    SELECT document_id FROM document_bindings
                    WHERE ledger_id = ? AND account_id = ? AND is_active = 1 AND document_id IN ({placeholders})
                    """,
                    (lid, account_id, *chunk),
                ):
                    bound.add(str(r["document_id"]))
            missing = [d for d in doc_ids if d not in bound]
            if missing:
                raise ValueError(f"not bound to {account_id}: {', '.join(missing[:5])}")
            for i in range(0, len(doc_ids), _SQLITE_IN_CHUNK):
                chunk = doc_ids[i : i + _SQLITE_IN_CHUNK]
                placeholders = ", ".join("?" for _ in chunk)
                conn.execute(
                    f"""
                    DELETE FROM document_subaccounts
                    WHERE ledger_id = ? AND document_id IN ({placeholders})
                    """,
                    (lid, *chunk),
                )
            if sub_ids:
                conn.executemany(
                    """
                    INSERT INTO document_subaccounts (
                        ledger_id, document_id, account_id, subaccount_id, source, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [(lid, doc_id, account_id, sub_id, clean_source, now) for doc_id in doc_ids for sub_id in sub_ids],
                )
        return len(doc_ids)

    def set_document_placement_scope(
        self,
        account_id: str,
        document_id: str,
        scope: str | None,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> None:
        """Set or clear a document's whole-account ``scope: "account"`` provenance override.

        Setting ``scope="account"`` also clears any explicit ``document_subaccounts`` rows for the
        document so ``place_document`` rule 2 places it as whole-account ``All``.
        Clearing (``scope=None`` or ``""``) removes an ``"account"`` scope override without
        touching other provenance fields such as ``"scope": "multi"``.
        """
        lid = ledger_id.strip().lower()
        clean_scope = (scope or "").strip().lower()
        if clean_scope not in ("", "account"):
            raise ValueError(f"invalid placement scope: {scope!r}")
        with self._tx() as conn:
            if conn.execute(
                f"SELECT 1 {_LIVE_TRASH_FROM_SQL} AND t.document_id = ? LIMIT 1", (document_id,)
            ).fetchone() is not None:
                raise FileNotFoundError(f"Document is in Trash: {document_id}")
            active_binding = conn.execute(
                """
                SELECT binding_id, ledger_id, account_id
                FROM document_bindings
                WHERE document_id = ? AND is_active = 1
                ORDER BY updated_at DESC, rowid DESC
                LIMIT 1
                """,
                (document_id,),
            ).fetchone()
            if active_binding is None:
                raise FileNotFoundError(f"Document has no active binding: {document_id}")
            row = conn.execute(
                """
                SELECT d.provenance_json
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND b.account_id = ? AND d.document_id = ?
                """,
                (lid, account_id, document_id),
            ).fetchone()
            if row is None:
                raise ValueError(f"not bound to {account_id}: {document_id}")
            try:
                prov = json.loads(row["provenance_json"] or "{}")
            except ValueError:
                prov = {}
            if not isinstance(prov, dict):
                prov = {}
            meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else None
            if clean_scope == "account":
                prov["scope"] = "account"
                prov.pop("placement_scope", None)
                if meta is not None:
                    meta.pop("scope", None)
                    meta.pop("placement_scope", None)
                conn.execute(
                    "DELETE FROM document_subaccounts WHERE ledger_id = ? AND document_id = ?",
                    (lid, document_id),
                )
            else:
                if str(prov.get("scope") or "").strip().lower() == "account":
                    prov.pop("scope", None)
                if str(prov.get("placement_scope") or "").strip().lower() == "account":
                    prov.pop("placement_scope", None)
                if meta is not None:
                    if str(meta.get("scope") or "").strip().lower() == "account":
                        meta.pop("scope", None)
                    if str(meta.get("placement_scope") or "").strip().lower() == "account":
                        meta.pop("placement_scope", None)
            conn.execute(
                "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
                (json.dumps(prov, sort_keys=True), document_id),
            )

    def _apply_document_placement_conn(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        account_id: str,
        document_id: str,
        placement_scope: Any = _UNSET,
        subaccount_ids: Any = _UNSET,
        source: str = "manual",
        now: str,
    ) -> None:
        """Atomically update a document's placement scope and/or manual sub-account assignments."""
        lid = ledger_id.strip().lower()
        clean_source = (source or "").strip().lower()
        if clean_source not in SUBACCOUNT_ASSIGNMENT_SOURCES:
            raise ValueError(f"invalid subaccount assignment source: {source!r}")
        if conn.execute(
            f"SELECT 1 {_LIVE_TRASH_FROM_SQL} AND t.document_id = ? LIMIT 1", (document_id,)
        ).fetchone() is not None:
            raise FileNotFoundError(f"Document is in Trash: {document_id}")
        row = conn.execute(
            """
            SELECT d.provenance_json
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            WHERE b.ledger_id = ? AND b.account_id = ? AND d.document_id = ?
            """,
            (lid, account_id, document_id),
        ).fetchone()
        if row is None:
            raise ValueError(f"not bound to {account_id}: {document_id}")

        clean_scope: str | None = None
        if placement_scope is not _UNSET:
            clean_scope = (str(placement_scope) if placement_scope is not None else "").strip().lower()
            if clean_scope not in ("", "account"):
                raise ValueError(f"invalid placement scope: {placement_scope!r}")

        parsed_subs: list[str] | None = None
        if subaccount_ids is not _UNSET:
            parsed_subs = sorted({str(s).strip().lower() for s in (subaccount_ids or ()) if str(s).strip()})
            if clean_scope == "account" and parsed_subs:
                raise ValueError("Cannot specify both placement_scope='account' and non-empty subaccount_ids")
            if parsed_subs:
                known = {
                    str(r["subaccount_id"])
                    for r in conn.execute(
                        "SELECT subaccount_id FROM account_subaccounts WHERE ledger_id = ? AND account_id = ?",
                        (lid, account_id),
                    )
                }
                for sub_id in parsed_subs:
                    if sub_id not in known or sub_id in RESERVED_SUBACCOUNT_IDS:
                        raise KeyError(sub_id)

        try:
            prov = json.loads(row["provenance_json"] or "{}")
        except ValueError:
            prov = {}
        if not isinstance(prov, dict):
            prov = {}
        meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else None

        if clean_scope == "account":
            prov["scope"] = "account"
            prov.pop("placement_scope", None)
            if meta is not None:
                meta.pop("scope", None)
                meta.pop("placement_scope", None)
            conn.execute(
                "DELETE FROM document_subaccounts WHERE ledger_id = ? AND document_id = ?",
                (lid, document_id),
            )
            conn.execute(
                "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
                (json.dumps(prov, sort_keys=True), document_id),
            )
            return

        if clean_scope == "" or parsed_subs is not None:
            if str(prov.get("scope") or "").strip().lower() == "account":
                prov.pop("scope", None)
            if str(prov.get("placement_scope") or "").strip().lower() == "account":
                prov.pop("placement_scope", None)
            if meta is not None:
                if str(meta.get("scope") or "").strip().lower() == "account":
                    meta.pop("scope", None)
                if str(meta.get("placement_scope") or "").strip().lower() == "account":
                    meta.pop("placement_scope", None)
            conn.execute(
                "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
                (json.dumps(prov, sort_keys=True), document_id),
            )

        if parsed_subs is not None:
            conn.execute(
                "DELETE FROM document_subaccounts WHERE ledger_id = ? AND document_id = ?",
                (lid, document_id),
            )
            if parsed_subs:
                conn.executemany(
                    """
                    INSERT INTO document_subaccounts (
                        ledger_id, document_id, account_id, subaccount_id, source, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [(lid, document_id, account_id, sub_id, clean_source, now) for sub_id in parsed_subs],
                )

    def update_document_placement(
        self,
        account_id: str,
        document_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        placement_scope: Any = _UNSET,
        subaccount_ids: Any = _UNSET,
        source: str = "manual",
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> DocumentRecord | None:
        """Atomically update a document's placement scope and/or sub-account assignments."""
        now = utc_now_iso()
        lid = ledger_id.strip().lower()
        clean_actor = (actor or "").strip().lower()
        actor_group_set = (
            {g.strip() for g in actor_groups if g and g.strip()} if actor_groups is not None else None
        )
        with self._tx() as conn:
            if clean_actor and clean_actor != "system":
                ledger_row = self._get_ledger_row(conn, lid)
                try:
                    self._evaluate_ledger_access_conn(
                        conn,
                        ledger_row,
                        clean_actor,
                        actor_group_set,
                        require_groups=require_ledger_groups,
                        min_role="editor",
                    )
                except PermissionError as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
                doc_row = conn.execute(
                    "SELECT document_id, ledger_id, account_id, owner_scope, uploaded_by FROM documents WHERE document_id = ?",
                    (document_id,),
                ).fetchone()
                if doc_row is None:
                    raise FileNotFoundError(f"Document not found: {document_id}")
                if conn.execute(
                    f"SELECT 1 {_LIVE_TRASH_FROM_SQL} AND t.document_id = ? LIMIT 1", (document_id,)
                ).fetchone() is not None:
                    raise FileNotFoundError(f"Document is in Trash: {document_id}")
                cur_lid = str(doc_row["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower()
                cur_acct = str(doc_row["account_id"] or "").strip()
                if cur_lid != lid:
                    raise PermissionError(
                        f"forbidden_ledger: Document {document_id!r} moved out of ledger {lid!r}."
                    )
                if cur_acct != account_id:
                    raise FileNotFoundError(
                        f"Document {document_id!r} is no longer in account {account_id!r}."
                    )
                cur_scope = str(doc_row["owner_scope"] or "").strip().lower()
                doc_uploader = str(doc_row["uploaded_by"] or "").strip().lower()
                if cur_scope == "restricted":
                    raise PermissionError("forbidden_scope: Cannot modify restricted document.")
                if cur_scope == "private" and doc_uploader and doc_uploader != clean_actor:
                    raise PermissionError("forbidden_scope: Cannot modify another member's private document.")
                acct_row = conn.execute(
                    "SELECT ledger_id, owner_scope, owner_person, created_by FROM accounts WHERE account_id = ?",
                    (account_id,),
                ).fetchone()
                if acct_row is None or str(acct_row["ledger_id"] or "").strip().lower() != lid:
                    raise PermissionError(f"forbidden_account: Account {account_id!r} is not in ledger {lid!r}.")
                if str(acct_row["owner_scope"] or "").strip().lower() == "private":
                    acct_owner = str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
                    if acct_owner and acct_owner != clean_actor:
                        raise PermissionError(
                            "forbidden_account: Cannot modify another member's private account."
                        )
            self._apply_document_placement_conn(
                conn,
                ledger_id=lid,
                account_id=account_id,
                document_id=document_id,
                placement_scope=placement_scope,
                subaccount_ids=subaccount_ids,
                source=source,
                now=now,
            )
            updated_row = conn.execute(
                "SELECT * FROM documents WHERE document_id = ?",
                (document_id,),
            ).fetchone()
            return self._row_to_doc(updated_row) if updated_row is not None else None

    def document_subaccount_ids(
        self,
        ledger_id: str,
        account_id: str,
        docs: Iterable[Mapping[str, Any]],
    ) -> dict[str, list[str]]:
        """Resolve sub-account IDs for each document using explicit assignments and structured facts."""
        lid = ledger_id.strip().lower()
        doc_list = [d for d in docs if d.get("document_id")]
        if not doc_list:
            return {}
        with self._read_snapshot() as conn:
            return self._document_subaccount_ids_conn(conn, lid, account_id, doc_list)

    def _document_subaccount_ids_conn(
        self,
        conn: sqlite3.Connection,
        lid: str,
        account_id: str,
        doc_list: list[Mapping[str, Any]],
    ) -> dict[str, list[str]]:
        if not doc_list:
            return {}
        doc_ids = [str(d["document_id"]) for d in doc_list]
        unique_ids = sorted(set(doc_ids))
        explicit_by_doc: dict[str, list[str]] = {}
        prov_by_doc: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        need_prov = [
            str(d["document_id"])
            for d in doc_list
            if not isinstance(d.get("facts"), Mapping)
            and "provenance_json" not in d
            and "provenance" not in d
        ]
        subs = self._load_account_subaccounts(conn, lid, [account_id]).get(account_id, [])
        if not subs:
            return {doc_id: [] for doc_id in doc_ids}
        for i in range(0, len(unique_ids), _SQLITE_IN_CHUNK):
            chunk = unique_ids[i : i + _SQLITE_IN_CHUNK]
            placeholders = ", ".join("?" for _ in chunk)
            for r in conn.execute(
                f"""
                SELECT ds.document_id, ds.subaccount_id
                FROM document_subaccounts ds
                JOIN documents d ON d.document_id = ds.document_id
                WHERE ds.ledger_id = ?
                  AND ds.account_id = ?
                  AND d.ledger_id = ds.ledger_id
                  AND d.account_id = ds.account_id
                  AND ds.document_id IN ({placeholders})
                ORDER BY ds.document_id ASC, ds.subaccount_id ASC
                """,
                (lid, account_id, *chunk),
            ):
                explicit_by_doc.setdefault(str(r["document_id"]), []).append(str(r["subaccount_id"]))
        if need_prov:
            need_unique = sorted(set(need_prov))
            for i in range(0, len(need_unique), _SQLITE_IN_CHUNK):
                chunk = need_unique[i : i + _SQLITE_IN_CHUNK]
                p_placeholders = ", ".join("?" for _ in chunk)
                for r in conn.execute(
                    f"""
                    SELECT d.document_id, d.provenance_json, p.provenance_json AS parent_provenance_json
                    FROM documents d
                    LEFT JOIN documents p ON p.document_id = d.parent_document_id
                                         AND p.ledger_id = d.ledger_id
                    WHERE d.ledger_id = ?
                      AND d.account_id = ?
                      AND d.document_id IN ({p_placeholders})
                    """,
                    (lid, account_id, *chunk),
                ):
                    try:
                        prov = json.loads(r["provenance_json"] or "{}")
                    except ValueError:
                        prov = {}
                    try:
                        parent_prov = json.loads(r["parent_provenance_json"] or "{}")
                    except ValueError:
                        parent_prov = {}
                    prov_by_doc[str(r["document_id"])] = (
                        prov if isinstance(prov, dict) else {},
                        parent_prov if isinstance(parent_prov, dict) else {},
                    )
        out: dict[str, list[str]] = {}
        for doc in doc_list:
            doc_id = str(doc["document_id"])
            if isinstance(doc.get("facts"), Mapping):
                facts: Mapping[str, Any] = doc["facts"]
            elif "provenance" in doc or "provenance_json" in doc:
                raw_prov = doc.get("provenance")
                if raw_prov is None:
                    try:
                        raw_prov = json.loads(doc.get("provenance_json") or "{}")
                    except ValueError:
                        raw_prov = {}
                raw_parent = doc.get("parent_provenance")
                if raw_parent is None:
                    try:
                        raw_parent = json.loads(doc.get("parent_provenance_json") or "{}")
                    except ValueError:
                        raw_parent = {}
                facts = subaccount_facts(
                    raw_prov if isinstance(raw_prov, Mapping) else {},
                    raw_parent if isinstance(raw_parent, Mapping) else {},
                )
            else:
                prov, parent_prov = prov_by_doc.get(doc_id, ({}, {}))
                facts = subaccount_facts(prov, parent_prov)
            out[doc_id] = resolve_subaccounts(subs, facts, explicit_by_doc.get(doc_id))
        return out

    # ------------------------------------------------------------------ statement requirements
    def set_account_requirements(
        self,
        account_id: str,
        requirements: Any,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> list[dict[str, Any]]:
        """Replace the statement requirements of one account (empty list removes them).

        Explicit document assignments and evidence settings for requirements that no longer exist
        are dropped. The returned requirements derive default evidence modes from every document
        in the ledger as of today (ledger-only view, not scoped to a person).
        """
        clean = normalize_requirements(requirements)
        lid = ledger_id.strip().lower()
        with self._tx() as conn:
            self._write_requirements(conn, lid, account_id, clean)
        return self.list_account_requirements(ledger_id=lid).get(account_id, [])

    @staticmethod
    def _write_requirements(conn: sqlite3.Connection, lid: str, account_id: str, clean: list[dict[str, Any]]) -> None:
        exists = conn.execute(
            "SELECT 1 FROM accounts WHERE account_id = ? AND ledger_id = ?", (account_id, lid)
        ).fetchone()
        if exists is None:
            raise KeyError(account_id)
        now = datetime.now(UTC).isoformat()
        if clean:
            # Keep requirements_json strictly on the v4.14 7-key schema for rollback safety.
            storage_rows = [{k: r[k] for k in REQUIREMENT_STORAGE_KEYS} for r in clean]
            conn.execute(
                """
                INSERT INTO account_requirements (ledger_id, account_id, requirements_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ledger_id, account_id) DO UPDATE SET
                    requirements_json = excluded.requirements_json, updated_at = excluded.updated_at
                """,
                (lid, account_id, json.dumps(storage_rows), now),
            )
            keep = [r["id"] for r in clean]
            placeholders = ", ".join("?" for _ in keep)
            conn.execute(
                f"""
                DELETE FROM document_requirement_assignments
                WHERE ledger_id = ? AND account_id = ? AND requirement_id NOT IN ({placeholders})
                """,
                (lid, account_id, *keep),
            )
            explicit_settings = [(lid, account_id, r["id"], r["evidence"], now) for r in clean if r.get("evidence")]
            if explicit_settings:
                keep_settings = [row[2] for row in explicit_settings]
                s_placeholders = ", ".join("?" for _ in keep_settings)
                conn.execute(
                    f"""
                    DELETE FROM account_requirement_settings
                    WHERE ledger_id = ? AND account_id = ? AND requirement_id NOT IN ({s_placeholders})
                    """,
                    (lid, account_id, *keep_settings),
                )
                conn.executemany(
                    """
                    INSERT INTO account_requirement_settings (ledger_id, account_id, requirement_id, evidence, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(ledger_id, account_id, requirement_id) DO UPDATE SET
                        evidence = excluded.evidence, updated_at = excluded.updated_at
                    """,
                    explicit_settings,
                )
            else:
                conn.execute(
                    "DELETE FROM account_requirement_settings WHERE ledger_id = ? AND account_id = ?",
                    (lid, account_id),
                )
        else:
            conn.execute("DELETE FROM account_requirements WHERE ledger_id = ? AND account_id = ?", (lid, account_id))
            conn.execute(
                "DELETE FROM document_requirement_assignments WHERE ledger_id = ? AND account_id = ?",
                (lid, account_id),
            )
            conn.execute(
                "DELETE FROM account_requirement_settings WHERE ledger_id = ? AND account_id = ?",
                (lid, account_id),
            )

    def list_account_requirements(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        person: Any = LEDGER_ONLY_VIEWER,
        as_of: date | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return declared statement requirements keyed by account_id (accounts without any are absent)."""
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            return self._list_account_requirements_conn(conn, lid, person=person, as_of=as_of)

    def _list_account_requirements_conn(
        self,
        conn: sqlite3.Connection,
        lid: str,
        *,
        person: Any = LEDGER_ONLY_VIEWER,
        as_of: date | None = None,
        ledger_scope_only: bool = False,
        visible_doc_ids: set[str] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Requirements per account with their evidence mode, read on one connection.

        ``ledger_scope_only`` limits to ledger-scope accounts; ``visible_doc_ids`` limits the
        documents used to derive an evidence mode (internal consumer reads).
        """
        who = _normalize_person(person)
        today_iso = (as_of or date.today()).isoformat()
        if ledger_scope_only:
            rows = conn.execute(
                """
                SELECT ar.account_id, ar.requirements_json
                FROM account_requirements ar
                JOIN accounts a ON a.ledger_id = ar.ledger_id AND a.account_id = ar.account_id
                WHERE ar.ledger_id = ? AND a.owner_scope = 'ledger'
                """,
                (lid,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT account_id, requirements_json FROM account_requirements WHERE ledger_id = ?", (lid,)
            ).fetchall()
        setting_rows = conn.execute(
            "SELECT account_id, requirement_id, evidence FROM account_requirement_settings WHERE ledger_id = ?",
            (lid,),
        ).fetchall()
        raw_settings_by_acct: dict[str, list[sqlite3.Row]] = {}
        for sr in setting_rows:
            raw_settings_by_acct.setdefault(str(sr["account_id"]), []).append(sr)

        out: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            acct_id = str(r["account_id"])
            try:
                reqs = normalize_requirements(
                    json.loads(r["requirements_json"] or "[]"),
                    allow_evidence_fields=False,
                )
                if not reqs:
                    raise ValueError("empty requirement list")  # clearing deletes the row; an empty one is damage
                acct_settings: dict[str, str] = {}
                for sr in raw_settings_by_acct.get(acct_id, ()):
                    req_id = str(sr["requirement_id"])
                    ev = normalize_evidence(sr["evidence"], req_id=req_id)
                    if not ev:
                        raise ValueError(f"empty evidence setting for {req_id}")
                    acct_settings[req_id] = ev
            except ValueError as exc:
                # Fail closed: an unreadable list or setting (hand edit, or written by a newer release) must not
                # silently fall back to account-wide coverage. One unsatisfiable requirement reads missing.
                log.error("unreadable statement requirements for %s/%s: %s", lid, acct_id, exc)
                out[acct_id] = [dict(UNREADABLE_REQUIREMENT)]
                continue
            derived: dict[str, str] = {}
            if any(req["id"] not in acct_settings for req in reqs):
                assignments = self._requirement_assignments(conn, lid, acct_id)
                if visible_doc_ids is not None:
                    assignments = {d: q for d, q in assignments.items() if d in visible_doc_ids}
                derived = derive_requirement_evidence_modes(
                    reqs,
                    self._requirement_doc_rows(conn, lid, acct_id, who, visible_doc_ids=visible_doc_ids),
                    assignments,
                    today_iso=today_iso,
                )
            for req in reqs:
                if req["id"] in acct_settings:
                    req["evidence"] = acct_settings[req["id"]]
                    req["evidence_source"] = "set"
                else:
                    req["evidence"] = derived.get(req["id"], "export")
                    req["evidence_source"] = "derived"
            out[acct_id] = reqs
        return out

    def assign_documents_to_requirement(
        self,
        account_id: str,
        requirement_id: str | None,
        document_ids: Iterable[str],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> int:
        """Assign documents of one account to a requirement by example (``None`` removes the assignment).

        Raises KeyError for an unknown account or requirement, ValueError when a document is not
        actively bound to that account.
        """
        lid = ledger_id.strip().lower()
        target = (requirement_id or "").strip().lower()
        if target:
            known = {r["id"] for r in self.list_account_requirements(ledger_id=lid).get(account_id, [])}
            if target not in known or target in RESERVED_REQUIREMENT_IDS:
                raise KeyError(target)
        with self._tx() as conn:
            return self._write_assignments(conn, lid, account_id, target, document_ids)

    @staticmethod
    def _write_assignments(
        conn: sqlite3.Connection, lid: str, account_id: str, target: str, document_ids: Iterable[str]
    ) -> int:
        ids = sorted({str(d).strip() for d in document_ids if str(d).strip()})
        if not ids:
            return 0
        if len(ids) > MAX_ASSIGN_DOCUMENTS:
            raise ValueError(f"at most {MAX_ASSIGN_DOCUMENTS} documents per assignment")
        placeholders = ", ".join("?" for _ in ids)
        bound = {
            str(r["document_id"])
            for r in conn.execute(
                f"""
                SELECT document_id FROM document_bindings
                WHERE ledger_id = ? AND account_id = ? AND is_active = 1 AND document_id IN ({placeholders})
                """,
                (lid, account_id, *ids),
            )
        }
        missing = [d for d in ids if d not in bound]
        if missing:
            raise ValueError(f"not bound to {account_id}: {', '.join(missing[:5])}")
        if not target:
            conn.execute(
                f"DELETE FROM document_requirement_assignments WHERE ledger_id = ? AND document_id IN ({placeholders})",
                (lid, *ids),
            )
        else:
            now = datetime.now(UTC).isoformat()
            conn.executemany(
                """
                INSERT INTO document_requirement_assignments (ledger_id, document_id, account_id, requirement_id, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ledger_id, document_id) DO UPDATE SET
                    account_id = excluded.account_id, requirement_id = excluded.requirement_id,
                    updated_at = excluded.updated_at
                """,
                [(lid, d, account_id, target, now) for d in ids],
            )
        return len(ids)

    def _requirement_assignments(self, conn: sqlite3.Connection, lid: str, account_id: str) -> dict[str, str]:
        return {
            str(r["document_id"]): str(r["requirement_id"])
            for r in conn.execute(
                "SELECT document_id, requirement_id FROM document_requirement_assignments WHERE ledger_id = ? AND account_id = ?",
                (lid, account_id),
            )
        }

    def _requirement_doc_rows(
        self,
        conn: sqlite3.Connection,
        lid: str,
        account_id: str,
        who: str,
        *,
        visible_doc_ids: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Documents of one account with the recorded facts requirements match on."""
        rows = conn.execute(
            f"""
            SELECT d.document_id, d.parent_document_id, d.filename, d.period_start, d.period_end, d.artifact_family, d.source_mime, b.accounting_role,
                   d.provenance_json, p.provenance_json AS parent_provenance_json
            FROM documents d
            JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
            LEFT JOIN documents p ON p.document_id = d.parent_document_id
            WHERE b.ledger_id = ? AND b.account_id = ? AND {self._binding_scope_sql('b')}
            """,
            (lid, account_id, who),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            doc_id = str(r["document_id"])
            if visible_doc_ids is not None and doc_id not in visible_doc_ids:
                continue
            try:
                prov = json.loads(r["provenance_json"] or "{}")
            except ValueError:
                prov = {}
            parent_id = str(r["parent_document_id"]) if r["parent_document_id"] is not None else None
            if visible_doc_ids is not None and (parent_id is None or parent_id not in visible_doc_ids):
                parent: dict[str, Any] = {}
            else:
                try:
                    parent = json.loads(r["parent_provenance_json"] or "{}")
                except ValueError:
                    parent = {}
            out.append(
                {
                    "document_id": doc_id,
                    "filename": str(r["filename"] or ""),
                    "period_start": r["period_start"],
                    "period_end": r["period_end"],
                    "artifact_family": str(r["artifact_family"] or ""),
                    "source_mime": str(r["source_mime"] or ""),
                    "accounting_role": str(r["accounting_role"] or ""),
                    "facts": document_facts(prov, parent),
                }
            )
        return out

    def list_account_requirement_evidence(
        self,
        person: str,
        requirements_by_account: dict[str, list[dict[str, Any]]],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        as_of: date | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Per account: newest statement per requirement, opted-in zero balances, and uncounted statements."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        today_iso = (as_of or date.today()).isoformat()
        out: dict[str, dict[str, Any]] = {}
        if not requirements_by_account:
            return out
        with self._read_conn() as conn:
            for account_id, reqs in requirements_by_account.items():
                evidence = requirement_evidence(
                    reqs,
                    self._requirement_doc_rows(conn, lid, account_id, who),
                    self._requirement_assignments(conn, lid, account_id),
                    today_iso=today_iso,
                    statement_families=CLOSE_ELIGIBLE_ARTIFACT_FAMILIES,
                )
                wanted = {r["id"]: zero_balance_currency(r) for r in reqs if zero_balance_currency(r)}
                if wanted:
                    zero, zero_through = self._latest_zero_balance_currencies(conn, lid, account_id, who, today_iso)
                    for req_id, ccy in wanted.items():
                        if ccy in zero:
                            evidence["per_requirement"][req_id]["zero_balance_through"] = zero_through
                out[account_id] = evidence
        return out

    def account_document_tags(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> tuple[list[dict[str, str]], dict[str, str | None]]:
        """Sub-account tags for one account's documents: declared requirements first, else currency legs.

        Returns ``(tags, {document_id: tag_id | None})`` where each tag is ``{leg_id, currency, label}``;
        both are empty when the account declares neither.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        if not account_id:
            return [], {}
        reqs = self.list_account_requirements(ledger_id=lid).get(account_id, [])
        if reqs:
            with self._read_conn() as conn:
                resolved = resolve_documents(
                    reqs,
                    self._requirement_doc_rows(conn, lid, account_id, who),
                    self._requirement_assignments(conn, lid, account_id),
                )
            tags = [{"leg_id": r["id"], "currency": requirement_currency(r), "label": r["label"]} for r in reqs]
            return tags, {doc_id: res["requirement_id"] for doc_id, res in resolved.items()}
        return [], {}

    def account_document_placement(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        document_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        """Resolve placement for visible documents on one account, optionally limited to one ID."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        params = [who, lid, account_id, who]
        document_filter = ""
        if document_id is not None:
            document_filter = "AND b.document_id = ?"
            params.append(document_id)
        with self._read_snapshot() as conn:
            subs = self._load_account_subaccounts(conn, lid, [account_id]).get(account_id, [])
            rows = conn.execute(
                f"""
                SELECT d.document_id, d.provenance_json, p.provenance_json AS parent_provenance_json
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                LEFT JOIN documents p ON p.document_id = d.parent_document_id
                                     AND p.ledger_id = d.ledger_id
                                     AND EXISTS (
                                         SELECT 1 FROM document_bindings pb
                                         WHERE pb.document_id = p.document_id
                                           AND pb.is_active = 1
                                           AND pb.ledger_id = d.ledger_id
                                           AND {self._binding_scope_sql('pb')}
                                     )
                WHERE b.ledger_id = ? AND b.account_id = ? AND {self._binding_scope_sql('b')}
                {document_filter}
                """,
                params,
            ).fetchall()
            explicit_by_doc: dict[str, list[str]] = {}
            if subs and rows:
                doc_ids = sorted({str(r["document_id"]) for r in rows})
                for i in range(0, len(doc_ids), _SQLITE_IN_CHUNK):
                    chunk = doc_ids[i : i + _SQLITE_IN_CHUNK]
                    placeholders = ", ".join("?" for _ in chunk)
                    for r in conn.execute(
                        f"""
                        SELECT document_id, subaccount_id
                        FROM document_subaccounts
                        WHERE ledger_id = ? AND account_id = ? AND document_id IN ({placeholders})
                        ORDER BY document_id ASC, subaccount_id ASC
                        """,
                        (lid, account_id, *chunk),
                    ):
                        explicit_by_doc.setdefault(str(r["document_id"]), []).append(str(r["subaccount_id"]))
            placements: dict[str, dict[str, Any]] = {}
            for r in rows:
                doc_id = str(r["document_id"])
                try:
                    prov = json.loads(r["provenance_json"] or "{}")
                except ValueError:
                    prov = {}
                try:
                    parent_prov = json.loads(r["parent_provenance_json"] or "{}")
                except ValueError:
                    parent_prov = {}
                facts = subaccount_facts(
                    prov if isinstance(prov, Mapping) else {},
                    parent_prov if isinstance(parent_prov, Mapping) else {},
                )
                placements[doc_id] = place_document(subs, facts, explicit_by_doc.get(doc_id))
        return subs, placements

    def backfill_placement(
        self,
        *,
        account_id: str | None = None,
        ledger_id: str = DEFAULT_LEDGER_ID,
        dry_run: bool = True,
        sample_limit: int = 10,
    ) -> dict[str, Any]:
        """Deterministically enrich provenance_json for unassigned docs on multi-subaccount accounts.

        Never inspects filenames. Uses two content/provenance signals:
          1. Unique declared sub-account IBAN found in indexed section text -> ``{"iban": matched}``.
          2. Whole-account feed/portfolio/tax/consolidated provenance -> ``{"scope": "account"}``.
        """
        lid = ledger_id.strip().lower()
        iban_re = re.compile(r"\b[A-Z]{2}\d{2}(?:\s*[A-Z0-9]{4}){2,7}(?:\s*[A-Z0-9]{1,4})?\b")
        whole_account_families = frozenset({"holdings", "tax", "trade_confirmation", "legal"})
        updates: list[tuple[str, str]] = []
        account_reports: list[dict[str, Any]] = []

        with self._read_snapshot() as conn:
            if account_id:
                acct_rows = conn.execute(
                    """
                    SELECT DISTINCT account_id
                    FROM account_subaccounts
                    WHERE ledger_id = ? AND account_id = ?
                    ORDER BY account_id ASC
                    """,
                    (lid, account_id),
                ).fetchall()
            else:
                acct_rows = conn.execute(
                    """
                    SELECT DISTINCT account_id
                    FROM account_subaccounts
                    WHERE ledger_id = ?
                    ORDER BY account_id ASC
                    """,
                    (lid,),
                ).fetchall()
            acct_ids = [str(r["account_id"]) for r in acct_rows]
            subs_by_acct = self._load_account_subaccounts(conn, lid, acct_ids)

            for acct_id in acct_ids:
                subs = subs_by_acct.get(acct_id, [])
                if not subs:
                    continue
                declared_ibans: set[str] = set()
                for sub in subs:
                    for ref in sub.get("refs") or ():
                        if isinstance(ref, Mapping) and str(ref.get("type") or "").strip().lower() == "iban":
                            val = re.sub(r"[\s\-/.]+", "", str(ref.get("value") or "")).upper()
                            if val:
                                declared_ibans.add(val)

                doc_rows = conn.execute(
                    """
                    SELECT DISTINCT d.document_id, d.channel, d.artifact_family,
                           d.provenance_json, p.provenance_json AS parent_provenance_json,
                           (d.reading_json != '') AS model_read
                    FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    LEFT JOIN documents p ON p.document_id = d.parent_document_id
                                         AND p.ledger_id = d.ledger_id
                    WHERE b.ledger_id = ? AND b.account_id = ?
                      AND NOT EXISTS (
                          SELECT 1 FROM document_trash t WHERE t.document_id = d.document_id
                      )
                    ORDER BY d.document_id ASC
                    """,
                    (lid, acct_id),
                ).fetchall()

                explicit_by_doc: dict[str, list[str]] = {}
                if doc_rows:
                    doc_ids = [str(r["document_id"]) for r in doc_rows]
                    for i in range(0, len(doc_ids), _SQLITE_IN_CHUNK):
                        chunk = doc_ids[i : i + _SQLITE_IN_CHUNK]
                        placeholders = ", ".join("?" for _ in chunk)
                        for er in conn.execute(
                            f"""
                            SELECT document_id, subaccount_id
                            FROM document_subaccounts
                            WHERE ledger_id = ? AND account_id = ? AND document_id IN ({placeholders})
                            ORDER BY document_id ASC, subaccount_id ASC
                            """,
                            (lid, acct_id, *chunk),
                        ):
                            explicit_by_doc.setdefault(str(er["document_id"]), []).append(str(er["subaccount_id"]))

                before_placed = 0
                before_unassigned = 0
                after_placed = 0
                after_unassigned = 0
                acct_updated = 0
                samples: list[dict[str, Any]] = []

                for r in doc_rows:
                    doc_id = str(r["document_id"])
                    try:
                        prov = json.loads(r["provenance_json"] or "{}")
                    except ValueError:
                        prov = {}
                    if not isinstance(prov, dict):
                        prov = {}
                    try:
                        parent_prov = json.loads(r["parent_provenance_json"] or "{}")
                    except ValueError:
                        parent_prov = {}
                    if not isinstance(parent_prov, dict):
                        parent_prov = {}

                    explicit = explicit_by_doc.get(doc_id)
                    before_place = place_document(subs, subaccount_facts(prov, parent_prov), explicit)
                    if before_place["scope"] != "none":
                        before_placed += 1
                        after_placed += 1
                        continue

                    before_unassigned += 1
                    patch: dict[str, Any] | None = None
                    signal = ""

                    # Signal (a): unique declared sub-account IBAN in indexed text. A model transcription
                    # never drives filing, so a model-read document's text is not a signal.
                    if declared_ibans and not r["model_read"]:
                        sec_rows = conn.execute(
                            "SELECT markdown FROM sections WHERE document_id = ? ORDER BY ordinal",
                            (doc_id,),
                        ).fetchall()
                        if sec_rows:
                            full_text = "\n".join(str(sr["markdown"] or "") for sr in sec_rows)
                            found_ibans = {
                                re.sub(r"\s+", "", m.group(0)).upper()
                                for m in iban_re.finditer(full_text)
                            } & declared_ibans
                            if len(found_ibans) == 1:
                                matched_iban = next(iter(found_ibans))
                                patch = {"iban": matched_iban}
                                signal = "unique_iban"

                    # Signal (b): whole-account feed/portfolio/tax/consolidated provenance.
                    if patch is None:
                        ch_low = str(r["channel"] or "").strip().lower()
                        fam_low = str(r["artifact_family"] or "").strip().lower()
                        kind_low = (
                            str(_prov_get(prov, "kind") or "").strip().lower()
                            or str(_prov_get(parent_prov, "kind") or "").strip().lower()
                        )
                        is_sftp_tx_csv = (
                            (ch_low == "sftp" or ch_low.endswith("_sftp"))
                            and fam_low == "transactions_csv"
                        )
                        is_premier_stmt = kind_low.startswith("statement-") and "premier" in kind_low
                        if (
                            ch_low == "synci"
                            or fam_low in whole_account_families
                            or is_sftp_tx_csv
                            or is_premier_stmt
                        ):
                            patch = {"scope": "account"}
                            signal = "whole_account"

                    if patch is None:
                        after_unassigned += 1
                        continue

                    new_prov = dict(prov)
                    new_prov.update(patch)
                    after_place = place_document(subs, subaccount_facts(new_prov, parent_prov), explicit)
                    updates.append((doc_id, json.dumps(new_prov, sort_keys=True)))
                    acct_updated += 1
                    if after_place["scope"] != "none":
                        after_placed += 1
                    else:
                        after_unassigned += 1
                    if len(samples) < sample_limit:
                        samples.append(
                            {
                                "document_id": doc_id,
                                "signal": signal,
                                "patch": patch,
                                "after_scope": after_place["scope"],
                                "after_subaccount_ids": after_place["subaccount_ids"],
                            }
                        )

                account_reports.append(
                    {
                        "account_id": acct_id,
                        "before": {"placed": before_placed, "unassigned": before_unassigned},
                        "after": {"placed": after_placed, "unassigned": after_unassigned},
                        "updated": acct_updated,
                        "samples": samples,
                    }
                )

        if not dry_run and updates:
            with self._tx() as conn:
                conn.executemany(
                    "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
                    [(prov_json, doc_id) for doc_id, prov_json in updates],
                )

        return {
            "dry_run": dry_run,
            "ledger_id": lid,
            "accounts_scanned": len(account_reports),
            "documents_updated": len(updates),
            "accounts": account_reports,
        }

    def suggest_account_requirements(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        as_of: date | None = None,
    ) -> dict[str, Any]:
        """Propose statement requirements for one account from the statements it holds (read-only)."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        today = as_of or date.today()
        subs, placements = self.account_document_placement(who, account_id, ledger_id=lid)
        currency_subs = [
            {
                "leg_id": s["subaccount_id"],
                "currency": s["currency"],
                "label": s["label"] or s["currency"] or s["subaccount_id"],
            }
            for s in subs
            if str(s.get("status") or "active").lower() == "active" and s.get("currency")
        ]
        with self._read_conn() as conn:
            exists = conn.execute(
                f"SELECT 1 FROM accounts a WHERE a.account_id = ? AND a.ledger_id = ? AND {self._acct_scope_sql('a')}",
                (account_id, lid, who),
            ).fetchone()
            if exists is None:
                raise KeyError(account_id)
            docs = self._requirement_doc_rows(conn, lid, account_id, who)
            sync_arts = [
                str(r["artifact_id"])
                for r in conn.execute(
                    "SELECT DISTINCT artifact_id FROM provider_sync_state WHERE ledger_id = ? AND account_id = ?",
                    (lid, account_id),
                )
            ]

        def _placed_sub(doc_id: str) -> str | None:
            p = placements.get(doc_id)
            if p and len(p["subaccount_ids"]) == 1:
                return p["subaccount_ids"][0]
            return None

        proposal = suggest_requirements(
            docs,
            today=today,
            statement_families=CLOSE_ELIGIBLE_ARTIFACT_FAMILIES,
            legs=currency_subs,
            placement_of=_placed_sub if currency_subs else None,
            sync_artifacts=sync_arts,
        )
        return {"account_id": account_id, "ledger_id": lid, **proposal}

    def apply_requirement_plan(
        self,
        account_id: str,
        plan: Any,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> list[dict[str, Any]]:
        """Set requirements from a plan (a suggestion or an edited copy) and assign its example documents.

        Each requirement may carry ``assign`` (document ids), ``history`` (display summary, stripped),
        and ``evidence`` / ``evidence_source`` (``derived`` items are stored without an explicit
        setting so round-tripping ``list_account_requirements`` does not pin derived modes).
        Returns the account's requirements as ``set_account_requirements`` does (ledger-only view,
        as of today).
        """
        raw = plan.get("requirements") if isinstance(plan, dict) else plan
        if not isinstance(raw, list):
            raise ValueError("plan must be a list of requirements or an object with 'requirements'")
        assigns: dict[str, list[str]] = {}
        stripped: list[Any] = []
        for item in raw:
            if isinstance(item, dict):
                item = dict(item)
                item.pop("history", None)
                if isinstance(item.get("evidence"), dict) and "evidence_source" not in item:
                    item.pop("evidence", None)
                docs = item.pop("assign", None) or []
                if not isinstance(docs, list):
                    raise ValueError("assign must be a list of document ids")
                assigns[str(item.get("id") or "").strip().lower()] = [str(d) for d in docs]
            stripped.append(item)
        clean = normalize_requirements(stripped)
        lid = ledger_id.strip().lower()
        # One transaction: a bad document id leaves the previous requirements and assignments untouched.
        with self._tx() as conn:
            self._write_requirements(conn, lid, account_id, clean)
            for req in clean:
                self._write_assignments(conn, lid, account_id, req["id"], assigns.get(req["id"]) or [])
        return self.list_account_requirements(ledger_id=lid).get(account_id, [])

    def list_portal_document_periods(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_ids: Iterable[str] = (),
    ) -> dict[str, list[dict[str, Any]]]:
        """Batch-fetch lightweight portal document period metadata grouped by account_id."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_ids = sorted({str(a).strip() for a in account_ids if str(a).strip()})
        if not clean_ids:
            return {}
        placeholders = ",".join("?" for _ in clean_ids)
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT b.account_id, d.filename, d.source_mime,
                       d.channel, d.artifact_family, b.accounting_role,
                       d.period_start, d.period_end, d.period_label,
                       COALESCE(
                           NULLIF(json_extract(d.provenance_json, '$.artifact_id'), ''),
                           NULLIF(json_extract(p.provenance_json, '$.artifact_id'), ''),
                           ''
                       ) AS artifact_id
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                LEFT JOIN documents p ON p.document_id = d.parent_document_id
                WHERE b.ledger_id = ? AND {self._binding_scope_sql("b")}
                  AND b.account_id IN ({placeholders})
                  AND LOWER(d.channel) != 'synci'
                  AND LOWER(d.artifact_family) != 'synci_capture'
                """,
                [lid, who, *clean_ids],
            ).fetchall()
        grouped: dict[str, list[dict[str, Any]]] = {aid: [] for aid in clean_ids}
        for r in rows:
            grouped.setdefault(str(r["account_id"]), []).append(dict(r))
        return grouped

    def list_documents(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
        provider: str | None = None,
        channel: str | None = None,
        artifact_family: str | None = None,
        exclude_family: str | None = None,
        period: str | None = None,
        covers: str | None = None,
        scope_filter: str | None = None,
        triage_only: bool = False,
        failed_ocr_only: bool = False,
        leg_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
        sort: str = "period",
        hide_archive_containers: bool = False,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> list[DocumentRecord]:
        """List bound documents, newest period first; ``sort="arrived"`` orders by when each was added.

        ``hide_archive_containers`` drops ZIPs whose unpacked files the caller can see in the same account,
        so browsing shows the files instead of the archive they came in.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            clauses = ["b.ledger_id = ?", self._binding_scope_sql("b")]
            params: list[Any] = [lid, who]
            if hide_archive_containers:
                clauses.append(f"NOT {self._visible_archive_container_sql()}")
                params.append(who)
            if leg_id is not None:
                if not account_id:
                    return []
                subs, placements = self.account_document_placement(who, account_id, ledger_id=lid)
                want = leg_id.strip().lower()
                unassigned = want in ("none", "shared")
                ids: list[str] | None = None
                if subs:
                    known_sub_ids = {s["subaccount_id"] for s in subs}
                    if unassigned:
                        ids = [doc_id for doc_id, p in placements.items() if p["scope"] == "none"]
                    elif want.startswith("kind:"):
                        want_kind = want[len("kind:") :].strip()
                        kind_sub_ids = {
                            s["subaccount_id"] for s in subs if str(s.get("kind") or "").strip().lower() == want_kind
                        }
                        if not want_kind or not kind_sub_ids:
                            return []
                        ids = [
                            doc_id
                            for doc_id, p in placements.items()
                            if p["scope"] == "account" or any(sid in kind_sub_ids for sid in p["subaccount_ids"])
                        ]
                    elif want not in known_sub_ids:
                        return []
                    else:
                        ids = [
                            doc_id
                            for doc_id, p in placements.items()
                            if want in p["subaccount_ids"] or p["scope"] == "account"
                        ]
                else:
                    tags, doc_tags = self.account_document_tags(who, account_id, ledger_id=lid)
                    if tags:
                        ids = [doc_id for doc_id, tag in doc_tags.items() if (tag or "") == ("" if unassigned else want)]
                    elif not unassigned:
                        return []
                if ids is not None:
                    if not ids:
                        return []
                    if len(ids) <= _SQLITE_IN_CHUNK:
                        clauses.append(f"d.document_id IN ({', '.join('?' for _ in ids)})")
                        params.extend(ids)
                    else:
                        chunk_clauses: list[str] = []
                        for i in range(0, len(ids), _SQLITE_IN_CHUNK):
                            chunk = ids[i : i + _SQLITE_IN_CHUNK]
                            chunk_clauses.append(f"d.document_id IN ({', '.join('?' for _ in chunk)})")
                            params.extend(chunk)
                        clauses.append(f"({' OR '.join(chunk_clauses)})")
            if scope_filter in ("ledger", "joint", "shared"):
                clauses.append("b.owner_scope = 'ledger'")
            elif scope_filter in ("private", "solo"):
                clauses.append("b.owner_scope = 'private'")
            if triage_only:
                clauses.append("b.account_id LIKE 'unmapped:%'")
            if failed_ocr_only:
                clauses.append(
                    "EXISTS (SELECT 1 FROM jobs j WHERE j.document_id = d.document_id AND j.kind = 'extract' AND j.status = 'failed')"
                )
            if account_id:
                clauses.append("b.account_id = ?")
                params.append(account_id)
            if provider:
                clauses.append("d.provider = ?")
                params.append(provider)
            if channel:
                ch_norm = channel.strip().lower()
                legacy_sf_push_sql = (
                    "(LOWER(d.channel) = 'push'"
                    " AND LOWER(COALESCE(json_extract(d.provenance_json, '$.tool'), '')) = 'statement-fetch'"
                    " AND LOWER(COALESCE(json_extract(d.provenance_json, '$.runner'), '')) NOT IN ('laptop', 'android')"
                    " AND LOWER(COALESCE(json_extract(d.provenance_json, '$.target_kind'), '')) != 'android')"
                )
                android_acct_sql = (
                    "EXISTS (SELECT 1 FROM accounts a"
                    " WHERE a.account_id = b.account_id AND a.ledger_id = b.ledger_id"
                    " AND (LOWER(COALESCE(a.secondary_channel, '')) = 'android' OR LOWER(COALESCE(a.channel, '')) = 'android'))"
                )
                if ch_norm == "feeds":
                    clauses.append("LOWER(d.channel) NOT IN ('upload', 'archive_import')")
                elif ch_norm == "portal":
                    clauses.append("LOWER(d.channel) != 'synci' AND LOWER(d.artifact_family) != 'synci_capture'")
                elif ch_norm == "android":
                    clauses.append(f"(LOWER(d.channel) = 'android' OR ({legacy_sf_push_sql} AND {android_acct_sql}))")
                elif ch_norm in ("vnc", "statement-fetch"):
                    clauses.append(
                        f"(LOWER(d.channel) IN ('vnc', 'statement-fetch') OR ({legacy_sf_push_sql} AND NOT {android_acct_sql}))"
                    )
                elif ch_norm == "push":
                    clauses.append(f"(LOWER(d.channel) = 'push' AND NOT {legacy_sf_push_sql})")
                else:
                    clauses.append("LOWER(d.channel) = ?")
                    params.append(ch_norm)
            if artifact_family:
                clauses.append("d.artifact_family = ?")
                params.append(artifact_family)
            if exclude_family:
                clauses.append("d.artifact_family != ?")
                params.append(exclude_family)
            if period:
                escaped = _escape_like(period) + "%"
                clauses.append("(d.period_label LIKE ? ESCAPE '\\' OR d.period_end LIKE ? ESCAPE '\\')")
                params.extend([escaped, escaped])
            if covers is not None:
                if not is_month_key(covers):
                    return []
                clauses.append(_COVERS_MONTH_SQL)
                params.extend([covers, covers, covers])
            safe_limit = max(1, min(int(limit), 1000))
            safe_offset = max(0, int(offset))
            params.extend([safe_limit, safe_offset])
            order_sql = (
                "d.captured_at DESC, d.document_id DESC"
                if sort == "arrived"
                else "(d.period_end IS NULL OR d.period_end = '') ASC, d.period_end DESC, d.captured_at DESC, d.document_id DESC"
            )
            rows = conn.execute(
                f"""
                SELECT d.* FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE {' AND '.join(clauses)}
                ORDER BY {order_sql}
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()
            return [self._row_to_doc(r) for r in rows]

    def get_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str | None = None,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> DocumentRecord | None:
        who = _normalize_person(person)
        clauses = ["d.document_id = ?", self._binding_scope_sql("b")]
        params: list[Any] = [document_id, who]
        lid: str | None = None
        if ledger_id is not None:
            lid = ledger_id.strip().lower()
            clauses.append("b.ledger_id = ?")
            params.append(lid)
        with self.read_snapshot() as conn:
            if lid is not None and (enforce_ledger_access or viewer_groups is not None or require_ledger_groups):
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            row = conn.execute(
                f"""
                SELECT d.* FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE {' AND '.join(clauses)}
                """,
                params,
            ).fetchone()
            return self._row_to_doc(row) if row is not None else None

    def get_document_sections(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str | None = None,
    ) -> list[SectionRecord]:
        doc = self.get_document(person, document_id, ledger_id=ledger_id)
        if doc is None:
            return []
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT document_id, locator, title, ordinal, markdown, ocr_used FROM sections WHERE document_id = ? ORDER BY ordinal",
                (document_id,),
            ).fetchall()
            return [
                SectionRecord(
                    document_id=r["document_id"],
                    locator=r["locator"],
                    title=r["title"],
                    ordinal=int(r["ordinal"]),
                    markdown=r["markdown"],
                    ocr_used=bool(r["ocr_used"]),
                )
                for r in rows
            ]

    def truncated_extraction_ids(
        self,
        person: str,
        document_ids: Iterable[str],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> set[str]:
        """Those of ``document_ids`` visible to ``person`` whose extraction hit a size cap."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        ids = sorted({d for d in document_ids if d})
        found: set[str] = set()
        with self._read_conn() as conn:
            for i in range(0, len(ids), _SQLITE_IN_CHUNK):
                chunk = ids[i : i + _SQLITE_IN_CHUNK]
                rows = conn.execute(
                    f"""
                    SELECT DISTINCT s.document_id FROM sections s
                    JOIN document_bindings b ON b.document_id = s.document_id AND b.is_active = 1
                    WHERE s.document_id IN ({', '.join('?' for _ in chunk)})
                      AND b.ledger_id = ? AND {self._binding_scope_sql("b")}
                      AND instr(s.markdown, ?) > 0
                    """,
                    [*chunk, lid, who, TRUNCATION_MARKER],
                ).fetchall()
                found.update(r["document_id"] for r in rows)
        return found

    def get_document_raw(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str | None = None,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> tuple[DocumentRecord, bytes] | None:
        """Authorize raw byte read strictly through the document's active binding (never by bare SHA)."""
        doc = self.get_document(
            person,
            document_id,
            ledger_id=ledger_id,
            viewer_groups=viewer_groups,
            require_ledger_groups=require_ledger_groups,
            enforce_ledger_access=enforce_ledger_access,
        )
        if doc is None:
            return None
        return doc, self.cas.get_bytes(doc.source_sha256)

    def get_previous_document(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str | None = None,
    ) -> DocumentRecord | None:
        """Earlier document of the same kind in the same account, for Redline vs Previous.

        A ZIP has no previous document and is never one. When either side was unpacked from a ZIP, an
        archive usually holds several files of one family, so they must also share a name once export
        timestamps and periods are removed (``document_kind_key``); no match means no redline.
        """
        doc = self.get_document(person, document_id, ledger_id=ledger_id)
        if doc is None or _is_zip_document(doc):
            return None
        who = _normalize_person(person)
        if doc.period_end:
            order_cond, order_sql, anchor = (
                "d.period_end IS NOT NULL AND d.period_end < ?",
                "d.period_end DESC, d.captured_at DESC",
                doc.period_end,
            )
        else:
            order_cond, order_sql, anchor = "d.captured_at < ?", "d.captured_at DESC", doc.captured_at
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.* FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND b.account_id = ? AND d.artifact_family = ? AND d.document_id != ?
                  AND {self._binding_scope_sql('b')}
                  AND NOT {_zip_document_sql('d')}
                  AND {order_cond}
                ORDER BY {order_sql}
                LIMIT 200
                """,
                (doc.ledger_id, doc.account_id, doc.artifact_family, doc.document_id, who, anchor),
            ).fetchall()
        own_key = document_kind_key(doc.filename)
        for row in rows:
            cand = self._row_to_doc(row)
            if not (doc.parent_document_id or cand.parent_document_id):
                return cand
            if document_kind_key(cand.filename) == own_key:
                return cand
        return None

    def search(
        self,
        person: str,
        query: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
        provider: str | None = None,
        artifact_family: str | None = None,
        exclude_synci: bool = False,
        covers: str | None = None,
        limit: int = 30,
        highlight_start: str = "[",
        highlight_end: str = "]",
        hide_archive_containers: bool = False,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> list[SearchHit]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        fts_expr = build_fts_query(query)
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn,
                    lid,
                    who,
                    viewer_groups,
                    require_ledger_groups=require_ledger_groups,
                    min_role="viewer",
                )
            if not fts_expr:
                return []
            # Both indexes share one filter list; __LOC__ is the matched section's locator column.
            clauses = ["b.ledger_id = ?", self._binding_scope_sql("b")]
            filter_params: list[Any] = [lid, who]
            if hide_archive_containers:
                clauses.append(f"NOT {self._visible_archive_container_sql()}")
                filter_params.append(who)
            if account_id:
                clauses.append("b.account_id = ?")
                filter_params.append(account_id)
            if provider:
                clauses.append("d.provider = ?")
                filter_params.append(provider)
            if artifact_family:
                clauses.append("d.artifact_family = ?")
                filter_params.append(artifact_family)
            if covers is not None:
                if not is_month_key(covers):
                    return []
                clauses.append(_COVERS_MONTH_SQL)
                filter_params.extend([covers, covers, covers])
            if exclude_synci:
                clauses.append("d.artifact_family != 'synci_capture'")
            else:
                clauses.append(
                    f"""(
                        d.artifact_family != 'synci_capture'
                        OR __LOC__ != 'accounts'
                        OR d.document_id = (
                            SELECT d2.document_id
                            FROM documents d2
                            JOIN document_bindings b2 ON b2.document_id = d2.document_id AND b2.is_active = 1
                            WHERE b2.ledger_id = b.ledger_id
                              AND b2.account_id = b.account_id
                              AND d2.artifact_family = 'synci_capture'
                              AND {self._binding_scope_sql('b2')}
                            ORDER BY (d2.period_end IS NULL OR d2.period_end = '') ASC,
                                     d2.period_end DESC, d2.captured_at DESC, d2.document_id DESC
                            LIMIT 1
                        )
                    )"""
                )
                filter_params.append(who)
            where = " AND ".join(clauses)
            original_where = where.replace("__LOC__", "fts_chunks.locator")
            english_where = where.replace("__LOC__", "s.locator")
            # 101 lets a 100-hit caller detect that more matches exist.
            safe_limit = max(1, min(int(limit), 101))
            params: list[Any] = [
                highlight_start,
                highlight_end,
                fts_expr,
                *filter_params,
                highlight_start,
                highlight_end,
                fts_expr,
                *filter_params,
                safe_limit,
            ]
            # The English index (machine translations of foreign sections) is searched with the same
            # query and filters; a section matching in both counts once with its best bm25. English
            # made for a different audience (the binding changed since) is not shown.
            rows = conn.execute(
                f"""
                WITH matched AS (
                    SELECT d.document_id, d.ledger_id, b.account_id, b.owner_scope, d.provider, d.artifact_family,
                           d.title, d.filename, d.period_label, fts_chunks.locator,
                           snippet(fts_chunks, 1, ?, ?, '...', 24) AS snippet,
                           bm25(fts_chunks) AS rank,
                           fts_chunks.rowid AS chunk_rowid,
                           0 AS src
                    FROM fts_chunks
                    JOIN documents d ON d.document_id = fts_chunks.document_id
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE fts_chunks MATCH ? AND {original_where}
                    UNION ALL
                    SELECT d.document_id, d.ledger_id, b.account_id, b.owner_scope, d.provider, d.artifact_family,
                           d.title, d.filename, d.period_label, s.locator,
                           snippet(fts_english, 0, ?, ?, '...', 24) AS snippet,
                           bm25(fts_english) AS rank,
                           fts_english.rowid AS chunk_rowid,
                           1 AS src
                    FROM fts_english
                    JOIN section_translations st ON st.section_id = fts_english.rowid AND st.status = 'translated'
                    JOIN sections s ON s.id = fts_english.rowid
                    JOIN documents d ON d.document_id = s.document_id
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE fts_english MATCH ? AND st.audience = {translation_audience_sql('b')}
                      AND {english_where}
                ),
                per_section AS (
                    SELECT *,
                           ROW_NUMBER() OVER (
                               PARTITION BY document_id, locator ORDER BY rank, src, chunk_rowid
                           ) AS loc_rn
                    FROM matched
                ),
                ranked AS (
                    SELECT document_id, ledger_id, account_id, owner_scope, provider, artifact_family,
                           title, filename, period_label, locator, snippet, rank, src,
                           ROW_NUMBER() OVER (PARTITION BY document_id ORDER BY rank, src, chunk_rowid) AS doc_rn
                    FROM per_section
                    WHERE loc_rn = 1
                )
                SELECT document_id, ledger_id, account_id, owner_scope, provider, artifact_family,
                       title, filename, period_label, locator, snippet, rank, src
                FROM ranked
                WHERE doc_rn = 1
                ORDER BY rank, document_id
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [
                SearchHit(
                    document_id=r["document_id"],
                    ledger_id=r["ledger_id"],
                    account_id=r["account_id"],
                    owner_scope=r["owner_scope"],
                    provider=r["provider"],
                    artifact_family=r["artifact_family"],
                    title=r["title"],
                    filename=r["filename"],
                    period_label=r["period_label"],
                    locator=r["locator"],
                    snippet=r["snippet"] or "",
                    rank=float(r["rank"]),
                    matched_in="english" if int(r["src"]) else "original",
                )
                for r in rows
            ]

    @staticmethod
    def _extract_event_account_ids(
        row_acct: str,
        parsed: dict[str, Any] | None,
        known_accounts: set[str] | dict[str, Any] = (),
    ) -> list[str]:
        refs: list[str] = []
        if row_acct:
            refs.append(row_acct)
        if not isinstance(parsed, dict):
            return refs
        if isinstance(parsed.get("account_id"), str) and parsed["account_id"].strip():
            refs.append(parsed["account_id"].strip())
        if isinstance(parsed.get("account_ids"), list):
            refs.extend(str(a).strip() for a in parsed["account_ids"] if isinstance(a, str) and a.strip())
        if isinstance(parsed.get("accounts"), list):
            refs.extend(str(a).strip() for a in parsed["accounts"] if isinstance(a, str) and a.strip())
        if isinstance(parsed.get("account_checks"), dict):
            refs.extend(str(a).strip() for a in parsed["account_checks"] if str(a).strip())
        if isinstance(parsed.get("other_accounts"), list):
            refs.extend(str(a).strip() for a in parsed["other_accounts"] if isinstance(a, str) and a.strip())
        for list_field in ("documents", "skipped", "errors"):
            items = parsed.get(list_field)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("account_id"):
                        refs.append(str(item["account_id"]).strip())
        def _walk(val: Any) -> None:
            if isinstance(val, dict):
                for k, v in val.items():
                    ks = str(k).strip()
                    if ks in known_accounts or ks.lower().startswith("unmapped:"):
                        refs.append(ks)
                    if k == "account_id" and isinstance(v, str) and v.strip():
                        refs.append(v.strip())
                    elif k == "account_ids" and isinstance(v, list):
                        refs.extend(str(a).strip() for a in v if isinstance(a, str) and a.strip())
                    else:
                        _walk(v)
            elif isinstance(val, list):
                for item in val:
                    _walk(item)

        for field in ("coverage", "artifacts"):
            if field in parsed:
                _walk(parsed[field])
        return refs

    def _reconcile_narrowed_capture_events(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        account_id: str,
        target_scope: str,
        owner_person: str = "",
    ) -> None:
        clean_lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_aid = (account_id or "").strip()
        if not clean_aid:
            return
        owner_p = (owner_person or "").strip().lower()
        effective_owner = owner_p
        if target_scope == "private" and not effective_owner:
            arow = conn.execute(
                "SELECT owner_person, created_by FROM accounts WHERE ledger_id = ? AND account_id = ?",
                (clean_lid, clean_aid),
            ).fetchone()
            if arow is not None:
                cand = str(arow["owner_person"] or arow["created_by"] or "").strip().lower()
                if cand and cand != "system" and not cand.startswith("collector:"):
                    effective_owner = cand

        rows = conn.execute(
            """
            SELECT id, owner_scope, actor, account_id, details_json
            FROM capture_events
            WHERE owner_scope IN ('ledger', 'private')
              AND (account_id = ? OR instr(COALESCE(details_json, ''), ?) > 0)
            """,
            (clean_aid, clean_aid),
        ).fetchall()
        known = {clean_aid}
        for r in rows:
            row_acct = str(r["account_id"] or "").strip()
            parsed: dict[str, Any] | None = None
            raw_details = r["details_json"]
            if raw_details:
                try:
                    loaded = json.loads(raw_details)
                    if isinstance(loaded, dict):
                        parsed = loaded
                except ValueError:
                    parsed = None
            if clean_aid not in self._extract_event_account_ids(row_acct, parsed, known):
                continue
            if target_scope == "restricted":
                conn.execute("UPDATE capture_events SET owner_scope = 'restricted' WHERE id = ?", (int(r["id"]),))
                continue
            ev_scope = str(r["owner_scope"] or "").strip().lower()
            ev_actor = str(r["actor"] or "").strip().lower()
            if owner_p:
                if ev_actor == owner_p or (
                    ev_scope == "ledger" and (ev_actor == "system" or ev_actor.startswith("collector:"))
                ):
                    conn.execute(
                        "UPDATE capture_events SET owner_scope = 'private', actor = ? WHERE id = ?",
                        (owner_p, int(r["id"])),
                    )
                else:
                    conn.execute("UPDATE capture_events SET owner_scope = 'restricted' WHERE id = ?", (int(r["id"]),))
            else:
                if effective_owner and ev_actor == effective_owner:
                    conn.execute(
                        "UPDATE capture_events SET owner_scope = 'private', actor = ? WHERE id = ?",
                        (effective_owner, int(r["id"])),
                    )
                else:
                    conn.execute("UPDATE capture_events SET owner_scope = 'restricted' WHERE id = ?", (int(r["id"]),))

    def list_capture_events(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        provider: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> list[CaptureEventRecord]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_acct = (account_id or "").strip() or None
        effective_limit = max(1, min(int(limit), 200))
        clauses = [
            "ledger_id = ?",
            "(owner_scope = 'ledger' OR (owner_scope = 'private' AND actor = ?))",
        ]
        params: list[Any] = [lid, who]
        if provider:
            clauses.append("provider = ?")
            params.append(provider)
        if clean_acct:
            clauses.append(
                "(account_id = ? OR ("
                "json_valid(details_json) AND json_type(details_json, '$.accounts') = 'array' "
                "AND EXISTS (SELECT 1 FROM json_each(details_json, '$.accounts') WHERE value = ?)"
                "))"
            )
            params.extend([clean_acct, clean_acct])
        with self._read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                lrow = self._get_ledger_row(conn, lid)
                group_set = (
                    {g.strip() for g in viewer_groups if g and g.strip()} if viewer_groups is not None else None
                )
                self._evaluate_ledger_access_conn(
                    conn,
                    lrow,
                    who,
                    group_set,
                    require_groups=require_ledger_groups,
                    min_role="viewer",
                )
            acct_meta: dict[str, tuple[str, str, str]] = {}
            for arow in conn.execute(
                "SELECT account_id, ledger_id, owner_scope, owner_person, created_by FROM accounts"
            ).fetchall():
                acct_meta[str(arow["account_id"])] = (
                    str(arow["ledger_id"] or DEFAULT_LEDGER_ID).strip().lower(),
                    str(arow["owner_scope"] or "").strip().lower(),
                    str(arow["owner_person"] or arow["created_by"] or "").strip().lower(),
                )

            def _is_account_visible(aid: str) -> bool:
                clean = str(aid or "").strip()
                if not clean:
                    return True
                meta = acct_meta.get(clean)
                if meta is not None:
                    a_ledger, a_scope, a_owner = meta
                    if a_ledger != lid:
                        return False
                    if a_scope == "restricted":
                        return False
                    if a_scope != "ledger" and a_owner != who:
                        return False
                if clean.lower().startswith("unmapped:"):
                    if clean.lower().endswith(f":{who}"):
                        return True
                    return bool(meta is not None and meta[1] == "ledger" and meta[2] == who)
                return True

            def _value_has_forbidden(val: Any) -> bool:
                if isinstance(val, dict):
                    for k, v in val.items():
                        ks = str(k).strip()
                        if (ks in acct_meta or ks.lower().startswith("unmapped:")) and not _is_account_visible(ks):
                            return True
                        if k == "account_id" and isinstance(v, str) and v.strip() and not _is_account_visible(v):
                            return True
                        if k == "account_ids" and isinstance(v, list):
                            if any(isinstance(a, str) and a.strip() and not _is_account_visible(a) for a in v):
                                return True
                        elif _value_has_forbidden(v):
                            return True
                elif isinstance(val, list):
                    return any(_value_has_forbidden(item) for item in val)
                return False

            if clean_acct and not _is_account_visible(clean_acct):
                return []

            synci_routes_by_conn: dict[str, dict[str, tuple[bool, str, str]]] = {}
            for sr in conn.execute(
                "SELECT connection_id, stream_key, active, owner_scope, account_id FROM ledger_synci_routes WHERE ledger_id = ?",
                (lid,),
            ).fetchall():
                c_id = str(sr["connection_id"] or "").strip().lower()
                sk = str(sr["stream_key"] or "").strip().lower()
                if c_id and sk:
                    synci_routes_by_conn.setdefault(c_id, {})[sk] = (
                        bool(sr["active"]),
                        str(sr["owner_scope"] or "").strip().lower(),
                        str(sr["account_id"] or "").strip(),
                    )
            synci_slug_cids_by_conn: dict[str, dict[str, set[str]]] = {}
            for cp_r in conn.execute(
                "SELECT source_name, checkpoint_json FROM source_checkpoints WHERE ledger_id = ? AND source_name LIKE 'synci-conn:%'",
                (lid,),
            ).fetchall():
                c_id = str(cp_r["source_name"] or "")[len("synci-conn:"):].strip().lower()
                if not c_id:
                    continue
                try:
                    live_cp = json.loads(cp_r["checkpoint_json"] or "{}")
                except ValueError:
                    continue
                if not isinstance(live_cp, dict):
                    continue
                slug_map = synci_slug_cids_by_conn.setdefault(c_id, {})
                live_cs = live_cp.get("conn_slugs")
                if isinstance(live_cs, dict):
                    for k_cid, k_slug in live_cs.items():
                        kc_l = str(k_cid or "").strip().lower()
                        ks_l = str(k_slug or "").strip().lower()
                        if kc_l and ks_l:
                            slug_map.setdefault(ks_l, set()).add(kc_l)
                live_hist = live_cp.get("slug_history")
                if isinstance(live_hist, dict):
                    for h_slug, h_cids in live_hist.items():
                        hs_l = str(h_slug or "").strip().lower()
                        if hs_l and isinstance(h_cids, list):
                            for hc in h_cids:
                                hc_l = str(hc or "").strip().lower()
                                if hc_l:
                                    slug_map.setdefault(hs_l, set()).add(hc_l)

            def _synci_finding_allowed_for_conn(conn_id: str, f_slug: str, f_cid: str) -> bool:
                conn_routes = synci_routes_by_conn.get(conn_id, {})
                candidates = {c for c in (f_slug, f_cid) if c}
                matched_keys = [k for k in candidates if k in conn_routes]
                if len(matched_keys) != 1:
                    return False
                matched_key = matched_keys[0]
                r_active, r_scope, r_aid = conn_routes[matched_key]
                if (not r_active) or r_scope != "ledger" or (r_aid and not _is_account_visible(r_aid)):
                    return False
                # Match _is_synci_route_active_conn identity history check when matched via legacy slug.
                if matched_key != f_cid:
                    known_cids = synci_slug_cids_by_conn.get(conn_id, {}).get(matched_key, set())
                    if f_cid:
                        if known_cids - {f_cid}:
                            return False
                    elif len(known_cids) > 1:
                        return False
                return True

            cur = conn.execute(
                f"SELECT * FROM capture_events WHERE {' AND '.join(clauses)} ORDER BY created_at DESC, id DESC",
                params,
            )
            _SHARED_SCRUB_KEYS = (
                "diagnostics",
                "error",
                "reason",
                "account_id",
                "account_ids",
                "ingested",
                "deduplicated",
                "findings",
            )
            out: list[CaptureEventRecord] = []
            for r in cur:
                if len(out) >= effective_limit:
                    break
                doc_count = int(r["document_count"])
                details_json = r["details_json"]
                reason = r["reason"]
                row_acct = str(r["account_id"] or "").strip()
                row_scope = str(r["owner_scope"] or "").strip().lower()
                row_status = str(r["status"] or "").strip().lower()
                row_actor = str(r["actor"] or "").strip().lower()
                try:
                    parsed = json.loads(details_json or "{}")
                except ValueError:
                    parsed = None
                out_account_id = r["account_id"]
                if row_scope == "ledger":
                    # Redact legacy persisted unmapped alerts, moved_out audit events,
                    # inactive/private Synci connection errors, and raw sync errors on read.
                    ev_kind = str(parsed.get("kind") or "").strip().lower() if isinstance(parsed, dict) else ""
                    if row_status == "unmapped_warning" or ev_kind == "synci_unmapped_stream":
                        generic_unmapped = (
                            "New Synci bank is not mapped yet — open Synci Open Banking → Map Banks to map or ignore it."
                        )
                        reason = generic_unmapped
                        if isinstance(parsed, dict):
                            for k in (
                                "stream_key",
                                "capture_id",
                                "filename",
                                "connection_id",
                                "connection_slug",
                                "synci_connection_id",
                            ):
                                parsed.pop(k, None)
                            if "reason" in parsed:
                                parsed["reason"] = generic_unmapped
                            details_json = json.dumps(parsed, sort_keys=True)
                        if str(out_account_id or "").strip().lower().startswith("unmapped:synci:"):
                            out_account_id = str(r["provider"] or "synci")
                    elif row_status == "moved_out":
                        if isinstance(parsed, dict) and "target_ledger_id" in parsed:
                            parsed.pop("target_ledger_id", None)
                            details_json = json.dumps(parsed, sort_keys=True)
                        if isinstance(reason, str) and " to workspace " in reason:
                            reason = re.sub(r" to workspace \S+$", " to another workspace", reason)
                    if ev_kind.startswith("synci_") and ev_kind != "synci_unmapped_stream" and isinstance(parsed, dict):
                        if not bool(parsed.get("token_error")) and row_actor != who:
                            f_slug = str(parsed.get("connection_slug") or parsed.get("stream_key") or "").strip().lower()
                            f_cid = str(parsed.get("connection_id") or "").strip().lower()
                            row_prov = str(r["provider"] or "").strip().lower()
                            origin_cid = ""
                            for cand in (row_actor, row_acct.lower(), row_prov):
                                if cand.startswith("collector:synci-conn:"):
                                    origin_cid = cand[len("collector:synci-conn:"):].strip().lower()
                                    break
                                if cand.startswith("synci-conn:"):
                                    origin_cid = cand[len("synci-conn:"):].strip().lower()
                                    break
                            if re.fullmatch(r"token-\d+", f_slug):
                                continue
                            candidates = {c for c in (f_slug, f_cid) if c}
                            if origin_cid:
                                if not _synci_finding_allowed_for_conn(origin_cid, f_slug, f_cid):
                                    continue
                            elif not row_actor.startswith("collector:"):
                                # Legacy/non-collector self-service findings without a connection ID:
                                # require an active ledger-scoped visible route whose checkpoint identity
                                # history agrees with f_cid, and never allow an inactive/private/ambiguous
                                # match on any connection to leak through.
                                matched_cids = [
                                    c_id
                                    for c_id, routes_map in synci_routes_by_conn.items()
                                    if any(k in routes_map for k in candidates)
                                ]
                                if not matched_cids or any(
                                    not _synci_finding_allowed_for_conn(c_id, f_slug, f_cid)
                                    for c_id in matched_cids
                                ):
                                    continue
                    if isinstance(parsed, dict):
                        p_drop = False
                        for drop_dk in ("source_root", "checkpoint", "prior_checkpoint"):
                            if drop_dk in parsed:
                                parsed.pop(drop_dk, None)
                                p_drop = True
                        if p_drop:
                            details_json = json.dumps(parsed, sort_keys=True)
                    if (
                        row_status in ("error", "partial", "failed")
                        and row_status != "unmapped_warning"
                        and ev_kind != "synci_unmapped_stream"
                        # A statement download names its own step ("Timed out waiting for ..."); only
                        # bank-feed errors can carry another member's connection.
                        and str(r["channel"] or "").strip().lower() not in STATEMENT_RUNNER_CHANNELS
                        and (
                            str(r["channel"] or "").strip().lower() in ("synci", "feed")
                            or row_acct.startswith("synci-conn:")
                            or ev_kind.startswith("synci_")
                            or (isinstance(parsed, dict) and "run_id" in parsed)
                        )
                    ):
                        if isinstance(parsed, dict):
                            p_changed = False
                            if isinstance(parsed.get("error"), str) and parsed["error"].strip():
                                safe_e = _sanitize_shared_sync_error(parsed["error"])
                                if safe_e != parsed["error"]:
                                    parsed["error"] = safe_e
                                    p_changed = True
                            if isinstance(parsed.get("errors"), list):
                                safe_list = [
                                    _sanitize_shared_sync_error(str(e))
                                    for e in parsed["errors"]
                                    if str(e or "").strip()
                                ]
                                if safe_list != parsed["errors"]:
                                    parsed["errors"] = safe_list
                                    p_changed = True
                            elif isinstance(parsed.get("errors"), str) and parsed["errors"].strip():
                                safe_es = _sanitize_shared_sync_error(parsed["errors"])
                                if safe_es != parsed["errors"]:
                                    parsed["errors"] = safe_es
                                    p_changed = True
                            if isinstance(parsed.get("reason"), str) and parsed["reason"].strip():
                                safe_pr = _sanitize_shared_event_reason(parsed["reason"])
                                if safe_pr != parsed["reason"]:
                                    parsed["reason"] = safe_pr
                                    p_changed = True
                            if p_changed:
                                details_json = json.dumps(parsed, sort_keys=True)
                        if isinstance(reason, str) and reason.strip():
                            reason = _sanitize_shared_event_reason(reason)
                referenced_accounts = self._extract_event_account_ids(
                    row_acct, parsed if isinstance(parsed, dict) else None, acct_meta
                )
                has_forbidden_account = any(not _is_account_visible(aid) for aid in referenced_accounts)
                if isinstance(parsed, dict) and any(k in parsed for k in _ACCOUNT_CHECK_KEYS):
                    # Per-account check results are read only through latest_account_checks; the accounts
                    # they name still count above, so a hidden one scrubs the rest of the event.
                    for k in _ACCOUNT_CHECK_KEYS:
                        parsed.pop(k, None)
                    details_json = json.dumps(parsed, sort_keys=True)
                if clean_acct:
                    orig_accounts = (
                        parsed.get("accounts")
                        if isinstance(parsed, dict) and isinstance(parsed.get("accounts"), list)
                        else []
                    )
                    is_multi_account = (row_acct != clean_acct) or any(a != clean_acct for a in orig_accounts)
                    scrub_shared = is_multi_account or has_forbidden_account
                    if scrub_shared:
                        reason = ""
                    if isinstance(parsed, dict):
                        modified = False
                        if isinstance(parsed.get("documents"), list):
                            orig_docs = parsed["documents"]
                            trimmed_docs = [
                                d
                                for d in orig_docs
                                if isinstance(d, dict) and d.get("account_id") == clean_acct
                            ]
                            parsed["documents"] = trimmed_docs
                            if len(trimmed_docs) != len(orig_docs) or scrub_shared:
                                doc_count = len(trimmed_docs)
                            modified = True
                        elif has_forbidden_account:
                            doc_count = 0
                        if isinstance(parsed.get("accounts"), list):
                            parsed["accounts"] = [a for a in parsed["accounts"] if a == clean_acct]
                            modified = True
                        if "skipped" in parsed:
                            if isinstance(parsed.get("skipped"), list):
                                if scrub_shared:
                                    parsed["skipped"] = [
                                        s
                                        for s in parsed["skipped"]
                                        if isinstance(s, dict) and s.get("account_id") == clean_acct
                                    ]
                                else:
                                    parsed["skipped"] = [
                                        s
                                        for s in parsed["skipped"]
                                        if not isinstance(s, dict)
                                        or not s.get("account_id")
                                        or s.get("account_id") == clean_acct
                                    ]
                                modified = True
                            elif scrub_shared:
                                parsed.pop("skipped", None)
                                modified = True
                        if scrub_shared:
                            if "coverage" in parsed:
                                cov = parsed["coverage"]
                                if isinstance(cov, dict):
                                    parsed["coverage"] = {
                                        k: v for k, v in cov.items() if k == clean_acct and not _value_has_forbidden(v)
                                    }
                                elif isinstance(cov, list):
                                    parsed["coverage"] = [
                                        c
                                        for c in cov
                                        if isinstance(c, dict)
                                        and c.get("account_id") == clean_acct
                                        and not _value_has_forbidden(c)
                                    ]
                                else:
                                    parsed.pop("coverage", None)
                                modified = True
                            if "artifacts" in parsed:
                                arts = parsed["artifacts"]
                                if isinstance(arts, dict):
                                    parsed["artifacts"] = {
                                        k: v for k, v in arts.items() if k == clean_acct and not _value_has_forbidden(v)
                                    }
                                elif isinstance(arts, list):
                                    parsed["artifacts"] = [
                                        a
                                        for a in arts
                                        if isinstance(a, dict)
                                        and a.get("account_id") == clean_acct
                                        and not _value_has_forbidden(a)
                                    ]
                                else:
                                    parsed.pop("artifacts", None)
                                modified = True
                            if "errors" in parsed:
                                errs = parsed["errors"]
                                if isinstance(errs, list):
                                    parsed["errors"] = [
                                        e for e in errs if isinstance(e, dict) and e.get("account_id") == clean_acct
                                    ]
                                else:
                                    parsed.pop("errors", None)
                                modified = True
                            for k in _SHARED_SCRUB_KEYS:
                                if k in parsed:
                                    parsed.pop(k, None)
                                    modified = True
                        if modified:
                            details_json = json.dumps(parsed, sort_keys=True)
                    elif has_forbidden_account:
                        doc_count = 0
                    if has_forbidden_account and (
                        clean_acct.lower().startswith("unmapped:") or clean_acct not in acct_meta
                    ):
                        rem_accounts = (
                            parsed.get("accounts")
                            if isinstance(parsed, dict) and isinstance(parsed.get("accounts"), list)
                            else []
                        )
                        rem_docs = (
                            parsed.get("documents")
                            if isinstance(parsed, dict) and isinstance(parsed.get("documents"), list)
                            else []
                        )
                        if not rem_accounts and not rem_docs:
                            continue
                    if is_multi_account:
                        out_account_id = clean_acct
                elif has_forbidden_account:
                    reason = ""
                    if isinstance(parsed, dict):
                        if isinstance(parsed.get("documents"), list):
                            trimmed_docs = [
                                d
                                for d in parsed["documents"]
                                if isinstance(d, dict)
                                and str(d.get("account_id") or "").strip()
                                and _is_account_visible(str(d.get("account_id") or ""))
                            ]
                            parsed["documents"] = trimmed_docs
                            doc_count = len(trimmed_docs)
                        else:
                            doc_count = 0
                        if isinstance(parsed.get("accounts"), list):
                            parsed["accounts"] = [
                                a for a in parsed["accounts"] if isinstance(a, str) and a.strip() and _is_account_visible(a)
                            ]
                        if "skipped" in parsed:
                            if isinstance(parsed.get("skipped"), list):
                                parsed["skipped"] = [
                                    s
                                    for s in parsed["skipped"]
                                    if isinstance(s, dict)
                                    and str(s.get("account_id") or "").strip()
                                    and _is_account_visible(str(s.get("account_id") or ""))
                                ]
                            else:
                                parsed.pop("skipped", None)
                        parsed.pop("coverage", None)
                        parsed.pop("artifacts", None)
                        if "errors" in parsed:
                            errs = parsed["errors"]
                            if isinstance(errs, list):
                                parsed["errors"] = [
                                    e
                                    for e in errs
                                    if isinstance(e, dict)
                                    and str(e.get("account_id") or "").strip()
                                    and _is_account_visible(str(e.get("account_id") or ""))
                                ]
                            else:
                                parsed.pop("errors", None)
                        for k in _SHARED_SCRUB_KEYS:
                            parsed.pop(k, None)
                        details_json = json.dumps(parsed, sort_keys=True)
                    else:
                        doc_count = 0

                    row_acct_visible = _is_account_visible(row_acct)
                    rem_accounts = (
                        parsed.get("accounts")
                        if isinstance(parsed, dict) and isinstance(parsed.get("accounts"), list)
                        else []
                    )
                    rem_docs = (
                        parsed.get("documents")
                        if isinstance(parsed, dict) and isinstance(parsed.get("documents"), list)
                        else []
                    )
                    row_is_known_visible = (
                        bool(row_acct)
                        and not row_acct.lower().startswith("unmapped:")
                        and row_acct in acct_meta
                        and row_acct_visible
                    )
                    if not row_is_known_visible and not rem_accounts and not rem_docs:
                        continue
                    if not row_acct_visible:
                        if len(rem_accounts) == 1:
                            out_account_id = rem_accounts[0]
                        else:
                            doc_accts = list(
                                dict.fromkeys(
                                    str(d.get("account_id") or "")
                                    for d in rem_docs
                                    if isinstance(d, dict) and d.get("account_id")
                                )
                            )
                            from accounts_library.catalog import quarantine_account_id

                            out_account_id = (
                                doc_accts[0]
                                if len(doc_accts) == 1
                                else quarantine_account_id(
                                    str(r["provider"]),
                                    who,
                                    ledger_id=str(r["ledger_id"] or DEFAULT_LEDGER_ID),
                                )
                            )
                out.append(
                    CaptureEventRecord(
                        id=int(r["id"]),
                        ledger_id=r["ledger_id"],
                        account_id=out_account_id,
                        provider=r["provider"],
                        channel=r["channel"],
                        actor=r["actor"],
                        owner_scope=r["owner_scope"],
                        status=r["status"],
                        reason=reason,
                        period_label=r["period_label"],
                        document_count=doc_count,
                        details_json=details_json,
                        created_at=r["created_at"],
                    )
                )
            return out

    @staticmethod
    def _binding_allows_consumer(
        row: sqlite3.Row, consumer: str, workspace_account_ids: Collection[str] = ()
    ) -> bool:
        """Whether ``consumer`` may read the bound document.

        ``household-workspaces`` is decided by the account alone (`_workspace_accounts_conn`); every
        other consumer must be named on the binding.
        """
        if row["owner_scope"] not in CONSUMER_READABLE_SCOPES:
            return False
        if row["accounting_role"] not in ("bind", "archive"):
            return False
        if workspace_access.is_workspaces_consumer(consumer):
            return str(row["account_id"]) in workspace_account_ids
        try:
            allowed = json.loads(row["allowed_consumers_json"] or "[]")
        except ValueError:
            return False
        return _consumer_listed(allowed, consumer)

    @staticmethod
    def _workspace_accounts_conn(conn: sqlite3.Connection, lid: str, consumer: str) -> set[str]:
        """Accounts ``household-workspaces`` may read; empty for every other consumer."""
        if not workspace_access.is_workspaces_consumer(consumer):
            return set()
        return workspace_access.visible_account_ids(conn, lid)

    def resolve_alias(
        self,
        legacy_vault_path: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str = DEFAULT_CONSUMER,
    ) -> str | None:
        """Resolve a legacy vault path ONLY if its bound document explicitly permits `consumer` in `ledger_id`.

        `private` and `restricted` bindings are NEVER resolved for internal consumers.
        """
        lid = ledger_id.strip().lower()
        with self._read_snapshot() as conn:
            if not self._ledger_allows_consumer(conn, lid, consumer):
                return None
            row = conn.execute(
                """
                SELECT pa.source_sha256, b.account_id, b.owner_scope, b.accounting_role, b.allowed_consumers_json
                FROM path_aliases pa
                JOIN document_bindings b ON b.document_id = pa.document_id
                  AND (b.is_active = 1 OR b.superseded_by IS NOT NULL)
                JOIN documents d ON d.document_id = b.document_id
                WHERE pa.ledger_id = ? AND pa.legacy_vault_path = ? AND b.ledger_id = ?
                  AND d.owner_scope = 'ledger'
                  AND d.ledger_id = b.ledger_id
                  AND d.accounting_role IN ('bind', 'archive')
                  AND LOWER(d.channel) != 'archive_import'
                  AND (
                      b.is_active = 1
                      OR NOT EXISTS (
                          SELECT 1 FROM document_bindings b_rev
                          WHERE b_rev.document_id = b.document_id
                            AND b_rev.is_active = 0
                            AND b_rev.superseded_by IS NULL
                            AND (b_rev.updated_at > b.updated_at OR (b_rev.updated_at = b.updated_at AND b_rev.rowid > b.rowid))
                            AND b_rev.binding_id != b.binding_id
                      )
                  )
                ORDER BY b.is_active DESC, b.updated_at DESC
                LIMIT 1
                """,
                (lid, legacy_vault_path, lid),
            ).fetchone()
            if row is None or not self._binding_allows_consumer(
                row, consumer, self._workspace_accounts_conn(conn, lid, consumer)
            ):
                return None
            return str(row["source_sha256"])

    def list_bindings_internal(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str = DEFAULT_CONSUMER,
        since: str | None = None,
        account_id: str | None = None,
        exclude_channels: Iterable[str] | None = None,
        include_superseded: bool = False,
        limit: int = 500,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List active (and optionally superseded), consumer-allowed bindings for downstream HTTP pull.

        Fail-closed invariants:
        - Honors ledger-declared `consumers` for any ledger (returns empty list if
          the ledger does not exist or does not declare `consumer`).
        - Requires `owner_scope = 'ledger'` and `accounting_role IN ('bind', 'archive')`
          on both the binding and the document, and excludes `unmapped:` accounts
          case-insensitively.
        - When `include_superseded=True`, also returns `is_active = 0 AND superseded_by IS NOT NULL`
          bindings unless the document was later revoked. Every listed inactive item is a
          superseded one; `superseded_by` may be null when the successor is not in the
          consumer-visible document set V for this request.
        - Every value derived from another document (parent provenance, `requirement_id`,
          `superseded_by`) uses that other document only when it is in the consumer-visible
          document set V for this ledger and request mode.
        - Every account-derived value (`subaccount_ids`, `requirement_id`) is populated only
          for accounts granted to `consumer` (`list_consumer_account_ids`); for ungranted
          accounts `subaccount_ids` is `[]` and `requirement_id` is `None`.
        - `requirement_id` is always `None` for superseded bindings (`is_active = 0`), because
          statement requirements describe current coverage.
        - Optionally excludes channels named in `exclude_channels`.
        - Enforces exact `consumer` membership in `allowed_consumers_json`.
        """
        lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_consumer = (consumer or "").strip().lower()
        if not lid or not clean_consumer:
            return []
        safe_limit = max(1, min(int(limit), 1000))
        safe_offset = max(0, int(offset))
        excluded = tuple(
            sorted({c.strip().lower() for c in (exclude_channels or ()) if c and c.strip()})
        )
        if include_superseded:
            active_clause = (
                "(b.is_active = 1 OR (b.is_active = 0 AND b.superseded_by IS NOT NULL "
                "AND NOT EXISTS ("
                "SELECT 1 FROM document_bindings b_rev "
                "WHERE b_rev.document_id = b.document_id "
                "AND b_rev.is_active = 0 "
                "AND b_rev.superseded_by IS NULL "
                "AND (b_rev.updated_at > b.updated_at OR (b_rev.updated_at = b.updated_at AND b_rev.rowid > b.rowid)) "
                "AND b_rev.binding_id != b.binding_id"
                ")))"
            )
        else:
            active_clause = "b.is_active = 1"
        base_clauses = [
            active_clause,
            "b.ledger_id = ?",
            "b.owner_scope = 'ledger'",
            "b.accounting_role IN ('bind', 'archive')",
            "LOWER(b.account_id) NOT LIKE 'unmapped:%'",
            "d.owner_scope = 'ledger'",
            "d.ledger_id = b.ledger_id",
            "d.accounting_role IN ('bind', 'archive')",
            "LOWER(d.channel) != 'archive_import'",
        ]
        clauses = list(base_clauses)
        params: list[Any] = [lid]
        if excluded:
            placeholders = ",".join("?" for _ in excluded)
            clauses.append(f"LOWER(d.channel) NOT IN ({placeholders})")
            params.extend(excluded)
        if since and since.strip():
            clauses.append("b.updated_at >= ?")
            params.append(since.strip())
        if account_id and account_id.strip():
            clauses.append("b.account_id = ?")
            params.append(account_id.strip())
        with self._read_snapshot() as conn:
            if not self._ledger_allows_consumer(conn, lid, clean_consumer):
                return []
            rows = conn.execute(
                f"""
                SELECT b.binding_id, b.document_id, b.ledger_id, b.account_id,
                       b.source_sha256, b.owner_scope, b.accounting_role,
                       b.allowed_consumers_json, b.is_active, b.superseded_by, b.updated_at,
                       d.parent_document_id,
                       d.provider, d.channel, d.artifact_family, d.filename, d.title,
                       d.period_start, d.period_end, d.period_label,
                       d.source_mime, d.source_bytes, d.captured_at,
                       d.provenance_json, p.provenance_json AS parent_provenance_json
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                LEFT JOIN documents p ON p.document_id = d.parent_document_id
                                     AND p.ledger_id = d.ledger_id
                                     AND p.owner_scope = 'ledger'
                WHERE {' AND '.join(clauses)}
                ORDER BY b.updated_at ASC, d.document_id ASC, b.binding_id ASC
                """,
                params,
            ).fetchall()
            ws_accounts = self._workspace_accounts_conn(conn, lid, clean_consumer)
            allowed_rows = [r for r in rows if self._binding_allows_consumer(r, clean_consumer, ws_accounts)]
            if len(clauses) == len(base_clauses):
                visible_doc_ids = {str(r["document_id"]) for r in allowed_rows}
            else:
                vis_rows = conn.execute(
                    f"""
                    SELECT b.document_id, b.account_id, b.owner_scope, b.accounting_role, b.allowed_consumers_json
                    FROM document_bindings b
                    JOIN documents d ON d.document_id = b.document_id
                    WHERE {' AND '.join(base_clauses)}
                    """,
                    (lid,),
                ).fetchall()
                visible_doc_ids = {
                    str(r["document_id"])
                    for r in vis_rows
                    if self._binding_allows_consumer(r, clean_consumer, ws_accounts)
                }
            page_rows = allowed_rows[safe_offset : safe_offset + safe_limit]
            granted_account_ids = self._list_consumer_account_ids_conn(conn, lid, clean_consumer)
            page_granted_accounts = {str(r["account_id"]) for r in page_rows} & granted_account_ids
            requirement_of = self._requirement_ids_for_accounts_conn(
                conn,
                lid,
                page_granted_accounts,
                visible_doc_ids=visible_doc_ids,
            )
            facts_by_doc: dict[str, dict[str, str | None]] = {}
            sub_facts_by_doc: dict[str, dict[str, str]] = {}
            docs_by_acct: dict[str, list[dict[str, Any]]] = {}
            seen_acct_doc: set[tuple[str, str]] = set()
            for r in page_rows:
                doc_id = str(r["document_id"])
                acct_id = str(r["account_id"])
                if doc_id not in facts_by_doc:
                    try:
                        prov = json.loads(r["provenance_json"] or "{}")
                    except ValueError:
                        prov = {}
                    if not isinstance(prov, dict):
                        prov = {}
                    parent_id = str(r["parent_document_id"]) if r["parent_document_id"] is not None else None
                    if parent_id is not None and parent_id in visible_doc_ids:
                        try:
                            parent_prov = json.loads(r["parent_provenance_json"] or "{}")
                        except ValueError:
                            parent_prov = {}
                        if not isinstance(parent_prov, dict):
                            parent_prov = {}
                    else:
                        parent_prov = {}
                    raw_facts = document_facts(prov, parent_prov)
                    doc_type_val = (
                        str(_prov_get(prov, "doc_type") or "").strip().lower()
                        or str(_prov_get(parent_prov, "doc_type") or "").strip().lower()
                    )
                    sub_facts_by_doc[doc_id] = subaccount_facts(prov, parent_prov)
                    facts_by_doc[doc_id] = {
                        "artifact": raw_facts["artifact"] or None,
                        "kind": raw_facts["kind"] or None,
                        "doc_type": doc_type_val or None,
                        "currency": raw_facts["currency"] or None,
                    }
                if acct_id in granted_account_ids and (acct_id, doc_id) not in seen_acct_doc:
                    seen_acct_doc.add((acct_id, doc_id))
                    docs_by_acct.setdefault(acct_id, []).append(
                        {"document_id": doc_id, "facts": sub_facts_by_doc[doc_id]}
                    )
            subaccounts_by_acct_doc: dict[tuple[str, str], list[str]] = {}
            for acct_id, acct_docs in docs_by_acct.items():
                for doc_id, sub_ids in self._document_subaccount_ids_conn(conn, lid, acct_id, acct_docs).items():
                    subaccounts_by_acct_doc[(acct_id, doc_id)] = sub_ids
        matched: list[dict[str, Any]] = []
        for r in page_rows:
            doc_id = str(r["document_id"])
            acct_id = str(r["account_id"])
            is_active = bool(r["is_active"])
            raw_sup = str(r["superseded_by"]) if r["superseded_by"] is not None else None
            sup_by = raw_sup if (raw_sup is not None and raw_sup in visible_doc_ids) else None
            matched.append(
                {
                    "binding_id": str(r["binding_id"]),
                    "document_id": doc_id,
                    "ledger_id": str(r["ledger_id"]),
                    "account_id": acct_id,
                    "requirement_id": (
                        requirement_of.get(doc_id) if (is_active and acct_id in granted_account_ids) else None
                    ),
                    "provider": str(r["provider"]),
                    "channel": str(r["channel"]),
                    "artifact_family": str(r["artifact_family"]),
                    "accounting_role": str(r["accounting_role"]),
                    "filename": str(r["filename"]),
                    "title": str(r["title"]),
                    "period_start": r["period_start"],
                    "period_end": r["period_end"],
                    "period_label": str(r["period_label"] or ""),
                    "sha256": str(r["source_sha256"]),
                    "source_mime": str(r["source_mime"]),
                    "source_bytes": int(r["source_bytes"]),
                    "captured_at": str(r["captured_at"]),
                    "updated_at": str(r["updated_at"]),
                    "is_active": is_active,
                    "superseded_by": sup_by,
                    "facts": facts_by_doc[doc_id],
                    "subaccount_ids": subaccounts_by_acct_doc.get((acct_id, doc_id), []),
                }
            )
        return matched

    @staticmethod
    def _ledger_allows_consumer(conn: sqlite3.Connection, lid: str, clean_consumer: str) -> bool:
        if workspace_access.is_workspaces_consumer(clean_consumer):
            return workspace_access.ledger_connected(conn, lid)
        ledger_row = conn.execute(
            "SELECT consumers_json FROM ledgers WHERE ledger_id = ?",
            (lid,),
        ).fetchone()
        if ledger_row is None:
            return False
        try:
            ledger_consumers = json.loads(ledger_row["consumers_json"] or "[]")
        except ValueError:
            return False
        return _consumer_listed(ledger_consumers, clean_consumer)

    @staticmethod
    def _account_allows_consumer(raw_consumers_json: Any, clean_consumer: str) -> bool:
        try:
            acct_consumers = json.loads(raw_consumers_json or "[]")
        except ValueError:
            return False
        return _consumer_listed(acct_consumers, clean_consumer)

    def _requirement_ids_for_accounts(
        self,
        lid: str,
        account_ids: set[str],
        *,
        visible_doc_ids: set[str] | None = None,
    ) -> dict[str, str | None]:
        """Requirement each ledger-scope document counts for, for accounts that declare requirements."""
        if not account_ids:
            return {}
        with self._read_snapshot() as conn:
            return self._requirement_ids_for_accounts_conn(
                conn, lid, account_ids, visible_doc_ids=visible_doc_ids
            )

    def _requirement_ids_for_accounts_conn(
        self,
        conn: sqlite3.Connection,
        lid: str,
        account_ids: set[str],
        *,
        visible_doc_ids: set[str] | None = None,
    ) -> dict[str, str | None]:
        if not account_ids:
            return {}
        reqs_by_acct = {
            a: r
            for a, r in self._list_account_requirements_conn(
                conn, lid, ledger_scope_only=True, visible_doc_ids=visible_doc_ids
            ).items()
            if a in account_ids
        }
        out: dict[str, str | None] = {}
        if not reqs_by_acct:
            return out
        for account_id, reqs in reqs_by_acct.items():
            assignments = self._requirement_assignments(conn, lid, account_id)
            if visible_doc_ids is not None:
                assignments = {doc_id: req_id for doc_id, req_id in assignments.items() if doc_id in visible_doc_ids}
            resolved = resolve_documents(
                reqs,
                self._requirement_doc_rows(
                    conn,
                    lid,
                    account_id,
                    LEDGER_ONLY_VIEWER,
                    visible_doc_ids=visible_doc_ids,
                ),
                assignments,
            )
            out.update({doc_id: res["requirement_id"] for doc_id, res in resolved.items()})
        return out

    def _list_consumer_account_ids_conn(
        self,
        conn: sqlite3.Connection,
        lid: str,
        clean_consumer: str,
    ) -> set[str]:
        if not lid or not clean_consumer:
            return set()
        if workspace_access.is_workspaces_consumer(clean_consumer):
            return workspace_access.visible_account_ids(conn, lid)
        if not self._ledger_allows_consumer(conn, lid, clean_consumer):
            return set()
        rows = conn.execute(
            """
            SELECT account_id, consumers_json
            FROM accounts
            WHERE ledger_id = ?
              AND owner_scope = 'ledger'
              AND LOWER(account_id) NOT LIKE 'unmapped:%'
            """,
            (lid,),
        ).fetchall()
        out: set[str] = set()
        for r in rows:
            account_id = str(r["account_id"] or "")
            if not account_id or account_id.lower().startswith("unmapped:"):
                continue
            if self._account_allows_consumer(r["consumers_json"], clean_consumer):
                out.add(account_id)
        return out

    def list_consumer_account_ids(self, *, ledger_id: str = DEFAULT_LEDGER_ID, consumer: str = DEFAULT_CONSUMER) -> set[str]:
        """Accounts an internal consumer may read coverage for.

        Fail-closed: the ledger must declare ``consumer``, and each account must be ledger-scope,
        mapped, and list ``consumer`` itself.
        """
        lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_consumer = (consumer or "").strip().lower()
        if not lid or not clean_consumer:
            return set()
        with self._read_snapshot() as conn:
            return self._list_consumer_account_ids_conn(conn, lid, clean_consumer)

    def list_accounts_internal(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str = DEFAULT_CONSUMER,
    ) -> list[dict[str, Any]]:
        """List consumer-granted accounts and their sub-accounts (never including refs)."""
        lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_consumer = (consumer or "").strip().lower()
        if not lid or not clean_consumer:
            return []
        with self._read_snapshot() as conn:
            if not self._ledger_allows_consumer(conn, lid, clean_consumer):
                return []
            rows = conn.execute(
                """
                SELECT account_id, display_name, institution, account_class, currency, status
                FROM accounts
                WHERE ledger_id = ?
                  AND owner_scope = 'ledger'
                  AND LOWER(account_id) NOT LIKE 'unmapped:%'
                ORDER BY account_id ASC
                """,
                (lid,),
            ).fetchall()
            granted_ids = self._list_consumer_account_ids_conn(conn, lid, clean_consumer)
            allowed_rows = [r for r in rows if str(r["account_id"] or "") in granted_ids]
            if not allowed_rows:
                return []
            allowed_ids = [str(r["account_id"]) for r in allowed_rows]
            subs_by_acct = self._load_account_subaccounts(conn, lid, allowed_ids)
        return [
            {
                "account_id": str(r["account_id"]),
                "display_name": str(r["display_name"] or ""),
                "institution": str(r["institution"] or ""),
                "account_class": str(r["account_class"] or ""),
                "currency": str(r["currency"] or ""),
                "status": str(r["status"] or "active"),
                "subaccounts": [
                    {
                        "subaccount_id": s["subaccount_id"],
                        "label": s["label"],
                        "kind": s["kind"],
                        "currency": s["currency"],
                        "status": s["status"],
                    }
                    for s in subs_by_acct.get(str(r["account_id"]), [])
                ],
            }
            for r in allowed_rows
        ]

    def _is_internal_consumer_allowed_conn(
        self,
        conn: sqlite3.Connection,
        digest: str,
        *,
        ledger_id: str,
        consumer: str,
    ) -> bool:
        lid = ledger_id.strip().lower()
        clean_consumer = (consumer or "").strip().lower()
        if not lid or not clean_consumer:
            return False
        if not self._ledger_allows_consumer(conn, lid, clean_consumer):
            return False
        rows = conn.execute(
            """
            SELECT b.account_id, b.owner_scope, b.accounting_role, b.allowed_consumers_json
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id
            WHERE b.source_sha256 = ? AND (b.is_active = 1 OR b.superseded_by IS NOT NULL) AND b.ledger_id = ?
              AND b.owner_scope = 'ledger'
              AND b.accounting_role IN ('bind', 'archive')
              AND d.owner_scope = 'ledger'
              AND d.ledger_id = b.ledger_id
              AND d.accounting_role IN ('bind', 'archive')
              AND LOWER(d.channel) != 'archive_import'
              AND (
                  b.is_active = 1
                  OR NOT EXISTS (
                      SELECT 1 FROM document_bindings b_rev
                      WHERE b_rev.document_id = b.document_id
                        AND b_rev.is_active = 0
                        AND b_rev.superseded_by IS NULL
                        AND (b_rev.updated_at > b.updated_at OR (b_rev.updated_at = b.updated_at AND b_rev.rowid > b.rowid))
                        AND b_rev.binding_id != b.binding_id
                  )
              )
            """,
            (digest, lid),
        ).fetchall()
        ws_accounts = self._workspace_accounts_conn(conn, lid, clean_consumer)
        return any(self._binding_allows_consumer(r, clean_consumer, ws_accounts) for r in rows)

    @contextmanager
    def _guard_consumer_pins_conn(
        self,
        conn: sqlite3.Connection,
        *,
        sha256s: Iterable[str] | None = None,
        ledger_ids: Iterable[str] | None = None,
        action: str,
        force_reason: str | None = None,
        actor: str = "system",
        allow_force: bool = True,
        now: str | None = None,
    ) -> Iterator[None]:
        """Post-condition consumer-pin guard inside an active write transaction.

        A pin is violated only if its consumer could read the hash in the pin's
        ledger before the mutation and cannot after. Without a non-empty
        `force_reason` (or when `allow_force=False`), raises `PinnedDocumentError`
        listing only the violated pins so the enclosing transaction rolls back.
        When forced, records one `consumer_pin_overrides` row per violated pin.
        """
        candidate_pins: list[dict[str, str]] = []
        seen_keys: set[tuple[str, str, str, str]] = set()
        if sha256s is not None:
            clean_shas = sorted({s.strip().lower() for s in sha256s if s and s.strip()})
            for i in range(0, len(clean_shas), _SQLITE_IN_CHUNK):
                chunk = clean_shas[i : i + _SQLITE_IN_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT ledger_id, consumer, source_sha256, pin_ref
                    FROM consumer_pins
                    WHERE source_sha256 IN ({placeholders})
                    ORDER BY ledger_id ASC, consumer ASC, pin_ref ASC, source_sha256 ASC
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    key = (str(r["ledger_id"]), str(r["consumer"]), str(r["pin_ref"]), str(r["source_sha256"]))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        candidate_pins.append(
                            {
                                "ledger_id": key[0],
                                "consumer": key[1],
                                "pin_ref": key[2],
                                "sha256": key[3],
                            }
                        )
        if ledger_ids is not None:
            clean_lids = sorted({lid.strip().lower() for lid in ledger_ids if lid and lid.strip()})
            for i in range(0, len(clean_lids), _SQLITE_IN_CHUNK):
                chunk = clean_lids[i : i + _SQLITE_IN_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT ledger_id, consumer, source_sha256, pin_ref
                    FROM consumer_pins
                    WHERE ledger_id IN ({placeholders})
                    ORDER BY ledger_id ASC, consumer ASC, pin_ref ASC, source_sha256 ASC
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    key = (str(r["ledger_id"]), str(r["consumer"]), str(r["pin_ref"]), str(r["source_sha256"]))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        candidate_pins.append(
                            {
                                "ledger_id": key[0],
                                "consumer": key[1],
                                "pin_ref": key[2],
                                "sha256": key[3],
                            }
                        )
        candidate_pins.sort(key=lambda p: (p["ledger_id"], p["consumer"], p["pin_ref"], p["sha256"]))

        before_cache: dict[tuple[str, str, str], bool] = {}
        readable_before: list[dict[str, str]] = []
        for pin in candidate_pins:
            ck = (pin["ledger_id"], pin["consumer"], pin["sha256"])
            allowed = before_cache.get(ck)
            if allowed is None:
                allowed = self._is_internal_consumer_allowed_conn(
                    conn, pin["sha256"], ledger_id=pin["ledger_id"], consumer=pin["consumer"]
                )
                before_cache[ck] = allowed
            if allowed:
                readable_before.append(pin)

        yield

        if not readable_before:
            return

        after_cache: dict[tuple[str, str, str], bool] = {}
        violated: list[dict[str, str]] = []
        for pin in readable_before:
            ck = (pin["ledger_id"], pin["consumer"], pin["sha256"])
            allowed = after_cache.get(ck)
            if allowed is None:
                allowed = self._is_internal_consumer_allowed_conn(
                    conn, pin["sha256"], ledger_id=pin["ledger_id"], consumer=pin["consumer"]
                )
                after_cache[ck] = allowed
            if not allowed:
                violated.append(pin)

        if violated:
            clean_reason = (force_reason or "").strip() if allow_force else ""
            if not clean_reason:
                raise PinnedDocumentError(violated)
            self._record_pin_overrides_conn(
                conn,
                violated,
                action=action,
                actor=(actor or "").strip() or "system",
                reason=clean_reason,
                now=now or utc_now_iso(),
            )

    @staticmethod
    def _pins_for_sha256_conn(conn: sqlite3.Connection, digest: str) -> list[dict[str, str]]:
        rows = conn.execute(
            """
            SELECT consumer, pin_ref, ledger_id
            FROM consumer_pins
            WHERE source_sha256 = ?
            ORDER BY ledger_id ASC, consumer ASC, pin_ref ASC
            """,
            (digest,),
        ).fetchall()
        return [
            {
                "consumer": str(r["consumer"]),
                "pin_ref": str(r["pin_ref"]),
                "ledger_id": str(r["ledger_id"]),
            }
            for r in rows
        ]

    @staticmethod
    def _record_pin_overrides_conn(
        conn: sqlite3.Connection,
        pins: Iterable[Mapping[str, str]],
        *,
        action: str,
        actor: str,
        reason: str,
        now: str,
    ) -> None:
        for pin in pins:
            conn.execute(
                """
                INSERT INTO consumer_pin_overrides (
                    ledger_id, consumer, source_sha256, pin_ref, action, actor, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pin["ledger_id"],
                    normalize_consumer_name(pin["consumer"]),
                    pin["sha256"],
                    pin["pin_ref"],
                    action,
                    actor,
                    reason,
                    now,
                ),
            )

    def pins_for_sha256(self, sha256: str) -> list[dict[str, str]]:
        """Return all active consumer pins referencing `sha256`."""
        digest = validate_sha256(sha256)
        with self._read_conn() as conn:
            return self._pins_for_sha256_conn(conn, digest)

    def pin_documents(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str,
        pin_ref: str,
        sha256s: Iterable[str],
    ) -> dict[str, Any]:
        """Pin readable SHA-256 digests for `consumer` under `pin_ref` in `ledger_id`. Idempotent."""
        lid = ledger_id.strip().lower()
        clean_consumer = normalize_consumer_name(consumer)
        clean_ref = normalize_pin_ref(pin_ref)
        digests = normalize_sha256_list(sha256s)
        now = utc_now_iso()
        pinned: list[str] = []
        rejected: list[dict[str, str]] = []
        with self._tx() as conn:
            for digest in digests:
                if not self._is_internal_consumer_allowed_conn(
                    conn, digest, ledger_id=lid, consumer=clean_consumer
                ):
                    rejected.append({"sha256": digest, "reason": "not_readable"})
                    continue
                conn.execute(
                    """
                    INSERT OR IGNORE INTO consumer_pins (
                        ledger_id, consumer, source_sha256, pin_ref, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (lid, clean_consumer, digest, clean_ref, now),
                )
                pinned.append(digest)
        return {"pinned": pinned, "rejected": rejected}

    def unpin_documents(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str,
        pin_ref: str,
        sha256s: Iterable[str] | None = None,
    ) -> int:
        """Remove pins for `consumer` under `pin_ref` in `ledger_id` (all hashes if `sha256s is None`)."""
        lid = ledger_id.strip().lower()
        clean_consumer = normalize_consumer_name(consumer)
        clean_ref = normalize_pin_ref(pin_ref)
        with self._tx() as conn:
            if sha256s is None:
                cur = conn.execute(
                    """
                    DELETE FROM consumer_pins
                    WHERE ledger_id = ? AND consumer = ? AND pin_ref = ?
                    """,
                    (lid, clean_consumer, clean_ref),
                )
                return int(cur.rowcount)
            digests = normalize_sha256_list(sha256s)
            if not digests:
                return 0
            removed = 0
            for i in range(0, len(digests), _SQLITE_IN_CHUNK):
                chunk = digests[i : i + _SQLITE_IN_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                cur = conn.execute(
                    f"""
                    DELETE FROM consumer_pins
                    WHERE ledger_id = ? AND consumer = ? AND pin_ref = ?
                      AND source_sha256 IN ({placeholders})
                    """,
                    (lid, clean_consumer, clean_ref, *chunk),
                )
                removed += int(cur.rowcount)
            return removed

    def list_pins(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str,
        pin_ref: str | None = None,
    ) -> list[dict[str, Any]]:
        """List pins for `consumer` in `ledger_id`, with live availability and any recorded overrides."""
        lid = ledger_id.strip().lower()
        clean_consumer = normalize_consumer_name(consumer)
        clean_ref = normalize_pin_ref(pin_ref) if pin_ref is not None else None
        with self._read_snapshot() as conn:
            pin_sql = """
                SELECT source_sha256, pin_ref, created_at
                FROM consumer_pins
                WHERE ledger_id = ? AND consumer = ?
            """
            pin_params: list[Any] = [lid, clean_consumer]
            if clean_ref is not None:
                pin_sql += " AND pin_ref = ?"
                pin_params.append(clean_ref)
            pin_sql += " ORDER BY created_at ASC, pin_ref ASC, source_sha256 ASC"
            pin_rows = conn.execute(pin_sql, pin_params).fetchall()

            ov_sql = """
                SELECT source_sha256, pin_ref, action, actor, reason, created_at
                FROM consumer_pin_overrides
                WHERE ledger_id = ? AND consumer = ?
            """
            ov_params: list[Any] = [lid, clean_consumer]
            if clean_ref is not None:
                ov_sql += " AND pin_ref = ?"
                ov_params.append(clean_ref)
            ov_sql += " ORDER BY created_at ASC, id ASC"
            ov_rows = conn.execute(ov_sql, ov_params).fetchall()

            overrides_by_key: dict[tuple[str, str], list[dict[str, str]]] = {}
            for ov in ov_rows:
                key = (str(ov["source_sha256"]), str(ov["pin_ref"]))
                overrides_by_key.setdefault(key, []).append(
                    {
                        "action": str(ov["action"]),
                        "actor": str(ov["actor"]),
                        "reason": str(ov["reason"]),
                        "created_at": str(ov["created_at"]),
                    }
                )

            out: list[dict[str, Any]] = []
            for row in pin_rows:
                sha = str(row["source_sha256"])
                ref = str(row["pin_ref"])
                out.append(
                    {
                        "sha256": sha,
                        "pin_ref": ref,
                        "created_at": str(row["created_at"]),
                        "available": self._is_internal_consumer_allowed_conn(
                            conn, sha, ledger_id=lid, consumer=clean_consumer
                        ),
                        "overrides": overrides_by_key.get((sha, ref), []),
                    }
                )
            return out

    def list_all_pins(
        self,
        *,
        ledger_id: str | None = None,
        consumer: str | None = None,
        pin_ref: str | None = None,
    ) -> list[dict[str, Any]]:
        """Admin/CLI listing of pins across ledgers/consumers with optional filters."""
        clean_lid = ledger_id.strip().lower() if isinstance(ledger_id, str) and ledger_id.strip() else None
        clean_consumer = normalize_consumer_name(consumer) if consumer is not None else None
        clean_ref = normalize_pin_ref(pin_ref) if pin_ref is not None else None
        with self._read_snapshot() as conn:
            clauses: list[str] = []
            params: list[Any] = []
            if clean_lid is not None:
                clauses.append("ledger_id = ?")
                params.append(clean_lid)
            if clean_consumer is not None:
                clauses.append("consumer = ?")
                params.append(clean_consumer)
            if clean_ref is not None:
                clauses.append("pin_ref = ?")
                params.append(clean_ref)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            pin_rows = conn.execute(
                f"""
                SELECT ledger_id, consumer, source_sha256, pin_ref, created_at
                FROM consumer_pins
                {where}
                ORDER BY ledger_id ASC, consumer ASC, pin_ref ASC, source_sha256 ASC
                """,
                params,
            ).fetchall()
            ov_rows = conn.execute(
                f"""
                SELECT ledger_id, consumer, source_sha256, pin_ref, action, actor, reason, created_at
                FROM consumer_pin_overrides
                {where}
                ORDER BY created_at ASC, id ASC
                """,
                params,
            ).fetchall()
            overrides_by_key: dict[tuple[str, str, str, str], list[dict[str, str]]] = {}
            for ov in ov_rows:
                key = (
                    str(ov["ledger_id"]),
                    str(ov["consumer"]),
                    str(ov["source_sha256"]),
                    str(ov["pin_ref"]),
                )
                overrides_by_key.setdefault(key, []).append(
                    {
                        "action": str(ov["action"]),
                        "actor": str(ov["actor"]),
                        "reason": str(ov["reason"]),
                        "created_at": str(ov["created_at"]),
                    }
                )
            out: list[dict[str, Any]] = []
            for row in pin_rows:
                lid = str(row["ledger_id"])
                cons = str(row["consumer"])
                sha = str(row["source_sha256"])
                ref = str(row["pin_ref"])
                out.append(
                    {
                        "ledger_id": lid,
                        "consumer": cons,
                        "sha256": sha,
                        "pin_ref": ref,
                        "created_at": str(row["created_at"]),
                        "available": self._is_internal_consumer_allowed_conn(
                            conn, sha, ledger_id=lid, consumer=cons
                        ),
                        "overrides": overrides_by_key.get((lid, cons, sha, ref), []),
                    }
                )
            return out

    def is_internal_consumer_allowed(
        self,
        sha256: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str = DEFAULT_CONSUMER,
    ) -> bool:
        """Return True only if an active or superseded binding in `ledger_id` explicitly allows `consumer` for `sha256`.

        `private`, `restricted`, and revoked bindings are NEVER allowed.
        """
        digest = validate_sha256(sha256)
        lid = ledger_id.strip().lower()
        with self._read_snapshot() as conn:
            return self._is_internal_consumer_allowed_conn(
                conn, digest, ledger_id=lid, consumer=consumer
            )

    def get_bytes_by_sha256_internal(
        self,
        sha256: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        consumer: str = DEFAULT_CONSUMER,
    ) -> bytes:
        """Internal trusted consumer read, strictly bound to an approved active binding in `ledger_id`."""
        digest = validate_sha256(sha256)
        if not self.is_internal_consumer_allowed(digest, ledger_id=ledger_id, consumer=consumer):
            raise FileNotFoundError(f"Object not authorized for internal consumer {consumer!r} in ledger {ledger_id!r}: {digest}")
        return self.cas.get_bytes(digest)

    def stats(self, person: str, *, ledger_id: str = DEFAULT_LEDGER_ID) -> dict[str, Any]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            row = conn.execute(
                f"""
                SELECT COALESCE(SUM(CASE WHEN {self._visible_archive_container_sql()} THEN 0 ELSE 1 END), 0) AS cnt,
                       COALESCE(SUM(d.source_bytes), 0) AS total_bytes
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND {self._binding_scope_sql('b')}
                """,
                (who, lid, who),
            ).fetchone()
            pending_jobs = conn.execute(
                f"""
                SELECT COUNT(*) FROM jobs j
                JOIN documents d ON d.document_id = j.document_id
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE j.kind = 'extract' AND j.status IN ('pending', 'running')
                  AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                """,
                (lid, who),
            ).fetchone()[0]
            failed_jobs = conn.execute(
                f"""
                SELECT COUNT(*) FROM jobs j
                JOIN documents d ON d.document_id = j.document_id
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE j.kind = 'extract' AND j.status = 'failed'
                  AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                """,
                (lid, who),
            ).fetchone()[0]
            acct_count = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM accounts a WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')}",
                    (lid, who),
                ).fetchone()[0]
            )
            return {
                "ledger_id": lid,
                "accounts": acct_count,
                "documents": int(row["cnt"]),
                "pending_extractions": int(pending_jobs),
                "failed_extractions": int(failed_jobs),
                "scoped_bytes": int(row["total_bytes"]),
            }

    def list_account_facets(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> tuple[set[str], set[str]]:
        """Return distinct ``(channels, account_classes)`` for accounts visible to ``person`` in ``ledger_id``."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        channels: set[str] = set()
        classes: set[str] = set()
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT DISTINCT channel, secondary_channel, account_class
                FROM accounts a
                WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')}
                """,
                (lid, who),
            ).fetchall()
        for row in rows:
            ch = str(row["channel"] or "").strip().lower()
            if ch:
                channels.add(ch)
            sec_ch = str(row["secondary_channel"] or "").strip().lower()
            if sec_ch:
                channels.add(sec_ch)
            cls_slug = str(row["account_class"] or "").strip().lower()
            if cls_slug:
                classes.add(cls_slug)
        return channels, classes

    @staticmethod
    def _ledger_member_info(
        conn: sqlite3.Connection,
        ledger_id: str,
        person: str,
    ) -> tuple[bool, str | None, int]:
        """Return ``(has_explicit_members, person_role_or_none, member_count)``."""
        count_row = conn.execute(
            "SELECT COUNT(*) AS n FROM ledger_members WHERE ledger_id = ?",
            (ledger_id,),
        ).fetchone()
        member_count = int(count_row["n"]) if count_row is not None else 0
        if member_count == 0:
            return False, None, 0
        role_row = conn.execute(
            "SELECT role FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
            (ledger_id, person),
        ).fetchone()
        return True, (str(role_row["role"]) if role_row is not None else None), member_count

    @staticmethod
    def _is_user_suspended_conn(conn: sqlite3.Connection, person: str) -> bool:
        row = conn.execute("SELECT status FROM users WHERE person_id = ?", (person,)).fetchone()
        return row is not None and str(row["status"] or "active").lower() != "active"

    def _evaluate_ledger_access_conn(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        person: str,
        group_set: set[str] | None,
        *,
        require_groups: bool = True,
        min_role: str = "viewer",
        allow_inactive: bool = False,
    ) -> dict[str, Any]:
        lid = str(row["ledger_id"])
        clean_min_role = (min_role or "viewer").strip().lower()
        if clean_min_role not in LEDGER_ROLE_RANK:
            raise ValueError(f"Invalid min_role: {min_role!r}")
        if self._is_user_suspended_conn(conn, person):
            raise PermissionError(f"User {person!r} is suspended.")
        is_active = str(row["status"] or "").strip().lower() == "active"
        if clean_min_role != "viewer" and not is_active and not allow_inactive:
            raise PermissionError(f"Ledger {lid!r} is not active.")
        allowed_scopes = set(json.loads(row["allowed_scopes_json"]))
        if not (allowed_scopes & ACCOUNT_OWNER_SCOPES):
            raise PermissionError(f"Ledger {lid!r} does not permit human-readable scopes.")
        required_group = str(row["required_group"] or "").strip()
        is_acl_sentinel = required_group == ACL_REQUIRED_GROUP_SENTINEL
        has_members, member_role, member_count = self._ledger_member_info(conn, lid, person)

        if is_acl_sentinel or has_members:
            if member_role is None:
                raise PermissionError(f"Ledger {lid!r} is not accessible to {person!r}.")
            if LEDGER_ROLE_RANK.get(member_role, 0) < LEDGER_ROLE_RANK[clean_min_role]:
                raise PermissionError(f"Ledger {lid!r} requires role {clean_min_role!r}.")
            # Optional Pocket ID group ceiling still applies on top of explicit membership.
            if not is_acl_sentinel and required_group:
                enforce_group = require_groups or (lid != DEFAULT_LEDGER_ID) or (group_set is not None)
                if enforce_group and (group_set is None or required_group not in group_set):
                    raise PermissionError(f"Ledger {lid!r} requires group {required_group!r}.")
            effective_role = member_role
        else:
            enforce_group = require_groups or (lid != DEFAULT_LEDGER_ID) or (group_set is not None)
            if enforce_group and required_group:
                if group_set is None or required_group not in group_set:
                    raise PermissionError(f"Ledger {lid!r} requires group {required_group!r}.")
            effective_role = "owner"

        return {
            "ledger_id": lid,
            "display_name": row["display_name"],
            "allowed_scopes": sorted(allowed_scopes),
            "required_group": required_group,
            "consumers": json.loads(row["consumers_json"]),
            "status": row["status"],
            "role": effective_role,
            "member_count": member_count,
            "acl_managed": bool(is_acl_sentinel or has_members),
        }

    def _require_ledger_editor_conn(
        self,
        conn: sqlite3.Connection,
        actor: str,
        ledger_id: str,
        *,
        actor_groups: Iterable[str] | None = None,
        require_groups: bool = False,
        min_role: str = "editor",
    ) -> dict[str, Any]:
        """Transactionally re-verify human ledger editor access inside ``with self._tx()``."""
        who = _normalize_person(actor)
        lid = ledger_id.strip().lower()
        row = conn.execute(
            "SELECT * FROM ledgers WHERE ledger_id = ?",
            (lid,),
        ).fetchone()
        if row is None or str(row["status"] or "") != "active":
            raise PermissionError(f"forbidden_ledger: Ledger {lid!r} is not accessible to {who!r}.")
        group_set = (
            {str(g).strip() for g in actor_groups if str(g).strip()}
            if actor_groups is not None
            else None
        )
        try:
            return self._evaluate_ledger_access_conn(
                conn,
                row,
                who,
                group_set,
                require_groups=require_groups,
                min_role=min_role,
            )
        except PermissionError as exc:
            raise PermissionError(f"forbidden_ledger: {exc}") from exc

    @staticmethod
    def _require_account_writable_conn(acct_row: sqlite3.Row | dict[str, Any], actor: str) -> None:
        """Transactionally re-verify that ``actor`` may view and mutate ``acct_row``."""
        who = _normalize_person(actor)
        scope = str(acct_row["owner_scope"] or "").strip().lower()
        if scope == "ledger":
            return
        if scope == "private":
            owner = str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
            if owner and owner == who:
                return
        # Fail closed with KeyError (404 not_found) so private/restricted account existence is never leaked.
        raise KeyError(str(acct_row["account_id"]))

    def authorize_ledger_access(
        self,
        person: str,
        ledger_id: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
        min_role: str = "viewer",
        allow_inactive: bool = False,
    ) -> dict[str, Any]:
        """Verify ``person`` (and ``groups``) may access ``ledger_id`` with at least ``min_role``.

        - Enforces ``ledger_members`` unconditionally for ACL-managed ledgers (``__al_acl__``
          or any ledger with explicit member rows), even when ``require_groups=False``.
        - Enforces Pocket ID ``required_group`` ceiling fail-closed whenever ``require_groups=True``
          (default), for any non-default ledger, or whenever ``groups`` is non-None.
        - Requires ``ledger`` or ``private`` in ``ledger.allowed_scopes``.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        group_set = {g.strip() for g in groups if g and g.strip()} if groups is not None else None
        with self.read_snapshot() as conn:
            row = self._get_ledger_row(conn, lid)
            return self._evaluate_ledger_access_conn(
                conn,
                row,
                who,
                group_set,
                require_groups=require_groups,
                min_role=min_role,
                allow_inactive=allow_inactive,
            )

    def list_changes(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
        before: int | None = None,
        limit: int = 50,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Moves, sharing, Trash and permanent deletions this person may know about, newest first."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self.read_snapshot() as conn:
            if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                self._assert_ledger_access_conn(
                    conn, lid, who, viewer_groups, require_ledger_groups=require_ledger_groups, min_role="viewer"
                )
            return change_log.entries(
                conn, ledger_id=lid, person=who, account_id=account_id, before=before, limit=max(1, min(int(limit), 200))
            )

    # ------------------------------------------------------------------ household-workspaces sharing
    def _workspace_connection_conn(self, conn: sqlite3.Connection, lid: str) -> dict[str, Any]:
        row = self._get_ledger_row(conn, lid)
        can_delete = self._is_personal_deletable_ledger_row(row)
        return {
            **workspace_access.connection_state(conn, row),
            "can_delete": can_delete,
            "is_empty": can_delete and sum(self._ledger_content_counts_conn(conn, lid).values()) == 0,
        }

    def _require_workspace_owner_conn(
        self,
        conn: sqlite3.Connection,
        lid: str,
        actor: str,
        groups: Iterable[str] | None,
        require_groups: bool,
    ) -> sqlite3.Row:
        """The ledger row, once ``actor`` is proven its owner. Archived ledgers stay manageable (to disconnect)."""
        row = self._get_ledger_row(conn, lid)
        group_set = {g.strip() for g in groups if g and g.strip()} if groups is not None else None
        self._evaluate_ledger_access_conn(
            conn,
            row,
            _normalize_person(actor),
            group_set,
            require_groups=require_groups,
            min_role="owner",
            allow_inactive=True,
        )
        return row

    def get_workspace_connection(
        self,
        ledger_id: str,
        *,
        actor: str,
        groups: Iterable[str] | None = None,
        require_groups: bool = True,
    ) -> dict[str, Any]:
        """Household Accounts sharing state of a ledger, for its owner."""
        lid = (ledger_id or "").strip().lower()
        with self._read_snapshot() as conn:
            self._require_workspace_owner_conn(conn, lid, actor, groups, require_groups)
            state = self._workspace_connection_conn(conn, lid)
        return {**state, "can_manage": state["acl_managed"]}

    def set_workspace_connection(
        self,
        ledger_id: str,
        *,
        enabled: bool,
        actor: str,
        account_id: str | None = None,
        groups: Iterable[str] | None = None,
        require_groups: bool = True,
    ) -> dict[str, Any]:
        """Connect or disconnect a ledger, or include/exclude one of its shared accounts. Owner only."""
        lid = (ledger_id or "").strip().lower()
        who = _normalize_person(actor)
        now = utc_now_iso()
        with self._tx() as conn:
            row = self._require_workspace_owner_conn(conn, lid, who, groups, require_groups)
            if str(row["required_group"] or "").strip() != ACL_REQUIRED_GROUP_SENTINEL:
                raise PermissionError(f"Ledger {lid!r} is not ACL-managed.")
            if enabled and str(row["status"] or "").strip().lower() != "active":
                raise ValueError("ledger_not_active")
            if account_id is None:
                was = conn.execute("SELECT 1 FROM workspace_grants WHERE ledger_id = ?", (lid,)).fetchone() is not None
                workspace_access.set_ledger_grant(conn, lid, enabled=enabled, actor=who, now=now)
                if was != enabled:
                    action = "household_connected" if enabled else "household_disconnected"
                    change_log.record(conn, ledger_id=lid, actor=who, action=action, now=now)
            else:
                aid = account_id.strip()
                if enabled and not workspace_access.ledger_connected(conn, lid):
                    raise ValueError("ledger_not_connected")
                shared = conn.execute(
                    "SELECT 1 FROM accounts WHERE ledger_id = ? AND account_id = ? AND owner_scope = 'ledger'",
                    (lid, aid),
                ).fetchone()
                if shared is None or aid.lower().startswith("unmapped:"):
                    raise KeyError(aid)
                workspace_access.set_account_excluded(conn, lid, aid, excluded=not enabled, actor=who, now=now)
                action = "household_included" if enabled else "household_excluded"
                change_log.record(conn, ledger_id=lid, actor=who, action=action, now=now, account_id=aid)
            state = self._workspace_connection_conn(conn, lid)
        return {**state, "can_manage": True}

    def is_workspace_connected(self, ledger_id: str) -> bool:
        with self._read_conn() as conn:
            return workspace_access.ledger_connected(conn, (ledger_id or "").strip().lower())

    def list_workspace_owner_ledgers(self, *, issuer: str, subject: str) -> list[dict[str, Any]]:
        """Connected ledgers owned by OIDC ``(issuer, subject)``."""
        clean_issuer = (issuer or "").strip().rstrip("/")
        clean_subject = (subject or "").strip()
        if not clean_issuer or not clean_subject:
            return []
        with self._read_snapshot() as conn:
            return workspace_access.owner_ledgers(conn, issuer=clean_issuer, subject=clean_subject)

    def _authorize_background_commit_conn(
        self,
        conn: sqlite3.Connection,
        person: str,
        ledger_id: str,
        *,
        min_role: str = "editor",
    ) -> dict[str, Any]:
        """Connection-scoped background write authorization check for use inside transactions."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_min_role = (min_role or "editor").strip().lower()
        if clean_min_role not in LEDGER_ROLE_RANK:
            raise ValueError(f"Invalid min_role: {min_role!r}")
        if self._is_user_suspended_conn(conn, who):
            raise PermissionError(f"User {who!r} is suspended.")
        row = self._get_ledger_row(conn, lid)
        if clean_min_role != "viewer" and str(row["status"] or "").strip().lower() != "active":
            raise PermissionError(f"Ledger {lid!r} is not active.")
        allowed_scopes = set(json.loads(row["allowed_scopes_json"]))
        if not (allowed_scopes & ACCOUNT_OWNER_SCOPES):
            raise PermissionError(f"Ledger {lid!r} does not permit human-readable scopes.")
        required_group = str(row["required_group"] or "").strip()
        is_acl_sentinel = required_group == ACL_REQUIRED_GROUP_SENTINEL
        has_members, member_role, member_count = self._ledger_member_info(conn, lid, who)
        if is_acl_sentinel or has_members:
            if member_role is None:
                raise PermissionError(f"Ledger {lid!r} is not accessible to {who!r}.")
            if LEDGER_ROLE_RANK.get(member_role, 0) < LEDGER_ROLE_RANK[clean_min_role]:
                raise PermissionError(f"Ledger {lid!r} requires role {clean_min_role!r}.")
            effective_role = member_role
        else:
            effective_role = "owner"
        return {
            "ledger_id": lid,
            "display_name": row["display_name"],
            "allowed_scopes": sorted(allowed_scopes),
            "required_group": required_group,
            "consumers": json.loads(row["consumers_json"]),
            "status": row["status"],
            "role": effective_role,
            "member_count": member_count,
            "acl_managed": bool(is_acl_sentinel or has_members),
        }

    def authorize_background_commit(
        self,
        person: str,
        ledger_id: str,
        *,
        min_role: str = "editor",
    ) -> dict[str, Any]:
        """Re-check ledger write authorization in background callbacks without live OIDC groups.

        - Fails closed if ``person`` is suspended or ``ledger_id`` does not exist / lacks
          human-readable scopes.
        - Enforces ``ledger_members`` role >= ``min_role`` for ACL-managed ledgers so
          member removal or demotion to ``viewer`` immediately revokes in-flight VNC commits
          and startup recovery.
        - For group-managed ledgers (e.g. ``financial``, ``insurance``), relies on the OIDC
          group check performed when the session started while still enforcing user suspension.
        """
        with self._read_conn() as conn:
            return self._authorize_background_commit_conn(conn, person, ledger_id, min_role=min_role)

    def list_ledgers(
        self,
        person: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
    ) -> list[dict[str, Any]]:
        """Return ledgers visible to ``person`` given their ``groups`` and memberships."""
        who = _normalize_person(person)
        group_set = {g.strip() for g in groups if g and g.strip()} if groups is not None else None
        out: list[dict[str, Any]] = []
        with self.read_snapshot() as conn:
            if self._is_user_suspended_conn(conn, who):
                return []
            rows = conn.execute(
                "SELECT * FROM ledgers ORDER BY CASE WHEN ledger_id = 'financial' THEN 0 ELSE 1 END, ledger_id"
            ).fetchall()
            for row in rows:
                try:
                    item = self._evaluate_ledger_access_conn(
                        conn,
                        row,
                        who,
                        group_set,
                        require_groups=require_groups,
                        min_role="viewer",
                    )
                except PermissionError:
                    continue
                out.append(item)
        return out

    def ensure_personal_ledger(
        self,
        person: str,
        *,
        display_name: str = "Personal",
    ) -> dict[str, Any]:
        """Idempotently provision an isolated personal ledger for ``person``.

        Uses ``ACL_REQUIRED_GROUP_SENTINEL`` (``__al_acl__``) as ``required_group`` so older
        binaries fail closed on rollback, and sets ``consumers=[]`` so internal household
        consumers can never read personal ledgers.
        """
        who = _normalize_person(person)
        now = utc_now_iso()
        with self._tx() as conn:
            if self._is_user_suspended_conn(conn, who):
                raise PermissionError(f"User {who!r} is suspended.")
            urow = conn.execute(
                "SELECT default_ledger_id FROM users WHERE person_id = ?",
                (who,),
            ).fetchone()
            existing_default = str(urow["default_ledger_id"] or "").strip().lower() if urow is not None else ""
            if existing_default:
                lrow = conn.execute("SELECT * FROM ledgers WHERE ledger_id = ?", (existing_default,)).fetchone()
                mrow = conn.execute(
                    "SELECT role FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                    (existing_default, who),
                ).fetchone()
                if lrow is not None and mrow is not None:
                    return self._evaluate_ledger_access_conn(
                        conn, lrow, who, None, require_groups=False, min_role="viewer"
                    )

            # Check if the user already owns an ACL-managed ledger.
            owned = conn.execute(
                """
                SELECT l.*
                FROM ledgers l
                JOIN ledger_members m ON m.ledger_id = l.ledger_id
                WHERE m.person_id = ? AND m.role = 'owner' AND l.required_group = ?
                ORDER BY l.ledger_id
                LIMIT 1
                """,
                (who, ACL_REQUIRED_GROUP_SENTINEL),
            ).fetchone()
            if owned is not None:
                lid = str(owned["ledger_id"])
                conn.execute(
                    """
                    INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                    VALUES (?, '', '', '', 'active', ?, ?)
                    ON CONFLICT(person_id) DO UPDATE SET
                        default_ledger_id = CASE WHEN users.default_ledger_id = '' THEN excluded.default_ledger_id ELSE users.default_ledger_id END,
                        last_seen_at = excluded.last_seen_at
                    """,
                    (who, lid, now),
                )
                return self._evaluate_ledger_access_conn(
                    conn, owned, who, None, require_groups=False, min_role="viewer"
                )

            slug_base = re.sub(r"[^a-z0-9_-]+", "-", who).strip("-_") or "user"
            candidate = f"personal-{slug_base}"[:56].rstrip("-_")
            lid = candidate
            suffix = 1
            while conn.execute("SELECT 1 FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone() is not None:
                lid = f"{candidate[:48]}-{suffix}"
                suffix += 1

            clean_name = (display_name or "Personal").strip()[:80] or "Personal"
            self._upsert_ledger_conn(
                conn,
                ledger_id=lid,
                display_name=clean_name,
                allowed_scopes=("ledger", "private"),
                required_group=ACL_REQUIRED_GROUP_SENTINEL,
                consumers=(),
                status="active",
                now=now,
            )
            conn.execute(
                """
                INSERT INTO ledger_members (ledger_id, person_id, role, granted_by, granted_at)
                VALUES (?, ?, 'owner', 'system', ?)
                """,
                (lid, who, now),
            )
            conn.execute(
                """
                INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                VALUES (?, '', '', '', 'active', ?, ?)
                ON CONFLICT(person_id) DO UPDATE SET
                    default_ledger_id = excluded.default_ledger_id,
                    last_seen_at = excluded.last_seen_at
                """,
                (who, lid, now),
            )
            created_row = self._get_ledger_row(conn, lid)
            return self._evaluate_ledger_access_conn(
                conn, created_row, who, None, require_groups=False, min_role="viewer"
            )

    def resolve_default_ledger(
        self,
        person: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
        auto_provision: bool = False,
    ) -> str | None:
        """Return the caller's best default ledger ID, optionally provisioning a personal ledger."""
        ledgers = self.list_ledgers(person, groups, require_groups=require_groups)
        if not ledgers and auto_provision:
            created = self.ensure_personal_ledger(person)
            return str(created["ledger_id"])
        if not ledgers:
            return None
        who = _normalize_person(person)
        user_row = self.get_user(who)
        preferred = str((user_row or {}).get("default_ledger_id") or "").strip().lower()
        visible_ids = [str(item["ledger_id"]) for item in ledgers]
        if preferred and preferred in visible_ids:
            return preferred
        if DEFAULT_LEDGER_ID in visible_ids:
            return DEFAULT_LEDGER_ID
        return visible_ids[0]

    def set_default_ledger(
        self,
        person: str,
        ledger_id: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
    ) -> dict[str, Any]:
        """Set ``person``'s preferred default ledger after verifying read access."""
        who = _normalize_person(person)
        lid = (ledger_id or "").strip().lower()
        info = self.authorize_ledger_access(
            who, lid, groups, require_groups=require_groups, min_role="viewer"
        )
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO users (person_id, sub, issuer, display_name, status, default_ledger_id, last_seen_at)
                VALUES (?, '', '', '', 'active', ?, ?)
                ON CONFLICT(person_id) DO UPDATE SET
                    default_ledger_id = excluded.default_ledger_id,
                    last_seen_at = excluded.last_seen_at
                """,
                (who, lid, now),
            )
        return info

    def create_personal_ledger(
        self,
        person: str,
        *,
        display_name: str,
        ledger_id: str | None = None,
        max_owned: int = 10,
    ) -> dict[str, Any]:
        """Create a new ACL-managed ledger owned by ``person`` (never granted to internal consumers)."""
        who = _normalize_person(person)
        clean_name = (display_name or "").strip()
        if not clean_name or len(clean_name) > 80:
            raise ValueError("display_name must be 1..80 characters.")
        now = utc_now_iso()
        with self._tx() as conn:
            if self._is_user_suspended_conn(conn, who):
                raise PermissionError(f"User {who!r} is suspended.")
            owned_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM ledger_members WHERE person_id = ? AND role = 'owner'",
                    (who,),
                ).fetchone()[0]
            )
            if owned_count >= max_owned:
                raise PermissionError(f"Ledger limit ({max_owned}) reached.")

            if ledger_id is not None and ledger_id.strip():
                lid = ledger_id.strip().lower()
                if not re.fullmatch(r"^[a-z0-9][a-z0-9_-]{0,63}$", lid):
                    raise ValueError("Invalid ledger_id slug.")
                if lid in (DEFAULT_LEDGER_ID, "default", "all", "system"):
                    raise ValueError("Reserved ledger_id.")
                if conn.execute("SELECT 1 FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone() is not None:
                    raise PermissionError("ledger_unavailable")
            else:
                slug = re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-") or "workspace"
                base = f"{re.sub(r'[^a-z0-9]+', '-', who).strip('-')[:20]}-{slug}"[:52].rstrip("-")
                lid = base
                suffix = 1
                while conn.execute("SELECT 1 FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone() is not None:
                    lid = f"{base[:44]}-{suffix}"
                    suffix += 1

            self._upsert_ledger_conn(
                conn,
                ledger_id=lid,
                display_name=clean_name,
                allowed_scopes=("ledger", "private"),
                required_group=ACL_REQUIRED_GROUP_SENTINEL,
                consumers=(),
                status="active",
                now=now,
            )
            conn.execute(
                """
                INSERT INTO ledger_members (ledger_id, person_id, role, granted_by, granted_at)
                VALUES (?, ?, 'owner', ?, ?)
                """,
                (lid, who, who, now),
            )
            row = self._get_ledger_row(conn, lid)
            return self._evaluate_ledger_access_conn(
                conn, row, who, None, require_groups=False, min_role="viewer"
            )

    def update_ledger_display_name(
        self,
        ledger_id: str,
        display_name: str,
        *,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
    ) -> dict[str, Any]:
        lid = ledger_id.strip().lower()
        clean_name = (display_name or "").strip()
        if not clean_name or len(clean_name) > 80:
            raise ValueError("display_name must be 1..80 characters.")
        now = utc_now_iso()
        with self._tx() as conn:
            if actor is not None:
                self._require_ledger_editor_conn(
                    conn,
                    actor,
                    lid,
                    actor_groups=actor_groups,
                    require_groups=require_ledger_groups,
                    min_role="owner",
                )
            self._get_ledger_row(conn, lid)
            conn.execute(
                "UPDATE ledgers SET display_name = ?, updated_at = ? WHERE ledger_id = ?",
                (clean_name, now, lid),
            )
            row = self._get_ledger_row(conn, lid)
            return {
                "ledger_id": str(row["ledger_id"]),
                "display_name": str(row["display_name"]),
                "status": str(row["status"]),
            }

    @staticmethod
    def _is_personal_deletable_ledger_row(row: sqlite3.Row) -> bool:
        lid = str(row["ledger_id"] or "").strip().lower()
        if not lid or lid == DEFAULT_LEDGER_ID:
            return False
        if str(row["required_group"] or "").strip() != ACL_REQUIRED_GROUP_SENTINEL:
            return False
        try:
            consumers = json.loads(str(row["consumers_json"] or "[]"))
        except Exception:
            consumers = ["_invalid"]
        return not bool(consumers)

    @staticmethod
    def _ledger_content_counts_conn(conn: sqlite3.Connection, lid: str) -> dict[str, int]:
        return {
            "accounts": int(conn.execute("SELECT COUNT(*) FROM accounts WHERE ledger_id = ?", (lid,)).fetchone()[0]),
            "documents": int(conn.execute("SELECT COUNT(*) FROM documents WHERE ledger_id = ?", (lid,)).fetchone()[0]),
            "bindings": int(conn.execute("SELECT COUNT(*) FROM document_bindings WHERE ledger_id = ?", (lid,)).fetchone()[0]),
            "trash": int(conn.execute("SELECT COUNT(*) FROM document_trash WHERE ledger_id = ?", (lid,)).fetchone()[0]),
            "pins": int(conn.execute("SELECT COUNT(*) FROM consumer_pins WHERE ledger_id = ?", (lid,)).fetchone()[0]),
            "synci_connections": int(
                conn.execute("SELECT COUNT(*) FROM ledger_synci_connections WHERE ledger_id = ?", (lid,)).fetchone()[0]
            ),
        }

    def ledger_delete_eligibility(self, ledger_id: str) -> tuple[bool, bool]:
        """Return ``(can_delete_policy, is_empty)`` for ``ledger_id``."""
        lid = (ledger_id or "").strip().lower()
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
            if row is None or not self._is_personal_deletable_ledger_row(row):
                return False, False
            counts = self._ledger_content_counts_conn(conn, lid)
            return True, sum(counts.values()) == 0

    def is_ledger_empty(self, ledger_id: str) -> bool:
        lid = (ledger_id or "").strip().lower()
        with self._read_conn() as conn:
            counts = self._ledger_content_counts_conn(conn, lid)
            return sum(counts.values()) == 0

    def delete_empty_ledger(
        self,
        ledger_id: str,
        actor: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
    ) -> dict[str, Any]:
        """Delete an empty personal ACL-managed ledger owned by ``actor`` (never the caller's last ledger)."""
        who = _normalize_person(actor)
        lid = (ledger_id or "").strip().lower()
        group_set = {g.strip() for g in groups if g and g.strip()} if groups is not None else None
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
            if row is None:
                raise KeyError(lid)
            self._evaluate_ledger_access_conn(
                conn, row, who, group_set, require_groups=require_groups, min_role="owner"
            )
            if not self._is_personal_deletable_ledger_row(row):
                raise PermissionError("Only personal ACL-managed workspaces without consumers can be deleted.")
            all_rows = conn.execute("SELECT * FROM ledgers").fetchall()
            visible_count = 0
            for cand in all_rows:
                try:
                    self._evaluate_ledger_access_conn(
                        conn, cand, who, group_set, require_groups=require_groups, min_role="viewer"
                    )
                    visible_count += 1
                except PermissionError:
                    continue
            if visible_count <= 1:
                raise PermissionError("Cannot delete your only accessible workspace.")

            counts = self._ledger_content_counts_conn(conn, lid)
            if sum(counts.values()) > 0:
                raise LedgerNotEmptyError(
                    f"Workspace is not empty ({counts['accounts']} account(s), {counts['documents']} document(s), "
                    f"{counts['trash']} trashed, {counts['synci_connections']} Synci connection(s))."
                )

            # Clean auxiliary tables referencing ledger_id before deleting the ledger row.
            for tbl in (
                "source_checkpoints",
                "routing_rules",
                "path_aliases",
                "capture_events",
                "ingest_runs",
                "coverage_marks",
                "provider_sync_state",
                "observed_portal_providers",
                "observed_portal_artifacts",
                "pending_fetch_windows",
                "account_legs",
                "account_requirements",
                "account_requirement_settings",
                "document_requirement_assignments",
                "account_subaccounts",
                "document_subaccounts",
                "consumer_pin_overrides",
            ):
                conn.execute(f"DELETE FROM {tbl} WHERE ledger_id = ?", (lid,))

            conn.execute("UPDATE users SET default_ledger_id = '' WHERE default_ledger_id = ?", (lid,))
            conn.execute("DELETE FROM ledgers WHERE ledger_id = ?", (lid,))
            return {
                "deleted": True,
                "ledger_id": lid,
                "display_name": str(row["display_name"]),
            }

    def _insert_moved_out_event_conn(
        self,
        conn: sqlite3.Connection,
        *,
        cur_ledger: str,
        new_ledger: str,  # noqa: ARG002  (intentionally omitted from shared source-workspace audit event)
        doc_row: sqlite3.Row,
        channel: str,
        actor: str,
        now: str,
    ) -> None:
        clean_actor, _ = _normalize_ingest_actor(actor)
        details_json = json.dumps(
            {"document_id": str(doc_row["document_id"])},
            sort_keys=True,
        )
        conn.execute(
            """
            INSERT INTO capture_events (
                ledger_id, account_id, provider, channel, actor, owner_scope, status,
                reason, period_label, document_count, details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, 'ledger', 'moved_out', ?, '', 1, ?, ?)
            """,
            (
                cur_ledger,
                str(doc_row["account_id"] or ""),
                str(doc_row["provider"] or "manual"),
                channel,
                clean_actor,
                f"Moved {doc_row['filename']} to another workspace",
                details_json,
                now,
            ),
        )

    def _ledger_has_other_members_conn(self, conn: sqlite3.Connection, lid: str, who: str) -> bool:
        lrow = conn.execute("SELECT required_group FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
        if lrow is None:
            return True
        has_members, _, member_count = self._ledger_member_info(conn, lid, who)
        if has_members:
            other = conn.execute(
                "SELECT 1 FROM ledger_members WHERE ledger_id = ? AND person_id != ? LIMIT 1",
                (lid, who),
            ).fetchone()
            return other is not None
        if str(lrow["required_group"] or "").strip() != ACL_REQUIRED_GROUP_SENTINEL:
            return True
        return member_count > 1

    def ledger_has_other_members(self, ledger_id: str, person: str) -> bool:
        """True if anyone besides ``person`` can read ``owner_scope='ledger'`` items in ``ledger_id``."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            return self._ledger_has_other_members_conn(conn, lid, who)

    def list_ledger_members(self, ledger_id: str) -> list[dict[str, Any]]:
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            self._get_ledger_row(conn, lid)
            rows = conn.execute(
                """
                SELECT m.person_id, m.role, m.granted_by, m.granted_at,
                       COALESCE(u.display_name, '') AS display_name
                FROM ledger_members m
                LEFT JOIN users u ON u.person_id = m.person_id
                WHERE m.ledger_id = ?
                ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'editor' THEN 1 ELSE 2 END, m.person_id
                """,
                (lid,),
            ).fetchall()
            return [
                {
                    "person_id": str(r["person_id"]),
                    "display_name": str(r["display_name"] or r["person_id"]),
                    "role": str(r["role"]),
                    "granted_by": str(r["granted_by"] or ""),
                    "granted_at": str(r["granted_at"] or ""),
                }
                for r in rows
            ]

    def set_ledger_member(
        self,
        ledger_id: str,
        person_id: str,
        role: str,
        *,
        granted_by: str,
        require_existing: bool = False,
        allow_group_managed: bool = True,
    ) -> dict[str, Any]:
        lid = ledger_id.strip().lower()
        who = _normalize_person(person_id)
        clean_role = (role or "").strip().lower()
        if clean_role not in VALID_LEDGER_ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        now = utc_now_iso()
        with self._tx() as conn:
            lrow = self._get_ledger_row(conn, lid)
            req_group = str(lrow["required_group"] or "").strip()
            if not allow_group_managed and req_group != ACL_REQUIRED_GROUP_SENTINEL:
                raise PermissionError("group_managed_ledger")
            clean_granter = (granted_by or "").strip().lower()
            if clean_granter and clean_granter != "system":
                if self._is_user_suspended_conn(conn, clean_granter):
                    raise PermissionError(f"User {clean_granter!r} is suspended.")
                g_has_members, g_role, _ = self._ledger_member_info(conn, lid, clean_granter)
                if req_group == ACL_REQUIRED_GROUP_SENTINEL or g_has_members:
                    if g_role != "owner":
                        raise PermissionError(f"Actor {clean_granter!r} is not an owner of ledger {lid!r}.")
            existing = conn.execute(
                "SELECT role FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                (lid, who),
            ).fetchone()
            if require_existing and existing is None:
                raise KeyError(who)
            demoted_owner = existing is not None and str(existing["role"]) == "owner" and clean_role != "owner"
            if demoted_owner:
                owners = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM ledger_members WHERE ledger_id = ? AND role = 'owner'",
                        (lid,),
                    ).fetchone()[0]
                )
                if owners <= 1:
                    raise ValueError("cannot_demote_last_owner")
            conn.execute(
                """
                INSERT INTO ledger_members (ledger_id, person_id, role, granted_by, granted_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ledger_id, person_id) DO UPDATE SET
                    role = excluded.role,
                    granted_by = excluded.granted_by,
                    granted_at = excluded.granted_at
                """,
                (lid, who, clean_role, (granted_by or "").strip().lower(), now),
            )
            if demoted_owner:
                # Revoke pending invites created by a demoted owner so they cannot self-restore
                # owner access using an outstanding link.
                conn.execute(
                    """
                    UPDATE ledger_invites
                    SET revoked_at = ?
                    WHERE ledger_id = ? AND LOWER(created_by) = ? AND redeemed_at = '' AND revoked_at = ''
                    """,
                    (now, lid, who),
                )
            change_log.record(
                conn, ledger_id=lid, actor=(granted_by or "").strip().lower() or "system", action="member_role", now=now,
                subject=who, detail=clean_role,
            )
            return {
                "ledger_id": lid,
                "person_id": who,
                "role": clean_role,
                "granted_by": (granted_by or "").strip().lower(),
                "granted_at": now,
            }

    def remove_ledger_member(
        self,
        ledger_id: str,
        person_id: str,
        *,
        allow_group_managed: bool = True,
        actor: str | None = None,
    ) -> bool:
        lid = ledger_id.strip().lower()
        who = _normalize_person(person_id)
        clean_actor = _normalize_person(actor) if actor is not None else None
        updated_by = clean_actor if clean_actor is not None else who
        now = utc_now_iso()
        with self._tx() as conn:
            lrow = self._get_ledger_row(conn, lid)
            req_group = str(lrow["required_group"] or "").strip()
            if not allow_group_managed and req_group != ACL_REQUIRED_GROUP_SENTINEL:
                raise PermissionError("group_managed_ledger")
            if clean_actor is not None and clean_actor != "system":
                if self._is_user_suspended_conn(conn, clean_actor):
                    raise PermissionError(f"User {clean_actor!r} is suspended.")
                a_has_members, a_role, _ = self._ledger_member_info(conn, lid, clean_actor)
                if req_group == ACL_REQUIRED_GROUP_SENTINEL or a_has_members:
                    if clean_actor == who:
                        if a_role is None:
                            return False
                    elif a_role != "owner":
                        raise PermissionError(f"Actor {clean_actor!r} is not an owner of ledger {lid!r}.")
            existing = conn.execute(
                "SELECT role FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                (lid, who),
            ).fetchone()
            if existing is None:
                return False
            if str(existing["role"]) == "owner":
                owners = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM ledger_members WHERE ledger_id = ? AND role = 'owner'",
                        (lid,),
                    ).fetchone()[0]
                )
                if owners <= 1:
                    raise ValueError("cannot_remove_last_owner")
            cur = conn.execute(
                "DELETE FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                (lid, who),
            )
            if cur.rowcount > 0:
                # Revoke any pending invites created by the departing member so they cannot
                # self-restore access using an outstanding link created before removal.
                conn.execute(
                    """
                    UPDATE ledger_invites
                    SET revoked_at = ?
                    WHERE ledger_id = ? AND LOWER(created_by) = ? AND redeemed_at = '' AND revoked_at = ''
                    """,
                    (now, lid, who),
                )
                # Revoke and wipe any personal Synci credentials contributed by the departing
                # member (both active and previously paused) so remaining owners cannot re-enable
                # or discover banks with the departing member's personal token.
                conn.execute(
                    """
                    UPDATE ledger_synci_connections
                    SET status = 'disabled', token_enc = X'', token_hint = 'revoked',
                        updated_by = ?, updated_at = ?
                    WHERE ledger_id = ? AND LOWER(created_by) = ? AND LENGTH(token_enc) > 0
                    """,
                    (updated_by, now, lid, who),
                )
                change_log.record(
                    conn, ledger_id=lid, actor=updated_by, action="member_left" if updated_by == who else "member_removed",
                    now=now, subject=who,
                )
            return cur.rowcount > 0

    def count_member_active_synci_connections(self, ledger_id: str, person_id: str) -> int:
        lid = ledger_id.strip().lower()
        who = _normalize_person(person_id)
        with self._read_conn() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) FROM ledger_synci_connections
                WHERE ledger_id = ? AND LOWER(created_by) = ? AND LENGTH(token_enc) > 0
                """,
                (lid, who),
            ).fetchone()
            return int(row[0] or 0) if row is not None else 0

    def create_ledger_invite(
        self,
        ledger_id: str,
        *,
        role: str = "editor",
        created_by: str,
        expires_hours: int = 72,
    ) -> dict[str, Any]:
        """Create a single-use hashed share invite token (plaintext token returned once).

        Only ACL-managed workspaces (``required_group == '__al_acl__'``) support invite links;
        Pocket-ID-group-managed ledgers fail closed so creating an invite can never lock out
        existing group peers.
        """
        lid = ledger_id.strip().lower()
        who = _normalize_person(created_by)
        clean_role = (role or "editor").strip().lower()
        if clean_role not in VALID_LEDGER_ROLES:
            raise ValueError(f"Invalid invite role: {role!r}")
        hours = max(1, min(168, int(expires_hours)))
        now_dt = datetime.now(tz=UTC)
        now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_at = (now_dt + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._tx() as conn:
            lrow = self._get_ledger_row(conn, lid)
            req_group = str(lrow["required_group"] or "").strip()
            if req_group != ACL_REQUIRED_GROUP_SENTINEL:
                raise PermissionError("group_managed_ledger")
            if who != "system":
                if self._is_user_suspended_conn(conn, who):
                    raise PermissionError(f"User {who!r} is suspended.")
                _has_m, inv_role, _ = self._ledger_member_info(conn, lid, who)
                if inv_role != "owner":
                    raise PermissionError(f"Actor {who!r} is not an owner of ledger {lid!r}.")
            conn.execute(
                """
                INSERT INTO ledger_invites (
                    token_hash, ledger_id, role, created_by, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (token_hash, lid, clean_role, who, now, expires_at),
            )
            return {
                "invite_id": token_hash[:12],
                "token": token,
                "ledger_id": lid,
                "ledger_display_name": str(lrow["display_name"]),
                "role": clean_role,
                "created_by": who,
                "created_at": now,
                "expires_at": expires_at,
            }

    def list_ledger_invites(self, ledger_id: str) -> list[dict[str, Any]]:
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with self._read_conn() as conn:
            self._get_ledger_row(conn, lid)
            rows = conn.execute(
                """
                SELECT token_hash, ledger_id, role, created_by, created_at, expires_at,
                       redeemed_by, redeemed_at, revoked_at
                FROM ledger_invites
                WHERE ledger_id = ?
                ORDER BY created_at DESC
                LIMIT 50
                """,
                (lid,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                if r["revoked_at"]:
                    status = "revoked"
                elif r["redeemed_at"]:
                    status = "redeemed"
                elif str(r["expires_at"]) <= now:
                    status = "expired"
                else:
                    status = "pending"
                out.append(
                    {
                        "invite_id": str(r["token_hash"])[:12],
                        "ledger_id": str(r["ledger_id"]),
                        "role": str(r["role"]),
                        "created_by": str(r["created_by"]),
                        "created_at": str(r["created_at"]),
                        "expires_at": str(r["expires_at"]),
                        "status": status,
                        "redeemed_by": str(r["redeemed_by"] or ""),
                        "redeemed_at": str(r["redeemed_at"] or ""),
                    }
                )
            return out

    def _is_inviter_eligible_conn(
        self,
        conn: sqlite3.Connection,
        ledger_id: str,
        inviter: str,
        req_group: str,
    ) -> bool:
        inv = (inviter or "").strip().lower()
        if not inv:
            return False
        if inv == "system":
            return True
        if self._is_user_suspended_conn(conn, inv):
            return False
        has_members, inv_role, _ = self._ledger_member_info(conn, ledger_id, inv)
        if req_group == ACL_REQUIRED_GROUP_SENTINEL or has_members:
            return inv_role == "owner"
        return True

    def revoke_ledger_invite(self, ledger_id: str, invite_id: str, *, actor: str | None = None) -> bool:
        lid = ledger_id.strip().lower()
        prefix = (invite_id or "").strip().lower()
        if not re.fullmatch(r"^[0-9a-f]{12,64}$", prefix):
            return False
        clean_actor = _normalize_person(actor) if actor is not None else None
        now = utc_now_iso()
        with self._tx() as conn:
            if clean_actor is not None and clean_actor != "system":
                lrow = self._get_ledger_row(conn, lid)
                req_group = str(lrow["required_group"] or "").strip()
                if self._is_user_suspended_conn(conn, clean_actor):
                    raise PermissionError(f"User {clean_actor!r} is suspended.")
                has_members, a_role, _ = self._ledger_member_info(conn, lid, clean_actor)
                if req_group == ACL_REQUIRED_GROUP_SENTINEL or has_members:
                    if a_role != "owner":
                        raise PermissionError(f"Actor {clean_actor!r} is not an owner of ledger {lid!r}.")
            cur = conn.execute(
                """
                UPDATE ledger_invites
                SET revoked_at = ?
                WHERE ledger_id = ? AND token_hash LIKE ? AND redeemed_at = '' AND revoked_at = ''
                """,
                (now, lid, f"{prefix}%"),
            )
            return cur.rowcount > 0

    def get_ledger_invite_by_token(
        self,
        token: str,
        *,
        person: str | None = None,
        groups: Iterable[str] | None = None,
        require_groups: bool = True,
    ) -> dict[str, Any] | None:
        clean_token = (token or "").strip()
        if not clean_token:
            return None
        token_hash = hashlib.sha256(clean_token.encode("utf-8")).hexdigest()
        now = utc_now_iso()
        group_set = {g.strip() for g in groups if g and g.strip()} if groups is not None else None
        with self._read_conn() as conn:
            row = conn.execute(
                """
                SELECT i.*, l.display_name AS ledger_display_name, l.required_group AS ledger_required_group,
                       COALESCE(u.display_name, i.created_by) AS inviter_name
                FROM ledger_invites i
                JOIN ledgers l ON l.ledger_id = i.ledger_id
                LEFT JOIN users u ON u.person_id = i.created_by
                WHERE i.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["revoked_at"] or row["redeemed_at"] or str(row["expires_at"]) <= now:
                return None
            req_group = str(row["ledger_required_group"] or "").strip()
            if not self._is_inviter_eligible_conn(conn, str(row["ledger_id"]), str(row["created_by"]), req_group):
                return None
            group_eligible = True
            if req_group and req_group != ACL_REQUIRED_GROUP_SENTINEL:
                enforce_group = require_groups or (group_set is not None)
                if enforce_group and (group_set is None or req_group not in group_set):
                    group_eligible = False
            already_member = False
            if person:
                who = _normalize_person(person)
                already_member = (
                    conn.execute(
                        "SELECT 1 FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                        (row["ledger_id"], who),
                    ).fetchone()
                    is not None
                )
            return {
                "invite_id": token_hash[:12],
                "ledger_id": str(row["ledger_id"]),
                "ledger_display_name": str(row["ledger_display_name"]),
                "role": str(row["role"]),
                "invited_by": str(row["created_by"]),
                "invited_by_name": str(row["inviter_name"]),
                "expires_at": str(row["expires_at"]),
                "already_member": already_member,
                "group_eligible": group_eligible,
            }

    def accept_ledger_invite(
        self,
        token: str,
        *,
        person: str,
        groups: Iterable[str] | None = None,
        require_groups: bool = True,
    ) -> dict[str, Any]:
        """Atomically redeem a single-use invite token and grant membership to ``person``."""
        who = _normalize_person(person)
        clean_token = (token or "").strip()
        if not clean_token:
            raise KeyError("invite_not_found")
        token_hash = hashlib.sha256(clean_token.encode("utf-8")).hexdigest()
        now = utc_now_iso()
        group_set = {g.strip() for g in groups if g and g.strip()} if groups is not None else None
        with self._tx() as conn:
            if self._is_user_suspended_conn(conn, who):
                raise PermissionError("User is suspended.")
            row = conn.execute(
                """
                SELECT i.*, l.display_name AS ledger_display_name, l.required_group AS ledger_required_group
                FROM ledger_invites i
                JOIN ledgers l ON l.ledger_id = i.ledger_id
                WHERE i.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None or row["revoked_at"] or row["redeemed_at"] or str(row["expires_at"]) <= now:
                raise KeyError("invite_not_found")
            req_group = str(row["ledger_required_group"] or "").strip()
            if not self._is_inviter_eligible_conn(conn, str(row["ledger_id"]), str(row["created_by"]), req_group):
                raise KeyError("invite_not_found")
            if req_group and req_group != ACL_REQUIRED_GROUP_SENTINEL:
                enforce_group = require_groups or (group_set is not None)
                if enforce_group and (group_set is None or req_group not in group_set):
                    raise PermissionError("forbidden_ledger")
            cur = conn.execute(
                """
                UPDATE ledger_invites
                SET redeemed_by = ?, redeemed_at = ?
                WHERE token_hash = ? AND redeemed_at = '' AND revoked_at = '' AND expires_at > ?
                """,
                (who, now, token_hash, now),
            )
            if cur.rowcount != 1:
                raise KeyError("invite_not_found")
            lid = str(row["ledger_id"])
            new_role = str(row["role"])
            existing = conn.execute(
                "SELECT role FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                (lid, who),
            ).fetchone()
            if existing is None or LEDGER_ROLE_RANK.get(new_role, 0) > LEDGER_ROLE_RANK.get(str(existing["role"]), 0):
                conn.execute(
                    """
                    INSERT INTO ledger_members (ledger_id, person_id, role, granted_by, granted_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(ledger_id, person_id) DO UPDATE SET
                        role = excluded.role,
                        granted_by = excluded.granted_by,
                        granted_at = excluded.granted_at
                    """,
                    (lid, who, new_role, str(row["created_by"]), now),
                )
            change_log.record(conn, ledger_id=lid, actor=who, action="member_joined", now=now, subject=who, detail=new_role)
            return {
                "ledger_id": lid,
                "ledger_display_name": str(row["ledger_display_name"]),
                "role": new_role if existing is None else max(
                    (new_role, str(existing["role"])), key=lambda r: LEDGER_ROLE_RANK.get(r, 0)
                ),
            }

    # ------------------------------------------------------------------ per-ledger encrypted Synci
    @staticmethod
    def _synci_aad(ledger_id: str, connection_id: str) -> str:
        return f"synci:{ledger_id}:{connection_id}"

    def list_synci_connections(
        self,
        ledger_id: str,
        *,
        viewer_person: str | None = None,
        viewer_role: str | None = None,
        viewer_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> list[dict[str, Any]]:
        lid = ledger_id.strip().lower()
        filter_routes_for_non_owner = viewer_role is not None and str(viewer_role).strip().lower() != "owner"
        who = _normalize_person(viewer_person) if viewer_person else ""
        with self._read_snapshot() as conn:
            lrow = self._get_ledger_row(conn, lid)
            if who:
                if enforce_ledger_access or viewer_groups is not None or require_ledger_groups:
                    group_set = (
                        {g.strip() for g in viewer_groups if g and g.strip()} if viewer_groups is not None else None
                    )
                    access = self._evaluate_ledger_access_conn(
                        conn,
                        lrow,
                        who,
                        group_set,
                        require_groups=require_ledger_groups,
                        min_role="viewer",
                    )
                    if str(access.get("role") or "").strip().lower() != "owner":
                        filter_routes_for_non_owner = True
                elif not filter_routes_for_non_owner:
                    if self._is_user_suspended_conn(conn, who):
                        filter_routes_for_non_owner = True
                    else:
                        m_row = conn.execute(
                            "SELECT role FROM ledger_members WHERE ledger_id = ? AND person_id = ?",
                            (lid, who),
                        ).fetchone()
                        if m_row is None:
                            if lid != DEFAULT_LEDGER_ID or str(lrow["kind"] or "").strip().lower() != "shared" or (
                                conn.execute(
                                    "SELECT 1 FROM ledger_members WHERE ledger_id = ? LIMIT 1", (lid,)
                                ).fetchone()
                                is not None
                            ):
                                filter_routes_for_non_owner = True
                        elif str(m_row["role"] or "").strip().lower() != "owner":
                            filter_routes_for_non_owner = True
            rows = conn.execute(
                """
                SELECT connection_id, ledger_id, display_name, token_enc, token_hint, min_interval_hours,
                       status, created_by, updated_by, created_at, updated_at
                FROM ledger_synci_connections
                WHERE ledger_id = ?
                ORDER BY created_at ASC, connection_id ASC
                """,
                (lid,),
            ).fetchall()
            routes_rows = conn.execute(
                """
                SELECT connection_id, stream_key, account_id, provider, owner_scope, active, updated_by, updated_at
                FROM ledger_synci_routes
                WHERE ledger_id = ?
                ORDER BY stream_key ASC
                """,
                (lid,),
            ).fetchall()
            visible_acct_ids: set[str] | None = None
            if filter_routes_for_non_owner:
                visible_acct_ids = {
                    str(ar["account_id"])
                    for ar in conn.execute(
                        f"SELECT a.account_id FROM accounts a WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')}",
                        (lid, who),
                    ).fetchall()
                }
            routes_by_conn: dict[str, list[dict[str, Any]]] = {}
            for rr in routes_rows:
                is_active = bool(rr["active"])
                r_scope = str(rr["owner_scope"] or "").strip().lower()
                r_aid = str(rr["account_id"] or "").strip()
                if filter_routes_for_non_owner:
                    if not is_active:
                        continue
                    if not r_aid or r_aid.lower().startswith("unmapped:"):
                        continue
                    if r_scope != "ledger":
                        continue
                    if visible_acct_ids is not None and r_aid not in visible_acct_ids:
                        continue
                routes_by_conn.setdefault(str(rr["connection_id"]), []).append(
                    {
                        "stream_key": str(rr["stream_key"]),
                        "account_id": r_aid,
                        "provider": str(rr["provider"]),
                        "owner_scope": str(rr["owner_scope"]),
                        "active": is_active,
                        "updated_by": str(rr["updated_by"]),
                        "updated_at": str(rr["updated_at"]),
                    }
                )
            cp_rows = conn.execute(
                """
                SELECT source_name, checkpoint_json, last_run_id, updated_at
                FROM source_checkpoints
                WHERE ledger_id = ? AND source_name LIKE 'synci-conn:%'
                """,
                (lid,),
            ).fetchall()
            cp_by_src: dict[str, str] = {}
            for r in cp_rows:
                cp_ts = ""
                try:
                    cp_obj = json.loads(r["checkpoint_json"] or "{}")
                except ValueError:
                    cp_obj = {}
                if isinstance(cp_obj, dict) and str(cp_obj.get("last_poll_at") or "").strip():
                    cp_ts = str(cp_obj["last_poll_at"]).strip()
                elif isinstance(cp_obj, dict) and isinstance(cp_obj.get("written_at"), dict):
                    wa_vals = [str(v).strip() for v in cp_obj["written_at"].values() if str(v or "").strip()]
                    if wa_vals:
                        cp_ts = max(wa_vals)
                cp_by_src[str(r["source_name"])] = cp_ts
            run_rows = conn.execute(
                """
                SELECT provider, status, document_count, details_json, started_at, finished_at
                FROM ingest_runs
                WHERE ledger_id = ?
                  AND provider LIKE 'synci-conn:%'
                  AND status != 'push'
                  AND LOWER(channel) = 'synci'
                  AND (actor = 'system' OR actor LIKE 'collector:%')
                ORDER BY started_at DESC, rowid DESC
                """,
                (lid,),
            ).fetchall()
            latest_run_by_src: dict[str, dict[str, Any]] = {}
            latest_ok_by_src: dict[str, str] = {}
            for rr in run_rows:
                sname = str(rr["provider"] or "")
                if not sname:
                    continue
                rr_status = str(rr["status"] or "")
                rr_ts = str(rr["finished_at"] or rr["started_at"] or "")
                if sname not in latest_run_by_src:
                    try:
                        details = json.loads(rr["details_json"] or "{}")
                    except ValueError:
                        details = {}
                    if not isinstance(details, dict):
                        details = {}
                    clean_details = dict(details)
                    clean_details.pop("checkpoint", None)
                    clean_details.pop("prior_checkpoint", None)
                    clean_details.pop("source_root", None)
                    sanitized_err = _sanitize_shared_sync_error(str(clean_details.get("error") or ""))
                    if sanitized_err:
                        clean_details["error"] = sanitized_err
                    elif "error" in clean_details:
                        clean_details.pop("error", None)
                    if isinstance(clean_details.get("errors"), list):
                        clean_details["errors"] = [
                            _sanitize_shared_sync_error(str(e))
                            for e in clean_details["errors"]
                            if str(e or "").strip()
                        ]
                    elif isinstance(clean_details.get("errors"), str) and clean_details["errors"].strip():
                        clean_details["errors"] = _sanitize_shared_sync_error(clean_details["errors"])
                    if isinstance(clean_details.get("reason"), str) and clean_details["reason"].strip():
                        clean_details["reason"] = _sanitize_shared_event_reason(clean_details["reason"])
                    latest_run_by_src[sname] = {
                        "status": rr_status,
                        "document_count": int(rr["document_count"] or 0),
                        "error": sanitized_err,
                        "details": clean_details,
                        "finished_at": rr_ts,
                    }
                if rr_status == "completed" and rr_ts and sname not in latest_ok_by_src:
                    latest_ok_by_src[sname] = rr_ts
            can_check_keys = secrets_key_configured()
            out_conns: list[dict[str, Any]] = []
            for r in rows:
                cid = str(r["connection_id"])
                sname = f"synci-conn:{cid}"
                lr = latest_run_by_src.get(sname)
                cp_at = cp_by_src.get(sname) or ""
                raw_enc = bytes(r["token_enc"] or b"")
                token_revoked = len(raw_enc) == 0
                decryption_error = False
                if not token_revoked and can_check_keys and str(r["status"]) == "active":
                    try:
                        decrypt_secret(raw_enc, aad=self._synci_aad(lid, cid))
                    except (SecretDecryptionError, SecretsKeyMissingError):
                        decryption_error = True
                lr_ts = str(lr["finished_at"] or "") if lr else ""
                last_attempt_at = max(cp_at, lr_ts) if (cp_at or lr_ts) else None
                last_success_at = latest_ok_by_src.get(sname) or (
                    cp_at if (cp_at and (not lr or lr["status"] == "completed")) else None
                )
                eff_status = lr["status"] if lr else ("ok" if cp_at else "pending")
                eff_error = lr["error"] if lr else ""
                if token_revoked:
                    eff_status = "revoked"
                    eff_error = (
                        "Token revoked when its contributor left the workspace — "
                        "open Edit / Rotate and enter a new Synci API token to resume."
                    )
                elif decryption_error:
                    eff_status = "error"
                    eff_error = (
                        "Stored Synci token cannot be decrypted with the active encryption key — "
                        "open Edit / Rotate and re-enter your Synci API token."
                    )
                out_conns.append(
                    {
                        "connection_id": cid,
                        "source_name": sname,
                        "ledger_id": str(r["ledger_id"]),
                        "display_name": str(r["display_name"]),
                        "token_hint": str(r["token_hint"]),
                        "min_interval_hours": float(r["min_interval_hours"]),
                        "status": str(r["status"]),
                        "created_by": str(r["created_by"]),
                        "updated_by": str(r["updated_by"]),
                        "created_at": str(r["created_at"]),
                        "updated_at": str(r["updated_at"]),
                        "last_synced_at": cp_at or (lr["finished_at"] if lr else None),
                        "last_attempt_at": last_attempt_at,
                        "last_success_at": last_success_at,
                        "last_status": eff_status,
                        "last_error": eff_error,
                        "last_details": lr["details"] if lr else {},
                        "decryption_error": decryption_error,
                        "token_revoked": token_revoked,
                        "last_ingested": lr["document_count"] if lr else 0,
                        "routes": routes_by_conn.get(cid, []),
                    }
                )
            return out_conns

    @staticmethod
    def _get_synci_connection_conn(
        conn: sqlite3.Connection,
        connection_id: str,
        *,
        ledger_id: str | None = None,
    ) -> dict[str, Any] | None:
        cid = (connection_id or "").strip()
        if not cid:
            return None
        if ledger_id is not None:
            row = conn.execute(
                """
                SELECT connection_id, ledger_id, display_name, token_hint, min_interval_hours,
                       status, created_by, updated_by, created_at, updated_at,
                       LENGTH(token_enc) AS token_enc_len
                FROM ledger_synci_connections
                WHERE connection_id = ? AND ledger_id = ?
                """,
                (cid, ledger_id.strip().lower()),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT connection_id, ledger_id, display_name, token_hint, min_interval_hours,
                       status, created_by, updated_by, created_at, updated_at,
                       LENGTH(token_enc) AS token_enc_len
                FROM ledger_synci_connections
                WHERE connection_id = ?
                """,
                (cid,),
            ).fetchone()
        if row is None:
            return None
        routes = conn.execute(
            """
            SELECT stream_key, account_id, provider, owner_scope, active, updated_by, updated_at
            FROM ledger_synci_routes
            WHERE connection_id = ?
            ORDER BY stream_key ASC
            """,
            (cid,),
        ).fetchall()
        return {
            "connection_id": str(row["connection_id"]),
            "source_name": f"synci-conn:{row['connection_id']}",
            "ledger_id": str(row["ledger_id"]),
            "display_name": str(row["display_name"]),
            "token_hint": str(row["token_hint"]),
            "min_interval_hours": float(row["min_interval_hours"]),
            "status": str(row["status"]),
            "token_revoked": int(row["token_enc_len"] or 0) == 0,
            "created_by": str(row["created_by"]),
            "updated_by": str(row["updated_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "routes": [
                {
                    "stream_key": str(rr["stream_key"]),
                    "account_id": str(rr["account_id"]),
                    "provider": str(rr["provider"]),
                    "owner_scope": str(rr["owner_scope"]),
                    "active": bool(rr["active"]),
                    "updated_by": str(rr["updated_by"]),
                    "updated_at": str(rr["updated_at"]),
                }
                for rr in routes
            ],
        }

    def get_synci_connection(
        self,
        connection_id: str,
        *,
        ledger_id: str | None = None,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        require_owner: bool = False,
    ) -> dict[str, Any] | None:
        cid = (connection_id or "").strip()
        if not cid:
            return None
        with self._read_snapshot() as conn:
            if require_owner:
                if not ledger_id or not actor:
                    raise PermissionError("forbidden_ledger: Workspace owner role required.")
                self._require_synci_owner_conn(
                    conn,
                    ledger_id.strip().lower(),
                    _normalize_person(actor),
                    actor_groups=actor_groups,
                    require_ledger_groups=require_ledger_groups,
                )
            return self._get_synci_connection_conn(conn, cid, ledger_id=ledger_id)

    def get_synci_connection_token(
        self,
        connection_id: str,
        ledger_id: str,
        *,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
        keys: tuple[bytes, ...] | None = None,
    ) -> str:
        cid = (connection_id or "").strip()
        lid = ledger_id.strip().lower()
        clean_actor = _normalize_person(actor) if actor is not None else None
        with self._read_snapshot() as conn:
            if clean_actor is not None:
                self._require_synci_owner_conn(
                    conn,
                    lid,
                    clean_actor,
                    actor_groups=actor_groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=enforce_ledger_access,
                )
            row = conn.execute(
                "SELECT token_enc, created_by FROM ledger_synci_connections WHERE connection_id = ? AND ledger_id = ?",
                (cid, lid),
            ).fetchone()
            if row is None:
                raise KeyError(cid)
            raw_enc = bytes(row["token_enc"] or b"")
            if not raw_enc:
                raise SynciTokenRevokedError(
                    "Synci token was revoked when its contributor left the workspace — rotate with a new API token to resume."
                )
            lrow = conn.execute("SELECT required_group, status FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
            if lrow is None or str(lrow["status"] or "").strip().lower() != "active":
                raise SynciTokenRevokedError(
                    f"Workspace {lid!r} is not active."
                )
            creator = str(row["created_by"] or "").strip().lower()
            if creator and creator != "system":
                if self._is_user_suspended_conn(conn, creator):
                    raise SynciTokenRevokedError(
                        "Synci token contributor is suspended — rotate with a new API token to resume."
                    )
                req_group = str(lrow["required_group"] or "").strip()
                has_members, creator_role, _ = self._ledger_member_info(conn, lid, creator)
                if (req_group == ACL_REQUIRED_GROUP_SENTINEL or has_members) and creator_role is None:
                    raise SynciTokenRevokedError(
                        "Synci token contributor left the workspace — rotate with a new API token to resume."
                    )
            return decrypt_secret(raw_enc, aad=self._synci_aad(lid, cid), keys=keys)

    def _require_synci_owner_conn(
        self,
        conn: sqlite3.Connection,
        lid: str,
        who: str,
        *,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> sqlite3.Row:
        """Revalidate active non-suspended owner authorization (including group rules) inside a transaction."""
        lrow = self._get_ledger_row(conn, lid)
        if enforce_ledger_access or actor_groups is not None or require_ledger_groups:
            group_set = (
                {g.strip() for g in actor_groups if g and g.strip()} if actor_groups is not None else None
            )
            self._evaluate_ledger_access_conn(
                conn,
                lrow,
                who,
                group_set,
                require_groups=require_ledger_groups,
                min_role="owner",
            )
            return lrow
        if self._is_user_suspended_conn(conn, who):
            raise PermissionError(f"User {who!r} is suspended.")
        req_group = str(lrow["required_group"] or "").strip()
        has_members, role, _ = self._ledger_member_info(conn, lid, who)
        if req_group == ACL_REQUIRED_GROUP_SENTINEL or has_members:
            if role != "owner":
                raise PermissionError(f"Actor {who!r} is not an owner of ledger {lid!r}.")
        return lrow

    def create_synci_connection(
        self,
        ledger_id: str,
        *,
        token: str,
        display_name: str = "Synci",
        min_interval_hours: float = 12.0,
        actor: str,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
        keys: tuple[bytes, ...] | None = None,
    ) -> dict[str, Any]:
        lid = ledger_id.strip().lower()
        who = _normalize_person(actor)
        clean_token = (token or "").strip()
        if not clean_token:
            raise ValueError("Synci API token must not be empty.")
        clean_name = (display_name or "Synci").strip()[:80] or "Synci"
        interval = max(1.0, min(168.0, float(min_interval_hours)))
        cid = f"synci_{secrets.token_hex(6)}"
        token_enc = encrypt_secret(clean_token, aad=self._synci_aad(lid, cid), keys=keys)
        token_hint = mask_secret_hint(clean_token)
        now = utc_now_iso()
        with self._tx() as conn:
            self._require_synci_owner_conn(
                conn,
                lid,
                who,
                actor_groups=actor_groups,
                require_ledger_groups=require_ledger_groups,
                enforce_ledger_access=enforce_ledger_access,
            )
            conn.execute(
                """
                INSERT INTO ledger_synci_connections (
                    connection_id, ledger_id, display_name, token_enc, token_hint,
                    min_interval_hours, status, created_by, updated_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (cid, lid, clean_name, token_enc, token_hint, interval, who, who, now, now),
            )
            return self._get_synci_connection_conn(conn, cid, ledger_id=lid) or {}

    def update_synci_connection(
        self,
        ledger_id: str,
        connection_id: str,
        *,
        actor: str,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
        display_name: str | None = None,
        token: str | None = None,
        min_interval_hours: float | None = None,
        status: str | None = None,
        keys: tuple[bytes, ...] | None = None,
    ) -> dict[str, Any]:
        lid = ledger_id.strip().lower()
        cid = (connection_id or "").strip()
        who = _normalize_person(actor)
        now = utc_now_iso()
        with self._tx() as conn:
            self._require_synci_owner_conn(
                conn,
                lid,
                who,
                actor_groups=actor_groups,
                require_ledger_groups=require_ledger_groups,
                enforce_ledger_access=enforce_ledger_access,
            )
            row = conn.execute(
                "SELECT * FROM ledger_synci_connections WHERE connection_id = ? AND ledger_id = ?",
                (cid, lid),
            ).fetchone()
            if row is None:
                raise KeyError(cid)
            new_name = (
                (display_name.strip()[:80] or "Synci") if display_name is not None else str(row["display_name"])
            )
            new_interval = (
                max(1.0, min(168.0, float(min_interval_hours)))
                if min_interval_hours is not None
                else float(row["min_interval_hours"])
            )
            new_status = str(row["status"])
            if status is not None:
                clean_status = status.strip().lower()
                if clean_status == "paused":
                    clean_status = "disabled"
                if clean_status not in ("active", "disabled"):
                    raise ValueError(f"Invalid Synci connection status: {status!r}")
                new_status = clean_status
            was_revoked = len(bytes(row["token_enc"] or b"")) == 0
            new_created_by = str(row["created_by"])
            if token is not None and token.strip():
                clean_token = token.strip()
                new_token_enc = encrypt_secret(clean_token, aad=self._synci_aad(lid, cid), keys=keys)
                new_token_hint = mask_secret_hint(clean_token)
                new_created_by = who
            else:
                if was_revoked and new_status == "active":
                    raise ValueError(
                        "Cannot re-enable a revoked Synci connection without supplying a new API token."
                    )
                new_token_enc = bytes(row["token_enc"])
                new_token_hint = str(row["token_hint"])
            conn.execute(
                """
                UPDATE ledger_synci_connections
                SET display_name = ?, token_enc = ?, token_hint = ?, min_interval_hours = ?,
                    status = ?, created_by = ?, updated_by = ?, updated_at = ?
                WHERE connection_id = ? AND ledger_id = ?
                """,
                (new_name, new_token_enc, new_token_hint, new_interval, new_status, new_created_by, who, now, cid, lid),
            )
            return self._get_synci_connection_conn(conn, cid, ledger_id=lid) or {}

    def delete_synci_connection(
        self,
        ledger_id: str,
        connection_id: str,
        *,
        actor: str | None = None,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
    ) -> bool:
        lid = ledger_id.strip().lower()
        cid = (connection_id or "").strip()
        who = _normalize_person(actor) if actor is not None else None
        with self._tx() as conn:
            if who is not None:
                self._require_synci_owner_conn(
                    conn,
                    lid,
                    who,
                    actor_groups=actor_groups,
                    require_ledger_groups=require_ledger_groups,
                    enforce_ledger_access=enforce_ledger_access,
                )
            cur = conn.execute(
                "DELETE FROM ledger_synci_connections WHERE connection_id = ? AND ledger_id = ?",
                (cid, lid),
            )
            return cur.rowcount > 0

    def save_synci_routes(
        self,
        ledger_id: str,
        connection_id: str,
        routes: Sequence[dict[str, Any]],
        *,
        actor: str,
        actor_groups: Iterable[str] | None = None,
        require_ledger_groups: bool = False,
        enforce_ledger_access: bool = False,
        new_accounts: Sequence[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Atomically create any requested accounts and upsert stream routes for one Synci connection."""
        lid = ledger_id.strip().lower()
        cid = (connection_id or "").strip()
        who = _normalize_person(actor)
        now = utc_now_iso()
        created_any = False
        seen_stream_keys: set[str] = set()
        replaces_keys: set[str] = set()
        rep_pairs: list[tuple[str, str]] = []
        alt_cid_pairs: list[tuple[str, str]] = []
        incoming_accts: dict[str, str] = {}
        for item in routes:
            sk = str(item.get("stream_key") or "").strip().lower()
            if not sk or len(sk) > 128:
                raise ValueError(f"Invalid stream_key: {sk!r}")
            if sk in seen_stream_keys:
                raise ValueError(f"Duplicate stream_key in routes payload: {sk!r}")
            seen_stream_keys.add(sk)
            incoming_accts[sk] = str(item.get("account_id") or "").strip()
            rep = str(item.get("replaces_stream_key") or "").strip().lower()
            if rep and rep != sk:
                rep_pairs.append((sk, rep))
            alt_cid = str(item.get("synci_connection_id") or "").strip().lower()
            if alt_cid and alt_cid != sk:
                alt_cid_pairs.append((sk, alt_cid))
        with self._tx() as conn:
            self._require_synci_owner_conn(
                conn,
                lid,
                who,
                actor_groups=actor_groups,
                require_ledger_groups=require_ledger_groups,
                enforce_ledger_access=enforce_ledger_access,
            )
            exists = conn.execute(
                "SELECT 1 FROM ledger_synci_connections WHERE connection_id = ? AND ledger_id = ?",
                (cid, lid),
            ).fetchone()
            if exists is None:
                raise KeyError(cid)
            for acct_spec in new_accounts or ():
                self._upsert_account_conn(
                    conn,
                    account_id=str(acct_spec["account_id"]),
                    ledger_id=lid,
                    institution=str(acct_spec["institution"]),
                    display_name=str(acct_spec["display_name"]),
                    owner_scope=str(acct_spec.get("owner_scope") or "ledger"),
                    owner_person=None,
                    created_by=who,
                    account_class=str(acct_spec.get("account_class") or "cash"),
                    channel=str(acct_spec.get("channel") or "synci"),
                    secondary_channel=None,
                    close_cadence=str(acct_spec.get("cadence") or "monthly"),
                    acquisition_cadence=str(acct_spec.get("acquisition_cadence") or "daily"),
                    lag_months=int(acct_spec.get("lag_months", 0)),
                    currency=str(acct_spec.get("currency") or ""),
                    provider=str(acct_spec.get("provider") or "synci"),
                    now=now,
                    insert_only=True,
                )
                created_any = True
            prev_routes = {
                str(rr["stream_key"]).strip().lower(): (bool(rr["active"]), str(rr["account_id"] or "").strip())
                for rr in conn.execute(
                    "SELECT stream_key, active, account_id FROM ledger_synci_routes WHERE connection_id = ?",
                    (cid,),
                ).fetchall()
            }
            sname = f"synci-conn:{cid}"
            cp_row = conn.execute(
                "SELECT checkpoint_json FROM source_checkpoints WHERE source_name = ? AND ledger_id = ?",
                (sname, lid),
            ).fetchone()
            cp_obj: dict[str, Any] | None = None
            if cp_row is not None:
                try:
                    parsed_cp = json.loads(cp_row["checkpoint_json"] or "{}")
                    if isinstance(parsed_cp, dict):
                        cp_obj = parsed_cp
                except ValueError:
                    cp_obj = {}
            cp_slug_cids: dict[str, set[str]] = {}
            if isinstance(cp_obj, dict):
                cp_slug_hist = cp_obj.get("slug_history")
                if isinstance(cp_slug_hist, dict):
                    for raw_slug, raw_cids in cp_slug_hist.items():
                        slug_l = str(raw_slug or "").strip().lower()
                        if slug_l and isinstance(raw_cids, list):
                            for raw_cid in raw_cids:
                                cid_l = str(raw_cid or "").strip().lower()
                                if cid_l:
                                    cp_slug_cids.setdefault(slug_l, set()).add(cid_l)
                cp_conn_slugs = cp_obj.get("conn_slugs")
                if isinstance(cp_conn_slugs, dict):
                    for raw_cid, raw_slug in cp_conn_slugs.items():
                        cid_l = str(raw_cid or "").strip().lower()
                        slug_l = str(raw_slug or "").strip().lower()
                        if cid_l and slug_l:
                            cp_slug_cids.setdefault(slug_l, set()).add(cid_l)
                    for raw_cid, raw_slug in cp_conn_slugs.items():
                        cid_l = str(raw_cid or "").strip().lower()
                        slug_l = str(raw_slug or "").strip().lower()
                        if not cid_l or not slug_l or cid_l == slug_l:
                            continue
                        # Only auto-clean a checkpoint-derived alias when the slug maps uniquely
                        # to one connection and both keys target the exact same account (never
                        # delete another account's route).
                        if len(cp_slug_cids.get(slug_l, set())) != 1:
                            continue
                        if cid_l in seen_stream_keys and slug_l in prev_routes:
                            if incoming_accts.get(cid_l) and prev_routes[slug_l][1] == incoming_accts.get(cid_l):
                                replaces_keys.add(slug_l)
                        if slug_l in seen_stream_keys and cid_l in prev_routes:
                            if incoming_accts.get(slug_l) and prev_routes[cid_l][1] == incoming_accts.get(slug_l):
                                replaces_keys.add(cid_l)
            rep_sources: dict[str, set[str]] = {}
            for sk_key, rep_key in rep_pairs:
                rep_sources.setdefault(rep_key, set()).add(sk_key)
            for sk_key, rep_key in rep_pairs:
                if rep_key not in prev_routes:
                    continue
                known_cids = cp_slug_cids.get(rep_key, set())
                # Never delete a legacy suffix route while a known sibling connection sharing that
                # suffix is absent from this save payload.
                if not known_cids.issubset(seen_stream_keys):
                    continue
                same_acct = bool(incoming_accts.get(sk_key)) and prev_routes[rep_key][1] == incoming_accts.get(sk_key)
                all_colliding_replaced = len(rep_sources.get(rep_key, set())) >= 2
                if same_acct or all_colliding_replaced:
                    replaces_keys.add(rep_key)
            for sk_key, alt_cid in alt_cid_pairs:
                if (
                    alt_cid in prev_routes
                    and incoming_accts.get(sk_key)
                    and prev_routes[alt_cid][1] == incoming_accts.get(sk_key)
                    and (sk_key not in prev_routes or prev_routes[sk_key][1] == prev_routes[alt_cid][1])
                ):
                    replaces_keys.add(alt_cid)
            for stale_key in sorted(replaces_keys - seen_stream_keys):
                conn.execute(
                    "DELETE FROM ledger_synci_routes WHERE connection_id = ? AND LOWER(stream_key) = ?",
                    (cid, stale_key),
                )
            streams_to_reset: set[str] = set()
            for item in routes:
                stream_key = str(item.get("stream_key") or "").strip().lower()
                if not stream_key or len(stream_key) > 128:
                    raise ValueError(f"Invalid stream_key: {stream_key!r}")
                active = bool(item.get("active", True))
                account_id = str(item.get("account_id") or "").strip()
                provider = str(item.get("provider") or "synci").strip().lower() or "synci"
                scope = str(item.get("owner_scope") or "ledger").strip().lower()
                if scope != "ledger":
                    raise PermissionError("DB-backed Synci routes must use owner_scope='ledger'.")
                if active:
                    if not account_id or account_id.lower().startswith("unmapped:"):
                        raise ValueError(f"Active route {stream_key!r} requires a valid account_id.")
                    acct_row = conn.execute(
                        "SELECT ledger_id, owner_scope, owner_person, provider FROM accounts WHERE account_id = ?",
                        (account_id,),
                    ).fetchone()
                    if acct_row is None or str(acct_row["ledger_id"]).strip().lower() != lid:
                        raise PermissionError(f"Account {account_id!r} is not in ledger {lid!r}.")
                    acct_scope = str(acct_row["owner_scope"] or "").strip().lower()
                    if acct_scope != "ledger":
                        raise PermissionError(
                            f"Account {account_id!r} is not ledger-scoped and cannot be bound to a shared Synci route."
                        )
                    if not item.get("provider") and acct_row["provider"]:
                        provider = str(acct_row["provider"]).strip().lower() or provider
                    prev = prev_routes.get(stream_key)
                    if prev is None or (not prev[0]) or prev[1] != account_id:
                        streams_to_reset.add(stream_key)
                conn.execute(
                    """
                    INSERT INTO ledger_synci_routes (
                        connection_id, ledger_id, stream_key, account_id, provider,
                        owner_scope, active, updated_by, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(connection_id, stream_key) DO UPDATE SET
                        account_id = excluded.account_id,
                        provider = excluded.provider,
                        owner_scope = excluded.owner_scope,
                        active = excluded.active,
                        updated_by = excluded.updated_by,
                        updated_at = excluded.updated_at
                    """,
                    (cid, lid, stream_key, account_id, provider, scope, 1 if active else 0, who, now),
                )
            seeded_slugs: dict[str, str] = {}
            for sk_key, alt_cid in alt_cid_pairs:
                seeded_slugs[alt_cid] = sk_key
            for sk_key, rep_key in rep_pairs:
                seeded_slugs[sk_key] = rep_key
            if streams_to_reset or seeded_slugs:
                sname = f"synci-conn:{cid}"
                cp_row = conn.execute(
                    "SELECT checkpoint_json FROM source_checkpoints WHERE source_name = ? AND ledger_id = ?",
                    (sname, lid),
                ).fetchone()
                cp_exists = cp_row is not None
                if cp_row is not None:
                    try:
                        parsed = json.loads(cp_row["checkpoint_json"] or "{}")
                        cp_obj = parsed if isinstance(parsed, dict) else {}
                    except ValueError:
                        cp_obj = {}
                else:
                    cp_obj = {}
                changed = False
                if seeded_slugs:
                    raw_cs = cp_obj.get("conn_slugs")
                    conn_slugs_map = dict(raw_cs) if isinstance(raw_cs, dict) else {}
                    existing_cids_l = {str(k).strip().lower() for k in conn_slugs_map}
                    raw_sh = cp_obj.get("slug_history")
                    slug_hist_map: dict[str, set[str]] = {}
                    if isinstance(raw_sh, dict):
                        for h_slug, h_cids in raw_sh.items():
                            hs_l = str(h_slug or "").strip().lower()
                            if hs_l and isinstance(h_cids, list):
                                for hc in h_cids:
                                    hc_l = str(hc or "").strip().lower()
                                    if hc_l:
                                        slug_hist_map.setdefault(hs_l, set()).add(hc_l)
                    for e_cid, e_slug in conn_slugs_map.items():
                        ec_l = str(e_cid or "").strip().lower()
                        es_l = str(e_slug or "").strip().lower()
                        if ec_l and es_l:
                            slug_hist_map.setdefault(es_l, set()).add(ec_l)
                    for s_cid, s_slug in seeded_slugs.items():
                        if s_cid not in existing_cids_l:
                            conn_slugs_map[s_cid] = s_slug
                            existing_cids_l.add(s_cid)
                            changed = True
                        if s_cid not in slug_hist_map.get(s_slug, set()):
                            slug_hist_map.setdefault(s_slug, set()).add(s_cid)
                            changed = True
                    if changed:
                        cp_obj["conn_slugs"] = conn_slugs_map
                        cp_obj["slug_history"] = {k: sorted(v) for k, v in sorted(slug_hist_map.items()) if v}
                if streams_to_reset and cp_exists:
                    keys_to_drop = set(streams_to_reset)
                    conn_slugs = cp_obj.get("conn_slugs")
                    if isinstance(conn_slugs, dict):
                        for raw_cid, raw_slug in conn_slugs.items():
                            if str(raw_slug or "").strip().lower() in streams_to_reset:
                                keys_to_drop.add(str(raw_cid))
                    for field in (
                        "watermarks",
                        "content_hashes",
                        "written_at",
                        "state_versions",
                        "routed_conns",
                        "last_unmapped_alert_at",
                    ):
                        bucket = cp_obj.get(field)
                        if isinstance(bucket, dict):
                            for k in list(bucket.keys()):
                                if k in keys_to_drop or str(k).strip().lower() in streams_to_reset:
                                    bucket.pop(k, None)
                                    changed = True
                    # Always record pending_full_pull so even legacy checkpoints without
                    # conn_slugs perform a full historical pull on the next sync.
                    existing_pending = {
                        str(x).strip().lower()
                        for x in (cp_obj.get("pending_full_pull") or [])
                        if str(x).strip()
                    }
                    updated_pending = sorted(existing_pending | streams_to_reset)
                    if updated_pending != sorted(existing_pending):
                        cp_obj["pending_full_pull"] = updated_pending
                        changed = True
                if changed:
                    cp_obj["route_seed_rev"] = int(cp_obj.get("route_seed_rev") or 0) + 1
                    if cp_exists:
                        conn.execute(
                            """
                            UPDATE source_checkpoints
                            SET checkpoint_json = ?, updated_at = ?
                            WHERE source_name = ? AND ledger_id = ?
                            """,
                            (json.dumps(cp_obj, sort_keys=True), now, sname, lid),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT INTO source_checkpoints (source_name, ledger_id, checkpoint_json, last_run_id, updated_at)
                            VALUES (?, ?, ?, NULL, ?)
                            ON CONFLICT(source_name) DO UPDATE SET
                                ledger_id = excluded.ledger_id,
                                checkpoint_json = excluded.checkpoint_json,
                                updated_at = excluded.updated_at
                            """,
                            (sname, lid, json.dumps(cp_obj, sort_keys=True), now),
                        )
        if created_any:
            self.export_catalog_yaml()
        conn_info = self.get_synci_connection(cid, ledger_id=lid)
        return list((conn_info or {}).get("routes") or [])

    def list_active_synci_connections_all(
        self,
        *,
        ledger_id: str | None = None,
        keys: tuple[bytes, ...] | None = None,
    ) -> list[dict[str, Any]]:
        """Internal worker helper returning active DB-backed Synci connections with decrypted tokens."""
        with self._read_conn() as conn:
            if ledger_id is not None:
                rows = conn.execute(
                    "SELECT * FROM ledger_synci_connections WHERE status = 'active' AND ledger_id = ? ORDER BY connection_id",
                    (ledger_id.strip().lower(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ledger_synci_connections WHERE status = 'active' ORDER BY ledger_id, connection_id"
                ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                cid = str(row["connection_id"])
                lid = str(row["ledger_id"])
                raw_enc = bytes(row["token_enc"] or b"")
                if not raw_enc:
                    continue
                lrow = conn.execute("SELECT required_group, status FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
                if lrow is None or str(lrow["status"] or "").strip().lower() != "active":
                    continue
                creator = str(row["created_by"] or "").strip().lower()
                if creator and creator != "system":
                    if self._is_user_suspended_conn(conn, creator):
                        continue
                    req_group = str(lrow["required_group"] or "").strip()
                    has_members, creator_role, _ = self._ledger_member_info(conn, lid, creator)
                    if (req_group == ACL_REQUIRED_GROUP_SENTINEL or has_members) and creator_role is None:
                        continue
                try:
                    token = decrypt_secret(raw_enc, aad=self._synci_aad(lid, cid), keys=keys)
                except SecretDecryptionError as exc:
                    logging.getLogger("accounts_library.store").warning(
                        "Skipping undecryptable Synci connection %s in ledger %s: %s",
                        cid,
                        lid,
                        exc,
                    )
                    continue
                rrows = conn.execute(
                    "SELECT stream_key, account_id, provider, owner_scope, active FROM ledger_synci_routes WHERE connection_id = ?",
                    (cid,),
                ).fetchall()
                routes = {
                    str(rr["stream_key"]): {
                        "account_id": str(rr["account_id"]),
                        "provider": str(rr["provider"]),
                        "owner_scope": str(rr["owner_scope"]),
                        "active": bool(rr["active"]),
                    }
                    for rr in rrows
                }
                out.append(
                    {
                        "connection_id": cid,
                        "source_name": f"synci-conn:{cid}",
                        "ledger_id": lid,
                        "display_name": str(row["display_name"]),
                        "token": token,
                        "token_enc_sha256": hashlib.sha256(raw_enc).hexdigest(),
                        "min_interval_hours": float(row["min_interval_hours"]),
                        "routes": routes,
                    }
                )
            return out

    def get_checkpoint(self, source_name: str) -> dict[str, Any]:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT checkpoint_json FROM source_checkpoints WHERE source_name = ?",
                (source_name,),
            ).fetchone()
            if row is None:
                return {}
            try:
                parsed = json.loads(row["checkpoint_json"])
                return parsed if isinstance(parsed, dict) else {}
            except ValueError:
                return {}

    def _is_synci_connection_active_conn(
        self,
        conn: sqlite3.Connection,
        connection_id: str,
        ledger_id: str,
        *,
        expected_token_enc_sha256: str | None = None,
    ) -> bool:
        cid = (connection_id or "").strip()
        lid = (ledger_id or "").strip().lower()
        if not cid or not lid:
            return False
        row = conn.execute(
            """
            SELECT status, token_enc, created_by
            FROM ledger_synci_connections
            WHERE connection_id = ? AND ledger_id = ?
            """,
            (cid, lid),
        ).fetchone()
        if row is None or str(row["status"] or "") != "active":
            return False
        raw_enc = bytes(row["token_enc"] or b"")
        if not raw_enc:
            return False
        if expected_token_enc_sha256 and hashlib.sha256(raw_enc).hexdigest() != expected_token_enc_sha256:
            return False
        lrow = conn.execute("SELECT required_group, status FROM ledgers WHERE ledger_id = ?", (lid,)).fetchone()
        if lrow is None or str(lrow["status"] or "").strip().lower() != "active":
            return False
        creator = str(row["created_by"] or "").strip().lower()
        if creator and creator != "system":
            if self._is_user_suspended_conn(conn, creator):
                return False
            req_group = str(lrow["required_group"] or "").strip()
            has_members, creator_role, _ = self._ledger_member_info(conn, lid, creator)
            if (req_group == ACL_REQUIRED_GROUP_SENTINEL or has_members) and creator_role is None:
                return False
        return True

    def _is_synci_route_active_conn(
        self,
        conn: sqlite3.Connection,
        connection_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_account_id: str,
        expected_owner_scope: str,
        synci_item_conn_id: str | None = None,
    ) -> bool:
        cid = (connection_id or "").strip()
        lid = (ledger_id or "").strip().lower()
        sk = (stream_key or "").strip().lower()
        exp_acct = (expected_account_id or "").strip()
        exp_scope = _normalize_scope(expected_owner_scope)
        if not cid or not lid or not sk or not exp_acct:
            return False
        row = conn.execute(
            """
            SELECT account_id, owner_scope, active
            FROM ledger_synci_routes
            WHERE connection_id = ? AND ledger_id = ? AND LOWER(stream_key) = ?
            """,
            (cid, lid, sk),
        ).fetchone()
        if row is None or int(row["active"] or 0) != 1:
            return False
        if str(row["account_id"] or "").strip() != exp_acct:
            return False
        if _normalize_scope(str(row["owner_scope"] or "ledger")) != exp_scope:
            return False
        # When matched via a legacy suffix slug rather than the unambiguous Synci connection ID,
        # reject the capture if live routes or live checkpoint identity/collision history bind
        # this slug to a different Synci connection ID or if a dedicated route for this connection ID exists.
        item_cid = (synci_item_conn_id or "").strip().lower()
        if item_cid and item_cid != sk:
            if (
                conn.execute(
                    """
                    SELECT 1 FROM ledger_synci_routes
                    WHERE connection_id = ? AND ledger_id = ? AND LOWER(stream_key) = ?
                    """,
                    (cid, lid, item_cid),
                ).fetchone()
                is not None
            ):
                return False
            cp_row = conn.execute(
                "SELECT checkpoint_json FROM source_checkpoints WHERE source_name = ? AND ledger_id = ?",
                (f"synci-conn:{cid}", lid),
            ).fetchone()
            if cp_row is not None:
                try:
                    live_cp = json.loads(cp_row["checkpoint_json"] or "{}")
                except ValueError:
                    live_cp = {}
                if isinstance(live_cp, dict):
                    known_cids_for_slug: set[str] = set()
                    live_cs = live_cp.get("conn_slugs")
                    if isinstance(live_cs, dict):
                        for k_cid, k_slug in live_cs.items():
                            kc_l = str(k_cid or "").strip().lower()
                            ks_l = str(k_slug or "").strip().lower()
                            if kc_l and ks_l == sk:
                                known_cids_for_slug.add(kc_l)
                    live_hist = live_cp.get("slug_history")
                    if isinstance(live_hist, dict):
                        for h_slug, h_cids in live_hist.items():
                            if str(h_slug or "").strip().lower() == sk and isinstance(h_cids, list):
                                for hc in h_cids:
                                    hc_l = str(hc or "").strip().lower()
                                    if hc_l:
                                        known_cids_for_slug.add(hc_l)
                    if known_cids_for_slug - {item_cid}:
                        return False
        return True

    def is_synci_connection_active(
        self,
        connection_id: str,
        ledger_id: str,
        *,
        expected_token_enc_sha256: str | None = None,
    ) -> bool:
        with self._read_conn() as conn:
            return self._is_synci_connection_active_conn(
                conn,
                connection_id,
                ledger_id,
                expected_token_enc_sha256=expected_token_enc_sha256,
            )

    def set_checkpoint(
        self,
        source_name: str,
        ledger_id: str,
        checkpoint: dict[str, Any],
        *,
        last_run_id: str | None = None,
        require_active_synci_connection_id: str | None = None,
        require_active_synci_token_sha256: str | None = None,
    ) -> None:
        now = utc_now_iso()
        lid = ledger_id.strip().lower()
        merged_cp = dict(checkpoint)
        with self._tx() as conn:
            lrow = self._get_ledger_row(conn, lid)
            if require_active_synci_connection_id:
                if not self._is_synci_connection_active_conn(
                    conn,
                    require_active_synci_connection_id,
                    lid,
                    expected_token_enc_sha256=require_active_synci_token_sha256,
                ):
                    raise SynciTokenRevokedError(
                        f"Synci connection {require_active_synci_connection_id!r} is inactive or revoked."
                    )
            elif source_name.startswith("synci-conn:") and str(lrow["status"] or "").strip().lower() != "active":
                raise SynciTokenRevokedError(
                    f"Workspace {lid!r} is not active."
                )
            if source_name.startswith("synci-conn:"):
                cid_part = source_name.split(":", 1)[1].strip()
                live_row = conn.execute(
                    "SELECT checkpoint_json FROM source_checkpoints WHERE source_name = ? AND ledger_id = ?",
                    (source_name, lid),
                ).fetchone()
                live_cp: dict[str, Any] = {}
                if live_row is not None:
                    try:
                        parsed = json.loads(live_row["checkpoint_json"] or "{}")
                        if isinstance(parsed, dict):
                            live_cp = parsed
                    except ValueError:
                        live_cp = {}
                live_rev = int(live_cp.get("route_seed_rev") or 0)
                inc_rev = int(merged_cp.get("route_seed_rev") or 0)
                concurrent_seed = live_rev > inc_rev
                if live_rev > inc_rev or live_rev > 0 and "route_seed_rev" not in merged_cp:
                    merged_cp["route_seed_rev"] = live_rev
                live_route_keys = {
                    str(r["stream_key"] or "").strip().lower()
                    for r in conn.execute(
                        "SELECT stream_key FROM ledger_synci_routes WHERE connection_id = ?",
                        (cid_part,),
                    ).fetchall()
                    if str(r["stream_key"] or "").strip()
                }
                merged_hist: dict[str, set[str]] = {}
                inc_hist_raw = merged_cp.get("slug_history")
                if isinstance(inc_hist_raw, dict):
                    for sk, cids in inc_hist_raw.items():
                        sk_l = str(sk or "").strip().lower()
                        if sk_l and isinstance(cids, list):
                            for c in cids:
                                c_l = str(c or "").strip().lower()
                                if c_l:
                                    merged_hist.setdefault(sk_l, set()).add(c_l)
                inc_cs = (
                    dict(merged_cp.get("conn_slugs") or {})
                    if isinstance(merged_cp.get("conn_slugs"), dict)
                    else {}
                )
                for c, s in inc_cs.items():
                    c_l = str(c or "").strip().lower()
                    s_l = str(s or "").strip().lower()
                    if c_l and s_l:
                        merged_hist.setdefault(s_l, set()).add(c_l)
                live_cs = live_cp.get("conn_slugs") if isinstance(live_cp.get("conn_slugs"), dict) else {}
                live_hist = live_cp.get("slug_history") if isinstance(live_cp.get("slug_history"), dict) else {}
                inc_cs_lower = {str(k).strip().lower() for k in inc_cs}
                for l_cid, l_slug in live_cs.items():
                    lc_l = str(l_cid or "").strip().lower()
                    ls_l = str(l_slug or "").strip().lower()
                    if not lc_l or not ls_l:
                        continue
                    if concurrent_seed or ls_l in live_route_keys or lc_l in live_route_keys:
                        if lc_l not in inc_cs_lower:
                            inc_cs[str(l_cid)] = str(l_slug)
                            inc_cs_lower.add(lc_l)
                        merged_hist.setdefault(ls_l, set()).add(lc_l)
                for l_slug, l_cids in live_hist.items():
                    ls_l = str(l_slug or "").strip().lower()
                    if not ls_l or not isinstance(l_cids, list):
                        continue
                    l_cids_l = {str(x or "").strip().lower() for x in l_cids if str(x or "").strip()}
                    if concurrent_seed or ls_l in live_route_keys or bool(l_cids_l & live_route_keys):
                        merged_hist.setdefault(ls_l, set()).update(l_cids_l)
                if inc_cs:
                    merged_cp["conn_slugs"] = inc_cs
                if merged_hist:
                    merged_cp["slug_history"] = {k: sorted(v) for k, v in sorted(merged_hist.items()) if v}
                if concurrent_seed:
                    live_pfp = {
                        str(x).strip().lower()
                        for x in (live_cp.get("pending_full_pull") or [])
                        if str(x).strip()
                    }
                    inc_pfp = {
                        str(x).strip().lower()
                        for x in (merged_cp.get("pending_full_pull") or [])
                        if str(x).strip()
                    }
                    if live_pfp | inc_pfp:
                        merged_cp["pending_full_pull"] = sorted(live_pfp | inc_pfp)
            conn.execute(
                """
                INSERT INTO source_checkpoints (source_name, ledger_id, checkpoint_json, last_run_id, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source_name) DO UPDATE SET
                    ledger_id = excluded.ledger_id,
                    checkpoint_json = excluded.checkpoint_json,
                    last_run_id = COALESCE(excluded.last_run_id, source_checkpoints.last_run_id),
                    updated_at = excluded.updated_at
                """,
                (source_name, lid, json.dumps(merged_cp, sort_keys=True), last_run_id, now),
            )

    def list_checkpoints(self, *, ledger_id: str | None = None) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            if ledger_id is not None:
                rows = conn.execute(
                    "SELECT source_name, ledger_id, checkpoint_json, last_run_id, updated_at "
                    "FROM source_checkpoints WHERE ledger_id = ? ORDER BY source_name",
                    (ledger_id.strip().lower(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT source_name, ledger_id, checkpoint_json, last_run_id, updated_at "
                    "FROM source_checkpoints ORDER BY source_name"
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    cp = json.loads(r["checkpoint_json"])
                except ValueError:
                    cp = {}
                out.append(
                    {
                        "source_name": r["source_name"],
                        "ledger_id": r["ledger_id"],
                        "checkpoint": cp,
                        "last_run_id": r["last_run_id"],
                        "updated_at": r["updated_at"],
                    }
                )
            return out

    def find_committed_window_file(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        window_id: str,
        file_id: str,
        source_sha256: str = "",
    ) -> str | None:
        """Return an active document_id already committed for `(window_id, file_id)` (or matching SHA in that window)."""
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT d.document_id, d.provenance_json, d.source_sha256
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ?
                  AND (? = '' OR d.source_sha256 = ?)
                ORDER BY d.captured_at DESC
                """,
                (lid, source_sha256, source_sha256),
            ).fetchall()
            for r in rows:
                try:
                    prov = json.loads(r["provenance_json"] or "{}")
                except ValueError:
                    continue
                if not isinstance(prov, dict):
                    continue
                if prov.get("window_id") == window_id and prov.get("file_id") == file_id:
                    return str(r["document_id"])
            return None

    @staticmethod
    def _find_stream_active_bindings_conn(
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        account_id: str,
        artifact_family: str,
        period_start: str | None,
        new_source_sha256: str,
        period_end: str | None = None,
        provider: str = "",
        new_doc_id: str | None = None,
        filename: str = "",
        provenance: dict[str, Any] | None = None,
        owner_scope: str = "ledger",
        uploaded_by: str = "",
    ) -> list[sqlite3.Row]:
        new_prov = provenance if isinstance(provenance, dict) else {}
        new_slot = _slot_identity_tuple(new_prov)
        new_art = new_slot[0]
        new_row_id = str(_prov_get(new_prov, "row_id") or "").strip()
        clean_ps = (period_start or "").strip() or None
        clean_pe = (period_end or "").strip() or None

        clauses = [
            "b.ledger_id = ?",
            "b.account_id = ?",
            "b.is_active = 1",
            "LOWER(d.channel) NOT IN ('upload', 'archive_import')",
            "b.source_sha256 != ?",
        ]
        params: list[Any] = [ledger_id, account_id, new_source_sha256]
        if clean_ps is not None:
            clauses.append("d.period_start = ?")
            params.append(clean_ps)
        else:
            if clean_pe is None:
                return []
            clauses.append("d.period_end = ?")
            params.append(clean_pe)
        if owner_scope == "private":
            if not uploaded_by:
                return []
            clauses.append("b.owner_scope = 'private'")
            clauses.append("b.uploaded_by = ?")
            params.append(uploaded_by)
        else:
            clauses.append("b.owner_scope = ?")
            params.append(owner_scope)
        if provider:
            clauses.append("d.provider = ?")
            params.append(provider)
        if artifact_family:
            clauses.append("d.artifact_family = ?")
            params.append(artifact_family)
        if new_doc_id:
            clauses.append("d.document_id != ?")
            params.append(new_doc_id)

        rows = conn.execute(
            f"""
            SELECT b.binding_id, d.document_id, d.filename, d.provenance_json,
                   d.period_start, d.period_end, d.source_sha256, d.source_mime
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id
            WHERE {' AND '.join(clauses)}
            """,
            params,
        ).fetchall()
        matched: list[sqlite3.Row] = []
        for row in rows:
            try:
                old_prov = json.loads(row["provenance_json"] or "{}")
                if not isinstance(old_prov, dict):
                    old_prov = {}
            except ValueError:
                old_prov = {}
            old_slot = _slot_identity_tuple(old_prov)
            old_art = old_slot[0]
            if new_art and old_art:
                if new_slot != old_slot:
                    continue
            else:
                if new_slot[1:] != old_slot[1:]:
                    continue
                if clean_ps is not None and filename and str(row["filename"]) != filename:
                    continue
            if clean_ps is None:
                old_row_id = str(_prov_get(old_prov, "row_id") or "").strip()
                if new_row_id and old_row_id:
                    if new_row_id != old_row_id:
                        continue
                else:
                    if not filename or str(row["filename"]) != filename:
                        continue
            matched.append(row)
        return matched

    def _supersede_period_binding_conn(
        self,
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        account_id: str,
        artifact_family: str,
        period_start: str | None,
        period_end: str,
        new_source_sha256: str,
        provider: str = "",
        new_doc_id: str | None = None,
        filename: str = "",
        provenance: dict[str, Any] | None = None,
        owner_scope: str = "ledger",
        uploaded_by: str = "",
        now: str | None = None,
        require_all_binding_ids: set[str] | None = None,
        superseded_doc_ids_out: list[str] | None = None,
        force_reason: str | None = None,
        actor: str = "system",
    ) -> int:
        ts = now or utc_now_iso()
        new_prov = provenance if isinstance(provenance, dict) else {}
        new_slot = _slot_identity_tuple(new_prov)
        new_art = new_slot[0]
        new_row_id = str(_prov_get(new_prov, "row_id") or "").strip()
        new_rows = _prov_get(new_prov, "rows")
        new_obs = str(_prov_get(new_prov, "observed_start") or "").strip()
        clean_ps = (period_start or "").strip() or None
        clean_pe = (period_end or "").strip() or None
        if clean_pe is None:
            return 0

        clauses = [
            "b.ledger_id = ?",
            "b.account_id = ?",
            "b.is_active = 1",
            "LOWER(d.channel) NOT IN ('upload', 'archive_import')",
            "d.period_end IS NOT NULL",
            "d.period_end != ''",
            "b.source_sha256 != ?",
        ]
        params: list[Any] = [ledger_id, account_id, new_source_sha256]
        if clean_ps is not None:
            clauses.append("d.period_start = ?")
            clauses.append("d.period_end <= ?")
            params.extend([clean_ps, clean_pe])
        else:
            # Single-date statement: require exact period_end match (NEVER <=).
            clauses.append("d.period_end = ?")
            params.append(clean_pe)
        if owner_scope == "private":
            if not uploaded_by:
                return 0
            clauses.append("b.owner_scope = 'private'")
            clauses.append("b.uploaded_by = ?")
            params.append(uploaded_by)
        else:
            clauses.append("b.owner_scope = ?")
            params.append(owner_scope)
        if provider:
            clauses.append("d.provider = ?")
            params.append(provider)
        if artifact_family:
            clauses.append("d.artifact_family = ?")
            params.append(artifact_family)
        if new_doc_id:
            clauses.append("d.document_id != ?")
            params.append(new_doc_id)

        rows = conn.execute(
            f"""
            SELECT b.binding_id, b.source_sha256, d.document_id, d.filename, d.provenance_json
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id
            WHERE {' AND '.join(clauses)}
            """,
            params,
        ).fetchall()
        if not rows:
            return 0

        to_supersede: list[tuple[str, str, str]] = []
        for row in rows:
            try:
                old_prov = json.loads(row["provenance_json"] or "{}")
                if not isinstance(old_prov, dict):
                    old_prov = {}
            except ValueError:
                old_prov = {}

            old_slot = _slot_identity_tuple(old_prov)
            old_art = old_slot[0]
            if new_art and old_art:
                if new_slot != old_slot:
                    continue
            else:
                if new_slot[1:] != old_slot[1:]:
                    continue
                if clean_ps is not None and filename and str(row["filename"]) != filename:
                    continue

            if clean_ps is None:
                old_row_id = str(_prov_get(old_prov, "row_id") or "").strip()
                if new_row_id and old_row_id:
                    if new_row_id != old_row_id:
                        continue
                else:
                    if not filename or str(row["filename"]) != filename:
                        continue

            old_rows = _prov_get(old_prov, "rows")
            if isinstance(old_rows, int) and not isinstance(old_rows, bool):
                if not isinstance(new_rows, int) or isinstance(new_rows, bool) or new_rows < old_rows:
                    continue

            old_obs = str(_prov_get(old_prov, "observed_start") or "").strip()
            if old_obs and (not new_obs or new_obs > old_obs):
                continue

            to_supersede.append((str(row["binding_id"]), str(row["document_id"]), str(row["source_sha256"])))

        to_supersede_ids = {bnd_id for bnd_id, _, _ in to_supersede}
        if require_all_binding_ids is not None and not require_all_binding_ids.issubset(to_supersede_ids):
            return 0
        if not to_supersede:
            return 0

        with self._guard_consumer_pins_conn(
            conn,
            sha256s=[sha for _, _, sha in to_supersede],
            action="supersede",
            force_reason=force_reason,
            actor=actor,
            now=ts,
        ):
            for bnd_id, old_doc_id, _ in to_supersede:
                conn.execute(
                    "UPDATE document_bindings SET is_active = 0, superseded_by = ?, updated_at = ? WHERE binding_id = ?",
                    (new_doc_id, ts, bnd_id),
                )
                if superseded_doc_ids_out is not None and old_doc_id not in superseded_doc_ids_out:
                    superseded_doc_ids_out.append(old_doc_id)
        return len(to_supersede)

    def supersede_documents(
        self,
        superseded_by_doc_id: str,
        target_doc_ids: Iterable[str],
        *,
        dry_run: bool = True,
        force_reason: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Mark target documents' active bindings as superseded by `superseded_by_doc_id` (same ledger+account+scope only)."""
        sup_id = str(superseded_by_doc_id or "").strip()
        if not sup_id:
            raise ValueError("superseded_by_doc_id is required")
        cleaned_targets: list[str] = []
        for raw_id in target_doc_ids:
            tid = str(raw_id or "").strip()
            if tid and tid not in cleaned_targets:
                cleaned_targets.append(tid)
        if not cleaned_targets:
            raise ValueError("At least one target document_id is required")
        if sup_id in cleaned_targets:
            raise ValueError("A document cannot supersede itself")

        now = utc_now_iso()
        with self._tx() as conn:
            sup_row = conn.execute(
                "SELECT document_id, ledger_id, account_id, owner_scope, uploaded_by, filename FROM documents WHERE document_id = ?",
                (sup_id,),
            ).fetchone()
            if sup_row is None:
                raise KeyError(f"Superseding document not found: {sup_id}")
            sup_binding = conn.execute(
                """
                SELECT binding_id, ledger_id, account_id, owner_scope, uploaded_by
                FROM document_bindings
                WHERE document_id = ? AND is_active = 1
                ORDER BY updated_at DESC LIMIT 1
                """,
                (sup_id,),
            ).fetchone()
            if sup_binding is None:
                raise ValueError(f"Superseding document {sup_id} does not have an active binding")
            sup_ledger = str(sup_binding["ledger_id"])
            sup_account = str(sup_binding["account_id"])
            sup_scope = str(sup_binding["owner_scope"])
            sup_uploaded_by = str(sup_binding["uploaded_by"] or "").strip().lower()

            target_entries: list[tuple[sqlite3.Row, list[sqlite3.Row]]] = []
            for tid in cleaned_targets:
                trow = conn.execute(
                    "SELECT document_id, ledger_id, account_id, owner_scope, uploaded_by, filename FROM documents WHERE document_id = ?",
                    (tid,),
                ).fetchone()
                if trow is None:
                    raise KeyError(f"Target document not found: {tid}")
                if str(trow["ledger_id"]) != sup_ledger or str(trow["account_id"]) != sup_account:
                    raise ValueError(
                        f"Target document {tid} belongs to ({trow['ledger_id']}, {trow['account_id']}), "
                        f"expected ({sup_ledger}, {sup_account})"
                    )
                t_scope = str(trow["owner_scope"])
                t_uploaded_by = str(trow["uploaded_by"] or "").strip().lower()
                if t_scope != sup_scope:
                    raise ValueError(
                        f"Target document {tid} has owner_scope {t_scope!r}, expected {sup_scope!r}"
                    )
                if sup_scope == "private" and t_uploaded_by != sup_uploaded_by:
                    raise ValueError(
                        f"Target document {tid} is private to {t_uploaded_by!r}, expected {sup_uploaded_by!r}"
                    )
                active_rows = conn.execute(
                    """
                    SELECT binding_id, ledger_id, account_id, owner_scope, uploaded_by, source_sha256
                    FROM document_bindings
                    WHERE document_id = ? AND is_active = 1
                    """,
                    (tid,),
                ).fetchall()
                for b in active_rows:
                    b_scope = str(b["owner_scope"])
                    b_uploaded_by = str(b["uploaded_by"] or "").strip().lower()
                    if str(b["ledger_id"]) != sup_ledger or str(b["account_id"]) != sup_account:
                        raise ValueError(
                            f"Target binding {b['binding_id']} for document {tid} belongs to "
                            f"({b['ledger_id']}, {b['account_id']}), expected ({sup_ledger}, {sup_account})"
                        )
                    if b_scope != sup_scope:
                        raise ValueError(
                            f"Target binding {b['binding_id']} for document {tid} has owner_scope {b_scope!r}, "
                            f"expected {sup_scope!r}"
                        )
                    if sup_scope == "private" and b_uploaded_by != sup_uploaded_by:
                        raise ValueError(
                            f"Target binding {b['binding_id']} for document {tid} is private to {b_uploaded_by!r}, "
                            f"expected {sup_uploaded_by!r}"
                        )
                target_entries.append((trow, active_rows))

            results: list[dict[str, Any]] = []
            updated_count = 0
            cascaded_child_bindings: list[str] = []
            target_id_set = set(cleaned_targets)
            seen_child_binding_ids: set[str] = set()
            binding_ids_to_update: list[str] = []
            guarded_shas: list[str] = []
            for trow, active_rows in target_entries:
                tid = str(trow["document_id"])
                if active_rows:
                    updated_count += len(active_rows)
                    for b in active_rows:
                        binding_ids_to_update.append(str(b["binding_id"]))
                        guarded_shas.append(str(b["source_sha256"]))
                child_rows = conn.execute(
                    """
                    SELECT b.binding_id, b.source_sha256, d.document_id
                    FROM document_bindings b
                    JOIN documents d ON d.document_id = b.document_id
                    WHERE d.parent_document_id = ?
                      AND d.document_id != ?
                      AND b.ledger_id = ?
                      AND b.account_id = ?
                      AND b.owner_scope = ?
                      AND (? != 'private' OR b.uploaded_by = ?)
                      AND b.is_active = 1
                    """,
                    (tid, sup_id, sup_ledger, sup_account, sup_scope, sup_scope, sup_uploaded_by),
                ).fetchall()
                for cb in child_rows:
                    cid = str(cb["document_id"])
                    cbid = str(cb["binding_id"])
                    if cid in target_id_set or cbid in seen_child_binding_ids:
                        continue
                    seen_child_binding_ids.add(cbid)
                    cascaded_child_bindings.append(cbid)
                    binding_ids_to_update.append(cbid)
                    guarded_shas.append(str(cb["source_sha256"]))
                results.append(
                    {
                        "document_id": tid,
                        "filename": str(trow["filename"]),
                        "active_bindings": len(active_rows),
                        "updated": (len(active_rows) > 0 and not dry_run),
                    }
                )
            if not dry_run and binding_ids_to_update:
                with self._guard_consumer_pins_conn(
                    conn,
                    sha256s=guarded_shas,
                    action="supersede",
                    force_reason=force_reason,
                    actor=actor,
                    now=now,
                ):
                    for bnd_id in binding_ids_to_update:
                        conn.execute(
                            "UPDATE document_bindings SET is_active = 0, superseded_by = ?, updated_at = ? WHERE binding_id = ?",
                            (sup_id, now, bnd_id),
                        )
            total_with_children = updated_count + len(cascaded_child_bindings)
            return {
                "dry_run": bool(dry_run),
                "superseded_by": sup_id,
                "ledger_id": sup_ledger,
                "account_id": sup_account,
                "updated_count": total_with_children if not dry_run else 0,
                "would_update_count": total_with_children,
                "cascaded_child_count": len(cascaded_child_bindings),
                "targets": results,
            }

    def list_active_immutable_filenames(
        self,
        person: str,
        *,
        provider: str,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        max_bytes: int | None = None,
        today: date | None = None,
        limit: int = 500,
    ) -> list[str]:
        """Return active immutable statement filenames for a provider/account visible to `person`.

        Includes always-immutable families (`IMMUTABLE_KEY_ARTIFACT_FAMILIES`) plus completed-month
        exports from `COMPLETED_PERIOD_IMMUTABLE_FAMILIES` (`period_end < first_of_current_month`).
        Optionally scopes to documents overlapping `[from_date, to_date]` and caps total comma-joined
        UTF-8 byte length to `max_bytes`.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_provider = (provider or "").strip().lower()
        if not clean_provider:
            return []
        safe_limit = max(1, min(int(limit), 500))
        ref_today = today or date.today()
        cur_month_start = f"{ref_today.year:04d}-{ref_today.month:02d}-01"
        families = sorted(IMMUTABLE_KEY_ARTIFACT_FAMILIES)
        completed_families = sorted(COMPLETED_PERIOD_IMMUTABLE_FAMILIES)
        fam_placeholders = ",".join("?" for _ in families)
        comp_placeholders = ",".join("?" for _ in completed_families)
        clauses = [
            "b.is_active = 1",
            "b.ledger_id = ?",
            "LOWER(d.provider) = ?",
            "d.parent_document_id IS NULL",
            (
                f"(d.artifact_family IN ({fam_placeholders})"
                f" OR (d.artifact_family IN ({comp_placeholders})"
                f" AND COALESCE(d.period_end, '') != '' AND d.period_end < ?))"
            ),
            "(b.owner_scope = 'ledger' OR (b.owner_scope = 'private' AND b.uploaded_by = ?))",
        ]
        params: list[Any] = [lid, clean_provider, *families, *completed_families, cur_month_start, who]
        clean_acct = (account_id or "").strip()
        if clean_acct:
            clauses.append("b.account_id = ?")
            params.append(clean_acct)
        clean_from = (from_date or "").strip()[:10]
        clean_to = (to_date or "").strip()[:10]
        if clean_from:
            clauses.append("(COALESCE(d.period_end, '') = '' OR d.period_end >= ?)")
            params.append(clean_from)
        if clean_to:
            clauses.append("(COALESCE(d.period_start, '') = '' OR d.period_start <= ?)")
            params.append(clean_to)
        params.append(safe_limit)
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT DISTINCT d.filename
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE {' AND '.join(clauses)}
                ORDER BY COALESCE(d.period_end, '') DESC, d.captured_at DESC, d.filename ASC
                LIMIT ?
                """,
                params,
            ).fetchall()
        out: list[str] = []
        seen: set[str] = set()
        total_bytes = 0
        byte_cap = int(max_bytes) if (max_bytes is not None and int(max_bytes) > 0) else None
        for r in rows:
            raw = str(r["filename"] or "").strip()
            if not raw:
                continue
            base = Path(raw.replace("\\", "/")).name.strip()
            if not base or len(base) > 256 or "/" in base or "\\" in base or "\x00" in base:
                continue
            low = base.lower()
            if low in seen:
                continue
            item_bytes = len(base.encode("utf-8")) + (1 if out else 0)
            if byte_cap is not None and total_bytes + item_bytes > byte_cap:
                break
            seen.add(low)
            out.append(base)
            total_bytes += item_bytes
        return out

    def account_ids_for_filenames(
        self,
        person: str,
        *,
        provider: str,
        filenames: Sequence[str],
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> dict[str, str]:
        """Map held filenames (a runner's ``already_held`` skips) to the account their active binding is on.

        Only documents ``person`` can see in ``ledger_id`` count; a filename bound to several accounts
        (or to none) is left out, so callers never guess.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_provider = (provider or "").strip().lower()
        names = sorted({str(f).strip() for f in filenames if str(f or "").strip()})[:500]
        if not clean_provider or not names:
            return {}
        placeholders = ",".join("?" for _ in names)
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.filename AS filename, b.account_id AS account_id
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE b.is_active = 1
                  AND b.ledger_id = ?
                  AND LOWER(d.provider) = ?
                  AND d.filename IN ({placeholders})
                  AND (b.owner_scope = 'ledger' OR (b.owner_scope = 'private' AND b.uploaded_by = ?))
                """,
                [lid, clean_provider, *names, who],
            ).fetchall()
        found: dict[str, set[str]] = {}
        for r in rows:
            found.setdefault(str(r["filename"]), set()).add(str(r["account_id"]))
        return {name: next(iter(accts)) for name, accts in found.items() if len(accts) == 1}

    def latest_account_checks(
        self,
        person: str,
        *,
        account_ids: Sequence[str],
        ledger_id: str = DEFAULT_LEDGER_ID,
        scan_limit: int = 200,
    ) -> dict[str, dict[str, Any]]:
        """The newest full-listing check of each account: when it ran and how many documents it saw.

        Read from the ``account_checks`` a full-listing commit records on its capture event; only events
        ``person`` can see count, and only the requested accounts are returned.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        wanted = {str(a).strip() for a in account_ids if str(a or "").strip()}
        if wanted:
            visible = {str(a.get("account_id") or "") for a in self.list_accounts(who, ledger_id=lid)}
            wanted &= visible
        if not wanted:
            return {}
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT created_at, details_json
                FROM capture_events
                WHERE ledger_id = ?
                  AND (owner_scope = 'ledger' OR (owner_scope = 'private' AND actor = ?))
                  AND details_json LIKE '%"account_checks"%'
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (lid, who, max(1, min(int(scan_limit), 1000))),
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            try:
                details = json.loads(r["details_json"] or "{}")
            except (TypeError, ValueError):
                continue
            checks = details.get("account_checks") if isinstance(details, dict) else None
            if not isinstance(checks, dict):
                continue
            for aid, entry in checks.items():
                if aid in out or aid not in wanted or not isinstance(entry, dict):
                    continue
                try:
                    seen = max(0, int(entry.get("seen") or 0))
                    new = max(0, int(entry.get("new") or 0))
                except (TypeError, ValueError):
                    continue
                out[aid] = {"checked_at": str(r["created_at"] or ""), "seen": seen, "new": new}
            if len(out) == len(wanted):
                break
        return out

    def supersede_period_binding(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str,
        artifact_family: str,
        period_start: str,
        period_end: str,
        new_source_sha256: str,
        new_doc_id: str | None = None,
        owner_scope: str = "ledger",
        uploaded_by: str = "",
    ) -> int:
        """Deactivate older active bindings for the same periodic export slot while keeping old CAS blobs immutable."""
        lid = ledger_id.strip().lower()
        scope = _normalize_scope(owner_scope)
        clean_new_doc_id = str(new_doc_id).strip() or None if new_doc_id is not None else None
        with self._tx() as conn:
            return self._supersede_period_binding_conn(
                conn,
                ledger_id=lid,
                account_id=account_id,
                artifact_family=artifact_family,
                period_start=period_start,
                period_end=period_end,
                new_source_sha256=new_source_sha256,
                new_doc_id=clean_new_doc_id,
                owner_scope=scope,
                uploaded_by=(uploaded_by or "").strip().lower(),
            )

    @staticmethod
    def _coalesce_verified_intervals(raw_intervals: Iterable[Any]) -> list[list[str]]:
        """Parse, sort, and coalesce overlapping/adjacent ISO date intervals, preserving optional ``checked_on``."""
        from accounts_library.coverage_timeline import _coalesce_date_intervals

        return _coalesce_date_intervals(raw_intervals)

    @staticmethod
    def _coalesce_unresolved_intervals(raw_intervals: Iterable[Any]) -> list[list[str]]:
        """Parse, sort, and coalesce overlapping/adjacent 2-element ISO date intervals."""
        from accounts_library.coverage_timeline import _coalesce_unresolved_intervals

        return _coalesce_unresolved_intervals(raw_intervals)

    def list_provider_sync_state(
        self,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str = "",
        provider: str | None = None,
        account_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return actor-isolated provider sync state rows (NEVER returned by `/api/feeds`).

        When `account_id` is non-empty, returns rows scoped to that `account_id`, falling back
        to provider-wide (`account_id=''`) rows ONLY for artifacts with no account-scoped row.
        """
        who, _is_sys = _normalize_ingest_actor(actor)
        lid = ledger_id.strip().lower()
        clean_acct = account_id.strip() if isinstance(account_id, str) else None
        sql = """
            SELECT ledger_id, actor, provider, artifact_id, account_id, covered_from, covered_to,
                   exhausted, last_status, last_run_at, details_json
            FROM provider_sync_state
            WHERE ledger_id = ? AND actor = ?
        """
        params: list[Any] = [lid, who]
        if provider:
            sql += " AND provider = ?"
            params.append(provider.strip().lower())
        if clean_acct is not None:
            sql += " AND account_id = ?"
            params.append(clean_acct)
        sql += " ORDER BY provider, artifact_id, account_id"
        with self._read_conn() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        raw_out: list[dict[str, Any]] = []
        for r in rows:
            try:
                details = json.loads(r["details_json"] or "{}")
            except ValueError:
                details = {}
            raw_out.append(
                {
                    "ledger_id": r["ledger_id"],
                    "actor": r["actor"],
                    "provider": r["provider"],
                    "artifact_id": r["artifact_id"],
                    "account_id": r["account_id"],
                    "covered_from": r["covered_from"],
                    "covered_to": r["covered_to"],
                    "exhausted": bool(r["exhausted"]),
                    "last_status": r["last_status"],
                    "last_run_at": r["last_run_at"],
                    "details": details if isinstance(details, dict) else {},
                }
            )
        return raw_out

    def touch_accounts_last_synced(
        self,
        account_ids: Iterable[str],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        synced_at: str | None = None,
        authorize_background_actor: bool = False,
        _conn: sqlite3.Connection | None = None,
    ) -> list[str]:
        """Monotonically advance `accounts.last_synced_at` for authorized non-unmapped accounts."""
        who, is_system = _normalize_ingest_actor(actor)
        lid = ledger_id.strip().lower()
        ts = (synced_at or "").strip() or utc_now_iso()
        clean_ids: list[str] = []
        seen: set[str] = set()
        for raw_aid in account_ids:
            aid = str(raw_aid or "").strip()
            if not aid or aid.lower().startswith("unmapped:") or aid in seen:
                continue
            seen.add(aid)
            clean_ids.append(aid)
        if not clean_ids:
            return []
        touched: list[str] = []
        with self._tx_or_conn(_conn) as conn:
            if not is_system and authorize_background_actor:
                try:
                    self._authorize_background_commit_conn(conn, who, lid, min_role="editor")
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            for aid in clean_ids:
                row = conn.execute(
                    "SELECT ledger_id, owner_scope, owner_person, created_by, last_synced_at FROM accounts WHERE account_id = ?",
                    (aid,),
                ).fetchone()
                if row is None or str(row["ledger_id"] or "").strip().lower() != lid:
                    continue
                if not is_system:
                    acct_scope = str(row["owner_scope"] or "").strip().lower()
                    effective_owner = str(row["owner_person"] or row["created_by"] or "").strip().lower()
                    allowed = acct_scope == "ledger" or (acct_scope == "private" and effective_owner == who)
                    if not allowed:
                        continue
                cur = str(row["last_synced_at"] or "").strip()
                eff_ts = max(cur, ts) if cur else ts
                if eff_ts != cur:
                    conn.execute(
                        "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                        (eff_ts, ts, aid),
                    )
                touched.append(aid)
        return touched

    def upsert_provider_sync_state(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        provider: str,
        artifact_id: str,
        account_id: str = "",
        covered_from: str = "",
        covered_to: str = "",
        exhausted: bool = False,
        last_status: str = "",
        last_run_at: str | None = None,
        details: dict[str, Any] | None = None,
        authorize_background_actor: bool = False,
        _conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        """Monotonically merge and persist actor-isolated sync state for `(ledger_id, actor, provider, artifact_id, account_id)`."""
        who, is_sys = _normalize_ingest_actor(actor)
        lid = ledger_id.strip().lower()
        clean_provider = provider.strip().lower()
        clean_artifact = artifact_id.strip()
        clean_account_id = (account_id or "").strip()
        if not clean_provider or not clean_artifact:
            raise ValueError("provider and artifact_id are required")
        raw_last_run_at = (last_run_at or "").strip()
        ts = raw_last_run_at or utc_now_iso()
        new_cf = (covered_from or "").strip()
        new_ct = (covered_to or "").strip()
        new_ex = 1 if exhausted else 0
        new_status = (last_status or "").strip()
        new_details = details if isinstance(details, dict) else {}

        with self._tx_or_conn(_conn) as conn:
            if not is_sys and authorize_background_actor:
                try:
                    self._authorize_background_commit_conn(conn, who, lid, min_role="editor")
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            existing = conn.execute(
                """
                SELECT account_id, covered_from, covered_to, exhausted, last_status, details_json
                FROM provider_sync_state
                WHERE ledger_id = ? AND actor = ? AND provider = ? AND artifact_id = ? AND account_id = ?
                """,
                (lid, who, clean_provider, clean_artifact, clean_account_id),
            ).fetchone()

            from accounts_library.coverage_timeline import subtract_date_interval

            cf_candidates: list[str] = [new_cf] if new_cf else []
            ct_candidates: list[str] = [new_ct] if new_ct else []
            clean_check_candidates: list[str] = []
            verified_interval_candidates: list[Any] = []
            unresolved_candidates: list[list[str]] = []
            had_verified_intervals = False
            legacy_verified_interval: list[str] | None = None
            eff_ex = new_ex
            merged_details: dict[str, Any] = {}
            for src_row in (existing,):
                if src_row is None:
                    continue
                src_cf = str(src_row["covered_from"] or "").strip()
                src_ct = str(src_row["covered_to"] or "").strip()
                src_status = str(src_row["last_status"] or "").strip().lower()
                if src_cf:
                    cf_candidates.append(src_cf)
                if src_ct:
                    ct_candidates.append(src_ct)
                if int(src_row["exhausted"] or 0):
                    eff_ex = 1
                try:
                    src_det = json.loads(src_row["details_json"] or "{}")
                except ValueError:
                    src_det = {}
                if isinstance(src_det, dict):
                    merged_details.update(src_det)
                    prev_clean_date = parse_iso_date(str(src_det.get("last_clean_check_to") or "").strip())
                    if prev_clean_date is not None and (src_row is existing or not clean_account_id):
                        clean_check_candidates.append(prev_clean_date.isoformat())
                    if "verified_intervals" in src_det and isinstance(src_det["verified_intervals"], list):
                        had_verified_intervals = True
                        verified_interval_candidates.extend(src_det["verified_intervals"])
                    else:
                        src_trunc = str(src_det.get("truncated_reason") or "").strip()
                        if int(src_row["exhausted"] or 0) and src_status in ("ok", "empty", "") and not src_trunc and src_cf and src_ct:
                            legacy_verified_interval = [src_cf, src_ct, src_ct]
                    if isinstance(src_det.get("unresolved_intervals"), list):
                        unresolved_candidates.extend(
                            self._coalesce_unresolved_intervals(src_det["unresolved_intervals"])
                        )
            merged_details.update(new_details)
            new_trunc = str(new_details.get("truncated_reason") or "").strip()
            is_clean_exhausted = new_status.lower() in ("ok", "empty", "") and bool(exhausted) and not new_trunc
            # Track non-sticky per-run clean-check date strictly on clean (ok/empty), exhausted, non-truncated runs,
            # clamped to the run date so future window ends cannot self-certify upcoming grace deadlines.
            if raw_last_run_at:
                run_date = parse_iso_date(ts[:10])
            else:
                try:
                    run_date = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone().date()
                except ValueError:
                    run_date = parse_iso_date(ts[:10])

            run_verified_intervals: list[Any] = []
            raw_new_vi = new_details.get("verified_intervals")
            if isinstance(raw_new_vi, list) and raw_new_vi:
                for iv in raw_new_vi:
                    if isinstance(iv, (list, tuple)) and len(iv) == 2 and run_date is not None:
                        run_verified_intervals.append([iv[0], iv[1], run_date.isoformat()])
                    else:
                        run_verified_intervals.append(iv)
            if is_clean_exhausted and new_cf and new_ct:
                if run_date is not None:
                    run_verified_intervals.append([new_cf, new_ct, run_date.isoformat()])
                else:
                    run_verified_intervals.append([new_cf, new_ct])

            new_unresolved = self._coalesce_unresolved_intervals(
                new_details.get("unresolved_intervals")
                if isinstance(new_details.get("unresolved_intervals"), list)
                else ()
            )
            # Independent verified chunks reported by this run are trusted and excluded from its unresolved range.
            for iv in run_verified_intervals:
                if isinstance(iv, (list, tuple)) and len(iv) >= 2:
                    unresolved_candidates = subtract_date_interval(unresolved_candidates, iv[0], iv[1])
                    if new_unresolved:
                        new_unresolved = subtract_date_interval(new_unresolved, iv[0], iv[1])

            if new_unresolved:
                if not had_verified_intervals and legacy_verified_interval is not None:
                    had_verified_intervals = True
                    verified_interval_candidates.append(legacy_verified_interval)
                if verified_interval_candidates:
                    had_verified_intervals = True
                    for us, ue in new_unresolved:
                        verified_interval_candidates = subtract_date_interval(
                            verified_interval_candidates, us, ue
                        )
                unresolved_candidates.extend(new_unresolved)
                # Drop any prior clean-check date invalidated by the new unresolved interval(s).
                kept_clean: list[str] = []
                dropped_clean = False
                for cd_iso in clean_check_candidates:
                    cd = parse_iso_date(cd_iso)
                    if cd is not None and any(
                        (us_d := parse_iso_date(us)) is not None
                        and (ue_d := parse_iso_date(ue)) is not None
                        and us_d <= cd <= ue_d
                        for us, ue in new_unresolved
                    ):
                        dropped_clean = True
                    else:
                        kept_clean.append(cd_iso)
                if dropped_clean and not kept_clean and verified_interval_candidates:
                    rem_ends = [
                        ed.isoformat()
                        for iv in verified_interval_candidates
                        if isinstance(iv, (list, tuple)) and len(iv) >= 2 and (ed := parse_iso_date(str(iv[1] or ""))) is not None
                    ]
                    if rem_ends:
                        kept_clean.append(max(rem_ends))
                clean_check_candidates = kept_clean

            if run_verified_intervals:
                had_verified_intervals = True
                verified_interval_candidates.extend(run_verified_intervals)

            coalesced_unresolved = self._coalesce_unresolved_intervals(unresolved_candidates)
            if coalesced_unresolved:
                merged_details["unresolved_intervals"] = coalesced_unresolved
            else:
                merged_details.pop("unresolved_intervals", None)

            if is_clean_exhausted:
                if coalesced_unresolved:
                    merged_details["truncated_reason"] = "unresolved_row"
                else:
                    merged_details.pop("truncated_reason", None)

            if had_verified_intervals or verified_interval_candidates:
                merged_details["verified_intervals"] = self._coalesce_verified_intervals(verified_interval_candidates)
            else:
                merged_details.pop("verified_intervals", None)
            new_ct_date = parse_iso_date(new_ct)
            if new_status.lower() in ("ok", "empty") and bool(exhausted) and not new_trunc and new_ct_date is not None:
                clamped_ct = min(new_ct_date, run_date) if run_date is not None else new_ct_date
                clean_check_candidates.append(clamped_ct.isoformat())
            if clean_check_candidates:
                merged_details["last_clean_check_to"] = max(clean_check_candidates)
            else:
                merged_details.pop("last_clean_check_to", None)
            eff_cf = min(cf_candidates) if cf_candidates else ""
            eff_ct = max(ct_candidates) if ct_candidates else ""

            conn.execute(
                """
                INSERT INTO provider_sync_state (
                    ledger_id, actor, provider, artifact_id, account_id, covered_from, covered_to,
                    exhausted, last_status, last_run_at, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ledger_id, actor, provider, artifact_id, account_id) DO UPDATE SET
                    covered_from = excluded.covered_from,
                    covered_to = excluded.covered_to,
                    exhausted = excluded.exhausted,
                    last_status = excluded.last_status,
                    last_run_at = excluded.last_run_at,
                    details_json = excluded.details_json
                """,
                (
                    lid,
                    who,
                    clean_provider,
                    clean_artifact,
                    clean_account_id,
                    eff_cf,
                    eff_ct,
                    eff_ex,
                    new_status,
                    ts,
                    json.dumps(merged_details, sort_keys=True),
                ),
            )
        return {
            "ledger_id": lid,
            "actor": who,
            "provider": clean_provider,
            "artifact_id": clean_artifact,
            "account_id": clean_account_id,
            "covered_from": eff_cf,
            "covered_to": eff_ct,
            "exhausted": bool(eff_ex),
            "last_status": new_status,
            "last_run_at": ts,
            "details": merged_details,
        }

    def list_account_clean_checks(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return privacy-safe per-account clean-check state for accounts visible to ``person``.

        - ``owner_scope == 'ledger'`` accounts aggregate ``max(last_clean_check_to)`` across
          actors strictly on exact non-empty ``account_id`` match (never reading another actor's
          unscoped ``account_id = ''`` rows and never exposing ``actor`` or ``details_json``).
        - ``owner_scope == 'private'`` (and fallback ``account_id = ''`` for the caller's own
          legacy rows) stay strictly scoped to ``actor == person``.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            visible = conn.execute(
                f"""
                SELECT account_id, provider, owner_scope
                FROM accounts a
                WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')}
                """,
                (lid, who),
            ).fetchall()
            if not visible:
                return {}

            visible_acct_ids = {
                str(r["account_id"]).strip()
                for r in visible
                if str(r["account_id"] or "").strip() and not str(r["account_id"] or "").startswith("unmapped:")
            }
            ledger_acct_ids = [
                str(r["account_id"])
                for r in visible
                if str(r["owner_scope"] or "").strip().lower() == "ledger"
                and not str(r["account_id"] or "").startswith("unmapped:")
            ]
            # 1. Caller's own sync-state rows (scoped + legacy '')
            own_rows = conn.execute(
                """
                SELECT provider, artifact_id, account_id, covered_to, exhausted, last_status, details_json
                FROM provider_sync_state
                WHERE ledger_id = ? AND actor = ?
                """,
                (lid, who),
            ).fetchall()

            # 2. Ledger-wide exact account_id rows (only for visible owner_scope='ledger' accounts)
            ledger_rows: list[sqlite3.Row] = []
            if ledger_acct_ids:
                placeholders = ",".join("?" for _ in ledger_acct_ids)
                ledger_rows = conn.execute(
                    f"""
                    SELECT provider, artifact_id, account_id, covered_to, exhausted, last_status, details_json
                    FROM provider_sync_state
                    WHERE ledger_id = ? AND account_id IN ({placeholders})
                    """,
                    (lid, *ledger_acct_ids),
                ).fetchall()

        def _extract_clean_date(row: sqlite3.Row) -> str:
            try:
                det = json.loads(row["details_json"] or "{}")
            except ValueError:
                det = {}
            truncated_reason = ""
            if isinstance(det, dict):
                truncated_reason = str(det.get("truncated_reason") or "").strip()
                parsed = parse_iso_date(str(det.get("last_clean_check_to") or "").strip())
                if parsed is not None:
                    return parsed.isoformat()
            status_norm = str(row["last_status"] or "").strip().lower()
            if int(row["exhausted"] or 0) and status_norm in ("ok", "empty") and not truncated_reason:
                parsed = parse_iso_date(str(row["covered_to"] or "").strip())
                if parsed is not None:
                    return parsed.isoformat()
            return ""

        # Aggregate per (account_id, artifact_id) -> best clean_check_to
        per_acct: dict[str, dict[str, dict[str, Any]]] = {}

        def _record(aid: str, row: sqlite3.Row) -> None:
            art = str(row["artifact_id"] or "").strip().lower()
            if not art:
                return
            clean_to = _extract_clean_date(row)
            bucket = per_acct.setdefault(aid, {})
            cur = bucket.get(art)
            if cur is None:
                bucket[art] = {
                    "provider": str(row["provider"] or "").strip().lower(),
                    "artifact_id": art,
                    "account_id": aid,
                    "last_clean_check_to": clean_to,
                    "exhausted": bool(row["exhausted"]),
                    "last_status": str(row["last_status"] or "").strip().lower(),
                }
            else:
                if clean_to and (not cur["last_clean_check_to"] or clean_to > cur["last_clean_check_to"]):
                    cur["last_clean_check_to"] = clean_to
                    cur["last_status"] = str(row["last_status"] or "").strip().lower()
                if row["exhausted"]:
                    cur["exhausted"] = True

        for r in ledger_rows:
            _record(str(r["account_id"] or "").strip(), r)

        # Own scoped rows (covers private accounts and caller's own ledger rows, strictly visible accounts only)
        for r in own_rows:
            aid = str(r["account_id"] or "").strip()
            if aid and aid in visible_acct_ids:
                _record(aid, r)

        return {aid: list(arts.values()) for aid, arts in per_acct.items()}

    def list_ledger_verified_intervals(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_ids: Iterable[str] | None = None,
        portal_provider: str | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return privacy-safe verified_intervals sync-state summaries for accounts visible to ``person``.

        - ``portal_provider`` limits the result to ledger siblings of that provider, never private accounts.
        - ``owner_scope == 'ledger'`` accounts aggregate coalesced ``verified_intervals`` across
          actors strictly on exact non-empty ``account_id`` match (never reading ``account_id = ''``
          and never exposing ``actor`` or arbitrary ``details_json`` fields).
        - ``owner_scope IN ('private', 'restricted')`` accounts stay strictly scoped to ``actor == person``.
        - Safe for ``LEDGER_ONLY_VIEWER`` (returns ledger-scoped rows only, never raises ``PermissionError``).
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        want_ids = {str(a).strip() for a in (account_ids or ()) if str(a).strip()} if account_ids is not None else None
        account_filter = ""
        params = [lid, who]
        if want_ids is not None and len(want_ids) == 1:
            account_filter = "AND a.account_id = ?"
            params.extend(want_ids)
        with self._read_conn() as conn:
            visible = conn.execute(
                f"""
                SELECT account_id, provider, owner_scope
                FROM accounts a
                WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')} {account_filter}
                """,
                params,
            ).fetchall()
            if portal_provider is not None:
                provider = portal_provider.strip().lower()
                visible = [
                    r for r in visible
                    if r["owner_scope"] == "ledger" and str(r["provider"] or "").strip().lower() == provider
                ]
            if not visible:
                return {}

            visible_acct_ids = {
                str(r["account_id"]).strip()
                for r in visible
                if str(r["account_id"] or "").strip()
                and not str(r["account_id"] or "").startswith("unmapped:")
                and (want_ids is None or str(r["account_id"]).strip() in want_ids)
            }
            if not visible_acct_ids:
                return {}
            ledger_acct_ids = [
                str(r["account_id"]).strip()
                for r in visible
                if str(r["account_id"] or "").strip() in visible_acct_ids
                and str(r["owner_scope"] or "").strip().lower() == "ledger"
            ]
            private_acct_ids = [
                str(r["account_id"]).strip()
                for r in visible
                if str(r["account_id"] or "").strip() in visible_acct_ids
                and str(r["owner_scope"] or "").strip().lower() != "ledger"
            ]

            raw_rows: list[sqlite3.Row] = []
            if ledger_acct_ids:
                placeholders = ",".join("?" for _ in ledger_acct_ids)
                raw_rows.extend(
                    conn.execute(
                        f"""
                        SELECT provider, artifact_id, account_id, covered_from, covered_to,
                               exhausted, last_status, details_json
                        FROM provider_sync_state
                        WHERE ledger_id = ? AND account_id IN ({placeholders})
                        ORDER BY provider, artifact_id, account_id
                        """,
                        (lid, *ledger_acct_ids),
                    ).fetchall()
                )
            if private_acct_ids and who != LEDGER_ONLY_VIEWER:
                placeholders = ",".join("?" for _ in private_acct_ids)
                raw_rows.extend(
                    conn.execute(
                        f"""
                        SELECT provider, artifact_id, account_id, covered_from, covered_to,
                               exhausted, last_status, details_json
                        FROM provider_sync_state
                        WHERE ledger_id = ? AND actor = ? AND account_id IN ({placeholders})
                        ORDER BY provider, artifact_id, account_id
                        """,
                        (lid, who, *private_acct_ids),
                    ).fetchall()
                )

        per_acct: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        for r in raw_rows:
            aid = str(r["account_id"] or "").strip()
            art = str(r["artifact_id"] or "").strip()
            if not aid or not art:
                continue
            prov = str(r["provider"] or "").strip().lower()
            try:
                det = json.loads(r["details_json"] or "{}")
            except ValueError:
                det = {}
            if not isinstance(det, dict):
                det = {}
            raw_iv = det.get("verified_intervals")
            has_iv = isinstance(raw_iv, list)
            iv_list = list(raw_iv) if has_iv else []
            trunc = str(det.get("truncated_reason") or "").strip()
            cf = str(r["covered_from"] or "").strip()
            ct = str(r["covered_to"] or "").strip()
            ex = bool(r["exhausted"])
            status = str(r["last_status"] or "").strip().lower()
            is_clean_legacy = (not has_iv) and ex and not trunc and status in ("ok", "empty", "") and bool(cf and ct)
            if is_clean_legacy:
                iv_list.append([cf, ct])
                has_iv = True
            row_unres = self._coalesce_unresolved_intervals(
                det.get("unresolved_intervals") if isinstance(det.get("unresolved_intervals"), list) else ()
            )
            if row_unres and iv_list:
                from accounts_library.coverage_timeline import subtract_date_interval

                for us, ue in row_unres:
                    iv_list = subtract_date_interval(iv_list, us, ue)
            bucket = per_acct.setdefault(aid, {})
            key = (prov, art)
            cur = bucket.get(key)
            if cur is None:
                entry_det: dict[str, Any] = {}
                if has_iv:
                    entry_det["verified_intervals"] = self._coalesce_verified_intervals(iv_list)
                if trunc:
                    entry_det["truncated_reason"] = trunc
                bucket[key] = {
                    "provider": prov,
                    "artifact_id": art,
                    "account_id": aid,
                    "covered_from": cf if (ex and not trunc) else "",
                    "covered_to": ct if (ex and not trunc) else "",
                    "exhausted": ex and not trunc,
                    "last_status": status,
                    "details": entry_det,
                }
            else:
                if ex and not trunc:
                    if cf and (not cur["covered_from"] or cf < cur["covered_from"]):
                        cur["covered_from"] = cf
                    if ct and (not cur["covered_to"] or ct > cur["covered_to"]):
                        cur["covered_to"] = ct
                    cur["exhausted"] = True
                    cur["details"].pop("truncated_reason", None)
                if status in ("ok", "empty"):
                    cur["last_status"] = status
                cur_det = cur["details"]
                if has_iv or "verified_intervals" in cur_det:
                    cur_det["verified_intervals"] = self._coalesce_verified_intervals(
                        [*(cur_det.get("verified_intervals") or []), *iv_list]
                    )
        return {aid: list(arts.values()) for aid, arts in per_acct.items()}

    def list_account_routing_artifacts(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
    ) -> dict[str, tuple[str, ...]]:
        """Return explicit ``artifact`` values declared in ``routing_rules`` per visible account."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        account_filter = "AND r.account_id = ?" if account_id is not None else ""
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT r.account_id, r.rule_json
                FROM routing_rules r
                JOIN accounts a ON a.account_id = r.account_id AND a.ledger_id = r.ledger_id
                WHERE r.ledger_id = ? AND {self._acct_scope_sql('a')} {account_filter}
                """,
                (lid, who, account_id) if account_id is not None else (lid, who),
            ).fetchall()
        out: dict[str, list[str]] = {}
        for r in rows:
            aid = str(r["account_id"] or "").strip()
            if not aid:
                continue
            try:
                spec = json.loads(r["rule_json"] or "{}")
            except ValueError:
                spec = {}
            if not isinstance(spec, dict):
                continue
            if str(spec.get("accounting_role") or "bind").strip().lower() != "bind":
                continue
            match = spec.get("match") if isinstance(spec.get("match"), dict) else spec
            art = str((match or {}).get("artifact") or "").strip()
            if art:
                bucket = out.setdefault(aid, [])
                if art not in bucket:
                    bucket.append(art)
        return {aid: tuple(arts) for aid, arts in out.items()}

    def list_feed_health(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        as_of: date | None = None,
    ) -> dict[str, Any]:
        """Return SQL-backed feed health (checkpoints + latest run per provider + quiet warnings).

        ``latest_capture_end`` maps each account to the date of its newest ingested daily-feed
        capture, so staleness can be judged from what landed rather than from run status.

        Uses ``ROW_NUMBER() OVER (PARTITION BY provider ORDER BY started_at DESC)`` so quiet
        feeds are never evicted by a fixed ``LIMIT 50`` window.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        today_iso = (as_of or date.today()).isoformat()
        by_channel: dict[str, dict[str, Any]] = {}
        by_provider: dict[str, dict[str, Any]] = {}
        quiet_accounts: set[str] = set()
        with self._read_conn() as conn:
            latest_runs = conn.execute(
                f"""
                SELECT channel, provider, status, started_at, finished_at, details_json
                FROM (
                    SELECT channel, provider, status, started_at, finished_at, details_json,
                           ROW_NUMBER() OVER (
                               PARTITION BY LOWER(COALESCE(NULLIF(provider, ''), channel))
                               ORDER BY started_at DESC, rowid DESC
                           ) AS rn
                    FROM ingest_runs
                    WHERE ledger_id = ?
                      AND LOWER(channel) NOT IN ({MANUAL_CHANNELS_SQL})
                      AND (actor = 'system' OR actor LIKE 'collector:%' OR actor = ?)
                )
                WHERE rn = 1
                """,
                (lid, who),
            ).fetchall()
            latest_ok_runs = conn.execute(
                f"""
                SELECT channel, provider, COALESCE(finished_at, started_at) AS ok_at
                FROM (
                    SELECT channel, provider, started_at, finished_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY LOWER(COALESCE(NULLIF(provider, ''), channel))
                               ORDER BY COALESCE(finished_at, started_at) DESC, rowid DESC
                           ) AS rn
                    FROM ingest_runs
                    WHERE ledger_id = ?
                      AND LOWER(channel) NOT IN ({MANUAL_CHANNELS_SQL})
                      AND (actor = 'system' OR actor LIKE 'collector:%' OR actor = ?)
                      AND LOWER(status) IN ('ok', 'completed', 'empty')
                )
                WHERE rn = 1
                """,
                (lid, who),
            ).fetchall()
            checkpoints = conn.execute(
                """
                SELECT source_name, updated_at
                FROM source_checkpoints
                WHERE ledger_id = ?
                """,
                (lid,),
            ).fetchall()
            latest_events = conn.execute(
                f"""
                SELECT e.account_id, e.status
                FROM (
                    SELECT ce.account_id, ce.status,
                           ROW_NUMBER() OVER (
                               PARTITION BY ce.account_id
                               ORDER BY ce.created_at DESC, ce.id DESC
                           ) AS rn
                    FROM capture_events ce
                    JOIN accounts a ON a.account_id = ce.account_id AND a.ledger_id = ce.ledger_id
                    WHERE ce.ledger_id = ?
                      AND {self._acct_scope_sql('a')}
                      AND (ce.owner_scope = 'ledger' OR (ce.owner_scope = 'private' AND ce.actor = ?))
                ) e
                WHERE e.rn = 1 AND LOWER(e.status) = 'quiet_warning'
                """,
                (lid, who, who),
            ).fetchall()
            latest_captures = conn.execute(
                f"""
                SELECT b.account_id, MAX(substr(d.period_end, 1, 10)) AS latest_end
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND d.artifact_family = 'synci_capture'
                  AND b.accounting_role = 'bind'
                  AND d.period_end IS NOT NULL AND length(d.period_end) >= 10
                  AND date(substr(d.period_end, 1, 10)) = substr(d.period_end, 1, 10)
                  AND substr(d.period_end, 1, 10) <= ?
                  AND {self._binding_scope_sql('b')}
                GROUP BY b.account_id
                """,
                (lid, today_iso, who),
            ).fetchall()

        ok_by_key: dict[str, str] = {}
        for r in latest_ok_runs:
            ch = str(r["channel"] or "").strip().lower()
            prov = str(r["provider"] or "").strip().lower()
            ok_at = str(r["ok_at"] or "").strip()
            if prov and ok_at:
                ok_by_key[prov] = ok_at
            if ch and ok_at and (ch not in ok_by_key or ok_at > ok_by_key[ch]):
                ok_by_key[ch] = ok_at

        for r in latest_runs:
            ch = str(r["channel"] or "").strip().lower()
            prov = str(r["provider"] or "").strip().lower()
            entry = {
                "channel": ch,
                "provider": prov,
                "last_run_status": str(r["status"] or "").strip().lower(),
                "last_run_at": str(r["finished_at"] or r["started_at"] or "").strip() or None,
                "last_ok_at": ok_by_key.get(prov) or ok_by_key.get(ch),
            }
            if entry["last_run_status"] in ("error", "failed"):
                try:
                    run_error = str((json.loads(r["details_json"] or "{}") or {}).get("error") or "").strip()
                except (TypeError, ValueError):
                    run_error = ""
                if run_error:
                    entry["detail"] = run_error if ch in STATEMENT_RUNNER_CHANNELS else _sanitize_shared_sync_error(run_error)
            if ch:
                prev = by_channel.get(ch)
                if prev is None or str(entry["last_run_at"] or "") > str(prev.get("last_run_at") or ""):
                    by_channel[ch] = dict(entry)
            if prov:
                by_provider[prov] = dict(entry)

        for cp in checkpoints:
            src = str(cp["source_name"] or "").strip().lower()
            upd = str(cp["updated_at"] or "").strip()
            if not src or not upd:
                continue
            for mapping in (by_channel, by_provider):
                if src in mapping:
                    if not mapping[src].get("checkpoint_updated_at") or upd > str(mapping[src]["checkpoint_updated_at"]):
                        mapping[src]["checkpoint_updated_at"] = upd
            if src not in by_channel and src not in MANUAL_CHANNELS:
                by_channel[src] = {
                    "channel": src,
                    "provider": src,
                    "last_run_status": "ok",
                    "last_run_at": upd,
                    "last_ok_at": upd,
                    "checkpoint_updated_at": upd,
                }
            if src not in by_provider:
                by_provider[src] = {
                    "channel": src,
                    "provider": src,
                    "last_run_status": "ok",
                    "last_run_at": upd,
                    "last_ok_at": upd,
                    "checkpoint_updated_at": upd,
                }

        for ev in latest_events:
            aid = str(ev["account_id"] or "").strip()
            if aid:
                quiet_accounts.add(aid)

        return {
            "by_channel": by_channel,
            "by_provider": by_provider,
            "quiet_accounts": quiet_accounts,
            "latest_capture_end": {
                str(r["account_id"]): str(r["latest_end"])[:10] for r in latest_captures if r["account_id"]
            },
        }

    def list_coverage_marks(
        self,
        ledger_id: str = DEFAULT_LEDGER_ID,
        *,
        actor: str | None = None,
        account_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List explicit coverage marks (`unavailable` | `beyond_lookback`) for a ledger or account.

        When ``actor`` is provided, restricts results to accounts visible to ``actor``
        (``owner_scope = 'ledger'`` or ``owner_scope = 'private'`` owned by ``actor``).
        """
        lid = ledger_id.strip().lower()
        params: list[Any] = [lid]
        if actor is not None:
            who = _normalize_person(actor)
            sql = f"""
                SELECT cm.ledger_id, cm.account_id, cm.artifact_family, cm.period,
                       cm.state, cm.reason, cm.run_id, cm.updated_at
                FROM coverage_marks cm
                JOIN accounts a ON a.account_id = cm.account_id AND a.ledger_id = cm.ledger_id
                WHERE cm.ledger_id = ? AND {self._acct_scope_sql('a')}
            """
            params.append(who)
            if account_id:
                sql += " AND cm.account_id = ?"
                params.append(account_id.strip())
            sql += " ORDER BY cm.account_id, cm.artifact_family, cm.period"
        else:
            sql = """
                SELECT ledger_id, account_id, artifact_family, period, state, reason, run_id, updated_at
                FROM coverage_marks
                WHERE ledger_id = ?
            """
            if account_id:
                sql += " AND account_id = ?"
                params.append(account_id.strip())
            sql += " ORDER BY account_id, artifact_family, period"
        with self._read_conn() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]

    def upsert_coverage_mark(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str,
        artifact_family: str,
        period: str,
        state: str,
        reason: str = "",
        run_id: str = "",
        actor: str | None = None,
        authorize_background_actor: bool = False,
        _conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        """Persist a coverage mark for `(ledger_id, account_id, artifact_family, period)`.

        When ``actor`` is provided, validates that ``account_id`` exists in ``ledger_id``
        and is writable by ``actor`` (``owner_scope = 'ledger'`` or ``owner_scope = 'private'``
        owned by ``actor``).
        """
        lid = ledger_id.strip().lower()
        clean_state = (state or "").strip().lower()
        if clean_state not in VALID_COVERAGE_MARK_STATES:
            raise ValueError(f"Invalid coverage mark state: {state!r}")
        clean_acct = account_id.strip()
        clean_family = artifact_family.strip()
        clean_period = period.strip()
        if not (clean_acct and clean_family and clean_period):
            raise ValueError("account_id, artifact_family, and period are required")
        who, is_sys = _normalize_ingest_actor(actor) if actor is not None else (None, True)
        now = utc_now_iso()
        with self._tx_or_conn(_conn) as conn:
            if not is_sys and who is not None and authorize_background_actor:
                try:
                    self._authorize_background_commit_conn(conn, who, lid, min_role="editor")
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            if who is not None:
                acct_row = conn.execute(
                    "SELECT ledger_id, owner_scope, owner_person, created_by FROM accounts WHERE account_id = ?",
                    (clean_acct,),
                ).fetchone()
                if acct_row is None or str(acct_row["ledger_id"]).strip().lower() != lid:
                    raise PermissionError(f"Account {clean_acct!r} not found in ledger {lid!r}.")
                if not is_sys:
                    acct_scope = str(acct_row["owner_scope"] or "").strip().lower()
                    effective_owner = str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
                    allowed = acct_scope == "ledger" or (acct_scope == "private" and effective_owner == who)
                    if not allowed:
                        raise PermissionError(f"Account {clean_acct!r} is not writable by {who!r}.")
            conn.execute(
                """
                INSERT INTO coverage_marks (
                    ledger_id, account_id, artifact_family, period, state, reason, run_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ledger_id, account_id, artifact_family, period) DO UPDATE SET
                    state = excluded.state,
                    reason = excluded.reason,
                    run_id = excluded.run_id,
                    updated_at = excluded.updated_at
                """,
                (lid, clean_acct, clean_family, clean_period, clean_state, reason.strip(), run_id.strip(), now),
            )
        return {
            "ledger_id": lid,
            "account_id": clean_acct,
            "artifact_family": clean_family,
            "period": clean_period,
            "state": clean_state,
            "reason": reason.strip(),
            "run_id": run_id.strip(),
            "updated_at": now,
        }

    def upsert_provider_catalog(
        self,
        catalog_by_provider: Mapping[str, Mapping[str, Any]],
        *,
        source: str = "sidecar",
    ) -> int:
        """Persist normalized provider capabilities/catalog entries into SQLite.

        Updates only the providers supplied in ``catalog_by_provider`` so refreshing
        one source (e.g. ``sidecar``) never erases entries from another (e.g. ``policy``).
        """
        clean_source = (source or "sidecar").strip().lower() or "sidecar"
        rows_to_write: list[tuple[str, str, str, str]] = []
        now = utc_now_iso()
        for raw_pid, raw_entry in catalog_by_provider.items():
            pid = str(raw_pid or "").strip().lower()
            if not pid or not isinstance(raw_entry, Mapping):
                continue
            payload = dict(raw_entry)
            payload.setdefault("id", pid)
            rows_to_write.append(
                (
                    pid,
                    json.dumps(payload, sort_keys=True, separators=(",", ":")),
                    clean_source,
                    now,
                )
            )
        if not rows_to_write:
            return 0
        with self._tx() as conn:
            conn.executemany(
                """
                INSERT INTO provider_catalog (provider, catalog_json, source, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(provider) DO UPDATE SET
                    catalog_json = excluded.catalog_json,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                rows_to_write,
            )
        return len(rows_to_write)

    def get_provider_catalog(self, *, include_policy_fallback: bool = True) -> dict[str, dict[str, Any]]:
        """Return stored provider catalog entries merged with optional policy fallbacks."""
        out: dict[str, dict[str, Any]] = {}
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT provider, catalog_json, source, updated_at FROM provider_catalog ORDER BY provider"
            ).fetchall()
        for r in rows:
            pid = str(r["provider"] or "").strip().lower()
            if not pid:
                continue
            try:
                parsed = json.loads(r["catalog_json"] or "{}")
            except ValueError:
                continue
            if isinstance(parsed, dict):
                entry = dict(parsed)
                entry.setdefault("id", pid)
                out[pid] = entry
        if include_policy_fallback:
            for pid, pol in get_capture_policies().items():
                clean_pid = str(pid or "").strip().lower()
                if not clean_pid or clean_pid in out:
                    continue
                out[clean_pid] = {
                    "id": clean_pid,
                    "display_name": pol.display_name,
                    "target_kind": pol.target_kind,
                    "default_cadence": pol.default_cadence,
                    "supports_auto_widen": pol.supports_auto_widen,
                    "default_artifacts": list(pol.default_artifacts),
                    "opt_in_artifacts": list(pol.opt_in_artifacts),
                    "archive_artifacts": list(pol.archive_artifacts),
                    "artifacts": [dict(a) for a in pol.artifacts],
                    "source": "policy",
                }
        return out

    def record_observed_portal(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        provider: str,
        observed: Mapping[str, Any] | None,
        run_id: str = "",
        runner: str = "",
        observed_at: str | None = None,
        authorize_background_actor: bool = False,
        _conn: sqlite3.Connection | None = None,
    ) -> bool:
        """Persist actor-scoped portal inventory observations into split provider/artifact tables.

        Strict actor isolation: every row is keyed by ``(ledger_id, actor, provider)`` so one
        person's portal observations never overwrite or leak into another person's view.
        Confirmation-only payloads preserve previously recorded inventory accounts/unrecognized
        entries instead of wiping them.
        """
        clean_actor = _clean_observed_actor(actor)
        clean_provider = str(provider or "").strip().lower()
        clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        if not clean_actor or not clean_provider or not isinstance(observed, Mapping) or not observed:
            return False

        sanitized = _sanitize_observed_payload(observed)
        if not sanitized:
            return False

        ts = (observed_at or "").strip() or utc_now_iso()
        clean_run_id = str(run_id or "").strip()[:128]
        clean_runner = str(runner or "").strip().lower()[:64]

        has_inventory = bool(sanitized.get("_has_inventory"))
        has_window = bool(sanitized.get("_has_window"))
        has_accounts = bool(sanitized.get("_has_accounts"))
        has_unrecognized = bool(sanitized.get("_has_unrecognized"))
        has_confirmations = bool(sanitized.get("_has_confirmations"))
        win = sanitized.get("window") or {}
        win_from = str(win.get("from") or "")
        win_to = str(win.get("to") or "")
        complete_int = 1 if sanitized.get("complete") else 0
        accounts_list = sanitized.get("accounts") or []
        unrecognized_map = sanitized.get("unrecognized") or {}
        confirmations_list = sanitized.get("confirmations") or []
        artifacts_map = sanitized.get("artifacts") or {}

        with self._tx_or_conn(_conn) as conn:
            if clean_actor != "system" and authorize_background_actor:
                try:
                    self._authorize_background_commit_conn(conn, clean_actor, clean_ledger, min_role="editor")
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            existing = conn.execute(
                """
                SELECT window_from, window_to, complete, accounts_json, unrecognized_json, confirmations_json
                FROM observed_portal_providers
                WHERE ledger_id = ? AND actor = ? AND provider = ?
                """,
                (clean_ledger, clean_actor, clean_provider),
            ).fetchone()

            if existing is not None:
                final_win_from = win_from if has_window else str(existing["window_from"] or "")
                final_win_to = win_to if has_window else str(existing["window_to"] or "")
                final_complete = complete_int if has_inventory else int(existing["complete"] or 0)
                if has_accounts and (complete_int == 1 or bool(accounts_list)):
                    final_accounts_json = json.dumps(accounts_list, sort_keys=True, separators=(",", ":"))
                else:
                    final_accounts_json = str(existing["accounts_json"] or "[]")
                if has_unrecognized or (has_inventory and complete_int == 1):
                    final_unrec_json = json.dumps(unrecognized_map, sort_keys=True, separators=(",", ":"))
                else:
                    final_unrec_json = str(existing["unrecognized_json"] or "{}")
                if has_confirmations or (has_inventory and complete_int == 1):
                    final_conf_json = json.dumps(confirmations_list, sort_keys=True, separators=(",", ":"))
                else:
                    final_conf_json = str(existing["confirmations_json"] or "[]")
            else:
                final_win_from = win_from
                final_win_to = win_to
                final_complete = complete_int
                final_accounts_json = json.dumps(accounts_list, sort_keys=True, separators=(",", ":"))
                final_unrec_json = json.dumps(unrecognized_map, sort_keys=True, separators=(",", ":"))
                final_conf_json = json.dumps(confirmations_list, sort_keys=True, separators=(",", ":"))

            conn.execute(
                """
                INSERT INTO observed_portal_providers (
                    ledger_id, actor, provider, window_from, window_to, complete,
                    accounts_json, unrecognized_json, confirmations_json,
                    run_id, runner, observed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ledger_id, actor, provider) DO UPDATE SET
                    window_from = excluded.window_from,
                    window_to = excluded.window_to,
                    complete = excluded.complete,
                    accounts_json = excluded.accounts_json,
                    unrecognized_json = excluded.unrecognized_json,
                    confirmations_json = excluded.confirmations_json,
                    run_id = excluded.run_id,
                    runner = excluded.runner,
                    observed_at = excluded.observed_at
                """,
                (
                    clean_ledger,
                    clean_actor,
                    clean_provider,
                    final_win_from,
                    final_win_to,
                    final_complete,
                    final_accounts_json,
                    final_unrec_json,
                    final_conf_json,
                    clean_run_id,
                    clean_runner,
                    ts,
                ),
            )

            if artifacts_map:
                art_rows = []
                for art_id, art_data in artifacts_map.items():
                    items = art_data.get("items") or []
                    art_rows.append(
                        (
                            clean_ledger,
                            clean_actor,
                            clean_provider,
                            art_id,
                            1 if art_data.get("complete") else 0,
                            json.dumps(items, sort_keys=True, separators=(",", ":")),
                            len(items),
                            clean_run_id,
                            ts,
                        )
                    )
                conn.executemany(
                    """
                    INSERT INTO observed_portal_artifacts (
                        ledger_id, actor, provider, artifact_id, complete,
                        items_json, item_count, run_id, observed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ledger_id, actor, provider, artifact_id) DO UPDATE SET
                        complete = excluded.complete,
                        items_json = CASE
                            WHEN excluded.complete = 0 AND excluded.item_count = 0 AND observed_portal_artifacts.item_count > 0
                            THEN observed_portal_artifacts.items_json
                            ELSE excluded.items_json
                        END,
                        item_count = CASE
                            WHEN excluded.complete = 0 AND excluded.item_count = 0 AND observed_portal_artifacts.item_count > 0
                            THEN observed_portal_artifacts.item_count
                            ELSE excluded.item_count
                        END,
                        run_id = excluded.run_id,
                        observed_at = excluded.observed_at
                    """,
                    art_rows,
                )
        return True

    def list_observed_portal(
        self,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        provider: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return actor-scoped observed portal inventory rows joined with their per-artifact rows.

        Fails closed (returns ``[]``) when ``actor`` is empty so observations can never be read
        without an explicit actor scope.
        """
        clean_actor = _clean_observed_actor(actor)
        clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_provider = str(provider or "").strip().lower()
        if not clean_actor:
            return []

        with self._read_snapshot() as conn:
            if clean_provider:
                prov_rows = conn.execute(
                    """
                    SELECT provider, window_from, window_to, complete,
                           accounts_json, unrecognized_json, confirmations_json,
                           run_id, runner, observed_at
                    FROM observed_portal_providers
                    WHERE ledger_id = ? AND actor = ? AND provider = ?
                    ORDER BY provider
                    """,
                    (clean_ledger, clean_actor, clean_provider),
                ).fetchall()
                art_rows = conn.execute(
                    """
                    SELECT provider, artifact_id, complete, items_json, item_count, run_id, observed_at
                    FROM observed_portal_artifacts
                    WHERE ledger_id = ? AND actor = ? AND provider = ?
                    ORDER BY provider, artifact_id
                    """,
                    (clean_ledger, clean_actor, clean_provider),
                ).fetchall()
            else:
                prov_rows = conn.execute(
                    """
                    SELECT provider, window_from, window_to, complete,
                           accounts_json, unrecognized_json, confirmations_json,
                           run_id, runner, observed_at
                    FROM observed_portal_providers
                    WHERE ledger_id = ? AND actor = ?
                    ORDER BY provider
                    """,
                    (clean_ledger, clean_actor),
                ).fetchall()
                art_rows = conn.execute(
                    """
                    SELECT provider, artifact_id, complete, items_json, item_count, run_id, observed_at
                    FROM observed_portal_artifacts
                    WHERE ledger_id = ? AND actor = ?
                    ORDER BY provider, artifact_id
                    """,
                    (clean_ledger, clean_actor),
                ).fetchall()

        artifacts_by_prov: dict[str, dict[str, dict[str, Any]]] = {}
        for ar in art_rows:
            pid = str(ar["provider"] or "").strip().lower()
            aid = str(ar["artifact_id"] or "").strip()
            if not pid or not aid:
                continue
            try:
                parsed_items = json.loads(ar["items_json"] or "[]")
            except ValueError:
                parsed_items = []
            artifacts_by_prov.setdefault(pid, {})[aid] = {
                "complete": bool(ar["complete"]),
                "items": parsed_items if isinstance(parsed_items, list) else [],
                "item_count": int(ar["item_count"] or 0),
                "run_id": str(ar["run_id"] or ""),
                "observed_at": str(ar["observed_at"] or ""),
            }

        out: list[dict[str, Any]] = []
        for pr in prov_rows:
            pid = str(pr["provider"] or "").strip().lower()
            if not pid:
                continue
            try:
                accounts = json.loads(pr["accounts_json"] or "[]")
            except ValueError:
                accounts = []
            try:
                unrecognized = json.loads(pr["unrecognized_json"] or "{}")
            except ValueError:
                unrecognized = {}
            try:
                confirmations = json.loads(pr["confirmations_json"] or "[]")
            except ValueError:
                confirmations = []
            out.append(
                {
                    "provider": pid,
                    "window": {
                        "from": str(pr["window_from"] or ""),
                        "to": str(pr["window_to"] or ""),
                    },
                    "complete": bool(pr["complete"]),
                    "accounts": accounts if isinstance(accounts, list) else [],
                    "unrecognized": unrecognized if isinstance(unrecognized, dict) else {},
                    "confirmations": confirmations if isinstance(confirmations, list) else [],
                    "artifacts": artifacts_by_prov.get(pid, {}),
                    "run_id": str(pr["run_id"] or ""),
                    "runner": str(pr["runner"] or ""),
                    "observed_at": str(pr["observed_at"] or ""),
                }
            )
        return out

    def record_pending_fetch_window(
        self,
        window_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        provider: str,
        account_id: str = "",
        run_id: str = "",
        link_id: str = "",
        from_date: str = "",
        to_date: str = "",
    ) -> None:
        """Persist an in-flight VNC fetch window so a container restart can reattach and claim its result."""
        wid = str(window_id or "").strip()
        who = _normalize_person(actor)
        prov = str(provider or "").strip().lower()
        lid = str(ledger_id or DEFAULT_LEDGER_ID).strip().lower() or DEFAULT_LEDGER_ID
        if not wid or not who or not prov:
            return
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO pending_fetch_windows (
                    window_id, ledger_id, actor, provider, account_id,
                    run_id, link_id, from_date, to_date, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(window_id) DO UPDATE SET
                    ledger_id = excluded.ledger_id,
                    actor = excluded.actor,
                    provider = excluded.provider,
                    account_id = excluded.account_id,
                    run_id = excluded.run_id,
                    link_id = excluded.link_id,
                    from_date = excluded.from_date,
                    to_date = excluded.to_date,
                    created_at = excluded.created_at
                """,
                (
                    wid,
                    lid,
                    who,
                    prov,
                    str(account_id or "").strip(),
                    str(run_id or "").strip(),
                    str(link_id or "").strip(),
                    str(from_date or "").strip(),
                    str(to_date or "").strip(),
                    now,
                ),
            )

    def delete_pending_fetch_window(self, window_id: str) -> None:
        """Remove a completed, failed, or expired VNC fetch window lease."""
        wid = str(window_id or "").strip()
        if not wid:
            return
        with self._tx() as conn:
            conn.execute("DELETE FROM pending_fetch_windows WHERE window_id = ?", (wid,))

    def list_pending_fetch_windows(self, *, max_age_seconds: float = 7200.0) -> list[dict[str, Any]]:
        """Return persisted in-flight VNC fetch windows, pruning entries older than ``max_age_seconds``."""
        cutoff = (datetime.now(UTC) - timedelta(seconds=max(0.0, float(max_age_seconds)))).isoformat(timespec="seconds")
        with self._tx() as conn:
            conn.execute("DELETE FROM pending_fetch_windows WHERE created_at < ?", (cutoff,))
            rows = conn.execute(
                """
                SELECT window_id, ledger_id, actor, provider, account_id,
                       run_id, link_id, from_date, to_date, created_at
                FROM pending_fetch_windows
                ORDER BY created_at ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def list_account_period_documents(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> list[dict[str, Any]]:
        """Return active document period rows for one account (including mime, filename, and placement)."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.document_id, d.filename, d.source_mime,
                       d.channel, d.artifact_family, b.accounting_role,
                       d.period_start, d.period_end, d.period_label,
                       COALESCE(
                           NULLIF(json_extract(d.provenance_json, '$.artifact_id'), ''),
                           json_extract(p.provenance_json, '$.artifact_id'),
                           ''
                       ) AS artifact_id
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                LEFT JOIN documents p ON p.document_id = d.parent_document_id
                WHERE b.ledger_id = ? AND b.account_id = ? AND b.is_active = 1
                  AND {self._binding_scope_sql('b')}
                """,
                (lid, account_id, who),
            ).fetchall()
        subs, placements = self.account_document_placement(who, account_id, ledger_id=lid)
        has_subs = bool(subs)
        out: list[dict[str, Any]] = []
        for r in rows:
            doc_id = str(r["document_id"] or "")
            p_info = placements.get(doc_id) if has_subs else None
            out.append(
                {
                    "document_id": doc_id,
                    "filename": str(r["filename"] or ""),
                    "source_mime": str(r["source_mime"] or ""),
                    "channel": r["channel"],
                    "artifact_family": r["artifact_family"],
                    "accounting_role": r["accounting_role"],
                    "period_start": r["period_start"],
                    "period_end": r["period_end"],
                    "period_label": r["period_label"],
                    "artifact_id": str(r["artifact_id"] or "").strip(),
                    "subaccount_ids": list(p_info.get("subaccount_ids") or ()) if isinstance(p_info, dict) else [],
                    "placement_scope": (
                        str(p_info.get("scope") or "none")
                        if isinstance(p_info, dict)
                        else ("none" if has_subs else "account")
                    ),
                }
            )
        return out

    def list_inactive_document_periods_by_account(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_ids: Iterable[str] = (),
    ) -> dict[str, tuple[set[tuple[str, str]], set[tuple[str, str]]]]:
        """Batch-fetch ``(inactive_doc_periods, user_trashed_periods)`` grouped by ``account_id``.

        Excludes Synci captures, non-evidence families, parent ZIP containers, and archive/skip/unmapped
        roles so unbound non-statement rows never wildcard-block ``verified_empty`` or sync planning.
        """
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_ids = sorted({str(a).strip() for a in account_ids if str(a).strip()})
        if not clean_ids:
            return {}
        placeholders = ",".join("?" for _ in clean_ids)
        out: dict[str, tuple[set[tuple[str, str]], set[tuple[str, str]]]] = {
            aid: (set(), set()) for aid in clean_ids
        }
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT b.account_id, d.period_start, d.period_end, d.period_label,
                       COALESCE(
                           NULLIF(json_extract(d.provenance_json, '$.artifact_id'), ''),
                           json_extract(p.provenance_json, '$.artifact_id'),
                           ''
                       ) AS artifact_id,
                       (t.document_id IS NOT NULL) AS is_trashed
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                LEFT JOIN documents p ON p.document_id = d.parent_document_id
                LEFT JOIN document_trash t
                  ON t.document_id = d.document_id AND t.binding_id = b.binding_id
                WHERE b.ledger_id = ? AND b.account_id IN ({placeholders})
                  AND b.is_active = 0
                  AND b.superseded_by IS NULL
                  AND LOWER(COALESCE(d.channel, '')) != 'synci'
                  AND LOWER(COALESCE(d.artifact_family, '')) NOT IN (
                      'synci_capture', 'screenshot', 'note', 'legal', 'tax', 'audit', 'other', 'archive'
                  )
                  AND LOWER(COALESCE(d.source_mime, '')) NOT IN ('application/zip', 'application/x-zip-compressed')
                  AND LOWER(COALESCE(d.filename, '')) NOT LIKE '%.zip'
                  AND LOWER(COALESCE(b.accounting_role, '')) NOT IN ('archive', 'skip', 'unmapped')
                  AND NOT EXISTS (
                      SELECT 1 FROM document_bindings b2
                      WHERE b2.document_id = b.document_id
                        AND (
                            b2.is_active = 1
                            OR b2.updated_at > b.updated_at
                            OR (b2.updated_at = b.updated_at AND b2.rowid > b.rowid)
                        )
                  )
                  AND {self._binding_scope_sql('b')}
                """,
                [lid, *clean_ids, who],
            ).fetchall()
        for r in rows:
            span = document_month_span(r["period_start"], r["period_end"], r["period_label"])
            if span is None:
                continue
            acct = str(r["account_id"] or "")
            slot = out.setdefault(acct, (set(), set()))
            aid = str(r["artifact_id"] or "").strip()
            is_t = bool(r["is_trashed"])
            for ym in iter_month_keys(span[0], span[1]):
                slot[0].add((aid, ym))
                if is_t:
                    slot[1].add((aid, ym))
        return out

    def list_inactive_document_periods(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
    ) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
        """Return ``(inactive_doc_periods, user_trashed_periods)`` as sets of ``(artifact_id, YYYY-MM)``."""
        acct = str(account_id or "").strip()
        if not acct:
            return set(), set()
        return self.list_inactive_document_periods_by_account(
            person, ledger_id=ledger_id, account_ids=[acct]
        ).get(acct, (set(), set()))

    @staticmethod
    def _row_to_doc(row: sqlite3.Row) -> DocumentRecord:
        return DocumentRecord(
            document_id=row["document_id"],
            ledger_id=row["ledger_id"],
            account_id=row["account_id"],
            owner_scope=row["owner_scope"],
            uploaded_by=row["uploaded_by"],
            provider=row["provider"],
            channel=row["channel"],
            artifact_family=row["artifact_family"],
            filename=row["filename"],
            title=row["title"],
            period_start=row["period_start"],
            period_end=row["period_end"],
            period_label=row["period_label"],
            source_sha256=row["source_sha256"],
            source_mime=row["source_mime"],
            source_bytes=int(row["source_bytes"]),
            captured_at=row["captured_at"],
            accounting_role=row["accounting_role"],
            parse_status=row["parse_status"],
            legacy_vault_path=row["legacy_vault_path"],
            provenance_json=row["provenance_json"],
            parent_document_id=row["parent_document_id"],
            parent_sha256=row["parent_sha256"],
            ingest_run_id=row["ingest_run_id"],
            reading_json=_row_reading_json(row),
        )
