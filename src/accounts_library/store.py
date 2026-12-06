"""Single SQLite WAL + FTS5 metadata store (v2 schema) paired with immutable SHA-256 CAS.

Every read query enforces `owner_scope` AND `ledger_id` isolation via active
`document_bindings` at the SQL boundary before any document metadata, snippet,
or raw byte leaves the service — never authorizing by bare SHA-256 alone.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from accounts_library.cas import ContentAddressedStore, validate_sha256
from accounts_library.extractors import (
    ExtractedPart,
    ExtractionError,
    extract_pdf_text_fallback,
    extract_structured,
    guess_mime,
    needs_whx1,
    unpack_zip_members,
)
from accounts_library.models import (
    ACCOUNT_OWNER_SCOPES,
    CONSUMER_READABLE_SCOPES,
    DEFAULT_LEDGER_ID,
    VALID_ACCOUNTING_ROLES,
    VALID_COVERAGE_MARK_STATES,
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
)
from accounts_library.policy import classify_artifact_family, parse_period_range
from accounts_library.search import build_fts_query, extract_normalized_numbers

if TYPE_CHECKING:
    from accounts_library.catalog import AccountsCatalog, RoutingRule


class RuleConflictError(ValueError):
    """Raised when a routing rule conflicts with another account's rule in the same ledger."""

    def __init__(self, message: str, *, conflicting_account_id: str, conflicting_rule_id: str = "") -> None:
        super().__init__(message)
        self.conflicting_account_id = conflicting_account_id
        self.conflicting_rule_id = conflicting_rule_id

SCHEMA_VERSION = 5
DEFAULT_CONSUMER = ""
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
    cleaned = (person or "").strip().lower()
    if not cleaned or cleaned in _RESERVED_PERSONS or cleaned.startswith("collector:"):
        raise PermissionError("Missing or invalid authenticated person.")
    return cleaned


def _normalize_ingest_actor(actor: str) -> tuple[str, bool]:
    """Normalize an ingest actor, returning `(actor_id, is_system)`."""
    cleaned = (actor or "").strip().lower()
    if _is_system_actor(cleaned):
        return cleaned, True
    return _normalize_person(cleaned), False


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
        return conn

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as conn:
            yield conn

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
                    default_oidc_required_group(),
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

    @staticmethod
    def _acct_scope_sql(alias: str = "a") -> str:
        return (
            f"({alias}.owner_scope = 'ledger' "
            f"OR ({alias}.owner_scope = 'private' AND CASE WHEN {alias}.owner_person != '' THEN {alias}.owner_person ELSE {alias}.created_by END = ?))"
        )

    def upsert_user(self, person_id: str, *, sub: str = "", display_name: str = "") -> None:
        who = _normalize_person(person_id)
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO users (person_id, sub, display_name, last_seen_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(person_id) DO UPDATE SET
                    sub = CASE WHEN excluded.sub != '' THEN excluded.sub ELSE users.sub END,
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE users.display_name END,
                    last_seen_at = excluded.last_seen_at
                """,
                (who, (sub or "").strip(), (display_name or "").strip(), now),
            )

    def list_user_labels(self) -> dict[str, str]:
        with self._read_conn() as conn:
            rows = conn.execute("SELECT person_id, display_name FROM users WHERE display_name != ''").fetchall()
            return {str(r["person_id"]): str(r["display_name"]) for r in rows}

    def _get_ledger_row(self, conn: sqlite3.Connection, ledger_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM ledgers WHERE ledger_id = ?", (ledger_id,)).fetchone()
        if row is None:
            raise ValueError(f"Unknown ledger_id: {ledger_id!r}")
        return row

    def upsert_ledger(
        self,
        *,
        ledger_id: str,
        display_name: str = "",
        allowed_scopes: Iterable[str] = ("ledger", "private", "restricted"),
        required_group: str = "",
        consumers: Iterable[str] = (),
        status: str = "active",
    ) -> LedgerRecord:
        lid = ledger_id.strip().lower()
        scopes = tuple(dict.fromkeys(s.strip().lower() for s in allowed_scopes))
        invalid = [s for s in scopes if s not in VALID_OWNER_SCOPES]
        if not scopes or invalid:
            raise ValueError(f"Invalid allowed_scopes for ledger {lid!r}: {invalid!r}")
        cons = tuple(dict.fromkeys(c.strip() for c in consumers if c and c.strip()))
        now = utc_now_iso()
        with self._tx() as conn:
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
                (lid, display_name or lid.title(), json.dumps(list(scopes)), required_group, json.dumps(list(cons)), status, now),
            )
        return LedgerRecord(
            ledger_id=lid,
            display_name=display_name or lid.title(),
            allowed_scopes=scopes,
            required_group=required_group,
            consumers=cons,
            status=status,
            updated_at=now,
        )

    def sync_catalog(self, catalog: AccountsCatalog) -> dict[str, int]:
        """Upsert all ledgers and accounts from a validated `AccountsCatalog`."""
        for ledger in catalog.ledgers.values():
            self.upsert_ledger(
                ledger_id=ledger.ledger_id,
                display_name=ledger.display_name,
                allowed_scopes=ledger.allowed_scopes,
                required_group=ledger.required_group,
                consumers=ledger.consumers,
                status=ledger.status,
            )
        for acct in catalog.accounts.values():
            eff_consumers = catalog.effective_consumers(acct)
            self.upsert_account(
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
            )
        reconciled_docs = 0
        with self._tx() as conn:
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
                    conn.execute(
                        """
                        UPDATE capture_events
                        SET owner_scope = 'restricted'
                        WHERE ledger_id = ? AND owner_scope IN ('ledger', 'private')
                          AND (
                              account_id = ?
                              OR CASE
                                  WHEN json_valid(details_json) AND json_type(details_json, '$.accounts') = 'array'
                                  THEN EXISTS (SELECT 1 FROM json_each(details_json, '$.accounts') WHERE value = ?)
                                  ELSE 0
                              END
                          )
                        """,
                        (acct.ledger_id, acct.account_id, acct.account_id),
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
                    conn.execute(
                        """
                        UPDATE capture_events
                        SET owner_scope = 'private'
                        WHERE ledger_id = ? AND owner_scope = 'ledger'
                          AND (
                              account_id = ?
                              OR CASE
                                  WHEN json_valid(details_json) AND json_type(details_json, '$.accounts') = 'array'
                                  THEN EXISTS (SELECT 1 FROM json_each(details_json, '$.accounts') WHERE value = ?)
                                  ELSE 0
                              END
                          )
                        """,
                        (acct.ledger_id, acct.account_id, acct.account_id),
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
        from accounts_library.catalog import rules_conflict

        parsed_rule = rule if isinstance(rule, _RoutingRule) else _RoutingRule(**rule)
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
                    f"Account {acct_id!r} belongs to ledger {eff_ledger!r}, not {ledger_id!r}."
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
    ) -> dict[str, Any]:
        """Validate, check cross-account conflicts in the same ledger, insert rule, and mirror YAML."""
        from accounts_library.catalog import RoutingRule as _RoutingRule
        from accounts_library.catalog import rules_conflict

        parsed_rule = rule if isinstance(rule, _RoutingRule) else _RoutingRule(**rule)
        acct_id = account_id.strip()
        if acct_id.lower().startswith("unmapped:"):
            raise ValueError(f"Cannot attach routing rules to quarantine account: {acct_id!r}")
        now = utc_now_iso()
        clean_actor = (created_by or "system").strip().lower() or "system"
        rule_dict = parsed_rule.model_dump(exclude_none=True)
        rule_json = json.dumps(rule_dict, sort_keys=True)

        with self._tx() as conn:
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
                    f"Account {acct_id!r} belongs to ledger {eff_ledger!r}, not {ledger_id!r}."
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
    ) -> bool:
        acct_id = account_id.strip()
        rid = rule_id.strip()
        with self._tx() as conn:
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
    ) -> AccountRecord:
        now = utc_now_iso()
        lid = ledger_id.strip().lower()
        clean_account_class = validate_account_class(account_class or "other")
        scope = _normalize_scope(owner_scope)
        owner_person_explicit = owner_person is not None
        clean_owner_person = (owner_person or "").strip().lower()
        opened_on_clear = isinstance(opened_on, str) and not opened_on.strip()
        clean_opened_on = opened_on.strip() if isinstance(opened_on, str) and opened_on.strip() else None
        profile_json = json.dumps(fetch_profile or {}, sort_keys=True)
        with self._tx() as conn:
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
                    fetch_profile_json = excluded.fetch_profile_json,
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
                    now,
                    1 if opened_on_clear else 0,
                    1 if owner_person_explicit else 0,
                ),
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
            updated_at=now,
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
        allowed_consumers: Iterable[str] | None = None,
        source_allowed_scopes: Iterable[str] | None = None,
        unpack_zip: bool = True,
    ) -> tuple[DocumentRecord, bool]:
        """Store raw bytes immutably in CAS, enforce ledger/account/scope invariants, and index."""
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
            # Prefer child filename's own period over parent ZIP bundle period (multi-month ZIPs).
            child_ps, child_pe = parse_period_range(member.filename)
            if child_pe is None:
                child_ps = prepared_parent["period_start"]
                child_pe = prepared_parent["period_end"]
                child_pl = period_label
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
                ingest_run_id=ingest_run_id,
                allowed_consumers=allowed_consumers,
            )
            if not parent_inserted:
                return parent_doc, parent_created

            for child_prepared in prepared_children:
                child_prepared["prov_dict"]["parent_document_id"] = parent_doc.document_id
                child_prepared["prov_dict"]["parent_sha256"] = parent_doc.source_sha256
                self._ingest_prepared_conn(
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
                    ingest_run_id=ingest_run_id,
                    allowed_consumers=allowed_consumers,
                )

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
        """Write raw bytes to CAS and perform structured extraction / ZIP unpacking outside SQLite."""
        sha256 = self.cas.put_bytes(data)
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
                "SELECT ledger_id, owner_scope, owner_person, created_by, consumers_json FROM accounts WHERE account_id = ?",
                (account_id,),
            ).fetchone()
            if acct_row is not None:
                if acct_row["ledger_id"] != lid:
                    raise PermissionError(
                        f"Account {account_id!r} belongs to ledger {acct_row['ledger_id']!r}, not {lid!r}."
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

            # Re-verify CAS presence inside BEGIN IMMEDIATE so a concurrent GC batch cannot unlink a live blob.
            if not self.cas.has(sha256):
                self.cas.put_bytes(data)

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
            if existing is None and scope != "private":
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
            if existing is None and account_id.lower().startswith("unmapped:"):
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
                existing_doc = self._row_to_doc(existing)
                return existing_doc, False, False

            # Quarantine promotion: when landing onto a real account, promote an existing unmapped:*
            # document with the same (ledger_id, source_sha256) uploaded by the same actor in place.
            if not account_id.lower().startswith("unmapped:"):
                quarantined = conn.execute(
                    """
                    SELECT d.*, b.binding_id AS cur_binding_id FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.source_sha256 = ?
                      AND b.account_id LIKE 'unmapped:%'
                      AND b.uploaded_by = ?
                      AND (b.owner_scope != 'restricted' OR ? = 'restricted')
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
                            ingest_run_id or quarantined["ingest_run_id"],
                            now,
                            now,
                        ),
                    )
                    conn.execute(
                        """
                        UPDATE documents
                        SET account_id = ?, owner_scope = ?, accounting_role = ?, artifact_family = ?
                        WHERE document_id = ?
                        """,
                        (account_id, scope, role, artifact_family, q_doc_id),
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
                    if q_sections:
                        q_parts = [
                            ExtractedPart(
                                locator=s["locator"],
                                title=s["title"],
                                markdown=s["markdown"],
                                ocr_used=bool(s["ocr_used"]),
                            )
                            for s in q_sections
                        ]
                        self._write_sections_conn(
                            conn, q_doc_id, account_id, quarantined["title"], quarantined["filename"], q_parts
                        )
                    else:
                        self._write_metadata_fts_conn(
                            conn, q_doc_id, account_id, quarantined["title"], quarantined["filename"]
                        )
                    promoted_row = conn.execute("SELECT * FROM documents WHERE document_id = ?", (q_doc_id,)).fetchone()
                    return self._row_to_doc(promoted_row), True, False

            should_auto_supersede = (
                channel.strip().lower() != "upload"
                and (
                    prov_dict.get("content_addressed") is False
                    or (
                        "content_addressed" not in prov_dict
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
                        and resolved_period_start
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
                            )
                            can_reactivate = sup_count == len(competing_ids)
                    else:
                        can_reactivate = not has_active_descendant

                    existing_sup_doc = conn.execute(
                        "SELECT * FROM documents WHERE document_id = ?",
                        (sup_doc_id,),
                    ).fetchone()
                    if can_reactivate and existing_sup_doc is not None:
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
                                prov_json if prov_dict else existing_sup_doc["provenance_json"],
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
                should_auto_supersede
                and resolved_period_start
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
                )
            binding_id = f"bnd_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO document_bindings (
                    binding_id, document_id, ledger_id, account_id, source_sha256,
                    owner_scope, uploaded_by, accounting_role, allowed_consumers_json,
                    ingest_run_id, is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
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
        period_label: str | None = None,
        allowed_consumers: Iterable[str] | None = None,
        actor: str | None = None,
        allow_scope_widen: bool = False,
    ) -> tuple[DocumentRecord, bool]:
        """Reclassify a document's binding, merging into an existing canonical target if same SHA already exists."""
        now = utc_now_iso()
        clean_actor = (actor or "").strip().lower()
        with self._tx() as conn:
            doc_row = conn.execute("SELECT * FROM documents WHERE document_id = ?", (document_id,)).fetchone()
            if doc_row is None:
                raise FileNotFoundError(f"Document not found: {document_id}")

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
                new_role = "bind"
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
                "SELECT ledger_id, owner_scope, owner_person, created_by, consumers_json FROM accounts WHERE account_id = ?",
                (new_account,),
            ).fetchone()
            if acct_row is None:
                raise ValueError(f"Target account not found: {new_account!r}")
            if acct_row["ledger_id"] != new_ledger:
                raise PermissionError(
                    f"Target account {new_account!r} belongs to ledger {acct_row['ledger_id']!r}, not {new_ledger!r}."
                )
            if not scope_is_subset(new_scope, acct_row["owner_scope"]):
                raise PermissionError(
                    f"New scope {new_scope!r} widens target account {new_account!r} scope {acct_row['owner_scope']!r}."
                )
            cur_scope = str(doc_row["owner_scope"] or "").strip().lower()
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

            if new_scope == "private":
                acct_owner = str(acct_row["owner_person"] or "").strip().lower()
                if acct_row["owner_scope"] == "private":
                    new_uploaded_by = acct_owner or str(acct_row["created_by"] or "").strip().lower() or clean_actor or doc_row["uploaded_by"]
                else:
                    new_uploaded_by = clean_actor or doc_row["uploaded_by"]
            else:
                new_uploaded_by = doc_row["uploaded_by"]

            if new_scope not in CONSUMER_READABLE_SCOPES:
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

            if canonical is not None:
                canonical_id = str(canonical["document_id"])
                conn.execute(
                    "UPDATE OR IGNORE path_aliases SET document_id = ?, ledger_id = ? WHERE document_id = ?",
                    (canonical_id, new_ledger, document_id),
                )
                conn.execute(
                    "UPDATE documents SET parent_document_id = ? WHERE parent_document_id = ?",
                    (canonical_id, document_id),
                )
                conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
                conn.execute("DELETE FROM documents WHERE document_id = ?", (document_id,))
                refreshed = conn.execute("SELECT * FROM documents WHERE document_id = ?", (canonical_id,)).fetchone()
                return self._row_to_doc(refreshed), True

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
                    (new_scope, new_role, now, document_id),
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
                    new_role,
                    json.dumps(eff_consumers),
                    doc_row["ingest_run_id"],
                    now,
                    now,
                ),
            )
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
            new_period_label = (
                period_label.strip() if isinstance(period_label, str) and period_label.strip() else doc_row["period_label"]
            )
            try:
                prov_obj = json.loads(doc_row["provenance_json"] or "{}")
            except ValueError:
                prov_obj = {}
            if not isinstance(prov_obj, dict):
                prov_obj = {}
            period_changed = (
                (period_start is not _UNSET and new_period_start != doc_row["period_start"])
                or (period_end is not _UNSET and new_period_end != doc_row["period_end"])
                or (isinstance(period_label, str) and period_label.strip() and new_period_label != doc_row["period_label"])
            )
            if period_changed:
                prov_obj["period_locked"] = True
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
            if new_account != doc_row["account_id"]:
                prov_obj.setdefault("reclassified_from", doc_row["account_id"])
            new_prov_json = json.dumps(prov_obj, sort_keys=True)
            conn.execute(
                """
                UPDATE documents
                SET ledger_id = ?, account_id = ?, owner_scope = ?, uploaded_by = ?, accounting_role = ?,
                    artifact_family = ?, provider = ?, period_start = ?, period_end = ?, period_label = ?, provenance_json = ?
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
              AND EXISTS (
                  SELECT 1 FROM document_bindings b
                  WHERE b.document_id = d.document_id AND b.is_active = 1
              )
        """
        params: list[Any] = [lid]
        if clean_provider is not None:
            sql += " AND LOWER(d.provider) = ?"
            params.append(clean_provider)
        sql += " ORDER BY d.captured_at ASC, d.document_id ASC"

        with self._read_conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        docs = [self._row_to_doc(r) for r in rows]

        matched = 0
        reclassified = 0
        merged_count = 0
        ambiguous = 0
        still_unmapped = 0
        errors: list[dict[str, str]] = []
        items: list[dict[str, Any]] = []

        for doc in docs:
            clean_uploader = (doc.uploaded_by or "").strip()
            if not clean_uploader:
                still_unmapped += 1
                continue
            try:
                parsed_prov = json.loads(doc.provenance_json or "{}")
                prov = parsed_prov if isinstance(parsed_prov, dict) else {}
            except ValueError:
                prov = {}
            rel_path = doc.legacy_vault_path or str(prov.get("relative_path") or "") or doc.filename
            doc_provider = doc.provider or str(prov.get("provider") or "")
            res = catalog.match_file(
                rel_path=rel_path,
                filename=doc.filename,
                provider=doc_provider,
                rel=str(prov.get("rel") or ""),
                artifact=str(prov.get("artifact_id") or prov.get("artifact") or ""),
                kind=str(prov.get("kind") or ""),
                doc_type=str(prov.get("doc_type") or ""),
                owner=str(prov.get("owner") or ""),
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
            "scanned": len(docs),
            "matched": matched,
            "reclassified": reclassified,
            "merged": merged_count,
            "ambiguous": ambiguous,
            "still_unmapped": still_unmapped,
            "errors": errors,
            "items": items,
        }

    def delete_document(self, document_id: str) -> bool:
        """Delete a document and its bindings/sections/FTS/aliases. Run `gc_unreferenced_cas()` to reclaim CAS bytes."""
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM documents WHERE document_id = ?", (document_id,))
            if cur.rowcount == 0:
                return False
            conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
            return True

    def gc_unreferenced_cas(self, *, batch_size: int = 50) -> dict[str, int]:
        """Remove CAS blobs not referenced by any document, binding, alias, or close hint.

        Disk discovery runs outside the SQLite write lock; each batch of up to `batch_size`
        candidates re-checks references and unlinks inside `BEGIN IMMEDIATE` so concurrent
        ingests (which re-verify `cas.has()` inside `BEGIN IMMEDIATE`) can never lose a live blob.
        """
        disk_blobs = set(self.cas.list_sha256s())
        with self._read_conn() as conn:
            db_blobs = {str(r[0]) for r in conn.execute("SELECT sha256 FROM cas_blobs").fetchall()}
        all_candidates = sorted(db_blobs | disk_blobs)
        if not all_candidates:
            return {"deleted_blobs": 0, "freed_bytes": 0}

        deleted_blobs = 0
        freed_bytes = 0
        step = max(1, int(batch_size))
        for i in range(0, len(all_candidates), step):
            chunk = all_candidates[i : i + step]
            placeholders = ",".join("?" for _ in chunk)
            with self._tx() as conn:
                referenced = {
                    str(r[0])
                    for r in conn.execute(
                        f"""
                        SELECT source_sha256 FROM documents WHERE source_sha256 IN ({placeholders})
                        UNION
                        SELECT source_sha256 FROM document_bindings WHERE source_sha256 IN ({placeholders})
                        UNION
                        SELECT source_sha256 FROM path_aliases WHERE source_sha256 IN ({placeholders})
                        """,
                        (*chunk, *chunk, *chunk),
                    ).fetchall()
                }
                to_delete = [sha for sha in chunk if sha not in referenced]
                touched_shards: set[Path] = set()
                for sha in to_delete:
                    conn.execute("DELETE FROM cas_blobs WHERE sha256 = ?", (sha,))
                    freed = self.cas.delete_bytes(sha, fsync_dir=False)
                    if freed > 0 or sha in disk_blobs:
                        deleted_blobs += 1
                        freed_bytes += freed
                        touched_shards.add(self.cas.path_for(sha).parent)
                for shard in touched_shards:
                    self.cas._fsync_dir(shard)
        return {"deleted_blobs": deleted_blobs, "freed_bytes": freed_bytes}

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
            full_title = f"{doc_title} {part.title} {filename}".strip()
            nums = extract_normalized_numbers(f"{full_title}\n{part.markdown}")
            conn.execute(
                """
                INSERT INTO fts_chunks(title, body, normalized_numbers, document_id, account_id, locator)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (full_title, part.markdown, nums, doc_id, account_id, part.locator),
            )

    def store_extracted_sections(
        self,
        document_id: str,
        parts: list[ExtractedPart],
        *,
        job_id: int | None = None,
        claim_token: str | None = None,
    ) -> bool:
        now = utc_now_iso()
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
                "UPDATE documents SET parse_status = ? WHERE document_id = ?",
                ("indexed" if parts else "stored", document_id),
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
                SELECT j.id, j.document_id, j.attempts, d.source_sha256, d.filename, d.period_end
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
    ) -> CaptureEventRecord:
        now = utc_now_iso()
        clean_actor, _ = _normalize_ingest_actor(actor)
        scope = _normalize_scope(owner_scope)
        lid = ledger_id.strip().lower()
        details_json = json.dumps(details or {}, sort_keys=True)
        with self._tx() as conn:
            self._get_ledger_row(conn, lid)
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
    ) -> dict[str, Any]:
        """Custody-safe discard for caller-owned private unmapped:* triage documents with zero aliases/hints."""
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        now = utc_now_iso()
        with self._tx() as conn:
            row = conn.execute(
                f"""
                SELECT d.document_id, d.provenance_json, b.binding_id, b.ledger_id,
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
            try:
                prov_obj = json.loads(row["provenance_json"] or "{}")
            except ValueError:
                prov_obj = {}
            if not isinstance(prov_obj, dict):
                prov_obj = {}
            prov_obj["discarded_at"] = now
            prov_obj["discarded_by"] = who
            # Soft-discard by marking active binding inactive + accounting_role='skip' while keeping CAS immutable.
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

            # Refresh FTS chunks if filename or title changed so full-text search stays consistent.
            if "filename" in changed_fields or "title" in changed_fields:
                sec_rows = conn.execute(
                    "SELECT locator, title, markdown, ocr_used FROM sections WHERE document_id = ? ORDER BY ordinal",
                    (document_id,),
                ).fetchall()
                conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (document_id,))
                if sec_rows:
                    for sr in sec_rows:
                        full_title = f"{new_title} {sr['title']} {new_fn}".strip()
                        nums = extract_normalized_numbers(f"{full_title}\n{sr['markdown']}")
                        conn.execute(
                            """
                            INSERT INTO fts_chunks(title, body, normalized_numbers, document_id, account_id, locator)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (full_title, sr["markdown"], nums, document_id, row["account_id"], sr["locator"]),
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
                    conn.execute("DELETE FROM fts_chunks WHERE document_id = ?", (dup_id,))
                    conn.execute("DELETE FROM documents WHERE document_id = ?", (dup_id,))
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

            # 4. Idempotently widen existing account-scoped provider_sync_state rows from their
            # legacy provider-wide (account_id = '') sibling so historical backfill coverage is preserved.
            sync_states_repaired = 0
            paired_sync_rows = conn.execute(
                """
                SELECT a.ledger_id, a.actor, a.provider, a.artifact_id, a.account_id,
                       a.covered_from AS a_cf, a.covered_to AS a_ct, a.exhausted AS a_ex,
                       l.covered_from AS l_cf, l.covered_to AS l_ct, l.exhausted AS l_ex
                FROM provider_sync_state a
                JOIN provider_sync_state l
                  ON l.ledger_id = a.ledger_id
                 AND l.actor = a.actor
                 AND l.provider = a.provider
                 AND l.artifact_id = a.artifact_id
                 AND l.account_id = ''
                WHERE a.account_id != ''
                """
            ).fetchall()
            for sr in paired_sync_rows:
                a_cf = str(sr["a_cf"] or "").strip()
                a_ct = str(sr["a_ct"] or "").strip()
                a_ex = int(sr["a_ex"] or 0)
                l_cf = str(sr["l_cf"] or "").strip()
                l_ct = str(sr["l_ct"] or "").strip()
                l_ex = int(sr["l_ex"] or 0)
                new_cf = min(a_cf, l_cf) if (a_cf and l_cf) else (a_cf or l_cf)
                new_ct = max(a_ct, l_ct) if (a_ct and l_ct) else (a_ct or l_ct)
                new_ex = 1 if (a_ex or l_ex) else 0
                if (new_cf, new_ct, new_ex) != (a_cf, a_ct, a_ex):
                    conn.execute(
                        """
                        UPDATE provider_sync_state
                        SET covered_from = ?, covered_to = ?, exhausted = ?
                        WHERE ledger_id = ? AND actor = ? AND provider = ? AND artifact_id = ? AND account_id = ?
                        """,
                        (
                            new_cf,
                            new_ct,
                            new_ex,
                            sr["ledger_id"],
                            sr["actor"],
                            sr["provider"],
                            sr["artifact_id"],
                            sr["account_id"],
                        ),
                    )
                    sync_states_repaired += 1

        periods = self.backfill_missing_periods()
        return {
            "deduped": deduped,
            "reclassified": reclassified,
            "roles_repaired": roles_repaired,
            "periods_updated": periods["updated"],
            "sync_states_repaired": sync_states_repaired,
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
        clauses = ["ledger_id = ?"]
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
                ORDER BY started_at DESC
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
                    item["details"] = details if isinstance(details, dict) else {}
                except ValueError:
                    item["details"] = {}
                out.append(item)
            return out

    def get_account_data_overview(
        self,
        person: str,
        account_id: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        include_preview: bool = True,
    ) -> dict[str, Any] | None:
        """Return period coverage strip, artifact family counts, and structured preview for one account."""
        import csv
        import io

        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            acct = conn.execute(
                f"SELECT * FROM accounts a WHERE a.account_id = ? AND a.ledger_id = ? AND {self._acct_scope_sql('a')}",
                (account_id, lid, who),
            ).fetchone()
            if acct is None:
                return None

            docs = conn.execute(
                f"""
                SELECT d.document_id, d.filename, d.title, d.artifact_family, d.channel,
                       d.period_start, d.period_end, d.period_label, d.source_sha256,
                       d.source_mime, d.source_bytes, d.captured_at
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND b.account_id = ? AND {self._binding_scope_sql('b')}
                ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end DESC, d.captured_at DESC
                """,
                (lid, account_id, who),
            ).fetchall()

        family_counts: dict[str, int] = {}
        channel_counts: dict[str, int] = {"feeds": 0, "upload": 0}
        source_counts: dict[str, int] = {}
        period_map: dict[str, dict[str, Any]] = {}
        for d in docs:
            fam = str(d["artifact_family"] or "other")
            family_counts[fam] = family_counts.get(fam, 0) + 1
            raw_ch = str(d["channel"] or "upload").strip().lower()
            norm_ch = "vnc" if raw_ch == "statement-fetch" else raw_ch
            source_counts[norm_ch] = source_counts.get(norm_ch, 0) + 1
            if norm_ch == "upload":
                channel_counts["upload"] += 1
            else:
                channel_counts["feeds"] += 1
            p_key = str(d["period_end"] or d["period_label"] or "")[:7]
            if len(p_key) == 7 and p_key[4] == "-":
                slot = period_map.setdefault(p_key, {"period": p_key, "count": 0, "families": []})
                slot["count"] += 1
                if fam not in slot["families"]:
                    slot["families"].append(fam)
        period_coverage = [period_map[k] for k in sorted(period_map.keys(), reverse=True)]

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
                            balances = summary["balances"][:10]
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

        return {
            "account_id": account_id,
            "ledger_id": lid,
            "total_documents": len(docs),
            "family_counts": family_counts,
            "channel_counts": channel_counts,
            "source_counts": source_counts,
            "period_coverage": period_coverage[:36],
            "preview": preview,
        }

    def list_accounts(self, person: str, *, ledger_id: str = DEFAULT_LEDGER_ID) -> list[dict[str, Any]]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        latest_order_sql = (
            "CASE WHEN b.accounting_role = 'bind' AND d.artifact_family NOT IN ('screenshot', 'note', 'legal') "
            "THEN 0 ELSE 1 END ASC, d.period_end DESC, d.captured_at DESC, d.document_id DESC"
        )
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT a.*,
                       (SELECT COUNT(*) FROM documents d
                        JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                        WHERE b.account_id = a.account_id AND b.ledger_id = ? AND {self._binding_scope_sql('b')}) AS document_count,
                       (SELECT d.period_end FROM documents d
                        JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                        WHERE b.account_id = a.account_id AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                          AND d.period_end IS NOT NULL AND d.period_end != ''
                          AND b.accounting_role != 'skip'
                        ORDER BY {latest_order_sql} LIMIT 1) AS latest_period_end,
                       (SELECT d.document_id FROM documents d
                        JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                        WHERE b.account_id = a.account_id AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                          AND d.period_end IS NOT NULL AND d.period_end != ''
                          AND b.accounting_role != 'skip'
                        ORDER BY {latest_order_sql} LIMIT 1) AS latest_document_id,
                       (SELECT d.filename FROM documents d
                        JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                        WHERE b.account_id = a.account_id AND b.ledger_id = ? AND {self._binding_scope_sql('b')}
                          AND d.period_end IS NOT NULL AND d.period_end != ''
                          AND b.accounting_role != 'skip'
                        ORDER BY {latest_order_sql} LIMIT 1) AS latest_document_filename
                FROM accounts a
                WHERE a.ledger_id = ? AND {self._acct_scope_sql('a')}
                ORDER BY a.institution, a.display_name
                """,
                (lid, who, lid, who, lid, who, lid, who, lid, who),
            ).fetchall()
            return [dict(r) for r in rows]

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
                SELECT b.account_id, d.channel, d.artifact_family, b.accounting_role,
                       d.period_start, d.period_end, d.period_label
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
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
        period: str | None = None,
        scope_filter: str | None = None,
        triage_only: bool = False,
        failed_ocr_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[DocumentRecord]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clauses = ["b.ledger_id = ?", self._binding_scope_sql("b")]
        params: list[Any] = [lid, who]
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
            if ch_norm == "feeds":
                clauses.append("LOWER(d.channel) != 'upload'")
            elif ch_norm == "portal":
                clauses.append("LOWER(d.channel) != 'synci' AND LOWER(d.artifact_family) != 'synci_capture'")
            elif ch_norm in ("vnc", "statement-fetch"):
                clauses.append("LOWER(d.channel) IN ('vnc', 'statement-fetch')")
            else:
                clauses.append("LOWER(d.channel) = ?")
                params.append(ch_norm)
        if artifact_family:
            clauses.append("d.artifact_family = ?")
            params.append(artifact_family)
        if period:
            escaped = _escape_like(period) + "%"
            clauses.append("(d.period_label LIKE ? ESCAPE '\\' OR d.period_end LIKE ? ESCAPE '\\')")
            params.extend([escaped, escaped])
        safe_limit = max(1, min(int(limit), 1000))
        safe_offset = max(0, int(offset))
        params.extend([safe_limit, safe_offset])
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.* FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE {' AND '.join(clauses)}
                ORDER BY (d.period_end IS NULL OR d.period_end = '') ASC, d.period_end DESC, d.captured_at DESC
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
    ) -> DocumentRecord | None:
        who = _normalize_person(person)
        clauses = ["d.document_id = ?", self._binding_scope_sql("b")]
        params: list[Any] = [document_id, who]
        if ledger_id is not None:
            clauses.append("b.ledger_id = ?")
            params.append(ledger_id.strip().lower())
        with self._read_conn() as conn:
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

    def get_document_raw(
        self,
        person: str,
        document_id: str,
        *,
        ledger_id: str | None = None,
    ) -> tuple[DocumentRecord, bytes] | None:
        """Authorize raw byte read strictly through the document's active binding (never by bare SHA)."""
        doc = self.get_document(person, document_id, ledger_id=ledger_id)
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
        doc = self.get_document(person, document_id, ledger_id=ledger_id)
        if doc is None:
            return None
        who = _normalize_person(person)
        with self._read_conn() as conn:
            if doc.period_end:
                row = conn.execute(
                    f"""
                    SELECT d.* FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.account_id = ? AND d.artifact_family = ? AND d.document_id != ?
                      AND {self._binding_scope_sql('b')}
                      AND d.period_end IS NOT NULL AND d.period_end < ?
                    ORDER BY d.period_end DESC, d.captured_at DESC
                    LIMIT 1
                    """,
                    (doc.ledger_id, doc.account_id, doc.artifact_family, doc.document_id, who, doc.period_end),
                ).fetchone()
            else:
                row = conn.execute(
                    f"""
                    SELECT d.* FROM documents d
                    JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                    WHERE b.ledger_id = ? AND b.account_id = ? AND d.artifact_family = ? AND d.document_id != ?
                      AND {self._binding_scope_sql('b')}
                      AND d.captured_at < ?
                    ORDER BY d.captured_at DESC
                    LIMIT 1
                    """,
                    (doc.ledger_id, doc.account_id, doc.artifact_family, doc.document_id, who, doc.captured_at),
                ).fetchone()
            return self._row_to_doc(row) if row is not None else None

    def search(
        self,
        person: str,
        query: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        account_id: str | None = None,
        provider: str | None = None,
        artifact_family: str | None = None,
        limit: int = 30,
        highlight_start: str = "[",
        highlight_end: str = "]",
    ) -> list[SearchHit]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        fts_expr = build_fts_query(query)
        if not fts_expr:
            return []
        clauses = ["b.ledger_id = ?", self._binding_scope_sql("b")]
        params: list[Any] = [highlight_start, highlight_end, fts_expr, lid, who]
        if account_id:
            clauses.append("b.account_id = ?")
            params.append(account_id)
        if provider:
            clauses.append("d.provider = ?")
            params.append(provider)
        if artifact_family:
            clauses.append("d.artifact_family = ?")
            params.append(artifact_family)
        safe_limit = max(1, min(int(limit), 100))
        params.append(safe_limit)
        with self._read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT d.document_id, d.ledger_id, b.account_id, b.owner_scope, d.provider, d.artifact_family,
                       d.title, d.filename, d.period_label, fts_chunks.locator,
                       snippet(fts_chunks, 1, ?, ?, '...', 24) AS snippet,
                       bm25(fts_chunks) AS rank
                FROM fts_chunks
                JOIN documents d ON d.document_id = fts_chunks.document_id
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE fts_chunks MATCH ? AND {' AND '.join(clauses)}
                ORDER BY rank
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
                )
                for r in rows
            ]

    def list_capture_events(
        self,
        person: str,
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        provider: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[CaptureEventRecord]:
        who = _normalize_person(person)
        lid = ledger_id.strip().lower()
        clean_acct = (account_id or "").strip() or None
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
        params.append(max(1, min(int(limit), 200)))
        with self._read_conn() as conn:
            if clean_acct:
                acct_row = conn.execute(
                    "SELECT owner_scope, owner_person, created_by FROM accounts WHERE ledger_id = ? AND account_id = ?",
                    (lid, clean_acct),
                ).fetchone()
                if acct_row is not None:
                    acct_scope = str(acct_row["owner_scope"] or "").strip().lower()
                    acct_owner = str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower()
                    if acct_scope == "restricted":
                        return []
                    if acct_scope != "ledger" and acct_owner != who:
                        return []
                if clean_acct.lower().startswith("unmapped:"):
                    if not clean_acct.lower().endswith(f":{who}"):
                        acct_is_own_ledger = (
                            acct_row is not None
                            and str(acct_row["owner_scope"] or "").strip().lower() == "ledger"
                            and str(acct_row["owner_person"] or acct_row["created_by"] or "").strip().lower() == who
                        )
                        if not acct_is_own_ledger:
                            return []
            rows = conn.execute(
                f"SELECT * FROM capture_events WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
            out: list[CaptureEventRecord] = []
            for r in rows:
                doc_count = int(r["document_count"])
                details_json = r["details_json"]
                reason = r["reason"]
                if clean_acct:
                    try:
                        parsed = json.loads(details_json or "{}")
                    except ValueError:
                        parsed = None
                    orig_accounts = (
                        parsed.get("accounts")
                        if isinstance(parsed, dict) and isinstance(parsed.get("accounts"), list)
                        else []
                    )
                    is_multi_account = (str(r["account_id"] or "") != clean_acct) or any(
                        a != clean_acct for a in orig_accounts
                    )
                    if is_multi_account:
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
                            if len(trimmed_docs) != len(orig_docs):
                                doc_count = len(trimmed_docs)
                            modified = True
                        if isinstance(parsed.get("accounts"), list):
                            parsed["accounts"] = [a for a in parsed["accounts"] if a == clean_acct]
                            modified = True
                        if isinstance(parsed.get("skipped"), list):
                            if is_multi_account:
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
                        if is_multi_account:
                            if "coverage" in parsed:
                                cov = parsed["coverage"]
                                if isinstance(cov, dict):
                                    parsed["coverage"] = {k: v for k, v in cov.items() if k == clean_acct}
                                elif isinstance(cov, list):
                                    parsed["coverage"] = [
                                        c for c in cov if isinstance(c, dict) and c.get("account_id") == clean_acct
                                    ]
                                else:
                                    parsed.pop("coverage", None)
                                modified = True
                            if "artifacts" in parsed:
                                arts = parsed["artifacts"]
                                if isinstance(arts, dict):
                                    parsed["artifacts"] = {k: v for k, v in arts.items() if k == clean_acct}
                                elif isinstance(arts, list):
                                    parsed["artifacts"] = [
                                        a for a in arts if isinstance(a, dict) and a.get("account_id") == clean_acct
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
                            if "diagnostics" in parsed:
                                parsed.pop("diagnostics", None)
                                modified = True
                        if modified:
                            details_json = json.dumps(parsed, sort_keys=True)
                out_account_id = clean_acct if (clean_acct and is_multi_account) else r["account_id"]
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
    def _binding_allows_consumer(row: sqlite3.Row, consumer: str) -> bool:
        if row["owner_scope"] not in CONSUMER_READABLE_SCOPES:
            return False
        if row["accounting_role"] not in ("bind", "archive"):
            return False
        try:
            allowed = json.loads(row["allowed_consumers_json"] or "[]")
        except ValueError:
            return False
        return isinstance(allowed, list) and consumer in allowed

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
        with self._read_conn() as conn:
            row = conn.execute(
                """
                SELECT pa.source_sha256, b.owner_scope, b.accounting_role, b.allowed_consumers_json
                FROM path_aliases pa
                JOIN document_bindings b ON b.document_id = pa.document_id
                  AND (b.is_active = 1 OR b.superseded_by IS NOT NULL)
                JOIN documents d ON d.document_id = b.document_id
                WHERE pa.ledger_id = ? AND pa.legacy_vault_path = ? AND b.ledger_id = ?
                  AND d.owner_scope = 'ledger'
                  AND d.ledger_id = b.ledger_id
                  AND d.accounting_role IN ('bind', 'archive')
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
            if row is None or not self._binding_allows_consumer(row, consumer):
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
        limit: int = 500,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List active, consumer-allowed bindings for downstream HTTP pull.

        Fail-closed invariants:
        - Honors ledger-declared `consumers` for any ledger (returns empty list if
          the ledger does not exist or does not declare `consumer`).
        - Requires `owner_scope = 'ledger'` and `accounting_role IN ('bind', 'archive')`.
        - Optionally excludes channels named in `exclude_channels`.
        - Enforces exact `consumer` membership in `allowed_consumers_json`.
        """
        lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        clean_consumer = (consumer or "").strip()
        if not lid or not clean_consumer:
            return []
        safe_limit = max(1, min(int(limit), 1000))
        safe_offset = max(0, int(offset))
        excluded = tuple(
            sorted({c.strip().lower() for c in (exclude_channels or ()) if c and c.strip()})
        )
        clauses = [
            "b.is_active = 1",
            "b.ledger_id = ?",
            "b.owner_scope = 'ledger'",
            "b.accounting_role IN ('bind', 'archive')",
        ]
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
        with self._read_conn() as conn:
            ledger_row = conn.execute(
                "SELECT consumers_json FROM ledgers WHERE ledger_id = ?",
                (lid,),
            ).fetchone()
            if ledger_row is None:
                return []
            try:
                ledger_consumers = json.loads(ledger_row["consumers_json"] or "[]")
            except ValueError:
                return []
            if not isinstance(ledger_consumers, list) or clean_consumer not in ledger_consumers:
                return []
            rows = conn.execute(
                f"""
                SELECT b.binding_id, b.document_id, b.ledger_id, b.account_id,
                       b.source_sha256, b.owner_scope, b.accounting_role,
                       b.allowed_consumers_json, b.updated_at,
                       d.provider, d.channel, d.artifact_family, d.filename, d.title,
                       d.period_start, d.period_end, d.period_label,
                       d.source_mime, d.source_bytes, d.captured_at
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE {' AND '.join(clauses)}
                ORDER BY b.updated_at ASC, d.document_id ASC
                """,
                params,
            ).fetchall()
        matched: list[dict[str, Any]] = []
        for r in rows:
            if not self._binding_allows_consumer(r, clean_consumer):
                continue
            matched.append(
                {
                    "binding_id": str(r["binding_id"]),
                    "document_id": str(r["document_id"]),
                    "ledger_id": str(r["ledger_id"]),
                    "account_id": str(r["account_id"]),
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
                }
            )
        return matched[safe_offset : safe_offset + safe_limit]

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
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT b.owner_scope, b.accounting_role, b.allowed_consumers_json
                FROM document_bindings b
                JOIN documents d ON d.document_id = b.document_id
                WHERE b.source_sha256 = ? AND (b.is_active = 1 OR b.superseded_by IS NOT NULL) AND b.ledger_id = ?
                  AND b.owner_scope = 'ledger'
                  AND b.accounting_role IN ('bind', 'archive')
                  AND d.owner_scope = 'ledger'
                  AND d.ledger_id = b.ledger_id
                  AND d.accounting_role IN ('bind', 'archive')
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
            return any(self._binding_allows_consumer(r, consumer) for r in rows)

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
                SELECT COUNT(*) AS cnt, COALESCE(SUM(d.source_bytes), 0) AS total_bytes
                FROM documents d
                JOIN document_bindings b ON b.document_id = d.document_id AND b.is_active = 1
                WHERE b.ledger_id = ? AND {self._binding_scope_sql('b')}
                """,
                (lid, who),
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
            acct_count = len(self.list_accounts(who, ledger_id=lid))
            return {
                "ledger_id": lid,
                "accounts": acct_count,
                "documents": int(row["cnt"]),
                "pending_extractions": int(pending_jobs),
                "failed_extractions": int(failed_jobs),
                "scoped_bytes": int(row["total_bytes"]),
            }

    def authorize_ledger_access(
        self,
        person: str,
        ledger_id: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
    ) -> dict[str, Any]:
        """Verify ``person`` (and ``groups``) may access ``ledger_id``.

        - Requires ``required_group in groups`` fail-closed whenever ``require_groups=True``
          (default), for any non-default ledger, or whenever ``groups`` is non-None.
        - Requires ``ledger`` or ``private`` in ``ledger.allowed_scopes``.
        """
        _normalize_person(person)
        lid = ledger_id.strip().lower()
        with self._read_conn() as conn:
            row = self._get_ledger_row(conn, lid)
            allowed_scopes = set(json.loads(row["allowed_scopes_json"]))
            if not (allowed_scopes & ACCOUNT_OWNER_SCOPES):
                raise PermissionError(f"Ledger {lid!r} does not permit human-readable scopes.")
            required_group = str(row["required_group"] or "").strip()
            enforce = require_groups or (lid != DEFAULT_LEDGER_ID) or (groups is not None)
            if enforce and required_group:
                group_set = {g.strip() for g in (groups or ()) if g and g.strip()}
                if required_group not in group_set:
                    raise PermissionError(
                        f"Ledger {lid!r} requires group {required_group!r}."
                    )
            return {
                "ledger_id": row["ledger_id"],
                "display_name": row["display_name"],
                "allowed_scopes": sorted(allowed_scopes),
                "required_group": required_group,
                "consumers": json.loads(row["consumers_json"]),
                "status": row["status"],
            }

    def list_ledgers(
        self,
        person: str,
        groups: Iterable[str] | None = None,
        *,
        require_groups: bool = True,
    ) -> list[dict[str, Any]]:
        """Return ledgers visible to ``person`` given their ``groups``."""
        _normalize_person(person)
        group_set = {g.strip() for g in (groups or ()) if g and g.strip()} if groups is not None else None
        out: list[dict[str, Any]] = []
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM ledgers ORDER BY CASE WHEN ledger_id = 'financial' THEN 0 ELSE 1 END, ledger_id"
            ).fetchall()
            for row in rows:
                lid = str(row["ledger_id"])
                allowed_scopes = set(json.loads(row["allowed_scopes_json"]))
                if not (allowed_scopes & ACCOUNT_OWNER_SCOPES):
                    continue
                required_group = str(row["required_group"] or "").strip()
                enforce = require_groups or (lid != DEFAULT_LEDGER_ID) or (group_set is not None)
                if enforce and required_group and (group_set is None or required_group not in group_set):
                    continue
                out.append(
                    {
                        "ledger_id": lid,
                        "display_name": row["display_name"],
                        "allowed_scopes": sorted(allowed_scopes),
                        "required_group": required_group,
                        "consumers": json.loads(row["consumers_json"]),
                        "status": row["status"],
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

    def set_checkpoint(
        self,
        source_name: str,
        ledger_id: str,
        checkpoint: dict[str, Any],
        *,
        last_run_id: str | None = None,
    ) -> None:
        now = utc_now_iso()
        lid = ledger_id.strip().lower()
        with self._tx() as conn:
            self._get_ledger_row(conn, lid)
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
                (source_name, lid, json.dumps(checkpoint, sort_keys=True), last_run_id, now),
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
        period_start: str,
        new_source_sha256: str,
        provider: str = "",
        new_doc_id: str | None = None,
        filename: str = "",
        provenance: dict[str, Any] | None = None,
        owner_scope: str = "ledger",
        uploaded_by: str = "",
    ) -> list[sqlite3.Row]:
        new_prov = provenance if isinstance(provenance, dict) else {}
        new_art = str(new_prov.get("artifact_id") or "").strip()
        new_cur = str(new_prov.get("currency") or "").strip().upper()
        new_rel = str(new_prov.get("rel") or "").strip()

        clauses = [
            "b.ledger_id = ?",
            "b.account_id = ?",
            "b.is_active = 1",
            "LOWER(d.channel) != 'upload'",
            "d.period_start = ?",
            "b.source_sha256 != ?",
        ]
        params: list[Any] = [ledger_id, account_id, period_start, new_source_sha256]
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
            SELECT b.binding_id, d.document_id, d.filename, d.provenance_json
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
            old_art = str(old_prov.get("artifact_id") or "").strip()
            if new_art and old_art:
                old_cur = str(old_prov.get("currency") or "").strip().upper()
                old_rel = str(old_prov.get("rel") or "").strip()
                if (new_art, new_cur, new_rel) != (old_art, old_cur, old_rel):
                    continue
            else:
                if filename and str(row["filename"]) != filename:
                    continue
            matched.append(row)
        return matched

    @staticmethod
    def _supersede_period_binding_conn(
        conn: sqlite3.Connection,
        *,
        ledger_id: str,
        account_id: str,
        artifact_family: str,
        period_start: str,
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
    ) -> int:
        ts = now or utc_now_iso()
        new_prov = provenance if isinstance(provenance, dict) else {}
        new_art = str(new_prov.get("artifact_id") or "").strip()
        new_cur = str(new_prov.get("currency") or "").strip().upper()
        new_rel = str(new_prov.get("rel") or "").strip()
        new_rows = new_prov.get("rows")
        new_obs = str(new_prov.get("observed_start") or "").strip()

        clauses = [
            "b.ledger_id = ?",
            "b.account_id = ?",
            "b.is_active = 1",
            "LOWER(d.channel) != 'upload'",
            "d.period_start = ?",
            "d.period_end IS NOT NULL",
            "d.period_end != ''",
            "d.period_end <= ?",
            "b.source_sha256 != ?",
        ]
        params: list[Any] = [ledger_id, account_id, period_start, period_end, new_source_sha256]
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
            SELECT b.binding_id, d.filename, d.provenance_json
            FROM document_bindings b
            JOIN documents d ON d.document_id = b.document_id
            WHERE {' AND '.join(clauses)}
            """,
            params,
        ).fetchall()
        if not rows:
            return 0

        to_supersede: list[str] = []
        for row in rows:
            try:
                old_prov = json.loads(row["provenance_json"] or "{}")
                if not isinstance(old_prov, dict):
                    old_prov = {}
            except ValueError:
                old_prov = {}

            old_art = str(old_prov.get("artifact_id") or "").strip()
            if new_art and old_art:
                old_cur = str(old_prov.get("currency") or "").strip().upper()
                old_rel = str(old_prov.get("rel") or "").strip()
                if (new_art, new_cur, new_rel) != (old_art, old_cur, old_rel):
                    continue
            else:
                if filename and str(row["filename"]) != filename:
                    continue

            old_rows = old_prov.get("rows")
            if isinstance(old_rows, int) and not isinstance(old_rows, bool):
                if not isinstance(new_rows, int) or isinstance(new_rows, bool) or new_rows < old_rows:
                    continue

            old_obs = str(old_prov.get("observed_start") or "").strip()
            if old_obs and (not new_obs or new_obs > old_obs):
                continue

            to_supersede.append(str(row["binding_id"]))

        if require_all_binding_ids is not None and not require_all_binding_ids.issubset(set(to_supersede)):
            return 0

        for bnd_id in to_supersede:
            conn.execute(
                "UPDATE document_bindings SET is_active = 0, superseded_by = ?, updated_at = ? WHERE binding_id = ?",
                (new_doc_id, ts, bnd_id),
            )
        return len(to_supersede)

    def supersede_documents(
        self,
        superseded_by_doc_id: str,
        target_doc_ids: Iterable[str],
        *,
        dry_run: bool = True,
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
                    SELECT binding_id, ledger_id, account_id, owner_scope, uploaded_by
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
            for trow, active_rows in target_entries:
                tid = str(trow["document_id"])
                if not dry_run and active_rows:
                    for b in active_rows:
                        conn.execute(
                            "UPDATE document_bindings SET is_active = 0, superseded_by = ?, updated_at = ? WHERE binding_id = ?",
                            (sup_id, now, b["binding_id"]),
                        )
                if active_rows:
                    updated_count += len(active_rows)
                results.append(
                    {
                        "document_id": tid,
                        "filename": str(trow["filename"]),
                        "active_bindings": len(active_rows),
                        "updated": (len(active_rows) > 0 and not dry_run),
                    }
                )
            return {
                "dry_run": bool(dry_run),
                "superseded_by": sup_id,
                "ledger_id": sup_ledger,
                "account_id": sup_account,
                "updated_count": updated_count if not dry_run else 0,
                "would_update_count": updated_count,
                "targets": results,
            }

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
            if clean_acct:
                sql += " AND account_id IN (?, '')"
                params.append(clean_acct)
            else:
                sql += " AND account_id = ''"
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
        if clean_acct:
            # Monotonically merge matching account-scoped and legacy ('') rows per (provider, artifact_id),
            # preferring account-scoped metadata while preserving the widest coverage and exhausted flag.
            acct_rows: dict[tuple[str, str], dict[str, Any]] = {}
            legacy_rows: dict[tuple[str, str], dict[str, Any]] = {}
            ordered_keys: list[tuple[str, str]] = []
            for item in raw_out:
                key = (item["provider"], item["artifact_id"])
                if key not in ordered_keys:
                    ordered_keys.append(key)
                if item["account_id"] == clean_acct:
                    acct_rows[key] = item
                elif item["account_id"] == "":
                    legacy_rows[key] = item
            merged_out: list[dict[str, Any]] = []
            for key in ordered_keys:
                a_row = acct_rows.get(key)
                l_row = legacy_rows.get(key)
                if a_row is not None and l_row is not None:
                    a_cf = str(a_row.get("covered_from") or "").strip()
                    l_cf = str(l_row.get("covered_from") or "").strip()
                    a_ct = str(a_row.get("covered_to") or "").strip()
                    l_ct = str(l_row.get("covered_to") or "").strip()
                    a_det = a_row.get("details") if isinstance(a_row.get("details"), dict) else {}
                    l_det = l_row.get("details") if isinstance(l_row.get("details"), dict) else {}
                    merged_out.append(
                        {
                            **a_row,
                            "covered_from": min(a_cf, l_cf) if (a_cf and l_cf) else (a_cf or l_cf),
                            "covered_to": max(a_ct, l_ct) if (a_ct and l_ct) else (a_ct or l_ct),
                            "exhausted": bool(a_row.get("exhausted")) or bool(l_row.get("exhausted")),
                            "details": {**l_det, **a_det},
                        }
                    )
                elif a_row is not None:
                    merged_out.append(a_row)
                elif l_row is not None:
                    merged_out.append(l_row)
            return merged_out
        return raw_out

    def touch_accounts_last_synced(
        self,
        account_ids: Iterable[str],
        *,
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str,
        synced_at: str | None = None,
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
        with self._tx() as conn:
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
    ) -> dict[str, Any]:
        """Monotonically merge and persist actor-isolated sync state for `(ledger_id, actor, provider, artifact_id, account_id)`."""
        who, _is_sys = _normalize_ingest_actor(actor)
        lid = ledger_id.strip().lower()
        clean_provider = provider.strip().lower()
        clean_artifact = artifact_id.strip()
        clean_account_id = (account_id or "").strip()
        if not clean_provider or not clean_artifact:
            raise ValueError("provider and artifact_id are required")
        ts = (last_run_at or "").strip() or utc_now_iso()
        new_cf = (covered_from or "").strip()
        new_ct = (covered_to or "").strip()
        new_ex = 1 if exhausted else 0
        new_status = (last_status or "").strip()
        new_details = details if isinstance(details, dict) else {}

        with self._tx() as conn:
            if clean_account_id:
                existing_rows = conn.execute(
                    """
                    SELECT account_id, covered_from, covered_to, exhausted, details_json
                    FROM provider_sync_state
                    WHERE ledger_id = ? AND actor = ? AND provider = ? AND artifact_id = ?
                      AND account_id IN (?, '')
                    """,
                    (lid, who, clean_provider, clean_artifact, clean_account_id),
                ).fetchall()
                existing = next((r for r in existing_rows if r["account_id"] == clean_account_id), None)
                legacy = next((r for r in existing_rows if r["account_id"] == ""), None)
            else:
                existing = conn.execute(
                    """
                    SELECT account_id, covered_from, covered_to, exhausted, details_json
                    FROM provider_sync_state
                    WHERE ledger_id = ? AND actor = ? AND provider = ? AND artifact_id = ? AND account_id = ''
                    """,
                    (lid, who, clean_provider, clean_artifact),
                ).fetchone()
                legacy = None

            cf_candidates: list[str] = [new_cf] if new_cf else []
            ct_candidates: list[str] = [new_ct] if new_ct else []
            eff_ex = new_ex
            merged_details: dict[str, Any] = {}
            for src_row in (legacy, existing):
                if src_row is None:
                    continue
                src_cf = str(src_row["covered_from"] or "").strip()
                src_ct = str(src_row["covered_to"] or "").strip()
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
            merged_details.update(new_details)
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
        with self._tx() as conn:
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
        )
