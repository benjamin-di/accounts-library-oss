"""Core domain models for the primary-source Accounts Library."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

DEFAULT_LEDGER_ID = "financial"
# Sentinel stored in ledgers.required_group for app-ACL-managed ledgers so
# older binaries that only check required_group fail closed on downgrade.
ACL_REQUIRED_GROUP_SENTINEL = "__al_acl__"
# Dedicated internal consumer for multi-user Household Accounts workspaces.
# Hard-restricted to ACL-managed ledgers (required_group == ACL_REQUIRED_GROUP_SENTINEL).
WORKSPACES_CONSUMER = "household-workspaces"

LedgerRole = Literal["owner", "editor", "viewer"]
VALID_LEDGER_ROLES = frozenset({"owner", "editor", "viewer"})
LEDGER_ROLE_RANK: dict[str, int] = {"viewer": 1, "editor": 2, "owner": 3}

OwnerScope = Literal["ledger", "private", "restricted"]
VALID_OWNER_SCOPES = frozenset({"ledger", "private", "restricted"})
ACCOUNT_OWNER_SCOPES = frozenset({"ledger", "private"})
CONSUMER_READABLE_SCOPES = frozenset({"ledger"})

Channel = str
DEFAULT_CHANNELS = frozenset(
    {
        "archive_import",
        "directory",
        "synci",
        "vnc",
        "laptop",
        "android",
        "push",
        "onedrive_inbox",
        "portfolio_flex_export",
        "upload",
        "statement-fetch",
    }
)
VALID_CHANNELS = DEFAULT_CHANNELS
CHANNEL_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def validate_channel(value: str) -> str:
    """Normalize and validate a `channel` lowercase slug."""
    cleaned = (value or "").strip().lower()
    if not CHANNEL_SLUG_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid channel {value!r}; expected lowercase slug matching ^[a-z0-9][a-z0-9._-]{{0,63}}$")
    return cleaned

AccountClass = str
DEFAULT_ACCOUNT_CLASSES = frozenset(
    {
        "cash",
        "brokerage",
        "credit",
        "loan",
        "private_fund",
        "insurance",
        "healthcare",
        "utility",
        "saas",
        "payroll",
        "pension",
        "tax",
        "property",
        "government",
        "other",
    }
)
VALID_ACCOUNT_CLASSES = DEFAULT_ACCOUNT_CLASSES
ACCOUNT_CLASS_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def validate_account_class(value: str) -> str:
    """Normalize and validate an `account_class` lowercase slug."""
    cleaned = (value or "").strip().lower()
    if not ACCOUNT_CLASS_SLUG_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid account_class {value!r}; expected lowercase slug matching ^[a-z0-9][a-z0-9._-]{{0,63}}$")
    return cleaned

AccountStatus = Literal["active", "closed"]
VALID_ACCOUNT_STATUSES = frozenset({"active", "closed"})

BetweenStatements = Literal["carry", "require"]
VALID_BETWEEN_STATEMENTS = frozenset({"carry", "require"})

ArtifactFamily = Literal[
    "estatement",
    "csv",
    "broker_report",
    "quarterly",
    "tax",
    "capital_call",
    "distribution",
    "audit",
    "legal",
    "advice",
    "synci_capture",
    "holdings",
    "transactions",
    "transactions_csv",
    "nav",
    "screenshot",
    "trade_confirmation",
    "credit_card_statement",
    "mt_message",
    "edoc",
    "note",
    "other",
]

AccountingRole = Literal["bind", "archive", "skip", "unmapped"]
VALID_ACCOUNTING_ROLES = frozenset({"bind", "archive", "skip", "unmapped"})

CoverageMarkState = Literal["unavailable", "beyond_lookback"]
VALID_COVERAGE_MARK_STATES = frozenset({"unavailable", "beyond_lookback"})

# Scope partial order: doc_scope <= account_scope.
# Narrowing (e.g. ledger -> private -> restricted) is allowed;
# widening (e.g. private -> ledger, restricted -> private/ledger) is forbidden.
_ALLOWED_DOC_SCOPES_FOR_ACCOUNT: dict[str, frozenset[str]] = {
    "ledger": frozenset({"ledger", "private", "restricted"}),
    "private": frozenset({"private", "restricted"}),
    "restricted": frozenset({"restricted"}),
}


def scope_is_subset(doc_scope: str, account_scope: str) -> bool:
    """Return True iff `doc_scope <= account_scope` in the privacy lattice."""
    allowed = _ALLOWED_DOC_SCOPES_FOR_ACCOUNT.get(account_scope)
    if allowed is None:
        return False
    return doc_scope in allowed


@dataclass(frozen=True)
class LedgerRecord:
    ledger_id: str
    display_name: str
    allowed_scopes: tuple[str, ...]
    required_group: str = ""
    consumers: tuple[str, ...] = ()
    status: str = "active"
    updated_at: str = ""


@dataclass(frozen=True)
class AccountRecord:
    account_id: str
    institution: str
    display_name: str
    owner_scope: OwnerScope
    channel: str
    ledger_id: str = DEFAULT_LEDGER_ID
    account_class: AccountClass = "other"
    status: AccountStatus = "active"
    opened_on: str | None = None
    closed_on: str | None = None
    secondary_channel: str | None = None
    acquisition_cadence: str = "monthly"
    close_cadence: str = "monthly"
    lag_months: int = 0
    between_statements: BetweenStatements = "carry"
    consumers_json: str = "[]"
    currency: str = ""
    provider: str = ""
    owner_person: str = ""
    fetch_profile_json: str = "{}"
    last_synced_at: str | None = None
    updated_at: str = ""


@dataclass(frozen=True)
class DocumentRecord:
    document_id: str
    account_id: str
    owner_scope: OwnerScope
    uploaded_by: str
    provider: str
    channel: str
    artifact_family: str
    filename: str
    title: str
    period_start: str | None
    period_end: str | None
    period_label: str
    source_sha256: str
    source_mime: str
    source_bytes: int
    captured_at: str
    ledger_id: str = DEFAULT_LEDGER_ID
    accounting_role: AccountingRole = "unmapped"
    parse_status: str = "pending"
    legacy_vault_path: str | None = None
    provenance_json: str = "{}"
    parent_document_id: str | None = None
    parent_sha256: str | None = None
    ingest_run_id: str | None = None
    #: The shared reader's READING of a photographed document as JSON; '' when not model-read.
    reading_json: str = ""


@dataclass(frozen=True)
class DocumentBindingRecord:
    binding_id: str
    document_id: str
    ledger_id: str
    account_id: str
    source_sha256: str
    owner_scope: OwnerScope
    uploaded_by: str
    accounting_role: AccountingRole
    allowed_consumers: tuple[str, ...]
    ingest_run_id: str | None
    is_active: bool
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class SectionRecord:
    document_id: str
    locator: str
    title: str
    ordinal: int
    markdown: str
    ocr_used: bool = False


@dataclass(frozen=True)
class CaptureEventRecord:
    id: int
    account_id: str
    provider: str
    channel: str
    actor: str
    owner_scope: OwnerScope
    status: str  # ok | partial | skipped | error
    reason: str
    period_label: str
    document_count: int
    details_json: str
    created_at: str
    ledger_id: str = DEFAULT_LEDGER_ID


@dataclass(frozen=True)
class SearchHit:
    document_id: str
    account_id: str
    owner_scope: str
    provider: str
    artifact_family: str
    title: str
    filename: str
    period_label: str
    locator: str
    snippet: str
    rank: float
    ledger_id: str = DEFAULT_LEDGER_ID
    # "english" when the hit came from the machine-translation index (snippet is English).
    matched_in: str = "original"
