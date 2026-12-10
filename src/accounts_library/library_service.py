"""Shared non-HTTP service operations for accounts-library (used by both WebUI API and MCP server).

Centralizes account creation/update validation, account visibility/write authorization,
and document ingest from raw bytes so HTTP and MCP surfaces cannot drift.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict
from typing import Any

from accounts_library.catalog import AccountsCatalog
from accounts_library.channels import NON_PRIMARY_CHANNELS, RUNNER_DELIVERY_CHANNELS
from accounts_library.ingest import clean_doc_title, extract_routing_facts, route_capture_file
from accounts_library.models import (
    DEFAULT_LEDGER_ID,
    VALID_ACCOUNT_STATUSES,
    DocumentRecord,
    validate_account_class,
    validate_channel,
)
from accounts_library.policy import (
    classify_artifact_family,
    parse_period_range,
    resolve_account_id,
    resolve_owner_scope,
)
from accounts_library.store import LibraryStore

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
_ACCOUNT_ID_RE = re.compile(r"[a-z0-9][a-z0-9._:-]{0,127}")


class ServiceError(Exception):
    """Domain error with a stable machine error code and HTTP status for API mapping."""

    def __init__(
        self,
        code: str,
        status_code: int = 400,
        detail: str = "",
        *,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(detail or code)
        self.code = code
        self.status_code = status_code
        self.detail = detail
        self.extra = dict(extra or {})

    def to_http_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": self.code}
        if self.detail:
            payload["detail"] = self.detail
        if self.extra:
            payload.update(self.extra)
        return payload


def slugify_account_id(provider: str, institution: str, display_name: str) -> str:
    """Derive a stable account_id slug from provider/institution and display_name."""
    base = f"{provider or institution}-{display_name}".strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", base).strip("-")
    return slug[:120]


def can_view_account(acct: dict[str, Any], person: str) -> bool:
    """Return True iff `person` may view `acct` under its owner_scope."""
    scope = str(acct.get("owner_scope") or "")
    if scope == "ledger":
        return True
    if scope == "private":
        owner = str(acct.get("owner_person") or acct.get("created_by") or "").strip().lower()
        return owner == person
    return False


def can_write_account(acct: dict[str, Any], person: str) -> bool:
    """Return True iff `person` may mutate or file documents into `acct`."""
    scope = str(acct.get("owner_scope") or "")
    if scope == "restricted":
        return False
    if scope == "ledger":
        return True
    if scope == "private":
        owner = str(acct.get("owner_person") or acct.get("created_by") or "").strip().lower()
        return owner == person
    return False


def _normalize_cadence_and_lag(
    raw_cadence: str,
    raw_lag: Any,
) -> tuple[str, int]:
    cleaned = (raw_cadence or "").strip().lower()
    if cleaned in ("ad_hoc", "none"):
        close_cadence = "on_demand"
    elif cleaned in ("monthly", "quarterly", "annual", "on_demand"):
        close_cadence = cleaned
    else:
        raise ServiceError("invalid_cadence", 400)

    if raw_lag is None or raw_lag == "":
        lag_months = 0
    elif isinstance(raw_lag, (bool, float)):
        raise ServiceError("invalid_lag_months", 400)
    else:
        try:
            lag_months = int(raw_lag)
        except (TypeError, ValueError) as exc:
            raise ServiceError("invalid_lag_months", 400) from exc
        if not (0 <= lag_months <= 36):
            raise ServiceError("invalid_lag_months", 400)
    if close_cadence == "on_demand":
        lag_months = 0
    return close_cadence, lag_months


def create_account(
    store: LibraryStore,
    *,
    person: str,
    ledger_id: str,
    institution: str,
    display_name: str,
    owner_scope: str,
    account_class: str | None = None,
    primary_channel: str = "upload",
    secondary_channel: str | None = None,
    currency: str | None = None,
    provider: str | None = None,
    account_id: str | None = None,
    cadence: str = "on_demand",
    acquisition_cadence: str | None = None,
    lag_months: Any = 0,
    idempotent: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Validate and create an account; returns `(account_dict, created)`.

    When `idempotent=True` and the explicit or derived `account_id` already exists in `ledger_id`
    and is viewable by `person`, returns the existing account unmodified with `created=False`.
    If it exists in another ledger, with a different owner_scope, or is not viewable by `person`,
    raises a generic error
    that does not reveal its existence.
    """
    lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    raw_scope = (owner_scope or "").strip().lower()
    if raw_scope == "restricted":
        raise ServiceError("forbidden_scope", 403)
    if raw_scope not in ("ledger", "private"):
        raise ServiceError("invalid_scope", 400)

    clean_institution = (institution or "").strip()
    clean_display_name = (display_name or "").strip()
    if not clean_institution or not clean_display_name:
        raise ServiceError("missing_required_fields", 400)

    clean_provider = (provider or "").strip().lower()
    raw_acct_id = (account_id or "").strip()
    resolved_id = raw_acct_id or slugify_account_id(clean_provider, clean_institution, clean_display_name)
    if not resolved_id or resolved_id.lower().startswith("unmapped:") or not _ACCOUNT_ID_RE.fullmatch(resolved_id.lower()):
        raise ServiceError("invalid_account_id", 400)

    raw_class = (account_class or "other").strip().lower()
    try:
        clean_class = validate_account_class(raw_class)
    except ValueError as exc:
        raise ServiceError("invalid_account_class", 400) from exc

    raw_primary = (primary_channel or "").strip()
    try:
        clean_primary = validate_channel(raw_primary)
    except ValueError as exc:
        raise ServiceError("invalid_channel", 400) from exc

    clean_secondary: str | None = None
    if isinstance(secondary_channel, str) and secondary_channel.strip():
        try:
            clean_secondary = validate_channel(secondary_channel)
        except ValueError as exc:
            raise ServiceError("invalid_secondary_channel", 400) from exc

    clean_currency = (currency or "").strip().upper()
    close_cadence, clean_lag = _normalize_cadence_and_lag(cadence, lag_months)
    clean_acq = (acquisition_cadence or close_cadence).strip().lower() or close_cadence

    existing = store.get_account_row(resolved_id)
    if existing is not None:
        if not idempotent:
            raise ServiceError("account_exists", 409, extra={"account_id": resolved_id})
        existing_lid = str(existing.get("ledger_id") or "").strip().lower()
        existing_scope = str(existing.get("owner_scope") or "").strip().lower()
        # A matching id only counts as "already created" when it is the same kind of account:
        # never hand a private request a shared account (its documents would become household-visible).
        if existing_lid == lid and existing_scope == raw_scope and can_view_account(existing, person):
            return existing, False
        raise ServiceError("account_unavailable", 403, detail="Account cannot be created.")

    try:
        rec = store.upsert_account(
            account_id=resolved_id,
            ledger_id=lid,
            institution=clean_institution,
            display_name=clean_display_name,
            account_class=clean_class,
            owner_scope=raw_scope,
            owner_person=person if raw_scope == "private" else "",
            created_by=person,
            channel=clean_primary,
            secondary_channel=clean_secondary,
            acquisition_cadence=clean_acq,
            close_cadence=close_cadence,
            lag_months=clean_lag,
            currency=clean_currency,
            provider=clean_provider,
        )
        store.export_catalog_yaml()
    except PermissionError as exc:
        raise ServiceError("forbidden_scope", 403) from exc
    except ValueError as exc:
        raise ServiceError("invalid_request", 400, detail=str(exc)) from exc
    return asdict(rec), True


def update_account(
    store: LibraryStore,
    *,
    person: str,
    account_id: str,
    ledger_id: str = DEFAULT_LEDGER_ID,
    display_name: str | None = None,
    institution: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Update editable account metadata (`display_name`, `institution`, `status`) with caller authz."""
    clean_id = (account_id or "").strip()
    lid = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
    if not clean_id or clean_id.lower().startswith("unmapped:"):
        raise ServiceError("not_found", 404, detail="Account not found.")

    acct = store.get_account_row(clean_id, ledger_id=lid)
    if acct is None or not can_view_account(acct, person):
        raise ServiceError("not_found", 404, detail="Account not found.")
    if not can_write_account(acct, person):
        raise ServiceError("forbidden_scope", 403, detail="Account is not writable.")

    if status is not None:
        clean_status = status.strip().lower()
        if clean_status not in VALID_ACCOUNT_STATUSES:
            raise ServiceError(
                "invalid_status",
                400,
                detail=f"Invalid status {status!r}; expected one of: {', '.join(sorted(VALID_ACCOUNT_STATUSES))}.",
            )
    if display_name is not None and not display_name.strip():
        raise ServiceError("invalid_display_name", 400, detail="display_name must not be empty.")
    if institution is not None and not institution.strip():
        raise ServiceError("invalid_institution", 400, detail="institution must not be empty.")

    try:
        updated = store.update_account_metadata(
            clean_id,
            ledger_id=lid,
            display_name=display_name,
            institution=institution,
            status=status,
        )
        store.export_catalog_yaml()
    except KeyError as exc:
        raise ServiceError("not_found", 404, detail="Account not found.") from exc
    except ValueError as exc:
        raise ServiceError("invalid_request", 400, detail=str(exc)) from exc
    return updated


def ingest_document_bytes(
    store: LibraryStore,
    *,
    person: str,
    raw: bytes,
    filename: str,
    ledger_id: str | None = None,
    default_channel: str = "upload",
    channel: str | None = None,
    provider: str | None = None,
    owner_scope: str | None = None,
    account_id: str | None = None,
    title: str | None = None,
    period: str | None = None,
    accounting_role: str | None = None,
    provenance: dict[str, Any] | None = None,
    run_id: str | None = None,
    catalog: AccountsCatalog | None = None,
    force_catalog_routing: bool = False,
    require_existing_writable_account: bool = False,
    allow_provenance_channel_override: bool = True,
    allow_provenance_ledger_override: bool = True,
    allow_ingest_run: bool = True,
    restricted_route_to_triage: bool = False,
    authorize_ledger: Callable[[str], None] | None = None,
) -> tuple[DocumentRecord, bool]:
    """Shared non-HTTP document ingest from raw bytes (used by web upload and MCP add_document)."""
    if not raw:
        raise ServiceError("empty_file", 400)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ServiceError("file_too_large", 413, detail=f"File exceeds maximum size of {MAX_UPLOAD_BYTES} bytes.")

    clean_filename = (filename or "").strip() or "upload.bin"
    prov: dict[str, Any] = dict(provenance or {})
    if isinstance(run_id, str) and run_id.strip() and not prov.get("run_id"):
        prov = {**prov, "run_id": run_id.strip()}
    prov_meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}

    eff_provider = str(provider or prov.get("provider") or prov_meta.get("provider") or "upload").strip().lower()
    raw_scope_str = owner_scope if isinstance(owner_scope, str) else None
    explicit_scope = raw_scope_str.strip().lower() if raw_scope_str and raw_scope_str.strip() else None
    prov_owner = str(prov.get("owner") or prov_meta.get("owner") or "").strip().lower()
    prov_owner_scope = str(prov.get("owner_scope") or prov_meta.get("owner_scope") or "").strip().lower()
    if explicit_scope == "restricted" or prov_owner == "restricted" or prov_owner_scope == "restricted":
        raise ServiceError("forbidden_scope", 403)

    explicit_acct = account_id.strip() if isinstance(account_id, str) and account_id.strip() else None
    effective_run_id = str(prov.get("run_id") or "").strip() if allow_ingest_run else ""

    if isinstance(channel, str) and channel.strip():
        eff_channel = channel.strip()
    elif allow_provenance_channel_override and prov.get("provider"):
        eff_channel = "statement-fetch"
    else:
        eff_channel = default_channel.strip()

    if allow_provenance_ledger_override:
        eff_ledger = str(ledger_id or prov.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
    else:
        eff_ledger = str(ledger_id or DEFAULT_LEDGER_ID).strip().lower()

    if require_existing_writable_account and explicit_acct is not None:
        if explicit_acct.lower().startswith("unmapped:"):
            raise ServiceError("not_found", 404, detail="Account not found.")
        acct_row = store.get_account_row(explicit_acct, ledger_id=eff_ledger)
        if acct_row is None or not can_view_account(acct_row, person):
            raise ServiceError("not_found", 404, detail="Account not found.")
        if not can_write_account(acct_row, person):
            raise ServiceError("forbidden_account", 403, detail="Account is not writable.")
        if explicit_scope is None:
            explicit_scope = str(acct_row.get("owner_scope") or "ledger").strip().lower()

    eff_role = "unmapped"
    allowed_consumers: list[str] | None = None
    routed_family: str | None = None
    routed_info: dict[str, Any] | None = None
    live_catalog = catalog if catalog is not None else store.build_live_catalog()

    if force_catalog_routing or (live_catalog is not None and (eff_channel in RUNNER_DELIVERY_CHANNELS or not explicit_acct)):
        facts = extract_routing_facts(prov)
        routed = route_capture_file(
            live_catalog,
            filename=clean_filename,
            provider=eff_provider,
            rel=facts["rel"],
            artifact=facts["artifact"],
            kind=facts["kind"],
            doc_type=facts["doc_type"],
            owner=facts["owner"],
            channel=eff_channel,
            ledger_id=eff_ledger,
            actor=person,
            requested_account_id=explicit_acct,
        )
        if restricted_route_to_triage and str(routed.get("owner_scope") or "").strip().lower() == "restricted":
            # A human caller must not learn that a restricted rule matched: quarantine like an unmatched file.
            routed = {
                **route_capture_file(
                    None,
                    filename=clean_filename,
                    provider=eff_provider,
                    channel=eff_channel,
                    ledger_id=eff_ledger,
                    actor=person,
                ),
                "quarantine_reason": "unmapped",
            }
        routed_info = routed
        resolved_acct = str(routed["account_id"])
        scope = str(routed["owner_scope"])
        eff_role = str(routed["accounting_role"])
        allowed_consumers = list(routed.get("consumers") or [])
        routed_family = routed.get("artifact_family")
        if routed.get("quarantine_reason"):
            prov = {**prov, "quarantine_reason": routed["quarantine_reason"]}
            if routed.get("candidates"):
                prov["quarantine_candidates"] = list(routed["candidates"])
    else:
        try:
            scope = resolve_owner_scope(
                prov,
                actor=person,
                explicit_scope=explicit_scope,
                default_personal=(raw_scope_str == "personal"),
            )
        except PermissionError as exc:
            raise ServiceError("forbidden_scope", 403) from exc
        except ValueError as exc:
            raise ServiceError("invalid_scope", 400) from exc
        resolved_acct = resolve_account_id(
            eff_provider,
            owner_scope=scope,
            actor=person,
            provenance=prov,
            explicit_account_id=explicit_acct,
        )
        raw_role = str(accounting_role or "").strip().lower()
        if raw_role in ("bind", "archive", "skip"):
            eff_role = raw_role
        elif not resolved_acct.lower().startswith("unmapped:"):
            eff_role = "bind"

    family = routed_family or classify_artifact_family(prov, clean_filename)
    if (
        routed_info is not None
        and routed_info.get("status") == "matched"
        and not routed_info.get("explicit_accounting_role")
        and eff_channel.strip().lower() in RUNNER_DELIVERY_CHANNELS
        and family == "credit_card_statement"
    ):
        primary_ch = str(routed_info.get("primary_channel") or "").strip().lower()
        if primary_ch and primary_ch not in NON_PRIMARY_CHANNELS:
            eff_role = "archive"

    eff_period = str(period or prov.get("period") or prov_meta.get("period") or "").strip()
    doc_title = clean_doc_title(title) or clean_doc_title(prov_meta.get("title"))
    period_start, period_end = parse_period_range(eff_period)
    if period_end is None:
        fn_start, fn_end = parse_period_range(clean_filename)
        period_start = period_start or fn_start
        period_end = fn_end

    if authorize_ledger is not None:
        authorize_ledger(eff_ledger)

    return store.ingest_bytes(
        raw,
        filename=clean_filename,
        title=doc_title,
        account_id=resolved_acct,
        owner_scope=scope,
        uploaded_by=person,
        provider=eff_provider,
        channel=eff_channel,
        ledger_id=eff_ledger,
        artifact_family=family,
        period_start=period_start,
        period_end=period_end,
        period_label=eff_period,
        accounting_role=eff_role,
        allowed_consumers=allowed_consumers,
        provenance=prov,
        ingest_run_id=effective_run_id or None,
        ensure_ingest_run=bool(effective_run_id),
    )
