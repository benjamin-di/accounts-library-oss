"""Shared non-HTTP service operations for accounts-library (used by both WebUI API and MCP server).

Centralizes account creation/update validation, account visibility/write authorization,
and document ingest from raw bytes so HTTP and MCP surfaces cannot drift.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import asdict
from typing import Any

from accounts_library.catalog import AccountsCatalog
from accounts_library.channels import NON_PRIMARY_CHANNELS, RUNNER_DELIVERY_CHANNELS
from accounts_library.ingest import (
    clean_doc_title,
    extract_routing_facts,
    extract_routing_rel_path,
    route_capture_file,
)
from accounts_library.models import (
    ACL_REQUIRED_GROUP_SENTINEL,
    DEFAULT_LEDGER_ID,
    VALID_ACCOUNT_STATUSES,
    DocumentRecord,
    scope_is_subset,
    validate_account_class,
    validate_channel,
)
from accounts_library.policy import (
    classify_artifact_family,
    parse_period_range,
    resolve_account_id,
    resolve_owner_scope,
)
from accounts_library.store import (
    AccountExistsError,
    LibraryStore,
    extract_fetch_options,
    sanitize_fetch_options,
    validate_provenance_scalar,
)

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
_ACCOUNT_ID_RE = re.compile(r"[a-z0-9][a-z0-9._:-]{0,127}")
_VALID_ACQUISITION_CADENCES = frozenset(
    {"daily", "monthly", "quarterly", "annual", "none", "event", "on_demand", "ad_hoc", "archive_only"}
)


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
    """Derive a stable account_id slug from provider/institution and display_name.

    Avoids doubling the prefix when ``display_name`` already starts with the provider/institution
    token (e.g. ``revolut`` + ``Revolut (IT)`` -> ``revolut-it``, not ``revolut-revolut-it``).
    """
    prefix = re.sub(r"[^a-z0-9]+", "-", (provider or institution or "").strip().lower()).strip("-")
    name_slug = re.sub(r"[^a-z0-9]+", "-", (display_name or "").strip().lower()).strip("-")
    if prefix and name_slug:
        if name_slug == prefix or name_slug.startswith(f"{prefix}-"):
            slug = name_slug
        else:
            slug = f"{prefix}-{name_slug}"
    else:
        slug = prefix or name_slug
    return slug[:120].rstrip("-")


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
    fetch_options: dict[str, Any] | None = None,
    idempotent: bool = False,
    authorize_actor_ledger: bool = False,
    actor_groups: Iterable[str] | None = None,
    require_ledger_groups: bool = False,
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
    if raw_acct_id:
        resolved_id = raw_acct_id
    else:
        base_slug = slugify_account_id(clean_provider, clean_institution, clean_display_name)
        # Namespace auto-derived account IDs on ACL-managed ledgers so separate tenants
        # never collide on identical bank/account names (e.g. two users with "IBKR Margin").
        is_acl_ledger = False
        try:
            with store._read_conn() as _conn:
                _lrow = _conn.execute(
                    "SELECT required_group FROM ledgers WHERE ledger_id = ?",
                    (lid,),
                ).fetchone()
                is_acl_ledger = (
                    _lrow is not None
                    and str(_lrow["required_group"] or "").strip() == ACL_REQUIRED_GROUP_SENTINEL
                )
        except Exception:
            is_acl_ledger = False
        if is_acl_ledger and base_slug:
            resolved_id = f"{lid}:{base_slug}"[:120].rstrip("-:.")
        else:
            resolved_id = base_slug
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
    if clean_acq not in _VALID_ACQUISITION_CADENCES:
        raise ServiceError(
            "invalid_cadence",
            400,
            detail=f"Invalid acquisition_cadence {acquisition_cadence!r}.",
        )
    try:
        clean_fetch_options = sanitize_fetch_options(fetch_options) if fetch_options is not None else {}
    except ValueError as exc:
        raise ServiceError("invalid_fetch_options", 400, detail=str(exc)) from exc

    def _handle_existing(existing: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        existing_lid = str(existing.get("ledger_id") or "").strip().lower()
        existing_scope = str(existing.get("owner_scope") or "").strip().lower()
        if not idempotent:
            # Never leak that an account_id exists in another ledger or another person's private scope.
            if existing_lid == lid and can_view_account(existing, person):
                raise ServiceError("account_exists", 409, extra={"account_id": resolved_id})
            raise ServiceError("account_unavailable", 403, detail="Account cannot be created.")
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
            fetch_profile=({"options": clean_fetch_options} if clean_fetch_options else None),
            actor=person,
            insert_only=True,
            authorize_actor_ledger=authorize_actor_ledger,
            actor_groups=actor_groups,
            require_ledger_groups=require_ledger_groups,
        )
        store.export_catalog_yaml()
    except AccountExistsError as exc:
        return _handle_existing(exc.existing)
    except PermissionError as exc:
        msg = str(exc)
        if msg.startswith("forbidden_ledger:"):
            raise ServiceError("forbidden_ledger", 403, detail=msg.split(":", 1)[1].strip()) from exc
        raise ServiceError("forbidden_scope", 403) from exc
    except ValueError as exc:
        raise ServiceError("invalid_request", 400, detail=str(exc)) from exc
    out = asdict(rec)
    out["fetch_options"] = extract_fetch_options(out.get("fetch_profile_json"))
    return out, True


def update_account(
    store: LibraryStore,
    *,
    person: str,
    account_id: str,
    ledger_id: str = DEFAULT_LEDGER_ID,
    display_name: str | None = None,
    institution: str | None = None,
    status: str | None = None,
    authorize_actor_ledger: bool = False,
    actor_groups: Iterable[str] | None = None,
    require_ledger_groups: bool = False,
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
            actor=person if authorize_actor_ledger else None,
            actor_groups=actor_groups,
            require_ledger_groups=require_ledger_groups,
        )
        store.export_catalog_yaml()
    except KeyError as exc:
        raise ServiceError("not_found", 404, detail="Account not found.") from exc
    except PermissionError as exc:
        msg = str(exc)
        if msg.startswith("forbidden_ledger:"):
            raise ServiceError("forbidden_ledger", 403, detail=msg.split(":", 1)[1].strip()) from exc
        raise ServiceError("forbidden_scope", 403, detail=msg) from exc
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
    authorize_actor_ledger: bool = False,
    actor_groups: Iterable[str] | None = None,
    require_ledger_groups: bool = False,
    subaccount_ids: list[str] | None = None,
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

    def _valid_prov_scalar(key: str, *candidates: Any) -> str:
        for raw_val in candidates:
            ok, clean_val = validate_provenance_scalar(key, raw_val)
            if ok and isinstance(clean_val, str) and clean_val:
                return clean_val
        return ""

    explicit_provider = provider.strip().lower() if isinstance(provider, str) and provider.strip() else ""
    prov_provider = _valid_prov_scalar("provider", prov.get("provider")).lower()
    prov_meta_provider = _valid_prov_scalar("provider", prov_meta.get("provider")).lower()
    eff_provider = explicit_provider or prov_provider or prov_meta_provider or "upload"
    raw_scope_str = owner_scope if isinstance(owner_scope, str) else None
    explicit_scope = raw_scope_str.strip().lower() if raw_scope_str and raw_scope_str.strip() else None
    prov_scope_vals = {
        v.strip().lower()
        for v in (
            prov.get("owner"),
            prov.get("owner_scope"),
            prov_meta.get("owner"),
            prov_meta.get("owner_scope"),
        )
        if isinstance(v, str) and v.strip()
    }
    if explicit_scope == "restricted" or "restricted" in prov_scope_vals:
        raise ServiceError("forbidden_scope", 403)
    requested_scope: str | None = None
    if explicit_scope is not None:
        try:
            requested_scope = resolve_owner_scope(
                {},
                actor=person,
                explicit_scope=explicit_scope,
                default_personal=(raw_scope_str == "personal"),
            )
        except PermissionError as exc:
            raise ServiceError("forbidden_scope", 403) from exc
        except ValueError as exc:
            raise ServiceError("invalid_scope", 400) from exc
    elif prov_scope_vals & {"private", "personal", "private_unscoped"}:
        requested_scope = "private"
        explicit_scope = "private"

    explicit_acct = account_id.strip() if isinstance(account_id, str) and account_id.strip() else None
    raw_prov_run_id = prov.get("run_id")
    effective_run_id = (
        raw_prov_run_id.strip()
        if allow_ingest_run and isinstance(raw_prov_run_id, str)
        else ""
    )

    raw_explicit_channel = channel.strip().lower() if isinstance(channel, str) and channel.strip() else ""
    raw_default_channel = default_channel.strip().lower() if isinstance(default_channel, str) else ""
    prov_channel_vals = {
        v.strip().lower()
        for v in (
            prov.get("channel"),
            prov.get("runner"),
            prov_meta.get("channel"),
            prov_meta.get("runner"),
        )
        if isinstance(v, str) and v.strip()
    }
    if (
        raw_explicit_channel == "archive_import"
        or raw_default_channel == "archive_import"
        or "archive_import" in prov_channel_vals
    ):
        raise ServiceError(
            "archive_route_required",
            400,
            detail="archive_import requires the dedicated archive ingest route.",
        )

    if raw_explicit_channel:
        eff_channel = raw_explicit_channel
    elif allow_provenance_channel_override and prov_provider:
        eff_channel = "statement-fetch"
    else:
        eff_channel = raw_default_channel

    prov_ledger = prov.get("ledger_id") if isinstance(prov.get("ledger_id"), str) else None
    if allow_provenance_ledger_override:
        eff_ledger = str(ledger_id or prov_ledger or DEFAULT_LEDGER_ID).strip().lower()
    else:
        eff_ledger = str(ledger_id or DEFAULT_LEDGER_ID).strip().lower()

    if authorize_ledger is not None:
        authorize_ledger(eff_ledger)

    if require_existing_writable_account and explicit_acct is not None:
        if explicit_acct.lower().startswith("unmapped:"):
            raise ServiceError("not_found", 404, detail="Account not found.")
        acct_row = store.get_account_row(explicit_acct, ledger_id=eff_ledger)
        if acct_row is None or not can_view_account(acct_row, person):
            raise ServiceError("not_found", 404, detail="Account not found.")
        if not can_write_account(acct_row, person):
            raise ServiceError("forbidden_account", 403, detail="Account is not writable.")
        acct_scope = str(acct_row.get("owner_scope") or "ledger").strip().lower()
        if requested_scope is None:
            requested_scope = acct_scope
        elif not scope_is_subset(requested_scope, acct_scope):
            raise ServiceError("forbidden_scope", 403, detail="Requested scope widens target account scope.")
        if explicit_scope is None:
            explicit_scope = requested_scope

    eff_role = "unmapped"
    allowed_consumers: list[str] | None = None
    routed_family: str | None = None
    routed_info: dict[str, Any] | None = None
    live_catalog = catalog if catalog is not None else store.build_live_catalog()

    if force_catalog_routing or (
        live_catalog is not None
        and (
            not explicit_acct
            or (eff_channel in RUNNER_DELIVERY_CHANNELS and not require_existing_writable_account)
        )
    ):
        facts = extract_routing_facts(prov)
        routed = route_capture_file(
            live_catalog,
            filename=clean_filename,
            rel_path=extract_routing_rel_path(clean_filename, prov),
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
            exclude_restricted=restricted_route_to_triage,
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
        if require_existing_writable_account and explicit_acct is not None and resolved_acct != explicit_acct:
            raise ServiceError("forbidden_account", 403, detail="Catalog rule conflicts with selected account.")
        routed_scope = str(routed["owner_scope"]).strip().lower()
        if requested_scope is not None:
            if not scope_is_subset(requested_scope, routed_scope):
                if routed.get("status") == "matched":
                    raise ServiceError("forbidden_scope", 403, detail="Requested scope widens matched account scope.")
                # Unmatched/quarantined files always fail closed to private.
                scope = routed_scope
            else:
                scope = requested_scope
        else:
            scope = routed_scope
        eff_role = str(routed["accounting_role"])
        allowed_consumers = [] if scope == "private" else list(routed.get("consumers") or [])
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

    explicit_period = period.strip() if isinstance(period, str) and period.strip() else ""
    eff_period = explicit_period or _valid_prov_scalar(
        "period", prov.get("period"), prov_meta.get("period")
    )
    doc_title = clean_doc_title(title) or clean_doc_title(prov_meta.get("title"))
    period_start, period_end = parse_period_range(eff_period)
    if period_end is None:
        fn_start, fn_end = parse_period_range(clean_filename)
        period_start = period_start or fn_start
        period_end = fn_end

    try:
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
            authorize_actor_ledger=authorize_actor_ledger,
            actor_groups=actor_groups,
            require_ledger_groups=require_ledger_groups,
            require_existing_writable_account=bool(
                require_existing_writable_account and not resolved_acct.lower().startswith("unmapped:")
            ),
            subaccount_ids=subaccount_ids,
        )
    except KeyError as exc:
        raise ServiceError("not_found", 404, detail="Account not found.") from exc
    except PermissionError as exc:
        msg = str(exc)
        if msg.startswith("forbidden_ledger:"):
            raise ServiceError("forbidden_ledger", 403, detail=msg.split(":", 1)[1].strip()) from exc
        if msg.startswith("forbidden_account:"):
            raise ServiceError("forbidden_account", 403, detail=msg.split(":", 1)[1].strip()) from exc
        raise ServiceError("forbidden_scope", 403, detail=msg) from exc
