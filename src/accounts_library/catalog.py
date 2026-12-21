"""Declarative Canonical Accounts Index (YAML/JSON) schema, validator, and file router."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from accounts_library.models import (
    ACCOUNT_OWNER_SCOPES,
    DEFAULT_LEDGER_ID,
    VALID_ACCOUNT_STATUSES,
    VALID_ACCOUNTING_ROLES,
    VALID_BETWEEN_STATEMENTS,
    VALID_OWNER_SCOPES,
    scope_is_subset,
    validate_account_class,
    validate_channel,
)

_ISO_DATE_EXACT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
_DOC_TYPE_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _canonicalize_doc_type(raw: str | None) -> str:
    """Normalize a doc_type to a lowercase hyphenated slug."""
    if not raw:
        return ""
    return _DOC_TYPE_NON_ALNUM_RE.sub("-", str(raw).strip().lower()).strip("-")


def _doc_type_match_set(raw: str | None) -> set[str]:
    """Return the canonical doc_type slugs matched by a rule's doc_type.

    A bare rule doc_type (without `statement-` or `advice-` prefix) matches both
    `<slug>` and `statement-<slug>`, never stripping `advice-`.
    """
    canon = _canonicalize_doc_type(raw)
    if not canon:
        return set()
    if canon.startswith(("statement-", "advice-")):
        return {canon}
    return {canon, f"statement-{canon}"}


def _doc_type_matches(rule_doc_type: str | None, doc_type: str | None) -> bool:
    """Return True if incoming `doc_type` matches `rule_doc_type` under canonical slug rules."""
    if rule_doc_type is None or not str(rule_doc_type).strip():
        return True
    match_set = _doc_type_match_set(rule_doc_type)
    if not match_set:
        return False
    canon_doc = _canonicalize_doc_type(doc_type)
    if not canon_doc:
        return False
    return canon_doc in match_set


def _doc_types_overlap(doc_type_a: str | None, doc_type_b: str | None) -> bool:
    """Return True if two rule doc_types can match a common incoming doc_type."""
    set_a = _doc_type_match_set(doc_type_a)
    set_b = _doc_type_match_set(doc_type_b)
    if not set_a or not set_b:
        return True
    return bool(set_a & set_b)


class CatalogValidationError(ValueError):
    """Raised when an accounts-index catalog fails schema or invariant validation."""


class RoutingRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path_glob: str | None = None
    filename_regex: str | None = None
    provider: str | None = None
    rel: str | None = None
    artifact: str | None = None
    kind: str | None = None
    kind_prefix: str | None = None
    doc_type: str | None = None
    owner: str | None = None
    channel: str | None = None
    person: str | None = None
    artifact_family: str | None = None
    accounting_role: str = "bind"
    owner_scope: str | None = None

    @field_validator("provider", "rel", "artifact", "kind", "kind_prefix", "doc_type", "owner", "person")
    @classmethod
    def _validate_lower_opt(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip().lower()
        return cleaned or None

    @field_validator("channel")
    @classmethod
    def _validate_channel(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        try:
            return validate_channel(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid channel in routing_rule: {cleaned!r}") from exc

    @field_validator("accounting_role")
    @classmethod
    def _validate_role(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if cleaned not in VALID_ACCOUNTING_ROLES:
            raise ValueError(f"Invalid accounting_role in routing_rule: {cleaned!r}")
        return cleaned

    @field_validator("owner_scope")
    @classmethod
    def _validate_scope(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if not cleaned:
            return None
        if cleaned not in VALID_OWNER_SCOPES:
            raise ValueError(f"Invalid owner_scope in routing_rule: {cleaned!r}")
        return cleaned

    @field_validator("filename_regex")
    @classmethod
    def _validate_regex(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                re.compile(v)
            except re.error as exc:
                raise ValueError(f"Invalid filename_regex {v!r}: {exc}") from exc
        return v

    @model_validator(mode="after")
    def _require_at_least_one_matcher(self) -> RoutingRule:
        if not any(
            (
                self.path_glob,
                self.filename_regex,
                self.provider,
                self.rel,
                self.artifact,
                self.kind,
                self.kind_prefix,
                self.doc_type,
                self.owner,
                self.channel,
                self.person,
            )
        ):
            raise ValueError(
                "RoutingRule must declare at least one matcher "
                "(path_glob, filename_regex, provider, rel, artifact, kind, kind_prefix, doc_type, owner, channel, or person)."
            )
        return self

    def matches(
        self,
        *,
        rel_path: str,
        filename: str,
        provider: str = "",
        rel: str = "",
        artifact: str = "",
        kind: str = "",
        doc_type: str = "",
        owner: str = "",
        channel: str = "",
        actor: str = "",
    ) -> bool:
        norm_path = rel_path.lstrip("/")
        if self.path_glob and not fnmatch.fnmatch(norm_path, self.path_glob):
            return False
        if self.filename_regex and re.search(self.filename_regex, filename) is None:
            return False
        if self.provider and self.provider != provider.strip().lower():
            return False
        if self.rel and self.rel != rel.strip().lower():
            return False
        if self.artifact:
            rule_art = self.artifact.lstrip(".")
            file_art = artifact.strip().lower().lstrip(".")
            file_ext = Path(filename).suffix.lower().lstrip(".")
            if file_art != rule_art and file_ext != rule_art:
                return False
        norm_kind = kind.strip().lower()
        if self.kind and self.kind != norm_kind:
            return False
        if self.kind_prefix and not norm_kind.startswith(self.kind_prefix):
            return False
        if self.doc_type and not _doc_type_matches(self.doc_type, doc_type):
            return False
        if self.owner and self.owner != owner.strip().lower():
            return False
        if self.channel and self.channel != channel.strip():
            return False
        return not (self.person and self.person != actor.strip().lower())


def rules_conflict(
    rule_a: RoutingRule,
    rule_b: RoutingRule,
    *,
    account_provider_a: str = "",
    account_provider_b: str = "",
) -> bool:
    """Conservative overlap check between two RoutingRules on different accounts in the same ledger.

    Returns False if any matcher field has mutually exclusive constraints; returns True otherwise.
    Matches runtime `RoutingRule.matches()` semantics without assuming implicit account providers.
    """
    _ = (account_provider_a, account_provider_b)

    for field_name in ("provider", "rel", "owner", "person", "channel"):
        va = getattr(rule_a, field_name)
        vb = getattr(rule_b, field_name)
        if va and vb and va != vb:
            return False

    if rule_a.doc_type and rule_b.doc_type and not _doc_types_overlap(rule_a.doc_type, rule_b.doc_type):
        return False

    # `artifact` matches either provenance `artifact` OR filename extension, so two distinct
    # `artifact` values (e.g. `stmt` and `pdf`) can both match the same file (`month.pdf` with
    # provenance artifact `stmt`) and are conservatively NOT treated as mutually exclusive.

    ka = rule_a.kind or ""
    kpa = rule_a.kind_prefix or ""
    kb = rule_b.kind or ""
    kpb = rule_b.kind_prefix or ""
    if ka and kb and ka != kb:
        return False
    if ka and kpb and not ka.startswith(kpb):
        return False
    if kb and kpa and not kb.startswith(kpa):
        return False
    if kpa and kpb and not (kpa.startswith(kpb) or kpb.startswith(kpa)):
        return False

    if rule_a.path_glob and rule_b.path_glob:
        wildcards = set("*?[")
        ga, gb = rule_a.path_glob, rule_b.path_glob
        if not (any(c in wildcards for c in ga) or any(c in wildcards for c in gb)):
            if ga != gb:
                return False
        else:
            def _literal_prefix(glob_s: str) -> str:
                for idx, ch in enumerate(glob_s):
                    if ch in wildcards:
                        return glob_s[:idx]
                return glob_s

            pa, pb = _literal_prefix(ga), _literal_prefix(gb)
            if pa and pb and not (pa.startswith(pb) or pb.startswith(pa)):
                return False

    return True


class LedgerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger_id: str
    display_name: str = ""
    allowed_scopes: list[str]
    required_group: str = ""
    consumers: list[str] = Field(default_factory=list)
    status: str = "active"

    @field_validator("ledger_id")
    @classmethod
    def _validate_ledger_id(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not _SLUG_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid ledger_id: {v!r}")
        return cleaned

    @field_validator("allowed_scopes")
    @classmethod
    def _validate_allowed_scopes(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("ledger.allowed_scopes must not be empty.")
        cleaned = [s.strip().lower() for s in v]
        invalid = [s for s in cleaned if s not in VALID_OWNER_SCOPES]
        if invalid:
            raise ValueError(f"Invalid scopes in ledger.allowed_scopes: {invalid!r}")
        return list(dict.fromkeys(cleaned))

    @field_validator("consumers")
    @classmethod
    def _validate_consumers(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for c in v:
            if isinstance(c, str) and "\x00" in c:
                raise ValueError("Consumer name must not contain NUL characters.")
            cleaned = (c or "").strip()
            if not cleaned:
                continue
            lc = cleaned.lower()
            if lc not in seen:
                seen.add(lc)
                out.append(cleaned)
        return out

    @field_validator("status")
    @classmethod
    def _validate_status(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if cleaned not in {"active", "planned", "archived"}:
            raise ValueError(f"Invalid ledger status: {v!r}")
        return cleaned

    @model_validator(mode="after")
    def _default_display_name(self) -> LedgerSpec:
        if not self.display_name.strip():
            self.display_name = self.ledger_id.title()
        return self


class AccountSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: str
    ledger_id: str = DEFAULT_LEDGER_ID
    institution: str
    display_name: str = ""
    account_class: str = "other"
    status: str = "active"
    opened_on: str | None = None
    closed_on: str | None = None
    owner_scope: str
    owner_person: str | None = None
    primary_channel: str
    secondary_channel: str | None = None
    acquisition_cadence: str = "monthly"
    close_cadence: str = "monthly"
    lag_months: int = 0
    between_statements: str = "carry"
    currency: str = ""
    provider: str = ""
    fetch_options: dict[str, str] = Field(default_factory=dict)
    consumers: list[str] = Field(default_factory=list)
    excluded_consumers: list[str] = Field(default_factory=list)
    routing_rules: list[RoutingRule] = Field(default_factory=list)

    @field_validator("account_id")
    @classmethod
    def _validate_account_id(cls, v: str) -> str:
        cleaned = v.strip()
        if not _SLUG_RE.fullmatch(cleaned.lower()):
            raise ValueError(f"Invalid account_id: {v!r}")
        return cleaned

    @field_validator("ledger_id")
    @classmethod
    def _validate_ledger_id(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not _SLUG_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid ledger_id: {v!r}")
        return cleaned

    @field_validator("account_class")
    @classmethod
    def _validate_account_class(cls, v: str) -> str:
        return validate_account_class(v)

    @field_validator("status")
    @classmethod
    def _validate_status(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if cleaned not in VALID_ACCOUNT_STATUSES:
            raise ValueError(f"Invalid account status {v!r}; expected one of {sorted(VALID_ACCOUNT_STATUSES)}")
        return cleaned

    @field_validator("opened_on", "closed_on")
    @classmethod
    def _validate_iso_date_field(cls, v: str | None, info: ValidationInfo) -> str | None:
        field_name = info.field_name or "date"
        if v is None:
            return None
        cleaned = str(v).strip()
        if not cleaned:
            return None
        if not _ISO_DATE_EXACT_RE.fullmatch(cleaned):
            raise ValueError(f"{field_name} must be YYYY-MM-DD, got {v!r}")
        try:
            parsed = date.fromisoformat(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid calendar date for {field_name}: {v!r}") from exc
        if not (1990 <= parsed.year <= 2099):
            raise ValueError(f"Implausible year for {field_name}: {v!r}")
        return parsed.isoformat()

    @field_validator("owner_scope")
    @classmethod
    def _validate_owner_scope(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if cleaned not in ACCOUNT_OWNER_SCOPES:
            raise ValueError(f"Invalid account owner_scope {v!r}; expected one of {sorted(ACCOUNT_OWNER_SCOPES)}")
        return cleaned

    @field_validator("owner_person")
    @classmethod
    def _validate_owner_person(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip().lower()
        return cleaned or None

    @field_validator("primary_channel")
    @classmethod
    def _validate_primary_channel(cls, v: str) -> str:
        try:
            return validate_channel(v)
        except ValueError as exc:
            raise ValueError(f"Invalid primary_channel {v!r}") from exc

    @field_validator("secondary_channel")
    @classmethod
    def _validate_secondary_channel(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        try:
            return validate_channel(v)
        except ValueError as exc:
            raise ValueError(f"Invalid secondary_channel {v!r}") from exc

    @field_validator("acquisition_cadence", "close_cadence")
    @classmethod
    def _validate_cadence(cls, v: str) -> str:
        cleaned = v.strip().lower()
        valid = {"daily", "monthly", "quarterly", "annual", "none", "event", "on_demand", "ad_hoc", "archive_only"}
        if cleaned not in valid:
            raise ValueError(f"Invalid cadence {v!r}; expected one of {sorted(valid)}")
        return cleaned

    @field_validator("lag_months")
    @classmethod
    def _validate_lag_months(cls, v: int) -> int:
        if v < 0 or v > 36:
            raise ValueError(f"lag_months must be between 0 and 36, got {v!r}")
        return v

    @field_validator("between_statements")
    @classmethod
    def _validate_between_statements(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if cleaned not in VALID_BETWEEN_STATEMENTS:
            raise ValueError(
                f"Invalid between_statements {v!r}; expected one of {sorted(VALID_BETWEEN_STATEMENTS)}"
            )
        return cleaned

    @field_validator("consumers")
    @classmethod
    def _validate_consumers(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for c in v:
            if isinstance(c, str) and "\x00" in c:
                raise ValueError("Consumer name must not contain NUL characters.")
            cleaned = (c or "").strip()
            if not cleaned:
                continue
            lc = cleaned.lower()
            if lc not in seen:
                seen.add(lc)
                out.append(cleaned)
        return out

    @field_validator("excluded_consumers")
    @classmethod
    def _validate_excluded_consumers(cls, v: list[str]) -> list[str]:
        for c in v:
            if isinstance(c, str) and "\x00" in c:
                raise ValueError("Consumer name must not contain NUL characters.")
        return list(dict.fromkeys(c.strip().lower() for c in v if c and c.strip()))

    @field_validator("fetch_options")
    @classmethod
    def _validate_fetch_options(cls, v: dict[str, Any] | None) -> dict[str, str]:
        if not v:
            return {}
        out: dict[str, str] = {}
        for k, val in v.items():
            ck = str(k or "").strip()
            if not ck or len(ck) > 64:
                continue
            cv = str(val if val is not None else "").strip()
            if cv:
                out[ck] = cv[:256]
        return out

    @model_validator(mode="after")
    def _validate_account_invariants(self) -> AccountSpec:
        if not self.display_name.strip():
            self.display_name = self.account_id
        if self.closed_on is not None and self.status != "closed":
            raise ValueError(f"Account {self.account_id!r} sets closed_on={self.closed_on!r} but status={self.status!r}.")
        if self.opened_on and self.closed_on and self.opened_on > self.closed_on:
            raise ValueError(
                f"Account {self.account_id!r} has opened_on={self.opened_on!r} after closed_on={self.closed_on!r}."
            )
        for rule in self.routing_rules:
            if rule.owner_scope is not None and not scope_is_subset(rule.owner_scope, self.owner_scope):
                raise ValueError(
                    f"Routing rule on {self.account_id!r} has owner_scope={rule.owner_scope!r} "
                    f"which widens account owner_scope={self.owner_scope!r}."
                )
        return self


@dataclass(frozen=True)
class RouteMatch:
    account: AccountSpec
    rule: RoutingRule
    owner_scope: str
    accounting_role: str
    artifact_family: str | None


@dataclass(frozen=True)
class RouteResolution:
    status: str  # "matched" | "unmapped" | "ambiguous"
    match: RouteMatch | None = None
    candidates: tuple[str, ...] = ()


class AccountsCatalog:
    """Validated in-memory Canonical Accounts Index."""

    def __init__(
        self,
        *,
        version: int,
        ledgers: dict[str, LedgerSpec],
        accounts: dict[str, AccountSpec],
        explicit_account_consumers: bool = False,
        ledger_excluded_consumers: dict[tuple[str, str], tuple[str, ...]] | None = None,
    ) -> None:
        self.version = version
        self.ledgers = ledgers
        self.accounts = accounts
        self.explicit_account_consumers = explicit_account_consumers
        self.ledger_excluded_consumers: dict[tuple[str, str], tuple[str, ...]] = dict(
            ledger_excluded_consumers or {}
        )

    def get_ledger(self, ledger_id: str) -> LedgerSpec | None:
        return self.ledgers.get(ledger_id.strip().lower())

    def get_account(self, account_id: str) -> AccountSpec | None:
        return self.accounts.get(account_id.strip())

    def effective_consumers(self, account: AccountSpec) -> tuple[str, ...]:
        excluded = {str(c).strip().lower() for c in account.excluded_consumers if str(c).strip()}
        ledger = self.ledgers[account.ledger_id]
        ledger_map = {
            str(c).strip().lower(): str(c).strip()
            for c in ledger.consumers
            if isinstance(c, str) and str(c).strip()
        }
        if self.explicit_account_consumers:
            raw = tuple(account.consumers)
        else:
            if "consumers" in account.model_fields_set:
                if account.consumers:
                    raw = tuple(account.consumers)
                else:
                    # Preserve legacy `consumers: []` inheritance for non-workspace consumers in
                    # hand-written declarative catalogs, while keeping `household-workspaces` opt-in.
                    raw = tuple(c for c in ledger.consumers if str(c).strip().lower() != "household-workspaces")
            else:
                raw = tuple(ledger.consumers)
        out: list[str] = []
        seen_lc: set[str] = set()
        for c in raw:
            cleaned = str(c).strip()
            if not cleaned:
                continue
            lc = cleaned.lower()
            if lc in excluded or lc in seen_lc:
                continue
            seen_lc.add(lc)
            out.append(ledger_map.get(lc, cleaned))
        return tuple(out)

    def match_file(
        self,
        *,
        rel_path: str,
        filename: str,
        provider: str = "",
        rel: str = "",
        artifact: str = "",
        kind: str = "",
        doc_type: str = "",
        owner: str = "",
        channel: str = "",
        ledger_id: str | None = None,
        actor: str = "",
        exclude_restricted: bool = False,
    ) -> RouteResolution:
        matches: list[RouteMatch] = []
        matched_accounts: list[str] = []
        clean_actor = (actor or "").strip().lower()
        for account in self.accounts.values():
            if ledger_id is not None and account.ledger_id != ledger_id:
                continue
            if exclude_restricted and account.owner_scope == "restricted":
                continue
            if (
                clean_actor
                and clean_actor != "system"
                and account.owner_scope == "private"
                and account.owner_person != clean_actor
            ):
                continue
            for rule in account.routing_rules:
                if rule.matches(
                    rel_path=rel_path,
                    filename=filename,
                    provider=provider,
                    rel=rel,
                    artifact=artifact,
                    kind=kind,
                    doc_type=doc_type,
                    owner=owner,
                    channel=channel,
                    actor=clean_actor,
                ):
                    eff_scope = rule.owner_scope or account.owner_scope
                    if exclude_restricted and eff_scope == "restricted":
                        continue
                    matches.append(
                        RouteMatch(
                            account=account,
                            rule=rule,
                            owner_scope=eff_scope,
                            accounting_role=rule.accounting_role,
                            artifact_family=rule.artifact_family,
                        )
                    )
                    if account.account_id not in matched_accounts:
                        matched_accounts.append(account.account_id)
                    break
        if not matches:
            return RouteResolution(status="unmapped")
        if len(matched_accounts) > 1:
            return RouteResolution(status="ambiguous", candidates=tuple(matched_accounts))
        return RouteResolution(status="matched", match=matches[0], candidates=(matched_accounts[0],))

    def resolve_for_ingest(
        self,
        *,
        rel_path: str,
        filename: str,
        provider: str = "",
        rel: str = "",
        artifact: str = "",
        kind: str = "",
        doc_type: str = "",
        owner: str = "",
        channel: str = "",
        ledger_id: str = DEFAULT_LEDGER_ID,
        actor: str = "",
        requested_account_id: str | None = None,
        exclude_restricted: bool = False,
    ) -> dict[str, Any]:
        """Resolve an incoming file to a canonical account or quarantine it per-actor (`unmapped:<provider>:<actor>`)."""
        _ = requested_account_id  # Accepted for backwards compatibility / event context; never used as routing fallback.
        clean_actor = (actor or "").strip().lower()
        res = self.match_file(
            rel_path=rel_path,
            filename=filename,
            provider=provider,
            rel=rel,
            artifact=artifact,
            kind=kind,
            doc_type=doc_type,
            owner=owner,
            channel=channel,
            ledger_id=ledger_id,
            actor=clean_actor,
            exclude_restricted=exclude_restricted,
        )
        if res.status == "matched" and res.match is not None:
            acct = res.match.account
            return {
                "status": "matched",
                "account_id": acct.account_id,
                "ledger_id": acct.ledger_id,
                "owner_scope": res.match.owner_scope,
                "accounting_role": res.match.accounting_role,
                "explicit_accounting_role": "accounting_role" in res.match.rule.model_fields_set,
                "artifact_family": res.match.artifact_family,
                "provider": acct.provider or provider or acct.institution.lower(),
                "channel": channel or acct.primary_channel,
                "primary_channel": acct.primary_channel,
                "consumers": list(self.effective_consumers(acct)),
            }
        quarantine_slug = (provider or channel or "unknown").strip().lower()
        quarantine_id = quarantine_account_id(quarantine_slug, clean_actor, ledger_id=ledger_id)
        quarantine_reason = (
            f"ambiguous:{','.join(res.candidates)}" if res.status == "ambiguous" else "unmapped"
        )
        return {
            "status": res.status,
            "candidates": list(res.candidates),
            "quarantine_reason": quarantine_reason,
            "account_id": quarantine_id,
            "ledger_id": ledger_id,
            "owner_scope": "private",
            "accounting_role": "unmapped",
            "artifact_family": None,
            "provider": provider or "unknown",
            "channel": channel or "upload",
            "consumers": [],
        }


def quarantine_account_id(
    slug: str,
    actor: str = "",
    *,
    ledger_id: str = DEFAULT_LEDGER_ID,
) -> str:
    """Return a quarantine account_id scoped by ledger for non-default workspaces.

    Default ledger (`financial`) keeps the legacy `unmapped:<slug>[:<actor>]` shape for
    backwards compatibility; non-default ledgers include `ledger_id` so the same user
    quarantining files in multiple workspaces never collides on `accounts.account_id`.
    """
    clean_slug = (slug or "unknown").strip().lower() or "unknown"
    clean_actor = (actor or "").strip().lower()
    clean_ledger = (ledger_id or DEFAULT_LEDGER_ID).strip().lower() or DEFAULT_LEDGER_ID
    prefix = "unmapped" if clean_ledger == DEFAULT_LEDGER_ID else f"unmapped:{clean_ledger}"
    if clean_actor and clean_actor != "system":
        return f"{prefix}:{clean_slug}:{clean_actor}"
    return f"{prefix}:{clean_slug}"


def load_catalog_data(
    raw: Any,
    *,
    explicit_account_consumers: bool = False,
    ledger_excluded_consumers: dict[tuple[str, str], tuple[str, ...]] | None = None,
) -> AccountsCatalog:
    """Validate and construct an `AccountsCatalog` from parsed YAML/JSON data."""
    if not isinstance(raw, dict):
        raise CatalogValidationError("Catalog root must be a YAML/JSON mapping.")
    version = int(raw.get("version", 1))

    raw_ledgers = raw.get("ledgers")
    if not raw_ledgers:
        raise CatalogValidationError("Catalog must define at least one ledger under `ledgers`.")
    ledgers: dict[str, LedgerSpec] = {}
    if isinstance(raw_ledgers, dict):
        for lid, body in raw_ledgers.items():
            if not isinstance(body, dict):
                raise CatalogValidationError(f"Ledger {lid!r} definition must be a mapping.")
            try:
                spec = LedgerSpec(ledger_id=str(lid), **body)
            except Exception as exc:
                raise CatalogValidationError(f"Invalid ledger {lid!r}: {exc}") from exc
            if spec.ledger_id in ledgers:
                raise CatalogValidationError(f"Duplicate ledger_id: {spec.ledger_id!r}")
            ledgers[spec.ledger_id] = spec
    elif isinstance(raw_ledgers, list):
        for entry in raw_ledgers:
            if not isinstance(entry, dict):
                raise CatalogValidationError("Each ledger entry must be a mapping.")
            try:
                spec = LedgerSpec(**entry)
            except Exception as exc:
                raise CatalogValidationError(f"Invalid ledger entry: {exc}") from exc
            if spec.ledger_id in ledgers:
                raise CatalogValidationError(f"Duplicate ledger_id: {spec.ledger_id!r}")
            ledgers[spec.ledger_id] = spec
    else:
        raise CatalogValidationError("`ledgers` must be a mapping or list.")

    raw_accounts = raw.get("accounts")
    if raw_accounts is None:
        raw_accounts = []
    if not isinstance(raw_accounts, list):
        raise CatalogValidationError("`accounts` must be a list.")

    accounts: dict[str, AccountSpec] = {}
    for entry in raw_accounts:
        if not isinstance(entry, dict):
            raise CatalogValidationError("Each account entry must be a mapping.")
        try:
            acct = AccountSpec(**entry)
        except Exception as exc:
            raise CatalogValidationError(f"Invalid account {entry.get('account_id')!r}: {exc}") from exc
        if acct.account_id in accounts:
            raise CatalogValidationError(f"Duplicate account_id: {acct.account_id!r}")
        ledger = ledgers.get(acct.ledger_id)
        if ledger is None:
            raise CatalogValidationError(
                f"Account {acct.account_id!r} references unknown ledger_id {acct.ledger_id!r}."
            )
        if acct.owner_scope not in ledger.allowed_scopes:
            raise CatalogValidationError(
                f"Account {acct.account_id!r} owner_scope={acct.owner_scope!r} is not in "
                f"ledger {ledger.ledger_id!r} allowed_scopes={ledger.allowed_scopes!r}."
            )
        ledger_consumer_map = {
            c.strip().lower(): c.strip()
            for c in ledger.consumers
            if c and c.strip()
        }
        disallowed_consumers = [c for c in acct.consumers if c.strip().lower() not in ledger_consumer_map]
        if disallowed_consumers:
            raise CatalogValidationError(
                f"Account {acct.account_id!r} declares consumers {disallowed_consumers!r} "
                f"not allowed by ledger {ledger.ledger_id!r} ({ledger.consumers!r})."
            )
        if acct.consumers:
            canonical_consumers: list[str] = []
            seen_acct_lc: set[str] = set()
            for c in acct.consumers:
                lc = c.strip().lower()
                if lc not in seen_acct_lc:
                    seen_acct_lc.add(lc)
                    canonical_consumers.append(ledger_consumer_map[lc])
            if canonical_consumers != acct.consumers:
                orig_fields = set(acct.model_fields_set)
                acct = acct.model_copy(update={"consumers": canonical_consumers})
                acct.model_fields_set.clear()
                acct.model_fields_set.update(orig_fields)
        for rule in acct.routing_rules:
            if rule.owner_scope is not None and rule.owner_scope not in ledger.allowed_scopes:
                raise CatalogValidationError(
                    f"Routing rule on {acct.account_id!r} uses owner_scope={rule.owner_scope!r} "
                    f"not allowed by ledger {ledger.ledger_id!r}."
                )
        accounts[acct.account_id] = acct

    return AccountsCatalog(
        version=version,
        ledgers=ledgers,
        accounts=accounts,
        explicit_account_consumers=explicit_account_consumers,
        ledger_excluded_consumers=ledger_excluded_consumers,
    )


_SIDECAR_HEADER_RE = re.compile(
    r"^#\s*CONSUMER-EXCLUSIONS-SIDECAR:\s*(\S+)\s+sha256=([0-9a-f]{64})\s*$"
)


def _extract_sidecar_ref(text: str) -> tuple[str, str] | None:
    """Return ``(filename, sha256)`` from leading YAML comment headers, or None if absent."""
    ref: tuple[str, str] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.startswith("#"):
            break
        if stripped.startswith("# CONSUMER-EXCLUSIONS-SIDECAR:"):
            if ref is not None:
                raise CatalogValidationError("Duplicate CONSUMER-EXCLUSIONS-SIDECAR header in catalog.")
            m = _SIDECAR_HEADER_RE.match(stripped)
            if m is None:
                raise CatalogValidationError(
                    "Malformed CONSUMER-EXCLUSIONS-SIDECAR header in catalog."
                )
            fname, sha = m.group(1), m.group(2)
            if (
                "/" in fname
                or "\\" in fname
                or fname in (".", "..")
                or Path(fname).name != fname
            ):
                raise CatalogValidationError(
                    f"Invalid consumer exclusions sidecar filename in catalog header: {fname!r}"
                )
            ref = (fname, sha)
    return ref


def load_catalog(path: Path | str) -> AccountsCatalog:
    """Load and validate a declarative YAML or JSON accounts-index catalog from disk."""
    import hashlib as _hashlib
    import json as _json

    p = Path(path)
    if not p.is_file():
        raise CatalogValidationError(f"Catalog file not found: {p}")
    text = p.read_text(encoding="utf-8")
    is_db_export = text.startswith("# AUTO-GENERATED FROM library.db\n")
    sidecar_ref = _extract_sidecar_ref(text)
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CatalogValidationError(f"Failed to parse catalog YAML/JSON {p}: {exc}") from exc
    if sidecar_ref is not None:
        fname, expected_sha = sidecar_ref
        exclusions_path = p.with_name(fname)
        if not exclusions_path.is_file():
            raise CatalogValidationError(
                f"Referenced consumer exclusions sidecar not found: {exclusions_path}"
            )
        try:
            ex_bytes = exclusions_path.read_bytes()
        except OSError as exc:
            raise CatalogValidationError(
                f"Failed to read consumer exclusions sidecar {exclusions_path}: {exc}"
            ) from exc
        actual_sha = _hashlib.sha256(ex_bytes).hexdigest()
        if actual_sha != expected_sha:
            raise CatalogValidationError(
                f"Consumer exclusions sidecar integrity mismatch for {exclusions_path}: "
                f"expected sha256={expected_sha}, got {actual_sha}"
            )
        try:
            ex_doc = _json.loads(ex_bytes.decode("utf-8"))
        except Exception as exc:
            raise CatalogValidationError(
                f"Failed to parse consumer exclusions sidecar {exclusions_path}: {exc}"
            ) from exc
        ex_map = ex_doc.get("excluded_consumers") if isinstance(ex_doc, dict) else None
        if not isinstance(ex_map, dict):
            raise CatalogValidationError(
                f"Consumer exclusions sidecar {exclusions_path} must contain an 'excluded_consumers' mapping."
            )
        for raw_aid, cons_list in ex_map.items():
            if not isinstance(cons_list, list):
                raise CatalogValidationError(
                    f"Consumer exclusions sidecar {exclusions_path} has malformed account entry {raw_aid!r}."
                )
            for c in cons_list:
                if isinstance(c, str) and "\x00" in c:
                    raise CatalogValidationError(
                        f"Consumer exclusions sidecar {exclusions_path} contains NUL character in consumer name."
                    )
        ledger_excluded: dict[tuple[str, str], tuple[str, ...]] = {}
        raw_ledger_ex = ex_doc.get("ledger_excluded_consumers") if isinstance(ex_doc, dict) else None
        if raw_ledger_ex is not None:
            if not isinstance(raw_ledger_ex, dict):
                raise CatalogValidationError(
                    f"Consumer exclusions sidecar {exclusions_path} field 'ledger_excluded_consumers' must be a mapping."
                )
            for raw_lid, acct_map in raw_ledger_ex.items():
                clean_lid = str(raw_lid or "").strip().lower()
                if not clean_lid or not isinstance(acct_map, dict):
                    raise CatalogValidationError(
                        f"Consumer exclusions sidecar {exclusions_path} has malformed ledger entry {raw_lid!r}."
                    )
                for raw_aid, cons_list in acct_map.items():
                    clean_aid = str(raw_aid or "").strip()
                    if not clean_aid or not isinstance(cons_list, list):
                        raise CatalogValidationError(
                            f"Consumer exclusions sidecar {exclusions_path} has malformed account entry {raw_aid!r}."
                        )
                    for c in cons_list:
                        if isinstance(c, str) and "\x00" in c:
                            raise CatalogValidationError(
                                f"Consumer exclusions sidecar {exclusions_path} contains NUL character in consumer name."
                            )
                    cleaned_cons = tuple(
                        sorted(
                            {
                                str(c).strip().lower()
                                for c in cons_list
                                if isinstance(c, str) and str(c).strip()
                            }
                        )
                    )
                    if cleaned_cons:
                        ledger_excluded[(clean_lid, clean_aid)] = cleaned_cons
        if isinstance(raw, dict) and isinstance(raw.get("accounts"), list):
            for entry in raw["accounts"]:
                if not isinstance(entry, dict) or "excluded_consumers" in entry:
                    continue
                aid = str(entry.get("account_id") or "").strip()
                elid = str(entry.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()
                if aid and aid in ex_map:
                    entry["excluded_consumers"] = ex_map[aid]
                elif aid and (elid, aid) in ledger_excluded:
                    entry["excluded_consumers"] = list(ledger_excluded[(elid, aid)])
        return load_catalog_data(
            raw,
            explicit_account_consumers=is_db_export,
            ledger_excluded_consumers=ledger_excluded,
        )
    return load_catalog_data(raw, explicit_account_consumers=is_db_export)
