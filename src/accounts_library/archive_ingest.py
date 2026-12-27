"""Strict, actor-bound archive admission (v1 replay-fenced + v2 robust identity)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from accounts_library.catalog import AccountsCatalog
from accounts_library.library_service import MAX_UPLOAD_BYTES
from accounts_library.store import LibraryStore

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._:-]{0,127}$")]
ProviderSlug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
IdentityStrength = Literal["strong", "weak"]
EvidenceLevel = Literal["none", "label", "verified"]


def _validate_pdf_payload(
    data: bytes,
    *,
    expected_bytes: int,
    expected_sha256: str,
    restricted: bool,
    ibkr_proof: tuple[str, str] | None = None,
) -> bool:
    if (
        len(data) != expected_bytes
        or hashlib.sha256(data).hexdigest() != expected_sha256
        or not data[:4096].lstrip().startswith(b"%PDF-")
        or b"%%EOF" not in data[-4096:]
    ):
        raise ValueError("invalid_archive_payload")
    cmd = [sys.executable, "-I", str(Path(__file__).with_name("archive_pdf.py"))]
    if ibkr_proof is not None and not restricted:
        cmd.extend(["--ibkr-proof", ibkr_proof[0], ibkr_proof[1]])
    try:
        check = subprocess.run(
            cmd,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=12,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError("invalid_archive_pdf") from None
    if restricted:
        if check.stdout != b"restricted":
            raise ValueError("invalid_archive_pdf")
        return False
    if ibkr_proof is not None and check.stdout == b"valid:ibkr_verified":
        return True
    if check.stdout != b"valid":
        raise ValueError("invalid_archive_pdf")
    return False


class Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["archive-v1"]
    source_type: Literal["paperpull"]
    actor: Slug
    ledger_id: Slug
    provider_slug: ProviderSlug
    source_id: Digest
    record_id: Digest
    component_id: Digest
    account_ref: Digest | Literal[""]
    delivery_id: Digest
    sha256: Digest
    bytes: int = Field(gt=0, le=MAX_UPLOAD_BYTES)
    restricted: bool

    def expected_delivery_id(self) -> str:
        values = [
            self.schema_version,
            self.actor,
            self.ledger_id,
            self.provider_slug,
            self.source_id,
            self.record_id,
            self.component_id,
            self.account_ref,
            self.sha256,
        ]
        return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()

    def scoped_source_id(self) -> str:
        return hashlib.sha256(
            json.dumps([self.provider_slug, self.source_id, self.account_ref], separators=(",", ":")).encode()
        ).hexdigest()

    def validate_envelope(self) -> None:
        if self.delivery_id != self.expected_delivery_id():
            raise ValueError("invalid_archive_payload")

    def validate_payload(self, data: bytes) -> None:
        self.validate_envelope()
        _validate_pdf_payload(
            data,
            expected_bytes=self.bytes,
            expected_sha256=self.sha256,
            restricted=self.restricted,
        )

    def route(self, catalog: AccountsCatalog) -> tuple[str | None, str]:
        # Use exact selectors only. Legacy wildcard, filename, provider-only and
        # ordinary live routing rules do not authorize archive assignments.
        targets = set()
        for account in catalog.accounts.values():
            if account.ledger_id != self.ledger_id:
                continue
            for rule in account.routing_rules:
                if (
                    rule.channel != "archive_import"
                    or rule.person != self.actor
                    or rule.provider != "paperpull:" + self.provider_slug
                    or rule.rel != self.source_id + ":" + (self.account_ref or "single")
                    or rule.accounting_role != "archive"
                ):
                    continue
                if (
                    any(
                        (
                            rule.filename_regex,
                            rule.path_glob,
                            rule.owner,
                            rule.artifact,
                            rule.kind,
                            rule.kind_prefix,
                            rule.doc_type,
                            rule.artifact_family,
                        )
                    )
                    or account.status != "active"
                    or (rule.owner_scope and rule.owner_scope != account.owner_scope)
                    or (account.owner_scope == "private" and account.owner_person != self.actor)
                ):
                    raise PermissionError("invalid_archive_route")
                targets.add((account.account_id, account.owner_scope))
        return targets.pop() if len(targets) == 1 else (None, "private")


class EnvelopeV2(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["archive-v2"]
    source_type: Literal["paperpull"]
    actor: Slug
    ledger_id: Slug
    provider_slug: ProviderSlug
    source_id: Digest
    record_id: Digest
    component_id: Digest
    account_ref: Digest | Literal[""] = ""
    delivery_id: Digest
    sha256: Digest
    bytes: int = Field(gt=0, le=MAX_UPLOAD_BYTES)
    restricted: bool
    identity_strength: IdentityStrength
    evidence: EvidenceLevel
    legacy: Envelope | None = None

    def expected_delivery_id(self) -> str:
        values = [
            "archive-v2",
            self.actor,
            self.ledger_id,
            self.provider_slug,
            self.source_id,
            self.record_id,
            self.component_id,
            self.sha256,
        ]
        return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()

    def validate_envelope(self) -> None:
        if self.delivery_id != self.expected_delivery_id():
            raise ValueError("invalid_archive_payload")
        if self.legacy is not None:
            self.legacy.validate_envelope()
            if (
                self.legacy.source_type != self.source_type
                or self.legacy.actor != self.actor
                or self.legacy.ledger_id != self.ledger_id
                or self.legacy.provider_slug != self.provider_slug
                or self.legacy.sha256 != self.sha256
                or self.legacy.bytes != self.bytes
                or self.legacy.restricted != self.restricted
            ):
                raise ValueError("invalid_legacy_envelope")

    def legacy_ref(self) -> dict[str, str] | None:
        if self.legacy is None:
            return None
        return {
            "delivery_id": self.legacy.delivery_id,
            "scoped_source_id": self.legacy.scoped_source_id(),
            "record_id": self.legacy.record_id,
            "component_id": self.legacy.component_id,
        }

    def can_auto_file(self) -> bool:
        return (
            self.provider_slug == "ibkr"
            and self.identity_strength == "strong"
            and self.evidence == "verified"
            and not self.restricted
            and bool(self.account_ref)
        )

    def validate_payload(self, data: bytes) -> bool:
        self.validate_envelope()
        return _validate_pdf_payload(
            data,
            expected_bytes=self.bytes,
            expected_sha256=self.sha256,
            restricted=self.restricted,
            ibkr_proof=(self.source_id, self.account_ref) if self.can_auto_file() else None,
        )

    def route(self, catalog: AccountsCatalog) -> tuple[str | None, str]:
        if not self.can_auto_file():
            return (None, "private")
        expected_rel = f"v2:{self.source_id}:{self.account_ref}"
        targets = set()
        for account in catalog.accounts.values():
            if account.ledger_id != self.ledger_id:
                continue
            for rule in account.routing_rules:
                if (
                    rule.channel != "archive_import"
                    or rule.person != self.actor
                    or rule.provider != "paperpull:" + self.provider_slug
                    or rule.rel != expected_rel
                    or rule.accounting_role != "archive"
                ):
                    continue
                if (
                    any(
                        (
                            rule.filename_regex,
                            rule.path_glob,
                            rule.owner,
                            rule.artifact,
                            rule.kind,
                            rule.kind_prefix,
                            rule.doc_type,
                            rule.artifact_family,
                        )
                    )
                    or account.account_id.lower().startswith("unmapped:")
                    or account.status != "active"
                    or account.owner_scope not in ("ledger", "private")
                    or (rule.owner_scope and rule.owner_scope != account.owner_scope)
                    or (account.owner_scope == "private" and account.owner_person != self.actor)
                ):
                    raise PermissionError("invalid_archive_route")
                targets.add((account.account_id, account.owner_scope))
        return targets.pop() if len(targets) == 1 else (None, "private")


def parse_receipt_envelope(raw: bytes | str) -> Envelope | EnvelopeV2:
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        raise ValueError("invalid_archive_delivery") from None
    if not isinstance(parsed, dict):
        raise ValueError("invalid_archive_delivery")
    version = parsed.get("schema_version")
    if version == "archive-v1":
        return Envelope.model_validate(parsed)
    if version == "archive-v2":
        return EnvelopeV2.model_validate(parsed)
    raise ValueError("invalid_archive_delivery")


def accept(
    store: LibraryStore,
    catalog: Callable[[], AccountsCatalog],
    item: Envelope,
    data: bytes,
    *,
    allow_new: bool = True,
) -> str:
    try:
        store.authorize_ledger_access(
            item.actor, item.ledger_id, None, require_groups=False, min_role="editor"
        )
    except (KeyError, ValueError):
        raise PermissionError("forbidden_destination") from None
    item.validate_payload(data)
    account_id, scope = item.route(catalog())
    return store.accept_archive(
        data,
        actor=item.actor,
        ledger_id=item.ledger_id,
        account_id=account_id,
        owner_scope=scope,
        provider_slug=item.provider_slug,
        # Enforce the namespace independently of producer-generated record IDs.
        source_id=item.scoped_source_id(),
        record_id=item.record_id,
        component_id=item.component_id,
        delivery_id=item.delivery_id,
        sha256=item.sha256,
        restricted=item.restricted,
        current_route=lambda: item.route(catalog()),
        allow_new=allow_new,
    )


def accept_v2(
    store: LibraryStore,
    catalog: Callable[[], AccountsCatalog],
    item: EnvelopeV2,
    data: bytes,
) -> str:
    try:
        store.authorize_ledger_access(
            item.actor, item.ledger_id, None, require_groups=False, min_role="editor"
        )
    except (KeyError, ValueError):
        raise PermissionError("forbidden_destination") from None
    proof_verified = item.validate_payload(data)
    current_route: Callable[[], tuple[str | None, str]] | None = None
    if proof_verified:
        try:
            account_id, scope = item.route(catalog())
        except PermissionError:
            # A closed destination can still acknowledge an earlier acceptance.
            disposition = receipt(store, item)
            if disposition == "absent":
                raise
            return disposition

        def _revalidate_route() -> tuple[str | None, str]:
            return item.route(catalog())

        current_route = _revalidate_route
    else:
        account_id, scope = None, "private"
    return store.accept_archive_v2(
        data,
        actor=item.actor,
        ledger_id=item.ledger_id,
        account_id=account_id,
        owner_scope=scope,
        provider_slug=item.provider_slug,
        source_id=item.source_id,
        record_id=item.record_id,
        component_id=item.component_id,
        delivery_id=item.delivery_id,
        sha256=item.sha256,
        restricted=item.restricted,
        identity_strength=item.identity_strength,
        evidence=item.evidence if proof_verified or item.evidence != "verified" else "none",
        legacy=item.legacy_ref(),
        current_route=current_route,
    )


def receipt(store: LibraryStore, item: Envelope | EnvelopeV2) -> str:
    try:
        store.authorize_ledger_access(
            item.actor, item.ledger_id, None, require_groups=False, min_role="editor"
        )
    except (KeyError, ValueError):
        raise PermissionError("forbidden_destination") from None
    item.validate_envelope()
    if isinstance(item, Envelope):
        return store.check_archive_v1_receipt(
            actor=item.actor,
            ledger_id=item.ledger_id,
            scoped_source_id=item.scoped_source_id(),
            record_id=item.record_id,
            component_id=item.component_id,
            delivery_id=item.delivery_id,
            sha256=item.sha256,
        )
    return store.check_archive_v2_receipt(
        actor=item.actor,
        ledger_id=item.ledger_id,
        provider_slug=item.provider_slug,
        source_id=item.source_id,
        record_id=item.record_id,
        component_id=item.component_id,
        delivery_id=item.delivery_id,
        sha256=item.sha256,
        identity_strength=item.identity_strength,
        # Metadata alone cannot establish receiver-verified account proof.
        evidence="none" if item.evidence == "verified" else item.evidence,
        legacy=item.legacy_ref(),
    )


def legacy_inventory(store: LibraryStore, *, actor: str, ledger_id: str) -> dict[str, Any]:
    return store.archive_legacy_inventory(actor, ledger_id=ledger_id)
