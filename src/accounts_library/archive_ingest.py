"""Strict, actor-bound archive admission. No collection completion or portal evidence."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from accounts_library.catalog import AccountsCatalog
from accounts_library.library_service import MAX_UPLOAD_BYTES
from accounts_library.store import LibraryStore

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._:-]{0,127}$")]


class Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["archive-v1"]
    source_type: Literal["paperpull"]
    actor: Slug
    ledger_id: Slug
    provider_slug: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
    source_id: Digest
    record_id: Digest
    component_id: Digest
    account_ref: Digest | Literal[""]
    delivery_id: Digest
    sha256: Digest
    bytes: int = Field(gt=0, le=MAX_UPLOAD_BYTES)
    restricted: bool

    def validate_payload(self, data: bytes) -> None:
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
        delivery_id = hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()
        if (
            self.delivery_id != delivery_id
            or len(data) != self.bytes
            or hashlib.sha256(data).hexdigest() != self.sha256
            or not data[:4096].lstrip().startswith(b"%PDF-")
            or b"%%EOF" not in data[-4096:]
        ):
            raise ValueError("invalid_archive_payload")
        try:
            check = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).with_name("archive_pdf.py"))],
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=12,
                check=True,
            )
        except (OSError, subprocess.SubprocessError):
            raise ValueError("invalid_archive_pdf") from None
        if check.stdout != (b"restricted" if self.restricted else b"valid"):
            raise ValueError("invalid_archive_pdf")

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


def accept(
    store: LibraryStore, catalog: Callable[[], AccountsCatalog], item: Envelope, data: bytes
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
        source_id=hashlib.sha256(
            json.dumps([item.provider_slug, item.source_id, item.account_ref], separators=(",", ":")).encode()
        ).hexdigest(),
        record_id=item.record_id,
        component_id=item.component_id,
        delivery_id=item.delivery_id,
        sha256=item.sha256,
        restricted=item.restricted,
        current_route=lambda: item.route(catalog()),
    )
