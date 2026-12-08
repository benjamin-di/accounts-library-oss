"""AccountSource protocol, IngestBatch data model, and atomic checkpoint runner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.store import LibraryStore


@dataclass(frozen=True)
class IngestItem:
    """One primary artifact returned by an AccountSource plugin."""

    data: bytes
    filename: str
    account_id: str
    owner_scope: str
    provider: str
    channel: str
    ledger_id: str = DEFAULT_LEDGER_ID
    artifact_family: str = "other"
    title: str | None = None
    period_start: str | None = None
    period_end: str | None = None
    period_label: str = ""
    accounting_role: str = "bind"
    legacy_vault_path: str | None = None
    provenance: dict[str, Any] = field(default_factory=dict)
    mime: str | None = None
    allowed_consumers: tuple[str, ...] | None = None
    unpack_zip: bool = True


@dataclass(frozen=True)
class IngestBatch:
    """Multi-account, ledger-tagged batch returned by ``AccountSource.pull``."""

    items: tuple[IngestItem, ...] = ()
    next_checkpoint: dict[str, Any] = field(default_factory=dict)
    findings: tuple[dict[str, Any], ...] = ()
    skipped: tuple[dict[str, Any], ...] = ()
    # A condition that keeps the source from doing its job (for example captures it cannot
    # route). Unlike findings it is reported on every run while it holds, so an alert cooldown
    # can never turn a broken source back into a healthy one. It must not name private streams.
    problem: str = ""


@dataclass(frozen=True)
class SourceRunResult:
    source_name: str
    ledger_id: str
    run_id: str
    status: str
    ingested: int
    deduplicated: int
    skipped: int
    findings: int
    checkpoint: dict[str, Any]
    error: str = ""


@runtime_checkable
class AccountSource(Protocol):
    """Unified acquisition source protocol (inspired by eod-market-data PullSource)."""

    name: str
    ledger_id: str
    channel: str
    allowed_scopes: frozenset[str]

    def pull(self, checkpoint: dict[str, Any]) -> IngestBatch:
        """Fetch new or updated items since ``checkpoint`` without mutating the store."""
        ...


class SourceRunner:
    """Execute an ``AccountSource``, ingest its batch atomically, and advance its checkpoint."""

    def __init__(self, store: LibraryStore) -> None:
        self.store = store

    def run(self, source: AccountSource) -> SourceRunResult:
        ledger_id = source.ledger_id.strip().lower()
        prior_checkpoint = self.store.get_checkpoint(source.name)
        actor = f"collector:{source.name}"
        run_id = self.store.start_ingest_run(
            actor=actor,
            channel=source.channel,
            ledger_id=ledger_id,
            provider=source.name,
            details={},
        )
        ingested = 0
        deduplicated = 0
        touched_accounts: list[str] = []
        touched_scopes: list[str] = []

        def _compute_summary_scope() -> str:
            if "ledger" in source.allowed_scopes:
                base_scope = "ledger"
            elif "private" in source.allowed_scopes:
                base_scope = "private"
            else:
                base_scope = "restricted"
            if not touched_accounts and not touched_scopes:
                return base_scope
            scopes: list[str] = list(touched_scopes)
            for aid in touched_accounts:
                row = self.store.get_account_row(aid)
                if row is None or str(row.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower() != ledger_id:
                    scopes.append("restricted")
                else:
                    scopes.append(str(row.get("owner_scope") or "").strip().lower())
            if base_scope == "restricted" or any(s == "restricted" for s in scopes):
                return "restricted"
            if base_scope == "ledger" and scopes and all(s == "ledger" for s in scopes):
                return "ledger"
            return "private"

        try:
            batch = source.pull(dict(prior_checkpoint))
            for item in batch.items:
                item_aid = str(item.account_id or "").strip()
                item_scope = str(item.owner_scope or "").strip().lower()
                if item.ledger_id.strip().lower() != ledger_id:
                    touched_scopes.append("restricted")
                    raise PermissionError(
                        f"Source {source.name!r} attempted cross-ledger write "
                        f"({item.ledger_id!r} != {ledger_id!r})."
                    )
                if item_aid.lower().startswith("unmapped:"):
                    touched_scopes.append("private")
                else:
                    if item_scope:
                        touched_scopes.append(item_scope)
                    if item_aid:
                        acct_row = self.store.get_account_row(item_aid)
                        if acct_row is not None:
                            if str(acct_row.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower() != ledger_id:
                                touched_scopes.append("restricted")
                            else:
                                touched_scopes.append(str(acct_row.get("owner_scope") or "").strip().lower())
                if item.owner_scope not in source.allowed_scopes:
                    raise PermissionError(
                        f"Source {source.name!r} attempted disallowed owner_scope {item.owner_scope!r}."
                    )
                doc, created = self.store.ingest_bytes(
                    item.data,
                    filename=item.filename,
                    account_id=item.account_id,
                    owner_scope=item.owner_scope,
                    uploaded_by=actor,
                    provider=item.provider,
                    channel=item.channel,
                    ledger_id=ledger_id,
                    artifact_family=item.artifact_family,
                    title=item.title,
                    period_start=item.period_start,
                    period_end=item.period_end,
                    period_label=item.period_label,
                    accounting_role=item.accounting_role,
                    legacy_vault_path=item.legacy_vault_path,
                    provenance=item.provenance,
                    mime=item.mime,
                    ingest_run_id=run_id,
                    allowed_consumers=item.allowed_consumers,
                    source_allowed_scopes=source.allowed_scopes,
                    unpack_zip=item.unpack_zip,
                )
                doc_aid = str(doc.account_id or "").strip()
                if doc_aid.lower().startswith("unmapped:"):
                    touched_scopes.append("private")
                else:
                    if doc_aid and doc_aid not in touched_accounts:
                        touched_accounts.append(doc_aid)
                    touched_scopes.append(str(doc.owner_scope or "").strip().lower())
                if created:
                    ingested += 1
                else:
                    deduplicated += 1

            for finding in batch.findings:
                scope = str(finding.get("owner_scope") or "ledger")
                if scope not in source.allowed_scopes:
                    scope = "private"
                self.store.record_capture_event(
                    account_id=str(finding.get("account_id") or source.name),
                    provider=str(finding.get("provider") or source.name),
                    channel=source.channel,
                    actor=actor,
                    owner_scope=scope,
                    ledger_id=ledger_id,
                    status=str(finding.get("status") or "finding"),
                    reason=str(finding.get("reason") or ""),
                    period_label=str(finding.get("period_label") or ""),
                    details=dict(finding),
                )

            next_cp = dict(batch.next_checkpoint) if batch.next_checkpoint else dict(prior_checkpoint)
            self.store.set_checkpoint(source.name, ledger_id, next_cp, last_run_id=run_id)
            summary_scope = _compute_summary_scope()
            # The batch was ingested and its checkpoint kept; a problem only decides how the run is reported.
            problem = str(batch.problem or "").strip()
            problem_details = {"error": problem} if problem else {}
            accounts_details = {"accounts": list(touched_accounts)} if touched_accounts else {}
            summary = f"Synced {ingested} new, {deduplicated} unchanged, {len(batch.skipped)} skipped"
            self.store.record_capture_event(
                account_id=source.name,
                provider=source.name,
                channel=source.channel,
                actor=actor,
                owner_scope=summary_scope,
                ledger_id=ledger_id,
                status="error" if problem else "ok",
                reason=summary if not problem else f"{summary}. {problem}",
                document_count=ingested,
                details={
                    "run_id": run_id,
                    "ingested": ingested,
                    "deduplicated": deduplicated,
                    "skipped": len(batch.skipped),
                    "findings": len(batch.findings),
                    **accounts_details,
                    **problem_details,
                },
            )
            self.store.finish_ingest_run(
                run_id,
                status="error" if problem else "completed",
                document_count=ingested,
                details={
                    "deduplicated": deduplicated,
                    "skipped": len(batch.skipped),
                    "findings": len(batch.findings),
                    **problem_details,
                },
            )
            return SourceRunResult(
                source_name=source.name,
                ledger_id=ledger_id,
                run_id=run_id,
                status="error" if problem else "ok",
                ingested=ingested,
                deduplicated=deduplicated,
                skipped=len(batch.skipped),
                findings=len(batch.findings),
                checkpoint=next_cp,
                error=problem,
            )
        except Exception as exc:
            from accounts_library.ingest import sanitize_error_text

            safe_err = sanitize_error_text(f"{type(exc).__name__}: {exc}") or type(exc).__name__
            summary_scope = _compute_summary_scope()
            err_details: dict[str, Any] = {"run_id": run_id, "error": safe_err}
            if touched_accounts:
                err_details["accounts"] = list(touched_accounts)
            self.store.record_capture_event(
                account_id=source.name,
                provider=source.name,
                channel=source.channel,
                actor=actor,
                owner_scope=summary_scope,
                ledger_id=ledger_id,
                status="error",
                reason=safe_err,
                document_count=ingested,
                details=err_details,
            )
            self.store.finish_ingest_run(
                run_id,
                status="failed",
                document_count=ingested,
                details={
                    "deduplicated": deduplicated,
                    "error": safe_err,
                },
            )
            raise
