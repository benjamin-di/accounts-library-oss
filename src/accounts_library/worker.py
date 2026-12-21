"""Background WHX1 extraction queue worker, staged v2 builder, and directory import helpers."""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import os
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Any

import httpx

from accounts_library.catalog import load_catalog
from accounts_library.decode_service import process_pending_decode_once
from accounts_library.extractors import (
    ExtractionError,
    ExtractorBusyError,
    PermanentExtractionError,
    extract_pdf_text_fallback,
    extract_via_whx1,
)
from accounts_library.ingest import sanitize_error_text
from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.policy import classify_artifact_family, parse_period_range
from accounts_library.reading import (
    ReaderBusyError,
    ReaderError,
    is_reader_candidate,
    page_sections,
    read_via_reader,
    reader_token,
    reader_url,
)
from accounts_library.sources.base import AccountSource, SourceRunner
from accounts_library.sources.portfolio_flex import PortfolioFlexExportSource
from accounts_library.sources.synci import (
    LocalDirectorySynciTransport,
    SynciAccountRoute,
    SynciApiTransport,
    SynciSource,
    load_synci_routes_file,
)
from accounts_library.sources_config import load_sources_config, resolve_sources_config_path
from accounts_library.store import LibraryStore

log = logging.getLogger("accounts_library.worker")

_BUILTIN_SOURCE_MODULES = frozenset({"__init__", "base", "portfolio_flex", "synci"})


def _iter_optional_source_modules() -> list[Any]:
    """Load optional installed source plugin modules from `accounts_library.sources`."""
    sources_dir = Path(__file__).resolve().parent / "sources"
    modules: list[Any] = []
    if not sources_dir.is_dir():
        return modules
    for path in sorted(sources_dir.glob("*.py")):
        stem = path.stem
        if stem in _BUILTIN_SOURCE_MODULES or stem.startswith("_"):
            continue
        try:
            modules.append(importlib.import_module(f"accounts_library.sources.{stem}"))
        except Exception as exc:
            log.warning("Skipping optional source plugin %s: %s", stem, exc)
    return modules


def _run_post_extract_hooks(store: LibraryStore, document_id: str) -> None:
    for mod in _iter_optional_source_modules():
        hook = getattr(mod, "post_extract_refine", None)
        if callable(hook):
            hook(store, document_id)


def __getattr__(name: str) -> Any:
    """Delegate optional private hook symbols to installed source plugin modules."""
    for mod in _iter_optional_source_modules():
        if hasattr(mod, name):
            return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


async def _read_through_reader(
    raw: bytes,
    filename: str,
    mime: str,
    endpoint: str,
    token: str,
    transport: httpx.AsyncBaseTransport | None,
    doc_id: str,
) -> Any:
    """The reader's model reading of one file, or None. Never raises: `none`, busy and any failure
    mean the normal extraction reads the file, so the reader can never fail or lose an ingest."""
    try:
        return await read_via_reader(raw, filename, mime, endpoint, token=token, transport=transport)
    except ReaderBusyError:
        log.info("Document reader busy; extracting %s the usual way", doc_id)
    except ReaderError as exc:
        log.warning("Document reader failed for %s; extracting it the usual way: %s", doc_id, exc)
    except Exception as exc:  # never lose an ingest to the reader
        log.warning("Document reader error for %s; extracting it the usual way: %s", doc_id, exc, exc_info=True)
    return None


async def process_pending_whx1_once(
    store: LibraryStore,
    endpoint: str,
    *,
    batch_size: int = 5,
    yield_seconds: float = 0.5,
    busy_wait_seconds: float = 60.0,
    stale_minutes: int = 15,
    transport: httpx.AsyncBaseTransport | None = None,
    raise_on_busy: bool = False,
    reader_endpoint: str | None = None,
    reader_transport: httpx.AsyncBaseTransport | None = None,
    reader_caller_token: str | None = None,
) -> int:
    """Claim and process up to `batch_size` queued WHX1 jobs one at a time (newest-first).

    With a document reader configured (`reader_endpoint`, default `AL_READER_URL`), images and PDFs
    are first offered to it; a model reading is stored as the document's page sections and READING.
    Otherwise, and whenever the reader answers `none`, is busy, fails, answers incompletely or its
    reading cannot be stored, the file is extracted as before in the same attempt. A model reading is
    stored for search and reading only: it never runs filing refinement (provider, account, role or
    period inference), so a model-read document keeps its ingest filing. Without a caller token
    (`AL_READER_TOKEN_FILE`) the reader counts as not configured.

    `ExtractorBusyError` (HTTP 429) is non-terminal: the job returns to `pending`
    without incrementing `attempts` and the batch stops early to yield to Wiki Hub.
    """
    resolved_token = reader_token(reader_caller_token)
    resolved_reader = reader_url(reader_endpoint) if resolved_token else ""
    processed = 0
    seen_ids: set[int] = set()
    for _ in range(max(1, min(int(batch_size), 100))):
        job = await asyncio.to_thread(
            store.claim_next_whx1_job, stale_minutes=stale_minutes, exclude_ids=seen_ids
        )
        if job is None:
            break
        job_id = int(job["id"])
        seen_ids.add(job_id)
        claim_token = str(job["claim_token"])
        doc_id = str(job["document_id"])
        sha256 = str(job["source_sha256"])
        filename = str(job["filename"])
        mime = str(job.get("source_mime") or "")
        raw: bytes | None = None
        try:
            raw = await asyncio.to_thread(store.cas.get_bytes, sha256)
            model = (
                await _read_through_reader(
                    raw, filename, mime, resolved_reader, resolved_token, reader_transport, doc_id
                )
                if resolved_reader and is_reader_candidate(filename, mime, raw)
                else None
            )
            if model is not None:
                try:
                    stored = await asyncio.to_thread(
                        store.store_extracted_sections,
                        doc_id,
                        page_sections(model.markdown),
                        job_id=job_id,
                        claim_token=claim_token,
                        reading=model.reading,
                    )
                except Exception as exc:  # the write rolled back; extract the usual way in this attempt
                    log.warning("Storing the model reading of %s failed; extracting it the usual way: %s", doc_id, exc)
                    stored = None
                if stored is not None:
                    # No post-extraction refinement: a model reading never drives filing.
                    if stored:
                        processed += 1
                    if yield_seconds > 0:
                        await asyncio.sleep(yield_seconds)
                    continue
            parts = await extract_via_whx1(
                raw,
                filename,
                endpoint,
                transport=transport,
                busy_wait_seconds=busy_wait_seconds,
            )
            stored = await asyncio.to_thread(
                store.store_extracted_sections,
                doc_id,
                parts,
                job_id=job_id,
                claim_token=claim_token,
            )
            if stored:
                try:
                    await asyncio.to_thread(_run_post_extract_hooks, store, doc_id)
                except Exception as exc:
                    log.warning("Post-extraction refinement failed for %s: %s", doc_id, exc, exc_info=True)
                processed += 1
        except asyncio.CancelledError:
            log.info("WHX1 worker cancelled while processing %s; requeueing without penalty", doc_id)
            try:
                store.requeue_busy_whx1_job(job_id, claim_token)
            except Exception:
                log.warning("Failed to requeue cancelled WHX1 job %s", job_id, exc_info=True)
            raise
        except ExtractorBusyError:
            log.info("WHX1 extractor busy; requeueing %s without penalty and yielding", doc_id)
            await asyncio.to_thread(store.requeue_busy_whx1_job, job_id, claim_token)
            if raise_on_busy and processed == 0:
                raise
            break
        except PermanentExtractionError as exc:
            is_pdf = raw is not None and (Path(filename).suffix.lower() == ".pdf" or raw.startswith(b"%PDF-"))
            fallback_parts = (
                await asyncio.to_thread(extract_pdf_text_fallback, raw, filename)
                if (exc.allow_pdf_text_fallback and is_pdf and raw is not None)
                else []
            )
            if fallback_parts:
                whx1_err_str = str(exc)[:1000]

                def _persist_fallback(
                    _doc_id: str = doc_id,
                    _parts: list[Any] = fallback_parts,
                    _job_id: int = job_id,
                    _claim_token: str = claim_token,
                    _err_str: str = whx1_err_str,
                ) -> bool:
                    ok = store.store_extracted_sections(
                        _doc_id,
                        _parts,
                        job_id=_job_id,
                        claim_token=_claim_token,
                    )
                    if not ok:
                        return False
                    with store._tx() as conn:
                        doc_row = conn.execute(
                            "SELECT provenance_json FROM documents WHERE document_id = ?",
                            (_doc_id,),
                        ).fetchone()
                        prov: dict[str, Any] = {}
                        if doc_row is not None:
                            try:
                                parsed_prov = json.loads(doc_row["provenance_json"] or "{}")
                                if isinstance(parsed_prov, dict):
                                    prov = parsed_prov
                            except ValueError:
                                prov = {}
                        prov["extraction_fallback"] = "pypdf_text_layer"
                        prov["whx1_error"] = _err_str
                        conn.execute(
                            "UPDATE documents SET provenance_json = ? WHERE document_id = ?",
                            (json.dumps(prov, sort_keys=True), _doc_id),
                        )
                    return True

                if await asyncio.to_thread(_persist_fallback):
                    try:
                        await asyncio.to_thread(_run_post_extract_hooks, store, doc_id)
                    except Exception as ref_exc:
                        log.warning("Post-fallback CLS0034 refinement failed for %s: %s", doc_id, ref_exc, exc_info=True)
                    processed += 1
            else:
                log.warning("WHX1 job permanently failed for %s: %s", doc_id, exc)
                await asyncio.to_thread(
                    store.fail_whx1_job, job_id, doc_id, str(exc), claim_token=claim_token, permanent=True
                )
        except (ExtractionError, httpx.HTTPError, OSError, ValueError, KeyError, TypeError) as exc:
            log.warning("WHX1 job failed for %s: %s", doc_id, exc)
            await asyncio.to_thread(store.fail_whx1_job, job_id, doc_id, str(exc), claim_token=claim_token)
        if yield_seconds > 0:
            await asyncio.sleep(yield_seconds)
    return processed


async def run_whx1_worker_loop(
    store: LibraryStore,
    endpoint: str,
    *,
    stop_event: asyncio.Event | None = None,
    poll_seconds: float = 15.0,
    batch_size: int = 5,
    yield_seconds: float = 0.5,
    busy_wait_seconds: float = 30.0,
    busy_backoff_seconds: float = 30.0,
    max_backoff_seconds: float = 300.0,
    transport: httpx.AsyncBaseTransport | None = None,
    reader_endpoint: str | None = None,
    reader_transport: httpx.AsyncBaseTransport | None = None,
    reader_caller_token: str | None = None,
) -> None:
    """Continuous in-process background WHX1 worker loop with 429 Busy exponential backoff."""
    current_backoff = max(0.1, busy_backoff_seconds)
    while stop_event is None or not stop_event.is_set():
        processed = 0
        hit_busy = False
        try:
            # Inspect one batch; if a job exists and 0 processed, apply backoff.
            processed = await process_pending_whx1_once(
                store,
                endpoint,
                batch_size=batch_size,
                yield_seconds=yield_seconds,
                busy_wait_seconds=busy_wait_seconds,
                transport=transport,
                raise_on_busy=True,
                reader_endpoint=reader_endpoint,
                reader_transport=reader_transport,
                reader_caller_token=reader_caller_token,
            )
            if processed > 0:
                current_backoff = max(0.1, busy_backoff_seconds)
                continue
        except asyncio.CancelledError:
            raise
        except ExtractorBusyError:
            hit_busy = True
        except Exception as exc:
            log.warning("Background WHX1 worker iteration failed: %s", exc, exc_info=True)
            hit_busy = True

        wait_for = current_backoff if hit_busy else max(0.05, poll_seconds)
        if hit_busy:
            current_backoff = min(current_backoff * 2.0, max_backoff_seconds)
        if stop_event is None:
            await asyncio.sleep(wait_for)
        else:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=wait_for)
            except TimeoutError:
                pass


def build_configured_sources(
    env: dict[str, str] | None = None,
    *,
    data_dir: Path | str | None = None,
) -> dict[str, AccountSource]:
    """Build live automated AccountSources from `sources.yaml` (if present) plus legacy env fallbacks."""
    src_env = os.environ if env is None else env
    sources: dict[str, AccountSource] = {}

    cfg_path = resolve_sources_config_path(src_env, data_dir=data_dir)
    if cfg_path is not None:
        sources.update(load_sources_config(cfg_path, env=src_env))

    synci_dir = (src_env.get("AL_SYNCI_DIR") or "").strip()
    if "synci" not in sources and synci_dir and Path(synci_dir).is_dir():
        live_api_synci = sorted(
            src_name
            for src_name, src in sources.items()
            if isinstance(src, SynciSource)
            and isinstance(src.transport, SynciApiTransport)
            and not src.shadow
        )
        if live_api_synci:
            log.info(
                "Skipping implicit directory synci source from AL_SYNCI_DIR because live API synci source(s) %s are configured",
                ", ".join(live_api_synci),
            )
        else:
            routes_path = (src_env.get("AL_SYNCI_ROUTES_PATH") or "").strip()
            routes = load_synci_routes_file(routes_path) if (routes_path and Path(routes_path).is_file()) else None
            sources["synci"] = SynciSource(LocalDirectorySynciTransport(synci_dir), routes=routes)

    for mod in _iter_optional_source_modules():
        env_builder = getattr(mod, "build_source_from_env", None)
        if callable(env_builder):
            env_builder(src_env, sources)

    flex_dir = (src_env.get("AL_PORTFOLIO_FLEX_DIR") or "").strip()
    if "portfolio_flex_export" not in sources and flex_dir and Path(flex_dir).is_dir():
        sources["portfolio_flex_export"] = PortfolioFlexExportSource(flex_dir)

    return sources


_SYNC_LOCKS_GUARD = threading.Lock()
_SYNC_LOCKS: dict[str, threading.Lock] = {}


def _get_sync_lock(source_name: str) -> threading.Lock:
    with _SYNC_LOCKS_GUARD:
        lock = _SYNC_LOCKS.get(source_name)
        if lock is None:
            lock = threading.Lock()
            _SYNC_LOCKS[source_name] = lock
        return lock


def build_dynamic_synci_sources(
    store: LibraryStore,
    *,
    ledger_id: str | None = None,
    opener: Any = None,
    min_interval_hours_override: float | None = None,
) -> dict[str, AccountSource]:
    """Build live SynciSource instances from DB-stored per-ledger encrypted Synci connections."""
    from accounts_library.secrets import SecretDecryptionError, SecretsKeyMissingError

    try:
        rows = store.list_active_synci_connections_all(ledger_id=ledger_id)
    except (SecretsKeyMissingError, SecretDecryptionError):
        return {}
    out: dict[str, AccountSource] = {}
    for row in rows:
        source_name = str(row["source_name"])
        routes: dict[str, SynciAccountRoute] = {}
        for stream_key, rspec in (row.get("routes") or {}).items():
            routes[str(stream_key)] = SynciAccountRoute(
                account_id=str(rspec.get("account_id") or ""),
                owner_scope=str(rspec.get("owner_scope") or "ledger"),
                provider=str(rspec.get("provider") or "synci"),
                active=bool(rspec.get("active", True)),
            )
        cid_val = str(row["connection_id"])
        lid_val = str(row["ledger_id"])
        tok_sha = str(row.get("token_enc_sha256") or "") or None

        def _check_active(
            _cid: str = cid_val,
            _lid: str = lid_val,
            _tok_sha: str | None = tok_sha,
        ) -> None:
            from accounts_library.store import SynciTokenRevokedError

            if not store.is_synci_connection_active(_cid, _lid, expected_token_enc_sha256=_tok_sha):
                raise SynciTokenRevokedError(f"Synci connection {_cid!r} is inactive or revoked.")

        transport = SynciApiTransport(
            str(row["token"]),
            opener=opener,
            check_active=_check_active,
        )
        interval_hours = (
            float(min_interval_hours_override)
            if min_interval_hours_override is not None
            else float(row.get("min_interval_hours", 12.0))
        )
        out[source_name] = SynciSource(
            transport,
            routes=routes,
            ledger_id=lid_val,
            min_interval_hours=interval_hours,
            name=source_name,
            check_active=_check_active,
            expected_token_enc_sha256=tok_sha,
        )
    return out


def run_feed_sync_once(
    store: LibraryStore,
    sources: dict[str, AccountSource],
    *,
    source_name: str | None = None,
    include_dynamic_synci: bool = True,
    ledger_id: str | None = None,
    requesting_actor: str | None = None,
    requesting_groups: tuple[str, ...] | None = None,
    require_ledger_groups: bool = False,
    requesting_min_role: str = "editor",
) -> list[dict[str, Any]]:
    """Run one sync pass across all (or one named) configured and DB-managed AccountSources."""
    merged: dict[str, AccountSource] = dict(sources)
    if include_dynamic_synci:
        for dname, dsrc in build_dynamic_synci_sources(store, ledger_id=ledger_id).items():
            merged.setdefault(dname, dsrc)
    if source_name is not None and source_name not in merged:
        raise KeyError(source_name)
    runner = SourceRunner(store)
    results: list[dict[str, Any]] = []
    targets = (
        [(source_name, merged[source_name])]
        if source_name is not None
        else sorted(merged.items())
    )
    for name, source in targets:
        with _get_sync_lock(name):
            src_ledger = str(getattr(source, "ledger_id", None) or ledger_id or DEFAULT_LEDGER_ID).strip().lower()
            if requesting_actor is not None:
                try:
                    store.authorize_ledger_access(
                        requesting_actor,
                        src_ledger,
                        requesting_groups,
                        require_groups=require_ledger_groups,
                        min_role=requesting_min_role,
                    )
                except (PermissionError, KeyError, ValueError) as exc:
                    raise PermissionError(f"forbidden_ledger: {exc}") from exc
            active_source: AccountSource = source
            if name.startswith("synci-conn:"):
                src_transport = getattr(source, "transport", None)
                src_opener = getattr(src_transport, "_opener", None)
                src_interval = getattr(source, "min_interval_hours", None)
                refreshed = build_dynamic_synci_sources(
                    store,
                    ledger_id=src_ledger,
                    opener=src_opener,
                    min_interval_hours_override=src_interval,
                )
                fresh_src = refreshed.get(name)
                if fresh_src is None:
                    results.append(
                        {
                            "source_name": name,
                            "status": "skipped",
                            "error": "Synci connection is inactive or revoked.",
                            "ingested": 0,
                        }
                    )
                    continue
                active_source = fresh_src
            try:
                res = runner.run(active_source)
                results.append(asdict(res))
            except Exception as exc:
                log.warning("Feed sync failed for %s: %s", name, sanitize_error_text(exc), exc_info=True)
                results.append(
                    {
                        "source_name": name,
                        "status": "error",
                        "error": f"Source sync failed ({type(exc).__name__}).",
                    }
                )
    return results


async def run_decode_worker_loop(
    store: LibraryStore,
    *,
    stop_event: asyncio.Event | None = None,
    poll_seconds: float = 5.0,
    batch_size: int = 20,
) -> None:
    """Periodic background loop processing queued `kind='decode'` jobs."""
    interval = max(0.5, float(poll_seconds))
    while stop_event is None or not stop_event.is_set():
        processed = 0
        try:
            processed = await asyncio.to_thread(process_pending_decode_once, store, batch_size=batch_size)
            if processed > 0:
                continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("Background decode worker iteration failed: %s", exc, exc_info=True)
        if stop_event is None:
            await asyncio.sleep(interval)
        else:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass


async def run_trash_retention_loop(
    store: LibraryStore,
    *,
    stop_event: asyncio.Event | None = None,
    poll_seconds: float = 6 * 3600.0,
) -> None:
    """Delete forever documents that have been in Trash longer than the retention window (startup + periodic)."""
    interval = max(60.0, float(poll_seconds))
    while stop_event is None or not stop_event.is_set():
        try:
            await asyncio.to_thread(store.purge_expired_trash)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("Trash retention purge failed: %s", exc, exc_info=True)
        if stop_event is None:
            await asyncio.sleep(interval)
        else:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass


async def run_feed_sync_loop(
    store: LibraryStore,
    sources: dict[str, AccountSource],
    *,
    stop_event: asyncio.Event | None = None,
    poll_seconds: float = 900.0,
) -> None:
    """Periodic background loop pulling configured automated feeds into LibraryStore."""
    interval = max(30.0, float(poll_seconds))
    while stop_event is None or not stop_event.is_set():
        try:
            await asyncio.to_thread(run_feed_sync_once, store, sources)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("Background feed sync iteration failed: %s", exc, exc_info=True)
        if stop_event is None:
            await asyncio.sleep(interval)
        else:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass


def build_staged_library(
    catalog_path: Path | str,
    source_roots: list[tuple[str, Path] | tuple[str, Path, str]],
    *,
    output_dir: Path | str | None = None,
    ledger_id: str = DEFAULT_LEDGER_ID,
    uploaded_by: str = "system",
    dry_run: bool = False,
    force: bool = False,
    skip_unmapped: bool = False,
) -> dict[str, Any]:
    """Build a fresh staged v2 library DB from a declarative catalog + source roots, or run a dry-run report.

    Each entry in ``source_roots`` is either ``(channel, root)`` or ``(channel, root, vault_prefix)``.
    When ``vault_prefix`` is provided, it is prepended to each relative path for both catalog routing
    and ``legacy_vault_path`` alias registration.
    """
    catalog = load_catalog(catalog_path)
    lid = ledger_id.strip().lower()
    ledger = catalog.get_ledger(lid)
    if ledger is None:
        raise ValueError(f"Ledger {lid!r} not found in catalog {catalog_path}.")

    normalized_roots: list[tuple[str, Path, str]] = []
    for entry in source_roots:
        if len(entry) == 3:
            ch, root_p, v_prefix = entry
            normalized_roots.append((ch, Path(root_p), str(v_prefix or "").strip("/")))
        else:
            ch, root_p = entry
            normalized_roots.append((ch, Path(root_p), ""))

    store: LibraryStore | None = None
    run_id: str | None = None
    if not dry_run:
        if output_dir is None:
            raise ValueError("output_dir is required when dry_run=False.")
        out_path = Path(output_dir)
        db_file = out_path / "library.db"
        if db_file.exists() and not force:
            raise FileExistsError(
                f"Staged output database already exists at {db_file}; pass --force or use a fresh directory."
            )
        store = LibraryStore(out_path)
        store.sync_catalog(catalog)
        run_id = store.start_ingest_run(
            actor=uploaded_by,
            channel="staged-build",
            ledger_id=lid,
            source_root=",".join(
                f"{ch}={p}@{vp}" if vp else f"{ch}={p}" for ch, p, vp in normalized_roots
            ),
        )

    matched = 0
    unmapped = 0
    ambiguous = 0
    imported = 0
    deduplicated = 0
    skipped = 0
    unmapped_files: list[str] = []
    ambiguous_files: list[dict[str, Any]] = []
    per_account: dict[str, int] = {}
    errors: list[str] = []

    try:
        for channel, base, vault_prefix in normalized_roots:
            if not base.is_dir():
                errors.append(f"missing_source_root:{base}")
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                rel_obj = path.relative_to(base)
                if any(part.startswith(".") for part in rel_obj.parts):
                    skipped += 1
                    continue
                rel_raw = rel_obj.as_posix()
                rel_posix = f"{vault_prefix}/{rel_raw}" if vault_prefix else rel_raw
                resolved = catalog.resolve_for_ingest(
                    rel_path=rel_posix,
                    filename=path.name,
                    channel=channel,
                    ledger_id=lid,
                )
                status = resolved["status"]
                if status == "matched":
                    matched += 1
                    acct_id = resolved["account_id"]
                    per_account[acct_id] = per_account.get(acct_id, 0) + 1
                elif status == "ambiguous":
                    ambiguous += 1
                    ambiguous_files.append({"path": rel_posix, "candidates": resolved["candidates"]})
                else:
                    unmapped += 1
                    unmapped_files.append(rel_posix)
                    if skip_unmapped:
                        skipped += 1
                        continue

                if store is not None:
                    data = path.read_bytes()
                    period_start, period_end = parse_period_range(path.name)
                    if period_end is None:
                        p_start, p_end = parse_period_range(rel_posix)
                        period_start = period_start or p_start
                        period_end = p_end
                    family = resolved["artifact_family"] or classify_artifact_family(
                        {"channel": resolved["channel"]}, path.name
                    )
                    _, created = store.ingest_bytes(
                        data,
                        filename=path.name,
                        account_id=resolved["account_id"],
                        owner_scope=resolved["owner_scope"],
                        uploaded_by=uploaded_by,
                        provider=resolved["provider"],
                        channel=resolved["channel"],
                        ledger_id=resolved["ledger_id"],
                        artifact_family=family,
                        period_start=period_start,
                        period_end=period_end,
                        accounting_role=resolved["accounting_role"],
                        legacy_vault_path=rel_posix,
                        provenance={
                            "source_root": str(base),
                            "relative_path": rel_posix,
                            "channel": resolved["channel"],
                            "route_status": status,
                        },
                        ingest_run_id=run_id,
                        allowed_consumers=(
                            None
                            if (status == "matched" or str(resolved.get("owner_scope") or "").strip().lower() != "ledger")
                            else []
                        ),
                        fallback_consumers=list(resolved.get("consumers") or []) if status == "matched" else None,
                        source_allowed_scopes=ledger.allowed_scopes,
                    )
                    if created:
                        imported += 1
                    else:
                        deduplicated += 1
        if store is not None and run_id is not None:
            store.finish_ingest_run(
                run_id,
                status="completed" if not errors else "partial",
                document_count=imported,
                details={"matched": matched, "unmapped": unmapped, "ambiguous": ambiguous, "errors": errors},
            )
    except Exception:
        if store is not None and run_id is not None:
            store.finish_ingest_run(run_id, status="failed", document_count=imported)
        raise

    return {
        "dry_run": dry_run,
        "ledger_id": lid,
        "matched": matched,
        "unmapped": unmapped,
        "ambiguous": ambiguous,
        "imported": imported,
        "deduplicated": deduplicated,
        "skipped": skipped,
        "per_account": per_account,
        "unmapped_files": unmapped_files[:100],
        "ambiguous_files": ambiguous_files[:100],
        "errors": errors,
    }


def import_directory_into_library(
    store: LibraryStore,
    root: Path,
    *,
    vault_prefix: str,
    channel: str = "upload",
    provider: str = "archive",
    account_id: str = "archive",
    owner_scope: str = "private",
    uploaded_by: str = "system",
    ledger_id: str = DEFAULT_LEDGER_ID,
    accounting_role: str = "archive",
    source_allowed_scopes: list[str] | None = None,
) -> dict[str, Any]:
    """Import files from a directory into CAS with path_aliases.

    Skips any path with a dot-prefixed directory or filename component (e.g. `.git/`, `.obsidian/`).
    """
    imported = 0
    deduplicated = 0
    skipped = 0
    base = Path(root)
    if not base.is_dir():
        return {"imported": 0, "deduplicated": 0, "skipped": 0}
    for path in sorted(base.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel_obj = path.relative_to(base)
        if any(part.startswith(".") for part in rel_obj.parts):
            skipped += 1
            continue
        rel = f"{vault_prefix.rstrip('/')}/{rel_obj.as_posix()}"
        data = path.read_bytes()
        family = classify_artifact_family({"channel": channel}, path.name)
        period_start, period_end = parse_period_range(path.name)
        effective_allowed = (
            source_allowed_scopes
            if source_allowed_scopes is not None
            else (["ledger", "private"] if (uploaded_by == "system" or uploaded_by.startswith("collector:")) else None)
        )
        _, created = store.ingest_bytes(
            data,
            filename=path.name,
            account_id=account_id,
            owner_scope=owner_scope,
            uploaded_by=uploaded_by,
            provider=provider,
            channel=channel,
            ledger_id=ledger_id,
            artifact_family=family,
            period_start=period_start,
            period_end=period_end,
            accounting_role=accounting_role,
            legacy_vault_path=rel,
            provenance={"legacy_vault_path": rel, "channel": channel},
            source_allowed_scopes=effective_allowed,
        )
        if created:
            imported += 1
        else:
            deduplicated += 1
    return {"imported": imported, "deduplicated": deduplicated, "skipped": skipped}
