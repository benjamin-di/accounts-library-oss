"""CLI and combined ASGI server entrypoint for accounts-library."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import logging
import os
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.routing import Mount

from accounts_library.demo import seed_demo_library
from accounts_library.mcp_server import (
    MCPAuthMiddleware,
    build_mcp_server,
    parse_allowed_persons,
    validate_actor_slug,
)
from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.store import LibraryStore, default_oidc_required_group
from accounts_library.web_api import build_web_routes

try:
    from accounts_library.web_bridge import (
        DEFAULT_FETCH_PROVIDERS,
        BridgeJobPoller,
        build_fetch_relay,
        try_build_android_bridge_client,
        try_build_laptop_bridge_client,
    )
except ImportError:
    DEFAULT_FETCH_PROVIDERS = frozenset()
    BridgeJobPoller = None  # type: ignore[assignment,misc]
    build_fetch_relay = None  # type: ignore[assignment]
    try_build_android_bridge_client = None  # type: ignore[assignment]
    try_build_laptop_bridge_client = None  # type: ignore[assignment]
from accounts_library.worker import (
    build_configured_sources,
    build_staged_library,
    process_pending_whx1_once,
    run_feed_sync_loop,
    run_whx1_worker_loop,
)

DEFAULT_OIDC_REQUIRED_GROUP = "accounts-library"
VALID_AUTH_MODES = frozenset({"oidc", "single-user"})
log = logging.getLogger("accounts_library.cli")


def resolve_auth_mode(auth_mode: str | None = None) -> str:
    """Resolve and validate authentication mode ('oidc' or 'single-user')."""
    raw = auth_mode if auth_mode is not None else os.environ.get("AL_AUTH_MODE", "")
    mode = (raw or "oidc").strip().lower() or "oidc"
    if mode not in VALID_AUTH_MODES:
        raise ValueError(f"Invalid auth mode {raw!r}: expected one of {sorted(VALID_AUTH_MODES)}.")
    return mode


def resolve_local_user(local_user: str | None = None) -> str:
    """Resolve and validate the local person_id for single-user mode."""
    if local_user is not None:
        return validate_actor_slug(local_user)
    env_val = os.environ.get("AL_LOCAL_USER")
    if env_val is None or not env_val.strip():
        return "local"
    return validate_actor_slug(env_val)


def _is_loopback_host(host: str) -> bool:
    clean = (host or "").strip().lower()
    if clean in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def configure_logging(level: str | None = None) -> int:
    """Configure stdlib logging for `accounts_library` loggers from `AL_LOG_LEVEL` (default INFO)."""
    raw = (level if level is not None else os.environ.get("AL_LOG_LEVEL", "INFO")).strip().upper()
    numeric = getattr(logging, raw, None)
    if not isinstance(numeric, int):
        numeric = logging.INFO
    pkg_logger = logging.getLogger("accounts_library")
    pkg_logger.setLevel(numeric)
    if not pkg_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
        pkg_logger.addHandler(handler)
    pkg_logger.propagate = False
    return numeric


def _build_browser_auth(data_dir: Path, public_url: str) -> Any | None:
    issuer = os.environ.get("AL_OIDC_ISSUER", "").strip()
    client_id = os.environ.get("AL_OIDC_CLIENT_ID", "").strip()
    if not (issuer and client_id and public_url):
        return None
    raw_group = os.environ.get("AL_OIDC_REQUIRED_GROUP")
    required_group = DEFAULT_OIDC_REQUIRED_GROUP if raw_group is None else raw_group.strip()
    if not required_group:
        raise ValueError("AL_OIDC_REQUIRED_GROUP must not be blank when OIDC is enabled.")
    from signin_window.oidc import BrowserAuth, OIDCConfig

    state_dir = Path(os.environ.get("AL_STATE_DIR", str(data_dir / "oidc-state")))
    state_dir.parent.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state_dir, 0o700)
    cfg = OIDCConfig(
        issuer=issuer,
        client_id=client_id,
        public_url=public_url,
        state_dir=state_dir,
        required_group=required_group,
        claim_names=("person_id",),
        client_secret=os.environ.get("AL_OIDC_CLIENT_SECRET", "").strip() or None,
    )
    return BrowserAuth(cfg, home="/")


def _parse_person_labels(raw: str | None = None) -> dict[str, str]:
    text = raw if raw is not None else os.environ.get("AL_PERSON_LABELS", "")
    labels: dict[str, str] = {}
    for entry in text.split(","):
        item = entry.strip()
        if not item or "=" not in item:
            continue
        key, val = item.split("=", 1)
        k = key.strip().lower()
        v = val.strip()
        if k and v:
            labels[k] = v
    return labels


def _parse_fetch_providers() -> frozenset[str] | None:
    raw = os.environ.get("AL_FETCH_PROVIDERS")
    if raw is None:
        return None
    return frozenset(p.strip().lower() for p in raw.split(",") if p.strip())


def create_app(
    data_dir: Path | str | None = None,
    *,
    backend_tokens: str | None = None,
    internal_consumer_tokens: str | None = None,
    ingest_tokens: str | None = None,
    public_url: str | None = None,
    auth_resolver=None,
    browser_auth: Any = None,
    auth_mode: str | None = None,
    local_user: str | None = None,
    fetch_relay: Any = None,
    fetch_providers: frozenset[str] | None = None,
    allowed_persons: frozenset[str] | None = None,
    ledger_id: str = DEFAULT_LEDGER_ID,
    extraction_url: str | None = None,
    worker_enabled: bool | None = None,
    worker_poll_seconds: float = 15.0,
    worker_transport: Any = None,
    require_ledger_groups: bool | None = None,
    laptop_bridge: Any = None,
    android_bridge: Any = None,
    job_poll_seconds: float = 3.0,
) -> Any:
    resolved_auth_mode = resolve_auth_mode(auth_mode)
    resolved_dir = Path(data_dir or os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    resolved_extraction_url = (
        extraction_url if extraction_url is not None else os.environ.get("AL_EXTRACTION_URL", "")
    ).strip()
    cat_env = os.environ.get("AL_CATALOG_PATH", "").strip()
    cat_path = Path(cat_env) if cat_env else (resolved_dir / "accounts-index.yaml")
    store = LibraryStore(
        resolved_dir,
        external_extractor_configured=bool(resolved_extraction_url),
    )
    store.seed_catalog_once(cat_path)
    mcp_tokens = backend_tokens if backend_tokens is not None else os.environ.get("AL_MCP_BEARER_TOKEN", "")
    # Never fall back to AL_MCP_BEARER_TOKEN: keep internal consumer and ingest credentials strictly separate.
    internal_tokens = (
        internal_consumer_tokens
        if internal_consumer_tokens is not None
        else os.environ.get("AL_INTERNAL_CONSUMER_TOKEN", "")
    )
    resolved_ingest_tokens = (
        ingest_tokens
        if ingest_tokens is not None
        else os.environ.get("AL_INGEST_TOKENS", os.environ.get("AL_INGEST_TOKEN", ""))
    )
    pub_url = public_url if public_url is not None else os.environ.get("AL_PUBLIC_URL", "")
    resolved_allowed = (
        allowed_persons
        if allowed_persons is not None
        else parse_allowed_persons(os.environ.get("AL_ALLOWED_PERSONS"))
    )
    resolved_fetch_providers = fetch_providers if fetch_providers is not None else _parse_fetch_providers()
    resolved_browser_auth = browser_auth if browser_auth is not None else _build_browser_auth(resolved_dir, pub_url)
    single_user_active = resolved_auth_mode == "single-user" and resolved_browser_auth is None
    resolved_auth_resolver = auth_resolver
    if single_user_active and resolved_auth_resolver is None:
        resolved_local_user = resolve_local_user(local_user)
        default_group = default_oidc_required_group()

        def _single_user_auth_resolver(_request: Any) -> dict[str, Any]:
            return {
                "person_id": resolved_local_user,
                "name": resolved_local_user.title(),
                "groups": [default_group],
            }

        resolved_auth_resolver = _single_user_auth_resolver
    if require_ledger_groups is not None:
        resolved_require_groups = require_ledger_groups
    else:
        env_req_groups = os.environ.get("AL_REQUIRE_LEDGER_GROUPS")
        if env_req_groups is not None and env_req_groups.strip():
            resolved_require_groups = env_req_groups.strip() != "0"
        else:
            resolved_require_groups = not single_user_active
    resolved_worker_enabled = (
        worker_enabled
        if worker_enabled is not None
        else os.environ.get("AL_WORKER_ENABLED", "").strip() == "1"
    )
    relay = (
        fetch_relay
        if fetch_relay is not None
        else (
            build_fetch_relay(
                store,
                browser_auth=resolved_browser_auth,
                auth_resolver=resolved_auth_resolver,
                allowed_persons=resolved_allowed,
                require_ledger_groups=resolved_require_groups,
                public_url=pub_url,
            )
            if build_fetch_relay is not None
            else None
        )
    )
    mcp = build_mcp_server(
        store,
        backend_tokens=mcp_tokens,
        public_base_url=pub_url,
        allowed_persons=resolved_allowed,
        ledger_id=ledger_id,
        require_ledger_groups=resolved_require_groups,
    )
    # Stateless JSON HTTP directly at /mcp (no 307 redirect, no unbound session state).
    mcp_app = mcp.http_app(path="/mcp", stateless_http=True, json_response=True)

    configured_sources = build_configured_sources(data_dir=resolved_dir)
    try:
        sync_poll_seconds = float(os.environ.get("AL_SYNC_INTERVAL_SECONDS", "900"))
    except ValueError:
        sync_poll_seconds = 900.0
    job_poller = BridgeJobPoller() if BridgeJobPoller is not None else None

    @asynccontextmanager
    async def lifespan(app: Starlette):
        stop_event = asyncio.Event()
        worker_task: asyncio.Task[None] | None = None
        sync_task: asyncio.Task[None] | None = None
        poller_task: asyncio.Task[None] | None = None
        async with AsyncExitStack() as stack:
            if hasattr(mcp_app, "lifespan"):
                await stack.enter_async_context(mcp_app.lifespan(app))
            if relay is not None and hasattr(relay, "lifespan"):
                await stack.enter_async_context(relay.lifespan())
            if resolved_worker_enabled and resolved_extraction_url:
                worker_task = asyncio.create_task(
                    run_whx1_worker_loop(
                        store,
                        resolved_extraction_url,
                        stop_event=stop_event,
                        poll_seconds=worker_poll_seconds,
                        transport=worker_transport,
                    )
                )
            if configured_sources:
                sync_task = asyncio.create_task(
                    run_feed_sync_loop(
                        store,
                        configured_sources,
                        stop_event=stop_event,
                        poll_seconds=sync_poll_seconds,
                    )
                )
            if job_poller is not None:
                poller_task = asyncio.create_task(
                    job_poller.run_loop(stop_event, poll_seconds=job_poll_seconds)
                )
            try:
                yield
            finally:
                stop_event.set()
                if job_poller is not None:
                    job_poller.notify()
                for task in (worker_task, sync_task, poller_task):
                    if task is not None:
                        task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await task

    resolved_laptop_bridge = (
        laptop_bridge
        if laptop_bridge is not None
        else (try_build_laptop_bridge_client() if try_build_laptop_bridge_client is not None else None)
    )
    resolved_android_bridge = (
        android_bridge
        if android_bridge is not None
        else (try_build_android_bridge_client() if try_build_android_bridge_client is not None else None)
    )
    routes = build_web_routes(
        store,
        auth_resolver=resolved_auth_resolver,
        browser_auth=resolved_browser_auth,
        internal_consumer_tokens=internal_tokens,
        ingest_tokens=resolved_ingest_tokens,
        fetch_relay=relay,
        fetch_providers=resolved_fetch_providers,
        allowed_persons=resolved_allowed,
        public_url=pub_url,
        require_ledger_groups=resolved_require_groups,
        configured_sources=configured_sources,
        person_labels=_parse_person_labels(),
        laptop_bridge=resolved_laptop_bridge,
        android_bridge=resolved_android_bridge,
        job_poller=job_poller,
    )
    if relay is not None:
        routes.append(Mount("/connect", app=relay.app()))
    routes.append(Mount("/", app=mcp_app))
    app: Any = Starlette(routes=routes, lifespan=lifespan)
    app = MCPAuthMiddleware(app, mcp_tokens, allowed_persons=resolved_allowed, path_prefix="/mcp")
    if resolved_browser_auth is not None:
        app = resolved_browser_auth.middleware(app)
    return app


def _parse_source_arg(raw: str) -> tuple[str, Path, str]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError(f"Expected CHANNEL=DIR[@VAULT_PREFIX] for --source, got {raw!r}")
    ch, rest = raw.split("=", 1)
    ch = ch.strip()
    if "@" in rest:
        path_str, vault_prefix = rest.rsplit("@", 1)
    else:
        path_str, vault_prefix = rest, ""
    path_str = path_str.strip()
    vault_prefix = vault_prefix.strip().strip("/")
    if not ch or not path_str:
        raise argparse.ArgumentTypeError(f"Invalid --source value: {raw!r}")
    return ch, Path(path_str), vault_prefix


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="accounts-library")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the HTTP WebUI + MCP server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_serve.add_argument(
        "--auth-mode",
        choices=["oidc", "single-user"],
        default=None,
        help="Authentication mode (default: AL_AUTH_MODE env or 'oidc')",
    )
    p_serve.add_argument(
        "--local-user",
        default=None,
        help="Local person_id when auth-mode is single-user (default: AL_LOCAL_USER env or 'local')",
    )

    p_mcp = sub.add_parser("mcp", help="Run the read-only MCP server over stdio")
    p_mcp.add_argument("--stdio", action="store_true", required=True, help="Serve MCP over stdio transport")
    p_mcp.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_mcp.add_argument(
        "--user",
        default=None,
        help="Actor person_id for stdio scoping (default: AL_LOCAL_USER env or 'local')",
    )
    p_mcp.add_argument("--ledger", default=DEFAULT_LEDGER_ID, help="Default ledger_id (default: financial)")
    p_mcp.add_argument(
        "--groups",
        default=None,
        help="Optional comma-separated group names for multi-ledger access in stdio mode",
    )

    p_worker = sub.add_parser("worker", help="Process pending WHX1 extraction jobs")
    p_worker.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_worker.add_argument("--extractor-url", default=os.environ.get("AL_EXTRACTION_URL", ""))
    p_worker.add_argument("--batch-size", type=int, default=10)

    p_staged = sub.add_parser("build-staged", help="Build a fresh staged v2 DB from a catalog and source roots")
    p_staged.add_argument("--catalog", type=Path, required=True)
    p_staged.add_argument("--output-dir", type=Path, default=None)
    p_staged.add_argument("--source", type=_parse_source_arg, action="append", default=[], required=True)
    p_staged.add_argument("--ledger", default=DEFAULT_LEDGER_ID)
    p_staged.add_argument("--uploaded-by", default="system")
    p_staged.add_argument("--dry-run", action="store_true")
    p_staged.add_argument("--force", action="store_true")
    p_staged.add_argument("--skip-unmapped", action="store_true")

    p_cat = sub.add_parser("catalog", help="Import or export the live SQLite accounts catalog")
    cat_sub = p_cat.add_subparsers(dest="catalog_cmd", required=True)
    p_cat_imp = cat_sub.add_parser("import", help="Import accounts and routing rules from a YAML catalog")
    p_cat_imp.add_argument("source_path", type=Path)
    p_cat_imp.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_cat_imp.add_argument("--actor", default="system")
    p_cat_exp = cat_sub.add_parser("export", help="Export the live SQLite catalog to a YAML file")
    p_cat_exp.add_argument("--output", type=Path, default=None)
    p_cat_exp.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_req = sub.add_parser("requeue-failed", help="Requeue exhausted/failed WHX1 extraction jobs")
    p_req.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_req.add_argument("--document-id", action="append", default=[], help="Optional document_id filter (repeatable)")

    p_rep = sub.add_parser("repair-periods", help="Apply an explicit JSON mapping of period/filename repairs (dry-run by default)")
    p_rep.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_rep.add_argument("--map", dest="map_path", type=Path, required=True, help="JSON file mapping document_id or list of {document_id, period_start, period_end, period_label, filename?, title?}")
    p_rep.add_argument("--apply", action="store_true", help="Commit changes (omit for dry-run diff)")
    p_rep.add_argument("--reason", default="period_repair", help="Audit reason recorded in provenance_json")

    p_del = sub.add_parser("delete-document", help="Delete a document and its bindings/aliases (CLI admin only)")
    p_del.add_argument("document_id", help="Document ID to delete")
    p_del.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_del.add_argument("--gc", action="store_true", help="Also garbage-collect unreferenced CAS blobs")

    p_sup = sub.add_parser(
        "supersede-documents",
        help="Mark target documents' active bindings as superseded by another document in the same account (dry-run by default)",
    )
    p_sup.add_argument("--superseded-by", required=True, help="Document ID that supersedes the target documents")
    p_sup.add_argument("document_ids", nargs="+", help="One or more target document IDs to supersede")
    p_sup.add_argument("--apply", action="store_true", help="Commit changes (omit for dry-run)")
    p_sup.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_reclass = sub.add_parser(
        "reclassify-unmapped",
        help="Re-run live catalog routing against unmapped/quarantined documents (dry-run by default)",
    )
    p_reclass.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_reclass.add_argument("--ledger", default=DEFAULT_LEDGER_ID)
    p_reclass.add_argument("--provider", default=None)
    p_reclass.add_argument("--apply", action="store_true", help="Commit reclassifications (omit for dry-run)")

    p_maint = sub.add_parser(
        "maintain",
        help="Run idempotent maintenance backfill (dedup, family/role/period/sync-state repair)",
    )
    p_maint.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_demo = sub.add_parser(
        "demo",
        help="Seed a synthetic multi-domain demo library for quickstart exploration",
    )
    p_demo.add_argument("--data-dir", default="./demo-data", help="Directory to seed (default: ./demo-data)")
    p_demo.add_argument("--user", default="alice", help="Actor slug for seeded uploads (default: alice)")

    args = parser.parse_args(argv)
    if args.cmd == "serve":
        configure_logging()
        effective_auth_mode = resolve_auth_mode(args.auth_mode)
        if effective_auth_mode == "single-user" and not _is_loopback_host(args.host):
            log.warning(
                "AL_AUTH_MODE=single-user is bound to non-loopback address %s:%d without OIDC authentication; "
                "ensure access is restricted (e.g. Docker -p 127.0.0.1:%d:%d or a trusted reverse proxy).",
                args.host,
                args.port,
                args.port,
                args.port,
            )
        app = create_app(
            args.data_dir,
            auth_mode=args.auth_mode,
            local_user=args.local_user,
        )
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    if args.cmd == "mcp":
        actor = resolve_local_user(args.user)
        stdio_groups = (
            tuple(g.strip() for g in args.groups.split(",") if g.strip())
            if args.groups is not None
            else None
        )
        store = LibraryStore(args.data_dir)
        mcp = build_mcp_server(
            store,
            ledger_id=args.ledger,
            require_ledger_groups=False,
            stdio_actor=actor,
            stdio_groups=stdio_groups,
        )
        mcp.run(transport="stdio", show_banner=False)
        return 0
    if args.cmd == "worker":
        if not args.extractor_url:
            raise SystemExit("AL_EXTRACTION_URL is required for worker.")
        store = LibraryStore(args.data_dir)
        count = asyncio.run(process_pending_whx1_once(store, args.extractor_url, batch_size=args.batch_size))
        print(json.dumps({"processed": count}))
        return 0
    if args.cmd == "build-staged":
        if not args.dry_run and args.output_dir is None:
            raise SystemExit("--output-dir is required unless --dry-run is set.")
        report = build_staged_library(
            args.catalog,
            args.source,
            output_dir=args.output_dir,
            ledger_id=args.ledger,
            uploaded_by=args.uploaded_by,
            dry_run=args.dry_run,
            force=args.force,
            skip_unmapped=args.skip_unmapped,
        )
        print(json.dumps(report, indent=2))
        return 0
    if args.cmd == "catalog":
        store = LibraryStore(args.data_dir)
        if args.catalog_cmd == "import":
            summary = store.import_catalog_yaml(args.source_path, actor=args.actor)
            print(json.dumps(summary, indent=2))
            return 0
        if args.catalog_cmd == "export":
            out_path = store.export_catalog_yaml(args.output)
            print(json.dumps({"exported": str(out_path)}, indent=2))
            return 0
    if args.cmd == "requeue-failed":
        store = LibraryStore(args.data_dir)
        summary = store.requeue_failed_whx1_jobs(args.document_id or None)
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "repair-periods":
        store = LibraryStore(args.data_dir)
        raw_map = json.loads(args.map_path.read_text(encoding="utf-8"))
        if isinstance(raw_map, dict):
            entries = [{"document_id": k, **v} for k, v in raw_map.items()]
        elif isinstance(raw_map, list):
            entries = raw_map
        else:
            raise SystemExit("repair-periods --map must be a JSON object or array")
        results: list[dict[str, Any]] = []
        changed_count = 0
        missing_count = 0
        for item in entries:
            doc_id = str(item["document_id"])
            try:
                res = store.update_document_period_metadata(
                    doc_id,
                    period_start=item.get("period_start"),
                    period_end=item.get("period_end"),
                    period_label=str(item.get("period_label") or ""),
                    filename=item.get("filename"),
                    title=item.get("title"),
                    lock_period=bool(item.get("lock_period", True)),
                    reason=args.reason,
                    dry_run=not args.apply,
                )
                if res.get("changed"):
                    changed_count += 1
                results.append(res)
            except KeyError:
                missing_count += 1
                results.append({"document_id": doc_id, "missing": True})
        print(
            json.dumps(
                {
                    "dry_run": not args.apply,
                    "total": len(entries),
                    "changed": changed_count,
                    "missing": missing_count,
                    "results": [r for r in results if r.get("changed") or r.get("missing")],
                },
                indent=2,
            )
        )
        return 0 if missing_count == 0 else 1
    if args.cmd == "delete-document":
        store = LibraryStore(args.data_dir)
        deleted = store.delete_document(args.document_id)
        out: dict[str, Any] = {"document_id": args.document_id, "deleted": deleted}
        if args.gc:
            out["gc"] = store.gc_unreferenced_cas()
        print(json.dumps(out, indent=2))
        return 0 if deleted else 1
    if args.cmd == "supersede-documents":
        store = LibraryStore(args.data_dir)
        summary = store.supersede_documents(
            args.superseded_by,
            args.document_ids,
            dry_run=not args.apply,
        )
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "reclassify-unmapped":
        store = LibraryStore(args.data_dir)
        summary = store.reclassify_unmapped_documents(
            ledger_id=args.ledger,
            provider=args.provider,
            dry_run=not args.apply,
        )
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "maintain":
        store = LibraryStore(args.data_dir)
        summary = store.maintenance_backfill()
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "demo":
        actor = validate_actor_slug(args.user)
        summary = seed_demo_library(args.data_dir, actor=actor)
        print(json.dumps(summary, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
