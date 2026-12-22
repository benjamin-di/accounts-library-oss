"""CLI and combined ASGI server entrypoint for accounts-library."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.gzip import GZipMiddleware
from starlette.routing import Mount

from accounts_library.decode_service import (
    PromotionRefusedError,
    build_promotion_evidence,
    decode_documents,
    list_decoder_registry_status,
    promote_decoder,
    stamp_unstamped_documents,
)
from accounts_library.demo import seed_demo_library
from accounts_library.mcp_server import (
    MCPAuthMiddleware,
    build_mcp_server,
    parse_allowed_persons,
    validate_actor_slug,
)
from accounts_library.models import DEFAULT_LEDGER_ID
from accounts_library.pins import PinnedDocumentError
from accounts_library.reading import reader_token as resolve_reader_token
from accounts_library.reading import reader_url as resolve_reader_url
from accounts_library.reading import reread_photos
from accounts_library.storage_check import verify_library
from accounts_library.store import LibraryStore, default_oidc_required_group
from accounts_library.translation import TranslateConfig, TranslationLane, run_translation_loop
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
    run_decode_worker_loop,
    run_feed_sync_loop,
    run_trash_retention_loop,
    run_whx1_worker_loop,
)

DEFAULT_OIDC_REQUIRED_GROUP = "accounts-library"
VALID_AUTH_MODES = frozenset({"oidc", "single-user"})
# The MCP SDK caps Streamable HTTP bodies at 4 MiB, i.e. ~3 MB of base64 file. Allow the
# full 32 MiB upload (4/3 base64 growth, JSON escaping and envelope), matching the gateway ceiling.
MCP_REQUEST_BODY_BYTES = 72 * 1024 * 1024


def _raise_mcp_request_body_limit(mcp_app: Any) -> None:
    """Lift the SDK request-body cap once the MCP lifespan has created its session manager.

    FastMCP does not forward ``max_request_body_size``; set the SDK's own fields so its
    bounded reader, authentication and dispatch stay intact.
    """
    endpoint = next(route.endpoint for route in mcp_app.routes if getattr(route, "path", None) == "/mcp")
    manager = getattr(endpoint, "session_manager", None)
    reader = getattr(manager, "asgi_app", None)
    if manager is None or not hasattr(manager, "max_request_body_size") or not hasattr(reader, "max_body_size"):
        raise RuntimeError("The MCP HTTP transport changed; requalify its request-size configuration.")
    manager.max_request_body_size = MCP_REQUEST_BODY_BYTES
    reader.max_body_size = MCP_REQUEST_BODY_BYTES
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


def _browser_return_path(path: str) -> bool:
    return (
        path == "/coverage"
        or re.fullmatch(r"/d/doc_[0-9a-f]{24}", path) is not None
        or re.fullmatch(r"/join/[A-Za-z0-9_-]{16,128}", path) is not None
    )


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
    return BrowserAuth(cfg, home="/", return_path=_browser_return_path)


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
    reader_url: str | None = None,
    reader_transport: Any = None,
    require_ledger_groups: bool | None = None,
    laptop_bridge: Any = None,
    android_bridge: Any = None,
    job_poll_seconds: float = 3.0,
    translate_config: TranslateConfig | None = None,
    translate_transport: Any = None,
    synci_opener: Any = None,
) -> Any:
    resolved_auth_mode = resolve_auth_mode(auth_mode)
    resolved_translate = translate_config if translate_config is not None else TranslateConfig.from_env()
    resolved_dir = Path(data_dir or os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    resolved_extraction_url = (
        extraction_url if extraction_url is not None else os.environ.get("AL_EXTRACTION_URL", "")
    ).strip()
    resolved_reader_url = resolve_reader_url(reader_url)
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
    relay_caps = (
        getattr(relay, "capabilities_cache", None)
        or getattr(relay, "_al_capabilities_cache", None)
        if relay is not None
        else None
    )

    @asynccontextmanager
    async def lifespan(app: Starlette):
        stop_event = asyncio.Event()
        worker_task: asyncio.Task[None] | None = None
        decode_task: asyncio.Task[None] | None = None
        sync_task: asyncio.Task[None] | None = None
        poller_task: asyncio.Task[None] | None = None
        trash_task: asyncio.Task[None] | None = None
        translate_task: asyncio.Task[None] | None = None
        async with AsyncExitStack() as stack:
            # Before the feed loop starts: any collector run still "running" was cut off by a restart.
            try:
                store.close_interrupted_collector_runs()
            except Exception:  # never block startup on this cleanup
                log.warning("could not close interrupted collector runs", exc_info=True)
            if hasattr(mcp_app, "lifespan"):
                await stack.enter_async_context(mcp_app.lifespan(app))
                _raise_mcp_request_body_limit(mcp_app)
            if relay is not None and hasattr(relay, "lifespan"):
                await stack.enter_async_context(relay.lifespan())
            for warmable in (relay_caps, resolved_laptop_bridge, resolved_android_bridge):
                if warmable is not None and hasattr(warmable, "warm_async"):
                    with contextlib.suppress(Exception):
                        warmable.warm_async()
            if resolved_worker_enabled and resolved_extraction_url:
                worker_task = asyncio.create_task(
                    run_whx1_worker_loop(
                        store,
                        resolved_extraction_url,
                        stop_event=stop_event,
                        poll_seconds=worker_poll_seconds,
                        transport=worker_transport,
                        reader_endpoint=resolved_reader_url,
                        reader_transport=reader_transport,
                    )
                )
            from accounts_library.secrets import secrets_key_configured

            if configured_sources or resolved_worker_enabled or secrets_key_configured():
                sync_task = asyncio.create_task(
                    run_feed_sync_loop(
                        store,
                        configured_sources,
                        stop_event=stop_event,
                        poll_seconds=sync_poll_seconds,
                    )
                )
            if resolved_worker_enabled:
                decode_task = asyncio.create_task(
                    run_decode_worker_loop(
                        store,
                        stop_event=stop_event,
                        poll_seconds=worker_poll_seconds,
                    )
                )
            trash_task = asyncio.create_task(run_trash_retention_loop(store, stop_event=stop_event))
            if resolved_translate.enabled:
                translate_task = asyncio.create_task(
                    run_translation_loop(
                        store,
                        resolved_translate,
                        stop_event=stop_event,
                        transport=translate_transport,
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
                for task in (worker_task, decode_task, sync_task, poller_task, trash_task, translate_task):
                    if task is not None:
                        task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await task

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
        reader_url=resolved_reader_url,
        reader_transport=reader_transport,
        synci_opener=synci_opener,
    )
    if relay is not None:
        routes.append(Mount("/connect", app=relay.app()))
    routes.append(Mount("/", app=mcp_app))
    app: Any = Starlette(routes=routes, lifespan=lifespan)

    class _SelectiveGZipMiddleware:
        """Compress JSON/HTML/JS/CSS responses while bypassing binary raw/download and proxy paths."""

        def __init__(self, inner: Any, *, minimum_size: int = 500) -> None:
            self._inner = inner
            self._gzip = GZipMiddleware(inner, minimum_size=minimum_size)

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope.get("type") != "http":
                await self._inner(scope, receive, send)
                return
            path = str(scope.get("path") or "")
            if (
                path.endswith("/raw")
                or path.endswith("/clean")
                or path.endswith("/download")
                or path.startswith("/connect")
            ):
                await self._inner(scope, receive, send)
                return
            await self._gzip(scope, receive, send)

    app = _SelectiveGZipMiddleware(app, minimum_size=500)
    app = MCPAuthMiddleware(app, mcp_tokens, allowed_persons=resolved_allowed, path_prefix="/mcp", store=store)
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


def _cmd_subaccounts(args: argparse.Namespace) -> int:
    from accounts_library.subaccounts import mask_subaccount_refs

    if args.to and not args.assign:
        print(json.dumps({"error": "--to requires --assign"}))
        return 2
    if args.assign and not args.to:
        print(json.dumps({"error": "--assign requires --to with one or more subaccount ids"}))
        return 2

    store = LibraryStore(args.data_dir)
    account_id, ledger_id = args.account_id, args.ledger_id
    if args.suggest:
        from accounts_library.decode_service import account_promoted_extractions
        from accounts_library.subaccounts import suggest_subaccounts

        current = store.list_account_subaccounts(ledger_id=ledger_id, account_ids=[account_id]).get(account_id, [])
        result = suggest_subaccounts(current, account_promoted_extractions(store, account_id, ledger_id=ledger_id))
        if args.out:
            # The full declaration (declared + proposed, unmasked) for review and `--set`; private to the operator.
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.fchmod(fd, 0o600)  # an existing file keeps its mode under O_CREAT: tighten it first
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(json.dumps({"subaccounts": result["subaccounts"]}, indent=2) + "\n")
        printed = {"account_id": account_id, "placed": result["placed"], "ambiguous": len(result["ambiguous"]),
                   "proposals": [mask_subaccount_refs(s, peers=result["subaccounts"]) | {"statements": s["statements"]} for s in result["proposals"]]}
        print(json.dumps(printed, indent=2))
        return 0
    try:
        if args.set:
            text = sys.stdin.read() if args.set == "-" else Path(args.set).read_text(encoding="utf-8")
            payload = json.loads(text)
            items = payload["subaccounts"] if isinstance(payload, dict) and "subaccounts" in payload else payload
            store.set_account_subaccounts(account_id, items, ledger_id=ledger_id)
        elif args.clear:
            store.set_account_subaccounts(account_id, [], ledger_id=ledger_id)
        elif args.assign:
            store.assign_document_subaccounts(account_id, args.assign, args.to, ledger_id=ledger_id)
        elif args.unassign:
            store.assign_document_subaccounts(account_id, args.unassign, [], ledger_id=ledger_id)
    except (KeyError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2

    subs = store.list_account_subaccounts(ledger_id=ledger_id, account_ids=[account_id]).get(account_id, [])
    print(
        json.dumps(
            {
                "account_id": account_id,
                "subaccounts": [mask_subaccount_refs(s, peers=subs) for s in subs],
            },
            indent=2,
        )
    )
    return 0


def _cmd_requirements(args: argparse.Namespace) -> int:
    from accounts_library.freshness import build_ledger_coverage
    from accounts_library.store import LEDGER_ONLY_VIEWER

    store = LibraryStore(args.data_dir)
    viewer = args.person or LEDGER_ONLY_VIEWER
    account_id, ledger_id = args.account_id, args.ledger_id
    try:
        if args.suggest:
            print(json.dumps(store.suggest_account_requirements(viewer, account_id, ledger_id=ledger_id), indent=2))
            return 0
        if args.accept:
            proposal = store.suggest_account_requirements(viewer, account_id, ledger_id=ledger_id)
            if proposal["recommendation"] != "track_separately":
                print(json.dumps({"account_id": account_id, "applied": False, "recommendation": proposal["recommendation"]}, indent=2))
                return 1
            store.apply_requirement_plan(account_id, proposal, ledger_id=ledger_id)
        elif args.set:
            text = sys.stdin.read() if args.set == "-" else Path(args.set).read_text(encoding="utf-8")
            store.apply_requirement_plan(account_id, json.loads(text), ledger_id=ledger_id)
        elif args.assign:
            if len(args.assign) < 2:
                print(json.dumps({"error": "--assign needs a requirement id and at least one document id"}))
                return 2
            store.assign_documents_to_requirement(account_id, args.assign[0], args.assign[1:], ledger_id=ledger_id)
        elif args.unassign:
            store.assign_documents_to_requirement(account_id, None, args.unassign, ledger_id=ledger_id)
        elif args.clear:
            store.set_account_requirements(account_id, [], ledger_id=ledger_id)
    except (KeyError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2

    reqs = store.list_account_requirements(ledger_id=ledger_id, person=viewer).get(account_id, [])
    coverage = build_ledger_coverage(store, viewer, ledger_id=ledger_id)
    row = next((r for r in coverage["rows"] if r["account_id"] == account_id), None) or {}
    status_by_id = {r["requirement_id"]: r for r in row.get("requirements") or ()}
    print(
        json.dumps(
            {
                "account_id": account_id,
                "coverage_status": row.get("coverage_status"),
                "next_due_on": row.get("next_due_on"),
                "requirements": [
                    req
                    | {
                        k: status_by_id.get(req["id"], {}).get(k)
                        for k in ("coverage_status", "evidence_through", "evidence_kind", "latest_statement_end", "next_due_on", "document_count")
                    }
                    for req in reqs
                ],
                "ambiguous_documents": row.get("ambiguous_documents", 0),
                "unassigned_documents": row.get("unassigned_documents", 0),
                "unassigned_latest_period_end": row.get("unassigned_latest_period_end"),
            },
            indent=2,
        )
    )
    return 0


def _cmd_translate(args: argparse.Namespace) -> int:
    """Run the translation lane in the foreground (``serve`` runs the same lane when AL_TRANSLATE=1)."""
    import time

    from accounts_library.translation import lane_status

    store = LibraryStore(args.data_dir)
    config = TranslateConfig.from_env()
    if args.status:
        print(json.dumps(lane_status(store, config), indent=2))
        return 0
    if args.dry_run:
        report = TranslationLane(store, config).dry_run(args.document_id)
        if args.retry_failed:
            with store._read_conn() as conn:
                report["failed_sections"] = int(
                    conn.execute("SELECT COUNT(*) FROM section_translations WHERE status = 'failed'").fetchone()[0]
                )
        print(json.dumps(report, indent=2))
        return 0
    if not config.enabled:
        # Same switch as the background lane: nothing is sent unless both are set.
        print(
            "Translation is off: set AL_TRANSLATE=1 and AL_MODEL_BASE_URL to send (--dry-run counts without sending).",
            file=sys.stderr,
        )
        return 2
    lane = TranslationLane(store, config)
    try:
        if args.retry_failed:
            print(json.dumps({"reset_failed_sections": lane.retry_failed(args.document_id)}))
        totals: dict[str, int] = {}
        while True:
            result = lane.run(document_id=args.document_id)
            for key, val in result.counts.items():
                totals[key] = totals.get(key, 0) + val
            print(json.dumps({"state": result.state, "wait_seconds": round(result.wait_seconds), **result.counts}))
            if result.state == "busy":
                print(
                    "another translation lane (the server's background lane or another run) is sending; "
                    f"try again in {round(result.wait_seconds)}s",
                    file=sys.stderr,
                )
                return 3
            if result.state == "idle" or args.once:
                break
            time.sleep(max(1.0, result.wait_seconds))
        print(json.dumps({"totals": totals}))
    finally:
        lane.close()
    return 0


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

    p_reread = sub.add_parser(
        "reread-photos",
        help="Read stored photos, screenshots and photo-only PDFs through the document reader (AL_READER_URL)",
    )
    p_reread.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_reread.add_argument("--reader-url", default=None, help="Document reader endpoint (default: AL_READER_URL)")
    p_reread.add_argument("--document-id", action="append", default=[], help="Only this document (repeatable)")
    p_reread.add_argument("--force", action="store_true", help="Read documents the model already read again")
    p_reread.add_argument("--dry-run", action="store_true", help="Count the documents that would be offered; read none")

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
    p_del.add_argument(
        "--force-pinned",
        metavar="REASON",
        default=None,
        help="Override active consumer pins with a recorded audit reason",
    )

    p_gc = sub.add_parser("gc", help="Remove stored files nothing refers to any more (dry-run by default)")
    p_gc.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_gc.add_argument("--apply", action="store_true", help="Delete the files (default: only count them)")

    p_verify = sub.add_parser("verify", help="Check a library or restored backup without writing to it")
    p_verify.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_verify.add_argument("--check-hashes", action="store_true", help="Also read every file and compare its SHA-256")
    p_verify.add_argument(
        "--immutable", action="store_true", help="Open a snapshot on read-only storage (nothing else may have it open)"
    )

    p_pins = sub.add_parser("pins", help="List active consumer document pins")
    p_pins.add_argument("--consumer", default=None, help="Filter by consumer name")
    p_pins.add_argument("--ref", default=None, help="Filter by pin reference")
    p_pins.add_argument("--ledger-id", default=None, help="Filter by ledger_id")
    p_pins.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_legs = sub.add_parser(
        "legs",
        help="Show or set an account's currency legs (CURRENCY[:ACCOUNT_NUMBER[:LABEL]]); --clear removes them",
    )
    p_legs.add_argument("account_id")
    p_legs.add_argument("legs", nargs="*", help="e.g. EUR:100000001111 USD:100000002222")
    p_legs.add_argument("--clear", action="store_true", help="Remove all legs from the account")
    p_legs.add_argument("--ledger-id", default="financial")
    p_legs.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_subs = sub.add_parser(
        "subaccounts",
        help="Show, set, clear, or assign an account's sub-accounts",
    )
    p_subs.add_argument("account_id")
    subs_mode = p_subs.add_mutually_exclusive_group()
    subs_mode.add_argument("--set", metavar="FILE", help="Replace sub-accounts from JSON file ('-' reads stdin)")
    subs_mode.add_argument("--clear", action="store_true", help="Remove all sub-accounts and assignments from the account")
    subs_mode.add_argument("--assign", nargs="+", metavar="DOC_ID", help="Assign documents to sub-accounts (requires --to)")
    subs_mode.add_argument("--unassign", nargs="+", metavar="DOC_ID", help="Remove explicit sub-account assignments")
    subs_mode.add_argument("--suggest", action="store_true",
                           help="Propose sub-accounts from the accounts the promoted extractions state (changes nothing)")
    p_subs.add_argument("--to", nargs="+", metavar="SUB_ID", help="Target sub-account IDs for --assign")
    p_subs.add_argument("--out", metavar="FILE", help="With --suggest: write declared + proposed sub-accounts (for --set)")
    p_subs.add_argument("--ledger-id", default="financial")
    p_subs.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_bp = sub.add_parser(
        "backfill-placement",
        help="Deterministically enrich provenance_json for unassigned docs on multi-subaccount accounts (dry-run by default)",
    )
    p_bp.add_argument("--account", dest="account_id", default=None, help="Optional account_id filter")
    bp_mode = p_bp.add_mutually_exclusive_group()
    bp_mode.add_argument("--dry-run", action="store_true", help="Report planned updates without modifying SQLite (default)")
    bp_mode.add_argument("--apply", action="store_true", help="Commit provenance updates in one transaction")
    p_bp.add_argument("--ledger-id", default=DEFAULT_LEDGER_ID)
    p_bp.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_reqs = sub.add_parser(
        "requirements",
        help="Show, suggest or set the statements an account must have (no flag: show them with their coverage)",
    )
    p_reqs.add_argument("account_id")
    reqs_mode = p_reqs.add_mutually_exclusive_group()
    reqs_mode.add_argument("--suggest", action="store_true", help="Propose requirements from the statements on file (changes nothing)")
    reqs_mode.add_argument("--accept", action="store_true", help="Apply the current suggestion as proposed")
    reqs_mode.add_argument("--set", metavar="FILE", help="Apply a plan (a suggestion or an edited copy); '-' reads stdin")
    reqs_mode.add_argument("--assign", nargs="+", metavar=("REQUIREMENT", "DOCUMENT_ID"), help="Assign documents to a requirement by example")
    reqs_mode.add_argument("--unassign", nargs="+", metavar="DOCUMENT_ID", help="Remove explicit assignments")
    reqs_mode.add_argument("--clear", action="store_true", help="Remove all requirements and assignments from the account")
    p_reqs.add_argument("--ledger-id", default="financial")
    p_reqs.add_argument("--person", default=None, help="View as this person (default: ledger-scope documents only)")
    p_reqs.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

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

    p_reindex = sub.add_parser(
        "reindex",
        help="Re-extract sections, FTS5 chunks, and Synci provenance from immutable CAS blobs",
    )
    p_reindex.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_reindex.add_argument("--family", dest="artifact_family", default=None, help="Filter by artifact_family (e.g. synci_capture)")
    p_reindex.add_argument("--account-id", default=None, help="Optional account_id filter")
    p_reindex.add_argument("--document-id", action="append", default=[], help="Optional document_id filter (repeatable)")
    p_reindex.add_argument("--dry-run", action="store_true", help="Report matched documents without modifying SQLite")
    p_reindex.add_argument(
        "--fts-only",
        action="store_true",
        help="Rebuild fts_chunks from stored sections without re-extracting CAS blobs",
    )
    p_reindex.add_argument(
        "--truncated",
        action="store_true",
        help="Extract again only the documents whose text was cut at a size limit (PDFs go back to the queue)",
    )

    p_translate = sub.add_parser(
        "translate",
        help="Translate foreign-language sections to English in the foreground (machine translation lane)",
    )
    p_translate.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))
    p_translate.add_argument("--document-id", default=None, help="Only this document's sections")
    p_translate.add_argument("--retry-failed", action="store_true", help="Reset failed sections to pending first")
    p_translate.add_argument(
        "--once",
        action="store_true",
        help="Stop at the first pause, backoff or budget stop instead of waiting it out",
    )
    p_translate.add_argument(
        "--dry-run",
        action="store_true",
        help="Count foreign sections and the unique uncached units/characters that would be sent (no network)",
    )
    p_translate.add_argument(
        "--status",
        action="store_true",
        help="Print lane figures: section counts, units cached, characters sent today and the daily budget",
    )

    p_demo = sub.add_parser(
        "demo",
        help="Seed a synthetic multi-domain demo library for quickstart exploration",
    )
    p_demo.add_argument("--data-dir", default="./demo-data", help="Directory to seed (default: ./demo-data)")
    p_demo.add_argument("--user", default="alice", help="Actor slug for seeded uploads (default: alice)")

    p_decode = sub.add_parser(
        "decode",
        help="Run a registered decoder over one document or all matching documents (idempotent)",
    )
    p_decode.add_argument("--decoder", required=True, help="Registered decoder name")
    p_decode.add_argument("--version", type=int, default=None, help="Decoder version (default: latest registered)")
    decode_target = p_decode.add_mutually_exclusive_group(required=True)
    decode_target.add_argument("--document", dest="document_id", help="Decode one document_id")
    decode_target.add_argument("--all", dest="decode_all", action="store_true", help="Decode all matching documents")
    p_decode.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_decoders = sub.add_parser(
        "decoders",
        help="Inspect decoder registry status, build promotion evidence, and promote decoder versions",
    )
    decoders_sub = p_decoders.add_subparsers(dest="decoders_cmd", required=True)

    p_dec_list = decoders_sub.add_parser("list", help="Print per-catalog-id decode registry statuses")
    p_dec_list.add_argument("--ledger-id", default=None, help="Optional ledger filter")
    p_dec_list.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_dec_ev = decoders_sub.add_parser(
        "evidence",
        help="Run decoder over all stored documents of its catalog ids and store evidence JSON in CAS",
    )
    p_dec_ev.add_argument("name", help="Registered decoder name")
    p_dec_ev.add_argument("version", type=int, help="Decoder version")
    p_dec_ev.add_argument("--ledger-id", default="financial", help="Ledger ID for subaccount continuity resolution")
    p_dec_ev.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_dec_prom = decoders_sub.add_parser(
        "promote",
        help="Promote a decoder version after verifying recorded promotion evidence",
    )
    p_dec_prom.add_argument("name", help="Registered decoder name")
    p_dec_prom.add_argument("version", type=int, help="Decoder version")
    p_dec_prom.add_argument("--evidence", required=True, help="Evidence JSON SHA-256 in CAS")
    p_dec_prom.add_argument("--accept-diff", action="store_true", help="Accept non-empty diffs vs currently promoted version")
    p_dec_prom.add_argument(
        "--accept-findings",
        action="store_true",
        help="Accept failed decodes, reconcile failures, or continuity breaks recorded in evidence",
    )
    p_dec_prom.add_argument("--by", dest="promoted_by", default="cli", help="Actor recorded on the promotion")
    p_dec_prom.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_dec_cmp = decoders_sub.add_parser(
        "compare",
        help="Compare an account's official statement extractions with its export and feed extractions (findings only)",
    )
    p_dec_cmp.add_argument("account_id", help="Account to compare")
    p_dec_cmp.add_argument("--month", default=None, help="Only statements whose period touches YYYY-MM")
    p_dec_cmp.add_argument("--ledger-id", default="financial")
    p_dec_cmp.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_dec_stamp = decoders_sub.add_parser(
        "stamp",
        help="Run content detection on unstamped active documents and persist decode_stamped_catalog_id",
    )
    p_dec_stamp.add_argument("--dry-run", action="store_true", help="Report matches without modifying SQLite")
    p_dec_stamp.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_ledgers = sub.add_parser("ledgers", help="Manage ledger memberships and user active/suspended state")
    ledgers_sub = p_ledgers.add_subparsers(dest="ledgers_cmd", required=True)

    p_led_members = ledgers_sub.add_parser("members", help="List members of a ledger")
    p_led_members.add_argument("ledger_id", help="Ledger ID")
    p_led_members.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_led_grant = ledgers_sub.add_parser("grant", help="Grant a person a role on a ledger")
    p_led_grant.add_argument("ledger_id", help="Ledger ID")
    p_led_grant.add_argument("person_id", help="Person slug")
    p_led_grant.add_argument("--role", choices=("owner", "editor", "viewer"), default="owner")
    p_led_grant.add_argument("--by", dest="granted_by", default="cli")
    p_led_grant.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_led_revoke = ledgers_sub.add_parser("revoke", help="Remove a person from a ledger")
    p_led_revoke.add_argument("ledger_id", help="Ledger ID")
    p_led_revoke.add_argument("person_id", help="Person slug")
    p_led_revoke.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

    p_led_status = ledgers_sub.add_parser("user-status", help="Set a user active or suspended")
    p_led_status.add_argument("person_id", help="Person slug")
    p_led_status.add_argument("status", choices=("active", "suspended"))
    p_led_status.add_argument("--data-dir", default=os.environ.get("ACCOUNTS_LIBRARY_DATA_DIR", "./data"))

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
        uvicorn.run(app, host=args.host, port=args.port, ws_per_message_deflate=False)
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
    if args.cmd == "reread-photos":
        endpoint = resolve_reader_url(args.reader_url)
        if not endpoint and not args.dry_run:
            raise SystemExit("AL_READER_URL (or --reader-url) is required for reread-photos.")
        if not resolve_reader_token() and not args.dry_run:
            raise SystemExit("AL_READER_TOKEN_FILE must name a readable caller token for reread-photos.")
        store = LibraryStore(args.data_dir)
        wanted = {d.strip() for d in args.document_id if d.strip()} or None
        report = asyncio.run(
            reread_photos(store, endpoint, document_ids=wanted, force=args.force, dry_run=args.dry_run)
        )
        print(json.dumps(report, indent=2))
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
            try:
                summary = store.import_catalog_yaml(args.source_path, actor=args.actor)
            except PinnedDocumentError as exc:
                print(json.dumps({"imported": False, "error": "pinned_by_consumer", "pins": exc.pins}, indent=2))
                return 2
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
    if args.cmd == "gc":
        print(json.dumps(LibraryStore(args.data_dir).gc_unreferenced_cas(dry_run=not args.apply), indent=2))
        return 0
    if args.cmd == "verify":
        try:
            report = verify_library(args.data_dir, immutable=args.immutable, check_hashes=args.check_hashes)
        except (OSError, sqlite3.DatabaseError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1
    if args.cmd == "delete-document":
        if args.force_pinned is not None and not args.force_pinned.strip():
            parser.error("--force-pinned requires a non-empty reason")
        store = LibraryStore(args.data_dir)
        try:
            deleted = store.delete_document(
                args.document_id,
                force_reason=args.force_pinned,
                actor="cli",
            )
        except PinnedDocumentError as exc:
            print(
                json.dumps(
                    {
                        "document_id": args.document_id,
                        "deleted": False,
                        "error": "pinned_by_consumer",
                        "pins": exc.pins,
                    },
                    indent=2,
                )
            )
            return 2
        out: dict[str, Any] = {"document_id": args.document_id, "deleted": deleted}
        if args.gc:
            out["gc"] = store.gc_unreferenced_cas()
        print(json.dumps(out, indent=2))
        return 0 if deleted else 1
    if args.cmd == "pins":
        store = LibraryStore(args.data_dir)
        try:
            pins = store.list_all_pins(
                ledger_id=args.ledger_id,
                consumer=args.consumer,
                pin_ref=args.ref,
            )
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}))
            return 2
        print(json.dumps({"pins": pins}, indent=2))
        return 0
    if args.cmd == "legs":
        print(
            json.dumps(
                {
                    "error": "legs_retired",
                    "message": "The 'legs' command is retired; manage sub-accounts via 'accounts-library subaccounts'.",
                },
                indent=2,
            )
        )
        return 2
    if args.cmd == "subaccounts":
        return _cmd_subaccounts(args)
    if args.cmd == "backfill-placement":
        store = LibraryStore(args.data_dir)
        report = store.backfill_placement(
            account_id=args.account_id,
            ledger_id=args.ledger_id,
            dry_run=not args.apply,
        )
        print(json.dumps(report, indent=2))
        return 0
    if args.cmd == "requirements":
        return _cmd_requirements(args)
    if args.cmd == "supersede-documents":
        store = LibraryStore(args.data_dir)
        try:
            summary = store.supersede_documents(
                args.superseded_by,
                args.document_ids,
                dry_run=not args.apply,
            )
        except PinnedDocumentError as exc:
            print(json.dumps({"superseded": False, "error": "pinned_by_consumer", "pins": exc.pins}, indent=2))
            return 2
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
    if args.cmd == "reindex":
        store = LibraryStore(args.data_dir)
        if args.truncated:
            print(json.dumps(store.reread_truncated_documents(dry_run=args.dry_run), indent=2))
            return 0
        summary = store.reindex_documents(
            artifact_family=args.artifact_family,
            account_id=args.account_id,
            document_ids=args.document_id or None,
            dry_run=args.dry_run,
            fts_only=args.fts_only,
        )
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "translate":
        return _cmd_translate(args)
    if args.cmd == "demo":
        actor = validate_actor_slug(args.user)
        summary = seed_demo_library(args.data_dir, actor=actor)
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "decode":
        store = LibraryStore(args.data_dir)
        try:
            summary = decode_documents(
                store,
                args.decoder,
                version=args.version,
                document_id=args.document_id,
                decode_all=args.decode_all,
            )
        except (KeyError, FileNotFoundError, ValueError) as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "decoders":
        store = LibraryStore(args.data_dir)
        if args.decoders_cmd == "compare":
            from accounts_library.decode_service import account_promoted_extractions
            from accounts_library.official_vs_export import compare

            own = account_promoted_extractions(store, args.account_id, ledger_id=args.ledger_id, month=args.month)
            officials = sorted((p for p in own if p.get("source_kind") == "official"),
                               key=lambda p: str((p.get("period") or {}).get("end") or ""))
            others = [p for p in account_promoted_extractions(store, args.account_id, ledger_id=args.ledger_id,
                                                              same_provider=True)
                      if p.get("source_kind") != "official"]
            report = [{"official": p["source_sha256"], "decoder": p["decoder"], "period": p["period"],
                       "findings": compare(p, others)} for p in officials]
            print(json.dumps({"account_id": args.account_id, "statements": report,
                              "findings": sum(len(r["findings"]) for r in report)}, indent=2))
            return 0
        if args.decoders_cmd == "list":
            summary = list_decoder_registry_status(store, ledger_id=args.ledger_id)
            print(json.dumps(summary, indent=2))
            return 0
        if args.decoders_cmd == "evidence":
            try:
                sha, evidence = build_promotion_evidence(
                    store, args.name, args.version, ledger_id=args.ledger_id
                )
            except (KeyError, ValueError) as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 2
            print(json.dumps({"evidence_sha256": sha, "evidence": evidence}, indent=2))
            return 0
        if args.decoders_cmd == "promote":
            try:
                rec = promote_decoder(
                    store,
                    args.name,
                    args.version,
                    evidence_sha=args.evidence,
                    accept_diff=args.accept_diff,
                    accept_findings=args.accept_findings,
                    promoted_by=args.promoted_by,
                )
            except PromotionRefusedError as exc:
                print(json.dumps({"promoted": False, "error": str(exc)}, indent=2))
                return 2
            print(json.dumps({"promoted": True, **rec}, indent=2))
            return 0
        if args.decoders_cmd == "stamp":
            summary = stamp_unstamped_documents(store, dry_run=args.dry_run)
            print(json.dumps(summary, indent=2))
            return 0
    if args.cmd == "ledgers":
        store = LibraryStore(args.data_dir)
        try:
            if args.ledgers_cmd == "members":
                print(json.dumps({"ledger_id": args.ledger_id, "members": store.list_ledger_members(args.ledger_id)}, indent=2))
                return 0
            if args.ledgers_cmd == "grant":
                res = store.set_ledger_member(
                    args.ledger_id, args.person_id, args.role, granted_by=args.granted_by
                )
                print(json.dumps(res, indent=2))
                return 0
            if args.ledgers_cmd == "revoke":
                removed = store.remove_ledger_member(args.ledger_id, args.person_id)
                print(json.dumps({"ledger_id": args.ledger_id, "person_id": args.person_id, "removed": removed}, indent=2))
                return 0
            if args.ledgers_cmd == "user-status":
                updated = store.set_user_status(args.person_id, args.status)
                print(json.dumps({"person_id": args.person_id, "status": args.status, "updated": updated}, indent=2))
                return 0
        except (ValueError, KeyError, PermissionError) as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
