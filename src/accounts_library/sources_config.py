"""Read-only declarative `sources.yaml` loader and generic directory drop source."""

from __future__ import annotations

import fnmatch
import hashlib
import importlib
import logging
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from accounts_library.models import (
    ACCOUNT_OWNER_SCOPES,
    DEFAULT_LEDGER_ID,
    VALID_ACCOUNTING_ROLES,
    validate_channel,
)
from accounts_library.policy import classify_artifact_family, parse_period_range
from accounts_library.sources.base import AccountSource, IngestBatch, IngestItem
from accounts_library.sources.portfolio_flex import PortfolioFlexExportSource
from accounts_library.sources.synci import (
    SYNCI_MAX_PAGES,
    LocalDirectorySynciTransport,
    SynciApiTransport,
    SynciSource,
    load_synci_routes_file,
    parse_synci_routes,
    validate_synci_max_pages,
)

log = logging.getLogger("accounts_library.sources_config")


class DirectoryDropSource:
    """Generic read-only folder drop AccountSource for arbitrary local statement directories."""

    MAX_FILE_BYTES = 32 * 1024 * 1024
    allowed_scopes: frozenset[str] = frozenset({"ledger", "private"})

    def __init__(
        self,
        root: Path | str,
        *,
        name: str = "directory",
        account_id: str,
        owner_scope: str = "ledger",
        provider: str = "directory",
        channel: str = "upload",
        ledger_id: str = DEFAULT_LEDGER_ID,
        accounting_role: str = "bind",
        artifact_family: str | None = None,
        vault_prefix: str = "",
        glob_pattern: str = "*",
    ) -> None:
        self.root = Path(root)
        self.name = (name or "directory").strip()
        self.account_id = (account_id or "").strip()
        if not self.account_id:
            raise ValueError("DirectoryDropSource requires a non-empty account_id.")
        scope = (owner_scope or "ledger").strip().lower()
        if scope not in ACCOUNT_OWNER_SCOPES:
            raise ValueError(f"Invalid owner_scope {owner_scope!r}; expected one of {sorted(ACCOUNT_OWNER_SCOPES)}")
        self.owner_scope = scope
        self.provider = (provider or "directory").strip().lower()
        self.channel = validate_channel(channel or "upload")
        self.ledger_id = (ledger_id or DEFAULT_LEDGER_ID).strip().lower()
        role = (accounting_role or "bind").strip().lower()
        if role not in VALID_ACCOUNTING_ROLES:
            raise ValueError(f"Invalid accounting_role {accounting_role!r}")
        self.accounting_role = role
        self.artifact_family = (artifact_family or "").strip() or None
        self.vault_prefix = (vault_prefix or "").strip("/")
        self.glob_pattern = (glob_pattern or "*").strip() or "*"

    def pull(self, checkpoint: dict[str, Any]) -> IngestBatch:
        seen_shas: dict[str, str] = dict(checkpoint.get("seen_shas") or {})
        items: list[IngestItem] = []
        skipped: list[dict[str, Any]] = []

        if not self.root.is_dir() or self.root.is_symlink():
            return IngestBatch(next_checkpoint={"seen_shas": seen_shas})

        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(self.root)
            if any(part.startswith(".") for part in rel.parts):
                continue
            rel_posix = rel.as_posix()
            if self.glob_pattern != "*" and not (
                fnmatch.fnmatch(path.name, self.glob_pattern) or fnmatch.fnmatch(rel_posix, self.glob_pattern)
            ):
                continue
            try:
                if path.stat().st_size > self.MAX_FILE_BYTES:
                    skipped.append({"rel_path": rel_posix, "reason": "file_too_large"})
                    continue
            except OSError:
                continue
            data = path.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            if seen_shas.get(rel_posix) == sha:
                skipped.append({"rel_path": rel_posix, "reason": "unchanged_sha256"})
                continue
            p_start, p_end = parse_period_range(path.name)
            if p_end is None:
                p_start, p_end = parse_period_range(rel_posix)
            family = self.artifact_family or classify_artifact_family({"channel": self.channel}, path.name)
            legacy_path = f"{self.vault_prefix}/{rel_posix}" if self.vault_prefix else rel_posix
            items.append(
                IngestItem(
                    data=data,
                    filename=path.name,
                    account_id=self.account_id,
                    owner_scope=self.owner_scope,
                    provider=self.provider,
                    channel=self.channel,
                    ledger_id=self.ledger_id,
                    artifact_family=family,
                    period_start=p_start,
                    period_end=p_end,
                    period_label=(p_end or "")[:7],
                    accounting_role=self.accounting_role,
                    legacy_vault_path=legacy_path,
                    provenance={"source": self.name, "rel_path": rel_posix},
                    allowed_consumers=None,
                )
            )
            seen_shas[rel_posix] = sha

        return IngestBatch(
            items=tuple(items),
            next_checkpoint={"seen_shas": seen_shas},
            skipped=tuple(skipped),
        )


def resolve_sources_config_path(
    env: Mapping[str, str] | None = None,
    *,
    data_dir: Path | str | None = None,
) -> Path | None:
    """Resolve the read-only `sources.yaml` path from `AL_SOURCES_CONFIG` or `data_dir/sources.yaml`."""
    src_env = os.environ if env is None else env
    explicit = (src_env.get("AL_SOURCES_CONFIG") or "").strip()
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise FileNotFoundError(f"AL_SOURCES_CONFIG does not exist: {p}")
        return p
    if data_dir is not None:
        candidate = Path(data_dir) / "sources.yaml"
        if candidate.is_file():
            return candidate
    return None


def _normalize_source_entries(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, dict):
        raise ValueError("sources.yaml must be a YAML mapping with a top-level 'sources' key.")
    raw_sources = raw.get("sources")
    if raw_sources is None:
        return []
    entries: list[dict[str, Any]] = []
    if isinstance(raw_sources, list):
        for idx, item in enumerate(raw_sources):
            if not isinstance(item, dict):
                raise ValueError(f"sources[{idx}] must be a mapping.")
            entries.append(dict(item))
    elif isinstance(raw_sources, dict):
        for key, item in raw_sources.items():
            if not isinstance(item, dict):
                raise ValueError(f"sources.{key} must be a mapping.")
            entry = dict(item)
            entry.setdefault("name", str(key))
            entries.append(entry)
    else:
        raise ValueError("'sources' in sources.yaml must be a list or mapping.")
    return entries


def _build_synci_source(
    entry: dict[str, Any],
    *,
    name: str,
    ledger_id: str,
    base_dir: Path,
    src_env: Mapping[str, str],
) -> SynciSource:
    routes = parse_synci_routes(entry.get("routes")) if entry.get("routes") else {}
    routes_path = str(entry.get("routes_path") or "").strip()
    if routes_path:
        rp = Path(routes_path)
        if not rp.is_absolute():
            rp = base_dir / rp
        loaded = load_synci_routes_file(rp)
        loaded.update(routes)
        routes = loaded

    transport_kind = str(entry.get("transport") or "").strip().lower()
    raw_dir = str(entry.get("directory") or entry.get("path") or "").strip()

    raw_token_val = entry.get("token")
    tokens: list[str] = []
    if isinstance(raw_token_val, str):
        if raw_token_val.strip():
            tokens.append(raw_token_val.strip())
    elif isinstance(raw_token_val, list):
        for item in raw_token_val:
            tok = str(item or "").strip()
            if tok:
                tokens.append(tok)
    elif raw_token_val is not None:
        raise ValueError(f"Synci source {name!r} 'token' must be a string or list of strings.")

    raw_token_env = entry.get("token_env")
    token_env_names: list[str] = []
    if isinstance(raw_token_env, str):
        if raw_token_env.strip():
            token_env_names.append(raw_token_env.strip())
    elif isinstance(raw_token_env, list):
        for item in raw_token_env:
            env_name = str(item or "").strip()
            if env_name:
                token_env_names.append(env_name)
    elif raw_token_env is not None:
        raise ValueError(f"Synci source {name!r} 'token_env' must be a string or list of strings.")

    missing_envs: list[str] = []
    if not tokens and token_env_names:
        for env_name in token_env_names:
            val = str(src_env.get(env_name) or "").strip()
            if val:
                tokens.append(val)
            else:
                missing_envs.append(env_name)

    if not transport_kind:
        transport_kind = "api" if (tokens or token_env_names) and not raw_dir else "directory"

    raw_shadow = entry.get("shadow", False)
    if not isinstance(raw_shadow, bool):
        raise ValueError(
            f"Synci source {name!r} 'shadow' must be a boolean (true/false), not {type(raw_shadow).__name__}."
        )
    shadow = raw_shadow
    if shadow and name == "synci":
        raise ValueError(
            "Synci shadow source cannot be named 'synci' (reserved for the live/implicit directory source)."
        )
    raw_compare_dir = str(entry.get("compare_dir") or "").strip()
    compare_path: Path | None = None
    if shadow:
        if transport_kind != "api":
            raise ValueError(
                f"Synci source {name!r} with 'shadow: true' is only valid with transport 'api', not {transport_kind!r}."
            )
        if not raw_compare_dir:
            raise ValueError(
                f"Synci shadow source {name!r} requires 'compare_dir'."
            )
        compare_path = Path(raw_compare_dir)
        if not compare_path.is_absolute():
            compare_path = base_dir / compare_path
    elif raw_compare_dir:
        compare_path = Path(raw_compare_dir)
        if not compare_path.is_absolute():
            compare_path = base_dir / compare_path

    if transport_kind == "api":
        if missing_envs:
            raise ValueError(
                f"Synci API source {name!r} is missing populated token_env: {', '.join(missing_envs)}."
            )
        if not tokens:
            raise ValueError(f"Synci API source {name!r} requires 'token' or populated 'token_env'.")
        raw_max_pages = entry.get("max_pages", SYNCI_MAX_PAGES)
        max_pages = validate_synci_max_pages(
            SYNCI_MAX_PAGES if raw_max_pages is None else raw_max_pages,
            source_name=name,
        )
        transport: Any = SynciApiTransport(
            tokens,
            base_url=str(entry.get("base_url") or "https://api.synci.io/api/v1"),
            window_days=int(entry.get("window_days", 45)),
            overlap_days=int(entry.get("overlap_days", 1)),
            max_quiet_days=int(entry.get("max_quiet_days", 3)),
            max_pages=max_pages,
        )
    elif transport_kind == "directory":
        if not raw_dir:
            raise ValueError(f"Synci directory source {name!r} requires 'directory'.")
        dp = Path(raw_dir)
        if not dp.is_absolute():
            dp = base_dir / dp
        transport = LocalDirectorySynciTransport(dp)
    else:
        raise ValueError(f"Unsupported synci transport {transport_kind!r} for source {name!r}.")

    raw_min_interval = entry.get("min_interval_hours")
    min_interval_hours = float(raw_min_interval) if raw_min_interval is not None else None

    return SynciSource(
        transport,
        routes=routes,
        ledger_id=ledger_id,
        include_closed=bool(entry.get("include_closed", False)),
        max_quiet_runs=int(entry.get("max_quiet_runs", 3)),
        max_quiet_hours=float(entry.get("max_quiet_hours", 72.0)),
        quiet_alert_cooldown_hours=float(entry.get("quiet_alert_cooldown_hours", 24.0)),
        min_interval_hours=min_interval_hours,
        shadow=shadow,
        compare_dir=compare_path,
        vault_prefix=str(entry.get("vault_prefix") or "synci-captures"),
        name=name,
    )


def _build_portfolio_flex_source(
    entry: dict[str, Any],
    *,
    name: str,
    ledger_id: str,
    base_dir: Path,
) -> PortfolioFlexExportSource:
    raw_dir = str(entry.get("directory") or entry.get("path") or "").strip()
    if not raw_dir:
        raise ValueError(f"portfolio_flex_export source {name!r} requires 'directory'.")
    dp = Path(raw_dir)
    if not dp.is_absolute():
        dp = base_dir / dp
    raw_map = entry.get("account_map")
    account_map = (
        {str(k): str(v) for k, v in raw_map.items()}
        if isinstance(raw_map, dict)
        else None
    )
    return PortfolioFlexExportSource(
        dp,
        lock_filename=str(entry.get("lock_filename") or "input.lock"),
        ledger_id=ledger_id,
        vault_prefix=str(entry.get("vault_prefix") or "ibkr-flex"),
        default_account_id=str(entry.get("default_account_id") or "ibkr"),
        account_map=account_map,
        owner_scope=str(entry.get("owner_scope") or "ledger"),
        name=name,
    )


def _build_directory_source(
    entry: dict[str, Any],
    *,
    name: str,
    ledger_id: str,
    base_dir: Path,
) -> DirectoryDropSource:
    raw_dir = str(entry.get("directory") or entry.get("path") or "").strip()
    if not raw_dir:
        raise ValueError(f"directory source {name!r} requires 'directory'.")
    dp = Path(raw_dir)
    if not dp.is_absolute():
        dp = base_dir / dp
    return DirectoryDropSource(
        dp,
        name=name,
        account_id=str(entry.get("account_id") or ""),
        owner_scope=str(entry.get("owner_scope") or "ledger"),
        provider=str(entry.get("provider") or "directory"),
        channel=str(entry.get("channel") or "upload"),
        ledger_id=ledger_id,
        accounting_role=str(entry.get("accounting_role") or "bind"),
        artifact_family=entry.get("artifact_family"),
        vault_prefix=str(entry.get("vault_prefix") or ""),
        glob_pattern=str(entry.get("glob") or "*"),
    )


_PLUGIN_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _build_optional_plugin_source(
    src_type: str,
    entry: dict[str, Any],
    *,
    name: str,
    ledger_id: str,
    base_dir: Path,
) -> AccountSource | None:
    if not _PLUGIN_TYPE_RE.fullmatch(src_type):
        return None
    try:
        mod = importlib.import_module(f"accounts_library.sources.{src_type}")
    except ModuleNotFoundError:
        return None
    builder = getattr(mod, "build_source_from_config", None)
    if not callable(builder):
        return None
    return builder(entry, name=name, ledger_id=ledger_id, base_dir=base_dir)


def load_sources_config(
    path: Path | str,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, AccountSource]:
    """Load automated `AccountSource`s from a read-only `sources.yaml` file."""
    cfg_path = Path(path)
    src_env = os.environ if env is None else env
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    entries = _normalize_source_entries(raw)
    base_dir = cfg_path.parent
    sources: dict[str, AccountSource] = {}

    for entry in entries:
        if entry.get("enabled", True) is False:
            continue
        src_type = str(entry.get("type") or "").strip().lower()
        if not src_type:
            raise ValueError(f"Source entry {entry!r} is missing required 'type'.")
        raw_shadow = entry.get("shadow", False)
        if src_type == "synci" and "shadow" in entry and not isinstance(raw_shadow, bool):
            raise ValueError(
                f"Synci source {entry.get('name') or 'synci'!r} 'shadow' must be a boolean (true/false), "
                f"not {type(raw_shadow).__name__}."
            )
        default_name = "synci-shadow" if (src_type == "synci" and raw_shadow is True) else src_type
        name = str(entry.get("name") or default_name).strip()
        if name in sources:
            raise ValueError(f"Duplicate source name {name!r} in sources.yaml.")
        ledger_id = str(entry.get("ledger_id") or DEFAULT_LEDGER_ID).strip().lower()

        if src_type == "synci":
            sources[name] = _build_synci_source(
                entry, name=name, ledger_id=ledger_id, base_dir=base_dir, src_env=src_env
            )
        elif src_type == "portfolio_flex_export":
            sources[name] = _build_portfolio_flex_source(
                entry, name=name, ledger_id=ledger_id, base_dir=base_dir
            )
        elif src_type == "directory":
            sources[name] = _build_directory_source(
                entry, name=name, ledger_id=ledger_id, base_dir=base_dir
            )
        else:
            plugin_src = _build_optional_plugin_source(
                src_type, entry, name=name, ledger_id=ledger_id, base_dir=base_dir
            )
            if plugin_src is not None:
                sources[name] = plugin_src
            else:
                raise ValueError(f"Unsupported source type {src_type!r} for source {name!r}.")

    return sources
