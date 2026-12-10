"""Pure document decoder registry, PDF layout helper, and catalog-id classification."""

from __future__ import annotations

import importlib
import logging
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from accounts_library.extraction import VALID_SOURCE_KINDS

log = logging.getLogger("accounts_library.decoders")

# Single place for not_applicable catalog categories and library-own non-financial artifact kinds.
NOT_APPLICABLE_CATEGORIES: frozenset[str] = frozenset({"legal", "other"})
NOT_APPLICABLE_FAMILIES: frozenset[str] = frozenset(
    {"note", "notes", "screenshot", "screenshots", "legal", "terms", "privacy", "disclosure"}
)
NOT_APPLICABLE_ARTIFACT_NAMES: frozenset[str] = frozenset(
    {"note", "notes", "screenshot", "screenshots", "legal", "terms", "privacy", "disclosure"}
)
STATEMENT_CATEGORIES: frozenset[str] = frozenset({"statement", "statements", "feed", "export"})
STATEMENT_FAMILIES: frozenset[str] = frozenset(
    {
        "estatement",
        "statement",
        "monthly_statement",
        "credit_card_statement",
        "broker_report",
        "transactions_csv",
        "synci_capture",
        "mt_message",
    }
)


@dataclass(frozen=True)
class DecoderFixture:
    """Synthetic fixture case used to validate a decoder during evidence generation."""

    name: str
    data: bytes
    facts: dict[str, Any]
    hints: dict[str, Any]
    expected: dict[str, Any] | None = None


@dataclass(frozen=True)
class DecoderSpec:
    """Pure decoder specification registered against one or more catalog IDs."""

    name: str
    version: int
    catalog_ids: tuple[str, ...]
    source_kind: str
    decode: Callable[[bytes, dict[str, Any], dict[str, Any]], dict[str, Any]]
    detect: Callable[[bytes, dict[str, Any]], bool | None] | None = None
    fixtures: tuple[DecoderFixture, ...] = ()

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("DecoderSpec.name must be non-empty")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError(f"DecoderSpec.version must be int >= 1, got {self.version!r}")
        if self.source_kind not in VALID_SOURCE_KINDS:
            raise ValueError(
                f"DecoderSpec.source_kind must be one of {sorted(VALID_SOURCE_KINDS)}, got {self.source_kind!r}"
            )
        if not self.catalog_ids:
            raise ValueError("DecoderSpec.catalog_ids must not be empty")


class DecoderRegistry:
    """In-memory registry of pure DecoderSpec instances."""

    def __init__(self) -> None:
        self._specs: dict[tuple[str, int], DecoderSpec] = {}

    def register(self, spec: DecoderSpec) -> DecoderSpec:
        key = (spec.name, spec.version)
        if key in self._specs:
            raise ValueError(f"Decoder already registered: {spec.name} v{spec.version}")
        self._specs[key] = spec
        return spec

    def get(self, name: str, version: int | None = None) -> DecoderSpec | None:
        if version is not None:
            return self._specs.get((name, int(version)))
        matching = [s for (n, _), s in self._specs.items() if n == name]
        if not matching:
            return None
        return max(matching, key=lambda s: s.version)

    def versions_for(self, name: str) -> list[DecoderSpec]:
        return sorted(
            (s for (n, _), s in self._specs.items() if n == name),
            key=lambda s: s.version,
        )

    def all_specs(self) -> list[DecoderSpec]:
        return sorted(self._specs.values(), key=lambda s: (s.name, s.version))

    def latest_specs(self) -> list[DecoderSpec]:
        by_name: dict[str, DecoderSpec] = {}
        for spec in self._specs.values():
            cur = by_name.get(spec.name)
            if cur is None or spec.version > cur.version:
                by_name[spec.name] = spec
        return [by_name[name] for name in sorted(by_name)]

    def for_catalog_id(self, catalog_id: str) -> list[DecoderSpec]:
        """Return latest registered version of every decoder handling `catalog_id`."""
        norm = (catalog_id or "").strip().lower()
        if not norm:
            return []
        return [
            spec
            for spec in self.latest_specs()
            if any(cid.strip().lower() == norm for cid in spec.catalog_ids)
        ]

    def detect(self, data: bytes, facts: dict[str, Any]) -> tuple[str, list[DecoderSpec]]:
        """Run content detection across latest registered decoders that define `detect`.

        Returns ``("matched", [spec])`` when exactly one decoder returns ``True``,
        ``("ambiguous", specs)`` when two or more return ``True``, or ``("none", [])``.
        """
        matched: list[DecoderSpec] = []
        for spec in self.latest_specs():
            if spec.detect is None:
                continue
            try:
                res = spec.detect(data, dict(facts))
            except Exception as exc:
                log.warning("Decoder %s v%d detect() failed: %s", spec.name, spec.version, exc)
                continue
            if res is True:
                matched.append(spec)
        if len(matched) == 1:
            return "matched", matched
        if len(matched) > 1:
            return "ambiguous", matched
        return "none", []


def pdf_layout_text(data: bytes, *, timeout: float = 30.0) -> str:
    """Extract layout-preserving text from PDF bytes via `pdftotext -layout - -`."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("pdf_layout_text expects bytes")
    try:
        proc = subprocess.run(
            ["pdftotext", "-layout", "-", "-"],
            input=bytes(data),
            capture_output=True,
            timeout=timeout,
            check=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("pdftotext binary not found (install poppler-utils)") from exc
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"pdftotext timed out after {timeout}s") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"pdftotext failed (rc={exc.returncode}): {stderr[:300]}") from exc
    return proc.stdout.decode("utf-8", errors="replace")


def _load_private_module() -> Any | None:
    try:
        return importlib.import_module("accounts_library.decoders.private")
    except ImportError:
        return None


def resolve_catalog_id(
    *,
    channel: str = "",
    provider: str = "",
    provenance: Mapping[str, Any] | None = None,
    artifact_family: str = "",
    filename: str = "",
) -> str | None:
    """Derive a deterministic catalog ID from provenance and channel metadata.

    Covers collector provenance (`provider/artifact_id`), public library-own sources
    (`synci/capture`, `ibkr/flex`), and optional private source plugins when installed.
    Returns `None` when no deterministic catalog ID applies (e.g. raw manual upload).
    """
    prov = provenance if isinstance(provenance, Mapping) else {}
    meta = prov.get("meta") if isinstance(prov.get("meta"), Mapping) else {}

    explicit = str(prov.get("catalog_id") or meta.get("catalog_id") or "").strip().lower()
    if explicit:
        return explicit

    norm_channel = (channel or str(prov.get("channel") or "")).strip().lower()
    norm_source = str(prov.get("source") or "").strip().lower()
    norm_provider = (provider or str(prov.get("provider") or meta.get("provider") or "")).strip().lower()
    norm_family = (artifact_family or "").strip().lower()

    # Public library-own sources
    if norm_channel == "synci" or norm_source == "synci" or norm_family == "synci_capture":
        return "synci/capture"
    if norm_channel == "portfolio_flex_export" or norm_source == "portfolio_flex_export":
        return "ibkr/flex"

    # Optional private source mappings (kept out of public mirror)
    priv_mod = _load_private_module()
    if priv_mod is not None:
        resolver = getattr(priv_mod, "resolve_private_catalog_id", None)
        if callable(resolver):
            priv_id = resolver(
                channel=norm_channel,
                provider=norm_provider,
                provenance=prov,
                artifact_family=norm_family,
                filename=filename,
            )
            if priv_id:
                return str(priv_id).strip().lower()

    # Collector provenance (provider + artifact_id/artifact)
    raw_artifact = str(
        prov.get("artifact_id")
        or prov.get("artifact")
        or meta.get("artifact_id")
        or meta.get("artifact")
        or ""
    ).strip().lower()
    if raw_artifact:
        if "/" in raw_artifact:
            return raw_artifact
        if norm_provider and norm_provider not in ("unknown", "archive", "upload"):
            return f"{norm_provider}/{raw_artifact}"

    return None


def is_not_applicable_catalog_id(
    catalog_id: str,
    *,
    category: str = "",
    artifact_family: str = "",
) -> bool:
    """Return True when a catalog ID represents non-decodable content (legal/other/note/screenshot)."""
    if (category or "").strip().lower() in NOT_APPLICABLE_CATEGORIES:
        return True
    if (artifact_family or "").strip().lower() in NOT_APPLICABLE_FAMILIES:
        return True
    norm = (catalog_id or "").strip().lower()
    artifact = norm.rsplit("/", 1)[-1] if "/" in norm else norm
    if artifact in NOT_APPLICABLE_ARTIFACT_NAMES:
        return True
    return artifact.startswith(("legal_", "legal-", "screenshot_", "screenshot-", "note_", "note-"))


def is_statement_catalog_id(
    catalog_id: str,
    *,
    category: str = "",
    artifact_family: str = "",
) -> bool:
    """Return True when a catalog ID represents a statement/feed/export ordered first in registry views."""
    if (category or "").strip().lower() in STATEMENT_CATEGORIES:
        return True
    if (artifact_family or "").strip().lower() in STATEMENT_FAMILIES:
        return True
    norm = (catalog_id or "").strip().lower()
    artifact = norm.rsplit("/", 1)[-1] if "/" in norm else norm
    return any(
        tok in artifact
        for tok in ("statement", "estatement", "transactions", "trx", "capture", "flex", "feed", "ledger")
    )


def build_default_registry() -> DecoderRegistry:
    """Build a registry populated with public decoders and any installed private decoders."""
    from accounts_library.decoders.demo import DEMO_DECODER
    from accounts_library.decoders.institutions import register_institution_decoders

    reg = DecoderRegistry()
    reg.register(DEMO_DECODER)
    register_institution_decoders(reg)
    priv_mod = _load_private_module()
    if priv_mod is not None:
        register_fn = getattr(priv_mod, "register_private_decoders", None)
        if callable(register_fn):
            register_fn(reg)
    return reg


_DEFAULT_REGISTRY: DecoderRegistry | None = None


def get_default_registry() -> DecoderRegistry:
    """Return the process-wide default decoder registry."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = build_default_registry()
    return _DEFAULT_REGISTRY
