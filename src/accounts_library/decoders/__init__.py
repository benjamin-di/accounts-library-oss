"""Pure document decoder registry, PDF layout helper, and catalog-id classification."""

from __future__ import annotations

import contextvars
import hashlib
import importlib
import logging
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from accounts_library.extraction import VALID_SOURCE_KINDS

log = logging.getLogger("accounts_library.decoders")

# Single place for not_applicable catalog categories and library-own non-financial artifact kinds.
# Structured financial categories (`tax`, `advice`, `capital_call`, `distribution`) are intentionally
# excluded here so new providers' tax/advice/PE documents fail closed as `missing` until explicitly
# decoded or given a typed `CatalogDisposition`.
NOT_APPLICABLE_CATEGORIES: frozenset[str] = frozenset({"legal", "other"})
NOT_APPLICABLE_FAMILIES: frozenset[str] = frozenset(
    {
        "note",
        "notes",
        "screenshot",
        "screenshots",
        "legal",
        "terms",
        "privacy",
        "disclosure",
        "other",
        "advice",
        "correspondence",
        "audit",
        "trade_confirmation",
    }
)
NOT_APPLICABLE_ARTIFACT_NAMES: frozenset[str] = frozenset(
    {
        "note",
        "notes",
        "screenshot",
        "screenshots",
        "legal",
        "terms",
        "privacy",
        "disclosure",
        "audit",
        "correspondence",
    }
)
@dataclass(frozen=True)
class CatalogDisposition:
    """Typed non-decoded disposition for a catalog ID."""

    status: str  # "read_elsewhere" or "not_applicable"
    reason: str
    consumer: str = ""

    def __post_init__(self) -> None:
        if self.status not in ("read_elsewhere", "not_applicable"):
            raise ValueError(f"CatalogDisposition.status must be 'read_elsewhere' or 'not_applicable', got {self.status!r}")
        if not self.reason or not self.reason.strip():
            raise ValueError("CatalogDisposition.reason must be non-empty")


CATALOG_DISPOSITIONS: dict[str, CatalogDisposition] = {
    "deutsche-bank/postbox_kontoabrechnung": CatalogDisposition(
        "not_applicable",
        "quarterly fee/interest notice; bookings in deutsche-bank/postbox_kontoauszug",
    ),
    "deutsche-bank/postbox_kontostandsmitteilung": CatalogDisposition(
        "not_applicable",
        "balance notice; balances proven by deutsche-bank/postbox_kontoauszug",
    ),
    "deutsche-bank/postbox_depot_reports": CatalogDisposition(
        "not_applicable",
        "custody depot report outside cash-ledger extraction/1",
    ),
    "deutsche-bank/postbox_tax_documents": CatalogDisposition(
        "not_applicable",
        "annual tax certificate outside cash-ledger extraction/1",
    ),
}
NOT_APPLICABLE_CATALOG_IDS: frozenset[str] = frozenset(CATALOG_DISPOSITIONS)
STATEMENT_CATEGORIES: frozenset[str] = frozenset({"statement", "statements", "feed", "export"})
FINANCIAL_CATEGORIES: frozenset[str] = STATEMENT_CATEGORIES | frozenset({"data_export", "holdings"})
_PDF_TEXT_CACHE: contextvars.ContextVar[dict[bytes, str] | None] = contextvars.ContextVar(
    "_accounts_library_pdf_layout_text_cache",
    default=None,
)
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
        cache_token = _PDF_TEXT_CACHE.set({})
        try:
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
        finally:
            _PDF_TEXT_CACHE.reset(cache_token)
        if len(matched) == 1:
            return "matched", matched
        if len(matched) > 1:
            return "ambiguous", matched
        return "none", []


def pdf_layout_text(data: bytes, *, timeout: float = 30.0) -> str:
    """Extract layout-preserving text from PDF bytes via `pdftotext -layout - -`."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("pdf_layout_text expects bytes")
    raw = bytes(data)
    cache = _PDF_TEXT_CACHE.get()
    cache_key = hashlib.sha256(raw).digest() if cache is not None else None
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    try:
        proc = subprocess.run(
            ["pdftotext", "-layout", "-", "-"],
            input=raw,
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
    text = proc.stdout.decode("utf-8", errors="replace")
    if cache is not None and cache_key is not None:
        cache[cache_key] = text
    return text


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


def get_catalog_disposition(catalog_id: str) -> CatalogDisposition | None:
    """Return any explicit typed disposition (`read_elsewhere` or `not_applicable`) for `catalog_id`."""
    norm = (catalog_id or "").strip().lower()
    if not norm:
        return None
    if norm in CATALOG_DISPOSITIONS:
        return CATALOG_DISPOSITIONS[norm]
    priv_mod = _load_private_module()
    if priv_mod is not None:
        priv_map = getattr(priv_mod, "PRIVATE_CATALOG_DISPOSITIONS", None)
        if isinstance(priv_map, Mapping) and norm in priv_map:
            return priv_map[norm]
    return None


def is_not_applicable_catalog_id(
    catalog_id: str,
    *,
    category: str = "",
    artifact_family: str = "",
    include_other: bool = True,
) -> bool:
    """Return True when a catalog ID represents non-decodable content (legal/tax/advice/audit/note/screenshot/other)."""
    norm_cat = (category or "").strip().lower()
    if norm_cat in NOT_APPLICABLE_CATEGORIES and (include_other or norm_cat != "other"):
        return True
    norm_fam = (artifact_family or "").strip().lower()
    if norm_fam in NOT_APPLICABLE_FAMILIES and (
        norm_fam != "other" or (include_other and norm_cat not in FINANCIAL_CATEGORIES)
    ):
        return True
    norm = (catalog_id or "").strip().lower()
    disp = get_catalog_disposition(norm)
    if disp is not None:
        return disp.status == "not_applicable"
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
    norm = (catalog_id or "").strip().lower()
    disp = get_catalog_disposition(norm)
    if disp is not None and disp.status == "not_applicable":
        return False
    if (category or "").strip().lower() in STATEMENT_CATEGORIES:
        return True
    if (artifact_family or "").strip().lower() in STATEMENT_FAMILIES:
        return True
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
