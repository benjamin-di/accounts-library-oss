"""AccountSource plugin protocol, IngestBatch types, and transactional SourceRunner."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

from accounts_library.sources.base import (
    AccountSource,
    IngestBatch,
    IngestItem,
    SourceRunner,
    SourceRunResult,
)
from accounts_library.sources.portfolio_flex import PortfolioFlexExportSource
from accounts_library.sources.synci import SynciApiTransport, SynciSource

_BUILTIN_MODULES = frozenset({"__init__", "base", "portfolio_flex", "synci"})


def __getattr__(name: str) -> Any:
    """Resolve optional installed source plugins dynamically without hardcoding private names."""
    pkg_dir = Path(__file__).resolve().parent
    for path in sorted(pkg_dir.glob("*.py")):
        stem = path.stem
        if stem in _BUILTIN_MODULES or stem.startswith("_"):
            continue
        mod = importlib.import_module(f"accounts_library.sources.{stem}")
        if hasattr(mod, name):
            return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AccountSource",
    "IngestBatch",
    "IngestItem",
    "PortfolioFlexExportSource",
    "SourceRunResult",
    "SourceRunner",
    "SynciApiTransport",
    "SynciSource",
]
