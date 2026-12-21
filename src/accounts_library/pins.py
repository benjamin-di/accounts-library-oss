"""Consumer pin validation helpers and guard exception."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from accounts_library.cas import validate_sha256

_PIN_REF_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,63}$")
MAX_PIN_SHA256_ITEMS = 1000


class PinnedDocumentError(ValueError):
    """Raised when an operation would delete or narrow a document pinned by a consumer."""

    def __init__(self, pins: Iterable[Mapping[str, Any]], message: str | None = None) -> None:
        self.pins: list[dict[str, str]] = [
            {
                "consumer": str(pin["consumer"]),
                "pin_ref": str(pin["pin_ref"]),
                "sha256": str(pin["sha256"]),
            }
            for pin in pins
        ]
        if message is None:
            summary = ", ".join(f"{pin['consumer']}:{pin['pin_ref']}" for pin in self.pins)
            message = (
                f"Document is pinned by consumer(s): {summary}"
                if summary
                else "Document is pinned by consumer"
            )
        super().__init__(message)


def normalize_consumer_name(consumer: Any) -> str:
    """Validate and normalize an internal consumer name (lowercase, stripped)."""
    if not isinstance(consumer, str):
        raise ValueError("consumer is required")
    if "\x00" in consumer:
        raise ValueError("consumer must not contain NUL characters")
    cleaned = consumer.strip().lower()
    if not cleaned:
        raise ValueError("consumer is required")
    return cleaned


def normalize_pin_ref(ref: Any) -> str:
    """Validate and normalize a consumer pin reference (e.g. 'close:2026-10')."""
    if not isinstance(ref, str):
        raise ValueError(f"Invalid pin ref: {ref!r}")
    cleaned = ref.strip().lower()
    if not _PIN_REF_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid pin ref: {ref!r}")
    return cleaned


def normalize_sha256_list(values: Any, *, max_items: int = MAX_PIN_SHA256_ITEMS) -> list[str]:
    """Validate and deduplicate a list of SHA-256 digests, enforcing `max_items`."""
    if values is None or isinstance(values, (str, bytes, bytearray, Mapping)):
        raise ValueError("sha256 must be a list of 64-character hex strings")
    if not isinstance(values, Iterable):
        raise ValueError("sha256 must be a list of 64-character hex strings")
    if max_items < 1:
        raise ValueError("max_items must be >= 1")

    seen: set[str] = set()
    out: list[str] = []
    for count, item in enumerate(values, start=1):
        if count > max_items:
            raise ValueError(f"At most {max_items} sha256 items allowed per request")
        if not isinstance(item, str):
            raise ValueError(f"Invalid SHA-256 digest: {item!r}")
        digest = validate_sha256(item.strip().lower())
        if digest not in seen:
            seen.add(digest)
            out.append(digest)
    return out
