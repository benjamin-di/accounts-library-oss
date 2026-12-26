"""Locked `extraction/1` contract validation, canonical JSON encoding, and pure balance checks."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from accounts_library.cas import validate_sha256

EXTRACTION_SCHEMA = "extraction/1"

VALID_SOURCE_KINDS: frozenset[str] = frozenset({"official", "export", "feed"})
VALID_EXTRACTION_STATUSES: frozenset[str] = frozenset(
    {"decoded", "unassigned", "unreconciled", "failed", "unsupported"}
)
VALID_ENTRY_STATUSES: frozenset[str] = frozenset({"booked", "pending", "reversed"})
VALID_BALANCE_KINDS: frozenset[str] = frozenset({"opening", "closing", "interim"})

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CCY_RE = re.compile(r"^[A-Z]{3}$")
_ERROR_CODE_RE = re.compile(r"^[a-z0-9_.:-]{0,64}$")
_ACCOUNT_REF_RE = re.compile(r"^[a-z0-9_-]{1,16}$")

_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "decoder",
        "decoder_version",
        "source_sha256",
        "catalog_id",
        "source_kind",
        "status",
        "error",
        "period",
        "accounts",
        "entries",
        "balances",
        "notes",
        "feed",
    }
)
_PERIOD_KEYS: frozenset[str] = frozenset({"start", "end"})
_ACCOUNT_KEYS: frozenset[str] = frozenset(
    {"ref", "currency", "iban", "number", "feed_account", "product", "section", "holder"}
)
_REQUIRED_ACCOUNT_KEYS: frozenset[str] = _ACCOUNT_KEYS - {"feed_account"}
_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "account_ref",
        "locator",
        "date",
        "booking_date",
        "transaction_date",
        "value_date",
        "timestamp",
        "amount",
        "currency",
        "description",
        "issuer_id",
        "type_raw",
        "running_balance",
        "status",
        "fee",
        "original_amount",
        "original_currency",
        "fx_rate",
        "counterparty",
        "flags",
        "meta",
    }
)
_BALANCE_KEYS: frozenset[str] = frozenset(
    {"account_ref", "kind", "date", "amount", "currency", "locator"}
)
_PROJECTION_KEYS: frozenset[str] = frozenset(
    {"account_ref", "date", "period_label", "kind", "amount", "currency", "locator", "meta"}
)
_OPTIONAL_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"projections"})
_FEED_KEYS: frozenset[str] = frozenset({"since", "newest", "delivered", "window"})

# A note by a decoder that read the whole list of holdings and found it empty. Zero balances alone do not
# say so: other statements put cash in the balances and the shares in the notes.
NO_HOLDINGS_NOTE = "no holdings"


class ExtractionValidationError(ValueError):
    """Raised when an extraction payload violates the `extraction/1` contract."""


def canonical_json(obj: Mapping[str, Any]) -> bytes:
    """Encode a JSON object as canonical UTF-8 bytes."""
    try:
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ExtractionValidationError(f"Cannot canonical-encode extraction payload: {exc}") from exc


def _require_keys(obj: Mapping[str, Any], expected: frozenset[str], ctx: str) -> None:
    keys = set(obj.keys())
    missing = sorted(expected - keys)
    if missing:
        raise ExtractionValidationError(f"{ctx} missing required field(s): {', '.join(missing)}")
    extra = sorted(keys - expected)
    if extra:
        raise ExtractionValidationError(f"{ctx} has unknown field(s): {', '.join(extra)}")


def _require_str(value: Any, ctx: str, *, non_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ExtractionValidationError(f"{ctx} must be a string, got {type(value).__name__}")
    if non_empty and not value.strip():
        raise ExtractionValidationError(f"{ctx} must be non-empty")
    return value


def _validate_iso_date(value: Any, ctx: str, *, allow_none: bool = False, allow_empty: bool = False) -> str | None:
    if value is None:
        if allow_none:
            return None
        raise ExtractionValidationError(f"{ctx} must be an ISO date string, got null")
    if not isinstance(value, str):
        raise ExtractionValidationError(f"{ctx} must be a string, got {type(value).__name__}")
    if value == "":
        if allow_empty:
            return ""
        raise ExtractionValidationError(f"{ctx} must not be empty")
    if not _ISO_DATE_RE.fullmatch(value):
        raise ExtractionValidationError(f"{ctx} must be YYYY-MM-DD, got {value!r}")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise ExtractionValidationError(f"{ctx} is not a valid calendar date: {value!r}") from exc
    return value


def _validate_timestamp(value: Any, ctx: str) -> str:
    if not isinstance(value, str):
        raise ExtractionValidationError(f"{ctx} must be a string, got {type(value).__name__}")
    if value == "":
        return ""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ExtractionValidationError(f"{ctx} must be ISO 8601 with offset, got {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ExtractionValidationError(f"{ctx} must include timezone offset, got {value!r}")
    return value


def _validate_decimal_str(value: Any, ctx: str, *, allow_none: bool = False) -> str | None:
    if value is None:
        if allow_none:
            return None
        raise ExtractionValidationError(f"{ctx} must be a decimal string, got null")
    if isinstance(value, (bool, int, float)) or not isinstance(value, str):
        raise ExtractionValidationError(
            f"{ctx} must be a decimal string (never float/int), got {type(value).__name__}"
        )
    if not value or value != value.strip():
        raise ExtractionValidationError(f"{ctx} must be a trimmed decimal string, got {value!r}")
    try:
        dec = Decimal(value)
    except InvalidOperation as exc:
        raise ExtractionValidationError(f"{ctx} is not a valid decimal string: {value!r}") from exc
    if not dec.is_finite():
        raise ExtractionValidationError(f"{ctx} must be a finite decimal, got {value!r}")
    return value


def _validate_currency(value: Any, ctx: str, *, allow_empty: bool = False) -> str:
    s = _require_str(value, ctx)
    if s == "":
        if allow_empty:
            return ""
        raise ExtractionValidationError(f"{ctx} must be a 3-letter ISO currency code")
    if not _CCY_RE.fullmatch(s):
        raise ExtractionValidationError(f"{ctx} must be a 3-letter uppercase ISO currency code, got {s!r}")
    return s


def _assert_no_floats(value: Any, ctx: str) -> None:
    if isinstance(value, float):
        raise ExtractionValidationError(f"{ctx} must not contain floats")
    if isinstance(value, dict):
        for k, v in value.items():
            _assert_no_floats(v, f"{ctx}.{k}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _assert_no_floats(item, f"{ctx}[{i}]")


def validate_extraction(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate `payload` against the locked `extraction/1` contract and return a clean dict."""
    if not isinstance(payload, Mapping):
        raise ExtractionValidationError("Extraction payload must be a mapping")
    payload_keys = set(payload.keys())
    missing_top = sorted(_TOP_LEVEL_KEYS - payload_keys)
    if missing_top:
        raise ExtractionValidationError(f"extraction missing required field(s): {', '.join(missing_top)}")
    extra_top = sorted(payload_keys - (_TOP_LEVEL_KEYS | _OPTIONAL_TOP_LEVEL_KEYS))
    if extra_top:
        raise ExtractionValidationError(f"extraction has unknown field(s): {', '.join(extra_top)}")

    if payload["schema"] != EXTRACTION_SCHEMA:
        raise ExtractionValidationError(
            f"Unsupported extraction schema: {payload['schema']!r} (expected {EXTRACTION_SCHEMA!r})"
        )
    decoder = _require_str(payload["decoder"], "extraction.decoder", non_empty=True)

    decoder_version = payload["decoder_version"]
    if isinstance(decoder_version, bool) or not isinstance(decoder_version, int) or decoder_version < 1:
        raise ExtractionValidationError(
            f"extraction.decoder_version must be an integer >= 1, got {decoder_version!r}"
        )

    try:
        source_sha256 = validate_sha256(payload["source_sha256"])
    except ValueError as exc:
        raise ExtractionValidationError(f"extraction.source_sha256 invalid: {exc}") from exc

    catalog_id = payload["catalog_id"]
    if catalog_id is not None:
        catalog_id = _require_str(catalog_id, "extraction.catalog_id", non_empty=True)

    source_kind = _require_str(payload["source_kind"], "extraction.source_kind")
    if source_kind not in VALID_SOURCE_KINDS:
        raise ExtractionValidationError(
            f"Invalid extraction.source_kind: {source_kind!r}; expected one of {sorted(VALID_SOURCE_KINDS)}"
        )

    status = _require_str(payload["status"], "extraction.status")
    if status not in VALID_EXTRACTION_STATUSES:
        raise ExtractionValidationError(
            f"Invalid extraction.status: {status!r}; expected one of {sorted(VALID_EXTRACTION_STATUSES)}"
        )

    error = _require_str(payload["error"], "extraction.error")
    if not _ERROR_CODE_RE.fullmatch(error):
        raise ExtractionValidationError(
            "extraction.error must be a machine code matching ^[a-z0-9_.:-]{0,64}$"
        )

    raw_period = payload["period"]
    if not isinstance(raw_period, Mapping):
        raise ExtractionValidationError("extraction.period must be an object")
    _require_keys(raw_period, _PERIOD_KEYS, "extraction.period")
    p_start = _validate_iso_date(raw_period["start"], "extraction.period.start", allow_none=True)
    p_end = _validate_iso_date(raw_period["end"], "extraction.period.end", allow_none=True)
    if p_start is not None and p_end is not None and p_start > p_end:
        raise ExtractionValidationError(
            f"extraction.period.start ({p_start}) is after extraction.period.end ({p_end})"
        )

    raw_accounts = payload["accounts"]
    if not isinstance(raw_accounts, list):
        raise ExtractionValidationError("extraction.accounts must be a list")
    accounts: list[dict[str, str]] = []
    account_refs: set[str] = set()
    for idx, acc in enumerate(raw_accounts):
        ctx = f"extraction.accounts[{idx}]"
        if not isinstance(acc, Mapping):
            raise ExtractionValidationError(f"{ctx} must be an object")
        acc_keys = set(acc.keys())
        missing_acc = sorted(_REQUIRED_ACCOUNT_KEYS - acc_keys)
        if missing_acc:
            raise ExtractionValidationError(f"{ctx} missing required field(s): {', '.join(missing_acc)}")
        extra_acc = sorted(acc_keys - _ACCOUNT_KEYS)
        if extra_acc:
            raise ExtractionValidationError(f"{ctx} has unknown field(s): {', '.join(extra_acc)}")
        ref = _require_str(acc["ref"], f"{ctx}.ref", non_empty=True)
        if not _ACCOUNT_REF_RE.fullmatch(ref):
            raise ExtractionValidationError(
                f"{ctx}.ref must be a payload-local key matching ^[a-z0-9_-]{{1,16}}$, got {ref!r}"
            )
        if ref in account_refs:
            raise ExtractionValidationError(f"Duplicate account ref in extraction.accounts: {ref!r}")
        account_refs.add(ref)
        clean_acc = {
            "ref": ref,
            "currency": _validate_currency(acc["currency"], f"{ctx}.currency", allow_empty=True),
            "iban": _require_str(acc["iban"], f"{ctx}.iban"),
            "number": _require_str(acc["number"], f"{ctx}.number"),
            "product": _require_str(acc["product"], f"{ctx}.product"),
            "section": _require_str(acc["section"], f"{ctx}.section"),
            "holder": _require_str(acc["holder"], f"{ctx}.holder"),
        }
        if "feed_account" in acc:
            clean_acc["feed_account"] = _require_str(acc["feed_account"], f"{ctx}.feed_account")
        accounts.append(clean_acc)

    raw_entries = payload["entries"]
    if not isinstance(raw_entries, list):
        raise ExtractionValidationError("extraction.entries must be a list")
    entries: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_entries):
        ctx = f"extraction.entries[{idx}]"
        if not isinstance(entry, Mapping):
            raise ExtractionValidationError(f"{ctx} must be an object")
        _require_keys(entry, _ENTRY_KEYS, ctx)
        acc_ref = _require_str(entry["account_ref"], f"{ctx}.account_ref", non_empty=True)
        if not _ACCOUNT_REF_RE.fullmatch(acc_ref):
            raise ExtractionValidationError(
                f"{ctx}.account_ref must be a payload-local key matching ^[a-z0-9_-]{{1,16}}$, got {acc_ref!r}"
            )
        if acc_ref not in account_refs:
            raise ExtractionValidationError(f"{ctx}.account_ref {acc_ref!r} not declared in extraction.accounts")
        entry_status = _require_str(entry["status"], f"{ctx}.status")
        if entry_status not in VALID_ENTRY_STATUSES:
            raise ExtractionValidationError(
                f"Invalid {ctx}.status: {entry_status!r}; expected one of {sorted(VALID_ENTRY_STATUSES)}"
            )
        raw_flags = entry["flags"]
        if not isinstance(raw_flags, list) or not all(isinstance(f, str) for f in raw_flags):
            raise ExtractionValidationError(f"{ctx}.flags must be a list of strings")
        raw_meta = entry["meta"]
        if not isinstance(raw_meta, dict):
            raise ExtractionValidationError(f"{ctx}.meta must be an object")
        _assert_no_floats(raw_meta, f"{ctx}.meta")

        entries.append(
            {
                "account_ref": acc_ref,
                "locator": _require_str(entry["locator"], f"{ctx}.locator"),
                "date": _validate_iso_date(entry["date"], f"{ctx}.date"),
                "booking_date": _validate_iso_date(entry["booking_date"], f"{ctx}.booking_date", allow_empty=True),
                "transaction_date": _validate_iso_date(
                    entry["transaction_date"], f"{ctx}.transaction_date", allow_empty=True
                ),
                "value_date": _validate_iso_date(entry["value_date"], f"{ctx}.value_date", allow_empty=True),
                "timestamp": _validate_timestamp(entry["timestamp"], f"{ctx}.timestamp"),
                "amount": _validate_decimal_str(entry["amount"], f"{ctx}.amount"),
                "currency": _validate_currency(entry["currency"], f"{ctx}.currency"),
                "description": _require_str(entry["description"], f"{ctx}.description"),
                "issuer_id": _require_str(entry["issuer_id"], f"{ctx}.issuer_id"),
                "type_raw": _require_str(entry["type_raw"], f"{ctx}.type_raw"),
                "running_balance": _validate_decimal_str(
                    entry["running_balance"], f"{ctx}.running_balance", allow_none=True
                ),
                "status": entry_status,
                "fee": _validate_decimal_str(entry["fee"], f"{ctx}.fee"),
                "original_amount": _validate_decimal_str(
                    entry["original_amount"], f"{ctx}.original_amount", allow_none=True
                ),
                "original_currency": _validate_currency(
                    entry["original_currency"], f"{ctx}.original_currency", allow_empty=True
                ),
                "fx_rate": _validate_decimal_str(entry["fx_rate"], f"{ctx}.fx_rate", allow_none=True),
                "counterparty": _require_str(entry["counterparty"], f"{ctx}.counterparty"),
                "flags": list(raw_flags),
                "meta": dict(raw_meta),
            }
        )

    raw_balances = payload["balances"]
    if not isinstance(raw_balances, list):
        raise ExtractionValidationError("extraction.balances must be a list")
    balances: list[dict[str, str]] = []
    for idx, bal in enumerate(raw_balances):
        ctx = f"extraction.balances[{idx}]"
        if not isinstance(bal, Mapping):
            raise ExtractionValidationError(f"{ctx} must be an object")
        _require_keys(bal, _BALANCE_KEYS, ctx)
        acc_ref = _require_str(bal["account_ref"], f"{ctx}.account_ref", non_empty=True)
        if not _ACCOUNT_REF_RE.fullmatch(acc_ref):
            raise ExtractionValidationError(
                f"{ctx}.account_ref must be a payload-local key matching ^[a-z0-9_-]{{1,16}}$, got {acc_ref!r}"
            )
        if acc_ref not in account_refs:
            raise ExtractionValidationError(f"{ctx}.account_ref {acc_ref!r} not declared in extraction.accounts")
        kind = _require_str(bal["kind"], f"{ctx}.kind")
        if kind not in VALID_BALANCE_KINDS:
            raise ExtractionValidationError(
                f"Invalid {ctx}.kind: {kind!r}; expected one of {sorted(VALID_BALANCE_KINDS)}"
            )
        balances.append(
            {
                "account_ref": acc_ref,
                "kind": kind,
                "date": str(_validate_iso_date(bal["date"], f"{ctx}.date")),
                "amount": str(_validate_decimal_str(bal["amount"], f"{ctx}.amount")),
                "currency": _validate_currency(bal["currency"], f"{ctx}.currency"),
                "locator": _require_str(bal["locator"], f"{ctx}.locator"),
            }
        )

    raw_notes = payload["notes"]
    if not isinstance(raw_notes, list) or not all(isinstance(n, str) for n in raw_notes):
        raise ExtractionValidationError("extraction.notes must be a list of strings")

    raw_feed = payload["feed"]
    feed: dict[str, Any] | None = None
    if raw_feed is not None:
        if not isinstance(raw_feed, Mapping):
            raise ExtractionValidationError("extraction.feed must be an object or null")
        _require_keys(raw_feed, _FEED_KEYS, "extraction.feed")
        if not isinstance(raw_feed["delivered"], dict):
            raise ExtractionValidationError("extraction.feed.delivered must be an object")
        if not isinstance(raw_feed["window"], dict):
            raise ExtractionValidationError("extraction.feed.window must be an object")
        _assert_no_floats(raw_feed["delivered"], "extraction.feed.delivered")
        _assert_no_floats(raw_feed["window"], "extraction.feed.window")
        feed = {
            "since": _require_str(raw_feed["since"], "extraction.feed.since"),
            "newest": _require_str(raw_feed["newest"], "extraction.feed.newest"),
            "delivered": dict(raw_feed["delivered"]),
            "window": dict(raw_feed["window"]),
        }

    projections: list[dict[str, Any]] | None = None
    if "projections" in payload:
        raw_projections = payload["projections"]
        if not isinstance(raw_projections, list):
            raise ExtractionValidationError("extraction.projections must be a list")
        projections = []
        for idx, proj in enumerate(raw_projections):
            ctx = f"extraction.projections[{idx}]"
            if not isinstance(proj, Mapping):
                raise ExtractionValidationError(f"{ctx} must be an object")
            _require_keys(proj, _PROJECTION_KEYS, ctx)
            acc_ref = _require_str(proj["account_ref"], f"{ctx}.account_ref", non_empty=True)
            if not _ACCOUNT_REF_RE.fullmatch(acc_ref):
                raise ExtractionValidationError(
                    f"{ctx}.account_ref must be a payload-local key matching ^[a-z0-9_-]{{1,16}}$, got {acc_ref!r}"
                )
            if acc_ref not in account_refs:
                raise ExtractionValidationError(f"{ctx}.account_ref {acc_ref!r} not declared in extraction.accounts")
            raw_meta = proj["meta"]
            if not isinstance(raw_meta, dict):
                raise ExtractionValidationError(f"{ctx}.meta must be an object")
            _assert_no_floats(raw_meta, f"{ctx}.meta")
            projections.append(
                {
                    "account_ref": acc_ref,
                    "date": str(_validate_iso_date(proj["date"], f"{ctx}.date", allow_empty=True)),
                    "period_label": _require_str(proj["period_label"], f"{ctx}.period_label"),
                    "kind": _require_str(proj["kind"], f"{ctx}.kind", non_empty=True),
                    "amount": str(_validate_decimal_str(proj["amount"], f"{ctx}.amount")),
                    "currency": _validate_currency(proj["currency"], f"{ctx}.currency"),
                    "locator": _require_str(proj["locator"], f"{ctx}.locator"),
                    "meta": dict(raw_meta),
                }
            )

    out: dict[str, Any] = {
        "schema": EXTRACTION_SCHEMA,
        "decoder": decoder,
        "decoder_version": decoder_version,
        "source_sha256": source_sha256,
        "catalog_id": catalog_id,
        "source_kind": source_kind,
        "status": status,
        "error": error,
        "period": {"start": p_start, "end": p_end},
        "accounts": accounts,
        "entries": entries,
        "balances": balances,
        "notes": list(raw_notes),
        "feed": feed,
    }
    if projections is not None:
        out["projections"] = projections
    return out


def make_failed_extraction(
    *,
    decoder: str,
    decoder_version: int,
    source_sha256: str,
    catalog_id: str | None,
    source_kind: str,
    error: str,
    status: str = "failed",
) -> dict[str, Any]:
    """Construct a contract-valid failed or unsupported extraction payload."""
    if status not in ("failed", "unsupported"):
        raise ValueError(f"Expected 'failed' or 'unsupported', got {status!r}")
    return validate_extraction(
        {
            "schema": EXTRACTION_SCHEMA,
            "decoder": decoder,
            "decoder_version": decoder_version,
            "source_sha256": source_sha256,
            "catalog_id": catalog_id,
            "source_kind": source_kind,
            "status": status,
            "error": error or "decoder_error",
            "period": {"start": None, "end": None},
            "accounts": [],
            "entries": [],
            "balances": [],
            "notes": [],
            "feed": None,
        }
    )


def _select_opening_closing(
    balances: Sequence[Mapping[str, Any]],
) -> dict[tuple[str, str], dict[str, Mapping[str, Any]]]:
    """Group opening and closing balances by (account_ref, currency)."""
    grouped: dict[tuple[str, str], dict[str, list[tuple[str, int, Mapping[str, Any]]]]] = {}
    for idx, bal in enumerate(balances):
        kind = str(bal.get("kind") or "")
        if kind not in ("opening", "closing"):
            continue
        key = (str(bal["account_ref"]), str(bal["currency"]))
        slot = grouped.setdefault(key, {"opening": [], "closing": []})
        slot[kind].append((str(bal.get("date") or ""), idx, bal))

    out: dict[tuple[str, str], dict[str, Mapping[str, Any]]] = {}
    for key, slots in grouped.items():
        pair: dict[str, Mapping[str, Any]] = {}
        if slots["opening"]:
            slots["opening"].sort(key=lambda item: (item[0], item[1]))
            pair["opening"] = slots["opening"][0][2]
        if slots["closing"]:
            slots["closing"].sort(key=lambda item: (item[0], item[1]))
            pair["closing"] = slots["closing"][-1][2]
        out[key] = pair
    return out


def _fmt_decimal(value: Decimal) -> str:
    return format(value, "f")


def reconcile(extraction: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Verify opening + sum(booked entries) == closing per (account_ref, currency).

    Single-sided balances (only opening or only closing) are skipped.
    """
    balances = extraction.get("balances") or ()
    entries = extraction.get("entries") or ()
    by_key = _select_opening_closing(balances)

    booked_sums: dict[tuple[str, str], Decimal] = {}
    for entry in entries:
        if str(entry.get("status") or "") != "booked":
            continue
        key = (str(entry["account_ref"]), str(entry["currency"]))
        booked_sums[key] = booked_sums.get(key, Decimal("0")) + Decimal(str(entry["amount"]))

    results: list[dict[str, Any]] = []
    for key in sorted(by_key.keys()):
        pair = by_key[key]
        if "opening" not in pair or "closing" not in pair:
            continue
        account_ref, currency = key
        opening = Decimal(str(pair["opening"]["amount"]))
        closing = Decimal(str(pair["closing"]["amount"]))
        booked_sum = booked_sums.get(key, Decimal("0"))
        expected = opening + booked_sum
        diff = closing - expected
        results.append(
            {
                "account_ref": account_ref,
                "currency": currency,
                "opening": str(pair["opening"]["amount"]),
                "booked_sum": _fmt_decimal(booked_sum),
                "expected_closing": _fmt_decimal(expected),
                "closing": str(pair["closing"]["amount"]),
                "diff": _fmt_decimal(diff),
                "ok": diff == Decimal("0"),
            }
        )
    return results


def continuity(
    extractions_in_period_order: Sequence[Mapping[str, Any]],
    *,
    account_resolver: Callable[[Mapping[str, Any], str], str | None] | None = None,
) -> list[dict[str, Any]]:
    """Verify closing balance of extraction N equals opening balance of N+1 per account+currency.

    When `account_resolver(extraction, account_ref)` is provided, its non-empty return value
    (e.g. a resolved `subaccount_id`) is used as the grouping key; otherwise `balance["subaccount_id"]`
    (if present) or `account_ref` is used. Single-sided pairs where either closing(N) or
    opening(N+1) is absent are skipped.
    """
    streams: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for ext in extractions_in_period_order:
        sha = str(ext.get("source_sha256") or "")
        by_key = _select_opening_closing(ext.get("balances") or ())
        for (acc_ref, currency), pair in by_key.items():
            resolved: str | None = None
            if account_resolver is not None:
                resolved = account_resolver(ext, acc_ref)
            if not resolved:
                sample = pair.get("closing") or pair.get("opening")
                raw_sub = sample.get("subaccount_id") if isinstance(sample, Mapping) else None
                if isinstance(raw_sub, str) and raw_sub.strip():
                    resolved = raw_sub.strip()
            account_key = resolved or acc_ref
            streams.setdefault((account_key, currency), []).append(
                {
                    "source_sha256": sha,
                    "opening": pair.get("opening"),
                    "closing": pair.get("closing"),
                }
            )

    results: list[dict[str, Any]] = []
    for (account_key, currency) in sorted(streams.keys()):
        items = streams[(account_key, currency)]
        for prev_item, next_item in zip(items, items[1:], strict=False):
            prev_closing = prev_item.get("closing")
            next_opening = next_item.get("opening")
            if prev_closing is None or next_opening is None:
                continue
            prev_amt = Decimal(str(prev_closing["amount"]))
            next_amt = Decimal(str(next_opening["amount"]))
            diff = next_amt - prev_amt
            results.append(
                {
                    "account_key": account_key,
                    "currency": currency,
                    "prev_sha256": prev_item["source_sha256"],
                    "next_sha256": next_item["source_sha256"],
                    "prev_closing": str(prev_closing["amount"]),
                    "prev_closing_date": str(prev_closing.get("date") or ""),
                    "next_opening": str(next_opening["amount"]),
                    "next_opening_date": str(next_opening.get("date") or ""),
                    "diff": _fmt_decimal(diff),
                    "ok": diff == Decimal("0"),
                }
            )
    return results
