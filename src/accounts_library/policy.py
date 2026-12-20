"""Declarative per-provider capture policies for statement-fetch and provenance mapping."""

from __future__ import annotations

import calendar
import json
import os
import re
import stat
import threading
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Literal

import yaml

_MIN_PLAUSIBLE_YEAR = 1990
_MAX_PLAUSIBLE_YEAR = 2099

# Anchored date/range patterns so arbitrary numeric substrings (e.g. account numbers or year 2600)
# are never misparsed as valid dates.
_RANGE_SEP = r"(?:_to_|-to-|\.\.|\s+to\s+)"
_RANGE_RE = re.compile(
    rf"(?<!\d)(\d{{4}})-(\d{{2}})-(\d{{2}}){_RANGE_SEP}(\d{{4}})-(\d{{2}})-(\d{{2}})(?!\d)",
    re.IGNORECASE,
)
_YM_RANGE_RE = re.compile(
    rf"(?<!\d)(\d{{4}})-(\d{{2}}){_RANGE_SEP}(\d{{4}})-(\d{{2}})(?!\d)(?!-\d{{2}}(?!\d))",
    re.IGNORECASE,
)
_STRUCTURED_PERIOD_TOK = (
    r"(?:\d{4}-\d{2}-\d{2}(?!\d)"
    r"|\d{4}-\d{2}(?!\d)(?!-\d{2}(?!\d))"
    r"|\d{4}-Q\d+(?!\d))"
)
_COMPACT_DATE_TOK = (
    r"(?:(?:199\d|20\d{2})\d{4}(?!\d)"
    r"|(?:199\d|20\d{2})\d{2}(?!\d)"
    r"|(?:199\d|20\d{2})(?!\d)(?!-\d{2}(?!\d)))"
)
_ANY_DATE_OR_NUM_TOK = (
    rf"(?:{_STRUCTURED_PERIOD_TOK}"
    r"|\d{8}(?!\d)"
    r"|\d{6}(?!\d)"
    r"|\d{4}(?!\d)(?!-\d{2}(?!\d)))"
)
_COMPACT_PAIR_RHS = (
    rf"(?:{_COMPACT_DATE_TOK}"
    r"|\d{8}(?!\d)"
    r"|\d{6}(?!\d))"
)
_UNSUPPORTED_RANGE_RE = re.compile(
    rf"(?<!\d)(?:"
    rf"{_STRUCTURED_PERIOD_TOK}{_RANGE_SEP}{_ANY_DATE_OR_NUM_TOK}"
    rf"|{_ANY_DATE_OR_NUM_TOK}{_RANGE_SEP}{_STRUCTURED_PERIOD_TOK}"
    rf"|{_COMPACT_DATE_TOK}{_RANGE_SEP}{_COMPACT_PAIR_RHS}"
    rf"|{_COMPACT_PAIR_RHS}{_RANGE_SEP}{_COMPACT_DATE_TOK}"
    rf")",
    re.IGNORECASE,
)
_ISO_DATE_RE = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")
_YM_RE = re.compile(r"(?<!\d)(\d{4})-(\d{2})(?!\d)")
_YQ_RE = re.compile(r"(?<!\d)(\d{4})-Q([1-4])(?!\d)", re.IGNORECASE)
_COMPACT_YMD_RE = re.compile(r"(?<!\d)((?:199\d|20\d{2}))(\d{2})(\d{2})(?!\d)")
_YEAR_RE = re.compile(r"^(\d{4})$")


def _validate_ymd(year: int, month: int, day: int) -> str | None:
    if not (_MIN_PLAUSIBLE_YEAR <= year <= _MAX_PLAUSIBLE_YEAR):
        return None
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return None


def parse_period_range(period: str | None) -> tuple[str | None, str | None]:
    """Derive canonical `(period_start, period_end)` YYYY-MM-DD bounds from a period label or filename.

    Strictly validates calendar dates and plausible years (1990..2099).
    Invalid ISO dates (e.g. `2025-02-31`, `2600-01-01`) are rejected without falling through to `YYYY-MM`.
    """
    text = (period or "").strip()
    if not text:
        return None, None

    # 1. Explicit {start}_to_{end} (or .. / " to ") YYYY-MM-DD range
    ranges = list(_RANGE_RE.finditer(text))
    if ranges:
        m = ranges[-1]
        start_iso = _validate_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        end_iso = _validate_ymd(int(m.group(4)), int(m.group(5)), int(m.group(6)))
        if start_iso is not None and end_iso is not None and start_iso <= end_iso:
            return start_iso, end_iso
        return None, None

    # 1a. Explicit {start}_to_{end} (or .. / " to ") YYYY-MM range
    ym_ranges = list(_YM_RANGE_RE.finditer(text))
    if ym_ranges:
        m = ym_ranges[-1]
        y1, m1, y2, m2 = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        if (
            _MIN_PLAUSIBLE_YEAR <= y1 <= _MAX_PLAUSIBLE_YEAR
            and _MIN_PLAUSIBLE_YEAR <= y2 <= _MAX_PLAUSIBLE_YEAR
            and 1 <= m1 <= 12
            and 1 <= m2 <= 12
            and (y1, m1) <= (y2, m2)
        ):
            return date(y1, m1, 1).isoformat(), date(y2, m2, calendar.monthrange(y2, m2)[1]).isoformat()
        return None, None

    # 1b. Reject any mixed-granularity or unsupported range tokens (e.g. 2024-01_to_2024-02-12,
    # 2024-Q1_to_2024-03, 2024-01_to_20240315) before single-date fallback.
    if _UNSUPPORTED_RANGE_RE.search(text):
        return None, None

    # 2. Explicit YYYY-MM-DD token(s)
    iso_matches = list(_ISO_DATE_RE.finditer(text))
    if iso_matches:
        valid_dates: list[str] = []
        for m in iso_matches:
            parsed = _validate_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if parsed is not None:
                valid_dates.append(parsed)
        if not valid_dates:
            # Explicit ISO-like date token was invalid (e.g. 2025-02-31 or 2600-01-01):
            # do NOT fall through to YYYY-MM.
            return None, None
        return None, valid_dates[-1]

    # 3. YYYY-MM token(s)
    ym_matches = list(_YM_RE.finditer(text))
    if ym_matches:
        valid_ym: list[tuple[int, int]] = []
        for m in ym_matches:
            y, mo = int(m.group(1)), int(m.group(2))
            if _MIN_PLAUSIBLE_YEAR <= y <= _MAX_PLAUSIBLE_YEAR and 1 <= mo <= 12:
                valid_ym.append((y, mo))
        if not valid_ym:
            return None, None
        y, mo = valid_ym[-1]
        return date(y, mo, 1).isoformat(), date(y, mo, calendar.monthrange(y, mo)[1]).isoformat()

    # 4. YYYY-Q[1-4] token(s)
    yq_matches = list(_YQ_RE.finditer(text))
    if yq_matches:
        valid_yq: list[tuple[int, int]] = []
        for m in yq_matches:
            y, q = int(m.group(1)), int(m.group(2))
            if _MIN_PLAUSIBLE_YEAR <= y <= _MAX_PLAUSIBLE_YEAR:
                valid_yq.append((y, q))
        if not valid_yq:
            return None, None
        y, q = valid_yq[-1]
        start_m = (q - 1) * 3 + 1
        end_m = q * 3
        return date(y, start_m, 1).isoformat(), date(y, end_m, calendar.monthrange(y, end_m)[1]).isoformat()

    # 5. Compact YYYYMMDD token(s) (e.g. statement_20261203.pdf)
    compact_matches = list(_COMPACT_YMD_RE.finditer(text))
    if compact_matches:
        valid_compact: list[str] = []
        for m in compact_matches:
            parsed = _validate_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if parsed is not None:
                valid_compact.append(parsed)
        if valid_compact:
            return None, valid_compact[-1]

    # 6. Exact bare year
    yr = _YEAR_RE.fullmatch(text)
    if yr:
        y = int(yr.group(1))
        if _MIN_PLAUSIBLE_YEAR <= y <= _MAX_PLAUSIBLE_YEAR:
            return date(y, 1, 1).isoformat(), date(y, 12, 31).isoformat()
        return None, None

    return None, None


def parse_period_end(period: str | None) -> str | None:
    """Derive a canonical YYYY-MM-DD period_end from a period label or filename range."""
    _, end = parse_period_range(period)
    return end


def normalize_first_of_month_statement_period(
    period_start: str | None,
    period_end: str | None,
    artifact_family: str,
) -> tuple[str | None, str | None, str | None]:
    """Map single-date monthly statements issued on the 1st of a month back to prior month-end.

    Some banks date a prior-month consolidated statement on the 1st of the following month
    (e.g. ``2026-04-01`` for March). Normalizing ``period_end`` to ``2026-03-31`` (while
    returning the original ``issue_date`` for provenance) keeps both ``document_month_span``
    and ``_COVERS_MONTH_SQL`` aligned on the actual covered month.

    Returns ``(period_start, period_end, statement_issue_date_or_None)``.
    """
    if period_start is not None or not period_end:
        return period_start, period_end, None
    if (artifact_family or "").strip().lower() not in ("estatement", "credit_card_statement"):
        return period_start, period_end, None
    if not re.fullmatch(r"\d{4}-\d{2}-01", period_end):
        return period_start, period_end, None
    try:
        parsed = date.fromisoformat(period_end)
    except ValueError:
        return period_start, period_end, None
    prior_end = (parsed - timedelta(days=1)).isoformat()
    return None, prior_end, period_end


@dataclass(frozen=True)
class ProviderCapturePolicy:
    provider: str
    display_name: str
    default_artifacts: tuple[str, ...]
    opt_in_artifacts: tuple[str, ...] = ()
    archive_artifacts: tuple[str, ...] = ()
    artifacts: tuple[dict[str, Any], ...] = ()
    default_options: tuple[tuple[str, Any], ...] = ()
    archive_options: tuple[tuple[str, Any], ...] = ()
    default_cadence: str = "monthly"
    supports_auto_widen: bool = True
    target_kind: Literal["web", "android"] = "web"
    notes: str = ""

    def artifacts_for_mode(self, mode: str = "standard") -> tuple[str, ...]:
        if (mode or "standard").strip().lower() == "archive" and self.archive_artifacts:
            seen: list[str] = []
            for a in (*self.default_artifacts, *self.archive_artifacts):
                if a not in seen:
                    seen.append(a)
            return tuple(seen)
        return self.default_artifacts

    def options_for_mode(self, mode: str = "standard") -> dict[str, Any]:
        opts = dict(self.default_options)
        if (mode or "standard").strip().lower() == "archive" and self.archive_options:
            opts.update(self.archive_options)
        return opts

    def has_archive_mode(self) -> bool:
        return bool(self.archive_artifacts or self.archive_options)


DEFAULT_CAPTURE_POLICIES: dict[str, ProviderCapturePolicy] = {}


def _coerce_tuple_str(val: Any) -> tuple[str, ...]:
    if not val:
        return ()
    if isinstance(val, (list, tuple)):
        return tuple(str(x).strip() for x in val if str(x).strip())
    return ()


def _coerce_options(val: Any) -> tuple[tuple[str, Any], ...]:
    if isinstance(val, dict):
        return tuple((str(k), v) for k, v in val.items())
    if isinstance(val, (list, tuple)):
        out: list[tuple[str, Any]] = []
        for item in val:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                out.append((str(item[0]), item[1]))
        return tuple(out)
    return ()


def _coerce_positive_int_or_none(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        iv = int(val)
        return iv if iv > 0 else None
    except (TypeError, ValueError):
        return None


def _coerce_artifacts(val: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(val, (list, tuple)):
        return ()
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in val:
        if not isinstance(item, dict):
            continue
        aid = str(item.get("id") or "").strip()
        if not aid or aid in seen_ids:
            continue
        seen_ids.add(aid)
        entry: dict[str, Any] = {"id": aid}
        raw_pm = str(item.get("period_mode") or "").strip().lower()
        if raw_pm in ("listing", "range", "single_period"):
            entry["period_mode"] = raw_pm
        raw_cad = str(item.get("cadence") or "").strip().lower()
        if raw_cad:
            entry["cadence"] = raw_cad
        max_lb = _coerce_positive_int_or_none(item.get("max_lookback_days"))
        if max_lb is not None:
            entry["max_lookback_days"] = max_lb
        max_span = _coerce_positive_int_or_none(item.get("max_span_days"))
        if max_span is not None:
            entry["max_span_days"] = max_span
        if "content_addressed" in item:
            entry["content_addressed"] = bool(item["content_addressed"])
        if "archive" in item:
            entry["archive"] = bool(item["archive"])
        if "default" in item:
            entry["default"] = bool(item["default"])
        out.append(entry)
    return tuple(out)


_CAPTURE_POLICIES_CACHE_LOCK = threading.Lock()
_CAPTURE_POLICIES_CACHE: dict[str, tuple[tuple[int, int], dict[str, ProviderCapturePolicy]]] = {}


def load_capture_policies(path: Path | str | None = None) -> dict[str, ProviderCapturePolicy]:
    """Load provider capture policies from a YAML or JSON file (defaults to `AL_CAPTURE_POLICIES_PATH`).

    Results are cached per resolved path and `(st_mtime_ns, st_size)` so repeated per-account lookups
    do not re-parse the YAML file on every request.
    """
    raw_path = str(path).strip() if path is not None else os.environ.get("AL_CAPTURE_POLICIES_PATH", "").strip()
    if not raw_path:
        return {}
    p = Path(raw_path)
    try:
        st = p.stat()
    except OSError:
        return {}
    if not stat.S_ISREG(st.st_mode):
        return {}
    cache_key = str(p)
    sig = (st.st_mtime_ns, st.st_size)
    with _CAPTURE_POLICIES_CACHE_LOCK:
        cached = _CAPTURE_POLICIES_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return dict(cached[1])
    text = p.read_text(encoding="utf-8")
    parsed = json.loads(text) if p.suffix.lower() == ".json" else yaml.safe_load(text)
    if not isinstance(parsed, dict):
        return {}
    entries = parsed.get("providers") if isinstance(parsed.get("providers"), dict) else parsed
    out: dict[str, ProviderCapturePolicy] = {}
    for raw_key, spec in entries.items():
        if not isinstance(spec, dict):
            continue
        provider_id = str(spec.get("provider") or raw_key).strip().lower()
        if not provider_id:
            continue
        tk = str(spec.get("target_kind") or "web").strip().lower()
        target_kind: Literal["web", "android"] = "android" if tk == "android" else "web"
        out[provider_id] = ProviderCapturePolicy(
            provider=provider_id,
            display_name=str(spec.get("display_name") or provider_id),
            default_artifacts=_coerce_tuple_str(spec.get("default_artifacts")),
            opt_in_artifacts=_coerce_tuple_str(spec.get("opt_in_artifacts")),
            archive_artifacts=_coerce_tuple_str(spec.get("archive_artifacts")),
            artifacts=_coerce_artifacts(spec.get("artifacts")),
            default_options=_coerce_options(spec.get("default_options")),
            archive_options=_coerce_options(spec.get("archive_options")),
            default_cadence=str(spec.get("default_cadence") or "monthly").strip().lower() or "monthly",
            supports_auto_widen=bool(spec.get("supports_auto_widen", True)),
            target_kind=target_kind,
            notes=str(spec.get("notes") or ""),
        )
    with _CAPTURE_POLICIES_CACHE_LOCK:
        _CAPTURE_POLICIES_CACHE[cache_key] = (sig, dict(out))
    return out


def get_capture_policies() -> dict[str, ProviderCapturePolicy]:
    """Return active capture policies (`DEFAULT_CAPTURE_POLICIES` merged with `AL_CAPTURE_POLICIES_PATH`)."""
    loaded = load_capture_policies()
    if not loaded:
        return dict(DEFAULT_CAPTURE_POLICIES)
    return {**DEFAULT_CAPTURE_POLICIES, **loaded}


# Filename words that mark a spreadsheet as a list of account movements rather than a generic workbook.
_MOVEMENT_EXPORT_TOKENS = frozenset({"movements", "transactions", "activity"})


def classify_artifact_family(provenance: dict[str, Any], filename: str) -> str:
    kind = str(provenance.get("kind") or "").lower()
    doc_type = str(provenance.get("doc_type") or "").lower()
    artifact = str(provenance.get("artifact_id") or provenance.get("artifact") or "").lower()
    channel = str(provenance.get("channel") or "").lower()
    lower_name = (filename or "").lower()
    norm_name = lower_name.replace("_", "-")

    # 1. Secondary notes / email JSONs and raster screenshots always win over filename keywords.
    if lower_name.endswith(".md") or (lower_name.endswith(".json") and "email" in lower_name):
        return "note"
    if lower_name.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif", ".heic")):
        return "screenshot"
    # 2. Automated Synci JSON captures always stay synci_capture.
    if "synci" in channel or "synci" in lower_name:
        return "synci_capture"
    # 2b. Explicit broker-report, custody-report, and account-opening matches (before generic spreadsheet -> csv).
    if "broker-report" in kind or "broker-report" in norm_name:
        return "broker_report"
    if "custody-report" in kind or "custody-report" in norm_name:
        return "holdings"
    if "account-opening" in kind or "account-opening" in norm_name:
        return "legal"
    # 3. Spreadsheets & structured bank exports (before card/distribution/statement heuristics).
    if lower_name.endswith((".csv", ".xls", ".xlsx")) or artifact == "csv":
        if "pos-exp" in norm_name or "asset-class-distribution" in norm_name:
            return "holdings"
        name_tokens = set(re.split(r"[^a-z0-9]+", norm_name))
        if (
            "trx-exp" in norm_name
            or "account-bookings" in norm_name
            or name_tokens & _MOVEMENT_EXPORT_TOKENS
            or kind
            in {
                "mortgage-loan",
                "card-movements",
                "term-deposit",
                "current-account-eur",
                "current-account-usd",
                "current",
                "savings",
                "current-account",
            }
        ):
            return "transactions_csv"
        return "csv"
    # 4. Private-fund notices, tax, audit, and explicit legal provenance.
    if "capital-call" in kind or "capital-call" in norm_name:
        return "capital_call"
    if "distribution" in kind or ("distribution" in norm_name and "asset-class-distribution" not in norm_name):
        return "distribution"
    if (
        "tax" in kind
        or "fiscal" in kind
        or re.search(r"(?<![a-z0-9])k-1(?![a-z0-9])", norm_name)
        or re.search(r"(?<![a-z])tax(?![a-z])", norm_name)
        or "steuer" in lower_name
    ):
        return "tax"
    if "audit" in kind:
        return "audit"
    if "legal" in kind:
        return "legal"
    # 5. Trade confirmations (incl. contract notes, before legal 'contract' matching).
    if (
        re.search(r"_trd\d{4}", lower_name)
        or "effekten" in lower_name
        or "contract-note" in norm_name
        or "trade" in kind
    ):
        return "trade_confirmation"
    # 6. Explicit payment/transfer advices and card payment/fee notices (before card/broker/quarterly heuristics).
    if (
        re.search(r"_pay\d{4}", lower_name)
        or "advice" in doc_type
        or "advice" in lower_name
        or "aviso" in kind
        or "aviso" in lower_name
        or "inbox-document" in kind
        or "inbox-document" in norm_name
        or "card-payment" in norm_name
        or "direct-debit" in norm_name
        or "annual-fee-invoice" in norm_name
        or "quarterly-fees" in norm_name
    ):
        return "advice"
    # 7. Credit card statements (excluding signed applications/instructions/notices/agreements).
    _card_non_stmt = (
        "agreement",
        "contract",
        "application",
        "instruction",
        "priority-pass",
        "fee-change",
        "-notice",
        "-signed",
    )
    if not any(tok in norm_name for tok in _card_non_stmt) and (
        "kreditkarte" in lower_name
        or "credit-card" in norm_name
        or "amex" in lower_name
    ):
        return "credit_card_statement"
    if "quarterly" in kind or "quarterly" in lower_name:
        return "quarterly"
    # 8. Broker reports (XML flex/edata exports or explicit broker-report/ibkr-flex/depot files;
    # never match bank wire debit/credit advices merely referencing 'ibkr' as counterparty).
    if (
        "broker-report" in kind
        or "broker-report" in norm_name
        or "ibkr-flex" in norm_name
        or "flex-query" in norm_name
        or "depot" in lower_name
        or lower_name.endswith(".xml")
    ):
        return "broker_report"
    # 9. Holdings / portfolio snapshots & overviews.
    if (
        "holdings" in kind
        or "holdings" in lower_name
        or "portfolio-overview" in norm_name
        or "portfolio-snapshot" in norm_name
        or "asset-class-distribution" in norm_name
        or "bestandsaufstellung" in lower_name
    ):
        return "holdings"
    if kind == "nav" or kind.startswith("nav-") or "-nav" in norm_name:
        return "nav"
    if (
        artifact == "estatement"
        or "statement" in doc_type
        or "statement" in kind
        or "statement" in lower_name
        or "extracto" in kind
        or "extracto" in lower_name
        or "kontoauszug" in lower_name
        or "finanzuebersicht" in lower_name
        or "kontoabrechnung" in lower_name
        or re.search(r"_(?:acc|cls|sea)\d{4}", lower_name)
    ):
        return "estatement"
    # 10. Legal, onboarding, setup, terms, and formal bank notices.
    if any(
        tok in norm_name
        for tok in (
            "account-opening",
            "account-closing",
            "credit-approval",
            "crs-fatca",
            "fatca",
            "biometric",
            "smft-setup",
            "sftp-setup",
            "e-services-authorisation",
            "tranche",
            "lombard",
            "bedingungen",
            "konditionen",
            "crm00",
            "client-information",
            "services-confirmation",
            "investment-proposal",
            "subscription-order",
            "rates-eur",
            "priority-pass",
            "fee-change",
            "application",
            "instruction",
            "-signed",
            "agreement",
            "contract",
        )
    ):
        return "legal"
    # 11. Bank transaction/income/interest advices (dividends, fiduciary, fixed advances, wire debit/credit).
    if "card" not in norm_name and any(
        tok in norm_name
        for tok in (
            "dividend",
            "coupon",
            "interest",
            "fiduciary",
            "fixed-advance",
            "repayment",
            "redemption",
            "rollover",
            "maturity",
            "-credit-",
            "-debit-",
        )
    ):
        return "advice"
    return "other"


def resolve_owner_scope(
    provenance: dict[str, Any],
    *,
    actor: str,
    explicit_scope: str | None = None,
    default_personal: bool = False,
) -> str:
    """Resolve person-free visibility scope (`ledger` | `private`), rejecting `restricted` for humans."""
    clean_actor = (actor or "").strip().lower()
    if explicit_scope is not None:
        cleaned = explicit_scope.strip().lower()
        if cleaned in {"ledger", "joint", "shared"}:
            return "ledger"
        if cleaned in {"private", "personal", "private_unscoped"}:
            return "private"
        if cleaned == "restricted":
            raise PermissionError(f"Human actor {clean_actor!r} cannot assign owner_scope='restricted'.")
        if cleaned:
            raise ValueError(f"Invalid owner_scope: {cleaned!r}")
    owner = str(provenance.get("owner") or "").strip().lower()
    if owner in {"ledger", "joint", "shared"}:
        return "ledger"
    if owner == "restricted":
        raise PermissionError(f"Human actor {clean_actor!r} cannot upload provenance owner='restricted'.")
    if owner in {"private", "personal", "private_unscoped"}:
        return "private"
    return "private" if default_personal else "ledger"


def resolve_account_id(
    provider: str,
    *,
    owner_scope: str,
    actor: str,
    provenance: dict[str, Any],
    explicit_account_id: str | None = None,
) -> str:
    """Derive a canonical account_id consistently across /api/upload, /internal/ingest, and noVNC."""
    if explicit_account_id and explicit_account_id.strip():
        return explicit_account_id.strip()
    prov_acct = str(provenance.get("account_id") or "").strip()
    if prov_acct:
        return prov_acct
    rel_slug = str(provenance.get("rel") or "").strip().lower()
    if owner_scope in {"ledger", "joint"}:
        return f"{provider}:ledger:{rel_slug or 'shared'}"
    return f"{provider}:{actor}:{rel_slug or 'default'}"
