"""Statement requirements: the statements one account must have, each on its own schedule.

A requirement names one kind of statement (``current``, ``savings``, ``usd`` ...). A document
counts for a requirement when, in this order:

1. it was assigned to the requirement explicitly, else
2. exactly one requirement has a matcher whose structured facts (export type, sub-account,
   currency, kind) all equal the document's recorded facts, else
3. its filename shape equals the shape of documents that were explicitly assigned, and every
   such example points to the same requirement.

A document that structurally matches two requirements counts for neither (``ambiguous``).
Nothing here matches on free-form filename patterns; filenames only ever generalise from
examples a person confirmed.
"""

from __future__ import annotations

import re
import statistics
from collections.abc import Iterable, Mapping
from datetime import date
from typing import Any

from accounts_library.periods import document_closings, parse_iso_date

_REQ_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_CCY_RE = re.compile(r"^[A-Z]{3}$")
RESERVED_REQUIREMENT_IDS: frozenset[str] = frozenset({"none", "shared", "all", "unreadable"})
REQUIREMENT_CADENCES: tuple[str, ...] = ("monthly", "quarterly", "annual")
EVIDENCE_MODES: tuple[str, ...] = ("official", "export")
EVIDENCE_SOURCES: tuple[str, ...] = ("set", "derived")
OFFICIAL_ARTIFACT_FAMILIES: frozenset[str] = frozenset(
    {"estatement", "credit_card_statement", "broker_report", "quarterly"}
)
MATCHER_FIELDS: tuple[str, ...] = ("artifact", "rel", "currency", "kind")
REQUIREMENT_STORAGE_KEYS: frozenset[str] = frozenset(
    {"id", "label", "cadence", "lag_months", "match", "clean_check_artifacts", "quiet_evidence"}
)
_REQUIREMENT_KEYS = REQUIREMENT_STORAGE_KEYS | {"evidence", "evidence_source"}
MAX_REQUIREMENTS = 12
MAX_ASSIGN_DOCUMENTS = 5000
# Stand-in for an account whose stored list cannot be read: nothing satisfies it, so it reads missing.
UNREADABLE_REQUIREMENT: dict[str, Any] = {
    "id": "unreadable",
    "label": "Requirements unreadable",
    "cadence": "",
    "lag_months": None,
    "match": [],
    "clean_check_artifacts": [],
    "quiet_evidence": "",
}
MAX_LAG_MONTHS = 36

_FORMAT_SUFFIX_RE = re.compile(r"[-_](csv|pdf|json|xlsx|xls|ofx|qif|xml)$")
_FORMAT_NAMES = frozenset({"csv", "pdf", "json", "xlsx", "xls", "ofx", "qif", "xml", ""})
_MONTH_RE = re.compile(r"(?<![a-z])(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)(?![a-z])")
# Words that name a product; the first hit in a group's text names the suggested requirement.
_PRODUCT_WORDS: tuple[tuple[str, str], ...] = (
    ("savings", "savings"),
    ("saving", "savings"),
    ("saver", "savings"),
    ("current", "current"),
    ("checking", "current"),
    ("mortgage", "loan"),
    ("loan", "loan"),
    ("deposit", "deposit"),
    ("card", "card"),
    ("crypto", "crypto"),
    ("commodities", "commodities"),
    ("invest", "invest"),
    ("investment", "invest"),
    ("holdings", "holdings"),
    ("nav", "nav"),
    ("quarterly", "quarterly"),
    ("monthly", "monthly"),
    # Weakest guess: "account statement" usually means the main account.
    ("account", "current"),
)
_SUGGEST_MAX_GROUPS = 24
_SUGGEST_ACTIVE_DAYS = 400
# More distinct period ends than this inside the active window is a continuous feed, not a statement series.
_SUGGEST_FEED_PERIODS = 24


def _clean_str(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def normalize_evidence(value: Any, *, req_id: str = "") -> str:
    """Validate an optional evidence mode (``official``, ``export``, or empty for derived)."""
    if value is not None and not isinstance(value, str):
        suffix = f" for {req_id}" if req_id else ""
        raise ValueError(f"invalid evidence{suffix}: {value!r} (expected one of: {', '.join(EVIDENCE_MODES)})")
    clean = _clean_str(value).lower()
    if not clean:
        return ""
    if clean not in EVIDENCE_MODES:
        suffix = f" for {req_id}" if req_id else ""
        raise ValueError(f"invalid evidence{suffix}: {value!r} (expected one of: {', '.join(EVIDENCE_MODES)})")
    return clean


def is_official_document(
    doc: Mapping[str, Any],
    *,
    capabilities: Mapping[str, Any] | None = None,
) -> bool:
    """True when ``doc`` is an official provider document (PDF in an official statement family/category)."""
    from accounts_library.coverage_timeline import document_evidence_class

    return document_evidence_class(doc, capabilities=capabilities) == "official"


def _counts_as_official(doc: Mapping[str, Any], *, today_iso: str) -> bool:
    """True when ``doc`` counts as official evidence as of ``today_iso``."""
    role = str(doc.get("accounting_role") or "")
    pe = parse_iso_date(str(doc.get("period_end") or ""))
    today_d = parse_iso_date(today_iso)
    return (
        role in ("bind", "archive")
        and is_official_document(doc)
        and pe is not None
        and (today_d is None or pe <= today_d)
    )


def _normalize_matcher(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise ValueError("each matcher must be an object")
    unknown = sorted(set(raw) - set(MATCHER_FIELDS))
    if unknown:
        raise ValueError(f"unknown matcher field(s): {', '.join(unknown)}")
    out: dict[str, str] = {}
    for field in MATCHER_FIELDS:
        value = _clean_str(raw.get(field))
        if not value:
            continue
        if field == "currency":
            value = value.upper()
            if not _CCY_RE.fullmatch(value):
                raise ValueError(f"invalid matcher currency: {raw.get(field)!r}")
        elif field in ("artifact", "kind"):
            value = value.lower()
        out[field] = value
    if not out:
        raise ValueError("a matcher needs at least one of: " + ", ".join(MATCHER_FIELDS))
    return out


def normalize_requirements(raw: Any, *, allow_evidence_fields: bool = True) -> list[dict[str, Any]]:
    """Validate and normalise a requirement list; raise ValueError on anything malformed."""
    if raw in (None, ""):
        return []
    if not isinstance(raw, list):
        raise ValueError("requirements must be a list")
    if len(raw) > MAX_REQUIREMENTS:
        raise ValueError(f"at most {MAX_REQUIREMENTS} requirements per account")
    allowed_keys = _REQUIREMENT_KEYS if allow_evidence_fields else REQUIREMENT_STORAGE_KEYS
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("each requirement must be an object")
        unknown = sorted(set(item) - allowed_keys)
        if unknown:
            raise ValueError(f"unknown requirement field(s): {', '.join(unknown)}")
        req_id = _clean_str(item.get("id")).lower()
        if not _REQ_ID_RE.fullmatch(req_id) or req_id in RESERVED_REQUIREMENT_IDS:
            raise ValueError(f"invalid requirement id: {item.get('id')!r}")
        if req_id in seen:
            raise ValueError(f"duplicate requirement id: {req_id}")
        seen.add(req_id)
        cadence = _clean_str(item.get("cadence")).lower()
        if cadence and cadence not in REQUIREMENT_CADENCES:
            raise ValueError(f"invalid cadence for {req_id}: {item.get('cadence')!r}")
        lag_raw = item.get("lag_months")
        lag: int | None
        if lag_raw in (None, ""):
            lag = None
        else:
            try:
                lag = int(lag_raw)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid lag_months for {req_id}") from exc
            if lag < 0 or lag > MAX_LAG_MONTHS:
                raise ValueError(f"lag_months for {req_id} must be 0..{MAX_LAG_MONTHS}")
        raw_match = item.get("match") or []
        if not isinstance(raw_match, list):
            raise ValueError(f"match for {req_id} must be a list")
        matchers = [_normalize_matcher(m) for m in raw_match]
        raw_clean = item.get("clean_check_artifacts") or []
        if not isinstance(raw_clean, list):
            raise ValueError(f"clean_check_artifacts for {req_id} must be a list")
        clean_arts: list[str] = []
        for art in raw_clean:
            value = _clean_str(art)
            if value and value not in clean_arts:
                clean_arts.append(value)
        quiet = _clean_str(item.get("quiet_evidence"))
        if quiet:
            kind, _, ccy = quiet.partition(":")
            ccy = ccy.strip().upper()
            if kind.strip().lower() != "zero_balance" or not _CCY_RE.fullmatch(ccy):
                raise ValueError(f"invalid quiet_evidence for {req_id}: {quiet!r} (expected zero_balance:CCY)")
            quiet = f"zero_balance:{ccy}"
        raw_evidence_source = item.get("evidence_source")
        if raw_evidence_source is not None and not isinstance(raw_evidence_source, str):
            raise ValueError(
                f"invalid evidence_source for {req_id}: {raw_evidence_source!r} "
                f"(expected one of: {', '.join(EVIDENCE_SOURCES)})"
            )
        evidence_source = _clean_str(raw_evidence_source).lower()
        if evidence_source and evidence_source not in EVIDENCE_SOURCES:
            raise ValueError(
                f"invalid evidence_source for {req_id}: {raw_evidence_source!r} "
                f"(expected one of: {', '.join(EVIDENCE_SOURCES)})"
            )
        evidence = normalize_evidence(item.get("evidence"), req_id=req_id)
        if evidence_source == "set" and not evidence:
            raise ValueError(f"evidence_source 'set' requires evidence for {req_id}")
        if evidence_source == "derived":
            evidence = ""
        label = _clean_str(item.get("label")) or req_id.replace("-", " ").replace("_", " ").title()
        entry: dict[str, Any] = {
            "id": req_id,
            "label": label[:40],
            "cadence": cadence,
            "lag_months": lag,
            "match": matchers,
            "clean_check_artifacts": clean_arts,
            "quiet_evidence": quiet,
        }
        if evidence:
            entry["evidence"] = evidence
        out.append(entry)
    return out


def zero_balance_currency(requirement: Mapping[str, Any]) -> str:
    """Currency whose zero feed balance counts as quiet evidence, or '' when not opted in."""
    quiet = str(requirement.get("quiet_evidence") or "")
    return quiet.partition(":")[2] if quiet.startswith("zero_balance:") else ""


def requirement_currency(requirement: Mapping[str, Any]) -> str:
    """The single currency a requirement is about, or '' when it is not currency-specific."""
    ccys = {m["currency"] for m in requirement.get("match") or () if m.get("currency")}
    zero = zero_balance_currency(requirement)
    if zero:
        ccys.add(zero)
    return next(iter(ccys)) if len(ccys) == 1 else ""


def _prov_value(prov: Mapping[str, Any] | None, *keys: str) -> str:
    if not isinstance(prov, Mapping):
        return ""
    meta = prov.get("meta") if isinstance(prov.get("meta"), Mapping) else {}
    for key in keys:
        for source in (prov, meta):
            value = source.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
    return ""


def document_facts(
    provenance: Mapping[str, Any] | None,
    parent_provenance: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Structured facts recorded on a document, falling back per field to its parent document."""

    def pick(*keys: str) -> str:
        return _prov_value(provenance, *keys) or _prov_value(parent_provenance, *keys)

    return {
        "artifact": pick("artifact_id", "artifact").lower(),
        "rel": pick("rel"),
        "currency": pick("currency").upper(),
        "kind": pick("kind").lower(),
    }


def matcher_matches(matcher: Mapping[str, str], facts: Mapping[str, str]) -> bool:
    """True when every field the matcher names equals the document's recorded fact exactly."""
    return bool(matcher) and all(str(facts.get(field) or "") == value for field, value in matcher.items())


def filename_shape(filename: str) -> str:
    """Filename with dates, numbers, month names and the extension removed (e.g. ``bank-savings-statement``)."""
    text = (filename or "").lower()
    text = re.sub(r"\.[a-z0-9]{2,5}$", "", text)
    text = re.sub(r"\d{4}-\d{2}-\d{2}", " ", text)
    text = re.sub(r"\d+", " ", text)
    text = _MONTH_RE.sub(" ", text)
    tokens = [t for t in re.split(r"[^a-z]+", text) if t and t != "to"]
    return "-".join(tokens)


def resolve_documents(
    requirements: list[dict[str, Any]],
    docs: Iterable[Mapping[str, Any]],
    assignments: Mapping[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Resolve each document to at most one requirement.

    ``docs`` rows need ``document_id``, ``filename`` and ``facts``. Returns
    ``{document_id: {"requirement_id": id | None, "via": "assigned" | "match" | "learned" | None,
    "ambiguous": bool}}``.
    """
    known = {r["id"] for r in requirements} - RESERVED_REQUIREMENT_IDS
    explicit = {str(k): str(v) for k, v in (assignments or {}).items() if str(v) in known}
    rows = list(docs)
    out: dict[str, dict[str, Any]] = {}
    learned: dict[str, set[str]] = {}
    pending: list[Mapping[str, Any]] = []
    for doc in rows:
        doc_id = str(doc["document_id"])
        assigned = explicit.get(doc_id)
        if assigned:
            out[doc_id] = {"requirement_id": assigned, "via": "assigned", "ambiguous": False}
            shape = filename_shape(str(doc.get("filename") or ""))
            if shape:
                learned.setdefault(shape, set()).add(assigned)
            continue
        facts = doc.get("facts") or {}
        hits = [r["id"] for r in requirements if any(matcher_matches(m, facts) for m in r["match"])]
        if len(hits) == 1:
            out[doc_id] = {"requirement_id": hits[0], "via": "match", "ambiguous": False}
        elif hits:
            out[doc_id] = {"requirement_id": None, "via": None, "ambiguous": True}
        else:
            pending.append(doc)
    for doc in pending:
        shape = filename_shape(str(doc.get("filename") or ""))
        targets = learned.get(shape) if shape else None
        if targets and len(targets) == 1:
            out[str(doc["document_id"])] = {"requirement_id": next(iter(targets)), "via": "learned", "ambiguous": False}
        else:
            out[str(doc["document_id"])] = {"requirement_id": None, "via": None, "ambiguous": False}
    return out


def derive_requirement_evidence_modes(
    requirements: list[dict[str, Any]],
    docs: Iterable[Mapping[str, Any]],
    assignments: Mapping[str, str] | None = None,
    *,
    today_iso: str | None = None,
    resolved: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, str]:
    """Derive ``official`` vs ``export`` per requirement from the documents that resolve to it.

    A requirement defaults to ``official`` when at least one official document (role ``bind`` or
    ``archive``, with ``period_end`` on or before ``today_iso``) resolves to it, otherwise ``export``.
    """
    as_of_iso = today_iso or date.today().isoformat()
    rows = list(docs)
    res_map = resolved if resolved is not None else resolve_documents(requirements, rows, assignments)
    has_official: set[str] = set()
    for doc in rows:
        if not _counts_as_official(doc, today_iso=as_of_iso):
            continue
        req_id = res_map[str(doc["document_id"])]["requirement_id"]
        if req_id is not None:
            has_official.add(req_id)
    return {r["id"]: ("official" if r["id"] in has_official else "export") for r in requirements}


def requirement_evidence(
    requirements: list[dict[str, Any]],
    docs: Iterable[Mapping[str, Any]],
    assignments: Mapping[str, str] | None,
    *,
    today_iso: str,
    statement_families: Iterable[str],
) -> dict[str, Any]:
    """Per requirement: newest qualifying document; plus account-wide uncounted statements.

    ``docs`` rows additionally need ``period_start``, ``period_end``, ``artifact_family``, ``accounting_role`` and
    ``source_mime``.
    """
    families = frozenset(statement_families)
    rows = list(docs)
    resolved = resolve_documents(requirements, rows, assignments)
    derived = derive_requirement_evidence_modes(
        requirements, rows, assignments, today_iso=today_iso, resolved=resolved
    )

    official_artifacts: dict[str, set[str]] = {r["id"]: set() for r in requirements}
    for doc in rows:
        if not _counts_as_official(doc, today_iso=today_iso):
            continue
        req_id = resolved[str(doc["document_id"])]["requirement_id"]
        if req_id is not None:
            art = _clean_str((doc.get("facts") or {}).get("artifact")).lower()
            if art:
                official_artifacts[req_id].add(art)

    effective_evidence: dict[str, str] = {}
    effective_source: dict[str, str] = {}
    for r in requirements:
        req_id = r["id"]
        explicit = _clean_str(r.get("evidence")).lower()
        source = _clean_str(r.get("evidence_source")).lower()
        if explicit in EVIDENCE_MODES and source != "derived":
            effective_evidence[req_id] = explicit
            effective_source[req_id] = "set"
        else:
            effective_evidence[req_id] = derived.get(req_id, "export")
            effective_source[req_id] = "derived"

    per_req: dict[str, dict[str, Any]] = {
        r["id"]: {
            "latest_statement_end": None,
            "latest_statement_filename": None,
            "document_closings": set(),
            "document_count": 0,
            "evidence": effective_evidence[r["id"]],
            "evidence_source": effective_source[r["id"]],
            "official_artifacts": sorted(official_artifacts[r["id"]]),
        }
        for r in requirements
    }
    ambiguous = 0
    unassigned = 0
    unassigned_latest: str | None = None
    today_d = parse_iso_date(today_iso)
    for doc in rows:
        role = str(doc.get("accounting_role") or "")
        if role == "skip":
            continue
        res = resolved[str(doc["document_id"])]
        pe = parse_iso_date(str(doc.get("period_end") or ""))
        period_end = pe.isoformat() if pe is not None else ""
        valid_period = pe is not None and (today_d is None or pe <= today_d)
        export_grade = role == "bind" and str(doc.get("artifact_family") or "") in families and valid_period
        official_grade = _counts_as_official(doc, today_iso=today_iso)
        req_id = res["requirement_id"]
        if req_id is None:
            statement_grade = export_grade or official_grade
            if statement_grade and res["ambiguous"]:
                ambiguous += 1
            elif statement_grade:
                unassigned += 1
                if unassigned_latest is None or period_end > unassigned_latest:
                    unassigned_latest = period_end
            continue
        slot = per_req[req_id]
        slot["document_count"] += 1
        counts = official_grade if effective_evidence[req_id] == "official" else export_grade
        if counts and pe is not None and today_d is not None:
            started = parse_iso_date(str(doc.get("period_start") or ""))
            slot["document_closings"].update(d.isoformat() for d in document_closings(started, pe, until=today_d))
        if counts and (slot["latest_statement_end"] is None or period_end > slot["latest_statement_end"]):
            slot["latest_statement_end"] = period_end
            slot["latest_statement_filename"] = doc.get("filename")
    for slot in per_req.values():
        slot["document_closings"] = sorted(slot["document_closings"])
    return {
        "per_requirement": per_req,
        "ambiguous_documents": ambiguous,
        "unassigned_documents": unassigned,
        "unassigned_latest_period_end": unassigned_latest,
    }


# ---------------------------------------------------------------------------------- suggestions


def _artifact_stem(facts: Mapping[str, str]) -> str:
    art = str(facts.get("artifact") or "")
    stem = _FORMAT_SUFFIX_RE.sub("", art)
    if stem in _FORMAT_NAMES:
        stem = str(facts.get("kind") or "")
    return stem


def _guess_product(text: str) -> str:
    tokens = set(re.split(r"[^a-z]+", text.lower()))
    for word, product in _PRODUCT_WORDS:
        if word in tokens:
            return product
    return ""


def _guess_currency(text: str, known: Iterable[str]) -> str:
    tokens = set(re.split(r"[^a-z]+", text.lower()))
    hits = {c for c in known if c.lower() in tokens}
    return next(iter(hits)) if len(hits) == 1 else ""


def _recent_period_ends(period_ends: Iterable[str], today: date) -> list[date]:
    days = sorted({d for d in (parse_iso_date(p) for p in period_ends) if d is not None})
    return [d for d in days if (today - d).days <= _SUGGEST_ACTIVE_DAYS]


def _guess_cadence(period_ends: Iterable[str], today: date) -> str:
    """Cadence read from recent history, or '' (inherit the account's) when there is too little of it."""
    days = _recent_period_ends(period_ends, today)
    if len(days) < 3:
        return ""
    gap = statistics.median((b - a).days for a, b in zip(days, days[1:], strict=False))
    if gap < 20:
        return ""
    return "monthly" if gap <= 45 else "quarterly" if gap <= 135 else "annual"


def suggest_requirements(
    docs: Iterable[Mapping[str, Any]],
    *,
    today: date,
    statement_families: Iterable[str],
    legs: list[dict[str, str]] | None = None,
    leg_of: Any = None,
    placement_of: Any = None,
    sync_artifacts: Iterable[str] = (),
) -> dict[str, Any]:
    """Propose requirements for one account from the statements it already holds.

    Read-only: the proposal changes nothing until it is applied. Statements are grouped by their
    recorded facts (export type, sub-account, currency) or, without those, by filename shape;
    groups that name the same product and currency form one proposed requirement. Existing
    currency legs are carried over one-to-one. ``leg_of(filename)`` returns a document's leg id.
    """
    families = frozenset(statement_families)
    today_iso = today.isoformat()
    # Matchers compare export types case-insensitively; clean checks need the id exactly as sync state spells it.
    sync_by_lower = {str(a).strip().lower(): str(a).strip() for a in sync_artifacts if str(a).strip()}
    legs = list(legs or [])
    leg_ccys = {leg["currency"] for leg in legs}

    all_official_arts: set[str] = set()
    has_non_official_export = False
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    ordered_docs = sorted(
        docs,
        key=lambda d: (str(d.get("period_end") or ""), str(d.get("filename") or ""), str(d.get("document_id") or "")),
    )
    for doc in ordered_docs:
        period_end = str(doc.get("period_end") or "")[:10]
        if parse_iso_date(period_end) is None or period_end > today_iso:
            continue
        official = _counts_as_official(doc, today_iso=today_iso)
        export_doc = (
            str(doc.get("accounting_role") or "") == "bind"
            and str(doc.get("artifact_family") or "") in families
        )
        if not official and not export_doc:
            continue
        if export_doc and not official:
            has_non_official_export = True
        facts = doc.get("facts") or {}
        filename = str(doc.get("filename") or "")
        structured = bool(facts.get("artifact"))
        if structured:
            key: tuple[str, ...] = ("facts", _artifact_stem(facts), str(facts.get("rel") or ""), str(facts.get("currency") or ""))
            text = f"{key[1]} {facts.get('kind') or ''}"
        else:
            key = ("shape", filename_shape(filename))
            text = key[1]
        group = groups.setdefault(
            key,
            {
                "structured": structured,
                "text": text,
                "docs": [],
                "matchers": [],
                "currency": str(facts.get("currency") or ""),
                "has_official": False,
                "official_artifacts": set(),
            },
        )
        group["docs"].append({"document_id": str(doc["document_id"]), "period_end": period_end, "filename": filename})
        if official:
            group["has_official"] = True
            if facts.get("artifact"):
                art_lower = str(facts["artifact"]).lower()
                group["official_artifacts"].add(art_lower)
                all_official_arts.add(art_lower)
        if structured:
            matcher = {f: str(facts.get(f) or "") for f in ("artifact", "rel", "currency") if facts.get(f)}
            if matcher not in group["matchers"]:
                group["matchers"].append(matcher)

    if len(groups) > _SUGGEST_MAX_GROUPS:
        return {"recommendation": "not_suggestable", "reason": "too_many_statement_shapes", "requirements": [], "also_seen": []}

    candidates: dict[tuple[str, str], dict[str, Any]] = {}
    for leg in legs:
        candidates[("", leg["currency"])] = {
            "id": leg["leg_id"],
            "label": leg["label"],
            "from_leg": True,
            "groups": [],
            "match": [{"currency": leg["currency"]}],
            "quiet_evidence": f"zero_balance:{leg['currency']}",
        }
    for key, group in sorted(groups.items()):
        if legs and placement_of is not None:
            leg_ids = {placement_of(d["document_id"]) for d in group["docs"]}
        elif legs and leg_of is not None:
            leg_ids = {leg_of(d["filename"]) for d in group["docs"]}
        else:
            leg_ids = set()
        leg_id = next(iter(leg_ids)) if len(leg_ids) == 1 else None
        if legs:
            ccy = group["currency"] or next((leg["currency"] for leg in legs if leg["leg_id"] == leg_id), "")
            if ccy not in leg_ccys:
                group["candidate"] = None
                continue
            cand_key = ("", ccy)
        else:
            product = _guess_product(group["text"])
            cand_key = (product, group["currency"] or _guess_currency(group["text"], ("EUR", "USD", "GBP", "CHF", "HKD")))
        group["candidate"] = cand_key
        cand = candidates.setdefault(
            cand_key, {"id": "", "label": "", "from_leg": False, "groups": [], "match": [], "quiet_evidence": ""}
        )
        cand["groups"].append(key)

    leg_group_matchers = [
        m for cand in candidates.values() if cand["from_leg"] for key in cand["groups"] for m in groups[key]["matchers"]
    ]
    proposals: list[dict[str, Any]] = []
    also_seen: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for cand_key, cand in candidates.items():
        cand_docs = [d for key in cand["groups"] for d in groups[key]["docs"]]
        ends = sorted({d["period_end"] for d in cand_docs})
        latest = ends[-1] if ends else None
        product, ccy = cand_key
        base = cand["id"] or "-".join(p for p in (product or "statement", ccy.lower()) if p)
        summary = {"documents": len(cand_docs), "distinct_periods": len(ends), "latest_period_end": latest}
        recent = _recent_period_ends(ends, today)
        if not cand["from_leg"]:
            reason = (
                "seen_once" if len(ends) < 2
                else "stopped" if not recent
                else "continuous_feed" if len(recent) > _SUGGEST_FEED_PERIODS
                else ""
            )
            if reason:
                also_seen.append({"group": base, "reason": reason, **summary})
                continue
        req_id = base
        n = 2
        while req_id in used_ids:
            req_id = f"{base}-{n}"
            n += 1
        used_ids.add(req_id)
        matchers = list(cand["match"])
        for key in cand["groups"]:
            for matcher in groups[key]["matchers"]:
                if not cand["from_leg"] and matcher not in matchers:
                    matchers.append(matcher)
        if not cand["from_leg"]:
            matchers.sort(key=lambda m: tuple(sorted(m.items())))
        cand_evidence = "official" if any(groups[key]["has_official"] for key in cand["groups"]) else "export"
        if cand_evidence == "official":
            cand_official_arts = {a for key in cand["groups"] for a in groups[key]["official_artifacts"]}
            clean_arts = sorted({sync_by_lower[a] for a in cand_official_arts if a in sync_by_lower})
        else:
            # Legs share one export that covers every currency, so each inherits the same clean-check source.
            art_source = leg_group_matchers if cand["from_leg"] else matchers
            arts = sorted(
                {
                    sync_by_lower[m["artifact"]]
                    for m in art_source
                    if m.get("artifact") in sync_by_lower and m["artifact"].lower() not in all_official_arts
                }
            )
            csv_arts = [a for a in arts if a.lower().endswith("csv")]
            clean_arts = csv_arts or arts
        assign = sorted(
            d["document_id"] for key in cand["groups"] if not groups[key]["structured"] for d in groups[key]["docs"]
        )
        proposals.append(
            {
                "id": req_id,
                "label": cand["label"] or " ".join(p for p in (product.title() or "Statement", ccy) if p),
                "cadence": _guess_cadence(ends, today),
                "evidence": cand_evidence,
                "match": matchers,
                "clean_check_artifacts": clean_arts,
                "quiet_evidence": cand["quiet_evidence"],
                "assign": assign,
                "history": summary,
            }
        )

    if len(proposals) > MAX_REQUIREMENTS:
        return {"recommendation": "not_suggestable", "reason": "too_many_statement_shapes", "requirements": [], "also_seen": []}

    for _key, group in sorted(groups.items()):
        if group.get("candidate") is None:
            ends = sorted({d["period_end"] for d in group["docs"]})
            also_seen.append(
                {
                    "group": group["text"] or "statement",
                    "reason": "no_matching_leg",
                    "documents": len(group["docs"]),
                    "distinct_periods": len(ends),
                    "latest_period_end": ends[-1],
                }
            )

    recommend = len(proposals) >= 2 or (
        len(proposals) == 1 and proposals[0]["evidence"] == "official" and has_non_official_export
    )
    recommendation = "track_separately" if recommend else "no_change"
    return {
        "recommendation": recommendation,
        "requirements": proposals if recommendation == "track_separately" else [],
        "also_seen": also_seen if recommendation == "track_separately" else [],
        "statement_types_seen": len(candidates),
    }
