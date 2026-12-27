/* Accounts Library SPA — Filings-grade UI, URL-synced state, strict CSP (no inline scripts) */

export const CHANNEL_LABELS = {
  synci: "Synci feed",
  directory: "Folder drop",
  portfolio_flex_export: "IBKR Flex",
  vnc: "Website",
  laptop: "Website",
  push: "Direct import",
  android: "Mobile app",
  upload: "Uploaded",
  onedrive_inbox: "OneDrive inbox",
  "statement-fetch": "Website",
  "staged-build": "Staged import",
  archive_import: "Imported from archive",
};

// How a document was fetched, for tooltips; the visible label stays the user-facing source above.
export const CHANNEL_DETAILS = {
  vnc: "Fetched from the provider website by the server browser",
  "statement-fetch": "Fetched from the provider website by the server browser",
  laptop: "Fetched from the provider website by the laptop browser",
  android: "Fetched from the provider mobile app",
  push: "Pushed by an integration",
  upload: "Uploaded by hand",
  synci: "Daily Synci bank-feed snapshot",
  portfolio_flex_export: "IBKR Flex query export",
  archive_import: "Imported from a historical document archive (separate from live portal freshness)",
};

// Document-list source filter: two buckets the user cares about. Runner detail stays in tooltips.
export const SOURCE_FILTERS = [
  { key: "feeds", label: "Fetched" },
  { key: "upload", label: "Uploaded" },
];

/** Map any legacy ?channel= value onto the source filter buckets ("" | "feeds" | "upload" | "archive_import"). */
export function normalizeSourceFilter(channel) {
  const ch = String(channel || "").trim().toLowerCase();
  if (!ch || ch === "synci" || ch === "portal") return "";
  if (ch === "archive_import") return "archive_import";
  return ch === "upload" ? "upload" : "feeds";
}

/** Fixed Type-pill order: statements first, then data, tax and notices; unknown families sort by label. */
export const FAMILY_FILTER_ORDER = [
  "estatement", "credit_card_statement", "transactions_csv", "transactions", "csv",
  "trade_confirmation", "broker_report", "holdings", "nav", "quarterly", "distribution",
  "capital_call", "tax", "audit", "advice", "legal", "mt_message", "edoc", "archive", "note", "screenshot", "other",
];

export function orderFamilies(families) {
  const rank = (f) => {
    const i = FAMILY_FILTER_ORDER.indexOf(f);
    return i === -1 ? FAMILY_FILTER_ORDER.length - 2.5 : i; // unknown families sit before screenshot/other
  };
  return [...families].sort((a, b) => rank(a) - rank(b) || fmtFamily(a).localeCompare(fmtFamily(b)));
}

/** Year group for the document table (lists are ordered by period_end DESC, undated last). */
export function docYear(d) {
  const y = String(d?.period_end || "").slice(0, 4);
  return /^\d{4}$/.test(y) ? y : "Undated";
}

export const YEAR_GROUP_THRESHOLD = 25;

export const STATUS_LABELS = {
  fresh: "Fresh",
  current: "Up to date",
  carry: "Carry",
  due: "Due",
  stale: "Stale",
  missing: "Missing",
  on_demand: "On demand",
  closed: "Closed",
  closed_archive: "Closed",
  not_applicable: "N/A",
  read_elsewhere: "Read elsewhere",
  completed: "OK",
  ok: "OK",
  failed: "Failed",
  error: "Error",
  partial: "Partial",
  quiet_warning: "Quiet",
  login_timeout: "Sign-in timed out",
  timeout: "Timed out",
  cancelled: "Cancelled",
  interrupted: "Interrupted by a restart",
  skipped: "Skipped",
  empty: "Nothing found",
};

export const FAMILY_LABELS = {
  estatement: "Statement",
  trade_confirmation: "Trade",
  advice: "Notice",
  broker_report: "Broker Report",
  synci_capture: "Synci",
  credit_card_statement: "Card",
  csv: "Spreadsheet",
  transactions: "Transactions",
  transactions_csv: "Tx CSV",
  screenshot: "Screenshot",
  distribution: "Distribution",
  capital_call: "Capital Call",
  tax: "Tax",
  audit: "Audit",
  quarterly: "Quarterly",
  nav: "NAV",
  holdings: "Holdings",
  legal: "Legal & Forms",
  mt_message: "MT Message",
  edoc: "eDoc",
  archive: "Archive",
  note: "Note",
  other: "Other",
};

export const PROVIDER_LABELS = {};

export function syncProviderLabelsFromMe(me, accounts = []) {
  for (const key of Object.keys(PROVIDER_LABELS)) {
    delete PROVIDER_LABELS[key];
  }
  const policies = me?.capture_policies || me?.policies || {};
  for (const [pid, pol] of Object.entries(policies)) {
    const slug = String(pid || "").trim().toLowerCase();
    const label = String(pol?.display_name || "").trim();
    if (slug && label) PROVIDER_LABELS[slug] = label;
  }
  const caps = me?.fetch_capabilities || {};
  for (const [pid, cap] of Object.entries(caps)) {
    const slug = String(pid || "").trim().toLowerCase();
    const label = String(cap?.display_name || "").trim();
    if (slug && label && !PROVIDER_LABELS[slug]) PROVIDER_LABELS[slug] = label;
  }
  for (const acct of accounts || []) {
    const slug = String(acct?.provider || "").trim().toLowerCase();
    const inst = String(acct?.institution || "").trim();
    if (slug && inst && !PROVIDER_LABELS[slug]) PROVIDER_LABELS[slug] = inst;
  }
}

export function getMetadataLists(me, accounts = []) {
  const providers = new Set(["upload"]);
  const policies = me?.capture_policies || me?.policies || {};
  for (const pid of Object.keys(policies)) {
    const clean = String(pid || "").trim().toLowerCase();
    if (clean) providers.add(clean);
  }
  for (const pid of Object.keys(me?.fetch_capabilities || {})) {
    const clean = String(pid || "").trim().toLowerCase();
    if (clean) providers.add(clean);
  }
  for (const acct of accounts || []) {
    const clean = String(acct?.provider || "").trim().toLowerCase();
    if (clean) providers.add(clean);
  }

  const channels = new Set(Array.isArray(me?.channels) && me.channels.length ? me.channels : ["upload", "synci", "vnc", "portfolio_flex_export"]);
  for (const acct of accounts || []) {
    const ch = String(acct?.channel || "").trim().toLowerCase();
    if (ch) channels.add(ch);
  }

  const accountClasses = new Set(
    Array.isArray(me?.account_classes) && me.account_classes.length
      ? me.account_classes
      : ["cash", "brokerage", "credit", "loan", "other"]
  );
  for (const acct of accounts || []) {
    const cls = String(acct?.account_class || "").trim().toLowerCase();
    if (cls) accountClasses.add(cls);
  }

  return {
    providers: Array.from(providers).sort(),
    channels: Array.from(channels).sort(),
    accountClasses: Array.from(accountClasses).sort(),
  };
}

export const ROLE_LABELS = {
  bind: "Primary Statement",
  archive: "Archive",
  skip: "Ignore / Skip",
};

export const state = {
  me: null,
  accountsLoaded: false,
  ledgerId: "",
  ledgers: [],
  ledgerListEpoch: 0,
  accounts: [],
  coverage: null,
  coverageMap: new Map(),
  coverageStatus: "loading", // "loading" | "loaded" | "error"
  feeds: null,
  scopeFilter: "all",
  railFilter: "",
  covFilter: "all",
  fetchMonth: "",
  selectedAccountId: null,
  triageMode: false,
  triageOffset: 0,
  triageHasMore: false,
  triageLoading: false,
  newAccountCallback: null,
  moveDocContext: null,
  accountSubtab: "documents", // "documents" | "activity" | "trash"
  monthGridAllYears: false,
  subaccountGridYear: "",
  focusMonthCell: "",
  focusMonthLeg: "",
  accountOverview: null,
  familyFilter: "",
  channelFilter: "",
  legFilter: "",
  expandedSubaccountKind: "",
  periodFilter: "",
  tab: "documents", // "documents" | "coverage" | "activity"
  activeDocId: null,
  readerOrigin: null,
  listScrollCache: new Map(),
  restoreListKey: null,
  docOffset: 0,
  docHasMore: false,
  docLoading: false,
  bootSeq: 0,
  renderSeq: 0,
  cmdIdx: -1,
  hitIdx: -1,
  searchTimer: null,
  fetchRunner: (() => {
    try {
      const saved = String(localStorage.getItem("al_fetch_runner") || "").trim().toLowerCase();
      return ["vnc", "laptop", "android"].includes(saved) ? saved : "";
    } catch {
      return "";
    }
  })(),
  fetchMode: "standard",
  fetchJobs: [],
  fetchJobsTimer: null,
  pollSeq: 0,
  expandedJobIds: new Set(),
  dismissedJobIds: (() => {
    try {
      const raw = localStorage.getItem("al_dismissed_jobs") || sessionStorage.getItem("al_dismissed_jobs");
      return new Set(raw ? JSON.parse(raw) : []);
    } catch {
      return new Set();
    }
  })(),
  failedOcrOnly: false,
  openSynciDrawerOnce: false,
  railCollapsed: false,
  searchAccountId: "",
  searchFamily: "",
  prevJobStates: new Map(),
  jobLedgerIds: new Map(),
  openPopups: new Map(),
  sessionExpired: false,
  syncingSources: new Set(),
  syncingAll: false,
  justSyncedSources: new Set(),
  toastTimer: null,
  bootSeq: 0,
  bootedLedgerId: "",
  dataRefreshSeq: 0,
  meSeq: 0,
  meCommittedSeq: 0,
  accountsSeq: 0,
  accountsCommittedSeq: 0,
  coverageSeq: 0,
  coverageCommittedSeq: 0,
  observedSeq: 0,
  observedCommittedSeq: 0,
  feedsSeq: 0,
  feedsCommittedSeq: 0,
  eventsSeq: 0,
  eventsCommittedSeq: 0,
  searchSeq: 0,
  hhEligibilityOverlay: null,
};

export const ACTIVE_JOB_STATES = new Set(["ready", "starting", "waiting", "saving"]);
export const TERMINAL_JOB_STATES = new Set([
  "connected",
  "connected_triage",
  "empty",
  "partial",
  "partial_triage",
  "failed",
  "cancelled",
  "expired",
  "timed_out",
]);
/** Terminal states that mean the run did not finish its job (Retry is offered). */
export const FAILED_JOB_STATES = new Set(["failed", "partial", "partial_triage", "expired", "timed_out"]);
const _COVERED_STATUSES = new Set(["current", "fresh", "on_demand"]);

/**
 * How much a failed fetch matters: "blocking" when the account is not covered
 * (or we cannot tell), "unaffected" when another source keeps it covered.
 * Returns null for jobs that are not failures.
 */
export function failedJobImpact(job, cov) {
  if (!job || !FAILED_JOB_STATES.has(job.state)) return null;
  if (!job.account_id || !cov) return "blocking";
  if (cov.feed_health?.status === "error") return "blocking";
  return _COVERED_STATUSES.has(cov.coverage_status) ? "unaffected" : "blocking";
}

/** Map account_id -> "err" | "warn" for undismissed failed jobs (err wins). */
export function accountJobAlerts(jobs, dismissedIds, coverageMap) {
  const out = new Map();
  for (const job of jobs || []) {
    if (!job?.account_id || dismissedIds?.has(job.job_id)) continue;
    const impact = failedJobImpact(job, coverageMap?.get(job.account_id));
    if (!impact) continue;
    const cls = impact === "blocking" ? "err" : "warn";
    if (out.get(job.account_id) !== "err") out.set(job.account_id, cls);
  }
  return out;
}

/** Finished runs that need nothing from the person (their toast already said how they went). */
export const CLEAN_FINISHED_JOB_STATES = new Set(["connected", "empty", "cancelled"]);

/**
 * On an account page, failures from other accounts collapse into a one-line
 * summary instead of full cards, and their clean finishes are not shown;
 * running jobs and anything needing action stay a card.
 */
export function partitionTrayJobs(jobs, selectedAccountId) {
  const shown = [];
  const elsewhere = [];
  for (const job of jobs || []) {
    const other = selectedAccountId && job.account_id && job.account_id !== selectedAccountId;
    if (other && FAILED_JOB_STATES.has(job.state)) elsewhere.push(job);
    else if (other && CLEAN_FINISHED_JOB_STATES.has(job.state) && !isOtherLoginJob(job)) continue;
    else shown.push(job);
  }
  return { shown, elsewhere };
}

/** Keyboard hint for the search shortcut on this platform. */
// Phones (<=900px, same breakpoint as the drawer layout in app.css) scroll the
// document itself so mobile browsers can collapse their toolbars and honour
// tap-status-bar-to-top; desktop keeps #main-pane as the scroll container.
export const PHONE_LAYOUT_QUERY = "(max-width: 900px)";

export function scrollHost() {
  if (typeof window !== "undefined" && window.matchMedia?.(PHONE_LAYOUT_QUERY).matches) {
    return document.scrollingElement || document.documentElement;
  }
  return document.getElementById("main-pane");
}

export function shortcutHint(platform) {
  return /mac|iphone|ipad|ipod/i.test(String(platform || "")) ? "⌘K" : "Ctrl K";
}

export function defaultPreviousMonth() {
  const now = new Date();
  const y = now.getUTCMonth() === 0 ? now.getUTCFullYear() - 1 : now.getUTCFullYear();
  const m = now.getUTCMonth() === 0 ? 12 : now.getUTCMonth();
  return `${y}-${String(m).padStart(2, "0")}`;
}

export function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Resolve a channel (plus provenance for legacy pushes) to the key used by CHANNEL_LABELS/DETAILS. */
export function resolveChannelKey(ch, ctx = null) {
  if (typeof ch === "string" && ch.toLowerCase().startsWith("synci-conn:")) {
    return "synci";
  }
  if (ch === "push" && ctx && typeof ctx === "object") {
    const prov = parseProvenance(ctx);
    const runner = String(prov.runner || ctx.runner || "").trim().toLowerCase();
    const provTargetKind = String(prov.target_kind || ctx.target_kind || "").trim().toLowerCase();
    const secChannel = String(ctx.secondary_channel || "").trim().toLowerCase();
    const providerSlug = String(ctx.provider || prov.provider || "").trim().toLowerCase();
    const policyTargetKind = String(state.me?.policies?.[providerSlug]?.target_kind || "").trim().toLowerCase();
    if (runner === "android" || provTargetKind === "android" || policyTargetKind === "android" || secChannel === "android") {
      return "android";
    }
    if (runner === "laptop") return "laptop";
    const tool = String(prov.tool || ctx.tool || "").trim().toLowerCase();
    if (tool === "statement-fetch") return "vnc";
  }
  return ch;
}

// Provider file drops are named "<provider>_sftp"; label them generically.
const isSftpChannel = (key) => /(^|_)sftp$/i.test(String(key || ""));

export function fmtChannel(ch, ctx = null) {
  const key = resolveChannelKey(ch, ctx);
  return CHANNEL_LABELS[key] || (isSftpChannel(key) ? "SFTP feed" : key) || "—";
}

export function fmtFeedLabel(sourceName, fallbackDisplayName = "") {
  const explicit = String(fallbackDisplayName || "").trim();
  if (explicit) return explicit;
  const raw = String(sourceName || "").trim();
  if (!raw) return "—";
  const match = (state.feeds?.sources || []).find((s) => s && s.source_name === raw);
  const fromFeeds = String(match?.display_name || "").trim();
  if (fromFeeds) return fromFeeds;
  return fmtChannel(raw);
}

export function fmtChannelDetail(ch, ctx = null) {
  const key = resolveChannelKey(ch, ctx);
  return CHANNEL_DETAILS[key] || (isSftpChannel(key) ? "Delivered by the provider over SFTP" : "");
}

export function fmtStatus(st) {
  return STATUS_LABELS[st] || st || "—";
}

export function fmtFamily(fam) {
  return FAMILY_LABELS[fam] || fam || "Other";
}

export function fmtScope(scope) {
  const key = String(scope || "").trim().toLowerCase();
  if (!key) return "—";
  if (key === "ledger" || key === "joint" || key === "shared") {
    return isAclManagedLedger() ? "Workspace" : "Shared";
  }
  if (key === "private" || key === "personal" || key === "private_unscoped") return "Private";
  if (key === "restricted") return "Restricted";
  const labels = state.me?.person_labels || {};
  return labels[key] || key;
}

export function isLedgerActive() {
  if (!state.me) return false;
  const directStatus = String(state.me.ledger_status || "").trim().toLowerCase();
  if (directStatus) return directStatus === "active";
  const activeId = String(state.me.active_ledger_id || state.ledgerId || "").trim().toLowerCase();
  const list = Array.isArray(state.me.ledgers) ? state.me.ledgers : (Array.isArray(state.ledgers) ? state.ledgers : []);
  const match = list.find((l) => String(l?.ledger_id || "").trim().toLowerCase() === activeId);
  if (match && match.status != null && String(match.status).trim() !== "") {
    return String(match.status).trim().toLowerCase() === "active";
  }
  return true;
}

export function canEditLedger() {
  if (!state.me) return false;
  if (!isLedgerActive()) return false;
  return String(state.me.ledger_role || "owner").trim().toLowerCase() !== "viewer";
}

export function isAclManagedLedger() {
  return Boolean(state.me?.ledger_acl_managed);
}

export function sharedScopeOptionLabel() {
  if (isAclManagedLedger()) {
    const mc = Number(state.me?.ledger_member_count || 0);
    return mc > 1 ? "Workspace (shared with members)" : "Workspace (default)";
  }
  return "Shared with household";
}

export function sharedTargetNoun() {
  return isAclManagedLedger() ? "workspace" : "household";
}

export function shortAccountSlug(accountId) {
  const raw = String(accountId || "").trim();
  if (!raw) return "";
  if (raw.startsWith("unmapped:")) return raw;
  const activeLedger = String(state.ledgerId || "").trim();
  if (activeLedger && raw.startsWith(`${activeLedger}:`) && raw.length > activeLedger.length + 1) {
    return raw.slice(activeLedger.length + 1);
  }
  const m = raw.match(/^(?:personal-[a-z0-9_-]{6,}|ws-[0-9a-f-]{8,}|u[_-][0-9a-f]{10,}(?:-[a-z0-9-]+)?|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):(.+)$/i);
  if (m && m[1]) return m[1];
  return raw;
}

export function isOpaqueUuidId(value) {
  const s = String(value || "").trim();
  return /^(?:personal-)?(?:u[_-][0-9a-f]{12,}|[0-9a-f]{12,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i.test(s);
}

/** Return user-configurable option specs for a provider from `/api/me` fetch_capabilities. */
export function getProviderOptionSpecs(providerSlug) {
  const slug = String(providerSlug || "").trim().toLowerCase();
  if (!slug) return [];
  const cap = state.me?.fetch_capabilities?.[slug];
  if (!cap || typeof cap !== "object") return [];
  const opts = cap.options;
  const out = [];
  if (Array.isArray(opts)) {
    for (const item of opts) {
      if (!item || typeof item !== "object") continue;
      const name = String(item.name || item.key || "").trim();
      if (!name || name === "auto_widen") continue;
      out.push({
        name,
        label: String(item.label || name.replace(/_/g, " ")),
        description: String(item.description || item.help || ""),
        defaultValue: item.default != null ? String(item.default) : "",
        choices: Array.isArray(item.choices) ? item.choices.map((c) => String(c)) : [],
      });
    }
  } else if (opts && typeof opts === "object") {
    for (const [name, spec] of Object.entries(opts)) {
      if (!name || name === "auto_widen") continue;
      if (spec && typeof spec === "object") {
        out.push({
          name,
          label: String(spec.label || name.replace(/_/g, " ")),
          description: String(spec.description || spec.help || ""),
          defaultValue: spec.default != null ? String(spec.default) : "",
          choices: Array.isArray(spec.choices) ? spec.choices.map((c) => String(c)) : [],
        });
      }
    }
  }
  return out;
}

export function renderProviderOptionsFieldsHtml(providerSlug, currentValues = {}, idPrefix = "opt") {
  const specs = getProviderOptionSpecs(providerSlug);
  if (!specs.length) return "";
  const vals = currentValues && typeof currentValues === "object" ? currentValues : {};
  return specs
    .map((spec) => {
      const cur = vals[spec.name] != null ? String(vals[spec.name]) : "";
      const fieldId = `${idPrefix}-${spec.name}`;
      const titleText = spec.label.charAt(0).toUpperCase() + spec.label.slice(1);
      const helpHtml = spec.description ? `<div class="acct-meta">${esc(spec.description)}</div>` : "";
      if (spec.choices.length) {
        const defLabel = spec.defaultValue ? `Default (${spec.defaultValue})` : "Default";
        const optionsHtml = [
          `<option value="">${esc(defLabel)}</option>`,
          ...spec.choices.map(
            (ch) => `<option value="${esc(ch)}"${cur === ch ? " selected" : ""}>${esc(ch)}</option>`
          ),
        ].join("");
        return `<label>${esc(titleText)}
          <select data-fetch-opt="${esc(spec.name)}" id="${esc(fieldId)}">${optionsHtml}</select>
          ${helpHtml}
        </label>`;
      }
      const placeholder = spec.defaultValue ? `Default: ${spec.defaultValue}` : "";
      return `<label>${esc(titleText)}
        <input type="text" data-fetch-opt="${esc(spec.name)}" id="${esc(fieldId)}" value="${esc(cur)}" placeholder="${esc(placeholder)}" maxlength="256" />
        ${helpHtml}
      </label>`;
    })
    .join("");
}

export function collectProviderOptionsFromContainer(container) {
  if (!container) return {};
  const out = {};
  container.querySelectorAll("[data-fetch-opt]").forEach((el) => {
    const key = String(el.dataset.fetchOpt || "").trim();
    const val = String(el.value || "").trim();
    if (key && val) out[key] = val;
  });
  return out;
}

export function fmtBytes(n) {
  const val = Number(n || 0);
  if (!val) return "—";
  if (val < 1024) return `${val} B`;
  if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KB`;
  return `${(val / (1024 * 1024)).toFixed(1)} MB`;
}

export function fmtShortTime(iso) {
  if (!iso) return "never";
  return String(iso).replace("T", " ").slice(0, 16) + " UTC";
}

export function fmtLocalTime(dt) {
  const y = dt.getFullYear();
  const m = String(dt.getMonth() + 1).padStart(2, "0");
  const d = String(dt.getDate()).padStart(2, "0");
  const hh = String(dt.getHours()).padStart(2, "0");
  const mm = String(dt.getMinutes()).padStart(2, "0");
  return `${y}-${m}-${d} ${hh}:${mm}`;
}

export function fmtRelativeTime(iso) {
  if (!iso) return { label: "never", title: "Never synced" };
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) {
    const raw = fmtShortTime(iso);
    return { label: raw, title: raw };
  }
  const diffSec = Math.round((Date.now() - dt.getTime()) / 1000);
  let rel;
  if (diffSec < 45) rel = "just now";
  else if (diffSec < 3600) rel = `${Math.floor(diffSec / 60)}m ago`;
  else if (diffSec < 86400) rel = `${Math.floor(diffSec / 3600)}h ago`;
  else rel = `${Math.floor(diffSec / 86400)}d ago`;
  const localStr = dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  const label = diffSec < 86400 ? `${rel} (${localStr})` : fmtLocalTime(dt);
  const title = `${dt.toLocaleString()} · ${fmtShortTime(iso)}`;
  return { label, title };
}

export function fmtShortDate(iso) {
  if (!iso) return "—";
  return String(iso).slice(0, 10);
}

const MONTH_ABBR = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function lastDayOfMonth(y, m) {
  return new Date(Date.UTC(y, m, 0)).getUTCDate();
}

function fmtDay(y, m, d, withYear = true) {
  return `${d} ${MONTH_ABBR[m - 1]}${withYear ? ` ${y}` : ""}`;
}

/** Human period: "Nov 2026", "Q3 2026", "2025", "1 Oct – 6 Dec 2026", "30 Nov 2026". */
export function fmtPeriod(d, emptyLabel = "—") {
  const ps = String(d?.period_start || "").trim();
  const pe = String(d?.period_end || "").trim();
  const me = pe.match(ISO_DATE_RE);
  if (!me) return pe || String(d?.period_label || "").trim() || emptyLabel;
  const [ey, em, ed] = me.slice(1).map(Number);
  const endsMonth = ed === lastDayOfMonth(ey, em);
  const ms = ps.match(ISO_DATE_RE);
  if (ms && ps !== pe) {
    const [sy, sm, sd] = ms.slice(1).map(Number);
    if (sd === 1 && endsMonth) {
      if (sy === ey && sm === em) return `${MONTH_ABBR[em - 1]} ${ey}`;
      if (sy === ey && sm === 1 && em === 12) return String(ey);
      if (sy === ey && (sm - 1) % 3 === 0 && em === sm + 2) return `Q${(sm - 1) / 3 + 1} ${ey}`;
      if (sy === ey) return `${MONTH_ABBR[sm - 1]} – ${MONTH_ABBR[em - 1]} ${ey}`;
    }
    return sy === ey
      ? `${fmtDay(sy, sm, sd, false)} – ${fmtDay(ey, em, ed)}`
      : `${fmtDay(sy, sm, sd)} – ${fmtDay(ey, em, ed)}`;
  }
  // Explicit single-day range (period_start === period_end) always renders as that day,
  // even on month-end (e.g. a daily Flex snapshot on 2026-11-30 reads "30 Nov 2026", not "Nov 2026").
  if (ms && ps === pe) return fmtDay(ey, em, ed);
  // Only an end date: a month label ("2026-11") ending on that month's last day reads as the month.
  const label = String(d?.period_label || "").trim();
  if (endsMonth && label === pe.slice(0, 7)) return `${MONTH_ABBR[em - 1]} ${ey}`;
  return fmtDay(ey, em, ed);
}

/** Exact ISO period for tooltips. */
export function fmtPeriodExact(d) {
  const ps = String(d?.period_start || "").trim();
  const pe = String(d?.period_end || "").trim();
  return ps && pe && ps !== pe ? `${ps} → ${pe}` : pe || String(d?.period_label || "").trim();
}

const DOC_FORMATS = new Set(["PDF", "CSV", "XLS", "XLSX", "JSON", "XML", "PNG", "JPG", "JPEG", "HTML", "TXT", "ZIP", "OFX", "QIF"]);
const CURRENCY_TOKENS = new Set(["eur", "usd", "hkd", "chf", "gbp", "jpy", "sgd", "cny", "aud", "cad", "nzd", "czk", "sek", "nok", "dkk"]);

/** File format badge text ("PDF"), or "" when missing, unusual, or already the title's trailing token. */
export function docFormat(d, title = "") {
  const ext = (String(d?.filename || "").match(/\.([a-z0-9]{2,5})$/i) || [])[1];
  const up = ext ? ext.toUpperCase() : "";
  const fmt = DOC_FORMATS.has(up) ? (up === "JPEG" ? "JPG" : up) : "";
  if (fmt && title) {
    const cleanTitle = String(title).trim();
    if (new RegExp(`(?:^|\\W)${fmt}$`, "i").test(cleanTitle)) return "";
  }
  return fmt;
}

function stripExportTimestamp(text) {
  return String(text || "")
    .replace(/\s*\(?\bexported[\s_-]+\d{1,4}(?:[\s_-]+\d{1,4}){1,5}\s*utc\b\)?/gi, "")
    .replace(/\s{2,}/g, " ")
    .trim();
}

function stemOf(filename) {
  return String(filename || "").replace(/\.[a-z0-9]{2,5}$/i, "");
}

const CANONICAL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*--(?:(personal|joint)--)?(?:rel-[a-z0-9]+--)?([a-z][a-z0-9]*(?:-[a-z0-9]+)*)_[0-9a-z_-]+$/;

// Words a removed date leaves dangling ("brochure dated 30-03-2020").
const TRAILING_FILLER = new Set(["dated", "updated", "exported", "as", "of", "for", "on", "per", "from"]);
// Explicit codes only: guessing capitals from letter patterns mangles ordinary words.
const ACRONYMS = new Map([["adv", "ADV"], ["eea", "EEA"], ["gdpr", "GDPR"], ["sarl", "SARL"], ["etf", "ETF"],
  ["nav", "NAV"], ["iban", "IBAN"], ["isin", "ISIN"], ["ytd", "YTD"], ["ira", "IRA"], ["kyc", "KYC"],
  ["aml", "AML"], ["fatca", "FATCA"], ["crs", "CRS"], ["eu", "EU"], ["uk", "UK"], ["ag", "AG"], ["gmbh", "GmbH"],
  ["lp", "LP"], ["llc", "LLC"], ["plc", "PLC"], ["sa", "SA"], ["vat", "VAT"], ["pdf", "PDF"], ["csv", "CSV"]]);
const NOT_ACRONYMS = new Set(["mr", "mrs", "ms", "dr", "st", "nr", "th", "nth"]);
const ROMAN_RE = /^(?=[ivx]{2,}$)x{0,3}(?:ix|iv|v?i{0,3})$/;

// Slug tokens as words: currencies, known codes, form codes (2A, Q1, K1) and roman numerals (III) regain capitals.
function slugWords(tokens) {
  return tokens.map((t) => {
    if (CURRENCY_TOKENS.has(t)) return t.toUpperCase();
    if (ACRONYMS.has(t)) return ACRONYMS.get(t);
    if (ROMAN_RE.test(t)) return t.toUpperCase();
    if (/^(?:\d+[a-z]|[a-z]\d+)$/.test(t)) return t.toUpperCase();
    if (/^[b-df-hj-np-tv-xz]{2,5}$/.test(t) && !NOT_ACRONYMS.has(t)) return t.toUpperCase(); // no vowel or y: a code (FX, BCP)
    return t;
  });
}

// Two-letter words and finance codes that are not a country code when they follow a provider.
const COUNTRY_CODE_WORDS = new Set(["no", "cd", "pe", "my", "be", "in", "is", "it", "to", "at", "as", "an", "am", "do",
  "go", "me", "so", "or", "on", "by", "up", "id", "us", "we", "if", "of", "tv", "pa", "ad"]);

// Machine identifiers (ABC_EDOC_1234567___20261202_X0001) carry no words worth showing.
function isOpaqueStem(stem) {
  return /^[A-Z0-9_]+$/.test(stem) && (/__/.test(stem) || /\d{6,}/.test(stem));
}

/**
 * Fallback title when the producer sent none: the filename minus provider, account numbers, dates and
 * export times. Words are kept as written; producers that know better send a title.
 */
export function titleFromFilename(d) {
  const stem = stemOf(d?.filename || d?.title);
  if (!stem || isOpaqueStem(stem)) return "";
  // statement-fetch's canonical name, provider--[owner--][rel-x--]kind_period: the kind is the title.
  const canon = stem.toLowerCase().match(CANONICAL_NAME_RE);
  if (canon) {
    const cleanKind = canon[2].replace(/(^|-)exported(?:-\d{1,4}){2,6}utc(?=-|$)/gi, "$1").replace(/^-|-$/g, "");
    const words = slugWords(cleanKind.split("-").filter(Boolean));
    if (canon[1] === "joint") words.unshift("joint");
    const text = words.join(" ");
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  let s = stem.toLowerCase().replace(/_/g, "-");
  s = s.replace(/(^|-)exported(?:-\d{1,4}){2,6}utc(?=-|$)/gi, "$1");
  s = s.replace(/-?\d{4}-\d{2}-\d{2}-to-\d{4}-\d{2}-\d{2}/g, "-");
  s = s.replace(/-(?:\d{4}-\d{2}-\d{2}|\d{4}-\d{2}|\d{4})$/, "");
  s = s.replace(/^\d{4}-\d{2}-\d{2}-?/, "");
  // Dates and bare years anywhere in the name repeat the Period column.
  s = s.replace(/(^|-)\d{4}-\d{2}(?:-\d{2})?(?=-|$)/g, "$1").replace(/(^|-)(?:19|20)\d{2}(?=-|$)/g, "$1");
  s = s.replace(/(^|-)q[1-4](?=-|$)/g, "$1"); // a quarter repeats the Period column too
  s = s.replace(/(^|-)\d{2}-\d{2}-\d{2}(?:utc|z)?(?=-|$)/g, "$1"); // an export's clock time
  const provider = String(d?.provider || "").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "");
  const tokens = s.split("-").filter(Boolean);
  let i = 0;
  if (provider) {
    const pTokens = provider.split("-");
    if (pTokens.every((t, k) => tokens[k] === t)) {
      i = pTokens.length;
      // A country code after the provider ("bank-ch-…"), unless the two letters are a word ("no", "cd").
      if (/^[a-z]{2}$/.test(tokens[i] || "") && tokens.length > i + 1 && !COUNTRY_CODE_WORDS.has(tokens[i])) i += 1;
    }
  }
  let rest = tokens.slice(i).filter((t) => t !== provider && !/^\d{5,}$/.test(t) && !/^\d{4}-?\d{2}$/.test(t));
  // A section prefix equal to the document type ("legal-…" on a legal document) repeats the Type column.
  const family = String(d?.artifact_family || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (family.length && rest.length >= family.length + 2 && family.every((t, k) => rest[k] === t)) {
    rest = rest.slice(family.length);
  }
  while (rest.length > 1 && TRAILING_FILLER.has(rest[rest.length - 1])) rest.pop();
  const text = slugWords(rest).join(" ").trim();
  if ((text.match(/\p{L}/gu) || []).length < 2) return "";
  return text.charAt(0).toUpperCase() + text.slice(1);
}

// "Transactions export (2026-10-01 to 2026-12-08)": statement-fetch appends the requested window, which goes
// stale when the library later corrects the period. Only years 19xx/20xx, so "Visa (4821)" stays.
const PERIOD_TOKEN = String.raw`(?:19|20)\d{2}(?:-\d{2}(?:-\d{2})?|-Q[1-4])?`;
const TRAILING_PERIOD_RE = new RegExp(String.raw`\s*\(\s*(${PERIOD_TOKEN})(?:\s+to\s+(${PERIOD_TOKEN}))?\s*\)\s*$`, "i");

// Every title surface shows the stored period beside it, so a trailing period in the title only repeats
// it or contradicts it. Kept when the document has no period, or a bare year its period does not cover.
function stripTrailingPeriod(title, d) {
  const periodText = [d?.period_start, d?.period_end, d?.period_label].map((v) => String(v || "")).join(" ");
  if (!periodText.trim()) return title;
  const m = title.match(TRAILING_PERIOD_RE);
  if (!m) return title;
  if (!m[2] && /^\d{4}$/.test(m[1]) && !periodText.includes(m[1])) return title;
  return title.slice(0, m.index).trim() || title;
}

export function humanizeDocTitle(d) {
  const raw = String(d.title || d.filename || "");
  if (d.artifact_family === "synci_capture" || raw.toLowerCase().includes("_synci-")) {
    const dt = d.period_end || (raw.match(/^(\d{4}-\d{2}-\d{2})/) || [])[1] || "";
    const tmMatch = String(d.filename || raw).match(/-(\d{2})(\d{2})\d{2}z(?:\.json)?$/i);
    const tm = tmMatch ? ` ${tmMatch[1]}:${tmMatch[2]}Z` : "";
    return dt ? `Synci Snapshot · ${dt}${tm}` : "Synci Snapshot";
  }
  // A title set by the producer or the library wins; one that is just the filename is cleaned.
  const title = String(d.title || "").trim();
  const stem = stemOf(d.filename);
  if (title && title !== stem && title !== d.filename) {
    const cleaned = stripTrailingPeriod(stripExportTimestamp(title), d);
    return cleaned || title;
  }
  return titleFromFilename(d) || fmtFamily(d.artifact_family) || raw;
}

export function dotClassForAccount(acctId) {
  const cov = state.coverageMap.get(acctId);
  if (!cov) return "";
  const st = cov.coverage_status || (cov.status === "closed" ? "closed" : "");
  if (st === "closed") return "";
  const jobAlert = accountJobAlerts(state.fetchJobs, state.dismissedJobIds, state.coverageMap).get(acctId) || "";
  if (st === "missing" || jobAlert === "err") return "err";
  if (st === "due" || jobAlert === "warn") return "warn";
  const fh = cov.feed_health?.status;
  if (fh === "error") return "err";
  if (fh === "stale" || fh === "quiet") return "warn";
  return "ok";
}

export function primaryAccountStatus(cov, docCount, coverageStatus = state.coverageStatus) {
  if (!cov) {
    return { cls: "", label: "Closed" };
  }
  const st = cov.coverage_status || (cov.status === "closed" ? "closed" : "");
  if (st === "closed") {
    return { cls: "", label: cov.closed_on ? `Closed ${cov.closed_on}` : "Closed" };
  }
  if (!st) {
    if (isUnmappedAccount(cov)) {
      return { cls: "", label: "Unmapped" };
    }
    if (coverageStatus === "loading") {
      return { cls: "", label: "Checking…" };
    }
    if (coverageStatus === "error") {
      return { cls: "", label: "Status unavailable" };
    }
    return { cls: "", label: "No coverage" };
  }
  if (st === "on_demand") {
    return { cls: "ok", label: cov.last_check?.checked_at ? "In sync" : "On demand" };
  }
  const duePeriod = cov.expected_close_period_end ? cov.expected_close_period_end.slice(0, 7) : "";
  if (st === "missing") {
    return { cls: "err", label: duePeriod ? `Missing · Due ${duePeriod}` : "Missing" };
  }
  if (st === "due") {
    if (cov.status === "closed") {
      return { cls: "warn", label: "Closed · final statement due" };
    }
    if (cov.due_reason === "not_posted") {
      return { cls: "warn", label: duePeriod ? `Not posted yet ${duePeriod}` : "Not posted yet" };
    }
    return { cls: "warn", label: duePeriod ? `Due ${duePeriod}` : "Due" };
  }
  const fh = cov.feed_health?.status;
  if (fh === "error" || fh === "stale" || fh === "quiet") {
    return { cls: fh === "error" ? "err" : "warn", label: `Feed ${fh}` };
  }
  if (cov.empty_since) {
    return { cls: "ok", label: "Empty, no statement expected" };
  }
  return { cls: "ok", label: "Up to date" };
}

export const PORTAL_RUNNER_CHANNELS = new Set(["vnc", "laptop", "android"]);

export function isPortalRow(row) {
  if (!row) return false;
  return PORTAL_RUNNER_CHANNELS.has(String(row.channel || "").trim().toLowerCase())
    || PORTAL_RUNNER_CHANNELS.has(String(row.secondary_channel || "").trim().toLowerCase());
}

export function isAutoRow(row, manualChannels = state.me?.manual_channels) {
  if (!row) return false;
  const ch = String(row.channel || "").trim().toLowerCase();
  if (!ch) return false;
  if (Array.isArray(manualChannels) && manualChannels.length > 0) {
    return !manualChannels.some((m) => String(m || "").trim().toLowerCase() === ch);
  }
  return !PORTAL_RUNNER_CHANNELS.has(ch) && ch !== "upload" && ch !== "push" && ch !== "manual" && ch !== "archive_import";
}

export function isUnmappedAccount(a) {
  return Boolean(a && String(a.account_id || "").startsWith("unmapped:"));
}

export function getRealAccounts() {
  return state.accounts.filter((a) => !isUnmappedAccount(a));
}

export function getTriageCount() {
  return state.accounts
    .filter(isUnmappedAccount)
    .reduce((acc, a) => acc + Number(a.document_count || 0), 0);
}

export function fmtRole(role) {
  return ROLE_LABELS[role] || role || "Primary Statement";
}

/** True only when the document explicitly arrived via the archive_import channel (never inferred from filename). */
export function isArchiveImportDoc(doc) {
  return String(doc?.channel || "").trim().toLowerCase() === "archive_import";
}

/** Reject filesystem paths and opaque UUID/private identifiers before rendering provenance text. */
export function isSafeDisplayProvenanceValue(val) {
  const s = String(val ?? "").trim();
  if (!s) return false;
  if (/[\\/]/.test(s) || s.includes("..")) return false;
  if (isOpaqueUuidId(s)) return false;
  if (/^unmapped:/i.test(s)) return false;
  return true;
}

/** Extract the normalized original provider slug from structured provider='paperpull:<slug>' metadata. */
export function archiveOriginProviderSlug(doc) {
  const prov = parseProvenance(doc);
  const raw = String(doc?.provider || prov.provider || "").trim();
  if (!raw) return "";
  const lower = raw.toLowerCase();
  const slug = lower.startsWith("paperpull:")
    ? raw.slice("paperpull:".length).trim().toLowerCase()
    : (isArchiveImportDoc(doc) ? lower : "");
  if (!slug || slug === "upload" || slug === "archive_import") return "";
  if (!isSafeDisplayProvenanceValue(slug)) return "";
  return slug;
}

/** Human-readable original provider name for an archive import; empty if absent or unsafe. */
export function formatArchiveOriginProvider(doc) {
  const slug = archiveOriginProviderSlug(doc);
  if (!slug) return "";
  if (PROVIDER_LABELS[slug]) return PROVIDER_LABELS[slug];
  const words = slugWords(slug.split(/[-_]+/).filter(Boolean));
  return words.map((w) => (/^[A-Z0-9]+$/.test(w) ? w : w.charAt(0).toUpperCase() + w.slice(1))).join(" ");
}

/** Only the archive service can establish a shared source component. */
export function archiveVersionKey(doc) {
  const key = doc?.archive_version_key;
  return isArchiveImportDoc(doc) && /^[a-f0-9]{64}$/.test(key || "") ? key : "";
}

function subaccountPlacementCompatible(a, b) {
  const aScope = String(a?.placement_scope || "");
  const bScope = String(b?.placement_scope || "");
  const aIds = Array.isArray(a?.subaccount_ids) ? a.subaccount_ids.filter(Boolean) : [];
  const bIds = Array.isArray(b?.subaccount_ids) ? b.subaccount_ids.filter(Boolean) : [];
  if (aScope === "subaccounts" && bScope === "subaccounts" && aIds.length && bIds.length) {
    return aIds.some((id) => bIds.includes(id));
  }
  return true;
}

/**
 * Return already-visible authorized versions sharing the same mapped account and archive component
 * whenever at least one version is an archive import. Never infers identity by filename.
 */
export function findVisibleArchiveVersions(doc, visibleDocs) {
  if (!doc || !doc.account_id || isUnmappedAccount(doc)) return [];
  const key = archiveVersionKey(doc);
  if (!key) return [];
  const byId = new Map();
  for (const candidate of [doc, ...(Array.isArray(visibleDocs) ? visibleDocs : [])]) {
    if (!candidate || !candidate.document_id || !candidate.account_id || isUnmappedAccount(candidate)) continue;
    if (candidate.account_id !== doc.account_id) continue;
    if (archiveVersionKey(candidate) !== key) continue;
    if (!subaccountPlacementCompatible(doc, candidate)) continue;
    if (!byId.has(candidate.document_id)) byId.set(candidate.document_id, candidate);
  }
  const matches = [...byId.values()];
  if (matches.length < 2 || !matches.some((d) => isArchiveImportDoc(d))) return [];
  matches.sort((a, b) => {
    const dt = String(b.captured_at || "").localeCompare(String(a.captured_at || ""));
    if (dt !== 0) return dt;
    const arch = Number(isArchiveImportDoc(a)) - Number(isArchiveImportDoc(b));
    if (arch !== 0) return arch;
    return String(a.document_id || "").localeCompare(String(b.document_id || ""));
  });
  return matches;
}

/** Reader strip listing already-visible authorized versions without claiming completeness or leaking paths/IDs. */
export function archiveImportStripHtml(versions, currentDocId) {
  if (!Array.isArray(versions) || versions.length < 2) return "";
  const tabs = versions.map((v) => {
    const isArch = isArchiveImportDoc(v);
    const origin = isArch ? formatArchiveOriginProvider(v) : "";
    const dateLabel = v.captured_at ? `${isArch ? "imported" : "captured"} ${fmtShortDate(v.captured_at)}` : "";
    const roleLabel = v.accounting_role && v.accounting_role !== "unmapped" ? fmtRole(v.accounting_role) : "";
    const parts = [
      isArch ? "Imported from archive" : fmtChannel(v.channel, v),
      origin,
      dateLabel,
      roleLabel,
    ].filter(Boolean);
    const label = parts.join(" · ");
    const current = v.document_id === currentDocId;
    return `<a class="archive-tab${current ? " is-current" : ""}" href="${esc(buildDocUrl(v.document_id, { ledgerId: v.ledger_id }))}" data-version-doc="${esc(v.document_id)}"${current ? ' aria-current="page"' : ""}>${esc(label)}</a>`;
  }).join("");
  return `<nav class="archive-strip" data-archive-versions-strip="1" aria-label="Available visible versions">
    <span class="badge">Available versions</span>
    <span class="acct-meta">${esc(versions.length)} visible · may not be complete</span>
    <span class="archive-tabs">${tabs}</span>
  </nav>`;
}

function formatArchiveSlugDisplay(slug) {
  const clean = String(slug || "").trim().toLowerCase();
  if (!clean || !isSafeDisplayProvenanceValue(clean)) return "";
  if (PROVIDER_LABELS[clean]) return PROVIDER_LABELS[clean];
  const words = slugWords(clean.split(/[-_]+/).filter(Boolean));
  return words.map((w) => (/^[A-Z0-9]+$/.test(w) ? w : w.charAt(0).toUpperCase() + w.slice(1))).join(" ");
}

/**
 * Actor-scoped reader panel explaining archive origin, filing reason, validation/restriction,
 * version/recovery status, and evidenced counts separately from native portal synchronization.
 */
export function archiveEvidencePanelHtml(doc, evidence) {
  if (!evidence || typeof evidence !== "object") return "";

  const isLinkedNative = evidence.record_kind === "linked_native_original";
  const schemas = Array.isArray(evidence.schema_versions) ? evidence.schema_versions.filter(Boolean) : [];
  const legacyAliased = Boolean(evidence.legacy_aliased);
  const providerDisplay =
    formatArchiveSlugDisplay(evidence.origin_provider_slug)
    || (isArchiveImportDoc(doc) ? formatArchiveOriginProvider(doc) : "");

  const filingReasonMap = {
    verified_unique_route: "Verified unique route",
    exact_selector_route: "Exact archive route (v1 selector)",
    private_review: "Private review (not auto-filed)",
    manual_change: evidence.moved_from_private_review
      ? "Manual change (moved from private review)"
      : "Manual change",
    duplicate_linked: "Duplicate linked to existing native original",
    unknown: "Unknown",
  };
  const filingReasonLabel = filingReasonMap[evidence.filing_reason] || "Unknown";
  const filingBadgeMap = {
    verified_unique_route: "Verified unique route",
    exact_selector_route: "Exact archive route",
    private_review: "Private review",
    manual_change: "Manual change",
    duplicate_linked: "Duplicate linked",
    unknown: "Filing reason unknown",
  };
  const filingBadgeLabel = filingBadgeMap[evidence.filing_reason] || "Filing reason unknown";

  const val = evidence.validation || {};
  const pdfValidationLabel = val.pdf_validated ? "Validated PDF" : "Unknown";
  const pdfRestrictionLabel = val.pdf_restricted === true
    ? "Restricted PDF"
    : val.pdf_restricted === false
      ? "Unrestricted PDF"
      : "Unknown (not recorded)";
  const strengthMap = {
    strong: "Strong",
    weak: "Weak",
    unavailable: "Unavailable (v1)",
  };
  const accountEvMap = {
    verified: "Verified",
    label: "Label only",
    none: "None",
    unavailable: "Unavailable (v1)",
  };
  const identityStrengthLabel = strengthMap[val.identity_strength] || "Unknown";
  const accountEvidenceLabel = accountEvMap[val.account_evidence] || "Unknown";
  const recordedPeriod = fmtPeriod(doc, "");
  const periodLabel = val.period_recorded && recordedPeriod
    ? `${recordedPeriod} (recorded, not inferred)`
    : "Not recorded (no period inferred)";

  const rec = evidence.recovery || {};
  const statusParts = [rec.binding_status === "active" ? "Active" : "Unknown"];
  if (rec.restored_from_trash) statusParts.push("Restored from Trash");
  const recoveryPolicyLabel = rec.trash_recoverable === "discard_only"
    ? "Discard-only from Triage"
    : "Recoverable via 30-day Trash";
  const hasSiblingCounts =
    typeof rec.trashed_sibling_count === "number" && typeof rec.suppressed_sibling_count === "number";
  const siblingStatusLabel = hasSiblingCounts
    ? `Trashed: ${rec.trashed_sibling_count} · Suppressed: ${rec.suppressed_sibling_count}`
    : "Unavailable (other actor or importer-only)";

  const counts = evidence.counts || {};
  const observedCount = typeof counts.observed === "number" ? counts.observed : 1;
  const heldCount = typeof counts.held === "number" ? counts.held : 0;
  const expectedLabel = typeof counts.expected === "number" ? String(counts.expected) : "Unknown (importer-only)";
  const missingLabel = typeof counts.missing === "number" ? String(counts.missing) : "Unknown (importer-only)";

  const schemaSummary = schemas.length
    ? `${schemas.join(" + ")}${legacyAliased ? " · Legacy v1 alias proven" : ""}`
    : "Unknown";
  const originChannelLabel = isLinkedNative
    ? `Native original (${fmtChannel(doc?.channel, doc)}) · linked to archive delivery`
    : "Imported from archive";

  return `<section class="archive-evidence-panel" data-archive-evidence-panel="1" aria-labelledby="archive-evidence-heading">
    <details class="archive-evidence-details" open>
      <summary class="archive-evidence-summary">
        <span class="archive-evidence-summary-main">
          <span id="archive-evidence-heading" class="archive-evidence-title">Archive evidence</span>
          <span class="badge">${esc(isLinkedNative ? "Linked native original" : "Imported from archive")}</span>
          ${schemas.length ? `<span class="badge info">${esc(schemas[0])}</span>` : ""}
          <span class="badge">${esc(filingBadgeLabel)}</span>
          ${legacyAliased ? `<span class="badge info">Legacy v1 alias</span>` : ""}
          ${val.pdf_restricted === true ? `<span class="badge warn">Restricted PDF</span>` : ""}
        </span>
        <span class="acct-meta">Separate from native portal synchronization</span>
      </summary>
      <div class="archive-evidence-body">
        <div class="archive-evidence-grid">
          <div class="archive-evidence-card">
            <h3 class="archive-evidence-subhead">Source and filing</h3>
            <dl class="archive-evidence-dl">
              <div class="archive-evidence-row"><dt>Source</dt><dd>${esc(originChannelLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Original provider</dt><dd>${esc(providerDisplay || "Unknown")}</dd></div>
              <div class="archive-evidence-row"><dt>Protocol</dt><dd>${esc(schemaSummary)}</dd></div>
              <div class="archive-evidence-row"><dt>Why filed</dt><dd>${esc(filingReasonLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Period</dt><dd>${esc(periodLabel)}</dd></div>
            </dl>
          </div>
          <div class="archive-evidence-card">
            <h3 class="archive-evidence-subhead">Validation &amp; restriction</h3>
            <dl class="archive-evidence-dl">
              <div class="archive-evidence-row"><dt>PDF validation</dt><dd>${esc(pdfValidationLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Restriction</dt><dd>${esc(pdfRestrictionLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Identity strength</dt><dd>${esc(identityStrengthLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Account evidence</dt><dd>${esc(accountEvidenceLabel)}</dd></div>
            </dl>
          </div>
          <div class="archive-evidence-card">
            <h3 class="archive-evidence-subhead">Version &amp; recovery status</h3>
            <dl class="archive-evidence-dl">
              <div class="archive-evidence-row"><dt>Visible versions</dt><dd>${esc(`${observedCount} visible · may not be complete`)}</dd></div>
              <div class="archive-evidence-row"><dt>Document status</dt><dd>${esc(`${statusParts.join(" · ")} · ${recoveryPolicyLabel}`)}</dd></div>
              <div class="archive-evidence-row"><dt>Sibling versions</dt><dd>${esc(siblingStatusLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Upstream recovery &amp; sign-ins</dt><dd>Unknown / unavailable (importer-only)</dd></div>
            </dl>
          </div>
          <div class="archive-evidence-card">
            <h3 class="archive-evidence-subhead">Archive counts for this document</h3>
            <dl class="archive-evidence-dl">
              <div class="archive-evidence-row"><dt>Expected</dt><dd>${esc(expectedLabel)}</dd></div>
              <div class="archive-evidence-row"><dt>Observed</dt><dd>${esc(`${observedCount} visible`)}</dd></div>
              <div class="archive-evidence-row"><dt>Held (private review)</dt><dd>${esc(String(heldCount))}</dd></div>
              <div class="archive-evidence-row"><dt>Missing</dt><dd>${esc(missingLabel)}</dd></div>
            </dl>
          </div>
        </div>
        <p class="acct-meta archive-evidence-note">Counts cover only the versions you can see. Check statement-fetch for missing files, local recovery and pending uploads.</p>
      </div>
    </details>
  </section>`;
}

function isZipDoc(d) {
  const mime = String(d?.source_mime || "").split(";")[0].trim().toLowerCase();
  return mime === "application/zip" || mime === "application/x-zip-compressed" || String(d?.filename || "").toLowerCase().endsWith(".zip");
}

function archiveMemberLabel(m) {
  return m.document_id
    ? humanizeDocTitle({ title: m.title, filename: m.filename, artifact_family: m.artifact_family })
    : m.filename;
}

function archiveDocLink(id, label, { cls = "", title = "", current = false } = {}) {
  return `<a class="${cls}${current ? " is-current" : ""}" href="${esc(buildDocUrl(id))}" data-archive-doc="${esc(id)}"${title ? ` title="${esc(title)}"` : ""}${current ? ' aria-current="page"' : ""}>${esc(label)}</a>`;
}

/** List-row marker for a file unpacked from a ZIP; the reader's archive strip links back to the ZIP. */
export function fromArchiveBadgeHtml(d) {
  const path = d?.parent_document_id ? parseProvenance(d).zip_member_path : "";
  return path
    ? ` <span class="badge archive-badge" title="${esc(`Unpacked from a ZIP archive (${path})`)}">from ZIP</span>`
    : "";
}

/**
 * The ZIP a document is, or came from, as a row of tabs: each file opens in the normal reader, the
 * current one is marked, and the original archive stays one click away.
 */
export function archiveStripHtml(archive, currentDocId, rawZipUrl) {
  if (!archive || !Array.isArray(archive.members)) return "";
  const onArchive = archive.document_id === currentDocId;
  const name = onArchive
    ? `<span class="archive-name">${esc(archive.filename)}</span>`
    : archiveDocLink(archive.document_id, archive.filename, { cls: "archive-name", title: "Show everything in this archive" });
  const tabs = archive.members.map((m) => (m.document_id
    ? archiveDocLink(m.document_id, archiveMemberLabel(m), { cls: "archive-tab", title: m.member_path, current: m.document_id === currentDocId })
    : `<span class="archive-tab is-unlinked" title="${esc(`${m.member_path} — not available as a document here`)}">${esc(m.filename)}</span>`)).join("");
  return `<nav class="archive-strip" aria-label="Files in this ZIP archive">
    <span class="badge">ZIP</span>${name}
    <span class="archive-tabs">${tabs}</span>
    <a class="btn btn-xs archive-download" href="${esc(rawZipUrl)}" target="_blank" rel="noopener">Download .zip</a>
  </nav>`;
}

/** The archive's own page: what it holds, each file linked to its document. */
export function archiveContentsHtml(archive) {
  const members = Array.isArray(archive?.members) ? archive.members : [];
  if (!members.length) {
    return `<div class="loading">None of this archive's files are available to you as documents. Download the .zip above to see them.</div>`;
  }
  const rows = members.map((m) => {
    const label = archiveMemberLabel(m);
    const nameCell = m.document_id
      ? archiveDocLink(m.document_id, label, { cls: "doc-title-link", title: m.member_path })
      : `<span class="acct-meta">${esc(label)}</span>`;
    const ext = (String(m.filename || "").match(/\.([a-z0-9]{2,5})$/i) || [])[1] || "";
    return `<tr>
      <td>${nameCell}</td>
      <td>${m.document_id ? `<span class="badge info">${esc(fmtFamily(m.artifact_family))}</span>` : `<span class="badge">Not in library</span>`}</td>
      <td class="fmt-badge-cell">${ext ? `<span class="fmt-badge">${esc(ext.toUpperCase())}</span>` : ""}</td>
      <td class="acct-meta">${m.source_bytes ? esc(fmtBytes(m.source_bytes)) : ""}</td>
      <td class="acct-meta mono">${esc(m.member_path)}</td>
    </tr>`;
  }).join("");
  return `<div class="table-scroll"><table class="archive-contents">
    <thead><tr><th>File</th><th>Type</th><th>Format</th><th>Size</th><th>Path in archive</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;
}

/** A file the library stored but could not read: say so and why, instead of an empty page. */
export function extractionErrorBannerHtml(doc) {
  if (doc?.parse_status !== "parse_error") return "";
  const reason = String(parseProvenance(doc).extraction_error || "").trim();
  const what = isZipDoc(doc) ? "Couldn't unpack this archive" : "Couldn't read this file";
  return `<div class="extraction-error-banner" role="status"><b>${what}.</b> ${esc(reason || "No reason was recorded.")} The original is kept; use Download to open it.</div>`;
}

export function parseProvenance(doc) {
  const raw = doc?.provenance_json;
  if (!raw) return {};
  if (typeof raw === "object") return raw;
  try {
    const parsed = JSON.parse(String(raw));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function extractRuleMatchers(doc, prov = null) {
  const p = prov || parseProvenance(doc);
  const meta = p.meta && typeof p.meta === "object" ? p.meta : {};
  const matchers = {};
  const provider = p.provider || meta.provider || doc?.provider || "";
  const rel = p.rel || meta.rel || "";
  const artifact = p.artifact_id || meta.artifact_id || p.artifact || meta.artifact || "";
  const kind = p.kind || meta.kind || "";
  const docType = p.doc_type || meta.doc_type || "";
  const owner = p.owner || meta.owner || "";
  if (provider) matchers.provider = String(provider);
  if (rel) matchers.rel = String(rel);
  if (artifact) matchers.artifact = String(artifact);
  if (kind) matchers.kind = String(kind);
  if (docType) matchers.doc_type = String(docType);
  if (owner) matchers.owner = String(owner);
  return matchers;
}

export function renderMatcherPillsHtml(obj, { includeReason = false } = {}) {
  const keys = [
    "provider", "rel", "artifact", "kind", "kind_prefix",
    "doc_type", "owner", "channel", "person", "path_glob", "filename_regex",
  ];
  const pills = [];
  for (const k of keys) {
    const val = obj?.[k];
    if (val !== undefined && val !== null && String(val).trim() !== "") {
      pills.push(`<span class="prov-pill"><span class="prov-key">${esc(k)}:</span> ${esc(val)}</span>`);
    }
  }
  if (includeReason && obj?.quarantine_reason) {
    pills.push(`<span class="prov-pill warn"><span class="prov-key">reason:</span> ${esc(obj.quarantine_reason)}</span>`);
  }
  return pills.join("");
}

export function buildAccountSelectOptionsHtml(selectedId = "", { includeNewOption = false, includePlaceholder = false, includeClosed = true } = {}) {
  const real = getRealAccounts();
  const active = real.filter((a) => a.status !== "closed");
  const closed = includeClosed ? real.filter((a) => a.status === "closed") : [];
  const groups = new Map();
  for (const a of active) {
    const inst = a.institution || "Other";
    if (!groups.has(inst)) groups.set(inst, []);
    groups.get(inst).push(a);
  }
  const opt = (a) => {
    const sel = a.account_id === selectedId ? " selected" : "";
    const scopeTag = a.owner_scope === "private" ? "Private" : "Shared";
    return `<option value="${esc(a.account_id)}" data-provider="${esc(a.provider || "upload")}" data-scope="${esc(a.owner_scope === "private" ? "private" : "ledger")}"${sel}>${esc(a.display_name || a.account_id)} (${esc(scopeTag)})</option>`;
  };
  let html = includePlaceholder ? `<option value="">Select target account…</option>` : "";
  for (const [inst, items] of groups.entries()) {
    html += `<optgroup label="${esc(inst)}">${items.map(opt).join("")}</optgroup>`;
  }
  if (closed.length) {
    html += `<optgroup label="Closed Archive">${closed.map(opt).join("")}</optgroup>`;
  }
  if (includeNewOption) {
    html += `<option value="__new__">+ New Account…</option>`;
  }
  return html;
}

export function buildFamilyOptionsHtml(selectedFamily = "") {
  const entries = Object.entries(FAMILY_LABELS);
  const hasSelected = selectedFamily && Object.prototype.hasOwnProperty.call(FAMILY_LABELS, selectedFamily);
  let html = "";
  if (selectedFamily && !hasSelected) {
    html += `<option value="${esc(selectedFamily)}" selected>${esc(selectedFamily)}</option>`;
  }
  html += entries
    .map(([val, label]) => `<option value="${esc(val)}"${val === selectedFamily ? " selected" : ""}>${esc(label)}</option>`)
    .join("");
  return html;
}

export function workspaceRootUrl(ledgerId = state.ledgerId) {
  const lid = String(ledgerId || "").trim();
  return lid && (state.ledgers || []).length > 1 ? `/?ledger_id=${encodeURIComponent(lid)}` : "/";
}

export function buildDocUrl(docId, { ledgerId = null, highlight = "", proofLabel = "", proofPeriod = "" } = {}) {
  const lid = String(ledgerId || state.ledgerId || "").trim();
  const qp = new URLSearchParams();
  if (lid) qp.set("ledger_id", lid);
  if (highlight) qp.set("highlight", highlight);
  if (proofLabel) qp.set("proof_label", proofLabel);
  if (proofPeriod) qp.set("proof_period", proofPeriod);
  const qs = qp.toString();
  return `/d/${encodeURIComponent(docId)}${qs ? `?${qs}` : ""}`;
}

export function buildAccountUrl(accountId, subtab = "documents", family = "", period = "", channel = "", leg = "") {
  const multi = (state.ledgers || []).length > 1 && Boolean(state.ledgerId);
  if (state.triageMode) {
    return multi ? `/?ledger_id=${encodeURIComponent(state.ledgerId)}&triage=1` : "/?triage=1";
  }
  const params = new URLSearchParams();
  if (multi) params.set("ledger_id", state.ledgerId);
  if (accountId) params.set("account", accountId);
  if (accountId && subtab && subtab !== "documents") params.set("tab", subtab);
  if (family) params.set("family", family);
  if (channel) params.set("channel", channel);
  if (period) params.set("period", period);
  if (leg && accountId && (!subtab || subtab === "documents")) params.set("leg", leg);
  const qs = params.toString();
  return qs ? `/?${qs}` : "/";
}

const MONTH_KEY_RE = /^\d{4}-(0[1-9]|1[0-2])$/;
const MONTH_INITIALS = ["J", "F", "M", "A", "M", "J", "J", "A", "S", "O", "N", "D"];
const MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MONTH_GRID_YEARS = 3;

// The account period filter: a calendar month means "documents whose period includes that month";
// any other value (old links) keeps the prefix match on period label or end date.
export function periodFilterQuery(filter) {
  const v = String(filter || "");
  if (!v) return "";
  return MONTH_KEY_RE.test(v) ? `&covers=${encodeURIComponent(v)}` : `&period=${encodeURIComponent(v)}`;
}

export function monthLabel(ym) {
  const m = Number(String(ym).slice(5, 7));
  return m >= 1 && m <= 12 ? `${MONTH_NAMES[m - 1]} ${String(ym).slice(0, 4)}` : String(ym);
}

// Year rows of 12 month cells from the account's first month with a statement or data export to this
// Extractors append a provenance block ("Extraction manifest (JSON Lines):" then one JSON object per
// line). It is audit metadata, not document text, so the reader leaves it out.
export function stripExtractionManifest(markdown) {
  const text = String(markdown ?? "");
  const marker = "Extraction manifest (JSON Lines):\n";
  const at = text.lastIndexOf(marker);
  if (at < 0 || (at > 0 && !text.slice(0, at).endsWith("\n"))) return text;
  const lines = text.slice(at + marker.length).split("\n").map((l) => l.trim()).filter(Boolean);
  if (!lines.length || !lines.every((l) => l.startsWith("{") && l.endsWith("}"))) return text;
  return text.slice(0, at).trimEnd();
}

export function pushAccountUrl() {
  const url = buildAccountUrl(state.selectedAccountId, state.accountSubtab, state.familyFilter, state.periodFilter, state.channelFilter, state.legFilter);
  history.pushState({ ledgerId: state.ledgerId }, "", url);
}

export function showSessionExpiredBanner() {
  if (state.sessionExpired) return;
  state.sessionExpired = true;
  if (state.fetchJobsTimer) {
    clearTimeout(state.fetchJobsTimer);
    state.fetchJobsTimer = null;
  }
  if (document.getElementById("session-expired-banner")) return;
  const next = encodeURIComponent(location.pathname);
  const el = document.createElement("div");
  el.id = "session-expired-banner";
  el.className = "session-expired-banner";
  el.setAttribute("role", "alert");
  el.innerHTML = `<span>Your session expired. Sign in again to continue.</span><a class="btn btn-primary btn-xs" href="/connections/login?next=${next}">Sign in again</a>`;
  document.body.prepend(el);
}

export async function api(path, opts = {}) {
  const res = await fetch(path, { credentials: "same-origin", ...opts });
  let body = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    try {
      body = await res.json();
    } catch (err) {
      // A cancelled or cut-off answer is not an empty one; only an error page may lack a readable body.
      if (res.ok || err?.name === "AbortError") throw err;
    }
  }
  if (!res.ok) {
    if (res.status === 401) {
      showSessionExpiredBanner();
    }
    const err = new Error(
      res.status === 401
        ? "Session expired — please sign in again"
        : ((body && (body.detail || body.error)) || `HTTP ${res.status}`)
    );
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return body;
}

export function showToast(msg, variant = "info") {
  const el = document.getElementById("toast");
  if (!el) return;
  if (state.toastTimer) {
    clearTimeout(state.toastTimer);
    state.toastTimer = null;
  }
  el.textContent = msg;
  el.classList.remove("hidden", "toast-ok", "toast-warn", "toast-err");
  if (variant === "ok") el.classList.add("toast-ok");
  else if (variant === "warn") el.classList.add("toast-warn");
  else if (variant === "err") el.classList.add("toast-err");
  const durationMs = variant === "err" ? 5500 : 3500;
  state.toastTimer = setTimeout(() => {
    el.classList.add("hidden");
    state.toastTimer = null;
  }, durationMs);
}

export function ledgerParam(ledgerId = state.ledgerId) {
  return `ledger_id=${encodeURIComponent(ledgerId)}`;
}

const _NUM_CELL_RE = /^[(\s+-]*(?:[€$£¥]|CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD)?\s*(?:\d{1,3}(?:[.,'\s]\d{3})+|\d+)(?:[.,]\d+)?\s*(?:%|CR|DR|[€$£¥])?[)\s]*$/i;

export function splitGfmRow(line) {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  const cells = [];
  let cur = "";
  for (let idx = 0; idx < trimmed.length; idx += 1) {
    const ch = trimmed[idx];
    if (ch === "\\" && idx + 1 < trimmed.length && trimmed[idx + 1] === "|") {
      cur += "|";
      idx += 1;
    } else if (ch === "|") {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

export function renderGfmSafe(markdown, { maxTableRows = Infinity } = {}) {
  const lines = String(markdown || "").split(/\r?\n/);
  const out = [];
  let i = 0;
  while (i < lines.length) {
    if (lines[i].trim().startsWith("|") && i + 1 < lines.length && /^\|\s*:?-{3,}/.test(lines[i + 1].trim())) {
      const headers = splitGfmRow(lines[i]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        rows.push(splitGfmRow(lines[i]));
        i += 1;
      }
      const totalRows = rows.length;
      const visibleRows = totalRows > maxTableRows ? rows.slice(0, maxTableRows) : rows;
      const numCols = headers.map((_, cIdx) => {
        const vals = visibleRows.slice(0, 60).map((r) => (r[cIdx] || "").trim()).filter(Boolean);
        if (!vals.length) return false;
        return vals.filter((v) => _NUM_CELL_RE.test(v)).length / vals.length >= 0.7;
      });
      const truncNote = totalRows > maxTableRows
        ? `<div class="preview-footer gfm-trunc-note"><span>Showing first ${maxTableRows.toLocaleString()} of ${totalRows.toLocaleString()} rows.</span><button type="button" class="btn btn-xs" data-expand-sec-table>Show all ${totalRows.toLocaleString()} rows</button></div>`
        : "";
      out.push(
        `<div class="data-table-wrap"><table class="gfm-table"><thead><tr>${headers.map((h, cIdx) => `<th${numCols[cIdx] ? ' class="num"' : ""}>${esc(h)}</th>`).join("")}</tr></thead><tbody>` +
          visibleRows.map((r) => `<tr>${headers.map((_, cIdx) => `<td${numCols[cIdx] ? ' class="num"' : ""}>${esc(r[cIdx] ?? "")}</td>`).join("")}</tr>`).join("") +
          `</tbody></table></div>${truncNote}`
      );
      continue;
    }
    const line = lines[i];
    if (line.startsWith("### ")) out.push(`<h4>${esc(line.slice(4))}</h4>`);
    else if (line.startsWith("## ")) out.push(`<h3>${esc(line.slice(3))}</h3>`);
    else if (line.startsWith("# ")) out.push(`<h2>${esc(line.slice(2))}</h2>`);
    else if (line.trim()) out.push(`<p>${esc(line)}</p>`);
    i += 1;
  }
  return out.join("\n");
}


/** A finished check that signed in with another account's login (it names those accounts). */
export function isOtherLoginJob(job) {
  return Array.isArray(job?.other_accounts) && job.other_accounts.length > 0 && TERMINAL_JOB_STATES.has(job.state);
}

export function formatJobBadge(job) {
  const st = job.state || "ready";
  if (isOtherLoginJob(job)) return { cls: "warn", label: "Different login" };
  if (st === "ready" || st === "starting") return { cls: "info", label: "Opening…" };
  if (st === "waiting") {
    if (job.interaction?.kind === "device" || job.runner === "android") {
      return { cls: "info", label: job.interaction?.label || "Continue on mobile device" };
    }
    if (job.reopened) {
      return { cls: "warn", label: "Waiting for you — confirmation" };
    }
    return { cls: "info", label: job.runner === "laptop" ? "Waiting for sign-in (Chrome)" : "Waiting for sign-in" };
  }
  if (st === "saving") {
    if (job.runner === "android") return { cls: "info", label: "Running on mobile device…" };
    return { cls: "info", label: job.runner === "laptop" ? "Running in Laptop Chrome…" : "Downloading & archiving…" };
  }
  if (st === "connected" || st === "connected_triage") {
    const n = Number(job.ingested || 0);
    const dup = Number(job.duplicates || 0);
    if (st === "connected_triage") {
      return { cls: "warn", label: n > 0 ? `✓ ${n} archived · triage needed` : "Triage needed" };
    }
    if (n > 0 && dup > 0) return { cls: "ok", label: `✓ ${n} new · ${dup} unchanged` };
    if (n > 0) return { cls: "ok", label: `✓ ${n} archived` };
    if (dup > 0) return { cls: "ok", label: `✓ ${dup} already archived` };
    return { cls: "ok", label: "✓ Complete" };
  }
  if (st === "empty") {
    // Nothing new is a clean run. Name the count only when every skip was "already on file".
    const skipped = Array.isArray(job.skipped) ? job.skipped.filter((s) => s && typeof s === "object") : [];
    const allHeld = skipped.length > 0 && skipped.every((s) => skipReasonLabel(s.reason) === SKIP_LABELS.already_held);
    return { cls: "ok", label: allHeld ? `✓ ${skipped.length} already on file` : "✓ Nothing new" };
  }
  if (st === "partial" || st === "partial_triage") return { cls: "warn", label: `⚠ Partial (${job.ingested || 0} archived)` };
  if (st === "cancelled") return { cls: "", label: "Cancelled" };
  return { cls: "err", label: st === "expired" || st === "timed_out" ? "Timed out" : "Failed" };
}

/** One plain line summarising where a runner stopped, e.g. "Last stage: logoff · 206 steps · 86.3 s". */
export function diagnosticsSummaryLine(diagnostics, timingsS) {
  const d = diagnostics && typeof diagnostics === "object" ? diagnostics : {};
  const parts = [];
  const stage = d.last_stage || d.stage;
  if (stage) parts.push(`Last stage: ${stage}`);
  const steps = Number(d.steps_count ?? (Array.isArray(d.steps) ? d.steps.length : NaN));
  if (Number.isFinite(steps) && steps > 0) parts.push(`${steps} ${steps === 1 ? "step" : "steps"}`);
  const total = Number(timingsS?.total);
  if (Number.isFinite(total) && total > 0) parts.push(`${Math.round(total * 10) / 10} s`);
  return parts.join(" · ");
}

/** Summarise the last observed screen from privacy-safe diagnostics (ui_probes / url_host_path / milestones). */
export function formatDiagnosticsLastScreen(diagnostics) {
  const d = diagnostics && typeof diagnostics === "object" && !Array.isArray(diagnostics) ? diagnostics : null;
  if (!d) {
    return { captured: false, headline: "No screen probe captured for this run.", items: [] };
  }
  const probes = Array.isArray(d.ui_probes) ? d.ui_probes.filter((p) => p && typeof p === "object") : [];
  const latestProbe = probes.length ? probes[probes.length - 1] : null;
  const urlHostPath = typeof d.url_host_path === "string" ? d.url_host_path.trim() : "";
  const milestones = Array.isArray(d.milestones)
    ? d.milestones
        .map((m) => {
          if (typeof m === "string") return m.trim();
          if (m && typeof m === "object") {
            return String(m.stage || m.step || m.name || m.page || m.at || "").trim();
          }
          return "";
        })
        .filter(Boolean)
    : [];

  const items = [];
  if (latestProbe) {
    const headParts = [];
    const focus = typeof latestProbe.focus === "string" ? latestProbe.focus.trim() : "";
    const at = typeof latestProbe.at === "string" ? latestProbe.at.trim() : "";
    if (focus) headParts.push(focus);
    if (at) headParts.push(`at ${at}`);
    if (probes.length > 1) headParts.push(`${probes.length} probes`);
    if (headParts.length) items.push({ label: "App view", value: headParts.join(" · ") });

    const notices = Array.isArray(latestProbe.notices)
      ? latestProbe.notices.map((x) => String(x || "").trim()).filter(Boolean)
      : [];
    if (notices.length) items.push({ label: "Notices", value: notices.slice(0, 4).join(", ") });

    const controls = Array.isArray(latestProbe.controls)
      ? latestProbe.controls.map((x) => String(x || "").trim()).filter(Boolean)
      : [];
    if (controls.length) items.push({ label: "Controls", value: controls.slice(0, 6).join(", ") });
  }
  if (urlHostPath) {
    items.push({ label: "Page", value: urlHostPath });
  }
  if (milestones.length) {
    items.push({ label: "Recent steps", value: milestones.slice(-3).join(" → ") });
  }
  if (latestProbe || urlHostPath) {
    return { captured: true, headline: "", items };
  }
  return {
    captured: false,
    headline: "No screen probe captured for this run.",
    items,
  };
}

export function renderDiagnosticsDetailsHtml(diagnostics, timingsS, extraMeta = null, cls = "job-details diag-details", isOpen = false, opts = {}) {
  const diag = diagnostics && typeof diagnostics === "object" && !Array.isArray(diagnostics) ? diagnostics : null;
  const timings = timingsS && typeof timingsS === "object" && !Array.isArray(timingsS) ? timingsS : null;
  const hasDiag = diag && Object.keys(diag).length > 0;
  const hasTimings = timings && Object.keys(timings).length > 0;
  const hasExtraError = !!(
    extraMeta &&
    typeof extraMeta === "object" &&
    String(extraMeta.error || "").trim() !== ""
  );
  if (!hasDiag && !hasTimings && !hasExtraError) return "";
  const lines = [];
  if (extraMeta && typeof extraMeta === "object") {
    for (const [k, v] of Object.entries(extraMeta)) {
      if (v !== null && v !== undefined && String(v).trim() !== "") {
        lines.push(`${k}: ${String(v)}`);
      }
    }
  }
  if (hasTimings) {
    const tParts = Object.entries(timings).map(([k, v]) => `${k}=${v}s`);
    lines.push(`timings: ${tParts.join(", ")}`);
  }
  if (hasDiag) {
    lines.push(JSON.stringify(diag, null, 2));
  }
  const screen = hasDiag ? formatDiagnosticsLastScreen(diag) : null;
  const screenHtml = screen
    ? `<div class="diag-screen"><span class="diag-screen-title">Last screen</span>${
        screen.headline ? `<span class="diag-screen-empty">${esc(screen.headline)}</span>` : ""
      }${screen.items
        .map(
          (it) =>
            `<div class="diag-screen-row"><span class="diag-screen-label">${esc(it.label)}:</span> ${esc(it.value)}</div>`,
        )
        .join("")}</div>`
    : "";
  const pre = `<pre class="diag-pre">${esc(lines.join("\n"))}</pre>`;
  if (opts.inline) {
    const summary = diagnosticsSummaryLine(diag, timings);
    return `<div class="${esc(cls)}"><div class="diag-head"><span class="diag-title">Diagnostics</span>${summary ? `<span class="diag-summary">${esc(summary)}</span>` : ""}<button type="button" class="btn btn-ghost btn-xs" data-copy-diag>Copy</button></div>${screenHtml}${pre}</div>`;
  }
  return `<details class="${esc(cls)}"${isOpen ? " open" : ""}><summary>Diagnostics</summary>${screenHtml}${pre}</details>`;
}


export function highlightTermHtml(text, term) {
  const raw = String(text ?? "");
  const needle = String(term || "").trim();
  if (!needle || needle.length < 2) return esc(raw);
  const re = new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  let out = "";
  let last = 0;
  let m;
  while ((m = re.exec(raw)) !== null) {
    if (m.index > last) out += esc(raw.slice(last, m.index));
    out += `<mark class="proof-mark hit-mark">${esc(m[0])}</mark>`;
    last = m.index + m[0].length;
    if (m[0].length === 0) re.lastIndex += 1;
  }
  if (last < raw.length) out += esc(raw.slice(last));
  return out;
}

export function formatPreviewCell(val) {
  if (val === null || val === undefined || val === "") return "—";
  if (typeof val !== "object") return String(val);
  if (Array.isArray(val)) return val.map(formatPreviewCell).filter((x) => x !== "—").join(", ") || "—";
  for (const key of ["name", "unstructured_array", "unstructured", "label", "description", "text", "value", "iban", "account"]) {
    if (val[key] !== null && val[key] !== undefined && val[key] !== "") return formatPreviewCell(val[key]);
  }
  const nonNull = Object.entries(val).filter(([, v]) => v !== null && v !== undefined && v !== "");
  if (!nonNull.length) return "—";
  return nonNull.map(([k, v]) => `${k}: ${formatPreviewCell(v)}`).join(" · ");
}

export function pickBalanceColumns(bals) {
  if (!bals.length) return [];
  const available = new Set();
  for (const b of bals) {
    if (b && typeof b === "object") Object.keys(b).forEach((k) => available.add(k));
  }
  const preferred = ["account", "currency", "amount", "category", "type", "reference_date"];
  const ordered = preferred.filter((k) => available.has(k));
  const noise = new Set([
    "created_at", "updated_at", "credit_limit_included", "financial_account_id",
    "id", "integrator_last_changed_at", "last_committed_transaction_entry_ref",
  ]);
  for (const k of available) {
    if (ordered.length >= 6) break;
    if (!ordered.includes(k) && !noise.has(k)) ordered.push(k);
  }
  return ordered.length ? ordered : [...available].slice(0, 6);
}

export function pickJsonColumns(txList) {
  if (!txList.length) return [];
  const available = Object.keys(txList[0]);
  const preferred = [
    "booking_date", "value_date", "date", "amount", "currency",
    "description", "remittance", "remittance_information", "counterparty",
    "creditor", "debtor", "merchant", "booked", "status",
  ];
  const ordered = preferred.filter((k) => available.includes(k));
  for (const k of available) {
    if (ordered.length >= 7) break;
    if (!ordered.includes(k) && !["created_at", "updated_at", "booking_datetime", "external_identifiers", "enriched"].includes(k)) {
      ordered.push(k);
    }
  }
  return ordered.length ? ordered.slice(0, 7) : available.slice(0, 7);
}


export function mergeAndSortActivity(events, runs, limit = 60) {
  const runMinuteKeys = new Set(
    (runs || []).map((r) => `${r.channel || ""}|${String(r.finished_at || r.started_at || "").slice(0, 16)}`)
  );
  const items = [];
  for (const e of events || []) {
    const ts = e.created_at || "";
    const isChannelSummary =
      (e.account_id === e.channel || e.account_id === `${e.channel}-shadow`) &&
      (e.status === "ok" || e.status === "completed");
    if (isChannelSummary && runMinuteKeys.has(`${e.channel || ""}|${String(ts).slice(0, 16)}`)) {
      continue;
    }
    let parsedDetails = null;
    if (typeof e.details_json === "string" && e.details_json.trim()) {
      try {
        const obj = JSON.parse(e.details_json);
        if (obj && typeof obj === "object" && !Array.isArray(obj)) parsedDetails = obj;
      } catch {
        parsedDetails = null;
      }
    } else if (e.details && typeof e.details === "object" && !Array.isArray(e.details)) {
      parsedDetails = e.details;
    }
    const rawReason = String(e.reason || "").trim();
    const quiet = quietFeedReason(parsedDetails);
    const summaryReason = quiet ?? summarizeActivityReason(rawReason);
    const rawError = rawReason && summaryReason && rawReason !== summaryReason ? rawReason : "";
    const diagMeta = parsedDetails || rawError
      ? {
          run_id: parsedDetails?.run_id || "",
          runner: parsedDetails?.runner || "",
          window_id: parsedDetails?.window_id || "",
          error: rawError,
        }
      : null;
    const rawSource = String(e.account_id || e.channel || "—");
    const isUnmapped = /^unmapped:/i.test(rawSource);
    const unmappedParts = isUnmapped ? rawSource.split(":") : [];
    const unmappedSlug = isUnmapped
      ? (String(e.provider || "").trim() || (unmappedParts.length >= 4 ? unmappedParts[2] : unmappedParts[1]) || "upload")
      : "";
    const sourceLabel = isUnmapped
      ? `${capitalize(unmappedSlug.replace(/[-_]+/g, " "))} (unmapped)`
      : rawSource;
    items.push({
      ts,
      source: sourceLabel,
      sub: e.actor || "",
      channel: e.channel || "",
      status: e.status || "",
      docs: e.document_count ?? 0,
      details: summaryReason || "—",
      diagnostics: parsedDetails?.diagnostics || null,
      timings_s: parsedDetails?.timings_s || null,
      diagMeta,
    });
  }
  for (const r of runs || []) {
    const ts = r.finished_at || r.started_at || "";
    items.push({
      ts,
      source: r.provider || r.channel || "—",
      sub: r.actor ? `${r.actor}${r.run_id ? ` · ${r.run_id}` : ""}` : (r.run_id || ""),
      channel: r.channel || "",
      status: r.status || "",
      docs: r.document_count ?? 0,
      details: r.details?.error || `${r.details?.deduplicated ?? 0} unchanged · ${r.details?.skipped ?? 0} skipped${Number(r.details?.findings || 0) > 0 ? ` · ${r.details.findings} finding(s)` : ""}`,
    });
  }
  items.sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
  return items.slice(0, limit);
}

export function renderActivityRowsHtml(items, emptyMsg) {
  if (!items.length) return `<tr><td colspan="6" class="acct-meta">${esc(emptyMsg)}</td></tr>`;
  return items.map((it) => {
    const t = fmtRelativeTime(it.ts);
    const diagHtml = renderDiagnosticsDetailsHtml(it.diagnostics, it.timings_s, it.diagMeta, "diag-details");
    return `<tr>
    <td class="mono acct-meta" title="${esc(t.title)}">${esc(t.label)}</td>
    <td><b>${esc(it.source)}</b>${it.sub ? `<div class="sub-muted">${esc(it.sub)}</div>` : ""}</td>
    <td>${esc(fmtChannel(it.channel))}</td>
    <td><span class="badge ${esc(it.status)}">${esc(fmtStatus(it.status))}</span></td>
    <td class="mono">${esc(it.docs)}</td>
    <td class="acct-meta">${esc(it.details)}${diagHtml}</td>
  </tr>`;
  }).join("");
}


export function parseNumericForSort(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return null;
  const negParen = s.startsWith("(") && s.endsWith(")");
  let cleaned = s
    .replace(/[()€$£¥%\s]/g, "")
    .replace(/^(?:CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD|CZK|NZD)/i, "")
    .replace(/(?:CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD|CZK|NZD|CR|DR|pcs?)$/i, "");
  if (!cleaned) return null;
  // EU format like 1.234,56 -> 1234.56
  if (/^[+-]?\d{1,3}(?:\.\d{3})+,\d+$/.test(cleaned) || /^[+-]?\d+,\d+$/.test(cleaned)) {
    cleaned = cleaned.replace(/\./g, "").replace(",", ".");
  } else {
    cleaned = cleaned.replace(/,/g, "");
  }
  const n = Number(cleaned);
  if (Number.isNaN(n)) return null;
  return negParen ? -Math.abs(n) : n;
}



export function formatAccountCoverageMeta(cov) {
  const hasEvidenceThrough = Boolean(cov && Object.prototype.hasOwnProperty.call(cov, "evidence_through"));
  const through = hasEvidenceThrough
    ? String(cov.evidence_through || "").trim()
    : String(cov?.latest_evidence_end || cov?.latest_period_end || "").trim();
  const hasCloseEnd = Boolean(cov && Object.prototype.hasOwnProperty.call(cov, "latest_close_period_end"));
  const lastStmt = hasCloseEnd
    ? String(cov.latest_close_period_end || "").trim()
    : String(cov?.latest_evidence_end || cov?.latest_period_end || "").trim();
  // Only an older statement is worth naming; a later date is an export end, not a statement.
  const lastStatement = (through && lastStmt && lastStmt < through) ? lastStmt : "";
  // Covered past the last statement (or with no statement yet) only because the portal was checked and had nothing newer.
  const checkedTo = [cov?.last_clean_check_to, cov?.verified_covered_to].map((v) => String(v || "").trim());
  const basis = (through && checkedTo.includes(through) && (!lastStmt || lastStmt < through)) ? "checked" : "";
  return { coveredTo: through || "—", lastStatement, basis };
}

export function formatAttentionBreakdown(missingCount, dueCount, feedIssueCount = 0) {
  const parts = [];
  const m = Number(missingCount || 0);
  const d = Number(dueCount || 0);
  const f = Number(feedIssueCount || 0);
  if (m > 0) parts.push(`${m} missing`);
  if (d > 0) parts.push(`${d} due`);
  if (f > 0) parts.push(`${f} feed ${f === 1 ? "issue" : "issues"}`);
  return parts.length ? parts.join(" · ") : "All up to date";
}

export function setPageTitle(viewTitle = "") {
  if (typeof document === "undefined") return;
  const clean = String(viewTitle || "").trim();
  document.title = clean ? `${clean} — Accounts Library` : "Accounts Library";
}

export function persistDismissedJobIds() {
  try {
    const arr = Array.from(state.dismissedJobIds).slice(-100);
    state.dismissedJobIds = new Set(arr);
    localStorage.setItem("al_dismissed_jobs", JSON.stringify(arr));
  } catch {
    try {
      sessionStorage.setItem("al_dismissed_jobs", JSON.stringify(Array.from(state.dismissedJobIds).slice(-100)));
    } catch { /* ignore */ }
  }
}

export function renderRedlineDiffHtml(diff, curDoc, prevId) {
  const prevLabel = diff?.previous ? `${diff.previous.period_end || "—"} · ${diff.previous.filename}` : String(prevId || "");
  const curLabel = diff?.current ? `${diff.current.period_end || "—"} · ${diff.current.filename}` : String(curDoc?.filename || "");
  const head = `<div class="diff-panel-head">
    <div><b>Redline Diff</b> <span class="acct-meta mono">${esc(prevLabel)} → ${esc(curLabel)}</span></div>
    <button type="button" class="btn btn-ghost btn-xs" id="diff-close-btn">Close</button>
  </div>`;
  if (diff?.unavailable) {
    return `<div class="diff-panel">${head}<div class="diff-line-collapsed">${esc(diff.reason || "Redline unavailable: missing extracted text.")}</div></div>`;
  }
  const hunks = Array.isArray(diff?.hunks) ? diff.hunks : [];
  if (!hunks.length || ((diff?.added_lines ?? 0) === 0 && (diff?.removed_lines ?? 0) === 0)) {
    return `<div class="diff-panel">${head}<div class="diff-line-collapsed">No textual differences.</div></div>`;
  }
  const linesHtml = [`<div class="diff-line-collapsed">+${esc(diff.added_lines ?? 0)} / -${esc(diff.removed_lines ?? 0)} lines</div>`];
  for (const h of hunks) {
    if (h.type === "collapsed") {
      linesHtml.push(`<div class="diff-line-collapsed">… (${esc(h.count ?? 0)} unchanged lines) …</div>`);
    } else if (h.type === "added") {
      for (const line of h.lines || []) linesHtml.push(`<div class="diff-line-added">+ ${esc(line)}</div>`);
    } else if (h.type === "removed") {
      for (const line of h.lines || []) linesHtml.push(`<div class="diff-line-removed">- ${esc(line)}</div>`);
    } else {
      for (const line of h.lines || []) linesHtml.push(`<div class="diff-line-equal">  ${esc(line)}</div>`);
    }
  }
  return `<div class="diff-panel">${head}<div class="diff-panel-body">${linesHtml.join("")}</div></div>`;
}

export function noteLedgerListMutation() {
  state.ledgerListEpoch = (state.ledgerListEpoch || 0) + 1;
}

export function nextSliceSeq(slice) {
  const key = `${slice}Seq`;
  state[key] = (state[key] || 0) + 1;
  return state[key];
}

export function canCommitSlice(slice, seq) {
  const key = `${slice}CommittedSeq`;
  return seq > (state[key] || 0);
}

export function markSliceCommitted(slice, seq) {
  const key = `${slice}CommittedSeq`;
  if (seq > (state[key] || 0)) {
    state[key] = seq;
  }
}

export function nextDataRefreshSeq() {
  state.dataRefreshSeq = (state.dataRefreshSeq || 0) + 1;
  return state.dataRefreshSeq;
}

export function recordHouseholdEligibilityOverlay(ledgerId, payload, seqOpts = null) {
  if (!ledgerId || !payload || payload.acl_managed === false) return;
  const accountsById = new Map();
  for (const entry of Array.isArray(payload.accounts) ? payload.accounts : []) {
    if (entry && entry.account_id) {
      accountsById.set(entry.account_id, Boolean(payload.connected && entry.eligible && entry.connected));
    }
  }
  const meSeq = Number.isFinite(seqOpts?.meSeq) ? Number(seqOpts.meSeq) : (state.meSeq || 0);
  const accountsSeq = Number.isFinite(seqOpts?.accountsSeq)
    ? Number(seqOpts.accountsSeq)
    : (state.accountsSeq || 0);
  state.hhEligibilityOverlay = {
    ledgerId,
    connected: Boolean(payload.connected),
    externalLedgerUrl: String(payload.external_ledger_url || ""),
    accountsById,
    meSeq,
    accountsSeq,
  };
}

export function applyHouseholdEligibilityToMe(meObj, ledgerId, reqMeSeq) {
  const ov = state.hhEligibilityOverlay;
  if (!meObj || !ov || ov.ledgerId !== ledgerId || reqMeSeq > ov.meSeq) return meObj;
  if ((meObj.external_ledger_url || "") === ov.externalLedgerUrl) return meObj;
  return { ...meObj, external_ledger_url: ov.externalLedgerUrl };
}

export function applyHouseholdEligibilityToAccounts(accountsList, ledgerId, reqAccountsSeq) {
  const ov = state.hhEligibilityOverlay;
  if (!Array.isArray(accountsList) || !ov || ov.ledgerId !== ledgerId || reqAccountsSeq > ov.accountsSeq) {
    return accountsList;
  }
  return accountsList.map((acct) => {
    if (!acct || !acct.account_id) return acct;
    let nextEligible;
    if (ov.accountsById.has(acct.account_id)) {
      nextEligible = ov.accountsById.get(acct.account_id);
    } else if (!ov.connected) {
      nextEligible = false;
    } else {
      return acct;
    }
    if (acct.external_ledger_eligible === nextEligible) return acct;
    return { ...acct, external_ledger_eligible: nextEligible };
  });
}

export function invalidateAllDataSlices() {
  nextDataRefreshSeq();
  nextSliceSeq("me");
  nextSliceSeq("accounts");
  nextSliceSeq("coverage");
  nextSliceSeq("observed");
  nextSliceSeq("feeds");
  nextSliceSeq("events");
  nextSliceSeq("search");
  state.meCommittedSeq = state.meSeq;
  state.accountsCommittedSeq = state.accountsSeq;
  state.coverageCommittedSeq = state.coverageSeq;
  state.observedCommittedSeq = state.observedSeq;
  state.feedsCommittedSeq = state.feedsSeq;
  state.eventsCommittedSeq = state.eventsSeq;
}

export function isExplicitLedgerDenialError(err) {
  const status = Number(err?.status || 0);
  const msg = String(err?.message || "").toLowerCase();
  const bodyErr = String(err?.body?.error || "").toLowerCase();
  const detail = String(err?.body?.detail || "").toLowerCase();
  return (
    status === 401 ||
    bodyErr === "forbidden_ledger" ||
    msg.includes("forbidden_ledger") ||
    detail.includes("forbidden_ledger")
  );
}

export function isMembershipDenialError(err) {
  const status = Number(err?.status || 0);
  const msg = String(err?.message || "").toLowerCase();
  const detail = String(err?.body?.detail || err?.body?.error || "").toLowerCase();
  return (
    status === 401 ||
    status === 403 ||
    status === 404 ||
    msg.includes("forbidden_ledger") ||
    detail.includes("forbidden_ledger")
  );
}

export function resetLedgerScopedState({ clearUploadFiles = true } = {}) {
  closeAllModals();
  if (typeof hooks.closeLedgerModals === "function") {
    hooks.closeLedgerModals();
  }
  if (typeof hooks.resetUploadDraft === "function") {
    hooks.resetUploadDraft({ clearFiles: clearUploadFiles });
  }
  if (state.searchTimer) {
    clearTimeout(state.searchTimer);
    state.searchTimer = null;
  }
  state.searchAccountId = "";
  state.searchFamily = "";
  state.cmdIdx = -1;
  const cmdInput = document.getElementById("cmd-input");
  if (cmdInput) cmdInput.value = "";
  const cmdResults = document.getElementById("cmd-results");
  if (cmdResults) {
    cmdResults.innerHTML = `<div class="loading">Type to search statements, amounts, accounts, or filenames…</div>`;
  }
  invalidateAllDataSlices();
  state.hhEligibilityOverlay = null;
  if (state.me && typeof state.me === "object") {
    state.me = {
      ...state.me,
      active_ledger_id: "",
      ledger_role: "viewer",
      external_ledger_url: "",
    };
  }
  state.accounts = [];
  state.coverage = null;
  state.observed = null;
  state.coverageMap = new Map();
  state.coverageStatus = "loading";
  state.feeds = null;
  state.fetchJobs = [];
  state.renderSeq = (state.renderSeq || 0) + 1;
}

export function applyServerLedgers(me, startLedgerEpoch, { fromBoot = false } = {}) {
  const prevPersonId = String(
    state.me?.person_id || (fromBoot || state.activeDocId || state.accountsLoaded ? state.personId : "") || ""
  ).trim();
  const nextPersonId = String(me?.person_id || "").trim();
  const identityChanged = Boolean(prevPersonId && nextPersonId && prevPersonId !== nextPersonId);
  if (nextPersonId) {
    state.personId = nextPersonId;
  }
  if (identityChanged) {
    if (!fromBoot) {
      resetLedgerScopedState({ clearUploadFiles: true });
    }
    state.activeDocId = null;
    state.readerOrigin = null;
    state.selectedAccountId = null;
    state.accountOverview = null;
    state.accountsLoaded = false;
    state.triageMode = false;
    state.familyFilter = "";
    state.channelFilter = "";
    state.legFilter = "";
    state.periodFilter = "";
    state.docOffset = 0;
    state.listScrollCache?.clear?.();
    state.restoreListKey = null;
    state.bootedLedgerId = "";
    state.me = me;
    state.ledgers = me?.ledgers || [];
    const pane = typeof document !== "undefined" ? document.getElementById("main-pane") : null;
    if (pane && !fromBoot) {
      pane.innerHTML = `<div class="loading">Session changed — reloading…</div>`;
    }
    if (typeof history?.replaceState === "function") {
      history.replaceState({}, "", "/");
    }
    const cmdPh = typeof document !== "undefined" ? document.getElementById("cmd-placeholder") : null;
    if (cmdPh && state.me?.stats?.documents != null) {
      cmdPh.textContent = `Search ${state.me.stats.documents} documents, amounts, filenames…`;
    }
    if (!fromBoot) {
      state.bootSeq = (state.bootSeq || 0) + 1;
      if (typeof hooks.handleIdentityChanged === "function") {
        return {
          identityChanged: true,
          reloadPromise: Promise.resolve(hooks.handleIdentityChanged(me)),
        };
      }
    }
    return { identityChanged: true, reloadPromise: null };
  }

  const prevDefault = state.me?.default_ledger_id;
  const prevLedgers = state.ledgers;
  if ((state.ledgerListEpoch || 0) !== startLedgerEpoch) {
    const serverRoles = new Map();
    for (const sl of Array.isArray(me?.ledgers) ? me.ledgers : []) {
      if (sl?.ledger_id && sl?.role) {
        serverRoles.set(String(sl.ledger_id), sl.role);
      }
    }
    if (me?.active_ledger_id && me?.ledger_role) {
      serverRoles.set(String(me.active_ledger_id), me.ledger_role);
    }
    const baseLedgers = Array.isArray(prevLedgers) ? prevLedgers : (me.ledgers || []);
    const keptLedgers = baseLedgers.map((l) => {
      const lid = l?.ledger_id ? String(l.ledger_id) : "";
      if (lid && serverRoles.has(lid) && l.role !== serverRoles.get(lid)) {
        return { ...l, role: serverRoles.get(lid) };
      }
      return l;
    });
    const hasPrevDefault = Boolean(prevDefault && keptLedgers.some((l) => l.ledger_id === prevDefault));
    state.me = hasPrevDefault
      ? { ...me, ledgers: keptLedgers, default_ledger_id: prevDefault }
      : { ...me, ledgers: keptLedgers };
    state.ledgers = keptLedgers;
  } else {
    state.me = me;
    state.ledgers = me.ledgers || [];
  }
  const cmdPh = typeof document !== "undefined" ? document.getElementById("cmd-placeholder") : null;
  if (cmdPh && state.me?.stats?.documents != null) {
    cmdPh.textContent = `Search ${state.me.stats.documents} documents, amounts, filenames…`;
  }
  if (typeof hooks.reconcileOpenWorkspaceModalForMe === "function") {
    hooks.reconcileOpenWorkspaceModalForMe();
  }
  return { identityChanged: false, reloadPromise: null };
}

export const hooks = {};

export function debounce(fn, waitMs = 150) {
  let timer = null;
  return (...args) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn(...args);
    }, waitMs);
  };
}

export function isSafeSameOriginUrl(rawUrl, origin = (typeof window !== "undefined" ? window.location.origin : "")) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed, origin || "https://example.invalid");
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
    if (origin && parsed.origin !== origin) return false;
    return true;
  } catch {
    return false;
  }
}

const _modalStack = [];
let _modalFocusTrapBound = false;

function _focusableInModal(root) {
  if (!root || typeof root.querySelectorAll !== "function") return [];
  return Array.from(
    root.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
  ).filter((el) => !el.closest(".hidden") && el.offsetParent !== null);
}

function _ensureModalFocusTrap() {
  if (_modalFocusTrapBound || typeof document === "undefined") return;
  _modalFocusTrapBound = true;
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Tab" || _modalStack.length === 0) return;
    let topEl = null;
    for (let i = _modalStack.length - 1; i >= 0; i -= 1) {
      const el = document.getElementById(_modalStack[i].id);
      if (el && !el.classList.contains("hidden")) {
        topEl = el;
        break;
      }
    }
    if (!topEl) return;
    const focusables = _focusableInModal(topEl);
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first || !topEl.contains(document.activeElement)) {
        e.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !topEl.contains(document.activeElement)) {
      e.preventDefault();
      first.focus();
    }
  });
}

function _restoreFocus(opener) {
  if (!opener || typeof opener.focus !== "function") return;
  if (typeof document !== "undefined" && !document.contains(opener)) return;
  try {
    opener.focus();
  } catch {
    // ignore focus errors on detached/unfocusable elements
  }
}

export function pushModal(id, closeFn) {
  _ensureModalFocusTrap();
  const existingIdx = _modalStack.findIndex((m) => m.id === id);
  const existingOpener = existingIdx >= 0 ? _modalStack[existingIdx].opener : null;
  if (existingIdx >= 0) _modalStack.splice(existingIdx, 1);
  const opener = existingOpener || (typeof document !== "undefined" ? document.activeElement : null);
  _modalStack.push({ id, closeFn, opener });
}

export function popModal(id) {
  const idx = _modalStack.findIndex((m) => m.id === id);
  if (idx < 0) return;
  const [removed] = _modalStack.splice(idx, 1);
  if (_modalStack.length === 0 && removed?.opener) {
    _restoreFocus(removed.opener);
  }
}

export function closeTopModal() {
  while (_modalStack.length > 0) {
    const top = _modalStack.pop();
    const el = typeof document !== "undefined" ? document.getElementById(top.id) : null;
    if (!el || !el.classList.contains("hidden")) {
      top.closeFn();
      if (_modalStack.length === 0 && top.opener) {
        _restoreFocus(top.opener);
      }
      return true;
    }
  }
  return false;
}

export function closeAllModals() {
  let closed = false;
  while (_modalStack.length > 0) {
    const top = _modalStack.pop();
    closed = true;
    try {
      top.closeFn();
    } catch {
      // ignore close errors during workspace teardown
    }
  }
  return closed;
}

export function highlightTermsInHtml(html, query) {
  const raw = String(query || "").trim();
  if (!html || raw.length < 2) return html;
  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const escapedFull = esc(raw);
  const tokens = Array.from(
    new Set(
      raw
        .split(/\s+/)
        .map((t) => t.trim())
        .filter((t) => t.length >= 2)
    )
  ).sort((a, b) => b.length - a.length);
  const alternatives = [escapedFull, ...tokens.map((t) => esc(t))];
  const uniqAlts = Array.from(new Set(alternatives)).filter((a) => a.length >= 2);
  if (!uniqAlts.length) return html;
  // Match HTML entities intact so searching "amp" or "lt" never corrupts "&amp;" or "&lt;".
  const tokenRe = new RegExp(`(&(?:#\\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);)|(${uniqAlts.map(escapeRe).join("|")})`, "gi");
  return String(html)
    .split(/(<[^>]+>)/g)
    .map((part) => {
      if (!part || part.startsWith("<")) return part;
      return part.replace(tokenRe, (full, entity, match) => {
        if (entity) return entity;
        return `<mark class="proof-mark hit-mark">${match}</mark>`;
      });
    })
    .join("");
}

// ---- Account Activity ---------------------------------------------------------------------------
// One account's history, newest day first: its own capture events (repeats grouped), documents as they
// were added (attached to the sync that brought them when one did), and the shared feed's routine
// checks folded into one line per day. The latest failure with no success after it is lifted out as
// the attention card.

const ACTIVITY_OK = new Set(["ok", "completed", "success"]);
const ACTIVITY_ERR = new Set(["error", "failed", "login_timeout", "timeout"]);
const ACTIVITY_WARN = new Set(["partial", "quiet_warning"]);
const WEEKDAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export function activityTone(status) {
  const st = String(status || "").toLowerCase();
  if (ACTIVITY_OK.has(st)) return "ok";
  if (ACTIVITY_ERR.has(st)) return "err";
  if (ACTIVITY_WARN.has(st)) return "warn";
  return "muted";
}

const TECHNICAL_ERROR_LABELS = {
  pypdf_missing: "Could not check the PDF",
  zip_no_pdf_members: "Statement archive contained no PDF",
  invalid_pdf: "Downloaded PDF was invalid",
  period_mismatch: "Downloaded statement was for a different period",
  generate_timeout: "Bank took too long to generate the report",
  viewer_timeout: "Bank document viewer timed out",
  download_timeout: "Download timed out",
};

const FILE_ERROR_PREFIX_RE = /^[a-zA-Z0-9._-]+\.(?:pdf|zip|csv|json|xlsx?|txt|html?):\s+(.+)$/;
const BROWSE_WRAPPER_RE = /^browse(?:\s+relay\s+tool)?\s+[a-z0-9_-]+(?:\s+--[a-z0-9_-]+)?\s+failed(?::\s*|\s*(?=\r?\n|$))/i;
const BROWSE_TAB_LINE_RE = /^tab:\s*\S+$/i;
const JS_STACK_LINE_RE = /^\s+at\s+/;

function unwrapTransportError(raw) {
  let text = String(raw ?? "").trim();
  if (!text) return "";
  text = text.replace(BROWSE_WRAPPER_RE, "").trim();
  const lines = [];
  for (const rawLine of text.split(/\r?\n/)) {
    if (JS_STACK_LINE_RE.test(rawLine)) break;
    const trimmed = rawLine.trim();
    if (!trimmed || BROWSE_TAB_LINE_RE.test(trimmed)) continue;
    lines.push(trimmed);
  }
  return lines[0] || "";
}

/** Turn runner error strings into plain language (drop transport framing, Python reprs, CSS selectors, and float noise). */
export function humanizeJobError(raw) {
  let msg = unwrapTransportError(raw);
  if (!msg) return "";
  if (/^TimeoutError$/i.test(msg)) return "Timed out waiting for the bank page";
  msg = msg.replace(/^(?:[A-Za-z]*Error|Exception):\s*/, "");
  // Collapse Playwright / browse selector-wait timeouts into plain language (raw selector stays in Diagnostics).
  const browseWait = msg.match(/^Timed out after (\d+)\s*ms waiting for\b/i);
  if (browseWait) {
    const secs = Math.max(1, Math.round(Number(browseWait[1]) / 1000));
    return `Timed out waiting for the bank page (${secs} s)`;
  }
  const pwWait = msg.match(/^(?:(?:Page|Locator|Frame)\.[^:]+:\s*)?Timeout\s+(\d+)\s*ms\s+exceeded\b/i);
  if (pwWait) {
    const secs = Math.max(1, Math.round(Number(pwWait[1]) / 1000));
    return `Timed out waiting for the bank page (${secs} s)`;
  }
  // Unwrap "<filename>: <technical_code>: ..." emitted by stage.add() validators.
  const fileMatch = msg.match(FILE_ERROR_PREFIX_RE);
  const candidate = fileMatch ? fileMatch[1].trim() : msg;
  const codeMatch = candidate.match(/^([a-z][a-z0-9_-]*)(?::|$)/);
  // Providers may prefix a shared code with their own id ("<provider>_zip_no_pdf_members").
  const code = codeMatch && (Object.hasOwn(TECHNICAL_ERROR_LABELS, codeMatch[1]) ? codeMatch[1] : codeMatch[1].replace(/^[a-z0-9-]+?_/, ""));
  if (code && Object.hasOwn(TECHNICAL_ERROR_LABELS, code)) {
    return TECHNICAL_ERROR_LABELS[code];
  }
  msg = msg.replace(/\(\(([^()]*)\)\)|\(([^()]*,\s*)\)/g, (_m, a, b) => {
    const items = String(a ?? b ?? "").match(/['"]([^'"]+)['"]/g) || [];
    const clean = items.map((x) => x.slice(1, -1)).filter(Boolean);
    return clean.length ? `(${clean.join(" or ")})` : "";
  });
  msg = msg.replace(/(\d+)\.0s\b/g, "$1 s").replace(/(\d+\.\d)\d*s\b/g, "$1 s");
  return msg.replace(/\s{2,}/g, " ").trim();
}

const URL_START_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

// "month-not-available:December 2026" -> "Month not available: December 2026"; prose passes through.
export function humanizeActivityReason(reason) {
  let s = String(reason || "").trim().replace(/\s*\(\d+ runs?\)\s*$/, "");
  s = s.replace(/^([a-z_]+(?:-[a-z_]+)*)(:(?!\/\/)|$)/, (_m, code, colon) => code.replace(/[-_]/g, " ") + (colon ? ": " : ""));
  s = s.replace(/:\s{2,}/, ": ");
  return s && !URL_START_RE.test(s) ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

// A bank feed that has sent nothing for a while, from the event's structured details (not its prose).
export function quietFeedReason(details, { titled = false } = {}) {
  if (details?.kind !== "synci_max_quiet_exceeded") return null;
  const since = /^\d{4}-\d{2}-\d{2}/.test(String(details.since || "")) ? String(details.since).slice(0, 10) : "";
  if (since) return titled ? `Nothing new since ${since}` : `The bank feed sent no new data since ${since}`;
  return titled ? "" : "The bank feed sent no new data";
}

const ACTIVITY_REASON_MAX = 140;
const PER_ITEM_RE = /^([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\s+(\d{4})-(\d{2}):\s*(.+)$/;

function capitalize(s) {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
}

/**
 * One readable line for a sync's reason. Runner output is cut to its first line and stripped of Python
 * reprs; a per-item list ("current-csv 2026-09: msg; savings-pdf 2026-10: msg") is grouped by message
 * ("Msg: current CSV Sep, savings PDF Oct"). The full text stays in the row's tooltip.
 */
export function summarizeActivityReason(raw) {
  const full = String(raw || "").trim();
  if (!full) return "";
  const first = full.split(/\r?\n/)[0].trim();
  const parts = first.split(/;\s+/);
  let out;
  if (parts.length > 1 && parts.every((p) => PER_ITEM_RE.test(p))) {
    const groups = new Map();
    for (const p of parts) {
      const [, artifact, , mm, msg] = p.match(PER_ITEM_RE);
      const text = humanizeJobError(msg).replace(/\s*\((?:\.[a-z0-9]+(?: or )?)+\)/gi, "").replace(/\s{2,}/g, " ").trim();
      const fmt = (artifact.match(/-(csv|pdf|xls|xlsx|json|zip)$/i) || [])[1] || "";
      const base = fmt ? artifact.slice(0, -(fmt.length + 1)) : artifact;
      const key = `${base.replace(/-/g, " ")} ${MONTH_NAMES[Number(mm) - 1] || mm}`;
      if (!groups.has(text)) groups.set(text, new Map());
      const items = groups.get(text);
      if (!items.has(key)) items.set(key, []);
      if (fmt && !items.get(key).includes(fmt.toUpperCase())) items.get(key).push(fmt.toUpperCase());
    }
    out = [...groups].map(([text, items]) => {
      const list = [...items].map(([key, fmts]) => {
        const sp = key.lastIndexOf(" ");
        return fmts.length ? `${key.slice(0, sp)} ${fmts.join("/")}${key.slice(sp)}` : key;
      });
      return `${capitalize(text)}: ${list.join(", ")}`;
    }).join("; ");
  } else {
    out = humanizeActivityReason(humanizeJobError(full));
  }
  if (!URL_START_RE.test(out)) out = capitalize(out);
  return out.length > ACTIVITY_REASON_MAX ? `${out.slice(0, ACTIVITY_REASON_MAX - 1).trimEnd()}…` : out;
}

// Skip reason codes from statement-fetch, in words. Unknown codes are spelled out as they are.
const SKIP_LABELS = {
  already_held: "already on file",
  "no-movements": "no transactions",
  "no-documents": "no documents",
  "no-export-button": "nothing to export",
  "month-not-available": "month not out yet",
  download_timeout: "download timed out",
  session_budget: "ran out of time",
  budget_truncated: "ran out of time",
  empty: "no activity",
  "empty:no-activity": "no activity",
  "empty:before-history": "before account opened",
  "empty:hub-not-active": "not in the app",
  "empty:item-missing": "not in the app",
  "year-tab-missing": "year not listed",
  off_page_click_unavailable: "needs manual download",
  pypdf_missing: "could not check the PDF",
};

export function skipReasonLabel(reason) {
  const s = String(reason || "").trim();
  const sub = s.match(/^([a-z_]+(?:-[a-z_]+)*:[a-z_]+(?:-[a-z_]+)*)$/);
  if (sub && SKIP_LABELS[sub[1]]) return SKIP_LABELS[sub[1]];
  const code = s.match(/^([a-z_]+(?:-[a-z_]+)*)(?::|$)/);
  if (code && SKIP_LABELS[code[1]]) return SKIP_LABELS[code[1]];
  const label = code ? code[1].replace(/[-_]/g, " ") : s.split(/\r?\n/)[0];
  return (label || "other").toLowerCase();
}

/** "Skipped 4: 2 already held, 1 no movements, 1 download timeout" from a sync's details.skipped. */
export function activitySkippedSummary(skipped) {
  if (!Array.isArray(skipped)) return "";
  const entries = skipped.filter((s) => s && typeof s === "object");
  if (!entries.length) return "";
  const counts = new Map();
  for (const s of entries) {
    const label = skipReasonLabel(s.reason);
    counts.set(label, (counts.get(label) || 0) + 1);
  }
  const parts = [...counts].sort((a, b) => b[1] - a[1]).map(([label, n]) => `${n} ${label}`);
  return `Skipped ${entries.length}: ${parts.join(", ")}`;
}

// Repeats of one failure differ only in counts, durations and timestamps.
function activityReasonKey(reason) {
  return String(reason || "")
    .replace(/\bsince \S+/gi, "")
    .replace(/\d+(?:\.\d+)?/g, "#")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

function pad2(n) {
  return String(n).padStart(2, "0");
}

function activityDayKey(dt) {
  return `${dt.getFullYear()}-${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())}`;
}

export function activityDayLabel(dayKey, now = new Date()) {
  const today = activityDayKey(now);
  const y = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (dayKey === today) return "Today";
  if (dayKey === activityDayKey(y)) return "Yesterday";
  const [yy, mm, dd] = dayKey.split("-").map(Number);
  const dt = new Date(yy, mm - 1, dd);
  const base = `${WEEKDAY_NAMES[dt.getDay()]} ${dd} ${MONTH_NAMES[mm - 1]}`;
  return yy === now.getFullYear() ? base : `${base} ${yy}`;
}

export function activityClock(iso) {
  const dt = new Date(iso);
  return Number.isNaN(dt.getTime()) ? "" : `${pad2(dt.getHours())}:${pad2(dt.getMinutes())}`;
}

function parseActivityDetails(e) {
  if (e && e.details && typeof e.details === "object" && !Array.isArray(e.details)) return e.details;
  if (typeof e?.details_json === "string" && e.details_json.trim()) {
    try {
      const obj = JSON.parse(e.details_json);
      if (obj && typeof obj === "object" && !Array.isArray(obj)) return obj;
    } catch {
      return null;
    }
  }
  return null;
}

function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

export function activityEventTitle(status, channelLabel, docs = 0, { budgetPaused = false } = {}) {
  const st = String(status || "").toLowerCase();
  const src = channelLabel || "Sync";
  if (ACTIVITY_OK.has(st)) return docs > 0 ? `${src} · ${plural(docs, "new document")}` : `${src} · checked, nothing new`;
  if (st === "login_timeout") return `${src} · sign-in timed out`;
  if (st === "timeout") return `${src} · timed out`;
  if (ACTIVITY_ERR.has(st)) return `${src} · sync failed`;
  if (st === "partial") {
    const partialLabel = budgetPaused ? "paused at session limit" : "partly failed";
    return docs > 0 ? `${src} · ${partialLabel}, ${plural(docs, "new document")}` : `${src} · ${partialLabel}`;
  }
  if (st === "quiet_warning") return `${src} · no new data`;
  if (st === "skipped") return `${src} · skipped`;
  if (st === "empty") return `${src} · nothing found`;
  if (st === "cancelled" || st === "canceled") return `${src} · cancelled`;
  return `${src} · ${humanizeActivityReason(st) || "event"}`;
}

// "Broker report · Oct 2026": a period tells same-named documents apart.
function activityDocTitle(d) {
  const title = humanizeDocTitle(d) || d.document_id;
  if (d.artifact_family === "synci_capture" || !d.period_end) return title;
  const period = fmtPeriod(d, "");
  return period && !title.includes(period) ? `${title} · ${period}` : title;
}

export function buildAccountActivity({
  events = [],
  runs = [],
  arrivals = [],
  account = null,
  manualChannels = [],
  now = new Date(),
  maxDays = 14,
} = {}) {
  const chLabel = (ch) => fmtChannel(ch, account);
  const acctId = String(account?.account_id || "");
  const parsed = (events || [])
    .filter((e) => e && e.created_at)
    .map((e) => ({ e, details: parseActivityDetails(e), status: String(e.status || "").toLowerCase() }));
  // Older syncs also wrote one row per skipped item next to their own row. Fold such a row into that
  // sync (same channel, written within a few seconds); syncs that predate details.skipped get their
  // skip list from the folded rows.
  const syncs = parsed.filter((p) => p.status !== "skipped");
  const folded = new Map();
  const foldInto = (p) => {
    if (p.status !== "skipped") return null;
    const t = Date.parse(p.e.created_at);
    let best = null;
    for (const s of syncs) {
      if (s.e.channel !== p.e.channel) continue;
      const dt = Math.abs(Date.parse(s.e.created_at) - t);
      if (dt <= 5000 && (!best || dt < best.dt)) best = { s, dt };
    }
    return best ? best.s : null;
  };
  const kept = [];
  for (const p of parsed) {
    const sync = foldInto(p);
    if (!sync) {
      kept.push(p);
      continue;
    }
    if (!folded.has(sync)) folded.set(sync, []);
    folded.get(sync).push(p.details && typeof p.details === "object" ? p.details : { reason: p.e.reason });
  }
  const evs = kept
    .map((p) => {
      const { e, details, status } = p;
      const skippedList = Array.isArray(details?.skipped) ? details.skipped : folded.get(p);
      const reasonFull = String(e.reason || "").trim();
      // The row title already says a quiet feed sent no new data.
      const reason = quietFeedReason(details, { titled: true }) ?? summarizeActivityReason(reasonFull);
      const rawError = reasonFull && reason && reasonFull !== reason ? reasonFull : "";
      const hasErrors = Boolean(reasonFull) || (Array.isArray(details?.errors) && details.errors.length > 0);
      const budgetPaused = status === "partial" && !hasErrors;
      // A sync's committed-file list, trimmed by the server to this account: count only new files.
      const total = Math.max(0, Number(e.document_count || 0));
      const list = Array.isArray(details?.documents) && details.documents.some((d) => d && typeof d === "object" && "created" in d)
        ? details.documents
        : null;
      const here = list && acctId
        ? list.filter((d) => d?.created === true && String(d?.account_id || "") === acctId).length
        : total;
      return {
        kind: "event",
        ts: e.created_at,
        tsFirst: e.created_at,
        count: 1,
        status,
        budgetPaused,
        tone: activityTone(status),
        channel: e.channel || "",
        actor: e.actor || "",
        reason,
        reasonFull,
        reasonKey: activityReasonKey(reason),
        skippedSummary: status === "skipped" ? "" : activitySkippedSummary(skippedList),
        docs: here,
        countsKnown: Boolean(list && acctId),
        docIds: list && acctId
          ? new Set(list.filter((d) => d?.created === true && String(d?.account_id || "") === acctId && d?.document_id).map((d) => String(d.document_id)))
          : null,
        documents: [],
        diagnostics: details?.diagnostics || null,
        timings_s: details?.timings_s || null,
        diagMeta: details || rawError
          ? {
              run_id: details?.run_id || "",
              runner: details?.runner || "",
              window_id: details?.window_id || "",
              error: rawError,
            }
          : null,
      };
    })
    .sort((a, b) => String(b.ts).localeCompare(String(a.ts)));

  // Files unpacked from an archive belong to the archive's row, not a row of their own.
  const arrivalIds = new Set((arrivals || []).map((d) => d?.document_id).filter(Boolean));
  const unpacked = new Map();
  for (const d of arrivals || []) {
    const parent = d?.parent_document_id;
    if (parent && arrivalIds.has(parent)) unpacked.set(parent, (unpacked.get(parent) || 0) + 1);
  }
  const docs = (arrivals || [])
    .filter((d) => d && d.captured_at && d.document_id && !(d.parent_document_id && arrivalIds.has(d.parent_document_id)))
    .map((d) => ({
      id: d.document_id,
      title: unpacked.has(d.document_id)
        ? `${activityDocTitle(d)} · ${plural(unpacked.get(d.document_id), "file")} inside`
        : activityDocTitle(d),
      ts: d.captured_at,
      channel: d.channel || "",
      used: false,
    }))
    .sort((a, b) => String(b.ts).localeCompare(String(a.ts)));

  // Documents a sync reported belong to that sync's row: by id when it listed them, otherwise (older
  // syncs) those added up to 45 minutes before it finished, never a manual upload.
  for (const ev of evs) {
    if (!ev.docIds?.size) continue;
    for (const d of docs) {
      if (!d.used && ev.docIds.has(d.id)) {
        d.used = true;
        ev.documents.push(d);
      }
    }
  }
  for (const ev of evs) {
    if (ev.docIds?.size || ev.docs <= 0 || (ev.tone !== "ok" && ev.status !== "partial")) continue;
    const end = Date.parse(ev.ts) + 5 * 60_000;
    const start = Date.parse(ev.ts) - 45 * 60_000;
    for (const d of docs) {
      if (ev.documents.length >= ev.docs) break;
      const t = Date.parse(d.ts);
      if (!d.used && t >= start && t <= end && (d.channel !== "upload" || ev.channel === "upload")) {
        d.used = true;
        ev.documents.push(d);
      }
    }
  }
  // Older syncs recorded only their total. When fewer of its documents arrived in this account, the
  // rest were filed elsewhere or already on file: which one is unknown, so claim only what arrived here
  // (unless the arrival list was cut short).
  const arrivalsComplete = (arrivals || []).length < 200;
  const oldestArrival = docs.length ? docs[docs.length - 1].ts : "";
  for (const ev of evs) {
    if (ev.countsKnown || !acctId || ev.docs <= 0 || ev.documents.length >= ev.docs) continue;
    if (!arrivalsComplete && String(ev.ts) <= String(oldestArrival)) continue;
    ev.unplaced = ev.docs - ev.documents.length;
    ev.docs = ev.documents.length;
  }

  // Attention: the newest failure, unless a success or a new document came after it.
  let attention = null;
  const newestErrIdx = evs.findIndex((e) => e.tone === "err");
  if (newestErrIdx >= 0) {
    const err = evs[newestErrIdx];
    const okAfter = evs.slice(0, newestErrIdx).some((e) => e.tone === "ok");
    const docAfter = docs.some((d) => String(d.ts) > String(err.ts));
    if (!okAfter && !docAfter) {
      let failures = 0;
      for (const e of evs.slice(newestErrIdx)) {
        if (e.tone === "ok") break;
        if (e.tone === "err") failures += 1;
      }
      attention = {
        ts: err.ts,
        title: activityEventTitle(err.status, chLabel(err.channel)),
        reason: err.reason,
        failures,
      };
    }
  }

  const manual = new Set((manualChannels || []).map((c) => String(c).toLowerCase()));
  const acctChannel = String(account?.channel || "").toLowerCase();
  const acctProvider = account?.provider || "";
  const sharedRuns = (runs || []).filter((r) => {
    const ch = String(r.channel || "").toLowerCase();
    if (manual.has(ch)) return false;
    // The shadow collector only cross-checks the live one; it never adds documents.
    if (/shadow/i.test(String(r.provider || "")) || /shadow/i.test(String(r.actor || ""))) return false;
    return (acctChannel && ch === acctChannel) || (acctProvider && r.provider === acctProvider);
  });

  const days = new Map();
  const dayOf = (ts) => {
    const dt = new Date(ts);
    if (Number.isNaN(dt.getTime())) return null;
    const key = activityDayKey(dt);
    if (!days.has(key)) days.set(key, { key, items: [] });
    return days.get(key);
  };

  // Events, newest first; a run of the same outcome with no documents becomes one row.
  let prev = null;
  for (const ev of evs) {
    const day = dayOf(ev.ts);
    if (!day) continue;
    if (
      prev && prev.day === day && ev.docs === 0 && prev.item.docs === 0 && !ev.unplaced && !prev.item.unplaced
      && prev.item.status === ev.status && prev.item.reasonKey === ev.reasonKey && prev.item.channel === ev.channel
    ) {
      prev.item.count += 1;
      prev.item.tsFirst = ev.ts;
      continue;
    }
    const item = { ...ev };
    day.items.push(item);
    prev = { day, item };
  }

  // Documents no sync row claimed: one row per day and channel.
  const arrivalGroups = new Map();
  for (const d of docs) {
    if (d.used) continue;
    const day = dayOf(d.ts);
    if (!day) continue;
    const key = `${day.key}|${d.channel}`;
    let item = arrivalGroups.get(key);
    if (!item) {
      item = { kind: "arrival", ts: d.ts, tsFirst: d.ts, count: 0, channel: d.channel, tone: "ok", documents: [] };
      arrivalGroups.set(key, item);
      day.items.push(item);
    }
    item.count += 1;
    item.tsFirst = d.ts;
    item.documents.push(d);
  }

  // The shared feed's routine checks: one line per day and channel.
  const checkGroups = new Map();
  for (const r of sharedRuns) {
    const ts = r.finished_at || r.started_at;
    if (!ts) continue;
    const day = dayOf(ts);
    if (!day) continue;
    const key = `${day.key}|${r.channel || ""}`;
    let item = checkGroups.get(key);
    if (!item) {
      item = { kind: "checks", ts, tsFirst: ts, count: 0, failed: 0, newDocs: 0, channel: r.channel || "", tone: "muted" };
      checkGroups.set(key, item);
      day.items.push(item);
    }
    item.count += 1;
    if (String(ts) > String(item.ts)) item.ts = ts;
    if (String(ts) < String(item.tsFirst)) item.tsFirst = ts;
    item.newDocs += Math.max(0, Number(r.document_count || 0));
    // Only a check that ended in failure counts; a run still going or cut off by a restart is not one.
    const st = String(r.status || "").toLowerCase();
    if (st === "failed" || st === "error") {
      item.failed += 1;
      const err = r.details && typeof r.details === "object" ? r.details.error : "";
      if (err && (!item.lastErrorTs || String(ts) > item.lastErrorTs)) {
        item.lastErrorTs = String(ts);
        item.lastError = summarizeActivityReason(err);
      }
    }
  }
  for (const item of checkGroups.values()) if (item.failed > 0) item.tone = "warn";

  const allDays = [...days.values()]
    .filter((d) => d.items.length)
    .sort((a, b) => b.key.localeCompare(a.key));
  for (const d of allDays) {
    d.label = activityDayLabel(d.key, now);
    d.items.sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
  }
  return {
    attention,
    days: allDays.slice(0, Math.max(1, maxDays)),
    hiddenDays: Math.max(0, allDays.length - Math.max(1, maxDays)),
  };
}
