/* Accounts Library SPA — Filings-grade UI, URL-synced state, strict CSP (no inline scripts) */

export const CHANNEL_LABELS = {
  synci: "Synci Daily",
  directory: "Folder Drop",
  portfolio_flex_export: "IBKR Flex",
  vnc: "Portal (VNC)",
  push: "Direct Push",
  android: "Mobile device",
  upload: "Manual Upload",
  onedrive_inbox: "OneDrive Inbox",
  "statement-fetch": "Portal (VNC)",
  "staged-build": "Staged Import",
};

export const STATUS_LABELS = {
  fresh: "Fresh",
  current: "Current",
  carry: "Carry",
  due: "Due",
  stale: "Stale",
  missing: "Missing",
  on_demand: "On demand",
  closed_archive: "Closed",
  not_applicable: "N/A",
  completed: "OK",
  ok: "OK",
  failed: "Failed",
  error: "Error",
  partial: "Partial",
  quiet_warning: "Quiet",
};

export const FAMILY_LABELS = {
  estatement: "Statement",
  trade_confirmation: "Trade",
  advice: "Advice",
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
  note: "Note",
  other: "Other",
};

export const PROVIDER_LABELS = {};

export function syncProviderLabelsFromMe(me, accounts = []) {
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
  ledgerId: "financial",
  ledgers: [],
  accounts: [],
  coverage: null,
  coverageMap: new Map(),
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
  accountSubtab: "documents", // "documents" | "data" | "events"
  familyFilter: "",
  channelFilter: "",
  periodFilter: "",
  tab: "documents", // "documents" | "coverage" | "activity"
  activeDocId: null,
  docOffset: 0,
  docHasMore: false,
  docLoading: false,
  renderSeq: 0,
  cmdIdx: -1,
  hitIdx: -1,
  searchTimer: null,
  fetchRunner: (() => {
    try { return localStorage.getItem("al_fetch_runner") || "vnc"; } catch { return "vnc"; }
  })(),
  fetchMode: "standard",
  fetchJobs: [],
  fetchJobsTimer: null,
  pollSeq: 0,
  dismissedJobIds: (() => {
    try {
      const raw = sessionStorage.getItem("al_dismissed_jobs");
      return new Set(raw ? JSON.parse(raw) : []);
    } catch {
      return new Set();
    }
  })(),
  failedOcrOnly: false,
  railCollapsed: false,
  searchAccountId: "",
  searchFamily: "",
  prevJobStates: new Map(),
  openPopups: new Map(),
  sessionExpired: false,
  syncingSources: new Set(),
  syncingAll: false,
  justSyncedSources: new Set(),
  toastTimer: null,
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

export function fmtChannel(ch, ctx = null) {
  if (ch === "push" && ctx && typeof ctx === "object") {
    const prov = parseProvenance(ctx);
    const runner = String(prov.runner || ctx.runner || "").trim().toLowerCase();
    const provTargetKind = String(prov.target_kind || ctx.target_kind || "").trim().toLowerCase();
    const providerSlug = String(ctx.provider || prov.provider || "").trim().toLowerCase();
    const policyTargetKind = String(state.me?.policies?.[providerSlug]?.target_kind || "").trim().toLowerCase();
    if (runner === "android" || provTargetKind === "android" || policyTargetKind === "android") {
      return CHANNEL_LABELS.android;
    }
    if (runner === "laptop") {
      return "Laptop Chrome";
    }
  }
  return CHANNEL_LABELS[ch] || ch || "—";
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
  if (key === "ledger" || key === "joint" || key === "shared") return "Shared";
  if (key === "private" || key === "personal" || key === "private_unscoped") return "Private";
  if (key === "restricted") return "Restricted";
  const labels = state.me?.person_labels || {};
  return labels[key] || key;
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

export function fmtPeriod(d, emptyLabel = "—") {
  const ps = String(d?.period_start || "").trim();
  const pe = String(d?.period_end || "").trim();
  if (ps && pe && /^\d{4}-\d{2}-\d{2}$/.test(ps) && /^\d{4}-\d{2}-\d{2}$/.test(pe)) {
    const [sy, sm, sd] = ps.split("-").map(Number);
    const [ey, em, ed] = pe.split("-").map(Number);
    const lastDay = new Date(Date.UTC(ey, em, 0)).getUTCDate();
    const isFullSingleMonth = sy === ey && sm === em && sd === 1 && ed === lastDay;
    if (!isFullSingleMonth && ps !== pe) {
      return `${ps} → ${pe}`;
    }
  }
  return pe || String(d?.period_label || "").trim() || emptyLabel;
}

export function humanizeDocTitle(d) {
  const raw = String(d.title || d.filename || "");
  if (d.artifact_family === "synci_capture" || raw.toLowerCase().includes("_synci-")) {
    const dt = d.period_end || (raw.match(/^(\d{4}-\d{2}-\d{2})/) || [])[1] || "";
    return dt ? `Synci Snapshot · ${dt}` : "Synci Snapshot";
  }
  return raw;
}

export function dotClassForAccount(acctId) {
  const cov = state.coverageMap.get(acctId);
  if (!cov || cov.status === "closed") return "";
  if (cov.acquisition_status === "missing") return "err";
  if (cov.acquisition_status === "due" || cov.acquisition_status === "stale" || cov.close_status === "due" || cov.close_status === "carry") return "warn";
  return "ok";
}

export function primaryAccountStatus(cov, docCount) {
  if (!cov || cov.status === "closed") {
    return { cls: "", label: cov?.closed_on ? `Closed ${cov.closed_on}` : "Closed" };
  }
  const duePeriod = cov.expected_close_period_end ? cov.expected_close_period_end.slice(0, 7) : "";
  const verifiedZeroDoc = Number(docCount || 0) === 0 && (cov.acquisition_status === "fresh" || cov.close_status === "current");
  if (cov.acquisition_status === "missing" || (Number(docCount || 0) === 0 && !verifiedZeroDoc)) {
    return { cls: "err", label: duePeriod ? `Missing · Due ${duePeriod}` : "Missing" };
  }
  if (cov.close_status === "due") {
    return { cls: "warn", label: duePeriod ? `Due ${duePeriod}` : "Due" };
  }
  if (cov.acquisition_status === "due" || cov.acquisition_status === "stale") {
    return { cls: "warn", label: fmtStatus(cov.acquisition_status) };
  }
  if (cov.close_status === "carry") {
    return { cls: "warn", label: "Carried" };
  }
  return { cls: "ok", label: "Current" };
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

export function buildAccountUrl(accountId, subtab = "documents", family = "", period = "", channel = "") {
  if (state.triageMode) return "/?triage=1";
  const params = new URLSearchParams();
  if (accountId) params.set("account", accountId);
  if (accountId && subtab && subtab !== "documents") params.set("tab", subtab);
  if (family) params.set("family", family);
  if (channel) params.set("channel", channel);
  if (period) params.set("period", period);
  const qs = params.toString();
  return qs ? `/?${qs}` : "/";
}

export function pushAccountUrl() {
  const url = buildAccountUrl(state.selectedAccountId, state.accountSubtab, state.familyFilter, state.periodFilter, state.channelFilter);
  history.pushState({}, "", url);
}

export function showSessionExpiredBanner() {
  if (state.sessionExpired) return;
  state.sessionExpired = true;
  if (state.fetchJobsTimer) {
    clearTimeout(state.fetchJobsTimer);
    state.fetchJobsTimer = null;
  }
  if (document.getElementById("session-expired-banner")) return;
  const next = encodeURIComponent(location.pathname + location.search);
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
    body = await res.json().catch(() => null);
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

export function ledgerParam() {
  return `ledger_id=${encodeURIComponent(state.ledgerId)}`;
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


export function formatJobBadge(job) {
  const st = job.state || "ready";
  if (st === "ready" || st === "starting") return { cls: "info", label: "Opening…" };
  if (st === "waiting") {
    if (job.interaction?.kind === "device" || job.runner === "android") {
      return { cls: "info", label: job.interaction?.label || "Continue on mobile device" };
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
  if (st === "empty") return { cls: "warn", label: "0 new statements" };
  if (st === "partial" || st === "partial_triage") return { cls: "warn", label: `⚠ Partial (${job.ingested || 0} archived)` };
  if (st === "cancelled") return { cls: "", label: "Cancelled" };
  return { cls: "err", label: st === "expired" || st === "timed_out" ? "Timed out" : "Failed" };
}

export function renderDiagnosticsDetailsHtml(diagnostics, timingsS, extraMeta = null, cls = "job-details diag-details", isOpen = false) {
  const diag = diagnostics && typeof diagnostics === "object" && !Array.isArray(diagnostics) ? diagnostics : null;
  const timings = timingsS && typeof timingsS === "object" && !Array.isArray(timingsS) ? timingsS : null;
  const hasDiag = diag && Object.keys(diag).length > 0;
  const hasTimings = timings && Object.keys(timings).length > 0;
  if (!hasDiag && !hasTimings) return "";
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
  return `<details class="${esc(cls)}"${isOpen ? " open" : ""}><summary>Diagnostics</summary><pre class="diag-pre">${esc(lines.join("\n"))}</pre></details>`;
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
    const isChannelSummary = e.account_id === e.channel && (e.status === "ok" || e.status === "completed");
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
    const diagMeta = parsedDetails
      ? {
          run_id: parsedDetails.run_id || "",
          runner: parsedDetails.runner || "",
          window_id: parsedDetails.window_id || "",
        }
      : null;
    items.push({
      ts,
      source: e.account_id || e.channel || "—",
      sub: e.actor || "",
      channel: e.channel || "",
      status: e.status || "",
      docs: e.document_count ?? 0,
      details: e.reason || "—",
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
  let cleaned = s.replace(/[()€$£¥%\s]/g, "").replace(/^(?:CHF|EUR|USD|HKD|GBP|JPY|AUD|CAD|SGD)/i, "").replace(/(?:CR|DR)$/i, "");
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



export function persistDismissedJobIds() {
  try {
    sessionStorage.setItem("al_dismissed_jobs", JSON.stringify(Array.from(state.dismissedJobIds)));
  } catch { /* ignore */ }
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

export function pushModal(id, closeFn) {
  const idx = _modalStack.findIndex((m) => m.id === id);
  if (idx >= 0) _modalStack.splice(idx, 1);
  _modalStack.push({ id, closeFn });
}

export function popModal(id) {
  const idx = _modalStack.findIndex((m) => m.id === id);
  if (idx >= 0) _modalStack.splice(idx, 1);
}

export function closeTopModal() {
  while (_modalStack.length > 0) {
    const top = _modalStack.pop();
    const el = typeof document !== "undefined" ? document.getElementById(top.id) : null;
    if (!el || !el.classList.contains("hidden")) {
      top.closeFn();
      return true;
    }
  }
  return false;
}
