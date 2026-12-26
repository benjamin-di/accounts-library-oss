import {
  CHANNEL_LABELS,
  FAMILY_LABELS,
  PROVIDER_LABELS,
  api,
  applyHouseholdEligibilityToAccounts,
  applyHouseholdEligibilityToMe,
  applyServerLedgers,
  activityClock,
  activityEventTitle,
  buildAccountActivity,
  buildAccountUrl,
  buildDocUrl,
  canCommitSlice,
  canEditLedger,
  dotClassForAccount,
  esc,
  findVisibleArchiveVersions,
  fmtBytes,
  fromArchiveBadgeHtml,
  YEAR_GROUP_THRESHOLD,
  docYear,
  fmtChannel,
  fmtChannelDetail,
  fmtFamily,
  fmtPeriod,
  fmtPeriodExact,
  docFormat,
  fmtRelativeTime,
  fmtRole,
  fmtScope,
  fmtShortDate,
  fmtShortTime,
  fmtStatus,
  formatAccountCoverageMeta,
  formatArchiveOriginProvider,
  formatAttentionBreakdown,
  getMetadataLists,
  getRealAccounts,
  getTriageCount,
  hooks,
  humanizeDocTitle,
  isArchiveImportDoc,
  isAutoRow,
  isMembershipDenialError,
  isPortalRow,
  isUnmappedAccount,
  ledgerParam,
  markSliceCommitted,
  mergeAndSortActivity,
  monthLabel,
  nextSliceSeq,
  normalizeSourceFilter,
  orderFamilies,
  periodFilterQuery,
  popModal,
  primaryAccountStatus,
  pushAccountUrl,
  pushModal,
  renderActivityRowsHtml,
  renderDiagnosticsDetailsHtml,
  setPageTitle,
  sharedScopeOptionLabel,
  shortAccountSlug,
  showToast,
  state,
  syncProviderLabelsFromMe,
  scrollHost,
} from "./core.js";
import {
  bindSyncOverflowMenus,
  effectiveFetchRunner,
  formatSyncQueueStatus,
  getEligibleRunners,
  getSyncQueueState,
  planDueSyncQueue,
  renderActionControlHtml,
  runnerLabel,
  setFetchRunner,
  startDueSyncQueue,
  startVncFetch,
  stopSyncQueue,
} from "./jobs.js";
import { openAccountRulesModal, openMoveDocumentModal, renderTriageView } from "./triage.js";
import { openDocument } from "./reader.js";
import { decodeStatusChip } from "./decoded.js";
import { loadChanges } from "./changes.js";

export function renderLedgerSwitcher() {
  const sel = document.getElementById("ledger-switcher");
  if (!sel) return;
  const ledgers = state.ledgers || [];
  sel.innerHTML = ledgers
    .map((l) => `<option value="${esc(l.ledger_id)}"${l.ledger_id === state.ledgerId ? " selected" : ""}>${esc(l.display_name || l.ledger_id)}</option>`)
    .join("");
  if ("value" in sel) {
    sel.value = state.ledgerId || "";
  }
  if (ledgers.length <= 1) {
    sel.classList.add("hidden");
    return;
  }
  sel.classList.remove("hidden");
}

export function populateMetadataDropdowns() {
  syncProviderLabelsFromMe(state.me, state.accounts);
  const { providers, channels, accountClasses } = getMetadataLists(state.me, state.accounts);

  const provList = document.getElementById("provider-datalist");
  if (provList) {
    provList.innerHTML = providers
      .map((p) => {
        const label = PROVIDER_LABELS[p];
        return label && label.toLowerCase() !== p
          ? `<option value="${esc(p)}" label="${esc(label)}"></option>`
          : `<option value="${esc(p)}"></option>`;
      })
      .join("");
  }

  const classList = document.getElementById("account-class-datalist");
  if (classList) {
    classList.innerHTML = accountClasses
      .map((c) => `<option value="${esc(c)}"></option>`)
      .join("");
  }

  const chList = document.getElementById("channel-datalist");
  if (chList) {
    chList.innerHTML = channels
      .map((c) => {
        const label = fmtChannel(c);
        return label && label !== c
          ? `<option value="${esc(c)}" label="${esc(label)}"></option>`
          : `<option value="${esc(c)}"></option>`;
      })
      .join("");
  }

  const chSel = document.getElementById("new-acct-channel");
  if (chSel && chSel.tagName === "SELECT") {
    const prev = chSel.value || "upload";
    chSel.innerHTML = channels
      .map((c) => `<option value="${esc(c)}">${esc(fmtChannel(c))}</option>`)
      .join("");
    if (channels.includes(prev)) chSel.value = prev;
  }
}

export function populateUploadModalAccounts(preselectId = null, { preserveSelection = false } = {}) {
  const sel = document.getElementById("upload-account-select");
  if (!sel) return;
  const upBackdrop = document.getElementById("upload-backdrop");
  const provInput = document.getElementById("upload-provider-input");
  const scopeSelect = document.getElementById("upload-scope-select");
  const isUploadOpen = Boolean(upBackdrop && !upBackdrop.classList?.contains?.("hidden"));
  const keepUserSelection = preserveSelection || (preselectId == null && isUploadOpen);
  const prevAccount = sel.value || "";
  const prevProvider = provInput ? provInput.value : "";
  const prevScope = scopeSelect ? scopeSelect.value : "";
  const awaitingReselect = sel.dataset?.requiresAccountReselect === "1";

  const real = getRealAccounts();
  const active = real.filter((a) => a.status !== "closed");
  const closed = real.filter((a) => a.status === "closed");
  const opt = (a) =>
    `<option value="${esc(a.account_id)}" data-provider="${esc(a.provider || "upload")}" data-scope="${esc(a.owner_scope === "private" ? "private" : "ledger")}">${esc(a.institution)} — ${esc(a.display_name || a.account_id)}</option>`;
  const optionsHtml =
    `<optgroup label="Active Accounts">${active.map(opt).join("")}</optgroup>` +
    (closed.length ? `<optgroup label="Closed Archive">${closed.map(opt).join("")}</optgroup>` : "");
  if (keepUserSelection && prevAccount && real.some((a) => a.account_id === prevAccount)) {
    sel.innerHTML = optionsHtml;
    if (sel.dataset) delete sel.dataset.requiresAccountReselect;
    sel.value = prevAccount;
    if (provInput && prevProvider) provInput.value = prevProvider;
    if (scopeSelect && prevScope) scopeSelect.value = prevScope;
    return;
  }
  if (keepUserSelection && (prevAccount || awaitingReselect)) {
    sel.innerHTML = `<option value="" disabled selected>Select an account…</option>${optionsHtml}`;
    if (sel.dataset) sel.dataset.requiresAccountReselect = "1";
    sel.value = "";
    if (provInput && prevProvider) provInput.value = prevProvider;
    if (scopeSelect && prevScope) scopeSelect.value = prevScope;
    return;
  }
  sel.innerHTML = optionsHtml;
  if (sel.dataset) delete sel.dataset.requiresAccountReselect;
  const target = preselectId || state.selectedAccountId;
  if (target && real.some((a) => a.account_id === target)) {
    sel.value = target;
  }
  syncUploadDefaultsFromSelect({ force: !keepUserSelection });
}

export function syncUploadDefaultsFromSelect({ force = false } = {}) {
  const sel = document.getElementById("upload-account-select");
  const provInput = document.getElementById("upload-provider-input");
  const scopeSelect = document.getElementById("upload-scope-select");
  if (!sel || !sel.value) return;
  if (sel.dataset) delete sel.dataset.requiresAccountReselect;
  const chosen =
    (sel.selectedOptions && sel.selectedOptions[0]) ||
    Array.from(sel.options || []).find((o) => o.value === sel.value);
  if (!chosen || !chosen.value) return;
  if (provInput && chosen.dataset?.provider && (force || provInput.dataset?.userEdited !== "1")) {
    provInput.value = chosen.dataset.provider;
  }
  if (scopeSelect && chosen.dataset?.scope && (force || scopeSelect.dataset?.userEdited !== "1")) {
    scopeSelect.value = chosen.dataset.scope;
  }
}

export function renderAccountGroupHtml(list) {
  const groups = new Map();
  for (const a of list) {
    const inst = a.institution || "Other";
    if (!groups.has(inst)) groups.set(inst, []);
    groups.get(inst).push(a);
  }
  let html = "";
  for (const [inst, items] of groups.entries()) {
    html += `<div class="inst-group"><div class="inst-title">${esc(inst)}</div>`;
    for (const a of items) {
      const active = state.selectedAccountId === a.account_id ? " active" : "";
      const dot = dotClassForAccount(a.account_id);
      const totalDocs = Number(a.document_count ?? 0);
      const synciDocs = Number(a.synci_count ?? 0);
      const displayCount = synciDocs > 0 && totalDocs > synciDocs ? totalDocs - synciDocs : totalDocs;
      html += `<button type="button" class="acct-item${active}" data-acct="${esc(a.account_id)}">
        <span class="acct-left">
          <span class="status-dot ${esc(dot)}" aria-hidden="true"></span>
          <span>
            <div class="acct-name" title="${esc(a.display_name || a.account_id)}">${esc(a.display_name || a.account_id)}</div>
            <div class="acct-meta">${esc(fmtScope(a.owner_scope))} · ${esc(fmtChannel(a.channel, a))}${a.secondary_channel ? ` + ${esc(fmtChannel(a.secondary_channel, a))}` : ""}</div>
          </span>
        </span>
        <span class="badge">${esc(displayCount)}</span>
      </button>`;
    }
    html += `</div>`;
  }
  return html;
}

export function renderRail() {
  const host = document.getElementById("account-list");
  if (!host) return;
  const q = state.railFilter.trim().toLowerCase();
  const realAccounts = getRealAccounts();
  const triageCount = getTriageCount();
  const filtered = realAccounts.filter((a) => {
    if (state.scopeFilter === "ledger" && a.owner_scope !== "ledger") return false;
    if (state.scopeFilter === "private" && a.owner_scope !== "private") return false;
    if (q && !`${a.institution} ${a.display_name} ${a.account_id}`.toLowerCase().includes(q)) return false;
    return true;
  });

  const activeList = filtered.filter((a) => a.status !== "closed");
  const closedList = filtered.filter((a) => a.status === "closed");

  let html = "";
  if (triageCount > 0 || state.triageMode) {
    const triageActive = state.triageMode && state.tab === "documents" ? " active" : "";
    html += `<button type="button" class="acct-item triage-rail-btn${triageActive}" id="rail-triage-btn" data-triage="1">
      <span><b>Needs Triage</b></span>
      <span class="badge warn">${esc(triageCount)}</span>
    </button>`;
  }

  html += `<button type="button" class="acct-item${!state.selectedAccountId && !state.triageMode ? " active" : ""}" data-acct="">
    <span><b>All Accounts</b></span>
    <span class="badge">${activeList.length} active</span>
  </button>`;
  html += renderAccountGroupHtml(activeList);

  if (closedList.length) {
    const openAttr = closedList.some((a) => a.account_id === state.selectedAccountId) || q ? " open" : "";
    html += `<details class="closed-drawer"${openAttr}>
      <summary>Closed Historical Archive (${closedList.length})</summary>
      ${renderAccountGroupHtml(closedList)}
    </details>`;
  }

  host.innerHTML = html;
  // The job tray is scoped to the selected account, so it follows rail changes.
  if (typeof hooks.renderFetchJobTray === "function") hooks.renderFetchJobTray();
  host.querySelector("#rail-triage-btn")?.addEventListener("click", () => {
    openTriageWorkspace(true);
  });
  host.querySelectorAll(".acct-item[data-acct]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.triageMode = false;
      state.selectedAccountId = btn.dataset.acct || null;
      // Stay on Activity or Trash when moving between accounts; filters belong to one account.
      if (!["activity", "trash"].includes(state.accountSubtab)) state.accountSubtab = "documents";
      state.familyFilter = "";
      state.channelFilter = "";
      state.legFilter = "";
      state.expandedSubaccountKind = "";
      state.subaccountGridYear = "";
      state.periodFilter = "";
      state.tab = "documents";
      state.activeDocId = null;
      closeMobileRail();
      pushAccountUrl();
      syncTabs();
      renderRail();
      renderCurrentWorkspace();
    });
  });
}

export function openTriageWorkspace(push = true) {
  state.triageMode = true;
  state.selectedAccountId = null;
  state.tab = "documents";
  state.activeDocId = null;
  closeMobileRail();
  if (push) {
    const multi = (state.ledgers || []).length > 1 && Boolean(state.ledgerId);
    history.pushState(
      { ledgerId: state.ledgerId },
      "",
      multi ? `/?ledger_id=${encodeURIComponent(state.ledgerId)}&triage=1` : "/?triage=1"
    );
  }
  syncTabs();
  renderRail();
  renderCurrentWorkspace();
}

export function closeMobileRail() {
  document.getElementById("account-rail")?.classList.remove("open");
  document.getElementById("rail-backdrop")?.classList.remove("open");
  document.getElementById("rail-toggle")?.setAttribute("aria-expanded", "false");
}

export function renderSuiteMenu() {
  const menu = document.getElementById("suite-menu");
  const list = document.getElementById("suite-menu-list");
  const mobileList = document.getElementById("mobile-suite-links");
  if (!menu || !list) return;
  const links = Array.isArray(state.me?.suite) ? state.me.suite : [];
  const validLinks = links.filter((l) => l && l.url && /^https?:\/\//i.test(String(l.url)));
  const otherLinks = validLinks.filter((l) => !l.current);
  if (!otherLinks.length) {
    menu.classList.add("hidden");
    list.innerHTML = "";
    if (mobileList) mobileList.innerHTML = "";
    return;
  }
  menu.classList.remove("hidden");
  const html = validLinks
    .map(
      (l) =>
        `<a class="suite-menu-item${l.current ? " current" : ""}" href="${esc(l.url)}" role="menuitem"${l.current ? ' aria-current="page"' : ' rel="noopener"'}>${esc(l.label || l.name || l.url)}</a>`
    )
    .join("");
  list.innerHTML = html;
  if (mobileList) mobileList.innerHTML = html ? `<div class="sync-menu-sep"></div>${html}` : "";
}

export function renderUserMenu() {
  const userMenu = document.getElementById("user-menu");
  const staticLabel = document.getElementById("user-label-static");
  const logoutSep = document.getElementById("user-menu-logout-sep");
  const logoutForm = document.getElementById("logout-form");
  const mobileLogoutForm = document.getElementById("mobile-logout-form");
  const oidcEnabled = state.me?.oidc_enabled !== false;
  if (userMenu && staticLabel) {
    userMenu.classList.remove("hidden");
    staticLabel.classList.add("hidden");
  }
  if (logoutSep) {
    logoutSep.classList.toggle("hidden", !oidcEnabled);
  }
  if (logoutForm) {
    logoutForm.classList.toggle("hidden", !oidcEnabled);
  }
  if (mobileLogoutForm) {
    mobileLogoutForm.classList.toggle("hidden", !oidcEnabled);
  }
}

export function syncTabs() {
  const activeNav = state.tab === "activity" ? "coverage" : state.tab;
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === activeNav);
  });
  const ws = document.querySelector(".workspace");
  const isGlobal = state.tab === "coverage" || state.tab === "activity";
  ws?.classList.toggle("rail-collapsed", isGlobal || state.railCollapsed);
}

export function isSourceSyncing(sourceName) {
  return state.syncingAll || (Boolean(sourceName) && state.syncingSources.has(sourceName));
}

export function applySyncButtonStates() {
  const anySyncing = state.syncingAll || state.syncingSources.size > 0;
  document.querySelectorAll("#sync-feeds-btn, #act-sync-btn, #all-sync-btn").forEach((btn) => {
    if (!btn.dataset.idleLabel) btn.dataset.idleLabel = btn.textContent.trim();
    if (state.syncingAll) {
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span>Syncing…`;
    } else {
      btn.disabled = anySyncing;
      btn.removeAttribute("aria-busy");
      btn.textContent = btn.dataset.idleLabel;
    }
  });
  document.querySelectorAll(".feed-refresh-btn").forEach((btn) => {
    if (!btn.dataset.idleLabel) btn.dataset.idleLabel = btn.textContent.trim();
    const src = btn.dataset.source || "";
    const busy = isSourceSyncing(src);
    btn.disabled = busy;
    if (busy) {
      btn.setAttribute("aria-busy", "true");
      btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span>Syncing…`;
    } else {
      btn.removeAttribute("aria-busy");
      btn.textContent = btn.dataset.idleLabel;
    }
  });
  document.querySelectorAll(".feed-card[data-source]").forEach((card) => {
    const src = card.dataset.source || "";
    card.classList.toggle("is-syncing", isSourceSyncing(src));
    card.classList.toggle("just-synced", !isSourceSyncing(src) && state.justSyncedSources.has(src));
  });
}


export function renderFeedHealthStrip(sources) {
  if (!sources || !sources.length) return "";
  const editable = canEditLedger();
  return `<div class="feed-grid">
    ${sources.map((s) => {
      const feedLabel = String(s.display_name || "").trim() || fmtChannel(s.source_name);
      const isPaused = String(s.status || "").trim().toLowerCase() === "disabled";
      const isSynci = String(s.channel || "").trim().toLowerCase() === "synci" || String(s.source_name || "").startsWith("synci-conn:");
      const ok = s.last_status === "completed" || s.last_status === "ok";
      const det = s.last_details || {};
      const findingsCount = Number(det.findings || 0);
      const badgeCls = isPaused
        ? "warn"
        : !ok
          ? (s.last_status === "failed" || s.last_status === "error" ? "err" : "warn")
          : (findingsCount > 0 ? "warn" : "ok");
      const badgeLabel = isPaused
        ? "Paused"
        : (ok && findingsCount > 0 ? `${findingsCount} finding${findingsCount === 1 ? "" : "s"}` : fmtStatus(s.last_status));
      const synced = fmtRelativeTime(s.last_synced_at);
      const detailLine = det.error
        ? `Error: ${esc(det.error)}`
        : `Last run: ${esc(s.last_ingested ?? 0)} new · ${esc(det.deduplicated ?? 0)} unchanged · ${esc(det.skipped ?? 0)} skipped${findingsCount > 0 ? ` · <button type="button" class="feed-findings-link" data-open-activity="1">${esc(findingsCount)} finding${findingsCount === 1 ? "" : "s"}</button>` : ""}`;
      const cardCls = [
        "feed-card",
        isSourceSyncing(s.source_name) ? "is-syncing" : "",
        !isSourceSyncing(s.source_name) && state.justSyncedSources.has(s.source_name) ? "just-synced" : "",
      ].filter(Boolean).join(" ");
      const refreshTitle = isSynci
        ? `Sync latest balances and statements from ${feedLabel}`
        : `Rescan local ${feedLabel} mirror for new files`;
      const refreshBtnHtml = editable && !isPaused
        ? `<button type="button" class="btn btn-xs feed-refresh-btn" data-source="${esc(s.source_name)}" title="${esc(refreshTitle)}">Refresh</button>`
        : "";
      return `<div class="${cardCls}" data-source="${esc(s.source_name)}">
        <div>
          <div class="feed-card-title">
            <span class="status-dot ${badgeCls} u-mt-0"></span>
            <span>${esc(feedLabel)}</span>
            <span class="badge ${badgeCls}">${esc(badgeLabel)}</span>
          </div>
          <div class="feed-card-meta">
            <div>Synced: <b title="${esc(synced.title)}">${esc(synced.label)}</b></div>
            <div>${detailLine}</div>
          </div>
        </div>
        ${refreshBtnHtml}
      </div>`;
    }).join("")}
  </div>`;
}

export function normalizeSubaccountsList(overview) {
  const raw = Array.isArray(overview?.subaccounts) && overview.subaccounts.length
    ? overview.subaccounts
    : (Array.isArray(overview?.legs) ? overview.legs : []);
  return raw
    .map((s) => {
      const id = String(s?.subaccount_id || s?.leg_id || "").trim();
      const currency = String(s?.currency || "").trim().toUpperCase();
      const label = String(s?.label || currency || id).trim();
      const kind = String(s?.kind || "").trim().toLowerCase();
      const status = String(s?.status || "active").trim().toLowerCase() || "active";
      return { subaccount_id: id, label, kind, currency, status };
    })
    .filter((s) => Boolean(s.subaccount_id));
}

export function formatSubaccountKind(kind) {
  const raw = String(kind || "").trim().toLowerCase();
  if (!raw) return "Other";
  const words = raw.split(/[-_]+/).filter(Boolean);
  if (!words.length) return "Other";
  return words[0].charAt(0).toUpperCase() + words[0].slice(1) + (words.length > 1 ? ` ${words.slice(1).join(" ")}` : "");
}

const SUBACCOUNT_KIND_ORDER = [
  "current",
  "checking",
  "savings",
  "deposit",
  "invest",
  "brokerage",
  "pension",
  "credit",
  "card",
  "mortgage",
  "loan",
  "crypto",
];

function kindSortRank(kind) {
  const idx = SUBACCOUNT_KIND_ORDER.indexOf(kind);
  return idx === -1 ? SUBACCOUNT_KIND_ORDER.length : idx;
}

export function groupSubaccountsForBar(subaccounts) {
  const list = Array.isArray(subaccounts) ? subaccounts : [];
  if (!list.length) return { grouped: false, items: [] };
  if (list.length <= 4) {
    return {
      grouped: false,
      items: list.map((s) => ({
        type: "bucket",
        id: s.subaccount_id,
        kind: s.kind || "",
        label: s.label || s.currency || s.subaccount_id,
        subaccount: s,
      })),
    };
  }
  const byKind = new Map();
  const ungrouped = [];
  for (const s of list) {
    const k = String(s.kind || "").trim().toLowerCase();
    if (!k) {
      ungrouped.push(s);
      continue;
    }
    if (!byKind.has(k)) byKind.set(k, []);
    byKind.get(k).push(s);
  }
  const sortedKinds = [...byKind.keys()].sort((a, b) => {
    const d = kindSortRank(a) - kindSortRank(b);
    return d !== 0 ? d : a.localeCompare(b);
  });
  const items = [];
  for (const kind of sortedKinds) {
    const buckets = byKind.get(kind) || [];
    const kindLabel = formatSubaccountKind(kind);
    if (buckets.length === 1) {
      const b = buckets[0];
      items.push({
        type: "bucket",
        id: b.subaccount_id,
        kind,
        label: b.label || kindLabel,
        subaccount: b,
      });
    } else if (buckets.length > 1) {
      items.push({
        type: "group",
        id: `kind:${kind}`,
        kind,
        kindLabel,
        label: `${kindLabel} (${buckets.length})`,
        count: buckets.length,
        buckets,
      });
    }
  }
  for (const s of ungrouped) {
    items.push({
      type: "bucket",
      id: s.subaccount_id,
      kind: "",
      label: s.label || s.currency || s.subaccount_id,
      subaccount: s,
    });
  }
  return { grouped: items.some((it) => it.type === "group"), items };
}

export function formatDocumentPlacement(doc, subaccounts) {
  const list = Array.isArray(subaccounts) ? subaccounts : [];
  const byId = new Map(list.map((s) => [s.subaccount_id, s]));
  const hasScope = Boolean(doc && typeof doc.placement_scope === "string" && doc.placement_scope);
  const scope = hasScope ? doc.placement_scope : (doc?.leg_id ? "subaccounts" : "none");
  const ids = hasScope
    ? (Array.isArray(doc.subaccount_ids) ? doc.subaccount_ids : [])
    : (doc?.leg_id ? [doc.leg_id] : []);

  if (scope === "account") {
    return { text: "All", title: "Whole account (applies to every sub-account)", muted: true, scope: "account" };
  }
  if (scope === "none" || !ids.length) {
    return { text: "Not assigned", title: "Not assigned to a sub-account", muted: true, scope: "none" };
  }
  if (ids.length === 1) {
    const sub = byId.get(ids[0]);
    const label = sub?.label || ids[0];
    return { text: label, title: label, muted: false, scope: "subaccounts" };
  }
  const matched = ids.map((id) => byId.get(id)).filter(Boolean);
  const allLabels = ids.map((id) => byId.get(id)?.label || id);
  const title = allLabels.join(", ");
  if (matched.length === ids.length) {
    const kinds = new Set(matched.map((s) => s.kind).filter(Boolean));
    if (kinds.size === 1) {
      const kind = [...kinds][0];
      const activeOfKind = list.filter((s) => s.kind === kind && s.status !== "closed");
      const idSet = new Set(ids);
      if (activeOfKind.length >= 2 && activeOfKind.every((s) => idSet.has(s.subaccount_id))) {
        return { text: `${formatSubaccountKind(kind)} (${ids.length})`, title, muted: false, scope: "subaccounts" };
      }
    }
  }
  const maxInline = 2;
  const text = allLabels.length <= maxInline
    ? allLabels.join(", ")
    : `${allLabels.slice(0, maxInline).join(", ")} +${allLabels.length - maxInline}`;
  return { text, title, muted: false, scope: "subaccounts" };
}

export function isValidSubaccountFilter(filter, subaccounts) {
  if (!filter) return true;
  const list = Array.isArray(subaccounts) ? subaccounts : [];
  if (!list.length) return false;
  if (filter === "none") return true;
  if (filter.startsWith("kind:")) {
    const k = filter.slice(5).trim().toLowerCase();
    return Boolean(k) && list.some((s) => s.kind === k);
  }
  return list.some((s) => s.subaccount_id === filter);
}

export function activeSubaccountFilterLabel(filter, subaccounts) {
  if (!filter) return "";
  if (filter === "none") return "Not assigned";
  const list = Array.isArray(subaccounts) ? subaccounts : [];
  if (filter.startsWith("kind:")) {
    const k = filter.slice(5).trim().toLowerCase();
    const count = list.filter((s) => s.kind === k).length;
    const base = formatSubaccountKind(k);
    return count > 1 ? `${base} (${count})` : base;
  }
  const hit = list.find((s) => s.subaccount_id === filter);
  return hit ? hit.label : filter;
}

export function renderSubaccountFilterBarHtml(
  subaccounts,
  { activeFilter = "", expandedKind = "", unassignedCount = 0 } = {},
) {
  const list = Array.isArray(subaccounts) ? subaccounts : [];
  if (!list.length) return "";
  const { items } = groupSubaccountsForBar(list);
  const activeSub = activeFilter && !activeFilter.startsWith("kind:") && activeFilter !== "none"
    ? list.find((s) => s.subaccount_id === activeFilter)
    : null;
  const effectiveExpanded = expandedKind === null
    ? ""
    : (expandedKind || (activeSub?.kind && items.some((it) => it.type === "group" && it.kind === activeSub.kind) ? activeSub.kind : ""));

  const topPills = [
    `<button type="button" class="subacct-pill${!activeFilter ? " active" : ""}" data-subaccount="" aria-pressed="${!activeFilter ? "true" : "false"}">All</button>`,
    ...items.map((it) => {
      if (it.type === "group") {
        const groupActive = activeFilter === it.id;
        const childActive = Boolean(activeSub && activeSub.kind === it.kind);
        const isExpanded = effectiveExpanded === it.kind;
        const panelId = `subacct-buckets-${it.kind}`;
        return `<span class="subacct-group${groupActive || childActive ? " has-active" : ""}" data-kind-group="${esc(it.kind)}">`
          + `<button type="button" class="subacct-pill subacct-group-btn${groupActive ? " active" : ""}" data-subaccount="${esc(it.id)}" aria-pressed="${groupActive ? "true" : "false"}">${esc(it.label)}</button>`
          + `<button type="button" class="subacct-expand-btn" data-expand-kind="${esc(it.kind)}" aria-expanded="${isExpanded ? "true" : "false"}" aria-controls="${esc(panelId)}" aria-label="${esc(`${isExpanded ? "Collapse" : "Expand"} ${it.kindLabel} sub-accounts`)}"><span aria-hidden="true">${isExpanded ? "▾" : "▸"}</span></button>`
          + `</span>`;
      }
      const active = activeFilter === it.id || (Boolean(it.kind) && activeFilter === `kind:${it.kind}`);
      return `<button type="button" class="subacct-pill${active ? " active" : ""}" data-subaccount="${esc(it.id)}" aria-pressed="${active ? "true" : "false"}">${esc(it.label)}</button>`;
    }),
  ];
  if (unassignedCount > 0 || activeFilter === "none") {
    const active = activeFilter === "none";
    topPills.push(
      `<button type="button" class="subacct-pill${active ? " active" : ""}" data-subaccount="none" aria-pressed="${active ? "true" : "false"}">Not assigned (${esc(unassignedCount)})</button>`,
    );
  }

  const expandedGroup = effectiveExpanded
    ? items.find((it) => it.type === "group" && it.kind === effectiveExpanded)
    : null;
  const bucketsRowHtml = expandedGroup
    ? `<div class="subacct-buckets-row" id="subacct-buckets-${esc(expandedGroup.kind)}" role="group" aria-label="${esc(`${expandedGroup.kindLabel} sub-accounts`)}">`
      + `<span class="subacct-buckets-label">${esc(expandedGroup.kindLabel)}:</span>`
      + expandedGroup.buckets
        .map((b) => {
          const active = activeFilter === b.subaccount_id;
          return `<button type="button" class="subacct-pill subacct-bucket-pill${active ? " active" : ""}" data-subaccount="${esc(b.subaccount_id)}" aria-pressed="${active ? "true" : "false"}">${esc(b.label)}</button>`;
        })
        .join("")
      + `</div>`
    : "";

  return `<div class="subaccount-filter-bar" role="region" aria-label="Sub-accounts">`
    + `<div class="subacct-pills" role="group" aria-label="Sub-accounts">`
    + `<span class="subacct-bar-label">Sub-accounts</span>`
    + topPills.join("")
    + `</div>`
    + bucketsRowHtml
    + `</div>`;
}

function renderBackfillBadgeHtml(row, isCurrentHead) {
  if (!isCurrentHead || !row || row.status === "closed") return "";
  const plan = row.sync_plan || null;
  if (!plan || (plan.kind !== "backfill" && plan.kind !== "resume_backfill")) return "";
  if (plan.missing_months === 0) return "";
  const missingMo = Number(plan.missing_months || 0);
  const label = missingMo > 0 ? `${missingMo} earlier mo missing` : "History incomplete";
  const rangeStr = (plan.from_date && plan.to_date) ? ` (${plan.from_date} – ${plan.to_date})` : "";
  const title = missingMo > 0
    ? `Current period is up to date, but ${missingMo} earlier ${missingMo === 1 ? "month is" : "months are"} missing${rangeStr}`
    : `Current period is up to date, but earlier history is incomplete${rangeStr}`;
  return `<span class="badge warn" title="${esc(title)}">${esc(label)}</span>`;
}

export function renderAccountHeaderCardHtml(acctId) {
  const acct = state.accounts.find((a) => a.account_id === acctId);
  if (!acct) return "";
  const cov = state.coverageMap.get(acctId) || acct;
  const docCount = Number(acct.document_count ?? 0);
  const synciDocCount = Number(acct.synci_count ?? 0);
  const nonSynciDocCount = Math.max(0, docCount - synciDocCount);
  const docCountLabel = synciDocCount > 0 && nonSynciDocCount > 0
    ? `${nonSynciDocCount} + ${synciDocCount} Synci`
    : String(docCount);
  const statusPill = primaryAccountStatus(cov, docCount);
  const baseCadence = cov.cadence || cov.close_cadence || "—";
  const cadenceLabel = cov.lag_months ? `${baseCadence} (+${cov.lag_months}m)` : baseCadence;
  const { coveredTo, lastStatement, basis } = formatAccountCoverageMeta(cov);
  const nextDueHtml = accountNextDueHtml(cov);
  const lastCheckHtml = accountLastCheckHtml(cov);
  const baseLedgerUrl = externalLedgerUrl();
  const ledgerUrl = baseLedgerUrl && accountExternalLedgerAllowed(acct)
    ? `${baseLedgerUrl.replace(/\/+$/, "")}/#/accounts?lib=${encodeURIComponent(acct.account_id)}`
    : "";
  const editable = canEditLedger();
  const extraMenuItemsHtml = [
    editable ? `<button type="button" class="sync-menu-item" role="menuitem" id="acct-upload-btn">Upload file…</button>` : "",
    editable ? `<button type="button" class="sync-menu-item" role="menuitem" id="acct-schedule-btn">Account settings…</button>` : "",
    editable ? `<button type="button" class="sync-menu-item" role="menuitem" id="acct-rules-btn">Routing rules…</button>` : "",
    ledgerUrl && docCount > 0 ? `<a class="sync-menu-item" role="menuitem" id="acct-ledger-link" href="${esc(ledgerUrl)}" target="_blank" rel="noopener">Open reconciled ledger ↗</a>` : "",
  ].filter(Boolean).join("\n");
  setPageTitle(acct.display_name || acct.account_id);

  const isArchiveOnlyChannel = String(acct.channel || "").trim().toLowerCase() === "archive_import";
  const overviewForAcct = state.accountOverview?.account_id === acctId ? state.accountOverview : null;
  const archiveImportCount = overviewForAcct
    ? (Array.isArray(overviewForAcct.facet_counts)
        ? overviewForAcct.facet_counts
            .filter((r) => r.channel === "archive_import")
            .reduce((n, r) => n + Number(r.count || 0), 0)
        : Number(overviewForAcct.source_counts?.archive_import || 0))
    : 0;
  const syncTimeLabel = isArchiveOnlyChannel ? "Last import" : "Last sync";
  const archiveFreshnessMeta = !isArchiveOnlyChannel && archiveImportCount > 0
    ? `<span class="desktop-only-meta" data-archive-freshness-note="1">Archive imports: <b>${esc(archiveImportCount)}</b> (separate from portal freshness)</span>`
    : "";

  return `<section class="account-header-card">
    <div class="account-header-main">
      <div class="account-header-title">
        <h2>${esc(acct.display_name || acct.account_id)}</h2>
        <span class="badge ${esc(statusPill.cls)}">${esc(statusPill.label)}</span>
        ${renderBackfillBadgeHtml(cov, cov.coverage_status === "current" && !isFeedUnhealthyRow(cov))}
        <span class="badge desktop-only-badge">${esc(acct.institution)}</span>
        <span class="badge desktop-only-badge">${esc(fmtScope(acct.owner_scope))}</span>
        <span class="badge info desktop-only-badge">${renderFeedDotHtml(cov)}${esc(fmtChannel(acct.channel, acct))}${acct.secondary_channel ? ` + ${esc(fmtChannel(acct.secondary_channel, acct))}` : ""}</span>
      </div>
      <div class="account-header-meta">
        ${lastCheckHtml || `<span>Covered to <b>${esc(coveredTo)}</b>${basis === "checked" ? ` <span class="cov-basis" title="The portal was checked through this date and had nothing newer than the last statement.">portal checked · nothing new</span>` : ""}${lastStatement ? ` · last statement <b>${esc(lastStatement)}</b>` : ""}</span>`}
        ${nextDueHtml}
        <span class="desktop-only-meta">Cadence: <b>${esc(cadenceLabel)}</b></span>
        ${docCount > 0 ? (() => { const s = fmtRelativeTime(cov.last_synced_at); return `<span class="desktop-only-meta">${esc(syncTimeLabel)}: <b title="${esc(s.title)}">${esc(s.label)}</b></span>`; })() : `<span>Status: <b>No documents yet</b></span>`}
        ${archiveFreshnessMeta}
        <span class="desktop-only-meta">Documents: <b>${esc(docCountLabel)}</b></span>
      </div>
      <div id="acct-fetch-status" class="fetch-status-note"></div>
    </div>
    <div class="account-header-actions">
      ${renderActionControlHtml(cov, { extraMenuItemsHtml })}
    </div>
  </section>`;
}

export function formatDuePeriodLabel(periodEnd, cadence) {
  const clean = String(periodEnd || "").trim();
  if (!/^\d{4}-\d{2}/.test(clean)) return "";
  const year = clean.slice(0, 4);
  const month = Number(clean.slice(5, 7));
  const cad = String(cadence || "").trim().toLowerCase();
  if (cad === "annual" || cad === "yearly") return year;
  if (cad === "quarterly" && month >= 1 && month <= 12) {
    return `Q${Math.ceil(month / 3)} ${year}`;
  }
  return monthLabel(clean.slice(0, 7));
}

// An on-demand portal account's last whole-postbox check: everything the portal listed is held.
export function accountLastCheckHtml(cov) {
  const st = String(cov?.coverage_status || "").toLowerCase();
  const check = cov?.last_check;
  if (st !== "on_demand" || !check || !check.checked_at) return "";
  const seen = Math.max(0, Number(check.seen) || 0);
  const fresh = Math.max(0, Number(check.new) || 0);
  const when = fmtRelativeTime(check.checked_at);
  const docs = `${seen} of ${seen} ${seen === 1 ? "document" : "documents"} collected`;
  return `<span class="acct-last-check"><b>✓ In sync with the portal</b> · checked <b title="${esc(when.title)}">${esc(when.label)}</b> · ${esc(docs)}${fresh ? ` · ${esc(String(fresh))} new` : ""}</span>`;
}

// The next statement this account owes, from the same coverage row as the Sync & Coverage page.
function accountNextDueHtml(cov) {
  const st = String(cov?.coverage_status || cov?.status || "").toLowerCase();
  const dueOn = String(cov?.next_due_on || "").trim();
  if (!dueOn || st === "closed" || st === "on_demand") return "";
  const periodEnd = String(cov?.next_due_period_end || cov?.expected_close_period_end || "").trim();
  const period = formatDuePeriodLabel(periodEnd, cov?.cadence || cov?.close_cadence);
  const overdue = st === "due" || st === "missing";
  const what = period ? `<b>${esc(period)}</b> ` : "";
  return `<span class="desktop-only-meta acct-next-due${overdue ? " is-overdue" : ""}">${overdue ? "Overdue" : "Next"}: ${what}${overdue ? "was due" : "due"} <b>${esc(dueOn)}</b></span>`;
}

function subtabButtonHtml(key, labelHtml) {
  const active = state.accountSubtab === key;
  return `<button type="button" class="subtab${active ? " active" : ""}" id="subtab-${key}" data-subtab="${key}" role="tab" aria-selected="${active}" aria-controls="account-subpane" tabindex="${active ? "0" : "-1"}">${labelHtml}</button>`;
}

export function renderAccountShellHtml(acctId) {
  const headerHtml = renderAccountHeaderCardHtml(acctId);
  if (!headerHtml) return "";
  return `${headerHtml}
  <div class="subtabs" role="tablist" aria-label="Account sections">
    ${subtabButtonHtml("documents", "Documents")}
    ${subtabButtonHtml("activity", "Activity")}
    ${subtabButtonHtml("trash", `Trash<span id="acct-trash-count" class="trash-count hidden"></span>`)}
  </div>
  <div id="account-subpane" role="tabpanel" aria-labelledby="subtab-${esc(state.accountSubtab)}"></div>`;
}

export function refreshAccountHeaderInPlace() {
  if (state.tab !== "documents" || !state.selectedAccountId || state.activeDocId || state.triageMode) return;
  const pane = document.getElementById("main-pane");
  const existing = pane?.querySelector(".account-header-card");
  if (!existing) return;
  const nextHtml = renderAccountHeaderCardHtml(state.selectedAccountId);
  if (!nextHtml) return;
  const tpl = document.createElement("template");
  tpl.innerHTML = nextHtml.trim();
  const nextCard = tpl.content.firstElementChild;
  if (!nextCard) return;
  existing.replaceWith(nextCard);
  bindAccountHeaderEvents(nextCard);
  refreshMonthGridInPlace();
}
hooks.refreshAccountHeaderInPlace = refreshAccountHeaderInPlace;

// The grid's due and closed bounds come from /api/coverage, which can arrive after the account first
// renders; redraw the grid in place (keeping the list) when it does.
function refreshMonthGridInPlace() {
  const grid = document.querySelector("#account-subpane .month-grid");
  const overview = state.accountOverview;
  if (!grid || !overview || overview.account_id !== state.selectedAccountId) return;
  const tpl = document.createElement("template");
  tpl.innerHTML = renderMonthGridHtml(overview).trim();
  const next = tpl.content.firstElementChild;
  if (!next) return;
  const focused = document.activeElement?.closest?.(".month-grid") ? document.activeElement.dataset.month : "";
  const focusedLeg = document.activeElement?.closest?.(".month-grid") ? (document.activeElement.dataset.leg || "") : "";
  grid.replaceWith(next);
  bindMonthGrid(next);
  if (focused && focusedLeg) {
    next.querySelector(`.month-cell[data-leg="${CSS.escape(focusedLeg)}"][data-month="${CSS.escape(focused)}"]`)?.focus();
  } else if (focused) {
    next.querySelector(`.month-cell[data-month="${CSS.escape(focused)}"]`)?.focus();
  }
}

export function applySubaccountMonthCellClick(currentState, { leg = "", month = "" } = {}) {
  const curLeg = String(currentState?.legFilter || "");
  const curPeriod = String(currentState?.periodFilter || "");
  const nextLeg = String(leg || "");
  const nextMonth = String(month || "");
  if (curLeg === nextLeg && curPeriod === nextMonth) {
    return { legFilter: "", periodFilter: "" };
  }
  return { legFilter: nextLeg, periodFilter: nextMonth };
}

function setMonthFilter(ym, focusMonth = "", focusLeg = "") {
  state.periodFilter = ym;
  state.focusMonthCell = focusMonth;
  state.focusMonthLeg = focusLeg;
  pushAccountUrl();
  renderCurrentWorkspace();
}

function setSubaccountMonthFilter(leg, ym) {
  const next = applySubaccountMonthCellClick(state, { leg, month: ym });
  state.legFilter = next.legFilter;
  state.periodFilter = next.periodFilter;
  if (next.legFilter.startsWith("kind:")) {
    state.expandedSubaccountKind = next.legFilter.slice(5);
  }
  state.focusMonthCell = ym;
  state.focusMonthLeg = leg;
  pushAccountUrl();
  renderCurrentWorkspace();
}

function bindMonthGrid(root) {
  root.querySelectorAll(".month-cell[data-month]").forEach((cell) => {
    const leg = cell.dataset.leg || "";
    if (leg) {
      cell.addEventListener("click", () => setSubaccountMonthFilter(leg, cell.dataset.month));
    } else {
      cell.addEventListener("click", () => setMonthFilter(state.periodFilter === cell.dataset.month ? "" : cell.dataset.month, cell.dataset.month));
    }
  });
  root.querySelectorAll("[data-grid-year]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.subaccountGridYear = btn.dataset.gridYear || "";
      refreshMonthGridInPlace();
    });
  });
  for (const [id, all] of [["#month-grid-more", true], ["#month-grid-less", false]]) {
    root.querySelector(id)?.addEventListener("click", () => {
      state.monthGridAllYears = all;
      refreshMonthGridInPlace();
    });
  }
}

export function bindAccountHeaderEvents(pane) {
  pane.querySelector("#acct-schedule-btn")?.addEventListener("click", (ev) => {
    const det = ev.currentTarget.closest("details");
    if (det) det.open = false;
    if (state.selectedAccountId && hooks.openScheduleModal) hooks.openScheduleModal(state.selectedAccountId);
  });
  pane.querySelector("#acct-rules-btn")?.addEventListener("click", (ev) => {
    const det = ev.currentTarget.closest("details");
    if (det) det.open = false;
    if (state.selectedAccountId) openAccountRulesModal(state.selectedAccountId);
  });
  pane.querySelector("#acct-upload-btn")?.addEventListener("click", (ev) => {
    const det = ev.currentTarget.closest("details");
    if (det) det.open = false;
    if (typeof hooks.openUploadModal === "function") {
      hooks.openUploadModal();
      return;
    }
    populateUploadModalAccounts(state.selectedAccountId);
    const upBackdrop = document.getElementById("upload-backdrop");
    upBackdrop?.classList.remove("hidden");
    pushModal("upload-backdrop", () => {
      upBackdrop?.classList.add("hidden");
    });
    document.getElementById("upload-file-input")?.focus();
  });
  const statusEl = document.getElementById("acct-fetch-status");
  pane.querySelectorAll(".account-header-actions .fetch-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      startVncFetch(
        btn.dataset.provider,
        { mode: "standard" },
        btn,
        statusEl,
        btn.dataset.accountId || state.selectedAccountId || ""
      );
    });
  });
  bindSyncOverflowMenus(pane, statusEl);
  pane.querySelectorAll(".account-header-actions .feed-refresh-btn").forEach((btn) => {
    btn.addEventListener("click", () => hooks.triggerFeedSync(btn.dataset.source || null, btn));
  });
  pane.querySelector(".subtabs")?.addEventListener("keydown", (ev) => {
    if (ev.key !== "ArrowRight" && ev.key !== "ArrowLeft") return;
    const tabs = [...pane.querySelectorAll(".subtab")];
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;
    ev.preventDefault();
    tabs[(idx + (ev.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length].focus();
  });
  pane.querySelectorAll(".subtab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.accountSubtab = btn.dataset.subtab;
      if (state.accountSubtab !== "documents") {
        state.periodFilter = "";
        state.familyFilter = "";
        state.channelFilter = "";
        state.legFilter = "";
        state.expandedSubaccountKind = "";
      }
      pushAccountUrl();
      renderCurrentWorkspace();
    });
  });
}

export function renderScreenshotCards(docs) {
  return docs.map((d) => {
    const cleanTitle = humanizeDocTitle(d);
    const thumbUrl = `/api/documents/${encodeURIComponent(d.document_id)}/raw?${ledgerParam()}&variant=thumb`;
    return `<button type="button" class="screenshot-card" data-doc="${esc(d.document_id)}">
      <div class="screenshot-thumb-wrap">
        <img class="screenshot-thumb" src="${esc(thumbUrl)}" alt="${esc(cleanTitle)}" loading="lazy" />
      </div>
      <div class="screenshot-card-body">
        <div class="screenshot-card-title" title="${esc(cleanTitle)}">${esc(cleanTitle)}</div>
        <div class="screenshot-card-meta">
          <span class="mono">${esc(d.period_end || d.period_label || "—")}</span>
          <span class="badge">${esc(fmtChannel(d.channel, d))}</span>
        </div>
      </div>
    </button>`;
  }).join("");
}

export function facetCounts(overview, { family = "", channel = "", leg = "" } = {}) {
  const rows = Array.isArray(overview?.facet_counts) ? overview.facet_counts : null;
  if (!rows) {
    return { family: { ...(overview?.family_counts || {}) }, channel: { ...(overview?.source_counts || {}) }, leg: {}, total: overview?.total_documents ?? 0 };
  }
  const subaccounts = normalizeSubaccountsList(overview);
  const kindToIds = new Map();
  for (const s of subaccounts) {
    if (!s.kind) continue;
    if (!kindToIds.has(s.kind)) kindToIds.set(s.kind, new Set());
    kindToIds.get(s.kind).add(s.subaccount_id);
  }
  const ch = channel === "statement-fetch" ? "vnc" : channel;
  const chMatch = (r) => !ch || r.channel === ch
    || (ch === "feeds" && r.channel !== "upload" && r.channel !== "archive_import")
    || (ch === "portal" && r.channel !== "synci" && r.family !== "synci_capture");
  const rowPlacement = (r) => {
    if (typeof r.placement_scope === "string" && r.placement_scope) {
      return {
        scope: r.placement_scope,
        ids: Array.isArray(r.subaccount_ids) ? r.subaccount_ids : [],
      };
    }
    return r.leg_id ? { scope: "subaccounts", ids: [r.leg_id] } : { scope: "none", ids: [] };
  };
  const legMatch = (r) => {
    if (!leg) return true;
    const p = rowPlacement(r);
    if (leg === "none") return p.scope === "none";
    if (p.scope === "account") return true;
    if (leg.startsWith("kind:")) {
      const k = leg.slice(5).trim().toLowerCase();
      const set = kindToIds.get(k);
      return Boolean(set) && p.ids.some((id) => set.has(id));
    }
    return p.ids.includes(leg);
  };
  const famMatch = (r) => !family || r.family === family;
  const out = { family: {}, channel: {}, leg: {}, total: 0 };
  const add = (bucket, key, n) => { bucket[key] = (bucket[key] || 0) + n; };
  for (const r of rows) {
    const n = Number(r.count) || 0;
    add(out.family, r.family, chMatch(r) && legMatch(r) ? n : 0);
    add(out.channel, r.channel, famMatch(r) && legMatch(r) ? n : 0);
    if (famMatch(r) && chMatch(r)) {
      const p = rowPlacement(r);
      if (p.scope === "none") {
        add(out.leg, "none", n);
      } else if (p.scope === "account") {
        add(out.leg, "account", n);
      } else {
        for (const sid of p.ids) add(out.leg, sid, n);
      }
    }
    if (chMatch(r) && legMatch(r)) out.total += n;
  }
  return out;
}

export function renderFilingsTableRows(docs, { showAccount = false, legs = [], subaccounts = null, editableSubaccounts = true } = {}) {
  const subs = Array.isArray(subaccounts)
    ? normalizeSubaccountsList({ subaccounts })
    : normalizeSubaccountsList({ legs });
  const acctById = new Map(state.accounts.map((a) => [a.account_id, a]));
  return docs.map((d) => {
    const cleanTitle = humanizeDocTitle(d);
    const docUrl = buildDocUrl(d.document_id, { ledgerId: d.ledger_id });
    const archiveImport = isArchiveImportDoc(d);
    const originProvider = archiveImport ? formatArchiveOriginProvider(d) : "";
    const rowAcct = acctById.get(d.account_id);
    const srcCtx = rowAcct && !d.secondary_channel ? { ...d, secondary_channel: rowAcct.secondary_channel } : d;
    const srcLabel = fmtChannel(d.channel, srcCtx);
    // The account header already names its usual sources; flag only rows that came another way,
    // and always flag archive imports so historical records stay distinct from live portal sync.
    const usual = rowAcct
      ? new Set([rowAcct.channel, rowAcct.secondary_channel].filter(Boolean).map((c) => fmtChannel(c, rowAcct)))
      : new Set();
    const srcBadge = archiveImport
      ? ` <span class="badge src-badge" data-archive-import-badge="1" title="${esc(fmtChannelDetail(d.channel, srcCtx))}">${esc(srcLabel)}</span>`
      : (usual.has(srcLabel)
          ? ""
          : ` <span class="badge src-badge" title="${esc(fmtChannelDetail(d.channel, srcCtx))}">${esc(srcLabel)}</span>`);
    const visibleVersions = findVisibleArchiveVersions(d, docs);
    const versionsBadge = visibleVersions.length > 1
      ? ` <span class="badge" data-visible-versions="${esc(visibleVersions.length)}" title="Other versions of this archive document are visible. More may exist.">${esc(visibleVersions.length)} visible versions</span>`
      : "";
    const archiveMetaParts = archiveImport
      ? [
          originProvider ? `Original provider: ${originProvider}` : "",
          d.captured_at ? `Imported ${fmtShortDate(d.captured_at)}` : "",
          d.accounting_role && d.accounting_role !== "unmapped" ? `Role: ${fmtRole(d.accounting_role)}` : "",
        ].filter(Boolean)
      : [];
    const archiveSubline = archiveMetaParts.length
      ? `<div class="sub-muted" data-archive-import-meta="1">${esc(archiveMetaParts.join(" · "))}</div>`
      : "";
    const fmt = docFormat(d, cleanTitle);
    const decodeChip = decodeStatusChip(d.decode_status);
    const details = [
      d.filename,
      d.source_bytes ? fmtBytes(d.source_bytes) : "",
      d.captured_at ? `${archiveImport ? "imported" : "captured"} ${fmtShortDate(d.captured_at)}` : "",
      originProvider ? `original provider: ${originProvider}` : "",
      `via ${fmtChannelDetail(d.channel, srcCtx) || srcLabel}`,
    ].filter(Boolean).join(" · ");
    const acctCol = showAccount
      ? `<td class="acct-meta">${esc(rowAcct?.display_name || d.account_id)}</td>`
      : "";
    let subacctCol = "";
    if (subs.length) {
      const pl = formatDocumentPlacement(d, subs);
      subacctCol = editableSubaccounts
        ? `<td class="col-subacct"><button type="button" class="subacct-cell-btn${pl.muted ? " is-muted" : ""}" data-subacct-edit="${esc(d.document_id)}" title="${esc(pl.title)}" aria-haspopup="listbox" aria-expanded="false">${esc(pl.text)}</button></td>`
        : `<td class="col-subacct"><span class="badge${pl.muted ? "" : " info"}" title="${esc(pl.title)}">${esc(pl.text)}</span></td>`;
    }
    const familyLabel = fmtFamily(d.artifact_family);
    // On phones the type label sits beside the title; drop it when it only repeats the title.
    const typeRepeatsTitle = familyLabel.trim().toLowerCase() === String(cleanTitle || "").trim().toLowerCase();
    return `<tr data-doc="${esc(d.document_id)}">
      <td${typeRepeatsTitle ? ' class="col-type is-repeat"' : ' class="col-type"'}><span class="badge info">${esc(familyLabel)}</span></td>
      ${acctCol}
      <td class="col-period" title="${esc(fmtPeriodExact(d))}">${esc(fmtPeriod(d))}</td>
      ${subacctCol}
      <td class="col-doc">
        <a class="doc-title-link" href="${esc(docUrl)}" data-doc-link="${esc(d.document_id)}" title="${esc(details)}">${esc(cleanTitle)}</a>${fmt ? ` <span class="fmt-badge">${esc(fmt)}</span>` : ""}${srcBadge}${versionsBadge}${decodeChip ? ` ${decodeChip}` : ""}${fromArchiveBadgeHtml(d)}${archiveSubline}
      </td>
    </tr>`;
  }).join("");
}

/** Column count of the documents table, for year heading rows. */
export function filingsColspan({ showAccount = false, legs = [], subaccounts = [] } = {}) {
  const hasSubaccts = (Array.isArray(subaccounts) && subaccounts.length > 0) || (Array.isArray(legs) && legs.length > 0);
  return 3 + (showAccount ? 1 : 0) + (hasSubaccts ? 1 : 0);
}

/** Table rows with a heading row whenever the year changes; returns the last year for the next page. */
export function renderYearGroupedRows(docs, opts, prevYear, colspan) {
  let html = "";
  let last = prevYear;
  let run = [];
  const flush = () => {
    if (run.length) html += renderFilingsTableRows(run, opts);
    run = [];
  };
  for (const d of docs) {
    const y = docYear(d);
    if (y !== last) {
      flush();
      html += `<tr class="year-row"><th colspan="${colspan}" scope="colgroup">${esc(y)}</th></tr>`;
      last = y;
    }
    run.push(d);
  }
  flush();
  return { html, last };
}

export async function renderAccountDocumentsSubpane(container, overview, append = false, seq = state.renderSeq, prefetchedDocs = null) {
  if (append && state.docLoading) return;
  closeSubaccountPickerPopover();
  const nextAcctId = overview?.account_id || state.selectedAccountId;
  if (!append && state.accountOverview?.account_id && nextAcctId && state.accountOverview.account_id !== nextAcctId) {
    state.subaccountGridYear = "";
  }
  state.docLoading = true;
  if (!append) {
    state.docOffset = 0;
    container.innerHTML = `<div class="loading">Loading documents…</div>`;
  } else {
    const btn = container.querySelector("#load-more-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Loading…"; }
  }
  let data;
  // A sub-account filter only applies to the account that defines it; drop stale ones
  // (Back/Forward, Cmd-K jumps, document moves) so no invisible filter empties the list.
  const subaccounts = normalizeSubaccountsList(overview);
  if (state.legFilter && !isValidSubaccountFilter(state.legFilter, subaccounts)) {
    state.legFilter = "";
    state.expandedSubaccountKind = "";
    if (!append && new URLSearchParams(window.location.search).has("leg")) {
      history.replaceState({}, "", buildAccountUrl(state.selectedAccountId, state.accountSubtab, state.familyFilter, state.periodFilter, state.channelFilter));
    }
  }
  if (state.expandedSubaccountKind && !subaccounts.some((s) => s.kind === state.expandedSubaccountKind)) {
    state.expandedSubaccountKind = "";
  }
  // Old links carry per-runner or Synci ?channel= values; fold them into the Fetched/Uploaded buckets
  // (Synci captures live in their own panel) so no filter is active without a visible control.
  const normCh = normalizeSourceFilter(state.channelFilter);
  if (normCh !== state.channelFilter) {
    if (state.channelFilter === "synci") state.openSynciDrawerOnce = true;
    state.channelFilter = normCh;
    if (!append) {
      history.replaceState({}, "", buildAccountUrl(state.selectedAccountId, state.accountSubtab, state.familyFilter, state.periodFilter, state.channelFilter, state.legFilter));
    }
  }
  const synciCount = Number(overview?.family_counts?.synci_capture || 0);
  const listKey = `${window.location.pathname}${window.location.search}`;
  const restoreEntry = (!append && state.restoreListKey === listKey) ? state.listScrollCache.get(listKey) : null;
  if (restoreEntry) state.restoreListKey = null;
  const pageLimit = restoreEntry ? Math.min(200, Math.max(50, restoreEntry.loadedCount || 50)) : 50;
  try {
    const acctQ = `&account_id=${encodeURIComponent(state.selectedAccountId)}`;
    const famQ = state.familyFilter ? `&family=${encodeURIComponent(state.familyFilter)}` : "";
    const exclQ = "&exclude_family=synci_capture";
    const chQ = state.channelFilter ? `&channel=${encodeURIComponent(state.channelFilter)}` : "";
    const perQ = periodFilterQuery(state.periodFilter);
    const legQ = state.legFilter ? `&leg=${encodeURIComponent(state.legFilter)}` : "";
    const docsUrl = `/api/documents?${ledgerParam()}${acctQ}${famQ}${exclQ}${chQ}${perQ}${legQ}&limit=${pageLimit}&offset=${state.docOffset}`;
    if (!append && prefetchedDocs && prefetchedDocs.url === docsUrl && prefetchedDocs.promise) {
      data = await prefetchedDocs.promise;
    } else {
      data = await api(docsUrl);
    }
  } catch (err) {
    if (seq !== state.renderSeq) return;
    if (append) {
      const btn = container.querySelector("#load-more-btn");
      if (btn) { btn.disabled = false; btn.textContent = "Load more documents"; }
      showToast(`Load failed (${err.message || err.status})`);
      return;
    }
    throw err;
  } finally {
    state.docLoading = false;
  }
  if (seq !== state.renderSeq) return;
  const docs = data.documents || [];
  state.docHasMore = Boolean(data.has_more);
  state.docOffset += docs.length;

  if (!append) {
    const nonSynciOverview = overview
      ? {
          ...overview,
          facet_counts: Array.isArray(overview.facet_counts)
            ? overview.facet_counts.filter((r) => r.family !== "synci_capture" && r.channel !== "synci")
            : undefined,
          family_counts: Object.fromEntries(
            Object.entries(overview.family_counts || {}).filter(([f]) => f !== "synci_capture")
          ),
          source_counts: Object.fromEntries(
            Object.entries(overview.source_counts || {}).filter(([c]) => c !== "synci")
          ),
          total_documents: Math.max(0, Number(overview.total_documents || 0) - synciCount),
        }
      : overview;
    // One toolbar, stable across filters: every Type present in the account keeps its place (fixed order),
    // counts follow the other active filters, and empty options stay clickable (they clear the conflicting filter).
    const facets = facetCounts(nonSynciOverview, { family: state.familyFilter, channel: state.channelFilter, leg: state.legFilter });
    const scope = facetCounts(nonSynciOverview, {});
    const total = facets.total;
    const famCounts = facets.family;
    const famKeys = Object.keys(scope.family).filter((f) => Number(scope.family[f]) > 0);
    if (state.familyFilter && !famKeys.includes(state.familyFilter)) famKeys.push(state.familyFilter);
    const pills = [
      `<button type="button" class="family-pill${!state.familyFilter ? " active" : ""}" data-fam="" aria-pressed="${!state.familyFilter}">All (${esc(total)})</button>`,
      ...orderFamilies(famKeys).map((fam) => {
        const cnt = Number(famCounts[fam] || 0);
        const empty = cnt === 0 && state.familyFilter !== fam;
        const title = empty ? ` title="None with the current filters; selecting it clears them"` : "";
        return `<button type="button" class="family-pill${state.familyFilter === fam ? " active" : ""}${empty ? " is-empty" : ""}" data-fam="${esc(fam)}" data-count="${cnt}" aria-pressed="${state.familyFilter === fam}"${title}>${esc(fmtFamily(fam))} (${esc(cnt)})</button>`;
      }),
    ].join("");
    const sourceBuckets = (counts) => {
      const all = Object.values(counts).reduce((n, v) => n + Number(v || 0), 0);
      const upload = Number(counts.upload || 0);
      const archiveImport = Number(counts.archive_import || 0);
      return { "": all, feeds: all - upload - archiveImport, upload, archive_import: archiveImport };
    };
    const srcNow = sourceBuckets(facets.channel);
    const srcScope = sourceBuckets(scope.channel);
    const hasArchiveImports = srcScope.archive_import > 0 || state.channelFilter === "archive_import";
    const showSource = (srcScope.feeds > 0 && srcScope.upload > 0) || hasArchiveImports || Boolean(state.channelFilter);
    const sourceOptions = [
      ["", "All"],
      ["feeds", "Fetched"],
      ["upload", "Uploaded"],
      ...(hasArchiveImports ? [["archive_import", "Imported from archive"]] : []),
    ];
    const sourceSelect = showSource
      ? `<label class="filter-select" title="Fetched: from the provider website, app or file feed. Uploaded: added by hand. Imported from archive: historical archive imports.">
          <span>Source</span>
          <select id="source-filter" aria-label="Document source">
            ${sourceOptions.map(([k, label]) => `<option value="${k}" data-count="${srcNow[k]}"${state.channelFilter === k ? " selected" : ""}>${label} (${esc(srcNow[k])})</option>`).join("")}
          </select>
        </label>`
      : "";
    const activeLegLabel = activeSubaccountFilterLabel(state.legFilter, subaccounts);
    const legChip = state.legFilter && activeLegLabel
      ? `<button type="button" class="filter-chip" id="clear-leg-btn" title="Remove sub-account filter" aria-label="Remove sub-account filter ${esc(activeLegLabel)}">${esc(activeLegLabel)} <span aria-hidden="true">✕</span></button>`
      : "";
    const unassignedCount = Number(scope.leg.none || 0);
    const subaccountBarHtml = renderSubaccountFilterBarHtml(subaccounts, {
      activeFilter: state.legFilter,
      expandedKind: state.expandedSubaccountKind,
      unassignedCount,
    });
    const anyFilter = Boolean(state.familyFilter || state.channelFilter || state.legFilter);
    const clearBtn = anyFilter ? `<button type="button" class="link-btn" id="clear-filters-btn">Clear filters</button>` : "";
    const sideHtml = legChip || sourceSelect || clearBtn ? `<div class="doc-filter-side">${legChip}${sourceSelect}${clearBtn}</div>` : "";
    const toolbarHtml = `${subaccountBarHtml}<div class="doc-filter-bar"><div class="family-pills" role="group" aria-label="Document type">${pills}</div>${sideHtml}</div>`;
    const periodBanner = state.periodFilter
      ? `<div class="toolbar-row u-mb-10"><span class="badge info">${/^\d{4}-\d{2}$/.test(state.periodFilter) ? `Covering ${esc(monthLabel(state.periodFilter))}` : `Period: ${esc(state.periodFilter)}`}</span><button type="button" class="btn btn-xs" id="clear-period-btn">Clear month</button></div>`
      : "";
    state.accountOverview = overview ? { ...overview, account_id: overview.account_id || state.selectedAccountId } : null;
    const monthGridHtml = renderMonthGridHtml(overview);
    const isGallery = state.familyFilter === "screenshot";
    const covForAcct = state.coverageMap.get(state.selectedAccountId) || state.accounts.find((a) => a.account_id === state.selectedAccountId);
    const latestSynciEnd = covForAcct?.feed_health?.latest_capture_end || (!state.periodFilter ? covForAcct?.latest_evidence_end : "");
    const latestSynciLabel = latestSynciEnd ? ` · latest ${latestSynciEnd}` : "";
    const showSynciDrawer = synciCount > 0;
    const autoOpenSynci = showSynciDrawer && (!docs.length || Boolean(state.openSynciDrawerOnce));
    state.openSynciDrawerOnce = false;
    const synciDrawerHtml = showSynciDrawer
      ? `<details class="sec-preview-card u-mb-10" id="synci-captures-drawer"${autoOpenSynci ? " open" : ""}>
          <summary><span>Synci daily feed</span> <span class="badge info">${esc(synciCount)} ${synciCount === 1 ? "capture" : "captures"}${esc(latestSynciLabel)}</span> <span class="acct-meta">Raw daily balance and transaction snapshots${state.legFilter ? " · each covers the whole account, so the sub-account filter does not apply" : ""}</span></summary>
          <div class="sec-preview-inner" id="synci-captures-body"><div class="loading">Expand to load captures…</div></div>
        </details>`
      : "";
    const legsCls = subaccounts.length ? " has-legs" : "";
    // Accounts with many documents get year headings (the API orders by period_end DESC, undated last).
    // Decided from the account's unfiltered total so headings don't come and go as filters change.
    const groupByYear = !isGallery && scope.total > YEAR_GROUP_THRESHOLD;
    const colspan = filingsColspan({ subaccounts });
    const rowOpts = { subaccounts, editableSubaccounts: canEditLedger() };
    const firstPage = groupByYear ? renderYearGroupedRows(docs, rowOpts, "", colspan) : { html: renderFilingsTableRows(docs, rowOpts), last: "" };
    const tableHtml = docs.length
      ? isGallery
        ? `<div class="screenshot-grid" id="screenshot-grid">${renderScreenshotCards(docs)}</div>`
        : `<div class="table-scroll"><table class="filings-table${legsCls}">
            <thead><tr><th>Type</th><th class="col-period">Period</th>${subaccounts.length ? "<th>Sub-account</th>" : ""}<th>Document</th></tr></thead>
            <tbody id="filings-tbody"${groupByYear ? ` data-group-year="1" data-last-year="${esc(firstPage.last)}"` : ""}>${firstPage.html}</tbody>
          </table></div>`
      : `<div class="loading">${esc(emptyDocsMessage({ anyFilter, period: state.periodFilter, showSynciDrawer }))}</div>`;
    const visibleArchiveDocs = docs.filter((d) => isArchiveImportDoc(d));
    const archiveBannerHtml = (srcScope.archive_import > 0 || visibleArchiveDocs.length > 0)
      ? (() => {
          const providers = [...new Set(visibleArchiveDocs.map((d) => formatArchiveOriginProvider(d)).filter(Boolean))];
          const latestImport = visibleArchiveDocs
            .map((d) => String(d.captured_at || ""))
            .filter(Boolean)
            .sort()
            .pop();
          const summaryBits = [
            `${visibleArchiveDocs.length || srcScope.archive_import} historical archive ${((visibleArchiveDocs.length || srcScope.archive_import) === 1 ? "import" : "imports")} visible`,
            providers.length ? `from ${providers.join(", ")}` : "",
            latestImport ? `latest import ${fmtShortDate(latestImport)}` : "",
          ].filter(Boolean).join(" · ");
          return `<div class="proof-banner" data-archive-import-banner="1"><span><b>Imported from archive:</b> ${esc(summaryBits)}. Archive imports stay separate from live portal freshness; only visible authorized records are shown and this listing may not be complete.</span></div>`;
        })()
      : "";
    const moreHtml = state.docHasMore
      ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`
      : "";
    container.innerHTML = `${monthGridHtml}${toolbarHtml}${periodBanner}${archiveBannerHtml}${synciDrawerHtml}${tableHtml}${moreHtml}`;

    const synciDrawer = container.querySelector("#synci-captures-drawer");
    if (synciDrawer) {
      let synciLoaded = false;
      let synciOffset = 0;
      const loadSynciPage = async (isAppend) => {
        const bodyEl = synciDrawer.querySelector("#synci-captures-body");
        if (!bodyEl) return;
        if (!isAppend) {
          synciOffset = 0;
          bodyEl.innerHTML = `<div class="loading">Loading Synci captures…</div>`;
        }
        try {
          const perQ = periodFilterQuery(state.periodFilter);
          const res = await api(
            `/api/documents?${ledgerParam()}&account_id=${encodeURIComponent(state.selectedAccountId)}&family=synci_capture${perQ}&limit=50&offset=${synciOffset}`
          );
          if (seq !== state.renderSeq) return;
          const sDocs = res.documents || [];
          synciOffset += sDocs.length;
          if (!isAppend) {
            bodyEl.innerHTML = sDocs.length
              ? `<div class="table-scroll"><table class="filings-table${legsCls}">
                  <thead><tr><th>Type</th><th class="col-period">Period</th>${subaccounts.length ? "<th>Sub-account</th>" : ""}<th>Document</th></tr></thead>
                  <tbody id="synci-tbody">${renderFilingsTableRows(sDocs, { subaccounts, editableSubaccounts: false })}</tbody>
                </table></div>${res.has_more ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="synci-load-more-btn">Load more captures</button></div>` : ""}`
              : `<div class="acct-meta">No Synci captures match this period filter.</div>`;
          } else {
            bodyEl.querySelector("#synci-tbody")?.insertAdjacentHTML("beforeend", renderFilingsTableRows(sDocs, { subaccounts, editableSubaccounts: false }));
            bodyEl.querySelector(".load-more-row")?.remove();
            if (res.has_more) {
              bodyEl.insertAdjacentHTML("beforeend", `<div class="load-more-row"><button type="button" class="btn btn-xs" id="synci-load-more-btn">Load more captures</button></div>`);
            }
          }
          bodyEl.querySelectorAll("#synci-tbody tr").forEach((tr) => {
            if (tr.dataset.bound) return;
            tr.dataset.bound = "1";
            tr.addEventListener("click", (ev) => {
              if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
              if (ev.target.closest("a")) ev.preventDefault();
              openDocument(tr.dataset.doc, true);
            });
          });
          bodyEl.querySelector("#synci-load-more-btn")?.addEventListener("click", () => loadSynciPage(true));
        } catch (err) {
          if (seq !== state.renderSeq) return;
          bodyEl.innerHTML = `<div class="acct-meta">Failed to load Synci captures (${esc(err.message || err.status)})</div>`;
        }
      };
      synciDrawer.addEventListener("toggle", () => {
        if (synciDrawer.open && !synciLoaded) {
          synciLoaded = true;
          loadSynciPage(false);
        }
      });
      if (synciDrawer.open && !synciLoaded) {
        synciLoaded = true;
        loadSynciPage(false);
      }
    }

    const rerender = () => {
      pushAccountUrl();
      renderAccountDocumentsSubpane(container, state.accountOverview || overview, false, ++state.renderSeq);
    };
    const bindSubaccountBar = (bar) => {
      if (!bar) return;
      bar.querySelectorAll(".subacct-pill[data-subaccount]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const next = btn.dataset.subaccount || "";
          state.legFilter = next && state.legFilter === next ? "" : next;
          if (state.expandedSubaccountKind === null) {
            state.expandedSubaccountKind = "";
          }
          rerender();
        });
      });
      bar.querySelectorAll(".subacct-expand-btn[data-expand-kind]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const kind = btn.dataset.expandKind || "";
          const isCurrentlyExpanded = btn.getAttribute("aria-expanded") === "true";
          state.expandedSubaccountKind = isCurrentlyExpanded ? null : kind;
          const nextHtml = renderSubaccountFilterBarHtml(subaccounts, {
            activeFilter: state.legFilter,
            expandedKind: state.expandedSubaccountKind,
            unassignedCount,
          });
          const tpl = document.createElement("template");
          tpl.innerHTML = nextHtml.trim();
          const nextBar = tpl.content.firstElementChild;
          if (nextBar) {
            bar.replaceWith(nextBar);
            bindSubaccountBar(nextBar);
            nextBar.querySelector(`.subacct-expand-btn[data-expand-kind="${CSS.escape(kind)}"]`)?.focus();
          }
        });
      });
    };
    bindSubaccountBar(container.querySelector(".subaccount-filter-bar"));
    container.querySelectorAll(".family-pill").forEach((p) => {
      p.addEventListener("click", () => {
        state.familyFilter = p.dataset.fam || "";
        // An empty type under the current filters: switch to it and drop the filters that hide it.
        if (state.familyFilter && Number(p.dataset.count || 0) === 0) {
          state.channelFilter = "";
          state.legFilter = "";
          state.expandedSubaccountKind = "";
        }
        rerender();
      });
    });
    container.querySelector("#source-filter")?.addEventListener("change", (ev) => {
      const sel = ev.currentTarget;
      state.channelFilter = sel.value || "";
      if (state.channelFilter && Number(sel.selectedOptions[0]?.dataset.count || 0) === 0) {
        state.familyFilter = "";
        state.legFilter = "";
        state.expandedSubaccountKind = "";
      }
      rerender();
    });
    container.querySelector("#clear-leg-btn")?.addEventListener("click", () => {
      state.legFilter = "";
      state.expandedSubaccountKind = "";
      rerender();
    });
    container.querySelector("#clear-filters-btn")?.addEventListener("click", () => {
      state.familyFilter = "";
      state.channelFilter = "";
      state.legFilter = "";
      state.expandedSubaccountKind = "";
      rerender();
    });
    container.querySelector("#clear-period-btn")?.addEventListener("click", () => setMonthFilter(""));
    const gridEl = container.querySelector(".month-grid");
    if (gridEl) bindMonthGrid(gridEl);
    // The list re-renders after a month click; keep keyboard focus on the month that was chosen.
    if (state.focusMonthCell) {
      if (state.focusMonthLeg) {
        container.querySelector(`.month-cell[data-leg="${CSS.escape(state.focusMonthLeg)}"][data-month="${CSS.escape(state.focusMonthCell)}"]`)?.focus();
      } else {
        container.querySelector(`.month-cell[data-month="${CSS.escape(state.focusMonthCell)}"]`)?.focus();
      }
      state.focusMonthCell = "";
      state.focusMonthLeg = "";
    }
  } else {
    const grid = container.querySelector("#screenshot-grid");
    const tbody = container.querySelector("#filings-tbody");
    if (grid) grid.insertAdjacentHTML("beforeend", renderScreenshotCards(docs));
    else if (tbody) {
      if (tbody.dataset.groupYear) {
        const page = renderYearGroupedRows(docs, { subaccounts, editableSubaccounts: canEditLedger() }, tbody.dataset.lastYear || "", filingsColspan({ subaccounts }));
        tbody.dataset.lastYear = page.last;
        tbody.insertAdjacentHTML("beforeend", page.html);
      } else {
        tbody.insertAdjacentHTML("beforeend", renderFilingsTableRows(docs, { subaccounts, editableSubaccounts: canEditLedger() }));
      }
    }
    container.querySelector(".load-more-row")?.remove();
    if (state.docHasMore) {
      container.insertAdjacentHTML("beforeend", `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`);
    }
  }

  if (!container._docMap) container._docMap = new Map();
  if (!append) container._docMap.clear();
  for (const d of docs) container._docMap.set(d.document_id, d);

  const bindInlineSubaccountPickers = () => {
    if (!subaccounts.length) return;
    container.querySelectorAll("#filings-tbody .subacct-cell-btn[data-subacct-edit]").forEach((btn) => {
      if (btn.dataset.pickerBound) return;
      btn.dataset.pickerBound = "1";
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const docId = btn.dataset.subacctEdit || "";
        const doc = container._docMap?.get(docId) || { document_id: docId, placement_scope: "none", subaccount_ids: [] };
        openSubaccountPickerPopover(btn, doc, subaccounts, async (payload) => {
          const origSeq = state.renderSeq;
          const origAccountId = state.selectedAccountId;
          btn.disabled = true;
          try {
            const patchRes = await api(`/api/documents/${encodeURIComponent(docId)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ledger_id: state.ledgerId, ...payload }),
            });
            if (state.renderSeq !== origSeq || state.selectedAccountId !== origAccountId) return;
            const updatedSubIds = Array.isArray(patchRes?.subaccount_ids) ? patchRes.subaccount_ids : [];
            const updatedScope = String(patchRes?.placement_scope || "none");
            doc.subaccount_ids = updatedSubIds;
            doc.placement_scope = updatedScope;
            const pl = formatDocumentPlacement(doc, subaccounts);
            btn.textContent = pl.text;
            btn.title = pl.title;
            btn.classList.toggle("is-muted", Boolean(pl.muted));

            // Refresh overview in place so Not assigned count and Months-covered grid update smoothly
            const freshOverview = await api(
              `/api/accounts/${encodeURIComponent(origAccountId)}/data?${ledgerParam()}&include_preview=0${periodFilterQuery(state.periodFilter)}`
            );
            if (state.renderSeq !== origSeq || state.selectedAccountId !== origAccountId) return;
            if (state.accountOverview && state.accountOverview.account_id === origAccountId) {
              state.accountOverview = { ...freshOverview, account_id: origAccountId, preview: state.accountOverview.preview };
            } else {
              state.accountOverview = { ...freshOverview, account_id: origAccountId };
            }
            const freshNonSynci = {
              ...freshOverview,
              facet_counts: Array.isArray(freshOverview.facet_counts)
                ? freshOverview.facet_counts.filter((r) => r.family !== "synci_capture" && r.channel !== "synci")
                : undefined,
            };
            const nextUnassigned = Number(facetCounts(freshNonSynci, {}).leg.none || 0);
            const curBar = container.querySelector(".subaccount-filter-bar");
            if (curBar) {
              const nextBarHtml = renderSubaccountFilterBarHtml(subaccounts, {
                activeFilter: state.legFilter,
                expandedKind: state.expandedSubaccountKind,
                unassignedCount: nextUnassigned,
              });
              const tpl = document.createElement("template");
              tpl.innerHTML = nextBarHtml.trim();
              const nextBar = tpl.content.firstElementChild;
              if (nextBar) {
                curBar.replaceWith(nextBar);
                // Re-bind filter bar pills
                nextBar.querySelectorAll(".subacct-pill[data-subaccount]").forEach((pBtn) => {
                  pBtn.addEventListener("click", () => {
                    const next = pBtn.dataset.subaccount || "";
                    state.legFilter = next && state.legFilter === next ? "" : next;
                    pushAccountUrl();
                    renderAccountDocumentsSubpane(container, state.accountOverview, false, ++state.renderSeq);
                  });
                });
                nextBar.querySelectorAll(".subacct-expand-btn[data-expand-kind]").forEach((eBtn) => {
                  eBtn.addEventListener("click", () => {
                    const kind = eBtn.dataset.expandKind || "";
                    state.expandedSubaccountKind = eBtn.getAttribute("aria-expanded") === "true" ? null : kind;
                    renderAccountDocumentsSubpane(container, state.accountOverview, false, ++state.renderSeq);
                  });
                });
              }
            }
            refreshMonthGridInPlace();
            // If a sub-account filter is active and this row no longer matches it, remove the row smoothly
            if (state.legFilter && !docMatchesSubaccountFilter(doc, state.legFilter, subaccounts)) {
              btn.closest("tr")?.remove();
            }
            showToast("Sub-account updated");
          } catch (err) {
            if (state.renderSeq === origSeq && state.selectedAccountId === origAccountId) {
              showToast(`Failed to update sub-account: ${err.message || err.status}`, true);
            }
          } finally {
            if (btn.isConnected) btn.disabled = false;
          }
        });
      });
    });
  };
  bindInlineSubaccountPickers();

  container.querySelectorAll("#filings-tbody tr[data-doc], #screenshot-grid .screenshot-card").forEach((el) => {
    if (el.dataset.bound) return;
    el.dataset.bound = "1";
    el.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      if (ev.target.closest(".col-subacct, .subacct-cell-btn, .subacct-popover")) return;
      if (ev.target.closest("a")) ev.preventDefault();
      openDocument(el.dataset.doc, true);
    });
  });
  container.querySelector("#load-more-btn")?.addEventListener("click", () => renderAccountDocumentsSubpane(container, state.accountOverview || overview, true, seq));
  if (restoreEntry) {
    const host = scrollHost();
    if (host) host.scrollTop = restoreEntry.scrollTop || 0;
  }
}


export function accountExternalLedgerAllowed(acct) {
  return Boolean(acct?.account_id) && acct.external_ledger_eligible === true;
}

function externalLedgerUrl() {
  const configured = /^https?:\/\//i.test(String(state.me?.external_ledger_url || ""))
    ? String(state.me.external_ledger_url)
    : "";
  const suite = String(
    (state.me?.suite || []).find((l) => /ledger/i.test(String(l?.label || l?.name || "")) && /^https?:\/\//i.test(String(l?.url || "")))?.url || ""
  );
  return configured || suite;
}

const MONTH_FAMILY_LIMIT = 4;

// Months the account's documents cover, one row per year: click a month to list the documents
// whose period includes it. A range export counts in every month it spans.
function emptyDocsMessage({ anyFilter, period, showSynciDrawer }) {
  if (period) {
    const label = /^\d{4}-\d{2}$/.test(period) ? monthLabel(period) : period;
    return anyFilter ? `No documents match the current filters for ${label}.` : `No documents cover ${label}.`;
  }
  if (anyFilter) return "No documents match the current filters.";
  return showSynciDrawer ? "No documents yet; Synci feed snapshots are above." : "No documents yet.";
}

const SUBACCT_MONTH_INITIALS = ["J", "F", "M", "A", "M", "J", "J", "A", "S", "O", "N", "D"];

function docMatchesSubaccountFilter(doc, legFilter, subaccounts) {
  if (!legFilter) return true;
  const scope = String(doc?.placement_scope || "none");
  const ids = Array.isArray(doc?.subaccount_ids) ? doc.subaccount_ids : [];
  if (legFilter === "none") return scope === "none";
  if (scope === "account") return true;
  if (legFilter.startsWith("kind:")) {
    const kind = legFilter.slice(5);
    const kindIds = new Set(subaccounts.filter((s) => s.kind === kind).map((s) => s.subaccount_id));
    return ids.some((id) => kindIds.has(id));
  }
  return ids.includes(legFilter);
}

let _activeSubaccountPopover = null;

function closeSubaccountPickerPopover() {
  if (!_activeSubaccountPopover) return;
  const { el, btn, cleanup } = _activeSubaccountPopover;
  cleanup();
  el.remove();
  if (btn) btn.setAttribute("aria-expanded", "false");
  _activeSubaccountPopover = null;
}

export function buildSubaccountPickerChoices(subaccounts, doc = null) {
  const subs = normalizeSubaccountsList({ subaccounts });
  const grouped = groupSubaccountsForBar(subs);
  const curScope = String(doc?.placement_scope || "none");
  const curIds = Array.isArray(doc?.subaccount_ids) ? doc.subaccount_ids : [];
  const curIdSet = new Set(curIds);
  const choices = [
    {
      key: "account",
      label: "All (whole account)",
      payload: { placement_scope: "account" },
      selected: curScope === "account",
      section: "top",
    },
  ];
  if (grouped.grouped) {
    for (const item of grouped.items) {
      if (item.type === "group") {
        const activeIds = item.buckets.filter((b) => b.status === "active").map((b) => b.subaccount_id);
        const ids = activeIds.length ? activeIds : item.buckets.map((b) => b.subaccount_id);
        const isSelected = curScope === "subaccounts" && ids.length === curIds.length && ids.every((id) => curIdSet.has(id));
        choices.push({
          key: item.id,
          label: item.label,
          payload: { subaccount_ids: ids },
          selected: isSelected,
          section: "groups",
        });
      }
    }
  }
  for (const s of subs) {
    choices.push({
      key: `sub:${s.subaccount_id}`,
      label: s.label,
      payload: { subaccount_ids: [s.subaccount_id] },
      selected: curScope === "subaccounts" && curIds.length === 1 && curIds[0] === s.subaccount_id,
      section: "buckets",
    });
  }
  choices.push({
    key: "auto",
    label: "Auto / Clear manual",
    payload: { subaccount_ids: [] },
    selected: curScope === "none",
    section: "footer",
  });
  return choices;
}

function openSubaccountPickerPopover(btn, doc, subaccounts, onSelect) {
  if (_activeSubaccountPopover?.btn === btn) {
    closeSubaccountPickerPopover();
    return;
  }
  closeSubaccountPickerPopover();
  const choices = buildSubaccountPickerChoices(subaccounts, doc);
  const pop = document.createElement("div");
  pop.className = "subacct-popover";
  pop.setAttribute("role", "listbox");
  pop.setAttribute("aria-label", "Assign sub-account");

  let lastSection = "";
  for (const ch of choices) {
    if (lastSection && ch.section !== lastSection) {
      const sep = document.createElement("div");
      sep.className = "subacct-popover-sep";
      sep.setAttribute("role", "separator");
      pop.appendChild(sep);
    }
    lastSection = ch.section;
    const itemBtn = document.createElement("button");
    itemBtn.type = "button";
    itemBtn.className = `subacct-popover-item${ch.selected ? " is-selected" : ""}`;
    itemBtn.setAttribute("role", "option");
    itemBtn.setAttribute("aria-selected", ch.selected ? "true" : "false");
    itemBtn.dataset.subacctChoice = ch.key;
    itemBtn.textContent = ch.label;
    itemBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      closeSubaccountPickerPopover();
      onSelect(ch.payload);
    });
    pop.appendChild(itemBtn);
  }

  document.body.appendChild(pop);
  btn.setAttribute("aria-expanded", "true");

  // Position cleanly within viewport bounds (desktop & 390px mobile)
  const rect = btn.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  const margin = 8;
  let left = rect.left;
  if (left + popRect.width > window.innerWidth - margin) {
    left = Math.max(margin, window.innerWidth - popRect.width - margin);
  }
  let top = rect.bottom + 4;
  if (top + popRect.height > window.innerHeight - margin && rect.top - popRect.height - 4 >= margin) {
    top = rect.top - popRect.height - 4;
  }
  const maxTop = Math.max(margin, window.innerHeight - popRect.height - margin);
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(Math.max(margin, Math.min(top, maxTop)))}px`;

  const onDocClick = (ev) => {
    if (!pop.contains(ev.target) && ev.target !== btn) closeSubaccountPickerPopover();
  };
  const handlePopoverKeyDown = (ev) => {
    const items = [...pop.querySelectorAll(".subacct-popover-item")];
    const idx = items.indexOf(document.activeElement);
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      closeSubaccountPickerPopover();
      btn.focus();
    } else if (ev.key === "Tab") {
      closeSubaccountPickerPopover();
    } else if (ev.key === "ArrowDown") {
      ev.preventDefault();
      items[(idx + 1 + items.length) % items.length]?.focus();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      items[(idx - 1 + items.length) % items.length]?.focus();
    }
  };
  const onScrollOrResize = (ev) => {
    if (ev && ev.type === "scroll" && ev.target === pop) return;
    closeSubaccountPickerPopover();
  };

  document.addEventListener("click", onDocClick, true);
  document.addEventListener("keydown", handlePopoverKeyDown, true);
  document.addEventListener("scroll", onScrollOrResize, true);
  window.addEventListener("resize", onScrollOrResize);

  _activeSubaccountPopover = {
    el: pop,
    btn,
    cleanup: () => {
      document.removeEventListener("click", onDocClick, true);
      document.removeEventListener("keydown", handlePopoverKeyDown, true);
      document.removeEventListener("scroll", onScrollOrResize, true);
      window.removeEventListener("resize", onScrollOrResize);
    },
  };

  (pop.querySelector(".subacct-popover-item.is-selected") || pop.querySelector(".subacct-popover-item"))?.focus();
}

const TIMELINE_CELL_CLASS = {
  on_file: "docs",
  synci_only: "synci",
  verified_empty: "checked",
  waiting_for_confirmation: "pending",
  beyond_lookback: "checked",
  missing: "gap",
  pending: "pending",
  current: "current",
  outside: "before",
};

const TIMELINE_GRID_VISIBLE_YEARS = 3;

export function renderSubaccountMonthGridHtml(
  overview,
  { year = "", selectedMonth = "", selectedLeg = "" } = {},
) {
  const tl = overview?.coverage_timeline;
  if (!tl || tl.mode !== "subaccounts" || !Array.isArray(tl.rows) || !tl.rows.length) return "";
  const years = Array.isArray(tl.years) ? tl.years.map(String) : [];
  if (!years.length) return "";
  let activeYear = years[0];
  if (year && years.includes(String(year))) {
    activeYear = String(year);
  } else if (/^\d{4}-\d{2}$/.test(selectedMonth || "") && years.includes(String(selectedMonth).slice(0, 4))) {
    activeYear = String(selectedMonth).slice(0, 4);
  }
  const thisMonth = String(tl.this_period || overview?.this_month || "");
  const onDemand = Boolean(tl.on_demand);
  const allRows = tl.unassigned_row ? [...tl.rows, tl.unassigned_row] : tl.rows;

  const cellHtml = (row, m) => {
    const ym = `${activeYear}-${String(m).padStart(2, "0")}`;
    const initial = SUBACCT_MONTH_INITIALS[m - 1];
    const p = row.periods?.[ym];
    if (!p) {
      const cls = thisMonth && ym > thisMonth ? "future" : "before";
      return `<span class="month-cell is-${cls}" aria-hidden="true"></span>`;
    }
    const rawState = String(p.state || "outside");
    if (rawState === "outside") {
      const cls = thisMonth && ym > thisMonth ? "future" : "before";
      return `<span class="month-cell is-${cls}" aria-hidden="true"></span>`;
    }
    const cssState = !p.not_posted && Object.hasOwn(TIMELINE_CELL_CLASS, rawState) ? TIMELINE_CELL_CLASS[rawState] : "gap";
    const onFile = Number(p.on_file_buckets || 0);
    const synci = Number(p.synci_buckets || 0);
    const total = Math.max(1, Number(p.total_buckets || row.bucket_count || 1));
    const hasActivity = onFile > 0 || synci > 0 || Number(p.doc_count || 0) > 0 || Number(p.synci_count || 0) > 0;
    const selected = ym === selectedMonth && row.id === selectedLeg;
    const name = monthLabel(ym);
    let desc;
    let shown = "";
    if (rawState === "on_file") {
      if (row.type === "unassigned") {
        const dc = Number(p.doc_count || 0);
        desc = `${dc} unassigned ${dc === 1 ? "document" : "documents"}`;
        shown = String(dc);
      } else if (total > 1 && onFile < total) {
        desc = `${onFile} of ${total} sub-accounts on file`;
        shown = `${onFile}/${total}`;
      } else {
        desc = total > 1 ? `All ${total} sub-accounts on file` : "Statement or export on file";
        shown = "✓";
      }
    } else if (rawState === "synci_only") {
      desc = "Synci captures only";
      shown = "•";
    } else if (rawState === "current") {
      if (onFile > 0 && synci > 0) desc = "This month, still open (MTD export + Synci)";
      else if (onFile > 0) desc = "This month, still open (MTD export)";
      else if (synci > 0) desc = "This month, still open (Synci captures)";
      else desc = "This month, still open";
      shown = hasActivity ? "·" : "";
    } else if (rawState === "verified_empty") {
      desc = `Portal checked · ${checkedMonthText(p)}`;
    } else if (rawState === "waiting_for_confirmation") {
      desc = "Waiting for confirmation";
    } else if (rawState === "beyond_lookback") {
      desc = "Beyond portal lookback";
    } else if (rawState === "pending") {
      desc = onDemand ? "No statement or export" : "Not due yet";
    } else {
      desc = "No statement or export";
    }
    return `<button type="button" class="month-cell is-${cssState}${cssState === "current" && hasActivity ? " has-activity" : ""}${selected ? " selected" : ""}" data-leg="${esc(row.id)}" data-month="${esc(ym)}" aria-pressed="${selected}" aria-label="${esc(`${row.label} ${name}: ${desc}`)}" title="${esc(`${row.label} · ${name} · ${desc}`)}"><span class="month-initial" aria-hidden="true">${esc(initial)}</span><span class="month-count" aria-hidden="true">${esc(shown)}</span></button>`;
  };

  const rowsHtml = allRows
    .map((r) => {
      const cells = [];
      for (let m = 1; m <= 12; m += 1) cells.push(cellHtml(r, m));
      const rowCls = r.type === "unassigned" ? "month-row month-row-subacct is-unassigned" : "month-row month-row-subacct";
      return `<div class="${rowCls}" role="group" aria-label="${esc(r.label)}"><span class="month-subacct-label" title="${esc(r.label)}">${esc(r.label)}</span>${cells.join("")}</div>`;
    })
    .join("");
  const yearPills =
    years.length > 1
      ? `<div class="month-year-pills" role="group" aria-label="Year">${years
          .map(
            (y) =>
              `<button type="button" class="pill${y === activeYear ? " active" : ""}" data-grid-year="${esc(y)}" aria-pressed="${y === activeYear}">${esc(y)}</button>`,
          )
          .join("")}</div>`
      : `<span class="acct-meta">${esc(activeYear)}</span>`;
  const tlSum = tl.summary || {};
  const missingNote = formatMissingMonthsNote(tl);
  const gapParts = [];
  if (onDemand) {
    gapParts.push("On demand · no scheduled statements");
  } else if (missingNote) {
    gapParts.push(missingNote);
  } else if (!Number(tlSum.not_posted_count || 0)) {
    gapParts.push("Every due slot has a statement or export");
  }
  if (!onDemand && Number(tlSum.not_posted_count || 0) > 0) {
    gapParts.push(`${Number(tlSum.not_posted_count)} mo checked, statement not posted`);
  }
  if (!onDemand && Number(tlSum.waiting_for_confirmation_count || 0) > 0) {
    gapParts.push(`${Number(tlSum.waiting_for_confirmation_count)} mo need confirmation`);
  }
  const gapNote = gapParts.join(" · ");
  return `<section class="month-grid month-grid-subaccounts" aria-label="Months covered by sub-account">
    <div class="month-grid-head">
      <b>Months covered</b>
      ${yearPills}
      <span class="acct-meta">${esc(gapNote)}<span class="desktop-only-meta"> · click a cell to filter by sub-account and month</span></span>
    </div>
    <div class="month-rows">${rowsHtml}</div>
  </section>`;
}

function checkedMonthText(p) {
  if (p.not_posted) return "statement not posted";
  return p.account_empty ? "account empty, no statement expected" : "nothing issued";
}

function formatMissingMonthsNote(tl) {
  const tlSum = tl?.summary || {};
  const periodSet = new Set(
    Array.isArray(tl?.display_missing_periods) && tl.display_missing_periods.length
      ? tl.display_missing_periods.filter(Boolean)
      : (Array.isArray(tl?.missing_periods) ? tl.missing_periods.filter(Boolean) : []),
  );
  if (!Array.isArray(tl?.display_missing_periods) || !tl.display_missing_periods.length) {
    if (tl?.mode === "subaccounts" && Array.isArray(tl?.rows)) {
      for (const r of tl.rows) {
        if (!r?.periods) continue;
        for (const [ym, cell] of Object.entries(r.periods)) {
          if (cell?.state === "missing") periodSet.add(ym);
        }
      }
    } else if (Array.isArray(tl?.periods)) {
      for (const cell of tl.periods) {
        if (cell?.state === "missing" && cell?.period) periodSet.add(cell.period);
      }
    }
  }
  const periods = [...periodSet].sort();
  const count = Math.max(Number(tlSum.missing_count || 0), periods.length);
  if (count <= 0) return "";
  const base = `${count} due ${count === 1 ? "month" : "months"} missing in backfill window`;
  if (!periods.length) return base;
  if (periods.length <= 3) {
    return `${base} (${periods.map(monthLabel).join(", ")})`;
  }
  return `${base} (${monthLabel(periods[0])}–${monthLabel(periods[periods.length - 1])})`;
}

export function renderMonthGridHtml(overview) {
  const tl = overview?.coverage_timeline;
  if (!tl || !Array.isArray(tl.periods) || !tl.periods.length) return "";
  if (tl.mode === "subaccounts" && Array.isArray(tl.rows) && tl.rows.length > 0) {
    return renderSubaccountMonthGridHtml(overview, {
      year: state.subaccountGridYear,
      selectedMonth: state.periodFilter,
      selectedLeg: state.legFilter,
    });
  }
  if (tl.has_documents === false) return "";
  const byYm = new Map(tl.periods.map((p) => [p.period, p]));
  const thisMonth = String(tl.this_period || overview?.this_month || "");
  const allYears = Array.isArray(tl.grid_years)
    ? tl.grid_years.map(String)
    : Array.isArray(tl.years) && tl.years.length
      ? tl.years.map(String)
      : [...new Set(tl.periods.map((p) => String(p.period || "").slice(0, 4)).filter(Boolean))].sort((a, b) => b.localeCompare(a));
  if (!allYears.length) return "";
  const firstEvidencePeriod = String(tl.first_evidence_period || "");
  const selectedYear = /^\d{4}-\d{2}$/.test(state.periodFilter || "") ? state.periodFilter.slice(0, 4) : "";
  const selectedHidden = selectedYear && allYears.indexOf(selectedYear) >= TIMELINE_GRID_VISIBLE_YEARS;
  const visibleYears = state.monthGridAllYears || selectedHidden ? allYears : allYears.slice(0, TIMELINE_GRID_VISIBLE_YEARS);
  const hiddenYears = allYears.length - visibleYears.length;
  const onDemand = Boolean(tl.on_demand);

  const cellHtml = (year, m) => {
    const ym = `${year}-${String(m).padStart(2, "0")}`;
    const initial = SUBACCT_MONTH_INITIALS[m - 1];
    const p = byYm.get(ym);
    const keepBeforeEvidence = p && (p.state === "missing" || p.state === "waiting_for_confirmation");
    if (!p || p.state === "outside" || (firstEvidencePeriod && ym < firstEvidencePeriod && !keepBeforeEvidence)) {
      const cls = thisMonth && ym > thisMonth ? "future" : "before";
      return `<span class="month-cell is-${cls}" aria-hidden="true"></span>`;
    }
    const rawState = thisMonth && ym === thisMonth ? "current" : String(p.state || "missing");
    // A statement the bank has not posted looks like a gap, not like a quiet month.
    const cssState = !p.not_posted && Object.hasOwn(TIMELINE_CELL_CLASS, rawState) ? TIMELINE_CELL_CLASS[rawState] : "gap";
    const count = Number(p.doc_count || 0);
    const synci = Number(p.synci_count || 0);
    const other = Number(p.other_count || 0);
    const hasActivity = count > 0 || synci > 0;
    const selected = ym === state.periodFilter;
    const name = monthLabel(ym);
    const fams = (Array.isArray(p.families) ? p.families : []).filter((f) => f !== "synci_capture").map(fmtFamily);
    const famText = fams.length ? ` (${fams.slice(0, MONTH_FAMILY_LIMIT).join(", ")}${fams.length > MONTH_FAMILY_LIMIT ? ", …" : ""})` : "";
    const otherText = other ? ` + ${other} other ${other === 1 ? "document" : "documents"}` : "";
    let desc;
    if (rawState === "on_file") desc = `${count} ${count === 1 ? "statement or export" : "statements or exports"}${otherText}${synci ? ` + ${synci} Synci` : ""}${famText}`;
    else if (rawState === "synci_only") desc = `Synci captures only (${synci})${otherText}`;
    else if (rawState === "current") {
      const mtdParts = [];
      if (count > 0) mtdParts.push(`${count} MTD ${count === 1 ? "export" : "exports"}`);
      if (synci > 0) mtdParts.push(`${synci} Synci`);
      const mtdText = mtdParts.length ? ` (${mtdParts.join(" + ")})` : "";
      desc = `This month, still open${mtdText}${otherText}`;
    } else if (rawState === "verified_empty") desc = `Portal checked · ${checkedMonthText(p)}${otherText}`;
    else if (rawState === "waiting_for_confirmation") desc = `Waiting for confirmation${otherText}`;
    else if (rawState === "beyond_lookback") desc = `Beyond portal lookback${otherText}`;
    else if (rawState === "pending") desc = onDemand ? `No statement or export${otherText}` : `Not due yet${otherText}`;
    else desc = `No statement or export${otherText}${famText}`;
    const shown = cssState === "docs" ? String(count) : cssState === "synci" ? "•" : (cssState === "current" && hasActivity ? "·" : "");
    return `<button type="button" class="month-cell is-${cssState}${cssState === "current" && hasActivity ? " has-activity" : ""}${selected ? " selected" : ""}" data-month="${esc(ym)}" aria-pressed="${selected}" aria-label="${esc(`${name}: ${desc}`)}" title="${esc(`${name} · ${desc}`)}"><span class="month-initial" aria-hidden="true">${esc(initial)}</span><span class="month-count" aria-hidden="true">${esc(shown)}</span></button>`;
  };

  const rows = visibleYears
    .map((y) => {
      const cells = [];
      for (let m = 1; m <= 12; m += 1) cells.push(cellHtml(y, m));
      return `<div class="month-row" role="group" aria-label="${esc(y)}"><span class="month-year">${esc(y)}</span>${cells.join("")}</div>`;
    })
    .join("");
  const toggle = hiddenYears > 0
    ? `<button type="button" class="link-btn" id="month-grid-more">Show ${esc(hiddenYears)} earlier ${hiddenYears === 1 ? "year" : "years"}</button>`
    : (state.monthGridAllYears && allYears.length > TIMELINE_GRID_VISIBLE_YEARS ? `<button type="button" class="link-btn" id="month-grid-less">Show fewer years</button>` : "");
  const tlSum = tl.summary || {};
  const missingNote = formatMissingMonthsNote(tl);
  const gapParts = [];
  if (onDemand) {
    gapParts.push("On demand · no scheduled statements");
  } else if (missingNote) {
    gapParts.push(missingNote);
  } else if (!Number(tlSum.not_posted_count || 0)) {
    gapParts.push("Every due month has a statement or export");
  }
  if (!onDemand) {
    if (Number(tlSum.not_posted_count || 0) > 0) {
      gapParts.push(`${Number(tlSum.not_posted_count)} mo checked, statement not posted`);
    }
    if (Number(tlSum.waiting_for_confirmation_count || 0) > 0) {
      gapParts.push(`${Number(tlSum.waiting_for_confirmation_count)} mo need confirmation`);
    }
    if (Number(tlSum.beyond_lookback_count || 0) > 0) {
      gapParts.push(`${Number(tlSum.beyond_lookback_count)} mo beyond portal lookback`);
    }
  }
  const gapNote = gapParts.join(" · ");
  return `<section class="month-grid" aria-label="Months with statements or exports">
    <div class="month-grid-head">
      <b>Months with statements or exports</b>
      <span class="acct-meta">${esc(gapNote)}<span class="desktop-only-meta"> · a range counts in every month it spans · tax, legal and notices are listed but don't count · • = Synci only · click a month to list its documents</span></span>
      ${toggle}
    </div>
    <div class="month-rows">${rows}</div>
  </section>`;
}

function setAccountTrashCount(n) {
  const el = document.getElementById("acct-trash-count");
  if (!el) return;
  el.textContent = n > 0 ? String(n) : "";
  el.classList.toggle("hidden", !(n > 0));
}

async function refreshAccountTrashCount(acctId, seq = state.renderSeq) {
  try {
    const data = await api(`/api/trash?${ledgerParam()}&account_id=${encodeURIComponent(acctId)}`);
    if (seq !== state.renderSeq) return;
    setAccountTrashCount(Number(data.counts?.[acctId] || 0));
  } catch {
    /* the count badge is best-effort */
  }
}

export async function renderAccountTrashSubpane(container, acctId, seq = state.renderSeq) {
  container.innerHTML = `<div class="loading">Loading Trash…</div>`;
  const data = await api(`/api/trash?${ledgerParam()}&account_id=${encodeURIComponent(acctId)}`);
  if (seq !== state.renderSeq) return;
  const docs = data.documents || [];
  const totalCount = Number(data.total_count ?? data.counts?.[acctId] ?? docs.length);
  const snapshotId = typeof data.snapshot_id === "string" ? data.snapshot_id : "";
  const retention = Number(data.retention_days || 30);
  setAccountTrashCount(totalCount);
  const pageNote = totalCount > docs.length
    ? ` Showing the newest ${docs.length} of ${totalCount} trashed documents.`
    : "";
  container.innerHTML = `
    <p class="acct-meta trash-note">Documents in Trash are hidden everywhere (search, coverage, MCP and downstream consumers) and are deleted forever ${esc(retention)} days after they were trashed. A later sync will not bring back the same file while it is here.${esc(pageNote)}</p>
    ${totalCount > 1 && canEditLedger() && snapshotId
      ? `<div class="toolbar-row u-mb-10"><button type="button" class="btn btn-xs btn-danger" id="trash-empty-btn">Empty Trash</button><span id="trash-empty-hint" class="acct-meta hidden"></span></div>`
      : ""}
    <div class="table-scroll"><table class="coverage-table trash-table">
      <thead><tr><th>Document</th><th>Type</th><th>Period</th><th>Trashed</th><th>Deleted in</th><th></th></tr></thead>
      <tbody>
        ${docs.length
          ? docs.map((d) => `<tr data-trash-doc="${esc(d.document_id)}">
              <td><b>${esc(humanizeDocTitle(d))}</b><div class="acct-meta mono">${esc(d.filename)}</div></td>
              <td>${esc(fmtFamily(d.artifact_family))}</td>
              <td class="mono">${esc(fmtPeriod(d, "Undated"))}</td>
              <td class="mono" title="${esc(d.trashed_at)}">${esc(String(d.trashed_at || "").slice(0, 10))}<div class="acct-meta">${esc(d.trashed_by || "")}</div></td>
              <td class="mono">${esc(d.days_remaining)} day${Number(d.days_remaining) === 1 ? "" : "s"}</td>
              <td class="trash-actions">
                ${canEditLedger()
                  ? `<button type="button" class="btn btn-xs" data-trash-restore="${esc(d.document_id)}">Restore</button>
                <button type="button" class="btn btn-xs btn-danger" data-trash-purge="${esc(d.document_id)}">Delete forever</button>`
                  : `<span class="acct-meta">Read-only</span>`}
              </td>
            </tr>`).join("")
          : `<tr><td colspan="6" class="acct-meta">Trash is empty for this account.</td></tr>`}
      </tbody>
    </table></div>`;

  // Refresh accounts, coverage and the account header too; skip if the user has navigated away.
  const rerender = async () => {
    if (seq !== state.renderSeq) return;
    await hooks.refreshDataInPlace({ totalNew: 1 });
  };
  container.querySelectorAll("[data-trash-restore]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await api(`/api/documents/${encodeURIComponent(btn.dataset.trashRestore)}/restore?${ledgerParam()}`, { method: "POST" });
        showToast("Restored to the account.");
      } catch (err) {
        btn.disabled = false;
        showToast(`Restore failed: ${err.message}`, "err");
        return;
      }
      await rerender();
    });
  });
  container.querySelector("#trash-empty-btn")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const hint = container.querySelector("#trash-empty-hint");
    if (btn.dataset.confirming !== "1") {
      btn.dataset.confirming = "1";
      btn.textContent = `Delete up to ${totalCount} documents forever`;
      if (hint) {
        hint.textContent = "Documents needed by a closed bookkeeping month or another file will stay in Trash, as will those with unclear deletion history.";
        hint.classList.remove("hidden");
      }
      return;
    }
    btn.disabled = true;
    try {
      const res = await api("/api/trash/empty", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ledger_id: state.ledgerId, account_id: acctId, snapshot_id: snapshotId }),
      });
      const kept = Object.keys(res.kept || {}).length;
      showToast(`Deleted ${res.deleted} forever.${kept ? ` ${kept} kept in Trash.` : ""}`);
    } catch (err) {
      if (err.status === 409 || err.status === 428) {
        await rerender();
        showToast(
          err.status === 409
            ? "Trash changed before deletion. Refreshed — please confirm again."
            : "Confirmation required. Refreshed — please confirm again.",
          "warn",
        );
        return;
      }
      btn.disabled = false;
      btn.dataset.confirming = "0";
      btn.textContent = "Empty Trash";
      if (hint) {
        hint.textContent = "";
        hint.classList.add("hidden");
      }
      showToast(`Empty Trash failed: ${err.message}`, "err");
      return;
    }
    await rerender();
  });
  container.querySelectorAll("[data-trash-purge]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (btn.dataset.confirming !== "1") {
        btn.dataset.confirming = "1";
        btn.textContent = "Confirm delete forever";
        return;
      }
      btn.disabled = true;
      try {
        await api(`/api/documents/${encodeURIComponent(btn.dataset.trashPurge)}?${ledgerParam()}&permanent=true`, { method: "DELETE" });
        showToast("Deleted forever.");
      } catch (err) {
        btn.disabled = false;
        showToast(`Delete failed: ${err.message}`, "err");
        return;
      }
      await rerender();
    });
  });
}

function activityTimeHtml(item) {
  const last = activityClock(item.ts);
  const first = item.tsFirst && item.tsFirst !== item.ts ? activityClock(item.tsFirst) : "";
  const label = first && first !== last ? `${first}–${last}` : last;
  const title = first && first !== last ? `${fmtShortTime(item.tsFirst)} – ${fmtShortTime(item.ts)}` : fmtShortTime(item.ts);
  return `<time class="activity-time mono" datetime="${esc(item.ts)}" title="${esc(title)}">${esc(label)}</time>`;
}

function activityDocLinksHtml(documents, total) {
  if (!documents?.length) return "";
  const shown = documents.slice(0, 3);
  const more = Math.max(0, (total || documents.length) - shown.length);
  return `<div class="activity-docs">${shown.map((d) => `<a class="doc-title-link" href="${esc(buildDocUrl(d.id))}" data-ev-doc="${esc(d.id)}">${esc(d.title)}</a>`).join("")}${more > 0 ? `<button type="button" class="link-btn activity-more-docs" data-activity-docs="1">and ${esc(more)} more in Documents</button>` : ""}</div>`;
}

const ACTIVITY_ICONS = { ok: "✓", err: "✕", warn: "!", muted: "·" };

function activityViewer() {
  return String(state.me?.person_id || state.me?.person || state.me?.user || "").trim().toLowerCase();
}

function activityItemHtml(item, acct) {
  const ch = fmtChannel(item.channel, acct);
  let title = "";
  let meta = [];
  let extra = "";
  if (item.kind === "arrival") {
    title = `${item.count === 1 ? "1 document" : `${item.count} documents`} added${item.channel ? ` · ${ch}` : ""}`;
    extra = activityDocLinksHtml(item.documents, item.count);
  } else if (item.kind === "checks") {
    const outcome = item.newDocs > 0
      ? `${item.newDocs} new across all accounts`
      : "nothing new";
    title = `${ch} checked ${item.count}× · ${outcome}`;
    if (item.failed > 0) meta.push(`${item.failed} ${item.failed === 1 ? "check" : "checks"} failed${item.lastError ? `: ${item.lastError}` : ""}`);
    meta.push("Shared feed for all accounts");
  } else {
    const partialPrefix = item.budgetPaused ? "paused at session limit, " : "partly failed, ";
    title = item.docs === 0 && item.unplaced > 0 && (item.tone === "ok" || item.status === "partial")
      ? `${ch} · ${item.status === "partial" ? partialPrefix : ""}no new documents here`
      : activityEventTitle(item.status, ch, item.docs, { budgetPaused: Boolean(item.budgetPaused) });
    if (item.count > 1) title += ` · ${item.count}×`;
    if (item.reason) meta.push(item.reason);
    if (item.skippedSummary) meta.push(item.skippedSummary);
    const actor = String(item.actor || "");
    if (actor && !actor.startsWith("collector:") && actor.toLowerCase() !== activityViewer()) meta.push(`by ${actor}`);
    extra = activityDocLinksHtml(item.documents, item.docs);
    const diag = renderDiagnosticsDetailsHtml(item.diagnostics, item.timings_s, item.diagMeta, "diag-details");
    if (diag) extra += diag;
  }
  return `<li class="activity-item tone-${esc(item.tone)}" data-kind="${esc(item.kind)}">
    <span class="activity-icon" aria-hidden="true">${ACTIVITY_ICONS[item.tone] || "·"}</span>
    ${activityTimeHtml(item)}
    <div class="activity-body">
      <div class="activity-title">${esc(title)}</div>
      ${meta.length ? `<div class="activity-meta"${item.reasonFull && item.reasonFull !== item.reason ? ` title="${esc(item.reasonFull)}"` : ""}>${meta.map(esc).join(" · ")}</div>` : ""}
      ${extra}
    </div>
  </li>`;
}

export async function renderAccountActivitySubpane(container, acctId, seq = state.renderSeq) {
  container.innerHTML = `<div class="loading">Loading activity…</div>`;
  let evData, feedData, docData;
  try {
    [evData, feedData, docData] = await Promise.all([
      api(`/api/events?${ledgerParam()}&account_id=${encodeURIComponent(acctId)}&limit=200`),
      api(`/api/feeds?${ledgerParam()}`),
      api(`/api/documents?${ledgerParam()}&account_id=${encodeURIComponent(acctId)}&sort=arrived&include_archives=1&limit=200`),
    ]);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    container.innerHTML = `<div class="form-error">Could not load activity: ${esc(err.message || err.status)} <button type="button" class="btn btn-xs u-ml-8" id="activity-load-retry-btn">Retry</button></div>`;
    container.querySelector("#activity-load-retry-btn")?.addEventListener("click", () => renderAccountActivitySubpane(container, acctId, seq));
    return;
  }
  if (seq !== state.renderSeq) return;
  const acct = state.accounts.find((a) => a.account_id === acctId) || null;
  let maxDays = 14;

  const draw = () => {
    const model = buildAccountActivity({
      events: evData.events || [],
      runs: feedData.runs || [],
      arrivals: docData.documents || [],
      account: acct,
      manualChannels: state.me?.manual_channels || [],
      maxDays,
    });
    const att = model.attention;
    const syncBtn = document.querySelector(".account-header-card .fetch-btn");
    const attentionHtml = att
      ? `<div class="activity-attention" role="status">
          <div class="activity-attention-text">
            <b>${esc(att.title)}</b> · <time datetime="${esc(att.ts)}" title="${esc(fmtShortTime(att.ts))}">${esc(fmtRelativeTime(att.ts).label)}</time>
            ${att.reason ? `<div class="activity-meta">${esc(att.reason)}</div>` : ""}
            ${att.failures > 1 ? `<div class="activity-meta">${esc(att.failures)} failed attempts since the last successful sync</div>` : ""}
          </div>
          ${syncBtn ? `<button type="button" class="btn btn-xs" id="activity-retry-btn">${esc(syncBtn.textContent.trim() || "Sync now")}</button>` : ""}
        </div>`
      : "";
    const daysHtml = model.days.map((d) => `<li class="activity-day">
        <h4 class="activity-day-label">${esc(d.label)}</h4>
        <ul class="activity-items">${d.items.map((it) => activityItemHtml(it, acct)).join("")}</ul>
      </li>`).join("");
    container.innerHTML = `${attentionHtml}
      ${model.days.length
        ? `<ol class="activity-days" aria-label="Account activity, newest first">${daysHtml}</ol>`
        : acct?.status === "closed"
          ? `<p class="acct-meta">Closed account · no syncs or documents on record.</p>`
          : `<p class="acct-meta">No syncs or documents yet.${syncBtn ? ` <button type="button" class="btn btn-xs u-ml-8" id="activity-first-sync-btn">${esc(syncBtn.textContent.trim() || "Sync now")}</button>` : ""}</p>`}
      ${model.hiddenDays > 0 ? `<button type="button" class="btn btn-xs" id="activity-older-btn">Show older activity</button>` : ""}`;

    container.querySelectorAll("[data-ev-doc]").forEach((a) => {
      a.addEventListener("click", (ev) => {
        if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
        ev.preventDefault();
        openDocument(a.dataset.evDoc, true);
      });
    });
    container.querySelectorAll("[data-activity-docs]").forEach((btn) => {
      btn.addEventListener("click", () => document.getElementById("subtab-documents")?.click());
    });
    container.querySelector("#activity-first-sync-btn")?.addEventListener("click", () => {
      document.querySelector(".account-header-card .fetch-btn")?.click();
    });
    container.querySelector("#activity-retry-btn")?.addEventListener("click", () => {
      document.querySelector(".account-header-card .fetch-btn")?.click();
    });
    container.querySelector("#activity-older-btn")?.addEventListener("click", () => {
      maxDays += 14;
      draw();
    });
  };
  draw();
}

let _allDocsLoadSeq = 0;

export async function renderAllDocumentsView(append = false, seq = state.renderSeq) {
  if (seq !== state.renderSeq) return;
  if (append && state.docLoading) return;
  const loadSeq = ++_allDocsLoadSeq;
  const reqLedger = String(state.ledgerId || "");
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const isStaleAllDocs = () => seq !== state.renderSeq || String(state.ledgerId || "") !== reqLedger;
  state.docLoading = true;
  const pane = document.getElementById("main-pane");
  if (!append) {
    state.docOffset = 0;
    pane.innerHTML = `<div class="loading">Loading documents…</div>`;
  } else {
    const btn = pane.querySelector("#load-more-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Loading…"; }
  }
  const listKey = `${window.location.pathname}${window.location.search}`;
  const restoreEntry = (!append && state.restoreListKey === listKey) ? state.listScrollCache.get(listKey) : null;
  if (restoreEntry) state.restoreListKey = null;
  const pageLimit = restoreEntry ? Math.min(200, Math.max(50, restoreEntry.loadedCount || 50)) : 50;
  let data;
  try {
    const famQ = state.familyFilter ? `&family=${encodeURIComponent(state.familyFilter)}` : "";
    const exclQ = (!state.familyFilter && !state.showSynciInAllDocs) ? "&exclude_family=synci_capture" : "";
    const scopeQ = state.scopeFilter && state.scopeFilter !== "all" ? `&scope=${encodeURIComponent(state.scopeFilter)}` : "";
    const ocrQ = state.failedOcrOnly ? "&failed_ocr=1" : "";
    data = await api(`/api/documents?${reqLedgerQ}${famQ}${exclQ}${scopeQ}${ocrQ}&limit=${pageLimit}&offset=${state.docOffset}`);
  } catch (err) {
    if (isStaleAllDocs()) return;
    if (append) {
      const btn = pane.querySelector("#load-more-btn");
      if (btn) { btn.disabled = false; btn.textContent = "Load more documents"; }
      showToast(`Load failed (${err.message || err.status})`, "err");
      return;
    }
    pane.innerHTML = `<div class="form-error">Could not load documents: ${esc(err.message || err.status)} <button type="button" class="btn btn-xs u-ml-8" id="all-docs-retry-btn">Retry</button></div>`;
    pane.querySelector("#all-docs-retry-btn")?.addEventListener("click", () => renderAllDocumentsView(false, ++state.renderSeq));
    return;
  } finally {
    if (loadSeq === _allDocsLoadSeq) state.docLoading = false;
  }
  if (isStaleAllDocs()) return;
  const docs = data.documents || [];
  state.docHasMore = Boolean(data.has_more);
  state.docOffset += docs.length;

  if (!append) {
    setPageTitle("Documents");
    const pendingOcr = state.me?.stats?.pending_extractions ?? 0;
    const failedOcr = state.me?.stats?.failed_extractions ?? 0;
    const ocrSummary = failedOcr > 0
      ? `${pendingOcr} pending · ${failedOcr} failed`
      : `${pendingOcr} pending`;
    const scopeNote = state.scopeFilter !== "all" ? ` · Filtered: ${fmtScope(state.scopeFilter)}` : "";
    const headerHtml = `<div class="section-header">
      <div>
        <h2>All Primary Documents</h2>
        <div class="acct-meta">${esc(state.me?.stats?.documents ?? 0)} documents across ${esc(getRealAccounts().length)} accounts · OCR queue: ${esc(ocrSummary)}${esc(scopeNote)}</div>
      </div>
      <div class="toolbar-row">
        <button type="button" class="btn btn-xs${state.showSynciInAllDocs ? " btn-primary" : ""}" id="all-toggle-synci-btn">${state.showSynciInAllDocs ? "Hide Synci captures" : "Show Synci captures"}</button>
        ${failedOcr > 0 ? `<button type="button" class="btn btn-xs${state.failedOcrOnly ? " btn-primary" : ""}" id="all-failed-ocr-filter">Failed OCR (${esc(failedOcr)})</button>` : ""}
        ${failedOcr > 0 && canEditLedger() ? `<button type="button" class="btn btn-xs" id="all-retry-ocr-btn">Retry Failed OCR</button>` : ""}
        ${(state.me?.automated_feeds || []).length && canEditLedger() ? `<button type="button" class="btn btn-xs" id="all-sync-btn">Sync Feeds Now</button>` : ""}
      </div>
    </div>`;
    const isNewWorkspace = getRealAccounts().length === 0 && docs.length === 0 && !state.failedOcrOnly;
    const canManageSynci = Boolean(state.me?.synci_self_service_enabled && state.me?.ledger_role === "owner");
    const editableWorkspace = canEditLedger();
    const tableHtml = docs.length
      ? `<div class="table-scroll"><table class="filings-table">
          <thead><tr><th>Type</th><th>Account</th><th class="col-period">Period</th><th>Document</th></tr></thead>
          <tbody id="filings-tbody">${renderFilingsTableRows(docs, { showAccount: true })}</tbody>
        </table></div>`
      : (isNewWorkspace
          ? `<div class="onboarding-card">
              <h3>Welcome to your workspace</h3>
              <div class="acct-meta">${editableWorkspace
                ? "Connect your Synci Open Banking token to import your banks automatically, add an account for portal fetches, or upload your first statement."
                : "This workspace does not have any accounts or documents yet. You currently have read-only viewer access."}</div>
              ${editableWorkspace
                ? `<div class="onboarding-actions">
                ${canManageSynci ? `<button type="button" class="btn btn-primary" id="onboard-synci-btn">Connect Synci Open Banking</button>` : ""}
                <button type="button" class="btn${canManageSynci ? "" : " btn-primary"}" id="onboard-new-acct-btn">+ New Account</button>
                <button type="button" class="btn" id="onboard-upload-btn">Upload Statement</button>
              </div>`
                : ""}
            </div>`
          : `<div class="loading">No documents match the current filter.</div>`);
    const moreHtml = state.docHasMore
      ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`
      : "";
    pane.innerHTML = `${headerHtml}${tableHtml}${moreHtml}`;
    pane.querySelector("#all-toggle-synci-btn")?.addEventListener("click", () => {
      state.showSynciInAllDocs = !state.showSynciInAllDocs;
      renderAllDocumentsView(false, ++state.renderSeq);
    });
    pane.querySelector("#all-sync-btn")?.addEventListener("click", (ev) => hooks.triggerFeedSync(null, ev.currentTarget));
    pane.querySelector("#onboard-synci-btn")?.addEventListener("click", () => hooks.openSynciModal?.());
    pane.querySelector("#onboard-new-acct-btn")?.addEventListener("click", () => hooks.openNewAccountModal?.());
    pane.querySelector("#onboard-upload-btn")?.addEventListener("click", () => document.getElementById("upload-btn")?.click());
    pane.querySelector("#all-failed-ocr-filter")?.addEventListener("click", () => {
      state.failedOcrOnly = !state.failedOcrOnly;
      renderAllDocumentsView(false, ++state.renderSeq);
    });
    pane.querySelector("#all-retry-ocr-btn")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const res = await api("/api/ocr/requeue", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ledger_id: state.ledgerId }),
        });
        showToast(`Requeued ${res?.requeued ?? 0} failed OCR job(s)`);
        await hooks.refreshDataInPlace();
      } catch (err) {
        showToast(`OCR retry failed: ${err.message || err.status}`, "err");
      } finally {
        btn.disabled = false;
      }
    });
  } else {
    const tbody = pane.querySelector("#filings-tbody");
    if (tbody) tbody.insertAdjacentHTML("beforeend", renderFilingsTableRows(docs, { showAccount: true }));
    pane.querySelector(".load-more-row")?.remove();
    if (state.docHasMore) {
      pane.insertAdjacentHTML("beforeend", `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`);
    }
  }

  pane.querySelectorAll("#filings-tbody tr").forEach((tr) => {
    if (tr.dataset.bound) return;
    tr.dataset.bound = "1";
    tr.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      if (ev.target.closest("a")) ev.preventDefault();
      openDocument(tr.dataset.doc, true);
    });
  });
  pane.querySelector("#load-more-btn")?.addEventListener("click", () => renderAllDocumentsView(true, seq));
  if (restoreEntry) {
    const host = scrollHost();
    if (host) host.scrollTop = restoreEntry.scrollTop || 0;
  }
}

export async function refreshAccountsAndRail() {
  const accountsSeq = nextSliceSeq("accounts");
  const coverageSeq = nextSliceSeq("coverage");
  const reqLedger = state.ledgerId;
  const reqBootSeq = state.bootSeq;
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const isSameContext = () => state.ledgerId === reqLedger && state.bootSeq === reqBootSeq;
  let denialPromise = null;
  const handleDenial = (err) => {
    if (
      !denialPromise &&
      isMembershipDenialError(err) &&
      isSameContext() &&
      typeof hooks.handleWorkspaceAccessDenied === "function"
    ) {
      denialPromise = Promise.resolve(hooks.handleWorkspaceAccessDenied(reqLedger, err));
    }
    return denialPromise;
  };
  const acctsReq = api(`/api/accounts?${reqLedgerQ}`).catch(async (err) => {
    const dp = handleDenial(err);
    if (dp) await dp;
    throw err;
  });
  const covReq = api(`/api/coverage?${reqLedgerQ}`).then(
    (data) => ({ ok: true, data, denied: false }),
    async (err) => {
      const dp = handleDenial(err);
      if (dp) {
        await dp;
        return { ok: false, data: null, denied: true };
      }
      return { ok: false, data: null, denied: isMembershipDenialError(err) };
    },
  );
  const [acctsRes, covRes] = await Promise.allSettled([acctsReq, covReq]);
  if (denialPromise) {
    await denialPromise;
    return;
  }
  if (acctsRes.status === "rejected") {
    if (isMembershipDenialError(acctsRes.reason)) return;
    throw acctsRes.reason;
  }
  const accts = acctsRes.value;
  const covResult = covRes.status === "fulfilled" ? covRes.value : { ok: false, data: null, denied: false };
  if (covResult.denied || !isSameContext()) return;
  const accountsCurrent = canCommitSlice("accounts", accountsSeq);
  const coverageCurrent = canCommitSlice("coverage", coverageSeq);
  if (!accountsCurrent && !coverageCurrent) return;
  if (accountsCurrent) {
    markSliceCommitted("accounts", accountsSeq);
    state.accounts = applyHouseholdEligibilityToAccounts(accts.accounts || [], reqLedger, accountsSeq);
  }
  if (coverageCurrent) {
    if (covResult.ok && covResult.data) {
      markSliceCommitted("coverage", coverageSeq);
      state.coverage = covResult.data;
      state.coverageMap = new Map((covResult.data.rows || []).map((r) => [r.account_id, r]));
      state.coverageStatus = "loaded";
    } else if (!covResult.ok) {
      state.coverageStatus = "error";
    }
  }
  populateUploadModalAccounts();
  renderRail();
  refreshAccountHeaderInPlace();
}


export async function renderCurrentWorkspace({ reuseCoverage = false, prefetched = null } = {}) {
  const seq = ++state.renderSeq;
  if (state.tab === "coverage") {
    await loadCoverage(seq, { reuseCoverage });
    return;
  }
  if (state.tab === "activity") {
    await loadActivity(seq);
    return;
  }
  if (state.triageMode) {
    await renderTriageView(false, seq);
    return;
  }
  if (!state.selectedAccountId) {
    await renderAllDocumentsView(false, seq);
    return;
  }
  const pane = document.getElementById("main-pane");
  const shellHtml = renderAccountShellHtml(state.selectedAccountId);
  if (!shellHtml) {
    pane.innerHTML = `<div class="loading">Account not found in this ledger.</div>`;
    return;
  }
  pane.innerHTML = shellHtml;
  bindAccountHeaderEvents(pane);
  const subpane = document.getElementById("account-subpane");
  try {
    if (state.accountSubtab === "trash") {
      await renderAccountTrashSubpane(subpane, state.selectedAccountId, seq);
      return;
    }
    refreshAccountTrashCount(state.selectedAccountId, seq);
    if (state.accountSubtab === "activity") {
      await renderAccountActivitySubpane(subpane, state.selectedAccountId, seq);
      return;
    }
    const periodParam = periodFilterQuery(state.periodFilter);
    const overviewUrl = `/api/accounts/${encodeURIComponent(state.selectedAccountId)}/data?${ledgerParam()}&include_preview=0${periodParam}`;
    const overviewPromise = (prefetched && prefetched.overviewUrl === overviewUrl && prefetched.overviewPromise)
      ? prefetched.overviewPromise
      : api(overviewUrl);

    let prefetchedDocs = null;
    if (!state.legFilter) {
      const listKey = `${window.location.pathname}${window.location.search}`;
      const restoreEntry = state.restoreListKey === listKey ? state.listScrollCache.get(listKey) : null;
      const pageLimit = restoreEntry ? Math.min(200, Math.max(50, restoreEntry.loadedCount || 50)) : 50;
      const normCh = normalizeSourceFilter(state.channelFilter);
      const acctQ = `&account_id=${encodeURIComponent(state.selectedAccountId)}`;
      const famQ = state.familyFilter ? `&family=${encodeURIComponent(state.familyFilter)}` : "";
      const chQ = normCh ? `&channel=${encodeURIComponent(normCh)}` : "";
      const perQ = periodFilterQuery(state.periodFilter);
      const docsUrl = `/api/documents?${ledgerParam()}${acctQ}${famQ}&exclude_family=synci_capture${chQ}${perQ}&limit=${pageLimit}&offset=0`;
      const docsPromise = (prefetched && prefetched.docsUrl === docsUrl && prefetched.docsPromise)
        ? prefetched.docsPromise
        : api(docsUrl);
      // Avoid unhandled rejection if overviewPromise fails before docsPromise is awaited.
      docsPromise.catch(() => {});
      prefetchedDocs = { url: docsUrl, promise: docsPromise };
    }

    const overview = await overviewPromise;
    if (seq !== state.renderSeq) return;
    await renderAccountDocumentsSubpane(subpane, overview, false, seq, prefetchedDocs);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    if (subpane) subpane.innerHTML = `<div class="loading">Failed to load account (${esc(err.message || err.status)}).</div>`;
    showToast(`Load failed (${err.message || err.status})`);
  }
}

export function isFeedUnhealthyRow(row) {
  return Boolean(row && row.status !== "closed" && ["stale", "error", "quiet"].includes(row.feed_health?.status));
}

export function attentionRank(row) {
  const st = row.coverage_status || row.close_status || "";
  if (st === "missing" || st === "due") return 0;
  if (isFeedUnhealthyRow(row)) return 1;
  return 2;
}

export function partitionCoverageRows(rows) {
  const allRows = (rows || []).filter((r) => !isUnmappedAccount(r));
  const allActive = allRows.filter((r) => r.status !== "closed").sort((a, b) => attentionRank(a) - attentionRank(b));
  const closedRows = allRows.filter((r) => r.status === "closed");
  const attentionRows = allRows.filter((r) => attentionRank(r) <= 1).sort((a, b) => attentionRank(a) - attentionRank(b));
  const activeCurrent = allActive.filter((r) => (r.coverage_status || r.close_status) === "current" && !isFeedUnhealthyRow(r)).length;
  const activeMissing = attentionRows.filter((r) => (r.coverage_status || r.close_status) === "missing").length;
  const activeDue = attentionRows.filter((r) => (r.coverage_status || r.close_status) === "due").length;
  const activeFeedUnhealthy = allActive.filter(isFeedUnhealthyRow).length;
  return {
    allRows,
    allActive,
    closedRows,
    attentionRows,
    attentionCount: attentionRows.length,
    activeCurrent,
    activeMissing,
    activeDue,
    activeFeedUnhealthy,
  };
}

function renderFeedDotHtml(row) {
  const fh = row?.feed_health;
  if (!fh || !fh.status) return "";
  const cls = fh.status === "ok" ? "ok" : fh.status === "error" ? "err" : "warn";
  const label = fh.status === "ok" ? "Feed healthy" : `Feed ${fh.status}${fh.detail ? `: ${fh.detail}` : ""}`;
  return `<span class="status-dot feed-dot ${cls}" role="img" aria-label="${esc(label)}" title="${esc(label)}"></span>`;
}

export function renderCoverageRows(rows) {
  return rows
    .map((r) => {
      const st = r.coverage_status || r.close_status || "current";
      const cad = r.cadence || r.close_cadence || "monthly";
      const lag = r.lag_months ? ` (+${r.lag_months}m)` : "";
      const dueNote = r.next_due_on && st !== "closed" && st !== "on_demand"
        ? `<div class="acct-meta">${(st === "due" || st === "missing") ? "Due" : "Next"} ${esc(r.next_due_on)}${r.due_reason === "not_posted" ? ` · checked ${esc(r.due_checked_on)}` : ""}</div>`
        : "";
      const through = r.evidence_through || "—";
      const docCount = Number(r.document_count ?? 0);
      const statusPill = primaryAccountStatus(r, docCount);
      const feedUnhealthy = isFeedUnhealthyRow(r);
      const fh = feedUnhealthy ? r.feed_health.status : "";
      const extraFeedBadge = feedUnhealthy && !statusPill.label.startsWith("Feed ")
        ? ` <span class="badge ${fh === "error" ? "err" : "warn"}">Feed ${esc(fh)}</span>`
        : "";
      return `<tr class="cov-row cov-status-${esc(st)}${fh ? ` cov-feed-${esc(fh)}` : ""}">
      <td class="cov-col-inst">${esc(r.institution)}</td>
      <td class="cov-col-acct">
        <a href="${esc(buildAccountUrl(r.account_id))}" class="acct-link" data-open-acct="${esc(r.account_id)}">${esc(r.display_name || shortAccountSlug(r.account_id))}</a>
        <div class="acct-meta" title="${esc(r.account_id)}">${esc(shortAccountSlug(r.account_id))} · ${esc(docCount)} ${docCount === 1 ? "doc" : "docs"}</div>
      </td>
      <td class="cov-col-scope"><span class="badge">${esc(fmtScope(r.owner_scope))}</span></td>
      <td class="cov-col-channel">
        <div>${renderFeedDotHtml(r)}${esc(fmtChannel(r.channel, r))}</div>
        ${r.secondary_channel ? `<div class="acct-meta">+ ${esc(fmtChannel(r.secondary_channel, r))}</div>` : ""}
      </td>
      <td class="cov-col-status">
        <div><span class="badge ${esc(statusPill.cls)}">${esc(statusPill.label)}</span>${extraFeedBadge} ${renderBackfillBadgeHtml(r, st === "current" && !feedUnhealthy)} ${canEditLedger()
          ? `<button type="button" class="cadence-chip" data-edit-schedule="${esc(r.account_id)}" title="Edit statement schedule">${esc(cad)}${esc(lag)}</button>`
          : `<span class="cadence-chip" aria-label="Statement schedule">${esc(cad)}${esc(lag)}</span>`}</div>
        ${dueNote}
      </td>
      <td class="mono cov-col-through">${esc(through)}</td>
      <td class="cov-col-action"><div class="action-btn-group">${renderActionControlHtml(r, { compact: true })}</div></td>
    </tr>`;
    })
    .join("");
}

export async function loadCoverage(seq = ++state.renderSeq, { reuseCoverage = false } = {}) {
  const reqLedger = state.ledgerId;
  const startBootSeq = state.bootSeq;
  const reusingCoverage = Boolean(reuseCoverage && state.coverage);
  const covSeq = reusingCoverage ? (state.coverageCommittedSeq || 0) : nextSliceSeq("coverage");
  const feedsSeq = nextSliceSeq("feeds");
  const observedSeq = nextSliceSeq("observed");
  const pane = document.getElementById("main-pane");
  pane.innerHTML = `<div class="loading">Loading coverage &amp; feeds matrix…</div>`;
  const isSameContext = () => state.bootSeq === startBootSeq && state.ledgerId === reqLedger;
  let denialPromise = null;
  const handleDenial = (err) => {
    if (
      !denialPromise &&
      isMembershipDenialError(err) &&
      isSameContext() &&
      typeof hooks.handleWorkspaceAccessDenied === "function"
    ) {
      denialPromise = Promise.resolve(hooks.handleWorkspaceAccessDenied(reqLedger, err));
    }
    return denialPromise;
  };
  const covPromise = (
    reusingCoverage
      ? Promise.resolve(state.coverage)
      : api(`/api/coverage?${ledgerParam(reqLedger)}`)
  ).catch(async (err) => {
    const dp = handleDenial(err);
    if (dp) await dp;
    throw err;
  });
  const feedsPromise = api(`/api/feeds?${ledgerParam(reqLedger)}`).catch(async (err) => {
    const dp = handleDenial(err);
    if (dp) await dp;
    throw err;
  });
  const observedPromise = api(`/api/observed?${ledgerParam(reqLedger)}`).catch(async (err) => {
    const dp = handleDenial(err);
    if (dp) {
      await dp;
      throw err;
    }
    if (isMembershipDenialError(err)) throw err;
    return { providers: [] };
  });
  const results = await Promise.allSettled([covPromise, feedsPromise, observedPromise]);
  if (denialPromise) {
    await denialPromise;
    return;
  }
  const denied = results.find((r) => r.status === "rejected" && isMembershipDenialError(r.reason));
  if (denied) return;
  const firstErr = results.find((r) => r.status === "rejected")?.reason;
  if (firstErr) {
    if (!isSameContext()) return;
    const covStillLatest = !reusingCoverage && canCommitSlice("coverage", covSeq);
    const feedsStillLatest = canCommitSlice("feeds", feedsSeq);
    if (covStillLatest) {
      state.coverageStatus = "error";
      renderRail();
      refreshAccountHeaderInPlace();
    }
    if (seq !== state.renderSeq || state.tab !== "coverage") return;
    if (!feedsStillLatest) return;
    pane.innerHTML = `<div class="loading">Unable to load coverage: ${esc(firstErr.message)}</div>`;
    return;
  }
  const [cov, feeds, observed] = results.map((r) => r.value);
  if (!isSameContext()) return;
  const covCurrent = !reusingCoverage && canCommitSlice("coverage", covSeq);
  const feedsCurrent = canCommitSlice("feeds", feedsSeq);
  const observedCurrent = canCommitSlice("observed", observedSeq);
  if (covCurrent) {
    markSliceCommitted("coverage", covSeq);
    state.coverage = cov;
    state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
    state.coverageStatus = "loaded";
    renderRail();
    refreshAccountHeaderInPlace();
    if (typeof hooks.renderFetchJobTray === "function") hooks.renderFetchJobTray();
  }
  if (feedsCurrent) {
    markSliceCommitted("feeds", feedsSeq);
    state.feeds = feeds;
  }
  if (observedCurrent) {
    markSliceCommitted("observed", observedSeq);
    state.observed = observed;
  }
  if (seq !== state.renderSeq || state.tab !== "coverage") return;
  if (!covCurrent && !feedsCurrent && !observedCurrent && !(reusingCoverage && state.coverage)) return;
  renderCoverage(
    covCurrent ? cov : (state.coverage || cov),
    feedsCurrent ? feeds : (state.feeds || feeds),
    observedCurrent ? observed : (state.observed || observed),
  );
}

export function renderSyncQueueControlsHtml(dueQueueItems = [], queueState = getSyncQueueState()) {
  if (queueState?.active) {
    return `<span class="sync-queue-pill" role="status" aria-live="polite">
      <span class="job-spinner" aria-hidden="true"></span>
      <span class="sync-queue-text">${esc(formatSyncQueueStatus(queueState))}</span>
      <button type="button" class="btn btn-ghost btn-xs" id="stop-sync-queue-btn">Stop Queue</button>
    </span>`;
  }
  if (state.me?.laptop_available && Array.isArray(dueQueueItems) && dueQueueItems.length > 0) {
    return `<button type="button" class="btn btn-primary btn-xs" id="sync-all-due-btn" title="Sync all due portal providers sequentially in Laptop Chrome">Sync All Due (${esc(dueQueueItems.length)})</button>`;
  }
  return "";
}

function bindSyncQueueControlEvents(root) {
  if (!root) return;
  root.querySelector("#sync-all-due-btn")?.addEventListener("click", () => {
    startDueSyncQueue(state.coverage?.rows || [], state.me);
  });
  root.querySelector("#stop-sync-queue-btn")?.addEventListener("click", () => {
    stopSyncQueue("user");
  });
}

export function refreshSyncQueueControls() {
  if (typeof document === "undefined") return;
  const host = document.getElementById("sync-queue-controls");
  if (!host) return;
  const allRows = (state.coverage?.rows || []).filter((r) => !isUnmappedAccount(r));
  const dueQueueItems = planDueSyncQueue(allRows, state.me);
  host.innerHTML = renderSyncQueueControlsHtml(dueQueueItems, getSyncQueueState());
  bindSyncQueueControlEvents(host);
}

hooks.renderSyncQueueControls = refreshSyncQueueControls;

export function renderObservedProviderPanelHtml(observed) {
  const providers = Array.isArray(observed?.providers) ? observed.providers : [];
  if (!providers.length) return "";
  const rowsHtml = providers
    .map((p) => {
      const unmapped = Array.isArray(p.unmapped_accounts) ? p.unmapped_accounts : [];
      const untracked = Array.isArray(p.untracked_doc_types) ? p.untracked_doc_types : [];
      const missingCount = Number(p.listed_not_on_file_count || 0);
      const missingItems = Array.isArray(p.listed_not_on_file) ? p.listed_not_on_file : [];
      const pending = Array.isArray(p.pending_confirmations) ? p.pending_confirmations : [];
      const stale = Boolean(p.stale_map);
      const staleReasons = Array.isArray(p.stale_map_reasons) ? p.stale_map_reasons : [];

      const unmappedCell = unmapped.length
        ? unmapped
            .slice(0, 5)
            .map((a) => `${a.ref}${a.kind ? ` (${a.kind})` : ""}${a.currency ? ` ${a.currency}` : ""}`)
            .join(", ") + (unmapped.length > 5 ? ` +${unmapped.length - 5} more` : "")
        : "None";

      const untrackedCell = untracked.length
        ? untracked
            .slice(0, 5)
            .map((u) => `${u.artifact_id} (${u.item_count})`)
            .join(", ") + (untracked.length > 5 ? ` +${untracked.length - 5} more` : "")
        : "None";

      const missingCell = missingCount > 0
        ? `${missingCount}: ` +
          missingItems
            .slice(0, 4)
            .map((m) => `${m.artifact_id} ${m.period}${m.account_ref ? ` [${m.account_ref}]` : ""}`)
            .join(", ") +
          (missingItems.length > 4 ? " …" : "")
        : "None";

      const pendingCell = pending.length
        ? pending
            .slice(0, 3)
            .map((c) => `${c.artifact || "portal"}: ${c.outcome || "pending"}${c.reason ? ` (${c.reason})` : ""}`)
            .join(", ")
        : "None";

      const statusBadge = stale
        ? `<span class="badge warn" title="${esc(staleReasons.join(", "))}">Stale map</span>`
        : `<span class="badge ok">In sync</span>`;

      const obsMeta = p.observed_at ? String(p.observed_at).slice(0, 16).replace("T", " ") : "";
      return `<tr data-observed-provider="${esc(p.provider)}">
        <td><strong>${esc(p.display_name || p.provider)}</strong>${obsMeta ? `<div class="acct-meta">${esc(obsMeta)}</div>` : ""}</td>
        <td>${statusBadge}</td>
        <td>${esc(unmappedCell)}</td>
        <td>${esc(untrackedCell)}</td>
        <td>${esc(missingCell)}</td>
        <td>${esc(pendingCell)}</td>
      </tr>`;
    })
    .join("");

  return `<section class="observed-provider-panel" id="observed-provider-panel" aria-label="Observed Portal Inventory">
    <h3 class="section-heading">Observed Portal Inventory (Read-Only)</h3>
    <div class="table-scroll"><table class="coverage-table">
      <thead>
        <tr>
          <th>Provider</th><th>Map Status</th><th>Unmapped Accounts</th>
          <th>Untracked Doc Types</th><th>Listed Not On File</th><th>Pending Confirmations</th>
        </tr>
      </thead>
      <tbody>${rowsHtml}</tbody>
    </table></div>
  </section>`;
}

export function renderCoverage(cov, feeds, observed = state.observed) {
  const pane = document.getElementById("main-pane");
  if (!cov || !feeds) return;

  const {
    allRows,
    allActive,
    closedRows,
    attentionRows,
    attentionCount,
    activeCurrent,
    activeMissing,
    activeDue,
    activeFeedUnhealthy,
  } = partitionCoverageRows(cov.rows);
  const dueQueueItems = planDueSyncQueue(allRows, state.me);
  const attentionBreakdown = formatAttentionBreakdown(activeMissing, activeDue, activeFeedUnhealthy);
  setPageTitle("Sync & Coverage");
  let activeRows = allActive;

  const portalCount = allActive.filter(isPortalRow).length;
  const autoCount = allActive.filter(isAutoRow).length;
  if (state.covFilter === "attention") {
    activeRows = attentionRows;
  } else if (state.covFilter === "vnc") {
    activeRows = activeRows.filter(isPortalRow);
  } else if (state.covFilter === "auto") {
    activeRows = activeRows.filter(isAutoRow);
  }
  const covPill = (key, label) =>
    `<button type="button" class="filter-pill${state.covFilter === key ? " active" : ""}" data-cov-filter="${key}" aria-pressed="${state.covFilter === key}">${label}</button>`;

  const autoFeeds = state.me?.automated_feeds || [];
  const activeRunners = Object.entries(state.me?.runners || {})
    .filter(([, info]) => info && info.available && info.label);
  const runnerSubtitleHtml = activeRunners.length
    ? `Active runners: ${activeRunners
        .map(([, info]) => {
          const labelHtml = esc(info.label);
          if (info.version_drift && info.tool_version && info.expected_version) {
            const verText = `${info.tool_version} \u2192 ${info.expected_version}`;
            return `<span class="runner-item">${labelHtml} <span class="badge warn runner-drift-badge" title="Outdated statement-fetch on this runner \u2014 upgrade it to the server's version">${esc(verText)}</span></span>`;
          }
          return labelHtml;
        })
        .join(", ")}`
    : esc(`Hosted VNC providers: ${(state.me?.fetch_providers || []).map((p) => PROVIDER_LABELS[p] || p).join(", ") || "none"}`);
  const pendingOcr = state.me?.stats?.pending_extractions ?? 0;
  const failedOcr = state.me?.stats?.failed_extractions ?? 0;
  const ocrCls = failedOcr > 0 ? "err" : pendingOcr > 0 ? "warn" : "ok";
  const ocrSub = failedOcr > 0
    ? `${failedOcr} failed extraction(s)`
    : pendingOcr > 0
      ? "Document extractor processing"
      : "All indexed";

  const triageCount = getTriageCount();
  const triageCalloutHtml = triageCount > 0
    ? `<div class="triage-callout" id="cov-triage-callout">
        <div class="triage-callout-text">
          <span class="badge warn">${esc(triageCount)}</span>
          <span><b>${esc(triageCount)} captured document(s) need account mapping</b></span>
        </div>
        <button type="button" class="btn btn-primary btn-xs" id="cov-open-triage-btn">Open Needs Triage</button>
      </div>`
    : "";

  pane.innerHTML = `
    ${triageCalloutHtml}
    <div class="section-header">
      <div>
        <h2>Sync &amp; Coverage (${esc(cov.as_of)})</h2>
        <div class="acct-meta runner-status-line">${runnerSubtitleHtml}</div>
      </div>
      <div class="toolbar-row">
        <div class="filter-pills" role="group" aria-label="Sync and coverage view">
          <button type="button" class="filter-pill active" data-sync-subview="coverage">Coverage</button>
          <button type="button" class="filter-pill" data-sync-subview="activity">Activity &amp; Logs</button>
        </div>
        <span id="sync-queue-controls" class="sync-queue-controls">${canEditLedger() ? renderSyncQueueControlsHtml(dueQueueItems, getSyncQueueState()) : ""}</span>
        ${state.me?.synci_self_service_enabled && state.me?.ledger_role === "owner" ? `<button type="button" class="btn btn-xs${(state.me?.synci_connections_count || 0) === 0 ? " btn-primary" : ""}" id="cov-synci-btn">${(state.me?.synci_connections_count || 0) > 0 ? `Synci (${esc(state.me.synci_connections_count)})` : "Connect Synci"}</button>` : ""}
        ${autoFeeds.length && canEditLedger() ? `<button type="button" class="btn btn-xs" id="sync-feeds-btn" title="Rescan all local feed mirrors for new files">Sync All Feeds</button>` : ""}
      </div>
    </div>

    <div class="cov-mobile-summary">
      <span><b class="ok-text">${esc(activeCurrent)}</b> up to date · ${esc(attentionBreakdown)}</span>
      ${(feeds.sources || []).length ? `<span class="acct-meta">${activeFeedUnhealthy > 0 ? `${activeFeedUnhealthy} feed issue(s)` : "Feeds OK"}</span>` : ""}
    </div>

    ${(feeds.sources || []).length ? `<details class="cov-feeds-collapse"${activeFeedUnhealthy > 0 ? " open" : ""}>
      <summary class="cov-feeds-summary">Automated feeds (${esc((feeds.sources || []).length)}) — ${activeFeedUnhealthy > 0 ? `${activeFeedUnhealthy} issue(s)` : "all healthy"}</summary>
      ${renderFeedHealthStrip(feeds.sources || [])}
    </details>` : ""}

    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Active Accounts</div><div class="kpi-value">${esc(allActive.length)}</div><div class="kpi-sub">${esc(closedRows.length)} closed archived</div></div>
      <div class="kpi-card"><div class="kpi-label">Up to date</div><div class="kpi-value ok">${esc(activeCurrent)}</div><div class="kpi-sub">of ${esc(allActive.length)} active</div></div>
      <div class="kpi-card"><div class="kpi-label">Needs Attention</div><div class="kpi-value ${attentionCount > 0 ? "err" : "ok"}">${esc(attentionCount)}</div><div class="kpi-sub">${esc(attentionBreakdown)}</div></div>
      <div class="kpi-card"><div class="kpi-label">OCR Extraction Queue</div><div class="kpi-value ${ocrCls}">${esc(pendingOcr)}</div><div class="kpi-sub">${esc(ocrSub)}</div></div>
    </div>

    <div class="section-header">
      <div class="filter-pills" role="group" aria-label="Coverage filter">
        ${covPill("all", `All Active (${esc(allActive.length)})`)}
        ${covPill("attention", `Needs Attention (${esc(attentionCount)})`)}
        ${covPill("vnc", `Portal Sync (${esc(portalCount)})`)}
        ${covPill("auto", `Automated Feeds (${esc(autoCount)})`)}
      </div>
      <div id="cov-fetch-status" class="fetch-status-note"></div>
    </div>

    <div class="table-scroll"><table class="coverage-table">
      <thead>
        <tr>
          <th>Institution</th><th>Account</th><th>Scope</th><th>Feed Channel</th>
          <th>Status</th><th>Covered Through</th><th>Action</th>
        </tr>
      </thead>
      <tbody>${activeRows.length ? renderCoverageRows(activeRows) : `<tr><td colspan="7" class="acct-meta">No accounts match this filter.</td></tr>`}</tbody>
    </table></div>

    ${closedRows.length ? `<details class="closed-section">
      <summary>Closed Historical Archive (${closedRows.length} accounts — retained for historical close verification)</summary>
      <div class="table-scroll"><table class="coverage-table">
        <thead>
          <tr>
            <th>Institution</th><th>Account</th><th>Scope</th><th>Feed Channel</th>
            <th>Status</th><th>Covered Through</th><th>Action</th>
          </tr>
        </thead>
        <tbody>${renderCoverageRows(closedRows)}</tbody>
      </table></div>
    </details>` : ""}

    ${renderObservedProviderPanelHtml(observed)}`;

  pane.querySelector("#cov-open-triage-btn")?.addEventListener("click", () => {
    openTriageWorkspace(true);
  });
  pane.querySelector("#cov-synci-btn")?.addEventListener("click", () => {
    hooks.openSynciModal?.();
  });

  pane.querySelectorAll("[data-sync-subview]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.syncSubview;
      state.tab = target === "activity" ? "activity" : "coverage";
      const multi = (state.ledgers || []).length > 1 && Boolean(state.ledgerId);
      const covQs = multi ? `?ledger_id=${encodeURIComponent(state.ledgerId)}` : "";
      history.pushState({ ledgerId: state.ledgerId }, "", state.tab === "activity" ? `/coverage${covQs}#activity` : `/coverage${covQs}`);
      syncTabs();
      renderCurrentWorkspace();
    });
  });

  pane.querySelectorAll("[data-cov-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.covFilter = btn.dataset.covFilter;
      renderCoverage(state.coverage, state.feeds);
    });
  });

  pane.querySelectorAll("[data-edit-schedule]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.dataset.editSchedule && hooks.openScheduleModal) {
        hooks.openScheduleModal(btn.dataset.editSchedule);
      }
    });
  });

  pane.querySelectorAll("[data-open-acct]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      state.selectedAccountId = a.dataset.openAcct;
      state.accountSubtab = "documents";
      state.familyFilter = "";
      state.channelFilter = "";
      state.legFilter = "";
      state.expandedSubaccountKind = "";
      state.subaccountGridYear = "";
      state.periodFilter = "";
      state.tab = "documents";
      pushAccountUrl();
      syncTabs();
      renderRail();
      renderCurrentWorkspace();
    });
  });

  pane.querySelector("#sync-feeds-btn")?.addEventListener("click", (ev) => hooks.triggerFeedSync(null, ev.currentTarget));
  bindSyncQueueControlEvents(pane);
  pane.querySelectorAll(".feed-refresh-btn").forEach((btn) => {
    btn.addEventListener("click", () => hooks.triggerFeedSync(btn.dataset.source, btn));
  });
  pane.querySelectorAll("[data-open-activity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = "activity";
      state.triageMode = false;
      state.activeDocId = null;
      const multi = (state.ledgers || []).length > 1 && Boolean(state.ledgerId);
      const covQs = multi ? `?ledger_id=${encodeURIComponent(state.ledgerId)}` : "";
      history.pushState({ ledgerId: state.ledgerId }, "", `/coverage${covQs}#activity`);
      syncTabs();
      loadActivity();
    });
  });
  const covStatusEl = document.getElementById("cov-fetch-status");
  pane.querySelectorAll(".fetch-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      startVncFetch(
        btn.dataset.provider,
        { mode: "standard" },
        btn,
        covStatusEl,
        btn.dataset.accountId || ""
      );
    });
  });
  bindSyncOverflowMenus(pane, covStatusEl);
  applySyncButtonStates();
}

export function renderActivityContent(events, feedData) {
  const pane = document.getElementById("main-pane");
  if (!pane) return;
  const runs = feedData?.runs || [];
  const pendingOcr = state.me?.stats?.pending_extractions ?? 0;
  const failedOcr = state.me?.stats?.failed_extractions ?? 0;

  pane.innerHTML = `
    <div class="section-header">
      <div>
        <h2>Feed Activity &amp; Sync Log</h2>
        <div class="acct-meta">OCR queue: ${esc(pendingOcr)} pending${failedOcr > 0 ? ` · ${esc(failedOcr)} failed` : ""} · ${esc(runs.length)} recent ingest runs</div>
      </div>
      <div class="toolbar-row">
        <div class="filter-pills" role="group" aria-label="Sync and coverage view">
          <button type="button" class="filter-pill" data-sync-subview="coverage">Coverage</button>
          <button type="button" class="filter-pill active" data-sync-subview="activity">Activity &amp; Logs</button>
        </div>
        ${(state.me?.automated_feeds || []).length && canEditLedger() ? `<button type="button" class="btn btn-primary btn-xs" id="act-sync-btn" title="Sync all automated feeds in this workspace">Sync All Feeds</button>` : ""}
        <button type="button" class="btn btn-xs" id="act-refresh-btn">Refresh</button>
      </div>
    </div>

    ${renderFeedHealthStrip(feedData?.sources || [])}

    <section id="change-log"></section>
    <h3 class="u-h3-mid">Ingest Runs &amp; Capture Events</h3>
    <div class="table-scroll"><table class="coverage-table">
      <thead>
        <tr><th>Time</th><th>Source / Account</th><th>Channel</th><th>Status</th><th>New Docs</th><th>Details</th></tr>
      </thead>
      <tbody>${renderActivityRowsHtml(mergeAndSortActivity(events, runs, 60), "No sync or capture events recorded yet.")}</tbody>
    </table></div>`;

  pane.querySelectorAll("[data-sync-subview]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.syncSubview;
      state.tab = target === "activity" ? "activity" : "coverage";
      const multi = (state.ledgers || []).length > 1 && Boolean(state.ledgerId);
      const covQs = multi ? `?ledger_id=${encodeURIComponent(state.ledgerId)}` : "";
      history.pushState({ ledgerId: state.ledgerId }, "", state.tab === "activity" ? `/coverage${covQs}#activity` : `/coverage${covQs}`);
      syncTabs();
      renderCurrentWorkspace();
    });
  });
  loadChanges(pane.querySelector("#change-log"));
  pane.querySelector("#act-refresh-btn")?.addEventListener("click", () => loadActivity());
  pane.querySelector("#act-sync-btn")?.addEventListener("click", (ev) => hooks.triggerFeedSync(null, ev.currentTarget));
  pane.querySelectorAll(".feed-refresh-btn").forEach((btn) => {
    btn.addEventListener("click", () => hooks.triggerFeedSync(btn.dataset.source, btn));
  });
  applySyncButtonStates();
}

export async function loadActivity(seq = ++state.renderSeq) {
  setPageTitle("Activity & Logs");
  const startBootSeq = state.bootSeq;
  const eventsSeq = nextSliceSeq("events");
  const feedsSeq = nextSliceSeq("feeds");
  const meSeq = nextSliceSeq("me");
  const reqLedger = state.ledgerId;
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const startLedgerEpoch = state.ledgerListEpoch || 0;
  const pane = document.getElementById("main-pane");
  pane.innerHTML = `<div class="loading">Loading feed activity…</div>`;
  const isSameContext = () => state.bootSeq === startBootSeq && state.ledgerId === reqLedger;
  let denialPromise = null;
  let identityReloadPromise = null;
  let meCommittedEarly = false;
  const handleDenial = (err) => {
    if (
      !denialPromise &&
      isMembershipDenialError(err) &&
      isSameContext() &&
      typeof hooks.handleWorkspaceAccessDenied === "function"
    ) {
      denialPromise = Promise.resolve(hooks.handleWorkspaceAccessDenied(reqLedger, err));
    }
    return denialPromise;
  };
  const watchDenial = (p) =>
    p.catch(async (err) => {
      const dp = handleDenial(err);
      if (dp) await dp;
      throw err;
    });
  const meReq = api(`/api/me?${reqLedgerQ}`).then(
    (meData) => {
      if (
        !denialPromise &&
        isSameContext() &&
        canCommitSlice("me", meSeq) &&
        (!reqLedger ||
          !meData?.active_ledger_id ||
          String(meData.active_ledger_id).trim().toLowerCase() === String(reqLedger).toLowerCase())
      ) {
        markSliceCommitted("me", meSeq);
        meCommittedEarly = true;
        const applied = applyServerLedgers(applyHouseholdEligibilityToMe(meData, reqLedger, meSeq), startLedgerEpoch);
        if (applied?.identityChanged) {
          identityReloadPromise = applied.reloadPromise || Promise.resolve();
          return meData;
        }
        if (typeof hooks.syncRoleAndScopeControls === "function") {
          hooks.syncRoleAndScopeControls();
        }
      }
      return meData;
    },
    async (err) => {
      const dp = handleDenial(err);
      if (dp) await dp;
      throw err;
    },
  );
  const results = await Promise.allSettled([
    watchDenial(api(`/api/events?${reqLedgerQ}`)),
    watchDenial(api(`/api/feeds?${reqLedgerQ}`)),
    meReq,
  ]);
  const [evRes, feedRes, meRes] = results;
  if (identityReloadPromise) {
    await identityReloadPromise;
    return;
  }
  if (denialPromise) {
    await denialPromise;
    return;
  }
  const denied = results.find((r) => r.status === "rejected" && isMembershipDenialError(r.reason));
  if (denied) return;
  if (!isSameContext()) return;
  if (!meCommittedEarly && meRes.status === "fulfilled" && canCommitSlice("me", meSeq)) {
    const meData = meRes.value;
    if (
      !reqLedger ||
      !meData?.active_ledger_id ||
      String(meData.active_ledger_id).trim().toLowerCase() === String(reqLedger).toLowerCase()
    ) {
      markSliceCommitted("me", meSeq);
      const applied = applyServerLedgers(applyHouseholdEligibilityToMe(meData, reqLedger, meSeq), startLedgerEpoch);
      if (applied?.identityChanged) {
        if (applied.reloadPromise) await applied.reloadPromise;
        return;
      }
      if (typeof hooks.syncRoleAndScopeControls === "function") {
        hooks.syncRoleAndScopeControls();
      }
    }
  }
  const firstErr = [evRes, feedRes, meRes].find((r) => r.status === "rejected")?.reason;
  if (firstErr) {
    if (seq !== state.renderSeq || state.ledgerId !== reqLedger || !canCommitSlice("events", eventsSeq)) return;
    pane.innerHTML = `<div class="form-error">Could not load feed activity: ${esc(firstErr.message || firstErr.status)} <button type="button" class="btn btn-xs u-ml-8" id="act-load-retry-btn">Retry</button></div>`;
    pane.querySelector("#act-load-retry-btn")?.addEventListener("click", () => loadActivity(++state.renderSeq));
    return;
  }
  const evData = evRes.value;
  const feedData = feedRes.value;
  const feedsCurrent = canCommitSlice("feeds", feedsSeq);
  if (feedsCurrent) {
    markSliceCommitted("feeds", feedsSeq);
    state.feeds = feedData;
  }
  if (seq !== state.renderSeq || !canCommitSlice("events", eventsSeq)) return;
  markSliceCommitted("events", eventsSeq);
  renderActivityContent(evData.events || [], feedsCurrent ? feedData : (state.feeds || feedData));
}


const SEARCH_PAGE = 20;
const SEARCH_MAX = 100;

export async function runSearch(query, limit = SEARCH_PAGE) {
  const host = document.getElementById("cmd-results");
  if (!host) return;
  const reqLedger = String(state.ledgerId || "");
  const mySeq = nextSliceSeq("search");
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const backdrop = document.getElementById("cmd-backdrop");
  const isStaleSearch = () =>
    mySeq !== state.searchSeq ||
    String(state.ledgerId || "") !== reqLedger ||
    Boolean(backdrop && backdrop.classList.contains("hidden"));
  state.cmdIdx = -1;
  const q = String(query || "").trim();
  if (!q) {
    host.innerHTML = `<div class="loading">Type to search statements, amounts, accounts, or filenames…</div>`;
    return;
  }
  if (!reqLedger) {
    host.innerHTML = `<div class="loading">Loading workspace…</div>`;
    return;
  }
  const acctMatches = getRealAccounts()
    .filter((a) => `${a.display_name || ""} ${a.institution || ""} ${a.account_id || ""}`.toLowerCase().includes(q.toLowerCase()))
    .slice(0, 4);
  if (state.searchAccountId && !state.accounts.some((a) => a.account_id === state.searchAccountId)) {
    state.searchAccountId = "";
  }
  const acctQ = state.searchAccountId ? `&account_id=${encodeURIComponent(state.searchAccountId)}` : "";
  const famQ = state.searchFamily ? `&family=${encodeURIComponent(state.searchFamily)}` : "";
  let data;
  try {
    data = await api(`/api/search?q=${encodeURIComponent(q)}&${reqLedgerQ}${acctQ}${famQ}&limit=${limit}`);
  } catch (err) {
    if (isStaleSearch()) return;
    host.innerHTML = `<div class="loading">Search failed: ${esc(err.message)}</div>`;
    return;
  }
  if (isStaleSearch()) return;
  const hits = data.hits || [];
  if (!hits.length && !acctMatches.length) {
    host.innerHTML = `<div class="loading">No matches.</div>`;
    return;
  }
  const acctNameById = new Map(state.accounts.map((a) => [a.account_id, a.display_name || a.account_id]));
  const acctHtml = acctMatches
    .map(
      (a, idx) => `<a class="doc-row${idx === 0 ? " active" : ""}" href="${esc(buildAccountUrl(a.account_id))}" data-jump-acct="${esc(a.account_id)}">
        <div>
          <div><b>${esc(a.display_name || a.account_id)}</b> <span class="acct-meta">${esc(a.institution || "")}</span></div>
          <div class="acct-meta">Jump to account · ${esc(a.document_count ?? 0)} doc(s)</div>
        </div>
        <span class="badge info">Account</span>
      </a>`
    )
    .join("");
  const hitsHtml = hits
    .map(
      (h, idx) => `<a class="doc-row${idx === 0 && !acctMatches.length ? " active" : ""}" href="${esc(buildDocUrl(h.document_id, { ledgerId: h.ledger_id, highlight: q }))}" data-doc="${esc(h.document_id)}">
        <div>
          <div><b>${esc(humanizeDocTitle(h))}</b> <span class="acct-meta">${esc(acctNameById.get(h.account_id) || h.account_id)}</span></div>
          <div class="acct-meta">${esc(h.snippet).replace(/\x01/g, '<mark class="hit-mark">').replace(/\x02/g, "</mark>")}</div>
          ${h.matched_in === "english" ? `<div class="acct-meta hit-english">Matched in English (machine translation, may be wrong; the original is the record)</div>` : ""}
        </div>
        ${h.period_label ? `<span class="badge">${esc(h.period_label)}</span>` : ""}
      </a>`
    )
    .join("");
  const moreHtml = !data.has_more
    ? ""
    : limit < SEARCH_MAX
      ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="search-more-btn">Show more matches</button></div>`
      : `<div class="acct-meta load-more-row">Only the best ${SEARCH_MAX} matches are shown. Add a word to narrow the search.</div>`;
  const scrollTop = limit > SEARCH_PAGE ? host.scrollTop : 0;
  host.innerHTML = acctHtml + hitsHtml + moreHtml;
  host.scrollTop = scrollTop;
  state.cmdIdx = 0;
  host.querySelector("#search-more-btn")?.addEventListener("click", () => runSearch(query, Math.min(limit + 40, SEARCH_MAX)));
  host.querySelectorAll("[data-jump-acct]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      document.getElementById("cmd-backdrop").classList.add("hidden");
      popModal("cmd-backdrop");
      state.selectedAccountId = a.dataset.jumpAcct;
      state.accountSubtab = "documents";
      state.familyFilter = "";
      state.channelFilter = "";
      state.periodFilter = "";
      state.legFilter = "";
      state.triageMode = false;
      state.activeDocId = null;
      state.tab = "documents";
      pushAccountUrl();
      syncTabs();
      renderRail();
      renderCurrentWorkspace();
    });
  });
  host.querySelectorAll("[data-doc]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      document.getElementById("cmd-backdrop").classList.add("hidden");
      popModal("cmd-backdrop");
      openDocument(a.dataset.doc, true, query.trim());
    });
  });
}

