import {
  PROVIDER_LABELS,
  api,
  applyHouseholdEligibilityToAccounts,
  applyHouseholdEligibilityToMe,
  applyServerLedgers,
  buildAccountSelectOptionsHtml,
  buildAccountUrl,
  buildFamilyOptionsHtml,
  canCommitSlice,
  canEditLedger,
  closeAllModals,
  closeTopModal,
  collectProviderOptionsFromContainer,
  defaultPreviousMonth,
  esc,
  fmtChannel,
  fmtFeedLabel,
  fmtStatus,
  getRealAccounts,
  hooks,
  isAclManagedLedger,
  isLedgerActive,
  isMembershipDenialError,
  ledgerParam,
  markSliceCommitted,
  nextSliceSeq,
  periodFilterQuery,
  popModal,
  pushAccountUrl,
  pushModal,
  renderProviderOptionsFieldsHtml,
  resetLedgerScopedState,
  sharedScopeOptionLabel,
  sharedTargetNoun,
  shortcutHint,
  showToast,
  state,
  scrollHost,
  workspaceRootUrl,
} from "./core.js";
import {
  bindCustomRangeModalOnce,
  closeCustomRangeModal,
  pollFetchJobs,
  renderFetchJobTray,
  startVncFetch,
  stopSyncQueue,
} from "./jobs.js";
import { openAccountRulesModal, openMoveDocumentModal, openNewAccountModal, syncMoveDocSubaccountPicker, syncNewAccountProviderControls } from "./triage.js";
import { openDocument } from "./reader.js";
import {
  closeJoinInviteModal,
  closeSynciModal,
  closeWorkspaceModal,
  openJoinInviteModal,
  openSynciModal,
  openWorkspaceModal,
} from "./workspaces.js";
import {
  applySyncButtonStates,
  closeMobileRail,
  isSourceSyncing,
  loadActivity,
  loadCoverage,
  openTriageWorkspace,
  populateMetadataDropdowns,
  populateUploadModalAccounts,
  refreshAccountHeaderInPlace,
  refreshAccountsAndRail,
  renderActivityContent,
  renderCoverage,
  renderCurrentWorkspace,
  renderLedgerSwitcher,
  renderRail,
  renderSuiteMenu,
  renderUserMenu,
  runSearch,
  syncTabs,
  syncUploadDefaultsFromSelect,
} from "./views.js";

function resetUploadFormState({ clearFiles = false } = {}) {
  const form = document.getElementById("upload-form");
  if (form && typeof form.reset === "function") form.reset();
  const upFileInput = document.getElementById("upload-file-input");
  if (upFileInput) {
    try {
      upFileInput.value = "";
    } catch {
      // ignore read-only mock inputs
    }
    if (clearFiles) {
      try {
        if (typeof DataTransfer === "function") {
          upFileInput.files = new DataTransfer().files;
        } else {
          upFileInput.files = [];
        }
      } catch {
        try {
          upFileInput.files = [];
        } catch {
          // ignore read-only mock inputs
        }
      }
    }
  }
  const upPeriodInput = document.getElementById("upload-period-input");
  if (upPeriodInput) {
    upPeriodInput.disabled = false;
    upPeriodInput.value = "";
  }
  const upFileSummary = document.getElementById("upload-file-summary");
  if (upFileSummary) {
    upFileSummary.textContent = "";
    upFileSummary.classList?.add("hidden");
  }
}

function syncRoleAndScopeControls() {
  const ready = Boolean(state.me) && state.accountsLoaded !== false;
  const editable = ready && canEditLedger();
  const showReadonly = Boolean(state.me) && !canEditLedger();
  document.getElementById("ledger-readonly-badge")?.classList.toggle("hidden", !showReadonly);
  document.getElementById("upload-btn")?.classList.toggle("hidden", !editable);
  document.getElementById("mobile-upload-btn")?.classList.toggle("hidden", !editable);
  document.getElementById("new-account-btn")?.classList.toggle("hidden", !editable);
  const canManageSynci = Boolean(
    ready && isLedgerActive() && state.me?.synci_self_service_enabled && state.me?.ledger_role === "owner"
  );
  document.getElementById("manage-synci-menu-btn")?.classList.toggle("hidden", !canManageSynci);
  document.getElementById("mobile-synci-btn")?.classList.toggle("hidden", !canManageSynci);
  const sharedPill = document.querySelector?.('.scope-pills .pill[data-scope="ledger"]');
  if (sharedPill) sharedPill.textContent = isAclManagedLedger() ? "Workspace" : "Shared";
  const optLabel = sharedScopeOptionLabel();
  document.querySelectorAll?.('option[data-scope-ledger-opt="1"]').forEach((opt) => {
    opt.textContent = optLabel;
  });
  if (typeof hooks.reconcileOpenWorkspaceModalForMe === "function") {
    hooks.reconcileOpenWorkspaceModalForMe();
  }
}
hooks.syncRoleAndScopeControls = syncRoleAndScopeControls;

hooks.handleIdentityChanged = (me) => {
  ++_bootSeq;
  state.bootSeq = _bootSeq;
  ++state.renderSeq;
  state.bootedLedgerId = "";
  const nextLedger = String(me?.active_ledger_id || me?.default_ledger_id || me?.ledgers?.[0]?.ledger_id || "").trim();
  state.ledgerId = nextLedger;
  renderLedgerSwitcher();
  renderSuiteMenu();
  renderUserMenu();
  syncRoleAndScopeControls();
  populateMetadataDropdowns();
  populateUploadModalAccounts();
  renderRail();
  if (typeof hooks.boot === "function") {
    return Promise.resolve(hooks.boot()).catch(() => {});
  }
  return Promise.resolve();
};

export async function refreshDataInPlace({ totalNew = 0 } = {}) {
  const reqBootSeq = _bootSeq;
  const reqStateBootSeq = state.bootSeq;
  const reqRenderSeq = state.renderSeq;
  const reqLedger = state.ledgerId;
  const targetLedgerId = reqLedger;
  const reqTab = state.tab;
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const meSeq = nextSliceSeq("me");
  const accountsSeq = nextSliceSeq("accounts");
  const coverageSeq = nextSliceSeq("coverage");
  const feedsSeq = nextSliceSeq("feeds");
  const wantEvents = reqTab === "activity";
  const eventsSeq = wantEvents ? nextSliceSeq("events") : null;
  const startLedgerEpoch = state.ledgerListEpoch || 0;
  const pane = document.getElementById("main-pane");
  const railList = document.getElementById("account-list");
  const host = scrollHost();
  const prevPaneScroll = host ? host.scrollTop : 0;
  const prevRailScroll = railList ? railList.scrollTop : 0;
  const prevClosedOpen = Boolean(pane?.querySelector(".closed-section")?.open);
  const isSameContext = () =>
    reqBootSeq === _bootSeq && reqStateBootSeq === state.bootSeq && state.ledgerId === targetLedgerId;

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
      denialPromise = Promise.resolve(hooks.handleWorkspaceAccessDenied(targetLedgerId, err));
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
    (meVal) => {
      if (
        !denialPromise &&
        isSameContext() &&
        canCommitSlice("me", meSeq) &&
        (!reqLedger ||
          !meVal?.active_ledger_id ||
          String(meVal.active_ledger_id).trim().toLowerCase() === String(reqLedger).toLowerCase())
      ) {
        markSliceCommitted("me", meSeq);
        meCommittedEarly = true;
        const applied = applyServerLedgers(applyHouseholdEligibilityToMe(meVal, targetLedgerId, meSeq), startLedgerEpoch);
        if (applied?.identityChanged) {
          identityReloadPromise = applied.reloadPromise || Promise.resolve();
          return meVal;
        }
        const cmdPhEarly = document.getElementById("cmd-placeholder");
        if (cmdPhEarly && state.me?.stats?.documents != null) {
          cmdPhEarly.textContent = `Search ${state.me.stats.documents} documents, amounts, filenames…`;
        }
        syncRoleAndScopeControls();
      }
      return meVal;
    },
    async (err) => {
      const dp = handleDenial(err);
      if (dp) await dp;
      throw err;
    },
  );
  const reqs = [
    meReq,
    watchDenial(api(`/api/accounts?${reqLedgerQ}`)),
    watchDenial(api(`/api/coverage?${reqLedgerQ}`)),
    watchDenial(api(`/api/feeds?${reqLedgerQ}`)),
  ];
  if (wantEvents) {
    reqs.push(watchDenial(api(`/api/events?${reqLedgerQ}`)));
  }
  const results = await Promise.allSettled(reqs);
  if (identityReloadPromise) {
    await identityReloadPromise;
    return;
  }
  if (denialPromise) {
    await denialPromise;
  }
  const rejected = results.filter((r) => r.status === "rejected");
  if (rejected.length > 0) {
    const denied = rejected.find((r) => isMembershipDenialError(r.reason));
    throw denied ? denied.reason : rejected[0].reason;
  }
  const [me, accts, cov, feeds, evData] = results.map((r) => r.value);
  if (!isSameContext()) return;
  const meCurrent = !meCommittedEarly && canCommitSlice("me", meSeq);
  const meStillCurrent = meCurrent || (meCommittedEarly && state.meCommittedSeq === meSeq);
  const accountsCurrent = canCommitSlice("accounts", accountsSeq);
  const coverageCurrent = canCommitSlice("coverage", coverageSeq);
  const feedsCurrent = canCommitSlice("feeds", feedsSeq);
  const eventsCurrent = wantEvents && canCommitSlice("events", eventsSeq);
  if (!meStillCurrent && !accountsCurrent && !coverageCurrent && !feedsCurrent && !eventsCurrent) {
    return;
  }

  if (meCurrent) {
    markSliceCommitted("me", meSeq);
    const applied = applyServerLedgers(applyHouseholdEligibilityToMe(me, targetLedgerId, meSeq), startLedgerEpoch);
    if (applied?.identityChanged) {
      if (applied.reloadPromise) await applied.reloadPromise;
      return;
    }
  }
  if (accountsCurrent) {
    markSliceCommitted("accounts", accountsSeq);
    state.accounts = applyHouseholdEligibilityToAccounts(accts.accounts || [], targetLedgerId, accountsSeq);
    state.accountsLoaded = true;
  }
  if (coverageCurrent) {
    markSliceCommitted("coverage", coverageSeq);
    state.coverage = cov;
    state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
    state.coverageStatus = "loaded";
  }
  if (feedsCurrent) {
    markSliceCommitted("feeds", feedsSeq);
    state.feeds = feeds;
  }

  const cmdPh = document.getElementById("cmd-placeholder");
  if (meStillCurrent && cmdPh && state.me?.stats?.documents != null) {
    cmdPh.textContent = `Search ${state.me.stats.documents} documents, amounts, filenames…`;
  }
  renderLedgerSwitcher();
  renderSuiteMenu();
  renderUserMenu();
  syncRoleAndScopeControls();
  populateMetadataDropdowns();
  populateUploadModalAccounts();
  renderRail();
  if (railList) railList.scrollTop = prevRailScroll;

  if (reqRenderSeq === state.renderSeq) {
    if (state.tab === "coverage" && (coverageCurrent || feedsCurrent)) {
      renderCoverage(state.coverage || cov, state.feeds || feeds);
      const closedEl = pane?.querySelector(".closed-section");
      if (closedEl && prevClosedOpen) closedEl.open = true;
      if (host) host.scrollTop = prevPaneScroll;
    } else if (state.tab === "activity" && reqTab === "activity" && eventsCurrent) {
      markSliceCommitted("events", eventsSeq);
      renderActivityContent(evData?.events || [], state.feeds || feeds);
      if (host) host.scrollTop = prevPaneScroll;
    } else if (totalNew > 0 && !state.activeDocId) {
      await renderCurrentWorkspace();
      if (reqBootSeq !== _bootSeq || state.ledgerId !== reqLedger) return;
      if (host) host.scrollTop = prevPaneScroll;
    } else if (!state.activeDocId) {
      refreshAccountHeaderInPlace();
    }
  }
  applySyncButtonStates();
}

let _justSyncedTimers = [];

function clearFeedSyncState() {
  state.syncingAll = false;
  state.syncingSources.clear();
  state.justSyncedSources.clear();
  for (const tid of _justSyncedTimers) clearTimeout(tid);
  _justSyncedTimers = [];
}

export async function triggerFeedSync(sourceName = null, _btn = null) {
  if (sourceName ? isSourceSyncing(sourceName) : (state.syncingAll || state.syncingSources.size > 0)) {
    return;
  }
  const startLedger = String(state.ledgerId || "");
  const startBootSeq = _bootSeq;
  const startLedgerQ = `ledger_id=${encodeURIComponent(startLedger || "financial")}`;
  const isStaleSync = () => _bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger;
  if (sourceName) state.syncingSources.add(sourceName);
  else state.syncingAll = true;
  applySyncButtonStates();

  try {
    const body = sourceName ? { source: sourceName } : {};
    const res = await api(`/api/sync/run?${startLedgerQ}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (isStaleSync()) return;
    const results = res.results || [];
    const totalNew = results.reduce((acc, r) => acc + (r.ingested || 0), 0);
    const totalFindings = results.reduce((acc, r) => acc + (r.findings || 0), 0);
    const failed = results.filter((r) => r.status === "error" || r.status === "failed" || Boolean(r.error));
    const label = sourceName ? fmtFeedLabel(sourceName) : "All feeds";

    if (failed.length) {
      const failSummary = failed.map((f) => `${fmtFeedLabel(f.source_name)}: ${f.error || f.status}`).join("; ");
      showToast(`${label} sync error — ${failSummary}`, "err");
    } else if (totalFindings > 0) {
      showToast(`${label} synced: ${totalNew} new · ${totalFindings} finding(s)`, "warn");
    } else {
      showToast(`${label} synced: ${totalNew} new document(s)`, totalNew > 0 ? "ok" : "info");
    }

    const touched = sourceName ? [sourceName] : results.map((r) => r.source_name).filter(Boolean);
    touched.forEach((s) => state.justSyncedSources.add(s));
    const timerId = setTimeout(() => {
      _justSyncedTimers = _justSyncedTimers.filter((id) => id !== timerId);
      if (isStaleSync()) return;
      touched.forEach((s) => state.justSyncedSources.delete(s));
      applySyncButtonStates();
    }, 1800);
    _justSyncedTimers.push(timerId);

    await refreshDataInPlace({ totalNew });
  } catch (err) {
    if (isStaleSync()) return;
    showToast(`Sync failed: ${err.message}`, "err");
  } finally {
    if (!isStaleSync()) {
      if (sourceName) state.syncingSources.delete(sourceName);
      else state.syncingAll = false;
      applySyncButtonStates();
    }
  }
}


export async function routeFromLocation({ fromBoot = false, prefetched = null, covPromise = null, bootSeq = null, bootLedger = null, coverageSeq = null } = {}) {
  const isBootSuperseded = () =>
    (bootSeq != null && (bootSeq !== _bootSeq || bootSeq !== state.bootSeq)) ||
    (bootLedger != null && state.ledgerId !== bootLedger);
  const path = window.location.pathname;
  const hash = window.location.hash;
  const qp = new URLSearchParams(window.location.search);

  if (path.startsWith("/join/")) {
    const token = decodeURIComponent(path.slice(6)).trim();
    state.triageMode = false;
    state.activeDocId = null;
    state.tab = "documents";
    syncTabs();
    renderRail();
    await renderCurrentWorkspace();
    if (token) {
      await openJoinInviteModal(token);
    }
    return;
  }
  if (path.startsWith("/d/")) {
    const docId = decodeURIComponent(path.slice(3));
    if (docId) {
      const pLabel = qp.get("proof_label") || "";
      const pPeriod = qp.get("proof_period") || "";
      const prefetchedDocPromise = prefetched?.docId === docId ? prefetched.docPromise : null;
      await openDocument(docId, false, qp.get("highlight") || "", pLabel ? { label: pLabel, period: pPeriod } : null, { prefetchedDocPromise });
      return;
    }
  }
  if (path === "/coverage" && hash === "#activity") {
    state.triageMode = false;
    state.activeDocId = null;
    state.hitIdx = -1;
    state.tab = "activity";
    syncTabs();
    await loadActivity();
    return;
  }
  if (path === "/coverage") {
    state.triageMode = false;
    state.activeDocId = null;
    state.hitIdx = -1;
    state.tab = "coverage";
    syncTabs();
    const myBootSeq = bootSeq ?? _bootSeq;
    const myLedger = bootLedger ?? state.ledgerId;
    const myRenderSeq = ++state.renderSeq;
    const staleCov = () =>
      isBootSuperseded() || myBootSeq !== _bootSeq || state.ledgerId !== myLedger || myRenderSeq !== state.renderSeq || state.tab !== "coverage";
    if (covPromise) {
      try {
        const cov = await covPromise;
        if (isBootSuperseded() || myBootSeq !== _bootSeq || state.ledgerId !== myLedger) return;
        if (coverageSeq == null || canCommitSlice("coverage", coverageSeq)) {
          if (coverageSeq != null) markSliceCommitted("coverage", coverageSeq);
          state.coverage = cov;
          state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
          state.coverageStatus = "loaded";
          renderRail();
        }
        if (staleCov()) return;
      } catch (_err) {
        if (staleCov()) return;
        // loadCoverage below will fetch/handle error cleanly
      }
    }
    if (staleCov()) return;
    await loadCoverage(myRenderSeq, { reuseCoverage: fromBoot && Boolean(state.coverage) });
    return;
  }
  if (qp.get("triage") === "1") {
    state.tab = "documents";
    state.triageMode = true;
    state.selectedAccountId = null;
    state.activeDocId = null;
    state.hitIdx = -1;
    syncTabs();
    renderRail();
    await renderCurrentWorkspace();
    return;
  }

  state.triageMode = false;
  state.activeDocId = null;
  state.hitIdx = -1;
  state.tab = "documents";
  state.selectedAccountId = qp.get("account") || null;
  const rawSub = qp.get("tab") || "documents";
  // Events was renamed Activity; the Data & Coverage tab was folded into Documents. Old links land there.
  const reqSub = rawSub === "events" ? "activity" : rawSub;
  state.accountSubtab = ["documents", "activity", "trash"].includes(reqSub) ? reqSub : "documents";
  state.familyFilter = qp.get("family") || "";
  state.channelFilter = qp.get("channel") || "";
  state.legFilter = state.selectedAccountId ? (qp.get("leg") || "") : "";
  state.periodFilter = qp.get("period") || "";
  state.openSynciDrawerOnce = false;
  if (rawSub === "events") {
    const norm = new URLSearchParams(window.location.search);
    norm.set("tab", "activity");
    history.replaceState({}, "", `/?${norm.toString()}`);
  }
  if (reqSub === "data") {
    const norm = new URLSearchParams(window.location.search);
    norm.delete("tab");
    const qs = norm.toString();
    history.replaceState({}, "", qs ? `/?${qs}` : "/");
  }
  if (state.selectedAccountId && state.accountSubtab !== "documents" && (state.periodFilter || state.familyFilter || state.channelFilter || state.legFilter)) {
    state.periodFilter = "";
    state.familyFilter = "";
    state.channelFilter = "";
    state.legFilter = "";
    const norm = new URLSearchParams(window.location.search);
    norm.delete("period");
    norm.delete("family");
    norm.delete("channel");
    norm.delete("leg");
    const qs = norm.toString();
    history.replaceState({}, "", qs ? `/?${qs}` : "/");
  }
  if (state.selectedAccountId && state.familyFilter === "synci_capture") {
    state.familyFilter = "";
    state.openSynciDrawerOnce = true;
    const norm = new URLSearchParams(window.location.search);
    if (norm.get("family") === "synci_capture") norm.delete("family");
    const qs = norm.toString();
    history.replaceState({}, "", qs ? `/?${qs}` : "/");
  }
  syncTabs();
  renderRail();
  await renderCurrentWorkspace({ prefetched });
}

function _buildBootPrefetch() {
  const path = window.location.pathname;
  if (path.startsWith("/d/")) {
    const docId = decodeURIComponent(path.slice(3));
    if (!docId) return null;
    const docPromise = api(`/api/documents/${encodeURIComponent(docId)}?${ledgerParam()}`);
    docPromise.catch(() => {});
    return { docId, docPromise };
  }
  if (path !== "/") return null;
  const qp = new URLSearchParams(window.location.search);
  if (qp.get("triage") === "1") return null;
  const acctId = qp.get("account") || "";
  if (!acctId) return null;
  const reqSub = qp.get("tab") || "documents";
  const subtab = ["documents", "events", "activity", "trash"].includes(reqSub) ? reqSub : "documents";
  if (subtab !== "documents") return null;

  const periodParam = periodFilterQuery(qp.get("period") || "");
  const overviewUrl = `/api/accounts/${encodeURIComponent(acctId)}/data?${ledgerParam()}&include_preview=0${periodParam}`;
  const overviewPromise = api(overviewUrl);
  overviewPromise.catch(() => {});

  let docsUrl = null;
  let docsPromise = null;
  if (!qp.get("leg") && !qp.get("channel")) {
    const rawFam = qp.get("family") || "";
    const fam = rawFam === "synci_capture" ? "" : rawFam;
    const famQ = fam ? `&family=${encodeURIComponent(fam)}` : "";
    docsUrl = `/api/documents?${ledgerParam()}&account_id=${encodeURIComponent(acctId)}${famQ}&exclude_family=synci_capture${periodParam}&limit=50&offset=0`;
    docsPromise = api(docsUrl);
    docsPromise.catch(() => {});
  }
  return { overviewUrl, overviewPromise, docsUrl, docsPromise };
}

let _bootSeq = 0;
let _bootedLedger = "";
let _bootCovDeniedLedger = "";

export async function boot({ isInitialLoad = false } = {}) {
  const mySeq = ++_bootSeq;
  state.bootSeq = mySeq;
  state.bootGen = (state.bootGen || 0) + 1;
  const bootSeq = mySeq;
  ++state.renderSeq;
  state.pollSeq = (state.pollSeq || 0) + 1;
  clearTimeout(state.searchTimer);
  if (state.fetchJobsTimer) {
    clearTimeout(state.fetchJobsTimer);
    state.fetchJobsTimer = null;
  }
  state.searchSeq = (state.searchSeq || 0) + 1;
  clearFeedSyncState();
  stopSyncQueue("workspace_switch");
  closeAllModals();
  const startLedgerId = state.ledgerId;
  const clearedAtStart = !startLedgerId || startLedgerId !== state.bootedLedgerId;
  if (clearedAtStart) {
    resetLedgerScopedState({ clearUploadFiles: !isInitialLoad && Boolean(state.bootedLedgerId) });
  }
  if (state.me?.person_id) state.personId = state.me.person_id;
  state.me = null;
  state.accountsLoaded = false;
  state.accounts = [];
  state.accountOverview = null;
  state.selectedAccountId = null;
  state.activeDocId = null;
  state.triageMode = false;
  state.docLoading = false;
  state.triageLoading = false;
  state.coverage = null;
  state.observed = null;
  state.coverageMap = new Map();
  state.feeds = null;
  const meSeq = nextSliceSeq("me");
  let accountsSeq = nextSliceSeq("accounts");
  let coverageSeq = nextSliceSeq("coverage");
  state.coverageStatus = "loading";
  state.fetchJobs = [];
  state.searchAccountId = "";
  state.searchFamily = "";
  state.listScrollCache.clear();
  state.restoreListKey = null;
  if (!clearedAtStart || typeof hooks.resetUploadDraft !== "function") {
    resetUploadFormState();
  }
  populateMetadataDropdowns();
  populateUploadModalAccounts();
  renderRail();
  applySyncButtonStates();
  syncRoleAndScopeControls();
  renderFetchJobTray();
  const pane = document.getElementById("main-pane");
  if (pane) pane.innerHTML = `<div class="loading">Loading workspace…</div>`;
  const urlLedger = (new URLSearchParams(window.location.search).get("ledger_id") || "").trim().toLowerCase();
  if (!state.ledgerId && urlLedger) {
    state.ledgerId = urlLedger;
  }
  const reqStartLedger = state.ledgerId;
  const startLedgerEpoch = state.ledgerListEpoch || 0;
  const meUrl = reqStartLedger ? `/api/me?${ledgerParam()}` : "/api/me";
  let me;
  try {
    me = await api(meUrl);
  } catch (err) {
    if (mySeq === _bootSeq) {
      ++_bootSeq;
      state.bootSeq = _bootSeq;
      ++state.renderSeq;
      if (state.me?.person_id) state.personId = state.me.person_id;
  state.me = null;
      state.accountsLoaded = false;
      state.accounts = [];
      state.coverageStatus = "error";
      populateMetadataDropdowns();
      populateUploadModalAccounts();
      renderRail();
      syncRoleAndScopeControls();
      const errPane = document.getElementById("main-pane");
      if (errPane) {
        errPane.innerHTML = `<div class="form-error">Could not load workspace: ${esc(err.message || err.status)}</div>`;
      }
    }
    throw err;
  }
  if (mySeq !== _bootSeq || bootSeq !== state.bootSeq || state.ledgerId !== reqStartLedger) return;
  const targetMeLedger = me.active_ledger_id || reqStartLedger;
  const meCurrent = canCommitSlice("me", meSeq);
  if (meCurrent || (state.me?.active_ledger_id || "") !== targetMeLedger) {
    if (meCurrent) markSliceCommitted("me", meSeq);
    applyServerLedgers(applyHouseholdEligibilityToMe(me, targetMeLedger, meSeq), startLedgerEpoch, { fromBoot: true });
  }
  const availableIds = new Set((state.ledgers || []).map((l) => l.ledger_id));
  const activeCandidate = me.active_ledger_id;
  const hasActive = Boolean(activeCandidate && (!availableIds.size || availableIds.has(activeCandidate)));
  const hasCurrent = Boolean(state.ledgerId && (!availableIds.size || availableIds.has(state.ledgerId)));
  const resolvedLedger = hasActive
    ? activeCandidate
    : hasCurrent
      ? state.ledgerId
      : state.ledgers?.[0]?.ledger_id || "financial";
  const needPostMeReset =
    resolvedLedger !== state.bootedLedgerId && !(clearedAtStart && resolvedLedger === reqStartLedger);
  if (needPostMeReset) {
    const switchingOnResolve = Boolean(state.bootedLedgerId);
    if (state.searchTimer) {
      clearTimeout(state.searchTimer);
      state.searchTimer = null;
    }
    nextSliceSeq("search");
    state.searchAccountId = "";
    state.searchFamily = "";
    state.cmdIdx = -1;
    const cmdInput = document.getElementById("cmd-input");
    if (cmdInput) cmdInput.value = "";
    const cmdResults = document.getElementById("cmd-results");
    if (cmdResults) {
      cmdResults.innerHTML = `<div class="loading">Type to search statements, amounts, accounts, or filenames…</div>`;
    }
    accountsSeq = nextSliceSeq("accounts");
    coverageSeq = nextSliceSeq("coverage");
    state.accounts = [];
    state.coverage = null;
    state.observed = null;
    state.coverageMap = new Map();
    state.coverageStatus = "loading";
    state.feeds = null;
    renderRail();
    if (switchingOnResolve) {
      const paneEl = document.getElementById("main-pane");
      if (paneEl) paneEl.innerHTML = `<div class="loading">Loading workspace…</div>`;
    }
  }
  state.ledgerId = resolvedLedger;
  state.bootedLedgerId = resolvedLedger;
  const bootLedger = state.ledgerId;
  history.replaceState(
    { ...(history.state || {}), ledgerId: bootLedger },
    "",
    `${window.location.pathname}${window.location.search}${window.location.hash}`
  );

  syncRoleAndScopeControls();

  const prefetched = _buildBootPrefetch();
  const acctsPromise = api(`/api/accounts?${ledgerParam()}`);
  const covPromise = api(`/api/coverage?${ledgerParam()}`);
  let bootCovDenied = false;
  const handleBootCovDenial = (err) => {
    if (bootCovDenied || !isMembershipDenialError(err)) return false;
    if (mySeq !== _bootSeq || bootSeq !== state.bootSeq || state.ledgerId !== bootLedger) return false;
    if (typeof hooks.handleWorkspaceAccessDenied !== "function" || _bootCovDeniedLedger === bootLedger) {
      return false;
    }
    bootCovDenied = true;
    _bootCovDeniedLedger = bootLedger;
    ++_bootSeq;
    state.bootSeq = _bootSeq;
    ++state.renderSeq;
    void Promise.resolve(hooks.handleWorkspaceAccessDenied(bootLedger, err)).finally(() => {
      if (state.ledgerId !== bootLedger) _bootCovDeniedLedger = "";
    });
    return true;
  };
  covPromise.catch((err) => {
    handleBootCovDenial(err);
  });

  // Direct /d/<id> links start rendering immediately without waiting for /api/accounts.
  const earlyRoutePromise = prefetched?.docId
    ? routeFromLocation({ fromBoot: true, prefetched, covPromise, bootSeq: mySeq, bootLedger, coverageSeq })
    : null;
  earlyRoutePromise?.catch(() => {});

  let accts;
  try {
    accts = await acctsPromise;
  } catch (err) {
    if (bootCovDenied) return;
    if (mySeq === _bootSeq) {
      ++_bootSeq;
      state.bootSeq = _bootSeq;
      ++state.renderSeq;
      if (state.me?.person_id) state.personId = state.me.person_id;
  state.me = null;
      state.accountsLoaded = false;
      state.accounts = [];
      state.accountOverview = null;
      state.selectedAccountId = null;
      state.activeDocId = null;
      state.triageMode = false;
      state.coverageStatus = "error";
      populateMetadataDropdowns();
      populateUploadModalAccounts();
      renderRail();
      syncRoleAndScopeControls();
      const errPane = document.getElementById("main-pane");
      if (errPane) {
        errPane.innerHTML = `<div class="form-error">Could not load workspace accounts: ${esc(err.message || err.status)}</div>`;
      }
    }
    throw err;
  }
  if (mySeq !== _bootSeq || bootSeq !== state.bootSeq || state.ledgerId !== bootLedger) return;
  if (canCommitSlice("accounts", accountsSeq)) {
    markSliceCommitted("accounts", accountsSeq);
    state.accounts = applyHouseholdEligibilityToAccounts(accts.accounts || [], bootLedger, accountsSeq);
    state.accountsLoaded = true;
  }
  _bootedLedger = bootLedger;

  const cmdPh = document.getElementById("cmd-placeholder");
  if ((state.meCommittedSeq === meSeq || canCommitSlice("me", meSeq)) && cmdPh && state.me?.stats?.documents != null) {
    cmdPh.textContent = `Search ${state.me.stats.documents} documents, amounts, filenames…`;
  }
  renderLedgerSwitcher();
  renderSuiteMenu();
  renderUserMenu();
  syncRoleAndScopeControls();
  populateMetadataDropdowns();
  populateUploadModalAccounts();
  renderRail();

  // Populate coverage asynchronously so account pages never wait on /api/coverage.
  covPromise
    .then((cov) => {
      if (mySeq !== _bootSeq || bootSeq !== state.bootSeq || !canCommitSlice("coverage", coverageSeq) || state.ledgerId !== bootLedger) return;
      _bootCovDeniedLedger = "";
      markSliceCommitted("coverage", coverageSeq);
      state.coverage = cov;
      state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
      state.coverageStatus = "loaded";
      renderRail();
      refreshAccountHeaderInPlace();
      renderFetchJobTray();
    })
    .catch((err) => {
      if (handleBootCovDenial(err) || bootCovDenied) return;
      if (mySeq !== _bootSeq || bootSeq !== state.bootSeq || state.ledgerId !== bootLedger) return;
      if (!canCommitSlice("coverage", coverageSeq)) return;
      state.coverageStatus = "error";
      renderRail();
      refreshAccountHeaderInPlace();
    });

  if (earlyRoutePromise) {
    await earlyRoutePromise;
  } else {
    await routeFromLocation({ fromBoot: true, prefetched, covPromise, bootSeq: mySeq, bootLedger, coverageSeq });
  }
  if (mySeq !== _bootSeq || bootSeq !== state.bootSeq || state.ledgerId !== bootLedger) return;
  pollFetchJobs(false);
}

document.addEventListener("DOMContentLoaded", () => {
  state.fetchMonth = defaultPreviousMonth();

  document.getElementById("brand-home").addEventListener("click", (e) => {
    e.preventDefault();
    state.triageMode = false;
    state.selectedAccountId = null;
    state.activeDocId = null;
    state.familyFilter = "";
    state.channelFilter = "";
    state.legFilter = "";
    state.periodFilter = "";
    state.tab = "documents";
    history.pushState({ ledgerId: state.ledgerId }, "", workspaceRootUrl());
    syncTabs();
    renderRail();
    renderCurrentWorkspace();
  });

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.dataset.tab;
      if (state.tab !== "documents") state.triageMode = false;
      state.activeDocId = null;
      const multi = (state.ledgers || []).length > 1 && Boolean(state.ledgerId);
      const covQs = multi ? `?ledger_id=${encodeURIComponent(state.ledgerId)}` : "";
      const targetUrl =
        state.tab === "coverage"
          ? `/coverage${covQs}`
          : state.tab === "activity"
            ? `/coverage${covQs}#activity`
            : buildAccountUrl(state.selectedAccountId, state.accountSubtab, state.familyFilter, state.periodFilter, state.channelFilter, state.legFilter);
      history.pushState({ ledgerId: state.ledgerId }, "", targetUrl);
      syncTabs();
      renderRail();
      renderCurrentWorkspace();
    });
  });

  document.getElementById("ledger-switcher").addEventListener("change", async (e) => {
    const prevLedger = state.ledgerId;
    if (prevLedger && !history.state?.ledgerId) {
      history.replaceState(
        { ...(history.state || {}), ledgerId: prevLedger },
        "",
        `${window.location.pathname}${window.location.search}${window.location.hash}`
      );
    }
    resetLedgerScopedState();
    state.ledgerId = e.target.value;
    renderFetchJobTray();
    state.triageMode = false;
    state.selectedAccountId = null;
    state.activeDocId = null;
    state.familyFilter = "";
    state.channelFilter = "";
    state.legFilter = "";
    state.periodFilter = "";
    history.pushState({ ledgerId: state.ledgerId }, "", workspaceRootUrl(state.ledgerId));
    await boot();
  });

  document.getElementById("manage-workspaces-btn")?.addEventListener("click", () => {
    document.getElementById("user-menu")?.removeAttribute("open");
    openWorkspaceModal();
  });
  document.getElementById("mobile-workspaces-btn")?.addEventListener("click", () => {
    document.getElementById("mobile-more-menu")?.removeAttribute("open");
    openWorkspaceModal();
  });
  document.getElementById("manage-synci-menu-btn")?.addEventListener("click", () => {
    document.getElementById("user-menu")?.removeAttribute("open");
    openSynciModal();
  });
  document.getElementById("mobile-synci-btn")?.addEventListener("click", () => {
    document.getElementById("mobile-more-menu")?.removeAttribute("open");
    openSynciModal();
  });
  document.getElementById("workspace-close")?.addEventListener("click", closeWorkspaceModal);
  document.getElementById("workspace-backdrop")?.addEventListener("click", (ev) => {
    if (ev.target === ev.currentTarget) closeWorkspaceModal();
  });
  document.getElementById("join-invite-close")?.addEventListener("click", () => {
    closeJoinInviteModal();
    if (window.location.pathname.startsWith("/join/")) history.replaceState({}, "", "/");
  });
  document.getElementById("synci-close")?.addEventListener("click", closeSynciModal);
  document.getElementById("synci-backdrop")?.addEventListener("click", (ev) => {
    if (ev.target === ev.currentTarget) closeSynciModal();
  });

  document.getElementById("rail-filter").addEventListener("input", (e) => {
    state.railFilter = e.target.value;
    renderRail();
  });

  document.querySelectorAll(".scope-pills .pill").forEach((p) => {
    p.addEventListener("click", () => {
      state.scopeFilter = p.dataset.scope;
      document.querySelectorAll(".scope-pills .pill").forEach((x) => x.classList.toggle("active", x === p));
      renderRail();
      if (!state.selectedAccountId && state.tab === "documents" && !state.activeDocId) {
        renderCurrentWorkspace();
      }
    });
  });

  const cmdBackdrop = document.getElementById("cmd-backdrop");
  const cmdInput = document.getElementById("cmd-input");
  const cmdAcctSel = document.getElementById("cmd-account-filter");
  const cmdFamSel = document.getElementById("cmd-family-filter");
  const closeCmd = () => {
    clearTimeout(state.searchTimer);
    state.searchSeq = (state.searchSeq || 0) + 1;
    state.searchTimer = null;
    nextSliceSeq("search");
    cmdBackdrop.classList.add("hidden");
    popModal("cmd-backdrop");
  };
  const openCmd = () => {
    clearTimeout(state.searchTimer);
    state.searchSeq = (state.searchSeq || 0) + 1;
    state.searchTimer = null;
    nextSliceSeq("search");
    if (state.searchAccountId && !state.accounts.some((a) => a.account_id === state.searchAccountId)) {
      state.searchAccountId = "";
    }
    cmdBackdrop.classList.remove("hidden");
    pushModal("cmd-backdrop", closeCmd);
    cmdInput.value = "";
    state.cmdIdx = -1;
    if (cmdAcctSel) {
      cmdAcctSel.innerHTML = `<option value="">All accounts</option>${buildAccountSelectOptionsHtml(state.searchAccountId, { includeNewOption: false, includePlaceholder: false, includeClosed: true })}`;
      cmdAcctSel.value = state.searchAccountId || "";
    }
    if (cmdFamSel) {
      cmdFamSel.innerHTML = `<option value="">All types</option>${buildFamilyOptionsHtml(state.searchFamily || "")}`;
      cmdFamSel.value = state.searchFamily || "";
    }
    const host = document.getElementById("cmd-results");
    if (host) host.innerHTML = `<div class="loading">Type to search statements, amounts, accounts, or filenames…</div>`;
    cmdInput.focus();
  };
  cmdAcctSel?.addEventListener("change", () => {
    state.searchAccountId = cmdAcctSel.value || "";
    if (cmdInput.value.trim()) runSearch(cmdInput.value);
  });
  cmdFamSel?.addEventListener("change", () => {
    state.searchFamily = cmdFamSel.value || "";
    if (cmdInput.value.trim()) runSearch(cmdInput.value);
  });
  document.getElementById("cmd-trigger").addEventListener("click", openCmd);
  cmdBackdrop.addEventListener("click", (e) => {
    if (e.target === cmdBackdrop) closeCmd();
  });
  cmdInput.addEventListener("input", () => {
    clearTimeout(state.searchTimer);
    const inputLedger = state.ledgerId;
    state.searchTimer = setTimeout(() => {
      if (state.ledgerId !== inputLedger || cmdBackdrop.classList.contains("hidden")) return;
      runSearch(cmdInput.value);
    }, 180);
  });
  cmdInput.addEventListener("keydown", (e) => {
    const rows = Array.from(document.querySelectorAll("#cmd-results .doc-row"));
    if (!rows.length) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      rows.forEach((r) => r.classList.remove("active"));
      state.cmdIdx = (state.cmdIdx + (e.key === "ArrowDown" ? 1 : rows.length - 1)) % rows.length;
      rows[state.cmdIdx].classList.add("active");
      rows[state.cmdIdx].scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && state.cmdIdx >= 0 && rows[state.cmdIdx]) {
      e.preventDefault();
      rows[state.cmdIdx].click();
    }
  });

  document.getElementById("rail-toggle")?.addEventListener("click", () => {
    const rail = document.getElementById("account-rail");
    const bd = document.getElementById("rail-backdrop");
    const isOpen = rail?.classList.toggle("open");
    bd?.classList.toggle("open", Boolean(isOpen));
    document.getElementById("rail-toggle")?.setAttribute("aria-expanded", String(Boolean(isOpen)));
  });
  document.getElementById("rail-backdrop")?.addEventListener("click", closeMobileRail);

  const kbdHint = shortcutHint(navigator.userAgentData?.platform || navigator.platform || "");
  const cmdKbd = document.getElementById("cmd-kbd");
  if (cmdKbd) cmdKbd.textContent = kbdHint;
  document.getElementById("cmd-trigger")?.setAttribute("aria-label", `Search documents (${kbdHint.replace("⌘", "Cmd+").replace(" ", "+")})`);
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmd();
    } else if (e.key === "Escape") {
      if (closeTopModal()) return;
      cmdBackdrop.classList.add("hidden");
      document.getElementById("upload-backdrop")?.classList.add("hidden");
      document.getElementById("new-account-backdrop")?.classList.add("hidden");
      document.getElementById("rules-backdrop")?.classList.add("hidden");
      document.getElementById("move-doc-backdrop")?.classList.add("hidden");
      closeCustomRangeModal();
      state.newAccountCallback = null;
      closeMobileRail();
    } else if (!["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName) && (e.key === "n" || e.key === "p")) {
      const marks = Array.from(document.querySelectorAll(".hit-mark")).filter((m) => !m.closest(".hidden"));
      if (marks.length) {
        marks.forEach((m) => m.classList.remove("active"));
        state.hitIdx = (state.hitIdx + (e.key === "n" ? 1 : marks.length - 1)) % marks.length;
        const targetMark = marks[state.hitIdx];
        const lazyParent = targetMark.closest("details.lazy-sec");
        if (lazyParent && !lazyParent.open) lazyParent.open = true;
        targetMark.classList.add("active");
        targetMark.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }
  });

  const upBackdrop = document.getElementById("upload-backdrop");
  const upFileInput = document.getElementById("upload-file-input");
  const upDropzone = document.getElementById("upload-dropzone");
  const upPeriodInput = document.getElementById("upload-period-input");
  const upFileSummary = document.getElementById("upload-file-summary");
  const syncUploadFileSummary = () => {
    const files = upFileInput?.files ? Array.from(upFileInput.files) : [];
    const multi = files.length > 1;
    if (upPeriodInput) {
      upPeriodInput.disabled = multi;
      if (multi) upPeriodInput.value = "";
    }
    if (upFileSummary) {
      if (files.length) {
        upFileSummary.textContent = multi
          ? `${files.length} files selected (Period auto-detected per file)`
          : files[0].name;
        upFileSummary.classList.remove("hidden");
      } else {
        upFileSummary.textContent = "";
        upFileSummary.classList.add("hidden");
      }
    }
  };
  upFileInput?.addEventListener("change", syncUploadFileSummary);
  upDropzone?.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    upDropzone.classList.add("drag-over");
  });
  upDropzone?.addEventListener("dragleave", () => upDropzone.classList.remove("drag-over"));
  upDropzone?.addEventListener("drop", (ev) => {
    ev.preventDefault();
    upDropzone.classList.remove("drag-over");
    if (upFileInput && ev.dataTransfer?.files?.length) {
      upFileInput.files = ev.dataTransfer.files;
      syncUploadFileSummary();
    }
  });
  let uploadModalLedgerId = "";
  let uploadSessionSeq = 0;
  let uploadInFlightSeq = 0;
  const resetUploadDraft = ({ clearFiles = true } = {}) => {
    uploadSessionSeq += 1;
    uploadModalLedgerId = "";
    resetUploadFormState({ clearFiles });
    const form = document.getElementById("upload-form");
    const sel = document.getElementById("upload-account-select");
    const provInput = document.getElementById("upload-provider-input");
    const scopeSelect = document.getElementById("upload-scope-select");
    if (sel?.dataset) delete sel.dataset.requiresAccountReselect;
    if (provInput?.dataset) delete provInput.dataset.userEdited;
    if (scopeSelect?.dataset) delete scopeSelect.dataset.userEdited;
    const submitBtn = form?.querySelector?.('button[type="submit"]') || null;
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = "Store in CAS";
    }
    syncUploadFileSummary();
  };
  hooks.resetUploadDraft = resetUploadDraft;
  const closeUploadModal = () => {
    resetUploadDraft();
    upBackdrop.classList.add("hidden");
    popModal("upload-backdrop");
  };
  const openUploadModal = () => {
    resetUploadDraft();
    uploadModalLedgerId = state.ledgerId;
    populateUploadModalAccounts(state.selectedAccountId);
    syncUploadFileSummary();
    upBackdrop.classList.remove("hidden");
    pushModal("upload-backdrop", closeUploadModal);
    upFileInput?.focus();
  };
  hooks.openUploadModal = openUploadModal;
  document.getElementById("upload-btn").addEventListener("click", openUploadModal);
  document.getElementById("mobile-upload-btn")?.addEventListener("click", () => {
    const more = document.getElementById("mobile-more-menu");
    if (more) more.open = false;
    openUploadModal();
  });
  document.getElementById("upload-account-select").addEventListener("change", () => syncUploadDefaultsFromSelect());
  document.getElementById("upload-scope-select")?.addEventListener("change", (ev) => {
    if (ev.currentTarget?.dataset) ev.currentTarget.dataset.userEdited = "1";
  });
  const markUploadProviderEdited = (ev) => {
    if (ev.currentTarget?.dataset) ev.currentTarget.dataset.userEdited = "1";
  };
  document.getElementById("upload-provider-input")?.addEventListener("input", markUploadProviderEdited);
  document.getElementById("upload-provider-input")?.addEventListener("change", markUploadProviderEdited);
  document.getElementById("upload-close").addEventListener("click", closeUploadModal);
  document.getElementById("upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (uploadInFlightSeq && uploadInFlightSeq === uploadSessionSeq) return;
    if (uploadModalLedgerId && uploadModalLedgerId !== state.ledgerId) {
      closeUploadModal();
      return;
    }
    const targetLedgerId = uploadModalLedgerId || state.ledgerId;
    const files = upFileInput?.files ? Array.from(upFileInput.files) : [];
    if (!files.length) return;
    const baseAccount = document.getElementById("upload-account-select")?.value || "";
    const realAccts = getRealAccounts();
    if ((state.accountsLoaded || realAccts.length > 0) && (!baseAccount || !realAccts.some((a) => a.account_id === baseAccount))) {
      showToast("Select an account before uploading", "err");
      return;
    }
    const submitSessionSeq = uploadSessionSeq;
    uploadInFlightSeq = submitSessionSeq;
    const submitBtn = e.target.querySelector('button[type="submit"]');
    const origText = submitBtn ? submitBtn.textContent : "Store in CAS";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = files.length > 1 ? `Uploading ${files.length} files…` : "Uploading…";
    }
    const baseProvider = document.getElementById("upload-provider-input")?.value || "upload";
    const baseScope = document.getElementById("upload-scope-select")?.value || "ledger";
    const basePeriod = files.length === 1 ? (upPeriodInput?.value || "") : "";
    const startLedger = String(state.ledgerId || "");
    const startBootSeq = _bootSeq;
    const isStaleUpload = () => _bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger;
    let okCount = 0;
    try {
      for (const f of files) {
        if (isStaleUpload()) break;
        const fd = new FormData();
        fd.set("file", f);
        fd.set("account_id", baseAccount);
        fd.set("provider", baseProvider);
        fd.set("owner_scope", baseScope);
        if (basePeriod) fd.set("period", basePeriod);
        fd.set("ledger_id", targetLedgerId || startLedger);
        await api("/api/upload", { method: "POST", body: fd });
        okCount += 1;
        if (isStaleUpload()) break;
      }
      if (isStaleUpload()) return;
      if (uploadSessionSeq === submitSessionSeq && state.ledgerId === targetLedgerId) {
        e.target.reset();
        syncUploadFileSummary();
        closeUploadModal();
      }
      showToast(okCount > 1 ? `${okCount} documents archived in CAS` : "Document archived in CAS", "ok");
      if (state.ledgerId === targetLedgerId) {
        await refreshDataInPlace({ totalNew: okCount });
      }
    } catch (err) {
      if (isStaleUpload()) return;
      if (okCount > 0) {
        showToast(`${okCount} of ${files.length} archived; remaining upload failed (${err.message || err.status})`, "warn");
        if (state.ledgerId === targetLedgerId) {
          await refreshDataInPlace({ totalNew: okCount });
        }
      } else {
        showToast(`Upload failed (${err.message || err.status})`, "err");
      }
    } finally {
      if (uploadInFlightSeq === submitSessionSeq) {
        uploadInFlightSeq = 0;
      }
      if (uploadSessionSeq === submitSessionSeq && submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  });

  document.getElementById("new-account-btn")?.addEventListener("click", () => {
    closeMobileRail();
    openNewAccountModal();
  });

  const newAcctBackdrop = document.getElementById("new-account-backdrop");
  const closeNewAcctModal = () => {
    newAcctBackdrop?.classList.add("hidden");
    state.newAccountCallback = null;
    popModal("new-account-backdrop");
  };
  document.getElementById("new-account-close")?.addEventListener("click", closeNewAcctModal);
  document.getElementById("new-account-cancel")?.addEventListener("click", closeNewAcctModal);
  newAcctBackdrop?.addEventListener("click", (e) => {
    if (e.target === newAcctBackdrop) closeNewAcctModal();
  });
  document.getElementById("new-acct-provider")?.addEventListener("input", syncNewAccountProviderControls);
  document.getElementById("new-acct-provider")?.addEventListener("change", syncNewAccountProviderControls);
  const markNewAcctChannelEdited = (ev) => {
    if (ev?.currentTarget) ev.currentTarget.dataset.userEdited = "1";
  };
  document.getElementById("new-acct-channel")?.addEventListener("input", markNewAcctChannelEdited);
  document.getElementById("new-acct-channel")?.addEventListener("change", markNewAcctChannelEdited);

  document.getElementById("new-account-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("new-account-error");
    const submitBtn = document.getElementById("new-account-submit");
    if (errBox) {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }
    const startLedger = String(state.ledgerId || "");
    const startBootSeq = _bootSeq;
    const isStaleCreate = () => _bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger;
    const fd = new FormData(e.target);
    const payload = {
      ledger_id: startLedger,
      institution: String(fd.get("institution") || "").trim(),
      display_name: String(fd.get("display_name") || "").trim(),
      account_class: String(fd.get("account_class") || "other"),
      owner_scope: String(fd.get("owner_scope") || "ledger"),
      currency: String(fd.get("currency") || "EUR").trim().toUpperCase(),
      provider: String(fd.get("provider") || "").trim(),
      primary_channel: String(fd.get("primary_channel") || "upload"),
      cadence: String(fd.get("close_cadence") || "monthly"),
      close_cadence: String(fd.get("close_cadence") || "monthly"),
      lag_months: Number.parseInt(String(fd.get("lag_months") || "0"), 10) || 0,
    };
    const customId = String(fd.get("account_id") || "").trim();
    if (customId) payload.account_id = customId;
    const fetchOpts = collectProviderOptionsFromContainer(document.getElementById("new-acct-fetch-options"));
    if (Object.keys(fetchOpts).length) payload.fetch_options = fetchOpts;
    const arWrap = document.getElementById("new-acct-autoroute-wrap");
    const arCb = document.getElementById("new-acct-autoroute");
    if (arWrap && !arWrap.classList.contains("hidden") && arCb?.checked) {
      payload.auto_route_provider = true;
    }

    const origText = submitBtn ? submitBtn.textContent : "Create Account";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Creating…";
    }
    try {
      const res = await api("/api/accounts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (isStaleCreate()) return;
      const createdAcct = res?.account || payload;
      await refreshAccountsAndRail();
      if (isStaleCreate()) return;
      const cb = state.newAccountCallback;
      closeNewAcctModal();
      const suffix = res?.routing_rule
        ? " (auto-routing enabled)"
        : (res?.auto_route_skipped === "conflict" ? " (auto-route skipped — another rule already matches this provider)" : "");
      showToast(`Account "${createdAcct.display_name || createdAcct.account_id}" created${suffix}`);
      if (cb) cb(createdAcct);
    } catch (err) {
      if (isStaleCreate()) return;
      const msg = err.message || `HTTP ${err.status}`;
      if (errBox) {
        errBox.textContent = msg;
        errBox.classList.remove("hidden");
      }
      showToast(`Could not create account: ${msg}`);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  });

  const rulesBackdrop = document.getElementById("rules-backdrop");
  const closeRulesModal = () => {
    rulesBackdrop?.classList.add("hidden");
    popModal("rules-backdrop");
  };
  document.getElementById("rules-close")?.addEventListener("click", closeRulesModal);
  rulesBackdrop?.addEventListener("click", (e) => {
    if (e.target === rulesBackdrop) closeRulesModal();
  });

  const scheduleBackdrop = document.getElementById("schedule-backdrop");
  const scheduleForm = document.getElementById("schedule-form");
  const scheduleSubtitle = document.getElementById("schedule-subtitle");
  const scheduleLagSection = document.getElementById("schedule-lag-section");
  const scheduleLagInput = document.getElementById("schedule-lag-input");
  const scheduleDisplayName = document.getElementById("schedule-display-name");
  const scheduleInstitution = document.getElementById("schedule-institution");
  const scheduleChannel = document.getElementById("schedule-channel");
  const scheduleStatus = document.getElementById("schedule-status");
  const schedulePreview = document.getElementById("schedule-preview");
  const scheduleError = document.getElementById("schedule-error");
  const scheduleSubmit = document.getElementById("schedule-submit");
  const scheduleDeleteBtn = document.getElementById("schedule-delete-btn");
  let scheduleAcctId = null;
  let scheduleCadence = "monthly";
  let schedulePreviewSeq = 0;

  const resetScheduleDeleteBtn = () => {
    if (!scheduleDeleteBtn) return;
    scheduleDeleteBtn.dataset.armed = "";
    scheduleDeleteBtn.disabled = false;
    scheduleDeleteBtn.textContent = "Delete empty account";
  };

  let scheduleModalSeq = 0;

  const closeScheduleModal = () => {
    scheduleBackdrop?.classList.add("hidden");
    scheduleAcctId = null;
    scheduleModalSeq += 1;
    schedulePreviewSeq += 1;
    if (scheduleSubmit) {
      scheduleSubmit.disabled = false;
      scheduleSubmit.textContent = "Save Changes";
    }
    resetScheduleDeleteBtn();
    popModal("schedule-backdrop");
  };

  const syncScheduleControls = () => {
    document.querySelectorAll("[data-sched-cadence]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.schedCadence === scheduleCadence);
    });
    const isOnDemand = scheduleCadence === "on_demand";
    scheduleLagSection?.classList.toggle("hidden", isOnDemand);
    const lagVal = isOnDemand ? 0 : Math.max(0, Math.min(36, Number.parseInt(String(scheduleLagInput?.value || "0"), 10) || 0));
    document.querySelectorAll("[data-sched-lag]").forEach((btn) => {
      btn.classList.toggle("active", Number(btn.dataset.schedLag) === lagVal);
    });
  };

  const refreshSchedulePreview = async () => {
    if (!scheduleAcctId || !schedulePreview) return;
    const seq = ++schedulePreviewSeq;
    const lagVal = scheduleCadence === "on_demand"
      ? 0
      : Math.max(0, Math.min(36, Number.parseInt(String(scheduleLagInput?.value || "0"), 10) || 0));
    schedulePreview.textContent = "Calculating preview…";
    try {
      const cleanChannel = String(scheduleChannel?.value || "").trim();
      const res = await api(`/api/accounts/${encodeURIComponent(scheduleAcctId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ledger_id: state.ledgerId,
          cadence: scheduleCadence,
          lag_months: lagVal,
          primary_channel: cleanChannel || undefined,
          status: scheduleStatus?.value || undefined,
          dry_run: true,
        }),
      });
      if (seq !== schedulePreviewSeq) return;
      const cov = res?.coverage;
      if (!cov) {
        schedulePreview.textContent = "Preview unavailable.";
        return;
      }
      const stLabel = fmtStatus(cov.coverage_status || "current");
      const through = cov.evidence_through ? `through ${cov.evidence_through}` : "no close-eligible docs yet";
      const duePart = cov.next_due_on
        ? `${(cov.coverage_status === "due" || cov.coverage_status === "missing") ? "Due" : "Next due"} ${cov.next_due_on}${cov.next_due_period_end ? ` (period ${cov.next_due_period_end.slice(0, 7)})` : ""}`
        : "No recurring due date";
      schedulePreview.innerHTML = `<b>Preview:</b> <span class="badge ${esc(cov.coverage_status || "current")}">${esc(stLabel)}</span> · ${esc(through)} · <b>${esc(duePart)}</b>`;
    } catch (err) {
      if (seq !== schedulePreviewSeq) return;
      schedulePreview.textContent = `Preview failed: ${err.message || `HTTP ${err.status}`}`;
    }
  };

  const openScheduleModal = (acctId) => {
    const cov = state.coverageMap.get(acctId);
    const acct = state.accounts.find((a) => a.account_id === acctId) || cov;
    if (!acct) return;
    scheduleAcctId = acctId;
    scheduleModalSeq += 1;
    if (scheduleSubmit) {
      scheduleSubmit.disabled = false;
      scheduleSubmit.textContent = "Save Changes";
    }
    const rawCad = String(cov?.cadence || acct.close_cadence || "monthly").trim().toLowerCase();
    scheduleCadence = (rawCad === "ad_hoc" || rawCad === "none") ? "on_demand" : rawCad;
    if (!["monthly", "quarterly", "annual", "on_demand"].includes(scheduleCadence)) {
      scheduleCadence = "monthly";
    }
    const curLag = Number(cov?.lag_months ?? acct.lag_months ?? 0) || 0;
    if (scheduleLagInput) scheduleLagInput.value = String(scheduleCadence === "on_demand" ? 0 : curLag);
    if (scheduleDisplayName) scheduleDisplayName.value = String(acct.display_name || "");
    if (scheduleInstitution) scheduleInstitution.value = String(acct.institution || "");
    if (scheduleChannel) scheduleChannel.value = String(acct.channel || "upload");
    if (scheduleStatus) scheduleStatus.value = String(acct.status || "active") === "closed" ? "closed" : "active";
    if (scheduleSubtitle) {
      scheduleSubtitle.textContent = `${acct.display_name || acctId} (${acct.institution || acctId})`;
    }
    if (scheduleError) {
      scheduleError.textContent = "";
      scheduleError.classList.add("hidden");
    }
    resetScheduleDeleteBtn();
    if (scheduleDeleteBtn) {
      const docCount = Number(acct.doc_count ?? cov?.doc_count ?? 0) || 0;
      const canDelete = canEditLedger() && !String(acctId || "").startsWith("unmapped:") && docCount === 0;
      scheduleDeleteBtn.classList.toggle("hidden", !canDelete);
    }
    const optWrap = document.getElementById("schedule-fetch-options-wrap");
    const optHost = document.getElementById("schedule-fetch-options");
    if (optWrap && optHost) {
      const optsHtml = renderProviderOptionsFieldsHtml(acct.provider, acct.fetch_options || {}, "sched-opt");
      if (optsHtml) {
        optHost.innerHTML = optsHtml;
        optWrap.classList.remove("hidden");
      } else {
        optHost.innerHTML = "";
        optWrap.classList.add("hidden");
      }
    }
    syncScheduleControls();
    scheduleBackdrop?.classList.remove("hidden");
    pushModal("schedule-backdrop", closeScheduleModal);
    refreshSchedulePreview();
  };
  hooks.openScheduleModal = openScheduleModal;

  document.getElementById("schedule-close")?.addEventListener("click", closeScheduleModal);
  document.getElementById("schedule-cancel")?.addEventListener("click", closeScheduleModal);
  scheduleDeleteBtn?.addEventListener("click", async () => {
    const targetAcctId = scheduleAcctId;
    if (!targetAcctId) return;
    if (scheduleDeleteBtn.dataset.armed !== "1") {
      scheduleDeleteBtn.dataset.armed = "1";
      scheduleDeleteBtn.textContent = "Confirm delete?";
      return;
    }
    scheduleDeleteBtn.disabled = true;
    scheduleDeleteBtn.textContent = "Deleting…";
    if (scheduleError) {
      scheduleError.textContent = "";
      scheduleError.classList.add("hidden");
    }
    const startLedger = String(state.ledgerId || "");
    const startBootSeq = _bootSeq;
    const startLedgerQ = `ledger_id=${encodeURIComponent(startLedger || "financial")}`;
    try {
      await api(`/api/accounts/${encodeURIComponent(targetAcctId)}?${startLedgerQ}`, {
        method: "DELETE",
      });
      if (_bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger) return;
      if (state.selectedAccountId === targetAcctId) {
        state.selectedAccountId = null;
        history.pushState({ ledgerId: state.ledgerId }, "", workspaceRootUrl());
      }
      if (scheduleAcctId === targetAcctId) closeScheduleModal();
      showToast("Account deleted");
      await refreshDataInPlace();
    } catch (err) {
      if (_bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger) return;
      const msg = err.message || `HTTP ${err.status}`;
      resetScheduleDeleteBtn();
      if (scheduleAcctId === targetAcctId && scheduleError) {
        scheduleError.textContent = msg;
        scheduleError.classList.remove("hidden");
      }
      showToast(`Could not delete account: ${msg}`);
    }
  });
  scheduleBackdrop?.addEventListener("click", (e) => {
    if (e.target === scheduleBackdrop) closeScheduleModal();
  });
  document.querySelectorAll("[data-sched-cadence]").forEach((btn) => {
    btn.addEventListener("click", () => {
      scheduleCadence = btn.dataset.schedCadence || "monthly";
      if (scheduleCadence === "on_demand" && scheduleLagInput) scheduleLagInput.value = "0";
      syncScheduleControls();
      refreshSchedulePreview();
    });
  });
  document.querySelectorAll("[data-sched-lag]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (scheduleLagInput) scheduleLagInput.value = String(btn.dataset.schedLag || "0");
      syncScheduleControls();
      refreshSchedulePreview();
    });
  });
  scheduleLagInput?.addEventListener("input", () => {
    syncScheduleControls();
    refreshSchedulePreview();
  });
  scheduleChannel?.addEventListener("change", () => {
    refreshSchedulePreview();
  });
  scheduleStatus?.addEventListener("change", () => {
    refreshSchedulePreview();
  });
  scheduleForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const targetAcctId = scheduleAcctId;
    if (!targetAcctId) return;
    if (scheduleError) {
      scheduleError.textContent = "";
      scheduleError.classList.add("hidden");
    }
    resetScheduleDeleteBtn();
    const lagVal = scheduleCadence === "on_demand"
      ? 0
      : Math.max(0, Math.min(36, Number.parseInt(String(scheduleLagInput?.value || "0"), 10) || 0));
    const origText = scheduleSubmit ? scheduleSubmit.textContent : "Save Changes";
    if (scheduleSubmit) {
      scheduleSubmit.disabled = true;
      scheduleSubmit.textContent = "Saving…";
    }
    const startLedger = String(state.ledgerId || "");
    const startBootSeq = _bootSeq;
    const modalSeq = scheduleModalSeq;
    try {
      const optWrap = document.getElementById("schedule-fetch-options-wrap");
      const optHost = document.getElementById("schedule-fetch-options");
      const patchPayload = {
        ledger_id: startLedger,
        cadence: scheduleCadence,
        lag_months: lagVal,
      };
      const cleanDisplayName = String(scheduleDisplayName?.value || "").trim();
      const cleanInstitution = String(scheduleInstitution?.value || "").trim();
      const cleanChannel = String(scheduleChannel?.value || "").trim();
      const cleanStatus = String(scheduleStatus?.value || "").trim().toLowerCase();
      if (cleanDisplayName) patchPayload.display_name = cleanDisplayName;
      if (cleanInstitution) patchPayload.institution = cleanInstitution;
      if (cleanChannel) patchPayload.primary_channel = cleanChannel;
      if (cleanStatus === "active" || cleanStatus === "closed") patchPayload.status = cleanStatus;
      if (optWrap && !optWrap.classList.contains("hidden") && optHost) {
        patchPayload.fetch_options = collectProviderOptionsFromContainer(optHost);
      }
      const res = await api(`/api/accounts/${encodeURIComponent(targetAcctId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patchPayload),
      });
      if (_bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger) return;
      const updatedCov = res?.coverage;
      const updatedAcct = res?.account;
      if (updatedAcct) {
        const idx = state.accounts.findIndex((a) => a.account_id === targetAcctId);
        if (idx >= 0) state.accounts[idx] = { ...state.accounts[idx], ...updatedAcct };
      }
      if (updatedCov) {
        state.coverageMap.set(targetAcctId, updatedCov);
        if (state.coverage && Array.isArray(state.coverage.rows)) {
          const rIdx = state.coverage.rows.findIndex((r) => r.account_id === targetAcctId);
          if (rIdx >= 0) state.coverage.rows[rIdx] = updatedCov;
        }
      }
      renderRail();
      if (state.tab === "coverage" && state.coverage && state.feeds) {
        renderCoverage(state.coverage, state.feeds);
      } else if (state.selectedAccountId === targetAcctId) {
        await renderCurrentWorkspace();
      }
      if (_bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger) return;
      if (scheduleModalSeq === modalSeq && scheduleAcctId === targetAcctId) closeScheduleModal();
      showToast("Account settings updated");
    } catch (err) {
      if (_bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger) return;
      const msg = err.message || `HTTP ${err.status}`;
      if (scheduleModalSeq === modalSeq && scheduleAcctId === targetAcctId && scheduleError) {
        scheduleError.textContent = msg;
        scheduleError.classList.remove("hidden");
      }
      showToast(`Could not update account settings: ${msg}`);
    } finally {
      if (scheduleSubmit && scheduleModalSeq === modalSeq) {
        scheduleSubmit.disabled = false;
        scheduleSubmit.textContent = origText;
      }
    }
  });

  const moveBackdrop = document.getElementById("move-doc-backdrop");
  const closeMoveModal = () => {
    moveBackdrop?.classList.add("hidden");
    state.moveDocContext = null;
    const submitBtn = document.getElementById("move-doc-submit");
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = "Save Changes";
    }
    popModal("move-doc-backdrop");
  };
  document.getElementById("move-doc-close")?.addEventListener("click", closeMoveModal);
  document.getElementById("move-doc-cancel")?.addEventListener("click", closeMoveModal);
  moveBackdrop?.addEventListener("click", (e) => {
    if (e.target === moveBackdrop) closeMoveModal();
  });
  document.getElementById("move-doc-account-select")?.addEventListener("change", (e) => {
    const sel = e.currentTarget;
    const ctx = state.moveDocContext;
    if (!ctx) return;
    if (sel.value === "__new__") {
      sel.value = ctx.lastValidAccount || "";
      const provSlug = String(ctx.prov?.provider || ctx.doc?.provider || "").trim();
      openNewAccountModal({
        provider: provSlug,
        institution: PROVIDER_LABELS[provSlug] || "",
        onCreated: (createdAcct) => {
          const newId = createdAcct?.account_id || "";
          sel.innerHTML = buildAccountSelectOptionsHtml(newId, {
            includeNewOption: true,
            includePlaceholder: false,
            includeClosed: true,
          });
          ctx.lastValidAccount = newId;
          const isPromote = Boolean(createdAcct && createdAcct.owner_scope === "ledger" && ctx.doc.owner_scope === "private");
          document.getElementById("move-doc-share-note")?.classList.toggle("hidden", !isPromote);
          syncMoveDocSubaccountPicker(newId, ctx.doc);
        },
      });
      return;
    }
    ctx.lastValidAccount = sel.value;
    const targetAcct = getRealAccounts().find((a) => a.account_id === sel.value);
    const isPromote = Boolean(targetAcct && targetAcct.owner_scope === "ledger" && ctx.doc.owner_scope === "private");
    document.getElementById("move-doc-share-note")?.classList.toggle("hidden", !isPromote);
    syncMoveDocSubaccountPicker(sel.value, ctx.doc);
  });
  document.getElementById("move-doc-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const ctx = state.moveDocContext;
    if (!ctx?.doc) return;
    const errBox = document.getElementById("move-doc-error");
    const submitBtn = document.getElementById("move-doc-submit");
    if (errBox) {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }
    const targetAccountId = document.getElementById("move-doc-account-select").value;
    const artifactFamily = document.getElementById("move-doc-family-select").value;
    const accountingRole = document.getElementById("move-doc-role-select").value;
    const periodStart = (document.getElementById("move-doc-period-start")?.value || "").trim();
    const periodEnd = (document.getElementById("move-doc-period-end")?.value || "").trim();
    const confirmShareCb = document.getElementById("move-doc-confirm-share");
    const saveRuleCb = document.getElementById("move-doc-save-rule");
    const saveRule = Boolean(saveRuleCb && !saveRuleCb.closest(".hidden") && saveRuleCb.checked && Object.keys(ctx.matchers || {}).length > 0);
    if (!targetAccountId || targetAccountId === "__new__") {
      if (errBox) {
        errBox.textContent = "Please select a target account.";
        errBox.classList.remove("hidden");
      }
      return;
    }
    const targetAcct = getRealAccounts().find((a) => a.account_id === targetAccountId);
    const needsShareConfirm = Boolean(targetAcct && targetAcct.owner_scope === "ledger" && ctx.doc.owner_scope === "private");
    const confirmShare = Boolean(confirmShareCb?.checked);
    if (needsShareConfirm && !confirmShare) {
      if (errBox) {
        errBox.textContent = `Please confirm sharing this private document with the ${sharedTargetNoun()}.`;
        errBox.classList.remove("hidden");
      }
      return;
    }
    const startLedger = String(state.ledgerId || "");
    const startBootSeq = _bootSeq;
    const startCtx = ctx;
    const isStaleMove = () => _bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger;
    const patchBody = {
      ledger_id: startLedger,
      expected_source_ledger_id: startLedger,
      account_id: targetAccountId,
      artifact_family: artifactFamily,
      accounting_role: accountingRole,
      confirm_share: confirmShare,
    };
    if (periodStart !== (ctx.doc.period_start || "")) patchBody.period_start = periodStart || null;
    if (periodEnd !== (ctx.doc.period_end || "")) patchBody.period_end = periodEnd || null;
    const subWrap = document.getElementById("move-doc-subacct-wrap");
    const subSel = document.getElementById("move-doc-subacct-select");
    if (subWrap && !subWrap.classList.contains("hidden") && subSel && subSel.value !== "__keep__") {
      const changed = subSel.value !== ctx.initialSubaccountKey || targetAccountId !== ctx.doc.account_id;
      const subPayload = ctx.subaccountPayloadByKey?.get(subSel.value);
      if (changed && subPayload) Object.assign(patchBody, subPayload);
    }
    const origText = submitBtn ? submitBtn.textContent : "Save Changes";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Saving…";
    }
    try {
      let merged = false;
      let skipped = false;
      const isUnmapped = String(ctx.doc.account_id || "").startsWith("unmapped:");
      if (isUnmapped && saveRule) {
        const ruleRes = await api(`/api/accounts/${encodeURIComponent(targetAccountId)}/rules`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ledger_id: startLedger,
            ...ctx.matchers,
            artifact_family: artifactFamily,
            accounting_role: accountingRole,
            apply_to_unmapped: true,
            confirm_share: confirmShare,
          }),
        });
        if (isStaleMove()) return;
        const applied = Number(ruleRes?.applied_count ?? 0);
        const mergedCnt = Number(ruleRes?.merged_count ?? 0);
        const hasPerDocLists =
          Array.isArray(ruleRes?.applied_document_ids) ||
          Array.isArray(ruleRes?.merged_document_ids) ||
          Array.isArray(ruleRes?.merged_source_document_ids) ||
          Array.isArray(ruleRes?.skipped_document_ids) ||
          Array.isArray(ruleRes?.skipped_pinned_document_ids);
        const appliedIds = Array.isArray(ruleRes?.applied_document_ids) ? ruleRes.applied_document_ids : [];
        const mergedIds = Array.isArray(ruleRes?.merged_document_ids) ? ruleRes.merged_document_ids : [];
        const mergedSourceIds = Array.isArray(ruleRes?.merged_source_document_ids) ? ruleRes.merged_source_document_ids : [];
        const mergedMap = ruleRes?.merged_document_map && typeof ruleRes.merged_document_map === "object"
          ? ruleRes.merged_document_map
          : null;
        const skippedIds = Array.isArray(ruleRes?.skipped_document_ids)
          ? ruleRes.skipped_document_ids
          : (Array.isArray(ruleRes?.skipped_pinned_document_ids) ? ruleRes.skipped_pinned_document_ids : []);
        const docIdStr = ctx.doc.document_id;
        const docApplied = appliedIds.includes(docIdStr);
        const docMerged =
          mergedSourceIds.includes(docIdStr) ||
          mergedIds.includes(docIdStr) ||
          Boolean(mergedMap && Object.prototype.hasOwnProperty.call(mergedMap, docIdStr));
        const docSkipped = skippedIds.includes(docIdStr);
        merged = hasPerDocLists ? docMerged : mergedCnt > 0;
        skipped = docSkipped;
        const hasExplicitPlacement = "subaccount_ids" in patchBody || "placement_scope" in patchBody;
        const hasPeriodEdit = "period_start" in patchBody || "period_end" in patchBody;
        if (docSkipped) {
          showToast("Rule saved · document was skipped (pinned or already moved)");
        } else if (docApplied) {
          if (hasExplicitPlacement || hasPeriodEdit) {
            const patchRes = await api(`/api/documents/${encodeURIComponent(docIdStr)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ...patchBody, expected_source_account_id: targetAccountId }),
            });
            if (isStaleMove()) return;
            merged = Boolean(patchRes?.merged);
          }
          showToast(`Rule saved: ${applied} applied, ${mergedCnt} merged`);
        } else if (!merged) {
          const patchRes = await api(`/api/documents/${encodeURIComponent(docIdStr)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ...patchBody, require_unmapped: true }),
          });
          if (isStaleMove()) return;
          merged = Boolean(patchRes?.merged);
          showToast(`Rule saved: ${applied} applied, ${mergedCnt} merged`);
        } else if (hasExplicitPlacement || hasPeriodEdit) {
          const survivorId = String(
            (mergedMap && mergedMap[docIdStr]) || (mergedIds.length === 1 ? mergedIds[0] : "") || ""
          ).trim();
          if (survivorId) {
            const survivorPatchBody = {
              ledger_id: startLedger,
              expected_source_ledger_id: startLedger,
              expected_source_account_id: targetAccountId,
              account_id: targetAccountId,
              confirm_share: confirmShare,
            };
            if ("period_start" in patchBody) survivorPatchBody.period_start = patchBody.period_start;
            if ("period_end" in patchBody) survivorPatchBody.period_end = patchBody.period_end;
            if ("subaccount_ids" in patchBody) survivorPatchBody.subaccount_ids = patchBody.subaccount_ids;
            if ("placement_scope" in patchBody) survivorPatchBody.placement_scope = patchBody.placement_scope;
            await api(`/api/documents/${encodeURIComponent(survivorId)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(survivorPatchBody),
            });
            if (isStaleMove()) return;
            showToast(`Rule saved: ${applied} applied, ${mergedCnt} merged · edits applied to existing record`);
          } else {
            showToast(
              `Rule saved: ${applied} applied, ${mergedCnt} merged · open existing record to apply period/subaccount edits`,
              "warn"
            );
          }
        } else {
          showToast(`Rule saved: ${applied} applied, ${mergedCnt} merged`);
        }
      } else {
        const patchRes = await api(`/api/documents/${encodeURIComponent(ctx.doc.document_id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(
            isUnmapped
              ? { ...patchBody, require_unmapped: true }
              : { ...patchBody, expected_source_account_id: ctx.doc.account_id }
          ),
        });
        if (isStaleMove()) return;
        merged = Boolean(patchRes?.merged);
        if (saveRule) {
          const ruleRes = await api(`/api/accounts/${encodeURIComponent(targetAccountId)}/rules`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ledger_id: startLedger,
              ...ctx.matchers,
              artifact_family: artifactFamily,
              accounting_role: accountingRole,
              apply_to_unmapped: true,
              confirm_share: confirmShare,
            }),
          });
          if (isStaleMove()) return;
          showToast(`Document updated · rule saved (${ruleRes?.applied_count ?? 0} applied)`);
        } else {
          showToast(merged ? "Document merged with existing record" : "Document updated");
        }
      }
      if (isStaleMove()) return;
      const docId = ctx.doc.document_id;
      if (state.moveDocContext === startCtx) closeMoveModal();
      await refreshAccountsAndRail();
      if (isStaleMove()) return;
      if (merged || skipped) {
        if (state.triageMode) {
          openTriageWorkspace(true);
        } else if (merged) {
          state.selectedAccountId = targetAccountId;
          state.legFilter = "";
          state.activeDocId = null;
          pushAccountUrl();
          renderRail();
          await renderCurrentWorkspace();
        } else {
          renderRail();
          await renderCurrentWorkspace();
        }
      } else {
        await openDocument(docId, false);
      }
    } catch (err) {
      if (isStaleMove()) return;
      let msg = err.message || `HTTP ${err.status}`;
      if (err.status === 409) {
        const conflictAcct = err.body?.conflicting_account_id;
        msg = err.body?.detail || "Routing rule conflict";
        if (conflictAcct && !msg.includes(conflictAcct)) {
          msg += ` (conflicts with account: ${conflictAcct})`;
        }
      }
      if (errBox && state.moveDocContext === startCtx) {
        errBox.textContent = msg;
        errBox.classList.remove("hidden");
      }
      showToast(msg);
    } finally {
      if (submitBtn && state.moveDocContext === startCtx) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  });

  window.addEventListener("popstate", (ev) => {
    const urlLedger = String(new URLSearchParams(window.location.search).get("ledger_id") || "").trim().toLowerCase();
    const stateLedger = String(ev.state?.ledgerId || "").trim().toLowerCase();
    const defaultLedger = String(state.me?.default_ledger_id || state.ledgers?.[0]?.ledger_id || "").trim().toLowerCase();
    const targetLedger = urlLedger || stateLedger || defaultLedger;
    if (targetLedger && (targetLedger !== state.ledgerId || targetLedger !== _bootedLedger)) {
      state.ledgerId = targetLedger;
      state.selectedAccountId = null;
      state.activeDocId = null;
      boot({ isInitialLoad: true }).catch((err) => showToast(`Load failed: ${err.message}`));
      return;
    }
    ++state.renderSeq;
    if (state.activeDocId) {
      state.restoreListKey = `${window.location.pathname}${window.location.search}`;
    }
    routeFromLocation();
  });
  boot({ isInitialLoad: true }).catch((err) => showToast(`Load failed: ${err.message}`));
});


Object.assign(hooks, {
  boot,
  refreshDataInPlace,
  triggerFeedSync,
  renderRail,
  refreshAccountsAndRail,
  renderCurrentWorkspace,
  openDocument,
  openTriageWorkspace,
  openNewAccountModal,
  openAccountRulesModal,
  openMoveDocumentModal,
  openWorkspaceModal,
  openSynciModal,
  pollFetchJobs,
  startVncFetch,
  pushAccountUrl,
  syncTabs,
  syncRoleAndScopeControls,
});
