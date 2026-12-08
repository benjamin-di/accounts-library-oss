import {
  PROVIDER_LABELS,
  api,
  buildAccountSelectOptionsHtml,
  buildAccountUrl,
  buildFamilyOptionsHtml,
  closeTopModal,
  defaultPreviousMonth,
  esc,
  fmtChannel,
  fmtStatus,
  getRealAccounts,
  hooks,
  ledgerParam,
  periodFilterQuery,
  popModal,
  pushAccountUrl,
  pushModal,
  shortcutHint,
  showToast,
  state,
  scrollHost,
} from "./core.js";
import {
  bindCustomRangeModalOnce,
  closeCustomRangeModal,
  pollFetchJobs,
  startVncFetch,
} from "./jobs.js";
import { openAccountRulesModal, openMoveDocumentModal, openNewAccountModal, syncMoveDocSubaccountPicker } from "./triage.js";
import { openDocument } from "./reader.js";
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

export async function refreshDataInPlace({ totalNew = 0 } = {}) {
  const pane = document.getElementById("main-pane");
  const railList = document.getElementById("account-list");
  const host = scrollHost();
  const prevPaneScroll = host ? host.scrollTop : 0;
  const prevRailScroll = railList ? railList.scrollTop : 0;
  const prevClosedOpen = Boolean(pane?.querySelector(".closed-section")?.open);

  const reqs = [
    api(`/api/me?${ledgerParam()}`),
    api(`/api/accounts?${ledgerParam()}`),
    api(`/api/coverage?${ledgerParam()}`),
    api(`/api/feeds?${ledgerParam()}`),
  ];
  if (state.tab === "activity") {
    reqs.push(api(`/api/events?${ledgerParam()}`));
  }
  const [me, accts, cov, feeds, evData] = await Promise.all(reqs);

  state.me = me;
  state.ledgers = me.ledgers || [];
  state.accounts = accts.accounts || [];
  state.coverage = cov;
  state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
  state.coverageStatus = "loaded";
  state.feeds = feeds;

  const cmdPh = document.getElementById("cmd-placeholder");
  if (cmdPh && me.stats?.documents != null) {
    cmdPh.textContent = `Search ${me.stats.documents} documents, amounts, filenames…`;
  }
  renderLedgerSwitcher();
  renderSuiteMenu();
  renderUserMenu();
  populateMetadataDropdowns();
  populateUploadModalAccounts();
  renderRail();
  if (railList) railList.scrollTop = prevRailScroll;

  if (state.tab === "coverage") {
    renderCoverage(cov, feeds);
    const closedEl = pane?.querySelector(".closed-section");
    if (closedEl && prevClosedOpen) closedEl.open = true;
    if (host) host.scrollTop = prevPaneScroll;
  } else if (state.tab === "activity") {
    renderActivityContent(evData?.events || [], feeds);
    if (host) host.scrollTop = prevPaneScroll;
  } else if (totalNew > 0 && !state.activeDocId) {
    await renderCurrentWorkspace();
    if (host) host.scrollTop = prevPaneScroll;
  } else if (!state.activeDocId) {
    refreshAccountHeaderInPlace();
  }
  applySyncButtonStates();
}

export async function triggerFeedSync(sourceName = null, _btn = null) {
  if (sourceName ? isSourceSyncing(sourceName) : (state.syncingAll || state.syncingSources.size > 0)) {
    return;
  }
  if (sourceName) state.syncingSources.add(sourceName);
  else state.syncingAll = true;
  applySyncButtonStates();

  try {
    const body = sourceName ? { source: sourceName } : {};
    const res = await api(`/api/sync/run?${ledgerParam()}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const results = res.results || [];
    const totalNew = results.reduce((acc, r) => acc + (r.ingested || 0), 0);
    const totalFindings = results.reduce((acc, r) => acc + (r.findings || 0), 0);
    const failed = results.filter((r) => r.status === "error" || r.status === "failed" || Boolean(r.error));
    const label = sourceName ? fmtChannel(sourceName) : "All feeds";

    if (failed.length) {
      const failSummary = failed.map((f) => `${fmtChannel(f.source_name)}: ${f.error || f.status}`).join("; ");
      showToast(`${label} sync error — ${failSummary}`, "err");
    } else if (totalFindings > 0) {
      showToast(`${label} synced: ${totalNew} new · ${totalFindings} finding(s)`, "warn");
    } else {
      showToast(`${label} synced: ${totalNew} new document(s)`, totalNew > 0 ? "ok" : "info");
    }

    const touched = sourceName ? [sourceName] : results.map((r) => r.source_name).filter(Boolean);
    touched.forEach((s) => state.justSyncedSources.add(s));
    setTimeout(() => {
      touched.forEach((s) => state.justSyncedSources.delete(s));
      applySyncButtonStates();
    }, 1800);

    await refreshDataInPlace({ totalNew });
  } catch (err) {
    showToast(`Sync failed: ${err.message}`, "err");
  } finally {
    if (sourceName) state.syncingSources.delete(sourceName);
    else state.syncingAll = false;
    applySyncButtonStates();
  }
}


export async function routeFromLocation({ fromBoot = false, prefetched = null, covPromise = null } = {}) {
  const path = window.location.pathname;
  const hash = window.location.hash;
  const qp = new URLSearchParams(window.location.search);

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
    if (covPromise) {
      try {
        const cov = await covPromise;
        state.coverage = cov;
        state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
        state.coverageStatus = "loaded";
        renderRail();
      } catch (_err) {
        // loadCoverage below will fetch/handle error cleanly
      }
    }
    await loadCoverage(++state.renderSeq, { reuseCoverage: fromBoot && Boolean(state.coverage) });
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

export async function boot() {
  const bootLedger = state.ledgerId;
  state.coverageStatus = "loading";
  const prefetched = _buildBootPrefetch();
  const mePromise = api(`/api/me?${ledgerParam()}`);
  const acctsPromise = api(`/api/accounts?${ledgerParam()}`);
  const covPromise = api(`/api/coverage?${ledgerParam()}`);
  covPromise.catch(() => {});

  // Direct /d/<id> links start rendering immediately without waiting for /api/accounts.
  const earlyRoutePromise = prefetched?.docId
    ? routeFromLocation({ fromBoot: true, prefetched, covPromise })
    : null;

  const [me, accts] = await Promise.all([mePromise, acctsPromise]);
  state.me = me;
  state.ledgers = me.ledgers || [];
  state.accounts = accts.accounts || [];

  const cmdPh = document.getElementById("cmd-placeholder");
  if (cmdPh && me.stats?.documents != null) {
    cmdPh.textContent = `Search ${me.stats.documents} documents, amounts, filenames…`;
  }
  renderLedgerSwitcher();
  renderSuiteMenu();
  renderUserMenu();
  populateMetadataDropdowns();
  populateUploadModalAccounts();
  renderRail();

  // Populate coverage asynchronously so account pages never wait on /api/coverage.
  covPromise
    .then((cov) => {
      if (state.ledgerId !== bootLedger) return;
      state.coverage = cov;
      state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
      state.coverageStatus = "loaded";
      renderRail();
      refreshAccountHeaderInPlace();
    })
    .catch(() => {
      if (state.ledgerId !== bootLedger) return;
      state.coverageStatus = "error";
      renderRail();
      refreshAccountHeaderInPlace();
    });

  if (earlyRoutePromise) {
    await earlyRoutePromise;
  } else {
    await routeFromLocation({ fromBoot: true, prefetched, covPromise });
  }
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
    history.pushState({}, "", "/");
    syncTabs();
    renderRail();
    renderCurrentWorkspace();
  });

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.dataset.tab;
      if (state.tab !== "documents") state.triageMode = false;
      state.activeDocId = null;
      const targetUrl =
        state.tab === "coverage"
          ? "/coverage"
          : state.tab === "activity"
            ? "/coverage#activity"
            : buildAccountUrl(state.selectedAccountId, state.accountSubtab, state.familyFilter, state.periodFilter, state.channelFilter, state.legFilter);
      history.pushState({}, "", targetUrl);
      syncTabs();
      renderRail();
      renderCurrentWorkspace();
    });
  });

  document.getElementById("ledger-switcher").addEventListener("change", async (e) => {
    state.ledgerId = e.target.value;
    state.coverage = null;
    state.observed = null;
    state.coverageMap = new Map();
    state.coverageStatus = "loading";
    state.triageMode = false;
    state.selectedAccountId = null;
    state.activeDocId = null;
    state.familyFilter = "";
    state.channelFilter = "";
    state.legFilter = "";
    state.periodFilter = "";
    history.pushState({}, "", "/");
    await boot();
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
    cmdBackdrop.classList.add("hidden");
    popModal("cmd-backdrop");
  };
  const openCmd = () => {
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
    state.searchTimer = setTimeout(() => runSearch(cmdInput.value), 180);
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
  const closeUploadModal = () => {
    upBackdrop.classList.add("hidden");
    popModal("upload-backdrop");
  };
  const openUploadModal = () => {
    populateUploadModalAccounts(state.selectedAccountId);
    syncUploadFileSummary();
    upBackdrop.classList.remove("hidden");
    pushModal("upload-backdrop", closeUploadModal);
    upFileInput?.focus();
  };
  document.getElementById("upload-btn").addEventListener("click", openUploadModal);
  document.getElementById("mobile-upload-btn")?.addEventListener("click", () => {
    const more = document.getElementById("mobile-more-menu");
    if (more) more.open = false;
    openUploadModal();
  });
  document.getElementById("upload-account-select").addEventListener("change", syncUploadDefaultsFromSelect);
  document.getElementById("upload-close").addEventListener("click", closeUploadModal);
  let uploadInFlight = false;
  document.getElementById("upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (uploadInFlight) return;
    const files = upFileInput?.files ? Array.from(upFileInput.files) : [];
    if (!files.length) return;
    uploadInFlight = true;
    const submitBtn = e.target.querySelector('button[type="submit"]');
    const origText = submitBtn ? submitBtn.textContent : "Store in CAS";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = files.length > 1 ? `Uploading ${files.length} files…` : "Uploading…";
    }
    const baseAccount = document.getElementById("upload-account-select")?.value || "";
    const baseProvider = document.getElementById("upload-provider-input")?.value || "upload";
    const baseScope = document.getElementById("upload-scope-select")?.value || "ledger";
    const basePeriod = files.length === 1 ? (upPeriodInput?.value || "") : "";
    let okCount = 0;
    try {
      for (const f of files) {
        const fd = new FormData();
        fd.set("file", f);
        fd.set("account_id", baseAccount);
        fd.set("provider", baseProvider);
        fd.set("owner_scope", baseScope);
        if (basePeriod) fd.set("period", basePeriod);
        fd.set("ledger_id", state.ledgerId);
        await api("/api/upload", { method: "POST", body: fd });
        okCount += 1;
      }
      e.target.reset();
      syncUploadFileSummary();
      closeUploadModal();
      showToast(okCount > 1 ? `${okCount} documents archived in CAS` : "Document archived in CAS", "ok");
      await refreshDataInPlace({ totalNew: okCount });
    } catch (err) {
      if (okCount > 0) {
        showToast(`${okCount} of ${files.length} archived; remaining upload failed (${err.message || err.status})`, "warn");
        await refreshDataInPlace({ totalNew: okCount });
      } else {
        showToast(`Upload failed (${err.message || err.status})`, "err");
      }
    } finally {
      uploadInFlight = false;
      if (submitBtn) {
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
  document.getElementById("new-account-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("new-account-error");
    const submitBtn = document.getElementById("new-account-submit");
    if (errBox) {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }
    const fd = new FormData(e.target);
    const payload = {
      ledger_id: state.ledgerId,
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
      const createdAcct = res?.account || payload;
      await refreshAccountsAndRail();
      const cb = state.newAccountCallback;
      closeNewAcctModal();
      showToast(`Account "${createdAcct.display_name || createdAcct.account_id}" created`);
      if (cb) cb(createdAcct);
    } catch (err) {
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
  const schedulePreview = document.getElementById("schedule-preview");
  const scheduleError = document.getElementById("schedule-error");
  const scheduleSubmit = document.getElementById("schedule-submit");
  let scheduleAcctId = null;
  let scheduleCadence = "monthly";
  let schedulePreviewSeq = 0;

  const closeScheduleModal = () => {
    scheduleBackdrop?.classList.add("hidden");
    scheduleAcctId = null;
    schedulePreviewSeq += 1;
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
      const res = await api(`/api/accounts/${encodeURIComponent(scheduleAcctId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ledger_id: state.ledgerId,
          cadence: scheduleCadence,
          lag_months: lagVal,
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
    const rawCad = String(cov?.cadence || acct.close_cadence || "monthly").trim().toLowerCase();
    scheduleCadence = (rawCad === "ad_hoc" || rawCad === "none") ? "on_demand" : rawCad;
    if (!["monthly", "quarterly", "annual", "on_demand"].includes(scheduleCadence)) {
      scheduleCadence = "monthly";
    }
    const curLag = Number(cov?.lag_months ?? acct.lag_months ?? 0) || 0;
    if (scheduleLagInput) scheduleLagInput.value = String(scheduleCadence === "on_demand" ? 0 : curLag);
    if (scheduleSubtitle) {
      scheduleSubtitle.textContent = `${acct.display_name || acctId} (${acct.institution || acctId})`;
    }
    if (scheduleError) {
      scheduleError.textContent = "";
      scheduleError.classList.add("hidden");
    }
    syncScheduleControls();
    scheduleBackdrop?.classList.remove("hidden");
    pushModal("schedule-backdrop", closeScheduleModal);
    refreshSchedulePreview();
  };
  hooks.openScheduleModal = openScheduleModal;

  document.getElementById("schedule-close")?.addEventListener("click", closeScheduleModal);
  document.getElementById("schedule-cancel")?.addEventListener("click", closeScheduleModal);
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
  scheduleForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const targetAcctId = scheduleAcctId;
    if (!targetAcctId) return;
    if (scheduleError) {
      scheduleError.textContent = "";
      scheduleError.classList.add("hidden");
    }
    const lagVal = scheduleCadence === "on_demand"
      ? 0
      : Math.max(0, Math.min(36, Number.parseInt(String(scheduleLagInput?.value || "0"), 10) || 0));
    const origText = scheduleSubmit ? scheduleSubmit.textContent : "Save Schedule";
    if (scheduleSubmit) {
      scheduleSubmit.disabled = true;
      scheduleSubmit.textContent = "Saving…";
    }
    try {
      const res = await api(`/api/accounts/${encodeURIComponent(targetAcctId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ledger_id: state.ledgerId,
          cadence: scheduleCadence,
          lag_months: lagVal,
        }),
      });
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
      if (scheduleAcctId === targetAcctId) closeScheduleModal();
      showToast("Schedule updated");
    } catch (err) {
      const msg = err.message || `HTTP ${err.status}`;
      if (scheduleAcctId === targetAcctId && scheduleError) {
        scheduleError.textContent = msg;
        scheduleError.classList.remove("hidden");
      }
      showToast(`Could not update schedule: ${msg}`);
    } finally {
      if (scheduleSubmit) {
        scheduleSubmit.disabled = false;
        scheduleSubmit.textContent = origText;
      }
    }
  });

  const moveBackdrop = document.getElementById("move-doc-backdrop");
  const closeMoveModal = () => {
    moveBackdrop?.classList.add("hidden");
    state.moveDocContext = null;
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
        errBox.textContent = "Please confirm sharing this private document with the household.";
        errBox.classList.remove("hidden");
      }
      return;
    }
    const patchBody = {
      ledger_id: state.ledgerId,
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
      const isUnmapped = String(ctx.doc.account_id || "").startsWith("unmapped:");
      if (isUnmapped && saveRule) {
        const ruleRes = await api(`/api/accounts/${encodeURIComponent(targetAccountId)}/rules`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ledger_id: state.ledgerId,
            ...ctx.matchers,
            artifact_family: artifactFamily,
            accounting_role: accountingRole,
            apply_to_unmapped: true,
            confirm_share: confirmShare,
          }),
        });
        const applied = Number(ruleRes?.applied_count ?? 0);
        const mergedCnt = Number(ruleRes?.merged_count ?? 0);
        merged = mergedCnt > 0;
        const hasExplicitPlacement = "subaccount_ids" in patchBody || "placement_scope" in patchBody;
        if ((applied === 0 && mergedCnt === 0) || (!merged && hasExplicitPlacement)) {
          const patchRes = await api(`/api/documents/${encodeURIComponent(ctx.doc.document_id)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(patchBody),
          });
          merged = Boolean(patchRes?.merged);
        }
        showToast(`Rule saved: ${applied} applied, ${mergedCnt} merged`);
      } else {
        const patchRes = await api(`/api/documents/${encodeURIComponent(ctx.doc.document_id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(patchBody),
        });
        merged = Boolean(patchRes?.merged);
        if (saveRule) {
          const ruleRes = await api(`/api/accounts/${encodeURIComponent(targetAccountId)}/rules`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ledger_id: state.ledgerId,
              ...ctx.matchers,
              artifact_family: artifactFamily,
              accounting_role: accountingRole,
              apply_to_unmapped: true,
              confirm_share: confirmShare,
            }),
          });
          showToast(`Document updated · rule saved (${ruleRes?.applied_count ?? 0} applied)`);
        } else {
          showToast(merged ? "Document merged with existing record" : "Document updated");
        }
      }
      const docId = ctx.doc.document_id;
      closeMoveModal();
      await refreshAccountsAndRail();
      if (merged) {
        if (state.triageMode) {
          openTriageWorkspace(true);
        } else {
          state.selectedAccountId = targetAccountId;
          state.legFilter = "";
          state.activeDocId = null;
          pushAccountUrl();
          renderRail();
          await renderCurrentWorkspace();
        }
      } else {
        await openDocument(docId, false);
      }
    } catch (err) {
      let msg = err.message || `HTTP ${err.status}`;
      if (err.status === 409) {
        const conflictAcct = err.body?.conflicting_account_id;
        msg = err.body?.detail || "Routing rule conflict";
        if (conflictAcct && !msg.includes(conflictAcct)) {
          msg += ` (conflicts with account: ${conflictAcct})`;
        }
      }
      if (errBox) {
        errBox.textContent = msg;
        errBox.classList.remove("hidden");
      }
      showToast(msg);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
  });

  window.addEventListener("popstate", () => {
    if (state.activeDocId) {
      state.restoreListKey = `${window.location.pathname}${window.location.search}`;
    }
    routeFromLocation();
  });
  boot().catch((err) => showToast(`Load failed: ${err.message}`));
});


Object.assign(hooks, {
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
  pollFetchJobs,
  startVncFetch,
  pushAccountUrl,
  syncTabs,
});
