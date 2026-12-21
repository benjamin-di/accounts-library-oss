import {
  humanizeJobError,
  ACTIVE_JOB_STATES,
  FAILED_JOB_STATES,
  PROVIDER_LABELS,
  TERMINAL_JOB_STATES,
  api,
  applyHouseholdEligibilityToAccounts,
  applyHouseholdEligibilityToMe,
  applyServerLedgers,
  canCommitSlice,
  canEditLedger,
  esc,
  fmtChannel,
  fmtPeriod,
  fmtShortTime,
  accountJobAlerts,
  buildAccountUrl,
  buildDocUrl,
  failedJobImpact,
  fmtRelativeTime,
  formatJobBadge,
  isOtherLoginJob,
  hooks,
  isMembershipDenialError,
  isPortalRow,
  isSafeSameOriginUrl,
  isUnmappedAccount,
  ledgerParam,
  markSliceCommitted,
  nextSliceSeq,
  partitionTrayJobs,
  persistDismissedJobIds,
  popModal,
  pushModal,
  renderDiagnosticsDetailsHtml,
  shortAccountSlug,
  showToast,
  skipReasonLabel,
  activitySkippedSummary,
  state,
} from "./core.js";

export const SYNC_QUEUE_PROVIDER_ORDER = [];
const _KNOWN_RUNNERS = new Set(["vnc", "laptop", "android"]);
const _DUE_ACQ_STATES = new Set(["missing", "due", "stale"]);
const _STOP_ALL_ERROR_RE = /\b(screen_locked|laptop_unavailable|laptop_not_configured)\b/i;

export function runnerLabel(runnerId) {
  const fromMe = state.me?.runners?.[runnerId]?.label;
  if (fromMe) return String(fromMe);
  if (runnerId === "laptop") return "Laptop Chrome";
  if (runnerId === "android") return "Mobile device";
  return "Hosted VNC";
}

export function getEligibleRunners(providerSlug) {
  const policy = state.me?.policies?.[providerSlug];
  if (policy && Array.isArray(policy.available_runners)) {
    if (policy.available_runners.length === 0 && String(policy.target_kind || "").toLowerCase() === "android") {
      // Phone status can be stale (e.g. just after a run); the server re-checks the phone on start,
      // so never fall back to the sign-in window runner for a phone-only provider.
      return ["android"];
    }
    return policy.available_runners;
  }
  const out = [];
  const fetchEnabled = Boolean(state.me?.fetch_enabled);
  const fetchAvailable = state.me?.fetch_available !== false;
  const fetchProviders = new Set(state.me?.fetch_providers || []);
  if (fetchEnabled && fetchAvailable && fetchProviders.has(providerSlug)) out.push("vnc");
  if (Boolean(state.me?.laptop_available) && Boolean(policy)) out.push("laptop");
  return out;
}

export function resolveEffectiveFetchRunner(me, savedRunner, eligibleRunners = null) {
  const saved = String(savedRunner || "").trim().toLowerCase();
  const explicit = _KNOWN_RUNNERS.has(saved) ? saved : "";
  const laptopAvailable = Boolean(me?.laptop_available);
  const laptopExplicitlyUnavailable = me !== null && me !== undefined && me.laptop_available === false;

  if (Array.isArray(eligibleRunners) && eligibleRunners.length > 0) {
    if (eligibleRunners.length === 1) return eligibleRunners[0];
    if (explicit && eligibleRunners.includes(explicit)) {
      if (explicit !== "laptop" || !laptopExplicitlyUnavailable) {
        return explicit;
      }
    }
    if (!explicit && eligibleRunners.includes("laptop") && !laptopExplicitlyUnavailable) {
      return "laptop";
    }
    return eligibleRunners[0];
  }

  if (!laptopAvailable) return "vnc";
  if (explicit === "vnc") {
    return me?.fetch_available === false ? "laptop" : "vnc";
  }
  if (explicit === "android") return "android";
  if (explicit === "laptop") return "laptop";
  return "laptop";
}

export function effectiveFetchRunner(providerSlug = "") {
  const eligible = providerSlug ? getEligibleRunners(providerSlug) : null;
  return resolveEffectiveFetchRunner(state.me, state.fetchRunner, eligible);
}

export function setFetchRunner(runner) {
  state.fetchRunner = _KNOWN_RUNNERS.has(runner) ? runner : "vnc";
  try { localStorage.setItem("al_fetch_runner", state.fetchRunner); } catch { /* ignore */ }
  if (typeof document !== "undefined") {
    document.querySelectorAll("[data-sync-runner]").forEach((btn) => {
      const rid = btn.dataset.syncRunner;
      const isCur = rid === state.fetchRunner;
      btn.classList.toggle("active", isCur);
      btn.textContent = `${isCur ? "✓ " : ""}${runnerLabel(rid)}`;
    });
  }
}

export function planDueSyncQueue(rows, me = null, providerOrder = null) {
  const list = Array.isArray(rows) ? rows : [];
  const policies = me?.policies || me?.capture_policies || null;
  const hasPolicies = Boolean(policies && typeof policies === "object" && Object.keys(policies).length > 0);
  const byProvider = new Map();

  for (const row of list) {
    if (!row || row.status === "closed" || isUnmappedAccount(row)) continue;
    const portalCapable = isPortalRow(row);
    if (!portalCapable) continue;
    const isDue = row.coverage_status
      ? (row.coverage_status === "due" || row.coverage_status === "missing")
      : (_DUE_ACQ_STATES.has(row.acquisition_status) || row.close_status === "due");
    if (!isDue) continue;

    const provider = String(row.provider || "").trim().toLowerCase()
      || String(row.account_id || "").split("-")[0].trim().toLowerCase();
    if (!provider) continue;

    const policy = hasPolicies ? policies[provider] : null;
    if (hasPolicies) {
      if (!policy) continue;
      if (Array.isArray(policy.available_runners) && !policy.available_runners.includes("laptop")) {
        continue;
      }
    }

    const existing = byProvider.get(provider);
    if (existing) {
      if (row.account_id && !existing.accountIds.includes(row.account_id)) {
        existing.accountIds.push(row.account_id);
      }
      existing.dueCount += 1;
    } else {
      byProvider.set(provider, {
        provider,
        displayName: String(policy?.display_name || PROVIDER_LABELS[provider] || row.institution || provider),
        accountIds: row.account_id ? [row.account_id] : [],
        dueCount: 1,
      });
    }
  }

  const rawOrder = Array.isArray(providerOrder)
    ? providerOrder
    : (Array.isArray(me?.sync_queue_order) && me.sync_queue_order.length
        ? me.sync_queue_order
        : SYNC_QUEUE_PROVIDER_ORDER);
  const orderIndex = new Map(
    rawOrder
      .map((slug) => String(slug || "").trim().toLowerCase())
      .filter(Boolean)
      .map((slug, idx) => [slug, idx])
  );

  return Array.from(byProvider.values()).sort((a, b) => {
    const ai = orderIndex.has(a.provider) ? orderIndex.get(a.provider) : Number.POSITIVE_INFINITY;
    const bi = orderIndex.has(b.provider) ? orderIndex.get(b.provider) : Number.POSITIVE_INFINITY;
    if (ai !== bi) return ai - bi;
    return a.provider.localeCompare(b.provider);
  });
}

function _collectErrorTexts(errOrJob) {
  if (!errOrJob) return [];
  if (typeof errOrJob === "string") return [errOrJob];
  if (typeof errOrJob !== "object") return [String(errOrJob)];
  const parts = [];
  for (const key of ["code", "error", "error_code", "detail", "message", "status_note", "reason"]) {
    if (errOrJob[key]) parts.push(String(errOrJob[key]));
  }
  if (Array.isArray(errOrJob.errors)) {
    for (const item of errOrJob.errors) {
      if (item) parts.push(typeof item === "string" ? item : JSON.stringify(item));
    }
  }
  if (errOrJob.body && typeof errOrJob.body === "object") {
    for (const key of ["code", "error", "error_code", "detail", "message"]) {
      if (errOrJob.body[key]) parts.push(String(errOrJob.body[key]));
    }
  }
  if (errOrJob.diagnostics && typeof errOrJob.diagnostics === "object") {
    try {
      parts.push(JSON.stringify(errOrJob.diagnostics));
    } catch { /* ignore */ }
  }
  return parts;
}

export function isQueueStopAllError(errOrJob) {
  return _collectErrorTexts(errOrJob).some((text) => _STOP_ALL_ERROR_RE.test(text));
}

function _stopAllReasonLabel(errOrJob) {
  const joined = _collectErrorTexts(errOrJob).join(" ");
  if (/\bscreen_locked\b/i.test(joined)) return "Laptop screen is locked";
  if (/\blaptop_not_configured\b/i.test(joined)) return "Laptop runner is not configured";
  if (/\blaptop_unavailable\b/i.test(joined)) return "Laptop Chrome is unavailable";
  return "Laptop runner unavailable";
}

export function createSyncQueueCoordinator({ startProvider, onStateChange, onToast } = {}) {
  let active = false;
  let items = [];
  let index = -1;
  let currentJobId = null;
  let currentJobState = "";
  let completed = [];
  let stopReason = null;
  let starting = false;
  let runToken = 0;

  const getState = () => ({
    active,
    items: items.slice(),
    total: items.length,
    index,
    position: active && index >= 0 ? index + 1 : 0,
    currentItem: active && index >= 0 && index < items.length ? items[index] : null,
    currentJobId,
    currentJobState,
    completed: completed.slice(),
    stopReason,
  });

  const emitState = () => {
    if (typeof onStateChange === "function") onStateChange(getState());
  };

  const emitToast = (msg, variant = "info") => {
    if (typeof onToast === "function") onToast(msg, variant);
  };

  const haltStopAll = (errOrJob) => {
    active = false;
    currentJobId = null;
    currentJobState = "";
    stopReason = "stop_all_error";
    emitState();
    emitToast(`Sync queue halted: ${_stopAllReasonLabel(errOrJob)}`, "err");
  };

  const advanceToCurrent = async () => {
    if (starting) return;
    const myRunToken = runToken;
    while (active && myRunToken === runToken && index >= 0 && index < items.length) {
      const item = items[index];
      starting = true;
      currentJobId = null;
      currentJobState = "starting";
      emitState();
      try {
        const res = await startProvider(item);
        if (myRunToken !== runToken || !active) return;
        starting = false;
        if (res === null) {
          stop("workspace_switch");
          return;
        }
        if (isQueueStopAllError(res)) {
          haltStopAll(res);
          return;
        }
        const jobId = res?.job_id || res?.jobId || null;
        const jobState = String(res?.state || "starting");
        currentJobId = jobId;
        currentJobState = jobState;
        if (TERMINAL_JOB_STATES.has(jobState)) {
          completed.push({
            provider: item.provider,
            displayName: item.displayName || item.provider,
            status: jobState,
            jobId,
          });
          currentJobId = null;
          index += 1;
          continue;
        }
        emitState();
        return;
      } catch (err) {
        if (myRunToken !== runToken || !active) return;
        starting = false;
        if (isQueueStopAllError(err)) {
          haltStopAll(err);
          return;
        }
        completed.push({
          provider: item.provider,
          displayName: item.displayName || item.provider,
          status: "failed",
          jobId: null,
          error: err?.message || String(err),
        });
        emitToast(`${item.displayName || item.provider}: ${err?.message || "failed to start"} — continuing queue`, "warn");
        index += 1;
      }
    }

    if (active && myRunToken === runToken && index >= items.length) {
      active = false;
      currentJobId = null;
      currentJobState = "";
      stopReason = "completed";
      emitState();
      const okCount = completed.filter((c) => ["connected", "connected_triage", "empty", "partial", "partial_triage"].includes(c.status)).length;
      emitToast(`Sync queue finished (${okCount}/${items.length} succeeded)`, okCount === items.length ? "ok" : "warn");
    }
  };

  const start = async (queueItems) => {
    if (active) return getState();
    const normalized = Array.isArray(queueItems) ? queueItems.filter((it) => it && it.provider) : [];
    if (!normalized.length) {
      emitToast("No due portal providers to sync", "info");
      return getState();
    }
    runToken += 1;
    active = true;
    starting = false;
    items = normalized.slice();
    index = 0;
    currentJobId = null;
    currentJobState = "starting";
    completed = [];
    stopReason = null;
    emitState();
    await advanceToCurrent();
    return getState();
  };

  const onJobsUpdate = async (jobs) => {
    if (!active || starting || index < 0 || index >= items.length) return getState();
    const list = Array.isArray(jobs) ? jobs : [];
    const curItem = items[index];
    const job = currentJobId
      ? list.find((j) => j && j.job_id === currentJobId)
      : list.find((j) => j && j.provider === curItem.provider);
    if (!job) return getState();

    currentJobId = job.job_id || currentJobId;
    currentJobState = String(job.state || currentJobState);

    if (isQueueStopAllError(job)) {
      haltStopAll(job);
      return getState();
    }

    if (TERMINAL_JOB_STATES.has(currentJobState)) {
      completed.push({
        provider: curItem.provider,
        displayName: curItem.displayName || curItem.provider,
        status: currentJobState,
        jobId: currentJobId,
      });
      currentJobId = null;
      index += 1;
      await advanceToCurrent();
      return getState();
    }

    emitState();
    return getState();
  };

  const stop = (reason = "user") => {
    if (!active) return getState();
    runToken += 1;
    active = false;
    starting = false;
    currentJobId = null;
    currentJobState = "";
    stopReason = reason;
    emitState();
    if (reason === "user") {
      emitToast("Sync queue stopped", "info");
    }
    return getState();
  };

  return {
    start,
    stop,
    onJobsUpdate,
    getState,
    isActive: () => active,
  };
}

export function formatSyncQueueStatus(queueState) {
  if (!queueState?.active || !queueState.currentItem) return "";
  const label = queueState.currentItem.displayName || PROVIDER_LABELS[queueState.currentItem.provider] || queueState.currentItem.provider;
  const st = queueState.currentJobState || "starting";
  let phase = "Starting…";
  if (st === "waiting") phase = "Waiting for sign-in";
  else if (st === "saving") phase = "Downloading…";
  else if (st === "ready" || st === "starting") phase = "Opening…";
  return `Queue ${queueState.position}/${queueState.total} · ${label} — ${phase}`;
}

const _syncQueue = createSyncQueueCoordinator({
  startProvider: async (item) => {
    const startLedger = String(item._ledgerId ?? state.ledgerId ?? "");
    const startBootSeq = Number.isInteger(item._bootSeq) ? item._bootSeq : state.bootSeq;
    if (startBootSeq !== state.bootSeq || String(state.ledgerId || "") !== startLedger) {
      return null;
    }
    const res = await api("/api/fetch/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: item.provider, runner: "laptop", mode: "standard", ledger_id: startLedger }),
    });
    if (startBootSeq !== state.bootSeq || String(state.ledgerId || "") !== startLedger) {
      return null;
    }
    if (res?.job_id) {
      state.dismissedJobIds.delete(res.job_id);
      state.prevJobStates.set(res.job_id, "starting");
      state.jobLedgerIds.set(res.job_id, startLedger);
    }
    if (state.fetchJobsTimer) clearTimeout(state.fetchJobsTimer);
    state.fetchJobsTimer = setTimeout(() => pollFetchJobs(false), 1200);
    return res;
  },
  onStateChange: () => {
    if (typeof hooks.renderSyncQueueControls === "function") {
      hooks.renderSyncQueueControls();
    }
  },
  onToast: (msg, variant) => showToast(msg, variant),
});

export function getSyncQueueState() {
  return _syncQueue.getState();
}

export async function startDueSyncQueue(rows = state.coverage?.rows || [], me = state.me) {
  const startLedger = String(state.ledgerId || "");
  const startBootSeq = state.bootSeq;
  const items = planDueSyncQueue(rows, me).map((item) => ({
    ...item,
    _ledgerId: startLedger,
    _bootSeq: startBootSeq,
  }));
  return _syncQueue.start(items);
}

export function stopSyncQueue(reason = "user") {
  return _syncQueue.stop(reason);
}

let customRangeTarget = null;

export function closeCustomRangeModal() {
  const bd = document.getElementById("custom-range-backdrop");
  if (bd) bd.classList.add("hidden");
  popModal("custom-range-backdrop");
  customRangeTarget = null;
}

export function openCustomRangeModal({ provider, accountId, statusEl }) {
  customRangeTarget = { provider, accountId: accountId || "", statusEl: statusEl || null };
  const label = PROVIDER_LABELS[provider] || provider;
  const sub = document.getElementById("custom-range-subtitle");
  const acctObj = accountId ? state.accounts.find((a) => a.account_id === accountId) : null;
  const acctLabel = acctObj?.display_name || shortAccountSlug(accountId);
  if (sub) sub.textContent = accountId ? `${label} · ${acctLabel}` : label;
  const fromEl = document.getElementById("custom-range-from");
  const toEl = document.getElementById("custom-range-to");
  const monthEl = document.getElementById("custom-range-month");
  const errEl = document.getElementById("custom-range-error");
  if (fromEl) fromEl.value = "";
  if (toEl) toEl.value = new Date().toISOString().slice(0, 10);
  if (monthEl) monthEl.value = state.fetchMonth || "";
  if (errEl) {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }
  document.getElementById("custom-range-backdrop")?.classList.remove("hidden");
  pushModal("custom-range-backdrop", closeCustomRangeModal);
}

export function bindCustomRangeModalOnce() {
  const form = document.getElementById("custom-range-form");
  if (!form || form.dataset.bound === "1") return;
  form.dataset.bound = "1";
  document.getElementById("custom-range-close")?.addEventListener("click", closeCustomRangeModal);
  document.getElementById("custom-range-cancel")?.addEventListener("click", closeCustomRangeModal);
  document.getElementById("custom-range-backdrop")?.addEventListener("click", (ev) => {
    if (ev.target && ev.target.id === "custom-range-backdrop") closeCustomRangeModal();
  });
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!customRangeTarget) return;
    const fromVal = (document.getElementById("custom-range-from")?.value || "").trim();
    const toVal = (document.getElementById("custom-range-to")?.value || "").trim();
    const monthVal = (document.getElementById("custom-range-month")?.value || "").trim();
    const errEl = document.getElementById("custom-range-error");
    if (!fromVal && !monthVal) {
      if (errEl) {
        errEl.textContent = "Choose a From date or a single month.";
        errEl.classList.remove("hidden");
      }
      return;
    }
    if (fromVal && toVal && fromVal > toVal) {
      if (errEl) {
        errEl.textContent = "From date must be on or before To date.";
        errEl.classList.remove("hidden");
      }
      return;
    }
    const target = customRangeTarget;
    closeCustomRangeModal();
    await startVncFetch(
      target.provider,
      { fromDate: fromVal, toDate: toVal, month: fromVal ? "" : monthVal, mode: "standard" },
      null,
      target.statusEl,
      target.accountId
    );
  });
}

export function bindSyncOverflowMenus(container, statusEl) {
  bindCustomRangeModalOnce();
  container.querySelectorAll(".sync-overflow [data-sync-action]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const details = btn.closest("details.sync-overflow");
      if (details) details.open = false;
      const action = btn.dataset.syncAction;
      const provider = btn.dataset.provider;
      const accountId = btn.dataset.accountId || "";
      if (action === "archive") {
        startVncFetch(provider, { mode: "archive" }, null, statusEl, accountId);
      } else if (action === "custom-range") {
        openCustomRangeModal({ provider, accountId, statusEl });
      }
    });
  });
  container.querySelectorAll(".sync-overflow [data-sync-runner]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setFetchRunner(btn.dataset.syncRunner);
      const details = btn.closest("details.sync-overflow");
      if (details) details.open = false;
      showToast(`Sync runner set to ${runnerLabel(state.fetchRunner)}`);
    });
  });
  container.querySelectorAll("details.sync-overflow").forEach((details) => {
    details.addEventListener("toggle", () => {
      const menu = details.querySelector(".sync-overflow-menu");
      const summary = details.querySelector("summary");
      if (!menu || !summary) return;
      if (!details.open) {
        menu.classList.remove("is-floating");
        menu.style.top = "";
        menu.style.right = "";
        menu.style.bottom = "";
        return;
      }
      if (!details.closest(".table-scroll")) return;
      const rect = summary.getBoundingClientRect();
      menu.classList.add("is-floating");
      menu.style.right = `${Math.max(8, window.innerWidth - rect.right)}px`;
      const menuH = menu.offsetHeight || 180;
      if (rect.bottom + 4 + menuH > window.innerHeight - 8 && rect.top - 4 - menuH >= 8) {
        menu.style.top = "";
        menu.style.bottom = `${Math.max(8, window.innerHeight - rect.top + 4)}px`;
      } else {
        menu.style.bottom = "";
        menu.style.top = `${Math.round(rect.bottom + 4)}px`;
      }
    });
  });
}

if (typeof document !== "undefined") {
  const closeOpenOverflowMenus = () => {
    document.querySelectorAll("details.sync-overflow[open]").forEach((d) => {
      d.open = false;
    });
  };
  document.addEventListener("click", (ev) => {
    document.querySelectorAll("details.sync-overflow[open]").forEach((d) => {
      if (!d.contains(ev.target)) d.open = false;
    });
  });
  document.addEventListener("scroll", closeOpenOverflowMenus, true);
  if (typeof window !== "undefined") {
    window.addEventListener("resize", closeOpenOverflowMenus);
  }
}

export function buildCompactDeviceViewUrl(rawUrl) {
  const clean = String(rawUrl || "").trim();
  if (!clean) return "";
  try {
    const parsed = new URL(clean);
    if (parsed.protocol !== "https:" || !parsed.hostname) return "";
    if (!parsed.searchParams.has("mode")) {
      parsed.searchParams.set("mode", "compact");
    }
    return parsed.href;
  } catch {
    return "";
  }
}

export function openDevicePopup(url = "about:blank") {
  const isNarrow = window.matchMedia && window.matchMedia("(max-width: 760px)").matches;
  if (isNarrow) return null;
  const availW = Number(window.screen?.availWidth) || 1280;
  const availH = Number(window.screen?.availHeight) || 900;
  const h = Math.min(860, Math.max(620, availH - 80));
  const w = Math.min(395, Math.max(360, Math.round((h - 90) * 0.45) + 28));
  const left = Math.max(0, Math.round((availW - w) / 2));
  const top = Math.max(0, Math.round((availH - h) / 2));
  try {
    return window.open(url, "al_device_view", `width=${w},height=${h},left=${left},top=${top},resizable=yes,scrollbars=no`);
  } catch {
    return null;
  }
}

export function openSigninPopup(url = "about:blank") {
  const isNarrow = window.matchMedia && window.matchMedia("(max-width: 760px)").matches;
  if (isNarrow) return null;
  const w = Math.min(1140, Math.max(820, window.screen.availWidth - 120));
  const h = Math.min(840, Math.max(660, window.screen.availHeight - 100));
  const left = Math.max(0, Math.round((window.screen.availWidth - w) / 2));
  const top = Math.max(0, Math.round((window.screen.availHeight - h) / 2));
  const targetName = `al_fetch_signin_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  try {
    return window.open(url, targetName, `width=${w},height=${h},left=${left},top=${top},resizable=yes,scrollbars=yes`);
  } catch {
    return null;
  }
}

export function closeTrackedPopup(jobId) {
  const popup = state.openPopups.get(jobId);
  if (!popup) return false;
  state.openPopups.delete(jobId);
  try {
    if (!popup.closed) popup.close();
  } catch { /* ignore */ }
  try { window.focus(); } catch { /* ignore */ }
  return true;
}

let _ingestRefreshSeq = 0;

export async function refreshLibraryAfterIngest() {
  const mySeq = ++_ingestRefreshSeq;
  const startBootSeq = state.bootSeq;
  const reqLedger = String(state.ledgerId || "");
  const targetLedgerId = state.ledgerId;
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const isSameContext = () =>
    state.bootSeq === startBootSeq &&
    state.ledgerId === targetLedgerId &&
    String(state.ledgerId || "") === reqLedger;
  const isStale = () => mySeq !== _ingestRefreshSeq || !isSameContext();
  try {
    const meSeq = nextSliceSeq("me");
    const accountsSeq = nextSliceSeq("accounts");
    const coverageSeq = nextSliceSeq("coverage");
    const startLedgerEpoch = state.ledgerListEpoch || 0;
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
            String(meVal.active_ledger_id).trim().toLowerCase() === reqLedger.toLowerCase())
        ) {
          markSliceCommitted("me", meSeq);
          meCommittedEarly = true;
          const applied = applyServerLedgers(applyHouseholdEligibilityToMe(meVal, targetLedgerId, meSeq), startLedgerEpoch);
          if (applied?.identityChanged) {
            identityReloadPromise = applied.reloadPromise || Promise.resolve();
            return meVal;
          }
          if (typeof hooks.syncRoleAndScopeControls === "function") hooks.syncRoleAndScopeControls();
        }
        return meVal;
      },
      async (err) => {
        const dp = handleDenial(err);
        if (dp) await dp;
        throw err;
      },
    );
    const results = await Promise.allSettled([
      meReq,
      watchDenial(api(`/api/accounts?${reqLedgerQ}`)),
      watchDenial(api(`/api/coverage?${reqLedgerQ}`)),
    ]);
    if (identityReloadPromise) {
      await identityReloadPromise;
      return;
    }
    if (denialPromise) {
      await denialPromise;
      return;
    }
    if (results.some((r) => r.status === "rejected")) {
      return;
    }
    const [me, accts, cov] = results.map((r) => r.value);
    if (isStale()) return;
    if (reqLedger && me?.active_ledger_id && String(me.active_ledger_id).trim().toLowerCase() !== reqLedger.toLowerCase()) {
      return;
    }
    const meCurrent = !meCommittedEarly && canCommitSlice("me", meSeq);
    const meApplied = meCommittedEarly || meCurrent;
    const accountsCurrent = canCommitSlice("accounts", accountsSeq);
    const coverageCurrent = canCommitSlice("coverage", coverageSeq);
    if (!meApplied && !accountsCurrent && !coverageCurrent) return;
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
    }
    if (coverageCurrent) {
      markSliceCommitted("coverage", coverageSeq);
      state.coverage = cov;
      state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
      state.coverageStatus = "loaded";
    }
    if (typeof hooks.renderRail === "function") hooks.renderRail();
    if (typeof hooks.syncRoleAndScopeControls === "function") hooks.syncRoleAndScopeControls();
    if (!state.activeDocId && typeof hooks.renderCurrentWorkspace === "function") {
      await hooks.renderCurrentWorkspace({ reuseCoverage: true });
    }
  } catch (err) {
    if (isSameContext() && isMembershipDenialError(err) && typeof hooks.handleWorkspaceAccessDenied === "function") {
      await hooks.handleWorkspaceAccessDenied(targetLedgerId, err);
    }
  }
}


// Kept importable from here for existing callers.
export { humanizeJobError };

const RETRYABLE_JOB_STATES = FAILED_JOB_STATES;


/** "2h ago (11:58)" within a day, otherwise a dated local time — matches "Last sync". */
function fmtJobWhen(iso) {
  if (!iso) return "";
  return fmtRelativeTime(iso).label;
}

let _lastAlertSignature = "";
function jobAlertSignature() {
  const alerts = accountJobAlerts(state.fetchJobs, state.dismissedJobIds, state.coverageMap);
  return Array.from(alerts.entries()).sort().map(([a, c]) => `${a}:${c}`).join(",");
}

/** Re-render the rail (status dots) only when the set of failing accounts changed. */
function refreshRailIfAlertsChanged() {
  const sig = jobAlertSignature();
  if (sig === _lastAlertSignature) return;
  _lastAlertSignature = sig;
  if (typeof hooks.renderRail === "function") hooks.renderRail();
}

function goToAccount(acctId) {
  state.triageMode = false;
  state.selectedAccountId = acctId;
  state.accountSubtab = "documents";
  state.familyFilter = "";
  state.channelFilter = "";
  state.legFilter = "";
  state.periodFilter = "";
  state.tab = "documents";
  state.activeDocId = null;
  hooks.pushAccountUrl?.();
  hooks.syncTabs?.();
  hooks.renderRail?.();
  hooks.renderCurrentWorkspace?.();
}

function renderElsewhereSummaryHtml(jobs, acctNameById) {
  if (!jobs.length) return "";
  const impacts = jobs.map((j) => failedJobImpact(j, state.coverageMap.get(j.account_id)));
  const blocking = impacts.includes("blocking");
  const links = jobs.map((j) => {
    const name = acctNameById.get(j.account_id) || j.display_name || j.account_id;
    return `<a href="${esc(buildAccountUrl(j.account_id))}" data-goto-acct="${esc(j.account_id)}">${esc(name)}</a>`;
  }).join(", ");
  const noun = jobs.length === 1 ? "Sync failed on another account" : `${jobs.length} syncs failed on other accounts`;
  const note = blocking ? "" : ` <span class="job-elsewhere-note">· coverage unaffected</span>`;
  return `<div class="job-elsewhere ${blocking ? "state-err" : "state-warn"}" data-job-elsewhere>
    <span>${esc(noun)}: ${links}${note}</span>
  </div>`;
}

export function renderFetchJobTray() {
  const tray = document.getElementById("fetch-job-tray");
  if (!tray) return;
  // A run that found nothing new is announced by its toast and the account header; no card.
  const undismissed = (state.fetchJobs || []).filter(
    (j) =>
      !state.dismissedJobIds.has(j.job_id) &&
      (!j.ledger_id || !state.ledgerId || j.ledger_id === state.ledgerId) &&
      (j.state !== "empty" || isOtherLoginJob(j))
  );
  const { shown: visible, elsewhere } = partitionTrayJobs(undismissed, state.selectedAccountId);
  if (!visible.length && !elsewhere.length) {
    tray.classList.add("hidden");
    tray.innerHTML = "";
    return;
  }
  const openDetailIds = new Set(
    Array.from(tray.querySelectorAll(".fetch-job-card[data-job-id] details.job-details:not(.diag-details)[open]"))
      .map((el) => el.closest(".fetch-job-card")?.dataset.jobId)
      .filter(Boolean)
  );
  const acctNameById = new Map(state.accounts.map((a) => [a.account_id, a.display_name || a.account_id]));
  tray.classList.remove("hidden");
  tray.innerHTML = renderElsewhereSummaryHtml(elsewhere, acctNameById) + visible.map((job) => {
    const active = ACTIVE_JOB_STATES.has(job.state);
    const impact = failedJobImpact(job, state.coverageMap.get(job.account_id));
    const baseBadge = formatJobBadge(job);
    // A failure another source already covers is a warning, not an alarm.
    const badge = impact === "unaffected" && baseBadge.cls === "err" ? { ...baseBadge, cls: "warn" } : baseBadge;
    const cardCls = active ? "state-active" : badge.cls === "ok" ? "state-ok" : badge.cls === "warn" ? "state-warn" : badge.cls === "err" ? "state-err" : "";
    const label = (job.account_id && acctNameById.get(job.account_id))
      || job.display_name || PROVIDER_LABELS[job.provider] || job.provider || "Portal";
    const docs = Array.isArray(job.documents) ? job.documents : [];
    const skipped = Array.isArray(job.skipped) ? job.skipped : [];
    const errors = Array.isArray(job.errors) ? job.errors : [];

    let docsHtml = "";
    if (docs.length) {
      const grouped = new Map();
      for (const d of docs) {
        const aid = d.account_id || "unmapped";
        if (!grouped.has(aid)) grouped.set(aid, []);
        grouped.get(aid).push(d);
      }
      const chunks = [];
      for (const [aid, items] of grouped.entries()) {
        const aname = acctNameById.get(aid) || aid;
        chunks.push(`<div class="job-doc-group">${esc(aname)} (${items.length})</div>`);
        for (const d of items) {
          chunks.push(
            `<a class="job-doc-link" href="${esc(buildDocUrl(d.document_id, { ledgerId: d.ledger_id }))}" data-job-doc="${esc(d.document_id)}">
              <span class="job-doc-name" title="${esc(d.filename)}">${esc(d.filename)}</span>
              <span class="badge ${d.created ? "ok" : ""}">${d.created ? "New" : "Same"}</span>
            </a>`
          );
        }
      }
      docsHtml = `<div class="job-docs-list">${chunks.join("")}</div>`;
    }

    let detailsHtml = "";
    if (skipped.length || errors.length > 1) {
      const fmtSkip = (s) => {
        if (s && typeof s === "object") {
          const head = s.artifact || s.name || s.id || "";
          const reason = s.reason ? skipReasonLabel(s.reason) : s.message || "";
          return [head, reason].filter(Boolean).join(": ") || JSON.stringify(s);
        }
        return String(s ?? "");
      };
      const lines = [
        ...errors.map((e) => `<li>${esc(humanizeJobError(e))}</li>`),
        ...skipped.map((s) => `<li>Skipped: ${esc(fmtSkip(s))}</li>`),
      ].join("");
      const shouldOpen = errors.length > 0 || openDetailIds.has(job.job_id);
      detailsHtml = `<details class="job-details"${shouldOpen ? " open" : ""}>
        <summary>${errors.length ? `${errors.length} ${errors.length === 1 ? "error" : "errors"}` : ""}${errors.length && skipped.length ? " · " : ""}${skipped.length ? esc(activitySkippedSummary(skipped) || `${skipped.length} skipped`) : ""}</summary>
        <ul>${lines}</ul>
      </details>`;
    }

    const rangeLabel = job.month
      ? `Period ${job.month}`
      : (job.from_date && job.to_date ? `Checked ${job.from_date} – ${job.to_date}` : "");
    const interaction = job.interaction && typeof job.interaction === "object" ? job.interaction : null;
    const interactionKind = interaction?.kind || (job.runner === "android" ? "device" : job.runner === "laptop" ? "focus" : "popup");
    const subtitle = active
      ? (job.status_note
          || (job.state === "waiting"
            ? (interaction?.note
              || (job.runner === "laptop"
                ? "Waiting for sign-in in Chrome — switch to the Chrome tab and click Continue after signing in."
                : interactionKind === "device"
                  ? "Continue on mobile device — approve sign-in or 2FA on the device."
                  : "Complete sign-in in the popup window — it will close automatically once signed in."))
            : (interactionKind === "device"
              ? (interaction?.note || "Continue on mobile device — running on device in the background.")
              : "Downloading and archiving statements in the background. You can keep browsing.")))
      : isOtherLoginJob(job)
        ? job.status_note
      : ((RETRYABLE_JOB_STATES.has(job.state) || errors.length) && (job.status_note || errors.length)
          ? [fmtJobWhen(job.finished_at) && `${job.state === "failed" ? "Failed" : "Stopped"} ${fmtJobWhen(job.finished_at)}`,
             humanizeJobError(errors[0] || job.status_note),
             impact === "unaffected" && state.coverageMap.get(job.account_id)?.evidence_through
               ? `coverage unaffected (covered to ${state.coverageMap.get(job.account_id).evidence_through})`
               : ""].filter(Boolean).join(" — ")
          : rangeLabel);

    const actions = [];
    if (interactionKind === "popup" && (interaction?.url || job.url) && ["ready", "starting", "waiting"].includes(job.state)) {
      const reopenUrl = interaction?.url || job.url;
      actions.push(`<button type="button" class="btn btn-xs" data-reopen-job="${esc(job.job_id)}" data-reopen-url="${esc(reopenUrl)}">${esc(interaction?.label || "Open sign-in")}</button>`);
    }
    if (interactionKind === "focus" && job.state === "waiting") {
      actions.push(`<button type="button" class="btn btn-xs" data-focus-job="${esc(job.job_id)}">${esc(interaction?.label || "Focus Chrome tab")}</button>`);
    }
    if (interactionKind === "device" && active) {
      const compactUrl = buildCompactDeviceViewUrl(interaction?.url || "");
      if (compactUrl) {
        actions.push(`<button type="button" class="btn btn-xs" data-device-view-job="${esc(job.job_id)}" data-device-view-url="${esc(compactUrl)}">Open device view ↗</button>`);
      }
    }
    if (job.cancellable) {
      actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-cancel-job="${esc(job.job_id)}">Cancel</button>`);
    }
    const isPartialJob = job.state === "partial" || job.state === "partial_triage";
    const acctPlan = isPartialJob && job.account_id ? state.coverageMap.get(job.account_id)?.sync_plan : null;
    if (!active && isPartialJob && job.provider && acctPlan && (acctPlan.kind === "resume_backfill" || acctPlan.kind === "backfill")) {
      const remText = Number(acctPlan.missing_months) > 0 ? ` (${acctPlan.missing_months} mo left)` : "";
      actions.push(`<button type="button" class="btn btn-primary btn-xs" data-resume-backfill-job="${esc(job.job_id)}" title="${esc(`Resume backfill${remText}`)}">Resume backfill</button>`);
    } else if (!active && (RETRYABLE_JOB_STATES.has(job.state) || isOtherLoginJob(job)) && job.provider) {
      actions.push(`<button type="button" class="btn btn-xs" data-retry-job="${esc(job.job_id)}">Retry</button>`);
    }
    if (!active) {
      const isExpanded = state.expandedJobIds.has(job.job_id);
      actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-toggle-job="${esc(job.job_id)}" aria-expanded="${isExpanded}">${isExpanded ? "Hide details" : "Details"}</button>`);
      actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-dismiss-job="${esc(job.job_id)}" aria-label="Dismiss">✕</button>`);
    }

    const isOkJob = ["connected", "connected_triage", "ok", "empty"].includes(job.state);
    const diagHtml = !active && !isOkJob
      ? renderDiagnosticsDetailsHtml(
          job.diagnostics,
          job.timings_s,
          { run_id: job.run_id || "", runner: job.runner || "" },
          "job-details diag-details",
          false,
          { inline: true }
        )
      : "";

    const runnerBadgeHtml = job.runner === "laptop"
      ? `<span class="badge info">Laptop Chrome</span>`
      : job.runner === "android"
        ? `<span class="badge info">Mobile device</span>`
        : "";
    const compactCls = !active ? ` is-terminal-compact${state.expandedJobIds.has(job.job_id) ? " expanded" : ""}` : "";
    return `<div class="fetch-job-card ${cardCls}${compactCls}" data-job-id="${esc(job.job_id)}">
      <div class="fetch-job-head">
        <div class="fetch-job-title">
          ${active ? `<span class="job-spinner" aria-hidden="true"></span>` : ""}
          <span>${esc(label)}</span>
          ${runnerBadgeHtml}
          <span class="badge ${esc(badge.cls)}">${esc(badge.label)}</span>
        </div>
        <div class="fetch-job-actions">${actions.join("")}</div>
      </div>
      ${subtitle ? `<div class="fetch-job-sub job-subtitle">${esc(subtitle)}</div>` : ""}
      ${docsHtml}
      ${detailsHtml}
      ${diagHtml}
    </div>`;
  }).join("");

  tray.querySelectorAll("[data-job-doc]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      hooks.openDocument(a.dataset.jobDoc, true);
    });
  });
  tray.querySelectorAll("[data-reopen-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetUrl = String(btn.dataset.reopenUrl || "");
      if (targetUrl.startsWith("//") || (!targetUrl.startsWith("/") && !targetUrl.startsWith("https://"))) return;
      const pop = openSigninPopup(targetUrl);
      if (pop) state.openPopups.set(btn.dataset.reopenJob, pop);
      else window.location.assign(targetUrl);
    });
  });
  tray.querySelectorAll("[data-device-view-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetUrl = buildCompactDeviceViewUrl(btn.dataset.deviceViewUrl || "");
      if (!targetUrl) return;
      const pop = openDevicePopup(targetUrl);
      if (pop) {
        try { pop.focus(); } catch { /* ignore */ }
        state.openPopups.set(btn.dataset.deviceViewJob, pop);
      } else {
        window.open(targetUrl, "_blank", "noopener,noreferrer");
      }
    });
  });
  tray.querySelectorAll("[data-focus-job]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const startLedger = String(state.ledgerId || "");
      const startBootSeq = state.bootSeq;
      btn.disabled = true;
      const jid = btn.dataset.focusJob;
      try {
        await api(`/api/fetch/jobs/${encodeURIComponent(jid)}/focus`, { method: "POST" });
      } catch (err) {
        if (state.bootSeq === startBootSeq && String(state.ledgerId || "") === startLedger) {
          showToast(`Could not focus Chrome tab: ${err.message || err.status}`, "err");
        }
      } finally {
        btn.disabled = false;
      }
    });
  });
  tray.querySelectorAll("[data-cancel-job]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const startLedger = String(state.ledgerId || "");
      const startBootSeq = state.bootSeq;
      btn.disabled = true;
      const jid = btn.dataset.cancelJob;
      try {
        await api(`/api/fetch/jobs/${encodeURIComponent(jid)}/cancel`, { method: "POST" });
        closeTrackedPopup(jid);
        if (state.bootSeq === startBootSeq && String(state.ledgerId || "") === startLedger) {
          await pollFetchJobs(true);
        }
      } catch (err) {
        btn.disabled = false;
        if (state.bootSeq === startBootSeq && String(state.ledgerId || "") === startLedger) {
          showToast(`Cancel failed: ${err.message || err.status}`);
        }
      }
    });
  });
  tray.querySelectorAll("[data-toggle-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const card = btn.closest(".fetch-job-card");
      if (!card) return;
      const expanded = card.classList.toggle("expanded");
      if (expanded) state.expandedJobIds.add(card.dataset.jobId);
      else state.expandedJobIds.delete(card.dataset.jobId);
      btn.textContent = expanded ? "Hide details" : "Details";
      btn.setAttribute("aria-expanded", String(expanded));
    });
  });
  tray.querySelectorAll("[data-retry-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const job = (state.fetchJobs || []).find((j) => j.job_id === btn.dataset.retryJob);
      if (!job) return;
      const opts = { mode: "standard", ledgerId: job.ledger_id || state.ledgerId };
      // A wrong-login check retries as the planner's whole-postbox check, not a fixed range.
      if (isOtherLoginJob(job)) { /* planner decides */ }
      else if (job.from_date) { opts.fromDate = job.from_date; opts.toDate = job.to_date || ""; }
      else if (job.month) opts.month = job.month;
      startVncFetch(job.provider, opts, btn, null, job.account_id || "").then((started) => {
        if (!started) return;
        state.dismissedJobIds.add(job.job_id);
        persistDismissedJobIds();
        renderFetchJobTray();
      });
    });
  });
  tray.querySelectorAll("[data-resume-backfill-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const job = (state.fetchJobs || []).find((j) => j.job_id === btn.dataset.resumeBackfillJob);
      if (!job) return;
      startVncFetch(job.provider, { mode: "standard", ledgerId: job.ledger_id || state.ledgerId }, btn, null, job.account_id || "").then((started) => {
        if (!started) return;
        state.dismissedJobIds.add(job.job_id);
        persistDismissedJobIds();
        renderFetchJobTray();
      });
    });
  });
  tray.querySelectorAll("[data-dismiss-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.dismissedJobIds.add(btn.dataset.dismissJob);
      persistDismissedJobIds();
      renderFetchJobTray();
      refreshRailIfAlertsChanged();
    });
  });
  tray.querySelectorAll("[data-copy-diag]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.closest(".diag-details")?.querySelector(".diag-pre")?.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        showToast("Diagnostics copied");
      } catch {
        showToast("Could not copy diagnostics", "err");
      }
    });
  });
  tray.querySelectorAll("[data-goto-acct]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      goToAccount(a.dataset.gotoAcct);
    });
  });
}

export async function pollFetchJobs(immediate = false) {
  if (state.sessionExpired) return;
  const mySeq = ++state.pollSeq;
  const reqLedger = state.ledgerId;
  const reqBootSeq = state.bootSeq;
  const isStalePoll = () => mySeq !== state.pollSeq || reqBootSeq !== state.bootSeq || reqLedger !== state.ledgerId;
  if (state.fetchJobsTimer) {
    clearTimeout(state.fetchJobsTimer);
    state.fetchJobsTimer = null;
  }
  try {
    const res = await api(`/api/fetch/jobs?${ledgerParam()}`);
    if (isStalePoll()) return;
    const jobs = Array.isArray(res?.jobs) ? res.jobs : [];
    let needsRefresh = false;

    const currentJobIds = new Set(jobs.map((j) => j.job_id));
    for (const [prevId, prevState] of state.prevJobStates.entries()) {
      const prevLedger = state.jobLedgerIds?.get(prevId);
      if (prevLedger && reqLedger && prevLedger !== reqLedger) continue;
      if (ACTIVE_JOB_STATES.has(prevState) && !currentJobIds.has(prevId)) {
        closeTrackedPopup(prevId);
        state.prevJobStates.delete(prevId);
        state.jobLedgerIds?.delete(prevId);
        needsRefresh = true;
        showToast("Server restarted during download — refreshing library to check archived statements");
      }
    }

    for (const job of jobs) {
      const prev = state.prevJobStates.get(job.job_id);
      const cur = job.state;
      if (job.runner === "laptop" && cur === "waiting" && prev !== "waiting") {
        const label = job.display_name || PROVIDER_LABELS[job.provider] || job.provider || "Portal";
        showToast(`Sign in to ${label} in your Chrome tab, then click Continue.`);
      }
      if (cur === "waiting" && job.reopened && prev === "saving") {
        const label = job.display_name || PROVIDER_LABELS[job.provider] || job.provider || "Portal";
        showToast(`${label}: one more confirmation needed — open the sign-in window to continue.`);
      }
      if (cur === "saving" || TERMINAL_JOB_STATES.has(cur)) {
        const closed = closeTrackedPopup(job.job_id);
        if (closed && cur === "saving") {
          const label = job.display_name || PROVIDER_LABELS[job.provider] || job.provider;
          showToast(`Signed in to ${label} — downloading statements in background…`);
        }
      }
      if (prev && ACTIVE_JOB_STATES.has(prev) && TERMINAL_JOB_STATES.has(cur)) {
        needsRefresh = true;
        const label = job.display_name || PROVIDER_LABELS[job.provider] || job.provider;
        if (isOtherLoginJob(job)) {
          showToast(`${label}: ${job.status_note || "signed in with another account's login."}`);
        } else if (cur === "connected") {
          showToast(`${label}: ${job.ingested || 0} new statement(s) archived`);
        } else if (cur === "connected_triage") {
          showToast(`${label}: ${job.ingested || 0} archived — some files need triage`);
        } else if (cur === "empty") {
          showToast(`${label}: no new statements available`);
        } else if (cur === "partial" || cur === "partial_triage") {
          const errCount = (job.errors || []).length;
          if (errCount === 0 && job.status_note) {
            showToast(`${label}: ${job.status_note}`);
          } else {
            showToast(`${label}: partially archived (${errCount} error(s))`);
          }
        } else if (cur === "failed") {
          showToast(`${label}: fetch failed`);
        }
      }
      state.prevJobStates.set(job.job_id, cur);
      if (job.ledger_id || reqLedger) {
        state.jobLedgerIds?.set(job.job_id, job.ledger_id || reqLedger);
      }
    }

    state.fetchJobs = jobs;
    renderFetchJobTray();
    refreshRailIfAlertsChanged();
    await _syncQueue.onJobsUpdate(jobs);
    if (isStalePoll()) return;
    if (needsRefresh) {
      await refreshLibraryAfterIngest();
    }
    if (isStalePoll()) return;
    const hasActive = jobs.some((j) => ACTIVE_JOB_STATES.has(j.state)) || _syncQueue.isActive();
    if (hasActive || (immediate && jobs.some((j) => j.state === "ready"))) {
      if (state.fetchJobsTimer) clearTimeout(state.fetchJobsTimer);
      state.fetchJobsTimer = setTimeout(() => pollFetchJobs(false), 2000);
    }
  } catch (err) {
    if (isStalePoll()) return;
    if (state.sessionExpired || err?.status === 401 || err?.status === 404) {
      if (state.fetchJobsTimer) {
        clearTimeout(state.fetchJobsTimer);
        state.fetchJobsTimer = null;
      }
      return;
    }
    if (err?.status === 403 && isMembershipDenialError(err)) {
      if (state.fetchJobsTimer) {
        clearTimeout(state.fetchJobsTimer);
        state.fetchJobsTimer = null;
      }
      if (typeof hooks.handleWorkspaceAccessDenied === "function") {
        await hooks.handleWorkspaceAccessDenied(reqLedger, err);
      }
      return;
    }
    if (state.fetchJobs.some((j) => ACTIVE_JOB_STATES.has(j.state))) {
      if (state.fetchJobsTimer) clearTimeout(state.fetchJobsTimer);
      state.fetchJobsTimer = setTimeout(() => pollFetchJobs(false), 4000);
    }
  }
}

export async function startVncFetch(provider, optsOrMonth, btn, statusEl, accountId = "") {
  const opts = typeof optsOrMonth === "string"
    ? { month: optsOrMonth, mode: state.fetchMode || "standard" }
    : (optsOrMonth || {});
  const startLedger = String(opts.ledgerId || state.ledgerId || "");
  const startBootSeq = state.bootSeq;
  const isStaleStart = () => state.bootSeq !== startBootSeq || String(state.ledgerId || "") !== startLedger;
  const label = PROVIDER_LABELS[provider] || provider;
  const runner = effectiveFetchRunner(provider);
  const initialDeviceUrl = runner === "android"
    ? buildCompactDeviceViewUrl(state.me?.runners?.android?.live_view_url || "")
    : "";
  const popup = runner === "vnc"
    ? openSigninPopup("about:blank")
    : (initialDeviceUrl ? openDevicePopup(initialDeviceUrl) : null);
  if (btn) btn.disabled = true;
  if (statusEl) {
    statusEl.className = "fetch-status-note busy";
    statusEl.textContent = runner === "laptop"
      ? `Starting ${label} in your Laptop Chrome…`
      : runner === "android"
        ? `Starting ${label} on mobile device…`
        : `Opening ${label} sign-in window…`;
  }
  try {
    const payload = { provider, runner, mode: opts.mode || "standard", ledger_id: startLedger };
    if (opts.fromDate && /^20\d{2}-\d{2}-\d{2}$/.test(opts.fromDate)) {
      payload.from_date = opts.fromDate;
      if (opts.toDate && /^20\d{2}-\d{2}-\d{2}$/.test(opts.toDate)) payload.to_date = opts.toDate;
    } else if (opts.month && /^\d{4}-\d{2}$/.test(opts.month)) {
      payload.month = opts.month;
    }
    if (accountId) payload.account_id = accountId;
    const res = await api("/api/fetch/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (btn) btn.disabled = false;
    if (statusEl) statusEl.textContent = "";
    if (isStaleStart()) {
      if (popup && !popup.closed) {
        try { popup.close(); } catch { /* ignore */ }
      }
      return false;
    }

    if (res && (res.runner === "laptop" || res.runner === "android")) {
      const respDeviceUrl = res.runner === "android"
        ? buildCompactDeviceViewUrl(res.interaction?.url || "")
        : "";
      if (res.runner === "android" && respDeviceUrl && popup && !popup.closed) {
        try { popup.focus(); } catch { /* ignore */ }
        if (res.job_id) state.openPopups.set(res.job_id, popup);
      } else if (popup && !popup.closed) {
        try { popup.close(); } catch { /* ignore */ }
      }
      state.dismissedJobIds.delete(res.job_id);
      if (res.job_id) {
        state.prevJobStates.set(res.job_id, "starting");
        state.jobLedgerIds.set(res.job_id, startLedger);
      }
      showToast(
        res.runner === "android"
          ? `Started ${label} on mobile device`
          : `Started ${label} in your Laptop Chrome`
      );
      await pollFetchJobs(true);
      return true;
    }
    if (res && res.url) {
      if (!isSafeSameOriginUrl(res.url)) {
        throw new Error("Blocked unsafe redirect URL");
      }
      if (res.job_id) {
        state.dismissedJobIds.delete(res.job_id);
        state.prevJobStates.set(res.job_id, "starting");
        state.jobLedgerIds.set(res.job_id, startLedger);
      }
      if (popup && !popup.closed) {
        popup.location.replace(res.url);
        popup.focus();
        if (res.job_id) state.openPopups.set(res.job_id, popup);
        await pollFetchJobs(true);
        return true;
      }
      window.location.assign(res.url);
      return true;
    }
    throw new Error("Missing sign-in URL");
  } catch (err) {
    if (popup && !popup.closed) {
      try { popup.close(); } catch { /* ignore */ }
    }
    if (btn) btn.disabled = false;
    if (isStaleStart()) return false;
    const msg = `Could not start ${label} fetch: ${err.message || err.status}`;
    if (statusEl) {
      statusEl.className = "fetch-status-note err";
      statusEl.textContent = msg;
    } else {
      showToast(msg);
    }
    return false;
  }
}

export function renderActionControlHtml(row, { compact = false, extraMenuItemsHtml = "" } = {}) {
  const fetchEnabled = Boolean(state.me?.fetch_enabled);
  const fetchAvailable = state.me?.fetch_available !== false;
  const autoFeeds = new Set(state.me?.automated_feeds || []);
  const vncCapable = isPortalRow(row);
  const providerSlug = String(row.provider || "").trim().toLowerCase() || (row.account_id || "").split("-")[0];

  if (!canEditLedger()) {
    if (extraMenuItemsHtml && extraMenuItemsHtml.trim()) {
      return `<details class="sync-overflow"><summary class="btn btn-xs sync-overflow-trigger" aria-label="More options" title="More options">⋯</summary><div class="sync-overflow-menu" role="menu">${extraMenuItemsHtml}</div></details>`;
    }
    if (row.status === "closed") {
      return `<span class="acct-meta">${row.closed_on ? `Closed ${esc(row.closed_on)}` : "Closed"}</span>`;
    }
    return `<span class="acct-meta">${esc(fmtChannel(row.channel, row))}</span>`;
  }

  if (row.status === "closed") {
    const closedLabel = `<span class="acct-meta">${row.closed_on ? `Closed ${esc(row.closed_on)}` : "Closed"}</span>`;
    if (!extraMenuItemsHtml) return closedLabel;
    return `${closedLabel} <details class="sync-overflow"><summary class="btn btn-xs sync-overflow-trigger" aria-label="More account options" title="More account options">⋯</summary><div class="sync-overflow-menu" role="menu">${extraMenuItemsHtml}</div></details>`;
  }
  const controls = [];
  const policy = state.me?.policies?.[providerSlug];
  const hasServerRunners = Boolean(policy && Array.isArray(policy.available_runners));
  const eligibleRunners = getEligibleRunners(providerSlug);
  const canSync = hasServerRunners
    ? eligibleRunners.length > 0
    : (vncCapable && eligibleRunners.length > 0);
  const synciConnFeeds = [...autoFeeds].filter((s) => String(s || "").startsWith("synci-conn:"));
  let feedSource = null;
  if (autoFeeds.has(row.channel)) {
    feedSource = row.channel;
  } else if (row.channel === "synci" && synciConnFeeds.length > 0) {
    feedSource = synciConnFeeds.length === 1 ? synciConnFeeds[0] : "";
  }
  const hasAutoFeed = feedSource !== null && !compact;
  const isSynciFeed = row.channel === "synci" || (feedSource && feedSource.startsWith("synci-conn:"));
  const feedTitle = isSynciFeed
    ? "Sync latest balances and statements from Synci Open Banking"
    : `Rescan local ${fmtChannel(row.channel)} mirror for new files`;
  const refreshMenuItem = hasAutoFeed && canSync
    ? `<button type="button" class="sync-menu-item feed-refresh-btn" role="menuitem" data-source="${esc(feedSource)}" title="${esc(feedTitle)}">Refresh ${esc(fmtChannel(row.channel))}</button>`
    : "";
  if (hasAutoFeed && !canSync) {
    controls.push(`<button type="button" class="btn btn-xs feed-refresh-btn" data-source="${esc(feedSource)}" title="${esc(feedTitle)}">Refresh ${esc(fmtChannel(row.channel))}</button>`);
  }
  if (canSync) {
    const plan = row.sync_plan || null;
    const planKind = String(plan?.kind || "incremental");
    const planLabel = (plan && plan.label) ? String(plan.label) : "Sync new";
    const missingMo = Number(plan?.missing_months || 0);
    const rangeHint = (plan?.from_date && plan?.to_date) ? `${plan.from_date} – ${plan.to_date}` : "";
    const planTitle = [
      planLabel,
      rangeHint && `(${rangeHint}${missingMo > 0 ? ` · ${missingMo} mo remaining` : ""})`,
    ].filter(Boolean).join(" ");
    const curRunner = effectiveFetchRunner(providerSlug);
    const isAndroid = curRunner === "android";
    let primaryText;
    if (row.coverage_status === "on_demand" && planKind === "backfill") {
      primaryText = compact ? "Check" : "Check all documents";
    } else if (planKind === "backfill") {
      primaryText = compact ? "Backfill" : (isAndroid ? "Backfill via phone" : "Backfill");
    } else if (planKind === "resume_backfill") {
      primaryText = compact ? "Resume" : (isAndroid ? "Resume via phone" : "Resume backfill");
    } else {
      primaryText = compact ? "Sync" : (isAndroid ? "Sync via phone" : "Sync now");
    }
    const capSpec = state.me?.fetch_capabilities?.[providerSlug];
    const hasArchive = Boolean(
      (policy && (policy.has_archive_mode || (Array.isArray(policy.archive_artifacts) && policy.archive_artifacts.length)))
      || (capSpec && Array.isArray(capSpec.artifacts) && capSpec.artifacts.some((a) => a && a.archive))
    );
    const runnerMenuItems = eligibleRunners.length >= 2
      ? `<div class="sync-menu-sep"></div>
         <div class="sync-menu-label">Runner</div>
         ${eligibleRunners.map((rid) => `<button type="button" class="sync-menu-item${curRunner === rid ? " active" : ""}" role="menuitem" data-sync-runner="${esc(rid)}">${curRunner === rid ? "✓ " : ""}${esc(runnerLabel(rid))}</button>`).join("")}`
      : "";
    const archiveItem = hasArchive
      ? `<button type="button" class="sync-menu-item" role="menuitem" data-sync-action="archive" data-provider="${esc(providerSlug)}" data-account-id="${esc(row.account_id || "")}">Sync archive docs</button>`
      : "";
    const extraSep = extraMenuItemsHtml ? `<div class="sync-menu-sep"></div>${extraMenuItemsHtml}` : "";
    const syncBtn = `<button type="button" class="btn btn-primary btn-xs fetch-btn" data-provider="${esc(providerSlug)}" data-account-id="${esc(row.account_id || "")}" title="${esc(planTitle)}" aria-label="${esc(planTitle)}">${esc(primaryText)}</button>`;
    const overflowMenu = `<details class="sync-overflow">
      <summary class="btn btn-xs sync-overflow-trigger" aria-label="More options" title="More options">⋯</summary>
      <div class="sync-overflow-menu" role="menu">
        ${archiveItem}
        <button type="button" class="sync-menu-item" role="menuitem" data-sync-action="custom-range" data-provider="${esc(providerSlug)}" data-account-id="${esc(row.account_id || "")}">Custom date range…</button>
        ${refreshMenuItem}
        ${runnerMenuItems}
        ${extraSep}
      </div>
    </details>`;
    controls.push(`<span class="sync-split-group">${syncBtn}${overflowMenu}</span>`);
  } else {
    if (vncCapable && fetchEnabled && !fetchAvailable) {
      controls.push(`<span class="badge warn" title="Sign-in window sidecar is currently unreachable">VNC unavailable</span>`);
    } else if (vncCapable) {
      controls.push(`<span class="badge" title="Async noVNC provider migration in progress">VNC pending</span>`);
    }
    if (extraMenuItemsHtml) {
      controls.push(`<details class="sync-overflow"><summary class="btn btn-xs sync-overflow-trigger" aria-label="More options" title="More options">⋯</summary><div class="sync-overflow-menu" role="menu">${extraMenuItemsHtml}</div></details>`);
    }
  }
  if (controls.length) {
    return controls.join(" ");
  }
  if (compact && autoFeeds.has(row.channel)) {
    return `<span class="acct-meta">Automated</span>`;
  }
  return `<span class="acct-meta">${esc(fmtChannel(row.channel, row))}</span>`;
}

hooks.renderFetchJobTray = renderFetchJobTray;
