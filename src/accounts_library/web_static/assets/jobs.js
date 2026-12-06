import {
  ACTIVE_JOB_STATES,
  PROVIDER_LABELS,
  TERMINAL_JOB_STATES,
  api,
  esc,
  fmtPeriod,
  fmtShortTime,
  formatJobBadge,
  hooks,
  isSafeSameOriginUrl,
  persistDismissedJobIds,
  popModal,
  pushModal,
  renderDiagnosticsDetailsHtml,
  showToast,
  state,
} from "./core.js";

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

export function effectiveFetchRunner(providerSlug = "") {
  if (providerSlug) {
    const eligible = getEligibleRunners(providerSlug);
    if (eligible.length === 1) return eligible[0];
    if (eligible.length > 1) {
      return eligible.includes(state.fetchRunner) ? state.fetchRunner : eligible[0];
    }
  }
  if (!state.me?.laptop_available) return "vnc";
  if (state.fetchRunner === "laptop") return "laptop";
  if (state.me?.fetch_available === false) return "laptop";
  return "vnc";
}

export function setFetchRunner(runner) {
  state.fetchRunner = ["vnc", "laptop", "android"].includes(runner) ? runner : "vnc";
  try { localStorage.setItem("al_fetch_runner", state.fetchRunner); } catch { /* ignore */ }
  document.querySelectorAll("[data-sync-runner]").forEach((btn) => {
    const rid = btn.dataset.syncRunner;
    const isCur = rid === state.fetchRunner;
    btn.classList.toggle("active", isCur);
    btn.textContent = `${isCur ? "✓ " : ""}${runnerLabel(rid)}`;
  });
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
  if (sub) sub.textContent = accountId ? `${label} · ${accountId}` : label;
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
}

document.addEventListener("click", (ev) => {
  document.querySelectorAll("details.sync-overflow[open]").forEach((d) => {
    if (!d.contains(ev.target)) d.open = false;
  });
});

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

export async function refreshLibraryAfterIngest() {
  try {
    const [me, accts, cov] = await Promise.all([
      api(`/api/me?${ledgerParam()}`),
      api(`/api/accounts?${ledgerParam()}`),
      api(`/api/coverage?${ledgerParam()}`),
    ]);
    state.me = me;
    state.ledgers = me.ledgers || [];
    state.accounts = accts.accounts || [];
    state.coverage = cov;
    state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
    hooks.renderRail();
    if (!state.activeDocId) {
      await hooks.renderCurrentWorkspace({ reuseCoverage: true });
    }
  } catch { /* ignore background refresh errors */ }
}


export function renderFetchJobTray() {
  const tray = document.getElementById("fetch-job-tray");
  if (!tray) return;
  const visible = (state.fetchJobs || []).filter((j) => !state.dismissedJobIds.has(j.job_id));
  if (!visible.length) {
    tray.classList.add("hidden");
    tray.innerHTML = "";
    return;
  }
  const openDetailIds = new Set(
    Array.from(tray.querySelectorAll(".fetch-job-card[data-job-id] details.job-details:not(.diag-details)[open]"))
      .map((el) => el.closest(".fetch-job-card")?.dataset.jobId)
      .filter(Boolean)
  );
  const openDiagIds = new Set(
    Array.from(tray.querySelectorAll(".fetch-job-card[data-job-id] details.diag-details[open]"))
      .map((el) => el.closest(".fetch-job-card")?.dataset.jobId)
      .filter(Boolean)
  );
  const acctNameById = new Map(state.accounts.map((a) => [a.account_id, a.display_name || a.account_id]));
  tray.classList.remove("hidden");
  tray.innerHTML = visible.map((job) => {
    const active = ACTIVE_JOB_STATES.has(job.state);
    const badge = formatJobBadge(job);
    const cardCls = active ? "state-active" : badge.cls === "ok" ? "state-ok" : badge.cls === "warn" ? "state-warn" : badge.cls === "err" ? "state-err" : "";
    const label = job.display_name || PROVIDER_LABELS[job.provider] || job.provider || "Portal";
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
            `<a class="job-doc-link" href="/d/${encodeURIComponent(d.document_id)}" data-job-doc="${esc(d.document_id)}">
              <span class="job-doc-name" title="${esc(d.filename)}">${esc(d.filename)}</span>
              <span class="badge ${d.created ? "ok" : ""}">${d.created ? "New" : "Same"}</span>
            </a>`
          );
        }
      }
      docsHtml = `<div class="job-docs-list">${chunks.join("")}</div>`;
    }

    let detailsHtml = "";
    if (skipped.length || errors.length) {
      const fmtSkip = (s) => {
        if (s && typeof s === "object") {
          const head = s.artifact || s.name || s.id || "";
          const reason = s.reason || s.message || "";
          return [head, reason].filter(Boolean).join(": ") || JSON.stringify(s);
        }
        return String(s ?? "");
      };
      const lines = [
        ...errors.map((e) => `<li>Error: ${esc(e)}</li>`),
        ...skipped.map((s) => `<li>Skipped: ${esc(fmtSkip(s))}</li>`),
      ].join("");
      const shouldOpen = errors.length > 0 || openDetailIds.has(job.job_id);
      detailsHtml = `<details class="job-details"${shouldOpen ? " open" : ""}>
        <summary>${errors.length ? `${errors.length} error(s)` : ""}${errors.length && skipped.length ? " · " : ""}${skipped.length ? `${skipped.length} skipped` : ""}</summary>
        <ul>${lines}</ul>
      </details>`;
    }

    const rangeLabel = job.month
      ? `Period ${job.month}`
      : (job.from_date && job.to_date ? `${job.from_date} – ${job.to_date}` : "");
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
      : ((job.state === "partial" || job.state === "failed") && job.status_note
          ? job.status_note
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
      const liveUrl = String(interaction?.url || "").trim();
      let safeHttpsUrl = "";
      if (liveUrl) {
        try {
          const parsed = new URL(liveUrl);
          if (parsed.protocol === "https:" && parsed.hostname) {
            safeHttpsUrl = parsed.href;
          }
        } catch {
          safeHttpsUrl = "";
        }
      }
      if (safeHttpsUrl) {
        actions.push(`<a class="btn btn-xs" href="${esc(safeHttpsUrl)}" target="_blank" rel="noopener noreferrer">Open device view ↗</a>`);
      }
    }
    if (job.cancellable) {
      actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-cancel-job="${esc(job.job_id)}">Cancel</button>`);
    }
    if (!active) {
      actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-toggle-job="${esc(job.job_id)}">Details</button>`);
      actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-dismiss-job="${esc(job.job_id)}" aria-label="Dismiss">✕</button>`);
    }

    const isOkJob = ["connected", "connected_triage", "ok"].includes(job.state);
    const diagHtml = !active && !isOkJob
      ? renderDiagnosticsDetailsHtml(
          job.diagnostics,
          job.timings_s,
          { run_id: job.run_id || "", runner: job.runner || "" },
          "job-details diag-details",
          openDiagIds.has(job.job_id)
        )
      : "";

    const runnerBadgeHtml = job.runner === "laptop"
      ? `<span class="badge info">Laptop Chrome</span>`
      : job.runner === "android"
        ? `<span class="badge info">Mobile device</span>`
        : "";
    const compactCls = !active ? " is-terminal-compact" : "";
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
  tray.querySelectorAll("[data-focus-job]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const jid = btn.dataset.focusJob;
      try {
        await api(`/api/fetch/jobs/${encodeURIComponent(jid)}/focus`, { method: "POST" });
      } catch (err) {
        showToast(`Could not focus Chrome tab: ${err.message || err.status}`, "err");
      } finally {
        btn.disabled = false;
      }
    });
  });
  tray.querySelectorAll("[data-cancel-job]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const jid = btn.dataset.cancelJob;
      try {
        await api(`/api/fetch/jobs/${encodeURIComponent(jid)}/cancel`, { method: "POST" });
        closeTrackedPopup(jid);
        await pollFetchJobs(true);
      } catch (err) {
        btn.disabled = false;
        showToast(`Cancel failed: ${err.message || err.status}`);
      }
    });
  });
  tray.querySelectorAll("[data-toggle-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const card = btn.closest(".fetch-job-card");
      if (!card) return;
      const expanded = card.classList.toggle("expanded");
      btn.textContent = expanded ? "Hide" : "Details";
    });
  });
  tray.querySelectorAll("[data-dismiss-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.dismissedJobIds.add(btn.dataset.dismissJob);
      persistDismissedJobIds();
      renderFetchJobTray();
    });
  });
}

export async function pollFetchJobs(immediate = false) {
  if (state.sessionExpired) return;
  const mySeq = ++state.pollSeq;
  if (state.fetchJobsTimer) {
    clearTimeout(state.fetchJobsTimer);
    state.fetchJobsTimer = null;
  }
  try {
    const res = await api("/api/fetch/jobs");
    if (mySeq !== state.pollSeq) return;
    const jobs = Array.isArray(res?.jobs) ? res.jobs : [];
    let needsRefresh = false;

    const currentJobIds = new Set(jobs.map((j) => j.job_id));
    for (const [prevId, prevState] of state.prevJobStates.entries()) {
      if (ACTIVE_JOB_STATES.has(prevState) && !currentJobIds.has(prevId)) {
        closeTrackedPopup(prevId);
        state.prevJobStates.delete(prevId);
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
        if (cur === "connected") {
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
    }

    state.fetchJobs = jobs;
    renderFetchJobTray();
    if (needsRefresh) {
      await refreshLibraryAfterIngest();
    }
    if (mySeq !== state.pollSeq) return;
    const hasActive = jobs.some((j) => ACTIVE_JOB_STATES.has(j.state));
    if (hasActive || (immediate && jobs.some((j) => j.state === "ready"))) {
      if (state.fetchJobsTimer) clearTimeout(state.fetchJobsTimer);
      state.fetchJobsTimer = setTimeout(() => pollFetchJobs(false), 2000);
    }
  } catch (err) {
    if (mySeq !== state.pollSeq) return;
    if (state.sessionExpired || err?.status === 401) {
      if (state.fetchJobsTimer) {
        clearTimeout(state.fetchJobsTimer);
        state.fetchJobsTimer = null;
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
  const label = PROVIDER_LABELS[provider] || provider;
  const runner = effectiveFetchRunner(provider);
  const popup = runner === "vnc" ? openSigninPopup("about:blank") : null;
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
    const payload = { provider, runner, mode: opts.mode || "standard" };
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

    if (res && (res.runner === "laptop" || res.runner === "android")) {
      if (popup && !popup.closed) popup.close();
      state.dismissedJobIds.delete(res.job_id);
      if (res.job_id) state.prevJobStates.set(res.job_id, "starting");
      showToast(
        res.runner === "android"
          ? `Started ${label} on mobile device`
          : `Started ${label} in your Laptop Chrome`
      );
      await pollFetchJobs(true);
      return;
    }
    if (res && res.url) {
      if (!isSafeSameOriginUrl(res.url)) {
        throw new Error("Blocked unsafe redirect URL");
      }
      if (res.job_id) {
        state.dismissedJobIds.delete(res.job_id);
        state.prevJobStates.set(res.job_id, "starting");
      }
      if (popup && !popup.closed) {
        popup.location.replace(res.url);
        popup.focus();
        if (res.job_id) state.openPopups.set(res.job_id, popup);
        await pollFetchJobs(true);
        return;
      }
      window.location.assign(res.url);
      return;
    }
    throw new Error("Missing sign-in URL");
  } catch (err) {
    if (popup && !popup.closed) {
      try { popup.close(); } catch { /* ignore */ }
    }
    if (btn) btn.disabled = false;
    const msg = `Could not start ${label} fetch: ${err.message || err.status}`;
    if (statusEl) {
      statusEl.className = "fetch-status-note err";
      statusEl.textContent = msg;
    } else {
      showToast(msg);
    }
  }
}

export function renderActionControlHtml(row, { compact = false } = {}) {
  const fetchEnabled = Boolean(state.me?.fetch_enabled);
  const fetchAvailable = state.me?.fetch_available !== false;
  const fetchProviders = new Set(state.me?.fetch_providers || []);
  const autoFeeds = new Set(state.me?.automated_feeds || []);
  const vncCapable = row.channel === "vnc" || row.secondary_channel === "vnc";
  const providerSlug = String(row.provider || "").trim().toLowerCase() || (row.account_id || "").split("-")[0];

  if (row.status === "closed") {
    return `<span class="acct-meta">${row.closed_on ? `Closed ${esc(row.closed_on)}` : "Closed"}</span>`;
  }
  const controls = [];
  const policy = state.me?.policies?.[providerSlug];
  const hasServerRunners = Boolean(policy && Array.isArray(policy.available_runners));
  const eligibleRunners = getEligibleRunners(providerSlug);
  const canSync = hasServerRunners
    ? eligibleRunners.length > 0
    : (vncCapable && eligibleRunners.length > 0);
  const isDualChannel = autoFeeds.has(row.channel) && (vncCapable || canSync);
  if (autoFeeds.has(row.channel) && !compact) {
    controls.push(`<button type="button" class="btn btn-xs feed-refresh-btn" data-source="${esc(row.channel)}" title="Rescan local ${esc(fmtChannel(row.channel))} mirror for new files">Refresh ${esc(fmtChannel(row.channel))}</button>`);
  }
  if (canSync) {
    const acctMatch = state.accounts.find((a) => a.account_id === row.account_id);
    const plan = row.sync_plan || acctMatch?.sync_plan || null;
    const planLabel = (plan && plan.label) ? String(plan.label) : "Sync new";
    const primaryText = compact ? "Sync" : (isDualChannel ? "Sync Portal" : "Sync");
    const capSpec = state.me?.fetch_capabilities?.[providerSlug];
    const hasArchive = Boolean(
      (policy && (policy.has_archive_mode || (Array.isArray(policy.archive_artifacts) && policy.archive_artifacts.length)))
      || (capSpec && Array.isArray(capSpec.artifacts) && capSpec.artifacts.some((a) => a && a.archive))
    );
    const curRunner = effectiveFetchRunner(providerSlug);
    const runnerMenuItems = eligibleRunners.length >= 2
      ? `<div class="sync-menu-sep"></div>
         <div class="sync-menu-label">Runner</div>
         ${eligibleRunners.map((rid) => `<button type="button" class="sync-menu-item${curRunner === rid ? " active" : ""}" data-sync-runner="${esc(rid)}">${curRunner === rid ? "✓ " : ""}${esc(runnerLabel(rid))}</button>`).join("")}`
      : "";
    const archiveItem = hasArchive
      ? `<button type="button" class="sync-menu-item" data-sync-action="archive" data-provider="${esc(providerSlug)}" data-account-id="${esc(row.account_id || "")}">Sync archive docs</button>`
      : "";
    const syncBtn = `<button type="button" class="btn btn-primary btn-xs fetch-btn" data-provider="${esc(providerSlug)}" data-account-id="${esc(row.account_id || "")}" title="${esc(planLabel)}" aria-label="${esc(planLabel)}">${esc(primaryText)}</button>`;
    const overflowMenu = `<details class="sync-overflow">
      <summary class="btn btn-xs sync-overflow-trigger" aria-label="More sync options" title="More sync options">⋯</summary>
      <div class="sync-overflow-menu" role="menu">
        ${archiveItem}
        <button type="button" class="sync-menu-item" data-sync-action="custom-range" data-provider="${esc(providerSlug)}" data-account-id="${esc(row.account_id || "")}">Custom date range…</button>
        ${runnerMenuItems}
      </div>
    </details>`;
    controls.push(`<span class="sync-split-group">${syncBtn}${overflowMenu}</span>`);
  } else if (vncCapable && fetchEnabled && !fetchAvailable) {
    controls.push(`<span class="badge warn" title="Sign-in window sidecar is currently unreachable">VNC unavailable</span>`);
  } else if (vncCapable) {
    controls.push(`<span class="badge" title="Async noVNC provider migration in progress">VNC pending</span>`);
  }
  if (controls.length) {
    return controls.join(" ");
  }
  if (compact && autoFeeds.has(row.channel)) {
    return `<span class="acct-meta">Automated</span>`;
  }
  return `<span class="acct-meta">${esc(fmtChannel(row.channel, row))}</span>`;
}

