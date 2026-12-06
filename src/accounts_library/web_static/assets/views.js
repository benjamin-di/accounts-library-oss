import {
  CHANNEL_LABELS,
  FAMILY_LABELS,
  PROVIDER_LABELS,
  api,
  buildAccountUrl,
  dotClassForAccount,
  esc,
  fmtBytes,
  fmtChannel,
  fmtFamily,
  fmtPeriod,
  fmtRelativeTime,
  fmtRole,
  fmtScope,
  fmtShortDate,
  fmtShortTime,
  fmtStatus,
  formatPreviewCell,
  getMetadataLists,
  getRealAccounts,
  getTriageCount,
  highlightTermHtml,
  hooks,
  humanizeDocTitle,
  isUnmappedAccount,
  ledgerParam,
  mergeAndSortActivity,
  pickBalanceColumns,
  pickJsonColumns,
  primaryAccountStatus,
  pushAccountUrl,
  renderActivityRowsHtml,
  renderDiagnosticsDetailsHtml,
  showToast,
  state,
  syncProviderLabelsFromMe,
} from "./core.js";
import {
  bindSyncOverflowMenus,
  effectiveFetchRunner,
  getEligibleRunners,
  renderActionControlHtml,
  runnerLabel,
  setFetchRunner,
  startVncFetch,
} from "./jobs.js";
import { openAccountRulesModal, openMoveDocumentModal, renderTriageView } from "./triage.js";
import { openDocument } from "./reader.js";

export function renderLedgerSwitcher() {
  const sel = document.getElementById("ledger-switcher");
  if (!sel) return;
  if (state.ledgers.length <= 1) {
    sel.classList.add("hidden");
    return;
  }
  sel.classList.remove("hidden");
  sel.innerHTML = state.ledgers
    .map((l) => `<option value="${esc(l.ledger_id)}"${l.ledger_id === state.ledgerId ? " selected" : ""}>${esc(l.display_name || l.ledger_id)}</option>`)
    .join("");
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

export function populateUploadModalAccounts(preselectId = null) {
  const sel = document.getElementById("upload-account-select");
  if (!sel) return;
  const real = getRealAccounts();
  const active = real.filter((a) => a.status !== "closed");
  const closed = real.filter((a) => a.status === "closed");
  const opt = (a) =>
    `<option value="${esc(a.account_id)}" data-provider="${esc(a.provider || "upload")}" data-scope="${esc(a.owner_scope === "private" ? "private" : "ledger")}">${esc(a.institution)} — ${esc(a.display_name || a.account_id)}</option>`;
  sel.innerHTML =
    `<optgroup label="Active Accounts">${active.map(opt).join("")}</optgroup>` +
    (closed.length ? `<optgroup label="Closed Archive">${closed.map(opt).join("")}</optgroup>` : "");
  const target = preselectId || state.selectedAccountId;
  if (target && real.some((a) => a.account_id === target)) {
    sel.value = target;
  }
  syncUploadDefaultsFromSelect();
}

export function syncUploadDefaultsFromSelect() {
  const sel = document.getElementById("upload-account-select");
  const provInput = document.getElementById("upload-provider-input");
  const scopeSelect = document.getElementById("upload-scope-select");
  if (!sel || !sel.selectedOptions.length) return;
  const chosen = sel.selectedOptions[0];
  if (provInput && chosen.dataset.provider) provInput.value = chosen.dataset.provider;
  if (scopeSelect && chosen.dataset.scope) scopeSelect.value = chosen.dataset.scope;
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
      html += `<button type="button" class="acct-item${active}" data-acct="${esc(a.account_id)}">
        <span class="acct-left">
          <span class="status-dot ${esc(dot)}" aria-hidden="true"></span>
          <span>
            <div class="acct-name" title="${esc(a.display_name || a.account_id)}">${esc(a.display_name || a.account_id)}</div>
            <div class="acct-meta">${esc(fmtScope(a.owner_scope))} · ${esc(fmtChannel(a.channel, a))}${a.secondary_channel ? ` + ${esc(fmtChannel(a.secondary_channel, a))}` : ""}</div>
          </span>
        </span>
        <span class="badge">${esc(a.document_count ?? 0)}</span>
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
  host.querySelector("#rail-triage-btn")?.addEventListener("click", () => {
    openTriageWorkspace(true);
  });
  host.querySelectorAll(".acct-item[data-acct]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.triageMode = false;
      state.selectedAccountId = btn.dataset.acct || null;
      state.accountSubtab = "documents";
      state.familyFilter = "";
      state.channelFilter = "";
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
  if (push) history.pushState({}, "", "/?triage=1");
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
  if (!menu || !list) return;
  const links = Array.isArray(state.me?.suite) ? state.me.suite : [];
  if (!links.length) {
    menu.classList.add("hidden");
    list.innerHTML = "";
    return;
  }
  menu.classList.remove("hidden");
  list.innerHTML = links
    .filter((l) => l && l.url && /^https?:\/\//i.test(String(l.url)))
    .map(
      (l) =>
        `<a class="suite-menu-item${l.current ? " current" : ""}" href="${esc(l.url)}" role="menuitem"${l.current ? ' aria-current="page"' : ' rel="noopener"'}>${esc(l.label || l.name || l.url)}</a>`
    )
    .join("");
}

export function renderUserMenu() {
  const userMenu = document.getElementById("user-menu");
  const staticLabel = document.getElementById("user-label-static");
  const logoutForm = document.getElementById("logout-form");
  const oidcEnabled = state.me?.oidc_enabled !== false;
  if (userMenu && staticLabel) {
    userMenu.classList.toggle("hidden", !oidcEnabled);
    staticLabel.classList.toggle("hidden", oidcEnabled);
    if (!oidcEnabled) userMenu.open = false;
  }
  if (logoutForm) {
    logoutForm.classList.toggle("hidden", !oidcEnabled);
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
  return `<div class="feed-grid">
    ${sources.map((s) => {
      const ok = s.last_status === "completed" || s.last_status === "ok";
      const det = s.last_details || {};
      const findingsCount = Number(det.findings || 0);
      const badgeCls = !ok
        ? (s.last_status === "failed" || s.last_status === "error" ? "err" : "warn")
        : (findingsCount > 0 ? "warn" : "ok");
      const badgeLabel = ok && findingsCount > 0 ? `${findingsCount} finding${findingsCount === 1 ? "" : "s"}` : fmtStatus(s.last_status);
      const synced = fmtRelativeTime(s.last_synced_at);
      const detailLine = det.error
        ? `Error: ${esc(det.error)}`
        : `Last run: ${esc(s.last_ingested ?? 0)} new · ${esc(det.deduplicated ?? 0)} unchanged · ${esc(det.skipped ?? 0)} skipped${findingsCount > 0 ? ` · <button type="button" class="feed-findings-link" data-open-activity="1">${esc(findingsCount)} finding${findingsCount === 1 ? "" : "s"}</button>` : ""}`;
      const cardCls = [
        "feed-card",
        isSourceSyncing(s.source_name) ? "is-syncing" : "",
        !isSourceSyncing(s.source_name) && state.justSyncedSources.has(s.source_name) ? "just-synced" : "",
      ].filter(Boolean).join(" ");
      return `<div class="${cardCls}" data-source="${esc(s.source_name)}">
        <div>
          <div class="feed-card-title">
            <span class="status-dot ${badgeCls} u-mt-0"></span>
            <span>${esc(fmtChannel(s.source_name))}</span>
            <span class="badge ${badgeCls}">${esc(badgeLabel)}</span>
          </div>
          <div class="feed-card-meta">
            <div>Synced: <b title="${esc(synced.title)}">${esc(synced.label)}</b></div>
            <div>${detailLine}</div>
          </div>
        </div>
        <button type="button" class="btn btn-xs feed-refresh-btn" data-source="${esc(s.source_name)}" title="Rescan local ${esc(fmtChannel(s.source_name))} mirror for new files">Refresh</button>
      </div>`;
    }).join("")}
  </div>`;
}

export function renderAccountShellHtml(acctId) {
  const acct = state.accounts.find((a) => a.account_id === acctId);
  if (!acct) return "";
  const cov = state.coverageMap.get(acctId) || acct;
  const docCount = Number(acct.document_count ?? 0);
  const statusPill = primaryAccountStatus(cov, docCount);
  const cadenceLabel = cov.close_cadence && cov.close_cadence !== "none"
    ? `${cov.acquisition_cadence || "—"} fetch · ${cov.close_cadence} close`
    : (cov.acquisition_cadence || "—");

  return `<section class="account-header-card">
    <div class="account-header-main">
      <div class="account-header-title">
        <h2>${esc(acct.display_name || acct.account_id)}</h2>
        <span class="badge ${esc(statusPill.cls)}">${esc(statusPill.label)}</span>
        <span class="badge">${esc(acct.institution)}</span>
        <span class="badge">${esc(fmtScope(acct.owner_scope))}</span>
        <span class="badge info">${esc(fmtChannel(acct.channel, acct))}${acct.secondary_channel ? ` + ${esc(fmtChannel(acct.secondary_channel, acct))}` : ""}</span>
      </div>
      <div class="account-header-meta">
        <span>Cadence: <b>${esc(cadenceLabel)}</b></span>
        <span>Latest period: <b>${esc(cov.latest_period_end || "—")}</b></span>
        ${docCount > 0 ? (() => { const s = fmtRelativeTime(cov.last_synced_at); return `<span>Last sync: <b title="${esc(s.title)}">${esc(s.label)}</b></span>`; })() : `<span>Status: <b>No documents yet</b></span>`}
        <span>Documents: <b>${esc(docCount)}</b></span>
      </div>
      <div id="acct-fetch-status" class="fetch-status-note"></div>
    </div>
    <div class="account-header-actions">
      ${renderActionControlHtml(cov)}
      <button type="button" class="btn btn-xs" id="acct-rules-btn">Rules</button>
      <button type="button" class="btn btn-xs" id="acct-upload-btn">Upload file</button>
    </div>
  </section>
  <div class="subtabs" role="tablist" aria-label="Account sections">
    <button type="button" class="subtab${state.accountSubtab === "documents" ? " active" : ""}" data-subtab="documents">Documents</button>
    <button type="button" class="subtab${state.accountSubtab === "data" ? " active" : ""}" data-subtab="data">Data &amp; Coverage</button>
    <button type="button" class="subtab${state.accountSubtab === "events" ? " active" : ""}" data-subtab="events">Events</button>
  </div>
  <div id="account-subpane"></div>`;
}

export function bindAccountHeaderEvents(pane) {
  pane.querySelector("#acct-rules-btn")?.addEventListener("click", () => {
    if (state.selectedAccountId) openAccountRulesModal(state.selectedAccountId);
  });
  pane.querySelector("#acct-upload-btn")?.addEventListener("click", () => {
    populateUploadModalAccounts(state.selectedAccountId);
    document.getElementById("upload-backdrop").classList.remove("hidden");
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
    btn.addEventListener("click", () => hooks.triggerFeedSync(btn.dataset.source, btn));
  });
  pane.querySelectorAll(".subtab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.accountSubtab = btn.dataset.subtab;
      pushAccountUrl();
      renderCurrentWorkspace();
    });
  });
}

export function renderScreenshotCards(docs) {
  return docs.map((d) => {
    const cleanTitle = humanizeDocTitle(d);
    const rawUrl = `/api/documents/${encodeURIComponent(d.document_id)}/raw?${ledgerParam()}`;
    return `<button type="button" class="screenshot-card" data-doc="${esc(d.document_id)}">
      <div class="screenshot-thumb-wrap">
        <img class="screenshot-thumb" src="${esc(rawUrl)}" alt="${esc(cleanTitle)}" loading="lazy" />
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

export function renderFilingsTableRows(docs, { showAccount = false } = {}) {
  const acctNameById = new Map(state.accounts.map((a) => [a.account_id, a.display_name || a.account_id]));
  return docs.map((d) => {
    const cleanTitle = humanizeDocTitle(d);
    const fnStem = String(d.filename || "").replace(/\.[^.]+$/, "");
    const showSub = cleanTitle !== d.filename && cleanTitle !== fnStem;
    const docUrl = `/d/${encodeURIComponent(d.document_id)}`;
    const acctCol = showAccount
      ? `<td class="acct-meta">${esc(acctNameById.get(d.account_id) || d.account_id)}</td>`
      : "";
    return `<tr data-doc="${esc(d.document_id)}">
      <td><span class="badge info">${esc(fmtFamily(d.artifact_family))}</span></td>
      ${acctCol}
      <td class="mono">${esc(fmtPeriod(d))}</td>
      <td class="mono acct-meta">${esc(fmtShortDate(d.captured_at))}</td>
      <td>
        <a class="doc-title-link" href="${esc(docUrl)}" data-doc-link="${esc(d.document_id)}">${esc(cleanTitle)}</a>
        ${showSub ? `<div class="sub-muted mono">${esc(d.filename)}</div>` : ""}
      </td>
      <td><span class="badge">${esc(fmtChannel(d.channel, d))}</span></td>
      <td class="mono acct-meta">${esc(fmtBytes(d.source_bytes))}</td>
    </tr>`;
  }).join("");
}

export async function renderAccountDocumentsSubpane(container, overview, append = false, seq = state.renderSeq) {
  if (append && state.docLoading) return;
  state.docLoading = true;
  if (!append) {
    state.docOffset = 0;
    container.innerHTML = `<div class="loading">Loading documents…</div>`;
  } else {
    const btn = container.querySelector("#load-more-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Loading…"; }
  }
  let data;
  try {
    const acctQ = `&account_id=${encodeURIComponent(state.selectedAccountId)}`;
    const famQ = state.familyFilter ? `&family=${encodeURIComponent(state.familyFilter)}` : "";
    const chQ = state.channelFilter ? `&channel=${encodeURIComponent(state.channelFilter)}` : "";
    const perQ = state.periodFilter ? `&period=${encodeURIComponent(state.periodFilter)}` : "";
    data = await api(`/api/documents?${ledgerParam()}${acctQ}${famQ}${chQ}${perQ}&limit=50&offset=${state.docOffset}`);
  } catch (err) {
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
    const famCounts = overview?.family_counts || {};
    const srcCounts = overview?.source_counts || {};
    const srcEntries = Object.entries(srcCounts).filter(([, cnt]) => Number(cnt) > 0);
    const total = overview?.total_documents ?? docs.length;
    const pills = [
      `<button type="button" class="family-pill${!state.familyFilter ? " active" : ""}" data-fam="">All (${esc(total)})</button>`,
      ...Object.entries(famCounts)
        .sort((a, b) => b[1] - a[1])
        .map(([fam, cnt]) => `<button type="button" class="family-pill${state.familyFilter === fam ? " active" : ""}" data-fam="${esc(fam)}">${esc(fmtFamily(fam))} (${esc(cnt)})</button>`),
    ].join("");
    const sourceBar = srcEntries.length > 1 || state.channelFilter
      ? `<div class="source-filter-bar" role="group" aria-label="Document source filter">
          <button type="button" class="source-pill${!state.channelFilter ? " active" : ""}" data-ch="">All Sources</button>
          ${srcEntries
            .sort((a, b) => b[1] - a[1])
            .map(([ch, cnt]) => `<button type="button" class="source-pill${state.channelFilter === ch ? " active" : ""}" data-ch="${esc(ch)}">${esc(fmtChannel(ch))} (${esc(cnt)})</button>`)
            .join("")}
        </div>`
      : "";
    const periodBanner = state.periodFilter
      ? `<div class="toolbar-row u-mb-10"><span class="badge info">Period: ${esc(state.periodFilter)}</span><button type="button" class="btn btn-xs" id="clear-period-btn">Clear period</button></div>`
      : "";
    const isGallery = state.familyFilter === "screenshot";
    const tableHtml = docs.length
      ? isGallery
        ? `<div class="screenshot-grid" id="screenshot-grid">${renderScreenshotCards(docs)}</div>`
        : `<div class="table-scroll"><table class="filings-table">
            <thead><tr><th>Type</th><th>Period</th><th>Captured</th><th>Document</th><th>Source</th><th>Size</th></tr></thead>
            <tbody id="filings-tbody">${renderFilingsTableRows(docs)}</tbody>
          </table></div>`
      : `<div class="loading">No documents match the current filter.</div>`;
    const moreHtml = state.docHasMore
      ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`
      : "";
    container.innerHTML = `<div class="family-pills">${pills}${sourceBar}</div>${periodBanner}${tableHtml}${moreHtml}`;

    container.querySelectorAll(".family-pill").forEach((p) => {
      p.addEventListener("click", () => {
        state.familyFilter = p.dataset.fam || "";
        pushAccountUrl();
        renderAccountDocumentsSubpane(container, overview, false, ++state.renderSeq);
      });
    });
    container.querySelectorAll(".source-pill").forEach((p) => {
      p.addEventListener("click", () => {
        state.channelFilter = p.dataset.ch || "";
        pushAccountUrl();
        renderAccountDocumentsSubpane(container, overview, false, ++state.renderSeq);
      });
    });
    container.querySelector("#clear-period-btn")?.addEventListener("click", () => {
      state.periodFilter = "";
      pushAccountUrl();
      renderAccountDocumentsSubpane(container, overview, false, ++state.renderSeq);
    });
  } else {
    const grid = container.querySelector("#screenshot-grid");
    const tbody = container.querySelector("#filings-tbody");
    if (grid) grid.insertAdjacentHTML("beforeend", renderScreenshotCards(docs));
    else if (tbody) tbody.insertAdjacentHTML("beforeend", renderFilingsTableRows(docs));
    container.querySelector(".load-more-row")?.remove();
    if (state.docHasMore) {
      container.insertAdjacentHTML("beforeend", `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`);
    }
  }

  container.querySelectorAll("#filings-tbody tr, #screenshot-grid .screenshot-card").forEach((el) => {
    if (el.dataset.bound) return;
    el.dataset.bound = "1";
    el.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      if (ev.target.closest("a")) ev.preventDefault();
      openDocument(el.dataset.doc, true);
    });
  });
  container.querySelector("#load-more-btn")?.addEventListener("click", () => renderAccountDocumentsSubpane(container, overview, true, seq));
}


export function renderAccountDataSubpane(container, overview) {
  const periods = overview?.period_coverage || [];
  const preview = overview?.preview || null;

  const stripHtml = periods.length
    ? `<div class="period-strip">${periods.map((p) =>
        `<button type="button" class="period-chip${state.periodFilter === p.period ? " active" : ""}" data-period="${esc(p.period)}" title="${esc(p.families.map(fmtFamily).join(", "))}">
          <span class="check">✓</span><span>${esc(p.period)}</span><span class="acct-meta">(${esc(p.count)})</span>
        </button>`
      ).join("")}</div>`
    : `<div class="acct-meta u-my-8-14">No dated monthly periods archived yet.</div>`;

  let previewHtml = `<div class="data-card"><div class="acct-meta">No structured JSON, CSV, or extracted text preview available yet. Open a document from the Documents tab to view raw PDFs.</div></div>`;
  if (preview) {
    const rawUrl = `/api/documents/${encodeURIComponent(preview.document_id)}/raw?${ledgerParam()}`;
    if (preview.kind === "json") {
      const balList = preview.balances || [];
      const balCols = pickBalanceColumns(balList);
      const balTable = balList.length && balCols.length
        ? `<div class="data-table-wrap u-mb-12"><table class="data-table"><thead><tr>${balCols.map((c) => `<th>${esc(c.replace(/_/g, " "))}</th>`).join("")}</tr></thead><tbody>${balList.map((b) =>
            `<tr>${balCols.map((k) => {
              const v = b[k];
              const valStr = formatPreviewCell(v);
              const rawVal = typeof v === "object" && v !== null ? JSON.stringify(v) : String(v ?? "");
              return `<td class="proof-cell" data-proof-label="Balance · ${esc(k)}" data-proof-val="${esc(rawVal)}" data-proof-ctx="${esc(JSON.stringify(b, null, 2))}">${esc(valStr)}</td>`;
            }).join("")}</tr>`
          ).join("")}</tbody></table></div>`
        : "";
      const txList = preview.transactions || [];
      const txCols = pickJsonColumns(txList);
      const txTable = txList.length
        ? `<div class="data-table-wrap"><table class="data-table"><thead><tr>${txCols.map((c) => `<th>${esc(c.replace(/_/g, " "))}</th>`).join("")}</tr></thead><tbody>${txList.map((t, idx) =>
            `<tr>${txCols.map((c) => {
              const displayStr = formatPreviewCell(t[c]);
              const rawVal = typeof t[c] === "object" && t[c] !== null ? displayStr : String(t[c] ?? "");
              return `<td class="proof-cell" data-proof-label="Row ${idx + 1} · ${esc(c)}" data-proof-val="${esc(rawVal)}" data-proof-ctx="${esc(JSON.stringify(t, null, 2))}">${esc(displayStr)}</td>`;
            }).join("")}</tr>`
          ).join("")}</tbody></table></div>`
        : `<div class="acct-meta">No transaction rows in latest JSON snapshot.</div>`;
      previewHtml = `<div class="data-card">
        <div class="data-card-head">
          <div><b>Latest Machine-Readable Snapshot</b><div class="sub-muted mono">${esc(preview.filename)} · ${esc(preview.period_end || fmtShortDate(preview.captured_at))} · ${esc(preview.transaction_count)} transactions · Click any figure to audit source</div></div>
          <div class="toolbar-row">
            <button type="button" class="btn btn-xs" id="open-preview-doc">Open Document</button>
            <a class="btn btn-xs" href="${esc(rawUrl)}" target="_blank" rel="noopener">Raw JSON</a>
          </div>
        </div>
        ${balTable}
        ${txTable}
      </div>`;
    } else if (preview.kind === "csv") {
      const headers = preview.headers || [];
      previewHtml = `<div class="data-card">
        <div class="data-card-head">
          <div><b>Latest CSV Preview</b><div class="sub-muted mono">${esc(preview.filename)} · ${esc(preview.period_end || fmtShortDate(preview.captured_at))} · showing ${esc((preview.rows || []).length)} of ${esc(preview.total_rows)} rows · Click any figure to audit source</div></div>
          <div class="toolbar-row">
            <button type="button" class="btn btn-xs" id="open-preview-doc">Open Document</button>
            <a class="btn btn-xs" href="${esc(rawUrl)}" target="_blank" rel="noopener">Download CSV</a>
          </div>
        </div>
        <div class="data-table-wrap"><table class="data-table">
          <thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead>
          <tbody>${(preview.rows || []).map((r, rIdx) => {
            const rowCtx = headers.map((h, i) => `${h}: ${r[i] ?? ""}`).join("\n");
            return `<tr>${r.map((c, cIdx) => `<td class="proof-cell" data-proof-label="Row ${rIdx + 2} · ${esc(headers[cIdx] || `Col ${cIdx + 1}`)}" data-proof-val="${esc(c)}" data-proof-ctx="${esc(rowCtx)}">${esc(c)}</td>`).join("")}</tr>`;
          }).join("")}</tbody>
        </table></div>
      </div>`;
    } else if (preview.kind === "sections") {
      const secList = preview.sections || [];
      const hasTables = secList.some((s) => /^\|.+\|/m.test(s.markdown || ""));
      previewHtml = `<div class="data-card">
        <div class="data-card-head">
          <div><b>Latest Extracted Statement Preview</b><div class="sub-muted mono">${esc(preview.filename)} · ${esc(preview.period_end || fmtShortDate(preview.captured_at))}${hasTables ? " · Click any cell to audit source" : ""}</div></div>
          <div class="toolbar-row">
            <button type="button" class="btn btn-xs" id="open-preview-doc">Open Full Reader</button>
            <a class="btn btn-xs" href="${esc(rawUrl)}" target="_blank" rel="noopener">Raw File</a>
          </div>
        </div>
        ${secList.map((s, idx) => {
          const rendered = renderGfmSafe(s.markdown);
          const colMatch = s.markdown ? (s.markdown.match(/^\|[^\n]+\|/m)?.[0]?.split("|").length || 0) - 2 : 0;
          const metaBadge = colMatch > 8 ? `<span class="badge">${colMatch} cols · scroll ↔</span>` : "";
          return `<details class="sec-preview-card sec-preview-block" data-sec-title="${esc(s.title || s.locator)}" data-sec-md="${esc(s.markdown)}"${idx === 0 ? " open" : ""}>
            <summary><span>${esc(s.title || s.locator)}</span>${metaBadge}</summary>
            <div class="sec-preview-inner">${rendered}</div>
          </details>`;
        }).join("")}
      </div>`;
    }
  }

  const configuredLedgerUrl = /^https?:\/\//i.test(String(state.me?.external_ledger_url || ""))
    ? String(state.me.external_ledger_url)
    : "";
  const suiteLedgerUrl = String(
    (state.me?.suite || []).find((l) => /ledger/i.test(String(l?.label || l?.name || "")) && /^https?:\/\//i.test(String(l?.url || "")))?.url || ""
  );
  const externalLedgerUrl = configuredLedgerUrl || suiteLedgerUrl;
  container.innerHTML = `
    <div class="section-header u-mb-6">
      <div><b>Period Coverage</b> <span class="acct-meta">Click any month to filter its source documents</span></div>
      ${externalLedgerUrl ? `<a class="btn btn-xs" href="${esc(externalLedgerUrl)}" target="_blank" rel="noopener">Open Reconciled Ledger →</a>` : ""}
    </div>
    ${stripHtml}
    ${previewHtml}
    <div id="proof-drawer" class="proof-drawer hidden"></div>`;

  function openProofDrawer(label, val, contextText) {
    const drawer = container.querySelector("#proof-drawer");
    if (!drawer || !preview) return;
    const period = preview.period_end || fmtShortDate(preview.captured_at);
    const citation = `${overview.account_id} | ${preview.filename} | ${period} | ${label} = ${val} (doc:${preview.document_id})`;
    drawer.classList.remove("hidden");
    drawer.innerHTML = `
      <div class="proof-drawer-head">
        <div>
          <b>${esc(label)} · ${esc(period)}</b>
          <span class="badge info u-ml-8">${esc(val)}</span>
          <span class="acct-meta u-ml-8">${esc(preview.filename)}</span>
        </div>
        <div class="toolbar-row">
          <button type="button" class="btn btn-xs" id="proof-copy-btn">Copy Citation</button>
          <button type="button" class="btn btn-primary btn-xs" id="proof-open-full">Open full document ↗</button>
          <button type="button" class="btn btn-ghost btn-xs" id="proof-close-btn">✕</button>
        </div>
      </div>
      <div class="proof-drawer-body">${highlightTermHtml(contextText, val)}</div>`;
    drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
    drawer.querySelector("#proof-copy-btn")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(citation);
        showToast("Source citation copied");
      } catch {
        showToast(citation);
      }
    });
    drawer.querySelector("#proof-open-full")?.addEventListener("click", () => {
      openDocument(preview.document_id, true, val, { label, period });
    });
    drawer.querySelector("#proof-close-btn")?.addEventListener("click", () => {
      drawer.classList.add("hidden");
      container.querySelectorAll(".proof-cell.selected").forEach((el) => el.classList.remove("selected"));
    });
  }

  container.querySelectorAll(".proof-cell").forEach((td) => {
    td.addEventListener("click", () => {
      container.querySelectorAll(".proof-cell.selected").forEach((el) => el.classList.remove("selected"));
      td.classList.add("selected");
      openProofDrawer(td.dataset.proofLabel || "Source Value", td.dataset.proofVal || td.textContent.trim(), td.dataset.proofCtx || td.textContent.trim());
    });
  });

  container.querySelectorAll(".sec-preview-block td").forEach((td) => {
    td.classList.add("proof-cell");
    td.addEventListener("click", () => {
      container.querySelectorAll(".proof-cell.selected").forEach((el) => el.classList.remove("selected"));
      td.classList.add("selected");
      const block = td.closest(".sec-preview-block");
      openProofDrawer(block?.dataset.secTitle || "Statement Section", td.textContent.trim(), block?.dataset.secMd || td.textContent.trim());
    });
  });

  container.querySelectorAll(".period-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.periodFilter = btn.dataset.period || "";
      state.accountSubtab = "documents";
      pushAccountUrl();
      renderCurrentWorkspace();
    });
  });
  container.querySelector("#open-preview-doc")?.addEventListener("click", () => {
    if (preview?.document_id) openDocument(preview.document_id, true);
  });
}


export async function renderAccountEventsSubpane(container, acctId, seq = state.renderSeq) {
  container.innerHTML = `<div class="loading">Loading account events…</div>`;
  const cov = state.coverageMap.get(acctId);
  const [evData, feedData] = await Promise.all([
    api(`/api/events?${ledgerParam()}&account_id=${encodeURIComponent(acctId)}`),
    api(`/api/feeds?${ledgerParam()}`),
  ]);
  if (seq !== state.renderSeq) return;
  const acct = state.accounts.find((a) => a.account_id === acctId);
  const pastEvents = evData.events || [];
  const automatedChannels = new Set(["synci", "directory", "portfolio_flex_export"]);
  const pastRuns = (feedData.runs || []).filter((r) => {
    const rch = String(r.channel || "").toLowerCase();
    if (!automatedChannels.has(rch)) return false;
    if (acct?.channel && rch === String(acct.channel).toLowerCase()) return true;
    if (acct?.provider && r.provider === acct.provider) return true;
    return false;
  });
  const merged = mergeAndSortActivity(pastEvents, pastRuns, 40);

  const upcomingRows = [];
  if (cov && cov.status === "active") {
    if (cov.expected_close_period_end) {
      upcomingRows.push({
        date: cov.expected_close_period_end,
        event: `Close period ${cov.expected_close_period_end.slice(0, 7)} (${cov.close_cadence})`,
        timing: `Feed: ${fmtChannel(cov.channel)} (${cov.acquisition_cadence})`,
        status: cov.close_status,
        evidenceDocId: cov.latest_document_id || null,
        evidenceLabel: cov.latest_document_filename
          ? `${cov.latest_period_end || "—"} · ${cov.latest_document_filename}`
          : (cov.latest_period_end || "—"),
      });
    }
  }

  container.innerHTML = `
    <h3 class="u-h3-tight">Upcoming &amp; Expected</h3>
    <div class="table-scroll"><table class="coverage-table">
      <thead><tr><th>Target Date</th><th>Expected Milestone</th><th>Supporting Evidence</th><th>Feed Schedule</th><th>Status</th></tr></thead>
      <tbody>
        ${upcomingRows.length
          ? upcomingRows.map((u) => `<tr>
              <td class="mono">${esc(u.date)}</td>
              <td><b>${esc(u.event)}</b></td>
              <td class="mono acct-meta">${u.evidenceDocId ? `<a class="doc-title-link" href="/d/${encodeURIComponent(u.evidenceDocId)}" data-ev-doc="${esc(u.evidenceDocId)}">${esc(u.evidenceLabel)}</a>` : esc(u.evidenceLabel)}</td>
              <td class="acct-meta">${esc(u.timing)}</td>
              <td><span class="badge ${esc(u.status)}">${esc(fmtStatus(u.status))}</span></td>
            </tr>`).join("")
          : `<tr><td colspan="5" class="acct-meta">No upcoming close obligation for this account.</td></tr>`}
      </tbody>
    </table></div>

    <h3 class="u-h3-spaced">Account Capture Events &amp; Shared Feed Runs</h3>
    <div class="table-scroll"><table class="coverage-table">
      <thead><tr><th>Time</th><th>Source / Actor</th><th>Channel</th><th>Status</th><th>Docs</th><th>Details</th></tr></thead>
      <tbody>${renderActivityRowsHtml(merged, "No sync or capture events recorded for this account yet.")}</tbody>
    </table></div>`;

  container.querySelectorAll("[data-ev-doc]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      openDocument(a.dataset.evDoc, true);
    });
  });
}

export async function renderAllDocumentsView(append = false, seq = state.renderSeq) {
  if (append && state.docLoading) return;
  state.docLoading = true;
  const pane = document.getElementById("main-pane");
  if (!append) {
    state.docOffset = 0;
    pane.innerHTML = `<div class="loading">Loading documents…</div>`;
  } else {
    const btn = pane.querySelector("#load-more-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Loading…"; }
  }
  let data;
  try {
    const famQ = state.familyFilter ? `&family=${encodeURIComponent(state.familyFilter)}` : "";
    const scopeQ = state.scopeFilter && state.scopeFilter !== "all" ? `&scope=${encodeURIComponent(state.scopeFilter)}` : "";
    const ocrQ = state.failedOcrOnly ? "&failed_ocr=1" : "";
    data = await api(`/api/documents?${ledgerParam()}${famQ}${scopeQ}${ocrQ}&limit=50&offset=${state.docOffset}`);
  } catch (err) {
    if (append) {
      const btn = pane.querySelector("#load-more-btn");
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
        ${failedOcr > 0 ? `<button type="button" class="btn btn-xs${state.failedOcrOnly ? " btn-primary" : ""}" id="all-failed-ocr-filter">Failed OCR (${esc(failedOcr)})</button>` : ""}
        ${failedOcr > 0 ? `<button type="button" class="btn btn-xs" id="all-retry-ocr-btn">Retry Failed OCR</button>` : ""}
        ${(state.me?.automated_feeds || []).length ? `<button type="button" class="btn btn-xs" id="all-sync-btn">Sync Feeds Now</button>` : ""}
      </div>
    </div>`;
    const tableHtml = docs.length
      ? `<div class="table-scroll"><table class="filings-table">
          <thead><tr><th>Type</th><th>Account</th><th>Period</th><th>Captured</th><th>Document</th><th>Source</th><th>Size</th></tr></thead>
          <tbody id="filings-tbody">${renderFilingsTableRows(docs, { showAccount: true })}</tbody>
        </table></div>`
      : `<div class="loading">No documents match the current filter.</div>`;
    const moreHtml = state.docHasMore
      ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="load-more-btn">Load more documents</button></div>`
      : "";
    pane.innerHTML = `${headerHtml}${tableHtml}${moreHtml}`;
    pane.querySelector("#all-sync-btn")?.addEventListener("click", (ev) => hooks.triggerFeedSync(null, ev.currentTarget));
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
}

export async function refreshAccountsAndRail() {
  const accts = await api(`/api/accounts?${ledgerParam()}`);
  state.accounts = accts.accounts || [];
  populateUploadModalAccounts();
  renderRail();
}


export async function renderCurrentWorkspace({ reuseCoverage = false } = {}) {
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
    if (state.accountSubtab === "events") {
      await renderAccountEventsSubpane(subpane, state.selectedAccountId, seq);
      return;
    }
    const includePreview = state.accountSubtab === "data" ? "1" : "0";
    const overview = await api(`/api/accounts/${encodeURIComponent(state.selectedAccountId)}/data?${ledgerParam()}&include_preview=${includePreview}`);
    if (seq !== state.renderSeq) return;
    if (state.accountSubtab === "data") {
      renderAccountDataSubpane(subpane, overview);
    } else {
      await renderAccountDocumentsSubpane(subpane, overview, false, seq);
    }
  } catch (err) {
    if (seq !== state.renderSeq) return;
    if (subpane) subpane.innerHTML = `<div class="loading">Failed to load account (${esc(err.message || err.status)}).</div>`;
    showToast(`Load failed (${err.message || err.status})`);
  }
}

export function attentionRank(row) {
  if (row.acquisition_status === "missing" || row.close_status === "due") return 0;
  if (row.acquisition_status === "due" || row.acquisition_status === "stale") return 1;
  if (row.close_status === "carry") return 2;
  return 3;
}

export function renderCoverageRows(rows) {
  return rows
    .map((r) => `<tr>
      <td>${esc(r.institution)}</td>
      <td>
        <a href="${esc(buildAccountUrl(r.account_id))}" class="acct-link" data-open-acct="${esc(r.account_id)}">${esc(r.display_name || r.account_id)}</a>
        <div class="acct-meta">${esc(r.account_id)} · ${esc(r.document_count ?? 0)} docs</div>
      </td>
      <td><span class="badge">${esc(fmtScope(r.owner_scope))}</span></td>
      <td>
        <div>${esc(fmtChannel(r.channel, r))}</div>
        ${r.secondary_channel ? `<div class="acct-meta">+ ${esc(fmtChannel(r.secondary_channel, r))}</div>` : ""}
      </td>
      <td><span class="badge ${esc(r.acquisition_status)}">${esc(fmtStatus(r.acquisition_status))}</span> <span class="acct-meta">${esc(r.acquisition_cadence)}</span></td>
      <td><span class="badge ${esc(r.close_status)}">${esc(fmtStatus(r.close_status))}</span> <span class="acct-meta">${esc(r.close_cadence)}${r.lag_months ? ` (+${r.lag_months}m)` : ""}</span></td>
      <td class="mono">${esc(r.latest_period_end || "—")}</td>
      <td><div class="action-btn-group">${renderActionControlHtml(r, { compact: true })}</div></td>
    </tr>`)
    .join("");
}

export async function loadCoverage(seq = ++state.renderSeq, { reuseCoverage = false } = {}) {
  const pane = document.getElementById("main-pane");
  pane.innerHTML = `<div class="loading">Loading coverage &amp; feeds matrix…</div>`;
  try {
    const covPromise = reuseCoverage && state.coverage
      ? Promise.resolve(state.coverage)
      : api(`/api/coverage?${ledgerParam()}`);
    const [cov, feeds] = await Promise.all([
      covPromise,
      api(`/api/feeds?${ledgerParam()}`),
    ]);
    if (seq !== state.renderSeq) return;
    state.coverage = cov;
    state.feeds = feeds;
    state.coverageMap = new Map((cov.rows || []).map((r) => [r.account_id, r]));
    renderCoverage(cov, feeds);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    pane.innerHTML = `<div class="loading">Unable to load coverage: ${esc(err.message)}</div>`;
  }
}

export function renderCoverage(cov, feeds) {
  const pane = document.getElementById("main-pane");
  if (!cov || !feeds) return;

  const allRows = (cov.rows || []).filter((r) => !isUnmappedAccount(r));
  const allActive = allRows.filter((r) => r.status !== "closed").sort((a, b) => attentionRank(a) - attentionRank(b));
  const attentionCount = allActive.filter((r) => attentionRank(r) <= 1).length;
  const activeCloseCurrent = allActive.filter((r) => r.close_status === "current").length;
  const activeCloseCarry = allActive.filter((r) => r.close_status === "carry").length;
  const activeCloseDue = allActive.filter((r) => r.close_status === "due").length;
  const activeAcqStale = allActive.filter((r) => ["stale", "missing", "due"].includes(r.acquisition_status)).length;
  let activeRows = allActive;
  const closedRows = allRows.filter((r) => r.status === "closed");

  if (state.covFilter === "attention") {
    activeRows = activeRows.filter((r) => attentionRank(r) <= 1);
  } else if (state.covFilter === "vnc") {
    activeRows = activeRows.filter((r) => r.channel === "vnc" || r.secondary_channel === "vnc");
  } else if (state.covFilter === "auto") {
    activeRows = activeRows.filter((r) => r.channel !== "vnc" && r.channel !== "upload");
  }

  const autoFeeds = state.me?.automated_feeds || [];
  const activeRunnerLabels = Object.entries(state.me?.runners || {})
    .filter(([, info]) => info && info.available)
    .map(([, info]) => info.label)
    .filter(Boolean);
  const runnerSubtitle = activeRunnerLabels.length
    ? `Active runners: ${activeRunnerLabels.join(", ")}`
    : `Hosted VNC providers: ${(state.me?.fetch_providers || []).map((p) => PROVIDER_LABELS[p] || p).join(", ") || "none"}`;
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
        <div class="acct-meta">${esc(runnerSubtitle)}</div>
      </div>
      <div class="toolbar-row">
        <div class="filter-pills" role="group" aria-label="Sync and coverage view">
          <button type="button" class="filter-pill active" data-sync-subview="coverage">Coverage</button>
          <button type="button" class="filter-pill" data-sync-subview="activity">Activity &amp; Logs</button>
        </div>
        ${autoFeeds.length ? `<button type="button" class="btn btn-xs" id="sync-feeds-btn" title="Rescan all local feed mirrors for new files">Sync All Feeds</button>` : ""}
      </div>
    </div>

    ${renderFeedHealthStrip(feeds.sources || [])}

    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Active Accounts</div><div class="kpi-value">${esc(allActive.length)}</div><div class="kpi-sub">${esc(closedRows.length)} closed archived</div></div>
      <div class="kpi-card"><div class="kpi-label">Close Current</div><div class="kpi-value ok">${esc(activeCloseCurrent)}</div><div class="kpi-sub">${esc(activeCloseCarry)} carry-forward</div></div>
      <div class="kpi-card"><div class="kpi-label">Needs Attention</div><div class="kpi-value ${attentionCount > 0 ? "err" : "ok"}">${esc(attentionCount)}</div><div class="kpi-sub">${esc(activeCloseDue)} close due · ${esc(activeAcqStale)} feeds due</div></div>
      <div class="kpi-card"><div class="kpi-label">OCR Extraction Queue</div><div class="kpi-value ${ocrCls}">${esc(pendingOcr)}</div><div class="kpi-sub">${esc(ocrSub)}</div></div>
    </div>

    <div class="section-header">
      <div class="filter-pills" role="group" aria-label="Coverage filter">
        <button type="button" class="filter-pill${state.covFilter === "all" ? " active" : ""}" data-cov-filter="all">All Active (${allActive.length})</button>
        <button type="button" class="filter-pill${state.covFilter === "attention" ? " active" : ""}" data-cov-filter="attention">Needs Attention (${attentionCount})</button>
        <button type="button" class="filter-pill${state.covFilter === "vnc" ? " active" : ""}" data-cov-filter="vnc">Portal Sync</button>
        <button type="button" class="filter-pill${state.covFilter === "auto" ? " active" : ""}" data-cov-filter="auto">Automated Feeds</button>
      </div>
      <div id="cov-fetch-status" class="fetch-status-note"></div>
    </div>

    <div class="table-scroll"><table class="coverage-table">
      <thead>
        <tr>
          <th>Institution</th><th>Account</th><th>Scope</th><th>Feed Channel</th>
          <th>Acquisition</th><th>Close Status</th><th>Latest Period</th><th>Action</th>
        </tr>
      </thead>
      <tbody>${activeRows.length ? renderCoverageRows(activeRows) : `<tr><td colspan="8" class="acct-meta">No accounts match this filter.</td></tr>`}</tbody>
    </table></div>

    ${closedRows.length ? `<details class="closed-section">
      <summary>Closed Historical Archive (${closedRows.length} accounts — retained for historical close verification)</summary>
      <div class="table-scroll"><table class="coverage-table">
        <thead>
          <tr>
            <th>Institution</th><th>Account</th><th>Scope</th><th>Feed Channel</th>
            <th>Acquisition</th><th>Close Status</th><th>Latest Period</th><th>Status</th>
          </tr>
        </thead>
        <tbody>${renderCoverageRows(closedRows)}</tbody>
      </table></div>
    </details>` : ""}`;

  pane.querySelector("#cov-open-triage-btn")?.addEventListener("click", () => {
    openTriageWorkspace(true);
  });

  pane.querySelectorAll("[data-sync-subview]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.syncSubview;
      state.tab = target === "activity" ? "activity" : "coverage";
      history.pushState({}, "", state.tab === "activity" ? "/coverage#activity" : "/coverage");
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

  pane.querySelectorAll("[data-open-acct]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      state.selectedAccountId = a.dataset.openAcct;
      state.accountSubtab = "documents";
      state.familyFilter = "";
      state.channelFilter = "";
      state.periodFilter = "";
      state.tab = "documents";
      pushAccountUrl();
      syncTabs();
      renderRail();
      renderCurrentWorkspace();
    });
  });

  pane.querySelector("#sync-feeds-btn")?.addEventListener("click", (ev) => hooks.triggerFeedSync(null, ev.currentTarget));
  pane.querySelectorAll(".feed-refresh-btn").forEach((btn) => {
    btn.addEventListener("click", () => hooks.triggerFeedSync(btn.dataset.source, btn));
  });
  pane.querySelectorAll("[data-open-activity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = "activity";
      state.triageMode = false;
      state.activeDocId = null;
      history.pushState({}, "", "/coverage#activity");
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
        ${(state.me?.automated_feeds || []).length ? `<button type="button" class="btn btn-primary btn-xs" id="act-sync-btn" title="Rescan all local feed mirrors for new files">Sync All Feeds</button>` : ""}
        <button type="button" class="btn btn-xs" id="act-refresh-btn">Refresh</button>
      </div>
    </div>

    ${renderFeedHealthStrip(feedData?.sources || [])}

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
      history.pushState({}, "", state.tab === "activity" ? "/coverage#activity" : "/coverage");
      syncTabs();
      renderCurrentWorkspace();
    });
  });
  pane.querySelector("#act-refresh-btn")?.addEventListener("click", () => loadActivity());
  pane.querySelector("#act-sync-btn")?.addEventListener("click", (ev) => hooks.triggerFeedSync(null, ev.currentTarget));
  pane.querySelectorAll(".feed-refresh-btn").forEach((btn) => {
    btn.addEventListener("click", () => hooks.triggerFeedSync(btn.dataset.source, btn));
  });
  applySyncButtonStates();
}

export async function loadActivity(seq = ++state.renderSeq) {
  const pane = document.getElementById("main-pane");
  pane.innerHTML = `<div class="loading">Loading feed activity…</div>`;
  const [evData, feedData, meData] = await Promise.all([
    api(`/api/events?${ledgerParam()}`),
    api(`/api/feeds?${ledgerParam()}`),
    api(`/api/me?${ledgerParam()}`),
  ]);
  if (seq !== state.renderSeq) return;
  state.me = meData;
  state.feeds = feedData;
  renderActivityContent(evData.events || [], feedData);
}


export async function runSearch(query) {
  const host = document.getElementById("cmd-results");
  const mySeq = (state.searchSeq = (state.searchSeq || 0) + 1);
  state.cmdIdx = -1;
  const q = String(query || "").trim();
  if (!q) {
    host.innerHTML = `<div class="loading">Type to search statements, amounts, accounts, or filenames…</div>`;
    return;
  }
  const acctMatches = getRealAccounts()
    .filter((a) => `${a.display_name || ""} ${a.institution || ""} ${a.account_id || ""}`.toLowerCase().includes(q.toLowerCase()))
    .slice(0, 4);
  const acctQ = state.searchAccountId ? `&account_id=${encodeURIComponent(state.searchAccountId)}` : "";
  const famQ = state.searchFamily ? `&family=${encodeURIComponent(state.searchFamily)}` : "";
  let data;
  try {
    data = await api(`/api/search?q=${encodeURIComponent(q)}&${ledgerParam()}${acctQ}${famQ}&limit=20`);
  } catch (err) {
    if (mySeq !== state.searchSeq) return;
    host.innerHTML = `<div class="loading">Search failed: ${esc(err.message)}</div>`;
    return;
  }
  if (mySeq !== state.searchSeq) return;
  const hits = data.hits || [];
  if (!hits.length && !acctMatches.length) {
    host.innerHTML = `<div class="loading">No matches.</div>`;
    return;
  }
  const acctHtml = acctMatches
    .map(
      (a, idx) => `<a class="doc-row${idx === 0 && !hits.length ? " active" : ""}" href="${esc(buildAccountUrl(a.account_id))}" data-jump-acct="${esc(a.account_id)}">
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
      (h, idx) => `<a class="doc-row${idx === 0 && !acctMatches.length ? " active" : ""}" href="/d/${encodeURIComponent(h.document_id)}?highlight=${encodeURIComponent(q)}" data-doc="${esc(h.document_id)}">
        <div>
          <div><b>${esc(humanizeDocTitle(h))}</b> <span class="acct-meta">${esc(h.account_id)}</span></div>
          <div class="acct-meta">${esc(h.snippet).replace(/\x01/g, '<mark class="hit-mark">').replace(/\x02/g, "</mark>")}</div>
        </div>
        ${h.period_label ? `<span class="badge">${esc(h.period_label)}</span>` : ""}
      </a>`
    )
    .join("");
  host.innerHTML = acctHtml + hitsHtml;
  state.cmdIdx = 0;
  host.querySelectorAll("[data-jump-acct]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      document.getElementById("cmd-backdrop").classList.add("hidden");
      state.selectedAccountId = a.dataset.jumpAcct;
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
      openDocument(a.dataset.doc, true, query.trim());
    });
  });
}

