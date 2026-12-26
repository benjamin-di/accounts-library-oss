import {
  PROVIDER_LABELS,
  api,
  archiveOriginProviderSlug,
  buildAccountSelectOptionsHtml,
  buildDocUrl,
  buildFamilyOptionsHtml,
  canEditLedger,
  esc,
  extractRuleMatchers,
  fmtBytes,
  fmtChannel,
  fmtFamily,
  fmtPeriod,
  fmtRole,
  fmtScope,
  fmtShortDate,
  formatArchiveOriginProvider,
  getRealAccounts,
  getTriageCount,
  hooks,
  humanizeDocTitle,
  isArchiveImportDoc,
  isSafeDisplayProvenanceValue,
  parseProvenance,
  popModal,
  pushAccountUrl,
  pushModal,
  renderMatcherPillsHtml,
  renderProviderOptionsFieldsHtml,
  setPageTitle,
  sharedScopeOptionLabel,
  sharedTargetNoun,
  shortAccountSlug,
  showToast,
  state,
} from "./core.js";

export function renderTriageCardsHtml(docs) {
  return docs.map((d) => {
    const prov = parseProvenance(d);
    const matchers = extractRuleMatchers(d, prov);
    const hasMatchers = !isArchiveImportDoc(d) && Object.keys(matchers).length > 0;
    const cleanTitle = humanizeDocTitle(d);
    const docUrl = buildDocUrl(d.document_id, { ledgerId: d.ledger_id });
    const archiveImport = isArchiveImportDoc(d);
    const originProvider = archiveImport ? formatArchiveOriginProvider(d) : "";
    const provObj = archiveImport
      ? {
          kind: isSafeDisplayProvenanceValue(prov.kind) ? prov.kind : "",
          doc_type: isSafeDisplayProvenanceValue(prov.doc_type) ? prov.doc_type : "",
          quarantine_reason: isSafeDisplayProvenanceValue(prov.quarantine_reason) ? prov.quarantine_reason : "",
        }
      : {
          provider: prov.provider || d.provider,
          rel: prov.rel,
          artifact: prov.artifact || prov.artifact_id,
          kind: prov.kind,
          doc_type: prov.doc_type,
          owner: prov.owner,
          quarantine_reason: prov.quarantine_reason,
        };
    const provHtml = renderMatcherPillsHtml(provObj, { includeReason: true });
    const ruleSummaryHtml = hasMatchers
      ? `${renderMatcherPillsHtml(matchers)}<span class="acct-meta">Apply to all matching unmapped docs</span>`
      : `<span class="acct-meta">No provenance matchers available; will assign this document only.</span>`;
    const roleVal = ["bind", "archive", "skip"].includes(d.accounting_role) ? d.accounting_role : (archiveImport ? "archive" : "bind");

    const currentUser = String(state.me?.person_id || state.me?.person || state.me?.user || "").trim().toLowerCase();
    const canDiscard = Boolean(
      String(d.account_id || "").toLowerCase().startsWith("unmapped:") &&
      String(d.owner_scope || "").toLowerCase() === "private" &&
      currentUser &&
      String(d.uploaded_by || "").trim().toLowerCase() === currentUser
    );
    const footerQueueHtml = archiveImport
      ? `<span class="acct-meta">Private review queue</span>`
      : `<span class="acct-meta mono" title="${esc(d.account_id || "")}">${esc(shortAccountSlug(d.account_id || ""))}</span>`;
    return `<article class="triage-card" data-triage-doc="${esc(d.document_id)}">
      <div class="triage-card-head">
        <div>
          <div class="triage-card-title">
            <span>${esc(cleanTitle)}</span>
            <span class="badge info">${esc(fmtFamily(d.artifact_family))}</span>
            <span class="badge">${esc(fmtScope(d.owner_scope))}</span>
            ${archiveImport ? `<span class="badge" data-archive-import-badge="1">Imported from archive</span>` : ""}
          </div>
          <div class="triage-card-meta">
            <span class="mono">${esc(d.filename || "")}</span>
            ${originProvider ? `<span>Original provider: <b>${esc(originProvider)}</b></span>` : ""}
            <span>Period: <b class="mono">${esc(fmtPeriod(d))}</b></span>
            <span>Size: <b class="mono">${esc(fmtBytes(d.source_bytes))}</b></span>
            <span>${archiveImport ? "Imported" : "Captured"}: <b class="mono">${esc(fmtShortDate(d.captured_at))}</b></span>
          </div>
        </div>
        <a class="btn btn-xs triage-preview-link" href="${esc(docUrl)}" data-preview-doc="${esc(d.document_id)}">Open Preview</a>
      </div>
      ${provHtml ? `<div class="prov-pills" aria-label="Observed provenance">${provHtml}</div>` : ""}
      <form class="triage-form" data-doc-id="${esc(d.document_id)}">
        <div class="triage-controls-grid">
          <label>Target Account
            <select name="account_id" class="triage-account-select" required>
              ${buildAccountSelectOptionsHtml("", { includeNewOption: true, includePlaceholder: true, includeClosed: false })}
            </select>
          </label>
          <label>Document Type
            <select name="artifact_family" class="triage-family-select">
              ${buildFamilyOptionsHtml(d.artifact_family || "other")}
            </select>
          </label>
          <label>Accounting Role
            <select name="accounting_role" class="triage-role-select">
              <option value="bind"${roleVal === "bind" ? " selected" : ""}>Primary Statement</option>
              <option value="archive"${roleVal === "archive" ? " selected" : ""}>Archive</option>
              <option value="skip"${roleVal === "skip" ? " selected" : ""}>Ignore / Skip</option>
            </select>
          </label>
        </div>
        <div class="triage-rule-box">
          <label class="checkbox-label">
            <input type="checkbox" class="triage-save-rule"${hasMatchers ? " checked" : " disabled"} />
            <span>Save routing rule for future fetches</span>
          </label>
          <div class="prov-pills">${ruleSummaryHtml}</div>
          <div class="triage-dry-run hidden"></div>
        </div>
        <div class="triage-share-note hidden">
          <label class="checkbox-label">
            <input type="checkbox" class="triage-confirm-share" />
            <span>Confirm: Promoting from private triage to shared ${esc(sharedTargetNoun())} account</span>
          </label>
        </div>
        <div class="form-error triage-card-error hidden"></div>
        <div class="triage-form-footer">
          ${footerQueueHtml}
          <div class="toolbar-row">
            ${canDiscard && canEditLedger() ? `<button type="button" class="btn btn-ghost btn-xs btn-danger-ghost triage-discard-btn" data-discard-doc="${esc(d.document_id)}">Discard</button>` : ""}
            ${canEditLedger() ? `<button type="submit" class="btn btn-primary btn-xs triage-submit-btn">Assign &amp; Save</button>` : `<span class="acct-meta">Read-only</span>`}
          </div>
        </div>
      </form>
    </article>`;
  }).join("");
}

export function bindTriageCards(container, docsById) {
  container.querySelectorAll(".triage-preview-link").forEach((link) => {
    if (link.dataset.bound) return;
    link.dataset.bound = "1";
    link.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      hooks.openDocument(link.dataset.previewDoc, true);
    });
  });

  container.querySelectorAll(".triage-form").forEach((form) => {
    if (form.dataset.bound) return;
    form.dataset.bound = "1";
    const docId = form.dataset.docId;
    const doc = docsById.get(docId);
    if (!doc) return;
    const prov = parseProvenance(doc);
    const matchers = extractRuleMatchers(doc, prov);
    const acctSel = form.querySelector(".triage-account-select");
    const famSel = form.querySelector(".triage-family-select");
    const roleSel = form.querySelector(".triage-role-select");
    const saveRuleCb = form.querySelector(".triage-save-rule");
    const shareNote = form.querySelector(".triage-share-note");
    const confirmShareCb = form.querySelector(".triage-confirm-share");
    const dryRunBox = form.querySelector(".triage-dry-run");
    const errBox = form.querySelector(".triage-card-error");
    const submitBtn = form.querySelector(".triage-submit-btn");
    const discardBtn = form.querySelector(".triage-discard-btn");
    let lastValidAccount = "";

    const updateShareNote = async () => {
      const targetId = acctSel.value;
      const targetAcct = getRealAccounts().find((a) => a.account_id === targetId);
      const isPromote = Boolean(targetAcct && targetAcct.owner_scope === "ledger" && doc.owner_scope === "private");
      shareNote?.classList.toggle("hidden", !isPromote);
      if (confirmShareCb && !isPromote) confirmShareCb.checked = false;
      if (dryRunBox) {
        if (!targetId || targetId === "__new__" || !Object.keys(matchers).length) {
          dryRunBox.classList.add("hidden");
          dryRunBox.textContent = "";
          return;
        }
        const startSeq = state.renderSeq;
        const startLedger = String(state.ledgerId || "");
        try {
          const preview = await api(`/api/accounts/${encodeURIComponent(targetId)}/rules`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ledger_id: startLedger,
              ...matchers,
              dry_run: true,
            }),
          });
          if (acctSel.value !== targetId || state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
          if (preview?.conflict) {
            dryRunBox.textContent = `Conflict: ${preview.conflict.detail || "Overlaps existing rule"}`;
          } else {
            dryRunBox.textContent = `Rule preview: matches ${preview?.matching_count ?? 0} unmapped doc(s)${preview?.private_promote_count ? ` (${preview.private_promote_count} private → shared)` : ""}`;
          }
          dryRunBox.classList.remove("hidden");
        } catch {
          if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
          dryRunBox.classList.add("hidden");
        }
      }
    };

    let discardArmedTimer = null;
    const disarmDiscard = () => {
      if (discardArmedTimer) {
        clearTimeout(discardArmedTimer);
        discardArmedTimer = null;
      }
      if (discardBtn) {
        discardBtn.dataset.armed = "0";
        discardBtn.textContent = "Discard";
        discardBtn.classList.remove("btn-danger");
      }
    };
    discardBtn?.addEventListener("click", async () => {
      if (discardBtn.dataset.armed !== "1") {
        discardBtn.dataset.armed = "1";
        discardBtn.textContent = "Confirm discard?";
        discardBtn.classList.add("btn-danger");
        discardArmedTimer = setTimeout(disarmDiscard, 4500);
        return;
      }
      disarmDiscard();
      discardBtn.disabled = true;
      const startSeq = state.renderSeq;
      const startLedger = String(state.ledgerId || "");
      const startLedgerQ = `ledger_id=${encodeURIComponent(startLedger || "financial")}`;
      try {
        await api(`/api/documents/${encodeURIComponent(docId)}?${startLedgerQ}`, { method: "DELETE" });
        if (String(state.ledgerId || "") !== startLedger) return;
        showToast("Quarantined document discarded");
        await hooks.refreshAccountsAndRail();
        if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
        await renderTriageView(false, ++state.renderSeq);
      } catch (err) {
        if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
        discardBtn.disabled = false;
        showToast(`Could not discard: ${err.message || err.status}`, "err");
      }
    });

    acctSel.addEventListener("change", () => {
      if (acctSel.value === "__new__") {
        acctSel.value = lastValidAccount;
        const provSlug = isArchiveImportDoc(doc)
          ? archiveOriginProviderSlug(doc)
          : String(prov.provider || doc.provider || "").trim();
        const instLabel = isArchiveImportDoc(doc)
          ? formatArchiveOriginProvider(doc)
          : (PROVIDER_LABELS[provSlug] || "");
        openNewAccountModal({
          provider: provSlug,
          institution: instLabel,
          onCreated: (createdAcct) => {
            const newId = createdAcct?.account_id || "";
            container.querySelectorAll(".triage-account-select").forEach((sel) => {
              const prevVal = sel === acctSel ? newId : sel.value;
              sel.innerHTML = buildAccountSelectOptionsHtml(prevVal, {
                includeNewOption: true,
                includePlaceholder: true,
                includeClosed: false,
              });
            });
            lastValidAccount = newId;
            updateShareNote();
          },
        });
        return;
      }
      lastValidAccount = acctSel.value;
      updateShareNote();
    });

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      errBox.classList.add("hidden");
      errBox.textContent = "";
      const targetAccountId = acctSel.value;
      if (!targetAccountId || targetAccountId === "__new__") {
        errBox.textContent = "Please select a target account.";
        errBox.classList.remove("hidden");
        return;
      }
      const targetAcct = getRealAccounts().find((a) => a.account_id === targetAccountId);
      const needsShareConfirm = Boolean(targetAcct && targetAcct.owner_scope === "ledger" && doc.owner_scope === "private");
      const confirmShare = Boolean(confirmShareCb?.checked);
      if (needsShareConfirm && !confirmShare) {
        errBox.textContent = `Please check the confirmation box before sharing this private document with the ${sharedTargetNoun()}.`;
        errBox.classList.remove("hidden");
        return;
      }
      const artifactFamily = famSel.value || doc.artifact_family || "other";
      const accountingRole = roleSel.value || "bind";
      const saveRule = Boolean(saveRuleCb && !saveRuleCb.disabled && saveRuleCb.checked && Object.keys(matchers).length > 0);
      const origLabel = submitBtn.textContent;
      submitBtn.disabled = true;
      submitBtn.textContent = "Saving…";
      const startSeq = state.renderSeq;
      const startLedger = String(state.ledgerId || "");

      try {
        if (saveRule) {
          const ruleRes = await api(`/api/accounts/${encodeURIComponent(targetAccountId)}/rules`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ledger_id: startLedger,
              ...matchers,
              artifact_family: artifactFamily,
              accounting_role: accountingRole,
              apply_to_unmapped: true,
              confirm_share: confirmShare,
            }),
          });
          const applied = Number(ruleRes?.applied_count ?? 0);
          const merged = Number(ruleRes?.merged_count ?? 0);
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
          const docApplied = appliedIds.includes(docId);
          const docMerged =
            mergedSourceIds.includes(docId) ||
            mergedIds.includes(docId) ||
            Boolean(mergedMap && Object.prototype.hasOwnProperty.call(mergedMap, docId));
          const docSkipped = skippedIds.includes(docId);
          const familyChanged = artifactFamily !== (doc.artifact_family || "other");
          const needsFallbackPatch = hasPerDocLists
            ? ((!docApplied && !docMerged) || (docApplied && familyChanged))
            : ((applied === 0 && merged === 0) || (familyChanged && merged === 0));
          if (docSkipped) {
            if (String(state.ledgerId || "") !== startLedger) return;
            showToast("Rule saved · document was skipped (pinned or already moved)");
          } else if (needsFallbackPatch) {
            if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
            const patchPayload = {
              ledger_id: startLedger,
              expected_source_ledger_id: startLedger,
              require_unmapped: !docApplied,
              account_id: targetAccountId,
              artifact_family: artifactFamily,
              accounting_role: accountingRole,
              confirm_share: confirmShare,
            };
            if (docApplied) {
              patchPayload.expected_source_account_id = targetAccountId;
            }
            await api(`/api/documents/${encodeURIComponent(docId)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(patchPayload),
            });
            if (String(state.ledgerId || "") !== startLedger) return;
            showToast(applied > 0 ? `Rule saved: ${applied} applied, ${merged} merged` : "Rule saved and document assigned");
          } else {
            if (String(state.ledgerId || "") !== startLedger) return;
            showToast(`Rule saved: ${applied} applied, ${merged} merged`);
          }
        } else {
          const patchRes = await api(`/api/documents/${encodeURIComponent(docId)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ledger_id: startLedger,
              expected_source_ledger_id: startLedger,
              require_unmapped: true,
              account_id: targetAccountId,
              artifact_family: artifactFamily,
              accounting_role: accountingRole,
              confirm_share: confirmShare,
            }),
          });
          if (String(state.ledgerId || "") !== startLedger) return;
          showToast(patchRes?.merged ? "Document merged into existing record" : "Document assigned");
        }
        await hooks.refreshAccountsAndRail();
        if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
        await renderTriageView(false, ++state.renderSeq);
      } catch (err) {
        if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
        submitBtn.disabled = false;
        submitBtn.textContent = origLabel;
        let msg = err.message || `HTTP ${err.status}`;
        if (err.status === 409) {
          const conflictAcct = err.body?.conflicting_account_id;
          msg = err.body?.detail || "Routing rule conflict";
          if (conflictAcct && !msg.includes(conflictAcct)) {
            msg += ` (conflicts with account: ${conflictAcct})`;
          }
        }
        errBox.textContent = msg;
        errBox.classList.remove("hidden");
        showToast(msg);
      }
    });
  });
}

let _triageLoadSeq = 0;

export async function renderTriageView(append = false, seq = state.renderSeq) {
  if (seq !== state.renderSeq || !state.triageMode) return;
  if (append && state.triageLoading) return;
  const loadSeq = ++_triageLoadSeq;
  state.triageLoading = true;
  const reqLedger = String(state.ledgerId || "");
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedger || "financial")}`;
  const isStaleTriage = () =>
    seq !== state.renderSeq || String(state.ledgerId || "") !== reqLedger || !state.triageMode;
  const pane = document.getElementById("main-pane");
  if (!append) {
    state.triageOffset = 0;
    pane.innerHTML = `<div class="loading">Loading quarantined documents…</div>`;
  } else {
    const btn = pane.querySelector("#triage-load-more-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Loading…"; }
  }
  let data;
  try {
    data = await api(`/api/documents?triage=1&${reqLedgerQ}&limit=50&offset=${state.triageOffset}`);
  } catch (err) {
    if (isStaleTriage()) return;
    if (append) {
      const btn = pane.querySelector("#triage-load-more-btn");
      if (btn) { btn.disabled = false; btn.textContent = "Load more documents"; }
      showToast(`Load failed (${err.message || err.status})`, "err");
      return;
    }
    pane.innerHTML = `<div class="form-error">Could not load quarantined documents: ${esc(err.message || err.status)} <button type="button" class="btn btn-xs u-ml-8" id="triage-retry-btn">Retry</button></div>`;
    pane.querySelector("#triage-retry-btn")?.addEventListener("click", () => renderTriageView(false, ++state.renderSeq));
    return;
  } finally {
    if (loadSeq === _triageLoadSeq) state.triageLoading = false;
  }
  if (isStaleTriage()) return;

  const docs = data.documents || [];
  state.triageHasMore = Boolean(data.has_more);
  state.triageOffset += docs.length;
  const docsById = new Map(docs.map((d) => [d.document_id, d]));

  if (!append) {
    setPageTitle("Needs Triage");
    const triageCount = getTriageCount() || docs.length;
    const headerHtml = `<div class="section-header">
      <div>
        <h2>Needs Triage</h2>
        <div class="acct-meta">${esc(triageCount)} quarantined document(s) waiting for account mapping</div>
      </div>
      <div class="toolbar-row">
        ${canEditLedger() ? `<button type="button" class="btn btn-xs" id="triage-new-account-btn">+ New Account</button>` : ""}
        <button type="button" class="btn btn-xs" id="triage-refresh-btn">Refresh</button>
      </div>
    </div>`;

    const bodyHtml = docs.length
      ? `<div class="triage-list" id="triage-list">${renderTriageCardsHtml(docs)}</div>`
      : `<div class="data-card">
          <div class="acct-meta">All caught up — no documents currently need triage.</div>
          <div class="u-mt-10"><button type="button" class="btn btn-xs" id="triage-back-all-btn">View All Accounts</button></div>
        </div>`;

    const moreHtml = state.triageHasMore
      ? `<div class="load-more-row"><button type="button" class="btn btn-xs" id="triage-load-more-btn">Load more documents</button></div>`
      : "";

    pane.innerHTML = `${headerHtml}${bodyHtml}${moreHtml}`;
    pane.querySelector("#triage-refresh-btn")?.addEventListener("click", async () => {
      const startSeq = state.renderSeq;
      const startLedger = String(state.ledgerId || "");
      await hooks.refreshAccountsAndRail();
      if (state.renderSeq !== startSeq || String(state.ledgerId || "") !== startLedger || !state.triageMode) return;
      await renderTriageView(false, ++state.renderSeq);
    });
    pane.querySelector("#triage-new-account-btn")?.addEventListener("click", () => {
      openNewAccountModal({
        onCreated: () => renderTriageView(false, ++state.renderSeq),
      });
    });
    pane.querySelector("#triage-back-all-btn")?.addEventListener("click", () => {
      state.triageMode = false;
      state.selectedAccountId = null;
      pushAccountUrl();
      hooks.renderRail();
      hooks.renderCurrentWorkspace();
    });
  } else {
    const listEl = pane.querySelector("#triage-list");
    if (listEl) listEl.insertAdjacentHTML("beforeend", renderTriageCardsHtml(docs));
    pane.querySelector(".load-more-row")?.remove();
    if (state.triageHasMore) {
      pane.insertAdjacentHTML("beforeend", `<div class="load-more-row"><button type="button" class="btn btn-xs" id="triage-load-more-btn">Load more documents</button></div>`);
    }
  }

  bindTriageCards(pane, docsById);
  pane.querySelector("#triage-load-more-btn")?.addEventListener("click", () => renderTriageView(true, seq));
}

export function syncNewAccountProviderControls() {
  const provEl = document.getElementById("new-acct-provider");
  const optsHost = document.getElementById("new-acct-fetch-options");
  const arWrap = document.getElementById("new-acct-autoroute-wrap");
  const arCb = document.getElementById("new-acct-autoroute");
  const arLabel = document.getElementById("new-acct-autoroute-label");
  const prov = String(provEl?.value || "").trim().toLowerCase();
  if (optsHost) {
    const html = renderProviderOptionsFieldsHtml(prov, {}, "new-acct-opt");
    if (html) {
      optsHost.innerHTML = `<span class="schedule-label">Portal Fetch Options</span>${html}`;
      optsHost.classList.remove("hidden");
    } else {
      optsHost.innerHTML = "";
      optsHost.classList.add("hidden");
    }
  }
  const policies = state.me?.policies || {};
  const caps = state.me?.fetch_capabilities || {};
  const isPortal = Boolean(prov && prov !== "upload" && (prov in policies || prov in caps));
  const chEl = document.getElementById("new-acct-channel");
  if (chEl && chEl.dataset.userEdited !== "1") {
    chEl.value = isPortal ? "vnc" : "upload";
  }
  if (arWrap && arCb && arLabel) {
    arWrap.classList.toggle("hidden", !isPortal);
    if (isPortal) {
      const label = PROVIDER_LABELS[prov] || prov;
      arLabel.textContent = `Auto-route future ${label} portal fetches to this account`;
      arCb.checked = true;
    } else {
      arCb.checked = false;
    }
  }
}

export function openNewAccountModal({ provider = "", institution = "", onCreated = null } = {}) {
  const backdrop = document.getElementById("new-account-backdrop");
  const form = document.getElementById("new-account-form");
  const errBox = document.getElementById("new-account-error");
  if (!backdrop || !form) return;
  form.reset();
  const scopeOpt = form.querySelector('option[data-scope-ledger-opt="1"]');
  if (scopeOpt) scopeOpt.textContent = sharedScopeOptionLabel();
  if (errBox) {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
  const provEl = document.getElementById("new-acct-provider");
  const instEl = document.getElementById("new-acct-institution");
  const chEl = document.getElementById("new-acct-channel");
  if (chEl) chEl.dataset.userEdited = "0";
  if (provEl && provider) provEl.value = provider;
  if (instEl && (institution || PROVIDER_LABELS[provider])) {
    instEl.value = institution || PROVIDER_LABELS[provider] || "";
  }
  syncNewAccountProviderControls();
  state.newAccountCallback = typeof onCreated === "function" ? onCreated : null;
  backdrop.classList.remove("hidden");
  pushModal("new-account-backdrop", () => {
    backdrop.classList.add("hidden");
    state.newAccountCallback = null;
  });
  instEl?.focus();
}

let _rulesModalSeq = 0;

export async function openAccountRulesModal(accountId) {
  const backdrop = document.getElementById("rules-backdrop");
  const titleEl = document.getElementById("rules-modal-title");
  const subEl = document.getElementById("rules-modal-subtitle");
  const bodyEl = document.getElementById("rules-modal-body");
  if (!backdrop || !bodyEl) return;

  const renderSeq = ++_rulesModalSeq;
  const modalLedgerId = String(state.ledgerId || "");
  const modalLedgerQ = `ledger_id=${encodeURIComponent(modalLedgerId || "financial")}`;
  const isStale = () =>
    renderSeq !== _rulesModalSeq ||
    String(state.ledgerId || "") !== modalLedgerId ||
    backdrop.classList.contains("hidden");

  const acct = state.accounts.find((a) => a.account_id === accountId);
  if (titleEl) titleEl.textContent = "Routing Rules";
  if (subEl) subEl.textContent = acct ? `${acct.display_name || shortAccountSlug(acct.account_id)} (${shortAccountSlug(acct.account_id)})` : shortAccountSlug(accountId);
  bodyEl.innerHTML = `<div class="loading">Loading routing rules…</div>`;
  backdrop.classList.remove("hidden");
  pushModal("rules-backdrop", () => {
    ++_rulesModalSeq;
    backdrop.classList.add("hidden");
  });

  try {
    const data = await api(`/api/accounts/${encodeURIComponent(accountId)}/rules?${modalLedgerQ}`);
    if (isStale()) return;
    const rules = data.rules || [];
    if (!rules.length) {
      bodyEl.innerHTML = `<div class="acct-meta">No routing rules saved for this account yet.</div>`;
      return;
    }
    bodyEl.innerHTML = rules.map((r) => {
      const ruleObj = r.rule && typeof r.rule === "object" ? r.rule : r;
      const pills = renderMatcherPillsHtml(ruleObj);
      return `<div class="rule-row" data-rule-id="${esc(r.rule_id)}">
        <div class="rule-row-left">
          <div class="prov-pills">${pills || `<span class="acct-meta">Matches all documents</span>`}</div>
          <div class="rule-row-badges">
            ${ruleObj.artifact_family ? `<span class="badge info">${esc(fmtFamily(ruleObj.artifact_family))}</span>` : ""}
            <span class="badge">${esc(fmtRole(ruleObj.accounting_role))}</span>
            ${ruleObj.owner_scope ? `<span class="badge">${esc(fmtScope(ruleObj.owner_scope))}</span>` : ""}
          </div>
        </div>
        ${canEditLedger() ? `<button type="button" class="btn btn-xs btn-danger rule-delete-btn" data-rule-id="${esc(r.rule_id)}">Delete</button>` : ""}
      </div>`;
    }).join("");

    bodyEl.querySelectorAll(".rule-delete-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (isStale()) return;
        const ruleId = btn.dataset.ruleId;
        btn.disabled = true;
        btn.textContent = "Deleting…";
        try {
          await api(`/api/accounts/${encodeURIComponent(accountId)}/rules/${encodeURIComponent(ruleId)}?${modalLedgerQ}`, {
            method: "DELETE",
          });
          if (isStale()) return;
          showToast("Routing rule deleted");
          await openAccountRulesModal(accountId);
        } catch (err) {
          if (isStale()) return;
          btn.disabled = false;
          btn.textContent = "Delete";
          showToast(`Delete failed: ${err.message || err.status}`);
        }
      });
    });
  } catch (err) {
    if (isStale()) return;
    bodyEl.innerHTML = `<div class="form-error">Could not load rules: ${esc(err.message || err.status)}</div>`;
  }
}

let _moveSubacctSeq = 0;

export async function syncMoveDocSubaccountPicker(accountId, doc) {
  const wrap = document.getElementById("move-doc-subacct-wrap");
  const sel = document.getElementById("move-doc-subacct-select");
  if (!wrap || !sel) return;
  const reqSeq = ++_moveSubacctSeq;
  const reqLedgerId = String(state.ledgerId || "");
  const reqLedgerQ = `ledger_id=${encodeURIComponent(reqLedgerId || "financial")}`;
  const acctId = String(accountId || "").trim();
  if (!acctId || acctId === "__new__" || acctId.startsWith("unmapped:")) {
    wrap.classList.add("hidden");
    sel.innerHTML = "";
    if (state.moveDocContext) state.moveDocContext.subaccountPayloadByKey = new Map();
    return;
  }
  let subs = [];
  if (state.accountOverview && state.accountOverview.account_id === acctId && Array.isArray(state.accountOverview.subaccounts)) {
    subs = state.accountOverview.subaccounts;
  } else {
    wrap.classList.add("hidden");
    sel.innerHTML = "";
    if (state.moveDocContext) state.moveDocContext.subaccountPayloadByKey = new Map();
    try {
      const ov = await api(`/api/accounts/${encodeURIComponent(acctId)}/data?${reqLedgerQ}&include_preview=0`);
      if (
        reqSeq !== _moveSubacctSeq ||
        String(state.ledgerId || "") !== reqLedgerId ||
        !state.moveDocContext ||
        document.getElementById("move-doc-account-select")?.value !== acctId
      ) return;
      subs = Array.isArray(ov?.subaccounts) ? ov.subaccounts : [];
    } catch {
      if (reqSeq !== _moveSubacctSeq || String(state.ledgerId || "") !== reqLedgerId) return;
      subs = [];
    }
  }
  if (!subs.length) {
    wrap.classList.add("hidden");
    sel.innerHTML = "";
    if (state.moveDocContext) state.moveDocContext.subaccountPayloadByKey = new Map();
    return;
  }
  const payloadByKey = new Map();
  const opts = [];
  const sameAccount = doc && String(doc.account_id || "") === acctId;
  opts.push(`<option value="__keep__">${sameAccount ? "Keep current" : "Auto-detect"}</option>`);
  payloadByKey.set("account", { placement_scope: "account" });
  opts.push(`<option value="account">All (whole account)</option>`);

  if (subs.length > 4) {
    const byKind = new Map();
    for (const s of subs) {
      const k = String(s.kind || "").trim().toLowerCase() || "other";
      if (!byKind.has(k)) byKind.set(k, []);
      byKind.get(k).push(s);
    }
    const groupOpts = [];
    for (const [k, items] of byKind.entries()) {
      if (items.length <= 1) continue;
      const activeIds = items.filter((b) => String(b.status || "active").toLowerCase() === "active").map((b) => b.subaccount_id);
      const ids = activeIds.length ? activeIds : items.map((b) => b.subaccount_id);
      const label = `${k.charAt(0).toUpperCase() + k.slice(1).replace(/[_-]+/g, " ")} (${items.length})`;
      const key = `kind:${k}`;
      payloadByKey.set(key, { subaccount_ids: ids });
      groupOpts.push(`<option value="${esc(key)}">${esc(label)}</option>`);
    }
    if (groupOpts.length) {
      opts.push(`<optgroup label="Groups">${groupOpts.join("")}</optgroup>`);
    }
  }

  const subOpts = subs.map((s) => {
    const key = `sub:${s.subaccount_id}`;
    payloadByKey.set(key, { subaccount_ids: [s.subaccount_id] });
    return `<option value="${esc(key)}">${esc(s.label || s.subaccount_id)}</option>`;
  });
  opts.push(`<optgroup label="Sub-accounts">${subOpts.join("")}</optgroup>`);
  payloadByKey.set("auto", { subaccount_ids: [] });
  opts.push(`<option value="auto">Auto / Clear manual</option>`);

  sel.innerHTML = opts.join("");
  if (sameAccount) {
    const curScope = String(doc.placement_scope || "none");
    const curIds = Array.isArray(doc.subaccount_ids) ? [...doc.subaccount_ids].sort() : [];
    let selectedKey = "__keep__";
    if (curScope === "account") {
      selectedKey = "account";
    } else if (curScope === "subaccounts" && curIds.length === 1 && payloadByKey.has(`sub:${curIds[0]}`)) {
      selectedKey = `sub:${curIds[0]}`;
    } else if (curScope === "subaccounts" && curIds.length > 1) {
      for (const [k, p] of payloadByKey.entries()) {
        if (!k.startsWith("kind:")) continue;
        const want = [...(p.subaccount_ids || [])].sort();
        if (want.length === curIds.length && want.every((v, i) => v === curIds[i])) {
          selectedKey = k;
          break;
        }
      }
    }
    sel.value = selectedKey;
  } else {
    sel.value = "__keep__";
  }
  if (state.moveDocContext) {
    state.moveDocContext.subaccountPayloadByKey = payloadByKey;
    state.moveDocContext.initialSubaccountKey = sel.value;
  }
  wrap.classList.remove("hidden");
}

export function openMoveDocumentModal(doc) {
  const backdrop = document.getElementById("move-doc-backdrop");
  const subEl = document.getElementById("move-doc-subtitle");
  const acctSel = document.getElementById("move-doc-account-select");
  const famSel = document.getElementById("move-doc-family-select");
  const roleSel = document.getElementById("move-doc-role-select");
  const shareNote = document.getElementById("move-doc-share-note");
  const ruleWrap = document.getElementById("move-doc-rule-wrap");
  const saveRuleCb = document.getElementById("move-doc-save-rule");
  const ruleSummary = document.getElementById("move-doc-rule-summary");
  const errBox = document.getElementById("move-doc-error");
  if (!backdrop || !acctSel || !famSel || !roleSel) return;

  const prov = parseProvenance(doc);
  const matchers = extractRuleMatchers(doc, prov);
  const hasMatchers = !isArchiveImportDoc(doc) && Object.keys(matchers).length > 0;
  const isUnmapped = String(doc.account_id || "").startsWith("unmapped:");
  state.moveDocContext = { doc, prov, matchers, lastValidAccount: isUnmapped ? "" : (doc.account_id || "") };

  if (subEl) subEl.textContent = doc.filename || doc.document_id;
  acctSel.innerHTML = buildAccountSelectOptionsHtml(isUnmapped ? "" : (doc.account_id || ""), {
    includeNewOption: true,
    includePlaceholder: isUnmapped,
    includeClosed: true,
  });
  famSel.innerHTML = buildFamilyOptionsHtml(doc.artifact_family || "other");
  roleSel.value = ["bind", "archive", "skip"].includes(doc.accounting_role) ? doc.accounting_role : (isArchiveImportDoc(doc) ? "archive" : "bind");

  if (ruleWrap && saveRuleCb && ruleSummary) {
    ruleWrap.classList.toggle("hidden", !hasMatchers);
    saveRuleCb.checked = isUnmapped && hasMatchers;
    ruleSummary.innerHTML = hasMatchers ? renderMatcherPillsHtml(matchers) : "";
  }
  if (errBox) {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
  const submitBtn = document.getElementById("move-doc-submit");
  if (submitBtn) {
    submitBtn.disabled = false;
    submitBtn.textContent = "Save Changes";
  }

  const psEl = document.getElementById("move-doc-period-start");
  const peEl = document.getElementById("move-doc-period-end");
  const confirmCb = document.getElementById("move-doc-confirm-share");
  const confirmLbl = document.getElementById("move-doc-confirm-share-label");
  if (confirmLbl) {
    confirmLbl.textContent = `Confirm promoting from private triage to shared ${sharedTargetNoun()} account`;
  }
  if (psEl) psEl.value = doc.period_start || "";
  if (peEl) peEl.value = doc.period_end || "";
  if (confirmCb) confirmCb.checked = false;

  const targetAcct = getRealAccounts().find((a) => a.account_id === acctSel.value);
  const isPromote = Boolean(targetAcct && targetAcct.owner_scope === "ledger" && doc.owner_scope === "private");
  shareNote?.classList.toggle("hidden", !isPromote);

  backdrop.classList.remove("hidden");
  syncMoveDocSubaccountPicker(acctSel.value, doc);
  pushModal("move-doc-backdrop", () => {
    backdrop.classList.add("hidden");
    state.moveDocContext = null;
  });
  acctSel.focus();
}

