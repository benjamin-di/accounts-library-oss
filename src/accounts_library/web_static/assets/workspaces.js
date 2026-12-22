/* Workspaces, one-time share links, and self-service Synci onboarding modals (strict CSP). */

import {
  api,
  esc,
  fmtRelativeTime,
  getRealAccounts,
  hooks,
  invalidateAllDataSlices,
  isLedgerActive,
  isMembershipDenialError,
  isOpaqueUuidId,
  ledgerParam,
  noteLedgerListMutation,
  popModal,
  pushModal,
  recordHouseholdEligibilityOverlay,
  resetLedgerScopedState,
  showToast,
  state,
} from "./core.js";

function _el(id) {
  return typeof document === "undefined" ? null : document.getElementById(id);
}

let _wsTransitionSeq = 0;

async function _reloadAfterWorkspaceTransition(actionSummary) {
  if (typeof hooks.boot !== "function") return;
  const myTransitionSeq = ++_wsTransitionSeq;
  const expectedLedgerId = state.ledgerId || "";
  let capturedBootGen;
  try {
    const bootPromise = hooks.boot();
    capturedBootGen = state.bootGen;
    await bootPromise;
  } catch (err) {
    // Ignore stale rejection if a newer workspace switch or boot superseded this transition.
    if (myTransitionSeq !== _wsTransitionSeq) return;
    if (capturedBootGen !== undefined && state.bootGen !== capturedBootGen) return;
    if (expectedLedgerId && state.ledgerId && state.ledgerId !== expectedLedgerId) return;
    const detail = err?.message || err?.status || "Reload failed";
    const msg = `${actionSummary}, but the workspace could not reload (${detail}).`;
    showToast(msg, "err");
    const pane = _el("main-pane");
    if (pane) {
      pane.innerHTML = `<div class="form-error">${esc(msg)} <button type="button" class="btn btn-xs u-ml-8" id="ws-transition-retry-btn">Retry</button></div>`;
      pane.querySelector?.("#ws-transition-retry-btn")?.addEventListener?.("click", () => {
        _reloadAfterWorkspaceTransition(actionSummary);
      });
    }
  }
}

// ------------------------------------------------------------------ Workspaces & Sharing modal

let _wsModalRenderSeq = 0;
let _wsModalRenderSeqInFlight = 0;
let _wsInviteRefreshQueued = null;
let _wsModalOpenSeq = 0;
let _wsInviteSeq = 0;
let _wsModalOpen = false;
let _wsFreshInvite = null;
let _wsInviteError = null;
let _wsInviteRoleSelection = null;
let _wsRenderedSession = null;
const _wsErrors = new Map();
const _wsTargetActionInFlight = new Set();
const _wsHhByLedger = new Map();

function _getHhState(ledgerId) {
  const key = String(ledgerId || "");
  let st = _wsHhByLedger.get(key);
  if (!st) {
    st = {
      mutationSeq: 0,
      completionSeq: 0,
      renderGen: 0,
      pendingOps: new Set(),
      pendingToggleOps: 0,
      pendingAccounts: new Map(),
      accountMutationSeq: new Map(),
      lastCommitted: null,
      lastRendered: null,
      batchErrors: [],
      pendingResolvedTargets: new Map(),
      needsReconcile: false,
      needsAuthoritativeFetch: false,
      needsHeaderRefresh: false,
      reconciling: false,
    };
    _wsHhByLedger.set(key, st);
  }
  return st;
}

function _recordHhBatchError(st, openSeq, targetKey, errMsg) {
  const clean = String(errMsg || "").trim();
  if (!clean) return;
  const key = String(targetKey || "");
  st.pendingResolvedTargets.delete(key);
  const existing = st.batchErrors.find((e) => e.openSeq === openSeq && e.targetKey === key);
  if (existing) {
    existing.message = clean;
  } else {
    st.batchErrors.push({ openSeq, targetKey: key, message: clean });
  }
}

function _clearHhBatchErrorForTarget(st, openSeq, targetKey) {
  const key = String(targetKey || "");
  st.batchErrors = st.batchErrors.filter((e) => !(e.openSeq === openSeq && e.targetKey === key));
  st.pendingResolvedTargets.delete(key);
}

function _targetKeyForToastSpec(spec) {
  if (!spec) return "";
  return spec.kind === "workspace" ? "workspace" : `account:${spec.accountId || ""}`;
}

function _markHhTargetResolved(st, openSeq, spec) {
  const key = _targetKeyForToastSpec(spec);
  if (!key) return;
  st.pendingResolvedTargets.set(key, { openSeq, spec });
}

function _pruneResolvedHhBatchErrors(st, openSeq, payload) {
  if (!_isValidHouseholdConnectPayload(payload) || st.pendingResolvedTargets.size === 0) return false;
  let cleared = false;
  for (const [key, entry] of Array.from(st.pendingResolvedTargets.entries())) {
    if (entry.openSeq !== openSeq) continue;
    if (_matchesHouseholdToastSpec(payload, entry.spec)) {
      const before = st.batchErrors.length;
      st.batchErrors = st.batchErrors.filter((e) => !(e.openSeq === openSeq && e.targetKey === key));
      st.pendingResolvedTargets.delete(key);
      if (st.batchErrors.length !== before) cleared = true;
    }
  }
  return cleared;
}

function _getHhBatchErrorMsg(st, openSeq, fallbackMsg = null) {
  const msgs = [];
  for (const e of st.batchErrors) {
    if (e.openSeq === openSeq && e.message && !msgs.includes(e.message)) {
      msgs.push(e.message);
    }
  }
  if (fallbackMsg && !msgs.includes(fallbackMsg)) {
    msgs.push(fallbackMsg);
  }
  return msgs.length ? msgs.join(" · ") : null;
}

function _clearHhBatchErrors(st, openSeq = null) {
  if (openSeq === null) {
    st.batchErrors = [];
    st.pendingResolvedTargets.clear();
  } else {
    st.batchErrors = st.batchErrors.filter((e) => e.openSeq !== openSeq);
    for (const [key, entry] of Array.from(st.pendingResolvedTargets.entries())) {
      if (entry.openSeq === openSeq) st.pendingResolvedTargets.delete(key);
    }
  }
}

function _matchesHouseholdToastSpec(authoritative, spec) {
  if (!_isValidHouseholdConnectPayload(authoritative) || !spec) return false;
  if (spec.kind === "workspace") {
    if (spec.expected) {
      return Boolean(authoritative.connected) && Boolean(authoritative.has_consent);
    }
    return !authoritative.connected && !authoritative.has_consent;
  }
  if (spec.kind === "account") {
    if (!authoritative.connected || !authoritative.has_consent) return false;
    const acct = authoritative.accounts.find((a) => a.account_id === spec.accountId);
    if (!acct || !acct.eligible) return false;
    return Boolean(acct.connected) === Boolean(spec.expected);
  }
  return false;
}

function _isWorkspaceModalVisible() {
  if (!_wsModalOpen) return false;
  const bd = _el("workspace-backdrop");
  if (!bd) return false;
  if (typeof bd.classList?.contains === "function") {
    return !bd.classList.contains("hidden");
  }
  return true;
}

function _syncLedgerSwitcherDom() {
  const sel = _el("ledger-switcher");
  if (!sel) return;
  const ledgers = state.ledgers || [];
  sel.innerHTML = ledgers
    .map(
      (l) =>
        `<option value="${esc(l.ledger_id)}"${l.ledger_id === state.ledgerId ? " selected" : ""}>${esc(l.display_name || l.ledger_id)}</option>`,
    )
    .join("");
  if ("value" in sel) {
    sel.value = state.ledgerId || "";
  }
  if (ledgers.length <= 1) {
    sel.classList.add("hidden");
  } else {
    sel.classList.remove("hidden");
  }
}

const _isMembershipDenialError = isMembershipDenialError;

function _clearOwnerModalCachedState(targetLedgerId, openSeq) {
  const hhSt = _getHhState(targetLedgerId);
  hhSt.lastRendered = null;
  _clearHhBatchErrors(hhSt, openSeq);
  if (_wsFreshInvite && _wsFreshInvite.ledgerId === targetLedgerId) _wsFreshInvite = null;
  if (_wsInviteError && _wsInviteError.ledgerId === targetLedgerId) _wsInviteError = null;
  if (_wsInviteRoleSelection && _wsInviteRoleSelection.ledgerId === targetLedgerId) _wsInviteRoleSelection = null;
  if (_wsInviteRefreshQueued && _wsInviteRefreshQueued.ledgerId === targetLedgerId) _wsInviteRefreshQueued = null;
  _setWsErrorSlot("invite", "");
  _setWsErrorSlot("sharing", "");
  _clearOwnerModalErrors();
}

async function _handleWorkspaceAccessDenied(ledgerId, err) {
  if (!_isMembershipDenialError(err)) return false;
  const targetLedgerId = ledgerId || state.ledgerId;
  if (!targetLedgerId) return false;
  if (ledgerId && state.ledgerId && state.ledgerId !== ledgerId) return false;
  const openSeq = _wsModalOpenSeq;
  // Invalidate any in-flight modal render or invite creation so delayed responses
  // (e.g. /household-connect or /invites) cannot restore owner controls or invite URLs.
  _wsModalRenderSeq += 1;
  _wsModalRenderSeqInFlight = 0;
  _wsInviteSeq += 1;
  _clearOwnerModalCachedState(targetLedgerId, openSeq);
  const modalVisible = _isWorkspaceModalVisible();
  const body = _el("workspace-modal-body");
  const msg = err?.message || "You no longer have access to this workspace.";
  if (modalVisible && body) {
    if (
      _wsRenderedSession &&
      _wsRenderedSession.openSeq === openSeq &&
      _wsRenderedSession.ledgerId === targetLedgerId
    ) {
      _wsRenderedSession = {
        ..._wsRenderedSession,
        isOwner: false,
        isOwnerRole: false,
        pendingInviteIds: new Set(),
        meCommittedSeq: state.meCommittedSeq || 0,
      };
    }
    _setWsErrorSlot("reload", msg);
    body.innerHTML = `<div id="ws-modal-error" class="form-error">${esc(_composeWsErrorsText())}</div>`;
  } else if (body) {
    body.innerHTML = "";
  }
  // Reset ledger-scoped state independently of modal visibility so removed workspaces
  // never remain active in the main view, and trigger a fresh boot to resolve an
  // accessible workspace.
  state.ledgers = (state.ledgers || []).filter((l) => l.ledger_id !== targetLedgerId);
  noteLedgerListMutation();
  _syncLedgerSwitcherDom();
  if (!modalVisible) {
    resetLedgerScopedState();
  } else {
    if (typeof hooks.resetUploadDraft === "function") {
      hooks.resetUploadDraft({ clearFiles: true });
    }
    if (state.searchTimer) {
      clearTimeout(state.searchTimer);
      state.searchTimer = null;
    }
    state.searchAccountId = "";
    state.searchFamily = "";
    state.cmdIdx = -1;
    invalidateAllDataSlices();
    state.hhEligibilityOverlay = null;
    state.accounts = [];
    state.accountOverview = null;
    state.accountsLoaded = false;
    state.coverage = null;
    state.observed = null;
    state.coverageMap = new Map();
    state.coverageStatus = "loading";
    state.feeds = null;
    state.fetchJobs = [];
  }
  state.ledgerId = "";
  state.bootedLedgerId = "";
  state.selectedAccountId = null;
  state.activeDocId = null;
  state.triageMode = false;
  state.familyFilter = "";
  state.channelFilter = "";
  state.legFilter = "";
  state.periodFilter = "";
  if (state.me && typeof state.me === "object") {
    state.me = {
      ...state.me,
      active_ledger_id: "",
      ledger_role: "viewer",
      external_ledger_url: "",
      ledgers: state.ledgers,
    };
  }
  const pane = _el("main-pane");
  if (pane) {
    pane.innerHTML = `<div class="form-error">${esc(msg)}</div>`;
  }
  if (typeof hooks.renderRail === "function") hooks.renderRail();
  if (typeof hooks.syncRoleAndScopeControls === "function") hooks.syncRoleAndScopeControls();
  if (typeof history?.replaceState === "function") {
    history.replaceState({}, "", "/");
  }
  if (typeof hooks.boot === "function") {
    await _reloadAfterWorkspaceTransition("Workspace access changed");
  }
  return true;
}
hooks.handleWorkspaceAccessDenied = _handleWorkspaceAccessDenied;

function _bindNonOwnerModalHandlers(body, targetLedgerId, data) {
  body.querySelector("#ws-set-default-btn")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    const actOpenSeq = _wsModalOpenSeq;
    const actLedgerId = targetLedgerId;
    try {
      await api(`/api/ledgers/${encodeURIComponent(actLedgerId)}/default`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (state.me) state.me.default_ledger_id = actLedgerId;
      noteLedgerListMutation();
      const sameLedgerVisible = state.ledgerId === actLedgerId && _isWorkspaceModalVisible();
      if (sameLedgerVisible) {
        _clearWsError("modal:default");
      }
      showToast(`"${data.display_name || data.ledger_id}" set as your default workspace`, "ok");
      if (sameLedgerVisible) {
        const sameSession = _wsModalOpenSeq === actOpenSeq;
        await _renderWorkspaceModalBody(null, null, null, null, null, false, !sameSession);
      }
    } catch (err) {
      btn.disabled = false;
      if (_isModalSessionActive(actOpenSeq, actLedgerId)) {
        _setWsError(err.message || "Could not set default workspace", "modal:default");
      }
    }
  });

  body.querySelectorAll(".ws-remove-member").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = btn.dataset.person;
      if (!target) return;
      const isSelf = target === (state.me?.person_id || state.personId || "");
      const activeSynci = Number(btn.dataset.activeSynci || 0);
      const errSlot = isSelf ? "modal:leave" : `modal:remove:${target}`;
      if (activeSynci > 0 && btn.dataset.confirmed !== "1") {
        btn.dataset.confirmed = "1";
        btn.textContent = isSelf ? "Confirm leave (revokes token)" : "Confirm remove (revokes token)";
        _setWsError(
          isSelf
            ? `You own ${activeSynci} Synci bank feed(s) in this workspace. Leaving will revoke your token(s) and pause syncing.`
            : `This member owns ${activeSynci} Synci bank feed(s) in this workspace. Removing them will revoke their token(s) and pause syncing.`,
          errSlot,
        );
        return;
      }
      const actOpenSeq = _wsModalOpenSeq;
      const actLedgerId = targetLedgerId;
      const opKey = `${actLedgerId}:remove:${target}`;
      if (btn.disabled || _wsTargetActionInFlight.has(opKey)) return;
      btn.disabled = true;
      _wsTargetActionInFlight.add(opKey);
      try {
        const res = await api(`/api/ledgers/${encodeURIComponent(actLedgerId)}/members/${encodeURIComponent(target)}`, {
          method: "DELETE",
        });
        const sameLedgerVisible = state.ledgerId === actLedgerId && _isWorkspaceModalVisible();
        if (sameLedgerVisible) {
          _wsErrors.delete(errSlot);
          if (!isSelf) _wsErrors.delete(`modal:role:${target}`);
          _renderWsError();
        }
        const paused = Number(res?.paused_synci_connections || 0);
        const pausedNote = paused > 0 ? ` · ${paused} Synci token(s) revoked` : "";
        showToast((isSelf ? "Left workspace" : "Member removed") + pausedNote, "ok");
        if (isSelf) {
          state.ledgers = (state.ledgers || []).filter((l) => l.ledger_id !== actLedgerId);
          noteLedgerListMutation();
          _syncLedgerSwitcherDom();
          if (state.ledgerId === actLedgerId) {
            closeWorkspaceModal();
            resetLedgerScopedState();
            state.ledgerId = "";
            state.selectedAccountId = null;
            state.activeDocId = null;
            state.triageMode = false;
            state.familyFilter = "";
            state.channelFilter = "";
            state.legFilter = "";
            state.periodFilter = "";
            history.replaceState({}, "", "/");
            await _reloadAfterWorkspaceTransition("Left workspace");
          } else {
            _syncMultiWorkspaceModalControls();
          }
        } else if (sameLedgerVisible) {
          const sameSession = _wsModalOpenSeq === actOpenSeq;
          await _renderWorkspaceModalBody(null, null, null, null, null, false, !sameSession);
        }
      } catch (err) {
        _wsTargetActionInFlight.delete(opKey);
        btn.disabled = false;
        if (state.ledgerId === actLedgerId && _isWorkspaceModalVisible()) {
          const liveBody = _el("workspace-modal-body");
          liveBody?.querySelectorAll?.(".ws-remove-member")?.forEach?.((b) => {
            if (b.dataset?.person === target) b.disabled = false;
          });
        }
        if (
          _isModalSessionActive(actOpenSeq, actLedgerId) &&
          (isSelf || !_isConfirmedDemotedSession(actOpenSeq, actLedgerId)) &&
          _isMemberInSession(actOpenSeq, actLedgerId, target)
        ) {
          _setWsError(err.message || "Could not remove member", errSlot);
        }
      } finally {
        _wsTargetActionInFlight.delete(opKey);
      }
    });
  });

  body.querySelector("#ws-create-ledger-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const inp = body.querySelector?.("#ws-new-ledger-name") || _el("ws-new-ledger-name");
    const name = String(inp?.value || "").trim();
    if (!name) return;
    const actOpenSeq = _wsModalOpenSeq;
    const actLedgerId = targetLedgerId;
    try {
      const res = await api("/api/ledgers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ display_name: name }),
      });
      if (_isModalSessionActive(actOpenSeq, actLedgerId)) {
        _clearWsError("modal:create");
      }
      const newLedger = res?.ledger;
      const newId = newLedger?.ledger_id;
      if (newId) {
        if (!Array.isArray(state.ledgers)) state.ledgers = [];
        if (!state.ledgers.some((l) => l.ledger_id === newId)) {
          state.ledgers = [...state.ledgers, newLedger];
        }
        noteLedgerListMutation();
        _syncLedgerSwitcherDom();
      }
      showToast(`Workspace "${name}" created`, "ok");
      if (_isModalSessionActive(actOpenSeq, actLedgerId)) {
        closeWorkspaceModal();
        if (newId) {
          const prevLedger = state.ledgerId;
          if (prevLedger && !history.state?.ledgerId) {
            history.replaceState(
              { ...(history.state || {}), ledgerId: prevLedger },
              "",
              `${window.location.pathname}${window.location.search}${window.location.hash}`,
            );
          }
          resetLedgerScopedState();
          state.ledgerId = newId;
          state.selectedAccountId = null;
          state.activeDocId = null;
          state.triageMode = false;
          state.familyFilter = "";
          state.channelFilter = "";
          state.legFilter = "";
          state.periodFilter = "";
          history.pushState({ ledgerId: newId }, "", `/?ledger_id=${encodeURIComponent(newId)}`);
          await _reloadAfterWorkspaceTransition(`Workspace "${name}" created`);
        }
      } else if (newId) {
        _syncMultiWorkspaceModalControls();
      }
    } catch (err) {
      if (_isModalSessionActive(actOpenSeq, actLedgerId)) {
        _setWsError(err.message || "Could not create workspace", "modal:create");
      }
    }
  });
}

function _renderNonOwnerModalBodyFromCachedData(body, targetLedgerId, openSeq, prevData, newRole) {
  const data = { ...(prevData || {}), role: newRole };
  const isAclManaged = Boolean(data.acl_managed);
  const isActiveWs =
    data.status != null
      ? String(data.status).trim().toLowerCase() === "active"
      : (state.me ? isLedgerActive() : true);
  const members = data.members || [];
  const selfPersonId = state.me?.person_id || state.personId || "";
  const membersHtml = members.length
    ? members
        .map((m) => {
          const isSelf = m.person_id === selfPersonId;
          const displayRole = isSelf && data.role ? data.role : m.role;
          const roleCtrl = `<span class="badge">${esc(displayRole)}</span>`;
          const activeSynci = Number(m.active_synci_connections || 0);
          const removePending = _wsTargetActionInFlight.has(`${targetLedgerId}:remove:${m.person_id}`);
          const actionBtn =
            !isAclManaged || !isActiveWs || !isSelf || members.length <= 1
              ? ""
              : `<button type="button" class="btn btn-xs btn-ghost ws-remove-member" data-person="${esc(m.person_id)}" data-active-synci="${esc(activeSynci)}"${removePending ? " disabled" : ""}>Leave</button>`;
          const showRawId = !m.display_name || (!isOpaqueUuidId(m.person_id) && m.person_id !== m.display_name);
          return `<div class="ws-row">
              <div><b title="${esc(m.person_id)}">${esc(m.display_name || m.person_id)}</b>${isSelf ? ` <span class="acct-meta">(you)</span>` : ""}${showRawId ? `<div class="acct-meta">${esc(m.person_id)}</div>` : ""}</div>
              <div class="ws-row-actions">${roleCtrl}${actionBtn}</div>
            </div>`;
        })
        .join("")
    : `<div class="acct-meta">Access to this household workspace is managed by your identity group. Create a personal workspace below to share via invite links.</div>`;
  const resolvedDefaultId = state.me?.default_ledger_id || (state.ledgers?.[0]?.ledger_id || "");
  const isDefault = typeof data.is_default === "boolean"
    ? data.is_default
    : Boolean(resolvedDefaultId && resolvedDefaultId === data.ledger_id);
  const multiLedgers = (state.ledgers || []).length > 1;
  const defaultCtrlHtml = isDefault
    ? `<span class="badge ok">Default</span>`
    : `<button type="button" class="btn btn-xs${multiLedgers ? "" : " hidden"}" id="ws-set-default-btn"${multiLedgers ? "" : " disabled"}>Set as default</button>`;
  const techIdHtml = isOpaqueUuidId(data.ledger_id)
    ? `<details class="ws-tech-id"><summary class="acct-meta">Technical ID</summary><code class="acct-meta">${esc(data.ledger_id)}</code></details>`
    : `<code>${esc(data.ledger_id)}</code>`;
  const prevNewLedgerDraft = String((body.querySelector?.("#ws-new-ledger-name") || _el("ws-new-ledger-name"))?.value || "");

  body.innerHTML = `
      <div class="ws-section">
        <div class="ws-section-head">
          <div>
            <h4>Current workspace: ${esc(data.display_name || data.ledger_id)} ${defaultCtrlHtml}</h4>
            <div class="acct-meta">Your role: <b>${esc(data.role)}</b>${isOpaqueUuidId(data.ledger_id) ? "" : ` · ID: ${techIdHtml}`}</div>
            ${isOpaqueUuidId(data.ledger_id) ? techIdHtml : ""}
          </div>
        </div>
        <div class="ws-list">${membersHtml}</div>
      </div>
      ${_exportSectionHtml(data.ledger_id)}
      <div id="ws-delete-section-slot"></div>
      <div class="ws-section">
        <h4>Create new personal workspace</h4>
        <p class="acct-meta">New workspaces start private to you only and are never shared with other users or downstream apps (like Household Accounts) unless you send a share link or connect them.</p>
        <form id="ws-create-ledger-form" class="ws-inline-form">
          <input type="text" id="ws-new-ledger-name" maxlength="80" required placeholder="e.g. Personal Banking, Property, Tax" aria-label="Workspace name" />
          <button type="submit" class="btn btn-xs">Create workspace</button>
        </form>
      </div>
      <div id="ws-modal-error" class="form-error hidden"></div>
    `;
  const renderedNewNameInp = body.querySelector?.("#ws-new-ledger-name") || _el("ws-new-ledger-name");
  if (renderedNewNameInp && prevNewLedgerDraft) {
    renderedNewNameInp.value = prevNewLedgerDraft;
  }
  const activeMemberIds = new Set(members.map((m) => String(m.person_id || "")));
  _wsRenderedSession = {
    openSeq,
    ledgerId: targetLedgerId,
    displayName: String(data.display_name || ""),
    isOwner: false,
    isOwnerRole: false,
    pendingInviteIds: new Set(),
    memberIds: activeMemberIds,
    meCommittedSeq: state.meCommittedSeq || 0,
    lastMembersData: data,
  };
  _bindNonOwnerModalHandlers(body, targetLedgerId, data);
  _renderWsError();
}

function _reconcileOpenSynciModalForMe() {
  const bd = _el("synci-backdrop");
  const visible = _synciModalOpen || Boolean(bd && !bd.classList?.contains?.("hidden"));
  if (!visible) return;
  const targetLedgerId = state.ledgerId;
  if (!targetLedgerId || !state.me) {
    closeSynciModal();
    return;
  }
  const committedRole = _committedRoleForLedger(targetLedgerId);
  const canManageSynci = Boolean(
    isLedgerActive() &&
      state.me?.synci_self_service_enabled !== false &&
      committedRole === "owner"
  );
  if (!canManageSynci) {
    closeSynciModal();
  }
}

function _reconcileOpenWorkspaceModalForMe() {
  _reconcileOpenSynciModalForMe();
  if (!_isWorkspaceModalVisible()) return;
  const targetLedgerId = state.ledgerId;
  const body = _el("workspace-modal-body");
  if (!targetLedgerId || !body) return;
  const openSeq = _wsModalOpenSeq;
  const curMeSeq = state.meCommittedSeq || 0;
  const committedRole = _committedRoleForLedger(targetLedgerId);
  const ledgerRemoved = Array.isArray(state.me?.ledgers) && !committedRole;
  const hasSession = Boolean(
    _wsRenderedSession &&
      _wsRenderedSession.openSeq === openSeq &&
      _wsRenderedSession.ledgerId === targetLedgerId,
  );
  const sessionMeSeq =
    hasSession && Number.isFinite(_wsRenderedSession.meCommittedSeq)
      ? Number(_wsRenderedSession.meCommittedSeq)
      : 0;
  if (curMeSeq <= sessionMeSeq) return;

  const wasOwner = Boolean(hasSession && (_wsRenderedSession.isOwner || _wsRenderedSession.isOwnerRole));
  const hasOwnerDom = Boolean(
    body.querySelector?.(".ws-invite-banner") ||
      body.querySelector?.("#ws-create-invite-form") ||
      body.querySelector?.("#ws-household-connect-section") ||
      body.querySelector?.("#ws-rename-form"),
  );
  const demotedToNonOwner = Boolean(committedRole && committedRole !== "owner");
  if (!ledgerRemoved && !demotedToNonOwner) {
    return;
  }
  if (!wasOwner && !hasOwnerDom && !ledgerRemoved) {
    const prevRole = hasSession ? String(_wsRenderedSession.lastMembersData?.role || "") : "";
    if (hasSession && _wsRenderedSession.lastMembersData && prevRole && prevRole !== committedRole) {
      _renderNonOwnerModalBodyFromCachedData(
        body,
        targetLedgerId,
        openSeq,
        _wsRenderedSession.lastMembersData,
        committedRole,
      );
    }
    return;
  }

  _clearOwnerModalCachedState(targetLedgerId, openSeq);

  if (ledgerRemoved) {
    _wsModalRenderSeq += 1;
    _wsModalRenderSeqInFlight = 0;
    _wsInviteSeq += 1;
    if (hasSession) {
      _wsRenderedSession = {
        ..._wsRenderedSession,
        isOwner: false,
        isOwnerRole: false,
        meCommittedSeq: curMeSeq,
      };
    }
    _setWsErrorSlot("reload", "You no longer have access to this workspace.");
    body.innerHTML = `<div id="ws-modal-error" class="form-error">${esc(_composeWsErrorsText())}</div>`;
    return;
  }

  if (hasSession && _wsRenderedSession.lastMembersData) {
    _renderNonOwnerModalBodyFromCachedData(
      body,
      targetLedgerId,
      openSeq,
      _wsRenderedSession.lastMembersData,
      committedRole,
    );
  } else {
    if (hasSession) {
      _wsRenderedSession = {
        ..._wsRenderedSession,
        isOwner: false,
        isOwnerRole: false,
        meCommittedSeq: curMeSeq,
      };
    }
    _setWsErrorSlot("reload", "Your workspace role changed.");
    body.innerHTML = `<div id="ws-modal-error" class="form-error">${esc(_composeWsErrorsText())}</div>`;
  }
}
hooks.reconcileOpenWorkspaceModalForMe = _reconcileOpenWorkspaceModalForMe;

function _syncMultiWorkspaceModalControls() {
  if (!_isWorkspaceModalVisible()) return;
  if (!_wsRenderedSession || _wsRenderedSession.openSeq !== _wsModalOpenSeq || _wsRenderedSession.ledgerId !== state.ledgerId) {
    return;
  }
  const body = _el("workspace-modal-body");
  if (!body) return;
  const multi = (state.ledgers || []).length > 1;
  const defBtn = body.querySelector?.("#ws-set-default-btn");
  if (defBtn) {
    if (!multi) {
      defBtn.classList?.add?.("hidden");
      defBtn.disabled = true;
    } else {
      defBtn.classList?.remove?.("hidden");
      defBtn.disabled = false;
    }
  }
  const delSec = body.querySelector?.("#ws-delete-section");
  const delBtn = body.querySelector?.("#ws-delete-ledger-btn");
  if (delSec) {
    if (!multi) delSec.classList?.add?.("hidden");
    else delSec.classList?.remove?.("hidden");
  }
  if (delBtn) {
    const deletePending = _wsTargetActionInFlight.has(`${state.ledgerId}:delete`);
    delBtn.disabled = !multi || deletePending;
  }
  if (!multi) {
    const hadErr = _wsErrors.has("modal:delete") || _wsErrors.has("modal:default");
    _wsErrors.delete("modal:delete");
    _wsErrors.delete("modal:default");
    if (hadErr) _renderWsError();
  }
}

function _applyPendingHouseholdControlState(body, targetLedgerId) {
  if (!body) return;
  const st = _getHhState(targetLedgerId);
  if (st.pendingToggleOps > 0) {
    const toggleBtn = body.querySelector("#ws-household-toggle-btn");
    if (toggleBtn) toggleBtn.disabled = true;
  }
  if (st.pendingAccounts.size > 0) {
    body.querySelectorAll(".ws-hh-acct-toggle").forEach((chk) => {
      const aid = chk.dataset.account;
      if (aid && (st.pendingAccounts.get(aid) || 0) > 0) {
        chk.disabled = true;
      }
    });
  }
}

export function closeWorkspaceModal() {
  _wsModalOpen = false;
  _wsModalOpenSeq += 1;
  _wsInviteSeq += 1;
  _wsInviteRefreshQueued = null;
  _wsFreshInvite = null;
  _wsInviteError = null;
  _wsInviteRoleSelection = null;
  _wsRenderedSession = null;
  _wsErrors.clear();
  const bd = _el("workspace-backdrop");
  if (bd) bd.classList.add("hidden");
  popModal("workspace-backdrop");
}

export async function openWorkspaceModal() {
  _wsModalOpen = true;
  _wsModalOpenSeq += 1;
  _wsInviteSeq += 1;
  _wsInviteRefreshQueued = null;
  _wsFreshInvite = null;
  _wsInviteError = null;
  _wsInviteRoleSelection = null;
  _wsRenderedSession = null;
  _wsErrors.clear();
  for (const st of _wsHhByLedger.values()) {
    _clearHhBatchErrors(st);
  }
  const bd = _el("workspace-backdrop");
  const body = _el("workspace-modal-body");
  if (!bd || !body) return;
  bd.classList.remove("hidden");
  pushModal("workspace-backdrop", closeWorkspaceModal);
  body.innerHTML = `<div class="loading">Loading workspace settings…</div>`;
  await _renderWorkspaceModalBody();
}

function _buildFreshInviteBannerHtml(invite) {
  if (!invite?.invite_url) return "";
  return `<div class="ws-invite-banner">
          <div class="acct-meta"><b>One-time share link</b> (shown once · expires ${esc(String(invite.expires_at || "").slice(0, 16).replace("T", " "))} UTC):</div>
          <div class="ws-invite-copy-row">
            <input type="text" id="ws-fresh-invite-url" readonly value="${esc(invite.invite_url)}" />
            <button type="button" class="btn btn-primary btn-xs" id="ws-copy-invite-btn">Copy link</button>
          </div>
        </div>`;
}

function _bindCopyInviteHandler(body) {
  body?.querySelector("#ws-copy-invite-btn")?.addEventListener("click", async () => {
    const inp = _el("ws-fresh-invite-url");
    if (!inp) return;
    try {
      await navigator.clipboard.writeText(inp.value);
      showToast("Share link copied to clipboard", "ok");
    } catch {
      inp.select();
      showToast("Select and copy the link", "info");
    }
  });
}

function _buildHouseholdConnectSectionHtml(hhConnect) {
  if (!hhConnect || hhConnect.acl_managed === false) return "";
  const hhConnected = Boolean(hhConnect?.connected);
  const hhHasConsent = Boolean(hhConnect?.has_consent);
  const hhLedgerActive = hhConnect?.ledger_active !== false;
  const hhCanManage = Boolean(hhConnect?.can_manage);
  const hhAccounts = Array.isArray(hhConnect?.accounts) ? hhConnect.accounts : [];
  const hhSharedAccounts = hhAccounts.filter((a) => a.eligible);
  const hhUrl = /^https?:\/\//i.test(String(hhConnect?.external_ledger_url || ""))
    ? String(hhConnect.external_ledger_url)
    : "";
  const hhBadgeHtml = hhConnected
    ? `<span class="badge ok">Connected</span>`
    : hhHasConsent
      ? `<span class="badge">Archived (consent stored)</span>`
      : `<span class="badge">Not connected</span>`;
  const hhActionHtml = !hhCanManage
    ? `<span class="acct-meta">Only workspace owners can change this connection.</span>`
    : hhConnected || hhHasConsent
      ? `<button type="button" class="btn btn-xs btn-ghost" id="ws-household-toggle-btn" data-enabled="0">Disconnect Household Accounts</button>`
      : hhLedgerActive
        ? `<button type="button" class="btn btn-xs btn-primary" id="ws-household-toggle-btn" data-enabled="1">Connect to Household Accounts</button>`
        : `<span class="acct-meta">Archived workspaces cannot be connected.</span>`;
  return `<div class="ws-section" id="ws-household-connect-section">
          <div class="ws-section-head">
            <div>
              <h4>Household Accounts ${hhBadgeHtml}</h4>
              <p class="acct-meta">${hhConnected
                ? "Shared workspace accounts — including original bound or archived files, decoded statements (even without decoded extractions), and future shared accounts unless excluded below — are readable by Household Accounts. Private accounts are never shared."
                : hhHasConsent
                  ? "This workspace is archived so Household Accounts access is inactive, but stored connection consent can still be revoked."
                  : "Allow Household Accounts to read shared workspace accounts, including original bound or archived files (even without decoded extractions) and decoded statements, so your balances and transactions assemble automatically. Future shared accounts in this workspace are included automatically unless excluded. Private accounts stay private."}</p>
            </div>
          </div>
          <div class="ws-inline-form">
            ${hhActionHtml}
            ${hhConnected && hhUrl
              ? `<a class="btn btn-xs btn-primary" href="${esc(hhUrl)}" target="_blank" rel="noopener">Open Household Accounts ↗</a>`
              : ""}
          </div>
          ${hhConnected && hhSharedAccounts.length
            ? `<div class="ws-list ws-hh-list">${hhSharedAccounts
                .map(
                  (a) => `<div class="ws-row">
                    <div><b>${esc(a.display_name || a.account_id)}</b> <span class="acct-meta">${esc(a.institution || "")}${a.currency ? ` · ${esc(a.currency)}` : ""}</span></div>
                    <div class="ws-row-actions">
                      ${hhCanManage
                        ? `<label class="acct-meta ws-hh-toggle-label"><input type="checkbox" class="ws-hh-acct-toggle" data-account="${esc(a.account_id)}"${a.connected ? " checked" : ""} /> Include</label>`
                        : `<span class="badge">${a.connected ? "Included" : "Excluded"}</span>`}
                    </div>
                  </div>`
                )
                .join("")}</div>`
            : ""}
        </div>`;
}

function _exportSectionHtml(ledgerId) {
  return `<div class="ws-section">
        <h4>Export</h4>
        <p class="acct-meta">One ZIP with every original file you can see here, sorted by account, and a list of them (manifest.json). Trash is not included.</p>
        <a class="btn btn-xs" id="ws-export-link" href="/api/ledgers/${encodeURIComponent(ledgerId)}/export" download>Download ZIP</a>
      </div>`;
}

function _buildDeleteSectionHtml(targetLedgerId, canDeleteEligible, isEmpty) {
  if (!canDeleteEligible) return "";
  const multiLedgers = (state.ledgers || []).length > 1;
  const deletePending = _wsTargetActionInFlight.has(`${targetLedgerId}:delete`);
  return isEmpty
    ? `<div class="ws-section${multiLedgers ? "" : " hidden"}" id="ws-delete-section">
            <h4>Delete empty workspace</h4>
            <p class="acct-meta">This workspace has no accounts, documents, or Synci connections. Deleting it removes its settings and invite links permanently.</p>
            <button type="button" class="btn btn-xs btn-danger" id="ws-delete-ledger-btn"${deletePending || !multiLedgers ? " disabled" : ""}>${deletePending ? "Deleting…" : "Delete empty workspace"}</button>
          </div>`
    : `<div class="ws-section${multiLedgers ? "" : " hidden"}" id="ws-delete-section">
            <div class="acct-meta">Empty personal workspaces can be deleted once they have no accounts, documents, or Synci connections.</div>
          </div>`;
}

function _bindDeleteLedgerHandler(body, targetLedgerId, displayName) {
  body?.querySelector?.("#ws-delete-ledger-btn")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const actOpenSeq = _wsModalOpenSeq;
    const actLedgerId = targetLedgerId;
    const opKey = `${actLedgerId}:delete`;
    if (btn.disabled || _wsTargetActionInFlight.has(opKey)) return;
    if (btn.dataset.confirmed !== "1") {
      btn.dataset.confirmed = "1";
      btn.textContent = "Click again to confirm delete";
      return;
    }
    btn.disabled = true;
    btn.textContent = "Deleting…";
    _wsTargetActionInFlight.add(opKey);
    try {
      await api(`/api/ledgers/${encodeURIComponent(actLedgerId)}`, {
        method: "DELETE",
      });
      if (state.ledgerId === actLedgerId && _isWorkspaceModalVisible()) {
        _clearWsError("modal:delete");
      }
      showToast(`Workspace "${displayName || actLedgerId}" deleted`, "ok");
      state.ledgers = (state.ledgers || []).filter((l) => l.ledger_id !== actLedgerId);
      noteLedgerListMutation();
      _syncLedgerSwitcherDom();
      if (state.ledgerId === actLedgerId) {
        closeWorkspaceModal();
        resetLedgerScopedState();
        state.ledgerId = "";
        state.selectedAccountId = null;
        state.activeDocId = null;
        state.triageMode = false;
        state.familyFilter = "";
        state.channelFilter = "";
        state.legFilter = "";
        state.periodFilter = "";
        history.replaceState({}, "", "/");
        await _reloadAfterWorkspaceTransition(`Workspace "${displayName || actLedgerId}" deleted`);
      } else {
        _syncMultiWorkspaceModalControls();
      }
    } catch (err) {
      _wsTargetActionInFlight.delete(opKey);
      btn.disabled = false;
      btn.dataset.confirmed = "0";
      btn.textContent = "Delete empty workspace";
      if (state.ledgerId === actLedgerId && _isWorkspaceModalVisible()) {
        const liveBtn = _el("workspace-modal-body")?.querySelector?.("#ws-delete-ledger-btn");
        if (liveBtn && liveBtn !== btn) {
          liveBtn.disabled = false;
          liveBtn.dataset.confirmed = "0";
          liveBtn.textContent = "Delete empty workspace";
        }
      }
      if (_isModalSessionActive(actOpenSeq, actLedgerId) && !_isConfirmedDemotedSession(actOpenSeq, actLedgerId)) {
        _setWsError(err.message || "Could not delete workspace", "modal:delete");
      }
    } finally {
      _wsTargetActionInFlight.delete(opKey);
    }
  });
}

function _applyDeleteSectionUpdate(body, targetLedgerId, committed) {
  if (!body || !committed || typeof committed.can_delete !== "boolean" || typeof committed.is_empty !== "boolean") {
    return;
  }
  const slot = body.querySelector?.("#ws-delete-section-slot");
  if (!slot) return;
  const isOwner = Boolean(committed.can_manage) && committed.ledger_active !== false;
  const isAcl = committed.acl_managed !== false;
  const canDeleteEligible = isOwner && isAcl && committed.can_delete;
  const prevBtn = slot.querySelector?.("#ws-delete-ledger-btn");
  const prevConfirmed = prevBtn?.dataset?.confirmed === "1";
  slot.innerHTML = _buildDeleteSectionHtml(targetLedgerId, canDeleteEligible, committed.is_empty);
  if (!canDeleteEligible && _wsErrors.has("modal:delete")) {
    _clearWsError("modal:delete");
  }
  if (canDeleteEligible && committed.is_empty) {
    const newBtn = slot.querySelector?.("#ws-delete-ledger-btn");
    if (newBtn && prevConfirmed && !newBtn.disabled) {
      newBtn.dataset.confirmed = "1";
      newBtn.textContent = "Click again to confirm delete";
    }
    const label = _wsRenderedSession?.displayName || committed.display_name || targetLedgerId;
    _bindDeleteLedgerHandler(slot, targetLedgerId, label);
  }
}

function _applyCommittedHouseholdConnect(body, targetLedgerId, committed, overlaySeqs = null) {
  if (!body || !_isValidHouseholdConnectPayload(committed)) return false;
  if (
    _wsRenderedSession &&
    _wsRenderedSession.openSeq === _wsModalOpenSeq &&
    _wsRenderedSession.ledgerId === targetLedgerId &&
    _wsRenderedSession.isOwnerRole === false
  ) {
    return false;
  }
  const existing = body.querySelector("#ws-household-connect-section");
  const nextHtml = _buildHouseholdConnectSectionHtml(committed);
  if (existing && nextHtml) {
    existing.outerHTML = nextHtml;
    _applyDeleteSectionUpdate(body, targetLedgerId, committed);
    const st = _getHhState(targetLedgerId);
    st.renderGen += 1;
    st.lastRendered = {
      openSeq: _wsModalOpenSeq,
      renderGen: st.renderGen,
      meCommittedSeq: state.meCommittedSeq || 0,
      accountsCommittedSeq: state.accountsCommittedSeq || 0,
      dataRefreshSeq: state.dataRefreshSeq || 0,
      overlayMeSeq: Number.isFinite(overlaySeqs?.meSeq) ? Number(overlaySeqs.meSeq) : (state.meSeq || 0),
      overlayAccountsSeq: Number.isFinite(overlaySeqs?.accountsSeq)
        ? Number(overlaySeqs.accountsSeq)
        : (state.accountsSeq || 0),
      payload: committed,
    };
    _bindHouseholdConnectHandlers(body, targetLedgerId);
    _applyPendingHouseholdControlState(body, targetLedgerId);
    return true;
  }
  return false;
}

function _applyHouseholdConnectErrorSection(body, targetLedgerId, errMsg) {
  if (!body) return;
  const existing = body.querySelector("#ws-household-connect-section");
  if (existing) {
    existing.outerHTML = _buildHouseholdConnectErrorSectionHtml(errMsg);
    const st = _getHhState(targetLedgerId);
    st.renderGen += 1;
    st.lastRendered = null;
  }
}

function _isValidHouseholdConnectPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  if (
    typeof payload.connected !== "boolean" ||
    typeof payload.has_consent !== "boolean" ||
    typeof payload.ledger_active !== "boolean" ||
    typeof payload.can_manage !== "boolean" ||
    !Array.isArray(payload.accounts)
  ) {
    return false;
  }
  return payload.accounts.every(
    (a) =>
      Boolean(a && typeof a === "object" && !Array.isArray(a)) &&
      typeof a.account_id === "string" &&
      a.account_id.length > 0 &&
      typeof a.eligible === "boolean" &&
      typeof a.connected === "boolean",
  );
}

function _buildHouseholdConnectErrorSectionHtml(errMsg) {
  return `<div class="ws-section" id="ws-household-connect-section">
          <div class="ws-section-head">
            <div>
              <h4>Household Accounts <span class="badge warn">Unavailable</span></h4>
              <p class="acct-meta">${esc(errMsg || "Could not load Household Accounts sharing state — reload to retry.")}</p>
            </div>
          </div>
        </div>`;
}

function _syncHouseholdAccountEligibility(opLedger, payload, overlaySeqs = null) {
  if (!payload || payload.acl_managed === false || state.ledgerId !== opLedger) return;
  recordHouseholdEligibilityOverlay(opLedger, payload, overlaySeqs);
  if (state.me) {
    const nextUrl = payload.external_ledger_url || "";
    if ((state.me.external_ledger_url || "") !== nextUrl) {
      state.me.external_ledger_url = nextUrl;
    }
  }
  if (Array.isArray(state.accounts) && state.accounts.length) {
    const byId = new Map(
      (Array.isArray(payload.accounts) ? payload.accounts : [])
        .filter((entry) => entry && entry.account_id)
        .map((entry) => [entry.account_id, entry]),
    );
    for (const acct of state.accounts) {
      if (!acct || !acct.account_id) continue;
      const entry = byId.get(acct.account_id);
      let nextEligible;
      if (entry) {
        nextEligible = Boolean(payload.connected && entry.eligible && entry.connected);
      } else if (!payload.connected) {
        nextEligible = false;
      } else {
        continue;
      }
      if (acct.external_ledger_eligible !== nextEligible) {
        acct.external_ledger_eligible = nextEligible;
      }
    }
  }
  if (typeof hooks.refreshAccountHeaderInPlace === "function") {
    hooks.refreshAccountHeaderInPlace();
  }
}

function _committedRoleForLedger(lid) {
  const target = String(lid || "");
  if (!target) return "";
  if (
    state.me &&
    state.me.active_ledger_id === target &&
    state.me.ledger_role
  ) {
    return String(state.me.ledger_role).trim().toLowerCase();
  }
  const listed = (state.ledgers || state.me?.ledgers || []).find((l) => l?.ledger_id === target);
  if (listed?.role) return String(listed.role).trim().toLowerCase();
  if (state.me && !state.me.active_ledger_id && state.me.ledger_role) {
    return String(state.me.ledger_role).trim().toLowerCase();
  }
  return "";
}

async function _settleHouseholdMutations(opLedger, fallbackCommitted, priorErrMsg = null, refreshFallbackMsg = "Sharing updated, but the view could not refresh — reload to confirm", originOpenSeq = _wsModalOpenSeq, originRenderGen = null, successToast = null) {
  const st = _getHhState(opLedger);
  const finalMutSeq = st.mutationSeq;
  const finalCompSeq = st.completionSeq;
  if (!st.needsReconcile) {
    if (priorErrMsg && state.ledgerId === opLedger && _isWorkspaceModalVisible() && _wsModalOpenSeq === originOpenSeq) {
      if (_isConfirmedDemotedSession(originOpenSeq, opLedger)) {
        _clearHhBatchErrors(st, originOpenSeq);
        _clearWsError("sharing");
      } else {
        _setWsError(priorErrMsg, "sharing");
      }
    }
    return;
  }

  st.reconciling = true;
  const settleOpenSeq = _wsModalOpenSeq;
  const settleStartMeCommittedSeq = state.meCommittedSeq || 0;
  let authoritative = null;
  let authFetchedSeqs = null;
  let fetchErr = null;
  let fetchSupersededByRender = false;
  let fetchSupersededByData = false;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const fetchStartRenderGen = st.renderGen;
    const fetchStartMeCommittedSeq = state.meCommittedSeq || 0;
    const fetchStartAccountsCommittedSeq = state.accountsCommittedSeq || 0;
    const fetchStartDataRefreshSeq = state.dataRefreshSeq || 0;
    const fetchStartMeSeq = state.meSeq || 0;
    const fetchStartAccountsSeq = state.accountsSeq || 0;
    const fetchOverlaySeqs = { meSeq: fetchStartMeSeq, accountsSeq: fetchStartAccountsSeq };
    authoritative = null;
    fetchErr = null;
    fetchSupersededByRender = false;
    fetchSupersededByData = false;
    try {
      const fetched = await api(`/api/ledgers/${encodeURIComponent(opLedger)}/household-connect`);
      if (!_isValidHouseholdConnectPayload(fetched)) {
        fetchErr = new Error("Invalid sharing response from server");
      } else {
        authoritative = fetched;
      }
    } catch (err) {
      fetchErr = err;
    }
    const committedFresh =
      (state.meCommittedSeq || 0) === fetchStartMeCommittedSeq &&
      (state.accountsCommittedSeq || 0) === fetchStartAccountsCommittedSeq &&
      (state.dataRefreshSeq || 0) === fetchStartDataRefreshSeq;
    if (st.mutationSeq !== finalMutSeq) {
      // A newer mutation started while fetching. If no newer completion has landed yet
      // and we are still in the same modal session, apply this reconciliation result (or
      // Unavailable fallback) and surface unresolved sharing errors while leaving
      // reconciliation flags intact for the newer cycle.
      if (
        st.completionSeq === finalCompSeq &&
        _wsModalOpenSeq === settleOpenSeq &&
        state.ledgerId === opLedger &&
        _isWorkspaceModalVisible()
      ) {
        const isNonOwnerNow = Boolean(
          _wsRenderedSession &&
            _wsRenderedSession.openSeq === settleOpenSeq &&
            _wsRenderedSession.ledgerId === opLedger &&
            _wsRenderedSession.isOwnerRole === false,
        );
        if (!isNonOwnerNow && st.renderGen === fetchStartRenderGen && committedFresh) {
          const liveBody = _el("workspace-modal-body");
          if (authoritative) {
            st.lastCommitted = { opSeq: finalMutSeq, committed: authoritative };
            _syncHouseholdAccountEligibility(opLedger, authoritative, fetchOverlaySeqs);
            if (liveBody?.querySelector("#ws-household-connect-section")) {
              _applyCommittedHouseholdConnect(liveBody, opLedger, authoritative, fetchOverlaySeqs);
            }
            _pruneResolvedHhBatchErrors(st, settleOpenSeq, authoritative);
            if (successToast && _matchesHouseholdToastSpec(authoritative, successToast)) {
              _clearHhBatchErrorForTarget(st, settleOpenSeq, _targetKeyForToastSpec(successToast));
              showToast(successToast.message, "ok");
            }
          } else if (liveBody?.querySelector("#ws-household-connect-section")) {
            _applyHouseholdConnectErrorSection(
              liveBody,
              opLedger,
              fetchErr ? fetchErr.message || refreshFallbackMsg : refreshFallbackMsg,
            );
          }
        }
        if (isNonOwnerNow) {
          _clearHhBatchErrors(st, settleOpenSeq);
          _clearWsError("sharing");
        } else {
          const showErr = _getHhBatchErrorMsg(
            st,
            settleOpenSeq,
            priorErrMsg || (fetchErr ? fetchErr.message || refreshFallbackMsg : null),
          );
          if (showErr) _setWsError(showErr, "sharing");
          else if (authoritative && committedFresh) _clearWsError("sharing");
        }
      }
      return;
    }
    if (_wsModalOpenSeq !== settleOpenSeq) {
      // Modal closed or reopened while reconciling; sync local account eligibility
      // immediately from the authoritative payload only if no newer modal render,
      // completion, or data slice commit has superseded this fetch, do not apply
      // to modal DOM, and continue below for the full refresh.
      if (
        authoritative &&
        committedFresh &&
        st.renderGen === fetchStartRenderGen &&
        st.completionSeq === finalCompSeq
      ) {
        _syncHouseholdAccountEligibility(opLedger, authoritative, fetchOverlaySeqs);
      }
      authoritative = null;
      break;
    }
    if (st.renderGen !== fetchStartRenderGen) {
      // A newer modal render already replaced the sharing controls; never clobber it.
      authoritative = null;
      fetchErr = null;
      fetchSupersededByRender = true;
      break;
    }
    if (committedFresh) {
      if (authoritative) {
        authFetchedSeqs = {
          meSeq: fetchStartMeCommittedSeq,
          accountsSeq: fetchStartAccountsCommittedSeq,
          dataSeq: fetchStartDataRefreshSeq,
          overlayMeSeq: fetchStartMeSeq,
          overlayAccountsSeq: fetchStartAccountsSeq,
        };
      }
      break;
    }
    // An unrelated data/account refresh committed while this GET was in flight; retry so we
    // never overwrite newer account eligibility, while distinguishing this from a modal render.
    authoritative = null;
    fetchErr = null;
    fetchSupersededByData = true;
  }

  const retryExhausted = !authoritative && !fetchErr && fetchSupersededByData && !fetchSupersededByRender;
  const stillSameModalSession = _wsModalOpenSeq === settleOpenSeq;
  const isRenderedNonOwner = Boolean(
    _wsRenderedSession &&
      _wsRenderedSession.openSeq === settleOpenSeq &&
      _wsRenderedSession.ledgerId === opLedger &&
      _wsRenderedSession.isOwnerRole === false,
  );
  let appliedInPlace = false;
  let postApplyRenderGen = st.renderGen;
  if (stillSameModalSession) {
    if (!isRenderedNonOwner) {
      if (authoritative) {
        const authOverlaySeqs = authFetchedSeqs
          ? { meSeq: authFetchedSeqs.overlayMeSeq, accountsSeq: authFetchedSeqs.overlayAccountsSeq }
          : null;
        st.lastCommitted = { opSeq: finalMutSeq, committed: authoritative };
        _syncHouseholdAccountEligibility(opLedger, authoritative, authOverlaySeqs);
        if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
          appliedInPlace = _applyCommittedHouseholdConnect(
            _el("workspace-modal-body"),
            opLedger,
            authoritative,
            authOverlaySeqs,
          );
          postApplyRenderGen = st.renderGen;
        }
        _pruneResolvedHhBatchErrors(st, settleOpenSeq, authoritative);
        if (successToast && !fetchErr && state.ledgerId === opLedger) {
          if (_matchesHouseholdToastSpec(authoritative, successToast)) {
            _clearHhBatchErrorForTarget(st, settleOpenSeq, _targetKeyForToastSpec(successToast));
            showToast(successToast.message, "ok");
          }
        }
      } else if (!fetchSupersededByRender && state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
        const liveBody = _el("workspace-modal-body");
        if (liveBody?.querySelector("#ws-household-connect-section")) {
          _applyHouseholdConnectErrorSection(
            liveBody,
            opLedger,
            fetchErr ? fetchErr.message || refreshFallbackMsg : refreshFallbackMsg,
          );
          appliedInPlace = true;
          postApplyRenderGen = st.renderGen;
        }
      }
    }
    if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
      if (isRenderedNonOwner) {
        _clearHhBatchErrors(st, settleOpenSeq);
        _clearWsError("sharing");
      } else {
        const immediateErr = _getHhBatchErrorMsg(
          st,
          settleOpenSeq,
          priorErrMsg ||
            (!authoritative && !fetchSupersededByRender && (fetchErr || retryExhausted)
              ? (fetchErr ? fetchErr.message || refreshFallbackMsg : refreshFallbackMsg)
              : null),
        );
        if (immediateErr) _setWsError(immediateErr, "sharing");
        else if (authoritative) _clearWsError("sharing");
      }
    }
  }

  let refreshErr = null;
  if (st.needsHeaderRefresh && state.ledgerId === opLedger && typeof hooks.refreshDataInPlace === "function") {
    try {
      await hooks.refreshDataInPlace();
      if (st.mutationSeq === finalMutSeq) {
        st.needsHeaderRefresh = false;
      }
    } catch (err) {
      refreshErr = err;
    }
  }
  if (st.mutationSeq !== finalMutSeq) return;

  const batchErrMsg = _getHhBatchErrorMsg(st, settleOpenSeq, priorErrMsg);
  if (st.pendingOps.size === 0) {
    st.reconciling = false;
    if (!fetchErr && !retryExhausted) {
      st.needsReconcile = false;
      st.needsAuthoritativeFetch = false;
    }
  }

  // If the modal was closed and reopened while refreshDataInPlace() or GET was in flight,
  // avoid overwriting the reopened modal with an older sharing snapshot, EXCEPT when our
  // refreshDataInPlace() just committed a role demotion and the reopened modal on the same
  // ledger is still visible without non-owner rendering.
  if (_wsModalOpenSeq !== settleOpenSeq) {
    const committedRoleNow = _committedRoleForLedger(opLedger);
    const demotedDuringSettle = Boolean(
      (state.meCommittedSeq || 0) > settleStartMeCommittedSeq &&
        committedRoleNow &&
        committedRoleNow !== "owner",
    );
    if (
      demotedDuringSettle &&
      state.ledgerId === opLedger &&
      _isWorkspaceModalVisible() &&
      !(
        _wsRenderedSession &&
        _wsRenderedSession.openSeq === _wsModalOpenSeq &&
        _wsRenderedSession.ledgerId === opLedger &&
        _wsRenderedSession.isOwnerRole === false
      )
    ) {
      _clearHhBatchErrors(st, _wsModalOpenSeq);
      _clearWsError("sharing");
      await _renderWorkspaceModalBody(
        null,
        null,
        null,
        null,
        null,
        false,
        false,
        null,
        settleStartMeCommittedSeq,
      );
    }
    return;
  }

  if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
    const liveBody = _el("workspace-modal-body");
    const nowNonOwner = Boolean(
      _wsRenderedSession &&
        _wsRenderedSession.openSeq === settleOpenSeq &&
        _wsRenderedSession.ledgerId === opLedger &&
        _wsRenderedSession.isOwnerRole === false,
    );
    if (nowNonOwner) {
      _clearHhBatchErrors(st, settleOpenSeq);
      _clearWsError("sharing");
      return;
    }
    const committedRoleNow = _committedRoleForLedger(opLedger);
    const demotedDuringSettle = Boolean(
      (state.meCommittedSeq || 0) > settleStartMeCommittedSeq &&
        committedRoleNow &&
        committedRoleNow !== "owner",
    );
    if (demotedDuringSettle) {
      _clearHhBatchErrors(st, settleOpenSeq);
      _clearWsError("sharing");
      await _renderWorkspaceModalBody(
        null,
        null,
        finalMutSeq,
        st.completionSeq,
        null,
        false,
        false,
        null,
        settleStartMeCommittedSeq,
      );
      return;
    }
    const renderedFresher = fetchSupersededByRender || st.renderGen !== postApplyRenderGen;
    const authStillDataFresh = Boolean(
      authoritative &&
        authFetchedSeqs &&
        (state.meCommittedSeq || 0) === authFetchedSeqs.meSeq &&
        (state.accountsCommittedSeq || 0) === authFetchedSeqs.accountsSeq &&
        (state.dataRefreshSeq || 0) === authFetchedSeqs.dataSeq,
    );
    if (liveBody?.querySelector("#ws-household-connect-section")) {
      if (authoritative) {
        if (!appliedInPlace && !renderedFresher && authStillDataFresh) {
          _applyCommittedHouseholdConnect(liveBody, opLedger, authoritative, {
            meSeq: authFetchedSeqs.overlayMeSeq,
            accountsSeq: authFetchedSeqs.overlayAccountsSeq,
          });
        }
      } else if (!appliedInPlace && !renderedFresher) {
        _applyHouseholdConnectErrorSection(
          liveBody,
          opLedger,
          fetchErr ? fetchErr.message || refreshFallbackMsg : refreshFallbackMsg,
        );
      }
    } else {
      const overrideForRender = !renderedFresher && authStillDataFresh ? authoritative : null;
      const overrideSeqsForRender = overrideForRender
        ? { meSeq: authFetchedSeqs.overlayMeSeq, accountsSeq: authFetchedSeqs.overlayAccountsSeq }
        : null;
      await _renderWorkspaceModalBody(
        null,
        overrideForRender,
        finalMutSeq,
        st.completionSeq,
        null,
        false,
        true,
        overrideSeqsForRender,
      );
      if (
        st.mutationSeq !== finalMutSeq ||
        _wsModalOpenSeq !== settleOpenSeq ||
        state.ledgerId !== opLedger ||
        !_isWorkspaceModalVisible()
      ) {
        return;
      }
    }
    const errToShow =
      batchErrMsg ||
      (fetchErr ? fetchErr.message || refreshFallbackMsg : null) ||
      (retryExhausted ? refreshFallbackMsg : null) ||
      (refreshErr ? refreshErr.message || refreshFallbackMsg : null);
    if (errToShow) {
      _setWsError(errToShow, "sharing");
    } else {
      _clearWsError("sharing");
    }
  }
}

async function _reconcileHouseholdInFlight(opLedger, errMsg = null, successToast = null) {
  const st = _getHhState(opLedger);
  const reconcileOpenSeq = _wsModalOpenSeq;
  const reconcileCompSeq = st.completionSeq;
  const reconcileRenderGen = st.renderGen;
  const reconcileMeCommittedSeq = state.meCommittedSeq || 0;
  const reconcileAccountsCommittedSeq = state.accountsCommittedSeq || 0;
  const reconcileDataRefreshSeq = state.dataRefreshSeq || 0;
  const reconcileOverlaySeqs = { meSeq: state.meSeq || 0, accountsSeq: state.accountsSeq || 0 };
  try {
    const fetched = await api(`/api/ledgers/${encodeURIComponent(opLedger)}/household-connect`);
    if (!_isValidHouseholdConnectPayload(fetched)) {
      throw new Error("Invalid sharing response from server");
    }
    if (
      _wsModalOpenSeq !== reconcileOpenSeq ||
      state.ledgerId !== opLedger ||
      !_isWorkspaceModalVisible() ||
      st.completionSeq !== reconcileCompSeq ||
      st.renderGen !== reconcileRenderGen ||
      st.pendingOps.size === 0
    ) {
      return true;
    }
    const committedFresh =
      (state.meCommittedSeq || 0) === reconcileMeCommittedSeq &&
      (state.accountsCommittedSeq || 0) === reconcileAccountsCommittedSeq &&
      (state.dataRefreshSeq || 0) === reconcileDataRefreshSeq;
    if (!committedFresh) {
      // A newer data/account refresh committed while this in-flight GET was pending;
      // never apply stale account eligibility or overlay — let the caller surface uncertainty
      // and leave final settlement to fetch fresh authoritative state.
      const showErr = _getHhBatchErrorMsg(st, reconcileOpenSeq, errMsg);
      if (showErr) _setWsError(showErr, "sharing");
      return false;
    }
    const isRenderedNonOwner = Boolean(
      _wsRenderedSession &&
        _wsRenderedSession.openSeq === reconcileOpenSeq &&
        _wsRenderedSession.ledgerId === opLedger &&
        _wsRenderedSession.isOwnerRole === false,
    );
    const liveBody = _el("workspace-modal-body");
    if (!isRenderedNonOwner) {
      _syncHouseholdAccountEligibility(opLedger, fetched, reconcileOverlaySeqs);
      if (liveBody?.querySelector("#ws-household-connect-section")) {
        _applyCommittedHouseholdConnect(liveBody, opLedger, fetched, reconcileOverlaySeqs);
      } else if (liveBody) {
        await _renderWorkspaceModalBody(
          null,
          fetched,
          null,
          reconcileCompSeq,
          null,
          false,
          true,
          reconcileOverlaySeqs,
        );
        if (
          _wsModalOpenSeq !== reconcileOpenSeq ||
          state.ledgerId !== opLedger ||
          !_isWorkspaceModalVisible() ||
          st.completionSeq !== reconcileCompSeq ||
          st.pendingOps.size === 0
        ) {
          return true;
        }
      }
      _pruneResolvedHhBatchErrors(st, reconcileOpenSeq, fetched);
      if (successToast && _matchesHouseholdToastSpec(fetched, successToast)) {
        _clearHhBatchErrorForTarget(st, reconcileOpenSeq, _targetKeyForToastSpec(successToast));
        showToast(successToast.message, "ok");
      }
    }
    if (isRenderedNonOwner) {
      _clearHhBatchErrors(st, reconcileOpenSeq);
      _clearWsError("sharing");
      return true;
    }
    const showErr = _getHhBatchErrorMsg(st, reconcileOpenSeq, errMsg);
    if (showErr) _setWsError(showErr, "sharing");
    else _clearWsError("sharing");
    return true;
  } catch {
    if (
      st.completionSeq !== reconcileCompSeq ||
      st.renderGen !== reconcileRenderGen ||
      st.pendingOps.size === 0 ||
      _wsModalOpenSeq !== reconcileOpenSeq ||
      state.ledgerId !== opLedger ||
      !_isWorkspaceModalVisible()
    ) {
      return true;
    }
    if (_isConfirmedDemotedSession(reconcileOpenSeq, opLedger)) {
      _clearHhBatchErrors(st, reconcileOpenSeq);
      _clearWsError("sharing");
      return true;
    }
    const showErr = _getHhBatchErrorMsg(st, reconcileOpenSeq, errMsg);
    if (showErr) {
      _setWsError(showErr, "sharing");
    }
    return false;
  }
}

function _shouldShowInFlightUncertainty(st, reconcileOpenSeq, reconcileRenderGen, opCompSeq, modalReopened, isFailedPost, intendedSpec) {
  if (
    _wsModalOpenSeq !== reconcileOpenSeq ||
    st.renderGen !== reconcileRenderGen ||
    st.completionSeq !== opCompSeq ||
    st.pendingOps.size === 0
  ) {
    return false;
  }
  if (
    _wsRenderedSession &&
    _wsRenderedSession.openSeq === reconcileOpenSeq &&
    _wsRenderedSession.isOwnerRole === false
  ) {
    return false;
  }
  if (
    modalReopened &&
    isFailedPost &&
    st.lastRendered &&
    st.lastRendered.openSeq === reconcileOpenSeq &&
    st.lastRendered.renderGen === reconcileRenderGen &&
    _matchesHouseholdToastSpec(st.lastRendered.payload, intendedSpec)
  ) {
    return false;
  }
  return true;
}

function _bindHouseholdConnectHandlers(body, targetLedgerId) {
  body.querySelector("#ws-household-toggle-btn")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const enable = btn.dataset.enabled === "1";
    const opLedger = targetLedgerId;
    const st = _getHhState(opLedger);
    const startOpenSeq = _wsModalOpenSeq;
    const startRenderGen = st.renderGen;
    if (st.pendingOps.size === 0 && !st.reconciling) {
      _clearHhBatchErrors(st, startOpenSeq);
      _clearWsError("sharing");
    }
    const toastSpec = {
      kind: "workspace",
      expected: enable,
      message: enable ? "Connected to Household Accounts" : "Disconnected from Household Accounts",
    };
    const opSeq = ++st.mutationSeq;
    if (st.pendingOps.size > 0 || st.reconciling) st.needsAuthoritativeFetch = true;
    st.pendingOps.add(opSeq);
    st.pendingToggleOps += 1;
    btn.disabled = true;
    let committed = null;
    try {
      committed = await api(`/api/ledgers/${encodeURIComponent(opLedger)}/household-connect`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: enable }),
      });
      if (!_isValidHouseholdConnectPayload(committed)) {
        throw new Error("Invalid sharing response from server");
      }
    } catch (err) {
      const modalReopened = _wsModalOpenSeq !== startOpenSeq;
      st.pendingOps.delete(opSeq);
      st.pendingToggleOps = Math.max(0, st.pendingToggleOps - 1);
      st.completionSeq += 1;
      const failCompSeq = st.completionSeq;
      const failOpenSeq = _wsModalOpenSeq;
      const failRenderGen = st.renderGen;
      st.needsReconcile = true;
      st.needsAuthoritativeFetch = true;
      st.needsHeaderRefresh = true;
      const errMsg = err.message || "Could not update Household Accounts connection";
      if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
        _recordHhBatchError(st, failOpenSeq, "workspace", errMsg);
      }
      if (st.pendingOps.size === 0) {
        await _settleHouseholdMutations(
          opLedger,
          null,
          errMsg,
          "Connection state could not be confirmed — reload to verify",
          startOpenSeq,
          startRenderGen,
        );
        return;
      }
      if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
        const reconciled = await _reconcileHouseholdInFlight(opLedger, errMsg);
        if (
          !reconciled &&
          state.ledgerId === opLedger &&
          _isWorkspaceModalVisible() &&
          _shouldShowInFlightUncertainty(st, failOpenSeq, failRenderGen, failCompSeq, modalReopened, true, toastSpec)
        ) {
          const liveBody = _el("workspace-modal-body") || body;
          _applyHouseholdConnectErrorSection(
            liveBody,
            opLedger,
            "Connection state could not be confirmed — waiting for pending changes or reload to verify.",
          );
          _setWsError(_getHhBatchErrorMsg(st, failOpenSeq, errMsg) || errMsg, "sharing");
        }
      }
      return;
    }
    const modalReopened = _wsModalOpenSeq !== startOpenSeq;
    const superseded = modalReopened || st.renderGen !== startRenderGen;
    if (modalReopened) st.needsAuthoritativeFetch = true;
    st.pendingOps.delete(opSeq);
    st.pendingToggleOps = Math.max(0, st.pendingToggleOps - 1);
    st.completionSeq += 1;
    const okCompSeq = st.completionSeq;
    const okOpenSeq = _wsModalOpenSeq;
    const okRenderGen = st.renderGen;
    st.needsReconcile = true;
    st.needsHeaderRefresh = true;
    if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
      _markHhTargetResolved(st, okOpenSeq, toastSpec);
    }
    if (!superseded) {
      st.lastCommitted = { opSeq, committed };
    }
    if (st.pendingOps.size > 0) {
      st.lastRendered = null;
      if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
        const reconciled = await _reconcileHouseholdInFlight(opLedger, null, toastSpec);
        if (
          !reconciled &&
          state.ledgerId === opLedger &&
          _isWorkspaceModalVisible() &&
          _shouldShowInFlightUncertainty(st, okOpenSeq, okRenderGen, okCompSeq, modalReopened, false, toastSpec)
        ) {
          const liveBody = _el("workspace-modal-body") || body;
          _applyHouseholdConnectErrorSection(
            liveBody,
            opLedger,
            "Connection state could not be confirmed — waiting for pending changes or reload to verify.",
          );
          const showErr = _getHhBatchErrorMsg(st, okOpenSeq);
          if (showErr) _setWsError(showErr, "sharing");
        }
      }
      return;
    }
    await _settleHouseholdMutations(
      opLedger,
      modalReopened ? null : committed,
      null,
      "Connection updated, but the view could not refresh — reload to confirm",
      startOpenSeq,
      startRenderGen,
      toastSpec,
    );
  });

  body.querySelectorAll(".ws-hh-acct-toggle").forEach((chk) => {
    chk.addEventListener("change", async () => {
      const accountId = chk.dataset.account;
      if (!accountId) return;
      const wantEnabled = Boolean(chk.checked);
      const opLedger = targetLedgerId;
      const st = _getHhState(opLedger);
      const startOpenSeq = _wsModalOpenSeq;
      const startRenderGen = st.renderGen;
      if (st.pendingOps.size === 0 && !st.reconciling) {
        _clearHhBatchErrors(st, startOpenSeq);
        _clearWsError("sharing");
      }
      const toastSpec = {
        kind: "account",
        accountId,
        expected: wantEnabled,
        message: wantEnabled ? "Account included in Household Accounts" : "Account excluded from Household Accounts",
      };
      const opSeq = ++st.mutationSeq;
      const acctOpSeq = (st.accountMutationSeq.get(accountId) || 0) + 1;
      st.accountMutationSeq.set(accountId, acctOpSeq);
      if (st.pendingOps.size > 0 || st.reconciling) st.needsAuthoritativeFetch = true;
      st.pendingOps.add(opSeq);
      st.pendingAccounts.set(accountId, (st.pendingAccounts.get(accountId) || 0) + 1);
      chk.disabled = true;
      const _decAcctPending = () => {
        const next = (st.pendingAccounts.get(accountId) || 1) - 1;
        if (next <= 0) st.pendingAccounts.delete(accountId);
        else st.pendingAccounts.set(accountId, next);
      };
      let committed = null;
      try {
        committed = await api(`/api/ledgers/${encodeURIComponent(opLedger)}/household-connect`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ account_id: accountId, enabled: wantEnabled }),
        });
        if (!_isValidHouseholdConnectPayload(committed)) {
          throw new Error("Invalid sharing response from server");
        }
      } catch (err) {
        const modalReopened = _wsModalOpenSeq !== startOpenSeq;
        st.pendingOps.delete(opSeq);
        _decAcctPending();
        st.completionSeq += 1;
        const failCompSeq = st.completionSeq;
        const failOpenSeq = _wsModalOpenSeq;
        const failRenderGen = st.renderGen;
        st.needsReconcile = true;
        st.needsAuthoritativeFetch = true;
        st.needsHeaderRefresh = true;
        const errMsg = err.message || "Could not update account sharing";
        if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
          _recordHhBatchError(st, failOpenSeq, `account:${accountId}`, errMsg);
        }
        if (st.pendingOps.size === 0) {
          await _settleHouseholdMutations(
            opLedger,
            null,
            errMsg,
            "Sharing state could not be confirmed — reload to verify",
            startOpenSeq,
            startRenderGen,
          );
          return;
        }
        if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
          const reconciled = await _reconcileHouseholdInFlight(opLedger, errMsg);
          if (
            !reconciled &&
            state.ledgerId === opLedger &&
            _isWorkspaceModalVisible() &&
            _shouldShowInFlightUncertainty(st, failOpenSeq, failRenderGen, failCompSeq, modalReopened, true, toastSpec)
          ) {
            const liveBody = _el("workspace-modal-body") || body;
            _applyHouseholdConnectErrorSection(
              liveBody,
              opLedger,
              "Sharing state could not be confirmed — waiting for pending changes or reload to verify.",
            );
            _setWsError(_getHhBatchErrorMsg(st, failOpenSeq, errMsg) || errMsg, "sharing");
          }
        }
        return;
      }
      const modalReopened = _wsModalOpenSeq !== startOpenSeq;
      const superseded = modalReopened || st.renderGen !== startRenderGen;
      if (modalReopened) st.needsAuthoritativeFetch = true;
      st.pendingOps.delete(opSeq);
      _decAcctPending();
      st.completionSeq += 1;
      const okCompSeq = st.completionSeq;
      const okOpenSeq = _wsModalOpenSeq;
      const okRenderGen = st.renderGen;
      st.needsReconcile = true;
      st.needsHeaderRefresh = true;
      if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
        _markHhTargetResolved(st, okOpenSeq, toastSpec);
      }
      if (!superseded) {
        st.lastCommitted = { opSeq, committed };
      }
      if (st.pendingOps.size > 0) {
        st.lastRendered = null;
        if (state.ledgerId === opLedger && _isWorkspaceModalVisible()) {
          const reconciled = await _reconcileHouseholdInFlight(opLedger, null, toastSpec);
          if (
            !reconciled &&
            state.ledgerId === opLedger &&
            _isWorkspaceModalVisible() &&
            _shouldShowInFlightUncertainty(st, okOpenSeq, okRenderGen, okCompSeq, modalReopened, false, toastSpec)
          ) {
            const liveBody = _el("workspace-modal-body") || body;
            _applyHouseholdConnectErrorSection(
              liveBody,
              opLedger,
              "Sharing state could not be confirmed — waiting for pending changes or reload to verify.",
            );
            const showErr = _getHhBatchErrorMsg(st, okOpenSeq);
            if (showErr) _setWsError(showErr, "sharing");
          }
        }
        return;
      }
      await _settleHouseholdMutations(
        opLedger,
        modalReopened ? null : committed,
        null,
        "Sharing updated, but the view could not refresh — reload to confirm",
        startOpenSeq,
        startRenderGen,
        toastSpec,
      );
    });
  });
}

async function _renderWorkspaceModalBody(freshInvite = null, hhConnectOverride = null, expectedMutSeq = null, expectedCompSeq = null, expectedInviteSeq = null, backgroundRefresh = false, preserveModalError = false, hhConnectOverrideSeqs = null, baselineMeCommittedSeq = null) {
  const body = _el("workspace-modal-body");
  if (!body) return;
  const seq = ++_wsModalRenderSeq;
  _wsModalRenderSeqInFlight = seq;
  const openSeq = _wsModalOpenSeq;
  const startBootSeq = state.bootSeq;
  const targetLedgerId = state.ledgerId;
  const allowFreshInviteNow = () =>
    Boolean(freshInvite?.invite_url) &&
    (expectedInviteSeq === null || expectedInviteSeq === _wsInviteSeq);
  if (allowFreshInviteNow()) {
    _wsFreshInvite = { openSeq, ledgerId: targetLedgerId, invite: freshInvite };
  }
  const hhSt = _getHhState(targetLedgerId);
  const _isStale = () =>
    seq !== _wsModalRenderSeq ||
    openSeq !== _wsModalOpenSeq ||
    !_isWorkspaceModalVisible() ||
    state.ledgerId !== targetLedgerId ||
    (expectedMutSeq !== null && hhSt.mutationSeq !== expectedMutSeq) ||
    (expectedCompSeq !== null && hhSt.completionSeq !== expectedCompSeq);
  const overrideEntrySeqs = {
    mutSeq: hhSt.mutationSeq,
    compSeq: hhSt.completionSeq,
    renderGen: hhSt.renderGen,
    meSeq: state.meCommittedSeq || 0,
    accountsSeq: state.accountsCommittedSeq || 0,
    dataSeq: state.dataRefreshSeq || 0,
    overlayMeSeq: Number.isFinite(hhConnectOverrideSeqs?.meSeq)
      ? Number(hhConnectOverrideSeqs.meSeq)
      : (state.meSeq || 0),
    overlayAccountsSeq: Number.isFinite(hhConnectOverrideSeqs?.accountsSeq)
      ? Number(hhConnectOverrideSeqs.accountsSeq)
      : (state.accountsSeq || 0),
  };
  const _overrideEntryStillFresh = () =>
    hhSt.mutationSeq === overrideEntrySeqs.mutSeq &&
    hhSt.completionSeq === overrideEntrySeqs.compSeq &&
    hhSt.renderGen === overrideEntrySeqs.renderGen &&
    (state.meCommittedSeq || 0) === overrideEntrySeqs.meSeq &&
    (state.accountsCommittedSeq || 0) === overrideEntrySeqs.accountsSeq &&
    (state.dataRefreshSeq || 0) === overrideEntrySeqs.dataSeq;
  const membersMeCommittedSeq =
    baselineMeCommittedSeq !== null && baselineMeCommittedSeq !== undefined
      ? Number(baselineMeCommittedSeq)
      : (state.meCommittedSeq || 0);
  try {
    let data = await api(`/api/ledgers/${encodeURIComponent(targetLedgerId)}/members`);
    if (_isStale()) return;
    let isActiveWs =
      data.status != null
        ? String(data.status).trim().toLowerCase() === "active"
        : (state.me ? isLedgerActive() : true);
    let isOwnerRole = data.role === "owner";
    let isOwner = isOwnerRole && isActiveWs;
    let isAclManaged = Boolean(data.acl_managed);
    let hhConnect = null;
    let hhConnectLoadErr = null;
    let hhFetchErrStatus = 0;
    const _applyCommittedDemotion = () => {
      if ((state.meCommittedSeq || 0) === membersMeCommittedSeq) return false;
      const committedRole = _committedRoleForLedger(targetLedgerId);
      if (committedRole && committedRole !== "owner") {
        isOwnerRole = false;
        isOwner = false;
        data = { ...data, role: committedRole };
        hhConnect = null;
        hhConnectLoadErr = null;
        return true;
      }
      return false;
    };
    _applyCommittedDemotion();
    let hhSnapshotSeqs = null;
    const _captureHhSnapshotSeqs = () => ({
      mutSeq: hhSt.mutationSeq,
      compSeq: hhSt.completionSeq,
      renderGen: hhSt.renderGen,
      meSeq: state.meCommittedSeq || 0,
      accountsSeq: state.accountsCommittedSeq || 0,
      dataSeq: state.dataRefreshSeq || 0,
    });
    const _hhSnapshotStillFresh = () =>
      Boolean(
        hhSnapshotSeqs &&
          hhSt.mutationSeq === hhSnapshotSeqs.mutSeq &&
          hhSt.completionSeq === hhSnapshotSeqs.compSeq &&
          hhSt.renderGen === hhSnapshotSeqs.renderGen &&
          (state.meCommittedSeq || 0) === hhSnapshotSeqs.meSeq &&
          (state.accountsCommittedSeq || 0) === hhSnapshotSeqs.accountsSeq &&
          (state.dataRefreshSeq || 0) === hhSnapshotSeqs.dataSeq
      );
    const _fetchFreshHouseholdConnect = async () => {
      let hhFresh = false;
      hhSnapshotSeqs = null;
      for (let attempt = 0; attempt < 4; attempt += 1) {
        const hhFetchMutSeq = hhSt.mutationSeq;
        const hhFetchCompSeq = hhSt.completionSeq;
        const hhFetchRenderGen = hhSt.renderGen;
        const hhFetchMeCommittedSeq = state.meCommittedSeq || 0;
        const hhFetchAccountsCommittedSeq = state.accountsCommittedSeq || 0;
        const hhFetchDataRefreshSeq = state.dataRefreshSeq || 0;
        const hhFetchStartMeSeq = state.meSeq || 0;
        const hhFetchStartAccountsSeq = state.accountsSeq || 0;
        hhConnect = null;
        hhConnectLoadErr = null;
        hhFetchErrStatus = 0;
        try {
          const fetchedHh = await api(`/api/ledgers/${encodeURIComponent(targetLedgerId)}/household-connect`);
          if (_isValidHouseholdConnectPayload(fetchedHh)) {
            hhConnect = fetchedHh;
          } else {
            hhConnectLoadErr = "Could not load Household Accounts sharing state — reload to retry.";
          }
        } catch (err) {
          hhFetchErrStatus = Number(err?.status || 0);
          hhConnectLoadErr = err?.message || "Could not load Household Accounts sharing state — reload to retry.";
        }
        if (_isStale()) return false;
        if (_applyCommittedDemotion()) {
          hhFresh = true;
          break;
        }
        if (
          hhSt.mutationSeq === hhFetchMutSeq &&
          hhSt.completionSeq === hhFetchCompSeq &&
          hhSt.renderGen === hhFetchRenderGen &&
          (state.meCommittedSeq || 0) === hhFetchMeCommittedSeq &&
          (state.accountsCommittedSeq || 0) === hhFetchAccountsCommittedSeq &&
          (state.dataRefreshSeq || 0) === hhFetchDataRefreshSeq
        ) {
          hhFresh = true;
          if (hhConnect) {
            hhSnapshotSeqs = {
              mutSeq: hhFetchMutSeq,
              compSeq: hhFetchCompSeq,
              renderGen: hhFetchRenderGen,
              meSeq: hhFetchMeCommittedSeq,
              accountsSeq: hhFetchAccountsCommittedSeq,
              dataSeq: hhFetchDataRefreshSeq,
              overlayMeSeq: hhFetchStartMeSeq,
              overlayAccountsSeq: hhFetchStartAccountsSeq,
            };
          }
          break;
        }
      }
      if (isOwnerRole && !hhFresh) {
        hhConnect = null;
        hhConnectLoadErr = null;
        hhSnapshotSeqs = null;
        if (
          hhSt.pendingOps.size === 0 &&
          !hhSt.reconciling &&
          hhSt.lastRendered &&
          hhSt.lastRendered.openSeq === openSeq &&
          hhSt.lastRendered.renderGen === hhSt.renderGen &&
          hhSt.lastRendered.meCommittedSeq === (state.meCommittedSeq || 0) &&
          hhSt.lastRendered.accountsCommittedSeq === (state.accountsCommittedSeq || 0) &&
          hhSt.lastRendered.dataRefreshSeq === (state.dataRefreshSeq || 0) &&
          _isValidHouseholdConnectPayload(hhSt.lastRendered.payload)
        ) {
          hhConnect = hhSt.lastRendered.payload;
          hhSnapshotSeqs = {
            ..._captureHhSnapshotSeqs(),
            overlayMeSeq: Number.isFinite(hhSt.lastRendered.overlayMeSeq)
              ? Number(hhSt.lastRendered.overlayMeSeq)
              : (state.meSeq || 0),
            overlayAccountsSeq: Number.isFinite(hhSt.lastRendered.overlayAccountsSeq)
              ? Number(hhSt.lastRendered.overlayAccountsSeq)
              : (state.accountsSeq || 0),
          };
        } else {
          hhConnectLoadErr = "Sharing state changed while loading — reload to confirm.";
        }
      }
      return true;
    };
    if (
      isOwnerRole &&
      isAclManaged &&
      hhConnectOverride !== null &&
      hhConnectOverride !== undefined &&
      _overrideEntryStillFresh()
    ) {
      if (_isValidHouseholdConnectPayload(hhConnectOverride)) {
        hhConnect = hhConnectOverride;
        hhSnapshotSeqs = { ...overrideEntrySeqs };
      } else {
        hhConnectLoadErr = "Could not load Household Accounts sharing state — reload to retry.";
      }
    } else if (isOwnerRole && isAclManaged) {
      if (!(await _fetchFreshHouseholdConnect())) return;
      if (
        isOwnerRole &&
        ((state.meCommittedSeq || 0) !== membersMeCommittedSeq ||
          hhFetchErrStatus === 401 ||
          hhFetchErrStatus === 403 ||
          hhFetchErrStatus === 404)
      ) {
        try {
          const refreshedMembers = await api(`/api/ledgers/${encodeURIComponent(targetLedgerId)}/members`);
          if (_isStale()) return;
          data = refreshedMembers;
          isActiveWs =
            data.status != null
              ? String(data.status).trim().toLowerCase() === "active"
              : (state.me ? isLedgerActive() : true);
          isOwnerRole = data.role === "owner";
          isOwner = isOwnerRole && isActiveWs;
          isAclManaged = Boolean(data.acl_managed);
          _applyCommittedDemotion();
          if (!isOwnerRole) {
            hhConnect = null;
            hhConnectLoadErr = null;
            hhSnapshotSeqs = null;
          }
        } catch (err) {
          if (_isMembershipDenialError(err)) {
            throw err;
          }
          if (_isStale()) return;
          if (
            hhFetchErrStatus === 401 ||
            hhFetchErrStatus === 403 ||
            hhFetchErrStatus === 404 ||
            _applyCommittedDemotion()
          ) {
            isOwnerRole = false;
            isOwner = false;
            hhConnect = null;
            hhConnectLoadErr = null;
            hhSnapshotSeqs = null;
            if (data && data.role === "owner") {
              data = { ...data, role: "unverified" };
            }
          }
        }
        // Revalidate sharing freshness if /me, accounts, or sharing mutations advanced while
        // awaiting /members so we never render or propagate a stale connected snapshot.
        if (isOwnerRole && isAclManaged && hhConnect && !_hhSnapshotStillFresh()) {
          if (!(await _fetchFreshHouseholdConnect())) return;
          if (
            _applyCommittedDemotion() ||
            hhFetchErrStatus === 401 ||
            hhFetchErrStatus === 403 ||
            hhFetchErrStatus === 404
          ) {
            isOwnerRole = false;
            isOwner = false;
            hhConnect = null;
            hhConnectLoadErr = null;
            hhSnapshotSeqs = null;
            if (data && data.role === "owner") {
              data = { ...data, role: "unverified" };
            }
          }
        }
      }
    }
    if (_isStale()) return;
    const members = data.members || [];
    const invites = data.invites || [];
    const pendingInvites = invites.filter((i) => i.status === "pending");

    const useFreshInvite = isOwner && isAclManaged && allowFreshInviteNow();
    if (!isOwner || !isAclManaged) {
      if (_wsFreshInvite && _wsFreshInvite.ledgerId === targetLedgerId) {
        _wsFreshInvite = null;
      }
      if (_wsInviteError && _wsInviteError.ledgerId === targetLedgerId) {
        _wsInviteError = null;
      }
      if (_wsInviteRoleSelection && _wsInviteRoleSelection.ledgerId === targetLedgerId) {
        _wsInviteRoleSelection = null;
      }
      if (_wsInviteRefreshQueued && _wsInviteRefreshQueued.ledgerId === targetLedgerId) {
        _wsInviteRefreshQueued = null;
      }
    } else if (useFreshInvite) {
      _wsFreshInvite = { openSeq, ledgerId: targetLedgerId, invite: freshInvite };
    }
    let activeFreshInvite =
      !isOwner || !isAclManaged
        ? null
        : useFreshInvite
          ? freshInvite
          : _wsFreshInvite &&
              _wsFreshInvite.openSeq === openSeq &&
              _wsFreshInvite.ledgerId === targetLedgerId
            ? _wsFreshInvite.invite
            : null;
    if (activeFreshInvite?.invite_id && invites.length) {
      const matchedInv = invites.find((i) => i.invite_id === activeFreshInvite.invite_id);
      if (matchedInv && matchedInv.status !== "pending") {
        activeFreshInvite = null;
        if (_wsFreshInvite?.invite?.invite_id === matchedInv.invite_id) {
          _wsFreshInvite = null;
        }
      }
    }

    const membersHtml = members.length
      ? members
          .map((m) => {
            const selfPersonId = state.me?.person_id || state.personId || "";
            const isSelf = m.person_id === selfPersonId;
            const displayRole = isSelf && data.role ? data.role : m.role;
            const roleCtrl = isOwner && isAclManaged && !isSelf
              ? `<select class="ws-role-select" data-person="${esc(m.person_id)}" aria-label="Role for ${esc(m.display_name)}">
                  <option value="owner"${m.role === "owner" ? " selected" : ""}>Owner</option>
                  <option value="editor"${m.role === "editor" ? " selected" : ""}>Editor</option>
                  <option value="viewer"${m.role === "viewer" ? " selected" : ""}>Viewer</option>
                </select>`
              : `<span class="badge">${esc(displayRole)}</span>`;
            const activeSynci = Number(m.active_synci_connections || 0);
            const removePending = _wsTargetActionInFlight.has(`${targetLedgerId}:remove:${m.person_id}`);
            const actionBtn = !isAclManaged || !isActiveWs
              ? ""
              : isSelf
                ? (members.length > 1 ? `<button type="button" class="btn btn-xs btn-ghost ws-remove-member" data-person="${esc(m.person_id)}" data-active-synci="${esc(activeSynci)}"${removePending ? " disabled" : ""}>Leave</button>` : "")
                : (isOwner ? `<button type="button" class="btn btn-xs btn-ghost ws-remove-member" data-person="${esc(m.person_id)}" data-active-synci="${esc(activeSynci)}"${removePending ? " disabled" : ""}>Remove</button>` : "");
            const showRawId = !m.display_name || (!isOpaqueUuidId(m.person_id) && m.person_id !== m.display_name);
            return `<div class="ws-row">
              <div><b title="${esc(m.person_id)}">${esc(m.display_name || m.person_id)}</b>${isSelf ? ` <span class="acct-meta">(you)</span>` : ""}${showRawId ? `<div class="acct-meta">${esc(m.person_id)}</div>` : ""}</div>
              <div class="ws-row-actions">${roleCtrl}${actionBtn}</div>
            </div>`;
          })
          .join("")
      : `<div class="acct-meta">Access to this household workspace is managed by your identity group. Create a personal workspace below to share via invite links.</div>`;

    const freshInviteHtml = _buildFreshInviteBannerHtml(activeFreshInvite);

    const sameRenderedSession = Boolean(
      _wsRenderedSession &&
        _wsRenderedSession.openSeq === openSeq &&
        _wsRenderedSession.ledgerId === targetLedgerId,
    );
    const prevRoleVal = sameRenderedSession
      ? String((body.querySelector("#ws-invite-role") || _el("ws-invite-role"))?.value || "")
      : "";
    const savedRoleVal =
      isOwner &&
      isAclManaged &&
      _wsInviteRoleSelection &&
      _wsInviteRoleSelection.openSeq === openSeq &&
      _wsInviteRoleSelection.ledgerId === targetLedgerId
        ? String(_wsInviteRoleSelection.role || "")
        : "";
    const selectedInviteRole = ["editor", "viewer", "owner"].includes(prevRoleVal)
      ? prevRoleVal
      : ["editor", "viewer", "owner"].includes(savedRoleVal)
        ? savedRoleVal
        : "editor";

    const inviteSectionHtml = isOwner && isAclManaged
      ? `<div class="ws-section">
          <h4>Share this workspace</h4>
          <p class="acct-meta">Generate a single-use invite link and send it directly to the person you want to invite. They must sign in and explicitly accept before gaining access.</p>
          ${freshInviteHtml}
          <form id="ws-create-invite-form" class="ws-inline-form">
            <select id="ws-invite-role" aria-label="Invited role">
              <option value="editor"${selectedInviteRole === "editor" ? " selected" : ""}>Editor (view, upload &amp; fetch)</option>
              <option value="viewer"${selectedInviteRole === "viewer" ? " selected" : ""}>Viewer (read-only)</option>
              <option value="owner"${selectedInviteRole === "owner" ? " selected" : ""}>Owner (full access &amp; sharing)</option>
            </select>
            <button type="submit" class="btn btn-primary btn-xs">Create share link</button>
          </form>
          ${pendingInvites.length ? `<div class="ws-list">${pendingInvites
            .map(
              (inv) => {
                const revokePending = _wsTargetActionInFlight.has(`${targetLedgerId}:revoke:${inv.invite_id}`);
                return `<div class="ws-row">
                <div><span class="badge">${esc(inv.role)}</span> <span class="acct-meta">Pending invite · expires ${esc(String(inv.expires_at || "").slice(0, 16).replace("T", " "))} UTC</span></div>
                <button type="button" class="btn btn-xs btn-ghost ws-revoke-invite" data-invite="${esc(inv.invite_id)}"${revokePending ? " disabled" : ""}>Revoke</button>
              </div>`;
              }
            )
            .join("")}</div>` : ""}
        </div>`
      : "";

    const resolvedDefaultId = state.me?.default_ledger_id || (state.ledgers?.[0]?.ledger_id || "");
    const isDefault = typeof data.is_default === "boolean"
      ? data.is_default
      : Boolean(resolvedDefaultId && resolvedDefaultId === data.ledger_id);
    const multiLedgers = (state.ledgers || []).length > 1;
    const defaultCtrlHtml = isDefault
      ? `<span class="badge ok">Default</span>`
      : `<button type="button" class="btn btn-xs${multiLedgers ? "" : " hidden"}" id="ws-set-default-btn"${multiLedgers ? "" : " disabled"}>Set as default</button>`;
    const effectiveCanDelete =
      isOwner && isAclManaged && hhConnect && hhConnect.acl_managed !== false && typeof hhConnect.can_delete === "boolean"
        ? hhConnect.can_delete
        : data.can_delete !== false;
    const effectiveIsEmpty =
      isOwner && isAclManaged && hhConnect && hhConnect.acl_managed !== false && typeof hhConnect.is_empty === "boolean"
        ? hhConnect.is_empty
        : Boolean(data.is_empty);
    const canDeleteEligible = isOwner && isAclManaged && effectiveCanDelete;
    const deleteSectionHtml = _buildDeleteSectionHtml(targetLedgerId, canDeleteEligible, effectiveIsEmpty);
    const prevNewLedgerDraft = sameRenderedSession
      ? String((body.querySelector("#ws-new-ledger-name") || _el("ws-new-ledger-name"))?.value || "")
      : "";
    const prevRenameEl = sameRenderedSession
      ? (body.querySelector("#ws-rename-input") || _el("ws-rename-input"))
      : null;
    const prevRenderedDisplayName = sameRenderedSession ? String(_wsRenderedSession.displayName || "") : "";
    const curServerDisplayName = String(data.display_name || "");
    const curRenameVal = prevRenameEl ? String(prevRenameEl.value || "") : "";
    const prevRenameDraft =
      prevRenameEl &&
      curRenameVal !== prevRenderedDisplayName &&
      curRenameVal !== curServerDisplayName
        ? curRenameVal
        : null;
    const renameFormHtml = isOwner && isAclManaged
      ? `<form id="ws-rename-form" class="ws-inline-form">
          <input type="text" id="ws-rename-input" value="${esc(data.display_name || "")}" maxlength="80" required aria-label="Workspace display name" />
          <button type="submit" class="btn btn-xs">Rename</button>
        </form>`
      : "";
    const techIdHtml = isOpaqueUuidId(data.ledger_id)
      ? `<details class="ws-tech-id"><summary class="acct-meta">Technical ID</summary><code class="acct-meta">${esc(data.ledger_id)}</code></details>`
      : `<code>${esc(data.ledger_id)}</code>`;

    const householdConnectSectionHtml = isOwnerRole && isAclManaged && hhConnect && hhConnect.acl_managed !== false
      ? _buildHouseholdConnectSectionHtml(hhConnect)
      : isOwnerRole && isAclManaged && hhConnectLoadErr
        ? _buildHouseholdConnectErrorSectionHtml(hhConnectLoadErr)
        : "";

    body.innerHTML = `
      <div class="ws-section">
        <div class="ws-section-head">
          <div>
            <h4>Current workspace: ${esc(data.display_name || data.ledger_id)} ${defaultCtrlHtml}</h4>
            <div class="acct-meta">Your role: <b>${esc(data.role)}</b>${isOpaqueUuidId(data.ledger_id) ? "" : ` · ID: ${techIdHtml}`}</div>
            ${isOpaqueUuidId(data.ledger_id) ? techIdHtml : ""}
          </div>
        </div>
        ${renameFormHtml}
        <div class="ws-list">${membersHtml}</div>
      </div>
      ${householdConnectSectionHtml}
      ${inviteSectionHtml}
      ${_exportSectionHtml(targetLedgerId)}
      <div id="ws-delete-section-slot">${deleteSectionHtml}</div>
      <div class="ws-section">
        <h4>Create new personal workspace</h4>
        <p class="acct-meta">New workspaces start private to you only and are never shared with other users or downstream apps (like Household Accounts) unless you send a share link or connect them.</p>
        <form id="ws-create-ledger-form" class="ws-inline-form">
          <input type="text" id="ws-new-ledger-name" maxlength="80" required placeholder="e.g. Personal Banking, Property, Tax" aria-label="Workspace name" />
          <button type="submit" class="btn btn-xs">Create workspace</button>
        </form>
      </div>
      <div id="ws-modal-error" class="form-error hidden"></div>
    `;

    const activeInviteIds = new Set(pendingInvites.map((inv) => String(inv.invite_id || "")));
    const activeMemberIds = new Set((data.members || []).map((m) => String(m.person_id || "")));
    _wsRenderedSession = {
      openSeq,
      ledgerId: targetLedgerId,
      displayName: curServerDisplayName,
      isOwner,
      isOwnerRole,
      pendingInviteIds: activeInviteIds,
      memberIds: activeMemberIds,
      meCommittedSeq: state.meCommittedSeq || 0,
      lastMembersData: data,
    };
    const renderedNewNameInp = body.querySelector("#ws-new-ledger-name") || _el("ws-new-ledger-name");
    if (renderedNewNameInp && prevNewLedgerDraft) {
      renderedNewNameInp.value = prevNewLedgerDraft;
    }
    const renderedRenameInp = body.querySelector("#ws-rename-input") || _el("ws-rename-input");
    if (renderedRenameInp && prevRenameDraft !== null) {
      renderedRenameInp.value = prevRenameDraft;
    }
    if (isAclManaged) {
      const hhFreshAtRender = _hhSnapshotStillFresh();
      hhSt.renderGen += 1;
      if (isOwnerRole && hhConnect && hhConnect.acl_managed !== false && hhFreshAtRender) {
        const renderOverlaySeqs = {
          meSeq: Number.isFinite(hhSnapshotSeqs?.overlayMeSeq)
            ? Number(hhSnapshotSeqs.overlayMeSeq)
            : (state.meSeq || 0),
          accountsSeq: Number.isFinite(hhSnapshotSeqs?.overlayAccountsSeq)
            ? Number(hhSnapshotSeqs.overlayAccountsSeq)
            : (state.accountsSeq || 0),
        };
        hhSt.lastRendered = {
          openSeq,
          renderGen: hhSt.renderGen,
          meCommittedSeq: state.meCommittedSeq || 0,
          accountsCommittedSeq: state.accountsCommittedSeq || 0,
          dataRefreshSeq: state.dataRefreshSeq || 0,
          overlayMeSeq: renderOverlaySeqs.meSeq,
          overlayAccountsSeq: renderOverlaySeqs.accountsSeq,
          payload: hhConnect,
        };
        _pruneResolvedHhBatchErrors(hhSt, openSeq, hhConnect);
        if (_isValidHouseholdConnectPayload(hhConnect)) {
          _syncHouseholdAccountEligibility(targetLedgerId, hhConnect, renderOverlaySeqs);
        }
      } else {
        hhSt.lastRendered = null;
        if (!isOwnerRole || hhConnect?.acl_managed === false) {
          _clearHhBatchErrors(hhSt, openSeq);
        }
      }
    }
    const renderedRoleSel = body.querySelector("#ws-invite-role") || _el("ws-invite-role");
    if (renderedRoleSel && selectedInviteRole) {
      renderedRoleSel.value = selectedInviteRole;
      _wsInviteRoleSelection = { openSeq, ledgerId: targetLedgerId, role: selectedInviteRole };
      renderedRoleSel.addEventListener?.("change", () => {
        const val = String(renderedRoleSel.value || "");
        if (["editor", "viewer", "owner"].includes(val)) {
          _wsInviteRoleSelection = { openSeq, ledgerId: targetLedgerId, role: val };
        }
      });
    }
    _bindHouseholdConnectHandlers(body, targetLedgerId);
    _applyPendingHouseholdControlState(body, targetLedgerId);
    const pendingSharingErr = isAclManaged
      ? (isOwnerRole ? _getHhBatchErrorMsg(hhSt, openSeq, hhConnectLoadErr) : (hhConnectLoadErr || ""))
      : hhConnectLoadErr;
    const pendingInviteErr =
      isOwner &&
      isAclManaged &&
      _wsInviteError &&
      _wsInviteError.openSeq === openSeq &&
      _wsInviteError.ledgerId === targetLedgerId &&
      _wsInviteError.inviteSeq === _wsInviteSeq
        ? _wsInviteError.message
        : "";
    _setWsErrorSlot("sharing", pendingSharingErr);
    _setWsErrorSlot("invite", pendingInviteErr);
    _setWsErrorSlot("reload", "");
    if (!isOwner || !isAclManaged) {
      _clearOwnerModalErrors();
    } else {
      for (const k of [..._wsErrors.keys()]) {
        if (k.startsWith("modal:revoke:") && !activeInviteIds.has(k.slice("modal:revoke:".length))) {
          _wsErrors.delete(k);
        } else if (k.startsWith("modal:role:") && !activeMemberIds.has(k.slice("modal:role:".length))) {
          _wsErrors.delete(k);
        } else if (k.startsWith("modal:remove:") && !activeMemberIds.has(k.slice("modal:remove:".length))) {
          _wsErrors.delete(k);
        }
      }
    }
    if (isDefault) {
      _wsErrors.delete("modal:default");
    }
    if (!sameRenderedSession) {
      for (const k of [..._wsErrors.keys()]) {
        if (k === "modal" || k.startsWith("modal:")) _wsErrors.delete(k);
      }
    } else if (!(backgroundRefresh || preserveModalError)) {
      _wsErrors.delete("modal");
    }
    _renderWsError();

    _bindCopyInviteHandler(body);

    body.querySelector("#ws-rename-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const inp = _el("ws-rename-input");
      const newName = String(inp?.value || "").trim();
      if (!newName) return;
      const actOpenSeq = _wsModalOpenSeq;
      const actLedgerId = targetLedgerId;
      try {
        await api(`/api/ledgers/${encodeURIComponent(actLedgerId)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ display_name: newName }),
        });
        const sameLedgerVisible = state.ledgerId === actLedgerId && _isWorkspaceModalVisible();
        if (sameLedgerVisible) {
          _clearWsError("modal:rename");
        }
        showToast(`Workspace renamed to "${newName}"`, "ok");
        const entry = (state.ledgers || []).find((l) => l.ledger_id === actLedgerId);
        if (entry) entry.display_name = newName;
        noteLedgerListMutation();
        _syncLedgerSwitcherDom();
        if (state.ledgerId === actLedgerId && typeof hooks.refreshDataInPlace === "function") {
          try {
            await hooks.refreshDataInPlace();
          } catch (_refreshErr) {
            /* rename already committed; still reconcile modal heading */
          }
        }
        if (state.ledgerId === actLedgerId && _isWorkspaceModalVisible()) {
          const sameSession = _wsModalOpenSeq === actOpenSeq;
          await _renderWorkspaceModalBody(null, null, null, null, null, false, !sameSession);
        }
      } catch (err) {
        if (_isModalSessionActive(actOpenSeq, actLedgerId) && !_isConfirmedDemotedSession(actOpenSeq, actLedgerId)) {
          _setWsError(err.message || "Could not rename workspace", "modal:rename");
        }
      }
    });

    _bindNonOwnerModalHandlers(body, targetLedgerId, data);

    body.querySelector("#ws-create-invite-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const role = (body.querySelector("#ws-invite-role") || _el("ws-invite-role"))?.value || "editor";
      const inviteLedgerId = targetLedgerId;
      const inviteOpenSeq = _wsModalOpenSeq;
      const inviteStartMeCommittedSeq = state.meCommittedSeq || 0;
      const inviteBaselineMeSeq =
        _wsRenderedSession &&
        _wsRenderedSession.openSeq === inviteOpenSeq &&
        _wsRenderedSession.ledgerId === inviteLedgerId &&
        Number.isFinite(_wsRenderedSession.meCommittedSeq)
          ? Math.min(inviteStartMeCommittedSeq, Number(_wsRenderedSession.meCommittedSeq))
          : inviteStartMeCommittedSeq;
      if (["editor", "viewer", "owner"].includes(role)) {
        _wsInviteRoleSelection = { openSeq: inviteOpenSeq, ledgerId: inviteLedgerId, role };
      }
      const inviteSeq = ++_wsInviteSeq;
      _wsFreshInvite = null;
      _wsInviteError = null;
      _clearWsError("invite");
      body.querySelector(".ws-invite-banner")?.remove?.();
      const _isInviteDemoted = (checkOpenSeq) =>
        _isConfirmedDemotedSession(checkOpenSeq, inviteLedgerId, inviteBaselineMeSeq);
      try {
        const res = await api(`/api/ledgers/${encodeURIComponent(inviteLedgerId)}/invites`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ role, expires_hours: 72 }),
        });
        if (state.ledgerId !== inviteLedgerId || !_isWorkspaceModalVisible()) {
          return;
        }
        if (_wsModalOpenSeq !== inviteOpenSeq) {
          const currentOpenSeq = _wsModalOpenSeq;
          if (!_isInviteDemoted(currentOpenSeq)) {
            if (_wsModalRenderSeqInFlight !== _wsModalRenderSeq) {
              await _renderWorkspaceModalBody(null, null, null, null, null, false, true, null, inviteBaselineMeSeq);
            } else {
              _wsInviteRefreshQueued = { openSeq: currentOpenSeq, ledgerId: inviteLedgerId };
            }
          }
          return;
        }
        if (_isInviteDemoted(inviteOpenSeq)) {
          _wsFreshInvite = null;
          _wsInviteError = null;
          _clearWsError("invite");
          return;
        }
        if (inviteSeq !== _wsInviteSeq) {
          if (_wsModalRenderSeqInFlight !== _wsModalRenderSeq) {
            await _renderWorkspaceModalBody(null, null, null, null, null, true, true, null, inviteBaselineMeSeq);
          } else {
            _wsInviteRefreshQueued = { openSeq: inviteOpenSeq, ledgerId: inviteLedgerId };
          }
          return;
        }
        _wsInviteError = null;
        _clearWsError("invite");
        showToast("One-time share link created", "ok");
        await _renderWorkspaceModalBody(res.invite, null, null, null, inviteSeq, false, true, null, inviteBaselineMeSeq);
      } catch (err) {
        if (_isInviteDemoted(inviteOpenSeq)) {
          _wsFreshInvite = null;
          _wsInviteError = null;
          _clearWsError("invite");
          return;
        }
        if (
          inviteSeq === _wsInviteSeq &&
          state.ledgerId === inviteLedgerId &&
          _wsModalOpenSeq === inviteOpenSeq &&
          _isWorkspaceModalVisible()
        ) {
          const errMsg = err.message || "Could not create invite";
          _wsInviteError = {
            openSeq: inviteOpenSeq,
            ledgerId: inviteLedgerId,
            inviteSeq,
            message: errMsg,
          };
          _setWsError(errMsg, "invite");
        }
      }
    });

    body.querySelectorAll(".ws-revoke-invite").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const invId = btn.dataset.invite;
        if (!invId) return;
        const actOpenSeq = _wsModalOpenSeq;
        const actLedgerId = targetLedgerId;
        const opKey = `${actLedgerId}:revoke:${invId}`;
        if (btn.disabled || _wsTargetActionInFlight.has(opKey)) return;
        btn.disabled = true;
        _wsTargetActionInFlight.add(opKey);
        const errSlot = `modal:revoke:${invId}`;
        try {
          await api(`/api/ledgers/${encodeURIComponent(actLedgerId)}/invites/${encodeURIComponent(invId)}`, {
            method: "DELETE",
          });
          if (_wsFreshInvite?.invite?.invite_id === invId) {
            _wsFreshInvite = null;
          }
          const sameLedgerVisible = state.ledgerId === actLedgerId && _isWorkspaceModalVisible();
          if (sameLedgerVisible) {
            _clearWsError(errSlot);
          }
          showToast("Invite revoked", "ok");
          if (sameLedgerVisible) {
            const sameSession = _wsModalOpenSeq === actOpenSeq;
            await _renderWorkspaceModalBody(null, null, null, null, null, false, !sameSession);
          }
        } catch (err) {
          _wsTargetActionInFlight.delete(opKey);
          btn.disabled = false;
          if (state.ledgerId === actLedgerId && _isWorkspaceModalVisible()) {
            const liveBody = _el("workspace-modal-body");
            liveBody?.querySelectorAll?.(".ws-revoke-invite")?.forEach?.((b) => {
              if (b.dataset?.invite === invId) b.disabled = false;
            });
          }
          if (
            _isModalSessionActive(actOpenSeq, actLedgerId) &&
            !_isConfirmedDemotedSession(actOpenSeq, actLedgerId) &&
            _isPendingInviteInSession(actOpenSeq, actLedgerId, invId)
          ) {
            _setWsError(err.message || "Could not revoke invite", errSlot);
          }
        } finally {
          _wsTargetActionInFlight.delete(opKey);
        }
      });
    });

    body.querySelectorAll(".ws-role-select").forEach((sel) => {
      sel.addEventListener("change", async () => {
        const target = sel.dataset.person;
        if (!target) return;
        const actOpenSeq = _wsModalOpenSeq;
        const actLedgerId = targetLedgerId;
        const errSlot = `modal:role:${target}`;
        try {
          await api(`/api/ledgers/${encodeURIComponent(actLedgerId)}/members/${encodeURIComponent(target)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ role: sel.value }),
          });
          const sameLedgerVisible = state.ledgerId === actLedgerId && _isWorkspaceModalVisible();
          if (sameLedgerVisible) {
            _clearWsError(errSlot);
          }
          showToast("Member role updated", "ok");
          if (sameLedgerVisible) {
            const sameSession = _wsModalOpenSeq === actOpenSeq;
            await _renderWorkspaceModalBody(null, null, null, null, null, false, !sameSession);
          }
        } catch (err) {
          if (
            _isModalSessionActive(actOpenSeq, actLedgerId) &&
            !_isConfirmedDemotedSession(actOpenSeq, actLedgerId) &&
            _isMemberInSession(actOpenSeq, actLedgerId, target)
          ) {
            _setWsError(err.message || "Could not update role", errSlot);
            await _renderWorkspaceModalBody();
          }
        }
      });
    });

    _bindDeleteLedgerHandler(body, targetLedgerId, data.display_name || data.ledger_id);
  } catch (err) {
    const isMembershipDenied = _isMembershipDenialError(err);
    if (isMembershipDenied) {
      if (state.bootSeq === startBootSeq && state.ledgerId === targetLedgerId) {
        await _handleWorkspaceAccessDenied(targetLedgerId, err);
      }
      return;
    }
    if (_isStale()) {
      return;
    }
    if (backgroundRefresh) {
      return;
    }
    const committedRoleNow = _committedRoleForLedger(targetLedgerId);
    const meAdvanced = (state.meCommittedSeq || 0) > membersMeCommittedSeq;
    const demotedFromBaseline = Boolean(
      meAdvanced &&
        ((committedRoleNow && committedRoleNow !== "owner") ||
          (Array.isArray(state.me?.ledgers) && !committedRoleNow)),
    );
    if (
      !demotedFromBaseline &&
      !isMembershipDenied &&
      _isValidHouseholdConnectPayload(hhConnectOverride) &&
      _overrideEntryStillFresh() &&
      body.querySelector("#ws-household-connect-section")
    ) {
      _applyCommittedHouseholdConnect(body, targetLedgerId, hhConnectOverride, {
        meSeq: overrideEntrySeqs.overlayMeSeq,
        accountsSeq: overrideEntrySeqs.overlayAccountsSeq,
      });
      _setWsError(err.message || "Connection updated, but workspace details could not reload.", "sharing");
    } else {
      const hasAuthoritativeOwnerSession = Boolean(
        _wsRenderedSession &&
          _wsRenderedSession.openSeq === openSeq &&
          _wsRenderedSession.ledgerId === targetLedgerId &&
          _wsRenderedSession.isOwnerRole === true,
      );
      const isConfirmedNonOwner = Boolean(
        demotedFromBaseline ||
          isMembershipDenied ||
          (!hasAuthoritativeOwnerSession &&
            !allowFreshInviteNow() &&
            committedRoleNow &&
            committedRoleNow !== "owner") ||
          (_wsRenderedSession &&
            _wsRenderedSession.openSeq === openSeq &&
            _wsRenderedSession.ledgerId === targetLedgerId &&
            (_wsRenderedSession.isOwner === false || _wsRenderedSession.isOwnerRole === false)),
      );
      if (isConfirmedNonOwner) {
        if (isMembershipDenied) {
          await _handleWorkspaceAccessDenied(targetLedgerId, err);
          return;
        }
        if (
          _wsRenderedSession &&
          _wsRenderedSession.openSeq === openSeq &&
          _wsRenderedSession.ledgerId === targetLedgerId
        ) {
          _wsRenderedSession = {
            ..._wsRenderedSession,
            isOwner: false,
            isOwnerRole: false,
          };
        }
        _wsFreshInvite = null;
        _wsInviteError = null;
        _wsInviteRoleSelection = null;
        if (_wsInviteRefreshQueued && _wsInviteRefreshQueued.ledgerId === targetLedgerId) {
          _wsInviteRefreshQueued = null;
        }
        _clearHhBatchErrors(hhSt, openSeq);
        _setWsErrorSlot("invite", "");
        _setWsErrorSlot("sharing", "");
        _clearOwnerModalErrors();
      } else {
        const currentRoleEl = body.querySelector("#ws-invite-role") || _el("ws-invite-role");
        const liveRole = String(currentRoleEl?.value || "");
        if (["editor", "viewer", "owner"].includes(liveRole)) {
          _wsInviteRoleSelection = { openSeq, ledgerId: targetLedgerId, role: liveRole };
        }
      }
      const preservedInvite = isConfirmedNonOwner
        ? null
        : allowFreshInviteNow()
          ? freshInvite
          : _wsFreshInvite &&
              _wsFreshInvite.openSeq === openSeq &&
              _wsFreshInvite.ledgerId === targetLedgerId
            ? _wsFreshInvite.invite
            : null;
      const fallbackInviteErr =
        !isConfirmedNonOwner &&
        _wsInviteError &&
        _wsInviteError.openSeq === openSeq &&
        _wsInviteError.ledgerId === targetLedgerId &&
        _wsInviteError.inviteSeq === _wsInviteSeq
          ? _wsInviteError.message
          : "";
      if (preservedInvite?.invite_url) {
        if (allowFreshInviteNow()) {
          _wsFreshInvite = { openSeq, ledgerId: targetLedgerId, invite: freshInvite };
        }
        const fallbackMsg = allowFreshInviteNow()
          ? err.message || "Share link created, but workspace details could not reload."
          : err.message || "Could not load workspace details.";
        _setWsErrorSlot("sharing", isConfirmedNonOwner ? "" : _getHhBatchErrorMsg(hhSt, openSeq));
        _setWsErrorSlot("invite", fallbackInviteErr);
        _setWsErrorSlot("reload", fallbackMsg);
        const combinedErr = _composeWsErrorsText();
        body.innerHTML = `${_buildFreshInviteBannerHtml(preservedInvite)}<div id="ws-modal-error" class="form-error">${esc(combinedErr)}</div>`;
        _bindCopyInviteHandler(body);
      } else {
        const fallbackMsg = err.message || "Could not load workspace details.";
        _setWsErrorSlot("sharing", isConfirmedNonOwner ? "" : _getHhBatchErrorMsg(hhSt, openSeq));
        _setWsErrorSlot("invite", fallbackInviteErr);
        _setWsErrorSlot("reload", fallbackMsg);
        const combinedErr = _composeWsErrorsText();
        body.innerHTML = `<div id="ws-modal-error" class="form-error">${esc(combinedErr)}</div>`;
      }
    }
  } finally {
    if (_wsModalRenderSeqInFlight === seq) {
      _wsModalRenderSeqInFlight = 0;
    }
    if (
      seq === _wsModalRenderSeq &&
      openSeq === _wsModalOpenSeq &&
      targetLedgerId === state.ledgerId &&
      _wsInviteRefreshQueued &&
      _wsInviteRefreshQueued.openSeq === openSeq &&
      _wsInviteRefreshQueued.ledgerId === targetLedgerId &&
      _isWorkspaceModalVisible()
    ) {
      const demotedNow = Boolean(
        _wsRenderedSession &&
          _wsRenderedSession.openSeq === openSeq &&
          _wsRenderedSession.ledgerId === targetLedgerId &&
          _wsRenderedSession.isOwner === false,
      );
      _wsInviteRefreshQueued = null;
      if (!demotedNow) {
        await _renderWorkspaceModalBody(null, null, null, null, null, true, true);
      }
    }
  }
}

function _isOwnerModalErrorSlot(key) {
  return (
    key === "modal:rename" ||
    key === "modal:delete" ||
    key.startsWith("modal:revoke:") ||
    key.startsWith("modal:role:") ||
    key.startsWith("modal:remove:")
  );
}

function _clearOwnerModalErrors() {
  for (const k of [..._wsErrors.keys()]) {
    if (_isOwnerModalErrorSlot(k)) _wsErrors.delete(k);
  }
}

function _isModalSessionActive(actOpenSeq, actLedgerId) {
  return (
    _wsModalOpenSeq === actOpenSeq &&
    state.ledgerId === actLedgerId &&
    _isWorkspaceModalVisible()
  );
}

function _isConfirmedDemotedSession(actOpenSeq, actLedgerId, baselineMeSeq = null) {
  const committedRoleNow = _committedRoleForLedger(actLedgerId);
  const sameRendered = Boolean(
    _wsRenderedSession &&
      _wsRenderedSession.openSeq === actOpenSeq &&
      _wsRenderedSession.ledgerId === actLedgerId,
  );
  if (sameRendered && (_wsRenderedSession.isOwner === false || _wsRenderedSession.isOwnerRole === false)) {
    return true;
  }
  const hasAuthoritativeOwnerRender = Boolean(sameRendered && _wsRenderedSession.isOwnerRole === true);
  const effectiveBaseline =
    baselineMeSeq !== null && baselineMeSeq !== undefined && Number.isFinite(Number(baselineMeSeq))
      ? (hasAuthoritativeOwnerRender && Number.isFinite(_wsRenderedSession.meCommittedSeq)
          ? Math.min(Number(baselineMeSeq), Number(_wsRenderedSession.meCommittedSeq))
          : Number(baselineMeSeq))
      : hasAuthoritativeOwnerRender && Number.isFinite(_wsRenderedSession.meCommittedSeq)
        ? Number(_wsRenderedSession.meCommittedSeq)
        : null;
  if (effectiveBaseline !== null) {
    const meAdvanced = (state.meCommittedSeq || 0) > effectiveBaseline;
    if (!meAdvanced) return false;
    return Boolean(
      (committedRoleNow && committedRoleNow !== "owner") ||
        (Array.isArray(state.me?.ledgers) && !committedRoleNow),
    );
  }
  return Boolean(committedRoleNow && committedRoleNow !== "owner");
}

function _isPendingInviteInSession(actOpenSeq, actLedgerId, invId) {
  return Boolean(
    _wsRenderedSession &&
      _wsRenderedSession.openSeq === actOpenSeq &&
      _wsRenderedSession.ledgerId === actLedgerId &&
      _wsRenderedSession.pendingInviteIds?.has(String(invId || "")),
  );
}

function _isMemberInSession(actOpenSeq, actLedgerId, personId) {
  return Boolean(
    _wsRenderedSession &&
      _wsRenderedSession.openSeq === actOpenSeq &&
      _wsRenderedSession.ledgerId === actLedgerId &&
      _wsRenderedSession.memberIds?.has(String(personId || "")),
  );
}

function _setWsErrorSlot(slot, msg) {
  const clean = String(msg || "").trim();
  if (clean) _wsErrors.set(slot, clean);
  else _wsErrors.delete(slot);
}

function _composeWsErrorsText() {
  const orderedKeys = ["sharing", "invite", "modal", ...[..._wsErrors.keys()].filter((k) => k.startsWith("modal:")), "reload"];
  const parts = [];
  for (const k of orderedKeys) {
    const msg = _wsErrors.get(k);
    if (msg && !parts.includes(msg)) parts.push(msg);
  }
  return parts.join(" · ");
}

function _renderWsError() {
  const errEl = _el("ws-modal-error");
  if (!errEl) return;
  const text = _composeWsErrorsText();
  if (text) {
    errEl.textContent = text;
    errEl.classList.remove("hidden");
  } else {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }
}

function _setWsError(msg, source = "modal") {
  const slot = String(source || "modal");
  if (
    _isConfirmedDemotedSession(_wsModalOpenSeq, state.ledgerId) &&
    (slot === "sharing" || slot === "invite" || _isOwnerModalErrorSlot(slot))
  ) {
    _wsErrors.delete(slot);
    _renderWsError();
    return;
  }
  _setWsErrorSlot(slot, msg);
  _renderWsError();
}

function _clearWsError(source = null) {
  if (source) {
    _wsErrors.delete(String(source));
  } else {
    _wsErrors.clear();
  }
  _renderWsError();
}

// ------------------------------------------------------------------ Accept Share Invite modal

let _joinModalOpen = false;
let _joinModalOpenSeq = 0;

function _isJoinModalActive(openSeq) {
  if (!_joinModalOpen || _joinModalOpenSeq !== openSeq) return false;
  const bd = _el("join-invite-backdrop");
  return Boolean(bd && !bd.classList?.contains?.("hidden"));
}

export function closeJoinInviteModal() {
  _joinModalOpen = false;
  _joinModalOpenSeq += 1;
  const bd = _el("join-invite-backdrop");
  if (bd) bd.classList.add("hidden");
  popModal("join-invite-backdrop");
}

export async function openJoinInviteModal(token) {
  const bd = _el("join-invite-backdrop");
  const body = _el("join-invite-body");
  if (!bd || !body) return;
  _joinModalOpen = true;
  const openSeq = ++_joinModalOpenSeq;
  bd.classList.remove("hidden");
  pushModal("join-invite-backdrop", closeJoinInviteModal);
  body.innerHTML = `<div class="loading">Checking invite link…</div>`;
  try {
    const res = await api(`/api/invites/${encodeURIComponent(token)}`);
    if (!_isJoinModalActive(openSeq)) return;
    const inv = res.invite;
    if (!inv) {
      body.innerHTML = `<div class="form-error">This invite link is invalid, expired, or has already been used.</div>`;
      return;
    }
    const ineligibleNote = !inv.group_eligible
      ? `<div class="form-error">Your account does not have the required identity group for this workspace.</div>`
      : "";
    body.innerHTML = `
      <p><b>${esc(inv.invited_by_name || inv.invited_by)}</b> invited you to join <b>${esc(inv.ledger_display_name)}</b> as <b>${esc(inv.role)}</b>.</p>
      <p class="acct-meta">Accepting adds this workspace to your workspace switcher. You can leave at any time.</p>
      ${ineligibleNote}
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost btn-xs" id="join-decline-btn">Decline</button>
        ${inv.group_eligible ? `<button type="button" class="btn btn-primary" id="join-accept-btn">Accept &amp; Open Workspace</button>` : ""}
      </div>
    `;
    body.querySelector("#join-decline-btn")?.addEventListener("click", () => {
      closeJoinInviteModal();
      history.replaceState({}, "", "/");
    });
    body.querySelector("#join-accept-btn")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const actOpenSeq = openSeq;
      btn.disabled = true;
      btn.textContent = "Joining…";
      try {
        const accepted = await api(`/api/invites/${encodeURIComponent(token)}/accept`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        const joined = accepted?.joined;
        const joinedId = joined?.ledger_id;
        if (joinedId) {
          if (!Array.isArray(state.ledgers)) state.ledgers = [];
          if (!state.ledgers.some((l) => l.ledger_id === joinedId)) {
            state.ledgers = [
              ...state.ledgers,
              {
                ledger_id: joinedId,
                display_name: joined.display_name || inv.ledger_display_name || joinedId,
                role: joined.role || inv.role || "viewer",
                acl_managed: true,
              },
            ];
          }
          noteLedgerListMutation();
          _syncLedgerSwitcherDom();
        }
        showToast(`Joined "${inv.ledger_display_name}"`, "ok");
        if (!_isJoinModalActive(actOpenSeq)) {
          _syncMultiWorkspaceModalControls();
          return;
        }
        closeJoinInviteModal();
        closeWorkspaceModal();
        if (joinedId) {
          resetLedgerScopedState();
          state.ledgerId = joinedId;
          state.selectedAccountId = null;
          state.activeDocId = null;
          state.triageMode = false;
          state.familyFilter = "";
          state.channelFilter = "";
          state.legFilter = "";
          state.periodFilter = "";
          history.replaceState({ ledgerId: joinedId }, "", `/?ledger_id=${encodeURIComponent(joinedId)}`);
          await _reloadAfterWorkspaceTransition(`Joined "${inv.ledger_display_name}"`);
        } else {
          history.replaceState({}, "", "/");
        }
      } catch (err) {
        if (_isJoinModalActive(actOpenSeq)) {
          btn.disabled = false;
          btn.textContent = "Accept & Open Workspace";
        }
        showToast(err.message || "Could not accept invite", "err");
      }
    });
  } catch (err) {
    if (!_isJoinModalActive(openSeq)) return;
    body.innerHTML = `
      <div class="form-error">${esc(err.status === 404 ? "This invite link is invalid, expired, or has already been used." : (err.message || "Could not load invite."))}</div>
      <div class="modal-actions"><button type="button" class="btn btn-ghost btn-xs" id="join-err-close">Close</button></div>
    `;
    body.querySelector("#join-err-close")?.addEventListener("click", () => {
      closeJoinInviteModal();
      history.replaceState({}, "", "/");
    });
  }
}

// ------------------------------------------------------------------ Self-Service Synci modal

let _synciModalOpen = false;
let _synciModalOpenSeq = 0;
let _synciRenderSeq = 0;

function _isSynciModalActive(openSeq, ledgerId) {
  if (!_synciModalOpen || _synciModalOpenSeq !== openSeq || state.ledgerId !== ledgerId) return false;
  const bd = _el("synci-backdrop");
  return Boolean(bd && !bd.classList?.contains?.("hidden"));
}

export function closeSynciModal() {
  _synciModalOpen = false;
  _synciModalOpenSeq += 1;
  _synciRenderSeq += 1;
  const bd = _el("synci-backdrop");
  if (bd) bd.classList.add("hidden");
  const body = _el("synci-modal-body");
  if (body) body.innerHTML = "";
  popModal("synci-backdrop");
}

hooks.closeLedgerModals = () => {
  if (_wsModalOpen) closeWorkspaceModal();
  if (_synciModalOpen) closeSynciModal();
};

export async function openSynciModal() {
  const bd = _el("synci-backdrop");
  const body = _el("synci-modal-body");
  if (!bd || !body) return;
  if (state.me) {
    const committedRole = _committedRoleForLedger(state.ledgerId);
    if (!isLedgerActive() || state.me?.synci_self_service_enabled === false || (committedRole && committedRole !== "owner")) {
      return;
    }
  }
  _synciModalOpen = true;
  _synciModalOpenSeq += 1;
  bd.classList.remove("hidden");
  pushModal("synci-backdrop", closeSynciModal);
  body.innerHTML = `<div class="loading">Loading Synci connections…</div>`;
  await _renderSynciOverview();
}

async function _renderSynciOverview() {
  const body = _el("synci-modal-body");
  if (!body) return;
  const targetLedgerId = state.ledgerId;
  const openSeq = _synciModalOpenSeq;
  const renderSeq = ++_synciRenderSeq;
  const isStale = () => !_isSynciModalActive(openSeq, targetLedgerId) || renderSeq !== _synciRenderSeq;
  try {
    const data = await api(`/api/synci/connections?${ledgerParam(targetLedgerId)}`);
    if (isStale()) return;
    const conns = data.connections || [];
    const configured = Boolean(data.secrets_configured);
    const canManage = data.can_manage !== false && isLedgerActive();
    const canSync = data.can_sync !== false && isLedgerActive();

    if (!configured) {
      body.innerHTML = `
        <div class="form-error">Self-service Synci encryption key is not configured on this server.</div>
      `;
      return;
    }

    const listHtml = conns.length
      ? conns
          .map((c) => {
            const activeRoutes = (c.routes || []).filter((r) => r.active).length;
            const totalRoutes = (c.routes || []).length;
            const isRevoked = Boolean(c.token_revoked);
            const isPaused = c.status !== "active";
            const lastSuccessRel = c.last_success_at ? fmtRelativeTime(c.last_success_at) : null;
            const lastAttemptRel = c.last_attempt_at
              ? fmtRelativeTime(c.last_attempt_at)
              : (c.last_synced_at ? fmtRelativeTime(c.last_synced_at) : null);
            const lastStatus = String(c.last_status || "pending").toLowerCase();
            const isError = isRevoked || lastStatus === "error" || lastStatus === "failed" || Boolean(c.decryption_error);
            const statusCls = isError ? "err" : (lastStatus === "ok" || lastStatus === "completed" ? "ok" : "");
            const lastSyncHtml = isRevoked
              ? `<span>Token revoked</span>`
              : isError
              ? [
                  lastAttemptRel ? `<span title="${esc(lastAttemptRel.title)}">Last attempt ${esc(lastAttemptRel.label)}</span>` : `<span>Sync failed</span>`,
                  lastSuccessRel ? `<span title="${esc(lastSuccessRel.title)}"> · last OK ${esc(lastSuccessRel.label)}</span>` : "",
                ].join("")
              : (lastSuccessRel || lastAttemptRel)
                ? `<span title="${esc((lastSuccessRel || lastAttemptRel).title)}">Last sync ${esc((lastSuccessRel || lastAttemptRel).label)}</span>`
                : `<span>Not synced yet</span>`;
            const errBadge = isRevoked
              ? ` <span class="badge err" title="${esc(c.last_error || "Token revoked")}">Token revoked</span>`
              : isError
                ? ` <span class="badge err" title="${esc(c.last_error || "Last sync failed")}">${c.decryption_error ? "Key mismatch" : "Sync error"}</span>`
                : (statusCls === "ok" ? ` <span class="badge ok">OK</span>` : "");
            const errDetailHtml = c.last_error
              ? `<div class="acct-meta ws-err-line" title="${esc(c.last_error)}">${esc(String(c.last_error).slice(0, 180))}</div>`
              : "";
            const actions = [
              canManage && !isRevoked ? `<button type="button" class="btn btn-xs synci-discover-btn" data-cid="${esc(c.connection_id)}">Map Banks</button>` : "",
              canSync && !isPaused && !isRevoked ? `<button type="button" class="btn btn-xs synci-sync-btn" data-src="${esc(c.source_name)}">Sync Now</button>` : "",
              canManage && !isRevoked ? `<button type="button" class="btn btn-xs synci-toggle-btn" data-cid="${esc(c.connection_id)}" data-next-status="${isPaused ? "active" : "disabled"}">${isPaused ? "Resume" : "Pause"}</button>` : "",
              canManage ? `<button type="button" class="btn btn-xs synci-edit-toggle-btn" data-cid="${esc(c.connection_id)}">Edit / Rotate</button>` : "",
              canManage ? `<button type="button" class="btn btn-xs btn-ghost synci-delete-btn" data-cid="${esc(c.connection_id)}">Disconnect</button>` : "",
            ].filter(Boolean).join("");
            const editFormHtml = canManage
              ? `<form class="synci-edit-form hidden" data-cid="${esc(c.connection_id)}">
                  <div class="synci-form-row">
                    <label>Label
                      <input type="text" class="synci-edit-name" value="${esc(c.display_name || "Synci")}" maxlength="80" required />
                    </label>
                    <label>Interval (hours)
                      <input type="number" class="synci-edit-interval" value="${esc(c.min_interval_hours)}" min="1" max="168" step="1" required />
                    </label>
                  </div>
                  <label>Rotate API token (optional — leave blank to keep current)
                    <input type="password" class="synci-edit-token" autocomplete="off" placeholder="Paste new read-only Synci API token…" />
                  </label>
                  <div class="ws-row-actions">
                    <button type="submit" class="btn btn-primary btn-xs">Save changes</button>
                    <button type="button" class="btn btn-ghost btn-xs synci-edit-cancel">Cancel</button>
                  </div>
                </form>`
              : "";
            return `<div class="ws-row synci-conn-row">
              <div class="synci-conn-head">
                <div>
                  <b>${esc(c.display_name || "Synci")}</b>
                  <span class="badge${c.status === "active" ? " ok" : " warn"}">${esc(isPaused ? "Paused" : "Active")}</span>${errBadge}
                  <div class="acct-meta">Token ${esc(c.token_hint || "••••")} · ${esc(activeRoutes)} active / ${esc(totalRoutes)} mapped bank(s) · every ${esc(c.min_interval_hours)}h · ${lastSyncHtml}</div>
                  ${errDetailHtml}
                </div>
                <div class="ws-row-actions">${actions}</div>
              </div>
              ${editFormHtml}
            </div>`;
          })
          .join("")
      : `<div class="acct-meta">No personal Synci feed connected in this workspace yet.</div>`;

    const connectSectionHtml = canManage
      ? `<div class="ws-section">
        <h4>Connect Synci Open Banking</h4>
        <p class="acct-meta">1. Open your Synci dashboard and copy a read-only API token.<br/>2. Paste it below — we verify it, list your linked banks, and create &amp; sync your accounts in one step. Your token is encrypted at rest and never shown again.</p>
        <form id="synci-connect-form" class="upload-form">
          <label>Synci API token
            <input type="password" id="synci-token-input" required autocomplete="off" placeholder="Paste read-only Synci API token…" />
          </label>
          <div class="synci-form-row">
            <label>Label
              <input type="text" id="synci-name-input" value="Synci" maxlength="80" />
            </label>
            <label>Sync interval (hours)
              <input type="number" id="synci-interval-input" value="12" min="1" max="168" step="1" />
            </label>
          </div>
          <div id="synci-modal-error" class="form-error hidden"></div>
          <div class="modal-actions">
            <button type="button" class="btn btn-ghost btn-xs" id="synci-cancel-btn">Close</button>
            <button type="submit" class="btn btn-primary" id="synci-connect-submit">Connect &amp; Discover Banks</button>
          </div>
        </form>
      </div>`
      : `<div class="ws-section">
        <p class="acct-meta">Only workspace owners can connect, map, or disconnect Synci feeds.</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost btn-xs" id="synci-cancel-btn">Close</button>
        </div>
      </div>`;

    body.innerHTML = `
      <div class="ws-section">
        <h4>Connected Synci feeds</h4>
        <div class="ws-list">${listHtml}</div>
      </div>
      ${connectSectionHtml}
    `;

    body.querySelector("#synci-cancel-btn")?.addEventListener("click", closeSynciModal);

    body.querySelectorAll(".synci-discover-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const cid = btn.dataset.cid;
        if (!cid) return;
        const actLedgerId = targetLedgerId;
        const actOpenSeq = openSeq;
        if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
        btn.disabled = true;
        btn.textContent = "Discovering…";
        try {
          const res = await api(`/api/synci/connections/${encodeURIComponent(cid)}/discover?${ledgerParam(actLedgerId)}`, {
            method: "POST",
          });
          if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
          _renderSynciStreamMapper(res.connection, res.streams || [], actLedgerId, actOpenSeq);
        } catch (err) {
          if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
          btn.disabled = false;
          btn.textContent = "Map Banks";
          _setSynciError(err.message || "Could not discover Synci banks");
        }
      });
    });

    body.querySelectorAll(".synci-sync-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const src = btn.dataset.src;
        if (!src || !_isSynciModalActive(openSeq, targetLedgerId)) return;
        closeSynciModal();
        if (typeof hooks.triggerFeedSync === "function") {
          await hooks.triggerFeedSync(src, btn);
        }
      });
    });

    body.querySelectorAll(".synci-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const cid = btn.dataset.cid;
        const nextStatus = btn.dataset.nextStatus;
        if (!cid || !nextStatus) return;
        const actLedgerId = targetLedgerId;
        const actOpenSeq = openSeq;
        if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
        btn.disabled = true;
        try {
          await api(`/api/synci/connections/${encodeURIComponent(cid)}?${ledgerParam(actLedgerId)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ledger_id: actLedgerId, status: nextStatus }),
          });
          showToast(nextStatus !== "active" ? "Synci feed paused" : "Synci feed resumed", "ok");
          if (_isSynciModalActive(actOpenSeq, actLedgerId)) {
            await _renderSynciOverview();
          }
          if (state.ledgerId === actLedgerId && typeof hooks.refreshDataInPlace === "function") {
            await hooks.refreshDataInPlace();
          }
        } catch (err) {
          if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
          btn.disabled = false;
          _setSynciError(err.message || "Could not update Synci status");
        }
      });
    });

    body.querySelectorAll(".synci-edit-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = btn.dataset.cid;
        const form = body.querySelector(`.synci-edit-form[data-cid="${CSS.escape(cid || "")}"]`);
        if (form) form.classList.toggle("hidden");
      });
    });

    body.querySelectorAll(".synci-edit-cancel").forEach((btn) => {
      btn.addEventListener("click", () => {
        btn.closest(".synci-edit-form")?.classList.add("hidden");
      });
    });

    body.querySelectorAll(".synci-edit-form").forEach((form) => {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const cid = form.dataset.cid;
        if (!cid) return;
        const nameVal = String(form.querySelector(".synci-edit-name")?.value || "").trim();
        const intervalVal = Number(form.querySelector(".synci-edit-interval")?.value || 12);
        const tokenVal = String(form.querySelector(".synci-edit-token")?.value || "").trim();
        const actLedgerId = targetLedgerId;
        const actOpenSeq = openSeq;
        if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = "Saving…";
        }
        const patch = {
          ledger_id: actLedgerId,
          display_name: nameVal,
          min_interval_hours: intervalVal,
        };
        if (tokenVal) patch.token = tokenVal;
        try {
          await api(`/api/synci/connections/${encodeURIComponent(cid)}?${ledgerParam(actLedgerId)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(patch),
          });
          showToast(tokenVal ? "Synci token rotated & settings saved" : "Synci settings updated", "ok");
          if (_isSynciModalActive(actOpenSeq, actLedgerId)) {
            await _renderSynciOverview();
          }
          if (state.ledgerId === actLedgerId && typeof hooks.refreshDataInPlace === "function") {
            await hooks.refreshDataInPlace();
          }
        } catch (err) {
          if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = "Save changes";
          }
          _setSynciError(err.message || "Could not update Synci connection");
        }
      });
    });

    body.querySelectorAll(".synci-delete-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const cid = btn.dataset.cid;
        if (!cid) return;
        const actLedgerId = targetLedgerId;
        const actOpenSeq = openSeq;
        if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
        try {
          await api(`/api/synci/connections/${encodeURIComponent(cid)}?${ledgerParam(actLedgerId)}`, {
            method: "DELETE",
          });
          showToast("Synci connection disconnected (existing documents kept)", "ok");
          if (_isSynciModalActive(actOpenSeq, actLedgerId)) {
            await _renderSynciOverview();
          }
          if (state.ledgerId === actLedgerId && typeof hooks.refreshDataInPlace === "function") {
            await hooks.refreshDataInPlace();
          }
        } catch (err) {
          if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
          _setSynciError(err.message || "Could not disconnect Synci");
        }
      });
    });

    body.querySelector("#synci-connect-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const actLedgerId = targetLedgerId;
      const actOpenSeq = openSeq;
      if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
      const tokEl = _el("synci-token-input");
      const nameEl = _el("synci-name-input");
      const intEl = _el("synci-interval-input");
      const submitBtn = _el("synci-connect-submit");
      const token = String(tokEl?.value || "").trim();
      if (!token) return;
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Connecting…";
      }
      try {
        const res = await api(`/api/synci/connections?${ledgerParam(actLedgerId)}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ledger_id: actLedgerId,
            token,
            display_name: String(nameEl?.value || "Synci").trim() || "Synci",
            min_interval_hours: Number(intEl?.value || 12),
          }),
        });
        showToast(`Connected Synci (${(res.streams || []).length} bank stream(s) found)`, "ok");
        if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
        _renderSynciStreamMapper(res.connection, res.streams || [], actLedgerId, actOpenSeq);
      } catch (err) {
        if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Connect & Discover Banks";
        }
        _setSynciError(err.message || "Could not connect Synci");
      }
    });
  } catch (err) {
    if (isStale()) return;
    if (_isMembershipDenialError(err) && state.ledgerId === targetLedgerId) {
      closeSynciModal();
      await _handleWorkspaceAccessDenied(targetLedgerId, err);
      return;
    }
    body.innerHTML = `<div class="form-error">${esc(err.message || "Could not load Synci connections.")}</div>`;
  }
}

function _renderSynciStreamMapper(connection, streams, targetLedgerId = state.ledgerId, openSeq = _synciModalOpenSeq) {
  const body = _el("synci-modal-body");
  if (!body || !connection) return;
  _synciRenderSeq += 1;
  const existingByKey = new Map(
    (connection.routes || []).map((r) => [String(r.stream_key || "").trim().toLowerCase(), r])
  );
  // DB-backed Synci routes only bind to workspace/ledger-scoped accounts (never private accounts).
  const realAccounts = getRealAccounts().filter((a) => String(a.owner_scope || "").toLowerCase() === "ledger");

  if (!streams.length) {
    body.innerHTML = `
      <div class="ws-section">
        <h4>No bank connections found in Synci yet</h4>
        <p class="acct-meta">Your token (${esc(connection.token_hint)}) is saved, but Synci returned zero bank connections. Link a bank in Synci and click <b>Map Banks</b> again.</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-xs" id="synci-back-btn">Back</button>
          <button type="button" class="btn btn-primary btn-xs" id="synci-done-btn">Done</button>
        </div>
      </div>
    `;
    body.querySelector("#synci-back-btn")?.addEventListener("click", () => _renderSynciOverview());
    body.querySelector("#synci-done-btn")?.addEventListener("click", closeSynciModal);
    return;
  }

  const rowsHtml = streams
    .map((s, idx) => {
      const skLower = String(s.stream_key || "").trim().toLowerCase();
      const cidLower = String(s.synci_connection_id || "").trim().toLowerCase();
      const cidMatch = cidLower ? existingByKey.get(cidLower) : undefined;
      const skMatch = existingByKey.get(skLower);
      const prev = cidMatch || skMatch;
      const defaultMode = prev ? (prev.active ? prev.account_id : "__ignore__") : "__create__";
      const acctSummary = (s.accounts || [])
        .map((a) => [a.name, a.currency, a.masked_ref].filter(Boolean).join(" "))
        .filter(Boolean)
        .join(", ");
      const consentBadge = s.consent_expires_at
        ? `<span class="acct-meta">Consent until ${esc(String(s.consent_expires_at).slice(0, 10))}</span>`
        : "";
      const acctOptions = realAccounts
        .map(
          (a) =>
            `<option value="${esc(a.account_id)}"${defaultMode === a.account_id ? " selected" : ""}>Link to: ${esc(a.display_name || a.account_id)}</option>`
        )
        .join("");
      return `<div class="synci-stream-card" data-idx="${idx}">
        <div class="synci-stream-head">
          <div>
            <b>${esc(s.institution)}</b>${s.country ? ` <span class="badge">${esc(s.country)}</span>` : ""}
            ${(s.currencies || []).map((c) => `<span class="badge">${esc(c)}</span>`).join(" ")}
            <div class="acct-meta"><code>${esc(s.stream_key)}</code>${acctSummary ? ` · ${esc(acctSummary)}` : ""} ${consentBadge}</div>
          </div>
        </div>
        <div class="synci-stream-controls">
          <select class="synci-route-target" data-idx="${idx}" aria-label="Target account for ${esc(s.stream_key)}">
            <option value="__create__"${defaultMode === "__create__" ? " selected" : ""}>+ Create new account automatically</option>
            ${acctOptions}
            <option value="__ignore__"${defaultMode === "__ignore__" ? " selected" : ""}>Ignore this bank stream</option>
          </select>
          <input type="text" class="synci-new-acct-name${defaultMode === "__create__" ? "" : " hidden"}" data-idx="${idx}" value="${esc(s.suggested_display_name || s.institution)}" maxlength="80" aria-label="New account display name" />
        </div>
      </div>`;
    })
    .join("");

  body.innerHTML = `
    <div class="ws-section">
      <h4>Map discovered banks (${esc(streams.length)})</h4>
      <p class="acct-meta">Choose whether to create a new account automatically, link to an existing account, or ignore each bank stream.</p>
      <form id="synci-routes-form">
        <div class="ws-list">${rowsHtml}</div>
        <div id="synci-modal-error" class="form-error hidden"></div>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost btn-xs" id="synci-back-btn">Back</button>
          <button type="submit" class="btn btn-primary" id="synci-save-routes-btn">Save &amp; Sync Now</button>
        </div>
      </form>
    </div>
  `;

  body.querySelectorAll(".synci-route-target").forEach((sel) => {
    sel.addEventListener("change", () => {
      const idx = sel.dataset.idx;
      const nameInp = body.querySelector(`.synci-new-acct-name[data-idx="${idx}"]`);
      if (nameInp) nameInp.classList.toggle("hidden", sel.value !== "__create__");
    });
  });

  body.querySelector("#synci-back-btn")?.addEventListener("click", () => _renderSynciOverview());

  body.querySelector("#synci-routes-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const actLedgerId = targetLedgerId;
    const actOpenSeq = openSeq;
    if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
    const submitBtn = _el("synci-save-routes-btn");
    const routes = streams.map((s, idx) => {
      const sel = body.querySelector(`.synci-route-target[data-idx="${idx}"]`);
      const nameInp = body.querySelector(`.synci-new-acct-name[data-idx="${idx}"]`);
      const choice = sel ? sel.value : "__create__";
      const cidLower = String(s.synci_connection_id || "").trim().toLowerCase();
      const cidMatch = cidLower ? existingByKey.get(cidLower) : undefined;
      const effectiveStreamKey = cidMatch ? cidMatch.stream_key : s.stream_key;
      const effectiveLower = String(effectiveStreamKey || "").trim().toLowerCase();
      const replacesKey =
        s.legacy_stream_key && String(s.legacy_stream_key).trim().toLowerCase() !== effectiveLower
          ? s.legacy_stream_key
          : "";
      const metaFields = {
        ...(replacesKey ? { replaces_stream_key: replacesKey } : {}),
        ...(s.synci_connection_id && effectiveLower !== cidLower ? { synci_connection_id: s.synci_connection_id } : {}),
      };
      if (choice === "__ignore__") {
        return {
          stream_key: effectiveStreamKey,
          ...metaFields,
          active: false,
          provider: s.provider || "synci",
          owner_scope: "ledger",
        };
      }
      if (choice === "__create__") {
        return {
          stream_key: effectiveStreamKey,
          ...metaFields,
          active: true,
          create_account: true,
          institution: s.institution || "Bank",
          display_name: String(nameInp?.value || s.suggested_display_name || s.institution).trim(),
          currency: (s.currencies || [])[0] || "",
          provider: s.provider || "synci",
          owner_scope: "ledger",
        };
      }
      return {
        stream_key: effectiveStreamKey,
        ...metaFields,
        active: true,
        account_id: choice,
        provider: s.provider || "synci",
        owner_scope: "ledger",
      };
    });
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Saving & syncing…";
    }
    try {
      const res = await api(
        `/api/synci/connections/${encodeURIComponent(connection.connection_id)}/routes?${ledgerParam(actLedgerId)}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ledger_id: actLedgerId,
            routes,
            sync_now: true,
          }),
        }
      );
      const createdCnt = (res.created_accounts || []).length;
      const syncResults = res.sync_results || [];
      const ingested = syncResults.reduce((acc, r) => acc + (r.ingested || 0), 0);
      const syncErrs = syncResults.filter((r) => String(r.status || "").toLowerCase() === "error" || Boolean(r.error));
      if (syncErrs.length) {
        const errMsg = String(syncErrs[0].error || "Initial sync reported an error");
        showToast(
          `Synci routes saved${createdCnt ? ` · ${createdCnt} account(s) created` : ""}, but sync failed: ${errMsg.slice(0, 140)}`,
          "err"
        );
      } else {
        showToast(
          `Synci saved${createdCnt ? ` · ${createdCnt} account(s) created` : ""} · ${ingested} snapshot(s) synced`,
          "ok"
        );
      }
      if (_isSynciModalActive(actOpenSeq, actLedgerId)) {
        closeSynciModal();
      }
      if (state.ledgerId === actLedgerId && typeof hooks.refreshDataInPlace === "function") {
        await hooks.refreshDataInPlace({ totalNew: ingested || createdCnt });
      }
    } catch (err) {
      if (!_isSynciModalActive(actOpenSeq, actLedgerId)) return;
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = "Save & Sync Now";
      }
      _setSynciError(err.message || "Could not save Synci routes");
    }
  });
}

function _setSynciError(msg) {
  const errEl = _el("synci-modal-error");
  if (!errEl) return;
  errEl.textContent = msg;
  errEl.classList.remove("hidden");
}
