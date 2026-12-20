/* Workspaces, one-time share links, and self-service Synci onboarding modals (strict CSP). */

import {
  api,
  esc,
  fmtRelativeTime,
  getRealAccounts,
  hooks,
  isLedgerActive,
  isOpaqueUuidId,
  ledgerParam,
  popModal,
  pushModal,
  showToast,
  state,
} from "./core.js";

function _el(id) {
  return document.getElementById(id);
}

// ------------------------------------------------------------------ Workspaces & Sharing modal

let _wsModalSeq = 0;

export function closeWorkspaceModal() {
  ++_wsModalSeq;
  const bd = _el("workspace-backdrop");
  if (bd) bd.classList.add("hidden");
  popModal("workspace-backdrop");
}

export async function openWorkspaceModal() {
  const bd = _el("workspace-backdrop");
  const body = _el("workspace-modal-body");
  if (!bd || !body) return;
  bd.classList.remove("hidden");
  pushModal("workspace-backdrop", closeWorkspaceModal);
  body.innerHTML = `<div class="loading">Loading workspace settings…</div>`;
  await _renderWorkspaceModalBody();
}

async function _renderWorkspaceModalBody(freshInvite = null) {
  const body = _el("workspace-modal-body");
  if (!body) return;
  const renderSeq = ++_wsModalSeq;
  const modalLedgerId = String(state.ledgerId || "");
  const _isStaleWs = () => renderSeq !== _wsModalSeq || state.ledgerId !== modalLedgerId;
  try {
    const data = await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}/members`);
    if (_isStaleWs()) return;
    const isActiveWs = (data.status == null || String(data.status).trim().toLowerCase() === "active") && isLedgerActive();
    const isOwner = data.role === "owner" && isActiveWs;
    const isAclManaged = Boolean(data.acl_managed);
    const members = data.members || [];
    const invites = data.invites || [];
    const pendingInvites = invites.filter((i) => i.status === "pending");

    const membersHtml = members.length
      ? members
          .map((m) => {
            const isSelf = m.person_id === state.me?.person_id;
            const roleCtrl = isOwner && isAclManaged && !isSelf
              ? `<select class="ws-role-select" data-person="${esc(m.person_id)}" aria-label="Role for ${esc(m.display_name)}">
                  <option value="owner"${m.role === "owner" ? " selected" : ""}>Owner</option>
                  <option value="editor"${m.role === "editor" ? " selected" : ""}>Editor</option>
                  <option value="viewer"${m.role === "viewer" ? " selected" : ""}>Viewer</option>
                </select>`
              : `<span class="badge">${esc(m.role)}</span>`;
            const activeSynci = Number(m.active_synci_connections || 0);
            const actionBtn = !isAclManaged || !isActiveWs
              ? ""
              : isSelf
                ? (members.length > 1 ? `<button type="button" class="btn btn-xs btn-ghost ws-remove-member" data-person="${esc(m.person_id)}" data-active-synci="${esc(activeSynci)}">Leave</button>` : "")
                : (isOwner ? `<button type="button" class="btn btn-xs btn-ghost ws-remove-member" data-person="${esc(m.person_id)}" data-active-synci="${esc(activeSynci)}">Remove</button>` : "");
            const showRawId = !m.display_name || (!isOpaqueUuidId(m.person_id) && m.person_id !== m.display_name);
            return `<div class="ws-row">
              <div><b title="${esc(m.person_id)}">${esc(m.display_name || m.person_id)}</b>${isSelf ? ` <span class="acct-meta">(you)</span>` : ""}${showRawId ? `<div class="acct-meta">${esc(m.person_id)}</div>` : ""}</div>
              <div class="ws-row-actions">${roleCtrl}${actionBtn}</div>
            </div>`;
          })
          .join("")
      : `<div class="acct-meta">Access to this household workspace is managed by your identity group. Create a personal workspace below to share via invite links.</div>`;

    const freshInviteHtml = freshInvite?.invite_url
      ? `<div class="ws-invite-banner">
          <div class="acct-meta"><b>One-time share link</b> (shown once · expires ${esc(String(freshInvite.expires_at || "").slice(0, 16).replace("T", " "))} UTC):</div>
          <div class="ws-invite-copy-row">
            <input type="text" id="ws-fresh-invite-url" readonly value="${esc(freshInvite.invite_url)}" />
            <button type="button" class="btn btn-primary btn-xs" id="ws-copy-invite-btn">Copy link</button>
          </div>
        </div>`
      : "";

    const inviteSectionHtml = isOwner && isAclManaged
      ? `<div class="ws-section">
          <h4>Share this workspace</h4>
          <p class="acct-meta">Generate a single-use invite link and send it directly to the person you want to invite. They must sign in and explicitly accept before gaining access.</p>
          ${freshInviteHtml}
          <form id="ws-create-invite-form" class="ws-inline-form">
            <select id="ws-invite-role" aria-label="Invited role">
              <option value="editor" selected>Editor (view, upload &amp; fetch)</option>
              <option value="viewer">Viewer (read-only)</option>
              <option value="owner">Owner (full access &amp; sharing)</option>
            </select>
            <button type="submit" class="btn btn-primary btn-xs">Create share link</button>
          </form>
          ${pendingInvites.length ? `<div class="ws-list">${pendingInvites
            .map(
              (inv) => `<div class="ws-row">
                <div><span class="badge">${esc(inv.role)}</span> <span class="acct-meta">Pending invite · expires ${esc(String(inv.expires_at || "").slice(0, 16).replace("T", " "))} UTC</span></div>
                <button type="button" class="btn btn-xs btn-ghost ws-revoke-invite" data-invite="${esc(inv.invite_id)}">Revoke</button>
              </div>`
            )
            .join("")}</div>` : ""}
        </div>`
      : "";

    const resolvedDefaultId = state.me?.default_ledger_id || (state.ledgers?.[0]?.ledger_id || "");
    const isDefault = typeof data.is_default === "boolean"
      ? data.is_default
      : Boolean(resolvedDefaultId && resolvedDefaultId === data.ledger_id);
    const canSetDefault = (state.ledgers || []).length > 1 && !isDefault;
    const defaultCtrlHtml = isDefault
      ? `<span class="badge ok">Default</span>`
      : (canSetDefault ? `<button type="button" class="btn btn-xs" id="ws-set-default-btn">Set as default</button>` : "");
    const canDeleteSection = isOwner && isAclManaged && data.can_delete !== false && (state.ledgers || []).length > 1;
    const deleteSectionHtml = canDeleteSection
      ? (data.is_empty
        ? `<div class="ws-section">
            <h4>Delete empty workspace</h4>
            <p class="acct-meta">This workspace has no accounts, documents, or Synci connections. Deleting it removes its settings and invite links permanently.</p>
            <button type="button" class="btn btn-xs btn-danger" id="ws-delete-ledger-btn">Delete empty workspace</button>
          </div>`
        : `<div class="ws-section">
            <div class="acct-meta">Empty personal workspaces can be deleted once they have no accounts, documents, or Synci connections.</div>
          </div>`)
      : "";
    const renameFormHtml = isOwner && isAclManaged
      ? `<form id="ws-rename-form" class="ws-inline-form">
          <input type="text" id="ws-rename-input" value="${esc(data.display_name || "")}" maxlength="80" required aria-label="Workspace display name" />
          <button type="submit" class="btn btn-xs">Rename</button>
        </form>`
      : "";
    const techIdHtml = isOpaqueUuidId(data.ledger_id)
      ? `<details class="ws-tech-id"><summary class="acct-meta">Technical ID</summary><code class="acct-meta">${esc(data.ledger_id)}</code></details>`
      : `<code>${esc(data.ledger_id)}</code>`;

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
      ${inviteSectionHtml}
      ${deleteSectionHtml}
      <div class="ws-section">
        <h4>Create new personal workspace</h4>
        <p class="acct-meta">New workspaces start private to you only and are never shared with downstream ledgers or other users unless you send a share link.</p>
        <form id="ws-create-ledger-form" class="ws-inline-form">
          <input type="text" id="ws-new-ledger-name" maxlength="80" required placeholder="e.g. Personal Banking, Property, Tax" aria-label="Workspace name" />
          <button type="submit" class="btn btn-xs">Create workspace</button>
        </form>
      </div>
      <div id="ws-modal-error" class="form-error hidden"></div>
    `;

    body.querySelector("#ws-copy-invite-btn")?.addEventListener("click", async () => {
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

    body.querySelector("#ws-rename-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (_isStaleWs()) {
        closeWorkspaceModal();
        return;
      }
      const inp = _el("ws-rename-input");
      const newName = String(inp?.value || "").trim();
      if (!newName) return;
      try {
        await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ display_name: newName }),
        });
        showToast(`Workspace renamed to "${newName}"`, "ok");
        const entry = (state.ledgers || []).find((l) => l.ledger_id === modalLedgerId);
        if (entry) entry.display_name = newName;
        if (_isStaleWs()) return;
        if (typeof hooks.refreshDataInPlace === "function") await hooks.refreshDataInPlace();
        if (_isStaleWs()) return;
        await _renderWorkspaceModalBody();
      } catch (err) {
        if (!_isStaleWs()) _setWsError(err.message || "Could not rename workspace");
      }
    });

    body.querySelector("#ws-set-default-btn")?.addEventListener("click", async (ev) => {
      if (_isStaleWs()) {
        closeWorkspaceModal();
        return;
      }
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}/default`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        if (state.me) state.me.default_ledger_id = modalLedgerId;
        showToast(`"${data.display_name || data.ledger_id}" set as your default workspace`, "ok");
        if (_isStaleWs()) return;
        await _renderWorkspaceModalBody();
      } catch (err) {
        btn.disabled = false;
        if (!_isStaleWs()) _setWsError(err.message || "Could not set default workspace");
      }
    });

    body.querySelector("#ws-create-invite-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (_isStaleWs()) {
        closeWorkspaceModal();
        return;
      }
      const role = _el("ws-invite-role")?.value || "editor";
      try {
        const res = await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}/invites`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ role, expires_hours: 72 }),
        });
        showToast("One-time share link created", "ok");
        if (_isStaleWs()) return;
        await _renderWorkspaceModalBody(res.invite);
      } catch (err) {
        if (!_isStaleWs()) _setWsError(err.message || "Could not create invite");
      }
    });

    body.querySelectorAll(".ws-revoke-invite").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (_isStaleWs()) {
          closeWorkspaceModal();
          return;
        }
        const invId = btn.dataset.invite;
        if (!invId) return;
        try {
          await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}/invites/${encodeURIComponent(invId)}`, {
            method: "DELETE",
          });
          showToast("Invite revoked", "ok");
          if (_isStaleWs()) return;
          await _renderWorkspaceModalBody();
        } catch (err) {
          if (!_isStaleWs()) _setWsError(err.message || "Could not revoke invite");
        }
      });
    });

    body.querySelectorAll(".ws-role-select").forEach((sel) => {
      sel.addEventListener("change", async () => {
        if (_isStaleWs()) {
          closeWorkspaceModal();
          return;
        }
        const target = sel.dataset.person;
        if (!target) return;
        try {
          await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}/members/${encodeURIComponent(target)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ role: sel.value }),
          });
          showToast("Member role updated", "ok");
          if (_isStaleWs()) return;
          await _renderWorkspaceModalBody();
        } catch (err) {
          if (!_isStaleWs()) {
            _setWsError(err.message || "Could not update role");
            await _renderWorkspaceModalBody();
          }
        }
      });
    });

    body.querySelectorAll(".ws-remove-member").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (_isStaleWs()) {
          closeWorkspaceModal();
          return;
        }
        const target = btn.dataset.person;
        if (!target) return;
        const isSelf = target === state.me?.person_id;
        const activeSynci = Number(btn.dataset.activeSynci || 0);
        if (activeSynci > 0 && btn.dataset.confirmed !== "1") {
          btn.dataset.confirmed = "1";
          btn.textContent = isSelf ? "Confirm leave (revokes token)" : "Confirm remove (revokes token)";
          _setWsError(
            isSelf
              ? `You own ${activeSynci} Synci bank feed(s) in this workspace. Leaving will revoke your token(s) and pause syncing.`
              : `This member owns ${activeSynci} Synci bank feed(s) in this workspace. Removing them will revoke their token(s) and pause syncing.`
          );
          return;
        }
        btn.disabled = true;
        try {
          const res = await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}/members/${encodeURIComponent(target)}`, {
            method: "DELETE",
          });
          const paused = Number(res?.paused_synci_connections || 0);
          const pausedNote = paused > 0 ? ` · ${paused} Synci token(s) revoked` : "";
          showToast((isSelf ? "Left workspace" : "Member removed") + pausedNote, "ok");
          if (isSelf) {
            if (!_isStaleWs()) closeWorkspaceModal();
            if (String(state.ledgerId || "") === modalLedgerId) {
              state.ledgerId = "";
              state.selectedAccountId = null;
              state.activeDocId = null;
              state.triageMode = false;
              history.replaceState({}, "", "/");
              if (typeof hooks.boot === "function") await hooks.boot();
            }
          } else if (!_isStaleWs()) {
            await _renderWorkspaceModalBody();
          }
        } catch (err) {
          btn.disabled = false;
          if (!_isStaleWs()) _setWsError(err.message || "Could not remove member");
        }
      });
    });

    body.querySelector("#ws-delete-ledger-btn")?.addEventListener("click", async (ev) => {
      if (_isStaleWs()) {
        closeWorkspaceModal();
        return;
      }
      const btn = ev.currentTarget;
      if (btn.dataset.confirmed !== "1") {
        btn.dataset.confirmed = "1";
        btn.textContent = "Click again to confirm delete";
        return;
      }
      btn.disabled = true;
      btn.textContent = "Deleting…";
      try {
        await api(`/api/ledgers/${encodeURIComponent(modalLedgerId)}`, {
          method: "DELETE",
        });
        showToast(`Workspace "${data.display_name || data.ledger_id}" deleted`, "ok");
        if (!_isStaleWs()) closeWorkspaceModal();
        if (String(state.ledgerId || "") === modalLedgerId) {
          state.ledgerId = "";
          state.selectedAccountId = null;
          state.activeDocId = null;
          state.triageMode = false;
          history.replaceState({}, "", "/");
          if (typeof hooks.boot === "function") await hooks.boot();
        }
      } catch (err) {
        btn.disabled = false;
        btn.dataset.confirmed = "0";
        btn.textContent = "Delete empty workspace";
        if (!_isStaleWs()) _setWsError(err.message || "Could not delete workspace");
      }
    });

    body.querySelector("#ws-create-ledger-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (_isStaleWs()) {
        closeWorkspaceModal();
        return;
      }
      const inp = _el("ws-new-ledger-name");
      const name = String(inp?.value || "").trim();
      if (!name) return;
      try {
        const res = await api("/api/ledgers", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ display_name: name }),
        });
        const newId = res?.ledger?.ledger_id;
        showToast(`Workspace "${name}" created`, "ok");
        if (_isStaleWs()) return;
        closeWorkspaceModal();
        if (newId) {
          const prevLedger = state.ledgerId;
          if (prevLedger && !history.state?.ledgerId) {
            history.replaceState({ ...(history.state || {}), ledgerId: prevLedger }, "", window.location.pathname + window.location.search + window.location.hash);
          }
          state.ledgerId = newId;
          state.selectedAccountId = null;
          state.activeDocId = null;
          history.pushState({ ledgerId: newId }, "", `/?ledger_id=${encodeURIComponent(newId)}`);
          if (typeof hooks.boot === "function") await hooks.boot();
        }
      } catch (err) {
        if (!_isStaleWs()) _setWsError(err.message || "Could not create workspace");
      }
    });
  } catch (err) {
    if (_isStaleWs()) return;
    body.innerHTML = `<div class="form-error">${esc(err.message || "Could not load workspace details.")}</div>`;
  }
}

function _setWsError(msg) {
  const errEl = _el("ws-modal-error");
  if (!errEl) return;
  errEl.textContent = msg;
  errEl.classList.remove("hidden");
}

// ------------------------------------------------------------------ Accept Share Invite modal

export function closeJoinInviteModal() {
  const bd = _el("join-invite-backdrop");
  if (bd) bd.classList.add("hidden");
  popModal("join-invite-backdrop");
}

export async function openJoinInviteModal(token) {
  const bd = _el("join-invite-backdrop");
  const body = _el("join-invite-body");
  if (!bd || !body) return;
  bd.classList.remove("hidden");
  pushModal("join-invite-backdrop", closeJoinInviteModal);
  body.innerHTML = `<div class="loading">Checking invite link…</div>`;
  try {
    const res = await api(`/api/invites/${encodeURIComponent(token)}`);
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
      btn.disabled = true;
      btn.textContent = "Joining…";
      try {
        const accepted = await api(`/api/invites/${encodeURIComponent(token)}/accept`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        const joinedId = accepted?.joined?.ledger_id;
        showToast(`Joined "${inv.ledger_display_name}"`, "ok");
        closeJoinInviteModal();
        if (joinedId) {
          state.ledgerId = joinedId;
          state.selectedAccountId = null;
          state.activeDocId = null;
          history.replaceState({ ledgerId: joinedId }, "", `/?ledger_id=${encodeURIComponent(joinedId)}`);
          if (typeof hooks.boot === "function") await hooks.boot();
        } else {
          history.replaceState({}, "", "/");
        }
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Accept & Open Workspace";
        showToast(err.message || "Could not accept invite", "err");
      }
    });
  } catch (err) {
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

let _synciModalSeq = 0;

export function closeSynciModal() {
  ++_synciModalSeq;
  const bd = _el("synci-backdrop");
  if (bd) bd.classList.add("hidden");
  popModal("synci-backdrop");
}

export async function openSynciModal() {
  const bd = _el("synci-backdrop");
  const body = _el("synci-modal-body");
  if (!bd || !body) return;
  bd.classList.remove("hidden");
  pushModal("synci-backdrop", closeSynciModal);
  body.innerHTML = `<div class="loading">Loading Synci connections…</div>`;
  await _renderSynciOverview();
}

async function _renderSynciOverview() {
  const body = _el("synci-modal-body");
  if (!body) return;
  const renderSeq = ++_synciModalSeq;
  const modalLedgerId = String(state.ledgerId || "");
  const modalLedgerQ = `ledger_id=${encodeURIComponent(modalLedgerId || "financial")}`;
  const _isStaleSynci = () => renderSeq !== _synciModalSeq || state.ledgerId !== modalLedgerId;
  try {
    const data = await api(`/api/synci/connections?${modalLedgerQ}`);
    if (_isStaleSynci()) return;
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
            const lastAttemptRel = c.last_attempt_at ? fmtRelativeTime(c.last_attempt_at) : (c.last_synced_at ? fmtRelativeTime(c.last_synced_at) : null);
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
        if (_isStaleSynci()) {
          closeSynciModal();
          return;
        }
        const cid = btn.dataset.cid;
        if (!cid) return;
        btn.disabled = true;
        btn.textContent = "Discovering…";
        try {
          const res = await api(`/api/synci/connections/${encodeURIComponent(cid)}/discover?${modalLedgerQ}`, {
            method: "POST",
          });
          if (_isStaleSynci()) return;
          _renderSynciStreamMapper(res.connection, res.streams || [], modalLedgerId);
        } catch (err) {
          btn.disabled = false;
          btn.textContent = "Map Banks";
          if (!_isStaleSynci()) _setSynciError(err.message || "Could not discover Synci banks");
        }
      });
    });

    body.querySelectorAll(".synci-sync-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (_isStaleSynci()) {
          closeSynciModal();
          return;
        }
        const src = btn.dataset.src;
        if (!src) return;
        closeSynciModal();
        if (typeof hooks.triggerFeedSync === "function") {
          await hooks.triggerFeedSync(src, btn);
        }
      });
    });

    body.querySelectorAll(".synci-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (_isStaleSynci()) {
          closeSynciModal();
          return;
        }
        const cid = btn.dataset.cid;
        const nextStatus = btn.dataset.nextStatus;
        if (!cid || !nextStatus) return;
        btn.disabled = true;
        try {
          await api(`/api/synci/connections/${encodeURIComponent(cid)}?${modalLedgerQ}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ledger_id: modalLedgerId, status: nextStatus }),
          });
          showToast(nextStatus !== "active" ? "Synci feed paused" : "Synci feed resumed", "ok");
          if (_isStaleSynci()) return;
          await _renderSynciOverview();
          if (typeof hooks.refreshDataInPlace === "function") await hooks.refreshDataInPlace();
        } catch (err) {
          btn.disabled = false;
          if (!_isStaleSynci()) _setSynciError(err.message || "Could not update Synci status");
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
        if (_isStaleSynci()) {
          closeSynciModal();
          return;
        }
        const cid = form.dataset.cid;
        if (!cid) return;
        const nameVal = String(form.querySelector(".synci-edit-name")?.value || "").trim();
        const intervalVal = Number(form.querySelector(".synci-edit-interval")?.value || 12);
        const tokenVal = String(form.querySelector(".synci-edit-token")?.value || "").trim();
        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = "Saving…";
        }
        const patch = {
          ledger_id: modalLedgerId,
          display_name: nameVal,
          min_interval_hours: intervalVal,
        };
        if (tokenVal) patch.token = tokenVal;
        try {
          await api(`/api/synci/connections/${encodeURIComponent(cid)}?${modalLedgerQ}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(patch),
          });
          showToast(tokenVal ? "Synci token rotated & settings saved" : "Synci settings updated", "ok");
          if (_isStaleSynci()) return;
          await _renderSynciOverview();
          if (typeof hooks.refreshDataInPlace === "function") await hooks.refreshDataInPlace();
        } catch (err) {
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = "Save changes";
          }
          if (!_isStaleSynci()) _setSynciError(err.message || "Could not update Synci connection");
        }
      });
    });

    body.querySelectorAll(".synci-delete-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (_isStaleSynci()) {
          closeSynciModal();
          return;
        }
        const cid = btn.dataset.cid;
        if (!cid) return;
        try {
          await api(`/api/synci/connections/${encodeURIComponent(cid)}?${modalLedgerQ}`, {
            method: "DELETE",
          });
          showToast("Synci connection disconnected (existing documents kept)", "ok");
          if (_isStaleSynci()) return;
          await _renderSynciOverview();
          if (typeof hooks.refreshDataInPlace === "function") await hooks.refreshDataInPlace();
        } catch (err) {
          if (!_isStaleSynci()) _setSynciError(err.message || "Could not disconnect Synci");
        }
      });
    });

    body.querySelector("#synci-connect-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (_isStaleSynci()) {
        closeSynciModal();
        return;
      }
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
        const res = await api(`/api/synci/connections?${modalLedgerQ}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ledger_id: modalLedgerId,
            token,
            display_name: String(nameEl?.value || "Synci").trim() || "Synci",
            min_interval_hours: Number(intEl?.value || 12),
          }),
        });
        showToast(`Connected Synci (${(res.streams || []).length} bank stream(s) found)`, "ok");
        if (_isStaleSynci()) return;
        _renderSynciStreamMapper(res.connection, res.streams || [], modalLedgerId);
      } catch (err) {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Connect & Discover Banks";
        }
        if (!_isStaleSynci()) _setSynciError(err.message || "Could not connect Synci");
      }
    });
  } catch (err) {
    if (_isStaleSynci()) return;
    body.innerHTML = `<div class="form-error">${esc(err.message || "Could not load Synci connections.")}</div>`;
  }
}

function _renderSynciStreamMapper(connection, streams, boundLedgerId = state.ledgerId) {
  const body = _el("synci-modal-body");
  if (!body || !connection) return;
  const renderSeq = ++_synciModalSeq;
  const modalLedgerId = String(boundLedgerId || state.ledgerId || "");
  const modalLedgerQ = `ledger_id=${encodeURIComponent(modalLedgerId || "financial")}`;
  const _isStaleMapper = () => renderSeq !== _synciModalSeq || state.ledgerId !== modalLedgerId;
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
      // Prefer an exact stable connection-ID route over a shared suffix slug so alternating
      // same-suffix bank connections never inherit each other's accounts.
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
    if (_isStaleMapper()) {
      closeSynciModal();
      return;
    }
    const submitBtn = _el("synci-save-routes-btn");
    const routes = streams.map((s, idx) => {
      const sel = body.querySelector(`.synci-route-target[data-idx="${idx}"]`);
      const nameInp = body.querySelector(`.synci-new-acct-name[data-idx="${idx}"]`);
      const choice = sel ? sel.value : "__create__";
      const skLower = String(s.stream_key || "").trim().toLowerCase();
      const cidLower = String(s.synci_connection_id || "").trim().toLowerCase();
      const cidMatch = cidLower ? existingByKey.get(cidLower) : undefined;
      // Preserve an existing stable connection-ID route key instead of downgrading it back to a
      // suffix slug that may belong to another returning bank connection.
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
        `/api/synci/connections/${encodeURIComponent(connection.connection_id)}/routes?${modalLedgerQ}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ledger_id: modalLedgerId,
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
      if (_isStaleMapper()) return;
      closeSynciModal();
      if (typeof hooks.refreshDataInPlace === "function") {
        await hooks.refreshDataInPlace({ totalNew: ingested || createdCnt });
      }
    } catch (err) {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = "Save & Sync Now";
      }
      if (!_isStaleMapper()) _setSynciError(err.message || "Could not save Synci routes");
    }
  });
}

function _setSynciError(msg) {
  const errEl = _el("synci-modal-error");
  if (!errEl) return;
  errEl.textContent = msg;
  errEl.classList.remove("hidden");
}
