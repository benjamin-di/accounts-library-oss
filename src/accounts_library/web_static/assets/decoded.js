// The "Decoded" view of a document: what the file states, and whether its figures add up.
import { api, esc, ledgerParam, state } from "./core.js";

const STATUS = {
  decoded: ["ok", "Decoded"],
  unassigned: ["warn", "No sub-account match"],
  unreconciled: ["warn", "Does not add up"],
  failed: ["warn", "Not decoded"],
};

// Lists only carry what needs a look: a clean decode is the normal case.
export function decodeStatusChip(status, { always = false } = {}) {
  const entry = STATUS[status];
  if (!entry || (status === "decoded" && !always)) return "";
  return `<span class="badge ${entry[0]}">${esc(entry[1])}</span>`;
}

export function hasDecodedView(status) {
  return Boolean(STATUS[status]);
}

const GROUP = /\B(?=(\d{3})+(?!\d))/g;

// Amounts are exact decimal strings; never through Number(), which would round them.
export function fmtDecimal(value) {
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(String(value ?? ""));
  if (!m) return String(value ?? "");
  return `${m[1] ? "−" : ""}${m[2].replace(GROUP, ",")}.${(m[3] || "").padEnd(2, "0")}`;
}

function checkHtml(statement) {
  const ccy = esc(statement.currency);
  const count = `${statement.entry_count} ${statement.entry_count === 1 ? "entry" : "entries"}`;
  const c = statement.check;
  if (!c) {
    return `<div class="decoded-check"><b>${ccy}</b> <span class="acct-meta">${count} · the file does not state an opening and a closing balance to check against</span></div>`;
  }
  const verdict = c.ok
    ? `<span class="badge ok">Adds up</span>`
    : `<span class="badge warn">Off by ${esc(fmtDecimal(c.diff))} ${ccy}</span>`;
  return `<div class="decoded-check"><b>${ccy}</b> ${verdict}
    <span class="acct-meta">Opening ${esc(fmtDecimal(c.opening))} · ${count} ${esc(fmtDecimal(c.booked_sum))} · Closing ${esc(fmtDecimal(c.closing))}</span></div>`;
}

export function decodedSummaryHtml(data) {
  if (data.status === "failed" || data.status === "unsupported") {
    return `<div class="decoded-note"><b>This file could not be turned into figures.</b> The original and its text are complete.
      <span class="acct-meta">Decoder ${esc(data.decoder)} v${esc(data.decoder_version)} · ${esc(data.error || "no reason recorded")}</span></div>`;
  }
  const accounts = (data.accounts || []).map((a) => `<div class="kpi-card">
      <div class="kpi-label">${esc(a.label || a.ref)}</div>
      ${(a.statements || []).map(checkHtml).join("") || `<div class="acct-meta">No entries or balances.</div>`}
    </div>`).join("");
  const preview = data.in_use ? "" : `<div class="acct-meta">Preview from a decoder version that is not in use yet.</div>`;
  return `${preview}<div class="decoded-accounts">${accounts}</div>`;
}

export function decodedRowsHtml(entries, { labels = new Map(), balances = true } = {}) {
  return entries.map((e) => {
    const flags = [
      e.status && e.status !== "booked" ? `<span class="badge">${esc(e.status)}</span>` : "",
      e.original_amount ? `<span class="acct-meta">${esc(fmtDecimal(e.original_amount))} ${esc(e.original_currency)}</span>` : "",
    ].filter(Boolean).join(" ");
    const who = labels.size > 1 ? `<td>${esc(labels.get(e.account_ref) || e.account_ref)}</td>` : "";
    return `<tr><td class="u-nowrap">${esc(e.date || e.booking_date || "")}</td>${who}
      <td class="decoded-desc" title="${esc(e.locator || "")}">${esc(e.description || e.counterparty || "")} ${flags}</td>
      <td class="num u-nowrap">${esc(fmtDecimal(e.amount))} ${esc(e.currency)}</td>
      ${balances ? `<td class="num u-nowrap">${e.running_balance == null ? "" : esc(fmtDecimal(e.running_balance))}</td>` : ""}</tr>`;
  }).join("");
}

export async function loadDecodedView(host, docId, { seq }) {
  const url = (offset) => `/api/documents/${encodeURIComponent(docId)}/extraction?${ledgerParam()}&limit=200&offset=${offset}`;
  const data = await api(url(0));
  if (seq !== state.renderSeq) return;
  const labels = new Map((data.accounts || []).map((a) => [a.ref, a.label || a.ref]));
  const balances = data.entries.some((e) => e.running_balance != null);
  const table = data.entry_count
    ? `<div class="sheet-grid-wrap"><table class="sheet-grid decoded-table"><thead><tr><th>Date</th>${labels.size > 1 ? "<th>Account</th>" : ""}<th>Description</th><th class="num">Amount</th>${balances ? `<th class="num">Balance</th>` : ""}</tr></thead><tbody></tbody></table></div>
       <div class="load-more-row"><span class="acct-meta" id="decoded-count"></span> <button type="button" class="btn btn-xs hidden" id="decoded-more">Load more</button></div>`
    : "";
  const notes = (data.notes || []).length
    ? `<details><summary class="acct-meta">Notes from decoding · ${data.notes.length}</summary><ul>${data.notes.map((n) => `<li class="acct-meta">${esc(typeof n === "string" ? n : JSON.stringify(n))}</li>`).join("")}</ul></details>`
    : "";
  host.innerHTML = `${decodedSummaryHtml(data)}${table}${notes}
    ${data.entry_count ? `<div class="acct-meta">Read by software from the original, which stays the record.</div>` : ""}`;
  if (!data.entry_count) return;
  const body = host.querySelector("tbody");
  const more = host.querySelector("#decoded-more");
  let shown = 0;
  let next = null;
  const append = (page) => {
    body.insertAdjacentHTML("beforeend", decodedRowsHtml(page.entries, { labels, balances }));
    shown += page.entries.length;
    next = page.next_offset;
    host.querySelector("#decoded-count").textContent = `${shown.toLocaleString()} of ${page.entry_count.toLocaleString()} entries`;
    more.classList.toggle("hidden", next == null);
  };
  append(data);
  more.addEventListener("click", async () => {
    more.disabled = true;
    try {
      const page = await api(url(next));
      if (seq === state.renderSeq) append(page);
    } finally {
      more.disabled = false;
    }
  });
}
