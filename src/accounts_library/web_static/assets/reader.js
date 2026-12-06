import {
  api,
  debounce,
  esc,
  fmtBytes,
  fmtChannel,
  fmtFamily,
  fmtPeriod,
  fmtRole,
  fmtScope,
  fmtShortDate,
  formatPreviewCell,
  highlightTermHtml,
  hooks,
  humanizeDocTitle,
  isUnmappedAccount,
  ledgerParam,
  parseNumericForSort,
  pickBalanceColumns,
  pickJsonColumns,
  renderGfmSafe,
  renderRedlineDiffHtml,
  showToast,
  state,
} from "./core.js";

export function renderSpreadsheetPreview(container, docId, initialData, rawUrl) {
  let activeSheet = initialData.active_sheet || 0;
  let sheets = initialData.sheets || [];
  let preamble = initialData.preamble || [];
  let headers = initialData.headers || [];
  let numericCols = initialData.numeric_cols || [];
  let loadedRows = [...(initialData.rows || [])];
  let totalRows = initialData.total_rows || loadedRows.length;
  let hasMore = Boolean(initialData.has_more);
  let limit = initialData.limit || 250;
  let filterQuery = "";
  let sortCol = -1;
  let sortDir = 1;
  let wrapText = false;

  let sheetReqSeq = 0;

  function renderGrid() {
    const q = filterQuery.trim().toLowerCase();
    let indexed = loadedRows.map((row, idx) => ({ row, num: idx + 1 }));
    if (q) {
      indexed = indexed.filter(({ row }) => row.some((cell) => String(cell ?? "").toLowerCase().includes(q)));
    }
    if (sortCol >= 0 && sortCol < headers.length) {
      const isNum = Boolean(numericCols[sortCol]);
      indexed.sort((a, b) => {
        const av = a.row[sortCol] ?? "";
        const bv = b.row[sortCol] ?? "";
        if (isNum) {
          const an = parseNumericForSort(av);
          const bn = parseNumericForSort(bv);
          if (an !== null && bn !== null) return (an - bn) * sortDir;
          if (an !== null) return -1;
          if (bn !== null) return 1;
        }
        return String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: "base" }) * sortDir;
      });
    }

    const sheetTabsHtml = sheets.length > 1
      ? `<div class="sheet-tabs" role="tablist">${sheets.map((s, idx) =>
          `<button type="button" class="sheet-tab${idx === activeSheet ? " active" : ""}" data-sheet-idx="${idx}" role="tab" aria-selected="${idx === activeSheet ? "true" : "false"}">${esc(s.name)} <span class="acct-meta">(${esc(s.row_count)})</span></button>`
        ).join("")}</div>`
      : "";

    const preambleHtml = preamble.length
      ? `<div class="preview-preamble">${preamble.map((line) => `<div class="preview-preamble-line">${esc(line)}</div>`).join("")}</div>`
      : "";

    const countLabel = q
      ? `${indexed.length} matching (of ${loadedRows.length} loaded · ${totalRows} total)`
      : `Showing ${loadedRows.length} of ${totalRows} rows`;

    container.innerHTML = `
      <div class="preview-stage">
        ${sheetTabsHtml}
        ${preambleHtml}
        <div class="preview-controls">
          <div class="preview-controls-left">
            <input type="search" class="preview-filter-input" id="sheet-filter-input" placeholder="Filter loaded rows…" value="${esc(filterQuery)}" />
            <span class="acct-meta">${esc(countLabel)}</span>
          </div>
          <div class="preview-controls-right">
            ${sortCol >= 0 ? `<button type="button" class="btn btn-xs" id="sheet-reset-sort">Reset sort</button>` : ""}
            <button type="button" class="btn btn-xs${wrapText ? " btn-active" : ""}" id="sheet-wrap-toggle" aria-pressed="${wrapText ? "true" : "false"}">${wrapText ? "Unwrap" : "Wrap text"}</button>
            <button type="button" class="btn btn-xs" id="sheet-copy-csv" title="Copy visible rows as CSV">Copy CSV</button>
          </div>
        </div>
        ${headers.length
          ? `<div class="sheet-grid-wrap">
              <table class="sheet-grid${wrapText ? " wrap-cells" : ""}">
                <thead>
                  <tr>
                    <th class="row-num">#</th>
                    ${headers.map((h, idx) => {
                      const arrow = sortCol === idx ? (sortDir > 0 ? " ▲" : " ▼") : "";
                      return `<th class="sortable${numericCols[idx] ? " num" : ""}${sortCol === idx ? " sorted" : ""}" data-sort-col="${idx}" title="Click to sort">${esc(h)}${arrow}</th>`;
                    }).join("")}
                  </tr>
                </thead>
                <tbody>
                  ${indexed.length
                    ? indexed.map(({ row, num }) =>
                        `<tr><td class="row-num">${num}</td>${headers.map((_, cIdx) => {
                          const val = row[cIdx] ?? "";
                          const isNum = Boolean(numericCols[cIdx]);
                          const parsedNum = isNum ? parseNumericForSort(val) : null;
                          const negCls = parsedNum !== null && parsedNum < 0 ? " cell-neg" : "";
                          return `<td class="copy-cell${isNum ? " num" : ""}${negCls}" data-copy-val="${esc(val)}" title="${esc(val ? `${val} (click to copy)` : "")}">${esc(val)}</td>`;
                        }).join("")}</tr>`
                      ).join("")
                    : `<tr><td colspan="${headers.length + 1}" class="acct-meta u-empty-cell">No rows match filter.</td></tr>`}
                </tbody>
              </table>
            </div>`
          : `<div class="loading">This sheet has no tabular rows.</div>`}
        ${hasMore
          ? `<div class="preview-footer">
              <span>Showing first ${loadedRows.length} of ${totalRows} rows.</span>
              <button type="button" class="btn btn-xs" id="sheet-load-more">Load next ${Math.min(limit, totalRows - loadedRows.length)} rows</button>
            </div>`
          : ""}
      </div>`;

    const filterInput = container.querySelector("#sheet-filter-input");
    filterInput?.addEventListener("input", (ev) => {
      const pos = ev.target.selectionStart;
      filterQuery = ev.target.value;
      renderGrid();
      const nextInput = container.querySelector("#sheet-filter-input");
      if (nextInput) {
        nextInput.focus();
        if (typeof pos === "number") nextInput.setSelectionRange(pos, pos);
      }
    });
    container.querySelector("#sheet-reset-sort")?.addEventListener("click", () => {
      sortCol = -1;
      sortDir = 1;
      renderGrid();
    });
    container.querySelector("#sheet-wrap-toggle")?.addEventListener("click", () => {
      wrapText = !wrapText;
      renderGrid();
    });
    container.querySelector("#sheet-copy-csv")?.addEventListener("click", async () => {
      const csvEsc = (v) => {
        const s = String(v ?? "");
        return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
      };
      const lines = [headers.map(csvEsc).join(","), ...indexed.map(({ row }) => headers.map((_, i) => csvEsc(row[i] ?? "")).join(","))];
      try {
        await navigator.clipboard.writeText(lines.join("\n"));
        showToast(`Copied ${indexed.length} rows as CSV.`);
      } catch {
        showToast("Clipboard copy unavailable.");
      }
    });
    container.querySelectorAll("td.copy-cell").forEach((td) => {
      td.addEventListener("click", async () => {
        const val = td.dataset.copyVal || "";
        if (!val) return;
        try {
          await navigator.clipboard.writeText(val);
          showToast(`Copied: ${val.length > 48 ? `${val.slice(0, 48)}…` : val}`);
        } catch {
          showToast("Clipboard copy unavailable.");
        }
      });
    });
    container.querySelectorAll("th[data-sort-col]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = Number(th.dataset.sortCol);
        if (sortCol === col) sortDir = -sortDir;
        else { sortCol = col; sortDir = 1; }
        renderGrid();
      });
    });
    const docSeq = state.renderSeq;
    container.querySelectorAll("[data-sheet-idx]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nextIdx = Number(btn.dataset.sheetIdx);
        if (nextIdx === activeSheet) return;
        const mySeq = ++sheetReqSeq;
        btn.disabled = true;
        try {
          const next = await api(`/api/documents/${encodeURIComponent(docId)}/preview?${ledgerParam()}&sheet=${nextIdx}&offset=0&limit=${limit}`);
          if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
          activeSheet = next.active_sheet || nextIdx;
          sheets = next.sheets || sheets;
          preamble = next.preamble || [];
          headers = next.headers || [];
          numericCols = next.numeric_cols || [];
          loadedRows = [...(next.rows || [])];
          totalRows = next.total_rows || loadedRows.length;
          hasMore = Boolean(next.has_more);
          filterQuery = "";
          sortCol = -1;
          renderGrid();
        } catch (err) {
          if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
          showToast(`Sheet load failed: ${err.message}`);
          btn.disabled = false;
        }
      });
    });
    container.querySelector("#sheet-load-more")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const mySeq = ++sheetReqSeq;
      btn.disabled = true;
      btn.textContent = "Loading…";
      try {
        const next = await api(`/api/documents/${encodeURIComponent(docId)}/preview?${ledgerParam()}&sheet=${activeSheet}&offset=${loadedRows.length}&limit=${limit}`);
        if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
        loadedRows.push(...(next.rows || []));
        totalRows = next.total_rows || loadedRows.length;
        hasMore = Boolean(next.has_more);
        renderGrid();
      } catch (err) {
        if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
        showToast(`Load more failed: ${err.message}`);
        btn.disabled = false;
        btn.textContent = "Load more";
      }
    });
  }

  renderGrid();
}

export function buildJsonTreeElement(value, keyName, depth, maxAutoDepth = 2) {
  const keyPrefix = keyName !== null ? `<span class="json-key">"${esc(keyName)}"</span>: ` : "";
  if (value === null) {
    const div = document.createElement("div");
    div.className = "json-line";
    div.innerHTML = `${keyPrefix}<span class="json-null">null</span>`;
    return div;
  }
  const t = typeof value;
  if (t === "string") {
    const div = document.createElement("div");
    div.className = "json-line";
    if (value.length > 200) {
      const previewStr = value.slice(0, 96);
      div.dataset.fullText = `${keyName ?? ""} ${value}`.toLowerCase();
      const strSpan = document.createElement("span");
      strSpan.className = "json-str";
      strSpan.textContent = `"${previewStr}…"`;
      const metaSpan = document.createElement("span");
      metaSpan.className = "json-meta";
      metaSpan.textContent = `(${value.length.toLocaleString()} chars)`;
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "json-str-toggle";
      toggleBtn.textContent = "Expand";
      let expanded = false;
      toggleBtn.addEventListener("click", () => {
        expanded = !expanded;
        strSpan.textContent = expanded ? `"${value}"` : `"${previewStr}…"`;
        toggleBtn.textContent = expanded ? "Collapse" : "Expand";
      });
      if (keyPrefix) {
        const kWrap = document.createElement("span");
        kWrap.innerHTML = keyPrefix;
        div.appendChild(kWrap);
      }
      div.appendChild(strSpan);
      div.appendChild(document.createTextNode(" "));
      div.appendChild(metaSpan);
      div.appendChild(document.createTextNode(" "));
      div.appendChild(toggleBtn);
      return div;
    }
    div.innerHTML = `${keyPrefix}<span class="json-str">"${esc(value)}"</span>`;
    return div;
  }
  if (t === "number") {
    const div = document.createElement("div");
    div.className = "json-line";
    div.innerHTML = `${keyPrefix}<span class="json-num">${esc(String(value))}</span>`;
    return div;
  }
  if (t === "boolean") {
    const div = document.createElement("div");
    div.className = "json-line";
    div.innerHTML = `${keyPrefix}<span class="json-bool">${value ? "true" : "false"}</span>`;
    return div;
  }

  const isArr = Array.isArray(value);
  const entries = isArr ? value.map((v, idx) => [String(idx), v]) : Object.entries(value);
  if (!entries.length) {
    const div = document.createElement("div");
    div.className = "json-line";
    div.innerHTML = `${keyPrefix}<span class="json-meta">${isArr ? "[]" : "{}"}</span>`;
    return div;
  }

  const details = document.createElement("details");
  details.className = "json-details";
  const shouldOpen = depth < maxAutoDepth;
  if (shouldOpen) details.open = true;

  const summary = document.createElement("summary");
  summary.innerHTML = `${keyPrefix}<span class="json-meta">${isArr ? `[${entries.length} ${entries.length === 1 ? "item" : "items"}]` : `{${entries.length} ${entries.length === 1 ? "key" : "keys"}}`}</span>`;
  details.appendChild(summary);

  const body = document.createElement("div");
  body.className = depth === 0 ? "json-node json-root" : "json-node";
  details.appendChild(body);

  let rendered = false;
  const populate = () => {
    if (rendered) return;
    rendered = true;
    const frag = document.createDocumentFragment();
    for (const [k, v] of entries) {
      frag.appendChild(buildJsonTreeElement(v, isArr ? null : k, depth + 1, maxAutoDepth));
    }
    body.appendChild(frag);
  };

  details._populate = populate;
  if (shouldOpen) populate();
  details.addEventListener("toggle", () => {
    if (details.open) populate();
  });
  return details;
}

export function expandJsonTree(root, cap = 500) {
  if (!root) return;
  let expanded = 0;
  let progress = true;
  while (progress && expanded < cap) {
    progress = false;
    for (const d of root.querySelectorAll("details.json-details")) {
      if (expanded >= cap) break;
      if (!d.open || !d.dataset.jsonPopulated) {
        d._populate?.();
        d.dataset.jsonPopulated = "1";
        if (!d.open) {
          d.open = true;
          expanded += 1;
        }
        progress = true;
      }
    }
  }
}

export function renderJsonPreview(container, docId, preview, rawUrl) {
  const hasSummary = Boolean(preview.summary && ((preview.summary.balances || []).length || (preview.summary.transactions || []).length));
  let subMode = hasSummary ? "summary" : "tree";
  let loadedTxs = [...(preview.summary?.transactions || [])];
  let totalTxs = preview.summary?.total_transactions || loadedTxs.length;
  let hasMoreTxs = Boolean(preview.summary?.has_more);
  let treeQuery = "";
  let summaryQuery = "";
  const limit = preview.summary?.limit || 250;

  let jsonLoadSeq = 0;

  function renderView() {
    const subToggleHtml = hasSummary
      ? `<div class="reader-mode-toggle" role="group" aria-label="JSON view">
          <button type="button" class="${subMode === "summary" ? "active" : ""}" data-json-sub="summary">Summary</button>
          <button type="button" class="${subMode === "tree" ? "active" : ""}" data-json-sub="tree">JSON Tree</button>
        </div>`
      : "";

    if (subMode === "summary" && preview.summary) {
      const bals = preview.summary.balances || [];
      const balCols = pickBalanceColumns(bals);
      const balTable = bals.length && balCols.length
        ? `<div class="data-card u-card-compact">
            <div class="synci-bal-wrap"><table class="sheet-grid"><thead><tr>${balCols.map((c) => {
              const isNum = c === "amount";
              return `<th${isNum ? ' class="num"' : ""}>${esc(c.replace(/_/g, " "))}</th>`;
            }).join("")}</tr></thead><tbody>${bals.map((b) =>
              `<tr>${balCols.map((c) => {
                const raw = formatPreviewCell(b[c]);
                const isNum = c === "amount";
                const n = isNum ? parseNumericForSort(raw) : null;
                const negCls = n !== null && n < 0 ? " cell-neg" : "";
                return `<td class="${isNum ? "num" : ""}${negCls}">${esc(raw)}</td>`;
              }).join("")}</tr>`
            ).join("")}</tbody></table></div>
          </div>`
        : "";
      const txCols = pickJsonColumns(loadedTxs);
      const txNumCols = txCols.map((c) => /amount|balance|total|price|qty|quantity|fee/i.test(c));
      const sq = summaryQuery.trim().toLowerCase();
      const visibleTxs = sq
        ? loadedTxs
            .map((t, idx) => ({ t, num: idx + 1 }))
            .filter(({ t }) => txCols.some((c) => formatPreviewCell(t[c]).toLowerCase().includes(sq)))
        : loadedTxs.map((t, idx) => ({ t, num: idx + 1 }));
      const txTable = loadedTxs.length
        ? `<div class="sheet-grid-wrap"><table class="sheet-grid"><thead><tr><th class="row-num">#</th>${txCols.map((c, cIdx) => `<th${txNumCols[cIdx] ? ' class="num"' : ""}>${esc(c.replace(/_/g, " "))}</th>`).join("")}</tr></thead><tbody>${visibleTxs.length
            ? visibleTxs.map(({ t, num }) =>
                `<tr><td class="row-num">${num}</td>${txCols.map((c, cIdx) => {
                  const val = formatPreviewCell(t[c]);
                  const isNum = txNumCols[cIdx];
                  const n = isNum ? parseNumericForSort(val) : null;
                  const negCls = n !== null && n < 0 ? " cell-neg" : "";
                  return `<td class="${isNum ? "num" : ""}${negCls}" title="${esc(val)}">${esc(val)}</td>`;
                }).join("")}</tr>`
              ).join("")
            : `<tr><td colspan="${txCols.length + 1}" class="acct-meta u-empty-cell">No transactions match filter.</td></tr>`}</tbody></table></div>`
        : `<div class="acct-meta">No transaction rows in this JSON snapshot.</div>`;

      const txMeta = sq
        ? `${visibleTxs.length} matching (of ${loadedTxs.length} loaded · ${totalTxs} total)`
        : `${fmtBytes(preview.byte_size)}${totalTxs ? ` · ${totalTxs} transactions` : ""}`;

      container.innerHTML = `
        <div class="preview-stage">
          <div class="preview-controls">
            <div class="preview-controls-left">
              ${subToggleHtml}
              ${loadedTxs.length ? `<input type="search" class="preview-filter-input" id="json-summary-filter" placeholder="Filter transactions…" value="${esc(summaryQuery)}" />` : ""}
              <span class="acct-meta">${esc(txMeta)}</span>
            </div>
            <div class="preview-controls-right">
              <button type="button" class="btn btn-xs" id="json-copy-btn">Copy JSON</button>
            </div>
          </div>
          ${balTable}
          ${txTable}
          ${hasMoreTxs
            ? `<div class="preview-footer">
                <span>Showing first ${loadedTxs.length} of ${totalTxs} transactions.</span>
                <button type="button" class="btn btn-xs" id="json-load-more">Load next ${Math.min(limit, totalTxs - loadedTxs.length)} rows</button>
              </div>`
            : ""}
        </div>`;

      container.querySelector("#json-summary-filter")?.addEventListener("input", (ev) => {
        const pos = ev.target.selectionStart;
        summaryQuery = ev.target.value;
        renderView();
        const nextInput = container.querySelector("#json-summary-filter");
        if (nextInput) {
          nextInput.focus();
          if (typeof pos === "number") nextInput.setSelectionRange(pos, pos);
        }
      });
    } else {
      const truncBanner = preview.truncated
        ? `<div class="proof-banner"><span>Large JSON (${esc(fmtBytes(preview.byte_size))}) — showing first 256 KiB excerpt. Download the file for full contents.</span></div>`
        : "";
      container.innerHTML = `
        <div class="preview-stage">
          <div class="preview-controls">
            <div class="preview-controls-left">
              ${subToggleHtml}
              ${!preview.truncated ? `<input type="search" class="preview-filter-input" id="json-tree-filter" placeholder="Search keys or values…" value="${esc(treeQuery)}" />` : ""}
              <span class="acct-meta" id="json-match-meta">${esc(fmtBytes(preview.byte_size))}</span>
            </div>
            <div class="preview-controls-right">
              ${!preview.truncated ? `<button type="button" class="btn btn-xs" id="json-expand-all">Expand all</button><button type="button" class="btn btn-xs" id="json-collapse-all">Collapse all</button>` : ""}
              <button type="button" class="btn btn-xs" id="json-copy-btn">Copy JSON</button>
            </div>
          </div>
          ${truncBanner}
          <div class="json-tree-wrap" id="json-tree-host"></div>
        </div>`;

      const host = container.querySelector("#json-tree-host");
      if (host) {
        if (preview.truncated) {
          host.innerHTML = `<pre class="json-raw-pre">${esc(preview.pretty_sample || "")}</pre>`;
        } else {
          host.appendChild(buildJsonTreeElement(preview.data, null, 0, 2));
        }
      }
      const applyTreeFilter = (rawQ) => {
        if (!host || preview.truncated) return;
        const q = rawQ.trim().toLowerCase();
        const meta = container.querySelector("#json-match-meta");
        host.querySelectorAll(".json-hit").forEach((el) => el.classList.remove("json-hit"));
        if (!q) {
          if (meta) meta.textContent = fmtBytes(preview.byte_size);
          return;
        }
        // Synchronously populate & expand lazy nodes up to a safe cap so search finds nested fields
        expandJsonTree(host, 600);
        let hits = 0;
        let firstHit = null;
        host.querySelectorAll(".json-line, .json-details > summary").forEach((el) => {
          const hay = (el.dataset.fullText || el.textContent || "").toLowerCase();
          if (hay.includes(q)) {
            el.classList.add("json-hit");
            hits += 1;
            if (!firstHit) firstHit = el;
            let parent = el.parentElement;
            while (parent && parent !== host) {
              if (parent.tagName === "DETAILS") parent.open = true;
              parent = parent.parentElement;
            }
          }
        });
        if (meta) meta.textContent = `${hits} match${hits === 1 ? "" : "es"} · ${fmtBytes(preview.byte_size)}`;
        firstHit?.scrollIntoView({ behavior: "smooth", block: "center" });
      };
      const debouncedTreeFilter = debounce((q) => applyTreeFilter(q), 120);
      container.querySelector("#json-tree-filter")?.addEventListener("input", (ev) => {
        treeQuery = ev.target.value;
        debouncedTreeFilter(treeQuery);
      });
      container.querySelector("#json-expand-all")?.addEventListener("click", () => {
        expandJsonTree(host, 500);
      });
      container.querySelector("#json-collapse-all")?.addEventListener("click", () => {
        host?.querySelectorAll("details.json-details").forEach((d, idx) => { d.open = idx === 0; });
      });
    }

    const docSeq = state.renderSeq;
    container.querySelector("#json-copy-btn")?.addEventListener("click", async () => {
      try {
        const text = preview.truncated ? (preview.pretty_sample || "") : JSON.stringify(preview.data, null, 2);
        await navigator.clipboard.writeText(text);
        showToast("JSON copied to clipboard.");
      } catch {
        showToast("Clipboard copy unavailable.");
      }
    });

    container.querySelectorAll("[data-json-sub]").forEach((btn) => {
      btn.addEventListener("click", () => {
        subMode = btn.dataset.jsonSub;
        renderView();
      });
    });
    container.querySelector("#json-load-more")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const mySeq = ++jsonLoadSeq;
      btn.disabled = true;
      btn.textContent = "Loading…";
      try {
        const next = await api(`/api/documents/${encodeURIComponent(docId)}/preview?${ledgerParam()}&offset=${loadedTxs.length}&limit=${limit}`);
        if (docSeq !== state.renderSeq || mySeq !== jsonLoadSeq) return;
        loadedTxs.push(...(next.summary?.transactions || []));
        totalTxs = next.summary?.total_transactions || loadedTxs.length;
        hasMoreTxs = Boolean(next.summary?.has_more);
        renderView();
      } catch (err) {
        if (docSeq !== state.renderSeq || mySeq !== jsonLoadSeq) return;
        showToast(`Load more failed: ${err.message}`);
        btn.disabled = false;
        btn.textContent = "Load more";
      }
    });
  }

  renderView();
}

export async function openDocument(docId, push = false, highlightTerm = "", proofMeta = null) {
  const seq = ++state.renderSeq;
  state.activeDocId = docId;
  const qp = new URLSearchParams();
  if (highlightTerm) qp.set("highlight", highlightTerm);
  if (proofMeta?.label) qp.set("proof_label", proofMeta.label);
  if (proofMeta?.period) qp.set("proof_period", proofMeta.period);
  const qs = qp.toString();
  if (push) history.pushState({ docId }, "", `/d/${encodeURIComponent(docId)}${qs ? `?${qs}` : ""}`);
  const pane = document.getElementById("main-pane");
  pane.innerHTML = `<div class="loading">Loading document…</div>`;
  let data;
  try {
    data = await api(`/api/documents/${encodeURIComponent(docId)}?${ledgerParam()}`);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    pane.innerHTML = `<div class="loading">Unable to load document: ${esc(err.message)}</div>`;
    return;
  }
  if (seq !== state.renderSeq) return;
  const doc = data.document;
  const sections = data.sections || [];
  const prevId = data.previous_document_id;
  const rawUrl = `/api/documents/${encodeURIComponent(docId)}/raw?${ledgerParam()}`;
  const mimeLower = String(doc.source_mime || "").toLowerCase();
  const fnameLower = String(doc.filename || "").toLowerCase();
  const isPdf = mimeLower.includes("pdf") || fnameLower.endsWith(".pdf");
  const isImage =
    ["image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"].includes(mimeLower) ||
    /\.(png|jpe?g|webp|gif)$/i.test(fnameLower);
  const isSpreadsheet =
    ["text/csv", "application/vnd.ms-excel", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"].includes(mimeLower) ||
    /\.(csv|xlsx?)$/i.test(fnameLower);
  const isJson = mimeLower === "application/json" || fnameLower.endsWith(".json");
  const hasStructuredPreview = isSpreadsheet || isJson;

  const hasOutlineSections = !isImage && sections.length > 1;
  const outlineHtml = hasOutlineSections
    ? sections.map((s, idx) => {
        const label = s.title || s.locator || `Section ${idx + 1}`;
        return `<button type="button" data-sec="sec-${idx}" title="${esc(label)}">${esc(label)}</button>`;
      }).join("")
    : "";

  const totalSectionChars = sections.reduce((sum, s) => sum + String(s.markdown || "").length, 0);
  const lazySections = sections.length > 3 && totalSectionChars > 60000;
  const needleLower = highlightTerm.trim().toLowerCase();
  const safeHighlightRe = needleLower.length >= 2
    ? new RegExp(`(>[^<]*?)(${esc(highlightTerm.trim()).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi")
    : null;

  const renderSectionHtml = (sec, { capRows = lazySections ? 250 : Infinity } = {}) => {
    let html = renderGfmSafe(sec.markdown, { maxTableRows: capRows });
    if (safeHighlightRe) html = html.replace(safeHighlightRe, `$1<mark class="proof-mark hit-mark">$2</mark>`);
    return html;
  };

  let bodyHtml = "";
  if (sections.length) {
    if (lazySections) {
      bodyHtml = sections.map((s, idx) => {
        const label = s.title || s.locator || `Section ${idx + 1}`;
        const approxLines = Math.max(0, String(s.markdown || "").split("\n").length - 2);
        const matchesHighlight = Boolean(needleLower && String(s.markdown || "").toLowerCase().includes(needleLower));
        const openNow = idx < 2 || matchesHighlight;
        return `<section id="sec-${idx}"><details class="lazy-sec" data-sec-idx="${idx}"${openNow ? " open" : ""}>
          <summary><span>${esc(label)}</span><span class="acct-meta">${approxLines.toLocaleString()} lines</span></summary>
          <div class="lazy-sec-body" data-rendered="${openNow ? "1" : "0"}">${openNow ? renderSectionHtml(s) : `<div class="loading">Click to render section…</div>`}</div>
        </details></section>`;
      }).join("");
    } else {
      bodyHtml = sections.map((s, idx) => `<section id="sec-${idx}" data-sec-idx="${idx}"><h3>${esc(s.title || s.locator)}</h3>${renderSectionHtml(s)}</section>`).join("");
    }
  } else {
    bodyHtml = isPdf || isImage || hasStructuredPreview
      ? `<div class="loading">No extracted text; switch to Preview or download the raw file.</div>`
      : `<div class="loading">No extracted text; download raw artifact above.</div>`;
  }

  // Preview-first default for all visual/structured formats unless arriving via search/proof highlight.
  let defaultMode = "text";
  if (!(highlightTerm && sections.length)) {
    if (isPdf) defaultMode = "pdf";
    else if (isImage) defaultMode = "image";
    else if (hasStructuredPreview) defaultMode = "preview";
  }

  const canToggle = (isPdf || isImage || hasStructuredPreview) && sections.length > 0;
  const previewTabLabel = isPdf ? "Original PDF" : isImage ? "Original Image" : isSpreadsheet ? "Spreadsheet" : "JSON Preview";
  const textTabLabel = isImage ? "OCR Text" : "Extracted Text";
  const previewModeKey = isPdf ? "pdf" : isImage ? "image" : "preview";
  const ocrFailedBadge = doc.parse_status === "failed" && sections.length === 0
    ? `<span class="badge warn" title="Text extraction failed; viewing original file">OCR failed</span>`
    : "";

  const imageStageHtml = `<div class="image-stage">
    <img id="doc-image" class="doc-image" src="${esc(rawUrl)}" alt="${esc(doc.filename)}" title="Click to toggle 100% zoom" />
    <div class="acct-meta">Click image to zoom · ${esc(doc.filename)} (${esc(fmtBytes(doc.source_bytes))})</div>
  </div>`;

  const proofBannerHtml = proofMeta?.label
    ? `<div class="proof-banner"><span><b>Audit citation:</b> ${esc(proofMeta.label)}${proofMeta.period ? ` · ${esc(proofMeta.period)}` : ""}${highlightTerm ? ` · <code>${esc(highlightTerm)}</code>` : ""}</span><span class="acct-meta">Press <b>n</b> / <b>p</b> to jump matches</span></div>`
    : "";

  const showOutlineNow = hasOutlineSections && defaultMode === "text";

  pane.innerHTML = `
    <div class="reader-toolbar">
      <div class="toolbar-row reader-toolbar-title">
        <button type="button" class="btn btn-xs" id="back-btn">← Back</button>
        <b class="reader-title" title="${esc(humanizeDocTitle(doc))}">${esc(humanizeDocTitle(doc))}</b>
        <span class="badge info">${esc(fmtFamily(doc.artifact_family))}</span>
        <span class="badge">${esc(fmtScope(doc.owner_scope))}</span>
        ${ocrFailedBadge}
        <span class="acct-meta reader-meta-inline">${esc(doc.account_id)} · ${esc(fmtPeriod(doc, "Undated"))}</span>
      </div>
      <div class="toolbar-row reader-toolbar-actions">
        ${canToggle ? `<div class="reader-mode-toggle" role="group" aria-label="Document view mode">
          <button type="button" class="${defaultMode === previewModeKey ? "active" : ""}" data-reader-mode="${previewModeKey}">${previewTabLabel}</button>
          <button type="button" class="${defaultMode === "text" ? "active" : ""}" data-reader-mode="text">${textTabLabel}</button>
        </div>` : ""}
        <button type="button" class="btn btn-xs" id="move-doc-btn">Move / Reclassify</button>
        <a class="btn btn-xs" href="${esc(rawUrl)}" target="_blank" rel="noopener">Download</a>
        ${prevId ? `<button type="button" class="btn btn-xs" id="diff-btn">Redline vs Previous</button>` : ""}
      </div>
    </div>
    ${proofBannerHtml}
    <div id="reader-layout" class="reader-layout${showOutlineNow ? "" : " no-outline"}">
      ${hasOutlineSections ? `<nav id="reader-outline" class="outline${showOutlineNow ? "" : " hidden"}" aria-label="Document sections">${outlineHtml}</nav>` : ""}
      <article id="reader-body">
        ${isImage ? `<div id="reader-image-view" class="${defaultMode === "image" ? "" : "hidden"}">${imageStageHtml}</div>` : ""}
        ${isPdf ? `<div id="reader-pdf-view" class="${defaultMode === "pdf" ? "" : "hidden"}"><iframe class="pdf-frame" ${defaultMode === "pdf" ? `src="${esc(rawUrl)}"` : `data-src="${esc(rawUrl)}"`} title="${esc(doc.filename)}"></iframe></div>` : ""}
        ${hasStructuredPreview ? `<div id="reader-preview-view" class="${defaultMode === "preview" ? "" : "hidden"}"><div class="loading">Loading preview…</div></div>` : ""}
        <div id="reader-text-view" class="${defaultMode === "text" ? "" : "hidden"}">${bodyHtml}</div>
        <div id="diff-drawer" class="diff-drawer hidden"></div>
      </article>
    </div>`;

  let previewLoaded = false;
  async function ensureStructuredPreviewLoaded() {
    if (!hasStructuredPreview || previewLoaded) return;
    previewLoaded = true;
    const host = document.getElementById("reader-preview-view");
    if (!host) return;
    try {
      const prev = await api(`/api/documents/${encodeURIComponent(docId)}/preview?${ledgerParam()}`);
      if (seq !== state.renderSeq) return;
      if (prev.kind === "table") {
        renderSpreadsheetPreview(host, docId, prev, rawUrl);
      } else if (prev.kind === "json") {
        renderJsonPreview(host, docId, prev, rawUrl);
      } else {
        host.innerHTML = `<div class="loading">Preview unavailable for this file. Switch to Extracted Text or Download.</div>`;
      }
    } catch (err) {
      if (seq !== state.renderSeq) return;
      host.innerHTML = `<div class="loading">Could not render preview (${esc(err.message)}). Switch to Extracted Text or Download.</div>`;
    }
  }

  if (defaultMode === "preview") {
    ensureStructuredPreviewLoaded();
  }

  document.getElementById("move-doc-btn")?.addEventListener("click", () => {
    hooks.openMoveDocumentModal(doc);
  });

  document.getElementById("back-btn").addEventListener("click", () => {
    state.activeDocId = null;
    state.tab = "documents";
    if (state.triageMode || String(doc.account_id || "").startsWith("unmapped:")) {
      hooks.openTriageWorkspace(true);
      return;
    }
    if (!state.selectedAccountId && doc.account_id) {
      state.selectedAccountId = doc.account_id;
    }
    syncTabs();
    hooks.renderRail();
    hooks.pushAccountUrl();
    hooks.renderCurrentWorkspace();
  });
  document.getElementById("doc-image")?.addEventListener("click", (ev) => {
    const zoomed = ev.currentTarget.classList.toggle("zoomed");
    ev.currentTarget.closest(".image-stage")?.classList.toggle("is-zoomed", zoomed);
  });
  if (canToggle) {
    pane.querySelectorAll("[data-reader-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.dataset.readerMode;
        pane.querySelectorAll("[data-reader-mode]").forEach((b) => b.classList.toggle("active", b === btn));
        const textView = document.getElementById("reader-text-view");
        const pdfView = document.getElementById("reader-pdf-view");
        const imgView = document.getElementById("reader-image-view");
        const previewView = document.getElementById("reader-preview-view");
        const outlineEl = document.getElementById("reader-outline");
        const layoutEl = document.getElementById("reader-layout");

        textView?.classList.toggle("hidden", mode !== "text");
        pdfView?.classList.toggle("hidden", mode !== "pdf");
        imgView?.classList.toggle("hidden", mode !== "image");
        previewView?.classList.toggle("hidden", mode !== "preview");

        const showOutline = hasOutlineSections && mode === "text";
        outlineEl?.classList.toggle("hidden", !showOutline);
        layoutEl?.classList.toggle("no-outline", !showOutline);

        if (mode === "pdf") {
          const frame = pdfView?.querySelector("iframe");
          if (frame && !frame.getAttribute("src")) frame.setAttribute("src", frame.dataset.src || "");
        } else if (mode === "preview") {
          ensureStructuredPreviewLoaded();
        }
      });
    });
  }
  const bindExpandTableButtons = (rootEl, secIdx) => {
    rootEl.querySelectorAll("[data-expand-sec-table]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sec = sections[secIdx];
        if (!sec) return;
        rootEl.innerHTML = renderSectionHtml(sec, { capRows: Infinity });
      });
    });
  };
  const ensureLazySectionRendered = (detailsEl) => {
    if (!detailsEl) return;
    const bodyEl = detailsEl.querySelector(".lazy-sec-body");
    const idx = Number(detailsEl.dataset.secIdx);
    if (!bodyEl || bodyEl.dataset.rendered === "1" || Number.isNaN(idx) || !sections[idx]) return;
    bodyEl.dataset.rendered = "1";
    bodyEl.innerHTML = renderSectionHtml(sections[idx]);
    bindExpandTableButtons(bodyEl, idx);
  };
  pane.querySelectorAll("details.lazy-sec").forEach((d) => {
    const idx = Number(d.dataset.secIdx);
    const bodyEl = d.querySelector(".lazy-sec-body");
    if (bodyEl && bodyEl.dataset.rendered === "1") bindExpandTableButtons(bodyEl, idx);
    d.addEventListener("toggle", () => {
      if (d.open) ensureLazySectionRendered(d);
    });
  });

  if (highlightTerm) {
    pane.querySelector(".proof-mark")?.scrollIntoView({ behavior: "smooth", block: "center" });
  }
  pane.querySelectorAll(".outline button").forEach((b) => {
    b.addEventListener("click", () => {
      const target = document.getElementById(b.dataset.sec);
      if (!target) return;
      const lazy = target.querySelector("details.lazy-sec");
      if (lazy) {
        lazy.open = true;
        ensureLazySectionRendered(lazy);
      }
      target.scrollIntoView({ behavior: "smooth" });
    });
  });
  if (prevId) {
    document.getElementById("diff-btn").addEventListener("click", async () => {
      const drawer = document.getElementById("diff-drawer");
      drawer.classList.remove("hidden");
      drawer.textContent = "Computing redline diff…";
      let diff;
      try {
        diff = await api(`/api/documents/${encodeURIComponent(docId)}/diff/${encodeURIComponent(prevId)}?${ledgerParam()}`);
      } catch (err) {
        if (seq !== state.renderSeq) return;
        drawer.textContent = `Redline diff failed: ${err.message}`;
        return;
      }
      if (seq !== state.renderSeq) return;
      drawer.innerHTML = renderRedlineDiffHtml(diff, doc, prevId);
      drawer.querySelector("#diff-close-btn")?.addEventListener("click", () => {
        drawer.classList.add("hidden");
        drawer.innerHTML = "";
      });
      drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  }
}

