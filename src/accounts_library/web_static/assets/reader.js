import {
  api,
  archiveContentsHtml,
  archiveEvidencePanelHtml,
  archiveImportStripHtml,
  archiveStripHtml,
  buildDocUrl,
  canEditLedger,
  debounce,
  archiveVersionKey,
  extractionErrorBannerHtml,
  esc,
  findVisibleArchiveVersions,
  fmtBytes,
  fmtChannel,
  fmtChannelDetail,
  fmtPeriodExact,
  fmtFamily,
  fmtPeriod,
  fmtRole,
  fmtScope,
  fmtShortDate,
  formatArchiveOriginProvider,
  formatPreviewCell,
  highlightTermHtml,
  highlightTermsInHtml,
  hooks,
  humanizeDocTitle,
  isArchiveImportDoc,
  isExplicitLedgerDenialError,
  isUnmappedAccount,
  ledgerParam,
  parseNumericForSort,
  pickBalanceColumns,
  pickJsonColumns,
  renderGfmSafe,
  stripExtractionManifest,
  renderRedlineDiffHtml,
  setPageTitle,
  showToast,
  state,
  PHONE_LAYOUT_QUERY,
  scrollHost,
} from "./core.js";
import { hasDecodedView, loadDecodedView } from "./decoded.js";

function _csvEscapeCell(v) {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function _buildTableSectionState(sec, fallbackIdx = 0) {
  const rows = [...(sec.rows || [])];
  return {
    type: "table",
    index: sec.index ?? fallbackIdx,
    title: sec.title || null,
    preamble: sec.preamble || [],
    headers: sec.headers || [],
    numericCols: sec.numeric_cols || [],
    loadedRows: rows,
    totals: sec.totals || [],
    footnotes: sec.footnotes || [],
    totalRows: sec.total_rows ?? rows.length,
    hasMore: Boolean(sec.has_more),
    limit: sec.limit || 250,
    filterQuery: "",
    sortCol: -1,
    sortDir: 1,
    wrapText: false,
  };
}

function _computeTableBlockRows(tbl) {
  const headers = tbl.headers;
  const numericCols = tbl.numericCols;
  const q = tbl.filterQuery.trim().toLowerCase();
  let indexed = tbl.loadedRows.map((row, idx) => ({ row, num: idx + 1 }));
  if (q) {
    indexed = indexed.filter(({ row }) => row.some((cell) => String(cell ?? "").toLowerCase().includes(q)));
  }
  if (tbl.sortCol >= 0 && tbl.sortCol < headers.length) {
    const isNum = Boolean(numericCols[tbl.sortCol]);
    indexed.sort((a, b) => {
      const av = a.row[tbl.sortCol] ?? "";
      const bv = b.row[tbl.sortCol] ?? "";
      if (isNum) {
        const an = parseNumericForSort(av);
        const bn = parseNumericForSort(bv);
        if (an !== null && bn !== null) return (an - bn) * tbl.sortDir;
        if (an !== null) return -1;
        if (bn !== null) return 1;
      }
      return String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: "base" }) * tbl.sortDir;
    });
  }
  const countLabel = q
    ? `${indexed.length} matching (of ${tbl.loadedRows.length} loaded · ${tbl.totalRows} total)`
    : tbl.totalRows === tbl.loadedRows.length
      ? `${tbl.totalRows} ${tbl.totalRows === 1 ? "row" : "rows"}`
      : `Showing ${tbl.loadedRows.length} of ${tbl.totalRows} rows`;
  const tbodyHtml = indexed.length
    ? indexed.map(({ row, num }) =>
        `<tr><td class="row-num">${num}</td>${headers.map((_, cIdx) => {
          const val = row[cIdx] ?? "";
          const isNum = Boolean(numericCols[cIdx]);
          const parsedNum = isNum ? parseNumericForSort(val) : null;
          const negCls = parsedNum !== null && parsedNum < 0 ? " cell-neg" : "";
          const stickyCls = cIdx === 0 && headers.length >= 7 ? " sticky-col" : "";
          return `<td class="copy-cell${isNum ? " num" : ""}${negCls}${stickyCls}" data-copy-val="${esc(val)}" title="${esc(val ? `${val} (click to copy)` : "")}">${esc(val)}</td>`;
        }).join("")}</tr>`
      ).join("")
    : `<tr><td colspan="${headers.length + 1}" class="acct-meta u-empty-cell">${q ? "No rows match filter." : "No data rows."}</td></tr>`;
  return { indexed, countLabel, tbodyHtml };
}

function _renderTableBlockHtml(tbl, blockDomId, { showControls = true } = {}) {
  const headers = tbl.headers;
  const numericCols = tbl.numericCols;
  const { indexed, countLabel, tbodyHtml } = _computeTableBlockRows(tbl);
  const wideCls = headers.length >= 7 ? " wide-table" : "";
  const inPreambleHtml = tbl.preamble.length
    ? `<div class="preview-preamble preview-preamble-compact">${tbl.preamble.map((line) => `<div class="preview-preamble-line">${esc(line)}</div>`).join("")}</div>`
    : "";
  const tfootHtml = tbl.totals.length
    ? `<tfoot>${tbl.totals.map((row) =>
        `<tr class="sheet-total-row"><td class="row-num" title="Total">Σ</td>${headers.map((_, cIdx) => {
          const val = row[cIdx] ?? "";
          const isNum = Boolean(numericCols[cIdx]);
          const parsedNum = isNum ? parseNumericForSort(val) : null;
          const negCls = parsedNum !== null && parsedNum < 0 ? " cell-neg" : "";
          const stickyCls = cIdx === 0 && headers.length >= 7 ? " sticky-col" : "";
          return `<td class="copy-cell${isNum ? " num" : ""}${negCls}${stickyCls}" data-copy-val="${esc(val)}" title="${esc(val ? `${val} (click to copy)` : "")}">${esc(val)}</td>`;
        }).join("")}</tr>`
      ).join("")}</tfoot>`
    : "";
  const footnotesHtml = tbl.footnotes.length
    ? `<div class="preview-footnotes">${tbl.footnotes.map((line) => `<div class="preview-footnote-line">${esc(line)}</div>`).join("")}</div>`
    : "";
  const controlsHtml = showControls
    ? `<div class="preview-controls">
        <div class="preview-controls-left">
          ${tbl.totalRows > 5 || tbl.filterQuery ? `<input type="search" class="preview-filter-input" data-tbl-filter="${blockDomId}" placeholder="Filter loaded rows…" value="${esc(tbl.filterQuery)}" />` : ""}
          <span class="acct-meta" data-tbl-count="${blockDomId}">${esc(countLabel)}</span>
        </div>
        <div class="preview-controls-right">
          ${tbl.sortCol >= 0 ? `<button type="button" class="btn btn-xs" data-tbl-reset-sort="${blockDomId}">Reset sort</button>` : ""}
          <button type="button" class="btn btn-xs sheet-wrap-toggle${tbl.wrapText ? " btn-active" : ""}" data-tbl-wrap="${blockDomId}" aria-pressed="${tbl.wrapText ? "true" : "false"}">${tbl.wrapText ? "Unwrap" : "Wrap text"}</button>
          <button type="button" class="btn btn-xs sheet-copy-csv" data-tbl-copy="${blockDomId}" title="Copy visible rows as CSV">Copy CSV</button>
        </div>
      </div>`
    : "";

  const gridHtml = headers.length
    ? `<div class="sheet-grid-wrap">
        <table class="sheet-grid${wideCls}${tbl.wrapText ? " wrap-cells" : ""}">
          <thead>
            <tr>
              <th class="row-num">#</th>
              ${headers.map((h, idx) => {
                const arrow = tbl.sortCol === idx ? (tbl.sortDir > 0 ? " ▲" : " ▼") : "";
                const stickyCls = idx === 0 && headers.length >= 7 ? " sticky-col" : "";
                return `<th class="sortable${numericCols[idx] ? " num" : ""}${tbl.sortCol === idx ? " sorted" : ""}${stickyCls}" data-tbl-sort="${blockDomId}" data-sort-col="${idx}" title="Click to sort">${esc(h)}${arrow}</th>`;
              }).join("")}
            </tr>
          </thead>
          <tbody data-tbl-tbody="${blockDomId}">
            ${tbodyHtml}
          </tbody>
          ${tfootHtml}
        </table>
      </div>`
    : `<div class="loading">This sheet has no tabular rows.</div>`;

  const loadMoreHtml = tbl.hasMore
    ? `<div class="preview-footer">
        <span>Showing first ${tbl.loadedRows.length} of ${tbl.totalRows} rows.</span>
        <button type="button" class="btn btn-xs" data-tbl-load-more="${blockDomId}">Load next ${Math.min(tbl.limit, tbl.totalRows - tbl.loadedRows.length)} rows</button>
      </div>`
    : "";

  return {
    indexed,
    html: `${inPreambleHtml}${controlsHtml}${gridHtml}${footnotesHtml}${loadMoreHtml}`,
  };
}

export function renderSpreadsheetPreview(container, docId, initialData, rawUrl) {
  let activeSheet = initialData.active_sheet || 0;
  let sheets = initialData.sheets || [];
  let limit = initialData.limit || 250;
  let preamble = [];
  let sectionsState = null; // null => single-table mode; Array => multi-section mode
  let singleTable = null;
  let sheetReqSeq = 0;

  function loadSheetPayload(data) {
    activeSheet = data.active_sheet || 0;
    sheets = data.sheets || sheets;
    preamble = data.preamble || [];
    limit = data.limit || limit;
    if (Array.isArray(data.sections) && data.sections.length > 0) {
      singleTable = null;
      sectionsState = data.sections.map((sec, idx) =>
        sec.type === "table" ? _buildTableSectionState(sec, idx) : { ...sec, index: sec.index ?? idx }
      );
    } else {
      sectionsState = null;
      singleTable = _buildTableSectionState(data, 0);
    }
  }

  loadSheetPayload(initialData);

  function renderGrid(focusFilterId = null, focusPos = null) {
    const sheetTabsHtml = sheets.length > 1
      ? `<div class="sheet-tabs" role="tablist">${sheets.map((s, idx) =>
          `<button type="button" class="sheet-tab${idx === activeSheet ? " active" : ""}" data-sheet-idx="${idx}" role="tab" aria-selected="${idx === activeSheet ? "true" : "false"}">${esc(s.name)} <span class="acct-meta">(${esc(s.row_count)})</span></button>`
        ).join("")}</div>`
      : "";

    const preambleHtml = preamble.length
      ? `<div class="preview-preamble">${preamble.map((line) => `<div class="preview-preamble-line">${esc(line)}</div>`).join("")}</div>`
      : "";

    const tableMap = new Map();
    let bodyHtml = "";

    if (!sectionsState) {
      const rendered = _renderTableBlockHtml(singleTable, "main");
      tableMap.set("main", { tbl: singleTable, indexed: rendered.indexed, sectionIdx: null });
      bodyHtml = rendered.html;
    } else {
      const mainParts = [];
      const noteParts = [];
      let noteItemCount = 0;

      sectionsState.forEach((sec, arrIdx) => {
        if (sec.type === "summary") {
          const titleHtml = sec.title ? `<div class="preview-sec-title">${esc(sec.title)}</div>` : "";
          const cardsHtml = (sec.items || []).map((item) =>
            `<div class="preview-summary-card copy-cell" data-copy-val="${esc(item.value)}" title="${esc(`${item.value} (click to copy)`)}">
              <div class="preview-summary-label">${esc(item.label)}</div>
              <div class="preview-summary-val">${esc(item.value)}</div>
            </div>`
          ).join("");
          mainParts.push(`<section class="preview-sec preview-sec-summary">${titleHtml}<div class="preview-summary-grid">${cardsHtml}</div></section>`);
        } else if (sec.type === "table") {
          const domId = `sec-${arrIdx}`;
          const rendered = _renderTableBlockHtml(sec, domId);
          tableMap.set(domId, { tbl: sec, indexed: rendered.indexed, sectionIdx: sec.index });
          const titleHtml = sec.title ? `<div class="preview-sec-title">${esc(sec.title)}</div>` : "";
          mainParts.push(`<section class="preview-sec preview-sec-table">${titleHtml}${rendered.html}</section>`);
        } else if (sec.type === "notes") {
          const lines = sec.lines || [];
          noteItemCount += lines.length;
          const titleHtml = sec.title ? `<div class="preview-notes-subhead">${esc(sec.title)}</div>` : "";
          noteParts.push(`<div class="preview-notes-group">${titleHtml}${lines.map((l) => `<p class="preview-note-p">${esc(l)}</p>`).join("")}</div>`);
        } else if (sec.type === "glossary") {
          const items = sec.items || [];
          noteItemCount += items.length;
          const titleHtml = sec.title ? `<div class="preview-notes-subhead">${esc(sec.title)}</div>` : "";
          const dlHtml = `<dl class="preview-glossary">${items.map((it) =>
            `<div class="preview-glossary-row"><dt>${esc(it.term)}</dt><dd>${esc(it.definition)}</dd></div>`
          ).join("")}</dl>`;
          noteParts.push(`<div class="preview-notes-group">${titleHtml}${dlHtml}</div>`);
        }
      });

      if (noteParts.length) {
        mainParts.push(`
          <details class="preview-notes-details">
            <summary>Notes &amp; Definitions <span class="acct-meta">(${noteItemCount})</span></summary>
            <div class="preview-notes-body">${noteParts.join("")}</div>
          </details>`);
      }
      bodyHtml = mainParts.join("");
    }

    container.innerHTML = `
      <div class="preview-stage">
        ${sheetTabsHtml}
        ${preambleHtml}
        ${bodyHtml}
      </div>`;

    if (focusFilterId) {
      const nextInput = container.querySelector(`[data-tbl-filter="${focusFilterId}"]`);
      if (nextInput) {
        nextInput.focus();
        if (typeof focusPos === "number") nextInput.setSelectionRange(focusPos, focusPos);
      }
    }

    const bindCopyCells = (root) => {
      root.querySelectorAll(".copy-cell").forEach((td) => {
        td.addEventListener("click", async () => {
          const val = td.dataset.copyVal || "";
          if (!val) return;
          try {
            await navigator.clipboard.writeText(val);
            showToast(`Copied: ${val.length > 48 ? `${val.slice(0, 48)}…` : val}`);
          } catch {
            showToast("Copy failed");
          }
        });
      });
    };

    container.querySelectorAll("[data-tbl-filter]").forEach((inp) => {
      inp.addEventListener("input", (ev) => {
        const id = inp.dataset.tblFilter;
        const entry = tableMap.get(id);
        if (!entry) return;
        entry.tbl.filterQuery = ev.target.value;
        const { indexed, countLabel, tbodyHtml } = _computeTableBlockRows(entry.tbl);
        entry.indexed = indexed;
        const tbody = container.querySelector(`[data-tbl-tbody="${id}"]`);
        const countEl = container.querySelector(`[data-tbl-count="${id}"]`);
        if (tbody) {
          tbody.innerHTML = tbodyHtml;
          bindCopyCells(tbody);
        }
        if (countEl) countEl.textContent = countLabel;
      });
    });
    container.querySelectorAll("[data-tbl-reset-sort]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const entry = tableMap.get(btn.dataset.tblResetSort);
        if (!entry) return;
        entry.tbl.sortCol = -1;
        entry.tbl.sortDir = 1;
        renderGrid();
      });
    });
    container.querySelectorAll("[data-tbl-wrap]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const entry = tableMap.get(btn.dataset.tblWrap);
        if (!entry) return;
        entry.tbl.wrapText = !entry.tbl.wrapText;
        renderGrid();
      });
    });
    container.querySelectorAll("[data-tbl-copy]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const entry = tableMap.get(btn.dataset.tblCopy);
        if (!entry) return;
        const { tbl, indexed } = entry;
        const lines = [
          tbl.headers.map(_csvEscapeCell).join(","),
          ...indexed.map(({ row }) => tbl.headers.map((_, i) => _csvEscapeCell(row[i] ?? "")).join(",")),
        ];
        try {
          await navigator.clipboard.writeText(lines.join("\n"));
          showToast(`Copied ${indexed.length} rows as CSV.`);
        } catch {
          showToast("Clipboard copy unavailable.");
        }
      });
    });
    container.querySelectorAll(".copy-cell").forEach((el) => {
      el.addEventListener("click", async () => {
        const val = el.dataset.copyVal || "";
        if (!val) return;
        try {
          await navigator.clipboard.writeText(val);
          showToast(`Copied: ${val.length > 48 ? `${val.slice(0, 48)}…` : val}`);
        } catch {
          showToast("Clipboard copy unavailable.");
        }
      });
    });
    container.querySelectorAll("th[data-tbl-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const entry = tableMap.get(th.dataset.tblSort);
        if (!entry) return;
        const col = Number(th.dataset.sortCol);
        if (entry.tbl.sortCol === col) entry.tbl.sortDir = -entry.tbl.sortDir;
        else { entry.tbl.sortCol = col; entry.tbl.sortDir = 1; }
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
          loadSheetPayload(next);
          renderGrid();
        } catch (err) {
          if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
          showToast(`Sheet load failed: ${err.message}`);
          btn.disabled = false;
        }
      });
    });
    container.querySelectorAll("[data-tbl-load-more]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const entry = tableMap.get(btn.dataset.tblLoadMore);
        if (!entry) return;
        const { tbl, sectionIdx } = entry;
        const mySeq = ++sheetReqSeq;
        btn.disabled = true;
        btn.textContent = "Loading…";
        try {
          const secQ = sectionIdx !== null ? `&section=${sectionIdx}` : "";
          const next = await api(`/api/documents/${encodeURIComponent(docId)}/preview?${ledgerParam()}&sheet=${activeSheet}${secQ}&offset=${tbl.loadedRows.length}&limit=${tbl.limit}`);
          if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
          tbl.loadedRows.push(...(next.rows || []));
          tbl.totalRows = next.total_rows ?? tbl.loadedRows.length;
          tbl.hasMore = Boolean(next.has_more);
          renderGrid();
        } catch (err) {
          if (docSeq !== state.renderSeq || mySeq !== sheetReqSeq) return;
          showToast(`Load more failed: ${err.message}`);
          btn.disabled = false;
          btn.textContent = "Load more";
        }
      });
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
        : `${fmtBytes(preview.byte_size)}${totalTxs ? ` · ${totalTxs} ${totalTxs === 1 ? "transaction" : "transactions"}` : ""}`;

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
                <span>Showing first ${loadedTxs.length} of ${totalTxs} ${totalTxs === 1 ? "transaction" : "transactions"}.</span>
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

export async function openDocument(docId, push = false, highlightTerm = "", proofMeta = null, { prefetchedDocPromise = null } = {}) {
  const seq = ++state.renderSeq;
  if (push && !state.activeDocId) {
    const host = scrollHost();
    const listKey = `${window.location.pathname}${window.location.search}`;
    state.listScrollCache.set(listKey, {
      scrollTop: host ? host.scrollTop : 0,
      loadedCount: Math.max(50, state.docOffset || 0),
    });
    state.readerOrigin = {
      tab: state.tab,
      triageMode: state.triageMode,
      selectedAccountId: state.selectedAccountId,
      listKey,
      usedHistoryPush: true,
    };
  } else if (!push && !state.readerOrigin) {
    state.readerOrigin = null;
  }
  state.activeDocId = docId;
  if (push) {
    history.pushState(
      { docId },
      "",
      buildDocUrl(docId, {
        highlight: highlightTerm,
        proofLabel: proofMeta?.label || "",
        proofPeriod: proofMeta?.period || "",
      })
    );
  }
  const pane = document.getElementById("main-pane");
  const targetLedgerId = state.ledgerId;
  pane.innerHTML = `<div class="loading">Loading document…</div>`;
  let data;
  try {
    data = await (prefetchedDocPromise || api(`/api/documents/${encodeURIComponent(docId)}?${ledgerParam()}`));
  } catch (err) {
    if (seq !== state.renderSeq) return;
    if (
      isExplicitLedgerDenialError(err) &&
      state.ledgerId === targetLedgerId &&
      typeof hooks.handleWorkspaceAccessDenied === "function"
    ) {
      await hooks.handleWorkspaceAccessDenied(targetLedgerId, err);
      return;
    }
    pane.innerHTML = `<div class="loading">Unable to load document: ${esc(err.message)}</div>`;
    return;
  }
  if (seq !== state.renderSeq) return;
  const doc = data.document;
  const sections = (data.sections || []).map((sec) => ({ ...sec, markdown: stripExtractionManifest(sec.markdown) }));
  const prevId = data.previous_document_id;
  // A ZIP and the files unpacked from it share one archive view: the ZIP's page lists its files and
  // every file's page carries tabs to its siblings, so the archive reads like an opened folder.
  const archive = data.archive || null;
  const isArchivePage = Boolean(archive && archive.document_id === doc.document_id);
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
  // A photographed document the document reader transcribed opens on its clean copy (pages upright,
  // cropped and straightened); the original file stays one click away.
  const reading = doc.reading || null;
  const hasClean = Boolean(reading && reading.clean) && (isPdf || isImage);
  const cleanUrl = `/api/documents/${encodeURIComponent(docId)}/clean?${ledgerParam()}`;

  const hasOutlineSections = !isImage && !isArchivePage && sections.length > 1;
  const outlineHtml = hasOutlineSections
    ? sections.map((s, idx) => {
        const label = s.title || s.locator || `Section ${idx + 1}`;
        return `<button type="button" data-sec="sec-${idx}" title="${esc(label)}">${esc(label)}</button>`;
      }).join("")
    : "";

  const totalSectionChars = sections.reduce((sum, s) => sum + String(s.markdown || "").length, 0);
  const lazySections = sections.length > 3 && totalSectionChars > 60000;
  const needleLower = highlightTerm.trim().toLowerCase();
  const translationLabel = String(data.translation_label || "English (machine translation, may be wrong; the original is the record)");
  // English is untrusted machine output: shown as escaped plain text beside the original, never as HTML.
  const englishToggleHtml = (sec) =>
    typeof sec.markdown_en === "string" && sec.markdown_en
      ? `<details class="sec-english"><summary>English</summary><div class="sec-english-label">${esc(translationLabel)}</div><pre class="sec-english-text">${esc(sec.markdown_en)}</pre></details>`
      : "";
  const renderSectionHtml = (sec, { capRows = lazySections ? 250 : Infinity } = {}) => {
    let html = renderGfmSafe(sec.markdown, { maxTableRows: capRows });
    if (needleLower.length >= 2) html = highlightTermsInHtml(html, highlightTerm);
    return englishToggleHtml(sec) + html;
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

  if (isArchivePage) bodyHtml = archiveContentsHtml(archive);

  // Preview-first default for all visual/structured formats unless arriving via search/proof highlight.
  let defaultMode = "text";
  if (!(highlightTerm && sections.length)) {
    if (hasClean) defaultMode = "clean";
    else if (isPdf) defaultMode = "pdf";
    else if (isImage) defaultMode = "image";
    else if (hasStructuredPreview) defaultMode = "preview";
  }

  const hasDecoded = !isArchivePage && hasDecodedView(doc.decode_status);
  const canToggle = (isPdf || isImage || hasStructuredPreview) && (sections.length > 0 || hasClean || hasDecoded);
  const previewTabLabel = isPdf ? "Original PDF" : isImage ? "Original Image" : isSpreadsheet ? "Spreadsheet" : "JSON Preview";
  const textTabLabel = reading ? "Transcription" : isImage ? "OCR Text" : "Extracted Text";
  const previewModeKey = isPdf ? "pdf" : isImage ? "image" : "preview";
  const ocrFailedBadge = doc.parse_status === "failed" && sections.length === 0
    ? `<span class="badge warn" title="Text extraction failed; viewing original file">OCR failed</span>`
    : "";

  const viewImageUrl = `${rawUrl}&variant=view`;
  const imageStageHtml = `<div class="image-stage">
    <img id="doc-image" class="doc-image" src="${esc(viewImageUrl)}" alt="${esc(doc.filename)}" title="Click to toggle 100% zoom" />
    <div class="acct-meta">Click image to zoom · ${esc(doc.filename)} (${esc(fmtBytes(doc.source_bytes))})</div>
  </div>`;

  const proofBannerHtml = proofMeta?.label
    ? `<div class="proof-banner"><span><b>Audit citation:</b> ${esc(proofMeta.label)}${proofMeta.period ? ` · ${esc(proofMeta.period)}` : ""}${highlightTerm ? ` · <code>${esc(highlightTerm)}</code>` : ""}</span><span class="acct-meta">Press <b>n</b> / <b>p</b> to jump matches</span></div>`
    : "";

  const showOutlineNow = hasOutlineSections && defaultMode === "text";
  // Phones collapse the section list behind a "Sections" control; desktop hides the control and keeps it open.
  const outlineIsCollapsible = Boolean(window.matchMedia?.(PHONE_LAYOUT_QUERY).matches);
  const outlineStartsOpen = !outlineIsCollapsible;

  // A direct link draws before /api/accounts arrives; the document carries its account's name for that case.
  const archiveImport = isArchiveImportDoc(doc);
  const originProvider = archiveImport ? formatArchiveOriginProvider(doc) : "";
  const acctDisplayName = state.accounts.find((a) => a.account_id === doc.account_id)?.display_name
    || doc.account_display_name
    || (archiveImport && isUnmappedAccount(doc) ? "Needs Triage" : doc.account_id);
  // The tab is the only place two open documents are told apart, and the title no longer carries a period.
  const tabPeriod = fmtPeriod(doc, "");
  setPageTitle(tabPeriod ? `${humanizeDocTitle(doc)} · ${tabPeriod}` : humanizeDocTitle(doc));

  const archiveImportBadge = archiveImport
    ? `<span class="badge" data-archive-import-badge="1" title="${esc(fmtChannelDetail(doc.channel, doc))}">Imported from archive</span>`
    : "";
  const fileMetaParts = archiveImport
    ? [
        `<span class="mono">${esc(doc.filename)}</span>`,
        doc.source_bytes ? esc(fmtBytes(doc.source_bytes)) : "",
        doc.captured_at ? `imported ${esc(fmtShortDate(doc.captured_at))}` : "",
        originProvider ? `original provider: ${esc(originProvider)}` : "",
        doc.accounting_role && doc.accounting_role !== "unmapped" ? `role: ${esc(fmtRole(doc.accounting_role))}` : "",
        `<span title="${esc(fmtChannelDetail(doc.channel, doc))}">Imported from archive</span>`,
      ]
    : [
        `<span class="mono">${esc(doc.filename)}</span>`,
        doc.source_bytes ? esc(fmtBytes(doc.source_bytes)) : "",
        doc.captured_at ? `captured ${esc(fmtShortDate(doc.captured_at))}` : "",
        `<span title="${esc(fmtChannelDetail(doc.channel, doc))}">via ${esc(fmtChannel(doc.channel, doc))}</span>`,
      ];

  pane.innerHTML = `
    <div class="reader-toolbar">
      <div class="toolbar-row reader-toolbar-title">
        <button type="button" class="btn btn-xs" id="back-btn">← Back</button>
        <b class="reader-title" title="${esc(humanizeDocTitle(doc))}">${esc(humanizeDocTitle(doc))}</b>
        <span class="badge info">${esc(fmtFamily(doc.artifact_family))}</span>
        <span class="badge">${esc(fmtScope(doc.owner_scope))}</span>
        ${archiveImportBadge}
        ${ocrFailedBadge}
        <span class="acct-meta reader-meta-inline" title="${esc(acctDisplayName)}"><span class="reader-acct-name" data-acct-id="${esc(doc.account_id)}">${esc(acctDisplayName)}</span> · <span title="${esc(fmtPeriodExact(doc))}">${esc(fmtPeriod(doc, "Undated"))}</span></span>
      </div>
      <div class="toolbar-row reader-file-meta acct-meta">${fileMetaParts.filter(Boolean).join(" · ")}</div>
      <div class="toolbar-row reader-toolbar-actions">
        ${canToggle ? `<div class="reader-mode-toggle" role="group" aria-label="Document view mode">
          ${hasClean ? `<button type="button" class="${defaultMode === "clean" ? "active" : ""}" data-reader-mode="clean">Clean copy</button>` : ""}
          <button type="button" class="${defaultMode === previewModeKey ? "active" : ""}" data-reader-mode="${previewModeKey}">${previewTabLabel}</button>
          ${hasDecoded ? `<button type="button" data-reader-mode="decoded">Decoded</button>` : ""}
          <button type="button" class="${defaultMode === "text" ? "active" : ""}" data-reader-mode="text">${textTabLabel}</button>
        </div>` : ""}
        ${canEditLedger() ? `<button type="button" class="btn btn-xs" id="move-doc-btn">Move / Reclassify</button>` : ""}
        ${!canEditLedger() || String(doc.account_id || "").startsWith("unmapped:") ? "" : `<button type="button" class="btn btn-xs btn-danger" id="trash-doc-btn" title="Recoverable from the account's Trash tab for 30 days">Move to Trash</button>`}
        ${hasClean
          ? `<a class="btn btn-xs" href="${esc(cleanUrl)}&amp;download=1" rel="noopener">Download PDF</a>
        <a class="btn btn-xs" href="${esc(rawUrl)}" target="_blank" rel="noopener" title="The file as it was filed">Original</a>`
          : `<a class="btn btn-xs" href="${esc(rawUrl)}" target="_blank" rel="noopener">Download</a>`}
        ${prevId ? `<button type="button" class="btn btn-xs" id="diff-btn">Redline vs Previous</button>` : ""}
      </div>
    </div>
    ${archive ? archiveStripHtml(archive, doc.document_id, `/api/documents/${encodeURIComponent(archive.document_id)}/raw?${ledgerParam()}`) : ""}
    ${data.archive_evidence ? archiveEvidencePanelHtml(doc, data.archive_evidence) : ""}
    <div id="reader-versions-host"></div>
    ${extractionErrorBannerHtml(doc)}
    ${proofBannerHtml}
    <div id="reader-layout" class="reader-layout${showOutlineNow ? "" : " no-outline"}">
      ${hasOutlineSections ? `<nav id="reader-outline" class="outline${showOutlineNow ? "" : " hidden"}" aria-label="Document sections"><details class="outline-details"${outlineStartsOpen ? " open" : ""}><summary class="outline-summary">Sections · ${sections.length}</summary>${outlineHtml}</details></nav>` : ""}
      <article id="reader-body">
        ${hasClean ? `<div id="reader-clean-view" class="${defaultMode === "clean" ? "" : "hidden"}"><iframe class="pdf-frame" ${defaultMode === "clean" ? `src="${esc(cleanUrl)}"` : `data-src="${esc(cleanUrl)}"`} title="${esc(reading.title || doc.filename)}"></iframe><div class="acct-meta">Clean copy: pages upright, cropped and straightened from the original. Use ${esc(previewTabLabel)} to see the file as it was filed.</div></div>` : ""}
        ${isImage ? `<div id="reader-image-view" class="${defaultMode === "image" ? "" : "hidden"}">${imageStageHtml}</div>` : ""}
        ${isPdf ? `<div id="reader-pdf-view" class="${defaultMode === "pdf" ? "" : "hidden"}"><iframe class="pdf-frame" ${defaultMode === "pdf" ? `src="${esc(rawUrl)}"` : `data-src="${esc(rawUrl)}"`} title="${esc(doc.filename)}"></iframe></div>` : ""}
        ${hasStructuredPreview ? `<div id="reader-preview-view" class="${defaultMode === "preview" ? "" : "hidden"}"><div class="loading">Loading preview…</div></div>` : ""}
        ${hasDecoded ? `<div id="reader-decoded-view" class="hidden"><div class="loading">Loading figures…</div></div>` : ""}
        <div id="reader-text-view" class="${defaultMode === "text" ? "" : "hidden"}">${reading && sections.length ? `<div class="acct-meta">${esc(reading.extraction || "Model transcription; verify against the preserved original.")}</div>` : ""}${bodyHtml}</div>
        <div id="diff-drawer" class="diff-drawer hidden"></div>
      </article>
    </div>`;

  let decodedLoaded = false;
  async function ensureDecodedLoaded() {
    const host = document.getElementById("reader-decoded-view");
    if (!host || decodedLoaded) return;
    decodedLoaded = true;
    try {
      await loadDecodedView(host, docId, { seq });
    } catch (err) {
      if (seq !== state.renderSeq) return;
      decodedLoaded = false;
      if (
        isExplicitLedgerDenialError(err) &&
        state.ledgerId === targetLedgerId &&
        typeof hooks.handleWorkspaceAccessDenied === "function"
      ) {
        await hooks.handleWorkspaceAccessDenied(targetLedgerId, err);
        return;
      }
      host.innerHTML = `<div class="loading">Could not load the figures (${esc(err.message)}). Select Decoded again to retry.</div>`;
    }
  }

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
      if (
        isExplicitLedgerDenialError(err) &&
        state.ledgerId === targetLedgerId &&
        typeof hooks.handleWorkspaceAccessDenied === "function"
      ) {
        await hooks.handleWorkspaceAccessDenied(targetLedgerId, err);
        return;
      }
      host.innerHTML = `<div class="loading">Could not render preview (${esc(err.message)}). Switch to Extracted Text or Download.</div>`;
    }
  }

  if (defaultMode === "preview") {
    ensureStructuredPreviewLoaded();
  }

  document.getElementById("move-doc-btn")?.addEventListener("click", () => {
    hooks.openMoveDocumentModal(doc);
  });

  document.getElementById("trash-doc-btn")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const clickSeq = state.renderSeq;
    btn.disabled = true;
    try {
      await api(`/api/documents/${encodeURIComponent(docId)}?${ledgerParam()}`, { method: "DELETE" });
    } catch (err) {
      if (
        clickSeq === state.renderSeq &&
        isExplicitLedgerDenialError(err) &&
        state.ledgerId === targetLedgerId &&
        typeof hooks.handleWorkspaceAccessDenied === "function"
      ) {
        await hooks.handleWorkspaceAccessDenied(targetLedgerId, err);
        return;
      }
      btn.disabled = false;
      showToast(`Could not move to Trash: ${err.message}`, "err");
      return;
    }
    showToast("Moved to Trash. Restore it from the account's Trash tab within 30 days.");
    if (clickSeq !== state.renderSeq) return;
    state.readerOrigin = null;
    state.activeDocId = null;
    state.triageMode = false;
    state.tab = "documents";
    state.selectedAccountId = doc.account_id;
    state.accountSubtab = "documents";
    state.periodFilter = "";
    state.familyFilter = "";
    state.channelFilter = "";
    state.legFilter = "";
    hooks.syncTabs();
    hooks.pushAccountUrl();
    await hooks.refreshDataInPlace({ totalNew: 1 });
  });

  document.getElementById("back-btn").addEventListener("click", () => {
    const origin = state.readerOrigin;
    state.readerOrigin = null;
    state.activeDocId = null;
    if (origin?.listKey) {
      state.restoreListKey = origin.listKey;
    }
    if (origin?.usedHistoryPush && window.history.length > 1) {
      window.history.back();
      return;
    }
    state.tab = origin?.tab || "documents";
    if (origin?.triageMode || (!origin && (state.triageMode || String(doc.account_id || "").startsWith("unmapped:")))) {
      hooks.openTriageWorkspace(true);
      return;
    }
    if (!origin && !state.selectedAccountId && doc.account_id) {
      state.selectedAccountId = doc.account_id;
    }
    hooks.syncTabs();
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
        const cleanView = document.getElementById("reader-clean-view");
        const previewView = document.getElementById("reader-preview-view");
        const outlineEl = document.getElementById("reader-outline");
        const layoutEl = document.getElementById("reader-layout");

        textView?.classList.toggle("hidden", mode !== "text");
        pdfView?.classList.toggle("hidden", mode !== "pdf");
        imgView?.classList.toggle("hidden", mode !== "image");
        cleanView?.classList.toggle("hidden", mode !== "clean");
        previewView?.classList.toggle("hidden", mode !== "preview");
        document.getElementById("reader-decoded-view")?.classList.toggle("hidden", mode !== "decoded");

        const showOutline = hasOutlineSections && mode === "text";
        outlineEl?.classList.toggle("hidden", !showOutline);
        layoutEl?.classList.toggle("no-outline", !showOutline);

        if (mode === "pdf" || mode === "clean") {
          const frame = (mode === "pdf" ? pdfView : cleanView)?.querySelector("iframe");
          if (frame && !frame.getAttribute("src")) frame.setAttribute("src", frame.dataset.src || "");
        } else if (mode === "preview") {
          ensureStructuredPreviewLoaded();
        } else if (mode === "decoded") {
          ensureDecodedLoaded();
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
      if (outlineIsCollapsible) {
        // Collapsing the list moves the target; a smooth scroll started from this click is
        // cancelled by Chrome on phones, so jump straight to the section.
        b.closest("details.outline-details")?.removeAttribute("open");
        target.scrollIntoView();
        return;
      }
      target.scrollIntoView({ behavior: "smooth" });
    });
  });
  pane.querySelectorAll("[data-archive-doc]").forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      openDocument(a.dataset.archiveDoc, true);
    });
  });

  if (!isUnmappedAccount(doc) && archiveVersionKey(doc)) {
    api(
      `/api/documents?${ledgerParam()}&account_id=${encodeURIComponent(doc.account_id)}&channel=archive_import&limit=100`
    ).then((res) => {
        if (seq !== state.renderSeq) return;
        const versions = findVisibleArchiveVersions(doc, res?.documents || []);
        if (versions.length < 2) return;
        const host = document.getElementById("reader-versions-host");
        if (!host) return;
        host.innerHTML = archiveImportStripHtml(versions, doc.document_id);
        host.querySelectorAll("[data-version-doc]").forEach((a) => {
          a.addEventListener("click", (ev) => {
            if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
            ev.preventDefault();
            if (a.dataset.versionDoc !== doc.document_id) {
              openDocument(a.dataset.versionDoc, true);
            }
          });
        });
      }).catch(() => {
        /* visible version strip is best-effort over already authorized records */
      });
  }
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
        if (
          isExplicitLedgerDenialError(err) &&
          state.ledgerId === targetLedgerId &&
          typeof hooks.handleWorkspaceAccessDenied === "function"
        ) {
          await hooks.handleWorkspaceAccessDenied(targetLedgerId, err);
          return;
        }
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

