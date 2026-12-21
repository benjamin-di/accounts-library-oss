import assert from "node:assert/strict";
import test from "node:test";

import {
  applySubaccountMonthCellClick,
  facetCounts,
  formatDocumentPlacement,
  formatSubaccountKind,
  groupSubaccountsForBar,
  isValidSubaccountFilter,
  renderFilingsTableRows,
  renderSubaccountFilterBarHtml,
  renderSubaccountMonthGridHtml,
} from "../../src/accounts_library/web_static/assets/views.js";

const MULTI_KIND_SHAPE = [
  { subaccount_id: "cur-eur", label: "EUR ·1001", kind: "current", currency: "EUR", status: "active" },
  { subaccount_id: "cur-usd", label: "USD ·1002", kind: "current", currency: "USD", status: "active" },
  { subaccount_id: "cur-gbp", label: "GBP ·1003", kind: "current", currency: "GBP", status: "active" },
  { subaccount_id: "cur-hkd", label: "HKD ·1004", kind: "current", currency: "HKD", status: "active" },
  { subaccount_id: "cur-chf", label: "CHF ·1005", kind: "current", currency: "CHF", status: "active" },
  { subaccount_id: "cur-jpy", label: "JPY ·1006", kind: "current", currency: "JPY", status: "active" },
  { subaccount_id: "cur-nzd", label: "NZD ·1007", kind: "current", currency: "NZD", status: "active" },
  { subaccount_id: "cur-zar", label: "ZAR ·1008", kind: "current", currency: "ZAR", status: "active" },
  { subaccount_id: "sav-eur-1", label: "EUR Vault", kind: "savings", currency: "EUR", status: "active" },
  { subaccount_id: "sav-gbp-1", label: "GBP Vault 1", kind: "savings", currency: "GBP", status: "active" },
  { subaccount_id: "sav-gbp-2", label: "GBP Vault 2", kind: "savings", currency: "GBP", status: "active" },
  { subaccount_id: "sav-usd-1", label: "USD Vault", kind: "savings", currency: "USD", status: "active" },
  { subaccount_id: "invest-usd", label: "Invest", kind: "invest", currency: "USD", status: "active" },
  { subaccount_id: "crypto", label: "Crypto", kind: "crypto", currency: "", status: "active" },
];

const TWO_BUCKET_BANK = [
  { subaccount_id: "eur", label: "EUR ·2221", kind: "current", currency: "EUR", status: "active" },
  { subaccount_id: "usd", label: "USD ·2222", kind: "current", currency: "USD", status: "active" },
];

test("formatSubaccountKind humanizes slugs", () => {
  assert.equal(formatSubaccountKind("current"), "Current");
  assert.equal(formatSubaccountKind("savings"), "Savings");
  assert.equal(formatSubaccountKind("credit-card"), "Credit card");
  assert.equal(formatSubaccountKind(""), "Other");
});

test("groupSubaccountsForBar stays flat for <= 4 buckets and groups by kind for > 4", () => {
  const flat = groupSubaccountsForBar(TWO_BUCKET_BANK);
  assert.equal(flat.grouped, false);
  assert.deepEqual(
    flat.items.map((it) => ({ type: it.type, id: it.id, label: it.label })),
    [
      { type: "bucket", id: "eur", label: "EUR ·2221" },
      { type: "bucket", id: "usd", label: "USD ·2222" },
    ],
  );

  const grouped = groupSubaccountsForBar(MULTI_KIND_SHAPE);
  assert.equal(grouped.grouped, true);
  assert.deepEqual(
    grouped.items.map((it) => ({ type: it.type, id: it.id, label: it.label })),
    [
      { type: "group", id: "kind:current", label: "Current (8)" },
      { type: "group", id: "kind:savings", label: "Savings (4)" },
      { type: "bucket", id: "invest-usd", label: "Invest" },
      { type: "bucket", id: "crypto", label: "Crypto" },
    ],
  );
  assert.equal(grouped.items[0].buckets.length, 8);
  assert.equal(grouped.items[1].buckets.length, 4);
});

test("formatDocumentPlacement covers whole-account, single, full-kind group, subset +n, and not-assigned", () => {
  // Whole-account
  assert.equal(
    formatDocumentPlacement({ placement_scope: "account", subaccount_ids: [] }, MULTI_KIND_SHAPE).text,
    "All",
  );

  // Single bucket
  assert.equal(
    formatDocumentPlacement({ placement_scope: "subaccounts", subaccount_ids: ["eur"] }, TWO_BUCKET_BANK).text,
    "EUR ·2221",
  );

  // Every active bucket of one kind -> group label
  const allCurrentIds = MULTI_KIND_SHAPE.filter((s) => s.kind === "current").map((s) => s.subaccount_id);
  const fullKind = formatDocumentPlacement(
    { placement_scope: "subaccounts", subaccount_ids: allCurrentIds },
    MULTI_KIND_SHAPE,
  );
  assert.equal(fullKind.text, "Current (8)");
  assert.match(fullKind.title, /EUR ·1001/);
  assert.match(fullKind.title, /ZAR ·1008/);

  // Partial kind subset: 2 buckets -> comma list; 3 buckets -> truncated with +n
  assert.equal(
    formatDocumentPlacement(
      { placement_scope: "subaccounts", subaccount_ids: ["sav-gbp-1", "sav-gbp-2"] },
      MULTI_KIND_SHAPE,
    ).text,
    "GBP Vault 1, GBP Vault 2",
  );
  assert.equal(
    formatDocumentPlacement(
      { placement_scope: "subaccounts", subaccount_ids: ["sav-eur-1", "sav-gbp-1", "sav-gbp-2"] },
      MULTI_KIND_SHAPE,
    ).text,
    "EUR Vault, GBP Vault 1 +1",
  );

  // Cross-kind subset: never collapses to a kind label
  assert.equal(
    formatDocumentPlacement(
      { placement_scope: "subaccounts", subaccount_ids: ["invest-usd", "crypto"] },
      MULTI_KIND_SHAPE,
    ).text,
    "Invest, Crypto",
  );

  // Not assigned
  assert.equal(
    formatDocumentPlacement({ placement_scope: "none", subaccount_ids: [] }, MULTI_KIND_SHAPE).text,
    "Not assigned",
  );

  // Closed bucket of the same kind does not prevent active-set collapse
  const withClosed = [
    ...TWO_BUCKET_BANK,
    { subaccount_id: "gbp-old", label: "GBP ·0000", kind: "current", currency: "GBP", status: "closed" },
  ];
  assert.equal(
    formatDocumentPlacement({ placement_scope: "subaccounts", subaccount_ids: ["eur", "usd"] }, withClosed).text,
    "Current (2)",
  );
});

test("renderSubaccountFilterBarHtml renders All, grouped kinds, expandable buckets, and Not assigned only when n > 0", () => {
  const html = renderSubaccountFilterBarHtml(MULTI_KIND_SHAPE, {
    activeFilter: "kind:current",
    expandedKind: "current",
    unassignedCount: 3,
  });
  assert.match(html, /aria-label="Sub-accounts"/);
  assert.match(html, />All</);
  assert.match(html, />Current \(8\)</);
  assert.match(html, />Savings \(4\)</);
  assert.match(html, />Invest</);
  assert.match(html, />Crypto</);
  assert.match(html, />Not assigned \(3\)</);
  assert.match(html, /EUR ·1001/);
  assert.doesNotMatch(html, /✓|zero balance|Currency sub-accounts/);

  // Hide Not assigned when n == 0 and filter != none
  const noUnassigned = renderSubaccountFilterBarHtml(TWO_BUCKET_BANK, {
    activeFilter: "",
    expandedKind: "",
    unassignedCount: 0,
  });
  assert.doesNotMatch(noUnassigned, /Not assigned/);
  assert.match(noUnassigned, /EUR ·2221/);
  assert.match(noUnassigned, /USD ·2222/);
});

test("isValidSubaccountFilter accepts subaccount_id, kind:<kind>, and none", () => {
  assert.equal(isValidSubaccountFilter("", MULTI_KIND_SHAPE), true);
  assert.equal(isValidSubaccountFilter("none", MULTI_KIND_SHAPE), true);
  assert.equal(isValidSubaccountFilter("cur-eur", MULTI_KIND_SHAPE), true);
  assert.equal(isValidSubaccountFilter("kind:current", MULTI_KIND_SHAPE), true);
  assert.equal(isValidSubaccountFilter("kind:invest", MULTI_KIND_SHAPE), true);
  assert.equal(isValidSubaccountFilter("kind:unknown", MULTI_KIND_SHAPE), false);
  assert.equal(isValidSubaccountFilter("unknown-id", MULTI_KIND_SHAPE), false);
  assert.equal(isValidSubaccountFilter("none", []), false);
});

test("facetCounts supports multi-bucket, whole-account, kind group, and not-assigned rows", () => {
  const overview = {
    subaccounts: MULTI_KIND_SHAPE,
    facet_counts: [
      {
        family: "statement",
        channel: "vnc",
        leg_id: null,
        placement_scope: "subaccounts",
        subaccount_ids: ["cur-eur", "cur-usd"],
        count: 2,
      },
      {
        family: "tax",
        channel: "upload",
        leg_id: null,
        placement_scope: "account",
        subaccount_ids: [],
        count: 1,
      },
      {
        family: "advice",
        channel: "vnc",
        leg_id: null,
        placement_scope: "none",
        subaccount_ids: [],
        count: 3,
      },
      {
        family: "statement",
        channel: "vnc",
        leg_id: "sav-eur-1",
        placement_scope: "subaccounts",
        subaccount_ids: ["sav-eur-1"],
        count: 1,
      },
    ],
  };

  const all = facetCounts(overview);
  assert.equal(all.total, 7);
  assert.equal(all.leg.none, 3);

  // Kind filter matches docs on any bucket of that kind + whole-account docs
  const currentKind = facetCounts(overview, { leg: "kind:current" });
  assert.equal(currentKind.total, 3); // 2 current + 1 whole-account
  assert.equal(currentKind.family.statement, 2);
  assert.equal(currentKind.family.tax, 1);
  assert.equal(currentKind.family.advice, 0);

  // Single bucket filter matches multi-bucket doc covering it + whole-account docs
  const curEur = facetCounts(overview, { leg: "cur-eur" });
  assert.equal(curEur.total, 3);

  // Not assigned filter matches only scope === "none"
  const unassigned = facetCounts(overview, { leg: "none" });
  assert.equal(unassigned.total, 3);
  assert.equal(unassigned.family.advice, 3);
});

test("renderFilingsTableRows hides sub-account column when account has no subaccounts and shows placement when present", () => {
  const doc = {
    document_id: "d1",
    account_id: "a1",
    artifact_family: "statement",
    filename: "statement_2026-10.pdf",
    period_end: "2026-10-31",
    channel: "upload",
    placement_scope: "account",
    subaccount_ids: [],
  };
  const noSubsHtml = renderFilingsTableRows([doc], { subaccounts: [] });
  assert.doesNotMatch(noSubsHtml, /col-subacct/);
  const withSubsHtml = renderFilingsTableRows([doc], { subaccounts: TWO_BUCKET_BANK });
  assert.match(withSubsHtml, /col-subacct/);
  assert.match(withSubsHtml, />All</);
});

test("renderFilingsTableRows does not duplicate CSV badge after Tx CSV title", () => {
  const txCsvDoc = {
    document_id: "d-csv-1",
    account_id: "a1",
    artifact_family: "transactions_csv",
    filename: "ABC_123456.csv",
    title: "Tx CSV",
    period_end: "2026-11-30",
    channel: "upload",
    placement_scope: "account",
    subaccount_ids: [],
  };
  const html = renderFilingsTableRows([txCsvDoc], { subaccounts: [] });
  assert.match(html, />Tx CSV<\/a>/);
  assert.doesNotMatch(html, /fmt-badge/);

  const normalCsvDoc = {
    ...txCsvDoc,
    document_id: "d-csv-2",
    title: "Movements",
  };
  const normalHtml = renderFilingsTableRows([normalCsvDoc], { subaccounts: [] });
  assert.match(normalHtml, />Movements<\/a> <span class="fmt-badge">CSV<\/span>/);
});

test("renderSubaccountMonthGridHtml renders server-computed subaccount rows, year pills, and clickable Unassigned row", () => {
  const overview = {
    this_month: "2026-03",
    coverage_timeline: {
      mode: "subaccounts",
      this_period: "2026-03",
      years: ["2026", "2025"],
      on_demand: false,
      summary: { missing_count: 1, waiting_for_confirmation_count: 0 },
      missing_periods: ["2026-02"],
      rows: [
        {
          id: "eur",
          type: "subaccount",
          label: "EUR ·2221",
          bucket_count: 1,
          periods: {
            "2025-12": { state: "on_file", on_file_buckets: 1, synci_buckets: 0, total_buckets: 1, doc_count: 1, synci_count: 0 },
            "2026-01": { state: "on_file", on_file_buckets: 1, synci_buckets: 0, total_buckets: 1, doc_count: 1, synci_count: 0 },
            "2026-02": { state: "missing", on_file_buckets: 0, synci_buckets: 0, total_buckets: 1, doc_count: 0, synci_count: 0 },
            "2026-03": { state: "current", on_file_buckets: 1, synci_buckets: 0, total_buckets: 1, doc_count: 1, synci_count: 0 },
          },
        },
        {
          id: "usd",
          type: "subaccount",
          label: "USD ·2222",
          bucket_count: 1,
          periods: {
            "2026-01": { state: "synci_only", on_file_buckets: 0, synci_buckets: 1, total_buckets: 1, doc_count: 0, synci_count: 1 },
            "2026-02": { state: "on_file", on_file_buckets: 1, synci_buckets: 0, total_buckets: 1, doc_count: 1, synci_count: 0 },
            "2026-03": { state: "current", on_file_buckets: 0, synci_buckets: 1, total_buckets: 1, doc_count: 0, synci_count: 1 },
          },
        },
      ],
      unassigned_row: {
        id: "none",
        type: "unassigned",
        label: "Not assigned",
        bucket_count: 1,
        periods: {
          "2026-01": { state: "on_file", on_file_buckets: 1, synci_buckets: 0, total_buckets: 1, doc_count: 2, synci_count: 0 },
        },
      },
    },
  };
  const html = renderSubaccountMonthGridHtml(overview, {
    selectedMonth: "2026-01",
    selectedLeg: "eur",
  });
  assert.match(html, /data-grid-year="2026"/);
  assert.match(html, /data-grid-year="2025"/);
  assert.match(html, /data-leg="eur"/);
  assert.match(html, /data-month="2026-01"/);
  assert.match(html, /month-cell is-docs selected/);
  assert.match(html, /data-leg="none" data-month="2026-01"/);
  assert.match(html, /Not assigned/);
  assert.match(html, /month-cell is-current has-activity" data-leg="eur" data-month="2026-03"/);
  assert.match(html, /EUR ·2221 · Mar 2026 · This month, still open \(MTD export\)/);
  assert.match(html, /USD ·2222 · Mar 2026 · This month, still open \(Synci captures\)/);

  const onDemandHtml = renderSubaccountMonthGridHtml({
    ...overview,
    coverage_timeline: { ...overview.coverage_timeline, on_demand: true },
  });
  assert.match(onDemandHtml, /On demand · no scheduled statements/);
});

test("applySubaccountMonthCellClick toggles both legFilter and periodFilter", () => {
  const s1 = applySubaccountMonthCellClick({ legFilter: "", periodFilter: "" }, { leg: "eur", month: "2026-01" });
  assert.deepEqual(s1, { legFilter: "eur", periodFilter: "2026-01" });

  // Clicking the same cell again clears both filters
  const s2 = applySubaccountMonthCellClick(s1, { leg: "eur", month: "2026-01" });
  assert.deepEqual(s2, { legFilter: "", periodFilter: "" });

  // Clicking a different cell switches both filters
  const s3 = applySubaccountMonthCellClick(s1, { leg: "kind:current", month: "2026-02" });
  assert.deepEqual(s3, { legFilter: "kind:current", periodFilter: "2026-02" });
});

test("renderFilingsTableRows renders interactive sub-account button when subaccounts exist", () => {
  const doc = {
    document_id: "d-int-1",
    account_id: "a1",
    artifact_family: "statement",
    filename: "stmt_2026-10.pdf",
    period_end: "2026-10-31",
    channel: "upload",
    placement_scope: "subaccounts",
    subaccount_ids: ["eur"],
  };
  const html = renderFilingsTableRows([doc], { subaccounts: TWO_BUCKET_BANK });
  assert.match(html, /<button[^>]*data-subacct-edit="d-int-1"/);
  assert.match(html, />EUR ·2221<\/button>/);

  // Non-editable mode (e.g., Synci drawer) renders static badge without button
  const readonlyHtml = renderFilingsTableRows([doc], { subaccounts: TWO_BUCKET_BANK, editableSubaccounts: false });
  assert.doesNotMatch(readonlyHtml, /<button[^>]*data-subacct-edit/);
  assert.match(readonlyHtml, /<span class="badge info"[^>]*>EUR ·2221<\/span>/);
});
