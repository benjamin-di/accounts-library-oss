import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const WEB_ASSETS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../src/accounts_library/web_static/assets");

import { isAutoRow, isPortalRow, state } from "../../src/accounts_library/web_static/assets/core.js";
import { planDueSyncQueue, renderActionControlHtml } from "../../src/accounts_library/web_static/assets/jobs.js";
import { partitionCoverageRows, refreshAccountsAndRail, renderAccountShellHtml, renderCoverageRows, renderMonthGridHtml, renderObservedProviderPanelHtml, renderSubaccountFilterBarHtml } from "../../src/accounts_library/web_static/assets/views.js";

test("account header does not show Backfill incomplete badge for on_demand accounts", () => {
  const prevAccounts = state.accounts;
  const prevCoverageMap = state.coverageMap;
  try {
    const onDemandAcct = {
      account_id: "acct-ondemand",
      display_name: "On Demand Broker",
      institution: "Acme",
      owner_scope: "alex",
      channel: "upload",
      document_count: 2,
      status: "active",
      coverage_status: "on_demand",
      cadence: "on_demand",
      sync_plan: { kind: "backfill", missing_months: 3 },
    };
    const currentAcct = {
      account_id: "acct-current",
      display_name: "Current Bank",
      institution: "Acme",
      owner_scope: "alex",
      channel: "vnc",
      document_count: 12,
      status: "active",
      coverage_status: "current",
      cadence: "monthly",
      sync_plan: { kind: "backfill", missing_months: 3 },
    };
    state.accounts = [onDemandAcct, currentAcct];
    state.coverageMap = new Map([
      [onDemandAcct.account_id, onDemandAcct],
      [currentAcct.account_id, currentAcct],
    ]);

    const onDemandHtml = renderAccountShellHtml(onDemandAcct.account_id);
    assert.ok(!onDemandHtml.includes("earlier mo missing"), "on_demand account must not show missing-history badge");
    assert.ok(!onDemandHtml.includes("History incomplete"), "on_demand account must not show History incomplete badge");

    const currentHtml = renderAccountShellHtml(currentAcct.account_id);
    assert.ok(currentHtml.includes("3 earlier mo missing"), "current account with backfill plan should show earlier mo missing badge");
  } finally {
    state.accounts = prevAccounts;
    state.coverageMap = prevCoverageMap;
  }
});

test("renderMonthGridHtml renders server-computed coverage_timeline for on-demand and hybrid accounts", () => {
  const onDemandHtml = renderMonthGridHtml({
    this_month: "2026-12",
    coverage_timeline: {
      mode: "account",
      this_period: "2026-12",
      years: ["2026"],
      on_demand: true,
      has_documents: true,
      periods: [{ period: "2026-01", state: "on_file", doc_count: 1, synci_count: 0, other_count: 0, families: ["estatement"] }],
      missing_periods: [],
      summary: { missing_count: 0 },
    },
  });
  assert.ok(!onDemandHtml.includes("due months missing"), "on_demand must not claim due months are missing");
  assert.ok(onDemandHtml.includes("On demand"));

  const hybridHtml = renderMonthGridHtml({
    this_month: "2026-12",
    coverage_timeline: {
      mode: "account",
      this_period: "2026-12",
      years: ["2026"],
      on_demand: false,
      has_documents: true,
      periods: [
        { period: "2026-09", state: "on_file", doc_count: 1, synci_count: 0, other_count: 0, families: ["estatement"] },
        { period: "2026-10", state: "synci_only", doc_count: 0, synci_count: 2, other_count: 0, families: ["synci_capture"] },
      ],
      missing_periods: ["2026-10"],
      summary: { missing_count: 1 },
    },
  });
  assert.ok(hybridHtml.includes("1 due month missing in backfill window"), "hybrid account with Synci-only due month must surface missing count");
  assert.ok(hybridHtml.includes("is-synci"));

  const mtdHtml = renderMonthGridHtml({
    this_month: "2026-12",
    coverage_timeline: {
      mode: "account",
      this_period: "2026-12",
      years: ["2026"],
      on_demand: false,
      has_documents: true,
      periods: [
        { period: "2026-12", state: "on_file", doc_count: 1, synci_count: 2, other_count: 0, families: ["transactions_csv"] },
      ],
      missing_periods: [],
      summary: { missing_count: 0 },
    },
  });
  assert.ok(mtdHtml.includes("month-cell is-current has-activity"), "current month with MTD activity must render as is-current has-activity");
  assert.ok(mtdHtml.includes("This month, still open (1 MTD export + 2 Synci)"));
});

test("renderCoverageRows uses primaryAccountStatus for feed-unhealthy and closed-due rows", () => {
  const rows = [
    {
      account_id: "acct-feed-err",
      display_name: "Feed Err Bank",
      institution: "Acme",
      owner_scope: "alex",
      channel: "synci",
      status: "active",
      coverage_status: "current",
      cadence: "monthly",
      document_count: 5,
      evidence_through: "2026-11-30",
      feed_health: { status: "error", detail: "Token expired" },
    },
    {
      account_id: "acct-closed-due",
      display_name: "Closed Bank",
      institution: "Acme",
      owner_scope: "alex",
      channel: "vnc",
      status: "closed",
      closed_on: "2026-10-15",
      coverage_status: "due",
      expected_close_period_end: "2026-10-31",
      cadence: "monthly",
      document_count: 8,
      evidence_through: "2026-09-30",
    },
  ];
  const html = renderCoverageRows(rows);
  assert.ok(!html.includes("Up to date"), "feed-unhealthy row must not show green Up to date badge");
  assert.ok(html.includes("Feed error"), "feed-unhealthy row must show Feed error badge");
  assert.match(html, /Closed.*final statement due/i, "closed-due row must show closed final statement due label");
});

test("partitionCoverageRows excludes feed-unhealthy rows from activeCurrent and includes closed-due in attentionRows", () => {
  const rows = [
    { account_id: "acct-ok", status: "active", coverage_status: "current", feed_health: { status: "ok" } },
    { account_id: "acct-feed-err", status: "active", coverage_status: "current", feed_health: { status: "error" } },
    { account_id: "acct-closed-ok", status: "closed", coverage_status: "closed", feed_health: null },
    { account_id: "acct-closed-due", status: "closed", coverage_status: "due", feed_health: null },
  ];
  const summary = partitionCoverageRows(rows);
  assert.equal(summary.activeCurrent, 1, "feed-unhealthy row must not be counted in Up to date");
  assert.equal(summary.activeFeedUnhealthy, 1);
  assert.equal(summary.activeDue, 1, "closed-due row must count in activeDue");
  assert.equal(summary.attentionCount, 2, "attentionCount must include both feed-unhealthy and closed-due rows");
  assert.deepEqual(
    summary.attentionRows.map((r) => r.account_id),
    ["acct-closed-due", "acct-feed-err"],
  );
});

test("refreshAccountsAndRail refetches /api/coverage and updates coverageMap", async () => {
  const prevFetch = globalThis.fetch;
  const prevDoc = globalThis.document;
  const prevAccounts = state.accounts;
  const prevCoverage = state.coverage;
  const prevCoverageMap = state.coverageMap;
  const prevCoverageStatus = state.coverageStatus;
  const urls = [];
  try {
    globalThis.document = { getElementById: () => null };
    globalThis.fetch = async (url) => {
      urls.push(String(url));
      if (String(url).startsWith("/api/accounts")) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          json: async () => ({ accounts: [{ account_id: "acct-new", display_name: "New Bank", status: "active" }] }),
        };
      }
      if (String(url).startsWith("/api/coverage")) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          json: async () => ({
            as_of: "2026-12-07",
            rows: [{ account_id: "acct-new", status: "active", coverage_status: "current", evidence_through: "2026-11-30" }],
          }),
        };
      }
      throw new Error(`Unexpected URL: ${url}`);
    };
    state.coverageMap = new Map();
    await refreshAccountsAndRail();
    assert.ok(urls.some((u) => u.startsWith("/api/coverage")), "refreshAccountsAndRail must refetch /api/coverage");
    assert.equal(state.coverageMap.get("acct-new")?.coverage_status, "current");
    assert.equal(state.coverageStatus, "loaded");

    // When /api/coverage fails, coverageStatus becomes "error" and header refreshes with "Status unavailable"
    let headerReplaced = false;
    const prevSelected = state.selectedAccountId;
    const prevTab = state.tab;
    state.tab = "documents";
    state.selectedAccountId = "acct-err";
    const mockPane = {
      querySelector: (sel) =>
        sel === ".account-header-card"
          ? {
              replaceWith: (node) => {
                headerReplaced = String(node?.innerHTML || "").includes("Status unavailable");
              },
            }
          : null,
    };
    globalThis.document = {
      getElementById: (id) => (id === "main-pane" ? mockPane : null),
      querySelector: () => null,
      createElement: () => ({
        _html: "",
        set innerHTML(v) {
          this._html = v;
        },
        get content() {
          const html = this._html;
          return {
            firstElementChild: {
              innerHTML: html,
              querySelector: () => null,
              querySelectorAll: () => [],
            },
          };
        },
      }),
    };
    globalThis.fetch = async (url) => {
      if (String(url).startsWith("/api/accounts")) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          json: async () => ({ accounts: [{ account_id: "acct-err", display_name: "Err Bank", status: "active" }] }),
        };
      }
      return { ok: false, status: 500, headers: { get: () => "application/json" }, json: async () => ({ detail: "boom" }) };
    };
    state.coverageMap = new Map();
    await refreshAccountsAndRail();
    assert.equal(state.coverageStatus, "error");
    assert.equal(headerReplaced, true);
    state.selectedAccountId = prevSelected;
    state.tab = prevTab;
  } finally {
    globalThis.fetch = prevFetch;
    globalThis.document = prevDoc;
    state.accounts = prevAccounts;
    state.coverage = prevCoverage;
    state.coverageMap = prevCoverageMap;
    state.coverageStatus = prevCoverageStatus;
  }
});

test("refreshDataInPlace refreshes the account header even when totalNew is 0", async () => {
  const prevFetch = globalThis.fetch;
  const prevDoc = globalThis.document;
  const prevTab = state.tab;
  const prevAcctId = state.selectedAccountId;
  const prevActiveDocId = state.activeDocId;
  const prevTriage = state.triageMode;
  const prevAccounts = state.accounts;
  const prevCoverage = state.coverage;
  const prevCoverageMap = state.coverageMap;
  const prevCoverageStatus = state.coverageStatus;
  let replacedWith = null;
  try {
    const fakeExistingCard = {
      replaceWith(next) {
        replacedWith = next;
      },
    };
    const fakePane = {
      scrollTop: 0,
      querySelector(sel) {
        if (sel === ".account-header-card") return fakeExistingCard;
        return null;
      },
      querySelectorAll: () => [],
    };
    globalThis.document = {
      title: "",
      addEventListener: () => {},
      getElementById(id) {
        if (id === "main-pane") return fakePane;
        return null;
      },
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement(tag) {
        if (tag === "template") {
          return {
            _html: "",
            set innerHTML(v) { this._html = v; },
            get content() {
              return {
                firstElementChild: {
                  html: this._html,
                  querySelector: () => null,
                  querySelectorAll: () => [],
                },
              };
            },
          };
        }
        return {};
      },
    };
    const { refreshDataInPlace } = await import("../../src/accounts_library/web_static/assets/app.js");
    state.tab = "documents";
    state.selectedAccountId = "acct-a";
    state.activeDocId = null;
    state.triageMode = false;

    globalThis.fetch = async (url) => {
      const u = String(url);
      const body = u.startsWith("/api/me")
        ? { ledgers: [], stats: { documents: 1 }, automated_feeds: [], runners: {} }
        : u.startsWith("/api/accounts")
          ? { accounts: [{ account_id: "acct-a", display_name: "Alpha Bank", institution: "Acme", owner_scope: "alex", channel: "vnc", status: "active", document_count: 1 }] }
          : u.startsWith("/api/coverage")
            ? { as_of: "2026-12-07", rows: [{ account_id: "acct-a", status: "active", coverage_status: "current", evidence_through: "2026-12-07", last_clean_check_to: "2026-12-07", latest_close_period_end: "2026-10-31" }] }
            : { sources: [] };
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        json: async () => body,
      };
    };

    await refreshDataInPlace({ totalNew: 0 });
    assert.ok(replacedWith, "account header card must be replaced when totalNew is 0");
    assert.ok(replacedWith.html.includes("2026-12-07"), "refreshed header must contain updated evidence_through");
  } finally {
    globalThis.fetch = prevFetch;
    globalThis.document = prevDoc;
    state.tab = prevTab;
    state.selectedAccountId = prevAcctId;
    state.activeDocId = prevActiveDocId;
    state.triageMode = prevTriage;
    state.accounts = prevAccounts;
    state.coverage = prevCoverage;
    state.coverageMap = prevCoverageMap;
    state.coverageStatus = prevCoverageStatus;
  }
});

test("planDueSyncQueue includes laptop and android portal runner channels", () => {
  const rows = [
    { account_id: "alpha-1", provider: "alpha", channel: "laptop", status: "active", coverage_status: "due" },
    { account_id: "beta-1", provider: "beta", channel: "android", status: "active", coverage_status: "missing" },
    { account_id: "gamma-1", provider: "gamma", channel: "synci", secondary_channel: "laptop", status: "active", coverage_status: "due" },
    { account_id: "delta-1", provider: "delta", channel: "upload", status: "active", coverage_status: "due" },
  ];
  const planned = planDueSyncQueue(rows, null);
  assert.deepEqual(
    planned.map((p) => p.provider).sort(),
    ["alpha", "beta", "gamma"],
    "laptop and android primary/secondary channels must be treated as portal-capable",
  );
  assert.equal(isPortalRow({ channel: "laptop" }), true);
  assert.equal(isPortalRow({ channel: "android" }), true);
  assert.equal(isPortalRow({ channel: "synci", secondary_channel: "android" }), true);
  assert.equal(isAutoRow({ channel: "laptop" }), false);
  assert.equal(isAutoRow({ channel: "android" }), false);
  assert.equal(isAutoRow({ channel: "synci", secondary_channel: "laptop" }), true);
});

test("app.css keeps cov-feeds-summary visible on desktop and removes dead .feed-strip rules", () => {
  const css = fs.readFileSync(path.join(WEB_ASSETS_DIR, "app.css"), "utf8");
  assert.ok(!/\.cov-feeds-collapse\s*>\s*summary\.cov-feeds-summary\s*\{\s*display:\s*none\s*;?\s*\}/.test(css), "summary must not be hidden on desktop");
  assert.ok(!css.includes(".feed-strip"), "dead .feed-strip selector must be removed");
});

test("P3: sub-account group can collapse explicitly while a child is active", () => {
  const subs = [
    { subaccount_id: "cur-1", label: "EUR 1", kind: "current", currency: "EUR", status: "active" },
    { subaccount_id: "cur-2", label: "USD 2", kind: "current", currency: "USD", status: "active" },
    { subaccount_id: "cur-3", label: "GBP 3", kind: "current", currency: "GBP", status: "active" },
    { subaccount_id: "cur-4", label: "CHF 4", kind: "current", currency: "CHF", status: "active" },
    { subaccount_id: "cur-5", label: "HKD 5", kind: "current", currency: "HKD", status: "active" },
  ];
  const expanded = renderSubaccountFilterBarHtml(subs, { activeFilter: "cur-1", expandedKind: "" });
  assert.ok(expanded.includes('aria-expanded="true"'), "child active defaults to expanded");
  const collapsed = renderSubaccountFilterBarHtml(subs, { activeFilter: "cur-1", expandedKind: null });
  assert.ok(collapsed.includes('aria-expanded="false"'), "explicit null expandedKind must collapse even when a child is active");
  assert.ok(!collapsed.includes("subacct-buckets-row"), "collapsed group must not render buckets row");
});

test("P3: cadence-chip keeps focus-visible ring and avoids undefined var(--line)", () => {
  const css = fs.readFileSync(path.join(WEB_ASSETS_DIR, "app.css"), "utf8");
  assert.ok(!css.includes("var(--line)"), "app.css must not reference undefined var(--line)");
  assert.ok(!/\.cadence-chip:focus-visible\s*\{[^}]*outline:\s*none/.test(css), "cadence-chip:focus-visible must not remove focus outline");
  assert.ok(css.includes(".sync-overflow-menu.is-floating"), "overflow menu must support floating escape from .table-scroll");
});

test("P3: overflow menu items have role=menuitem and feed dots have aria-label", () => {
  const prevMe = state.me;
  try {
    state.me = {
      fetch_enabled: true,
      fetch_available: true,
      runners: { laptop: { available: true, label: "Laptop" }, vnc: { available: true, label: "VNC" } },
      policies: { acme: { available_runners: ["laptop", "vnc"], has_archive_mode: true } },
    };
    const actionHtml = renderActionControlHtml(
      { account_id: "acme-1", provider: "acme", channel: "vnc", status: "active" },
      { extraMenuItemsHtml: `<button type="button" class="sync-menu-item" role="menuitem">Extra</button>` },
    );
    const items = actionHtml.match(/class="sync-menu-item[^"]*"[^>]*>/g) || [];
    assert.ok(items.length >= 4, "expected overflow menu items");
    for (const tag of items) {
      assert.ok(tag.includes('role="menuitem"'), `menu item missing role="menuitem": ${tag}`);
    }
  } finally {
    state.me = prevMe;
  }

  const rowHtml = renderCoverageRows([
    {
      account_id: "acct-1",
      display_name: "Alpha",
      institution: "Acme",
      owner_scope: "alex",
      channel: "synci",
      status: "active",
      coverage_status: "current",
      cadence: "monthly",
      document_count: 1,
      feed_health: { status: "ok" },
    },
  ]);
  assert.match(rowHtml, /class="status-dot feed-dot ok"[^>]*aria-label="Feed healthy"/, "feed status dot must have aria-label");
});

test("P3: quarterly and annual due labels format as Q3 2026 and 2025", () => {
  const prevAccounts = state.accounts;
  const prevCoverageMap = state.coverageMap;
  try {
    const qAcct = {
      account_id: "acct-q",
      display_name: "Quarterly Fund",
      institution: "Acme",
      owner_scope: "alex",
      channel: "upload",
      document_count: 3,
      status: "active",
      coverage_status: "due",
      cadence: "quarterly",
      next_due_on: "2026-10-15",
      next_due_period_end: "2026-09-30",
    };
    const aAcct = {
      account_id: "acct-a",
      display_name: "Annual Fund",
      institution: "Acme",
      owner_scope: "alex",
      channel: "upload",
      document_count: 1,
      status: "active",
      coverage_status: "due",
      cadence: "annual",
      next_due_on: "2026-01-31",
      next_due_period_end: "2025-12-31",
    };
    state.accounts = [qAcct, aAcct];
    state.coverageMap = new Map([
      [qAcct.account_id, qAcct],
      [aAcct.account_id, aAcct],
    ]);
    const qHtml = renderAccountShellHtml(qAcct.account_id);
    assert.ok(qHtml.includes("<b>Q3 2026</b>"), `expected Q3 2026 in quarterly due label, got: ${qHtml}`);
    const aHtml = renderAccountShellHtml(aAcct.account_id);
    assert.ok(aHtml.includes("<b>2025</b>"), `expected 2025 in annual due label, got: ${aHtml}`);
  } finally {
    state.accounts = prevAccounts;
    state.coverageMap = prevCoverageMap;
  }
});

test("Finding 7: header hides backfill badge on feed-unhealthy, android/laptop portal uses isPortalRow, floating menus close on scroll/resize", () => {
  const prevAccounts = state.accounts;
  const prevCoverageMap = state.coverageMap;
  const prevMe = state.me;
  try {
    const unhealthy = {
      account_id: "acct-feed-err",
      display_name: "Feed Err Bank",
      institution: "Acme",
      owner_scope: "alex",
      channel: "synci",
      document_count: 4,
      status: "active",
      coverage_status: "current",
      sync_plan: { kind: "backfill", missing_months: 3 },
      feed_health: { status: "error", detail: "sync failed" },
    };
    state.accounts = [unhealthy];
    state.coverageMap = new Map([[unhealthy.account_id, unhealthy]]);
    const hdrHtml = renderAccountShellHtml(unhealthy.account_id);
    assert.doesNotMatch(hdrHtml, /earlier mo missing|History incomplete/i, "header must hide missing-history badge when feed is unhealthy");

    state.me = {
      fetch_enabled: true,
      fetch_available: true,
      fetch_providers: ["alpha"],
      automated_feeds: [],
      policies: {},
    };
    const androidHtml = renderActionControlHtml({
      account_id: "acct-android",
      provider: "alpha",
      channel: "android",
      status: "active",
    });
    assert.match(androidHtml, /class="[^"]*fetch-btn[^"]*"[^>]*data-account-id="acct-android"/, "android portal row must be sync-capable via isPortalRow");

    const jobsSrc = fs.readFileSync(path.join(WEB_ASSETS_DIR, "jobs.js"), "utf8");
    assert.match(jobsSrc, /addEventListener\(\s*["']scroll["']/, "jobs.js must close floating overflow menus on scroll");
    assert.match(jobsSrc, /addEventListener\(\s*["']resize["']/, "jobs.js must close floating overflow menus on resize");
  } finally {
    state.accounts = prevAccounts;
    state.coverageMap = prevCoverageMap;
    state.me = prevMe;
  }
});

test("month grid names missing months in summary and keeps missing cells before first_evidence_period visible", () => {
  const prevAllYears = state.monthGridAllYears;
  const prevPeriodFilter = state.periodFilter;
  try {
    state.monthGridAllYears = true;
    state.periodFilter = "";
    const singleMissingHtml = renderMonthGridHtml({
      coverage_timeline: {
        mode: "account",
        has_documents: true,
        on_demand: false,
        this_period: "2026-12",
        first_evidence_period: "2016-07",
        grid_years: ["2026", "2016"],
        missing_periods: ["2016-06"],
        summary: { missing_count: 1 },
        periods: [
          { period: "2016-06", state: "missing", doc_count: 0 },
          { period: "2016-07", state: "on_file", doc_count: 1 },
          { period: "2026-09", state: "on_file", doc_count: 2 },
        ],
      },
    });
    assert.ok(
      singleMissingHtml.includes("1 due month missing in backfill window (Jun 2016)"),
      "single missing month must be named in summary even when in an earlier year",
    );
    assert.match(
      singleMissingHtml,
      /data-month="2016-06"/,
      "missing cell before first_evidence_period must render as a visible cell, not hidden is-before",
    );

    const rangeMissingHtml = renderMonthGridHtml({
      coverage_timeline: {
        mode: "account",
        has_documents: true,
        on_demand: false,
        this_period: "2026-12",
        first_evidence_period: "2026-01",
        grid_years: ["2026"],
        missing_periods: ["2026-01", "2026-02", "2026-03", "2026-04"],
        summary: { missing_count: 4 },
        periods: [
          { period: "2026-01", state: "missing", doc_count: 0 },
          { period: "2026-05", state: "on_file", doc_count: 1 },
        ],
      },
    });
    assert.ok(
      rangeMissingHtml.includes("4 due months missing in backfill window (Jan 2026–Apr 2026)"),
      "4+ missing months must show first–last range in summary",
    );
  } finally {
    state.monthGridAllYears = prevAllYears;
    state.periodFilter = prevPeriodFilter;
  }
});

test("Slice 3: renderObservedProviderPanelHtml is strictly read-only and escapes output", () => {
  assert.equal(renderObservedProviderPanelHtml(null), "");
  assert.equal(renderObservedProviderPanelHtml({ providers: [] }), "");

  const html = renderObservedProviderPanelHtml({
    providers: [
      {
        provider: "demo-bank",
        display_name: "Demo <Bank>",
        observed_at: "2026-12-08T07:00:00Z",
        stale_map: true,
        stale_map_reasons: ["unmapped_accounts", "unrecognized_categories"],
        unmapped_accounts: [{ ref: "****2222", kind: "savings", currency: "USD" }],
        untracked_doc_types: [{ artifact_id: "mystery-doc", item_count: 2, source: "observed_artifact" }],
        listed_not_on_file_count: 1,
        listed_not_on_file: [{ artifact_id: "statement", period: "2026-10", account_ref: "****1111", count: 1 }],
        pending_confirmations: [{ artifact: "fees", outcome: "timed_out", reason: "app_push" }],
      },
      {
        provider: "clean-bank",
        display_name: "Clean Bank",
        observed_at: "2026-12-08T07:05:00Z",
        stale_map: false,
        stale_map_reasons: [],
        unmapped_accounts: [],
        untracked_doc_types: [],
        listed_not_on_file_count: 0,
        listed_not_on_file: [],
        pending_confirmations: [],
      },
    ],
  });

  assert.match(html, /id="observed-provider-panel"/);
  assert.match(html, /Demo &lt;Bank&gt;/, "provider display_name must be HTML-escaped");
  assert.match(html, /Stale map/);
  assert.match(html, /In sync/);
  assert.match(html, /\*\*\*\*2222 \(savings\) USD/);
  assert.match(html, /mystery-doc \(2\)/);
  assert.match(html, /statement 2026-10 \[\*\*\*\*1111\]/);
  assert.match(html, /fees: timed_out \(app_push\)/);
  assert.doesNotMatch(html, /<(button|input|form|select)\b/i, "panel must be strictly read-only with no mutation controls");
});

test("header badge hides on explicit zero, falls back to History incomplete, and month note aligns trashed periods", () => {
  const prevAccounts = state.accounts;
  const prevCoverageMap = state.coverageMap;
  try {
    const zeroMissing = {
      account_id: "acct-zero",
      display_name: "Zero Missing Bank",
      institution: "Acme",
      owner_scope: "alex",
      channel: "vnc",
      document_count: 12,
      status: "active",
      coverage_status: "current",
      cadence: "monthly",
      sync_plan: { kind: "backfill", missing_months: 0 },
    };
    const unknownCount = {
      account_id: "acct-unknown",
      display_name: "Unknown Count Bank",
      institution: "Acme",
      owner_scope: "alex",
      channel: "vnc",
      document_count: 12,
      status: "active",
      coverage_status: "current",
      cadence: "monthly",
      sync_plan: { kind: "backfill" },
    };
    state.accounts = [zeroMissing, unknownCount];
    state.coverageMap = new Map([
      [zeroMissing.account_id, zeroMissing],
      [unknownCount.account_id, unknownCount],
    ]);

    const zeroHtml = renderAccountShellHtml(zeroMissing.account_id);
    assert.doesNotMatch(zeroHtml, /earlier mo missing|History incomplete/i, "explicit missing_months=0 must hide badge");

    const unknownHtml = renderAccountShellHtml(unknownCount.account_id);
    assert.ok(unknownHtml.includes("History incomplete"), "missing_months omitted must show History incomplete");

    const trashedGridHtml = renderMonthGridHtml({
      coverage_timeline: {
        mode: "account",
        has_documents: true,
        on_demand: false,
        this_period: "2026-12",
        first_evidence_period: "2024-01",
        grid_years: ["2026", "2025", "2024"],
        missing_periods: ["2024-11"],
        display_missing_periods: ["2024-11", "2024-12"],
        summary: { missing_count: 2 },
        periods: [
          { period: "2024-11", state: "missing", doc_count: 0 },
          { period: "2024-12", state: "missing", doc_count: 0 },
          { period: "2026-11", state: "on_file", doc_count: 1 },
        ],
      },
    });
    assert.ok(
      trashedGridHtml.includes("2 due months missing in backfill window (Nov 2024, Dec 2024)"),
      `trashed+missing note must name both months, got: ${trashedGridHtml}`,
    );

    const cleanSubHtml = renderMonthGridHtml({
      coverage_timeline: {
        mode: "subaccounts",
        has_documents: true,
        on_demand: false,
        this_period: "2026-12",
        years: ["2026", "2025"],
        missing_periods: [],
        display_missing_periods: [],
        summary: { missing_count: 0 },
        periods: [{ period: "2026-11", state: "on_file", doc_count: 1 }],
        rows: [
          {
            id: "cash",
            type: "subaccount",
            label: "Cash",
            kind: "cash",
            bucket_count: 1,
            periods: { "2026-11": { state: "on_file", on_file_buckets: 1, total_buckets: 1, doc_count: 1 } },
          },
        ],
      },
    });
    assert.ok(
      cleanSubHtml.includes("Every due slot has a statement or export"),
      "subaccount zero-missing copy must not falsely scope to activeYear",
    );
  } finally {
    state.accounts = prevAccounts;
    state.coverageMap = prevCoverageMap;
  }
});

test("a month whose statement was not posted reads as a gap, a quiet month does not", () => {
  const cell = (extra) => renderMonthGridHtml({
    this_month: "2026-12",
    coverage_timeline: {
      mode: "account", this_period: "2026-12", years: ["2026"], on_demand: false, has_documents: true,
      periods: [
        { period: "2026-10", state: "on_file", doc_count: 1, synci_count: 0, other_count: 0 },
        { period: "2026-11", state: "verified_empty", doc_count: 0, synci_count: 0, other_count: 0, ...extra },
      ],
      missing_periods: [], summary: { missing_count: 0, not_posted_count: extra.not_posted ? 1 : 0 },
    },
  });
  const button = (html) => html.match(/<button[^>]*data-month="2026-11"[^>]*>/)[0];
  const late = cell({ not_posted: true });
  assert.match(button(late), /is-gap.*statement not posted/);
  assert.ok(late.includes("1 mo checked, statement not posted"));
  assert.ok(!late.includes("Every due month has a statement or export"));
  assert.match(button(cell({})), /is-checked.*nothing issued/);
  assert.match(button(cell({ account_empty: true })), /is-checked.*account empty, no statement expected/);
});

test("the overview says when a late statement was last looked for", () => {
  const row = { account_id: "a", coverage_status: "due", next_due_on: "2026-12-15", last_clean_check_to: "2026-12-02", due_checked_on: "2026-12-20" };
  assert.ok(renderCoverageRows([{ ...row, due_reason: "not_posted" }]).includes("Due 2026-12-15 · checked 2026-12-20"));
  assert.ok(!renderCoverageRows([row]).includes("checked 2026-12-20"));
});
