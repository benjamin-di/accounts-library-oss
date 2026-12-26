import assert from "node:assert/strict";
import test from "node:test";

import {
  archiveContentsHtml,
  archiveStripHtml,
  extractionErrorBannerHtml,
  fromArchiveBadgeHtml,
  activityDayLabel,
  activityEventTitle,
  buildAccountActivity,
  summarizeActivityReason,
  activitySkippedSummary,
  humanizeActivityReason,
  buildAccountUrl,
  buildDocUrl,
  periodFilterQuery,
  stripExtractionManifest,
  closeAllModals,
  closeTopModal,
  docFormat,
  docYear,
  fmtPeriod,
  fmtPeriodExact,
  humanizeDocTitle,
  esc,
  formatAccountCoverageMeta,
  formatAttentionBreakdown,
  highlightTermHtml,
  highlightTermsInHtml,
  isSafeSameOriginUrl,
  mergeAndSortActivity,
  normalizeSourceFilter,
  orderFamilies,
  parseNumericForSort,
  pickBalanceColumns,
  pickJsonColumns,
  primaryAccountStatus,
  pushModal,
  renderDiagnosticsDetailsHtml,
  renderGfmSafe,
  renderRedlineDiffHtml,
  splitGfmRow,
  quietFeedReason,
  canEditLedger,
  isAclManagedLedger,
  fmtScope,
  sharedScopeOptionLabel,
  sharedTargetNoun,
  shortAccountSlug,
  isOpaqueUuidId,
  getProviderOptionSpecs,
  renderProviderOptionsFieldsHtml,
  workspaceRootUrl,
  state,
} from "../../src/accounts_library/web_static/assets/core.js";
import { renderActionControlHtml } from "../../src/accounts_library/web_static/assets/jobs.js";

test("esc escapes HTML metacharacters", () => {
  assert.equal(esc('<script>"&\'</script>'), "&lt;script&gt;&quot;&amp;&#39;&lt;/script&gt;");
});

test("highlightTermHtml is entity-safe and does not corrupt HTML entities", () => {
  // Searching for "amp" in "A & B amp" must not corrupt the &amp; entity for "&".
  const out = highlightTermHtml("A & B amp", "amp");
  assert.ok(out.includes("A &amp; B "));
  assert.ok(out.includes('<mark class="proof-mark hit-mark">amp</mark>'));
  assert.ok(!out.includes("&<mark"));

  // Searching for literal "& Co" highlights safely as &amp; Co.
  const out2 = highlightTermHtml("Broker Beta & Co", "& Co");
  assert.equal(out2, 'Broker Beta <mark class="proof-mark hit-mark">&amp; Co</mark>');
});

test("isSafeSameOriginUrl accepts same-origin and relative paths, rejects foreign/javascript URLs", () => {
  const origin = "https://accounts.example.test";
  assert.equal(isSafeSameOriginUrl("/connect/lnk_123", origin), true);
  assert.equal(isSafeSameOriginUrl("https://accounts.example.test/connect/lnk_123", origin), true);
  assert.equal(isSafeSameOriginUrl("https://evil.example/phish", origin), false);
  assert.equal(isSafeSameOriginUrl("javascript:alert(1)", origin), false);
  assert.equal(isSafeSameOriginUrl("", origin), false);
});

test("splitGfmRow handles escaped pipes cleanly", () => {
  assert.deepEqual(splitGfmRow("| Date | Note \\| Detail | Amount |"), ["Date", "Note | Detail", "Amount"]);
});

test("renderGfmSafe escapes HTML in markdown cells", () => {
  const html = renderGfmSafe("| Col |\n| --- |\n| <img src=x onerror=alert(1)> |");
  assert.ok(!html.includes("<img "));
  assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderDiagnosticsDetailsHtml returns collapsed details and escapes XSS", () => {
  const html = renderDiagnosticsDetailsHtml(
    { stage: "<script>alert(1)</script>" },
    { total: 2.5 },
    { run_id: "r1", runner: "vnc" },
  );
  assert.ok(html.startsWith("<details "));
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.equal(renderDiagnosticsDetailsHtml({}, {}), "");
});

test("parseNumericForSort parses formatted numbers and currency", () => {
  assert.equal(parseNumericForSort("$1,234.50"), 1234.5);
  assert.equal(parseNumericForSort("(500.25)"), -500.25);
  assert.equal(parseNumericForSort("not-a-number"), null);
});

test("pickBalanceColumns and pickJsonColumns select preferred columns", () => {
  const bCols = pickBalanceColumns([{ currency: "EUR", amount: 100, balance_type: "closing", extra: 1 }]);
  assert.ok(bCols.includes("currency"));
  assert.ok(bCols.includes("amount"));
  const tCols = pickJsonColumns([{ date: "2026-01-01", description: "Coffee", amount: -5 }]);
  assert.ok(tCols.includes("date"));
  assert.ok(tCols.includes("amount"));
});

test("mergeAndSortActivity merges and sorts newest first", () => {
  const items = mergeAndSortActivity(
    [{ created_at: "2026-01-01T10:00:00Z", status: "ok", provider: "bank-alpha" }],
    [{ started_at: "2026-01-02T10:00:00Z", status: "ok", provider: "custody-gamma" }],
  );
  assert.equal(items.length, 2);
  assert.equal(items[0].ts, "2026-01-02T10:00:00Z");
});

test("pushModal and closeTopModal follow LIFO order", () => {
  const closed = [];
  pushModal("m1", () => closed.push("m1"));
  pushModal("m2", () => closed.push("m2"));
  assert.equal(closeTopModal(), true);
  assert.deepEqual(closed, ["m2"]);
  assert.equal(closeTopModal(), true);
  assert.deepEqual(closed, ["m2", "m1"]);
  assert.equal(closeTopModal(), false);
});

test("renderRedlineDiffHtml renders styled added/removed lines and escapes HTML", () => {
  const html = renderRedlineDiffHtml(
    {
      added_lines: 1,
      removed_lines: 1,
      hunks: [
        { type: "removed", lines: ["old <tag>"] },
        { type: "added", lines: ["new <tag>"] },
      ],
    },
    { filename: "new.pdf" },
    "prev_1",
  );
  assert.ok(html.includes('id="diff-close-btn"'));
  assert.ok(html.includes("diff-line-added"));
  assert.ok(html.includes("diff-line-removed"));
  assert.ok(!html.includes("<tag>"));
  assert.ok(html.includes("&lt;tag&gt;"));
});

test("highlightTermsInHtml marks all occurrences, supports multi-word, and preserves entities and tags", () => {
  const src = '<p class="amp">R&amp;D amp and amp &lt;test&gt; closing balance</p>';
  const outAmp = highlightTermsInHtml(src, "amp");
  assert.ok(outAmp.includes("R&amp;D"), "must not corrupt &amp; entity");
  assert.ok(outAmp.includes('class="amp"'), "must not touch HTML attributes");
  assert.equal((outAmp.match(/<mark class="proof-mark hit-mark">amp<\/mark>/gi) || []).length, 2);

  const outMulti = highlightTermsInHtml(src, "closing balance");
  assert.ok(outMulti.includes('<mark class="proof-mark hit-mark">closing balance</mark>'));

  const outSplit = highlightTermsInHtml("<p>Closing foo balance</p>", "closing balance");
  assert.ok(outSplit.includes('<mark class="proof-mark hit-mark">Closing</mark>'));
  assert.ok(outSplit.includes('<mark class="proof-mark hit-mark">balance</mark>'));
});

test("formatAccountCoverageMeta shows coveredTo and appends lastStatement only when different", () => {
  assert.deepEqual(
    formatAccountCoverageMeta({ evidence_through: "2026-12-05", latest_close_period_end: "2026-06-02" }),
    { coveredTo: "2026-12-05", lastStatement: "2026-06-02", basis: "" },
  );
  assert.deepEqual(
    formatAccountCoverageMeta({ evidence_through: "2026-11-30", latest_close_period_end: "2026-11-30" }),
    { coveredTo: "2026-11-30", lastStatement: "", basis: "" },
  );
  assert.deepEqual(
    formatAccountCoverageMeta({ latest_evidence_end: "2026-10-31" }),
    { coveredTo: "2026-10-31", lastStatement: "", basis: "" },
  );
  // A newer export end is not a "last statement" after the covered-to date.
  assert.deepEqual(
    formatAccountCoverageMeta({ evidence_through: "2026-11-30", latest_evidence_end: "2026-12-07" }),
    { coveredTo: "2026-11-30", lastStatement: "", basis: "" },
  );
  // Explicit null evidence_through from /api/coverage must show "—", never falling back to latest_evidence_end/latest_period_end.
  assert.deepEqual(
    formatAccountCoverageMeta({
      evidence_through: null,
      latest_evidence_end: "2026-12-06",
      latest_period_end: "2026-12-06",
    }),
    { coveredTo: "—", lastStatement: "", basis: "" },
  );
  // Zero-statement account covered via clean check still reports basis "checked".
  assert.deepEqual(
    formatAccountCoverageMeta({
      evidence_through: "2026-12-05",
      latest_close_period_end: null,
      last_clean_check_to: "2026-12-05",
    }),
    { coveredTo: "2026-12-05", lastStatement: "", basis: "checked" },
  );
  // Explicit latest_close_period_end: null (e.g. hybrid with only Synci/tax docs) must not fall back
  // to latest_evidence_end/latest_period_end as a "last statement" or suppress "checked" basis.
  assert.deepEqual(
    formatAccountCoverageMeta({
      evidence_through: "2026-12-05",
      latest_close_period_end: null,
      latest_evidence_end: "2026-10-31",
      latest_period_end: "2026-10-31",
      last_clean_check_to: "2026-12-05",
    }),
    { coveredTo: "2026-12-05", lastStatement: "", basis: "checked" },
  );
  assert.deepEqual(
    formatAccountCoverageMeta({
      evidence_through: "2026-12-05",
      latest_close_period_end: null,
      latest_period_end: "2026-12-05",
      last_clean_check_to: "2026-12-05",
    }),
    { coveredTo: "2026-12-05", lastStatement: "", basis: "checked" },
  );
  // Absent latest_close_period_end still falls back to latest_evidence_end/latest_period_end.
  assert.deepEqual(
    formatAccountCoverageMeta({
      evidence_through: "2026-12-05",
      latest_evidence_end: "2026-10-31",
    }),
    { coveredTo: "2026-12-05", lastStatement: "2026-10-31", basis: "" },
  );
});

test("primaryAccountStatus returns a neutral pending pill before /api/coverage loads", () => {
  const acctFallback = { account_id: "acct-a", status: "active", document_count: 5 };
  const pill = primaryAccountStatus(acctFallback, 5, "loading");
  assert.equal(pill.cls, "");
  assert.equal(pill.label, "Checking…");

  const errPill = primaryAccountStatus(acctFallback, 5, "error");
  assert.equal(errPill.cls, "");
  assert.equal(errPill.label, "Status unavailable");

  const loadedFallback = primaryAccountStatus(acctFallback, 5, "loaded");
  assert.equal(loadedFallback.cls, "");
  assert.equal(loadedFallback.label, "No coverage");

  const unmapped = { account_id: "unmapped:alpha", status: "active", document_count: 3 };
  const unmappedPill = primaryAccountStatus(unmapped, 3, "loading");
  assert.equal(unmappedPill.cls, "");
  assert.notEqual(unmappedPill.label, "Checking…");
  assert.equal(unmappedPill.label, "Unmapped");
});

test("primaryAccountStatus keeps server due status at zero docs and labels closed-due accounts", () => {
  const zeroDocDue = {
    account_id: "acct-zero-due",
    status: "active",
    coverage_status: "due",
    expected_close_period_end: "2026-10-31",
    document_count: 0,
  };
  assert.deepEqual(primaryAccountStatus(zeroDocDue, 0), { cls: "warn", label: "Due 2026-10" });

  const lateStatement = { ...zeroDocDue, due_reason: "not_posted", document_count: 10 };
  assert.deepEqual(primaryAccountStatus(lateStatement, 10), { cls: "warn", label: "Not posted yet 2026-10" });

  const emptied = { ...zeroDocDue, coverage_status: "current", empty_since: "2026-09-21", document_count: 10 };
  assert.deepEqual(primaryAccountStatus(emptied, 10), { cls: "ok", label: "Empty, no statement expected" });

  const closedDue = {
    account_id: "acct-closed-due",
    status: "closed",
    closed_on: "2026-10-15",
    coverage_status: "due",
    expected_close_period_end: "2026-10-31",
    document_count: 10,
  };
  const pill = primaryAccountStatus(closedDue, 10);
  assert.equal(pill.cls, "warn");
  assert.match(pill.label, /Closed.*final statement due/i);
});

test("formatAttentionBreakdown separates missing, due, and feed issues", () => {
  assert.equal(formatAttentionBreakdown(1, 1, 0), "1 missing · 1 due");
  assert.equal(formatAttentionBreakdown(0, 2, 1), "2 due · 1 feed issue");
  assert.equal(formatAttentionBreakdown(0, 0, 0), "All up to date");
});

test("normalizeSourceFilter folds legacy channel links onto Fetched/Uploaded", () => {
  assert.equal(normalizeSourceFilter(""), "");
  assert.equal(normalizeSourceFilter("synci"), "");
  assert.equal(normalizeSourceFilter("portal"), "");
  assert.equal(normalizeSourceFilter("upload"), "upload");
  assert.equal(normalizeSourceFilter("UPLOAD"), "upload");
  for (const ch of ["feeds", "vnc", "statement-fetch", "laptop", "android", "push", "bank_sftp", "portfolio_flex_export"]) {
    assert.equal(normalizeSourceFilter(ch), "feeds", ch);
  }
});

test("orderFamilies keeps a fixed order independent of counts", () => {
  assert.deepEqual(
    orderFamilies(["screenshot", "advice", "tax", "transactions_csv", "estatement"]),
    ["estatement", "transactions_csv", "tax", "advice", "screenshot"],
  );
  // Unknown families sit before screenshot/other, sorted by label.
  assert.deepEqual(orderFamilies(["other", "zeta_new", "alpha_new", "screenshot"]), ["alpha_new", "zeta_new", "screenshot", "other"]);
});

test("docYear groups by period_end year, undated last", () => {
  assert.equal(docYear({ period_end: "2026-11-30" }), "2026");
  assert.equal(docYear({ period_end: "" }), "Undated");
  assert.equal(docYear({}), "Undated");
});

test("buildAccountUrl keeps the currency filter only on the documents subtab", () => {
  assert.equal(buildAccountUrl("bank-a", "documents", "", "", "vnc", "usd"), "/?account=bank-a&channel=vnc&leg=usd");
  assert.equal(buildAccountUrl("bank-a", "data", "", "", "", "usd"), "/?account=bank-a&tab=data");
  assert.equal(buildAccountUrl("", "documents", "", "", "", "usd"), "/");
  assert.equal(buildAccountUrl("bank-a"), "/?account=bank-a");
});

test("fmtPeriod reads whole months, quarters and years, and short ranges", () => {
  const p = (ps, pe, pl = "") => fmtPeriod({ period_start: ps, period_end: pe, period_label: pl });
  assert.equal(p("2026-11-01", "2026-11-30"), "Nov 2026");
  assert.equal(p("2026-07-01", "2026-09-30"), "Q3 2026");
  assert.equal(p("2025-01-01", "2025-12-31"), "2025");
  assert.equal(p("2026-02-01", "2026-04-30"), "Feb – Apr 2026");
  assert.equal(p("2026-10-01", "2026-12-06"), "1 Oct – 6 Dec 2026");
  assert.equal(p("2025-12-09", "2026-11-30"), "9 Dec 2025 – 30 Nov 2026");
  assert.equal(p("2026-11-30", "2026-11-30", "2026-11"), "30 Nov 2026");
  assert.equal(p(null, "2026-11-30", "2026-11"), "Nov 2026");
  assert.equal(p(null, "2026-11-30", "2026-11-30"), "30 Nov 2026");
  assert.equal(p(null, "2026-09-20", "2026-09"), "20 Sep 2026");
  assert.equal(p(null, "", "Q4"), "Q4");
  assert.equal(fmtPeriod({}, "Undated"), "Undated");
  assert.equal(fmtPeriodExact({ period_start: "2026-11-01", period_end: "2026-11-30" }), "2026-11-01 → 2026-11-30");
});

test("humanizeDocTitle prefers a real title and otherwise cleans the filename", () => {
  const t = (filename, extra = {}) => humanizeDocTitle({
    provider: "demobank", artifact_family: "estatement", filename, title: filename.replace(/\.[^.]+$/, ""), ...extra,
  });
  assert.equal(t("demobank-xx-123456-statement_2026-11.pdf"), "Statement");
  assert.equal(t("demobank--tax-form-a1-interest_2025.pdf"), "Tax form A1 interest");
  // Canonical provider--owner--rel-x--kind names read as the kind; a joint owner is kept.
  assert.equal(t("demobank--personal--rel-all--current-statement_2026-08.pdf"), "Current statement");
  assert.equal(t("demobank--personal--rel-all--savings_2026-08.csv"), "Savings");
  assert.equal(t("demobank--joint--rel-ab12--crypto-statement_2026-09.pdf"), "Joint crypto statement");
  assert.equal(t("demobank-xx-123456-current-account-eur_2026-10-01_to_2026-12-06.xls"), "Current account EUR");
  assert.equal(t("2026-09-20-demobank-usd-current-123456789012-movements-2025-12-31-to-2026-09-20.xls"), "USD current movements");
  assert.equal(t("2026-10-05_demobank-position-summary-screenshot.png"), "Position summary screenshot");
  // Opaque system names fall back to the document type.
  assert.equal(t("ABC_EDOC_1234567___20261202_X0001_123456789.pdf", { artifact_family: "tax" }), "Tax");
  // A producer title wins.
  assert.equal(t("demobank-xx-notice-000001_2026-11-30.pdf", { title: "Credit transfer received" }), "Credit transfer received");
  // Fallback titles keep the producer's words: the section prefix and dangling words go, known codes
  // regain capitals, and nothing is guessed (no completed words, no dropped names).
  const f = (filename, family) => t(filename, { provider: "demofund", artifact_family: family });
  assert.equal(f("demofund-legal-acme-advisors-form-adv-part-2a-brochure-dated_2020-03-30.pdf", "legal"),
    "Acme advisors form ADV part 2A brochure");
  assert.equal(f("demofund-audit-acmeco-ref-iii-audited-financial-statements_2019.pdf", "audit"),
    "Acmeco ref III audited financial statements");
  assert.equal(f("demofund-audit-acme-holdings-lp-audited-financial-statemen_2021.pdf", "audit"),
    "Acme holdings LP audited financial statemen");
  assert.equal(f("demofund-legal-acme-eea-and-gdpr-privacy-notice.pdf", "legal"), "Acme EEA and GDPR privacy notice");
  assert.equal(f("demofund-tax-statement_2025.pdf", "tax"), "Tax statement");
  assert.equal(f("demofund-export-my-assets.csv", "csv"), "Export my assets");
  assert.equal(f("demofund-nav_2026-01.csv", "csv"), "NAV");
  assert.equal(f("demofund-dividend-bcp_2026-01.pdf", "advice"), "Dividend BCP");
  // Ordinary words stay as written.
  for (const [filename, title] of [
    ["demobank-overnight-repo_2026.pdf", "Overnight repo"],
    ["demobank-workers-comp_2025.pdf", "Workers comp"],
    ["demobank-card-transaction_2026.pdf", "Card transaction"],
    ["demobank-commercial-register-excerpt_2026.pdf", "Commercial register excerpt"],
    ["demobank-school-dist-tax-bill_2026.pdf", "School dist tax bill"],
    ["demobank-schedule-d_2025.pdf", "Schedule d"],
    ["demobank-merrill-lynch-sync-log_2026.pdf", "Merrill lynch sync log"],
    ["demobank-open-a-u-s-account_2026.pdf", "Open a u s account"],
    ["demobank-no-activity-letter_2026.pdf", "No activity letter"],
    ["demobank-cd-maturity-notice_2026.pdf", "CD maturity notice"],
    ["demobank-ch-current-account_2026-01.pdf", "Current account"],
  ]) assert.equal(t(filename), title, filename);
  // The signed-in person's name is not guessed out of file names.
  state.me = { name: "Max Bill" };
  try {
    assert.equal(t("demobank-max-drawdown-report_2026.pdf"), "Max drawdown report");
    assert.equal(t("demobank-utility-bill-summary_2026.pdf"), "Utility bill summary");
  } finally {
    state.me = null;
  }
  // Names in other scripts and all-capitals names keep their words; machine identifiers do not.
  assert.equal(t("月結單_2026-10.pdf"), "月結單");
  assert.equal(t("ANNUAL_TAX_STATEMENT_2025.pdf"), "Annual tax statement");
  // The section word alone is not dropped into nothing.
  assert.equal(f("demofund-legal_2024.pdf", "legal"), "Legal");
  assert.equal(docFormat({ filename: "a.PDF" }), "PDF");
  assert.equal(docFormat({ filename: "a.jpeg" }), "JPG");
  assert.equal(docFormat({ filename: "a.weird" }), "");
  assert.equal(docFormat({ filename: "noext" }), "");
});

test("docFormat suppresses duplicate format badge when title already ends with the format token", () => {
  assert.equal(docFormat({ filename: "tx_2026-11.csv" }, "Tx CSV"), "");
  assert.equal(docFormat({ filename: "stmt_2026-11.pdf" }, "Statement PDF"), "");
  assert.equal(docFormat({ filename: "tx_2026-11.csv" }, "Transactions"), "CSV");
  assert.equal(docFormat({ filename: "stmt_2026-11.pdf" }, "Statement"), "PDF");
});

test("humanizeDocTitle strips raw export timestamp suffixes", () => {
  const t = (filename, extra = {}) => humanizeDocTitle({
    provider: "demobank", artifact_family: "transactions_csv", filename, title: filename.replace(/\.[^.]+$/, ""), ...extra,
  });
  assert.equal(t("demobank-current-transactions_2026-11_exported-13-01-24utc.csv"), "Current transactions");
  assert.equal(t("demobank-current-transactions_2026-11_exported_13_01_24utc.csv"), "Current transactions");
  assert.equal(
    humanizeDocTitle({
      provider: "demobank",
      artifact_family: "transactions_csv",
      filename: "opaque.csv",
      title: "Current transactions exported 13 01 24utc",
    }),
    "Current transactions",
  );
  assert.equal(
    humanizeDocTitle({
      provider: "demobank",
      artifact_family: "transactions_csv",
      filename: "opaque.csv",
      title: "Current transactions exported 13-01-24utc",
    }),
    "Current transactions",
  );
});

test("humanizeDocTitle drops a trailing period the Period column already shows", () => {
  const t = (title, extra = {}) => humanizeDocTitle({
    provider: "demobank", artifact_family: "transactions_csv", filename: "opaque.csv", title,
    period_start: "2026-02-02", period_end: "2026-12-08", period_label: "2026-02-02_to_2026-12-08", ...extra,
  });
  // statement-fetch appends the requested window; it goes stale once the library corrects the period.
  assert.equal(t("Transactions export (2026-10-01 to 2026-12-08)"), "Transactions export");
  assert.equal(t("Statement (2026-11)"), "Statement");
  assert.equal(t("Statement (2026-Q3)"), "Statement");
  assert.equal(t("Statement (2026-11-30)"), "Statement");
  assert.equal(t("Tax certificate (2026)"), "Tax certificate");
  // Not a period: account tails, embedded years, a year the document's period does not cover.
  assert.equal(t("Visa Platinum (4821)"), "Visa Platinum (4821)");
  assert.equal(t("Fund (2026) Ltd"), "Fund (2026) Ltd");
  assert.equal(t("Prior-year adjustment (2025)"), "Prior-year adjustment (2025)");
  assert.equal(t("LSF (Compartment I #2)"), "LSF (Compartment I #2)");
  // Nothing else would show a date: keep it.
  assert.equal(t("Fee schedule (2025-06)", { period_start: "", period_end: "", period_label: "" }), "Fee schedule (2025-06)");
  // Never strip to nothing.
  assert.equal(t("(2026-11)"), "(2026-11)");
});

test("periodFilterQuery sends a calendar month as covers and anything else as the legacy prefix", () => {
  assert.equal(periodFilterQuery(""), "");
  assert.equal(periodFilterQuery("2026-09"), "&covers=2026-09");
  assert.equal(periodFilterQuery("2026"), "&period=2026");
  assert.equal(periodFilterQuery("2026-13"), "&period=2026-13");
});

test("stripExtractionManifest drops the trailing JSON Lines manifest and keeps the text", () => {
  const md = 'Net Cash 60,474\n\nExtraction manifest (JSON Lines):\n{"kind": "pdf-page", "locator": "1/page/1", "status": "extracted"}\n{"kind": "pdf-page", "locator": "1/page/2", "status": "extracted"}';
  assert.equal(stripExtractionManifest(md), "Net Cash 60,474");
  assert.equal(stripExtractionManifest("plain text"), "plain text");
  assert.equal(stripExtractionManifest(""), "");
  assert.equal(stripExtractionManifest(null), "");
  const prose = "Extraction manifest (JSON Lines):\nnot json";
  assert.equal(stripExtractionManifest(prose), prose);
});

test("humanizeActivityReason turns reason codes into words and keeps prose", () => {
  assert.equal(humanizeActivityReason("month-not-available:December 2026"), "Month not available: December 2026");
  assert.equal(humanizeActivityReason("no-documents"), "No documents");
  assert.equal(humanizeActivityReason("No new Synci captures for bank-a since 2026-12-03 (12 runs)"), "No new Synci captures for bank-a since 2026-12-03");
  assert.equal(humanizeActivityReason("Timed out waiting for Android download after 60.0s"), "Timed out waiting for Android download after 60.0s");
  assert.equal(humanizeActivityReason(""), "");
});

test("activityDayLabel says Today and Yesterday, then a short date", () => {
  const now = new Date(2026, 11, 7, 15, 0);
  assert.equal(activityDayLabel("2026-12-07", now), "Today");
  assert.equal(activityDayLabel("2026-12-06", now), "Yesterday");
  assert.equal(activityDayLabel("2026-12-04", now), "Fri 4 Dec");
  assert.equal(activityDayLabel("2025-12-04", now), "Thu 4 Dec 2025");
});

// Midday UTC keeps the local calendar day the same for any offset within ±11h.
const ACCT = { account_id: "acct-a", channel: "synci", provider: "bank-a" };

test("buildAccountActivity lifts an unresolved failure into attention and groups repeats", () => {
  const events = [
    { created_at: "2026-12-07T12:30:00Z", status: "error", reason: "Timed out waiting for Android download after 60.0s", channel: "android", actor: "alex", document_count: 0 },
    { created_at: "2026-12-07T12:20:00Z", status: "error", reason: "Timed out waiting for Android download after 61.5s", channel: "android", actor: "alex", document_count: 0 },
    { created_at: "2026-12-07T12:10:00Z", status: "login_timeout", reason: "", channel: "android", actor: "alex", document_count: 0 },
    { created_at: "2026-12-06T12:00:00Z", status: "ok", reason: "", channel: "android", actor: "alex", document_count: 0 },
  ];
  const out = buildAccountActivity({ events, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  assert.ok(out.attention, "expected an attention card");
  assert.equal(out.attention.ts, "2026-12-07T12:30:00Z");
  assert.equal(out.attention.failures, 3);
  assert.match(out.attention.reason, /Timed out waiting/);
  const today = out.days[0];
  assert.equal(today.items.length, 2, "two timeouts collapse into one row, the sign-in timeout stays separate");
  assert.equal(today.items[0].count, 2);
  assert.equal(today.items[0].tsFirst, "2026-12-07T12:20:00Z");
  assert.equal(today.items[1].status, "login_timeout");
});

test("buildAccountActivity clears attention once a later sync succeeds or a document arrives", () => {
  const failed = { created_at: "2026-12-07T10:00:00Z", status: "error", reason: "boom", channel: "vnc", document_count: 0 };
  const ok = { created_at: "2026-12-07T11:00:00Z", status: "ok", reason: "", channel: "vnc", document_count: 0 };
  assert.equal(buildAccountActivity({ events: [ok, failed], account: ACCT }).attention, null);
  const arrival = { document_id: "d1", title: "Statement", captured_at: "2026-12-07T11:30:00Z", channel: "upload" };
  assert.equal(buildAccountActivity({ events: [failed], arrivals: [arrival], account: ACCT }).attention, null);
  assert.ok(buildAccountActivity({ events: [failed], account: ACCT }).attention);
});

test("buildAccountActivity attaches arrivals to the sync that brought them and groups the rest per day", () => {
  const events = [
    { created_at: "2026-12-07T12:00:00Z", status: "ok", reason: "", channel: "vnc", document_count: 2 },
  ];
  const arrivals = [
    { document_id: "a", title: "Nov statement", captured_at: "2026-12-07T11:58:00Z", channel: "vnc" },
    { document_id: "b", title: "Oct statement", captured_at: "2026-12-07T11:57:00Z", channel: "vnc" },
    { document_id: "c", title: "Upload 1", captured_at: "2026-12-05T12:00:00Z", channel: "upload" },
    { document_id: "d", title: "Upload 2", captured_at: "2026-12-05T12:05:00Z", channel: "upload" },
  ];
  const out = buildAccountActivity({ events, arrivals, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  const [today, older] = out.days;
  assert.equal(today.items.length, 1);
  assert.deepEqual(today.items[0].documents.map((d) => d.id), ["a", "b"]);
  assert.equal(older.items.length, 1);
  assert.equal(older.items[0].kind, "arrival");
  assert.equal(older.items[0].count, 2);
  assert.deepEqual(older.items[0].documents.map((d) => d.id), ["d", "c"]);
});

test("buildAccountActivity folds shared feed runs into one line a day and hides the shadow collector", () => {
  const runs = [
    { provider: "synci", actor: "collector:synci", channel: "synci", status: "completed", document_count: 0, finished_at: "2026-12-07T12:45:00Z" },
    { provider: "synci", actor: "collector:synci", channel: "synci", status: "completed", document_count: 0, finished_at: "2026-12-07T12:30:00Z" },
    { provider: "synci", actor: "collector:synci", channel: "synci", status: "failed", document_count: 0, finished_at: "2026-12-07T12:15:00Z" },
    { provider: "synci-shadow", actor: "collector:synci-shadow", channel: "synci", status: "completed", document_count: 0, finished_at: "2026-12-07T12:44:00Z" },
    { provider: "other", actor: "collector:other", channel: "other_feed", status: "completed", document_count: 0, finished_at: "2026-12-07T12:40:00Z" },
  ];
  const out = buildAccountActivity({ runs, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  assert.equal(out.days.length, 1);
  const [checks] = out.days[0].items;
  assert.equal(out.days[0].items.length, 1);
  assert.equal(checks.kind, "checks");
  assert.equal(checks.count, 3);
  assert.equal(checks.failed, 1);
  assert.equal(checks.tsFirst, "2026-12-07T12:15:00Z");
  assert.equal(checks.ts, "2026-12-07T12:45:00Z");
  assert.equal(checks.tone, "warn");
  // Manual channels never count as a shared feed.
  assert.equal(buildAccountActivity({ runs, account: ACCT, manualChannels: ["synci"] }).days.length, 0);
});

test("buildAccountActivity collapses a burst of quiet warnings and limits the days shown", () => {
  const events = [];
  for (let d = 1; d <= 20; d += 1) {
    for (let h = 0; h < 3; h += 1) {
      events.push({
        created_at: `2026-11-${String(d).padStart(2, "0")}T1${h}:00:00Z`,
        status: "quiet_warning",
        reason: `No new Synci captures for bank-a since 2026-10-01 (${d * 3 + h} runs)`,
        channel: "synci",
        document_count: 0,
      });
    }
  }
  const out = buildAccountActivity({ events, account: ACCT, now: new Date("2026-12-07T13:00:00Z"), maxDays: 14 });
  assert.equal(out.days.length, 14);
  assert.equal(out.hiddenDays, 6);
  assert.equal(out.days[0].items.length, 1);
  assert.equal(out.days[0].items[0].count, 3);
  assert.equal(out.days[0].items[0].reason, "No new Synci captures for bank-a since 2026-10-01");
  assert.equal(out.attention, null, "quiet warnings are not failures");
});

test("buildAccountActivity folds a sync's per-item skip rows into that sync and summarises them", () => {
  const run = {
    created_at: "2026-12-07T12:14:56Z", status: "partial", reason: "", channel: "vnc", actor: "alex", document_count: 0,
    details: { skipped: [
      { artifact: "statement", reason: "already_held:bank-a-111-statement_2026-11.pdf" },
      { artifact: "statement", reason: "already_held:bank-a-111-statement_2026-10.pdf" },
      { artifact: "current", reason: "no-movements:111" },
      { artifact: "loan", reason: "download_timeout:222" },
    ] },
  };
  const child = (reason, at = "2026-12-07T12:14:56Z") => ({ created_at: at, status: "skipped", reason, channel: "vnc", actor: "alex", document_count: 0, details: { artifact: "x", reason } });
  const events = [
    run,
    child("already_held:bank-a-111-statement_2026-11.pdf"),
    child("already_held:bank-a-111-statement_2026-10.pdf"),
    child("no-movements:111"),
    // Written a second before its sync row closed.
    child("download_timeout:222", "2026-12-07T12:14:55Z"),
    // No sync row lists it: it stays visible.
    child("month-not-available:December 2026", "2026-12-07T09:00:00Z"),
  ];
  const out = buildAccountActivity({ events, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  const items = out.days[0].items;
  assert.equal(items.length, 2, "four skip rows fold into their sync; the unlisted one stays");
  assert.equal(items[0].status, "partial");
  assert.equal(items[0].skippedSummary, "Skipped 4: 2 already on file, 1 no transactions, 1 download timed out");
  assert.equal(items[1].status, "skipped");
  assert.equal(items[1].reason, "Month not available: December 2026");
});

test("buildAccountActivity hides an empty sync's own skip row (one check, one row)", () => {
  const events = [
    { created_at: "2026-12-07T05:16:41Z", status: "empty", reason: "", channel: "vnc", document_count: 0, details: { skipped: [{ artifact: "statement", reason: "no-documents" }] } },
    { created_at: "2026-12-07T05:16:41Z", status: "skipped", reason: "no-documents", channel: "vnc", document_count: 0, details: { artifact: "statement", reason: "no-documents" } },
  ];
  const out = buildAccountActivity({ events, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  assert.equal(out.days[0].items.length, 1);
  assert.equal(out.days[0].items[0].status, "empty");
  assert.equal(out.days[0].items[0].skippedSummary, "Skipped 1: 1 no documents");
});

test("summarizeActivityReason groups per-item failures and keeps one readable line", () => {
  assert.equal(
    summarizeActivityReason("current-csv 2026-09: Timed out waiting for Android download (('.csv',)) after 60.0s; current-pdf 2026-09: Timed out waiting for Android download (('.pdf',)) after 60.0s; savings-csv 2026-10: Timed out waiting for Android download (('.csv',)) after 60.0s"),
    "Timed out waiting for Android download after 60 s: current CSV/PDF Sep, savings CSV Oct",
  );
  assert.equal(
    summarizeActivityReason("current-pdf 2026-09: month picker could not select the period; commodities-csv 2026-10: month picker could not select the period"),
    "Month picker could not select the period: current PDF Sep, commodities CSV Oct",
  );
  assert.equal(summarizeActivityReason("browse relay tool execute failed\n\nTimeoutError\n    at <anonymous>:1:1"), "Timed out waiting for the bank page");
  assert.equal(
    summarizeActivityReason("browse relay tool execute failed: tab: 1745322118\n\nTimeoutError: Timed out after 30000 ms waiting for a[href*=\"/report\"] >> nth=0 to be visible\n    at <anonymous> (execute.js:1:241)"),
    "Timed out waiting for the bank page (30 s)",
  );
  assert.equal(
    summarizeActivityReason("Page.wait_for_selector: Timeout 15000ms exceeded."),
    "Timed out waiting for the bank page (15 s)",
  );
  assert.equal(
    summarizeActivityReason("bank-a-monthly-statements_2026-11.zip: pypdf_missing: install statement-fetch[pdf] to validate statements (No module named 'pypdf')"),
    "Could not check the PDF",
  );
  assert.equal(summarizeActivityReason("Timed out waiting for Android download (('.csv',)) after 60.0s"), "Timed out waiting for Android download (.csv) after 60 s");
  assert.equal(summarizeActivityReason("http://bank.example/error"), "http://bank.example/error");
  assert.equal(summarizeActivityReason("bank-a_zip_no_pdf_members: archive had 0 PDFs"), "Statement archive contained no PDF");
  assert.equal(summarizeActivityReason("zip_no_pdf_members"), "Statement archive contained no PDF");
  assert.equal(summarizeActivityReason("month-not-available:December 2026"), "Month not available: December 2026");
  const long = summarizeActivityReason(`Command failed: ${"x".repeat(300)}`);
  assert.ok(long.length <= 140 && long.endsWith("…"));
  assert.equal(summarizeActivityReason(""), "");
});

test("mergeAndSortActivity summarizes technical reasons and keeps raw error in Diagnostics", () => {
  const raw = "browse relay tool execute failed: tab: 1745322106\n\nTimeoutError: Timed out after 15000 ms waiting for button >> nth=0 to be visible\n    at <anonymous> (execute.js:1:241)";
  const items = mergeAndSortActivity(
    [{ created_at: "2026-12-05T14:10:20Z", account_id: "acct-a", channel: "push", status: "partial", document_count: 2, reason: raw }],
    [],
  );
  assert.equal(items[0].details, "Timed out waiting for the bank page (15 s)");
  assert.equal(items[0].diagMeta.error, raw);
  const diagHtml = renderDiagnosticsDetailsHtml(items[0].diagnostics, items[0].timings_s, items[0].diagMeta);
  assert.match(diagHtml, /<details /);
  assert.match(diagHtml, /button &gt;&gt; nth=0/);
});

test("buildAccountActivity labels each linked document with its period", () => {
  const events = [{ created_at: "2026-12-07T12:00:00Z", status: "ok", reason: "", channel: "vnc", document_count: 2 }];
  const arrivals = [
    { document_id: "a", title: "Broker report", period_start: "2026-10-01", period_end: "2026-10-31", captured_at: "2026-12-07T11:58:00Z", channel: "vnc" },
    { document_id: "b", title: "Broker report", captured_at: "2026-12-07T11:57:00Z", channel: "vnc" },
  ];
  const out = buildAccountActivity({ events, arrivals, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  assert.deepEqual(out.days[0].items[0].documents.map((d) => d.title), ["Broker report · Oct 2026", "Broker report"]);
});

test("buildAccountActivity folds skip rows into a sync that predates details.skipped and lists them", () => {
  const at = "2026-12-04T11:28:34Z";
  const events = [
    { created_at: at, status: "ok", reason: "", channel: "vnc", document_count: 0, details: { accounts: ["acct-a"] } },
    { created_at: at, status: "skipped", reason: "no-movements:111", channel: "vnc", document_count: 0, details: { artifact: "a", reason: "no-movements:111" } },
    { created_at: at, status: "skipped", reason: "no-movements:222", channel: "vnc", document_count: 0, details: { artifact: "b", reason: "no-movements:222" } },
    // Another channel at the same moment is a different sync: not folded.
    { created_at: at, status: "skipped", reason: "no-documents", channel: "upload", document_count: 0 },
  ];
  const out = buildAccountActivity({ events, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  const items = out.days[0].items;
  assert.equal(items.length, 2);
  const sync = items.find((i) => i.status === "ok");
  assert.equal(sync.skippedSummary, "Skipped 2: 2 no transactions");
  assert.ok(items.some((i) => i.status === "skipped" && i.channel === "upload"));
});

test("activitySkippedSummary names skip reasons in plain words", () => {
  const reasons = [
    "empty:no-activity", "session_budget", "already_held:bank-a-1.pdf", "no-movements:1",
    "budget_truncated:budget_s", "off_page_click_unavailable:Some brochure", "empty:before-history", "some new-reason",
  ];
  assert.equal(
    activitySkippedSummary(reasons.map((reason) => ({ artifact: "x", reason }))),
    "Skipped 8: 2 ran out of time, 1 no activity, 1 already on file, 1 no transactions, 1 needs manual download, 1 before account opened, 1 some new-reason",
  );
});

test("buildAccountActivity counts only failed feed checks and keeps the latest failure's reason", () => {
  const run = (status, at, details = {}) => ({ provider: "synci", actor: "collector:synci", channel: "synci", status, document_count: 0, started_at: at, finished_at: status === "running" ? null : at, details });
  const runs = [
    run("completed", "2026-12-07T12:45:00Z"),
    run("running", "2026-12-07T12:40:00Z"),
    run("interrupted", "2026-12-07T12:30:00Z"),
    run("failed", "2026-12-07T12:20:00Z", { error: "ConnectionError: feed unreachable" }),
    run("failed", "2026-12-07T12:10:00Z", { error: "older error" }),
  ];
  const out = buildAccountActivity({ runs, account: ACCT, now: new Date("2026-12-07T13:00:00Z") });
  const [checks] = out.days[0].items;
  assert.equal(checks.failed, 2);
  assert.equal(checks.lastError, "Feed unreachable");
});

test("mergeAndSortActivity deduplicates synci-shadow summary events and humanizes unmapped sources", () => {
  const items = mergeAndSortActivity(
    [
      { created_at: "2026-12-07T14:33:00Z", account_id: "synci-shadow", channel: "synci", status: "ok", document_count: 0, reason: "Synced 0 new" },
      { created_at: "2026-12-07T14:13:00Z", account_id: "unmapped:bank-a:user", channel: "vnc", status: "empty", document_count: 0, reason: "" },
    ],
    [
      { finished_at: "2026-12-07T14:33:05Z", provider: "synci-shadow", actor: "collector:synci-shadow", channel: "synci", status: "completed", document_count: 0, details: { deduplicated: 0, skipped: 1 } },
    ],
  );
  assert.equal(items.length, 2);
  assert.equal(items[0].source, "synci-shadow");
  assert.equal(items[1].source, "Bank a (unmapped)");
});

test("buildAccountActivity shows only what arrived here for a sync that reported a total", () => {
  const now = new Date("2026-12-07T13:00:00Z");
  const items = (out) => out.days.flatMap((d) => d.items);
  // Stored per-account counts are ignored: the server no longer returns them.
  const counted = { id: 1, created_at: "2026-12-07T12:00:00Z", status: "ok", channel: "push", document_count: 3,
    details_json: JSON.stringify({ account_counts: { "acct-b": 2, "acct-c": 1 } }) };
  let ev = items(buildAccountActivity({ events: [counted], account: ACCT, now }))[0];
  assert.equal(ev.docs, 0);
  assert.equal(ev.unplaced, 3);
  assert.equal(ev.elsewhere, undefined);
  const legacy = { id: 2, created_at: "2026-12-07T12:00:00Z", status: "ok", channel: "push", document_count: 3 };
  const arrival = { document_id: "d1", captured_at: "2026-12-07T11:59:00Z", channel: "push", filename: "bank-a-statement_2026-11.pdf", provider: "bank-a" };
  ev = items(buildAccountActivity({ events: [legacy], arrivals: [arrival], account: ACCT, now })).find((i) => i.kind === "event");
  assert.equal(ev.docs, 1);
  assert.equal(ev.unplaced, 2);
});

test("buildAccountActivity keeps files unpacked from an archive on the archive's row", () => {
  const now = new Date("2026-12-07T13:00:00Z");
  const sync = { id: 1, created_at: "2026-12-07T12:00:00Z", status: "ok", channel: "vnc", document_count: 1,
    details_json: JSON.stringify({ documents: [{ account_id: "acct-a", created: true }] }) };
  const zip = { document_id: "z", captured_at: "2026-12-07T11:59:00Z", channel: "vnc", filename: "bank-a-monthly-statements_2026-11.zip", provider: "bank-a", period_end: "2026-11-30" };
  const kids = ["holdings", "transactions"].map((k, i) => ({ document_id: `k${i}`, parent_document_id: "z", captured_at: "2026-12-07T11:59:30Z", channel: "vnc", filename: `${k}-export_2026-11.pdf`, provider: "bank-a" }));
  const out = buildAccountActivity({ events: [sync], arrivals: [zip, ...kids], account: ACCT, now });
  const rows = out.days.flatMap((d) => d.items);
  assert.deepEqual(rows.map((r) => r.kind), ["event"]);
  assert.match(rows[0].documents[0].title, /2 files inside$/);
});

test("titles drop an export clock time", () => {
  const t = (filename, extra = {}) => humanizeDocTitle({ provider: "demobank", artifact_family: "estatement", filename, title: filename.replace(/\.[^.]+$/, ""), ...extra });
  assert.equal(t("statement-of-holdings-exported_2026-12-06_13-01-24UTC.pdf"), "Statement of holdings");
  assert.equal(t("transactions-export-exported_2026-12-06_13-01-24UTC.pdf"), "Transactions export");
});

test("a quiet bank feed is described from the event's details, with the date it last sent data", () => {
  const quiet = { kind: "synci_max_quiet_exceeded", stream_key: "bank-a-1", quiet_runs: 106 };
  assert.equal(quietFeedReason(quiet), "The bank feed sent no new data");
  assert.equal(quietFeedReason({ ...quiet, since: "2026-12-03T10:15:00Z" }), "The bank feed sent no new data since 2026-12-03");
  assert.equal(quietFeedReason({ ...quiet, since: "2026-12-03T10:15:00Z" }, { titled: true }), "Nothing new since 2026-12-03");
  assert.equal(quietFeedReason(quiet, { titled: true }), "");
  assert.equal(quietFeedReason({ kind: "other" }), null);
  const ev = { id: 9, created_at: "2026-12-07T12:00:00Z", status: "quiet_warning", channel: "synci", document_count: 0,
    reason: "No new Synci captures for bank-a-1 across 106 runs", details_json: JSON.stringify({ ...quiet, since: "2026-12-01T08:00:00Z" }) };
  const item = buildAccountActivity({ events: [ev], account: ACCT, now: new Date("2026-12-07T13:00:00Z") }).days[0].items[0];
  assert.equal(item.reason, "Nothing new since 2026-12-01");
  assert.ok(!JSON.stringify(item.reason).includes("bank-a-1"));
});

test("buildAccountActivity links a sync's listed documents by id, not by time", () => {
  const now = new Date("2026-12-07T13:00:00Z");
  const ev = { id: 1, created_at: "2026-12-07T12:00:00Z", status: "ok", channel: "vnc", document_count: 1,
    details_json: JSON.stringify({ documents: [{ document_id: "doc-sync", account_id: "acct-a", created: true }] }) };
  const arrivals = [
    { document_id: "doc-upload", channel: "upload", captured_at: "2026-12-07T11:55:00Z", filename: "manual-upload.pdf" },
    { document_id: "doc-sync", channel: "vnc", captured_at: "2026-12-07T11:20:00Z", filename: "statement.pdf" },
  ];
  const day = buildAccountActivity({ events: [ev], arrivals, account: ACCT, now }).days[0];
  const sync = day.items.find((i) => i.kind === "event");
  assert.deepEqual(sync.documents.map((d) => d.id), ["doc-sync"]);
  // An older sync without a file list never claims a manual upload made just before it.
  const legacy = { ...ev, details_json: "{}" };
  const day2 = buildAccountActivity({ events: [legacy], arrivals: arrivals.slice(0, 1), account: ACCT, now }).days[0];
  assert.deepEqual(day2.items.find((i) => i.kind === "event").documents, []);
});

test("buildAccountActivity counts only new files from a sync's file list, never duplicates", () => {
  const now = new Date("2026-12-07T13:00:00Z");
  const listed = { id: 1, created_at: "2026-12-07T12:00:00Z", status: "partial", channel: "vnc", document_count: 5,
    details_json: JSON.stringify({ documents: [
      { account_id: "acct-a", created: true }, { account_id: "acct-a", created: false },
      { account_id: "acct-a", created: false }, { account_id: "acct-b", created: true }, { account_id: "unmapped:bank-a:alex", created: true },
    ] }) };
  const ev = buildAccountActivity({ events: [listed], account: ACCT, now }).days[0].items[0];
  assert.equal(ev.docs, 1);
});

test("activityEventTitle distinguishes zero-error session-budget pauses from partial failures", () => {
  assert.equal(
    activityEventTitle("partial", "Mobile app", 36, { budgetPaused: true }),
    "Mobile app · paused at session limit, 36 new documents",
  );
  assert.equal(
    activityEventTitle("partial", "Mobile app", 0, { budgetPaused: true }),
    "Mobile app · paused at session limit",
  );
  assert.equal(
    activityEventTitle("partial", "Mobile app", 8, { budgetPaused: false }),
    "Mobile app · partly failed, 8 new documents",
  );

  const now = new Date("2026-12-08T00:00:00Z");
  const budgetEv = {
    id: 10,
    created_at: "2026-12-07T15:38:00Z",
    status: "partial",
    channel: "android",
    reason: "",
    document_count: 36,
    details_json: JSON.stringify({ diagnostics: { milestones: [{ action: "revolut.budget", detail: "status=exhausted" }] } }),
  };
  const errEv = {
    id: 11,
    created_at: "2026-12-07T12:33:00Z",
    status: "partial",
    channel: "android",
    reason: "month picker could not select the period",
    document_count: 8,
    details_json: JSON.stringify({ errors: ["month picker could not select the period"] }),
  };
  const items = buildAccountActivity({ events: [budgetEv, errEv], account: ACCT, now }).days.flatMap((d) => d.items);
  assert.equal(items[0].budgetPaused, true);
  assert.equal(items[1].budgetPaused, false);
});

const ARCHIVE = {
  document_id: "doc_zip",
  filename: "broker-monthly-statements_2026-11.zip",
  members: [
    { member_path: "statement-of-holdings-exported_2026-12-06_13-01-24UTC.pdf", filename: "statement-of-holdings-exported_2026-12-06_13-01-24UTC.pdf", document_id: "doc_hold", title: "statement-of-holdings-exported_2026-12-06_13-01-24UTC", artifact_family: "holdings", source_bytes: 2048 },
    { member_path: "transactions-export-exported_2026-12-06_13-01-24UTC.pdf", filename: "transactions-export-exported_2026-12-06_13-01-24UTC.pdf", document_id: "doc_tx", title: "transactions-export-exported_2026-12-06_13-01-24UTC", artifact_family: "estatement", source_bytes: 1024 },
    { member_path: "<img src=x>.pdf", filename: "<img src=x>.pdf", document_id: null, title: "", artifact_family: "", source_bytes: 10 },
  ],
};

test("archiveStripHtml tabs every file, marks the open one, and links back to the ZIP", () => {
  const html = archiveStripHtml(ARCHIVE, "doc_tx", "/api/documents/doc_zip/raw?ledger_id=financial");
  assert.match(html, /data-archive-doc="doc_zip"/);
  assert.match(html, /data-archive-doc="doc_hold"[^>]*>Statement of holdings</);
  assert.match(html, /class="archive-tab is-current"[^>]*data-archive-doc="doc_tx"[^>]*aria-current="page"/);
  assert.match(html, /href="\/api\/documents\/doc_zip\/raw\?ledger_id=financial"/);
  // Files without a visible document are named, not linked, and their names are escaped.
  assert.ok(html.includes("&lt;img src=x&gt;.pdf"));
  assert.ok(!html.includes("<img"));
  assert.ok(!/data-archive-doc="null"/.test(html));
});

test("archiveStripHtml on the ZIP's own page shows its name without a self-link", () => {
  const html = archiveStripHtml(ARCHIVE, "doc_zip", "/raw");
  assert.ok(!html.includes('data-archive-doc="doc_zip"'));
  assert.ok(!html.includes("is-current"));
  assert.equal(archiveStripHtml(null, "doc_zip", "/raw"), "");
});

test("archiveContentsHtml lists linked and unlinked files with sizes and paths", () => {
  const html = archiveContentsHtml(ARCHIVE);
  assert.equal((html.match(/data-archive-doc=/g) || []).length, 2);
  assert.match(html, /Not in library/);
  assert.match(html, /2(\.0)? KB|2,048|2048/);
  assert.match(html, /<td class="acct-meta mono">transactions-export-exported_2026-12-06_13-01-24UTC\.pdf<\/td>/);
  assert.match(archiveContentsHtml({ ...ARCHIVE, members: [] }), /None of this archive's files/);
});

test("extractionErrorBannerHtml explains an unreadable file and stays silent otherwise", () => {
  const zip = { parse_status: "parse_error", filename: "bundle.zip", provenance_json: JSON.stringify({ extraction_error: "ZIP archive exceeded maximum member budget (32)." }) };
  assert.match(extractionErrorBannerHtml(zip), /Couldn't unpack this archive\.<\/b> ZIP archive exceeded maximum member budget \(32\)\./);
  const pdf = { parse_status: "parse_error", filename: "s.pdf", provenance_json: "{}" };
  assert.match(extractionErrorBannerHtml(pdf), /Couldn't read this file\.<\/b> No reason was recorded\./);
  assert.equal(extractionErrorBannerHtml({ parse_status: "indexed", filename: "s.pdf" }), "");
});

test("fromArchiveBadgeHtml marks only files unpacked from a ZIP", () => {
  const child = { parent_document_id: "doc_zip", provenance_json: JSON.stringify({ zip_member_path: "a/b.pdf" }) };
  assert.match(fromArchiveBadgeHtml(child), /from ZIP/);
  assert.match(fromArchiveBadgeHtml(child), /a\/b\.pdf/);
  assert.equal(fromArchiveBadgeHtml({ parent_document_id: null, provenance_json: "{}" }), "");
  assert.equal(fromArchiveBadgeHtml({ parent_document_id: "doc_x", provenance_json: "{}" }), "");
});

test("multi-user workspace helpers handle viewer gating, scope labels, UUID display, and provider options", () => {
  const prevMe = state.me;
  try {
    state.me = { ledger_role: "viewer", ledger_acl_managed: true, ledger_member_count: 2 };
    assert.equal(canEditLedger(), false);
    assert.equal(isAclManagedLedger(), true);
    assert.equal(fmtScope("ledger"), "Workspace");
    assert.equal(sharedScopeOptionLabel(), "Workspace (shared with members)");
    assert.equal(sharedTargetNoun(), "workspace");

    state.me = { ledger_role: "owner", ledger_acl_managed: true, ledger_member_count: 1 };
    assert.equal(sharedScopeOptionLabel(), "Workspace (default)");

    state.me = { ledger_role: "viewer", ledger_acl_managed: true, ledger_member_count: 2 };
    // Viewer gets neutral channel label in action control (no fetch/upload buttons).
    const viewerHtml = renderActionControlHtml({ account_id: "personal-abc:ibkr", provider: "ibkr", channel: "vnc" });
    assert.match(viewerHtml, /Website/);
    assert.doesNotMatch(viewerHtml, /<button/);
    assert.doesNotMatch(viewerHtml, /data-fetch-account=/);

    state.me = { ledger_role: "owner", ledger_acl_managed: false, ledger_member_count: 2 };
    assert.equal(canEditLedger(), true);
    assert.equal(isAclManagedLedger(), false);
    assert.equal(fmtScope("ledger"), "Shared");
    assert.equal(sharedScopeOptionLabel(), "Shared with household");
    assert.equal(sharedTargetNoun(), "household");

    assert.equal(shortAccountSlug("personal-1234567890ab:ibkr-main"), "ibkr-main");
    assert.equal(shortAccountSlug("ws-abcdef123456:revolut-eur"), "revolut-eur");
    assert.equal(shortAccountSlug("ibkr-hk"), "ibkr-hk");
    assert.equal(isOpaqueUuidId("u_1234567890abcdef"), true);
    assert.equal(isOpaqueUuidId("personal-1234567890ab"), true);
    assert.equal(isOpaqueUuidId("alice"), false);

    state.me = {
      ...state.me,
      fetch_capabilities: {
        ibkr: {
          options: [
            { name: "region", label: "Region", choices: ["global", "hk", "ie", "uk"], default: "global", description: "IBKR portal region" },
          ],
        },
      },
    };
    const specs = getProviderOptionSpecs("ibkr");
    assert.equal(specs.length, 1);
    assert.equal(specs[0].name, "region");
    const optsHtml = renderProviderOptionsFieldsHtml("ibkr", { region: "hk" });
    assert.match(optsHtml, /data-fetch-opt="region"/);
    assert.match(optsHtml, /<option value="hk" selected>hk<\/option>/);
    assert.equal(renderProviderOptionsFieldsHtml("unknown_prov", {}), "");
  } finally {
    state.me = prevMe;
  }
});

test("workspaceRootUrl and buildAccountUrl preserve ledger_id when user has multiple workspaces", () => {
  const prevLedgers = state.ledgers;
  const prevLedgerId = state.ledgerId;
  const prevTriage = state.triageMode;
  try {
    state.triageMode = false;
    state.ledgers = [{ ledger_id: "financial" }];
    state.ledgerId = "financial";
    assert.equal(workspaceRootUrl(), "/");
    assert.equal(buildAccountUrl("bank-a"), "/?account=bank-a");

    state.ledgers = [{ ledger_id: "financial" }, { ledger_id: "personal-abc" }];
    state.ledgerId = "personal-abc";
    assert.equal(workspaceRootUrl(), "/?ledger_id=personal-abc");
    assert.equal(buildAccountUrl("bank-a"), "/?ledger_id=personal-abc&account=bank-a");
    state.triageMode = true;
    assert.equal(buildAccountUrl(""), "/?ledger_id=personal-abc&triage=1");
  } finally {
    state.ledgers = prevLedgers;
    state.ledgerId = prevLedgerId;
    state.triageMode = prevTriage;
  }
});

test("buildDocUrl preserves ledger_id and query params for new-tab document links", () => {
  const prevLedgerId = state.ledgerId;
  try {
    state.ledgerId = "";
    assert.equal(buildDocUrl("doc_1"), "/d/doc_1");
    assert.equal(buildDocUrl("doc_1", { ledgerId: "personal-abc" }), "/d/doc_1?ledger_id=personal-abc");
    state.ledgerId = "ws-team-1";
    assert.equal(buildDocUrl("doc_1"), "/d/doc_1?ledger_id=ws-team-1");
    assert.equal(
      buildDocUrl("doc_1", { highlight: "dividend tax" }),
      "/d/doc_1?ledger_id=ws-team-1&highlight=dividend+tax"
    );
    const strip = archiveStripHtml(ARCHIVE, "doc_tx", "/api/documents/doc_zip/raw?ledger_id=ws-team-1");
    assert.match(strip, /href="\/d\/doc_zip\?ledger_id=ws-team-1"/);
    assert.match(strip, /href="\/d\/doc_hold\?ledger_id=ws-team-1"/);
  } finally {
    state.ledgerId = prevLedgerId;
  }
});

test("closeAllModals closes every stacked modal in LIFO order", () => {
  const closed = [];
  pushModal("m1", () => closed.push("m1"));
  pushModal("m2", () => closed.push("m2"));
  assert.equal(closeAllModals(), true);
  assert.deepEqual(closed, ["m2", "m1"]);
  assert.equal(closeAllModals(), false);
});
