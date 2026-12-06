import assert from "node:assert/strict";
import test from "node:test";

import {
  closeTopModal,
  esc,
  highlightTermHtml,
  isSafeSameOriginUrl,
  mergeAndSortActivity,
  parseNumericForSort,
  pickBalanceColumns,
  pickJsonColumns,
  pushModal,
  renderDiagnosticsDetailsHtml,
  renderGfmSafe,
  renderRedlineDiffHtml,
  splitGfmRow,
} from "../../src/accounts_library/web_static/assets/core.js";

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
