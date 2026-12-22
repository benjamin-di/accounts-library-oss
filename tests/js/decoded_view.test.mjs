import assert from "node:assert/strict";
import test from "node:test";

import {
  decodedRowsHtml,
  decodedSummaryHtml,
  decodeStatusChip,
  fmtDecimal,
  hasDecodedView,
} from "../../src/accounts_library/web_static/assets/decoded.js";

test("amounts are formatted from the exact decimal string", () => {
  assert.equal(fmtDecimal("1234567.8"), "1,234,567.80");
  assert.equal(fmtDecimal("-0.5"), "−0.50");
  assert.equal(fmtDecimal("90071992547409931.123456"), "90,071,992,547,409,931.123456");
  assert.equal(fmtDecimal("n/a"), "n/a");
});

test("lists flag only documents that need a look", () => {
  assert.equal(decodeStatusChip("decoded"), "");
  assert.equal(decodeStatusChip(null), "");
  assert.match(decodeStatusChip("unreconciled"), /Does not add up/);
  assert.match(decodeStatusChip("failed"), /Not decoded/);
  assert.equal(hasDecodedView("unsupported"), false);
  assert.equal(hasDecodedView("failed"), true);
});

test("the summary says adds up, off by how much, or nothing to check", () => {
  const check = { opening: "100", booked_sum: "-20.5", closing: "79.5", diff: "0", ok: true };
  const html = (c) => decodedSummaryHtml({
    status: "decoded", in_use: true,
    accounts: [{ ref: "a", label: "Current", statements: [{ currency: "EUR", entry_count: 1, check: c }] }],
  });
  assert.match(html(check), /Adds up[\s\S]*Opening 100\.00 · 1 entry −20\.50 · Closing 79\.50/);
  assert.match(html({ ...check, diff: "-3", ok: false }), /Off by −3\.00 EUR/);
  assert.match(html(null), /does not state an opening and a closing balance/);
});

test("a failed decode names the decoder and keeps the original beyond doubt", () => {
  const html = decodedSummaryHtml({ status: "failed", decoder: "bank-x", decoder_version: 2, error: "decoder_exception:valueerror" });
  assert.match(html, /could not be turned into figures/);
  assert.match(html, /bank-x v2/);
});

test("statement text is escaped", () => {
  const html = decodedRowsHtml([{ date: "2026-01-01", description: "<img src=x onerror=alert(1)>", amount: "1", currency: "EUR", account_ref: "a", status: "pending", locator: '"><b>' }]);
  assert.doesNotMatch(html, /<img|"><b>/);
  assert.match(html, /pending/);
});
