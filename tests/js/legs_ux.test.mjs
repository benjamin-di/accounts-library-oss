import assert from "node:assert/strict";
import test from "node:test";

import { humanizeJobError } from "../../src/accounts_library/web_static/assets/jobs.js";
import { facetCounts } from "../../src/accounts_library/web_static/assets/views.js";

test("humanizeJobError drops Python reprs and float noise", () => {
  assert.equal(
    humanizeJobError("Error: Timed out waiting for Android download (('.csv',)) after 45.0s"),
    "Timed out waiting for Android download (.csv) after 45 s",
  );
  assert.equal(humanizeJobError("TimeoutError: page did not load after 12.345s"), "page did not load after 12.3 s");
  assert.equal(humanizeJobError("plain message (with parens)"), "plain message (with parens)");
});

const overview = {
  facet_counts: [
    { family: "advice", channel: "vnc", leg_id: null, count: 6 },
    { family: "advice", channel: "push", leg_id: null, count: 4 },
    { family: "transactions_csv", channel: "push", leg_id: "eur", count: 1 },
    { family: "csv", channel: "upload", leg_id: "usd", count: 1 },
    { family: "csv", channel: "upload", leg_id: "eur", count: 1 },
  ],
};

test("facetCounts: each facet counts within the other active filters", () => {
  const all = facetCounts(overview);
  assert.equal(all.total, 13);
  assert.deepEqual(all.channel, { vnc: 6, push: 5, upload: 2 });

  const csvOnly = facetCounts(overview, { family: "csv" });
  assert.deepEqual(csvOnly.channel, { vnc: 0, push: 0, upload: 2 });
  assert.equal(csvOnly.leg.usd, 1);

  const vncOnly = facetCounts(overview, { channel: "vnc" });
  assert.deepEqual(vncOnly.family, { advice: 6, transactions_csv: 0, csv: 0 });
  assert.equal(vncOnly.total, 6);

  const usd = facetCounts(overview, { leg: "usd" });
  assert.equal(usd.total, 1);
  assert.equal(usd.family.csv, 1);
  assert.equal(facetCounts(overview, { leg: "none" }).total, 10);
  assert.equal(facetCounts(overview, { channel: "statement-fetch" }).total, 6);
});

test("facetCounts falls back to legacy totals without facet rows", () => {
  const legacy = facetCounts({ family_counts: { csv: 2 }, source_counts: { upload: 2 }, total_documents: 2 });
  assert.deepEqual(legacy.family, { csv: 2 });
  assert.equal(legacy.total, 2);
});
