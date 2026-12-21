import assert from "node:assert/strict";
import test from "node:test";

import { formatJobBadge, isOtherLoginJob, partitionTrayJobs, primaryAccountStatus, state } from "../../src/accounts_library/web_static/assets/core.js";
import { renderFetchJobTray } from "../../src/accounts_library/web_static/assets/jobs.js";
import { accountLastCheckHtml } from "../../src/accounts_library/web_static/assets/views.js";

const otherLogin = (over = {}) => ({
  job_id: "job-other",
  account_id: "insurer-partner",
  provider: "insurer-demo",
  state: "empty",
  from_date: "2024-07-01",
  to_date: "2026-12-09",
  other_accounts: ["Insurer Demo (Alex)"],
  status_note: "Signed in with the login for Insurer Demo (Alex). Retry and sign in with this account's own login.",
  ...over,
});

test("a finished check on another account's login is flagged; running or plain jobs are not", () => {
  assert.equal(isOtherLoginJob(otherLogin()), true);
  assert.equal(isOtherLoginJob(otherLogin({ state: "connected" })), true);
  assert.equal(isOtherLoginJob(otherLogin({ state: "waiting" })), false);
  assert.equal(isOtherLoginJob(otherLogin({ other_accounts: [] })), false);
  assert.equal(isOtherLoginJob({ state: "empty" }), false);
  assert.deepEqual(formatJobBadge(otherLogin()), { cls: "warn", label: "Different login" });
  assert.notEqual(formatJobBadge(otherLogin({ other_accounts: [] })).label, "Different login");
});

test("the tray explains the other login and offers Retry", () => {
  const prevDoc = globalThis.document;
  const prev = {
    accounts: state.accounts,
    coverageMap: state.coverageMap,
    fetchJobs: state.fetchJobs,
    dismissedJobIds: state.dismissedJobIds,
    selectedAccountId: state.selectedAccountId,
  };
  const tray = { classList: { add() {}, remove() {} }, querySelectorAll: () => [], innerHTML: "" };
  try {
    globalThis.document = { getElementById: (id) => (id === "fetch-job-tray" ? tray : null) };
    state.accounts = [{ account_id: "insurer-partner", display_name: "Insurer Demo (Sam)" }];
    state.selectedAccountId = "insurer-partner";
    state.dismissedJobIds = new Set();
    state.coverageMap = new Map([["insurer-partner", { account_id: "insurer-partner", coverage_status: "on_demand" }]]);
    state.fetchJobs = [otherLogin()];
    renderFetchJobTray();
    assert.ok(tray.innerHTML.includes("Different login"), tray.innerHTML);
    assert.ok(tray.innerHTML.includes("Signed in with the login for Insurer Demo (Alex)"), tray.innerHTML);
    assert.ok(tray.innerHTML.includes('data-retry-job="job-other"'), tray.innerHTML);
  } finally {
    globalThis.document = prevDoc;
    Object.assign(state, prev);
  }
});

test("an on-demand account shows its last whole-postbox check", () => {
  const cov = { coverage_status: "on_demand", last_check: { checked_at: "2026-12-09T03:50:43+00:00", seen: 25, new: 1 } };
  const html = accountLastCheckHtml(cov);
  assert.ok(html.includes("In sync with the portal"), html);
  assert.ok(html.includes("25 of 25 documents collected"), html);
  assert.ok(html.includes("1 new"), html);
  assert.ok(!accountLastCheckHtml({ ...cov, last_check: { ...cov.last_check, new: 0 } }).includes("new"));
  assert.equal(accountLastCheckHtml({ coverage_status: "on_demand" }), "");
  assert.equal(accountLastCheckHtml({ ...cov, coverage_status: "current" }), "");
  assert.equal(primaryAccountStatus(cov, 25).label, "In sync");
  assert.equal(primaryAccountStatus({ coverage_status: "on_demand" }, 0).label, "On demand");
});

test("a wrong-login check stays a card even though nothing new landed, on any account page", () => {
  const job = otherLogin();
  const { shown } = partitionTrayJobs([job, { ...job, job_id: "plain", other_accounts: [] }], "some-other-account");
  assert.deepEqual(shown.map((j) => j.job_id), ["job-other"]);
});
