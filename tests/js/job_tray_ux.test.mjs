import assert from "node:assert/strict";
import test from "node:test";

import {
  accountJobAlerts,
  diagnosticsSummaryLine,
  failedJobImpact,
  formatAccountCoverageMeta,
  formatDiagnosticsLastScreen,
  formatJobBadge,
  partitionTrayJobs,
  renderDiagnosticsDetailsHtml,
  shortcutHint,
  state,
} from "../../src/accounts_library/web_static/assets/core.js";
import { renderFetchJobTray } from "../../src/accounts_library/web_static/assets/jobs.js";

const failed = (over = {}) => ({ job_id: "j1", account_id: "acct-b", state: "failed", ...over });
const coveredCov = { coverage_status: "current", evidence_through: "2026-11-30", feed_health: { status: "ok" } };

test("failedJobImpact: a failure on an account that stays covered does not threaten coverage", () => {
  assert.equal(failedJobImpact(failed(), coveredCov), "unaffected");
  assert.equal(failedJobImpact(failed(), { ...coveredCov, coverage_status: "on_demand" }), "unaffected");
});

test("failedJobImpact: a failure that leaves the account due/missing, feed-broken or unknown is blocking", () => {
  assert.equal(failedJobImpact(failed(), { ...coveredCov, coverage_status: "due" }), "blocking");
  assert.equal(failedJobImpact(failed(), { ...coveredCov, coverage_status: "missing" }), "blocking");
  assert.equal(failedJobImpact(failed(), { ...coveredCov, feed_health: { status: "error" } }), "blocking");
  assert.equal(failedJobImpact(failed(), undefined), "blocking");
  assert.equal(failedJobImpact(failed({ account_id: "" }), coveredCov), "blocking");
});

test("failedJobImpact: only failures are classified (running, ok, empty, cancelled are not)", () => {
  for (const st of ["saving", "waiting", "connected", "empty", "cancelled"]) {
    assert.equal(failedJobImpact(failed({ state: st }), coveredCov), null, st);
  }
  for (const st of ["failed", "partial", "partial_triage", "expired", "timed_out"]) {
    assert.equal(failedJobImpact(failed({ state: st }), coveredCov), "unaffected", st);
  }
});

test("accountJobAlerts maps undismissed failures to err (blocking) or warn (unaffected)", () => {
  const cov = new Map([["acct-b", coveredCov], ["acct-c", { ...coveredCov, coverage_status: "due" }]]);
  const jobs = [
    failed({ job_id: "j1", account_id: "acct-b" }),
    failed({ job_id: "j2", account_id: "acct-c" }),
    failed({ job_id: "j3", account_id: "acct-d" }),
    { job_id: "j4", account_id: "acct-e", state: "connected" },
  ];
  const alerts = accountJobAlerts(jobs, new Set(["j3"]), cov);
  assert.deepEqual(Object.fromEntries(alerts), { "acct-b": "warn", "acct-c": "err" });
});

test("partitionTrayJobs keeps the viewed account's jobs and running jobs; other accounts' failures go to a summary", () => {
  const jobs = [
    failed({ job_id: "other-fail", account_id: "acct-b" }),
    failed({ job_id: "mine-fail", account_id: "acct-a" }),
    { job_id: "other-running", account_id: "acct-b", state: "saving" },
    { job_id: "other-ok", account_id: "acct-b", state: "connected" },
    { job_id: "other-empty", account_id: "acct-b", state: "empty" },
    { job_id: "other-cancelled", account_id: "acct-b", state: "cancelled" },
    { job_id: "other-triage", account_id: "acct-b", state: "connected_triage" },
    { job_id: "mine-ok", account_id: "acct-a", state: "connected" },
    failed({ job_id: "no-acct", account_id: "" }),
  ];
  const { shown, elsewhere } = partitionTrayJobs(jobs, "acct-a");
  // Another account's clean finish already announced itself in a toast: no card here.
  assert.deepEqual(shown.map((j) => j.job_id), ["mine-fail", "other-running", "other-triage", "mine-ok", "no-acct"]);
  assert.deepEqual(elsewhere.map((j) => j.job_id), ["other-fail"]);
  // Overview (no account selected) shows every job as a card.
  assert.equal(partitionTrayJobs(jobs, null).elsewhere.length, 0);
  assert.equal(partitionTrayJobs(jobs, null).shown.length, jobs.length);
});

test("formatAccountCoverageMeta says when coverage rests on a portal check rather than a statement", () => {
  // Card with no movements since June: portal checked clean through Dec.
  assert.deepEqual(
    formatAccountCoverageMeta({
      evidence_through: "2026-12-05",
      latest_close_period_end: "2026-06-02",
      last_clean_check_to: "2026-12-05",
    }),
    { coveredTo: "2026-12-05", lastStatement: "2026-06-02", basis: "checked" },
  );
  // Statement reaches the covered-to date: no basis note even if a clean check matches.
  assert.equal(
    formatAccountCoverageMeta({
      evidence_through: "2026-12-06",
      latest_close_period_end: "2026-12-06",
      last_clean_check_to: "2026-12-05",
    }).basis,
    "",
  );
  // A gap without any clean check is not labelled as checked.
  assert.equal(
    formatAccountCoverageMeta({ evidence_through: "2026-12-05", latest_close_period_end: "2026-06-02" }).basis,
    "",
  );
});

test("shortcutHint shows Ctrl K off Mac and ⌘K on Apple platforms", () => {
  assert.equal(shortcutHint("Win32"), "Ctrl K");
  assert.equal(shortcutHint("Linux x86_64"), "Ctrl K");
  assert.equal(shortcutHint(""), "Ctrl K");
  assert.equal(shortcutHint("MacIntel"), "⌘K");
  assert.equal(shortcutHint("macOS"), "⌘K");
  assert.equal(shortcutHint("iPad"), "⌘K");
});

test("diagnosticsSummaryLine leads with where the run stopped", () => {
  assert.equal(
    diagnosticsSummaryLine({ last_stage: "logoff", steps_count: 206 }, { total: 86.321 }),
    "Last stage: logoff · 206 steps · 86.3 s",
  );
  assert.equal(diagnosticsSummaryLine({}, {}), "");
  assert.equal(diagnosticsSummaryLine({ last_stage: "validating", steps_count: 1 }, {}), "Last stage: validating · 1 step");
});

test("formatJobBadge: a run that finds nothing new is a clean success, not a warning", () => {
  assert.deepEqual(formatJobBadge({ state: "empty" }), { cls: "ok", label: "✓ Nothing new" });
  const held = Array.from({ length: 15 }, (_, i) => ({ artifact: `m${i}`, reason: "already_held" }));
  assert.deepEqual(formatJobBadge({ state: "empty", skipped: held }), { cls: "ok", label: "✓ 15 already on file" });
  // Mixed reasons still read as nothing new rather than a count of one reason.
  assert.deepEqual(
    formatJobBadge({ state: "empty", skipped: [...held, { artifact: "x", reason: "no-movements" }] }),
    { cls: "ok", label: "✓ Nothing new" },
  );
});

test("inline diagnostics render open (no second disclosure), with a copy action, and stay escaped", () => {
  const html = renderDiagnosticsDetailsHtml(
    { last_stage: "<b>x</b>", steps_count: 3 },
    { total: 2.5 },
    { run_id: "r1" },
    "job-details diag-details",
    false,
    { inline: true },
  );
  assert.ok(!html.includes("<details"), html);
  assert.ok(!html.includes("<summary"), html);
  assert.ok(html.includes("data-copy-diag"), html);
  assert.ok(html.includes("Last stage: &lt;b&gt;x&lt;/b&gt;"), html);
  assert.ok(!html.includes("<b>x</b>"));
});

test("formatJobBadge shows waiting-for-you confirmation label when a VNC job is reopened", () => {
  const reopenedJob = { job_id: "j-reopen", account_id: "acct-b", runner: "vnc", state: "waiting", reopened: true };
  const badge = formatJobBadge(reopenedJob);
  assert.equal(badge.cls, "warn");
  assert.match(badge.label, /waiting for you/i);
  assert.match(badge.label, /confirmation/i);
  assert.equal(failedJobImpact(reopenedJob, coveredCov), null);

  const initialWaiting = { job_id: "j-wait", account_id: "acct-b", runner: "vnc", state: "waiting", reopened: false };
  assert.deepEqual(formatJobBadge(initialWaiting), { cls: "info", label: "Waiting for sign-in" });
});

test("formatDiagnosticsLastScreen and renderDiagnosticsDetailsHtml surface ui_probes, url_host_path, and fallback cleanly", () => {
  const withProbe = formatDiagnosticsLastScreen({
    ui_probes: [
      { at: "wait", focus: "com.demo/.Loading" },
      {
        at: "close",
        focus: "com.demo/.StatementsActivity",
        notices: ["Export failed"],
        controls: ["Retry", "Download"],
      },
    ],
    milestones: [{ stage: "login" }, { stage: "downloading" }],
  });
  assert.equal(withProbe.captured, true);
  assert.deepEqual(withProbe.items, [
    { label: "App view", value: "com.demo/.StatementsActivity · at close · 2 probes" },
    { label: "Notices", value: "Export failed" },
    { label: "Controls", value: "Retry, Download" },
    { label: "Recent steps", value: "login → downloading" },
  ]);

  const probeHtml = renderDiagnosticsDetailsHtml(
    {
      last_stage: "downloading",
      ui_probes: [{ at: "close", focus: "<App>", notices: ["Try again"] }],
      url_host_path: "portal.example.test/statements",
    },
    { total: 4.1 },
    null,
    "job-details diag-details",
    false,
    { inline: true },
  );
  assert.ok(probeHtml.includes("diag-screen"), probeHtml);
  assert.ok(probeHtml.includes("Last screen"), probeHtml);
  assert.ok(probeHtml.includes("&lt;App&gt; · at close"), probeHtml);
  assert.ok(probeHtml.includes("portal.example.test/statements"), probeHtml);
  assert.ok(!probeHtml.includes("<App>"), probeHtml);

  const noProbeHtml = renderDiagnosticsDetailsHtml(
    { last_stage: "downloading", steps_count: 2 },
    { total: 1.2 },
    null,
    "job-details diag-details",
    false,
    { inline: true },
  );
  assert.ok(noProbeHtml.includes("No screen probe captured for this run."), noProbeHtml);
  assert.ok(noProbeHtml.includes("diag-pre"), noProbeHtml);
});

test("renderFetchJobTray shows Resume backfill for partial jobs using coverageMap sync_plan", () => {
  const prevDoc = globalThis.document;
  const prevAccounts = state.accounts;
  const prevCoverageMap = state.coverageMap;
  const prevJobs = state.fetchJobs;
  const prevDismissed = state.dismissedJobIds;
  const prevSelected = state.selectedAccountId;
  const tray = {
    classList: { add() {}, remove() {} },
    querySelectorAll: () => [],
    innerHTML: "",
  };
  try {
    globalThis.document = {
      getElementById: (id) => (id === "fetch-job-tray" ? tray : null),
    };
    state.accounts = [{ account_id: "acct-bf", display_name: "Backfill Bank" }];
    state.selectedAccountId = "acct-bf";
    state.dismissedJobIds = new Set();

    // Coverage carries sync_plan (accounts list does not) -> Resume backfill button renders.
    state.coverageMap = new Map([
      ["acct-bf", { account_id: "acct-bf", sync_plan: { kind: "resume_backfill", missing_months: 4 } }],
    ]);
    state.fetchJobs = [
      { job_id: "job-partial", account_id: "acct-bf", provider: "demo", state: "partial" },
    ];
    renderFetchJobTray();
    assert.ok(tray.innerHTML.includes('data-resume-backfill-job="job-partial"'), tray.innerHTML);
    assert.ok(tray.innerHTML.includes("Resume backfill (4 mo left)"), tray.innerHTML);
    assert.ok(!tray.innerHTML.includes('data-retry-job="job-partial"'), tray.innerHTML);

    // Incremental plan -> falls back to Retry instead of Resume backfill.
    state.coverageMap = new Map([
      ["acct-bf", { account_id: "acct-bf", sync_plan: { kind: "incremental" } }],
    ]);
    renderFetchJobTray();
    assert.ok(!tray.innerHTML.includes('data-resume-backfill-job="job-partial"'), tray.innerHTML);
    assert.ok(tray.innerHTML.includes('data-retry-job="job-partial"'), tray.innerHTML);
  } finally {
    globalThis.document = prevDoc;
    state.accounts = prevAccounts;
    state.coverageMap = prevCoverageMap;
    state.fetchJobs = prevJobs;
    state.dismissedJobIds = prevDismissed;
    state.selectedAccountId = prevSelected;
  }
});

function withTray(fn) {
  const prev = {
    doc: globalThis.document,
    accounts: state.accounts,
    coverageMap: state.coverageMap,
    jobs: state.fetchJobs,
    dismissed: state.dismissedJobIds,
    selected: state.selectedAccountId,
    expanded: state.expandedJobIds,
  };
  const tray = { classList: { add() {}, remove() {} }, querySelectorAll: () => [], innerHTML: "" };
  try {
    globalThis.document = { getElementById: (id) => (id === "fetch-job-tray" ? tray : null) };
    state.accounts = [{ account_id: "acct-a", display_name: "Broker A" }];
    state.coverageMap = new Map();
    state.dismissedJobIds = new Set();
    state.expandedJobIds = new Set();
    state.selectedAccountId = "acct-a";
    fn(tray);
  } finally {
    globalThis.document = prev.doc;
    state.accounts = prev.accounts;
    state.coverageMap = prev.coverageMap;
    state.fetchJobs = prev.jobs;
    state.dismissedJobIds = prev.dismissed;
    state.selectedAccountId = prev.selected;
    state.expandedJobIds = prev.expanded;
  }
}

test("renderFetchJobTray draws no card for a run that found nothing new, here or on the overview", () => {
  withTray((tray) => {
    const held = Array.from({ length: 3 }, (_, i) => ({ artifact: `m${i}`, reason: "already_held" }));
    state.fetchJobs = [{
      job_id: "job-empty", account_id: "acct-a", provider: "demo", state: "empty", runner: "vnc", run_id: "run_1",
      from_date: "2025-11-01", to_date: "2026-12-09", skipped: held,
      diagnostics: { last_stage: "validating", url_host_path: "portal.example.test/{id}", steps_count: 1 },
      timings_s: { total: 64.7 },
    }];
    renderFetchJobTray();
    assert.ok(!tray.innerHTML.includes("job-empty"), tray.innerHTML);
    state.selectedAccountId = null;
    renderFetchJobTray();
    assert.ok(!tray.innerHTML.includes("job-empty"), tray.innerHTML);
  });
});

test("renderFetchJobTray: finished cards say what was checked, name skip reasons, and keep diagnostics off clean runs", () => {
  withTray((tray) => {
    state.fetchJobs = [{
      job_id: "job-ok", account_id: "acct-a", provider: "demo", state: "connected", ingested: 1, runner: "vnc",
      from_date: "2025-11-01", to_date: "2026-12-09",
      skipped: [{ artifact: "Oct", reason: "already_held" }, { artifact: "Sep", reason: "already_held" }],
      diagnostics: { last_stage: "done", steps_count: 4 }, timings_s: { total: 9 },
    }];
    renderFetchJobTray();
    const html = tray.innerHTML;
    assert.ok(html.includes("Checked 2025-11-01 – 2026-12-09"), html);
    assert.ok(html.includes("Skipped 2: 2 already on file"), html);
    assert.ok(html.includes("Skipped: Oct: already on file"), html);
    assert.ok(!html.includes("already_held"), html);
    assert.ok(!html.includes("diag-pre"), html);
    assert.ok(html.includes(">Details</button>"), html);
    state.expandedJobIds = new Set(["job-ok"]);
    renderFetchJobTray();
    assert.ok(tray.innerHTML.includes(">Hide details</button>"), tray.innerHTML);
  });
});
