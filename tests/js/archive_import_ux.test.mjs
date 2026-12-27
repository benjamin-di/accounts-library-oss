import test from "node:test";
import assert from "node:assert/strict";

import * as core from "../../src/accounts_library/web_static/assets/core.js";

test("archive_import channel and archive family labels stay distinct from live portal sync", () => {
  assert.equal(core.CHANNEL_LABELS.archive_import, "Imported from archive");
  assert.equal(core.fmtChannel("archive_import"), "Imported from archive");
  assert.match(core.fmtChannelDetail("archive_import"), /archive/i);
  assert.equal(core.FAMILY_LABELS.archive, "Archive");
  assert.equal(core.fmtFamily("archive"), "Archive");
  assert.equal(core.normalizeSourceFilter("archive_import"), "archive_import");
  assert.equal(core.isAutoRow({ channel: "archive_import" }, []), false);
});

test("archive origin provider resolves paperpull:<slug> without inferring from filename or leaking paths/IDs", () => {
  assert.equal(typeof core.isArchiveImportDoc, "function");
  assert.equal(typeof core.archiveOriginProviderSlug, "function");
  assert.equal(typeof core.formatArchiveOriginProvider, "function");

  assert.equal(core.isArchiveImportDoc({ channel: "archive_import" }), true);
  assert.equal(core.isArchiveImportDoc({ channel: "vnc", filename: "archive_import_statement.pdf" }), false);

  core.PROVIDER_LABELS["nordbank"] = "Nordbank AG";
  try {
    assert.equal(
      core.archiveOriginProviderSlug({ channel: "archive_import", provider: "paperpull:nordbank", filename: "otherbank_2026.pdf" }),
      "nordbank",
    );
    assert.equal(
      core.formatArchiveOriginProvider({ channel: "archive_import", provider: "paperpull:nordbank", filename: "otherbank_2026.pdf" }),
      "Nordbank AG",
    );
    assert.equal(
      core.formatArchiveOriginProvider({ channel: "archive_import", provider: "paperpull:alpine-credit", filename: "ignored.pdf" }),
      "Alpine Credit",
    );
    // Never infer provider from filename when provider is missing.
    assert.equal(
      core.formatArchiveOriginProvider({ channel: "archive_import", provider: "", filename: "nordbank_2026-01.pdf" }),
      "",
    );
    // Reject paths and opaque UUIDs.
    assert.equal(
      core.archiveOriginProviderSlug({ channel: "archive_import", provider: "paperpull:/srv/private/vault" }),
      "",
    );
    assert.equal(
      core.archiveOriginProviderSlug({ channel: "archive_import", provider: "paperpull:550e8400-e29b-41d4-a716-446655440000" }),
      "",
    );
  } finally {
    delete core.PROVIDER_LABELS["nordbank"];
  }
});

test("findVisibleArchiveVersions groups only visible authorized records by account and opaque component, never by filename", () => {
  assert.equal(typeof core.findVisibleArchiveVersions, "function");

  const nativeJan = {
    document_id: "doc-native-jan",
    account_id: "acct-1",
    channel: "vnc",
    provider: "nordbank",
    artifact_family: "estatement",
    accounting_role: "bind",
    period_start: "2026-01-01",
    period_end: "2026-01-31",
    period_label: "2026-01",
    captured_at: "2026-02-02T10:00:00Z",
    filename: "statement.pdf",
  };
  const archiveJan = {
    archive_version_key: 'a'.repeat(64),
    document_id: "doc-arch-jan",
    account_id: "acct-1",
    channel: "archive_import",
    provider: "paperpull:nordbank",
    artifact_family: "archive",
    accounting_role: "archive",
    period_start: "2026-01-01",
    period_end: "2026-01-31",
    period_label: "2026-01",
    captured_at: "2026-02-10T10:00:00Z",
    filename: "legacy-jan.pdf",
  };
  const archiveFebSameName = {
    document_id: "doc-arch-feb",
    account_id: "acct-1",
    channel: "archive_import",
    provider: "paperpull:nordbank",
    artifact_family: "archive",
    accounting_role: "archive",
    period_start: "2026-02-01",
    period_end: "2026-02-28",
    period_label: "2026-02",
    captured_at: "2026-03-10T10:00:00Z",
    filename: "statement.pdf",
  };
  const undatedSameName = {
    document_id: "doc-undated",
    account_id: "acct-1",
    channel: "archive_import",
    provider: "paperpull:nordbank",
    artifact_family: "archive",
    accounting_role: "archive",
    period_start: null,
    period_end: null,
    period_label: "",
    captured_at: "2026-03-11T10:00:00Z",
    filename: "statement.pdf",
  };
  const otherAccountJan = {
    document_id: "doc-other-acct",
    account_id: "acct-2",
    channel: "archive_import",
    provider: "paperpull:nordbank",
    artifact_family: "archive",
    accounting_role: "archive",
    period_start: "2026-01-01",
    period_end: "2026-01-31",
    period_label: "2026-01",
    captured_at: "2026-02-11T10:00:00Z",
    filename: "statement.pdf",
  };

  const earlier = { ...archiveJan, document_id: "earlier", captured_at: "2026-01-01" };
  const all = [nativeJan, archiveJan, earlier, { ...archiveJan, document_id: "other", archive_version_key: "b".repeat(64) }, archiveFebSameName, undatedSameName, otherAccountJan];
  const versions = core.findVisibleArchiveVersions(archiveJan, all);
  assert.deepEqual(versions.map((d) => d.document_id), ["doc-arch-jan", "earlier"]);

  // Undated docs are never matched by filename.
  assert.deepEqual(core.findVisibleArchiveVersions(undatedSameName, all), []);
  // Different period is not matched even with identical filename.
  assert.deepEqual(core.findVisibleArchiveVersions(archiveFebSameName, all), []);
  // Purely native pairs do not trigger archive version strips.
  const nativeJanCsv = { ...nativeJan, document_id: "doc-native-jan-csv", artifact_family: "csv" };
  assert.deepEqual(core.findVisibleArchiveVersions(nativeJan, [nativeJan, nativeJanCsv]), []);
  // Unmapped triage docs are never grouped.
  const triageA = { ...archiveJan, document_id: "t-1", account_id: "unmapped:alice:paperpull:nordbank" };
  const triageB = { ...archiveJan, document_id: "t-2", account_id: "unmapped:alice:paperpull:nordbank" };
  assert.deepEqual(core.findVisibleArchiveVersions(triageA, [triageA, triageB]), []);
});

test("archiveImportStripHtml marks current version, stays honest about completeness, and omits paths/private IDs", () => {
  assert.equal(typeof core.archiveImportStripHtml, "function");
  const versions = [
    {
      document_id: "doc-arch-jan",
      account_id: "acct-1",
      channel: "archive_import",
      provider: "paperpull:nordbank",
      artifact_family: "archive",
      accounting_role: "archive",
      captured_at: "2026-02-10T10:00:00Z",
      legacy_vault_path: "/secret/vault/path.pdf",
      ingest_run_id: "run-private-999",
    },
    {
      document_id: "doc-native-jan",
      account_id: "acct-1",
      channel: "vnc",
      provider: "nordbank",
      artifact_family: "estatement",
      accounting_role: "bind",
      captured_at: "2026-02-02T10:00:00Z",
    },
  ];
  const html = core.archiveImportStripHtml(versions, "doc-arch-jan");
  assert.match(html, /Available versions/i);
  assert.match(html, /may not be complete/i);
  assert.match(html, /Imported from archive/);
  assert.match(html, /Nordbank/);
  assert.match(html, /2026-02-10/);
  assert.match(html, /is-current/);
  assert.match(html, /data-version-doc="doc-native-jan"/);
  assert.doesNotMatch(html, /\/secret\/vault\/path\.pdf/);
  assert.doesNotMatch(html, /run-private-999/);
  assert.doesNotMatch(html, /paperpull:/);
});

test("archiveEvidencePanelHtml renders v1/v2/linked native evidence honestly without leaking private selectors or inferring periods", () => {
  assert.equal(typeof core.archiveEvidencePanelHtml, "function");

  const v2Doc = {
    document_id: "doc-v2-1",
    account_id: "ibkr-main",
    channel: "archive_import",
    provider: "paperpull:ibkr",
    period_label: "",
    period_start: null,
    period_end: null,
  };
  const v2Evidence = {
    record_kind: "archive_import",
    schema_versions: ["archive-v2", "archive-v1"],
    origin_provider_slug: "ibkr",
    filing_reason: "verified_unique_route",
    moved_from_private_review: false,
    legacy_aliased: true,
    validation: {
      pdf_validated: true,
      pdf_restricted: false,
      identity_strength: "strong",
      account_evidence: "verified",
      period_inferred: false,
      period_recorded: false,
    },
    recovery: {
      binding_status: "active",
      restored_from_trash: false,
      trash_recoverable: "30_day_trash",
      trashed_sibling_count: 0,
      suppressed_sibling_count: 0,
      upstream_local_state: "unavailable",
    },
    counts: {
      scope: "visible_document_and_versions",
      separate_from_portal_sync: true,
      expected: null,
      observed: 2,
      held: 0,
      missing: null,
    },
  };
  const htmlV2 = core.archiveEvidencePanelHtml(v2Doc, v2Evidence);
  assert.match(htmlV2, /data-archive-evidence-panel="1"/);
  assert.match(htmlV2, /Archive evidence/i);
  assert.match(htmlV2, /Verified unique route/i);
  assert.match(htmlV2, /Legacy v1 alias/i);
  assert.match(htmlV2, /Validated PDF/i);
  assert.match(htmlV2, /Unrestricted PDF/i);
  assert.match(htmlV2, /Strong/i);
  assert.match(htmlV2, /Verified/i);
  assert.match(htmlV2, /Not recorded \(no period inferred\)/i);
  assert.match(htmlV2, /Unknown \(importer-only\)/i);
  assert.match(htmlV2, /2 visible/i);
  assert.match(htmlV2, /Separate from native portal synchronization/i);
  assert.doesNotMatch(htmlV2, /paperpull:/);

  const privEvidence = {
    ...v2Evidence,
    schema_versions: ["archive-v2"],
    filing_reason: "private_review",
    legacy_aliased: false,
    validation: {
      pdf_validated: true,
      pdf_restricted: true,
      identity_strength: "weak",
      account_evidence: "label",
      period_inferred: false,
      period_recorded: false,
    },
    recovery: {
      binding_status: "active",
      restored_from_trash: false,
      trash_recoverable: "discard_only",
      trashed_sibling_count: 0,
      suppressed_sibling_count: 0,
      upstream_local_state: "unavailable",
    },
    counts: {
      scope: "visible_document_and_versions",
      separate_from_portal_sync: true,
      expected: null,
      observed: 1,
      held: 1,
      missing: null,
    },
  };
  const htmlPriv = core.archiveEvidencePanelHtml(v2Doc, privEvidence);
  assert.match(htmlPriv, /Private review/i);
  assert.match(htmlPriv, /Restricted PDF/i);
  assert.match(htmlPriv, /Discard-only/i);

  const linkedNative = {
    document_id: "doc-native-1",
    account_id: "nordbank-main",
    channel: "vnc",
    provider: "nordbank",
    period_label: "2026-01",
    period_start: "2026-01-01",
    period_end: "2026-01-31",
  };
  const linkedEvidence = {
    record_kind: "linked_native_original",
    schema_versions: ["archive-v1"],
    origin_provider_slug: "",
    filing_reason: "duplicate_linked",
    moved_from_private_review: false,
    legacy_aliased: false,
    validation: {
      pdf_validated: true,
      pdf_restricted: null,
      identity_strength: "unavailable",
      account_evidence: "unavailable",
      period_inferred: false,
      period_recorded: true,
    },
    recovery: {
      binding_status: "active",
      restored_from_trash: true,
      trash_recoverable: "30_day_trash",
      trashed_sibling_count: null,
      suppressed_sibling_count: null,
      upstream_local_state: "unavailable",
    },
    counts: {
      scope: "visible_document_and_versions",
      separate_from_portal_sync: true,
      expected: null,
      observed: 1,
      held: 0,
      missing: null,
    },
  };
  const htmlLinked = core.archiveEvidencePanelHtml(linkedNative, linkedEvidence);
  assert.match(htmlLinked, /Linked native original/i);
  assert.match(htmlLinked, /Duplicate linked/i);
  assert.match(htmlLinked, /Restored from Trash/i);
  assert.match(htmlLinked, /Unknown \(not recorded\)/i);
  assert.match(htmlLinked, /Unavailable \(v1\)/i);
});
