# Changelog

All notable changes to this project will be documented in this file.

## [4.80.0] - 2026-12-21

### Added

- Support explicit per-ledger and per-account opt-in for named downstream consumers (including `household-workspaces`) with dedicated internal read-only endpoints (`/internal/v1/owners/ledgers`, `/internal/v1/ledgers/{ledger_id}/accounts`, `/internal/v1/ledgers/{ledger_id}/extractions`) authenticated via `AL_CONSUMER_TOKENS_JSON`.
- Add WebUI opt-in toggles on ledgers and accounts so users explicitly enable or revoke downstream workspace sync without affecting legacy single-consumer access.
- Add `make rollback-check` (`scripts/rollback-check.py`) validating rollback compatibility and state preservation with `4.79.2`.

### Fixed

- Enforce fail-closed validation across SQLite triggers and runtime queries for malformed, BLOB-valued, JSON-null, or NUL-containing consumer JSON arrays, and ensure rollback compatibility views are cleaned up during v4-to-v5 upgrades.

### Upgrade

- Action required: Optional — to enable the `household-workspaces` consumer, configure `AL_CONSUMER_TOKENS_JSON` with a dedicated read-only consumer token; existing single-consumer (`AL_INTERNAL_CONSUMER_TOKEN`) setups require no changes.
- Rollback: Compatible with `4.79.2` (additive `ledgers.consumers_json` and `accounts.consumers_json` columns, rollback-safe compatibility triggers, and `consumer-exclusions.<digest>.json` sidecar files preserve existing `AL_INTERNAL_CONSUMER_TOKEN` behavior and denied-consumer boundaries on downgrade).

## [4.79.2] - 2026-12-21

### Fixed

- Install `--extra oidc` in the container image (`Dockerfile`) so multi-user OIDC Compose deployments start out of the box with `signin-window[oidc]`.
- Expand public CI test coverage with synthetic multi-user hardening tests (`tests/test_multi_user_hardening_oss.py`), MCP hardening/write-tool tests, and consumer pin tests.
- Enforce package metadata parity and effective public test/doc export rules in CI, and keep `tests/test_public_hygiene.py` strictly generic (RFC1918/IBAN, packaging, and import-closure checks only).
- Document multi-user OIDC and self-service Synci setup (including fresh data directories, catalog group verification, UID `1000:1000` storage/key permissions, and key rotation), backups/storage-at-rest behavior, `.dockerignore`/`.gitignore` runtime exclusions, and `docker-compose.multi-user.example.yml`.

### Upgrade

- Action required: None.
- Rollback: Compatible with `4.79.1` (Dockerfile `--extra oidc`, tests, CI checks, and documentation only; no Python runtime or schema changes).

## [4.79.1] - 2026-12-20

_Changes since public version 4.74.2._

### Security

- Upgrade `pillow` to `>=13,<14` (`CVE-2026-112393`).
- Fail closed on fresh multi-user bootstrap: configure the default ledger group explicitly with `AL_DEFAULT_LEDGER_GROUP` when `AL_AUTO_PROVISION_PERSONAL_LEDGER=1` so newly admitted users receive an isolated personal workspace instead of automatic shared-ledger access.
- Revoke and wipe a departing member's personal Synci credentials on leave or removal, revalidate connection liveness and token fingerprint before outbound requests and inside write transactions, and revoke pending invites created by a demoted or removed owner.
- Enforce transactional authorization across document uploads, cross-workspace moves, duplicate merges, routing rules, sync metadata commits (`capture_events`, `provider_sync_state`, `coverage_marks`, `observed_portals`, `accounts.last_synced_at`), and VNC/push ingest callbacks; require explicit sharing confirmation and scrub private provenance when widening scope or crossing workspaces.

### Added

- Multi-user workspaces with OIDC `(issuer, sub)` identity resolution, additive per-ledger RBAC (`owner`/`editor`/`viewer`), single-use share invite links (`/join/<token>`), auto-provisioned personal workspaces, and empty workspace cleanup.
- Self-service AES-256-GCM encrypted Synci Open Banking connections (`AL_SECRETS_KEY`) with stream discovery, atomic route saving (`PUT /api/synci/connections/{id}/routes`) supporting inline account creation, and full-pull recovery for newly mapped routes.
- Per-account fetch options, viewer-role UI gating, and empty-account deletion.

### Fixed

- Disambiguate colliding Synci connection slugs across discovery and polling using persisted slug history, and derive connection sync timestamps strictly from real poll writes.
- Preserve multi-workspace `?ledger_id=...` URLs and browser history cleanly, close stacked modals on workspace switch, bind modal actions to their originating workspace, and discard stale asynchronous SPA responses after switching workspaces.
- Align `rules_conflict` conservatively with runtime `RoutingRule.matches` semantics, preserve unedited destination period labels on duplicate merges, and clear derived period labels when explicitly clearing end dates.

### Upgrade

- Action required: Operators running a shared default ledger with `AL_AUTO_PROVISION_PERSONAL_LEDGER=1` should set `AL_DEFAULT_LEDGER_GROUP` explicitly. Existing single-user installations require no changes; set `AL_SECRETS_KEY` only if enabling self-service encrypted Synci connections.
- Rollback: Compatible with `4.74.2` for single-user deployments (schema additions are non-destructive; multi-user ACL workspaces require `>=4.75.0`).

## [4.74.3] - 2026-12-12

### Fixed

- Return to the requested document or coverage page after browser sign-in. Exclude search terms and other query data from sign-in links.

### Upgrade

- Action required: None.
- Rollback: compatible with 4.74.2. Restore the preceding application and its locked dependencies together.

## [4.74.2] - 2026-12-12

_Changes since public version 4.64.0._

### Added
- Optionally read photos, screenshots and image-only PDFs with a configured document reader. View clean copies or process older uploads with `reread-photos`. Existing document access rules still apply.
- Decode PayPal monthly statement PDFs and Deutsche Bank account PDFs and CSV exports.
- Inspect masked subaccounts and use `library_update_document` to change a filing or period. Moving a private document into a shared ledger requires `confirm_share=true`.
- Rebuild search indexes with `reindex --fts-only` without extracting documents again.

### Fixed
- Keep failed transfers eligible for retry, including partial deliveries and catalog-routed coverage marks. Track evidence separately when accounts have different coverage. Offline provider descriptions no longer imply that a fetch is available.
- Preserve existing document text during reindexing. Improve ZIP member classification, subaccount matching and Revolut statement parsing for foreign exchange amounts and Portuguese layouts.
- Link to the selected account in the external ledger and reduce spacing above the first filing on phones.

### Upgrade
- Action required: None for existing data. The library adds `documents.reading_json` automatically. Set `AL_READER_URL` and `AL_READER_TOKEN_FILE` only to enable the optional reader. To refresh existing decoder results, generate evidence and promote the new decoder versions.
- Rollback: Revert updated collectors first, then reinstall `4.64.0`. The older version ignores the extra column. Earlier versions can overstate coverage after failed transfers.

## [4.64.0] - 2026-12-10

### Added
- Built-in public institution decoders (`accounts_library.decoders.institutions`) for PayPal (`paypal-activity`), Revolut (`revolut`, `revolut-savings`, `revolut-statement-pdf`), and Deutsche Bank (`deutsche-bank`), alongside the existing IBKR Flex support.
- `poppler-utils` (`pdftotext`) in the public container image and CI workflow so PDF decoders run out of the box.

### Upgrade
- Action required: None. All existing decoder names, versions, and catalog IDs are unchanged.
- Rollback: compatible; install `4.63.0`.

## [4.63.0] - 2026-12-10

### Added
- English translation lane for foreign-language document sections (`AL_TRANSLATE=1` with `AL_MODEL_BASE_URL` and `AL_MODEL`), keeping originals verbatim and restoring masked numbers in code with strict per-line placeholder and digit checks.
- Audience-isolated unit cache (`translation_units`), section translations (`section_translations`), and a separate English FTS5 index (`fts_english`, `porter unicode61`) so English queries find foreign-language statements while enforcing document binding visibility.
- WebUI reader "English" toggle and MCP `language="en"` option on `library_get_document`, labelled as an untrusted machine translation; viewer-scoped translation status in `library_status` and `accounts-library translate` CLI.

### Upgrade
- Action required: set `AL_TRANSLATE=1`, `AL_MODEL_BASE_URL`, `AL_MODEL`, and the caller key file when enabling translation, then run `accounts-library translate --dry-run` followed by `accounts-library translate` for backfill.
- Rollback: compatible; install `4.62.0`.

## [4.62.0] - 2026-12-10

### Changed
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.61.0`.

## [4.61.0] - 2026-12-10

### Changed
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.60.1`.

## [4.60.1] - 2026-12-10

### Fixed
- The release smoke accepts the caller-scoped MCP write tools: reads must stay read-only, the writes must be exactly the five reviewed tools, and none may be destructive. Code and behaviour are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.60.0`.

## [4.60.0] - 2026-12-10

### Fixed
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.59.1`.

## [4.59.1] - 2026-12-10

### Fixed
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.59.0`.

## [4.59.0] - 2026-12-10

### Added
- `accounts-library decoders compare <account_id> [--month YYYY-MM]` reports where an official statement's extraction and the export or feed extractions of the same account disagree (`only_official`, `only_export`, `closing_differs`, `no_export`).
- Coverage marks a period `proven` (`proven: true`, `summary.proven_count`) when its decoded statements reconcile and open at the previous statement's closing.
- `accounts-library subaccounts <account_id> --suggest [--out FILE]` proposes sub-accounts for the accounts promoted extractions state that no declaration takes; nothing is applied.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.58.1`.

## [4.58.1] - 2026-12-10

### Fixed
- Maintenance release for private web modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.58.0`.

## [4.58.0] - 2026-12-09

### Fixed
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.57.3`.

## [4.57.3] - 2026-12-09

### Fixed
- Maintenance release for private web modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.57.2`.

## [4.57.2] - 2026-12-09

### Fixed
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: None.
- Rollback: compatible; install `4.56.1`.

## [4.56.1] - 2026-12-09

### Fixed
- Maintenance release for private web modules; the exported core APIs are unchanged.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.56.0`.

## [4.56.0] - 2026-12-09

### Added
- Maintenance release for private decoder modules; the exported core APIs are unchanged.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.55.0`.

## [4.55.0] - 2026-12-09

### Added
- A "Check all documents" run (an on-demand account whose portal lists its whole history) names the account in the sign-in window, so it is clear whose login to use when one provider holds several people's contracts.
- When such a check signs in with another account's login, the window says "That login is for another account" and offers Try again; the job reads "Different login", names the visible accounts the login showed, and its Retry reruns the whole check. The requested account is not marked checked, and files still land on their own accounts.
- On-demand accounts show their last whole-portal check in the header ("In sync with the portal · checked … · N of N documents collected") and read "In sync" instead of "On demand". Coverage rows carry `last_check`.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.54.2`.

## [4.54.2] - 2026-12-09

### Fixed
- A sync that finds nothing new no longer leaves an amber "0 new statements" card with diagnostics on the page. Its toast, the account header and the Activity tab report it; where a badge shows, it reads "✓ Nothing new" or "✓ N already on file".
- On an account page, other accounts' finished syncs that need nothing (new documents, nothing new, cancelled) no longer appear as cards; their failures keep the one-line summary.
- Sync cards name skip reasons the way the Activity tab does ("Skipped 15: 15 already on file"), label the date range "Checked", say "Hide details" instead of "Less", and count "1 step" correctly.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.54.1`.

## [4.54.1] - 2026-12-09

_Also includes 4.54.0, which was not published separately._

### Security
- MCP calls for an unknown ledger and for a ledger the caller may not use return the same `Ledger not available.` error, which no longer names the group the ledger requires.

### Changed
- Amount searches match every written format: `12500.5` finds `12,500.50`, `12'500.50`, `12 500,50` and `12.500,50`. No reindex is needed.
- MCP tool descriptions state that every search word must match literally, that document text is untrusted, and that ledger balances and transactions belong to a bookkeeping tool.
- Search results with equal scores, and document lists with equal dates, come back in a fixed order.

### Added
- MCP `library_search` and `library_list_documents` accept `covers=YYYY-MM` (documents whose period overlaps that month) and return `has_more` when the limit cut results short.
- MCP `library_get_document` reads long documents to the end with `offset`, `next_offset` and `total_chars`, and reads one section with `locator`.
- Extraction that stops at a row, character, page or sheet limit marks the text, and MCP search hits and `library_get_document` report `extraction_truncated`. Documents extracted before this release gain the flag when reindexed.
- MCP `library_coverage` accepts `attention_only`.

### Deprecated
- The MCP `library_coverage` `months` argument is ignored, and its rows' `legs` field repeats `requirements`; both will be removed in the next major release.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.53.0`.

## [4.53.0] - 2026-12-09

### Changed
- Portal fetches run in the ledger of their provider rather than always the default ledger: starting, seeing or cancelling a run needs that ledger's group, and its files route and quarantine inside it. A provider whose accounts span ledgers is refused (`provider_spans_ledgers`), and Laptop and Android runners are refused and no longer offered outside the default ledger (`runner_ledger_unsupported`).
- On-demand listing accounts check their whole history on every run and label the action "Check all documents"; files already held are skipped by name, and a sibling account's sync state no longer narrows the check.

### Added
- `correspondence` is an immutable artifact family, so held letters are skipped by name on later checks.

### Fixed
- A fetch for an account outside the default ledger now requests that account's routing artifacts and no longer quarantines its files in the default ledger.
- A running fetch whose provider the catalog moves to another ledger, or splits across ledgers, is refused instead of committed to a stale ledger, including pending-window recovery after a restart.

### Upgrade
- Action required: none. Providers whose catalog accounts span ledgers must be moved into one ledger before they can be fetched.
- Rollback: compatible with `v4.52.0`.

## [4.52.0] - 2026-12-09

_Also includes 4.51.0, which was not published separately._

### Changed
- Document lists, search, MCP list/search, account document counts, the account overview and the document total no longer show a ZIP while the caller can see any of its unpacked files in the same account; the files stand in for it. A ZIP that failed to unpack, or whose files were moved, trashed or are private to someone else, stays visible. Activity still groups files under their archive (`include_archives=1`).

### Added
- A ZIP archive and the files unpacked from it read like an opened folder: each file's page has tabs for the other files in the archive and a link back to it, and the archive's page lists its files with a Download .zip button. Document lists mark unpacked files with a "from ZIP" badge.
- The MCP `library_list_documents` and `library_get_document` results include `parent_document_id` and `zip_member_path`.
- A file the library stored but could not read (`parse_error`), including a ZIP that could not be unpacked, shows the reason on its page instead of an empty one.
- Public CI runs `make check` on Python 3.12 and 3.13 for every push and pull request.
- Tagged releases are built by a GitHub workflow: one multi-architecture image (`linux/amd64`, `linux/arm64`) is smoke-tested offline on each architecture, published as `ghcr.io/benjamin-di/accounts-library-oss:<version>` and `:latest`, and named in the GitHub release notes.

### Fixed
- Redline vs Previous no longer compares against a ZIP, and no longer pairs two different kinds of file from monthly archives; unpacked files are matched by name with export timestamps and periods removed.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.50.4`.

## [4.50.4] - 2026-12-09

_Catch-up release syncing the public package with core changes from 4.1.2 through 4.50.4._

### Changed
- `DELETE /api/documents/{id}` on a mapped document moves it to Trash instead of returning `403 forbidden_discard`.
- Sync planning uses a 36-month standard backfill floor, per-artifact lookback floors, newest-gap-first backfill, and coalesced provider `verified_intervals`.
- WebUI phone layout, accessibility (tabs, modals, focus), a build-identity footer, and faster account listing and startup.
- `signin-window[oidc]` is upgraded to `>=0.20.0,<0.21`, and `pillow` is a new dependency.

### Added
- Decoded extractions (`extraction/1`): a decoder registry keyed by catalog id, a public synthetic demo decoder, queued decode jobs on ingest, `accounts-library decode` / `decoders list|evidence|promote|stamp`, and the internal consumer API `GET /internal/v1/extractions`.
- Sub-accounts (`accounts-library subaccounts`) with per-sub-account coverage grids, a sub-account filter bar and picker, `PATCH /api/documents/{id}` `subaccount_ids` / `placement_scope`, and `accounts-library backfill-placement`.
- Statement requirements per account (`accounts-library requirements`, `official`/`export` evidence modes), `GET /internal/coverage`, `GET /internal/accounts`, and consumer pins (`/internal/pins`, `accounts-library pins`).
- Server-side period coverage model (`coverage_timeline`) with a months-covered grid, `covers=YYYY-MM` filtering, and persisted `provider_catalog` capabilities with offline fallback.
- 30-day document Trash with a per-account Trash tab, restore, and background purge.
- Account **Activity** timeline (replacing **Events**) grouping syncs, skips, failures, and arrivals by day, plus graded failure cards with diagnostics.
- Readable document titles (producer `title` form field or `meta.title`), format badges, humanized periods, and WebP `?variant=view|thumb` image derivatives.
- Synci API polling with exact-slug or connection-id routing, connection-keyed checkpoints, shadow comparison mode, and feed-health findings.

### Fixed
- Coverage, sync-state attribution, and Activity counts for reclassified, superseded, trashed, and shared-feed documents, plus WebUI navigation and reader fixes.

### Upgrade
- Action required: run `accounts-library maintain` and `accounts-library reindex --family synci_capture` once after upgrading, and give every Synci stream a route (`routes` in `sources.yaml` or `AL_SYNCI_ROUTES_PATH`; `active: false` leaves one out), since unrouted streams now keep the source in `error`.
- Rollback: compatible with `v4.50.3`; schema changes since `v4.1.1` are additive.

## [4.1.1] - 2026-12-06

### Fixed
- Fix reader `← Back` button (`hooks.syncTabs()` in `reader.js`) and missing ES module imports across `app.js`, `triage.js`, and `views.js` (`renderCoverage`, `renderActivityContent`, `pushAccountUrl`, `renderGfmSafe`) introduced during frontend modularization.
- Add static cross-module import/hook guard in `tests/test_wave4_frontend_modules.py` and end-to-end Playwright coverage for reader and triage Back navigation.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.1.0`.

## [4.1.0] - 2026-12-06

### Added
- Default WebUI fetch runner to Laptop Chrome when available and no explicit runner preference is stored in `localStorage`.
- Add 1-click **Sync All Due** sequential queue button and live inline progress pill with **Stop Queue** control in the Coverage header.

### Upgrade
- Action required: none.
- Rollback: compatible with `v4.0.1`.

## [4.0.1] - 2026-12-06

### Added
- Initial public open-source release of `accounts-library` (MIT).
- Immutable SHA-256 content-addressed store (CAS) with SQLite WAL + FTS5 full-text search, opaque `doc_<uuid4>` IDs, and ordered transactional schema v5 migration runner.
- Multi-domain account support (`account_class` and `channel` slug validation for banking, brokerage, insurance/healthcare, billing/utilities/SaaS, payroll/pensions, and tax/property).
- Standalone `AL_AUTH_MODE=single-user` mode, optional `oidc` extra, automatic in-process `pypdf` PDF text extraction when `AL_EXTRACTION_URL` is unset, and read-only `accounts-library mcp --stdio` server with `library_get_document` and `library_coverage`.
- Separate read-only `sources.yaml` configuration supporting multi-account IBKR Flex archives, pure-stdlib Synci API (`synci-capture/1`) & directory transports, and generic folder drops.
- `accounts-library demo` synthetic multi-domain seeder and `docker-compose.example.yml` quickstart.

### Upgrade
- Action required: none (initial public release).
- Rollback: compatible with `v4.0.0`.
