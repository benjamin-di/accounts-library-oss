# Changelog

All notable changes to this project will be documented in this file.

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
