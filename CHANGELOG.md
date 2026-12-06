# Changelog

All notable changes to this project will be documented in this file.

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
