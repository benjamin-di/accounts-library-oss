# accounts-library

Primary-source document library for personal and household accounts: an immutable SHA-256 content-addressed store (CAS), SQLite WAL + FTS5 full-text search, declarative YAML catalog and automated source ingestion, a zero-build strict-CSP WebUI, and a scoped read-only MCP server (stdio and stateless HTTP).

## Architecture

- **Immutable SHA-256 CAS + SQLite FTS5:** Every uploaded or synced file is stored once under `objects/sha256/<aa>/<sha256>` and indexed in `library.db` (SQLite WAL + FTS5) with structured in-process extraction for CSV, JSON (`synci-capture/1`), XML (including IBKR Flex), XLS/XLSX, ZIP archives, and digital PDFs (`pypdf` text-layer fallback when no external OCR extractor is configured).
- **Declarative catalog & sources:**
  - `accounts-index.yaml` declares ledgers, accounts, coverage cadences, and routing rules (see [examples/accounts-index.example.yaml](examples/accounts-index.example.yaml)).
  - `sources.yaml` (read-only, isolated from WebUI catalog writes) configures automated pull sources such as IBKR Flex archives, Synci API/directory captures, and generic folder drops (see [examples/sources.example.yaml](examples/sources.example.yaml)).
- **Zero-build strict-CSP WebUI:** Plain HTML/CSS/ESM served directly by Starlette with strict Content-Security-Policy (no inline scripts, no build toolchain) for browsing accounts, coverage matrices, full-text search, document previews, and manual uploads.
- **Scoped read-only MCP server:** Exposes `library_status`, `library_list_accounts`, `library_list_documents`, `library_search`, `library_get_document`, and `library_coverage` over stdio (`accounts-library mcp --stdio`) or stateless HTTP (`/mcp`).

## 60-Second Quickstart

### Option A: Local CLI with synthetic demo data

```bash
uv sync
uv run accounts-library demo --data-dir ./demo-data
uv run accounts-library serve --data-dir ./demo-data --auth-mode single-user --local-user alice
```

Open `http://127.0.0.1:8000` in your browser to explore the seeded multi-domain catalog (`bank-alpha-checking`, `broker-beta-ibkr`, `insurer-gamma-health`), search transactions/holdings/benefits, and inspect coverage.

To connect an MCP client (e.g. Claude Desktop or an IDE agent) over stdio against the same directory:

```bash
uv run accounts-library mcp --stdio --data-dir ./demo-data --user alice
```

### Option B: Docker Compose (standalone single-user)

```bash
cp docker-compose.example.yml docker-compose.yml
docker compose up --build
```

The compose example binds strictly to `127.0.0.1:8000`, persists state in `./data:/data`, and runs with `AL_AUTH_MODE=single-user` and `AL_LOCAL_USER=alice`.

## Multi-Domain Accounts

`account_class` accepts any lowercase slug (with built-in UI presets and free-form custom slugs), so one library can track multiple domains cleanly:

- **Banking:** `cash`, `savings`, `credit`
- **Brokerage & investments:** `brokerage`, `private_fund`, `custody`
- **Insurance & healthcare:** `insurance`, `healthcare`
- **Billing, utilities & SaaS:** `utilities`, `billing`, `saas`
- **Payroll & pensions:** `payroll`, `pension`
- **Tax & property:** `tax`, `property`

Ledgers (`financial`, `health`, `business`, etc.) isolate domains further with independent consumer grants and optional group requirements.

## Connecting Producers

### 1. `statement-fetch-oss` (`--sink accounts-library`)

Configure an ingest bearer token (`AL_INGEST_TOKENS="statement-fetch:<token>"`) and point `statement-fetch` at your instance:

```bash
statement-fetch run example-bank \
  --sink accounts-library \
  --sink-url http://127.0.0.1:8000 \
  --sink-token "<token>"
```

### 2. `ibkr-flex-accounting` (`--archive` folder)

Point `ibkr-flex-accounting --archive /imports/ibkr-flex` at a shared folder and add a `portfolio_flex_export` entry in `sources.yaml` (mapping each IBKR `accountId` to its library `account_id` via `account_map`).

### 3. Synci (`synci-capture/1`)

Configure a `synci` entry in `sources.yaml` using either `transport: api` (with `token_env: SYNCI_API_TOKEN`) or `transport: directory` for local `synci-capture/1` JSON drops.

## Configuration (`AL_*` Environment Variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `ACCOUNTS_LIBRARY_DATA_DIR` | `./data` | Root directory for `library.db`, CAS `objects/`, and `accounts-index.yaml` |
| `AL_AUTH_MODE` | `oidc` | `single-user` for local/standalone use, or `oidc` for multi-user OIDC |
| `AL_LOCAL_USER` | `local` | Actor slug in `single-user` mode and default `--user` for `mcp --stdio` |
| `AL_SOURCES_CONFIG` | `<data-dir>/sources.yaml` | Path to read-only automated source config |
| `AL_SYNC_INTERVAL_SECONDS` | `900` | Background poll interval for configured `sources.yaml` feeds |
| `AL_INGEST_TOKENS` | *(unset)* | Comma-separated `source:token` pairs for `/api/ingest` and `/internal/ingest` |
| `AL_MCP_BEARER_TOKEN` | *(unset)* | Bearer token(s) for HTTP `/mcp` gateway admission |
| `AL_INTERNAL_CONSUMER_TOKEN` | *(unset)* | Comma-separated `consumer:token` pairs for `/internal/bindings` and `/internal/cas/{sha256}` |
| `AL_OIDC_ISSUER` / `AL_OIDC_CLIENT_ID` | *(unset)* | OIDC provider settings (requires `accounts-library[oidc]`) |
| `AL_OIDC_REQUIRED_GROUP` | `accounts-library` | Required OIDC group claim when OIDC is enabled |
| `AL_EXTRACTION_URL` | *(unset)* | Optional external OCR/document extractor endpoint (falls back to in-process `pypdf` when unset) |
| `AL_LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |

## Security, Privacy & Deployment Notes

- **SQL-enforced `owner_scope` isolation:** Every document carries an `owner_scope` (`ledger`, `private`, or `restricted`). Authorization is enforced in SQL before metadata, FTS snippets, or raw bytes leave the store; `private` and `restricted` documents are visible only to their uploader (`uploaded_by`) and never exported to downstream ledger consumers.
- **Trusted-gateway identity headers:** HTTP `/mcp` authenticates requests with `AL_MCP_BEARER_TOKEN` and reads the caller's identity from `X-AL-Actor` and `X-AL-Groups` (set by your authenticated API gateway). Keep MCP, ingest, and internal-consumer tokens distinct.
- **Single-process deployment:** Run `accounts-library serve` with a single worker process (`uvicorn` default `workers=1`). In-memory job state and SQLite WAL write serialization are designed for a single-process instance.

## License

MIT — see [LICENSE](LICENSE).
