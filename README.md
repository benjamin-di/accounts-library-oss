# accounts-library

Primary-source document library for personal and household accounts: an immutable SHA-256 content-addressed store (CAS), SQLite WAL + FTS5 full-text search, declarative YAML catalog and automated source ingestion, a zero-build strict-CSP WebUI, and a scoped MCP server (stdio and stateless HTTP) for reads and caller-scoped filing.

## Architecture

- **Immutable SHA-256 CAS + SQLite FTS5:** Every uploaded or synced file is stored once under `objects/sha256/<aa>/<sha256>` and indexed in `library.db` (SQLite WAL + FTS5) with structured in-process extraction for CSV, JSON (`synci-capture/1`), XML (including IBKR Flex), XLS/XLSX, ZIP archives, and digital PDFs (`pypdf` text-layer fallback when no external OCR extractor is configured). A ZIP is kept as the original and each file inside becomes its own linked document; the WebUI browses an archive like an opened folder and lists the files instead of the ZIP.
- **Declarative catalog & sources:**
  - `accounts-index.yaml` declares ledgers, accounts, coverage cadences, and routing rules (see [examples/accounts-index.example.yaml](examples/accounts-index.example.yaml)).
  - `sources.yaml` (read-only, isolated from WebUI catalog writes) configures automated pull sources such as IBKR Flex archives, Synci API/directory captures, and generic folder drops (see [examples/sources.example.yaml](examples/sources.example.yaml)).
- **Zero-build strict-CSP WebUI:** Plain HTML/CSS/ESM served directly by Starlette with strict Content-Security-Policy (no inline scripts, no build toolchain) for browsing accounts, coverage matrices, full-text search, document previews, and manual uploads.
- **Scoped MCP server:** Exposes reads (`library_status`, `library_list_ledgers`, `library_list_accounts`, `library_list_documents`, `library_search`, `library_get_document`, `library_get_extraction`, `library_coverage`) and reversible, caller-scoped writes (`library_create_account`, `library_update_account`, `library_add_document` with base64 content up to 32 MiB, `library_update_document` for filing and period changes (optional `subaccount_ids`, with `confirm_share=true` required for private-to-ledger moves), `library_trash_document`, `library_restore_document`) over stdio (`accounts-library mcp --stdio`) or stateless HTTP (`/mcp`). Search matches every word literally and finds amounts in any written format (`12500.5` finds `12,500.50`, `12'500.50`, `12.500,50`); `covers=YYYY-MM` filters by period overlap; `library_get_document` pages with `offset`/`next_offset` or reads one `locator`; documents whose extraction hit a size cap report `extraction_truncated`. Writes share the web app's validation: ledger groups and owner scope are enforced, `restricted` is never writable, `library_add_document` without `account_id` follows the routing rules or lands in the caller's triage, and its `provenance` keeps only descriptive fields (`source`, `via`, `message_id`, `sender`, `subject`, `received_at`, `note`).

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

### Option C: Multi-User Workspaces with OIDC & Self-Service Synci

See [docker-compose.multi-user.example.yml](docker-compose.multi-user.example.yml) for a hardened multi-user deployment behind an OIDC provider:

- **Fail-closed bootstrap & existing data/catalogs:** Set `AL_AUTH_MODE=oidc`, `AL_REQUIRE_LEDGER_GROUPS=1`, `AL_AUTO_PROVISION_PERSONAL_LEDGER=1`, and an explicit `AL_DEFAULT_LEDGER_GROUP` (for example `household`). On a fresh data directory (`./data-multi-user`), admitted users who belong to `AL_OIDC_REQUIRED_GROUP` but not `AL_DEFAULT_LEDGER_GROUP` receive an isolated personal workspace on first sign-in and cannot read or write the shared default ledger. Because bootstrap uses `INSERT OR IGNORE` and catalog seeding applies `ledgers.<id>.required_group` from `accounts-index.yaml`, always start with a fresh data directory—or, when converting an existing standalone `./data` directory or importing a catalog (note that `examples/accounts-index.example.yaml` sets `required_group: accounts-library`), explicitly verify and update `financial`'s `required_group` to your shared group (e.g. `household`) before enabling OIDC multi-user access.
- **Host storage & key permissions:** The container runs as UID/GID `1000:1000` (`library`). Pre-create `./data-multi-user` and `./secrets/al_secrets_key` with `umask 077` (refusing to overwrite an existing key), `chmod 400` on the key file, and `chown -R 1000:1000` on both directories. Mount `./secrets:/run/secrets:ro` (directory mount, not a single-file bind mount) so atomic key file replacements on the host are visible inside the container immediately. Both paths (plus `./data` and `./demo-data`) are excluded from Git (`.gitignore`) and Docker build contexts (`.dockerignore`).
- **Workspace sharing & roles:** Personal workspaces are ACL-managed (`owner`, `editor`, `viewer`). Owners can generate single-use `/join/<token>` invite links, change member roles, or remove members; demoting an owner immediately revokes their pending invites, and removing a member (or when a member leaves) immediately revokes their pending invites and disables/wipes any personal Synci credentials they contributed.
- **Scope widening:** Moving a `private` document into a shared `ledger` account (or moving a document into another shared workspace) requires explicit sharing confirmation (`confirm_share=true`) and scrubs private provenance fields before sharing.
- **Self-service Synci encryption & key rotation:** Provide a 32-byte key (64 hex chars or base64) in `AL_SECRETS_KEY_FILE` (preferred) or `AL_SECRETS_KEY` to store per-workspace Synci Open Banking tokens with AES-256-GCM bound to ledger/connection AAD. To rotate keys without downtime when mounting `./secrets:/run/secrets:ro`, place the new 32-byte key on line 1 of `AL_SECRETS_KEY_FILE` above the previous key (newline-separated: the first key encrypts new writes while any listed key can decrypt; if using a single-file bind mount or inline `AL_SECRETS_KEY`, recreate the container first so the updated key is loaded), re-enter each connection's Synci API token and save (saving with a blank token preserves the existing ciphertext), verify each connection decrypts/discovers cleanly, and only then remove the retired key.

## Multi-Domain Accounts

`account_class` accepts any lowercase slug (with built-in UI presets and free-form custom slugs), so one library can track multiple domains cleanly:

- **Banking:** `cash`, `savings`, `credit`
- **Brokerage & investments:** `brokerage`, `private_fund`, `custody`
- **Insurance & healthcare:** `insurance`, `healthcare`
- **Billing, utilities & SaaS:** `utilities`, `billing`, `saas`
- **Payroll & pensions:** `payroll`, `pension`
- **Tax & property:** `tax`, `property`

Ledgers (`financial`, `health`, `business`, etc.) isolate domains further with independent consumer grants and optional group requirements. A portal fetch runs in the ledger of its provider's catalog accounts: the person needs that ledger's group, files route and quarantine inside it, and a provider whose accounts span ledgers cannot be fetched. Outside the default ledger only the hosted sign-in window fetches. An on-demand account whose portal lists its whole history gets a "Check all documents" run: the sign-in window names the account whose login it needs, a login that only shows other accounts is reported instead of marking the account checked, and the account then shows when it was last checked and how many documents the portal listed.

### Statement requirements

Most accounts receive one kind of statement and need no setup. When one account receives several (a current and a savings export, or one statement per currency), declare them so each is tracked on its own schedule instead of a fresh one hiding a missing one:

```bash
accounts-library requirements neo-main --suggest     # propose requirements from the statements on file; changes nothing
accounts-library requirements neo-main --accept      # apply the proposal as it stands
accounts-library requirements neo-main --set plan.json   # apply an edited proposal ('-' reads stdin)
accounts-library requirements neo-main --assign savings doc_abc doc_def   # assign documents by example
accounts-library requirements neo-main               # show requirements with their coverage
accounts-library requirements neo-main --clear       # remove
```

A requirement has an `id`, a `label`, an optional `cadence` (`monthly`, `quarterly`, `annual`; default: the account's), `match` rules, `clean_check_artifacts` and `quiet_evidence`. A document counts for a requirement when:

1. it was assigned to it explicitly, or
2. exactly one requirement has a `match` rule whose recorded facts (`artifact` export type, `rel` sub-account, `currency`, `kind`) all equal the document's, or
3. its filename has the same shape as documents already assigned by hand, and all of those point to the same requirement.

There are no filename patterns to write. A document matching two requirements counts for neither and is reported as ambiguous; statements that count for none are reported as unassigned. A clean sync check counts only from the export types a requirement names in `clean_check_artifacts`, and a zero feed balance only when it opts in with `quiet_evidence: zero_balance:<CCY>`. The account reports its worst requirement and its earliest due date. Requirements replace currency legs on an account that declares both.

Each requirement also has an `evidence` mode. `official` requirements are satisfied only by official statements (PDF bank, card, or broker statements, bound or archived), and their clean sync checks count only from export types that produced official documents. `export` requirements accept any matching document, as before. Without an explicit `evidence`, the mode is derived: `official` when an official PDF already counts for the requirement, otherwise `export`; listings show which with `evidence_source` (`set` or `derived`). `--suggest` proposes official PDF series alongside data exports and marks each proposal's mode.

Internal consumers read the result from `GET /internal/coverage?ledger_id=&consumer=` (status and dates per account and requirement, for accounts granted to that consumer), and each active `/internal/bindings` item on a granted account carries the `requirement_id` its document counts for (`null` on superseded bindings or ungranted accounts).

### Sub-accounts

Ingest (`/api/ingest`, `/internal/ingest`) takes an optional display title from the producer, as a `title` form field or `meta.title` in provenance; it is folded to one line of at most 160 characters. Without one, the title is the filename stem.

An account can declare sub-accounts (currency, product or pocket): `accounts-library subaccounts <account_id> --set FILE` (JSON list of `subaccount_id`, `label`, `kind`, `currency`, `status`, `refs`), `--assign DOC_ID... --to SUB_ID...` / `--unassign DOC_ID...` for documents, `--clear`. Existing currency legs seed them once. A document is linked by explicit assignment, then by a unique structured reference in its provenance (`account_number`, `iban`, `feed_account`, `account_ref`, `rel`), then by a unique active currency; references that point at two sub-accounts link to none. The CLI masks references to their last four characters.

Internal consumers list their granted accounts and sub-accounts with `GET /internal/accounts?ledger_id=&consumer=` (no references). `/internal/bindings` items carry `facts` (`artifact`, `kind`, `doc_type`, `currency`), `subaccount_ids`, `is_active` and `superseded_by`; add `include_superseded=1` to also list superseded bindings. Account-derived values cover only accounts granted to the consumer and document-derived values only documents it can read.


### Consumer pins

An internal consumer pins the documents it has closed a period on: `POST /internal/pins?consumer=` with `{"ledger_id", "pin_ref", "sha256s"}`, `GET /internal/pins` to list them with `available` and any recorded overrides, `DELETE /internal/pins` to release them. A hash the consumer cannot read is answered `not_readable`, whether or not it exists. While a pin holds, any change that would make that document unreadable to the consumer (delete, garbage collection, reclassify or merge, supersession without a readable successor, narrowing a ledger, account or binding) is refused with HTTP 409 `pinned_by_consumer` (CLI exit code 2) and rolls back. `accounts-library delete-document DOC_ID --force-pinned REASON` overrides and records the reason; `accounts-library pins` lists all pins for operators.
### Late statements

A sync that finds nothing new after the due date settles a period for an account that is often quiet. An account that normally gets a document (at least three earlier periods, 75% of the last eight on file) stays `due` with `due_reason: "not_posted"` until the statement or the next one arrives, or until so many periods are missing that the account counts as quiet. A document belongs to the month it closes in. The month grid keeps such a month marked "statement not posted". Closed accounts and months marked unavailable are exempt. So is a `brokerage` account whose newest document is a decoded official statement that closed without holdings: once checked it is `current` with `empty_since` (the statement date), until any newer document arrives. `/internal/coverage` does not apply this rule, because the history may include documents a consumer cannot read.

### Currency legs

One account can hold several currency sub-accounts (for example a current account with EUR and USD legs). Declare them so each leg gets its own freshness instead of a fresh leg hiding a stale one:

```bash
accounts-library legs bank-alpha-current EUR:100000001111 USD:100000002222 --ledger-id financial
accounts-library legs bank-alpha-current            # show
accounts-library legs bank-alpha-current --clear    # remove
```

A document counts for a leg only when its filename carries a 6+ digit suffix of exactly one leg's account number, or else exactly one leg's currency code. Everything else (Synci captures, tax packs, multi-currency statements) stays account-wide. A leg is up to date from its own statements, the account's clean sync check, or a zero balance in the newest Synci capture; the account reports its worst leg.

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

Every stream needs a route (`routes` on the source, or a file named by `AL_SYNCI_ROUTES_PATH`) mapping it to an account. A capture with no route is never ingested, and for as long as one exists the source reports `error` on the Sync & Coverage card and on its accounts' feed health. To leave a stream out on purpose, give it a route with `active: false`. Independently of run status, an account's feed turns `stale` once its newest ingested capture is more than 5 days old.

With `transport: api`, a route key must equal the connection's slug (`<institution>-<cc>-<last4>`) or its connection id; directory captures still match a key contained in the folder or file name. `token_env` may be a list to poll several tokens, `min_interval_hours` spaces polls, and `max_pages` (1-10000) caps pagination.

To trial the API next to an existing directory feed, add a second Synci source under a name other than `synci`, with `transport: api`, `shadow: true` and `compare_dir` pointing at the directory captures. A shadow source ingests nothing and never writes to `compare_dir`; it compares settled booked transactions (older than 48 hours) on both sides and reports mismatches, stale sides and one-sided connections as findings.

## Who Changed What

**Sync & Coverage → Activity & Logs → Changes** lists who moved, shared, trashed, restored or permanently deleted a document, who joined or left the workspace, and what was connected to or excluded from Household Accounts. Each entry is written in the same transaction as the change it describes. People see an entry only while they can see the document or account it is about, in that workspace; its name is looked up when the list is opened, so nothing needs to be hidden afterwards when something becomes private, moves or changes owner. A permanent deletion replaces the document's earlier entries and keeps its name, for the people who could see it at that moment. Restricted documents never appear. The log starts with the release that introduced it; earlier changes are not reconstructed.

## Decoded Extractions

Accounts Library can decode stored statements and feeds into immutable `extraction/1` canonical JSON payloads stored in CAS and indexed in SQLite (`extractions`, `decoder_promotions`).

- **Contract (`extraction/1`):** Pure decoders emit only what a document states — account refs, ordered entries with decimal-string amounts and ISO dates/timestamps, stated opening/closing/interim balances, notes, and optional feed metadata. Reconciliation (`reconcile`) verifies `opening + sum(booked entries) == closing` per account ref and currency; continuity (`continuity`) verifies consecutive statement balances join.
- **Built-in institution decoders:** Ships with public decoders for **PayPal** (`paypal-activity`, Activity CSV), **Revolut** (`revolut` current CSV, `revolut-savings` savings CSV, and `revolut-statement-pdf` official statement PDFs), and **Deutsche Bank** (`deutsche-bank`, Finanzübersicht PDF), alongside built-in **IBKR Flex** XML extraction (`portfolio_flex_export`) and the synthetic demo CSV decoder (`demo-transactions-csv`). PDF layout decoders require `poppler-utils` (`pdftotext`), included in the published container image.
- **Append-only store & decode queue:** Ingest enqueues a `decode` job when a document's catalog id matches a registered decoder, or when it has no catalog id and at least one registered decoder defines `detect()`; content detection runs in the decode worker (never under the ingest write lock), stamping a unique match or visibly recording ambiguous/unmatched detection on provenance without decoding. Existing `(source_sha256, decoder, decoder_version)` rows are never overwritten; decoder errors are stored as `failed` rows with a short machine error code (never raw exception text).
- **Promotion gate:** Only promoted decoder versions are served to consumers. Generate CAS-backed evidence and promote via CLI (evidence is retained in `decoder_evidence` across GC, and promotion refuses stale evidence, missing/mismatched/ungoldened fixtures, unaccepted diffs via `--accept-diff`, or unaccepted findings via `--accept-findings`):
  ```bash
  accounts-library decode --decoder demo-transactions-csv --all --data-dir ./data
  accounts-library decoders list --data-dir ./data
  accounts-library decoders evidence demo-transactions-csv 1 --data-dir ./data
  accounts-library decoders promote demo-transactions-csv 1 --evidence <sha256> --data-dir ./data
  ```
- **Official vs export:** an official statement (`source_kind: official`) is decoded next to the exports and feeds of the same account. `accounts-library decoders compare <account_id> [--month YYYY-MM]` pairs their booked entries (same amount, within four days) over the days both cover and compares the stated closing with an export that covers that day; every disagreement (`only_official`, `only_export`, `closing_differs`, `no_export`) is reported as a finding, none is resolved.
- **Coverage from balances:** a period is `proven` on the account page (`proven: true` on its cell, `summary.proven_count`) when the decoded statements covering it reconcile and their opening equals the previous statement's closing, so balances show no movement is missing.
- **Sub-account suggestions:** `accounts-library subaccounts <account_id> --suggest [--out FILE]` places each account the promoted extractions state with the resolver the library reads with, reports ambiguous ones, and proposes a sub-account (with typed refs) for each that no declaration takes; `--out` writes declared + proposed for review and `--set`. Nothing is applied.
- **APIs & privacy boundary:**
  - Owner JSON API `GET /api/decoders` reports per-catalog-id decode coverage (`decoded`, `pending`, `not_applicable`, `missing`) with document counts, ordered statements first.
  - Internal consumer API `GET /internal/v1/extractions?ledger_id=&consumer=&sha256=` (or `&account_id=&after=<cursor>&limit=`) uses the same bearer auth and account/document scoping as `/internal/bindings`, serves only promoted versions, and resolves `subaccount_id` at read time (marking unmatched documents `unassigned`). Own-account identifiers (`accounts[].iban`, `number`, `holder`) are stripped before serving; transaction content (`description`, `counterparty`, `entries[].meta`) is served as stated because consumers need it (for example, counterparty accounts for transfer matching).
  - **Cursor semantics:** Paging uses an opaque cursor over `(extractions.seq, account_id)` where `seq` is a never-reused `AUTOINCREMENT` sequence, so an old document decoded later still reaches an incremental reader and multi-account bindings never drop across page boundaries. `next_cursor` is always positioned after the last returned item (or echoes the request cursor on an empty page) for tail polling. The cursor covers new extractions; binding moves are visible through `/internal/bindings` (`since`); when `promotion_epoch` changes, re-read from the start.

## English Translation (optional)

Foreign-language sections can get a stored English machine translation, shown beside the original in the reader (an "English" toggle) and indexed in a second full-text table so an English query finds foreign documents (`matched_in: "english"` on a search hit). Originals are never changed and stay the record; every surface labels the English "English (machine translation, may be wrong; the original is the record)", and MCP reads return English only with `library_get_document(english=true)`.

- Only sections that look foreign are sent (any non-Latin script, or more foreign than English function words). Table cells and paragraphs are sent with every number masked as `⟨n⟩`; code restores the numbers, and a unit whose placeholders come back changed keeps its original text.
- Units are cached by hash, so a repeated line is translated once and a rerun sends nothing already translated.
- The model is an Anthropic Messages-compatible endpoint. With `AL_TRANSLATE=1` and `AL_MODEL_BASE_URL` set, `serve` runs the lane in the background, one request at a time, under a daily character budget; it pauses on 429/529 and marks a section failed after five failed attempts. `library_status` reports progress under `translation`.
- `accounts-library translate [--document-id ID] [--retry-failed] [--once] [--dry-run]` runs the same lane in the foreground; `--dry-run` counts the foreign sections and the unique uncached units and characters it would send, without network.

## Photographed Documents

With `AL_READER_URL` and a caller token in `AL_READER_TOKEN_FILE` set (and the extraction worker running with `AL_EXTRACTION_URL`), queued images and PDFs are first offered to a document reader service (`POST /v1/read`, `Authorization: Bearer <token>`). Only files up to 32 MiB are offered, and a PDF only when its raw bytes name no font (a byte scan; the app never parses a PDF to decide). The reader decides what it reads: photos, screenshots and PDFs whose pages are each one embedded photo go to a vision model, which transcribes them verbatim in their original language as Markdown; anything else is answered `none` and never reaches the model.

- **Stored reading:** a model reading becomes the document's sections, one per page (locator `page-N`, `ocr_used: false`), searchable like any other text, and its reading (document kind, title, date and each page's corners) is stored in `documents.reading_json`. The transcription is a copy; the original file stays the document of record.
- **Search and reading only:** a model transcription never drives filing. Provider, account, role, period and sub-account inference keep using the normal extraction, so a model-read document keeps the filing it had at ingest.
- **Fallback:** when the reader answers `none`, is busy (429), refuses the token (401), fails, gives an incomplete answer (a page without its `## Page N` section, or without a positive width and height), when its reading cannot be stored, or when `AL_READER_URL` or a readable token file is missing, the document is extracted exactly as before in the same attempt. The reader never fails, delays a retry of, or loses an ingest. Stored model text has unpaired surrogates and NUL characters replaced.
- **Clean copy:** `GET /api/documents/{document_id}/clean` returns a PDF of the pages upright, cropped and straightened, rebuilt by the reader from the original and its reading on every request (never stored), named `<date> <title>.pdf`. It has exactly the access rules of the original file (`/raw`): another person's or another ledger's document is not found. It answers 404 without a reading and 503 while the reader is busy, refuses the token, or is not configured. The WebUI opens a read document on its clean copy, with the original one click away.
- **MCP:** `library_get_document` returns the reading summary (`document.reading`: `doc_kind`, `title`, `doc_date`, `pages`) and the page sections.
- **Existing documents:** `accounts-library reread-photos [--document-id ID] [--force] [--dry-run]` offers stored images and PDFs to the reader. Documents already read are skipped unless `--force`, documents still queued are left to the worker, a busy reader stops the run (rerun to continue), an incomplete answer never replaces existing text, and account assignment, periods and other document fields never change.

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
| `AL_INTERNAL_CONSUMER_TOKEN` | *(unset)* | Comma-separated `consumer:token` pairs for `/internal/bindings`, `/internal/coverage` and `/internal/cas/{sha256}` |
| `AL_OIDC_ISSUER` / `AL_OIDC_CLIENT_ID` | *(unset)* | OIDC provider settings (requires `accounts-library[oidc]`) |
| `AL_OIDC_REQUIRED_GROUP` | `accounts-library` | Required OIDC group claim when OIDC is enabled |
| `AL_REQUIRE_LEDGER_GROUPS` | `0` | `1` enforces per-ledger `required_group` claims and ACL workspace membership checks |
| `AL_DEFAULT_LEDGER_GROUP` | *(unset)* | Group required to access the default `financial` ledger when `AL_REQUIRE_LEDGER_GROUPS=1` |
| `AL_AUTO_PROVISION_PERSONAL_LEDGER` | `0` | `1` auto-creates an isolated personal workspace on first sign-in for admitted users without a shared ledger |
| `AL_AUTO_PROVISION_GROUPS` | *(unset)* | Optional comma-separated group names eligible for personal-workspace auto-provisioning |
| `AL_SECRETS_KEY_FILE` / `AL_SECRETS_KEY` | *(unset)* | 32-byte AES-256-GCM key(s) enabling per-workspace self-service Synci Open Banking tokens encrypted at rest |
| `AL_IDENTITY_SUBJECT_HEADER` | `X-Fleet-Subject` | Trusted gateway header carrying the immutable OIDC subject (`sub`) on `/mcp` |
| `AL_EXTRACTION_URL` | *(unset)* | Optional external OCR/document extractor endpoint (falls back to in-process `pypdf` when unset) |
| `AL_READER_URL` | *(unset)* | Optional document reader endpoint for photographed documents (see [Photographed Documents](#photographed-documents)); unset keeps the existing extraction only |
| `AL_READER_TOKEN_FILE` | *(unset)* | File holding this app's caller token for the document reader (first line); unset, unreadable or empty means the reader is not used |
| `AL_FETCH_CONFIRMATION_HANDBACK` | `1` | Ask hosted `statement-fetch` sign-in windows to hand mid-run confirmations (e.g. SMS codes) back to the person (`0`/`false`/`off` disables) |
| `AL_TRANSLATE` | *(unset)* | `1` runs the English translation lane in `serve` (also needs `AL_MODEL_BASE_URL`) |
| `AL_MODEL_BASE_URL` | *(unset)* | Anthropic Messages-compatible endpoint base URL for translation (`POST {base}/v1/messages`) |
| `AL_MODEL` | `default` | Model name sent to that endpoint |
| `AL_MODEL_API_KEY` / `AL_MODEL_KEY_FILE` | *(unset)* / `/run/model-transport/caller.key` | Endpoint key, inline or read from a file (`x-api-key`) |
| `AL_TRANSLATE_DAILY_CHARS` | `1000000` | Source characters the lane may send per UTC day |
| `AL_LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |

## Security, Privacy & Deployment Notes

- **SQL-enforced `owner_scope` isolation:** Every document carries an `owner_scope` (`ledger`, `private`, or `restricted`). Authorization is enforced in SQL before metadata, FTS snippets, or raw bytes leave the store; `private` and `restricted` documents are visible only to their uploader (`uploaded_by`) and never exported to downstream ledger consumers.
- **Trusted-gateway identity headers:** HTTP `/mcp` authenticates requests with `AL_MCP_BEARER_TOKEN` and reads the caller's identity from `X-AL-Actor` and `X-AL-Groups` (set by your authenticated API gateway). Keep MCP, ingest, and internal-consumer tokens distinct.
- **Single-process deployment:** Run `accounts-library serve` with a single worker process (`uvicorn` default `workers=1`). In-memory job state and SQLite WAL write serialization are designed for a single-process instance.

## Backups & Data-at-Rest Storage

- **Consistent online SQLite backups:** `library.db` runs in SQLite WAL mode. Never copy a live `library.db` with plain `cp` or `rsync` without its `-wal`/`-shm` sidecars; instead snapshot `library.db` through SQLite's online backup API (`sqlite3 /data/library.db ".backup /backups/library.db"` or Python's `sqlite3.Connection.backup()`), and back up `accounts-index.yaml` and `cas/objects/` alongside it. Copy the database first and the files second: a file is never removed before the change that stopped using it is committed. Check a backup or a restored library with `accounts-library verify --data-dir <dir>` (add `--check-hashes` to read every file, `--immutable` for a snapshot on read-only storage); it writes nothing and exits non-zero when a needed file is missing or damaged. `accounts-library gc` counts files nothing uses any more, and `gc --apply` removes them.
- **Household Accounts sharing (`household-workspaces`):** A workspace owner connects a personal workspace, and can exclude single accounts, under Workspaces & Sharing. The opt-in lives in `library.db` (`workspace_grants`, `workspace_account_exclusions`) and is not part of `accounts-index.yaml`, so a library rebuilt from the catalog alone shares nothing until its owner connects again. The app authenticates with a `household-workspaces:<token>` pair in `AL_INTERNAL_CONSUMER_TOKEN`. Upgrading from `4.80.0` removes that release's triggers, views and `consumer-exclusions.*.json` handling and disconnects its workspaces; reconnect them once.
- **Encryption at rest:** User-managed Synci API tokens stored in SQLite are encrypted with AES-256-GCM (`AL_SECRETS_KEY_FILE` / `AL_SECRETS_KEY`) and cannot be decrypted from a bare database backup without the key. Document binaries in `cas/objects/` and full-text tables in `library.db` are stored unencrypted on disk so standard streaming, PDF preview, and FTS5 search work directly; protect the host volume and offsite backups with disk/repository encryption (for example LUKS and encrypted Restic/Borg archives).

## Synchronization evidence

Portal scans and document filing are separate operations. The library owns the
durable decision about which intervals are complete. A rejected transfer must
not expand verified history, even if the portal scan succeeded. Keep earlier
valid evidence and independently completed chunks when a run is interrupted.
An unmapped document remains in triage until its account can be established.

Deploy the library before enabling new producer fields. Revert producers first
if a rollback is necessary. Existing synchronization rows are preserved. A
change to historical evidence requires a separate review of the affected runs.

## Empty Trash

Starting with 5.0.0, read `GET /api/trash?ledger_id=<ledger>&account_id=<account>`
before calling `POST /api/trash/empty`. Show the full visible `total_count` in
the confirmation, even when the first page contains only 200 items. Send the
returned `snapshot_id` with the ledger and account only after confirmation.

The server checks access and the confirmed set again in the write transaction.
A missing confirmation returns HTTP 428. A changed set, including an item
restored and trashed again, or a different actor or account returns HTTP 409.
Both responses leave the documents intact. Refresh and ask for confirmation again.

The response reports the number deleted and lists protected items in `kept`.
Pins, active archive children and uncertain trash history prevent deletion.
The server releases unreferenced files only after commit.

Upgrade the web interface and server together and reload cached clients.
Check that a backup can be restored before rollout. Disable bulk deletion before
reverting to the previous client and server. Reverting cannot recover deleted files.

## License

MIT — see [LICENSE](LICENSE).

## PaperPull archives

Use statement-fetch 3.0 or newer to read an existing PaperPull archive. Run the
two applications in separate Python environments. The importer sends a verified
PDF and an archive-v2 envelope to `POST /internal/ingest/archive/v2` only
after checking the authenticated `/internal/ingest/archive/v2/receipt`
endpoint. The v1 endpoint accepts exact retries only. Configure
the usual person-bound ingestion token on the server. Use HTTPS outside loopback.
The server checks the actor, ledger access, size, digest, and PDF structure before
acceptance. The upload limit is 32 MiB per PDF.

Unmapped documents appear in the importing person's private review queue.
Use the normal filing controls to place an item, or add an exact rule to an
active account before uploading. Copy the opaque selector from
`statement-fetch paperpull doctor --config sources.toml`. An example rule in
the account's `routing_rules` list follows.

```yaml
- channel: archive_import
  provider: paperpull:ibkr
  person: alice
  rel: "v2:<source-digest>:<verified-account-digest>"
  accounting_role: archive
```

Only verified IBKR Activity Statements qualify for automatic filing. The
full account identifier must agree across the index, progress record and
PDF. The receiver checks the PDF independently. No legacy selector,
including `:single`, authorizes a new delivery. Other providers, masked
numbers and labels alone always require private review.
A routing rule for a native provider never authorizes an archive. Granting a
ledger destination makes new documents visible to that ledger. Review the
destination before filing. A rule change does not move existing deliveries.

The archive source filter and reader show imported originals and matching
versions among visible documents. Expand **Archive evidence** to review the
filing reason, account proof, validation, restrictions and recovery options.
Private receipts for a linked native original are visible only to the importer.
Expected and missing counts stay unknown when the server lacks an inventory.
Import dates describe custody. Only the
local importer sees scan times and missing or unsupported files. Imports leave
portal freshness, reporting periods, consumer access and collection jobs
unchanged. An identical authorized original can gain provenance without changing
its title or classification. Restore from Trash to undo a removal. Emptying
Trash deletes the original when no longer referenced and retains a scoped
delivery record to suppress replay. A deliberate new manual upload is separate.
Before upgrading, stop archive jobs and take a matched backup of the
database and originals. Upgrade the receiver first. Keep older writers
disabled. Pending requests retain their original actor, ledger and proof.
A matching receipt confirms acceptance or suppression without refiling.
An uncertain historical match remains on hold at the sender. After any new
writes, recover forward so later acceptances and deletions are preserved.
