# server — canonical Rust server workspace (DOX child)

## Purpose

Go server removal (`#142`, [ARCH-031](../docs/adr/ARCH-031-go-is-deleted.md)) completed `#25` and the migration phase of [ARCH-028](../docs/adr/ARCH-028-rust-replaces-go-reducers-stay.md). PL/pgSQL (`sql/reducers/`) owns business logic; one writer per request. [setjoind](bins/setjoind/DOX.md) composes HTTP, auth, protocols and workers. [JMAP](crates/domains/jmap/DOX.md) ignores retired pilot flags.
[DOX.md](DOX.md) covers provenance, startup/protocol contracts and qualification. Deployment and installer contracts are in [`deploy/AGENTS.md`](../deploy/AGENTS.md).

## Layout and ownership

- `Cargo.toml` workspace:
  - [setjoind](bins/setjoind/DOX.md) alone hosts HTTP, protocols, [Exchange, Drive Git and status](bins/setjoind/DOX.md#exchange-http), [auth](bins/auth/DOX.md), [SAML](bins/auth/DOX.md#continuation-compatibility), listeners and workers. See [shutdown](bins/setjoind/DOX.md#verification), [library preflights](bins/setjoind/DOX.md#library-preflight-helpers), [mailctl](bins/mailctl/DOX.md) ([upgrades](bins/mailctl/DOX.md#direct-database-commands-354)), and asrbot.
  - [HTTP wire](crates/http-wire/DOX.md) shares bounded readers, byte ranges, JSON/XML escaping and RFC 9457 responses via [Edge](crates/edge-contract/DOX.md). Use [strict JSON](crates/contracts/DOX.md#json-documents-760), [strict UUID](crates/contracts/DOX.md#uuid-identifiers-760) and complete [transactional reads](crates/pg/DOX.md#complete-query-results-760).
  - [Retained MAPI reads](bins/setjoind/DOX.md#exchange-postgresql-fixtures) verify Inbox rows and message properties in the unmounted owner fixture.
  - [P07 trial host](bins/setjoind/DOX.md#p07-isolated-exchange-trial-host-and-revocation-watcher): lock, isolation, 9-channel revocation, Autodiscover leases, shutdown ([v039_upgrade.py](bins/mailctl/tests/v039_upgrade.py)).
  - [ActiveSync remote wipe](crates/http-wire/DOX.md#activesync-remote-wipe) covers administrative requests during denial and policy renewal.
  - [Conditional access promotion](crates/domains/conditional-access/DOX.md#policy-operations-313-760) counts distinct blocked users in one seven-day snapshot. Verify the request view, worker-only writes and per-policy lockout checks.
  - [Task reminders](crates/domains/jmap/DOX.md#task-reminders)
  - [Identity self-service](crates/domains/identity/DOX.md#mailserver-self-service-494) covers the [latest migration receipt](crates/domains/identity/SELF_SERVICE.md#latest-migration-receipt).
  - [Exchange authentication profile](crates/domains/identity/DOX.md#exchange-authentication-profile-1552) covers TLS, live session binding and expiry. The [explicit gateway](bins/setjoind/DOX.md#exchange-http) supplies verified service state to the [router](crates/http-adapters/DOX.md#exchange-requests). Its [read-only report](../contracts/edge/README.md#exchange-protocol-report) separates route selection, implementation limits and health.
  - [HTTP adapters](crates/http-adapters/DOX.md) bind requests to domain interfaces. [Administration](crates/admin-adapters/DOX.md) supplies account, directory and platform handlers and [mail migration and Exchange](crates/domains/mailboxes/RUNNER_EXCHANGE.md). [Workers](crates/worker-adapters/DOX.md) bind leased jobs and worker stores, including [journal receipts](crates/worker-adapters/DOX.md#journal-delivery-1567). Keep route order and process lifetime in `bins/setjoind`.
  - `crates/` (foundations, `domains/*`, `protocols/*` — see `server/Cargo.toml`).
  - [Office engine slices](DOX.md#office-engine-slice-index) (`office-docx`, `spreadsheet`, `presentation-format`, XLSX copy guards, offline recovery and [edit journals](crates/domains/office/DOX.md#offline-edit-journal-p08-stage-a), desktop handoff, external editor qualification).
  - [Agent audit](crates/domains/agent/DOX.md#agent-audit-scope) uses a [dedicated proof](crates/authz/DOX.md#agent-audit-authority) for scoped queries and exports. Other audit surfaces still require global permissions.
  - [IMAP dates](crates/protocols/imap/DOX.md#append-and-internaldate) require V037 for APPEND, FETCH and date searches. Run the [populated upgrade](bins/mailctl/DOX.md#v037-upgrade) before releasing the listener.
  - [Schema](crates/schema/DOX.md) embeds the canonical migration catalog for mailctl and setjoind. [Calendar upgrade checks](bins/mailctl/tests/calendar_schedule_upgrade.py) cover V008 and V009. Run the [populated rehearsal](bins/mailctl/DOX.md#schema-and-upgrade-rehearsals) for V036. [Boot](crates/boot/DOX.md) and [locked package admission](bins/mailctl/DOX.md#package-verification-and-schema-handoff-778) check the current schema generation, complete ledger and clean switch registry.
  - [Blobs](crates/domains/blobs/DOX.md) owns HTTP, S3, retention, [deferred promotion](crates/domains/blobs/DOX.md#deferred-promotion), GC and [offline file cutover recovery](crates/domains/blobs/DOX.md#file-cutover-recovery). [Meet](crates/domains/meet/DOX.md) owns HTTP, RTC, LiveKit and reconciliation. The host binds verified identities, worker credentials and supervision.
  - [Public API reader and keyboard navigation](crates/domains/static/DOX.md#routes) and [offline Exchange reports](bins/mailctl/DOX.md#offline-tools-355) own the generated HTML and its keyboard behavior.
  - [DMARC](crates/domains/mail-security/DOX.md#slice-dmarc) and [TLS-RPT](crates/domains/mail-security/DOX.md#slice-tls) workers retire the versions included in each report.
  - [Link notices](crates/domains/mail-security/DOX.md#link-notices) and [sign-in documents](bins/auth/DOX.md#sign-in-documents) cover the standalone browser flows and their independent response tests.
  - [Conformance](tests/conformance/DOX.md) and `tests/sql-contracts` — live protocol assertions, shared fixtures and PostgreSQL verification (`DOX.md#conformance-harness-contract`).
- `fuzz/` — standalone libFuzzer parser harness (excluded from main workspace); see [fuzz/README.md](fuzz/README.md).
- `tools/bench-mark-read/` — standalone benchmark package; see [benchmark details](DOX.md#benchmark-details).
- [Crate and binary ownership and DOX links](DOX.md#workspace-layout-and-crate-ownership).

## Local contracts

- [Optional HTTP services](bins/setjoind/DOX.md#optional-http-services) include the default-OFF [ERP reducer router](crates/http-adapters/DOX.md#erp-http).
- [EWS SOAP classification](crates/http-wire/DOX.md#ews-soap-dispatch) and [mailbox dispatch](crates/http-adapters/DOX.md#exchange-requests) share operation names, tenant-bound admission and fault handling.
- [ActiveSync mail, Search and Ping](crates/http-wire/DOX.md#activesync-mail-search-and-ping) covers source snapshots, scoped lookups and heartbeat limits.
- [Stage A contracts for mail, channel history, Drive and Notes](DOX.md#stage-a-feature-index).
- [Delegated JMAP submission](crates/domains/jmap/DOX.md#identity-and-submission-317-328-356), [SMTP submission](crates/protocols/smtp/DOX.md#submission-and-the-listener-swap-501) and attachment transfer use [V017](../sql/DOX.md#delegated-send-v017). Verify with the [A03 backend lanes](../sql/A03_VERIFICATION.md).

- [All Mail](crates/domains/jmap/DOX.md#mail-command-contracts) uses the [V010 query](../sql/DOX.md#all-mail-v010). [Upgrade checks](bins/mailctl/DOX.md#all-mail-rehearsal) verify query identity and recovery.
- [Deleted-items discovery](crates/domains/jmap/DOX.md#deleted-items-discovery) and the [scheduled worker](crates/worker-adapters/DOX.md#deleted-items-sweep) share [V007 retention rules](../sql/DOX.md#deleted-items-retention-v007).
- [CalDAV](crates/domains/calendar/DOX.md#caldav-http-slice-426) and [CardDAV](crates/domains/calendar/carddav.DOX.md) withhold partial results and sync tokens on failed reads. Resolve the saved ETag before committing a PUT. Validate CalDAV destruction in the interactive transaction before committing DELETE.
- [JMAP scopes and batch checks](crates/domains/jmap/DOX.md#http-push-and-synchronization-685) — validate capabilities and limits before any HTTP or WebSocket method. Check mail entitlement per method and [tag subscription](crates/domains/jmap/DOX.md#live-push-and-presence-318-319). Test both transports and [committed effects](tests/conformance/jmap/README.md).
- [Shared calendar scheduling](../sql/DOX.md#shared-scheduling-v019) binds SMTP [iMIP](crates/protocols/smtp/src/inbound/DOX.md#imip) to transport evidence and live grants. Verify the V019 role, DST and cancellation cases.
- [Personal calendar availability](crates/domains/jmap/DOX.md#personal-calendar-availability) uses the verified primary account. Test both mounted transports and the [database projection](../sql/DOX.md#verified-calendar-availability).
- [Personal rule preview](crates/domains/rules/DOX.md#personal-rule-preview) checks primary ownership and reads through the mailbox role. Test exceptions in delivery and sweeps. [A07 migration](crates/domains/rules/DOX.md#offline-a07-contract-checks).
- [Drive and sharing](crates/domains/drive/DOX.md) bind the actor to each command. [Version history](crates/domains/drive/DOX.md#sub-router-b-275) checks live access. [Version saves](../sql/DOX.md#drive-version-checkouts) enforce per-ref checkouts and return replay receipts. Verify mounted HTTP and database effects with `suite_drive`.
  - [PdfSet envelopes](crates/domains/drive/DOX.md#pdfset-envelopes-1532) bind signed bytes to a Drive version and V023 protection history.
- [ActiveSync secondary commands](crates/http-wire/DOX.md#activesync-secondary-commands-1562) and [attachment admission](crates/domains/devices/DOX.md#activesync-attachment-admission-1562) share range and transfer limits.
- [MAM writes](crates/domains/devices/DOX.md#slice-mam-311-default-on) commit policy, required evidence and notification together. Verify both COMMIT cuts in `suite_admin`.
- [Notes](crates/domains/notes/DOX.md) (`setjoin-notes`) owns notebooks, sections, pages, search, conflict copies, sharing, receipts, authorship, atomic attachments and [Outlook imports](crates/domains/notes/DOX.md#outlook-imports). Keep `feature.notes` OFF. Verify the crate, schema, pgTAP, RLS, concurrency, [revocation](crates/domains/jmap/DOX.md) and [download cancellation](crates/http-adapters/DOX.md) on disposable PostgreSQL.
- [Mail policy replay](crates/domains/rules/DOX.md#admin-policy-replay) requires live global grants and audit before an org-wide read. The [PG read handles](crates/pg/DOX.md#capability-handles-recyclingmethodfast-and-1-rtt-pipelining-540) can tighten the local deadline.

- A write is one Rust statement only when the entire transaction is that single statement, with no other write, audit, state bump or notify; otherwise call a reducer owning the transaction. When in doubt use a reducer (ARCH-028, ARCH-031, #243).
- Family isolation and licence policy: [dependency guards](DOX.md#family-dependency-guards).
- Time (`jiff`): use `setjoin_contracts::rfc3339::parse_strict`, `checked_add`/`checked_sub` on dynamic offsets, and handle pre-1970 negative `subsec_nanosecond()`.
- Panic ratchet: `scripts/guards/check-rust-unwrap-ratchet.sh` + `config/rust-unwrap-ratchet-baseline.json` ratchet non-test `.unwrap()`/`.expect()`/`panic!()`. (Workspace clippy denies and disallowed methods live in `server/Cargo.toml` and `server/clippy.toml`.)
- Driver (owner decision): `tokio-postgres` + `SetjoinPool` (`deadpool`) with unnamed/simple
  statements, because `DB_DSN` is a PgBouncer transaction pool (`deadpool-postgres` retired `#758`).
- An unknown commit outcome never reports success. Ordinary errors omit operation
  IDs. Follow the scoped lookup contract for [JMAP submissions](crates/domains/jmap/DOX.md#identity-and-submission-317-328-356).
- Commit dependency lockfiles; all guards use `--locked`. Keep `target/` untracked.
  Runtime dependency constraints: [DOX.md](DOX.md#runtime-dependency-constraints).
- Session encryption/audit GUC requirements: [DOX.md](DOX.md#session-guc-requirements).
- Lowering a crate's `rust-version`, merging `bench-mark-read` into the workspace, or adding a member changes this rail and `scripts/guards/check-server-rust.sh`.

## Verification

- Office engine slice verification: [DOX.md](DOX.md#office-engine-slice-index).
- For [Mail Security](crates/domains/mail-security/DOX.md), [Platform](crates/domains/platform/DOX.md) and [Calendar](crates/domains/calendar/DOX.md), run `cargo test --locked -p setjoin-mail-security -p setjoin-platform -p setjoin-calendar --test domain_seams` in `server/`. Verify `suite_serial_mailsec_jmap`, `suite_serial_platform`, `suite_calendar_mail`, `suite_serial_drain`, DAV and startup cases against isolated databases.
- Use the [pinned DAV clients](tests/conformance/DOX.md#live-dav-clients) for live CalDAV and CardDAV tests. Exercise [live response and state assertions](tests/conformance/DOX.md) across allowed and denied principals. Preserve independent input fixtures and test expected peer calls, notifications and rollback. Run [Rust changed coverage](../scripts/ci/report-rust-changed-coverage.py) with the lane artifacts.
- The `setjoind` `RouteTable` uses [Edge registrations](crates/edge-contract/DOX.md) for listener and mount selection, nested routing, middleware and `405 Allow`. CI compiles the same registration table. Verify `route_ownership`, `unmatched_recorded` and `subtree_dispatch` in `setjoind` `suite_misc`, plus `scripts/guards/check-edge-contract-{drift,ratchet}.sh`.
- The boot crate owns [host configuration](crates/boot/DOX.md#host-configuration), [private auth path checks](crates/boot/DOX.md#private-auth-paths) and the [notification-intent drain](crates/boot/DOX.md#notification-intent-drain) shared by standalone auth, gateway and unified hosts. The `setjoind` `suite_static_misc` checks public auth dispatch and reload. `suite_serial_drain` checks the host-specific schedules and worker transaction lifecycle.
- In `setjoind`, `suite_admin` verifies [approval races](bins/setjoind/tests/approvals/races.rs) with independent PostgreSQL backends.
- In `setjoind`, `suite_misc` covers native dispatch, split auth, [packaged and standalone socket activation](DOX.md#socket-activation), direct LISTEN and shutdown. `auth_process` runs the dedicated auth listener, reloads and startup refusals.
- `bash scripts/guards/check-server-rust.sh` — `cargo test --locked` across workspace and `bench-mark-read` (`SERVER_RUST_NEXTEST=1` for nextest; [DOX.md](DOX.md#parallel-full-lane-550)).
- `setjoin-pg` DB tests (`crates/pg/tests/db_scope.rs`) require `TEST_DB_DSN`/`DB_DSN`, `DB_APP_DSN` (`setjoin_app`), and `DB_WORKER_DSN` (`setjoin_worker`, Release N+1 `#547`); absent → `SETJOIN-PG-DB-SKIP`, `REQUIRE_DB=1` → FAIL.
- Runtime cron and blob GC use supervisor schedule leases. Keep the [WORM claim fence](crates/worker-adapters/DOX.md#worm-lease-loss) and [Chat dispatch checks](crates/worker-adapters/DOX.md#chat-delivery) in the worker adapter. [Deferred promotion](crates/worker-adapters/DOX.md#deferred-blob-promotion) renews each queue claim through settlement. Both use the dedicated worker pool.
- `crates/pg/tests/workers.rs` and `bins/setjoind/tests/workers.rs` cover cron/interval scheduling, locks, cancellation, and denylist oracle.
- Conformance, JMAP DB tests, guard self-test, gateway coverage, RP07/stalled-read, and image qualification: [DOX.md](DOX.md#conformance-and-jmap-db-tests), [DOX.md](DOX.md#verification-detail), [DOX.md](DOX.md#manual-evidence-and-image-qualification).
- [Rule application evidence](../sql/DOX.md#rule-attribution-and-rescue) spans the gateway worker scheduler, JMAP, IMAP, [agent draft edits](crates/domains/agent/DOX.md#reply-drafts) and submission. The [setjoind checks](bins/setjoind/DOX.md#verification) exercise account isolation, retries and idle cleanup.
- `bins/setjoind/tests/jmap_db.rs` verifies shared authz ignores request-supplied identity/scope and enforces guest belts.
