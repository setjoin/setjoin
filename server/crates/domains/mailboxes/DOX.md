# Mailboxes and migration (F05, #292)

`setjoin-mailboxes` depends only on foundation crates (`http-wire`, `authz`, `contracts`, `db`, `pg`, `sql-catalog`).
The gateway installs the HTTP adapters in `crates/admin-adapters` and `crates/http-adapters`.
PL/pgSQL reducers keep business authority. All SQL statements live in `src/sql.rs` (`SQL_CONTRACTS`) with
zero `format!` SQL; database calls run through `TxFactory` with sealed `AdminPermissionProof`/`UserPrincipal`
handles (`system_config` writes use `rust_system_config_upsert`/`rust_system_config_delete`). Path ids name
targets and never grant authority.

## Slice map

F05 covers `mailboxes` (19 routes), `migration` (16 routes),
`exchange-replacement` (13 routes) and `mailwork` (worker only).

## Slice mailboxes (#292)

- Read access requires a live mail console grant. Mailbox and folder writes
  and imports require `users.create`, lifecycle and purge require `users.delete`,
  and export requires `mail.export`. A permission refusal writes a durable
  `console.denied` audit row and returns 403. Scope is the live minimum over
  active assignments.
- Reads run on the request pool (`mailbox_effective_type`, tag-sourced folder
  counts). `ListFolders` reads nullable `role` as `""` so user-created folders
  are included (#206). Reject the entire list if any row fails to decode.
- Create and update use one statement each. The target domain
  and admin scope are checked together. Create defaults a missing or nonpositive
  `quotaBytes` to 50 GiB (#206). Delete uses `rust_admin_mailbox_delete` on the
  worker credential. Folder writes call `rust_admin_folder_*`. A nonpositive
  parent ID returns 400. A missing mailbox returns 404 for both global and
  domain-scoped administrators. The paired tag statement is best effort.
- `setjoin_mime::parse_address` handles dot-atoms, quoted local parts, groups,
  comments, RFC 2047 words and bracketed IP literals. The Admin create endpoint
  rejects leading comments and invalid addresses with 400. Parentheses in
  quoted names or local parts and trailing comments remain valid.
- List and detail include `displayName`, `litigationHold` and both nullable
  fields `deletedPurgeDays` and `spamPurgeDays`. PUT resets an omitted purge
  field to NULL. The [Admin editor](../../../../webmail/DOX.md#admin-console-srcroutesadmin)
  returns both fields when renaming and preserves explicit zero values.
  Omitted hold, quota and enabled fields keep their previous values. Folder update and
  delete return 204 for a missing folder. The tests cover integer boundaries.
- The eight lifecycle console routes each use one reducer call on the worker
  credential (`mailbox_lifecycle_*`, `mailbox_retained_list`, `mailbox_purge_*`).
  Reads return the reducer's JSONB text. A refused write rolls back.
  `lifecycle::classify` maps BZ300-BZ313 and the approval
  codes BZ106-BZ110. Other failures return a fixed per-route 500. Decode a
  single strict JSON value up to 64 KiB. A decode failure returns a 400 Problem.
  Lifecycle checks bind the idempotency digest to the exact request fields
  and derive `auth_time` from the signed claim.
- `mailbox_purge_execute` enforces requester / `admin_can_manage_with_permission(..., 'users.delete')` / superadmin reach (SECFIX6, #512).
- Import and export (#425) are native; see the next section.

## Import and export (#425)

`POST /admin/mailboxes/{id}/import` and `GET /admin/mailboxes/{id}/export`
use `crates/admin-adapters/src/mailbox_io.rs` and the `import_export.rs`
database seam. Use scoped admin reads to resolve the mailbox, folder and
export rows. The import reducer runs on the worker credential.
Validate the positive ID, then the caller's reach, then the body.
Owner-backed mailboxes use `admin_can_reach`. Owner-less mailboxes use
`admin_effective_authority`. The reducer `import_message` receives the
actor and live domain scope and applies them to its INSERT. Export checks
`admin_can_reach_mailbox` in the SELECT and rechecks reach every 50 messages.
Authority revocation stops the stream.

- Omit `folder_id` to import without a tag or export the whole mailbox.
  An explicit value must be a positive integer (400 otherwise). Resolve it
  to a tag in the same mailbox. Return 404 for a missing mapping and 500 for
  a query or row error. Finish this check before storing objects or sending
  export bytes. Decode all export rows before opening the response stream.
- Multipart uploads have a 50 MiB limit. Use the first `file` and take
  `folder_id` from the query before the form. Malformed query strings or
  invalid UTF-8 form values fail with 400. Preserve uploaded message bytes.
  ZIP entries with invalid UTF-8 names produce an entry error. Continue with
  valid entries. The last path component's suffix determines the upload kind.
- MBOX splits on `From ` lines longer than five bytes and the message index
  counts skipped blanks. EML permits an empty message. ZIP limits are 10,000
  entries, 128 MiB per entry, 2 GiB total and ratio 100. Skip other suffixes.
  Store raw bytes by SHA-256 as `message/rfc822` before the reducer
  call. The core `mailbox.import` audit is a separate best-effort statement.
  The result reports the imported count and failures.
- `mimeutil` re-exports `setjoin-mime` for import and migration. It supports
  RFC 2231 parameters, RFC 2047 encoded words, three HTTP date formats,
  multipart traversal and charset conversion through `encoding_rs`.
  `ImportFields::parse` stores the email in `from_addr` and display name
  in `from_name` (#221). Invalid UTF-8 or NUL in database text fails that
  message after upload. A non-HTTP date uses the current time. Transfer
  encoding and bytes with unknown charsets are preserved.
- MBOX export uses UTC separator dates. An invalid object name skips the
  message and a missing object yields empty content. Framing changes at
  2048 bytes. `ziparchive::ZipStream` uses deflate, data descriptors,
  zero DOS time and date, version 2.0, flags 8 or 8|0x800 and ZIP64 past
  65535 entries. Tests check entry order, names, header fields, CRC-32,
  sizes and uncompressed bytes independently of compression choices (ARCH-029).

## Per-message Sent copy (U03 Stage A, #987)

For new mailboxes, [delegated Sent placement](src/sent_copy_policy.rs)
matches V035. Send As and Send On Behalf each default to the sender's mailbox.
Read both stored flags from the represented mailbox. Each enabled flag adds a
shared copy for its own mode. Existing mailbox settings survive the upgrade.

[`sent_copy_choice`](src/sent_copy_choice.rs) checks up to 4,096 folder tags
in the sender's authorized mailbox. It pins a writable target per message
without changing the default or [delegated copy policy](src/sent_copy_policy.rs).
Refresh scope and rights at each handoff. Missing, deleted, revoked or reissued
targets require reselection. An unresolved attempt blocks replay. After confirmed
delivery and failed filing, only copy recovery is available.

The unit cases use synthetic snapshots. Durable receipts, live delivery counts
and the isolated Outlook Classic comparison remain unverified.

## PST checkpoints (EX13-21, #1569)

The [manifest](src/pst_import_manifest.rs) preserves the exact folder path.
On creation and restore, split at both slash and backslash. Reject control
characters and any component that trims to empty, `.` or `..`.

The [batch guard](src/pst_import_batch_guard.rs) and
[admin batch entry point](../../admin-adapters/DOX.md#pst-import-batches-ex13-21-stage-b-1569)
use `Manifest::checkpoint_bytes` at admission and before saving. The 16 MiB
budget includes the widest receipt per pending key and the extra space for
fully escaped quarantine evidence through the first excess bad item. On
restart, verify the original source digest independently and reserve space
only for remaining work. Keep existing canonical bytes and trusted heads.

## Recoverable Items and mailbox quotas (EX13-20, #1568)

[`recoverable_quotas_guard`](src/recoverable_quotas_guard.rs) checks live access,
selects the folder for held originals and evaluates projected mailbox usage.
A positive send count on a later day triggers the send check even if the count
falls. The [V029 reducers](../../../../sql/reducers/ex13_20_21_recoverable_quotas_pst.sql)
enforce these rules at write time.

## Slice migration (#293)

All 16 migration shapes have native adapters (`migration.rs`, `private_policy.rs`,
gateway `src/migration.rs`), including EWS, Microsoft 365 and the callback (#446).
Start/control/test require the configured runner; missing dependencies fail locally.
The provider, checkpoint, callback and uploaded-phase contracts are in
[MICROSOFT.md](MICROSOFT.md); lifecycle and worker transfer are below.
Provider tests isolate all external dependencies.

- Reads require a mail console grant and writes and consent start require
  `mail.pipeline`. Domain-scoped admins receive a `console.denied` audit row.
  `migration_jobs` and `system_config` are installation-wide resources.
  Verify organization-wide access and the actor on every write.
- Writes are one statement each (job delete, profile upsert/delete) or the existing
  `m365_consent_state_mint` reducer for the actor (consent start). The callback uses
  `m365_consent_state_consume` before verification and `m365_consent_complete` afterwards;
  source-identity auxiliary projection uses the atomic wrapper documented in `MICROSOFT.md`.
- Sealed profiles (`ews.global`, `m365.app`) use AES-256-GCM and HKDF-SHA256
  with the system context. Tests check the stored envelope and decrypted
  configuration using isolated fixtures.
- Job list validates `user_id` as an integer and propagates query errors.
  Deleting a running job cancels it through the orchestrator first. IMAP
  source reads unseal encrypted rows. Unreadable configurations return 404.
  Profile checks validate EWS server URLs and private network policy.
  Consent derives `redirect_uri` from `HOSTNAME`, escapes the client ID,
  and sets `m365_oauth_state`. Executable startup tests exercise route selection.

## OneDrive and Teams migration preflight (H02–H04 Stage B)

[`migration_preflight::verify`](src/migration_preflight.rs) requires a direct
job owner with global `mail.pipeline`. Pin the tenant, owner, generation and
immutable manifest ID independently. Supply approved identity pairs and a
complete inventory with stable positive IDs, unique per workload. Bind each
Stage A observation to the original item and source owner. A missing, extra,
duplicate or mismatched row rejects the entire report.

Use bare ASCII dot-atom addresses with a dotted DNS domain and an alphabetic
suffix of at least two letters. Comparison folds case and preserves dots and
tags. Only one pair can claim an address. Only tombstones and verified empty
histories qualify for skips. Unmapped owners cannot yield eligible items.
Review every skipped or unmigratable row before cutover. This offline
accounting step makes no writes or access grants.

## Journey 7 cutover reconciliation

[`cutover_reconcile`](src/cutover_reconcile.rs) checks Exchange-GA-3 (#1531)
in memory. Supply complete, independently measured inventories for one tenant,
mailbox, run and holder. Pin the current fence version and both approvers
independently. Bind `source_checkpoint` through [`MailboxFence`](src/write_fence.rs)
before signing. The frozen source trace must cover every delivery exactly once.
An interrupted page needs an identical retry. A committed cursor replay must
insert nothing and leave the latest checkpoint unchanged.

Record each post-MX delivery as an SMTP create with its delivery ID and
`Message::image_sha256` in journal order. Keep the referenced bytes.
`verify` rejects duplicate delivery IDs or Message-IDs, missing or extra mail,
and differences in content, ordered attachment digests and counts, folder,
flags, sender or recipient. Rollback also requires a frozen target, an open
rollback window and a fresh source snapshot containing the full delta.

The [unit tests](src/cutover_reconcile/tests.rs) use synthetic evidence.
Stage A makes no writes and cannot qualify a live cutover.

### Supplemental delivery fields (#19)

[`compare_delivery_fields`](src/cutover_reconcile.rs) recomputes the source
checkpoint from the frozen inventory and copy trace. Pin the scope, frozen
epoch and checkpoint independently in `FrozenSample`. Each side may supply
one observation per original delivery. Foreign samples, unknown deliveries,
duplicates or malformed values reject the entire comparison.

Read the result in delivery-ID order. Each row grades sent time, received
time and categories separately, including rows absent from both captures.
Compare RFC 3339 instants at nanosecond precision with a known offset.
Categories are an unordered set of up to 128 unique, nonblank UTF-8 labels
of at most 512 bytes each. Compare exact bytes and reject control characters.
Only a measured empty list establishes no categories. Each measured pair
yields `Equal` or `Different`. Missing fields yield `UnverifiedSource`,
`UnverifiedDestination` or `UnverifiedBoth`.

These observations are outside the v1 signature and cannot replace `verify`.
Hold the affected sample until gaps and differences are resolved. The
[synthetic T08 cases](tests/exchange_t08_mailbox_reconcile_e2e.rs) in
`suite_misc` leave the controlled migration (#19) and
[recovery drill](../../admin-adapters/tests/migration_cutover_e2e.rs) (#20)
at `needs-info`.

### Outlook for Mac continuity (#14)

The [T05 fixtures](tests/exchange_t05_mac_evidence.rs) in
`suite_misc` compare both captures with independent pins for the source,
Mac client and build, channel, candidate, account, endpoint and authentication.
Drift is stale. Require Mac discovery, an authenticated EWS session and the
body of a new message absent from the original cache. An ID-only success
cannot establish that read.

A fresh setup leaves both continuity results untested. On reopen, compare
profile and cache IDs separately. Open both original control messages offline
before refill. With the original cache, two matching bodies show reuse of
both samples, one match and one absence show partial reuse, and two absences
show an empty sample. Missing or ID-only reads leave reuse unverified.
A replaced cache or full download counts as rebuilt. Record unsupported
cache access separately. The fixture performs no native Mac run. That check remains
`needs-info` independently of [Windows](../../http-wire/DOX.md#windows-classic-outlook).

## Verification

Use `cargo test --locked -p setjoind --test suite_calendar_mail` with the
`mailboxes::`, `mailbox_io::` or `migration::` filter on the assigned
disposable database. The tests send real HTTP requests, including initial
and repeat calls. They check complete replies, scoped PG rows, state,
idempotency, absence of operation receipts, audit and notifications. Lifecycle tests cover
approval, retention and generation changes. Import/export uses a stateful
object-store fixture and checks the full sequence of calls. Migration
checks consent redirects against persisted state and the returned cookie.
Database fault controls run only inside the exclusive test database.

## Worker slice (#295)

The worker-only `mailwork` slice uses `crates/worker-adapters/src/mail_workers.rs`.
Isolated tick tests cover SLA scans, due digests, local push/digest/metric dispatch and
Task/Chat/Drive actions (including authorization failures and repeated ticks), using
the existing reducers on the worker credential.
Lifecycle purge tests cover successful/reclaimed deletion and tombstones, retention
blockers, stale-generation retries, future eligibility and active/exhausted leases.
Lifecycle tests also exercise revocations, delegate removal, notifications, empty
media completion, expired leases and missing peripherals. LiveKit eviction uses the
shared signed transport, treats NotFound as success per attempt, repeats through the
committed horizon (at most 5 s between attempts), and acknowledges each target before
completing the effect. A completion error leaves the claim leased.
Tests cover retries without a dispatcher and no matching active organization
subscribers. The durable organization dispatcher ignores self subscriptions.
`with_dispatcher` hands each
mail-work and lifecycle event to the shared webhook `Dispatcher::enqueue_durable` (#457):
mail-work events carry the five-key payload (numbers as float64), the outbox event id
as CloudEvent id and source `urn:setjoin:mailwork`; lifecycle events carry the outbox id,
`mailserver/lifecycle`, the row's RFC 3339 nano time and the jsonb data as raw text.
Without a dispatcher both fail.
`RUST_WORKERS_ON=mail-work,mailbox-lifecycle` selects both workers. Each is
an independent task: immediate drain, then every 5 s, interrupting in-flight work
on shutdown. Both use `DB_WORKER_DSN` (fallback `DB_DSN`) and the deployment audit
keys, never a pooled role switch. Lifecycle takes `LIVEKIT_URL`, `LIVEKIT_API_KEY`
and `LIVEKIT_API_SECRET`; missing media records a retryable failure.

Subscribed deployments deliver through the shared dispatcher. Omit a worker's
name to leave it inactive on restart.
`tests/mail_workers_startup.rs` verifies credentials, immediate/recurring effects,
delivery of subscribed events through the executable, disabled queues and cancellation through a media
horizon. The shared LiveKit transport validates the empty protobuf reply with
pinned `prost` before acknowledgment. A malformed 200 response fails the effect.
The media tests also check persisted Twirp errors for refused numeric endpoints.

## Exchange group domain scope (#434, #511)

`exchange_assessment_domain_authorized` honors the role group's `domain_scope`
when the assignment override is NULL. Only a grant with neither is
organization-wide. Every Exchange reducer shares that function. See
`bins/setjoind/tests/secfix5.rs`.

[Exchange assessment V022](RUNNER_EXCHANGE.md#exchange-replacement-294) adds
the unassessed `EXSE-CU1-ONPREM` cell. [exchange_claim.rs](src/exchange_claim.rs)
parses exact registry tokens and strict waiver timestamps. Its pure checks
mirror SQL ordering for `mappingMaximum`, waiver expiry and evidence.
SQL rechecks expiry on both signed and unsigned publication.

For purge execution (#424), require the requester, `users.delete` reach
over the requester or the superadmin role. Foreign and missing requests
both return BZ311. Build the M365 consent URL (#430) from the configured
`HOSTNAME` and an escaped client ID. Check `suite_misc` case
`secfix6::m365_consent_url_is_built_from_trusted_inputs`.

`GET /admin/migration/m365/connect` (#531 F2) returns 503 `public hostname
is not configured` before reading config if `HOSTNAME` is absent, empty
or `localhost`. Check `suite_misc` case `secfix8::m365_connect_needs_a_real_public_host`.

[Job runner and Exchange replacement](RUNNER_EXCHANGE.md) cover initial IMAP flags, replay, paging and lifecycle controls (#19, #431, #294).

Microsoft migration providers and callback (#446): [contract](MICROSOFT.md).
