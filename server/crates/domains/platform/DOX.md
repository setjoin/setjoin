# Platform (F08, #299)

`setjoin-platform` depends on foundation crates. `src/http` owns method
and path matching, permission tables, typed input and responses. The
gateway authenticates the caller and supplies `TxFactory`, the verified
principal, startup settings and narrow stores. Path IDs and bodies name
targets and never grant authority. Business authority stays in reducers.
Each configuration key keeps its own receipted transaction. An unknown
commit returns the operation ID for lookup. Reads redact stored secrets.

`src/http/office_response.rs` projects reducer errors for curated apps and
the gateway's [Office routes](../office/DOX.md). The callers keep their
own permissions and success payloads. `--test office_responses` checks the
shared SQLSTATE mapping, complete problem documents, HTTP status, request
ID and 503 receipt header.

`src/discovery.rs`, `src/acme.rs`, `src/secevents.rs`, `src/health_alerts.rs`
and `src/telemetry.rs` hold discovery, retired ACME preflight and event
processing. Telemetry requires a numeric `device_id` and accepts optional
measurements under their declared field names. Unknown fields, duplicate keys
and trailing input fail decoding. The gateway manages connections and supervised task lifetimes.
`cargo test -p setjoin-platform --test domain_seams` checks the public
interfaces. `suite_serial_platform` and `suite_serial_drain` in
`setjoind` replay the recorded HTTP and worker effects.

## Slice map (all 121 F08 inventory entries, exactly one slice each)

Guard: `inventory_guard::platform_slice_ownership_is_exhaustive_and_disjoint`.

| Slice | Routes | State |
| --- | --- | --- |
| `system-features` (#299, this crate) | 27: `/admin/system/{version,schema-version,status,health,backup*,config*,welcome-email*,jit-defaults}`, `/admin/health`, `/admin/features*`, `/admin/dengbao/sod-mode`, `/admin/auth/methods*` | groups below |
| `updates-deploy` (#300; security fixes: [updates-security.DOX.md](updates-security.DOX.md)) | 35: `/admin/system/upgrade*`, `/admin/system/upgrades*`, `/admin/system/recovery/*`, auto-update, maintenance window, `/admin/updates/*`, `/updates/*`, `/admin/deploy/*` | ON: all 35 registrations (#300, #455) |
| `jobs-storage` (#301) | 14: `/admin/jobs/*`, `/admin/storage/*` | 14 active. Queue reads propagate failed rows. See the native checks and storage execution contract in [storage.DOX.md](storage.DOX.md) |
| `webhooks` (#302) | 6: `/admin/webhooks*` | ON (`src/webhooks.rs`, `webhook_secret.rs`) |
| `terms-remaining` (#303, `src/http/terms/mod.rs`) | 29: terms, domains, branding, federation peers, DNS, alerts, apps, monitor, reports, `/setup/status`, `/terms/*` | 29 ON (27 platform + 2 `rust-auth` #363) |
| `configuration` (#414, `src/http/mod.rs`) | 1: `POST /admin/reload` | ON; [gateway configuration contract](../../../bins/setjoind/DOX.md#gateway-configuration-414) |
| `secevents` (#304) | none: worker-only slice | n/a |
| `acme-control` (#305) | Local Unix socket for `POST /setup/preflight` and `POST /setup/restore`. ACME retired in #560. | Two local routes |

Queue filters accept one status, one limit from 1 through 200 and one
offset from 0 through 1,000,000. Ambiguous filters return 400. A failed
read or retry transaction returns a database error. A no-op retry rolls
back with no new receipt. See [storage execution](storage.DOX.md) for
inventory, migration and recovery evidence.

F08 admin routes mount at `/api` (pinned in Go: `/setup`, `/updates`, `/terms`, `/.well-known`
stay at the root); `inventory.rs` mounts family 8's `/admin/` entries accordingly.

## Slice `system-features` groups

| Group | Routes | State |
| --- | --- | --- |
| `system` (`src/system.rs`) | version, schema-version, status, health, backup POST/list/download/delete (8) | ON |
| `config` (`src/config.rs`) | list, get, put, export, import (5) | ON |
| `features` (`src/features.rs`), `sod-mode` (`src/sod.rs`), `health` (`src/health.rs`) | `/admin/features*` (4), `/admin/dengbao/sod-mode` (2), `/admin/health` (#443) | ON |
| `welcome-email`, `jit-defaults`, `auth-methods` (`src/{welcome,jit,auth_methods}.rs`) | 3 + 2 + 2 (#443) | ON |

### Group `system`

- Reads require a System console permission. Backup enqueue and delete require
  `backup.write`. The adapter persists `console.denied` before returning 403.
- Status and health expose process metrics. The HTTP tests check the process ID,
  counters and start time against live measurements. Schema version reports
  applied and compiled migrations and surfaces database errors.
- Backup enqueue accepts an empty body or an empty JSON object. A single
  receipted statement queues the job and notifies its worker. List returns
  nullable counts and timestamps. Download and delete remain 501 responses.

### Group `config`

- Reads require System console access. Writes require `system.config`.
  Reads and exports return `[ENCRYPTED]` for encrypted data, names ending in
  `_enc` and `assist.api_key`. Values retain PostgreSQL numeric precision.
- PUT requires `value`, accepts an optional boolean `encrypted` and rejects
  bodies larger than 1 MiB. `worm_legal_hold_enabled` accepts booleans and
  the strings `1`, `0`, `true` and `false` without regard to case.
- Import validates the complete document before any write. The limits are
  4 MiB and 512 objects. Only the 17 keys in `config::WRITABLE` may change.
  Direct import accepts values encoded as JSON inside a string and rejects
  non-writable keys with 403. Webmail sends `?format=export` for files from
  the export endpoint. This mode preserves typed JSON values and counts
  read-only settings as skipped. Both modes skip redacted placeholders.
  Invalid fields, duplicate keys, trailing input and malformed UTF-8 fail
  before applying any item. Each accepted item has its own transaction and
  receipt. A later database failure returns an error and leaves earlier
  commits in place. Unknown commit outcomes return 503.
- The live HTTP tests check exact headers, response fields, settings, job state,
  audit history, receipts and notifications after each request and repeat.
  Feature and SoD writes also check registry and toggle changes. A rejected
  SoD transition uses the Edge `Admin.SodModeConflictBody` JSON contract.

## Slice `terms-remaining` groups

| Group | Routes | State |
| --- | --- | --- |
| `terms` (`src/terms.rs`) | `/admin/terms-of-use` list, create, update, delete (4) | ON |
| `domains` (`src/domains.rs`) | `/admin/domains` list, get, create, update, delete (5) | ON |
| `alerts` (`src/alerts.rs`) | `/admin/alerts`, `ack`, `unsuppress`, `config` get/put (5) | ON |
| `monitor` (`src/monitor.rs`) | `/admin/monitor/live`, `/admin/reports/summary` (2) | ON |
| `apps` (`src/apps.rs`) | `/admin/apps`, `operations`, `recover` (3) | ON |
| `federation` (`src/federation.rs`) | `/admin/federation/peers` list, upsert, delete (3) | ON |
| `dns` (`src/dns.rs`) | `/admin/dns/records`, `/admin/dns/verify` (2) | ON |
| `branding` (`src/branding.rs`) | `/admin/branding` get, post (2) | ON |
| `setup` (#364, `src/http/terms/mod.rs`) | `GET /setup/status` (1) | ON |
| `terms` aliases (#363, `bins/auth/src/issuance.rs`) | `GET /terms/pending`, `POST /terms/accept` (2) | ON (`rust-auth`) |

Gateway `/terms/*` aliases (#363): `GET /terms/pending` and `POST /terms/accept` are ON via `rust-auth` (`setjoin-auth` owns the handlers; gateway `inventory.rs` `PINNED_AND_MOUNTED` mounts both root and `/api/terms/*` and strips `/api` before forwarding). Note `IDENTITY_WRITE` is also exported in `setjoin_platform` for `#365` (`crates/admin-adapters/src/auth_admin.rs`).

The public `GET /setup/status` route (#364) allows 60 requests per minute per IP at
the front door. The worker checks the number of users before exposing the probe
and reads again to cover initialization in flight. An existing account on the first
read or a failure on either read returns 404. The JSON flag `initialized` is false
after two empty reads and true if an account appeared between reads. The root
and literal `/api` mounts use the same handler. HEAD omits the body.
`crates/admin-adapters/src/platform_terms.rs` dispatches to the handlers in
`src/http/terms/`.

### Group `terms`

- Reads require `access.policy_read` and writes require `access.policy_write`.
  A refusal records `console.denied` and returns 403.
- Each write uses its `rust_platform_tou_create`, `rust_platform_tou_update` or
  `rust_platform_tou_delete` reducer to commit the document and audit together.
  A missing document returns 404. A duplicate name, version and language fails
  the transaction and returns 500. See `rust_platform_tou.pg`.
- Require one UTF-8 object up to 1 MiB with exact field names, no duplicates,
  no embedded NUL and a positive signed 32-bit integer version. Invalid input
  returns 400. Render `created_at` with PostgreSQL's `created_at::text`.

### Groups added by #443 (all 27 system-features routes are ON)

- Gates mirror Go: `/admin/health` any Mail-console permission, features and welcome reads the
  System console, feature/welcome writes `system.config`, sod-mode `security.write`, jit-defaults
  `roles.manage`, auth-methods list the Auth console and update `identity.write`. Feature writes
  and SoD PUT also carry `RequireReason` (areas `system`, `security`): a missing header writes
  `sensitive_action.reason_missing` and answers the bare 400.
- `GET /api/admin/switches` returns the compiled registry through an AdminReadTx with the category, plain-language description, capability impact, stored and gateway-effective values, dependencies and observed sidecar status. Configuration pins are KERBEROS_ENABLED, AD_SYNC_ENABLED and DNSSEC_ENABLED.
- `PUT /api/admin/switches/{key}` requires a live organization-wide `system.config` grant, an `X-Audit-Reason` and a boolean `enabled`. The AdminWriteTx binds the actor to the first argument of `admin_switch_update`. This reducer checks the grant and installed key in the same SQL statement as the audited mutation. Unknown keys return 404 even in observe mode. Registered keys on the compatibility `/features` writer use the same grant and audit. SoD keeps its dedicated `security.write` route and precheck. Observe-mode unknown-row maintenance and registry mode remain on `/features`. Both admin routes use the worker credential for the underlying writer. The legacy feature route retains the registry’s observe-mode handling of unknown keys.
- V312 stores one independent worker observation per configured media service. The worker samples each minute with a two-second limit per probe. LiveKit uses ListRooms. Egress checks ListEgress and the installed recording unit. FunASR uses both the room bot and the recognition WebSocket. Valkey uses authenticated PING. Samples expire after three minutes. Collabora requires a current provider-generation observation within its own expiry. Missing evidence yields `unknown`. The listing and every registered switch write read the same projection. The core audit stores the previous and new state with `sidecarReadiness` in the new state. The registry lock serializes changes, including the dedicated SoD transition.
- Health: verdict cache (5 s), token bucket and one-evaluation lock are process local and
  shared across `/health` and `/admin/health` via one `setjoin_static::health::HealthGate`
  (#295). The ok-to-error `system.health_alert` goes through the optional `health::Alerts`
  observer that the gateway wires to the shared dispatcher (#457; one transition tracker shared
  with the public `/health`, `bins/setjoind/tests/health_alerts_recorded.rs`). Probes (`sfu`,
  `egress`, `asr`) run when the LiveKit environment configures them; their error text is Rust's
  own. A `health_history` row with NULL `details` renders `""` instead of failing with 500
  (#236).
- SoD (`admin_sod_precheck` ordered deterministically) and welcome test-send are handled by
  reducers (`sql/DOX.md`); welcome test-send runs on the worker credential, delivers into the
  actor's primary mailbox, and answers 202 (#236).
- Auth-methods update relies on the table trigger's `config_changed` for chains to reload (Go
  reloads its own chain synchronously).

## Slice `webhooks` (#302)

Reads require a System console permission. Mutations require `system.config`.
Denials write `console.denied` and return a 403 problem. Lists and deliveries
show organization-wide subscriptions and the actor's own subscriptions (#240).
Delete and rotate require both the subscription ID and its creator. Other
actors see 404. A malformed ID gives 400. Reads omit absent optional fields
and preserve zero counters. A stored event list must be an array of strings.
A malformed row fails the whole read.

Create accepts exactly one JSON object with `url`, `eventTypes` and optional
`scope`. It rejects duplicate or unknown keys, nulls, positional arrays,
trailing data and non-string event names. URLs must pass the existing
scheme and destination checks (#240).

- **Secrets** (`webhook_secret.rs`): `SecretCodec` seals the generated 32-byte hex secret as an
  EK01 column envelope (`config-secret::seal_column`, master = `JWT_SECRET` raw bytes, key id
  `v1`); an unknown key id or empty master fails closed. The plaintext is returned once.
  `load_subscription_secret` reads sealed `secret_enc`/`prev_secret_enc` (`key_id = "v1"`) and fails
  closed on unsealed plaintext rows (`#758` retired lazy reseal). `sign` is the `v1,t=,sig=` HMAC header (secret >= 32 bytes).
- **Rotate** reads the stored values under the
  actor, seals the previous value in Rust, then issues one `UPDATE` pinned to id, user and
  the three cells read; a concurrent rotation matches nothing and the loop re-reads (5 tries,
  then 500), so rotations still serialize. A reducer cannot do this (the master key never
  enters SQL), so no new reducer and no bypass follow-up.
- `src/webhook.rs` owns dispatch, execution and both workers. Durable claims
  must fit the executor's available slots and commit successfully before
  secret lookup or delivery. Malformed batches roll back. If confirmation
  fails, a committed lease follows normal retry and expiry rules. The
  gateway supplies SQL, sealed-secret decoding and the outbound HTTP client.
- Webhook payloads keep JSON numbers and string content intact. Delivery
  previews store up to 1024 bytes of UTF-8. They drop a partial character
  at the byte limit and use `[non-text response]` for malformed or NUL data.
- Native `platform_webhooks` cases check responses, persistence, receipts and
  audit at each attempt. In isolated tests, rotation must preserve the exact
  previous value, including on a second call. Never log returned values.

## Oracle

`tests/platform_oracle/mod.rs` is the shared harness: personas are governed role groups, the
Go oracle runs behind the front door in record mode, goldens live in
`tests/conformance/platform/goldens/`, faults are real triggers (no-audit, no-notify,
double-bump) or planted rows (no-tenant-filter). Catalog entries are regenerated from the
test files by the notes' `plat1/catalog.py` and `plat1b/catalog.py`; group 1b's per-action
requests, seeds and recorded tables live in `tests/platform_oracle/b.rs`. Goldens replay byte
for byte after masking run-specific values, except the reviewed Go map-derived storage
topology ordering in `storage-order-review.json` (#459); that comparator only sorts the
listed arrays and retains the raw Go response.

## Slice `updates-deploy` (#300)

`src/http/updates.rs` handles a separate intercept with disjoint actions
from `system-features`. `src/http/upgrades.rs` owns the upgrade console.
The `setjoind` target `suite_serial_platform` uses the live gateway and PostgreSQL
fixtures in `tests/platform_oracle/updates.rs`. Check the `platform_updates`
cases for admin responses, database state, receipts, audit, notifications
and successful reads on the same gateway after a failed request.
History, summary and device reads require a System console permission.
Auto-update and maintenance-window writes require `system.config`.
Client push and upgrade actions require `system.upgrade`. Deploy and airgap
upload also require organization-wide reach under [the route gates](updates-security.DOX.md).
The separate [storage operations](storage.DOX.md) require an organization-wide
`system.config` grant for scan, reconcile, migrate and cancel (#539).

| Group | Routes | State |
| --- | --- | --- |
| `retired` (`platform_retired`) | auto-update and maintenance-window GET/PUT, upgrade check/apply/rollback: Go's typed 410 (7) | ON |
| `updates` (`src/updates.rs`, `platform_updates`) | upgrade history, `/admin/updates/{summary,devices,push}` (4) | ON |
| `upgrades` (`src/upgrades.rs`, `platform_upgrades`) | console, recovery-context, intent read/diagnostics/cancel/request, preview, challenge issue and complete, recovery-set, restore-proof (11) | ON |
| recovery incidents (7), deploy wizard (3), appcast, airgap upload, `/updates/{slug}/{filename}` (#455) | 13 | ON |

- `retired`: the 410 problem carries Go's type, title, `instance` (the path without `/api`),
  remediation and `Content-Language` from `Accept-Language`.
- `GET /api/admin/system/upgrade/status` returns the 50 newest attempts
  across the organization. An empty history is `[]`. A NULL `downtime_ms`
  renders as zero and a NULL `completed_at` stays null.
- `GET /api/admin/updates/summary` and `GET /api/admin/updates/devices`
  cover only the caller's permitted domains (#456, #512). Summary counts
  group missing versions and platforms as `"unknown"`. An empty fleet
  has zero totals and null distributions. The device list returns
  `"devices":[]` when empty. Missing text or `last_seen` values render as
  empty strings. Present timestamps use RFC 3339.
- All three reads require [complete results](../../pg/DOX.md#complete-query-results-760).
  Statement, transaction or decoding failures return the HTTP 500
  `database error` problem and discard any accumulated rows or counts.
- `POST /api/admin/updates/push` accepts one UTF-8 JSON object up to 16 MiB.
  Require a nonempty `device_ids` array of positive signed 64-bit integers.
  Optional `version` and `message` strings default to empty when omitted.
  Reject nulls, embedded NUL, unknown or repeated keys, and trailing values
  with 400 before enqueueing. Field names are case-sensitive.
  One atomic worker statement enqueues a durable `updates.push_notify` job
  via `work_enqueue` and emits `pg_notify('update_available', <count>)`.
  The response is 204 on commit, 500 on rollback and 503 on unknown outcome.
- `upgrades`: every route calls one `upgrade_*` reducer with the verified actor (never a
  request field) and writes its JSONB verbatim, no trailing newline; SQL NULL is an empty 200
  body. Writes are one receipted statement. Updater codes BZ242-BZ251 classify like
  `reducererr.WriteClassified`; any other fault is the fixed 500. `requireReason` reads
  `audit_policy.reason_required_areas` for `system` and writes the durable
  `sensitive_action.reason_missing` row before its 400. The body decoder mirrors
  one object up to 64 KiB with exact fields, RFC 3339 times and strict UUIDs. `preview` success is recorded with a seeded release; challenge and
  intent success need the preview digest of a live run and are recorded only as the reducer's
  refusals (no signed catalog is seeded). `challenges/complete` ports Go's
  `VerifyFreshAAL2` over the verified token (`acr` aal2, `jti`, `iat` within 5 min, `mfa`
  marker, two known factors, at most 16 distinct `amr`) and the SHA-256 session and factor
  bindings, so it needs no new token plumbing.

## Slice `jobs-storage` (#301)

`src/http/jobs.rs` owns the handlers. `src/jobs.rs` and `src/storage.rs`
supply the database operations. `src/storage_runtime.rs` drives on-demand
work through the gateway's storage and worker adapters. Gates mirror Go: `requireMailPerm` (`MAIL_CONSOLE`, any of five) for the
queue reads and the storage reads, `requireQueueWrite` for the journal retry,
`requireRolesManage` for bulk-role detail and retry. A refusal writes Go's
`console.denied` row and answers the bare 403; handler errors are Go's `WriteProblem`
(instance is the stripped path, `Content-Language` from the request).

- `jobs`: summary and list call the F3 reducers (`get_queue_summary`, `list_queue`) on the
  worker executor (cross-tenant by design). List items are the reducer's jsonb text,
  compacted without rewriting strings. `limit` and
  `offset` follow `ParseLimitOffset(50, 200)`. Journal retry is one receipted
  `repend_dead_journal_row` call (0 rows is 404). Bulk-role detail writes `row_to_json`
  bytes verbatim. Bulk-role retry is Go's `UPDATE .. WHERE id AND status='error'` plus the
  `bulk_role_job_retry` audit row; Go commits them separately and ignores an audit failure,
  here both are one statement (one transaction).
- `storage` reads render `map[string]any` (sorted keys, int64 counts); scan `details` is
  decoded and re-marshalled (float64 numbers, non-object element `null`, anything but an
  array `null`); a NULL `started_at` makes migration status 404 (Go cannot scan it).
- Storage status, DR start/reconcile and migration start/cancel are owned by the process
  runtime (#459); lifecycle, transports and oracles: [storage.DOX.md](storage.DOX.md).

## Slice `acme-control` (#305)

`RUST_WORKERS_ON=setup-control` enables the local Unix socket. The gateway
never mounts these handlers publicly. The listener in
`crates/http-adapters/src/setup_control.rs` uses a 0600 socket, tightens a
loose directory to 0750 and refuses relative paths, non-socket files and
active sockets. An unset setup token returns 503. The handler checks
`X-Setup-Token` before reading the body. Both operations refuse a populated
system and require primary storage.

`src/setup_control.rs` accepts one JSON object up to 1 MiB. Keys are exact
and case-sensitive. Malformed input, duplicate or unknown fields, positional
arrays, nulls and incorrect types return 400 before any restore job. The
`bucket`, `access_key` and `secret_key` strings are required, and `type` is
`full`, `config` or `blobs`. The storage driver validates `provider`,
`endpoint` and `region`. Omitted `hashes` selects the manifest inventory.

Preflight reads the backup manifest without claiming a job. Restore uses
`setjoin-backup::restore` to claim one job, apply eligible settings through
`restore_config_apply` and copy verified objects. A configuration or
manifest failure returns 500. Individual blob errors are reported in
the 200 response and mark the job failed. See
[the Unix socket tests](../../../bins/setjoind/tests/setup_control_recorded.rs)
for response, job, quarantine, notification and object checks against
disposable PostgreSQL and local storage.

The built-in ACME listener, `setjoin-acme.socket`, `crates/acme` and the
`acme-renewal` worker were retired in Release N+1 (#560). `src/acme.rs`
directs operators to `docs/guides/EDGE_TLS_ACME_MIGRATION.md`.

## Terms-remaining groups (#303)

Each handler resolves live permissions and runs its writes as receipted commands
for the verified actor. Domain scope applies in both the handler and the SQL
predicate. An organization-wide console denial records `console.denied`.

- Domain names use lowercase ASCII with validated labels, including the V325
  internationalized suffix form. Optional DNS columns may be null. Conflicting
  names and a second primary domain return 409. Missing deletes return 404.
- Alert reads require organization-wide `audit.read`. Missing details omit
  `lastError`. Read or decode failures return 500. Config uses literal `hc_`
  and `alert_` prefixes. One `jsonb_each` upsert preserves numeric precision.
  Acknowledgement and unsuppression accept up to 64 KiB. Config accepts 1 MiB.
- Monitor sections use exact comma-separated names. A missing or empty selector
  requests all sections. The report period defaults to seven days and accepts
  one integer from 1 through 90. Reject repeated or invalid selectors. Both
  endpoints fail the request on any query or decode failure. The dashboard
  timestamp is UTC. The published `goroutines` count measures live Tokio tasks.
  Authentication failures come from `auth_event_log`. RBL counts use
  `message_trace` and the messages' `RBL_*` headers.
- Curated app reads require `apps.view` or `apps.manage`. Writes require
  `apps.manage` and an audit reason under the apps policy. The 64 KiB request
  accepts one typed object and preserves the raw `request` member for the reducer.
- Federation requires `federation.manage`. A list requires a committed
  `federation_peers_list` audit. Peer writes use `federation_peer_set` and
  `federation_peer_delete`. The handler rejects the local domain and verifies
  that a supplied anchor is one complete PEM-encoded X.509 certificate.
- DNS reads require a single canonical domain. Verification uses the system
  resolver and reports public errors. The active signing key joins by domain ID.
  Test resolvers use assigned loopback UDP ports.
- Branding requires a bounded multipart form. Upload the logo to `branding/logo`.
  Save the name and URL as JSON strings. Propagate read, write and uncertain
  commit results.

The native platform tests use actual HTTP replies and PostgreSQL rows. They
compare final state, audit, receipts, notifications and object writes for each
request. Root and alias routes follow `scripts/api-pinned-prefixes.txt`.
The local S3 fixture records the bytes sent by the branding handler.

## Security fix (#456, owner-approved 2026-11-05)
`updates::summary` and `updates::devices` take `reach` (the caller's user id when it is domain scoped, else 0) and count only devices of users it reaches (`admin_can_reach_perm` with `SYSTEM_CONSOLE`); Go listed every tenant's devices. Mutant `updates-devices-unscoped`; test `secfix6.rs::update_devices_are_confined_to_the_callers_reach`. Upgrade intents are system objects, not tenant data, and stay readable by any `system.upgrade` holder.

## Recovery administration (#455)

`src/http/recovery_admin.rs` extends the updates-deploy intercept.
`crates/admin-adapters/src/platform_recovery_admin.rs` provides the worker store
and local feature cache.
The worker credential executes the existing recovery reducers; the verified token supplies
its actor. Storage/continuity readiness comes from the same F16 startup configuration;
`feature.client_recovery_ingest` also gates the handler. Permission middleware runs first.
The incident list preserves Go's limit, cursor and status validation, raw JSONB bytes, and
BZ003's historic send-as problem detail. Its five HTTP oracle cases live in
`tests/platform_recovery_admin.rs` through the existing Platform harness (success, invalid
limit, scoped denial, populated filtering and status mutant). These adapters are native and qualified by the individually selectable
`platform_qualification` HTTP floors. All 35 updates-deploy registrations are ON.

The native read adapter also serves continuity signals and incident artifacts using their
worker-only reducers. Validate identifiers with `contracts::ids::parse_uuid` and
reject nil where required. Arbitrary wrapper bytes are invalid.
All updates-deploy requests use native Rust adapters.


Approval and closure are native writes through the same adapter. Go's reason-policy
middleware runs before readiness; the handler then decodes one strict 1 MiB JSON object,
validates the path/reason and calls one existing worker reducer through `upgrades::write`.
The actor comes only from verified auth; a commit with unknown outcome uses the shared
non-success response. Closure recordings include the active upload's abortion, the
incident row, core audit and `mail_recovery_incident_changed`; repeated calls preserve
Go's replay result and unchanged effects. The harness observes extra tables separately
and normalizes user and mailbox identities using distinct currencies. The HTTP oracle checks the committed rows, audit and notifications for each write.

Incident opening uses `mail_recovery_incident_open` with canonical mailbox
scope and evidence, bounded expiry and the existing fresh two-factor AAL2 check. SHA-256
binds the verified user, token id, issued time and canonical incident UUID using Go's
recovery protocol string. Fourteen immutable Go cases cover scope/evidence failures,
strong-auth refusal, approval, UUID canonicalization and replay. The harness verifies the
stored binding and exact expiry against the sent bearer/body before masking dynamic data.
Recovery HTTP cases also cover request and authority edge conditions.

Artifact acceptance uses `mail_recovery_artifact_ingest`: a strict resolution
and exact reason precede one receipted reducer call with the verified actor. Eleven Go
cases include cross-domain refusal, malware/approval eligibility, fork consent and replay.
Snapshots cover quarantine, ledger, messages, tags, tag membership, attachments, content
blobs, mailbox state and JMAP journal, plus audit and both notification channels. The
harness verifies newly generated message/audit references before normalizing them;
preexisting fixture identities derive from BEFORE rows, and tied membership rows sort
canonically. For each observed message before and after acceptance,
`reply_parent_id`, `reply_parent_received_at` and `submission_handed_off`
must be present and NULL. The harness checks them before comparing all
legacy fields with the immutable recordings. Quota baseline is the fixture's two
accounted ten-byte messages, matching Go's startup refresh.

Recovery readiness now includes a process-local feature snapshot. Startup subscribes on
`DB_DIRECT_DSN` before loading; each `config_changed` hint and reconnect reloads the
worker's authoritative row (notification payloads never supply values). A failed reload
closes admission; connection loss retains the last snapshot until reconciliation, as Go.
The listener stops on adapter shutdown or last-owner drop and runs alongside Go's local
cache until Go deletion. Recovery HTTP tests include disabled intake,
silent notification loss, invalid cursor/status and a 4 KiB chunked list response (the
shared JMAP response helper already owns Go's 2 KiB framing threshold).

## Airgap updates (#455)

`airgap::Store` owns the local `/var/lib/setjoin/updates` index. Startup reads the trimmed
`OFFLINE_UPDATE_TRUST_ROOTS` path (default `/etc/setjoin/offline-update-roots.json`), using
foundation `release-format` for purpose-separated Ed25519 verification. Missing roots
leave an empty readable store; malformed roots disable the store. Sidecars enter the
servable map only after signed metadata matches every persisted target field. Authenticated
expired sidecars still raise the per-slug rollback floor. Consumption checks expiry again.
The public appcast uses Go struct field order and HTML escaping; HEAD is Go's plain 405.
`tests/platform_airgap.rs` records/replays a real independent ring-signed sidecar and byte
fixture, scoped/public access and invalid method, plus a status mutant and unchanged disk
snapshots. All three airgap routes are ON after their recorded qualification passes.

The native public file adapter resolves only the currently admitted slug/filename and
rechecks signed expiry. It preserves Go's download headers, conditional requests and
single/multipart byte ranges, streaming at most 64 KiB per frame. Gateway transport
helpers supply the existing Go validator/date/range grammar; dropping the body closes
the file. The five-test airgap suite includes nine file recordings (public scoped access,
missing target, range/error, 304, HEAD, expired and tampered sidecars) and both status
mutants. A separate HEAD recording checks the original Content-Length=19; the older
invalid-method fixture retains its immutable normalized length.

The native upload adapter requires live `system.upgrade` (Go permits a scoped holder),
reads at most 100 MiB of multipart data through multer, and preserves query-value
precedence, first file/value selection and Go's validation order. The store stages a
0600 file, syncs it, proves size/hash and the offline signature, then holds its write lock
while checking the per-slug version floor, 20 GiB quota and 10% filesystem reserve
(safe rustix). Atomic rename publishes bytes and a synced 0640 sidecar; replaced filenames
are removed and the newest three targets per platform retained. The in-memory floor
survives pruning; restart rebuilds only from surviving sidecars, mirroring Go's known
persistence defect. Sidecar-publication failure removes the new destination, matching Go.
Seven HTTP tests pass over all three airgap routes, including twelve upload recordings,
per-route status mutants, disk snapshots, signature/hash/rollback/refusal cases and a
fresh frozen-Go verification run. No archive extraction or database mutation is involved.

## Deploy wizard (#455)

`deploy::Wizard` restores `deployment_steps` through the worker credential at process
startup and owns a process-local status snapshot. `system.upgrade` gates the HTTP read;
Go permits scoped holders and ignores its query input. Restored running steps render as
failed; any nonempty persisted output/error is replaced with Go's withheld-detail note.
Restore does not mutate the stored rows or recover node credentials/start time. The
five frozen-Go status cases cover restoration, empty state, scope, ignored invalid query
and permission denial, plus the native status mutant.


The native start/cancel adapter owns an asynchronous run beyond the HTTP response.
Reset cancels and drains for ten seconds; unconfirmed remote termination fences future
runs for the lifetime of the process. Dropping/shutting down the adapter cancels its run.
The status projection never emits inline credentials. The existing one-statement worker
upsert carries the verified actor; Go's `ok` status violates the table CHECK and is
intentionally ignored, so successful progress remains process-local. No schema changes.

`deploy/ssh.rs` uses russh with an exact pinned OpenSSH public key or host certificate.
Certificate algorithms are offered before bare keys, and failover known_hosts carries the
same canonical configured pin. RSA private signing
uses OpenSSL; ssh-key's RSA feature supplies public decoding/verification only. Seven
stages use the frozen command strings and the three verbatim deployment assets in
`deploy/assets/`. The credentials callback re-reads the original operator configuration
layers for each SeaweedFS configuration step without publishing a config reload.
`tests/platform_oracle/deploy.rs` owns three SSH peers, checks the authenticated key,
records commands without executing them, and can hold a command for cancellation/fence
observations. Go recordings include full success, malformed key/nodes, scope and denial,
and cancel during an active command, idle cancel, ignored body and fenced restart.
All three deployment routes are ON. The 46-case `platform_qualification` target names
success, scoped/cross-tenant and invalid-input floors for all thirteen #455 routes, plus
repeated mutators. Replays check responses and native metrics.
Each route also has a changed-status mutant; recovery open/close/accept plant real
notification suppression and prove that the immutable effect oracle rejects it.

Deployment requests must be one UTF-8 object within 1 MiB, with exactly
three named node objects. Reject duplicate fields, positional arrays and
unknown properties before changing wizard state. Check verification output
as UTF-8. Redact diagnostics before projection. Withhold malformed text in
full and serialize status with ordinary JSON. Signed release bytes keep their
own format.
The RSA peer case authenticates only the public half of the checked-in 2048-bit
`tests/conformance/platform/ssh/client-rsa.pem` test key, generated with OpenSSL. It runs
all seven stages through Go and Rust; production RSA private operations stay in OpenSSL.
Recovery transaction faults use the real PostgreSQL wire: each of open, approve, close
and accept loses COMMIT before transmission and after PostgreSQL commits. HTTP remains
503 with the operation ID; a fresh receipt lookup resolves the outcome without replay.
Committed row/audit/notification effects match the Go success recording exactly; aborted
transactions retain the seed and publish no audit or notifications. Every proxy is joined
or aborted on cleanup.
Late statement failures are injected immediately before each reducer's final success
return, after its writes/audit/notify. All four routes must return500 and leave the seed,
audit, notification streams and durable receipts unchanged. The harness restores and
byte-checks the exact original function definition on cleanup; production SQL is unchanged.
Airgap fixtures accept `GOFREE_AIRGAP_FIXTURE_ROOT` as their temporary parent on shared
hosts. Both Go and Rust use the same real filesystem; every fixture has an owned nonce
path, resource-ledger entry and Drop cleanup. Product paths, quota/free-space checks and
immutable expectations remain the same.
The legacy recovery-set and restore-proof UUIDs are authored fixture inputs and stay
exact in effects, audit and notifications; the generated-UUID mask excludes only those
two fixed values. A changed relationship therefore still fails the recorded oracle.
Recovery-context replay validates the actual HTTP `schemaVersion` against the live
`schema_migrations` maximum before projecting that environment value in comparison views.
The projection applies symmetrically to immutable old recordings and Go verification;
request/recovery-set schema fields stay exact. A real HTTP response mutant changes the
version and must fail the independent DB binding before normalization.

Storage execution additions (#459): [storage contract](storage.DOX.md).
