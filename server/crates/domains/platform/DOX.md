# Platform (F08, #299)

`setjoin-platform` depends on foundation crates. `src/http` owns method
and path matching, permission tables, typed input and responses. The
gateway authenticates the caller and supplies `TxFactory`, the verified
principal, startup settings and narrow stores. Path IDs and bodies name
targets and never grant authority. Business authority stays in reducers.
Each configuration key keeps its own receipted transaction. An unknown
commit returns the operation ID for lookup. Reads redact stored secrets.
[HTTP wire](../../http-wire/DOX.md) handles JSON string quoting for replies
and branding values, the final response newline and whitespace removal from
stored JSON. Configuration reads keep the original numeric spelling.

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
`setjoind` check live HTTP and worker effects.

## Migration project authorization

[`MigrationProject`](src/migration_project.rs) (H01 Stage A, #1006) verifies
read-only inventory in memory. Supply the authenticated tenant, owner and
project ID separately from the selected source and live grant. All IDs are
positive. Each grant names one source, source organization and either a
Files root or a Teams team. Mailbox access and desktop sign-in confer no
inventory rights. The host supplies the trusted clock and fresh authorization
at dispatch and completion. Both expiry times are exclusive.

Keep one project per key and carry the original run handle with the worker
result. Owner cancellation or a source switch retires the handle, even if
the replacement fails. A stale result cannot consume the new run. The first
current report consumes its run. Check the actual binding and compare the
observed count with an independent source total. Missing totals, mismatches
and partial reads yield `IncompleteInventory`. Only a complete zero count
yields `EmptyCollection`. Both remain separate from `Unauthorized` and
`ExpiredAuthorization`. Only a positive verified count succeeds.

[Unit tests](src/migration_project/tests.rs) exercise binding, expiry,
completeness and replay. Stage A adds no routes, persistence or target writes.
## Teams preflight

[`teams_preflight::verify`](src/teams_preflight.rs) (H03 Stage A, #1046)
checks one decoded snapshot in memory. Supply the authorized tenant, source
coverage and effective file reader lists independently of the client view.
IDs are 1–256 bytes without surrounding whitespace or control characters.
Team, channel and file IDs are unique within the tenant for each kind.
Message IDs are unique within a team. The 65,536-row budget includes nested
rows and each file's readers at every reference. Invalid IDs, tenant mismatches,
duplicates, contradictory evidence and excess rows reject the whole snapshot.

Each team lists standard and private channels separately. Standard channels
inherit team periods. Private periods must fit within known complete team
membership. Joins are inclusive and leaves exclusive in Unix milliseconds.
Periods may touch but cannot overlap. Check authors against the effective
roster at send time. Historical attribution grants no sending authority.
Each file reference keeps the original reader list and intersects it with
that channel's roster at send time. Never union readers across references.

Only an authoritative source count of zero proves `VerifiedEmpty`.
`Unreadable`, `NotCollected` and partial histories remain distinct and
return no `verified_message_count`, even when some references are visible.
Incomplete objects and their parents receive `RetainAtSource`. Missing
files or unknown reader lists yield no eligible readers. An explicitly empty
reader list is a verified restriction. [Unit tests](src/teams_preflight/tests.rs)
cover these rules and the aggregate limit. Stage A performs no live reads,
writes, delivery or access grants.

## Channel history import

[`ChannelImportGate`](src/channel_import_silence.rs) (#1184, H06 Stage A)
keeps one in-memory sequence and set of source message IDs per authorized
tenant and channel. Reuse the gate across batches and retries. Source IDs
must be 1–256 bytes with no surrounding whitespace or control characters.
All sequences must be positive, including retries. Valid duplicates return
no message. New IDs must advance the sequence. Imports reject timestamps
later than acceptance. Accepted imports preserve the source timestamp
and suppress mentions, push, email, webhooks and badge
increments. Live sends must match the original server acceptance timestamp
and retain only the requested effects. The module's unit tests cover these
decisions. Stage A adds no route, durable state or delivery worker.

## Slice map

| Slice | Routes | State |
| --- | --- | --- |
| `system-features` (#299, this crate) | 27: `/admin/system/{version,schema-version,status,health,backup*,config*,welcome-email*,jit-defaults}`, `/admin/health`, `/admin/features*`, `/admin/dengbao/sod-mode`, `/admin/auth/methods*` | groups below |
| `updates-deploy` (#300; security fixes: [updates-security.DOX.md](updates-security.DOX.md)) | 9 client update and deployment operations, 1 history read and 7 compatibility responses | 17 registrations |
| `jobs-storage` (#301) | 14: `/admin/jobs/*`, `/admin/storage/*` | 14 active. Queue reads propagate failed rows. See the native checks and storage execution contract in [storage.DOX.md](storage.DOX.md) |
| `webhooks` (#302) | 6: `/admin/webhooks*` | ON (`src/webhooks.rs`, `webhook_secret.rs`) |
| `terms-remaining` (#303, `src/http/terms/mod.rs`) | 29: terms, domains, branding, federation peers, DNS, alerts, apps, monitor, reports, `/setup/status`, `/terms/*` | 29 ON (27 platform + 2 `rust-auth` #363) |
| `configuration` (#414, `src/http/mod.rs`) | 1: `POST /admin/reload` | ON; [gateway configuration contract](../../../bins/setjoind/DOX.md#gateway-configuration-414) |
| `secevents` (#304) | none: worker-only slice | n/a |
| `acme-control` (#305) | Local Unix socket for setup, restore and operator backup evidence. ACME retired in #560. | Six local routes |

Queue filters accept one status, one limit from 1 through 200 and one
offset from 0 through 1,000,000. Ambiguous filters return 400. A failed
read or retry transaction returns a database error. A no-op retry rolls
back with no new receipt. See [storage execution](storage.DOX.md) for
inventory, migration and recovery evidence.

The platform admin intercepts mount at `/api/admin/`. The client feed and
file intercepts use `/api/updates/`. Keep pinned compatibility paths in
sync with `scripts/api-pinned-prefixes.txt`.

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
  applied and compiled migrations and surfaces database errors. Only an
  exact ordered ledger matching the compiled head is up to date. A nonempty
  ledger requires the current owner-stamped schema generation.
- GET and HEAD `/api/admin/system/version` require `SYSTEM_CONSOLE`.
  `version` always comes from `setjoin_schema::BUILD_VERSION`. Each request
  reads the host-published `/var/lib/setjoin/release-status.json` (16 KiB
  limit, override `SETJOIN_RELEASE_STATUS_FILE`). The service only reads
  the projection. It never activates a package or fetches a feed.
  Show `stagedVersion` only for a matching running build with a newer
  version, lowercase SHA-256 and unexpired staging metadata. Compare the
  advisory channel to `/etc/setjoin/update-channel` (override
  `SETJOIN_UPDATE_CHANNEL_FILE`, default `community` when absent).
  A fresh match is `current` and a newer version is `update_available`.
  Expired advisory metadata remains visible as `stale`. Missing, malformed,
  mismatched, older or future metadata gives `unknown` with null fields.
  The unpublished `0.0.0` build cannot be current.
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
| `apps` (`src/apps.rs`) | `GET /admin/apps` (read-only); `operations`, `recover` (410 Gone retired) | ON |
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
  secret lookup or delivery. Validate every ID, attempt, operation UUID and
  request body before commit. Require nonblank URL and event identity, and
  an object whose optional `id` and `type` match the claim. A malformed late
  claim rolls back the batch.
  If confirmation fails, a committed lease follows normal retry and expiry rules. The
  gateway supplies SQL, sealed-secret decoding and the outbound HTTP client.
- Legacy and durable delivery perform HTTP outside database locks. Under a
  live lease, `webhook_delivery_settle` records a `webhook/dispatch` receipt
  with its opaque digest in one row on a 2xx success. An unfollowed 302 ends delivery successfully
  without a receipt. Refusals and failures never prove acceptance. The
  [worker tests](../../../bins/setjoind/tests/webhook_workers_recorded.rs)
  check each response and the total number of receipts per tick.
- Webhook payloads keep JSON numbers and string content intact. Delivery
  previews store up to 1024 bytes of UTF-8. They drop a partial character
  at the byte limit and use `[non-text response]` for malformed or NUL data.
- Native `platform_webhooks` cases check responses, persistence, receipts and
  audit at each attempt. In isolated tests, rotation must preserve the exact
  previous value, including on a second call. Never log returned values.

## Verification

The [gateway fixture](../../../bins/setjoind/tests/platform_oracle/mod.rs)
seeds governed role groups and disposable accounts. Use
[suite_serial_platform](../../../bins/setjoind/tests/suite_serial_platform.rs)
for live requests through the mounted routes. Compare the complete reply,
both accounts' rows, operation receipts, audit and notifications with the
seed and the requested change. Check generated identifiers against their
source records and verify refusal and recovery on the same listener.
The [security checks](updates-security.DOX.md) cover deployment and airgap
scope, input handling, remote command fencing and rollback floors.

## Slice `updates-deploy` (#300)

`src/http/updates.rs` handles a separate intercept with disjoint actions
from `system-features`. The public transactional upgrade console was
removed in #778. Host packages and `setjoinctl upgrade` own activation.
The deploy wizard has no package activation privileges.
The `setjoind` target `suite_serial_platform` uses the live gateway and PostgreSQL
fixtures in `tests/platform_oracle/updates.rs`. Check the `platform_updates`
cases for admin responses, database state, receipts, audit, notifications
and successful reads on the same gateway after a failed request.
History, summary and device reads require a System console permission.
Auto-update and maintenance-window writes require `system.config`.
Client push and retired check/apply/rollback calls require `system.upgrade`. Deploy and airgap
upload also require organization-wide reach under [the route gates](updates-security.DOX.md).
The separate [storage operations](storage.DOX.md) require an organization-wide
`system.config` grant for scan, reconcile, migrate and cancel (#539).

| Group | Routes | State |
| --- | --- | --- |
| `retired` (`platform_retired`) | auto-update and maintenance-window GET/PUT, upgrade check/apply/rollback: Go's typed 410 (7) | ON |
| `updates` (`src/updates.rs`, `platform_updates`) | upgrade history, `/admin/updates/{summary,devices,push}` (4) | ON |
| deploy wizard (3), appcast, airgap upload, `/updates/{slug}/{filename}` (#455) | 6 | ON |

- `retired`: the 410 problem carries Go's type, title, `instance` (the path without `/api`),
  host package instructions and `Content-Language` from `Accept-Language`.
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
active sockets. For the two setup operations an unset token returns 503. The handler checks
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

### Operator backup evidence (#778)

The same Unix listener exclusively serves `GET /operator/backup/context`,
`GET /operator/backup/recovery-sets/{id}`, `POST /operator/backup/recovery-sets`
and `POST /operator/backup/restore-proofs`. The setup token, empty-system
gate and primary store apply only to setup. The operator dispatcher requires
kernel peer UID 0 or the service effective UID and one verified admin bearer.
The HTTP host shares its verifier and transaction factory at startup. A
workers-only process needs `AUTHSERVER_JWKS_URL` and `DB_DSN` in addition to
the worker credential. Missing authentication configuration fails closed.

Require live, unconfined global `system.upgrade` authority. Each reducer
rechecks that authority. The authenticated principal binds the actor.
Return the compiled `sourceReleaseId` in context. A missing UUID returns
404. Accept canonical nonzero UUIDs and one strict JSON object up to 64 KiB
per write. Require the exact same 8 to 1024 safe characters in `reason` and
`X-Audit-Reason`. PostgreSQL owns freshness, exact replay, audit and
notification. Verify the committed tuple through a separate read. The
operator CLI owns full backup verification. A recovery point alone cannot
attest to an isolated restore.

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
`updates::summary` and `updates::devices` take `reach` (caller user id
for a scoped grant, otherwise 0). Count only devices within reach through
`admin_can_reach_perm` and `SYSTEM_CONSOLE`. Use `suite_misc` group
`secfix6::update_devices_are_confined_to_the_callers_reach`.

## Airgap updates (#455)

`airgap::Store` owns the local `/var/lib/setjoin/updates` index. Startup reads the trimmed
`OFFLINE_UPDATE_TRUST_ROOTS` path (default `/etc/setjoin/offline-update-roots.json`), using
`src/airgap/offline.rs` for detached Ed25519 verification of Go-compatible
canonical target bytes. Only production `offline-update` roots are accepted.
Server package roots have no role here. Missing roots
leave an empty readable store; malformed roots disable the store. Sidecars enter the
servable map only after signed metadata matches every persisted target field. Authenticated
expired sidecars still raise the per-slug rollback floor. Consumption checks expiry again.
The public appcast rejects HEAD with 405. The file adapter resolves only
the admitted slug and filename, rechecks expiry and supports conditional
requests and single and multipart ranges. HEAD returns 405. Stream at most 64 KiB per
frame. Dropping the body closes the file.

Upload requires an organization-wide `system.upgrade` grant. Read at most
100 MiB of multipart data. Query values take precedence. The store stages a
0600 file, syncs it, proves size/hash and the offline signature, then holds its write lock
while checking the per-slug version floor, 20 GiB quota and 10% filesystem reserve
(safe rustix). Atomic rename publishes bytes and a synced 0640 sidecar; replaced filenames
are removed and the newest three targets per platform retained. Persist
the [rollback floor](updates-security.DOX.md) before exposing the upload.
Restore the prior bundle if sidecar publication fails. `platform_airgap`
checks an independently signed sidecar, response headers, file bytes,
ranges, invalid inputs, scoped refusal, signatures, hashes and filesystem
effects. Upload involves no archive extraction or database mutation.

## Deploy wizard (#455)

`deploy::Wizard` restores `deployment_steps` through the worker credential at process
startup and owns a process-local status snapshot. Require organization-wide
`system.upgrade` for status, start and cancel. Restored running steps render
as failed. Suppress persisted output and error detail. Restore leaves stored
rows unchanged and cannot recover node credentials or the start time.
`platform_deploy` covers restored and empty status, invalid requests and
permission checks.

The native start/cancel adapter owns an asynchronous run beyond the HTTP response.
Start checks and installs the run under one process-local lock. A competing
start returns 409 without cancelling the current run. Only explicit
cancel calls reset, which waits up to ten seconds for the run to drain.
Unconfirmed remote termination fences future runs across restarts through
`deploy_remote_fence`. Shutdown cancels the
active run. Status omits inline credentials. Worker writes carry the
verified actor and persist successful steps as `done`.

`deploy/ssh.rs` uses russh with an exact pinned OpenSSH public key or host certificate.
Certificate algorithms are offered before bare keys, and failover known_hosts carries the
same canonical configured pin. RSA private signing
uses OpenSSL; ssh-key's RSA feature supplies public decoding/verification only. Seven
stages use the reviewed command strings and three deployment assets in
`deploy/assets/`. The credentials callback re-reads the original operator configuration
layers for each SeaweedFS configuration step without publishing a config reload.
`tests/platform_oracle/deploy.rs` owns three SSH peers, checks the authenticated key,
records commands without executing them, and can hold a command for cancellation/fence
observations. Check success, malformed nodes or keys, denied access,
active and idle cancellation and fenced restart. Filter
`suite_serial_platform` by `platform_qualification::` for individual
success, cross-tenant, invalid-input and repeated mutation checks.

Deployment requests must be one UTF-8 object within 1 MiB, with exactly
three named node objects. Reject duplicate fields, positional arrays and
unknown properties before changing wizard state. Check verification output
as UTF-8. Redact diagnostics before projection. Withhold malformed text in
full and serialize status with ordinary JSON. Signed release bytes keep their
own format.
The RSA peer case authenticates only the public half of the checked-in 2048-bit
`tests/conformance/platform/ssh/client-rsa.pem` test key, generated with OpenSSL. It runs
all seven stages through the test peers. Production RSA private operations
stay in OpenSSL.

The [client notification tests](../../../bins/setjoind/tests/platform_updates.rs)
cut the connection before COMMIT and after PostgreSQL commits. Both require
503 and an operation ID. A committed operation has exactly one matching
receipt, queue entry and work notification. Failed writes to the receipt
or outbox return 500 and roll back all effects. Read the durable state
through a new database connection and check devices through a fresh
gateway after each fault. Run `platform_updates::push_fault_` in
`suite_serial_platform` on isolated databases.

Airgap fixtures accept `GOFREE_AIRGAP_FIXTURE_ROOT` as the temporary
parent. Each case owns its directory and cleanup.
The [Unix socket tests](../../../bins/setjoind/tests/setup_control_recorded.rs)
exercise role changes, denied peers, replay, read-back, proof linkage and
the verified actor. The [retirement tests](../../../bins/setjoind/tests/platform_retired.rs)
check public rejection through the host.

Storage execution additions (#459): [storage contract](storage.DOX.md).
