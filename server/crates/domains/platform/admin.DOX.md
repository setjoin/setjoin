# Platform configuration and administration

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
