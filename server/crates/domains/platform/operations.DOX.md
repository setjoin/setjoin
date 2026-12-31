# Platform updates, deployment, jobs and storage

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

## Security fix (#456, owner-approved 2026-11-05)
`updates::summary` and `updates::devices` take `reach` (caller user id
for a scoped grant, otherwise 0). Count only devices within reach through
`admin_can_reach_perm` and `SYSTEM_CONSOLE`. Use `suite_misc` group
`secfix6::update_devices_are_confined_to_the_callers_reach`.

## Jurisdiction pack manifests

[Manifest verification](src/jurisdiction_pack_manifest.rs) resolves a trusted
key for the requested jurisdiction independently of the payload. Untagged
Ed25519 keeps the `setjoin.jurisdiction-pack.v1` header. A tagged manifest
uses `setjoin.jurisdiction-pack.v2`, then `signing_algorithm=ed25519` or
`signing_algorithm=ml-dsa-65` on the next line. Preserve the existing field
order and the final LF. The verifier checks the manifest, trusted algorithm,
bundle digest, time bounds and version before installation. Run the
`jurisdiction_pack_sidecar_e2e` and `sidecar_jurisdiction_e2e` tests.

## Airgap updates (#455)

`airgap::Store` owns the local `/var/lib/setjoin/updates` index. Startup reads the trimmed
`OFFLINE_UPDATE_TRUST_ROOTS` path (default `/etc/setjoin/offline-update-roots.json`), using
`src/airgap/offline.rs` for detached verification of Go-compatible canonical
target bytes. Only production `offline-update` roots are accepted. A schema 1
root document binds each ID to an algorithm and an independent public key.
Untagged target schema 1 uses Ed25519. Its signatures and existing Ed25519
roots retain Go RawStdEncoding handling of CR/LF and unused bits. Schema 2
targets sign `signing_algorithm` immediately before the empty signature
slot. Use `ed25519` or `ml-dsa-65`, matching the root. Tagged signatures and
ML-DSA-65 roots require canonical unpadded standard base64. Install readers
and matching roots before publishing schema 2. Keep old IDs during rotation.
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
