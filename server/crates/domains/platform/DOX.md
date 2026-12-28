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

## Feature flags and external integrations

[`setjoin_platform::feature_flags`](../mail/src/feature_flags/mod.rs) (#913, W23 Stage A)
checks bounded, decoded snapshots in memory. Supply trusted tenant, actor,
session generation and current permissions. Dropping a review cancels it.

- [Switches](../mail/src/feature_flags/switches.rs) require a complete registry, separate
  stored and gateway values, and verify confirmed changes against readback.
- [Office](../mail/src/feature_flags/office.rs) keeps drafts editable, checks the saved
  revision and unexpired qualification, then verifies activation and routing.
- [Webhooks](../mail/src/feature_flags/webhooks.rs) bind requests to one console, guard
  creator-only changes and release successful secrets once. Reload after create
  to confirm status. Use synthetic data in the [unit tests](../mail/src/feature_flags/tests.rs).

This module adds no route, persistence, UI change or rollout.

## Workload switches

[Stage B](src/workload_switches.rs) starts every registered workload OFF
in memory. Supply fresh global `system.config` authority, the same tenant,
owner and generations, and the current positive revision. Changes require
all hard dependencies. Emergency disable also cuts transitive dependents
in one revision. Live defaults and routes stay unchanged.

## Sidecar admission (#1536)

[License checks](src/sidecar_license_admission_gate.rs) default OFF and never launch engines.

## Slice map

| Slice | Routes | State |
| --- | --- | --- |
| `system-features` (#299, this crate) | 27: `/admin/system/{version,schema-version,status,health,backup*,config*,welcome-email*,jit-defaults}`, `/admin/health`, `/admin/features*`, `/admin/dengbao/sod-mode`, `/admin/auth/methods*` | [route groups](admin.DOX.md#slice-system-features-groups) |
| [`updates-deploy`](operations.DOX.md#slice-updates-deploy-300) (#300; security fixes: [updates-security.DOX.md](updates-security.DOX.md)) | 9 client update and deployment operations, 1 history read and 7 compatibility responses | 17 registrations |
| [`jobs-storage`](operations.DOX.md#slice-jobs-storage-301) (#301) | 14: `/admin/jobs/*`, `/admin/storage/*` | 14 active. Queue reads propagate failed rows. See the native checks and storage execution contract in [storage.DOX.md](storage.DOX.md) |
| `webhooks` (#302) | 6: `/admin/webhooks*` | ON (`src/webhooks.rs`, `webhook_secret.rs`) |
| [`terms-remaining`](admin.DOX.md#slice-terms-remaining-groups) (#303, `src/http/terms/mod.rs`) | 29: terms, domains, branding, federation peers, DNS, alerts, apps, monitor, reports, `/setup/status`, `/terms/*` | 29 ON (27 platform + 2 `rust-auth` #363) |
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

## Airgap updates (#455)

See [offline update verification and rollback](operations.DOX.md#airgap-updates-455).

## Deploy wizard (#455)

See the [deployment lifecycle and tests](operations.DOX.md#deploy-wizard-455).
