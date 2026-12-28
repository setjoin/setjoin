# Device management (F07)

The [administration adapter](../../admin-adapters/DOX.md) authenticates the
actor and resolves the active grant. Paths select resources. Read ownership
and permissions from the database, including for writes from the worker pool.
PL/pgSQL reducers own multi-statement state changes. The shared authorization
gates for trusted devices, revocation and lockdown live in `setjoin-authz`.

## Slice mdm (#310)

- Device state, enrollment and policy reads require `mam.read`. Changes
  require `mam.write`. All four policy writes require organization-wide
  authority. A denial records `console.denied` and returns HTTP 403.
- Apply domain scope inside each list, lookup and wipe statement. Read
  transactions carry the actor. For lookups, absence and out-of-scope rows
  yield 404. Database or decoding failures yield 500.
- `mdm_device_wipe_arm` records state, audit, a device event and a
  `device_policy` notification. Repeating the same pending request is
  idempotent. `rust_device_enroll_transition` invokes
  `device_enroll_transition` with reach checked in the same statement.
  Verify enrollment state, history, audit and the `conditional_access`
  notification on revocation.
- `src/input.rs` accepts one bounded JSON object with exact field names.
  Reject invalid UTF-8, duplicate or unknown fields, trailing input and
  incorrect types before executing the command. The transition reason may be
  omitted. If supplied, it must be a string. Policy updates preserve omitted
  fields, including `scope_id`. The queue defaults to 100 and caps at 500.
- Use the shared RFC 9457 response. Project validation and wipe conflicts in
  `invalid-params`. Keep raw database diagnostics out of HTTP responses.
- The device list applies status, platform and user filters. An invalid or
  non-positive user ID returns 400. `rust_mdm_policy_delete` permits deletion
  of disabled global policies and rejects deleting the last enabled global
  policy with 409. `rust_mdm_policy_reorder` updates priorities atomically.
- For row security, `rust_device_enroll_transition` preserves the caller's authenticated
  `app.current_user_id` GUC under `setjoin_app` FORCE RLS (`transition_rls_own` succeeds, #217).
  Admin lockdown transitions (`lockdown::transition_admin`) run on `AdminWriteTx` (`worker` pool)
  after `admin_can_reach_perm` reach validation so admin transitions on other users' devices work
  under Release N+1 FORCE RLS.

The lockdown queue, user list and transition apply `admin_can_reach_perm`
to the stored device owner, including OU and scope-set narrowing (#435).
Out-of-scope and missing transition targets return the same 409.

Run `suite_admin` with the `devices::` and `mam::` groups against PostgreSQL.
These tests check both steps of retries, scoped access, HEAD framing,
side effects and the outcome of lost commit acknowledgements.

### ActiveSync attachment admission (#1562)

Both attachment capability guards map [wire](../../http-wire/DOX.md#activesync-secondary-commands-1562)
`TransferTooLarge` to `Denial::TooLarge` during parsing and transfer planning.
Malformed ranges and ranges outside the object return `Denial::InvalidRange`.
Reject spans above the wire transfer limit before invoking the attachment resolver.

### ActiveSync partnership checkpoints (#1559)

The [partnership engine](src/eas_partnership_wipe_engine.rs) plans one transition
from a committed checkpoint and a fresh, scoped grant. Policy replacement
preserves the issuance floor and prior activation. A wipe blocks data access
through delivery, acknowledgement and independent confirmation. The host must
recheck authority and atomically compare the full previous row before publishing
any result, including denials. The engine performs no I/O.

### EAS and MDM client versions

[ClientVersionPolicy](src/client_version_policy.rs) evaluates an effective
policy in memory. It has no route, storage or authorization side effects.
Callers supply Unix seconds and platform app floors separately from OS
requirements. Invalid versions block before overrides. Family and platform
names ignore ASCII case and surrounding spaces. User-Agent prefixes are
literal and case-sensitive. Leading or trailing ASCII spaces in a prefix
cause the policy to block with `invalid_policy` when the rule is evaluated.
At expiry a rule stops matching. Block outranks
quarantine, then allow, with the first rule winning ties. Without a match,
the client must meet a single valid platform floor. Decision JSON contains
only the action, reason code and optional numeric rule ID.

Run `cargo test --locked -p setjoin-devices --lib client_version_policy`
from `server/`.

## Directory presence (G22 Stage A, #1183)

[DirectoryEntry::presence](src/device_presence_link.rs) runs in memory without
a route or storage. Supply the authenticated viewer tenant, effective visibility,
current enrollment and wipe state, and the owner's blocking calendar slot in
UTC Unix seconds. Hidden entries, foreign tenants and mismatched owners are
denied before reporting any status.

Only an allowed, online, managed and unlocked device with no wipe publishes
availability. All other states return offline immediately. A slot is busy from
its start up to but excluding its end. Busy/free access and private slots omit
both title and location. Device identifiers never leave the projection.

## Slice mam (#311, default ON)

Each [MAM write](src/mam.rs) calls one [invoker-rights reducer](../../../../sql/DOX.md#rust-mam-data-transactions-311)
with the verified actor GUC. Global and group policies accept live MAM
grants including domain grants. Global writes serialize by key and update
existing NULL-device rows in place. The global row count is the notification
version. All other writes use version zero.

Resolve registry ids through the stored owner and fingerprint. Registry-only
devices have empty history and refuse writes. Repeat domain reach in each
device mutation and evidence insert. Device set records one `policy_applied`
event with the whole map, including an empty map. Lock and unlock record
one event each. Missing deletes emit nothing. A failed reach check at
evidence rolls back all keys with BZ081. Event or notification errors also
abort the command. PostgreSQL delivers `device_policy` only on commit.

Run [suite_admin MAM cases](../../../bins/setjoind/tests/mam.rs) with the
[six-call JMAP test](../../../bins/setjoind/tests/jmap_batch_delegate.rs).
Check unchanged receipts, exact notifications, evidence and denial audits.
Both COMMIT cuts return 503 without an operation ID. Only the cut after
COMMIT leaves a complete change.

MAM replacement maps must be present, non-null and correctly typed. Reject
invalid group identifiers with HTTP 400. Read event details as stored JSON,
preserving both 64-bit integers and high-precision decimal values.

## Slice offline (#312)

`src/offline.rs` and the gateway's `src/offline.rs` implement the offline console
and user HTTP contracts. All JSON paths mount under `/api`, including
`/api/offline/size-estimate` and `/api/offline/wipe-ack`. Policy routes require live `mail.offline_policy`; the
pending queue requires `mam.read`. Raw JSONB reads preserve PostgreSQL's bytes
without an encoder newline. The gateway serves the device routes directly.

Writes call `rust_offline_command` to invoke the canonical offline reducers: user
`/api/offline/wipe-ack` preserves the caller's `app.current_user_id` GUC under
`setjoin_app` FORCE RLS, and admin `approve`/`deny`/`revoke`/`wipe` run through
`offline::admin_command` (`AdminWriteTx`, `worker` pool) after `admin_can_reach_perm`
validation (#222). Policy `BZ099` validation errors (`bad_scope`, `bad_policy_value`)
map to 400 Bad Request, `not_found` to 404, and `last_global` to 409 (#222). Receipts preserve unknown COMMIT outcomes. Ack
takes the canonical `devices.id`; administrative transitions take `user_devices.id`.
Ack's existing reducer repeats ownership in its UPDATE. Size reads use the worker
credential with the verified user predicate across all that user's mailboxes;
attachment size and other users' messages are excluded.

### Device sync recovery (Stage B, F02 #1039, F04 #1040, F05 #1041)

[SyncGuard](src/device_sync_guard.rs) tracks one in-memory queue of up to
128 deltas, including the outstanding send. Start from a trusted snapshot
in a fresh server epoch. Rotate the epoch on reset and every account switch,
including a switch back. Resolve the live user, owned mailbox, enrollment,
effective offline access and wipe state before each transition. Pass missing
authority as `None`. Call `stop` on revocation or refresh the checkpoint on
account changes immediately, even while offline. A changed tenant, owner,
mailbox, device, generation or epoch permanently clears that guard.

Queue contiguous deltas with increasing positive operation IDs and a digest
of the canonical change. A pending cursor chains further work. Only a verified
commit advances the checkpoint. After a lost reply, look up the exact operation
before resending. Use `retry_after` only for confirmed non-commit and respect
the monotonic deadline. The latest exact receipt replays without advancing.
Older operations and conflicting retries fail closed.

The host must serialize dispatch with invalidation, discard external payloads
on stop and recheck live authority and idempotency in the committing reducer.
This guard installs no routes or storage. Verify with the
[device sync unit tests](src/device_sync_guard/tests.rs).

### MDM notify (#312)

The gateway starts its cancellable process-local MDM observer task (`mdm_notify::run_until`),
which subscribes to PostgreSQL `LISTEN device_policy` via the shared `ListenHub`
(or a dedicated `ListenHub` when `DB_DIRECT_DSN` is configured standalone) and logs
committed `device_policy` JSON changes and malformed payloads cleanly until shutdown (#222).
`RUST_WORKERS_ON=mdm-notify` remains an accepted worker name.

In `setjoind` target `suite_misc`, [mdm_notify_recorded](../../../bins/setjoind/tests/mdm_notify_recorded.rs)
launches the host with `DB_DIRECT_DSN`, publishes valid and malformed
`device_policy` notifications and checks subscription activation, event logs,
unchanged rows and audit, zero outbound requests and clean SIGTERM drain.

In `suite_calendar_mail`, [offline](../../../bins/setjoind/tests/offline.rs)
checks policy reads and writes, previews, device administration, size
estimates and wipe acknowledgments. Compare complete responses, owned and
unrelated rows, audit and notifications after each call. Check both sides
of COMMIT for create, wipe and acknowledgment.

Offline mail is installed. The retired admin enable endpoint returns 410 on writes.
Policy writes and previews use the same MDM ceilings and device preferences.
Automatic native attachment transfer checks the effective background, network and
prefetch settings when issuing the bearer and again on each continuation.

## Security fixes (#511)

Run gateway `secfix5` checks for missing, foreign and reachable devices.

- #435 lockdown: see the mdm slice above.
- #440 offline: `rust_offline_command(.., p_reach)` refuses approve/deny/revoke/wipe of a device
  outside the caller's `mam.write` reach (BZ100 `not_found`, like a missing device); the reach is
  computed in the mutating statement from the owner stored on the `user_devices` row. The pending
  queue calls `rust_offline_devices_pending(actor)` (reach over `mam.read`). Ack is unchanged
  (own device only, by mailbox).
- `#513` item 1 (`#758` update): `setjoin-authz` (`device.rs`) requires sealed `hmac_secret_enc`
  (`hmac_secret_key_id = "v1"`); lazy plaintext re-seal (`rust_device_secret_reseal`) was
  retired in `#758` so unsealed plaintext device rows fail closed read-only.
