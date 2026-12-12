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

## Slice mam (#311, default ON)

`src/mam.rs` extends the existing family adapter. Global and group policy map
writes call invoker-rights reducers for policy data. A separate
receipted notification transaction checks the post-commit outcome.
A notification failure reports 500 with policy data already committed. Each
phase has its own operation ID. An unknown commit never reports success.
Organization-wide policy configuration is gated by the live `mam.read`/`mam.write`
grants, including domain-scoped grants.
`rust_mam_global_policy_set` locks by `(hashtext('mam_global_policy'), hashtext(key))`
in key order and updates existing `device_id IS NULL` rows in place instead of
inserting duplicates (#217).

The MAM device list projects registry ids and joins MDM state by owner and
fingerprint. Per-device endpoints resolve those ids through the same owner to
`devices.id`; registry-only devices have empty event history and refuse writes.
Event reads/inserts and per-device policy UPSERTs carry domain reach in their own
statements. Lock/unlock commit one evidence INSERT, then notify. Per-device map
writes use `rust_mam_device_policy_set`, then a separately checked evidence INSERT,
then notify, preserving both committed-policy and committed-evidence failure paths.

MAM replacement maps must be present, non-null and correctly typed. Reject
invalid group identifiers with HTTP 400. Read event details as stored JSON,
preserving both 64-bit integers and high-precision decimal values.

## Slice offline (#312)

`src/offline.rs` and the gateway's `src/offline.rs` implement the offline console
and user HTTP contracts. All JSON paths mount under `/api`, including
`/api/offline/size-estimate` and `/api/offline/wipe-ack`. Policy routes require live `mail.offline_policy`; the
pending queue requires `mam.read`. Raw JSONB reads preserve PostgreSQL's bytes
without an Encoder newline. All 36 F07 routes now default ON after their complete corpora pass.
Recorder/replay lives in `tests/offline.rs` and `tests/offline_oracle/` in the gateway.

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

### MDM notify (#312)

The gateway starts its cancellable process-local MDM observer task (`mdm_notify::run_until`),
which subscribes to PostgreSQL `LISTEN device_policy` via the shared `ListenHub`
(or a dedicated `ListenHub` when `DB_DIRECT_DSN` is configured standalone) and logs
committed `device_policy` JSON changes and malformed payloads cleanly until shutdown (#222).
`RUST_WORKERS_ON=mdm-notify` remains an accepted worker name.

`tests/mdm_notify_recorded.rs` launches `setjoind` with `DB_DIRECT_DSN`, publishes
valid and malformed `device_policy` notifications, and verifies subscription activation,
per-event logs, unchanged rows/audit, zero outbound requests, and clean SIGTERM drain.

Offline qualification compares 144 immutable HTTP/effect observations, 15 route
status mutants, real audit/notify/owner/extra-state mutants and eight before/after
COMMIT cuts. The detailed branch map is
[`COVERAGE.md`](../../../tests/conformance/offline/COVERAGE.md). The gateway
uses the shared HTTP framing contract.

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
