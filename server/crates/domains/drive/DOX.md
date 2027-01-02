# Drive and sharing (F14, #273–#276)

The [HTTP adapters](../../http-adapters/DOX.md) serve Drive and sharing under
`/api`. The domain depends on foundation crates. [Typed SQL contracts](src/sql.rs)
bind each statement to a verified principal. The [Drive reducers](../../../../sql/reducers/README.md)
own capability checks and changes to business data, audit, state and notifications.

Use `TxFactory` with `UserPrincipal` or `AdminPermissionProof`. Derive the mailbox
separately from the user ID. The actor on a write must match the
verified actor. Part B reads bind the actor as `$1`, target as `$2` and payload
as `$3`. The audit action catalog checks the actor even when the target is zero.

## Sharing adapter authority and effects

The ten routes under `/me/sharing` and `/admin/sharing` use
[`DriveRoute`](../../http-adapters/src/drive.rs). Self-service derives ownership
from the active principal and live primary mailbox, including on a concurrent
mailbox change. The self-service delegate list covers only the primary mailbox,
matching grant and revoke. Admin oversight lists all owned mailboxes.
Request identity fields cannot change that scope. Admin actions
check current, unexpired permissions and the applicable domain scope. Sharing
audit reads require permission.

The six mutators call mailbox-delegate or sharing-default reducers via
`TxFactory`. Repeated delegate grants and revokes are idempotent. Clearing
a missing default returns `BZ114`. An unknown commit returns 503 without
an operation ID. Never replay to infer the outcome.

Read the [complete query result](../../pg/DOX.md#complete-query-results-760)
before responding. A missing or out-of-scope oversight target returns 404.
An error reading that target returns 500. A subsequent row, decode or COMMIT
failure discards previously returned rows.

## Command bodies

Use the [HTTP input helpers](../../http-wire/DOX.md#input) for UTF-8 JSON,
exact property names, duplicate keys and trailing bytes. A supplied command
must be an object. Lock, watch and restore accept an omitted or whitespace-only
body. A literal `null` is a supplied value. Validate the entire body, including
whitespace after a complete object, within the applicable limit.

| Command | Maximum |
| --- | --- |
| Admin sharing defaults, file version creation | 1 MiB |
| Export request | 1 KiB |
| Office sub-router commands | 32 KiB |
| Branch commands, restore, alarms, ACL, lock and watch | 16 KiB |

Reject unknown fields on closed commands. A branch patch selects exactly one
of `name` and `status`. Alarm patches preserve the validated JSON text for
the reducer. Lock requests accept `mode`, `branchId`, `versionId`, `deviceLabel`
and `ttlMinutes`. A watch request accepts `ops`. Use the shared
[UUID parser](../../contracts/DOX.md#uuid-identifiers-760) for launch IDs.

## Core transaction adapters (#274)

[`CoreRoute`](../../http-adapters/src/drive_core.rs) handles space, membership,
tree, chunk, preview and sync operations before the sharing adapter. All
nineteen core routes retain their `/api/drive` mount and F14 attribution.
[`src/core.rs`](src/core.rs) binds the verified user on each statement.
Listing spaces is a mutation. `drive_rust_list_spaces` provisions the personal
space and returns accessible spaces outside Chat and Meet in one transaction.
Admin listing checks live `drive.view` on the application pool before the
worker metadata read. A regular-only result needs no retention lookup.
Otherwise a failed or malformed count rejects the listing. Count each global
key once per referencing GXP space, even across repeated content ordinals.

The Webmail coordinator supplies `limit` (1–64) and `maxBytes` (1–2 MiB) to
changes and tree reads. The changes reducer limits the journal before ACL
filtering. Folder pages use stable folder-kind, name and ID order with a
journal head from the same statement. The gateway returns 413 if even the
next entry cannot fit. Unpaged replies retain their original shapes.

Node name attempts consume a separately committed rate slot. Combined rename
and move calls `drive_rust_node_patch`. Trash, restore and purge use their
canonical reducers. Delegated folder membership uses the `?folder=` target.

Chunk upload starts S3 multipart staging before consuming the bounded input.
Abort staging on a size violation or read failure. Authorization and the
advisory lock precede canonical copy. Register the chunk in the same
`run_user_effect_write` transaction. After an unknown commit, clean up only
temporary bytes. A registration failure leaves no committed chunk or claim.

Preview requests with state `none` call `drive_preview_request`. Opening
a ready preview calls `drive_rust_preview_audit` with a fifteen-minute
actor/version deduplication window. Only verified metadata admission can set
the internal admission flag. A subsequent membership revocation can empty
the fresh manifest read, while the admitted open remains auditable.
Unconfigured preview storage returns 503 before writing an audit event.

## Sub-router B (#275)

[`src/part_b.rs`](src/part_b.rs) runs projections and commands under
`app.current_user_id`. The [HTTP adapter](../../http-adapters/src/drive/b.rs)
handles versions, branches, history, Office, exports, search, audit, alarms,
activity and trash. The native-token route uses the identity signer.

Version listing uses `drive_file_versions_list` through the scoped read
pipeline. Authorized empty lists return HTTP 200. Missing or inaccessible
versions, history and original content return the Drive HTTP 404 problem
with code `BZ139`. The content reducer still returns SQL NULL for absent
metadata. The HTTP adapter projects that absence without a storage read.
Version authors may lack a display name. Save and restore keep HTTP 201
for both creation and replay. Use `headVersionId` for subsequent main saves
even if the receipt identifies an older version or a conflict branch.

`POST /api/drive/versions/{id}/delete-protection` accepts one boolean
`deleteProtected`. The scoped command binds the authenticated actor, version
and desired state. After commit the response reports the version ID, tag,
Legal Hold, WORM and effective protection. History adds the tag actor, UTC
time and `canSetDeleteProtection`. Only non-guest owners and active managers
of ordinary spaces can change the tag. File creation and `drive.manage` grant
no permission. The database rechecks authority on every write. The adapter
returns HTTP 403 for BZ140 and for Chat or Meet governance denials (BZ175).

V1 has no separate Drive Legal Hold table. Protection combines the tag,
unexpired gxp WORM and `chat_hold_active` for the bound channel and every
message channel referencing the file. A partial purge replaces a deleted head
with the newest protected version. Its manifest keeps shared chunks live
in Drive's separate storage plane. See [V023 and cleanup](../../../../sql/DOX.md#drive-version-checkouts).

[PG17 contention](tests/drive_delete_protected_concurrency.rs) runs real
worker transactions in a disposable database clone. Supply a privileged
`TEST_DB_DSN` and a loaded, idle `LANE_TEMPLATE_DB` or an idle test database
as the template. `REQUIRE_DB=1` makes a missing DSN fatal. The test checks
blocking, both hold acquisition orders, retained references and logical quota.
It also covers Chat attachment sends and renames during purge, ACL saves,
multi-group invalidation, checkout against keep-both, labels against tags
and firing alarms, preview replacement against destruction, and both orders
of tag acquisition and direct content unlink. It races unlink with pruning,
sweep with claim consumption and ACL revocation, bound uploads with grants,
Office opens with moves and revocations, lease consumption with revocation,
and cross-channel attachment purge with a rename of the bound channel.

[Version checkouts](../../../../sql/DOX.md#drive-version-checkouts) apply to
the exact file and ref. A null branch ID means main. A live hard checkout
held by a different editor returns HTTP 423, `BZ149`, the `locked` problem
type and the holder's `holderId`. The save leaves quota, upload claims,
heads, versions, audit and notifications untouched. A soft checkout preserves
the editor's work on an automatic branch. Restore runs in the bounded
user effect transaction. [Version transfer](src/part_b/version_transfer.rs)
checks the locked source and the current destination. Only the original
file with live `download` and `modify_content` can supply bytes. After a
scope upgrade, verify each 4 MiB chunk and the ordered file digest, use the
current ACL binding for registration and conditionally create any missing
object under the destination key. Check destination bytes and reread the
source and authority before commit. Never overwrite an existing object.
Failure rolls back claims, quota, untrash, save, audit and notifications.
The normal Drive orphan scan owns any unregistered bytes after interruption.
An explicit-base replay needs no copy. The source keeps its scope and history.

[Content reads](../../http-adapters/src/drive/content.rs) check capability
and the chat-history floor before streaming bounded chunks from S3.
`rust_drive_content_meta` uses separate statement snapshots for metadata
and manifest. If access is revoked between them the manifest is empty,
no storage read occurs and an admitted view can still be audited.
`drive_access_audit_view` deduplicates actor, space and version for 15 minutes.
HEAD performs the storage read without returning a body. Preserve committed
headers on a later stream failure.

Protected originals require a governed export grant. Export consumption
commits the one-use grant before streaming. Office launch and export values
use fresh randomness, and reducers receive only their hashes. GXP saves
apply S3 Object Lock after committing metadata. Resolve the manifest from
the receipt's actor, file and version even on replay. Only an explicit
ordinary class or confirmed retention clears `wormPending`. Missing rows,
decode errors, a failed storage request and uncertain bookkeeping leave it
set. [Drive maintenance](../../worker-adapters/DOX.md#drive-object-lock)
retries the durable pending keys.

CSV audit export reads 1,000-row pages with a 50,000-row ceiling. Escape
formula cells before CSV quoting. A failed or forbidden first page leaves
the 200 response with its header row.

## DPV (#1528)

Tags pin chunks.

## PdfSet envelopes (#1532)

Use one in-memory [`EnvelopeSlot`](src/pdf_envelope.rs) per signed PDF version.
Load a fresh `AuthorizedVersion` for each operation. The [scoped read](src/sql.rs)
requires a live file, `download`, `read_metadata`, the download manifest and
matching V023 history for a PDF of 1 byte through 64 MiB. The positive tenant
ID must match both the sealed principal and the space owner's `users.domain_id`.
When RLS hides the owner row, resolve the directory-visible owner through the
caller's primary mailbox and require the resolved user ID to match the owner.
Missing owner evidence denies access. Guests must also match the owner's
domain. A guest provisioned under `guest.invalid` cannot open an envelope
in the inviting user's domain even with download permission.

Opening needs only that read proof. Wrapping also requires `modify_content`
and deletion requires `delete`. Guests and members of Chat or Meet spaces
receive no mutation grants for those slots. Check scope before protection.
The [tenant key](../../authz/DOX.md#pdfset-envelope-keys)
authenticates the space, file, version and protection flags at wrap time.
Check the stored frame SHA-256 and the original Drive size and SHA-256 on open.
The caller supplies already signed bytes and retains responsibility for export grants.

Serialize slot changes with protection updates. Deletion and same-key replacement
require an authentic original and a current clear tag, Legal Hold and WORM state.
The wrap-time flags remain historical after release. Unit tests cover exact bytes,
scope, tampering, key failures and all protection combinations. Stage B adds no
route or durable write. V023 remains authoritative for actual Drive mutations.

## Sharing, locks, watches and the drive-watch worker (#276)

The [ACL adapter](../../http-adapters/src/drive/acl.rs) and
[`src/part_c.rs`](src/part_c.rs) handle ACL grants, revocation, inheritance,
subject lookup, quick views, access requests, folder admins, locks, as-of
queries and watches. Pass the verified actor first to each reducer. The
per-user ACL mutation budget commits independently. Exhaustion returns
429 with `Retry-After: 60`. Check `feature.drive_access_governance` on
each request. `BZ252` maps to 400, `BZ253` to 403, and `BZ254` and `BZ256`
to 409. These ACL errors carry class detail without a slug.

The [`drive-watch`](src/watch.rs) worker listens on `drive` with `DB_DIRECT_DSN`. Its two
notification shapes are a change with `spaceId` and `seq` or a lock with
`spaceId`, `kind` set to `lock` and `nodeId`. The worker requires integer IDs,
exact field names and one complete JSON object. It drops extra, ambiguous
and malformed fields before any lookup.

Select `RUST_WORKERS_ON=drive-watch` and use `DB_WORKER_DSN` to resolve
the change and its ancestors. Only current watchers with `read_metadata`
and matching operations receive events on `drive-watch:<uid>`. A process
suppresses repeats for the same user, node and operation for 60 seconds.
Verify `drive_watch::` and `drive_watch_startup::` in `setjoind --test suite_misc`.

## Mailbox-less guest admission (#188)

Guest admission requires live guest proof and route approval. A mailbox-less
guest uses the principal's user scope. Keep mirror, node and space checks in
force. A preview lookup alone confers no S3 grant. Members keep mailbox scope.

## Controlled file API (F17 Stage A, #1042)

[`controlled_file_api`](src/controlled_file_api.rs) checks live credentials,
rate limits and independent List, Download and Write grants on every call.
Verify upload length and SHA-256. Downloaded plaintext cannot be recalled.
Poll and re-query on notifications. Commit each page with its watermark.
Tests run in memory. No routes are enabled.

## Stage A contracts

### [Sync revocation (F05 Stage A, #1041)](STAGE_A.md#sync-revocation-f05-stage-a-1041)

### [Sync resume (F04 Stage A, #1040)](STAGE_A.md#sync-resume-f04-stage-a-1040)

### [Offline replay (F02 Stage A, #1039)](STAGE_A.md#offline-replay-f02-stage-a-1039)

### [Photo and scan index (F15 Stage A, #1004)](STAGE_A.md#photo-and-scan-index-f15-stage-a-1004)

### [Recent, shared and favorite files (F11 Stage A, #1002)](STAGE_A.md#recent-shared-and-favorite-files-f11-stage-a-1002)

### [Retention and holds (F14 Stage A, #1003)](STAGE_A.md#retention-and-holds-f14-stage-a-1003)

### [Sync diagnostics (F16 Stage A, #1121)](STAGE_A.md#sync-diagnostics-f16-stage-a-1121)

### [Transfer policy (F12 Stage A, #1119)](STAGE_A.md#transfer-policy-f12-stage-a-1119)

### [Multi-space sync planning (F09 Stage A, #1118)](STAGE_A.md#multi-space-sync-planning-f09-stage-a-1118)

### [Sync restore planning (F06 Stage A, #1117)](STAGE_A.md#sync-restore-planning-f06-stage-a-1117)

### [Files-On-Demand (F08 Stage A, #1151)](STAGE_A.md#files-on-demand-f08-stage-a-1151)

### [Collaborative saves (F13 Stage A, #1120)](STAGE_A.md#collaborative-saves-f13-stage-a-1120)

### [Share link audience (F10 Stage A, #1001)](STAGE_A.md#share-link-audience-f10-stage-a-1001)

### [Webmail Drive operations and sharing (W13 Stage A, #903)](STAGE_A.md#webmail-drive-operations-and-sharing-w13-stage-a-903)

### [OneDrive preflight (H02, #1045)](STAGE_A.md#onedrive-preflight-h02-1045)

### [Quarantine batch resume (H05, #1123)](STAGE_A.md#quarantine-batch-resume-h05-1123)

## Verification

Use the assigned disposable database and [lane wrapper](../../../DOX.md#parallel-full-lane-550)
with `REQUIRE_DB=1`. Run `setjoind` targets `suite_drive`, `drive_dispatch`
and the Drive dispatch and stream tests in `suite_misc`. The executable
tests require native responses, no unexpected upstream traffic and startup
refusal for invalid listener settings.

For `suite_misc::drive_core_dispatch` and `suite_drive::drive_b_recorded`,
supply a separate, idle, schema-loaded `LANE_TEMPLATE_DB` and matching
owner, direct, application and worker URLs. The wrapper drops each fresh
clone with the file versions and their parent nodes intact.

The mounted requests use the constrained application connection. Compare
complete responses with independent fixture expectations and observe both
accounts' committed rows, audit chains, ordered notifications and storage
calls. Check generated IDs against their rows, times against the database
clock, and request retries against the first committed state. The S3 peer
checks signatures, multipart bytes, copy and cleanup order. Keep late-row
failures, real COMMIT cuts on both sides of acknowledgement and audit
rollback in the disposable fixture.

`put_version_locked` checks a hard checkout on main.
`put_version_waits_for_branch_checkout` holds the editor's soft-to-hard
transition until the save is waiting, then verifies that only the checkout
committed. [Reducer tests](../../../../sql/tests/drive_lock_enforce.pg) also
cover the holder, automatic branch, expired lock, other ref and lock break.
