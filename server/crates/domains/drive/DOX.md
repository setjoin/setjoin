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
worker metadata read. A failed WORM-count merge contributes zero.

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

## Sync revocation (F05 Stage A, #1041)

Keep one [`SyncGuard`](src/sync_revocation.rs) per mirror slot. Stop on
revocation or account switch. Start reconnect before awaiting authorization.
Admission matches the pinned origin, managed root, owner, generation and ACL
epoch to a fresh grant. Recheck file rights before cache opens, transfers,
each chunk and completion. Capture the originating session in the transport
callback. An earlier receipt cannot settle a retry after switching back to
the same account.

The host serializes checks with effects and quarantines retired managed
copies. Report plaintext exports as beyond remote recall. The
`sync_revocation::tests` cases use synthetic inputs. Runtime enforcement
and isolated OneDrive comparison remain unverified.
## Sync resume (F04 Stage A, #1040)

[`ResumeQueue`](src/sync_resume.rs) tracks up to 256 operations for one
verified device root in memory. Only a matching committed receipt or server
read confirms an attempt. After a timeout or lost reply, require definitive
absence before retrying with the original operation ID. Restoring access
during a lookup resumes verification. Retries honor Retry-After and
exponential backoff. Conflicts, full storage and exhausted retry budgets
require explicit recovery.

An invalid change cursor pauses dispatch until the current root rescan
finishes. `resume_entries` retains every unconfirmed operation in enqueue
order. The host owns live access checks, durable journaling and authoritative
reads. The `sync_resume::tests` cases use synthetic inputs. Gateway fault
injection and isolated OneDrive comparison remain unverified.
## Offline replay (F02 Stage A, #1039)

[`ReplayGuard`](src/sync_offline_replay.rs) requests a full local walk and
remote inventory on restart, watcher interruption, dropped events and safety
polls. Supply a fresh pass ID and the same verified root on both scans. The
host checks grants, maps equivalent paths to one slot and verifies moves by
node identity. Limit the combined inventory to 4,096 regular files.

Use no checkpoint on first sync. Only confirmed absence against an unchanged
committed head can propose remote trash. Local removal needs a newer tombstone
and an unchanged file. Conflicts preserve both observations. A failed read,
partial scan or empty disk with tracked or remote files leaves the scan due.
Recheck grants and file state before applying any proposal.

The `sync_offline_replay::tests` cases use synthetic observations. As with the
[client planner](../../../../webmail/src/lib/drive/sync/reconcile.ts), native
watcher integration and isolated two-device OneDrive comparison remain unverified.
## Photo and scan index (F15 Stage A, #1004)

[`photo_scan_index`](src/photo_scan_index.rs) checks up to 1,024 sources per
snapshot. Supply authorized album references and fresh grants for the member,
generation, tenant, space, node and version. References carry no rights.
The timeline uses a half-open UTC interval and sorts newest capture first,
falling back to import time. Search matches literal names or permitted OCR.
Recheck access before opening a preview or writing a derivative.

Scan plans retain up to 100 ordered originals even on failure. Outputs require
a separate node. Only local processors qualify and no location data leaves
the planner. The synthetic `photo_scan_index::tests` cases cover in-memory
decisions only. Live integration and OneDrive comparison remain unverified.
## Recent, shared and favorite files (F11 Stage A, #1002)

[`recent_shared_favorites`](src/recent_shared_favorites.rs) plans pages in memory
from a complete member snapshot. Supply live files and actor-specific recent,
incoming share, outgoing share and favorite references. Search matches literal
lowercased names across readable files or within a collection and space.
The planner counts and pages distinct space and node pairs in stable order.

Advance the snapshot revision on grant, file or reference changes. Recheck
each hit and suggestion against current authority before disclosure. The live
file supplies the original parent. Summaries, thumbnails and previews share
one preview check. Synthetic unit cases cover the planner only. Live wiring
and OneDrive comparisons remain unverified. Downloaded plaintext is outside
revocation control.
## Retention and holds (F14 Stage A, #1003)

[`retention_hold`](src/retention_hold.rs) previews one subject's rights in
memory. Bind the `drive.view` reviewer and subject to fresh grants for each
file and version. Trash keeps versions. Pruning and post-grace disposal
require eligible, unprotected revisions. Restore preserves the source and
respects the recovery deadline. A hold requires investigation authority for
export. One denied item blocks the entire export plan (1–256 versions).

Audit previews contain actor and target IDs, action and outcome only.
Retirement requires verified coverage of the same source inventory.
Recheck grants and protection in the [reducers](#sub-router-b-275) before
acting. Plans neither certify destruction nor recall downloaded plaintext.
The unit cases use synthetic inputs. OneDrive comparison remains pending.

## Sync diagnostics (F16 Stage A, #1121)

[`sync_fault_diagnosis`](src/sync_fault_diagnosis.rs) plans in memory for one
device root. The host supplies the deployment ID, current actor grant and
normalized snapshot independently. Admin reads require `drive.view`, the
enforced domain scope and an exact managed root grant. Reports contain only
opaque device and root IDs, acknowledgement time, counts and failure class.
Access denial overrides network and local errors.

Only the owner can plan recovery. After index quarantine, explicit confirmation
requires a newer observation of the same corrupt revision and a known empty
upload queue at both checks. Keep files, journal and the quarantined index.
Revalidate under the device lock before acting. The module performs no I/O.
See the [client recovery model](../../../../clients/DOX.md#f16-drive-sync-diagnostics-1121).
## Transfer policy (F12 Stage A, #1119)

Keep one [transfer controller](src/transfer_bandwidth_policy.rs) per verified
account across reconnects. Supply trusted missing chunks, storage growth and
link observations. Account and space quotas include reservations. All spaces
share the per-second rate and cumulative metered budget. Dispatch charges
retries. Only receiver-confirmed prefixes advance progress. A user pause
blocks dispatch and verification until explicitly cleared, while outstanding
acknowledgements can still settle.

Resume with the original operation and plan. Reconcile any pending grant
before retrying. The controller checks the assembled length and SHA-256,
including reused content, and returns the save operation once. This state
is in memory. The caller still owns durable recovery, live access checks and
the [version save](#sub-router-b-275). The module's unit tests use no I/O.
## Multi-space sync planning (F09 Stage A, #1118)

[`SyncPlanner`](src/sync_root_relocation.rs) operates on a trusted in-memory
snapshot. Key roots, shortcuts and targets by tenant, space and node ID.
Shortcut access is capped by the containing root and the target grant.
Supply verified ancestry for each item. Exclusion only changes a local
filter and preserves upload receipts. Moving a root keeps both journal
and access cursors. Matching node, digest and length resume at the confirmed
offset or skip a completed upload.

Preview each move and confirm against a fresh host observation. Known-folder
redirection also requires an explicit inverse move and reserves the return
path until rollback. Report uncertain paths, foreign markers and conflicts
as `FolderState::Conflict`. The host owns grant rechecks, persistence and
filesystem operations. Verify the `sync_root_relocation::tests` unit cases.
## Sync restore planning (F06 Stage A, #1117)

[`plan_restore`](src/sync_restore_history.rs) works in memory. Bind the request
to an authorized tenant, space and file. Supply the selected immutable record,
complete bytes and current head. Use a per-file generation that advances on
edits, deletion and undeletion. A matching tombstone permits undeletion.
Earlier versions append a new revision. A later head sends either restore
to a new conflict branch and leaves the current head and deletion state alone.

The planner verifies SHA-256. A delete tag, legal hold or active WORM period
requires a matching strong reference on the source version. Keep that version
and its protections intact. Recovery ends at the purge deadline even if
storage retains the bytes. Before writing, the reducer must recheck access,
checkout, source, retention and the observed head atomically. Replan on drift.
The `sync_restore_history` unit tests require no database.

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
the editor's work on an automatic branch. Restore uses
`drive_file_restore_version_with_manifest` to perform the save and a fresh
source-manifest read atomically.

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
apply per-chunk S3 Object Lock after committing metadata. A worker records
retention for the accepted version and actor. Storage or bookkeeping failure
leaves the version saved and sets `wormPending`.

CSV audit export reads 1,000-row pages with a 50,000-row ceiling. Escape
formula cells before CSV quoting. A failed or forbidden first page leaves
the 200 response with its header row.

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

## Files-On-Demand (F08 Stage A, #1151)

Use one [in-memory policy](src/files_on_demand_policy.rs) per authorized local
cache. Verify downloaded bytes against the trusted version SHA-256 before
pinning. Admit edits before publishing them locally. Only a committed sync
matching the latest bytes clears dirty state, and pins survive edits and sync.
Serialize local writes with eviction. Only clean, unpinned copies may enter
`Evicting`. Keep their bytes charged until removal succeeds, or cancel if the
copy remains intact. The policy performs no I/O. Its unit tests cover digest
checks, pin and sync ordering, failed eviction and shared quota accounting.
## Collaborative saves (F13 Stage A, #1120)

Share one [`CollabFile`](src/collab_save_conflict.rs) across sessions for a
file on main. Supply a fresh edit grant and nondecreasing time in seconds on
each call. Open pins the app, version and revision and acquires the lock.
Only the holder can renew before expiry. At expiry the first valid open
advances the lock epoch. Retain the last issued epoch across reconstruction.

Reserve a fresh draft version ID for each edit. After a successful save use
the returned handle. Denied saves disclose no head. A stale base or lost
lock returns a conflict proposal with the draft's source and current head.
Drive must recheck authority before any write. Sibling creation requires
explicit resolution under [ARCH-046](../../../../docs/adr/ARCH-046-drive-office-branches-and-post-ga-git-spaces.md).
Stage A runs in memory and enables no routes.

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

## Share link audience (F10 Stage A, #1001)

[`ShareLink`](src/share_link_audience.rs) models one named file or folder link
in memory. Supply verified member or guest identities, nondecreasing server
time and fresh grants for the exact target and generation. The owner sees
expiry and download rights separately for direct, inherited and link access.
Each resend rotates the generation and can only narrow the current audience
and terms within live grants. Each link visit and download requires a matching
grant. Revocation leaves independent ACLs and downloaded plaintext intact.

The [synthetic tests](src/share_link_audience/tests.rs) cover these decisions.
Delivery, persistence and isolated OneDrive comparison remain unverified.
## Webmail Drive operations and sharing (W13 Stage A, #903)

[`webmail_drive`](src/webmail_drive.rs) binds each read, preview and receipt
to one tenant, actor and selection. Navigation clears the panel, retries get
fresh tickets and revocation discards the view. Inputs are capped at 512 rows
per collection and 1,000 UTF-8 bytes per text field.

The [unit tests](src/webmail_drive/tests.rs) cover folder and version changes,
trash confirmation, ACL review, pending 60-minute file download requests,
lock rereads, audit identity and sharing fallback verification. Callers supply
authorized observations and live permission and retention decisions. The model
performs no I/O and cannot make a lock reread and unlock atomic.

## Mailbox-less guest admission (#188)

Guest admission requires live guest proof and route approval. A mailbox-less
guest uses the principal's user scope. Keep mirror, node and space checks in
force. A preview lookup alone confers no S3 grant. Members keep mailbox scope.

## OneDrive preflight (H02, #1045)

Pass [`preflight`](src/onedrive_preflight.rs) a trusted tenant, drive,
approved subtree and snapshot ID. The caller authenticates the source,
resolves aliases to canonical decoded absolute paths and supplies complete
oldest-first histories, source SHA-256 digests and effective grants including
inherited access. Current and previous paths must stay inside the subtree.
Use opaque grant IDs and keep link secrets out of the inventory.

Start with no request cursor and follow each continuation to a terminal
page. Exact retries and matching overlapping objects produce one row per
stable ID. A gap, cycle, changed retry, conflicting record or exceeded limit
fails the whole scan. Retries count toward the page and observation limits.
Never substitute empty results for failed or partial source reads.

The desktop set includes visible placeholders. Undownloaded and blocked
files remain live in the cloud inventory. Only explicit source tombstones
mark deletion. Review unknown protection, external link grants and retention
or hold conflicts independently. The `onedrive_preflight::tests` fixtures
exercise Stage A in memory. Live enumeration, content hashing, permission
resolution and migration writes are outside this verifier.

## Quarantine batch resume (H05, #1123)

[`dry_run`](src/quarantine_batch_resume.rs) plans an isolated batch in memory.
Use a server-assigned batch ID within the verified tenant and space. Each file
starts at revision and content version one. Renames advance the revision and
preserve the content version unless they also change the versioned content.

On resume, supply fresh authority, the saved checkpoint and complete target
history with independently computed SHA-256 digests. A matching readback can
recover a lost acknowledgement. A missing previously verified revision,
changed manifest or conflicting target identity stops reconciliation. Only
`verify_complete` accepts a fully matched batch. Stage A performs no storage
writes or release from quarantine.

## Verification

Use the assigned disposable database and [lane wrapper](../../../DOX.md#parallel-full-lane-550)
with `REQUIRE_DB=1`. Run `setjoind` targets `suite_drive`, `drive_dispatch`
and the Drive dispatch and stream tests in `suite_misc`. The executable
tests require native responses, no unexpected upstream traffic and startup
refusal for invalid listener settings.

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
