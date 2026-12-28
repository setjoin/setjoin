# Drive Stage A contracts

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
Recheck grants and protection in the [reducers](DOX.md#sub-router-b-275) before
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
the [version save](DOX.md#sub-router-b-275). The module's unit tests use no I/O.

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
