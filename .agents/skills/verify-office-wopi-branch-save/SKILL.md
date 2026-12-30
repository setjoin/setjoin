---
name: verify-office-wopi-branch-save
description: Check Office WOPI lock epochs, competing cohorts, stale Drive saves and durable retry receipts when lock, save or projection code changes.
---

# Verify Office WOPI locks and saves

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with `model/OfficeWopiBranchSave.tla`,
`model/OfficeWopiBranchSave.cfg` and `model/OfficeWopiBranchSave.view.mjs`.
Read [the two predicted failures](model/FINDINGS.md) first. A stop at the
first violation leaves later paths unverified.

## Source map

- `sql/reducers/office_launch_begin.sql:75-102` (`office_launch_begin`)
  joins launches by file, provider and cohort. `sql/reducers/office_wopi_file_query.sql:14-17`
  (`office_wopi_file_query`) projects the session base. `sql/reducers/office_wopi_callback_allowed.sql:6-24`
  (`office_wopi_callback_allowed`) checks live authority.
- `server/crates/http-adapters/src/office.rs:67-118` dispatches the projection,
  `put_file` and lock requests. `server/crates/http-adapters/src/office.rs:394-443`
  (`put_file`) stages bytes, selects the operation key and hashes the lock.
  `server/crates/domains/office/src/lib.rs:264-289,294-307,364-399`
  (`lock`, `commit_chunk`, `save`) separates transactions and passes the projected
  base through `server/crates/domains/office/src/sql.rs:37-41,189-192`
  (`WOPI_LOCK_APPLY`, `WOPI_SAVE_ACCEPT`).
- `sql/dbschema/V001__baseline.sql:15132-15133,44127,44141,48775` defines
  `office_editor_sessions.lock_epoch`, receipt uniqueness, the per-session
  lock key and the file lookup index. `sql/reducers/office_wopi_lock_apply.sql:27-88`
  (`office_wopi_lock_apply`) serializes lock operations on the session.
- `sql/reducers/office_save_accept.sql:34-105,116-141` (`office_save_accept`)
  checks authority, then receipts, then local and peer locks before saving.
  `sql/reducers/drive_tree_lock.sql:4-10` (`drive_tree_lock`) serializes Drive writes.
  `sql/reducers/drive_file_put_version.sql:98-111,132-155,258-268,298-330`
  (`drive_file_put_version`) locks main, checks prior versions and forks or advances.
- `server/bins/setjoind/tests/office_recorded.rs:62,78,792-812` covers
  `lock_relock_refresh_unlock`, `two_chunk_save_replays_one_version` and the
  `lock` snapshot. The same file at lines 1195, 1273, 1370 and 1496 defines
  `put_file_replay_mismatch_rejected`, `put_file_stale_base_branches`,
  `put_file_lock_mismatch_expired_and_post_unlock` and `put_file_cross_cohort_lock_blocked`.
  `sql/tests/office_version_handoff.pg:179-215,291-334` checks branch replay,
  cross-cohort exclusion and expiry after transaction start.

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every lock, editor, request outcome and version stays in the modeled range. | An unrecognized state could hide a lost edit. |
| `SingleWinnerPerLockEpoch` | During a live lock interval only one cohort can hold the file. The active key must match its generation and a fresh save must present the current local key or omit it when unlocked. | Two editors may both be told they have exclusive access, or an obsolete key may authorize a save. |
| `StaleBaseNeverOverwritesHead` | The first edit advances main. The other edit from the same opening version gets its own branch and leaves main and both session bases intact. | A late save could replace someone else's work or silently move collaborators onto a conflict copy. |
| `ReplayReturnsSameVersion` | Retrying the same key and bytes returns the original version and branch. Changed bytes get no result version. | A retry could appear to save different work or lose the recovery link. |
| `CrossCohortWriteBlocked` | No fresh version, including a branch, may commit while another cohort holds a live lock. | A write could appear after another editor received exclusive access. |

## Bounds and assumptions

- `MaxEpoch = 2` is the only configuration constant. One file, one provider,
  two authorized launches (Alice 1, Bob 2), either one shared session or
  two independent sessions. Both project `Opening = 1` before either save.
  Each has one distinct operation key and distinct fresh content. A retry
  keeps its key even if the projection has advanced.
- Headers are absent (0), first key (1) or second key (2). Alice's lock row
  can also be expired (3). A matching refresh stutters. Unlock deletes the
  row. Acquisition after unlock or expiry uses the same session epoch.
  Atomic replacement with the correct old key changes key 1 to 2 and
  increments the epoch. The key numbers model equality only. Bob can use
  the shared key, contest it with a different key, or hold key 2 in his
  independent session. Only Alice rotates and expires a lock.
- Version 2 wins main. Version 3 represents the stale edit and its unique
  branch. Zero means no receipt, branch, reply or current actor. The six
  request phases distinguish idle, checked, denied, contested, replayed
  and mismatched requests. Refusals and retries end that observation.
- `CheckPut` pauses one transaction after its peer scan. Only an independent
  Alice lock can interleave during Bob's pause. `CommitPut` publishes the
  version, branch decision, base and receipt together. A receipt hit skips
  the lock scan. Assume valid leases, permissions, stable fences, staged
  chunks and successful Drive admission apart from the modeled decisions.
- **Not covered** are arbitrary key reuse across generations, fallback key
  stability, repeated fresh edits per launch, Drive deduplication, checkout
  policy, branch resolution, clock skew, revocation, storage rollback,
  other interleavings and eventual progress.

## Review and maintenance

1. Check all five properties with deadlock detection. Keep the strict
   configuration. For diagnosis use scratch copies to check each property
   independently and explore the complete graph with `TypeOK` alone.
   Record failures, distinct states, elapsed time and the shortest traces.
   The structural upper bound is 436 states. Sixteen ordinary lock contexts
   each have at most five receipt layouts, four pending checks, four refusals,
   six retries and six mismatches. Add ten shared contests, ten double grants
   and at most sixteen pending or committed states after an intervening lock.
2. Inspect both launch arrangements and both first writers. Trace a refresh,
   replacement, old-key refusal, expiry with a matching key, release with a
   stale header, reacquisition, shared contention, peer denial and success
   after release. Reach all six phases, both counterexamples, both receipt
   classes and a changed-content refusal. Replay a branch after a lock change.
   Check that chart labels separate every distinct safety outcome.
3. On fresh scratch copies apply one guard mutation at a time. Check the
   named property alone and require the indicated new witness. Isolate the
   lock mutation with `shared = TRUE` in `Init`. For the peer mutation alone
   restrict `LockA` to `Ready` in its first guard to exclude the in-flight
   race. Check each restricted baseline before mutating it. A pre-existing
   failure gives no mutation evidence.

| Invariant | Exact scratch guard mutation | Required witness |
| --- | --- | --- |
| `TypeOK` | In `UnlockAndRelock` replace `epoch < MaxEpoch` with `epoch <= MaxEpoch`. | Acquire once and rotate twice to reach generation 3. |
| `SingleWinnerPerLockEpoch` | In `CheckPut` replace `h = Own(i)` with `(h = Own(i) \/ (aLock = 2 /\ h = 1))`. | In a shared session acquire, rotate and admit a save carrying key 1 against key 2. |
| `StaleBaseNeverOverwritesHead` | In `Publish` replace `IF head = Opening` with `IF head = Opening \/ actor = 2`. | Alice advances main, then Bob's opening-base save replaces it with version 3. |
| `ReplayReturnsSameVersion` | In `Replay` replace `id = receipt[i]` with `id = head`. | Save both edits and retry the loser. It receives main version 2 instead of branch version 3. |
| `CrossCohortWriteBlocked` | In `CheckPut` replace `~Peer(i)` with `(~Peer(i) \/ i = 2)`. | Alice locks first in separate sessions. Bob passes the scan without a header and commits while Alice still holds the lock. |

For each revision compare the traces with the cited transaction boundaries
and the recorded tests. Update actions, bounds, labels, findings and the sync
commit together. Keep unresolved discrepancies visible until source evidence
rules out the schedule or the implementation changes.
