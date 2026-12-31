---
name: verify-office-wopi-branch-save
description: Check Office WOPI lock epochs, competing cohorts, stale Drive saves and durable retry receipts when lock, save or projection code changes.
---

# Verify Office WOPI locks and saves

Last confirmed sync commit: `f5b9bc78e7b2a093e6d00826b904cfec42ec0235`

Use the pstack `/statechart` skill with `model/OfficeWopiBranchSave.tla`,
`model/OfficeWopiBranchSave.cfg` and `model/OfficeWopiBranchSave.view.mjs`.
Read [the two regression schedules](model/FINDINGS.md) before changing
either transaction. Compare the WOPI serialization changes against
the source baseline at `adb571b4f`.

## Source map

- `sql/reducers/office_launch_begin.sql:75-102` joins launches by file,
  provider and cohort. `sql/reducers/office_wopi_file_query.sql:14-17`
  projects the session base. `sql/reducers/office_wopi_callback_allowed.sql:6-24`
  checks live authority.
- `server/crates/http-adapters/src/office.rs:67-118,394-443` dispatches
  lock and save requests. `put_file` stages bytes, selects the operation
  key and hashes the lock. `server/crates/domains/office/src/lib.rs:264-307,364-399`
  separates the transactions for `lock`, `commit_chunk` and `save`.
  `server/crates/domains/office/src/sql.rs:37-41,189-192` defines
  `WOPI_LOCK_APPLY` and `WOPI_SAVE_ACCEPT`.
- `sql/dbschema/V001__baseline.sql:15132-15133,44127,44141,48775` defines
  the session epoch, receipt uniqueness, per-session lock key and file index.
  `sql/reducers/drive_tree_lock.sql:4-10` serializes transactions per space.
  `sql/reducers/office_wopi_lock_apply.sql:18-20,32-134` takes the tree
  before row locks and rejects live peers on the same file.
- `sql/reducers/office_save_accept.sql:23-25,32-154` checks authority under
  the tree, resolves retries, checks fresh saves and publishes receipts.
  `sql/reducers/drive_file_put_version.sql:98-111,132-155,258-268,298-330`
  locks main, checks prior versions and forks or advances.
- `sql/tests/office_version_handoff.pg` covers peer conflicts, legacy
  duplicates, expiry, file scope and branch replay.
  `server/bins/setjoind/tests/office_recorded.rs` covers lock operations,
  retries, stale bases, lock conflicts and both transaction orders. See
  [the regression schedules](model/FINDINGS.md) for the concurrency cases.

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Lock state, requests, replies and versions stay in range. | An unrecognized state could hide a lost edit. |
| `SingleWinnerPerLockEpoch` | Only one cohort holds a live file lock. The key matches its generation. A fresh save presents the current key or omits it when unlocked. Only a shared-session conflict returns that session's key. | Editors could both receive exclusive access, use an obsolete key or learn a peer's key. |
| `StaleBaseNeverOverwritesHead` | The first edit advances main. The other opening-base edit branches without moving main or either session base. | A late save could overwrite another edit or move collaborators onto a conflict copy. |
| `ReplayReturnsSameVersion` | Retrying the same key and bytes returns the original version and branch. Changed bytes get no result version. | A retry could appear to save different work or lose the recovery link. |
| `CrossCohortWriteBlocked` | No fresh version, including a branch, commits under a live peer lock. | A write could appear after another editor received exclusive access. |

## Bounds and assumptions

- `MaxEpoch = 2` is the only configuration constant. Alice (1) and Bob (2)
  edit one file with one provider in a shared session or independent
  sessions. Both project `Opening = 1` before either save. Each has a
  distinct operation key and one distinct edit. A retry keeps its key.
- Header values are absent (0), first key (1) or second key (2).
  Alice's row can expire (3). Refresh stutters. Unlock removes the row.
  Acquisition after expiry or unlock keeps the session epoch. Replacement
  changes key 1 to 2 and advances the epoch. Only Alice rotates and expires
  a lock. Bob can use the shared key, contest it, or request key 2 in his
  own session. A peer may therefore request the same key after rotation.
- `pending` identifies one lock requester. Zero means no request.
  `RequestLock` can run during an independent save. A checked save owns
  the tree until `CommitPut` or `RollbackPut`. The waiting lock then checks
  committed peers. A lock that gets the tree first commits or rolls back
  before a save checks it. The model omits scheduling inside that lock
  transaction. `currentLock = 0` represents an empty conflict reply.
- Version 2 wins main. Version 3 represents the stale edit and its branch.
  Zero means no receipt, branch, reply or current actor. `Publish` records
  a live peer at commit. A later grant cannot invalidate the earlier save.
  `Retry` permits another request after a refusal. A receipt hit skips fresh
  lock checks. Replay and digest mismatch end the observation.
- Assume valid leases, permissions, stable fences, staged chunks and
  successful Drive admission apart from the modeled decisions. Database
  tests cover pre-existing duplicate locks, expiry during waits, isolation
  and scope. The model excludes arbitrary key reuse, fallback key stability,
  repeated fresh edits, deduplication, Drive checkout policy, branch
  resolution, clock skew, revocation, storage failures and eventual progress.

## Review and maintenance

1. Run TLC with all five invariants and deadlock detection enabled.
   Record the source revision, state counts, elapsed time and any traces.
   A run that stops at a violation leaves later paths unverified.
2. Inspect both launch arrangements and both first writers. Trace refresh,
   rotation, old-key refusal, expiry, unlock, reacquisition and a shared
   conflict. Check that peer refusal conceals the key even when keys match.
   Trace a denied save, release and successful retry. Check a waiting lock
   after both commit and rollback. Replay a branch under a later peer lock.
   Check changed bytes and both receipt classes.
3. To check reachability, add `NoWitness == ~(condition)` above the closing
   module line in a scratch copy. Append `INVARIANT NoWitness` to the
   scratch configuration. Substitute each condition below in a separate run.
   Require a trace to each state.
   - `phase = "denied" /\ Peer(actor) /\ header = 0` shows a lock before a save.
   - `phase = "checked" /\ pending # 0` shows a peer waiting during a save.
   - `phase = "replay" /\ Peer(actor) /\ branchAnswer = 3` shows a committed
     branch replay under a later peer lock.
4. Use a fresh scratch copy of the module and configuration for each
   mutation below. Change only the named expression in the named operator.
   Require a counterexample to the indicated invariant. If a second invariant
   fails first, select only the target in the scratch configuration and check
   the original module with that configuration before mutation. A syntax error,
   deadlock or different failure gives no evidence for that mutation.

| Invariant | Scratch mutation | Expected witness |
| --- | --- | --- |
| `SingleWinnerPerLockEpoch` | In `CanGrant` replace `~Peer(pending)` with `TRUE`. | Alice and Bob acquire consecutive live grants for the same file in independent sessions. |
| `CrossCohortWriteBlocked` | In `CanGrant` replace `phase = "ready"` with `phase \in {"ready", "checked"}`. | A lock arrives after the other editor's successful check and commits before the save publishes. |
| `CrossCohortWriteBlocked` | In `CheckPut` replace `~Peer(i)` with `TRUE`. | One editor locks first. The other saves under the existing lock. |
| `SingleWinnerPerLockEpoch` | In `PeerConflict` replace `currentLock' = 0` with `currentLock' = Own(3 - pending)`. | The refused editor receives the peer's key. |
| `TypeOK` | In `UnlockAndRelock` replace `epoch < MaxEpoch` with `epoch <= MaxEpoch`. | Acquire once and rotate twice to reach generation 3. |
| `SingleWinnerPerLockEpoch` | In `CheckPut` replace `h = Own(i)` with `(h = Own(i) \/ (aLock = 2 /\ h = 1))`. | Alice rotates and a save presents key 1 against key 2. |
| `StaleBaseNeverOverwritesHead` | In `Publish` replace `IF head = Opening` with `IF head = Opening \/ actor = 2`. | Alice advances main, then Bob's stale save replaces it with version 3. |
| `ReplayReturnsSameVersion` | In `Replay` replace `id = receipt[i]` with `id = head`. | A retry receives main version 2 instead of branch version 3. |

Compare traces with the transaction boundaries and recorded tests.
Update the actions, bounds, chart labels and findings together. Advance the sync commit after checking the revised model against the reducers.
