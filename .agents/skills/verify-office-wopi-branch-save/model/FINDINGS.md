# Office lock and save regression schedules

[ARCH-046](../../../../docs/adr/ARCH-046-drive-office-branches-and-post-ga-git-spaces.md)
requires shared transaction locking and isolation of opaque WOPI values.
At `adb571b4f`, two authorized launches in different cohorts on one file
could follow either schedule below. The source permits separate sessions
in `sql/reducers/office_launch_begin.sql:75-102`. Each schedule starts
without locks or receipts. These are expected traces for the [scratch
mutations](../SKILL.md#review-and-maintenance).

## Two successful grants

The old `office_wopi_lock_apply` checked only the caller's session.
The table key is per session and the file index allows multiple rows
in `sql/dbschema/V001__baseline.sql:44141,48775`. Alice could acquire
a lock and Bob could acquire another before Alice's expired. The two
grants violated `SingleWinnerPerLockEpoch` even without concurrent calls.

Both reducers now require `READ COMMITTED` and take `drive_tree_lock`
for the authenticated space before locking rows. The transaction lock
covers the absence of a peer row. After the wait, the lock operation
checks the file and session again and uses the decision time for expiry.
A live peer blocks acquisition, refresh and replacement even for equal
keys. A peer conflict returns an empty `currentLock`. A shared-session
conflict can return its own key.

In the model, let Alice request and acquire a lock. Bob's `RequestLock`
in a separate session should lead to `PeerConflict`. After `Retry` and
`UnlockA`, Bob can request again and take the lock. Rotate Alice's lock
before Bob's first request to exercise equal keys. Removing the peer
guard in `CanGrant` should instead permit `LockB` with Alice's lock live.

The strict model starts clean. An upgraded database can already have
duplicate grants. A matching local unlock can remove a duplicate.
`sql/tests/office_version_handoff.pg` covers that recovery, same-key
refusal, expiry and acquisition after release. The recorded test
`put_file_cross_cohort_lock_blocked` checks the HTTP responses.

## A lock between the save check and publication

The old save already held the Drive tree. The lock operation skipped it.
Bob could pass the local and peer checks without a header, Alice could
commit a lock, and Bob could then publish a version and receipt.
`CrossCohortWriteBlocked` forbids this order even if the save branches.

In the model, Bob's `CheckPut` can still precede Alice's `RequestLock`.
Bob owns the tree while his phase is `checked`. Alice's request waits.
Allowing `CanGrant` in that phase should restore the sequence
`CheckPut`, `RequestLock`, `LockA`, `CommitPut` and set `crossed`.
A grant after publication leaves `crossed` false.

The following cases in `server/bins/setjoind/tests/office_recorded.rs`
exercise the database boundaries.

- `lock_waits_for_drive_save_commit_or_rollback` pauses a save at the
  Drive file row. A peer lock must wait through the save transaction.
  After commit, the original writer can replay its receipt under the new
  lock. After rollback, the head and receipts stay unchanged and a retry
  faces a fresh lock check.
- `peer_lock_or_save_sees_lock_commit_or_rollback` holds the lock
  transaction first. A committed lock blocks a peer grant and a fresh
  peer save. A rolled-back lock allows either operation.
- `launch_expires_while_waiting_for_tree` and
  `unsupported_isolation_refuses_both_writes` check assumptions outside
  the state machine.

## Caller obligations

- Use a distinct lock value for a new generation if old callbacks must
  remain distinguishable. The save receives the lock hash and checks the
  session fence. It receives no independent lock epoch.
- Keep the operation key stable across retries. The fallback in
  `server/crates/http-adapters/src/office.rs:402-412` includes the projected
  version, which can change on success. After checking live authority,
  `office_save_accept` returns the stored version and branch for matching
  bytes before checking fresh locks. Changed bytes fail with `BZ326`.
  Revoked membership fails with `BZ323` before receipt lookup.
- `drive_file_put_version` forks a distinct stale edit. The receipt keeps
  the branch while the session stays on main. Chunk staging runs in a
  separate transaction, so a refused save can leave upload claims.

## Verified run

TLC reached 530 distinct states in 0.85 seconds with exit 0.
All configured invariants and deadlock checking passed.
All 8 scratch mutations produced their named counterexample with exit 12.

All three reachability probes found the intended ordering. The full model
exceeds the 500-state drawing limit. For charts only, copy the module to
scratch twice. In `Init` alone replace `shared \in BOOLEAN` with `shared = TRUE`
or `shared = FALSE`. The shared cohort reaches 172 states and the independent
cohorts reach 358. Keep the original configuration for verification.
The stale-base mutation first violated `TypeOK`. Selecting
`StaleBaseNeverOverwritesHead` alone yielded a clean original with 530
states and the intended counterexample after the mutation.
