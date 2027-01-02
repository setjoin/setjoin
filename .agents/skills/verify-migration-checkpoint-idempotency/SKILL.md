---
name: verify-migration-checkpoint-idempotency
description: Check migration pause and restart races, retry eligibility, object replay, mailbox charges and the order of checkpoint commits when changing the runner or reducers.
---

# Verify migration checkpoints and idempotency

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with the [model](model/MigrationCheckpointIdempotency.tla),
[configuration](model/MigrationCheckpointIdempotency.cfg) and
[English view](model/MigrationCheckpointIdempotency.view.mjs). Keep all six
checks and deadlock detection enabled. Expect a lost pause on a failed write.
Compare the shortest trace with [FINDINGS.md](model/FINDINGS.md).

## Source map

| Boundary | Source and symbol |
| --- | --- |
| Admission | `server/crates/admin-adapters/src/migration.rs:595-613,629-644` handles `Action::Retry`, `Action::Pause` and `Action::Resume`. Terminal retries return 409. |
| Local control | `server/crates/admin-adapters/src/migration_runner/mod.rs:427-466,695-719,734-756` defines `JobState`, `start_job_locked`, `pause_job` and `resume_job`. An active task can latch a racing resume. |
| Lease and status | `server/crates/admin-adapters/src/migration_runner/mod.rs:993-1062,1096-1125,1184-1199,1212-1259` covers `run_job`, `run_job_leased` and `finalize_pause`. `server/crates/pg/src/capability.rs:4783-4821` gives `try_session_lock` a dedicated connection. |
| Durable transitions | `sql/reducers/migration_orchestrate.sql:34-42,68-138,158-201` implements `migration_orchestrate` and `migration_recover_stuck`. `server/crates/admin-adapters/src/migration_runner/mod.rs:853-869,880-904` calls them in `recover_stuck` and `orchestrate`. |
| Source and pages | `sql/reducers/migration_source_bind.sql:13-36` locks the job and checks source identity in `migration_source_bind`. `server/crates/admin-adapters/src/migration_runner/mod.rs:1442-1516,1654-1682` binds, rechecks, restores and selects between pause and fetch in `connector_phase` and `bind_source`. `server/crates/admin-adapters/src/migration_runner/ews.rs:459-501,893-914,1285-1306` covers `next_batch`, `parse_item` and mixed item kinds in one folder. |
| Transaction boundaries | `server/crates/admin-adapters/src/migration_runner/mod.rs:508-532,557-579,1541-1614,1626-1646` shows `Db::finish`, `Db::query`, `operation_id`, `handle_batch` and `commit_checkpoint`. Each item commits before the separate checkpoint call. |
| Mail | `server/crates/admin-adapters/src/migration_runner/mod.rs:1768-1811,1878-1895,1918-1948` covers `import_mail_item`, `apply_mail_object` and `project_mail`. `sql/reducers/migration_apply_mail_object.sql:45-109,131-145,169-199` locks, classifies, releases live bytes, charges and completes the receipt in `migration_apply_mail_object_v2`. `sql/reducers/import_export.sql:162-166,182-209` shows the quota check and insert in `import_message`. |
| Contact | `server/crates/admin-adapters/src/migration_runner/auxiliary.rs:290-333` commits `import_aux_item`. `sql/reducers/rust_migration_apply_aux_object.sql:22-31,45-47,67-88` calls `migration_aux_object_begin` at `sql/reducers/migration_aux_object_begin.sql:48-94` and `migration_aux_object_complete` at `sql/reducers/migration_aux_object_complete.sql:26-55` within that transaction. |
| Saved position | `sql/reducers/migration_checkpoint_commit.sql:20-28,52-80,93-103` validates generation and delta, then publishes the durable and compatibility positions under the job lock in `migration_checkpoint_commit_v2`. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Worker phases, receipts, counters and page positions stay in their declared ranges. | An impossible position can hide skipped work in a review. |
| `NoDuplicateMessageImport` | Each mail version is inserted once, only its latest copy remains live and replay never duplicates the contact. | Users see duplicates or lose local changes to a reimport. |
| `UsedBytesMatchesLiveMessages` | The mailbox charge equals the sizes of all live messages after every commit. | Users may be denied storage or exceed quota. |
| `CheckpointNeverAdvancesPastUncommitted` | Every saved page has all its committed objects. Completion requires both pages. | A restart could skip a missing message or contact forever. |
| `PausedJobSurvivesRecovery` | From a successful pause until a successful resume, the stored pause and page position survive restart. | A resumable migration becomes a failed one or resumes in the wrong place. |
| `PauseDurableBeforeUnlock` | A worker handling a pause must save it before giving up exclusive access. | Recovery can fail a migration that the user asked to pause. |

## Bounds and assumptions

- One pending job, one authorized worker at a time, one restart observer,
  one immutable source instance and generation, one target mailbox, one folder.
  Admission succeeds. Each attempt binds the same source or rejects a mismatch.
  Successful identity reads and cursor restoration have no modeled writes.
- Two ordered pages with durable positions 0, 1 and 2. Page one contains
  mail version one then a contact. Page two replaces that mail with version
  two. The mailbox starts empty. The model tracks `mailboxes.used_bytes`
  independently of the live rows. Sizes are scaled bytes with `FirstSize = 2`,
  `NewSize = 3` and `Quota = 4`. An alternate five-byte replacement rolls back.
- Four possible completed operation IDs. A and C are the runner's mail keys
  for the two versions. D is the contact key. B tests the reducer directly
  with a fresh key for A's version and folder, as in
  `sql/tests/migration_source_identity.pg:375-388`. The runner regenerates A
  for the same input. A conflicting hash under an existing key is rejected.
- The live counts for each version, total mail inserts and contact count each
  range from 0 to 2 to expose duplicates. The pause snapshot is 0 when absent
  and otherwise the saved page plus one. One Boolean records a waiting resume.
  The worker can pause during a read or before the contact. The scan samples
  a held lease during a read or an idle job after exit. A failed pause write
  can occur before any SQL runs while the lease stays healthy. Retry can win before
  recovery marks an orphan failed. After a pause, retry and a new resume task
  both re-enter through the lease and the durable resume transition.
- Repeated attempts can revisit a state. There are at most 11 combinations
  of page and receipts (5, 4 and 2 respectively). They determine the object
  counts and charge in the original model. Per combination the 17 stages
  have at most 30 control variants including status, snapshot and resume
  flag, plus two initial pending states overall. The resulting upper bound
  is 332 distinct states, independent of the number of retries.

**Not covered** are cancellation, multiple workers losing a live connection,
competing source generations, other mail, local edits or soft deletes, moves,
tombstones, legacy uploads, calendar recurrence, provider correctness, blob
and tag side effects, ambiguous commit replies, failure of cleanup or of
the terminal status write, and eventual completion. No cross-tenant or
authorization claim follows from this single authorized binding.

## Review and maintenance

1. Record the revision, bounds, runtime, distinct states, deadlocks, action
   coverage and each invariant result. Continue exploration after the first
   violation to inspect the entire graph. Retain every failure. Missing
   transitions, unknown labels, skipped checks or an unexplained deadlock
   leave the review incomplete.
2. Reach every status, stage and receipt, both resume flag values and all
   three pause positions. Observe a protected live worker, a preserved
   idle pause and a failed orphan. Exercise both resume timings, a rejected
   binding, both page commits, completion and every rejection. Check that
   only terminal results take `Done`.
3. Crash after the first item and after each page's last item before its
   checkpoint. Retry before recovery. Observe A and C replays, B's extra
   receipt, D's replay and no additional writes. Check charges 0, 2 and 3,
   including rollback to 2 on the oversized attempt. Pause after page one
   and confirm restart preserves position 1.
4. In a disposable control copy only, disable `PauseWriteFails` by adding
   `/\ FALSE` to its guard. Establish a clean control with all checks
   enabled. Apply one mutation per fresh control copy and require the named
   failure. Keep the original model and its counterexample intact.

| Expected failure | Exact scratch mutation and witness |
| --- | --- |
| `TypeOK` | In `SaveCheckpoint`, replace `stage = "save"` with `stage \in {"save", "finish"}`. Take the extra save after end of source to reach page 3. |
| `NoDuplicateMessageImport` | In `ImportFirst`, remove `"A" \notin receipts`. Crash before the contact, retry and insert A twice. Two copies fit the quota. |
| `UsedBytesMatchesLiveMessages` | In `ImportFirst`, change the charge to `used' = IF "A" \in receipts THEN used + FirstSize ELSE used`. The inverted charge condition leaves the first live message free. |
| `CheckpointNeverAdvancesPastUncommitted` | In `SaveCheckpoint`, replace `stage = "save"` with `stage \in {"save", "contact"}`. Save page one before D commits. |
| `PausedJobSurvivesRecovery` | In `Recover`, replace the failure condition `stage = "idle" /\ job = "fetching"` with `stage = "idle"`. Recover an exited paused worker and observe failure with the pause snapshot intact. |
| `PauseDurableBeforeUnlock` | In `ReleaseLease`, replace `stage = "release"` with `stage \in {"release", "pausing"}`. Unlock directly after observing the request. |

5. For a source change, recheck the cited predicates and lock boundaries,
   update the actions, view, bounds and traces together, and repeat the
   original and scratch reviews before changing the sync revision.
