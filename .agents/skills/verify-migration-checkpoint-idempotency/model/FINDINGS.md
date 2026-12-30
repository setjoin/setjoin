# Migration checkpoint findings

Source revision `9c6074047`. This is a source-derived counterexample.
TLC, the view and the scratch mutations have not been run.

## A failed pause write can strand an active row

`PauseDurableBeforeUnlock` is expected to fail. The pause endpoint accepts
a cooperative request. It does not promise that the database has already
committed it. The defect occurs later, when the worker has observed the
request and gives up its lease despite a known failure to persist the pause.
The runner contract describes persistence before exit in
`server/crates/domains/mailboxes/RUNNER_EXCHANGE.md:48-52`.

### Shortest counterexample

Start in `Init` with a pending job in the active map, no lock, no resume
request, no receipts, no charged bytes and position 0. In the table,
`mod.rs` denotes `server/crates/admin-adapters/src/migration_runner/mod.rs`.

| Step | Action | Code event and resulting state |
| --- | --- | --- |
| 1 | `ClaimLease` | `run_job` takes the session advisory lock for this job at `mod.rs:993-997,1005-1021`. |
| 2 | `StartJob` | `run_job_leased` selects start at `mod.rs:1036-1052`. `migration_orchestrate` commits fetching at `sql/reducers/migration_orchestrate.sql:71-96,130-138`. |
| 3 | `BindSource` | `migration_source_bind` succeeds at `sql/reducers/migration_source_bind.sql:13-36`. The worker rechecks identity and restores position 0 at `mod.rs:1442-1471`. Hold the first fetch open at `mod.rs:1493-1498`. |
| 4 | `RequestPause` | `pause_job` sets the watch value at `mod.rs:445-447,734-739`. The admin handler returns 202 at `server/crates/admin-adapters/src/migration.rs:629-634`. No resume arrives. |
| 5 | `ObservePause` | `wait_pause` wins the fetch selection at `mod.rs:459-466,1493-1506`. The separate progress write at `mod.rs:931-935` leaves status fetching by `sql/reducers/migration_orchestrate.sql:103-104`. `Stop::Paused` reaches `finalize_pause` at `mod.rs:1104-1109`. |
| 6 | `PauseWriteFails` | Let the pooled transaction for pause fail to begin at `mod.rs:508-513,528-531` while the dedicated lease connection stays healthy. `orchestrate` propagates the error at `mod.rs:888-900`. `finalize_pause` discards it at `mod.rs:1223`. The durable row is still fetching. |
| 7 | `ReleaseLease` | `mod.rs:1224` calls `release_job_lease` at `mod.rs:999-1002` unconditionally. The lock is free before the active-map decision. The row is fetching, violating the required pause before unlock. |

The seven edges are minimal in this model. Only release enters the handoff
stage. Reaching it without a saved pause requires the failed write after
observation and request. The earliest request follows claim, start and
binding. No object commit, simultaneous resume, crash or uncertain commit
outcome is needed. Successful reads and the progress-only transaction are
separate operations that leave the modeled values unchanged.

With no waiting resume, `LeaveActive` removes the worker at
`server/crates/admin-adapters/src/migration_runner/mod.rs:1231-1234,1255-1258`.
A subsequent `Recover` can take the free lock and mark the fetching job
failed at `sql/reducers/migration_orchestrate.sql:171-191`. The admin retry
and resume handlers then return 409 at
`server/crates/admin-adapters/src/migration.rs:601-609,636-643`.
A regression test should force only the pause transaction to fail while
the fetch is held, observe the durable status at unlock and run peer
recovery. A fix must account for the failed write before relinquishing
the lease. Changing the paused-row filter would miss this trace.

## A committed pause is protected

`PausedJobSurvivesRecovery` tracks the page saved by a successful pause
until the resume transaction commits. Both the selection and the update in
`sql/reducers/migration_orchestrate.sql:171-187` restrict recovery to
fetching or importing. The installed definition agrees at
`sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql:11711-11729`.
The broader description at `sql/reducers/CONTRACTS.md:890` includes paused
rows and is stale. The regression assertions at
`sql/tests/webhook_persistent_events.pg:73-90` require the paused row to
survive without a failure event.

When pause succeeds, a racing resume sets the waiting flag under the active
map lock. The worker consumes it after unlock and reacquires the lease.
A later resume can start a fresh task. Both paths load the paused row and
use the resume phase at
`server/crates/admin-adapters/src/migration_runner/mod.rs:745-755,1040-1052,1231-1242`.

## Object and checkpoint obligations

- The runner derives a stable upsert key from job, kind, object, version and
  change at `server/crates/admin-adapters/src/migration_runner/mod.rs:558-578`.
  A completed key returns its receipt after envelope checks. A fresh key for
  the same applied version and folder completes without another insertion
  at `sql/reducers/migration_apply_mail_object.sql:72-109`. The caller must
  supply consistent version and folder information. The mail key for an
  upsert omits the folder, and the unchanged-version branch does not compare
  the old content hash.
- Replacement subtracts the original live size from `mailboxes.used_bytes`
  before checking headroom and charging the replacement at
  `sql/reducers/migration_apply_mail_object.sql:131-145,169-199`.
  A rejected transaction leaves the prior row, receipts and charge intact.
  Compare `sql/tests/migration_source_identity.pg:375-388,400-426`.
  Contact projection and completion share the transaction at
  `sql/reducers/rust_migration_apply_aux_object.sql:27-31,45-47,67-88`.
- A checkpoint is a promise by the caller. The reducer checks generation
  and cursor shape but does not reconstruct the page from receipts.
  Only the count uses a maximum at `sql/reducers/migration_checkpoint_commit.sql:73-80`.
  The model relies on the ordered source and the successful item loop at
  `server/crates/admin-adapters/src/migration_runner/mod.rs:1541-1614`.
  Progress alone cannot advance the page. Completion clears the compatibility
  cursor at `sql/reducers/migration_orchestrate.sql:130-138`. The model tracks
  the durable checkpoint that remains.
