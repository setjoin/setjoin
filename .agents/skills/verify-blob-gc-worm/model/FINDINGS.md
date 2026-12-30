# Staging cleanup and replay at `9c6074047`

Source review found no new product violation of the four safety invariants within the [modeled bounds](../SKILL.md#bounds-and-assumptions). The traces below are derived from source. No model or mutation was executed for this sync.

## Corrected model discrepancy

The previous `StagingNeeded` counted a letter only while `job = "dead"`. Replay creates a new item and updates the original letter in place (`sql/reducers/work_queue.sql:934-950,969-974`). Acknowledgement deletes only the work item (`sql/reducers/work_queue.sql:488-494`). Forced replay remains possible after settlement (`sql/reducers/work_queue.sql:843-858`).

Shortest worker trace exposing the mismatch from a fresh digest without pruning

`AdmitUpload → ExhaustRetries → ReplayRecovery → WorkerClaim(1) → WorkerPromoteCopy(1) → WorkerComplete(1) → WorkerDeleteStaging(1)`

The old model allowed the final step to delete staging. The implementation keeps it. `server/crates/worker-adapters/src/blob_gc.rs:45-54` matches the exact staging key and either promotion kind in both tables regardless of `replayed_at`. The worker reads that query at `server/crates/worker-adapters/src/supervisor/worm.rs:852-878` before conditional deletion at `server/crates/domains/blobs/src/promotion.rs:133-143`.

The staged model retains `dlq` across replay and settlement. `PruneReplayed` removes the last matching replayed letter after its retention interval (`sql/reducers/work_queue.sql:1004-1035`). `RemoveStage` observes the letter independently of the guard. The view distinguishes otherwise identical jobs with and without a retained letter. The existing source regression is `staging_intent_includes_dead_letters_even_after_replay` at `server/crates/worker-adapters/src/blob_gc.rs:802-818`.

## Historical findings FIXED at `9c6074047`

Both traces were reported against `578bb8e10`. Commit `10f5fc0e9` introduced the shared query at `server/crates/worker-adapters/src/blob_gc.rs:43-54,75-91` and applied it to worker cleanup at `server/crates/worker-adapters/src/supervisor/worm.rs:852-878`. Each read sees active jobs and dead letters in one snapshot. The final failed attempt inserts the letter and removes the work item atomically (`sql/reducers/work_queue.sql:604-635`).

### FIXED — replay between the final check and deletion

`AdmitUpload → ExhaustRetries → GcListStaging → GcCheckIntent → GcRecheckIntent → ReplayRecovery → GcSweepStaging`

Previously both checks missed the dead letter, so a replay could commit before the object deletion. With the fix, the letter already blocks `GcCheckIntent`. The collector skips a positive first read (`server/crates/domains/blobs/src/gc.rs:788-792`) and rejects a positive recheck before lease validation and deletion (`server/crates/worker-adapters/src/blob_gc.rs:649-676`). The scheduled lease alone does not reserve the staging key.

### FIXED — conditional loss of the last copy after retry exhaustion

`AdmitUpload → AttachReference → ExhaustRetries → GcListStaging → GcCheckIntent → GcRecheckIntent → GcSweepStaging`

If a caller published a reference before successful promotion, the old cleanup could delete its only copy. The same fix blocks both checks while the unreplayed letter exists. The live-reference predicate protects canonical purge separately (`sql/reducers/blob_gc.sql:436-501,938-950`). This historical trace does not establish that a caller actually published such a reference.

## Remaining caller obligations

- Uploaders must use a fresh key and preserve staging through uncertain admission or recovery. Accounting records alone establish no live reference (`sql/reducers/blob_upload_account.sql:103-127`, `config/blob-reference-manifest.json:113-122`). Publishers must ensure a readable copy survives if they link before promotion.
- Operators must verify recovery or another readable copy before explicitly purging an unreplayed letter. `sql/reducers/work_queue.sql:979-1002` permits that override. If the only copy is staged, the conditional sequence is admission, publication, retry exhaustion, explicit purge, old listing, two negative reads and deletion. Normal pruning requires replay. Canonical retention counts pending and leased jobs by digest, excluding letters (`sql/reducers/blob_gc.sql:845-856`).
- Scheduled deletion assumes a valid lease and definite storage outcomes. The caller must reconcile an uncertain commit or a late object operation. The model assumes the store enforces retention while the database records it.

## Prior evidence

`db3dc3f3a` recorded 15,344 generated and 3,549 distinct states with zero errors for the previous model and a failing mutation that removed dead-letter protection. Those counts predate the independent letter state and pruning transition. The staged configuration, deadlock check and scratch mutations still require central verification.
