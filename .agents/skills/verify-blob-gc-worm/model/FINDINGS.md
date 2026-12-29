# Staging cleanup after recovery reaches dead letters

These are source-derived counterexamples at `578bb8e10`. They have not been executed. The full source paths are in [the skill](../SKILL.md).

## Replay can race the final staging deletion

**Potential violation of `NoNeededStagingDeleted`.** The last intent check takes no lock shared with replay. The scheduled lease protects the collector's authority to run. It does not reserve the staging key.

1. Commit a fresh staged upload and interrupt foreground promotion. The transaction creates a recovery item with a limit of 20 attempts (`blob_upload_account.sql:118-135`, `blob_gc.sql:247-263`).
2. Let every copy fail before storing bytes. The worker reports transient failure. The last failure moves the payload to dead letters and deletes the queue row (`promotion.rs:117-130`, `worm.rs:749-769`, `work_queue.sql:604-655`).
3. Once the temporary object is old enough, let collection see only old, positive timestamps. Both checks see no pending or leased item. Pause after the second check and lease validation, before deletion (`gc.rs:39-40,766-792`, `blob_gc.rs:51-82,641-666`).
4. Replay the dead letter and commit. Replay locks the dead letter and inserts a new pending item with the original payload and staging key (`work_queue.sql:832-858,929-950,969-974,158-175`).
5. Resume collection. The store deletes the temporary object without another read (`blob_gc.rs:665-668`). The pending job has lost its source. This sequence needs neither a live reference nor a stale collector lease.

**Regression scenario.** Pause deletion at step 3. Replay before the second read should already cause deferral. Replay after that read must also leave the pending job with intact bytes, or fail closed before accepting a job for a removed key. An additional unlocked read would move the race window.

## A referenced upload can lose its last copy after retry exhaustion

**Conditional violation of `NoLiveCanonicalLoss`.** Repeat steps 1 through 3 with a live reference established after admission and before the failures. Skip replay. Let staging cleanup succeed. The canonical object was never created, the row is still referenced, and staging is gone.

The live-reference check protects the canonical purge (`blob_gc.sql:436-501,938-950`, `blob_gc.rs:363-394`). Temporary cleanup checks only active queue rows for the key (`blob_gc.rs:62-82,660-668`). It checks neither the canonical object nor the dead letter.

**Open precondition.** Accounting is not a live link (`blob_upload_account.sql:106-108,139-150`). The covered functions do not establish whether callers can publish a reference before promotion. Confirm this at the publication boundary before classifying the trace as observed product data loss.

**Regression scenario.** If publication is permitted, keep a real live link through retry exhaustion and the staging age threshold. Require at least one readable copy after collection. If publication is prohibited, identify and test the enforcing guard before refining the environment step.

## W129A Remediation (`10f5fc0e9`)

- `r14h-cr-wkadp` updates `STAGING_INTENT_SQL` (`server/crates/worker-adapters/src/blob_gc.rs:45-54`) and `supervisor/worm.rs` to check `work_items` and `work_dead_letters` in one MVCC snapshot (ignoring `replayed_at`).
- Model synced (`StagingNeeded == Needed \/ job = "dead"`). Live OpenJDK 21 TLC (`BlobGcWorm.cfg`, `MaxGen = 2`): **`RC=0`**, 15,344 generated / 3,549 distinct states, 0 errors.
- Scratch mutation reverting `StagingNeeded == Needed` caught **`RC=12`** (`NoLiveCanonicalLoss`, 1,476 generated / 498 distinct states).
- Residual tradeoff: manual operator purge of an un-replayed DLQ row (`work_queue_dlq_purge(..., p_replayed_only => FALSE)`) still allows staging sweep; `blob_is_held_or_retained` still queries only `work_items`.
