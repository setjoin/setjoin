---
name: verify-blob-gc-worm
description: Formally verify Setjoin Blob Mark-and-Sweep GC, deferred staging promotion, WORM retention 403 recovery, and WorkQueue claim-generation fencing. Use when editing gc.rs, promotion.rs, worker-adapters blob_gc.rs/worm.rs, blob_gc.sql, blob_upload_account.sql, or work_queue.sql settlement logic.
---

# Verify Blob GC + Deferred Promotion + WORM Fencing

Checks every interleaving of Mark-and-Sweep garbage collection, S3 Object Lock (WORM) arming/403 recovery, deferred staging promotion, and two competing promotion workers (`w1`, `w2`) experiencing lease expiration and peer reclaim.

## When to run

Run this check whenever a change touches any covered file below:

- `server/crates/domains/blobs/src/gc.rs` — `BlobGcRunner::run_live`, `sweep_abandoned_staging`, `purge_one`
- `server/crates/worker-adapters/src/blob_gc.rs` — `GatewayBlobGcStore::purge_one`, `has_active_staging_intent`, `delete_staging`
- `server/crates/domains/blobs/src/promotion.rs` — `recover`
- `server/crates/worker-adapters/src/supervisor/worm.rs` — `record_worm_and_complete`, `WormArmConsumer::handle_item`, `PromotionClaim`
- `sql/reducers/blob_gc.sql` — `blob_gc_mark`, `blob_gc_claim_purging`, `blob_gc_record_worm_lock`, `blob_gc_reactivate_v2`, `blob_is_held_or_retained`
- `sql/reducers/blob_upload_account.sql` — `blob_upload_account`
- `sql/reducers/work_queue.sql` — `work_queue_complete`

**Last confirmed sync commit:** `ef67355a4793c523b34282181f63351cd976aae1`

Advance the sync commit only after confirming that `model/BlobGcWorm.tla` still describes the indivisible steps in the covered files at the new commit.

## Properties checked

1. **`NoLiveCanonicalLoss`:** Whenever a blob row is present with a live reference, its bytes exist in canonical S3 or in intact upload staging. *(User harm: silent data loss of an uploaded attachment or message body.)*
2. **`NoWormLockedDeletion`:** A blob protected by S3 Object Lock is never deleted from canonical S3 or removed from `public.blobs`. *(User harm: compliance/retention breach and irreversible evidence loss.)*
3. **`NoNeededStagingDeleted`:** Upload staging (`tmp/blob-upload/*`) is never deleted while a `pending` or `leased` `blob.promote_recover` / `blob.promote_verify` job still needs it. *(User harm: deferred promotion loses its only copy of the bytes.)*
4. **`NoStaleWorkerSettlement`:** A promotion worker whose `claim_generation` was superseded by a peer reclaim never completes the queue row or deletes staging. *(User harm: double-settlement or premature staging deletion while the active owner still copies.)*

## How to run

Run the TLA+ model at `.agents/skills/verify-blob-gc-worm/model/BlobGcWorm.tla` (with `BlobGcWorm.cfg` and `BlobGcWorm.view.mjs`) using the pstack `/statechart` skill.

Read every result with `/statechart`:
- On pass, inspect the Mermaid state chart and confirm state count and checked invariants.
- On failure, read the shortest counterexample path in plain words and replay each action against the real Rust/SQL code before deciding whether the code or the model is wrong.

## Bounds and assumptions

- Single canonical blob (`sha`) and its single staging object (`tmp/blob-upload/<op>`).
- Two promotion workers (`w1`, `w2`) with `MaxGen = 2` (covers one lease expiry and peer reclaim).
- Models PostgreSQL's `pg_advisory_xact_lock(blob_gc_lock_key(sha))` as making `blob_gc_reactivate_v2` / `blob_gc_claim_purging` / `purge_one` checks mutually exclusive with `object.delete()`.
- **Not covered:** multi-blob batching, clock-skew across DB and S3, partial S3 multipart uploads, `orphaned_message_blobs` raw-ref cleanup, network timeouts leaving an ambiguous S3 DELETE outcome after `Tx 2B` rollback, and SQL privilege/RLS misconfiguration (covered separately by `sql/tests/` pgTAP suites).

## Reading failures: real bug vs modeling error

1. **Modeling error:** an action in `BlobGcWorm.tla` permits an interleaving that a real PostgreSQL lock, `FOR UPDATE`, `CHECK` constraint, or `UNIQUE` index already forbids. Tighten the model guard to match the exact lock/SQL statement, cite the `file:line`, and re-run.
2. **Real bug:** every step in the counterexample matches an allowed execution in the covered Rust/SQL code. Keep the invariant unchanged, write a regression test reproducing the exact step sequence against the real code, and report the counterexample clearly.

## Updating the model

When an intentional design change modifies GC state transitions, promotion settlement, or WORM locking:
1. Update the matching action(s) and comments in `model/BlobGcWorm.tla` (and labels in `model/BlobGcWorm.view.mjs`).
2. Verify each safety invariant can still catch a real break by temporarily removing the guarding check in a scratch copy and confirming `/statechart` reports a violation.
3. Re-run `/statechart` on the updated model and only then advance **Last confirmed sync commit** above.
