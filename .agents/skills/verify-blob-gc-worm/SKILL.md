---
name: verify-blob-gc-worm
description: Check blob garbage collection, deferred promotion, object retention and lease fencing. Run when changing upload admission, cleanup, retention or queue settlement and replay.
---

# Verify blob collection, promotion and retention

Last confirmed sync commit: `9c6074047`

Use pstack `/statechart` when changing admission, promotion, lease fencing, retention, replay or cleanup. Read [the findings](model/FINDINGS.md) before interpreting a trace. This marker records source review only. The staged model and mutations await execution.

## Source map

The seven implementation files and the manifest have no changes from `cee7f7a6b` to `9c6074047`. The model previously treated replay as consuming the dead letter. The shared staging query introduced by `10f5fc0e9` still sees that letter after the new job completes. The model now tracks its lifetime independently.

| Source | Covered symbols and boundaries |
| --- | --- |
| `server/crates/domains/blobs/src/gc.rs:39-40,70-82,294-305,455-520,533-558,586-704,766-854` | `DEFAULT_STAGING_TTL`, `env_mode`, `parse_env_mode`, `Deletion::delete`, `BlobGcRunner::{should_stop,deletion,resolve_worm_days,resolve_config,tick_inner,run_live,sweep_abandoned_staging,claim_purging,purge_one}` |
| `server/crates/worker-adapters/src/blob_gc.rs:43-54,57-91,101-111,166-279,281-331,333-507,649-678` | `STAGING_INTENT_SQL`, `GatewayBlobGcStore::{check_lease,begin_delete,staging_intent,verify_worker,run_mark,scan_purging_and_candidates,claim_purging,purge_one,has_active_staging_intent,delete_staging}` |
| `server/crates/domains/blobs/src/promotion.rs:46-145` | `decode`, `while_running`, `fail`, `recover` |
| `server/crates/worker-adapters/src/supervisor/worm.rs:39-76,156-336,620-677,714-788,822-850,852-878` | `record_worm_and_complete`, `WormArmConsumer::handle_item`, `BlobPromoteConsumer::drain`, `PromotionClaim::{stopped,cancelled,active_blob,fail,complete,staging_needed}`, `blob_is_active_not_purging`, `staging_key_still_needed` |
| `sql/reducers/blob_gc.sql:24-33,119-213,219-265,414-503,726-858,863-985,990-1077,1084-1186` | `blob_gc_lock_key`, `blob_gc_reactivate_v2`, `blob_promote_recover_enqueue`, `blob_has_live_reference`, `blob_is_held_or_retained`, `blob_gc_mark`, `blob_gc_claim_purging`, `blob_gc_record_worm_lock` |
| `config/blob-reference-manifest.json:4-101,113-122` | `live_roots` supplies the 16 reference predicates represented by `liveRef`. `blobs_internal` classifies duplicate upload proofs and charges as accounting records. |
| `sql/reducers/blob_upload_account.sql:5-34,61-78,103-137` | `blob_upload_account` serializes admission, records provenance, reactivates the digest and enqueues promotion in one transaction. |
| `sql/reducers/work_queue.sql:104-193,311-361,477-496,585-656,661-748,813-976,979-1002,1004-1035` | `work_enqueue`, `work_queue_claim` (uncapped branch), `work_queue_complete`, `work_queue_fail`, `work_queue_reclaim_expired`, `work_queue_dlq_replay`, `work_queue_dlq_purge` (operator boundary), `prune_work_dead_letters` |

## Properties checked

| Invariant | What a failure means |
| --- | --- |
| `TypeOK` | A value left its bounded domain or the unreplayed failure lost its dead letter. |
| `NoLiveCanonicalLoss` | A referenced row has neither canonical nor staged bytes. |
| `NoWormLockedDeletion` | Storage retention is active but the canonical object or its row disappeared. |
| `NoNeededStagingDeleted` | Cleanup removed staging while recovery, verification or a matching dead letter still required it. |
| `NoStaleWorkerSettlement` | A superseded recovery worker completed the item or removed the temporary bytes. |

## How to run and read results

Use `/statechart` with [the model](model/BlobGcWorm.tla), [configuration](model/BlobGcWorm.cfg) and [view](model/BlobGcWorm.view.mjs). Keep deadlock checking enabled with `Init`, `Next`, the terminal `Done` self-loop and all five checks. Record generated and distinct states, elapsed time and shortest failures. A first failure can mask others.

Inspect these interleavings in the chart.

- Reactivate a purging duplicate. Recovery must leave staging for the delayed verification job. A reclaimed lease goes through pending before a peer takes over. The first worker may finish I/O but cannot settle the second claim.
- Arm storage after purge preparation. A refusal releases the deletion locks before recording retention in a fresh transaction. A mixed-age listing skips the entire key. A staging refusal defers cleanup.
- Exhaust retries and replay. After acknowledgement, compare cleanup with and without `PruneReplayed`. The retained letter alone must block both the worker and collector. Pruning while work is active must leave that work protected.

For each failure, match every action to a read, lock, commit or object operation. Correct impossible transitions with source evidence. Keep the invariant for a reachable failure and request a product regression test. Recheck the source map and view before advancing the marker.

## Bounds and assumptions

- One digest and one fresh, validated staging key. Begin with no row or an unreferenced duplicate. Admission serializes with canonical deletion. The environment may link the admitted upload before promotion. Accounting alone creates no live root.
- Two recovery claims (`MaxGen = 2`) preserve peer takeover. Worker two can also handle one uncontested verification. The previous model already reached 3,549 distinct states. Retain both claims, the pending interval and the two separate staging reads even if the chart exceeds 500 states.
- Only an authorized live pass deletes. A stopped pass performs no further collection. Abstract configuration, grace, cooldown, due times, heartbeat timing and the breaker threshold into outcomes. One listing covers all-old or mixed timestamps.
- Assume valid reducer payloads. Combine the active check, object lookup and successful copy into one step. A separate branch compresses 20 failed attempts with no surviving worker. Replay creates a new item. `dlq` represents any matching letter until the last replayed one ages out. `Held` counts active jobs by digest and recorded retention. `StagingNeeded` also counts letters by exact key.
- Storage honors locks and reports definite outcomes. Retention lasts through the trace. Arm metadata commits only after acknowledged settlement. Other hold and creation-time gates are clear. The model checks safety only.

Multiple uploads, key reuse, quota, permissions, foreground cancellation, orphan and text cleanup, verification retries, competing arm workers, repeated forced replay, manual removal of unreplayed letters, failed commits after deletion, late requests, object versions, clock skew and publication policy are outside these bounds.

## Scratch mutations

Use a fresh scratch copy for each row. Keep the configuration, invariant definitions and independent history observations intact. Require the named failure and inspect its trace.

| Expected failure | Guard removal and witness |
| --- | --- |
| `TypeOK` | Remove `job # "dead"` from `PruneReplayed`. Admit a fresh upload, exhaust retries and prune before replay. The dead state loses its required letter. |
| `NoLiveCanonicalLoss` | In `WorkerComplete` replace `Pc(w) = "ready"` with `Pc(w) \in {"claimed", "ready"}`. Link a fresh upload, claim it, skip copying, acknowledge and delete staging. |
| `NoWormLockedDeletion` | Remove `~wormLocked` from `GcDeleteS3AndCommit`. Prepare a duplicate for deletion and arm storage before deleting. |
| `NoNeededStagingDeleted` | Remove `~StagingNeeded` from `WorkerDeleteStaging`. Complete recovery while delayed verification is pending. |
| `NoNeededStagingDeleted` | Replace `StagingNeeded` with `Needed \/ job = "dead"` to drop protection for replayed letters. Exhaust retries, replay, copy and acknowledge. Delete before pruning. |
| `NoStaleWorkerSettlement` | Remove both `owner = w` and `gen = w` from `Accept`. Let worker one finish copying, reclaim its lease, grant claim two and settle claim one. |
