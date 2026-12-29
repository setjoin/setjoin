---
name: verify-blob-gc-worm
description: Check blob garbage collection, deferred promotion, object retention and lease fencing. Run when changing upload admission, cleanup, retention or queue settlement and replay.
---

# Verify blob collection, promotion and retention

Last confirmed sync commit: `4bb53b4d7`

This is a source sync. The seven files are identical at `c14fa3552`. Central verification is pending. Read [the suspected failures](model/FINDINGS.md) before interpreting a result.

## When to run

Use the pstack `/statechart` skill when changing any of these functions. The model cites the unique basenames below.

| Source | Covered functions and boundaries |
| --- | --- |
| `server/crates/domains/blobs/src/gc.rs:70-81,294-304,455-555,586-703,766-854` | `env_mode`, `parse_env_mode`, `Deletion::delete`, `BlobGcRunner::{should_stop,deletion,resolve_worm_days,resolve_config,tick_inner,run_live,sweep_abandoned_staging,claim_purging,purge_one}` |
| `server/crates/worker-adapters/src/blob_gc.rs:44-83,158-200,207-243,273-499,641-669` | `GatewayBlobGcStore::{check_lease,begin_delete,staging_intent,run_mark,scan_purging_and_candidates,claim_purging,purge_one,has_active_staging_intent,delete_staging}` |
| `server/crates/domains/blobs/src/promotion.rs:46-145` | `decode`, `while_running`, `fail`, `recover` |
| `server/crates/worker-adapters/src/supervisor/worm.rs:39-76,156-311,620-675,714-787,822-883` | `record_worm_and_complete`, `WormArmConsumer::handle_item`, `BlobPromoteConsumer::drain`, `PromotionClaim::{stopped,cancelled,active_blob,fail,complete,staging_needed}`, `blob_is_active_not_purging`, `staging_key_still_needed` |
| `sql/reducers/blob_gc.sql:24-33,119-265,414-503,726-858,863-985,990-1077,1084-1148` | `blob_gc_lock_key`, `blob_gc_reactivate_v2`, `blob_promote_recover_enqueue`, `blob_has_live_reference`, `blob_is_held_or_retained`, `blob_gc_mark`, `blob_gc_claim_purging`, `blob_gc_record_worm_lock` |
| `sql/reducers/blob_upload_account.sql:5-22,61-78,118-135` | `blob_upload_account` admission, reactivation and durable enqueue |
| `sql/reducers/work_queue.sql:158-193,340-359,477-496,604-656,677-748,813-974` | `work_enqueue`, `work_queue_claim`, `work_queue_complete`, `work_queue_fail`, `work_queue_reclaim_expired`, `work_queue_dlq_replay` |

## Changes since `ef67355a4793c523b34282181f63351cd976aae1`

Only two files changed across five commits.

- `bcae9af56` trips the circuit breaker on the threshold error itself. Further sweeps stop even on the last purge in a batch (`gc.rs:663-691`).
- `1c4e97316` rejects unsupported retention modes, checks the budget before and after marking, and rejects unexpected promotion kinds (`gc.rs:469-494,533-555,610-613`, `promotion.rs:46-49,104-107`).
- `fc6d0c591` reports a staging retention refusal as deferred work (`gc.rs:799-815`).
- `f53a3fb3a` excludes the entire key on any unknown or recent timestamp and processes eligible duplicates once (`gc.rs:776-791`).
- `979845ca5` rejects unreadable mode settings before database fallback (`gc.rs:70-81,507-510,861-870`).

The previous model also left its stale-settlement flag unchanged on every path, skipped the pending interval after lease reclamation and combined separate transactions on a retention refusal. This model records the actual side effects against the original claim and splits those boundaries.

## Properties checked

`TypeOK` checks every state against the bounded domains.

| Invariant | Property | User harm if violated |
| --- | --- | --- |
| `NoLiveCanonicalLoss` | A referenced blob with a database row has stored bytes or an intact temporary copy. | An attachment or message body can disappear. |
| `NoWormLockedDeletion` | While storage enforces retention, both the canonical bytes and database row survive. | An organization can lose retained evidence. |
| `NoNeededStagingDeleted` | Neither cleanup path deletes temporary bytes while matching recovery or verification work is pending or leased. | A retry can lose its only source. |
| `NoStaleWorkerSettlement` | A superseded recovery claim cannot complete the item or remove its temporary bytes. | A former worker can cancel its replacement's work or destroy its input. |

## How to run and read results

Use `/statechart` with [the model](model/BlobGcWorm.tla), [configuration](model/BlobGcWorm.cfg) and [view](model/BlobGcWorm.view.mjs). Check `Init`, `Next`, `TypeOK` and all four invariants. Record state counts, elapsed time and the shortest failing traces. A first failure can stop exploration before other properties or enum values have been exercised.

Check for a fresh upload, reactivation while purging with both jobs, a rejected first worker after peer takeover, a storage lock before its database record, rollback followed by a new recording transaction, mixed listing times, deferred cleanup and replay between the second check and deletion. Inspect both claim numbers and both worker positions in the chart.

For each failure, match every transition to the cited read, lock, commit or object operation. A lock that spans the entire alleged race or an impossible input indicates a modeling error. Correct the transition and cite the evidence. If the sequence is allowed, keep the invariant, record the trace and request a product regression test. Check caller assumptions separately, especially whether a live reference can exist before a successful copy.

## Bounds and assumptions

- One digest, one validated temporary key, two worker slots and two explicit recovery claims (`MaxGen = 2`). The second worker can run one uncontested delayed verification. The queue reaper returns an expired lease to pending before a new claim increments its generation.
- Start with fresh staging and either no row or an unreferenced stored duplicate. Admission serializes with canonical deletion. A separate environment step can add a reference before promotion. The upload charge alone provides no reference.
- Only a live, authorized collection pass can delete. Refused or inactive runs start stopped. The model abstracts configuration parsing, elapsed grace, cooldown, due times, heartbeat timing and the breaker threshold into outcomes. One staging listing represents all old timestamps or a mix with an unknown or recent timestamp. A stopped pass performs no further collection.
- Assume valid reducer-generated recovery and verification payloads. Other kinds fail decoding or are outside the consumer's claim filter. Treat active-check, object lookup and successful copy as one worker step. A separate branch compresses all 20 failed attempts into a dead letter with no worker still running. Replay creates a fresh item with the same key.
- Storage honors object locks and reports definite outcomes. Retention remains in force through the trace. Only acknowledged arm settlement commits metadata. Other legal holds and the creation-time retention window are assumed clear. The model checks safety, with no progress guarantee.

## What is not covered

Multiple digests, key reuse by unrelated uploads, quota and permissions, foreground promotion cancellation, orphan and extracted-text cleanup, retries of the verification sibling, competing arm workers, failed commits after successful deletion, late requests after timeout, object versions, clock skew and the callers that publish references are outside these bounds.

## Updating and challenging the model

Compare the seven files from the sync commit forward. Update transition boundaries, guards, citations, the view and the configuration together. Advance the sync marker only after checking source correspondence. Keep execution evidence separate.

Use a fresh scratch copy per mutation. Preserve all invariants and history observations. If an existing failure stops exploration, compare the original and mutant on the same diagnostic branch without `ExhaustRetries`. Keep the full configuration as the authoritative run.

| Expected failure | Scratch change |
| --- | --- |
| `NoLiveCanonicalLoss` | In `PrepareBytes`, leave the stored copy missing on a successful recovery miss. Let a linked upload complete and clean up. |
| `NoWormLockedDeletion` | Drop the storage lock guard in `GcDeleteS3AndCommit`. Arm retention after preparation. |
| `NoNeededStagingDeleted` | Remove the sibling check in `WorkerDeleteStaging`. Finish recovery with delayed verification pending. |
| `NoStaleWorkerSettlement` | Make `Accept` test only leased status. Let the first worker complete after the peer claims generation two. |
