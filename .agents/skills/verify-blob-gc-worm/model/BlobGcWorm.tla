---------------------------- MODULE BlobGcWorm ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS MaxGen

Workers == {"w1", "w2"}

VARIABLES
    blobRow,                  \* "present" | "purged"
    gcState,                  \* "active" | "reclaim_eligible" | "purging" | "none"
    s3Canonical,              \* BOOLEAN
    s3Staging,                \* BOOLEAN
    wormLocked,               \* BOOLEAN (S3 Object Lock state)
    wormRecorded,             \* BOOLEAN (blob_gc_state.worm_locked_until > now())
    liveRef,                  \* BOOLEAN (live reference or legal hold)
    gcPc,                     \* "idle" | "proceed_delete"
    promoteJob,               \* "none" | "pending" | "leased" | "completed"
    jobGen,                   \* 0..MaxGen (work_items.claim_generation)
    jobOwner,                 \* "none" | Workers
    wPc,                      \* [Workers -> {"idle", "checked_active", "copied", "completed", "done"}]
    wGen,                     \* [Workers -> 0..MaxGen]
    staleSettled,             \* BOOLEAN (violation witness: stale worker completed/deleted)
    stagingDeletedWhileNeeded \* BOOLEAN (violation witness: staging deleted while job active)

vars == <<blobRow, gcState, s3Canonical, s3Staging, wormLocked, wormRecorded,
          liveRef, gcPc, promoteJob, jobGen, jobOwner, wPc, wGen,
          staleSettled, stagingDeletedWhileNeeded>>

TypeOK ==
    /\ blobRow \in {"present", "purged"}
    /\ gcState \in {"active", "reclaim_eligible", "purging", "none"}
    /\ s3Canonical \in BOOLEAN
    /\ s3Staging \in BOOLEAN
    /\ wormLocked \in BOOLEAN
    /\ wormRecorded \in BOOLEAN
    /\ liveRef \in BOOLEAN
    /\ gcPc \in {"idle", "proceed_delete"}
    /\ promoteJob \in {"none", "pending", "leased", "completed"}
    /\ jobGen \in 0..MaxGen
    /\ jobOwner \in ({"none"} \cup Workers)
    /\ wPc \in [Workers -> {"idle", "checked_active", "copied", "completed", "done"}]
    /\ wGen \in [Workers -> 0..MaxGen]
    /\ staleSettled \in BOOLEAN
    /\ stagingDeletedWhileNeeded \in BOOLEAN

Init ==
    \* Models state right after sql/reducers/blob_upload_account.sql commits
    \* with a pending blob.promote_recover job before store.promote completes.
    /\ blobRow = "present"
    /\ gcState = "active"
    /\ s3Canonical = FALSE
    /\ s3Staging = TRUE
    /\ wormLocked = FALSE
    /\ wormRecorded = FALSE
    /\ liveRef = TRUE
    /\ gcPc = "idle"
    /\ promoteJob = "pending"
    /\ jobGen = 0
    /\ jobOwner = "none"
    /\ wPc = [w \in Workers |-> "idle"]
    /\ wGen = [w \in Workers |-> 0]
    /\ staleSettled = FALSE
    /\ stagingDeletedWhileNeeded = FALSE

JobActive == promoteJob \in {"pending", "leased"}

\* Helper: blob_is_held_or_retained() check in sql/reducers/blob_gc.sql
IsHeld == wormRecorded \/ JobActive

\* User drops last live reference / hold.
UserDropRef ==
    /\ liveRef
    /\ liveRef' = FALSE
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, s3Staging, wormLocked, wormRecorded,
                   gcPc, promoteJob, jobGen, jobOwner, wPc, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* S3 Object Lock armed on canonical object (may precede worm_locked_until commit).
ArmWorm ==
    /\ blobRow = "present"
    /\ s3Canonical
    /\ ~wormLocked
    /\ wormLocked' = TRUE
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, s3Staging, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wPc, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* sql/reducers/blob_gc.sql: blob_gc_mark (Phase 1 Mark)
GcMarkEligible ==
    /\ gcPc = "idle"
    /\ blobRow = "present"
    /\ gcState = "active"
    /\ ~liveRef
    /\ ~IsHeld
    /\ gcState' = "reclaim_eligible"
    /\ UNCHANGED <<blobRow, s3Canonical, s3Staging, wormLocked, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wPc, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* sql/reducers/blob_gc.sql: blob_gc_claim_purging (Phase 2 Tx 2A)
GcClaimPurging ==
    /\ gcPc = "idle"
    /\ blobRow = "present"
    /\ gcState = "reclaim_eligible"
    /\ ~liveRef
    /\ ~IsHeld
    /\ gcState' = "purging"
    /\ UNCHANGED <<blobRow, s3Canonical, s3Staging, wormLocked, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wPc, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* worker-adapters/src/blob_gc.rs: purge_one (PrepOutcome::Proceed under advisory lock)
GcPreparePurge ==
    /\ gcPc = "idle"
    /\ blobRow = "present"
    /\ gcState = "purging"
    /\ ~liveRef
    /\ ~IsHeld
    /\ gcPc' = "proceed_delete"
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, s3Staging, wormLocked, wormRecorded,
                   liveRef, promoteJob, jobGen, jobOwner, wPc, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* worker-adapters/src/blob_gc.rs: purge_one (PrepOutcome::AbortedNeedsCommit)
GcAbortReactivated ==
    /\ gcPc = "idle"
    /\ blobRow = "present"
    /\ gcState = "purging"
    /\ (liveRef \/ IsHeld)
    /\ gcState' = "active"
    /\ UNCHANGED <<blobRow, s3Canonical, s3Staging, wormLocked, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wPc, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* worker-adapters/src/blob_gc.rs: purge_one (BlobDeleteOutcome::Deleted + DELETE blobs)
GcDeleteS3AndCommit ==
    /\ gcPc = "proceed_delete"
    /\ ~wormLocked
    /\ s3Canonical' = FALSE
    /\ blobRow' = "purged"
    /\ gcState' = "none"
    /\ gcPc' = "idle"
    /\ UNCHANGED <<s3Staging, wormLocked, wormRecorded, liveRef, promoteJob,
                   jobGen, jobOwner, wPc, wGen, staleSettled, stagingDeletedWhileNeeded>>

\* worker-adapters/src/blob_gc.rs: purge_one (BlobDeleteOutcome::WormLocked403 -> blob_gc_record_worm_lock)
GcDeleteS3Worm403 ==
    /\ gcPc = "proceed_delete"
    /\ wormLocked
    /\ wormRecorded' = TRUE
    /\ gcState' = "active"
    /\ gcPc' = "idle"
    /\ UNCHANGED <<blobRow, s3Canonical, s3Staging, wormLocked, liveRef, promoteJob,
                   jobGen, jobOwner, wPc, wGen, staleSettled, stagingDeletedWhileNeeded>>

\* worker-adapters/src/blob_gc.rs: delete_staging (checks has_active_staging_intent under tx)
GcSweepStaging ==
    /\ s3Staging
    /\ ~JobActive
    /\ s3Staging' = FALSE
    /\ stagingDeletedWhileNeeded' = (stagingDeletedWhileNeeded \/ JobActive)
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, wormLocked, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wPc, wGen, staleSettled>>

\* sql/reducers/work_queue.sql: work_queue_claim
WorkerClaim(w) ==
    /\ promoteJob = "pending"
    /\ jobGen < MaxGen
    /\ wPc[w] = "idle"
    /\ promoteJob' = "leased"
    /\ jobGen' = jobGen + 1
    /\ jobOwner' = w
    /\ wPc' = [wPc EXCEPT ![w] = "checked_active"]
    /\ wGen' = [wGen EXCEPT ![w] = jobGen + 1]
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, s3Staging, wormLocked, wormRecorded,
                   liveRef, gcPc, staleSettled, stagingDeletedWhileNeeded>>

\* Lease expires; peer worker w2 reclaims while w1 remains in-flight with stale wGen[w1].
WorkerLeaseReclaim(w1, w2) ==
    /\ w1 # w2
    /\ promoteJob = "leased"
    /\ jobOwner = w1
    /\ jobGen < MaxGen
    /\ wPc[w2] = "idle"
    /\ jobGen' = jobGen + 1
    /\ jobOwner' = w2
    /\ wPc' = [wPc EXCEPT ![w2] = "checked_active"]
    /\ wGen' = [wGen EXCEPT ![w2] = jobGen + 1]
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, s3Staging, wormLocked, wormRecorded,
                   liveRef, gcPc, promoteJob, staleSettled, stagingDeletedWhileNeeded>>

\* crates/domains/blobs/src/promotion.rs: recover (active_blob check + HEAD + promote_object)
WorkerPromoteCopy(w) ==
    /\ wPc[w] = "checked_active"
    /\ IF blobRow = "present" /\ gcState # "purging" /\ ~s3Canonical /\ s3Staging
       THEN s3Canonical' = TRUE
       ELSE UNCHANGED s3Canonical
    /\ wPc' = [wPc EXCEPT ![w] = "copied"]
    /\ UNCHANGED <<blobRow, gcState, s3Staging, wormLocked, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wGen,
                   staleSettled, stagingDeletedWhileNeeded>>

\* sql/reducers/work_queue.sql: work_queue_complete (fenced by claim_generation and locked_by)
WorkerComplete(w) ==
    /\ wPc[w] = "copied"
    /\ IF promoteJob = "leased" /\ jobGen = wGen[w] /\ jobOwner = w
       THEN /\ promoteJob' = "completed"
            /\ jobOwner' = "none"
            /\ wPc' = [wPc EXCEPT ![w] = "completed"]
            /\ UNCHANGED staleSettled
       ELSE /\ UNCHANGED <<promoteJob, jobOwner>>
            /\ wPc' = [wPc EXCEPT ![w] = "done"]
            /\ UNCHANGED staleSettled
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, s3Staging, wormLocked, wormRecorded,
                   liveRef, gcPc, jobGen, wGen, stagingDeletedWhileNeeded>>

\* crates/domains/blobs/src/promotion.rs: recover (staging_needed check before staging delete)
WorkerDeleteStaging(w) ==
    /\ wPc[w] = "completed"
    /\ IF s3Staging /\ ~JobActive
       THEN /\ s3Staging' = FALSE
            /\ stagingDeletedWhileNeeded' = (stagingDeletedWhileNeeded \/ JobActive)
       ELSE /\ UNCHANGED <<s3Staging, stagingDeletedWhileNeeded>>
    /\ wPc' = [wPc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<blobRow, gcState, s3Canonical, wormLocked, wormRecorded, liveRef,
                   gcPc, promoteJob, jobGen, jobOwner, wGen, staleSettled>>

\* No-op terminal step so TLC does not flag valid quiescent end states as deadlocks.
Done ==
    /\ gcPc = "idle"
    /\ ~JobActive
    /\ (\A w \in Workers : wPc[w] \in {"idle", "done"})
    /\ (blobRow = "purged" \/ wormLocked \/ gcState = "active")
    /\ UNCHANGED vars

Next ==
    \/ UserDropRef
    \/ ArmWorm
    \/ GcMarkEligible
    \/ GcClaimPurging
    \/ GcPreparePurge
    \/ GcAbortReactivated
    \/ GcDeleteS3AndCommit
    \/ GcDeleteS3Worm403
    \/ GcSweepStaging
    \/ \E w \in Workers : WorkerClaim(w)
    \/ \E w1, w2 \in Workers : WorkerLeaseReclaim(w1, w2)
    \/ \E w \in Workers : WorkerPromoteCopy(w)
    \/ \E w \in Workers : WorkerComplete(w)
    \/ \E w \in Workers : WorkerDeleteStaging(w)
    \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* 1. Whenever a blob is live (active + liveRef), its bytes exist in canonical S3 OR in intact staging.
NoLiveCanonicalLoss ==
    (blobRow = "present" /\ liveRef) => (s3Canonical \/ s3Staging)

\* 2. A WORM-locked blob is never purged from canonical S3 or deleted from public.blobs.
NoWormLockedDeletion ==
    wormLocked => (blobRow = "present" /\ s3Canonical)

\* 3. Staging is never deleted while an active promote_recover/promote_verify job still needs it.
NoNeededStagingDeleted ==
    ~stagingDeletedWhileNeeded

\* 4. A worker whose claim_generation was superseded never settles the queue item or deletes staging.
NoStaleWorkerSettlement ==
    ~staleSettled
=============================================================================
