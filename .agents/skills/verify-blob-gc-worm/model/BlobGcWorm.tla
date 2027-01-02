---------------------------- MODULE BlobGcWorm ----------------------------
EXTENDS Naturals

\* Paths are expanded in SKILL.md. One SHA and one validated staging key.
\* worm.rs:630-660, work_queue.sql:340-359. Number the two workers by claim
\* order. Each keeps its original generation even after a peer takes over.
CONSTANT MaxGen
Workers == 1..MaxGen

VARIABLES
    gcState,       \* blob_gc.sql:173-191,953-972,1070-1075; blob_gc.rs:422-440 (absent includes no row)
    canonical,     \* promotion.rs:113-126, blob_gc.rs:422-440
    staging,       \* blob_upload_account.sql:5-7, promotion.rs:137-143, blob_gc.rs:663-676
    liveRef,       \* blob_gc.sql:436-501 (environment's live-root predicate)
    wormLocked,    \* worm.rs:212-237 (store protection)
    wormRecorded,  \* blob_gc.sql:757-767,1124-1148 (unexpired database horizon)
    gcPc,          \* gc.rs:533-556,610-619,663-691,776-814; blob_gc.rs:333-507,649-678
    job,           \* blob_upload_account.sql:121-127, work_queue.sql:342-359,488-494,619-635
    dlq,           \* work_queue.sql:619-635,969-974,1020-1030 (matching letter survives replay)
    verify,        \* blob_gc.sql:194-204, worm.rs:630-675, promotion.rs:133-143
    gen, owner,    \* work_queue.sql:342-347,488-494,741-747
    first, second, \* worm.rs:643-675,772-787, promotion.rs:104-143 (worker continuations)
    staleSettled,  \* history of work_queue.sql:488-494 and promotion.rs:134-143 against original claim
    stagingDeletedWhileNeeded \* history of blob_gc.rs:674 and promotion.rs:142 against blob_gc.rs:45-54

blob == <<gcState, canonical, liveRef, wormLocked, wormRecorded>>
queue == <<job, gen, owner, dlq>>
workers == <<first, second>>
stage == <<staging, stagingDeletedWhileNeeded>>
vars == <<blob, gcPc, queue, verify, workers, stage, staleSettled>>

WorkerStates == {"idle", "claimed", "ready", "cleanup", "done"}
TypeOK ==
    /\ gcState \in {"absent", "active", "eligible", "purging"}
    /\ canonical \in BOOLEAN /\ staging \in BOOLEAN /\ liveRef \in BOOLEAN
    /\ wormLocked \in BOOLEAN /\ wormRecorded \in BOOLEAN
    /\ gcPc \in {"idle", "locked", "denied", "listed", "screened", "cleared",
                 "excluded", "deferred", "stopped"}
    /\ job \in {"new", "pending", "leased", "complete", "dead"}
    /\ dlq \in BOOLEAN /\ (job = "dead" => dlq)
    /\ verify \in {"none", "pending", "leased", "cleanup"}
    /\ gen \in 0..MaxGen /\ owner \in 0..MaxGen
    /\ first \in WorkerStates /\ second \in WorkerStates
    /\ staleSettled \in BOOLEAN /\ stagingDeletedWhileNeeded \in BOOLEAN

\* blob_upload_account.sql:5-14,68-78. Fresh staging before admission,
\* with either a new digest or an old, unreferenced deduplication target.
\* gc.rs:70-81,469-494,507-510,533-556. Only admitted live ticks do work.
Init ==
    /\ gcState \in {"absent", "active"}
    /\ canonical = (gcState = "active") /\ staging = TRUE /\ liveRef = FALSE
    /\ wormLocked = FALSE /\ wormRecorded = FALSE /\ gcPc \in {"idle", "stopped"}
    /\ job = "new" /\ dlq = FALSE /\ verify = "none" /\ gen = 0 /\ owner = 0
    /\ first = "idle" /\ second = "idle"
    /\ staleSettled = FALSE /\ stagingDeletedWhileNeeded = FALSE

\* blob_gc.sql:757-776,845-856 (other retention gates assumed clear).
\* Both predicates see delayed jobs. Only the exact-key staging query also
\* sees dead letters, including replayed ones (blob_gc.rs:45-54, worm.rs:852-878).
JobActive == job \in {"pending", "leased"}
VerifyActive == verify \in {"pending", "leased"}
Needed == JobActive \/ VerifyActive
StagingNeeded == Needed \/ dlq
Held == wormRecorded \/ Needed
Present == gcState # "absent"

\* blob_upload_account.sql:61-78,118-127; blob_gc.sql:147-204,247-263;
\* work_queue.sql:158-175. The SHA advisory lock and row update serialize
\* with Tx 2B, but a rolled-back 403 has already released those locks.
AdmitUpload ==
    /\ job = "new" /\ gcPc # "locked"
    /\ gcState' = "active" /\ job' = "pending"
    /\ verify' = IF gcState = "purging" THEN "pending" ELSE "none"
    /\ UNCHANGED <<canonical, liveRef, wormLocked, wormRecorded, gcPc,
                   gen, owner, dlq, workers, stage, staleSettled>>

\* blob_gc.sql:436-501,938-950. Environment changes one reference.
\* Accounting alone does not create a reference (blob_upload_account.sql:106-108).
AttachReference ==
    /\ job = "pending" /\ gen = 0 /\ gcState = "active" /\ ~liveRef
    /\ staging /\ liveRef' = TRUE
    /\ UNCHANGED <<gcState, canonical, wormLocked, wormRecorded, gcPc,
                   queue, verify, workers, stage, staleSettled>>

\* blob_gc.sql:436-501,938-940. The last live root disappears.
DropReference ==
    /\ liveRef /\ liveRef' = FALSE
    /\ UNCHANGED <<gcState, canonical, wormLocked, wormRecorded, gcPc,
                   queue, verify, workers, stage, staleSettled>>

\* worm.rs:181-201,212-237. A successful store call needs canonical bytes
\* but does not take the database lock. It may race the prepared DELETE.
ArmWorm ==
    /\ Present /\ canonical /\ ~wormLocked /\ wormLocked' = TRUE
    /\ UNCHANGED <<gcState, canonical, liveRef, wormRecorded, gcPc,
                   queue, verify, workers, stage, staleSettled>>

\* worm.rs:47-74,275-300; work_queue.sql:488-494; blob_gc.sql:1115-1148.
\* Only an acknowledged arm claim commits metadata under the SHA lock.
\* A rejected completion rolls back, leaving store protection alone.
RecordArm ==
    /\ Present /\ wormLocked /\ ~wormRecorded /\ gcPc # "locked"
    /\ wormRecorded' = TRUE /\ gcState' = "active"
    /\ UNCHANGED <<canonical, liveRef, wormLocked, gcPc, queue, verify,
                   workers, stage, staleSettled>>

\* gc.rs:597-617; blob_gc.sql:898-899,929-972. After grace, row lock
\* with SKIP LOCKED, try the SHA lock, then recheck references and holds.
GcMarkEligible ==
    /\ gcPc = "idle" /\ gcState = "active" /\ ~liveRef /\ ~Held
    /\ gcState' = "eligible"
    /\ UNCHANGED <<canonical, liveRef, wormLocked, wormRecorded, gcPc,
                   queue, verify, workers, stage, staleSettled>>

\* gc.rs:626-640; blob_gc.rs:281-331; blob_gc.sql:1034-1075.
\* Tx 2A takes the SHA and both row locks after cooldown, then commits.
GcClaimPurging ==
    /\ gcPc = "idle" /\ gcState = "eligible" /\ ~liveRef /\ ~Held
    /\ gcState' = "purging"
    /\ UNCHANGED <<canonical, liveRef, wormLocked, wormRecorded, gcPc,
                   queue, verify, workers, stage, staleSettled>>

\* gc.rs:644-650,831-833; blob_gc.rs:57-73,333-420.
\* Tx 2B re-reads under READ COMMITTED after the SHA lock and FOR UPDATE
\* on both rows. Assume a valid schedule lease. Hold through store I/O.
GcPreparePurge ==
    /\ gcPc = "idle" /\ gcState = "purging" /\ ~liveRef /\ ~Held
    /\ gcPc' = "locked"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* blob_gc.rs:388-401,415-418; blob_gc.sql:901-927,1055-1064.
GcAbortReactivated ==
    /\ gcPc = "idle" /\ gcState \in {"eligible", "purging"} /\ (liveRef \/ Held)
    /\ gcState' = "active"
    /\ UNCHANGED <<canonical, liveRef, wormLocked, wormRecorded, gcPc,
                   queue, verify, workers, stage, staleSettled>>

\* gc.rs:294-305; blob_gc.rs:422-440. Successful object and row removal.
GcDeleteS3AndCommit ==
    /\ gcPc = "locked" /\ ~wormLocked
    /\ canonical' = FALSE /\ gcState' = "absent" /\ gcPc' = "idle"
    /\ UNCHANGED <<liveRef, wormLocked, wormRecorded, queue, verify,
                   workers, stage, staleSettled>>

\* blob_gc.rs:442-453. Roll back before opening the recording transaction.
GcDeleteS3Worm403 ==
    /\ gcPc = "locked" /\ wormLocked /\ gcPc' = "denied"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* blob_gc.rs:446-500; blob_gc.sql:1115-1148. Fresh lease check and SHA
\* lock, real retention horizon or fallback of at least one day.
GcRecord403 ==
    /\ gcPc = "denied" /\ Present
    /\ gcState' = "active" /\ wormRecorded' = TRUE /\ gcPc' = "idle"
    /\ UNCHANGED <<canonical, liveRef, wormLocked, queue, verify,
                   workers, stage, staleSettled>>

\* gc.rs:455-458,537-543,610-613,646-649,663-691,782-791;
\* blob_gc.rs:502-505. Budget/cancellation or the threshold error on
\* a rolled-back purge ends this tick before any further cleanup.
GcStop ==
    /\ gcPc \in {"idle", "locked", "listed", "screened"} /\ gcPc' = "stopped"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* gc.rs:766-791. One listing for the validated prefix. Even one unknown
\* or recent timestamp excludes all copies of the key. Otherwise the set
\* admits it once. Collapse duplicate times into a set, with cutoff 1,
\* unknown 0 and recent 2. Pre-admission staging is assumed fresh.
GcListStaging ==
    /\ gcPc = "idle" /\ staging /\ job # "new"
    /\ \E times \in {{1}, {0, 1}, {1, 2}} :
           gcPc' = IF \A t \in times : t > 0 /\ t <= 1
                   THEN "listed" ELSE "excluded"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* gc.rs:766-792; blob_gc.rs:45-54,75-91,649-661. All observations old and
\* positive, committed first intent read covering both work_items and
\* work_dead_letters (single MVCC snapshot), budget still available.
GcCheckIntent ==
    /\ gcPc = "listed" /\ ~StagingNeeded
    /\ gcPc' = "screened"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* blob_gc.rs:45-54,668-673. The second read checks both work_items and
\* work_dead_letters in one snapshot, blocking deletion while a DLQ row exists.
GcRecheckIntent ==
    /\ gcPc = "screened" /\ ~StagingNeeded /\ gcPc' = "cleared"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* blob_gc.rs:669-676; gc.rs:792-815. Reappearing intent, error or
\* staging Object Lock refusal is deferred and reported, never counted.
GcDeferStaging ==
    /\ gcPc \in {"listed", "screened", "cleared"} /\ gcPc' = "deferred"
    /\ UNCHANGED <<blob, queue, verify, workers, stage, staleSettled>>

\* blob_gc.rs:674-676, promotion.rs:140-143. Observe jobs and letters at
\* actual deletion independently of the earlier exact-key check.
RemoveStage ==
    /\ staging' = FALSE
    /\ stagingDeletedWhileNeeded' =
        (stagingDeletedWhileNeeded \/ (staging /\ (JobActive \/ VerifyActive \/ dlq)))

\* gc.rs:794-798; blob_gc.rs:673-676. No third database read.
GcSweepStaging ==
    /\ gcPc = "cleared" /\ RemoveStage /\ gcPc' = "stopped"
    /\ UNCHANGED <<blob, queue, verify, workers, staleSettled>>

\* worm.rs:630-675,714-731. Each slot is one captured recovery claim.
Pc(w) == IF w = 1 THEN first ELSE second
Move(w, p) ==
    /\ first' = IF w = 1 THEN p ELSE first
    /\ second' = IF w = 2 THEN p ELSE second

\* work_queue.sql:340-359; worm.rs:630-658. Due pending row, FOR UPDATE
\* SKIP LOCKED. Worker two can also service the single verification job.
WorkerClaim(w) ==
    /\ job = "pending" /\ gen < MaxGen /\ w = gen + 1 /\ Pc(w) = "idle"
    /\ (w = 1 \/ verify \in {"none", "pending"})
    /\ job' = "leased" /\ gen' = gen + 1 /\ owner' = w /\ Move(w, "claimed")
    /\ UNCHANGED <<blob, gcPc, dlq, verify, stage, staleSettled>>

\* work_queue.sql:677-685,740-748. Reap an expired lease below the
\* attempt limit. Only the next claim advances the generation.
WorkerLeaseReclaim ==
    /\ job = "leased" /\ gen < MaxGen
    /\ job' = "pending" /\ owner' = 0
    /\ UNCHANGED <<blob, gcPc, gen, dlq, verify, workers, stage, staleSettled>>

\* promotion.rs:46-69,97-131; worm.rs:726-746,822-849. Valid recovery
\* or verification payload only. Inactive skips storage, HEAD hit skips
\* copy, HEAD miss requires an intact source and a successful copy.
PrepareBytes ==
    /\ (gcState \in {"absent", "purging"} \/ canonical \/ staging)
    /\ canonical' = (canonical \/ (gcState \in {"active", "eligible"} /\ staging))

\* promotion.rs:72-86,110-135. Before loss is observed a stale worker
\* can still finish object I/O. The queue decides settlement separately.
WorkerPromoteCopy(w) ==
    /\ Pc(w) = "claimed" /\ PrepareBytes /\ Move(w, "ready")
    /\ UNCHANGED <<gcState, liveRef, wormLocked, wormRecorded, gcPc,
                   queue, verify, stage, staleSettled>>

\* work_queue.sql:477-495; worm.rs:772-783; promotion.rs:133-136.
\* One fixed recovery item ID. No wall-clock expiry test at completion.
Accept(w) == job = "leased" /\ owner = w /\ gen = w

WorkerComplete(w) ==
    /\ Pc(w) = "ready"
    /\ IF Accept(w)
       THEN /\ job' = "complete" /\ owner' = 0 /\ Move(w, "cleanup")
            /\ staleSettled' = (staleSettled \/ job # "leased" \/ owner # w \/ gen # w)
       ELSE /\ UNCHANGED <<job, owner, staleSettled>> /\ Move(w, "done")
    /\ UNCHANGED <<blob, gcPc, gen, dlq, verify, stage>>

\* promotion.rs:133-143; worm.rs:785-787,852-878. Completion removes
\* only the work item. A sibling or retained letter still blocks cleanup.
WorkerDeleteStaging(w) ==
    /\ Pc(w) = "cleanup"
    /\ IF ~StagingNeeded /\ staging
       THEN /\ RemoveStage
            /\ staleSettled' = (staleSettled \/ job # "complete" \/ gen # w)
       ELSE UNCHANGED <<stage, staleSettled>>
    /\ Move(w, "done")
    /\ UNCHANGED <<blob, gcPc, queue, verify>>

\* blob_gc.sql:194-204; work_queue.sql:340-359; worm.rs:630-658.
\* After its delay the sibling uses worker two without a second reclaim.
VerifyClaim ==
    /\ verify = "pending" /\ second \in {"idle", "done"}
    /\ verify' = "leased"
    /\ UNCHANGED <<blob, gcPc, queue, workers, stage, staleSettled>>

\* promotion.rs:104-136; worm.rs:772-783; work_queue.sql:488-494.
\* Successful uncontested verification and acknowledged queue deletion.
VerifyComplete ==
    /\ verify = "leased" /\ PrepareBytes /\ verify' = "cleanup"
    /\ UNCHANGED <<gcState, liveRef, wormLocked, wormRecorded, gcPc,
                   queue, workers, stage, staleSettled>>

\* promotion.rs:137-143; worm.rs:852-878. Recovery or DLQ may still need this key.
VerifyCleanup ==
    /\ verify = "cleanup" /\ verify' = "none"
    /\ IF ~StagingNeeded /\ staging THEN RemoveStage ELSE UNCHANGED stage
    /\ UNCHANGED <<blob, gcPc, queue, workers, staleSettled>>

\* blob_gc.sql:253-261; promotion.rs:119-130; worm.rs:749-769;
\* work_queue.sql:604-635,638-655. Separate path with no in-flight
\* claims. Compress twenty failed copies through the final dead letter.
\* The old ID is gone, so no generation survives for the next item.
ExhaustRetries ==
    /\ job = "pending" /\ gen = 0 /\ verify = "none"
    /\ gcState = "active" /\ ~canonical /\ staging
    /\ job' = "dead" /\ dlq' = TRUE
    /\ UNCHANGED <<blob, gcPc, gen, owner, verify, workers, stage, staleSettled>>

\* work_queue.sql:832-858,929-950,969-974,158-175. First replay with no
\* conflicting item locks the dead letter, reusing the payload on a new ID.
\* Replay stamps the letter without removing it or checking the object.
ReplayRecovery ==
    /\ job = "dead" /\ job' = "pending"
    /\ UNCHANGED <<blob, gcPc, gen, owner, dlq, verify, workers, stage, staleSettled>>

\* work_queue.sql:1004-1035. After the retention interval, prune the last
\* matching replayed letter. An unreplayed failure still protects staging.
PruneReplayed ==
    /\ dlq /\ job # "dead" /\ dlq' = FALSE
    /\ UNCHANGED <<blob, gcPc, job, gen, owner, verify, workers, stage, staleSettled>>

\* Model-only stutter at the end of a bounded pass (gc.rs:679-703,
\* promotion.rs:133-145). A replay with neither copy can only report
\* copy failure (promotion.rs:117-130), beyond the explicit claim bound.
Done ==
    /\ gcPc \in {"stopped", "excluded", "deferred"}
    /\ \/ (~Needed /\ verify = "none" /\ first \in {"idle", "done"} /\ second \in {"idle", "done"})
       \/ (gcState \in {"active", "eligible"} /\ ~canonical /\ ~staging /\ ~dlq
           /\ verify = "none" /\ second \in {"idle", "done"}
           /\ ((job = "complete" /\ first = "claimed")
               \/ (job = "leased" /\ Pc(owner) = "claimed")))
    /\ UNCHANGED vars

Next ==
    \/ AdmitUpload
    \/ AttachReference
    \/ DropReference
    \/ ArmWorm
    \/ RecordArm
    \/ GcMarkEligible
    \/ GcClaimPurging
    \/ GcPreparePurge
    \/ GcAbortReactivated
    \/ GcDeleteS3AndCommit
    \/ GcDeleteS3Worm403
    \/ GcRecord403
    \/ GcStop
    \/ GcListStaging
    \/ GcCheckIntent
    \/ GcRecheckIntent
    \/ GcDeferStaging
    \/ GcSweepStaging
    \/ \E w \in Workers : WorkerClaim(w)
    \/ WorkerLeaseReclaim
    \/ \E w \in Workers : WorkerPromoteCopy(w)
    \/ \E w \in Workers : WorkerComplete(w)
    \/ \E w \in Workers : WorkerDeleteStaging(w)
    \/ VerifyClaim
    \/ VerifyComplete
    \/ VerifyCleanup
    \/ ExhaustRetries
    \/ ReplayRecovery
    \/ PruneReplayed
    \/ Done

NoLiveCanonicalLoss == (Present /\ liveRef) => (canonical \/ staging)
NoWormLockedDeletion == wormLocked => (Present /\ canonical)
NoNeededStagingDeleted == ~stagingDeletedWhileNeeded
NoStaleWorkerSettlement == ~staleSettled
=============================================================================
