------------------------ MODULE OfflineSyncConflicts ------------------------
EXTENDS Naturals

\* The six starting points are independent API boundaries. No Rust-to-UI
\* call chain is assumed. File names below use these repository roots:
\* epoch.rs = clients/rust/capability-session/src/epoch.rs
\* session lib.rs = clients/rust/capability-session/src/lib.rs
\* core lib.rs = clients/rust/offline-core/src/lib.rs
\* conflict.rs = clients/rust/offline-core/src/conflict.rs
\* mailLogin.ts, personalSession.ts, personalQueue.ts and personalQueueRecords.ts are in
\* webmail/src/lib/offline/. The remaining UI files are
\* webmail/src/lib/jmap/offline-client.ts
\* webmail/src/routes/drive/conflicts/+page.svelte
\* webmail/src/lib/components/drive/DriveSyncConflictDialog.svelte
\* webmail/src/lib/components/drive/SelectiveSyncSheet.svelte
\* webmail/src/lib/components/drive/DriveApp.svelte

\* epoch.rs:9-17,79-90 and personalSession.ts:157-160,179-205.
\* One successor generation, either the same member or a different member.
CONSTANT Successors
Sessions == {"A1"} \cup Successors
Logins == Sessions \cup {"out"}

VARIABLES
    lane,      \* Boundary selected in Init, with source sites below.
    login,     \* epoch.rs:25-36,108-112 and personalSession.ts:52-65,179-221
    engine,    \* Cached core provenance, session lib.rs:44-49,120-125
    gate,      \* Lease issuance, personalSession.ts:99-115,622-639
    work,      \* Await or queue status, personalSession.ts:694-712,
               \* offline-client.ts:234-253,266-289, personalQueue.ts:313-322,
               \* SelectiveSyncSheet.svelte:84-95,218-235
    access, caller, usedAt, source,
               \* Last successful cache effect, epoch.rs:184-188, core
               \* lib.rs:237-267,298-314, personalQueue.ts:175-197,276-300
    replayAt,  \* Login at last replay decision or stop, offline-client.ts:234-253
    choice,    \* conflict.rs:222-241,315-322,345-351
    tries,     \* Calls for one entry, conflict.rs:325-353
    review,    \* +page.svelte:58-78,91-107,148-178
    recorded,  \* +page.svelte:61-67,127-133,170-173
    applied    \* Decision writes (conflict.rs:345-351) or successful host
               \* applications (+page.svelte:163-175), counted independently.

cache == <<access, caller, usedAt, source>>
mail == <<gate, work, replayAt>>
drive == <<choice, tries, review, recorded, applied>>
vars == <<lane, login, engine, gate, work, access, caller, usedAt, source,
          replayAt, choice, tries, review, recorded, applied>>

TypeOK ==
    /\ lane \in {"native", "issues", "replay", "journal", "page", "selective"}
    /\ login \in Logins
    /\ engine \in Sessions \cup {"empty"}
    /\ gate \in {"active", "waiting", "blocked"}
    /\ work \in {"idle", "reading", "checking", "claimed", "sent", "held", "acked",
                 "saving", "saved", "failed", "loaded"}
    /\ access \in {"none", "read", "edit"}
    /\ caller \in Sessions
    /\ usedAt \in Sessions
    /\ source \in Sessions
    /\ replayAt \in Logins
    /\ choice \in {"absent", "pending", "local", "remote"}
    /\ tries \in 0..2
    /\ review \in {"listed", "open", "running", "returned", "gap", "gapRunning", "gapReturned"}
    /\ recorded \in BOOLEAN
    /\ applied \in 0..2

\* Event samples survive subsequent logout. Durable rows belong to the
\* account (personalQueueRecords.ts:92-95), native handles and confirmed
\* exclusions to an exact lifetime (epoch.rs:158-169, SelectiveSyncSheet.svelte:87).
NoCrossLoginCacheLeak ==
    \/ access = "none"
    \/ /\ caller = usedAt
       /\ IF lane \in {"native", "selective"} THEN source = usedAt
          ELSE source = "A1" /\ usedAt \in {"A1", "A2"}

\* offline-client.ts:269-284,234-253. Only the first login starts this batch.
NoReplayAfterLoginRotation ==
    work \in {"claimed", "sent", "acked"} => replayAt = "A1"

\* conflict.rs:345-351 and +page.svelte:127-133,149-175.
NoDoubleConflictResolution == applied <= 1

\* A warm scoped core (epoch.rs:184-188), an admitted personal lease
\* (personalSession.ts:622-639) with one issue or pending operation
\* (personalQueue.ts:276-327), an empty journal (conflict.rs:291-297),
\* one eligible, matching ThreeWayMerge publication (+page.svelte:48-72,
\* DriveSyncConflictDialog.svelte:37-41), or a first exclusion save in flight.
\* For the sheet, source captures the submitting login before configure
\* (SelectiveSyncSheet.svelte:218-230). Event samples start empty.
MailLane == lane \in {"issues", "replay"}
Init ==
    /\ lane \in {"native", "issues", "replay", "journal", "page", "selective"}
    /\ login = "A1"
    /\ engine = IF lane = "native" THEN login ELSE "empty"
    /\ gate = IF MailLane THEN "active" ELSE "blocked"
    /\ work = IF lane = "selective" THEN "saving" ELSE "idle"
    /\ access = "none" /\ caller = login /\ usedAt = login /\ source = login
    /\ replayAt = login
    /\ choice = "absent" /\ tries = 0
    /\ review = "listed" /\ recorded = FALSE /\ applied = 0

\* epoch.rs:50-54,79-113,171-176. A successful newer install or matching
\* revoke retires both cores. personalSession.ts:99-115,157-160,179-221
\* withdraws registration and lease even on same-member reauthentication.
\* mailLogin.ts:9-22 and DriveApp.svelte:1299-1313 close the sheet on
\* rotation without retagging a submitted save or its cached exclusions.
RotateLogin ==
    /\ (lane = "native" \/ MailLane \/ (lane = "selective" /\ work # "loaded"))
    /\ login = "A1"
    /\ login' \in Successors \cup {"out"}
    /\ engine' = "empty"
    /\ gate' = IF MailLane /\ login' # "out" THEN "waiting" ELSE "blocked"
    /\ UNCHANGED <<lane, work, cache, replayAt, drive>>

\* epoch.rs:142-145,158-169,184-188 checks even a delayed A1 caller.
\* The exclusive borrow encloses lazy creation (session lib.rs:120-125)
\* and a single successful query or edit under the store mutex
\* (core lib.rs:38-44,64-80,163-235,237-267,298-314).
UseScopedCache ==
    /\ lane = "native" /\ login # "out"
    /\ caller' \in {"A1", login}
    /\ caller' = login
    /\ engine' = IF engine = "empty" THEN login ELSE engine
    /\ access' \in {"read", "edit"}
    /\ usedAt' = login /\ source' = engine'
    /\ UNCHANGED <<lane, login, mail, drive>>

\* SelectiveSyncSheet.svelte:206-235. Only fulfillment replaces confirmed.
\* With no previous save, rejection leaves no exclusions to restore.
SettleConfig ==
    /\ lane = "selective" /\ work = "saving"
    /\ work' \in {"saved", "failed"}
    /\ UNCHANGED <<lane, login, engine, gate, cache, replayAt, drive>>

\* SelectiveSyncSheet.svelte:65-107. Sample one live reopening for the same
\* space ID after any outstanding save settles. A miss copies no cached data.
ReopenSheet ==
    /\ lane = "selective" /\ work \in {"saved", "failed"} /\ login # "out"
    /\ work' = "loaded"
    /\ IF work = "saved" /\ login = source
          THEN /\ access' = "read" /\ caller' = login /\ usedAt' = login
          ELSE UNCHANGED <<access, caller, usedAt>>
    /\ UNCHANGED <<lane, login, engine, gate, source, replayAt, drive>>

\* personalSession.ts:167-171,572-575,592-617,622-639,642-655.
\* One protected operation holds the issuance barrier until finally runs.
Busy == work \in {"reading", "checking", "claimed", "sent"}
IssueLease ==
    /\ MailLane /\ gate = "waiting" /\ ~Busy
    /\ gate' = "active"
    /\ UNCHANGED <<lane, login, engine, work, cache, replayAt, drive>>

WithdrawLease ==
    /\ MailLane /\ gate = "active"
    /\ gate' = "blocked"
    /\ UNCHANGED <<lane, login, engine, work, cache, replayAt, drive>>

\* personalSession.ts:642-668,694-716. Capture the active lease and
\* permit withdrawal while a protected scan is outstanding.
ReadIssues ==
    /\ lane = "issues" /\ gate = "active" /\ work = "idle"
    /\ access # "edit"
    /\ work' = "reading"
    /\ UNCHANGED <<lane, login, engine, gate, cache, replayAt, drive>>

\* personalQueue.ts:137-148,276-300, personalQueueRecords.ts:92-95,
\* personalSession.ts:707-712. An empty foreign scan publishes no item.
FinishRead ==
    /\ lane = "issues" /\ work = "reading"
    /\ work' = "idle"
    /\ IF gate = "active" /\ login \in {"A1", "A2"}
          THEN /\ access' = "read" /\ caller' = login
               /\ usedAt' = login /\ source' = "A1"
          ELSE UNCHANGED cache
    /\ UNCHANGED <<lane, login, engine, gate, replayAt, drive>>

\* personalSession.ts:699-712,719-723 and personalQueue.ts:151-165,
\* 175-197,221-223,345-346. One bound handle, current lease and free row.
\* Count submission of the protected mutation, even if its reply is lost.
DiscardIssue ==
    /\ lane = "issues" /\ work = "idle" /\ access = "read"
    /\ gate = "active" /\ caller = login
    /\ access' = "edit" /\ usedAt' = login
    /\ UNCHANGED <<lane, login, engine, mail, caller, source, drive>>

\* offline-client.ts:266-284,321-329, personalSession.ts:70-73,642-655.
\* The one replay worker captures the first login before fresh discovery.
BeginReplay ==
    /\ lane = "replay" /\ login = "A1" /\ gate = "active" /\ work = "idle"
    /\ work' = "checking"
    /\ UNCHANGED <<lane, login, engine, gate, cache, replayAt, drive>>

\* offline-client.ts:80-82,261-280 and personalSession.ts:658-676.
\* A fresh matching discovery, live transport and exact row are assumed
\* on success. Both login and lease must still be current after each await.
Current == login = "A1" /\ gate = "active"

\* offline-client.ts:222-242, personalQueue.ts:175-187,199-223.
\* A successful exclusive claim changes pending to awaiting receipt.
ClaimRow ==
    /\ lane = "replay" /\ work = "checking" /\ Current
    /\ work' = "claimed" /\ replayAt' = login
    /\ UNCHANGED <<lane, login, engine, gate, cache, drive>>

\* offline-client.ts:232-246. A claim alone gives no right to send.
SendRow ==
    /\ lane = "replay" /\ work = "claimed" /\ Current
    /\ work' = "sent" /\ replayAt' = login
    /\ UNCHANGED <<lane, login, engine, gate, cache, drive>>

\* offline-client.ts:245-254, personalQueue.ts:202,339-344.
AcknowledgeRow ==
    /\ lane = "replay" /\ work = "sent" /\ Current
    /\ work' = "acked" /\ replayAt' = login
    /\ UNCHANGED <<lane, login, engine, gate, cache, drive>>

\* offline-client.ts:235-252,275-289, personalQueue.ts:158-164,203-220,
\* 313-322. A retired scan leaves pending work. A claimed row with no
\* usable reply is excluded from subsequent automatic scans.
StopReplay ==
    /\ lane = "replay" /\ work \in {"checking", "claimed", "sent"}
    /\ (~Current \/ work = "sent")
    /\ work' = IF work = "checking" THEN "idle" ELSE "held"
    /\ replayAt' = login
    /\ UNCHANGED <<lane, login, engine, gate, cache, drive>>

\* conflict.rs:90-130,284-297,307-323. Fix one validated divergent
\* base/local/remote triple. Re-detection reuses the entry, including its choice.
StageConflict ==
    /\ lane = "journal" /\ choice = "absent"
    /\ choice' = "pending"
    /\ UNCHANGED <<lane, login, engine, mail, cache, tries, review, recorded, applied>>

\* conflict.rs:259-267,325-352. Two serialized mutable borrows compete
\* over the same scoped, verified copy and both exact reviewed heads.
\* Only Pending stores a choice. A retry may propose either resolution.
ConfirmChoice ==
    /\ lane = "journal" /\ choice # "absent" /\ tries < 2
    /\ tries' = tries + 1
    /\ \E proposed \in {"local", "remote"} :
          CASE choice = "pending" -> /\ choice' = proposed
                                     /\ applied' = applied + 1
            [] choice = proposed -> UNCHANGED <<choice, applied>>
            [] OTHER -> UNCHANGED <<choice, applied>>
    /\ UNCHANGED <<lane, login, engine, mail, cache, review, recorded>>

\* +page.svelte:127-133,145-151. Keep identity and all target fields fixed.
OpenReview ==
    /\ lane = "page" /\ review = "listed" /\ ~recorded /\ applied < 2
    /\ review' = "open"
    /\ UNCHANGED <<lane, login, engine, mail, cache, choice, tries, recorded, applied>>

\* DriveSyncConflictDialog.svelte:112-145, +page.svelte:157-169.
\* A mounted dialog admits only one pending callback.
RequestMerge ==
    /\ lane = "page" /\ review = "open" /\ ~recorded
    /\ review' = "running"
    /\ UNCHANGED <<lane, login, engine, mail, cache, choice, tries, recorded, applied>>

\* +page.svelte:163-175. Environment step: the authorized host applies the
\* requested merge before the awaiting page resumes (even across a null outage).
HostApplies ==
    /\ lane = "page" /\ review \in {"running", "gapRunning"}
    /\ review' = IF review = "running" THEN "returned" ELSE "gapReturned"
    /\ applied' = applied + 1
    /\ UNCHANGED <<lane, login, engine, mail, cache, choice, tries, recorded>>

\* +page.svelte:169-178 and DriveSyncConflictDialog.svelte:142-145.
\* Page-owned AbortController survives transient null queue outages, so a
\* returning merge still records completion even during an outage.
RememberSuccess ==
    /\ lane = "page" /\ review \in {"returned", "gapReturned"}
    /\ recorded' = TRUE
    /\ review' = IF review = "returned" THEN "listed" ELSE "gap"
    /\ UNCHANGED <<lane, login, engine, mail, cache, choice, tries, applied>>

\* +page.svelte:69-72,91-99,145-150,161-175. A null publication hides the
\* dialog (open -> gap) without cancelling an in-flight merge (running ->
\* gapRunning, returned -> gapReturned).
LosePublication ==
    /\ lane = "page" /\ review \in {"listed", "open", "running", "returned"}
    /\ review' = CASE review = "running" -> "gapRunning"
                   [] review = "returned" -> "gapReturned"
                   [] OTHER -> "gap"
    /\ UNCHANGED <<lane, login, engine, mail, cache, choice, tries, recorded, applied>>

\* +page.svelte:91-107,127-133,145-150. Same session and same object.
\* Clearing the outage restores visibility of any in-flight/returning merge.
RestorePublication ==
    /\ lane = "page" /\ review \in {"gap", "gapRunning", "gapReturned"}
    /\ review' = CASE review = "gapRunning" -> "running"
                   [] review = "gapReturned" -> "returned"
                   [] OTHER -> "listed"
    /\ UNCHANGED <<lane, login, engine, mail, cache, choice, tries, recorded, applied>>

\* Model-only stutter for quiescent paths. Logout and withdrawal can
\* still have a pending completion (personalSession.ts:642-655,707-712).
\* Claims left on hold cannot be reclaimed (personalQueue.ts:319-322).
Done ==
    /\ \/ login = "out" /\ work # "saving"
       \/ lane = "selective" /\ work = "loaded"
       \/ MailLane /\ ~Busy
       \/ lane = "journal" /\ tries = 2
       \/ lane = "page" /\ (recorded \/ applied = 2)
    /\ UNCHANGED vars

Next ==
    \/ RotateLogin
    \/ UseScopedCache
    \/ SettleConfig
    \/ ReopenSheet
    \/ IssueLease
    \/ WithdrawLease
    \/ ReadIssues
    \/ FinishRead
    \/ DiscardIssue
    \/ BeginReplay
    \/ ClaimRow
    \/ SendRow
    \/ AcknowledgeRow
    \/ StopReplay
    \/ StageConflict
    \/ ConfirmChoice
    \/ OpenReview
    \/ RequestMerge
    \/ HostApplies
    \/ RememberSuccess
    \/ LosePublication
    \/ RestorePublication
    \/ Done
=============================================================================
