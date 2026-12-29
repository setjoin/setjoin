------------------------- MODULE BackupClusterAgent -------------------------
EXTENDS Naturals

\* Paths below are relative to server/crates. Each lane is an independent
\* entry point, with one initial state per lane. No shared product lock.
\* domains/agent/src/agent_memory_tenant_fence_guard.rs:139-155,389-397
CONSTANT Expiry

VARIABLES
    \* Scenario selector for the entry points cited with each group below.
    lane,
    \* backup/src/restore.rs:223-293 and backup/src/worker.rs:247-397,648-695
    \* a and b are program positions. job is the persisted backup status.
    \* backupLock identifies the engine holding the direct-DSN advisory lock.
    a, b, job, backupLock,
    \* backup/src/restore_drill_guard.rs:115-143 and backup/src/recovery.rs:122-132
    registered, pointTime, approved,
    \* boot/src/lib.rs:195-216 and boot/src/startup_guard.rs:140-154
    head, binary, generationOK, admitted,
    \* domains/agent/src/agent_memory_tenant_fence_guard.rs:159-203,282-305,355-363,389-397
    resident, revoked, clock,
    \* domains/agent/src/agent_memory_tenant_fence_guard.rs:121-133,323-363,398-405
    caller, rowTenant, sample, disclosed,
    \* protocols/federation/src/receiver.rs:195-227,308-352,370-382
    \* Count calls and actual applications separately from acknowledgements.
    attempts, seq, cursor, applications, reply,
    \* protocols/federation/src/oidc_nonce_replay_guard.rs:85-92,294-316,373-386,391-424
    \* imported records prior consumption elsewhere. Count local successes.
    spent, imported, calls, sessions

Workers == <<a, b, job, backupLock>>
Upgrade == <<registered, pointTime, approved>>
Boot == <<head, binary, generationOK, admitted>>
Memory == <<resident, revoked, clock, caller, rowTenant, sample, disclosed>>
Peer == <<attempts, seq, cursor, applications, reply>>
Login == <<spent, imported, calls, sessions>>
vars == <<lane, Workers, Upgrade, Boot, Memory, Peer, Login>>

Lanes == {"restore", "backup", "upgrade", "boot", "memory", "peer", "login"}
RestorePositions == {"new", "locked", "clear", "writing", "refused", "finished"}
BackupPositions == {"new", "locked", "scanning", "ready", "publishing", "finished", "lost"}

TypeOK ==
    /\ lane \in Lanes
    /\ {a, b} \subseteq (IF lane = "backup" THEN BackupPositions ELSE RestorePositions)
    /\ job \in {"pending", "running", "completed"}
    /\ backupLock \in 0..2
    /\ {registered, approved, generationOK, admitted} \subseteq BOOLEAN
    /\ {head, binary, pointTime} \subseteq 0..2
    /\ {resident, revoked, disclosed, spent, imported} \subseteq BOOLEAN
    /\ {caller, rowTenant} \subseteq 0..2
    /\ clock \in 1..Expiry
    /\ sample \in 0..Expiry
    /\ attempts \in 0..3
    /\ {seq, cursor} \subseteq 0..2
    /\ applications \in 0..attempts
    /\ reply \in {"none", "applied", "duplicate", "gap"}
    /\ calls \in 0..2
    /\ sessions \in 0..calls

\* Independent starting cuts using the declarations' source ranges above.
\* One pending run, no live restore, no preflight or probe yet (zero heads).
\* Successful reviewed write at second 1, one issued ticket, empty inbox.
Init ==
    /\ lane \in Lanes
    /\ a = "new" /\ b = "new" /\ job = "pending" /\ backupLock = 0
    /\ registered = FALSE /\ pointTime = 0 /\ approved = FALSE
    /\ head = 0 /\ binary = 0 /\ generationOK = FALSE /\ admitted = FALSE
    /\ resident = TRUE /\ revoked = FALSE /\ clock = 1
    /\ caller = 0 /\ rowTenant = 0 /\ sample = 0 /\ disclosed = FALSE
    /\ attempts = 0 /\ seq = 0 /\ cursor = 0 /\ applications = 0 /\ reply = "none"
    /\ spent = FALSE /\ imported = FALSE /\ calls = 0 /\ sessions = 0

\* Two independent calls to backup/src/restore.rs:224 or backup/src/worker.rs:245.
Position(i) == IF i = 1 THEN a ELSE b
Move(i, p) ==
    /\ a' = IF i = 1 THEN p ELSE a
    /\ b' = IF i = 2 THEN p ELSE b

\* backup/src/restore.rs:10-11,224-242,253-263. The transaction lock
\* spans the empty-slot check and insert, never the subsequent copies.
Held == {a, b} \cap {"locked", "clear"} # {}
TakeRestoreLock ==
    /\ lane = "restore" /\ ~Held
    /\ \E i \in 1..2 : Position(i) = "new" /\ Move(i, "locked")
    /\ UNCHANGED <<lane, job, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/restore.rs:233-242,260-263. A busy slot rolls back the claim.
CheckRestoreSlot ==
    /\ lane = "restore"
    /\ \E i \in 1..2 :
        /\ Position(i) = "locked"
        /\ Move(i, IF "writing" \in {a, b} THEN "refused" ELSE "clear")
    /\ UNCHANGED <<lane, job, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/restore.rs:243-258,441-464. A committed running row stands
\* for the caller's right to write until finish_job commits.
CommitRestore ==
    /\ lane = "restore"
    /\ \E i \in 1..2 : Position(i) = "clear" /\ Move(i, "writing")
    /\ UNCHANGED <<lane, job, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/restore.rs:267-292. Both terminal statuses release the slot.
FinishRestore ==
    /\ lane = "restore"
    /\ \E i \in 1..2 : Position(i) = "writing" /\ Move(i, "finished")
    /\ UNCHANGED <<lane, job, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/worker.rs:247-251, worker/publisher.rs:33-43. Acquire the
\* session advisory lock on DB_DIRECT_DSN (bypassing PgBouncer).
AcquireBackupLock ==
    /\ lane = "backup" /\ backupLock = 0
    /\ \E i \in 1..2 : Position(i) = "new" /\ Move(i, "locked") /\ backupLock' = i
    /\ UNCHANGED <<lane, job, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/worker.rs:290-322. Requires the direct advisory lock and a
\* live ensure_connected() probe before resetting running -> pending.
StartEngine ==
    /\ lane = "backup"
    /\ \E i \in 1..2 : backupLock = i /\ Position(i) = "locked" /\ Move(i, "scanning")
    /\ job' = IF job = "running" THEN "pending" ELSE job
    /\ UNCHANGED <<lane, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/worker.rs:297-319. Guarded by the direct advisory lock.
FindPendingRun ==
    /\ lane = "backup" /\ job = "pending"
    /\ \E i \in 1..2 : backupLock = i /\ Position(i) = "scanning" /\ Move(i, "ready")
    /\ UNCHANGED <<lane, job, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/worker.rs:375-397. Only the lock holder can claim and publish.
ClaimBackup ==
    /\ lane = "backup" /\ job = "pending"
    /\ \E i \in 1..2 : backupLock = i /\ Position(i) = "ready" /\ Move(i, "publishing")
    /\ job' = "running"
    /\ UNCHANGED <<lane, backupLock, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/worker.rs:648-695,990-998. Release direct lock on completion.
FinishBackup ==
    /\ lane = "backup"
    /\ \E i \in 1..2 : backupLock = i /\ Position(i) = "publishing" /\ Move(i, "finished")
    /\ job' = "completed" /\ backupLock' = 0
    /\ UNCHANGED <<lane, Upgrade, Boot, Memory, Peer, Login>>

\* worker/publisher.rs:72-99, worker.rs:276-287. Direct lock loss or failed
\* liveness probe cancels active work before a standby engine can take over.
LoseBackupLock ==
    /\ lane = "backup"
    /\ \E i \in 1..2 :
        /\ backupLock = i /\ Position(i) \in {"locked", "scanning", "ready", "publishing"}
        /\ Move(i, "lost") /\ backupLock' = 0
    /\ UNCHANGED <<lane, job, Upgrade, Boot, Memory, Peer, Login>>

\* backup/src/restore_drill_guard.rs:37-51,115-143, backup/src/recovery.rs:122-132,561-563.
\* Authorized operator under the caller's upgrade lock. Vary registration
\* match and time just before or exactly at the exclusive end of the window.
CheckRecoveryPoint ==
    /\ lane = "upgrade" /\ pointTime = 0
    /\ registered' \in BOOLEAN
    /\ pointTime' \in 1..2
    /\ approved' = (registered' /\ pointTime' < 2)
    /\ UNCHANGED <<lane, Workers, Boot, Memory, Peer, Login>>

\* boot/src/lib.rs:195-216, boot/src/startup_guard.rs:140-154,292-321.
\* Sample complete positive ledgers before/after the irreversible boundary.
\* Epoch 2 with binary 1 takes the ahead error even with a matching marker.
ProbeLedger ==
    /\ lane = "boot" /\ head = 0
    /\ head' \in 1..2
    /\ binary' \in 1..2
    /\ generationOK' \in BOOLEAN
    /\ admitted' = (head' <= binary' /\ head' >= binary' /\ generationOK')
    /\ UNCHANGED <<lane, Workers, Upgrade, Memory, Peer, Login>>

\* domains/agent/src/agent_memory_tenant_fence_guard.rs:1-8,278-305.
\* A matching live revocation clears the bucket under the tenant lock.
\* Clear the last read observation so it is never judged at a later time.
RevokeMemory ==
    /\ lane = "memory" /\ ~revoked
    /\ resident' = FALSE /\ revoked' = TRUE
    /\ caller' = 0 /\ rowTenant' = 0 /\ sample' = 0 /\ disclosed' = FALSE
    /\ UNCHANGED <<lane, Workers, Upgrade, Boot, clock, Peer, Login>>

\* domains/agent/src/agent_memory_tenant_fence_guard.rs:121-133,176-203,323-363,398-405.
\* Bucket 1. Equal ID and text even for a foreign candidate. Only eligible
\* reads advance last_now and expire entries before the lookup.
ReadMemory ==
    /\ lane = "memory"
    /\ caller' \in 1..2
    /\ rowTenant' \in 1..2
    /\ sample' \in 1..Expiry
    /\ LET eligible == rowTenant' = 1 /\ ~revoked /\ caller' = 1 /\ sample' >= clock
       IN /\ clock' = IF eligible THEN sample' ELSE clock
          /\ resident' = (resident /\ (~eligible \/ sample' < Expiry))
          /\ disclosed' = (eligible /\ resident')
    /\ UNCHANGED <<lane, Workers, Upgrade, Boot, revoked, Peer, Login>>

\* protocols/federation/src/receiver.rs:1-5,42-49,79-81,195-227,291-325,328-352,370-382.
\* Atomic reducer contract for one peer. A duplicate gets an acknowledgement,
\* a gap requests the missing sequence. Neither is a new application.
ReceiveChat ==
    /\ lane = "peer" /\ attempts < 3
    /\ attempts' = attempts + 1
    /\ seq' \in 1..2
    /\ reply' = IF seq' <= cursor THEN "duplicate"
                ELSE IF seq' > cursor + 1 THEN "gap" ELSE "applied"
    /\ cursor' = IF reply' = "applied" THEN seq' ELSE cursor
    /\ applications' = IF reply' = "applied" THEN applications + 1 ELSE applications
    /\ UNCHANGED <<lane, Workers, Upgrade, Boot, Memory, Login>>

\* protocols/federation/src/oidc_nonce_replay_guard.rs:1-10,162-177,291-316.
\* Another authority reports prior use of this same ticket before local use.
ImportSpend ==
    /\ lane = "login" /\ ~spent /\ calls = 0
    /\ imported' = TRUE /\ spent' = TRUE
    /\ UNCHANGED <<lane, Workers, Upgrade, Boot, Memory, Peer, calls, sessions>>

\* protocols/federation/src/oidc_nonce_replay_guard.rs:1-10,391-424.
\* Two serialized presentations of a valid, unexpired ticket. A success
\* burns it before returning. A spent ticket returns a replay denial.
PresentTicket ==
    /\ lane = "login" /\ calls < 2
    /\ calls' = calls + 1
    /\ sessions' = IF spent THEN sessions ELSE sessions + 1
    /\ spent' = TRUE
    /\ UNCHANGED <<lane, Workers, Upgrade, Boot, Memory, Peer, imported>>

\* Terminal observations only. backup/src/restore.rs:253-292,
\* backup/src/worker.rs:642-665, backup/src/restore_drill_guard.rs:139-143,
\* boot/src/lib.rs:215-216, protocols/federation/src/receiver.rs:210-227,
\* protocols/federation/src/oidc_nonce_replay_guard.rs:407-424.
Done ==
    /\ \/ lane = "restore" /\ {a, b} \subseteq {"refused", "finished"}
       \/ lane = "backup" /\ backupLock = 0 /\ ((job = "completed" /\ {a, b} \cap {"locked", "scanning", "ready", "publishing"} = {}) \/ {a, b} = {"lost"})
       \/ lane = "upgrade" /\ pointTime # 0
       \/ lane = "boot" /\ head # 0
       \/ lane = "peer" /\ attempts = 3
       \/ lane = "login" /\ calls = 2
    /\ UNCHANGED vars

Next ==
    \/ TakeRestoreLock
    \/ CheckRestoreSlot
    \/ CommitRestore
    \/ FinishRestore
    \/ AcquireBackupLock
    \/ StartEngine
    \/ FindPendingRun
    \/ ClaimBackup
    \/ FinishBackup
    \/ LoseBackupLock
    \/ CheckRecoveryPoint
    \/ ProbeLedger
    \/ RevokeMemory
    \/ ReadMemory
    \/ ReceiveChat
    \/ ImportSpend
    \/ PresentTicket
    \/ Done

NoDualWriterCutover == ~(a = "writing" /\ b = "writing")
NoDualBackupPublisher == ~(a = "publishing" /\ b = "publishing")
NoUnprotectedUpgrade == approved => (registered /\ pointTime = 1)
NoIrreversibleRollback == admitted => (head = binary /\ head > 0 /\ generationOK)
NoCrossTenantAgentMemory ==
    disclosed => (caller = 1 /\ rowTenant = 1 /\ ~revoked /\ sample < Expiry /\ clock < Expiry)
NoFederationReplayAccepted ==
    /\ applications = cursor
    /\ sessions + (IF imported THEN 1 ELSE 0) <= 1
=============================================================================
