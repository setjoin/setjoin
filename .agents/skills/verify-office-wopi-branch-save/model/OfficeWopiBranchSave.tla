----------------------- MODULE OfficeWopiBranchSave -----------------------
EXTENDS Naturals

CONSTANT MaxEpoch
Editors == 1..2
Opening == 1
Versions == 2..3
Headers == 0..2
Expired == 3

\* Two launches have already projected the opening base. One stable key
\* and one distinct edit per launch. Zero means absent throughout.
VARIABLES shared, epoch, aLock, bHeld, pending, currentLock,
          head, base, receipt, fork,
          phase, actor, header, answer, branchAnswer, crossed

grants == <<shared, epoch, aLock, bHeld>>
locks == <<grants, pending, currentLock>>
file == <<head, base, receipt, fork>>
request == <<phase, actor, header, answer, branchAnswer, crossed>>
vars == <<locks, file, request>>

TypeOK ==
    /\ shared \in BOOLEAN
    /\ epoch \in 1..MaxEpoch
    /\ aLock \in Headers \cup {Expired}
    /\ bHeld \in BOOLEAN
    /\ pending \in 0..2
    /\ currentLock \in Headers
    /\ head \in 1..2
    /\ base \in [Editors -> 1..2]
    /\ receipt \in [Editors -> ({0} \cup Versions)]
    /\ fork \in {0, 3}
    /\ phase \in {"ready", "checked", "denied", "contested", "replay", "mismatch"}
    /\ actor \in 0..2
    /\ header \in Headers
    /\ answer \in {0} \cup Versions
    /\ branchAnswer \in {0, 3}
    /\ crossed \in BOOLEAN

Init ==
    /\ shared \in BOOLEAN
    /\ epoch = 1
    /\ aLock = 0
    /\ bHeld = FALSE
    /\ pending = 0
    /\ currentLock = 0
    /\ head = Opening
    /\ base = [i \in Editors |-> Opening]
    /\ receipt = [i \in Editors |-> 0]
    /\ fork = 0
    /\ phase = "ready"
    /\ actor = 0
    /\ header = 0
    /\ answer = 0
    /\ branchAnswer = 0
    /\ crossed = FALSE

LiveA == aLock \in {1, 2}
Dual == LiveA /\ bHeld
Own(i) == IF shared \/ i = 1 THEN aLock ELSE IF bHeld THEN 2 ELSE 0
Peer(i) == ~shared /\ (IF i = 1 THEN bHeld ELSE LiveA)
Ready == phase = "ready" /\ pending = 0 /\ ~crossed /\ ~Dual

\* The other cohort may request a lock after the save's peer scan.
\* The request carries no decision across the tree wait.
RequestLock ==
    /\ pending = 0
    /\ \E i \in Editors :
        /\ Ready \/ (phase = "checked" /\ ~shared /\ i # actor)
        /\ IF i = 1 THEN aLock \in {0, Expired} ELSE ~shared /\ ~bHeld
        /\ pending' = i
    /\ UNCHANGED <<grants, currentLock, file, request>>

\* Both reducers hold drive_tree_lock through commit or rollback.
\* Once the tree is free, check live peers even for identical keys.
CanGrant ==
    /\ pending # 0
    /\ phase = "ready"
    /\ ~Peer(pending)

LockA ==
    /\ CanGrant /\ pending = 1
    /\ aLock' = epoch
    /\ pending' = 0
    /\ UNCHANGED <<shared, epoch, bHeld, currentLock, file, request>>

LockB ==
    /\ CanGrant /\ pending = 2
    /\ bHeld' = TRUE
    /\ pending' = 0
    /\ UNCHANGED <<shared, epoch, aLock, currentLock, file, request>>

RollbackLock ==
    /\ CanGrant
    /\ pending' = 0
    /\ UNCHANGED <<grants, currentLock, file, request>>

PeerConflict ==
    /\ phase = "ready" /\ pending # 0 /\ Peer(pending)
    /\ phase' = "contested"
    /\ actor' = pending
    /\ pending' = 0
    /\ currentLock' = 0
    /\ UNCHANGED <<grants, file, header, answer, branchAnswer, crossed>>

CompetingLock ==
    /\ Ready /\ shared /\ LiveA
    /\ phase' = "contested"
    /\ actor' = 2
    /\ currentLock' = aLock
    /\ UNCHANGED <<grants, pending, file, header, answer, branchAnswer, crossed>>

Refresh ==
    /\ Ready /\ LiveA
    /\ UNCHANGED vars

Expire ==
    /\ Ready /\ LiveA
    /\ aLock' = Expired
    /\ UNCHANGED <<shared, epoch, bHeld, pending, currentLock, file, request>>

UnlockA ==
    /\ Ready /\ LiveA
    /\ aLock' = 0
    /\ UNCHANGED <<shared, epoch, bHeld, pending, currentLock, file, request>>

UnlockB ==
    /\ Ready /\ bHeld
    /\ bHeld' = FALSE
    /\ UNCHANGED <<shared, epoch, aLock, pending, currentLock, file, request>>

\* Matching old value. The two SQL updates commit together.
UnlockAndRelock ==
    /\ Ready /\ LiveA /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ aLock' = 3 - aLock
    /\ UNCHANGED <<shared, bHeld, pending, currentLock, file, request>>

\* office_save_accept, after authorization and a receipt miss. The scan
\* publishes nothing. A peer request can queue while the save owns the tree.
CheckPut ==
    /\ Ready
    /\ \E i \in Editors, h \in Headers :
        /\ receipt[i] = 0
        /\ h = Own(i)
        /\ ~Peer(i)
        /\ phase' = "checked"
        /\ actor' = i
        /\ header' = h
    /\ UNCHANGED <<locks, file, answer, branchAnswer, crossed>>

\* One representative refusal per editor. Isolate the peer check with
\* a valid local header, and otherwise try an obsolete or wrong value.
Probe(i) ==
    IF Peer(i) /\ Own(i) # Expired THEN Own(i)
    ELSE IF Own(i) = Expired THEN epoch
    ELSE IF Own(i) = 1 THEN 2 ELSE 1

DenyPut ==
    /\ Ready
    /\ \E i \in Editors :
        /\ receipt[i] = 0
        /\ Probe(i) # Own(i) \/ Peer(i)
        /\ header' = Probe(i)
        /\ actor' = i
    /\ phase' = "denied"
    /\ UNCHANGED <<locks, file, answer, branchAnswer, crossed>>

\* drive_file_put_version and receipt insertion share a transaction.
\* Record the live peer at publication, before any later lock change.
Publish ==
    /\ LET id == IF receipt[3 - actor] = 0 THEN 2 ELSE 3
       IN  /\ receipt' = [receipt EXCEPT ![actor] = id]
           /\ IF head = Opening
              THEN /\ head' = id
                   /\ base' = [i \in Editors |-> IF shared \/ i = actor THEN id ELSE base[i]]
                   /\ UNCHANGED fork
              ELSE /\ fork' = id
                   /\ UNCHANGED <<head, base>>
    /\ crossed' = Peer(actor)
    /\ phase' = "ready"
    /\ actor' = IF Peer(actor) THEN actor ELSE 0
    /\ header' = 0
    /\ UNCHANGED <<locks, answer, branchAnswer>>

CommitPut ==
    /\ phase = "checked"
    /\ Publish

\* A waiting lock survives a save rollback. No file or receipt changed.
RollbackPut ==
    /\ phase = "checked"
    /\ phase' = "ready"
    /\ actor' = 0
    /\ header' = 0
    /\ UNCHANGED <<locks, file, answer, branchAnswer, crossed>>

Retry ==
    /\ phase \in {"denied", "contested"}
    /\ phase' = "ready"
    /\ actor' = 0
    /\ header' = 0
    /\ currentLock' = 0
    /\ UNCHANGED <<grants, pending, file, answer, branchAnswer, crossed>>

\* Same key and digest bypass fresh lock checks. A changed digest fails.
Replay ==
    /\ Ready
    /\ \E i \in Editors, id \in Versions :
        /\ receipt[i] # 0
        /\ id = receipt[i]
        /\ actor' = i
        /\ answer' = id
        /\ branchAnswer' = IF id = fork THEN fork ELSE 0
    /\ phase' = "replay"
    /\ UNCHANGED <<locks, file, header, crossed>>

Mismatch ==
    /\ Ready
    /\ \E i \in Editors : receipt[i] # 0 /\ actor' = i
    /\ phase' = "mismatch"
    /\ UNCHANGED <<locks, file, header, answer, branchAnswer, crossed>>

Done ==
    /\ phase \in {"replay", "mismatch"} \/ Dual \/ crossed
    /\ UNCHANGED vars

Next ==
    \/ RequestLock \/ LockA \/ LockB \/ RollbackLock
    \/ PeerConflict \/ CompetingLock \/ Refresh
    \/ Expire \/ UnlockA \/ UnlockB \/ UnlockAndRelock
    \/ CheckPut \/ DenyPut \/ CommitPut \/ RollbackPut
    \/ Retry \/ Replay \/ Mismatch
    \/ Done

SingleWinnerPerLockEpoch ==
    /\ ~Dual
    /\ LiveA => aLock = epoch
    /\ phase = "contested" => currentLock = (IF shared THEN Own(actor) ELSE 0)
    /\ phase = "checked" => (Own(actor) # Expired /\ header = Own(actor))

StaleBaseNeverOverwritesHead ==
    /\ head = (IF (\E i \in Editors : receipt[i] # 0) THEN 2 ELSE Opening)
    /\ ((fork = 3) <=> (\A i \in Editors : receipt[i] # 0))
    /\ \A i \in Editors :
        /\ base[i] = (IF shared \/ receipt[i] = 2 THEN head ELSE Opening)
        /\ receipt[i] = 3 => (fork = 3 /\ head # fork)

ReplayReturnsSameVersion ==
    /\ phase = "replay" =>
        /\ answer = receipt[actor]
        /\ answer # 0
        /\ branchAnswer = (IF answer = head THEN 0 ELSE fork)
    /\ phase = "mismatch" => (answer = 0 /\ branchAnswer = 0)

CrossCohortWriteBlocked == ~crossed
=============================================================================
