----------------------- MODULE ApprovalWorkflowFence -----------------------
EXTENDS Naturals, Sequences

CONSTANTS LinkEnd, RequestEnd
ASSUME 0 < LinkEnd /\ LinkEnd < RequestEnd

VARIABLES now, delegated, post, status, revision, commits, audit
vars == <<now, delegated, post, status, revision, commits, audit>>
row == <<status, revision, commits, audit>>

Results == {"applied", "denied", "cancelled", "expired"}
Actors == {"delegate", "requester", "system"}
Decisions == [result : Results, who : Actors, email : BOOLEAN,
              live : BOOLEAN, at : 0..RequestEnd, version : 1..2]
Entries == [event : {"approved", "denied", "cancelled", "expired"}, who : Actors]

TypeOK ==
    /\ now \in 0..RequestEnd
    /\ delegated \in BOOLEAN
    /\ post \in {"idle", "locked", "checked", "refused"}
    /\ status \in Results \cup {"pending"}
    /\ revision \in 1..2
    /\ Len(commits) <= 2 /\ commits \in [1..Len(commits) -> Decisions]
    /\ Len(audit) <= 2 /\ audit \in [1..Len(audit) -> Entries]

\* One already issued approval link for the snapshotted user at revision 1.
Init ==
    /\ now = 0 /\ delegated = TRUE /\ post = "idle"
    /\ status = "pending" /\ revision = 1
    /\ commits = <<>> /\ audit = <<>>

Finished == status # "pending" /\ post = "refused"
Unlocked == post \in {"idle", "refused"}
Eligible == status = "pending" /\ revision = 1 /\ now < LinkEnd

AdvanceTime ==
    /\ ~Finished /\ now < RequestEnd
    /\ now' = now + 1
    /\ UNCHANGED <<delegated, post, row>>

\* set_approval_delegation locks the delegator and leaves the assignment intact.
ClearDelegation ==
    /\ ~Finished /\ delegated
    /\ delegated' = FALSE
    /\ UNCHANGED <<now, post, row>>

\* Two statements in Capability::decide. The request lock spans both and
\* remains held through the consumer call. A failed attempt has no row effect.
LockForEmail ==
    /\ post = "idle" /\ Eligible
    /\ post' = "locked"
    /\ UNCHANGED <<now, delegated, row>>

RecheckEmail ==
    /\ post = "locked" /\ Eligible
    /\ post' = "checked"
    /\ UNCHANGED <<now, delegated, row>>

RefuseEmail ==
    /\ post \in {"idle", "locked", "checked"} /\ ~Eligible
    /\ post' = "refused"
    /\ UNCHANGED <<now, delegated, row>>

RollbackEmail ==
    /\ post = "checked"
    /\ post' = "idle"
    /\ UNCHANGED <<now, delegated, row>>

\* Project a successful transaction at its guarded write. commits is ghost
\* history, independent of audit. "applied" includes the Drive member grant.
Publish(result, actor, byEmail) ==
    /\ status' = result
    /\ revision' = IF status = "pending" THEN revision + 1 ELSE revision
    /\ commits' = Append(commits, [result |-> result, who |-> actor,
                                   email |-> byEmail, live |-> delegated,
                                   at |-> now, version |-> revision])
    /\ audit' = Append(audit, [event |-> IF result = "applied" THEN "approved" ELSE result,
                               who |-> actor])
    /\ post' = IF byEmail THEN "idle" ELSE post
    /\ UNCHANGED <<now, delegated>>

\* The four-argument member path has no signed deadline.
DecideOnline ==
    /\ Unlocked /\ status = "pending" /\ now < RequestEnd
    /\ \E result \in {"applied", "denied"} : Publish(result, "delegate", FALSE)

\* The Drive tree wait can span either deadline after RecheckEmail.
\* approval_decide checks the verified expiry again at the decision UPDATE.
ApproveByEmail ==
    /\ post = "checked" /\ status = "pending" /\ now < RequestEnd
    /\ now < LinkEnd
    /\ Publish("applied", "delegate", TRUE)

CancelRequest ==
    /\ Unlocked /\ status = "pending" /\ now < RequestEnd
    /\ Publish("cancelled", "requester", FALSE)

ExpireRequest ==
    /\ Unlocked /\ status = "pending" /\ now >= RequestEnd
    /\ Publish("expired", "system", FALSE)

Done ==
    /\ Finished
    /\ UNCHANGED vars

Next ==
    \/ AdvanceTime
    \/ ClearDelegation
    \/ LockForEmail
    \/ RecheckEmail
    \/ RefuseEmail
    \/ RollbackEmail
    \/ DecideOnline
    \/ ApproveByEmail
    \/ CancelRequest
    \/ ExpireRequest
    \/ Done

SingleTerminalDecision ==
    /\ Len(commits) <= 1
    /\ revision = 1 + Len(commits)
    /\ IF Len(commits) = 0 THEN status = "pending"
       ELSE /\ status = commits[1].result
            /\ (status = "expired") = (commits[1].at >= RequestEnd)

NoRevokedDelegateApproval ==
    \A i \in DOMAIN commits :
        (commits[i].who = "delegate" /\ commits[i].result = "applied") => commits[i].live

NoExpiredOrReplayedTokenApproval ==
    \A i \in DOMAIN commits :
        commits[i].email =>
            /\ i = 1 /\ commits[i].version = 1
            /\ commits[i].at < LinkEnd
            /\ commits[i].result = "applied" /\ commits[i].who = "delegate"

AuditMatchesCommittedDecision ==
    /\ Len(audit) = Len(commits)
    /\ \A i \in DOMAIN commits :
        /\ audit[i].who = commits[i].who
        /\ (IF commits[i].result = "applied"
            THEN audit[i].event = "approved"
            ELSE audit[i].event = commits[i].result)
=============================================================================
