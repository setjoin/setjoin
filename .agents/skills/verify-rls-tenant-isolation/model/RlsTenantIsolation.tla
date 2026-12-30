----------------------- MODULE RlsTenantIsolation -----------------------
EXTENDS Naturals

\* Two positive domains, with a fixed restriction for the three SQL contracts.
\* server/crates/domains/admin-identity/src/sql.rs:72-78
CONSTANTS Home, Other

\* job selects independent entry points. outcome records a single dispatch,
\* returned row, updated row or Allowed decision. No write passes PoolGuard.
\* server/crates/db/src/pool_guard.rs:8-15,109-144
\* server/crates/domains/mailboxes/src/sql.rs:101-113,183-205
\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:107-132
VARIABLES job, outcome,
          \* One exceptional observation plus the independent BYPASSRLS bit.
          \* server/crates/db/src/pool_guard.rs:21-41,70-99,120-142
          fault, bypass,
          \* Stored row domain, with the requested id matched.
          \* server/crates/domains/admin-identity/src/sql.rs:75-78
          \* server/crates/domains/mailboxes/src/sql.rs:14-15,106,190
          target,
          \* One platform proof, ACL lock result or delegated RSVP context.
          \* server/crates/domains/platform/src/http/admission.rs:30-44,95-116
          \* sql/reducers/calendar_sharing.sql:298-310,331-379
          \* sql/reducers/calendar_itip.sql:13-26,58-69
          evidence,
          \* Relative scope, folder right and live status vs pinned generation 1.
          \* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:48-101,361-376
          binding, editor, live,
          \* One qualifying calendar grant, authenticated ownership and operation.
          \* sql/reducers/mailbox_delegate_grant.sql:14-18,27-34,52-56
          \* sql/reducers/mailbox_delegate_revoke.sql:9-12,21-33
          change, owner, present,
          \* Holders of the owner's user and mailbox rows, through transaction end.
          \* sql/reducers/mailbox_delegate_revoke.sql:17-26
          \* sql/reducers/mailbox_delegate_grant.sql:23-28
          \* sql/reducers/rust_admin_user_delete.sql:12-28
          \* sql/reducers/calendar_itip.sql:58-69
          userLock, boxLock,
          \* Transaction results and history bit sampled at the attendee write.
          \* sql/reducers/mailbox_delegate_grant.sql:52-76
          \* sql/reducers/mailbox_delegate_revoke.sql:25-56
          \* sql/reducers/rust_admin_user_delete.sql:28-40
          \* sql/reducers/calendar_itip.sql:71-100
          management, peer, liveAtWrite

Pools == {"app", "worker"}
Admin == {"getUser", "getBox", "updateBox"}
Platform == {"globalGate", "domainGate"}
AdminProofs == {"globalProof", "filtered", "confined", "invalidDomain"}
ShareCases == {"locked", "lostUser", "lostMailbox", "movedCalendar", "noShareRight", "outsideScope"}
ReplyCases == {"bound", "notPrimary", "wrongAttendee", "wrongActor", "outsideScope"}
Inbox == {"readItem", "editItem"}
Races == {"deleteUser", "respond"}
ConfigErrors == {"login", "emptyTag", "sharedTag"}
SessionErrors == {"session", "effective", "staleTag", "super", "owns",
                  "defaultWrite", "txWrite", "zone"}
Faults == ConfigErrors \cup SessionErrors \cup {"clean", "roleChange"}
Bindings == {"match", "foreignFolder", "foreignItem", "wrongGrant"}
Holders == {"free", "manager", "rival"}
inputs == <<fault, bypass, target, evidence, binding, editor>>
tx == <<change, owner, present, userLock, boxLock, management, peer, liveAtWrite>>
vars == <<job, outcome, inputs, live, tx>>

TypeOK ==
    /\ Home # Other /\ Home > 0 /\ Other > 0
    /\ job \in {"start", "share"} \cup Pools \cup Admin \cup Platform \cup Inbox \cup Races
    /\ outcome \in {"pending", "allowed", "denied"}
    /\ fault \in Faults /\ bypass \in BOOLEAN
    /\ target \in {Home, Other}
    /\ evidence \in (CASE job \in Platform -> AdminProofs
                       [] job = "share" -> ShareCases
                       [] job = "respond" -> ReplyCases
                       [] OTHER -> {"bound"})
    /\ binding \in Bindings /\ editor \in BOOLEAN
    /\ live \in {"original", "suspended", "revoked", "missing", "replacement"}
    /\ change \in {"grant", "revoke"} /\ owner \in BOOLEAN /\ present \in BOOLEAN
    /\ userLock \in Holders /\ boxLock \in Holders
    /\ management \in {"open", "refused", "unchanged", "applied"}
    /\ peer \in {"open", "checked", "answered", "rejected", "deleted"}
    /\ (peer \in {"checked", "answered", "rejected"} => job = "respond")
    /\ (peer = "deleted" => job = "deleteUser")
    /\ liveAtWrite \in BOOLEAN

\* Entry before selecting a call. Inactive inputs have fixed placeholders.
\* server/crates/db/src/pool_guard/tests.rs:15-39
\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:233-245,361-364
\* sql/reducers/mailbox_delegate_revoke.sql:17-21,43 (no row is legal)
Init ==
    /\ job = "start" /\ outcome = "pending"
    /\ fault = "clean" /\ bypass = FALSE /\ target = Home /\ evidence = "bound"
    /\ binding = "match" /\ editor = TRUE /\ live = "original"
    /\ change = "grant" /\ owner = TRUE /\ present = FALSE
    /\ userLock = "free" /\ boxLock = "free"
    /\ management = "open" /\ peer = "open" /\ liveAtWrite = FALSE

\* server/crates/db/src/pool_guard.rs:17-40,57-99,107-114
\* server/crates/db/src/pool_guard/tests.rs:42-99,118-151,158-177,192-217
ObserveLease ==
    /\ job = "start" /\ job' \in Pools
    /\ fault' \in Faults /\ bypass' \in BOOLEAN
    /\ UNCHANGED <<outcome, target, evidence, binding, editor, live, tx>>

\* server/crates/db/src/pool_guard.rs:75-99,115-143,157-182,237-239
\* One rejection class stands for any failed test on that field.
CheckPool ==
    /\ job \in Pools /\ outcome = "pending"
    /\ outcome' = IF /\ fault \notin ConfigErrors
                     /\ fault \notin SessionErrors
                     /\ bypass = (job = "worker")
                     /\ fault # "roleChange"
                  THEN "allowed" ELSE "denied"
    /\ UNCHANGED <<job, inputs, live, tx>>

\* server/crates/domains/admin-identity/src/lib.rs:330-342
\* server/crates/domains/mailboxes/src/mailboxes.rs:76-90,184-192
\* server/crates/domains/mailboxes/src/sql.rs:183-190
ChooseTarget ==
    /\ job = "start" /\ job' \in Admin /\ target' \in {Home, Other}
    /\ UNCHANGED <<outcome, fault, bypass, evidence, binding, editor, live, tx>>

\* Positive scope only. Each predicate is evaluated by the statement itself.
\* server/crates/domains/admin-identity/src/sql.rs:72-78
\* server/crates/domains/mailboxes/src/sql.rs:101-106,183-190
ApplyScope ==
    /\ job \in Admin /\ outcome = "pending"
    /\ outcome' = IF target = Home THEN "allowed" ELSE "denied"
    /\ UNCHANGED <<job, inputs, live, tx>>

\* Platform admission is independent of the SQL cases above.
\* server/crates/domains/platform/src/http/admission.rs:22-44,84-116,127-149
\* sql/reducers/calendar_sharing.sql:298-310,315-349,352-379
ObserveGate ==
    /\ job = "start" /\ job' \in (Platform \cup {"share"})
    /\ evidence' \in (IF job' = "share" THEN ShareCases ELSE AdminProofs)
    /\ UNCHANGED <<outcome, fault, bypass, target, binding, editor, live, tx>>

\* Ordinary permission is available. Only a positive Domain filter can use
\* that proof without an unrestricted grant for the requested permission.
\* server/crates/domains/platform/src/http/admission.rs:37-42,95-100
CheckPlatform ==
    /\ job \in Platform /\ outcome = "pending"
    /\ outcome' = IF evidence = "globalProof" \/ (job = "domainGate" /\ evidence = "filtered")
                  THEN "allowed" ELSE "denied"
    /\ UNCHANGED <<job, inputs, live, tx>>

\* One resolved ACL target. A user missing from the locked array gets no
\* iteration, even if the outer request succeeds.
\* sql/reducers/calendar_sharing.sql:298-304,331-349,352-379,392-398
ApplyShare ==
    /\ job = "share" /\ outcome = "pending"
    /\ outcome' = IF /\ evidence # "outsideScope"
                     /\ evidence # "lostMailbox"
                     /\ evidence # "movedCalendar"
                     /\ evidence # "noShareRight"
                     /\ evidence # "lostUser"
                  THEN "allowed" ELSE "denied"
    /\ UNCHANGED <<job, inputs, live, tx>>

\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:48-76,97-113,421-430,438-484
QueueItem ==
    /\ job = "start" /\ job' \in Inbox
    /\ binding' \in Bindings /\ editor' \in BOOLEAN
    /\ UNCHANGED <<outcome, fault, bypass, target, evidence, live, tx>>

\* External live grant changes before use, including an uncertain lookup.
\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:6-8,60-66,81-86,148-150,361-376
LoseGrant ==
    /\ job \in Inbox /\ outcome = "pending" /\ live = "original"
    /\ live' \in {"suspended", "revoked", "missing"}
    /\ UNCHANGED <<job, outcome, inputs, tx>>

\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:60-66,367-376
ReissueGrant ==
    /\ job \in Inbox /\ outcome = "pending" /\ live = "revoked"
    /\ live' = "replacement"
    /\ UNCHANGED <<job, outcome, inputs, tx>>

\* Caller serializes evaluation and effect. A replacement has generation 2.
\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:6-8,70-76,159-166,185-198,205,217-224
UseItem ==
    /\ job \in Inbox /\ outcome = "pending"
    /\ outcome' = IF /\ binding # "foreignFolder"
                     /\ binding # "wrongGrant"
                     /\ live = "original"
                     /\ binding # "foreignItem"
                     /\ (editor \/ job = "readItem")
                  THEN "allowed" ELSE "denied"
    /\ UNCHANGED <<job, inputs, live, tx>>

\* Race one owner command against one authorized deletion or delegate response.
\* server/crates/domains/admin-identity/src/sql.rs:462-469
\* sql/reducers/rust_admin_user_delete.sql:6-15,24-28
\* sql/reducers/calendar_itip.sql:7-26,35-48,58-69
\* sql/reducers/mailbox_delegate_grant.sql:23-34,43-56
\* sql/reducers/mailbox_delegate_revoke.sql:17-33
BeginRace ==
    /\ job = "start" /\ job' \in Races
    /\ change' \in {"grant", "revoke"} /\ owner' \in BOOLEAN /\ present' \in BOOLEAN
    \* Vary one failed check against an initially valid grant and owner revoke.
    /\ evidence' \in (IF job' = "respond" /\ change' = "revoke" /\ owner' /\ present'
                      THEN ReplyCases ELSE {"bound"})
    /\ UNCHANGED <<outcome, fault, bypass, target, binding, editor, live,
                   userLock, boxLock, management, peer, liveAtWrite>>

\* Each pair has conflicting modes on every row they both request.
\* Manager SHARE then UPDATE, deletion UPDATE then UPDATE, response KEY SHARE
\* on the mailbox alone. A non-owner's own user row is outside this pair.
\* sql/reducers/mailbox_delegate_grant.sql:23-29
\* sql/reducers/mailbox_delegate_revoke.sql:17-23
\* sql/reducers/rust_admin_user_delete.sql:12-28
\* sql/reducers/calendar_itip.sql:58-69
ManagerWants ==
    IF management # "open" \/ ~owner \/ peer = "deleted" THEN "none"
    ELSE IF userLock # "manager" THEN "user"
    ELSE IF boxLock # "manager" THEN "box" ELSE "none"

MailboxMatches == evidence # "notPrimary" /\ evidence # "wrongAttendee"

PeerWants ==
    IF peer # "open" \/ (job = "respond" /\ ~MailboxMatches) THEN "none"
    ELSE IF job = "deleteUser" /\ userLock # "rival" THEN "user"
    ELSE IF boxLock # "rival" THEN "box" ELSE "none"

\* sql/reducers/mailbox_delegate_grant.sql:23-29
\* sql/reducers/mailbox_delegate_revoke.sql:17-23
ManagerLocksUser ==
    /\ job \in Races /\ ManagerWants = "user" /\ userLock = "free"
    /\ userLock' = "manager"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   boxLock, management, peer, liveAtWrite>>

\* sql/reducers/mailbox_delegate_grant.sql:27-29
\* sql/reducers/mailbox_delegate_revoke.sql:21-23
ManagerLocksMailbox ==
    /\ job \in Races /\ ManagerWants = "box" /\ boxLock = "free"
    /\ boxLock' = "manager"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   userLock, management, peer, liveAtWrite>>

\* sql/reducers/rust_admin_user_delete.sql:12-28
PeerLocksUser ==
    /\ job = "deleteUser" /\ PeerWants = "user" /\ userLock = "free"
    /\ userLock' = "rival"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   boxLock, management, peer, liveAtWrite>>

\* sql/reducers/rust_admin_user_delete.sql:28
\* sql/reducers/calendar_itip.sql:58-69
PeerLocksMailbox ==
    /\ job \in Races /\ PeerWants = "box" /\ boxLock = "free"
    /\ boxLock' = "rival"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   userLock, management, peer, liveAtWrite>>

\* sql/reducers/calendar_itip.sql:58-69
RejectMailbox ==
    /\ job = "respond" /\ peer = "open" /\ ~MailboxMatches
    /\ peer' = "rejected"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   userLock, boxLock, management, liveAtWrite>>

\* Failed ownership or missing rows. No target lock survives rejection.
\* sql/reducers/mailbox_delegate_grant.sql:23-30,54-65
\* sql/reducers/mailbox_delegate_revoke.sql:17-24,29-42
RejectChange ==
    /\ job \in Races /\ management = "open" /\ (~owner \/ peer = "deleted")
    /\ management' = "refused"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   userLock, boxLock, peer, liveAtWrite>>

\* Same-statement owner checks, duplicate insert and empty delete.
\* sql/reducers/mailbox_delegate_grant.sql:50-77
\* sql/reducers/mailbox_delegate_revoke.sql:25-57
CommitChange ==
    /\ job \in Races /\ management = "open" /\ owner
    /\ userLock = "manager" /\ boxLock = "manager"
    /\ present' = (change = "grant")
    /\ management' = IF present' = present THEN "unchanged" ELSE "applied"
    /\ userLock' = "free" /\ boxLock' = "free"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, peer, liveAtWrite>>

\* sql/reducers/rust_admin_user_delete.sql:28-40
\* No grant can be used on the removed target.
DeleteAccount ==
    /\ job = "deleteUser" /\ peer = "open"
    /\ userLock = "rival" /\ boxLock = "rival"
    /\ peer' = "deleted" /\ present' = FALSE
    /\ userLock' = "free" /\ boxLock' = "free"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, management, liveAtWrite>>

\* sql/reducers/calendar_itip.sql:7-33,63-80
\* Nonprivileged delegate. The grant SHARE lock adds no conflict to this
\* pair beyond the mailbox lock. Calendar and event locks follow the grant.
CheckResponse ==
    /\ job = "respond" /\ peer = "open" /\ boxLock = "rival"
    /\ peer' = IF present /\ evidence # "outsideScope" /\ evidence # "wrongActor"
               THEN "checked" ELSE "rejected"
    /\ boxLock' = IF peer' = "checked" THEN "rival" ELSE "free"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   userLock, management, liveAtWrite>>

\* sql/reducers/calendar_itip.sql:71-100,115-123
\* Sample authority with the effect so a later revocation is not retroactive.
WriteResponse ==
    /\ job = "respond" /\ peer = "checked"
    /\ peer' = "answered" /\ liveAtWrite' = present
    /\ boxLock' = "free"
    /\ UNCHANGED <<job, outcome, inputs, live, change, owner, present,
                   userLock, management>>

\* Terminal stutter only after a decision or both transaction exits.
\* server/crates/db/src/pool_guard.rs:140-143
\* server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:159-170
\* server/crates/domains/mailboxes/src/sql.rs:106,190
\* server/crates/domains/admin-identity/src/sql.rs:78
\* sql/reducers/mailbox_delegate_grant.sql:66-77
\* sql/reducers/mailbox_delegate_revoke.sql:43-57
\* sql/reducers/rust_admin_user_delete.sql:39-40
\* sql/reducers/calendar_itip.sql:65-69,88-123
Done ==
    /\ (outcome # "pending" \/
        (job \in Races /\ management # "open" /\ peer \in {"answered", "rejected", "deleted"}))
    /\ UNCHANGED vars

Next ==
    \/ ObserveLease
    \/ CheckPool
    \/ ChooseTarget
    \/ ApplyScope
    \/ ObserveGate
    \/ CheckPlatform
    \/ ApplyShare
    \/ QueueItem
    \/ LoseGrant
    \/ ReissueGrant
    \/ UseItem
    \/ BeginRace
    \/ ManagerLocksUser
    \/ ManagerLocksMailbox
    \/ PeerLocksUser
    \/ PeerLocksMailbox
    \/ RejectMailbox
    \/ RejectChange
    \/ CommitChange
    \/ DeleteAccount
    \/ CheckResponse
    \/ WriteResponse
    \/ Done

NoCrossTenantReadOrWrite ==
    /\ ((job \in Admin /\ outcome = "allowed") => target # Other)
    /\ ((job = "globalGate" /\ outcome = "allowed") => evidence = "globalProof")
    /\ ((job = "domainGate" /\ outcome = "allowed") => evidence \in {"filtered", "globalProof"})
    /\ ((job = "share" /\ outcome = "allowed") => evidence = "locked")
    /\ (peer \in {"checked", "answered"} => evidence = "bound")
    /\ ((job \in Inbox /\ outcome = "allowed") => binding = "match")
    /\ (management = "applied" => owner)

NoRevokedDelegateMutation ==
    /\ ((job \in Inbox /\ outcome = "allowed") =>
        (live = "original" /\ (job # "editItem" \/ editor)))
    \* sql/reducers/mailbox_delegate_revoke.sql:25-44
    /\ ((change = "revoke" /\ management \in {"applied", "unchanged"}) => ~present)
    /\ (peer = "checked" => present)
    /\ (peer = "answered" => liveAtWrite)

NoAppPoolBypassRls ==
    (job \in Pools /\ outcome = "allowed") =>
        (fault = "clean" /\ IF job = "app" THEN ~bypass ELSE bypass)

\* With two transactions a cycle is exactly two opposite wait edges.
\* sql/reducers/mailbox_delegate_revoke.sql:17-21
\* sql/reducers/mailbox_delegate_grant.sql:23-27
\* sql/reducers/rust_admin_user_delete.sql:14-28
\* sql/reducers/calendar_itip.sql:58-61
WaitsFor(wanted, holder) ==
    \/ (wanted = "user" /\ userLock = holder)
    \/ (wanted = "box" /\ boxLock = holder)

NoLockOrderCycle ==
    job \in Races =>
        ~(WaitsFor(ManagerWants, "rival") /\ WaitsFor(PeerWants, "manager"))
=============================================================================
