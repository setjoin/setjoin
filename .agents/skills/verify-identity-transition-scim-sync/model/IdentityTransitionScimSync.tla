----------------------- MODULE IdentityTransitionScimSync -----------------------
EXTENDS Naturals, Sequences

CONSTANTS Base, OldLink
VARIABLES rev, preview, source, ownership, field, enabled, live, grantLink,
          writes, commits, events, cancelTag, outcome

vars == <<rev, preview, source, ownership, field, enabled, live, grantLink,
          writes, commits, events, cancelTag, outcome>>

Tickets == 1..2
Requests == {"upsert", "delete"}

\* Each transition has a single preview. Its source and both ownership
\* generations are Base. The enabled field can differ between previews.
\* Revision 0 means absent, 2 previewed, 3 authorized, 4 cancelled,
\* 6 effects pending. Draft and the intermediate execute states never escape.
Init ==
    /\ rev = <<0, 0>>
    /\ preview = <<0, 0>>
    /\ source = Base
    /\ ownership = Base
    /\ field = Base
    /\ enabled = TRUE
    /\ live = TRUE
    /\ grantLink = OldLink
    /\ writes = <<>>
    /\ commits = <<>>
    /\ events = <<>>
    /\ cancelTag = 0
    /\ outcome = "open"

Open == outcome = "open"
Ready == rev[1] = 3 /\ rev[2] \in {0, 3}
Seen(op) == \E i \in DOMAIN writes : writes[i].op = op

Preview ==
    /\ Open
    /\ source = Base
    /\ ownership = Base
    /\ \E t \in Tickets :
        /\ rev[t] = 0
        /\ (t = 1 \/ rev[1] = 3)
        /\ rev' = [rev EXCEPT ![t] = 2]
        /\ preview' = [preview EXCEPT ![t] = field]
    /\ UNCHANGED <<source, ownership, field, enabled, live, grantLink,
                   writes, commits, events, cancelTag, outcome>>

Authorize ==
    /\ Open
    /\ \E t \in Tickets :
        /\ rev[t] = 2
        /\ rev' = [rev EXCEPT ![t] = 3]
    /\ UNCHANGED <<preview, source, ownership, field, enabled, live, grantLink,
                   writes, commits, events, cancelTag, outcome>>

PauseSource ==
    /\ Open
    /\ Ready
    /\ source = Base
    /\ source' = source + 1
    /\ UNCHANGED <<rev, preview, ownership, field, enabled, live, grantLink,
                   writes, commits, events, cancelTag, outcome>>

\* A numeric If-Match agrees with the cancellation body. The locked row
\* decides whether this caller still holds the current revision.
Cancel ==
    /\ Open
    /\ rev = <<3, 0>>
    /\ source = Base
    /\ \E tag \in {2, 3} :
        /\ cancelTag' = tag
        /\ IF tag = rev[1]
              THEN /\ rev' = <<4, 0>>
                   /\ outcome' = "cancelled"
              ELSE /\ UNCHANGED rev
                   /\ outcome' = "oldTag"
    /\ UNCHANGED <<preview, source, ownership, field, enabled, live, grantLink,
                   writes, commits, events>>

Finish(result) ==
    /\ Open
    /\ outcome' = result
    /\ UNCHANGED <<rev, preview, source, ownership, field, enabled, live,
                   grantLink, writes, commits, events, cancelTag>>

RejectDigest ==
    /\ Ready
    /\ source = Base
    /\ Finish("wrongDigest")

\* Only source_entry_applied and transition_committed are projected.
\* A position in this sequence stands for the event's durable identifier.
Entry(op) == [kind |-> "entry", ref |-> IF op = "upsert" THEN 1 ELSE 2, link |-> OldLink]
Detach(t) == [kind |-> "commit", ref |-> t, link |-> OldLink]

\* Both HTTP requests have already read the active subject at Base.
\* Each apply is a single wrapper transaction, including disable revocation.
Apply(op) ==
    /\ Open
    /\ rev[1] # 0
    /\ ~Seen(op)
    /\ IF source = Base /\ ownership = Base
          THEN /\ field' = field + 1
               /\ enabled' = (op = "upsert")
               /\ live' = (live /\ op # "delete")
               /\ writes' = Append(writes,
                    [op |-> op, src |-> source, own |-> ownership,
                     pointer |-> Len(events) + 1])
               /\ events' = Append(events, Entry(op))
               /\ UNCHANGED <<rev, preview, source, ownership, grantLink,
                              commits, cancelTag, outcome>>
          ELSE Finish("blocked")

ScimUpsert == Apply("upsert")
ScimDelete == Apply("delete")

\* A matching digest identifies the stored snapshot. Execute rechecks
\* source, link, lifecycle and the selected review's field under lock.
\* Record pre-update evidence separately from the projected event rows.
Candidates == {t \in Tickets : rev[t] = 3}
CanTry == Open /\ rev[2] # 2 /\ Candidates # {}

Commit ==
    /\ CanTry
    /\ source = Base
    /\ ownership = Base
    /\ \E t \in Candidates :
        /\ field = preview[t]
        /\ rev' = [rev EXCEPT ![t] = 6]
        /\ commits' = Append(commits,
             [ticket |-> t, tag |-> rev[t], src |-> source,
              own |-> ownership, attr |-> field])
        /\ events' = Append(events, Detach(t))
    /\ ownership' = ownership + 1
    /\ field' = field + 1
    /\ grantLink' = IF grantLink = OldLink THEN 0 ELSE grantLink
    /\ live' = FALSE
    /\ UNCHANGED <<preview, source, enabled, writes, cancelTag, outcome>>

RejectExecute ==
    /\ CanTry
    /\ (source # Base \/ ownership # Base \/ (\E t \in Candidates : field # preview[t]))
    /\ Finish("stale")

Replay ==
    /\ Len(commits) > 0
    /\ Finish("replayed")

Done ==
    /\ ~Open
    /\ UNCHANGED vars

Next ==
    \/ Preview
    \/ Authorize
    \/ PauseSource
    \/ Cancel
    \/ RejectDigest
    \/ ScimUpsert
    \/ ScimDelete
    \/ Commit
    \/ RejectExecute
    \/ Replay
    \/ Done

Bounded(s, n, values) ==
    /\ Len(s) <= n
    /\ s \in [1..Len(s) -> values]

TypeOK ==
    /\ rev \in [Tickets -> {0, 2, 3, 4, 6}]
    /\ preview \in [Tickets -> 0..(Base + 2)]
    /\ source \in Base..(Base + 1)
    /\ ownership \in Base..(Base + 2)
    /\ field \in Base..(Base + 4)
    /\ enabled \in BOOLEAN
    /\ live \in BOOLEAN
    /\ grantLink \in {0, OldLink}
    /\ Bounded(writes, 2, [op : Requests, src : Base..(Base + 1),
                            own : Base..(Base + 2), pointer : 1..4])
    /\ Bounded(commits, 2, [ticket : Tickets, tag : {3}, src : Base..(Base + 1),
                             own : Base..(Base + 2), attr : Base..(Base + 3)])
    /\ Bounded(events, 4, [kind : {"entry", "commit"}, ref : Tickets, link : {OldLink}])
    /\ cancelTag \in {0, 2, 3}
    /\ outcome \in {"open", "cancelled", "oldTag", "wrongDigest",
                    "blocked", "stale", "replayed"}

StaleGenerationRejected ==
    /\ (rev[1] = 4 => cancelTag = 3)
    /\ \A i \in DOMAIN writes :
        /\ writes[i].src = Base
        /\ writes[i].own = Base
    /\ \A i \in DOMAIN commits :
        LET c == commits[i] IN
            /\ c.tag = 3
            /\ c.src = Base
            /\ c.own = Base
            /\ c.attr = preview[c.ticket]

SingleCommittedTransition ==
    /\ Len(commits) <= 1
    /\ \A t \in Tickets :
        (rev[t] = 6) <=> (\E i \in DOMAIN commits : commits[i].ticket = t)

NoOrphanEntitlementAfterDetach ==
    ownership # Base => grantLink # OldLink

RevokedSessionsStayClosed ==
    /\ ((Seen("delete") \/ Len(commits) > 0) => ~live)
    /\ enabled = (IF Len(writes) = 0 THEN TRUE ELSE writes[Len(writes)].op = "upsert")

\* Compare the entire ordered prefix with independent write receipts.
\* The old subject cannot accept new entries once ownership moves.
AuditEventPerCommit ==
    /\ Len(events) = Len(writes) + Len(commits)
    /\ \A i \in DOMAIN writes :
        /\ writes[i].pointer = i
        /\ events[i].kind = "entry"
        /\ events[i].link = OldLink
        /\ writes[i].op = (IF events[i].ref = 2 THEN "delete" ELSE "upsert")
    /\ \A i \in DOMAIN commits :
        LET e == events[Len(writes) + i] IN
            /\ e.kind = "commit"
            /\ e.link = OldLink
            /\ e.ref = commits[i].ticket

=============================================================================
