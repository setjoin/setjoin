--------------------- MODULE SmtpSubmissionFenceDkim ---------------------
EXTENDS Naturals

CONSTANT MaxAttempts

VARIABLES route, stage, canRead, reply, epoch, expected, holder,
          attempts, commits, dlp, signing, live

edit == <<canRead, reply>>
fence == <<epoch, expected, holder, attempts>>
history == <<route, edit, fence, commits, dlp>>
vars == <<history, stage, signing, live>>

Replies == {"omitted", "same", "different", "references"}
Saved == {"root", "retained", "resolved", "rejected"}
Checks == {"pass", "block", "error"}
Sent == {"written", "accepted", "delivered", "uncertain"}
Marked == {"marked"} \cup Sent
Queued == {"hot", "lost", "repeat", "duplicate", "pending", "selected",
           "claimed", "prepared"} \cup Marked

TypeOK ==
    /\ route \in {"edit", "jmap", "smtp"}
    /\ stage \in ({"request", "reserved", "rollback", "halt", "denied", "blocked"}
                  \cup Saved \cup Queued)
    /\ canRead \in BOOLEAN
    /\ reply \in Replies
    /\ epoch \in 1..2
    /\ expected \in 1..2
    /\ holder \in {"held", "expired", "released"}
    /\ attempts \in 1..MaxAttempts
    /\ commits \in 0..attempts
    /\ dlp \in ({"unchecked"} \cup Checks)
    /\ signing \in {"waiting", "signed", "failed"}
    /\ live \in BOOLEAN

Init ==
    /\ route \in {"edit", "jmap", "smtp"}
    /\ stage = "request"
    /\ canRead \in BOOLEAN
    /\ reply \in Replies
    /\ (route # "edit" => (~canRead /\ reply = "omitted"))
    /\ (reply = "references" => ~canRead)
    /\ epoch = 1 /\ expected = 1 /\ holder = "held"
    /\ attempts = 1 /\ commits = 0
    /\ dlp = "unchecked" /\ signing = "waiting" /\ live = FALSE

\* One replacement transaction. Retained values come only from the locked row.
ReplaceDraft ==
    /\ route = "edit" /\ stage = "request"
    /\ stage' = IF canRead
                THEN IF reply = "omitted" THEN "root" ELSE "resolved"
                ELSE CASE reply = "omitted" -> "root"
                       [] reply = "same" -> "retained"
                       [] OTHER -> "rejected"
    /\ UNCHANGED <<history, signing, live>>

\* Same editor reopens, or the SMTP plan changes before reservation locks.
AdvanceEpoch ==
    /\ route # "edit" /\ stage = "request" /\ holder = "held"
    /\ epoch = 1
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<route, stage, edit, expected, holder, attempts,
                   commits, dlp, signing, live>>

LoseDraftLease ==
    /\ route = "jmap" /\ stage = "request" /\ holder = "held"
    /\ epoch = expected
    /\ holder' \in {"expired", "released"}
    /\ UNCHANGED <<route, stage, edit, epoch, expected, attempts,
                   commits, dlp, signing, live>>

\* NULL holder and expiry make the SQL rejection predicate UNKNOWN.
\* The subsequent UPDATE can affect zero rows without raising.
Admitted ==
    /\ epoch = expected
    /\ \/ /\ route = "jmap" /\ stage \in {"request", "repeat"}
          /\ commits = 0 \* The successful transaction deletes this draft.
          /\ holder \in {"held", "released"}
       \/ route = "smtp" /\ stage = "reserved"

RejectDraft ==
    /\ route = "jmap" /\ stage = "request" /\ ~Admitted
    /\ stage' = "denied"
    /\ UNCHANGED <<history, signing, live>>

\* Reserved is private to the transaction. No queue or receipt is visible yet.
Reserve ==
    /\ route = "smtp" /\ stage = "request" /\ expected = epoch
    /\ stage' = "reserved"
    /\ UNCHANGED <<history, signing, live>>

Rollback ==
    /\ route = "smtp"
    /\ (stage = "reserved" \/ (stage = "request" /\ expected # epoch))
    /\ stage' = "rollback"
    /\ UNCHANGED <<history, signing, live>>

StopSubmission ==
    /\ route = "smtp" /\ stage \in {"request", "reserved"}
    /\ stage' = "halt"
    /\ UNCHANGED <<history, signing, live>>

Retry ==
    /\ route = "smtp" /\ stage = "rollback"
    /\ attempts < MaxAttempts
    /\ attempts' = attempts + 1
    /\ expected' = epoch
    /\ stage' = "request"
    /\ UNCHANGED <<route, edit, epoch, holder, commits, dlp, signing, live>>

\* DLP is a transaction outcome witness, not a field on the queue row.
Submit ==
    /\ Admitted
    /\ \E result \in Checks :
          /\ dlp' = result
          /\ IF result = "pass"
             THEN /\ commits' = commits + 1
                  /\ stage' = "hot"
             ELSE /\ UNCHANGED commits
                  /\ stage' = "blocked"
    /\ UNCHANGED <<route, edit, fence, signing, live>>

\* Actual commit, unknown to the SMTP caller. No internal replay.
LoseCommitReply ==
    /\ route = "smtp" /\ stage = "hot"
    /\ stage' = "lost"
    /\ UNCHANGED <<history, signing, live>>

RepeatDraft ==
    /\ route = "jmap" /\ stage = "hot" /\ attempts < MaxAttempts
    /\ attempts' = attempts + 1
    /\ stage' = "repeat"
    /\ UNCHANGED <<route, edit, epoch, expected, holder, commits, dlp, signing, live>>

RejectDuplicate ==
    /\ stage = "repeat" /\ ~Admitted
    /\ stage' = "duplicate"
    /\ UNCHANGED <<history, signing, live>>

Drain ==
    /\ stage \in {"hot", "lost", "duplicate"}
    /\ stage' = "pending"
    /\ UNCHANGED <<history, signing, live>>

SelectDue ==
    /\ stage = "pending"
    /\ stage' = "selected"
    /\ UNCHANGED <<history, signing, live>>

Claim ==
    /\ stage = "selected"
    /\ stage' = "claimed"
    /\ live' = TRUE
    /\ UNCHANGED <<history, signing>>

\* Both signing results currently supply bytes to the transport.
PrepareWire ==
    /\ stage = "claimed"
    /\ signing' \in {"signed", "failed"}
    /\ stage' = "prepared"
    /\ UNCHANGED <<history, live>>

ExpireClaim ==
    /\ stage = "prepared" /\ live
    /\ live' = FALSE
    /\ UNCHANGED <<history, stage, signing>>

RecoverUnsent ==
    /\ stage = "prepared" /\ ~live
    /\ stage' = "pending"
    /\ signing' = "waiting"
    /\ UNCHANGED <<history, live>>

\* From this checkpoint onward live records validity at authorization.
BeginBody ==
    /\ stage = "prepared" /\ live
    /\ stage' = "marked"
    /\ UNCHANGED <<history, signing, live>>

WriteBody ==
    /\ stage = "marked"
    /\ stage' = "written"
    /\ UNCHANGED <<history, signing, live>>

RecordAcceptance ==
    /\ stage = "written"
    /\ stage' = "accepted"
    /\ UNCHANGED <<history, signing, live>>

Settle ==
    /\ stage \in {"written", "accepted"}
    /\ stage' = IF stage = "accepted" THEN "delivered" ELSE "uncertain"
    /\ UNCHANGED <<history, signing, live>>

Done ==
    /\ (stage \in (Saved \cup {"denied", "blocked", "halt", "delivered", "uncertain"})
        \/ (stage = "rollback" /\ attempts = MaxAttempts))
    /\ UNCHANGED vars

Next ==
    \/ ReplaceDraft
    \/ AdvanceEpoch
    \/ LoseDraftLease
    \/ RejectDraft
    \/ Reserve
    \/ Rollback
    \/ StopSubmission
    \/ Retry
    \/ Submit
    \/ LoseCommitReply
    \/ RepeatDraft
    \/ RejectDuplicate
    \/ Drain
    \/ SelectDue
    \/ Claim
    \/ PrepareWire
    \/ ExpireClaim
    \/ RecoverUnsent
    \/ BeginBody
    \/ WriteBody
    \/ RecordAcceptance
    \/ Settle
    \/ Done

NoCrossMessageMetadataDisclosure ==
    (route = "edit" /\ ~canRead /\ stage \in Saved) =>
        CASE reply = "omitted" -> stage = "root"
          [] reply = "same" -> stage = "retained"
          [] OTHER -> stage = "rejected"

NoDuplicateSubmissionAfterFence ==
    /\ commits <= 1
    /\ (commits > 0 => expected = epoch)

DlpMustPassBeforeSend ==
    (commits > 0 \/ stage \in Queued) => dlp = "pass"

NoSendOnRevokedLease ==
    /\ (route = "jmap" /\ commits > 0 => holder = "held" /\ expected = epoch)
    /\ (stage \in Marked => live)

DkimMustPassBeforeSend ==
    stage \in Sent => signing = "signed"

=============================================================================
