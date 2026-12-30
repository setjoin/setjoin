-------------------- MODULE MigrationCheckpointIdempotency --------------------
EXTENDS Naturals, FiniteSets

CONSTANTS FirstSize, NewSize, Quota

\* One immutable binding. A and C are runner mail operations for versions
\* one and two. B is another reducer caller's key for version one. D is a
\* contact. A receipt denotes a completed transaction, never mere acceptance.
VARIABLES job, stage, wake, frozen, cursor, receipts, firstRows, newRows,
          imports, contacts, used

vars == <<job, stage, wake, frozen, cursor, receipts, firstRows, newRows,
          imports, contacts, used>>
objects == <<receipts, firstRows, newRows, imports, contacts, used>>
data == <<cursor, objects>>
control == <<job, wake, frozen>>

TypeOK ==
    /\ job \in {"pending", "fetching", "paused", "failed", "completed"}
    /\ stage \in {"queued", "leased", "bind", "fetch", "fenced", "mail",
                  "contact", "save", "signal", "pausing", "release", "handoff",
                  "idle", "checked", "error", "finish", "terminal"}
    /\ wake \in BOOLEAN
    /\ frozen \in 0..3
    /\ cursor \in 0..2
    /\ receipts \subseteq {"A", "B", "C", "D"}
    /\ firstRows \in 0..2
    /\ newRows \in 0..2
    /\ imports \in 0..2
    /\ contacts \in 0..2
    /\ used \in 0..Quota

\* The physical writes are counted even if a later replacement removes a row.
NoDuplicateMessageImport ==
    /\ imports = Cardinality(receipts \cap {"A", "C"})
    /\ firstRows + newRows = (IF "A" \in receipts THEN 1 ELSE 0)
    /\ newRows = (IF "C" \in receipts THEN 1 ELSE 0)
    /\ contacts = (IF "D" \in receipts THEN 1 ELSE 0)

UsedBytesMatchesLiveMessages ==
    used = FirstSize * firstRows + NewSize * newRows

\* The cursor is a page ordinal, independent of the runner's progress counter.
CheckpointNeverAdvancesPastUncommitted ==
    /\ (cursor >= 1 => ({"A", "D"} \subseteq receipts /\ contacts = 1))
    /\ (cursor = 2 => ("C" \in receipts /\ newRows = 1))
    /\ (job = "completed" => cursor = 2)

\* History saved on the pause commit and cleared only by the resume commit.
PausedJobSurvivesRecovery ==
    frozen # 0 => (job = "paused" /\ cursor + 1 = frozen)

\* Check the release itself, including the interval before active-map removal.
PauseDurableBeforeUnlock ==
    stage = "handoff" => job = "paused"

Init ==
    /\ job = "pending"
    /\ stage = "queued"
    /\ wake = FALSE
    /\ frozen = 0
    /\ cursor = 0
    /\ receipts = {}
    /\ firstRows = 0
    /\ newRows = 0
    /\ imports = 0
    /\ contacts = 0
    /\ used = 0

AtFetch == stage \in {"fetch", "fenced"}
MailKey == IF cursor = 0 THEN "A" ELSE "C"

\* Unobserved reads and I/O stutter. Each change below is a local control
\* event, a lease event or a single transaction. A crash loses the session.
MoveTo(s) ==
    /\ stage' = s
    /\ UNCHANGED <<control, data>>

ClaimLease ==
    /\ stage = "queued"
    /\ MoveTo("leased")

StartJob ==
    /\ stage = "leased"
    /\ job \in {"pending", "fetching"}
    /\ job' = "fetching"
    /\ stage' = "bind"
    /\ UNCHANGED <<wake, frozen, data>>

ResumeJob ==
    /\ stage = "leased"
    /\ job = "paused"
    /\ job' = "fetching"
    /\ frozen' = 0
    /\ stage' = "bind"
    /\ UNCHANGED <<wake, data>>

BindSource ==
    /\ stage = "bind"
    /\ MoveTo("fetch")

RejectBinding ==
    /\ stage = "bind"
    /\ MoveTo("error")

\* The local watch can interrupt a pending fetch or be seen before item two.
RequestPause ==
    /\ (AtFetch \/ stage = "contact")
    /\ MoveTo("signal")

ObservePause ==
    /\ stage = "signal"
    /\ MoveTo("pausing")

QueueResume ==
    /\ stage \in {"signal", "pausing", "release", "handoff"}
    /\ ~wake
    /\ wake' = TRUE
    /\ UNCHANGED <<job, stage, frozen, data>>

SavePause ==
    /\ stage = "pausing"
    /\ job = "fetching"
    /\ job' = "paused"
    /\ frozen' = cursor + 1
    /\ stage' = "release"
    /\ UNCHANGED <<wake, data>>

\* finalize_pause discards the error even on a definite pre-commit failure.
PauseWriteFails ==
    /\ stage = "pausing"
    /\ MoveTo("release")

ReleaseLease ==
    /\ stage = "release"
    /\ MoveTo("handoff")

TakeResume ==
    /\ stage = "handoff"
    /\ wake
    /\ wake' = FALSE
    /\ stage' = "queued"
    /\ UNCHANGED <<job, frozen, data>>

LeaveActive ==
    /\ stage = "handoff"
    /\ ~wake
    /\ MoveTo("idle")

\* Retry is admitted only for an inactive nonterminal job. A fresh task
\* reads the durable status after obtaining the session lock.
RetryJob ==
    /\ stage \in {"idle", "checked"}
    /\ job \in {"fetching", "paused"}
    /\ MoveTo("queued")

Crash ==
    /\ stage \in {"fetch", "fenced", "mail", "contact", "save"}
    /\ MoveTo("idle")

\* One peer scan at a fetch or after exit. A live lease blocks recovery.
Recover ==
    /\ stage \in {"idle", "fetch"}
    /\ job' = IF stage = "idle" /\ job = "fetching" THEN "failed" ELSE job
    /\ stage' = IF stage = "idle" THEN "checked" ELSE "fenced"
    /\ UNCHANGED <<wake, frozen, data>>

FetchPage ==
    /\ AtFetch
    /\ cursor < 2
    /\ MoveTo("mail")

\* migration_apply_mail_object_v2 and project_mail commit together.
ImportFirst ==
    /\ stage = "mail" /\ cursor = 0
    /\ "A" \notin receipts
    /\ used + FirstSize <= Quota
    /\ receipts' = receipts \cup {"A"}
    /\ firstRows' = firstRows + 1
    /\ imports' = imports + 1
    /\ used' = used + FirstSize
    /\ stage' = "contact"
    /\ UNCHANGED <<control, cursor, newRows, contacts>>

ReplayMail ==
    /\ stage = "mail"
    /\ MailKey \in receipts
    /\ MoveTo(IF cursor = 0 THEN "contact" ELSE "save")

\* Alternate SQL input for the same applied version and folder. The runner
\* itself regenerates A on retry. No new message or charge accompanies B.
RecordEquivalent ==
    /\ stage = "mail" /\ cursor = 0
    /\ "A" \in receipts /\ "B" \notin receipts
    /\ firstRows = 1
    /\ receipts' = receipts \cup {"B"}
    /\ stage' = "contact"
    /\ UNCHANGED <<control, cursor, firstRows, newRows, imports, contacts, used>>

RejectConflict ==
    /\ stage = "mail"
    /\ MailKey \in receipts
    /\ MoveTo("error")

ReplaceMail ==
    /\ stage = "mail" /\ cursor = 1
    /\ "C" \notin receipts
    /\ firstRows = 1
    /\ used - FirstSize + NewSize <= Quota
    /\ firstRows' = firstRows - 1
    /\ newRows' = newRows + 1
    /\ used' = used - FirstSize + NewSize
    /\ imports' = imports + 1
    /\ receipts' = receipts \cup {"C"}
    /\ stage' = "save"
    /\ UNCHANGED <<control, cursor, contacts>>

\* An alternate replacement of Quota + 1 bytes rolls back the entire call.
RejectOversize ==
    /\ stage = "mail" /\ cursor = 1
    /\ "C" \notin receipts
    /\ used - FirstSize + (Quota + 1) > Quota
    /\ MoveTo("error")

ImportContact ==
    /\ stage = "contact"
    /\ "D" \notin receipts
    /\ receipts' = receipts \cup {"D"}
    /\ contacts' = contacts + 1
    /\ stage' = "save"
    /\ UNCHANGED <<control, cursor, firstRows, newRows, imports, used>>

ReplayContact ==
    /\ stage = "contact"
    /\ "D" \in receipts
    /\ MoveTo("save")

RejectContact ==
    /\ stage = "contact" /\ "D" \notin receipts
    /\ MoveTo("error")

\* handle_batch reaches this point only after the last item returned success.
\* SQL validates the generation and publishes both cursor forms in one call.
SaveCheckpoint ==
    /\ stage = "save"
    /\ cursor' = cursor + 1
    /\ stage' = "fetch"
    /\ UNCHANGED <<control, objects>>

RejectCheckpoint ==
    /\ stage = "save"
    /\ MoveTo("error")

FailJob ==
    /\ stage = "error"
    /\ job' = "failed"
    /\ stage' = "terminal"
    /\ UNCHANGED <<wake, frozen, data>>

EndOfSource ==
    /\ AtFetch /\ cursor = 2
    /\ MoveTo("finish")

CompleteJob ==
    /\ stage = "finish"
    /\ job' = "completed"
    /\ stage' = "terminal"
    /\ UNCHANGED <<wake, frozen, data>>

Done ==
    /\ (stage = "terminal" \/ (stage = "checked" /\ job = "failed"))
    /\ UNCHANGED vars

Next ==
    \/ ClaimLease
    \/ StartJob
    \/ ResumeJob
    \/ BindSource
    \/ RejectBinding
    \/ RequestPause
    \/ ObservePause
    \/ QueueResume
    \/ SavePause
    \/ PauseWriteFails
    \/ ReleaseLease
    \/ TakeResume
    \/ LeaveActive
    \/ RetryJob
    \/ Crash
    \/ Recover
    \/ FetchPage
    \/ ImportFirst
    \/ ReplayMail
    \/ RecordEquivalent
    \/ RejectConflict
    \/ ReplaceMail
    \/ RejectOversize
    \/ ImportContact
    \/ ReplayContact
    \/ RejectContact
    \/ SaveCheckpoint
    \/ RejectCheckpoint
    \/ FailJob
    \/ EndOfSource
    \/ CompleteJob
    \/ Done
=============================================================================
