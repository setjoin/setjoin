------------------- MODULE RetentionEdiscoveryWormHold -------------------
EXTENDS Naturals, FiniteSets

CONSTANT MaxEdits
VARIABLES itemHold, boxHold, tag, edits, owed, history, phase
vars == <<itemHold, boxHold, tag, edits, owed, history, phase>>

\* One delivered message with one attachment. "hold" can be past expiry.
Tags == {"absent", "future", "forever", "expired", "hold"}
Changes == {"subject", "soft", "detach"}
Available == {"open", "contentSkip", "boxAbort", "workerSkip", "workerTagSkip"}
Removed == {"contentGone", "boxGone", "workerGone"}

TypeOK ==
    /\ itemHold \in BOOLEAN
    /\ boxHold \in BOOLEAN
    /\ tag \in Tags
    /\ edits \subseteq Changes
    /\ Cardinality(edits) <= MaxEdits
    /\ owed \in BOOLEAN
    /\ history \in {"empty", "version", "deletion"}
    /\ phase \in Available \cup Removed \cup {"selected"}

Init ==
    /\ itemHold \in BOOLEAN
    /\ boxHold \in BOOLEAN
    /\ tag \in Tags
    /\ edits = {}
    /\ owed = FALSE
    /\ history = "empty"
    /\ phase = "open"

Ready == phase \in Available
Tagged == tag \in {"future", "forever", "hold"}
Protected == itemHold \/ boxHold \/ Tagged

\* rust_compliance_message_hold.sql:12-18 updates the message, not the box.
\* Even a worker holding the mailbox lock has not yet locked this row.
PlaceItemHold ==
    /\ Ready \/ phase = "selected"
    /\ ~itemHold
    /\ itemHold' = TRUE
    /\ phase' = IF Ready THEN "open" ELSE "selected"
    /\ UNCHANGED <<boxHold, tag, edits, owed, history>>

ReleaseItemHold ==
    /\ Ready
    /\ itemHold
    /\ itemHold' = FALSE
    /\ phase' = "open"
    /\ UNCHANGED <<boxHold, tag, edits, owed, history>>

ReleaseMailboxHold ==
    /\ Ready
    /\ boxHold
    /\ boxHold' = FALSE
    /\ phase' = "open"
    /\ UNCHANGED <<itemHold, tag, edits, owed, history>>

ExpireDeleteTag ==
    /\ Ready
    /\ tag = "future"
    /\ tag' = "expired"
    /\ phase' = "open"
    /\ UNCHANGED <<itemHold, boxHold, edits, owed, history>>

\* ex13_20_21_recoverable_quotas_pst.sql:126-158,194-207. A folder denotes the whole
\* OLD image including the attachment. The obligation samples the pre-state
\* independently of the trigger's decision to write evidence.
Edit(kind) ==
    /\ Ready
    /\ Cardinality(edits) < MaxEdits
    /\ edits' = edits \cup {kind}
    /\ owed' = Protected
    /\ history' = IF itemHold \/ boxHold \/ Tagged
                  THEN IF kind = "soft" THEN "deletion" ELSE "version"
                  ELSE history
    /\ phase' = "open"
    /\ UNCHANGED <<itemHold, boxHold, tag>>

EditSubject == Edit("subject")
SoftDelete == Edit("soft")
DeleteAttachment == Edit("detach")

\* content_purge.sql:45-81. BZ015 rolls back this row and counts it held.
\* After any successful purge, flags and tag describe the instant before
\* removal, not surviving database rows. Earlier versions remain immutable.
ContentPurge ==
    /\ Ready
    /\ phase' = IF itemHold \/ boxHold \/ Tagged
                THEN "contentSkip" ELSE "contentGone"
    /\ UNCHANGED <<itemHold, boxHold, tag, edits, owed, history>>

\* rust_admin_mailbox_delete.sql:11-22. A message veto or a history FK
\* failure rolls back even the earlier attachment delete and its capture.
DeleteMailbox ==
    /\ Ready
    /\ phase' = IF Protected \/ history # "empty"
                THEN "boxAbort" ELSE "boxGone"
    /\ UNCHANGED <<itemHold, boxHold, tag, edits, owed, history>>

\* retention.sql:57-80. The worker holds the mailbox lock. The batch
\* identifies a candidate whose tag and policy can still change.
SelectExpired ==
    /\ Ready
    /\ tag = "expired"
    /\ ~itemHold /\ ~boxHold
    /\ phase' = "selected"
    /\ UNCHANGED <<itemHold, boxHold, tag, edits, owed, history>>

\* rust_compliance_retention_update.sql:7-21 locks only the policy row.
ChangePolicyToHold ==
    /\ phase = "selected"
    /\ tag = "expired"
    /\ tag' = "hold"
    /\ UNCHANGED <<itemHold, boxHold, edits, owed, history, phase>>

ChangeExpiry ==
    /\ phase = "selected"
    /\ tag = "expired"
    /\ tag' \in {"future", "forever"}
    /\ UNCHANGED <<itemHold, boxHold, edits, owed, history, phase>>

\* retention.sql:82-114. Lock the message, tag and policy. Recheck the
\* live values in DELETE while the tag is still visible to the trigger.
FinishRetention ==
    /\ phase = "selected"
    /\ phase' = IF itemHold \/ boxHold THEN "workerSkip"
                ELSE IF tag = "expired" THEN "workerGone"
                ELSE "workerTagSkip"
    /\ UNCHANGED <<itemHold, boxHold, tag, edits, owed, history>>

Done ==
    /\ phase \in Removed
    /\ UNCHANGED vars

Next ==
    \/ PlaceItemHold
    \/ ReleaseItemHold
    \/ ReleaseMailboxHold
    \/ ExpireDeleteTag
    \/ EditSubject
    \/ SoftDelete
    \/ DeleteAttachment
    \/ ContentPurge
    \/ DeleteMailbox
    \/ SelectExpired
    \/ ChangePolicyToHold
    \/ ChangeExpiry
    \/ FinishRetention
    \/ Done

HeldMailNeverPurged == (itemHold \/ boxHold) => phase \notin Removed

RetentionTagBlocksPurge ==
    tag \in {"future", "forever", "hold"} => phase \notin Removed

VersionCapturedBeforeHeldEdit ==
    owed => history = (IF "soft" \in edits THEN "deletion" ELSE "version")

HoldSkipRequiresProtection ==
    /\ (phase = "contentSkip" => Protected)
    /\ (phase = "workerSkip" => itemHold \/ boxHold)
    /\ (phase = "workerTagSkip" => Tagged /\ ~itemHold /\ ~boxHold)

PurgeOnlyWhenUnheld ==
    phase \in Removed =>
        /\ ~itemHold /\ ~boxHold
        /\ tag \in {"absent", "expired"}
        /\ (phase = "workerGone" => tag = "expired")
        /\ (phase = "boxGone" => history = "empty")
=============================================================================
