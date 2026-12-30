--------------------------- MODULE MailSyncModseq ---------------------------
EXTENDS Naturals

\* Two independent projections. A queue value of "off" selects only IMAP.
\* Bounds are exploration limits, not production retry limits.
CONSTANT MaxAttempts

\* first, second: one membership per client, marked until physical purge.
\* server/crates/protocols/imap/src/append.rs:366-388
\* sql/reducers/imap_store_deleted.sql:74-86
\* server/crates/protocols/imap/src/folders.rs:487-515
\* emailState: sql/reducers/utils.sql:95-103
\* priorHigh: observation just before the write, sql/reducers/imap_modseq.sql:15-22
\* changedAt: last message stamp or destruction journal state plus one.
\* sql/reducers/append_change.sql:80-98,121-124 and sql/reducers/imap_modseq.sql:47-50
VARIABLES first, second, emailState, priorHigh, changedAt

\* queue, due, attempts: one fixed (mailbox, message_pk, queue id), one MX slot.
\* sql/reducers/send.sql:584-605 and sql/reducers/smtp_outbound_settle.sql:67-99
\* localCopy: committed delivery evidence, sql/reducers/mail_deliver_attributed.sql:290-299,472-488
\* handedOff: sender flag, sql/reducers/send.sql:402-424,607-613
\* undo: transaction start relative to deadline and result, not a queue status.
\* sql/reducers/message_lifecycle.sql:328-357,395-399
VARIABLES queue, due, attempts, localCopy, handedOff, undo

\* pickA, pickB: observed attempt + 1 (zero means no selection). In this
\* slice each retry also changes xmin. No same-attempt requeue is modeled.
\* server/crates/protocols/smtp/src/outbound/mod.rs:438-446,571-593
\* owner: holder of the fresh claim token, zero when unclaimed.
\* sql/reducers/smtp_outbound_claim.sql:14-37
\* transfer: durable marker, possible peer acceptance and local checkpoint.
\* sql/reducers/smtp_outbound_progress.sql:24-45
\* server/crates/protocols/smtp/src/outbound/lease.rs:119-137
\* deliveries: external acceptance history independent of the local receipt.
\* server/crates/protocols/smtp/src/outbound/wire.rs:579-598
\* server/crates/domains/mail/src/classic_sync.rs:342-374 (counting oracle)
VARIABLES pickA, pickB, owner, transfer, deliveries

mailbox == <<first, second, emailState, priorHigh, changedAt>>
envelope == <<queue, due, attempts, localCopy, handedOff, undo>>
workers == <<pickA, pickB, owner, transfer, deliveries>>
vars == <<mailbox, envelope, workers>>

\* Empty mailbox starts at 1 (sql/reducers/imap_modseq.sql:5-9).
\* Alternatively start immediately before an owner submits a draft
\* (sql/reducers/jmap_email_submission.sql:313-350). All histories empty.
Init ==
    /\ first = "empty" /\ second = "empty"
    /\ emailState = 0 /\ priorHigh = 0 /\ changedAt = 1
    /\ queue \in {"off", "draft"}
    /\ due = FALSE /\ attempts = 0
    /\ localCopy = FALSE /\ handedOff = FALSE /\ undo = "idle"
    /\ pickA = 0 /\ pickB = 0 /\ owner = 0
    /\ transfer = "clear" /\ deliveries = 0

TypeOK ==
    /\ first \in {"empty", "live", "marked", "gone"}
    /\ second \in {"empty", "live", "marked", "gone"}
    /\ emailState \in 0..6 /\ priorHigh \in 0..6 /\ changedAt \in 1..7
    /\ queue \in {"off", "draft", "deferred", "sending", "removed",
                  "delivered", "uncertain"}
    /\ due \in BOOLEAN /\ attempts \in 0..MaxAttempts
    /\ localCopy \in BOOLEAN /\ handedOff \in BOOLEAN
    /\ undo \in {"idle", "early", "denied", "success"}
    /\ pickA \in 0..MaxAttempts /\ pickB \in 0..MaxAttempts
    /\ owner \in 0..2
    /\ transfer \in {"clear", "marked", "received", "recorded"}
    /\ deliveries \in 0..MaxAttempts

\* Each command below owns the mailbox row through commit. Explore every
\* serialization of two clients, not a read before the row lock.
\* sql/reducers/notify_state_change.sql:38-52 -> sql/reducers/utils.sql:99-102
\* sql/reducers/append_change.sql:80-98,121-124
CommitChange ==
    /\ queue = "off"
    /\ priorHigh' = emailState + 1
    /\ emailState' = emailState + 1
    /\ changedAt' = emailState' + 1
    /\ UNCHANGED <<envelope, workers>>

\* Each client appends once. The slot limit is a fixture bound.
\* server/crates/protocols/imap/src/append.rs:325-332,366-388,446-460
AppendFirst ==
    /\ first = "empty" /\ first' = "live" /\ UNCHANGED second
    /\ CommitChange

AppendSecond ==
    /\ second = "empty" /\ second' = "live" /\ UNCHANGED first
    /\ CommitChange

\* One changed deletion flag on a live selected UID. Mailbox before message.
\* server/crates/protocols/imap/src/messages.rs:3728-3744,3771-3786,3814-3849
\* sql/reducers/imap_store_deleted.sql:46-68,77-86,108-112
StoreFirst ==
    /\ first = "live" /\ first' = "marked" /\ UNCHANGED second
    /\ CommitChange

StoreSecond ==
    /\ second = "live" /\ second' = "marked" /\ UNCHANGED first
    /\ CommitChange

\* Either client may purge all marked members under the same mailbox lock.
\* One bump even for two removals. Empty purges have no visible effect.
\* server/crates/protocols/imap/src/folders.rs:451-464,487-523,663-673
\* sql/reducers/jmap_email.sql:1359-1362,1377-1389
PurgeMarked ==
    /\ (first = "marked" \/ second = "marked")
    /\ first' = IF first = "marked" THEN "gone" ELSE first
    /\ second' = IF second = "marked" THEN "gone" ELSE second
    /\ CommitChange

\* Unencrypted owner with a positive undo window and one external address.
\* Optional second recipient is local and receives a copy in this transaction.
\* server/crates/domains/jmap/src/http/submission.rs:431-462
\* sql/reducers/jmap_email_submission.sql:313-350
\* sql/reducers/send.sql:551,572-575,607-613 (immediate local delivery sets
\* submission_handed_off = true, preventing undo from claiming cancellation).
Submit ==
    /\ queue = "draft"
    /\ queue' = "deferred" /\ localCopy' \in BOOLEAN
    /\ handedOff' = localCopy'
    /\ UNCHANGED <<mailbox, due, attempts, undo, workers>>

\* Time crosses next_attempt_at (including equality). A pre-existing undo
\* transaction retains its own now(). Also abstracts waiting out backoff.
\* sql/reducers/message_lifecycle.sql:331-335
\* sql/reducers/smtp_outbound_claim.sql:18-23 and sql/reducers/smtp_outbound_settle.sql:96-99
ReachDeadline ==
    /\ queue = "deferred" /\ ~due /\ attempts < MaxAttempts
    /\ due' = TRUE
    /\ UNCHANGED <<mailbox, queue, attempts, localCopy, handedOff, undo, workers>>

\* One request. A late request or a missing first-attempt row fails immediately.
\* server/crates/domains/jmap/src/submission.rs:170-187
\* server/crates/domains/jmap/src/sql.rs:912-917
\* sql/reducers/message_lifecycle.sql:291-318,331-346
RequestUndo ==
    /\ queue \notin {"off", "draft"} /\ undo = "idle"
    /\ undo' = IF queue = "deferred" /\ attempts = 0 /\ ~due
               THEN "early" ELSE "denied"
    /\ UNCHANGED <<mailbox, queue, due, attempts, localCopy, handedOff, workers>>

\* DELETE rechecks the row against a competing claim, then locks the Sent
\* copy. No scheduled action in this branch. A non-null false flag passes.
\* sql/reducers/message_lifecycle.sql:328-357,369-399
\* sql/reducers/rule_replay_eligible.sql:12-14
CanRetract == queue = "deferred" /\ attempts = 0 /\ ~handedOff

Retract ==
    /\ undo = "early" /\ CanRetract
    /\ queue' = "removed" /\ undo' = "success"
    /\ UNCHANGED <<mailbox, due, attempts, localCopy, handedOff, workers>>

\* sql/reducers/message_lifecycle.sql:344-357
\* server/crates/domains/jmap/src/http/submission_actions.rs:121-127
RefuseUndo ==
    /\ undo = "early" /\ ~CanRetract
    /\ undo' = "denied"
    /\ UNCHANGED <<mailbox, queue, due, attempts, localCopy, handedOff, workers>>

\* Both workers can read the same due snapshot without owning it.
\* server/crates/protocols/smtp/src/outbound/mod.rs:414-416,438-446
Ready == queue = "deferred" /\ due /\ attempts < MaxAttempts

SelectA ==
    /\ Ready /\ pickA # attempts + 1 /\ pickA' = attempts + 1
    /\ UNCHANGED <<mailbox, envelope, pickB, owner, transfer, deliveries>>

SelectB ==
    /\ Ready /\ pickB # attempts + 1 /\ pickB' = attempts + 1
    /\ UNCHANGED <<mailbox, envelope, pickA, owner, transfer, deliveries>>

\* Conditional UPDATE of the exact version, then token creation. Losers
\* receive no raw reference. First release marks the exact Sent copy.
\* server/crates/protocols/smtp/src/outbound/mod.rs:571-595,620-629
\* sql/reducers/smtp_outbound_claim.sql:14-37
\* sql/dbschema/V001__baseline.sql:51445 and sql/reducers/rule_rescue_deferred_reply.sql:11-26
Claim(w, pick) ==
    /\ Ready /\ pick = attempts + 1
    /\ queue' = "sending" /\ owner' = w /\ handedOff' = TRUE
    /\ UNCHANGED <<mailbox, due, attempts, localCopy, undo,
                   pickA, pickB, transfer, deliveries>>

ClaimA == Claim(1, pickA)
ClaimB == Claim(2, pickB)

\* Only the winning worker's live token and attempt can advance progress.
\* Lock queue then claim. Expiry with an open marker is folded into recovery.
\* sql/reducers/smtp_outbound_progress.sql:17-38,52-58
\* server/crates/protocols/smtp/src/outbound/lease.rs:41-62,119-126
Current ==
    /\ queue = "sending"
    /\ ((owner = 1 /\ pickA = attempts + 1) \/ (owner = 2 /\ pickB = attempts + 1))

BeginTransfer ==
    /\ Current /\ transfer = "clear"
    /\ transfer' = "marked"
    /\ UNCHANGED <<mailbox, envelope, pickA, pickB, owner, deliveries>>

\* Count acceptance at the peer even if the final response never arrives.
\* server/crates/protocols/smtp/src/outbound/wire.rs:557-565,579-598
\* server/crates/protocols/smtp/src/outbound/lease.rs:126-136
PeerAccepts ==
    /\ Current /\ transfer = "marked"
    /\ transfer' = "received" /\ deliveries' = deliveries + 1
    /\ UNCHANGED <<mailbox, envelope, pickA, pickB, owner>>

\* Final 250 and successful durable checkpoint, distinct from wire acceptance.
\* server/crates/protocols/smtp/src/outbound/lease.rs:130-135
\* sql/reducers/smtp_outbound_progress.sql:35-45,50-58
Checkpoint ==
    /\ Current /\ transfer = "received"
    /\ transfer' = "recorded"
    /\ UNCHANGED <<mailbox, envelope, pickA, pickB, owner, deliveries>>

\* Locked settlement consumes this token, increments attempt and preserves
\* delivery history. Only deferred mail has another deadline to await.
\* sql/reducers/smtp_outbound_settle.sql:29-49,58-75,82-100
Finish(result) ==
    /\ Current
    /\ queue' = result /\ attempts' = attempts + 1
    /\ due' = FALSE /\ owner' = 0 /\ transfer' = "clear"
    /\ UNCHANGED <<mailbox, localCopy, handedOff, undo, pickA, pickB, deliveries>>

\* Complete negative final response on the only route clears the marker.
\* server/crates/protocols/smtp/src/outbound/wire.rs:557-565
\* server/crates/protocols/smtp/src/outbound/lease.rs:130-135
\* server/crates/protocols/smtp/src/outbound/mod.rs:709-716,984-999
\* sql/reducers/smtp_outbound_progress.sql:44-45
RefusalBackoff ==
    /\ transfer = "marked"
    /\ Finish("deferred")

\* An interrupted transfer or lost reply leaves the marker open. Under the
\* queue then claim locks, recovery rechecks expiry and settles without replay.
\* sql/reducers/smtp_outbound_recover.sql:21-32,44-55,71-100
\* sql/reducers/smtp_outbound_settle.sql:67-80
HoldUnknown ==
    /\ transfer \in {"marked", "received"}
    /\ Finish("uncertain")

\* A confirmed position settles even after worker loss.
\* server/crates/protocols/smtp/src/outbound/mod.rs:718-747
\* sql/reducers/smtp_outbound_recover.sql:86-100
\* sql/reducers/smtp_outbound_settle.sql:67-75,91-100
SettleAccepted ==
    /\ transfer = "recorded"
    /\ Finish("delivered")

\* Stutter only at the fixture boundary or a settled outcome.
\* server/crates/protocols/imap/src/folders.rs:510-523
\* sql/reducers/message_lifecycle.sql:395-399 and sql/reducers/smtp_outbound_settle.sql:73-75
Done ==
    /\ IF queue = "off"
       THEN first = "gone" /\ second = "gone"
       ELSE /\ undo \in {"denied", "success"}
            /\ (queue \in {"removed", "delivered", "uncertain"} \/ attempts = MaxAttempts)
    /\ UNCHANGED vars

Next ==
    \/ AppendFirst
    \/ AppendSecond
    \/ StoreFirst
    \/ StoreSecond
    \/ PurgeMarked
    \/ Submit
    \/ ReachDeadline
    \/ RequestUndo
    \/ Retract
    \/ RefuseUndo
    \/ SelectA
    \/ SelectB
    \/ ClaimA
    \/ ClaimB
    \/ BeginTransfer
    \/ PeerAccepts
    \/ Checkpoint
    \/ RefusalBackoff
    \/ HoldUnknown
    \/ SettleAccepted
    \/ Done

ModseqMonotonic == priorHigh < changedAt /\ changedAt = emailState + 1
NoUndoAndDeliver == undo = "success" => (~localCopy /\ deliveries = 0)
NoDoubleDeliveryOnRetry == deliveries <= 1
=============================================================================
