---
name: verify-mail-sync-modseq
description: Check mail synchronization and delivery safety when changing IMAP MODSEQ updates, JMAP undo-send deadlines, or SMTP claims, checkpoints, recovery and retries.
---

# Verify mail synchronization and delivery

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with [MailSyncModseq.tla](model/MailSyncModseq.tla),
[MailSyncModseq.cfg](model/MailSyncModseq.cfg) and the [English view](model/MailSyncModseq.view.mjs).
Keep deadlock checking enabled. Record the revision, bounds, distinct states,
action coverage and each invariant result. The mixed-recipient defect is
[fixed](model/FINDINGS.md). Expect refusal after local delivery and successful
early cancellation for external-only mail before a claim. Treat either mismatch
as a regression.

## Properties

| Invariant | Required behavior | User harm if violated |
| --- | --- | --- |
| `TypeOK` | Each position, history and worker value stays within its declared domain. | An invalid state can hide a lost change or an unintended delivery from review. |
| `ModseqMonotonic` | Each changing commit stamps a value strictly above the preceding mailbox high and equal to the new high. | A client syncing since the old high could miss new mail, a flag change or a removal. |
| `NoUndoAndDeliver` | A successful cancellation and any recipient acceptance for that submission must never coexist, in either order. | A recipient could read mail the sender believes was withdrawn. |
| `NoDoubleDeliveryOnRetry` | The same external recipient slot may accept at most one copy across all attempts for the submission key. | A retry could give someone duplicate mail even if the sender sees one receipt. |

## Source map

Line references are repository relative. Check the actual transaction boundaries
and predicates before interpreting a trace.

| Operation | Covered files and functions |
| --- | --- |
| IMAP writers | `server/crates/protocols/imap/src/append.rs:299-332,366-418,446-460` `append_in_tx`, `server/crates/protocols/imap/src/messages.rs:3619-3640,3718-3744,3771-3786,3814-3867` `locked_flags` and `store_in_tx`, `server/crates/protocols/imap/src/folders.rs:439-464,487-523,558-571,638-673` `purge_deleted`, `expunge` and `validate_purge_result` |
| Change stamps | `sql/reducers/imap_store_deleted.sql:25-43,46-86,108-112` `imap_store_deleted`, `sql/reducers/jmap_email.sql:1276-1313,1321-1331,1345-1362,1377-1399` `jmap_email_purge`, `sql/reducers/notify_state_change.sql:38-52` `notify_state_change`, `sql/reducers/utils.sql:95-103` `bump_email_state`, `sql/reducers/append_change.sql:80-98,121-124` `append_email_change`, `sql/reducers/imap_modseq.sql:15-37` `imap_mailbox_highestmodseq` |
| UID retirement | `sql/reducers/trg_imap_membership_uid_retire.sql:5-39` `trg_imap_membership_uid_retire` uses the pre-bump state plus two unless given the post-bump MODSEQ. `sql/reducers/imap_modseq.sql:47-66,108-112,203-259` `imap_vanished_uids_since` matches a retired membership at journal state plus one and excludes still-present UIDs. |
| Read and draft boundaries | `sql/reducers/jmap_email.sql:5-34,84,199,435,1104` `jmap_email_read_state` gates Email reads. `sql/reducers/mail_draft_replace.sql:21-47,57-65,75-95,153-179,250,266-277` `mail_draft_replace` limits send-only delegates and journals the old draft at the replacement state. Neither path authorizes an IMAP write. |
| Submission and cancellation | `server/crates/domains/jmap/src/http/submission.rs:423-463` `worker_submission_create`, `server/crates/domains/jmap/src/http/submission_actions.rs:43,95-128` `try_action`, `server/crates/domains/jmap/src/submission.rs:170-187` `undo`, `server/crates/domains/jmap/src/sql.rs:901-921` `SUBMISSION_SET` and `SUBMISSION_UNDO` |
| Local and external routing | `sql/reducers/jmap_email_submission.sql:170-180,309-350,424-466` `jmap_email_submission_set`, `sql/reducers/send.sql:402-432,547-617,620-624` owner `send`, `sql/reducers/mail_deliver_attributed.sql:290-299,472-488` `mail_deliver_attributed_v3`, `sql/reducers/message_lifecycle.sql:278-357,369-399` `undo_send`, `sql/reducers/rule_replay_eligible.sql:12-14` `rule_replay_eligible` |
| Dispatch and retry | `server/crates/protocols/smtp/src/outbound/mod.rs:402-450,571-598,611-629,709-764,766-790,889-899,943-999` `recover`, `pending`, `claim`, `deliver_item`, `settle`, `recipients` and `failed`, `server/crates/protocols/smtp/src/outbound/lease.rs:41-62,101-137` `progress` and `send`, `server/crates/protocols/smtp/src/outbound/wire.rs:557-598` `transfer` and `write_body` |
| Durable worker transitions | `sql/reducers/smtp_outbound_claim.sql:14-37` `smtp_outbound_claim`, `sql/dbschema/V001__baseline.sql:51445` `trg_outbound_queue_rule_reply`, `sql/reducers/rule_rescue_deferred_reply.sql:11-26` `rule_rescue_deferred_reply`, `sql/reducers/smtp_outbound_progress.sql:17-58` `smtp_outbound_progress`, `sql/reducers/smtp_outbound_recover.sql:21-108` `smtp_outbound_recover`, `sql/reducers/smtp_outbound_settle.sql:29-104` `smtp_outbound_settle` |
| Independent count comparison | `server/crates/domains/mail/src/classic_sync.rs:316-374` `verify` checks stable replay and delivery counts. This is an evidence oracle only. The SMTP worker enforces its own queue and claim checks. |
| SMTP fixture only | `server/crates/protocols/smtp/oracle/submission-cleanup.sql:2-6,29-61` keeps UID cascades active. `server/crates/protocols/smtp/tests/support/submission_cleanup.rs:179-225,241-279,379-416` checks the unrelated membership and separate purge and identity commits. |

## Bounds and interpretation

`Init` selects one of two independent histories. They share no modeled writes.
The previous run recorded 532 distinct states. Keep both workers, their
stale selections and both recipient cases visible at this bound.

- **Mailbox.** Two clients each append once and may mark their own message
  deleted once in one selected writable folder. Either may expunge all marked
  messages. Mailbox row locks serialize the commits, including the one bump
  for a purge of both messages. The initial high is 1 and six separate commits
  can reach 7. Only state-changing commands appear. Authorization, quota,
  valid targets and absence of holds are assumed.
- **Submission.** One unencrypted owner draft, one Sent copy, one external
  recipient and optionally one successful local delivery. Assume a positive
  undo window, no explicit send time, no discard or approval hold and one
  cancellation request. A delivered local copy sets `handedOff` in `Submit`.
  Refusing undo rolls back the queue deletion. Equality belongs to dispatch.
  An earlier transaction retains its timestamp and must win the row deletion.
- **Transport.** Two workers can select the same row. The submission key is
  the fixed mailbox and Sent primary key with one durable queue row and one
  external ordinal. Each settled retry changes both attempt and row version.
  Only the token holder advances the body. One route, two attempts including
  the initial attempt, and one backoff suffice to expose a duplicate. A
  complete negative final reply permits retry. A lost reply can follow real
  acceptance, so an unresolved body requires manual review. The attempt
  bound ends exploration even if production would retry later.

Excluded are cross-history interference, wire ordering of IMAP replies,
UID validity changes, conditional STORE conflicts, journal pruning, local-only
mail, scheduled actions, delegated or encrypted sends, recalls, new client
submissions reusing a header, multi-recipient SMTP settlement, other MX routes,
same-attempt lease replacement, heartbeat timing, data loss and liveness.

## Read and maintain the model

1. Follow the shortest failing trace against the cited locks and commits.
   Distinguish actual recipient acceptance from the sender's handoff flag
   and saved reply. If every step is possible, retain the failure and record
   the inputs, harm and evidence in the findings. If a real guard rules out
   the trace, correct the transition and its citation. Preserve the property.
2. A first failure can stop exploration. Request continued exploration for
   coverage and keep the failing result. Check both purge sizes, early and
   late cancellation, both winners of the claim race, a stale selection,
   refusal followed by retry, lost acknowledgement and confirmed settlement.
   Missing branches, skipped checks or unexplained deadlocks leave verification
   incomplete.
3. In separate disposable copies, remove one guard at a time. Keep the full
   `Init`, all four invariants and deadlock checking enabled. Require the
   named failure and inspect its shortest trace. A different error or a
   passing mutation leaves the check incomplete.

| Expected failure | Scratch guard removal | Witness |
| --- | --- | --- |
| `TypeOK` | Remove the `first = "empty"` precondition from `AppendFirst`. | Seven consecutive appends by A take `emailState` to 7, beyond the six-commit bound. |
| `ModseqMonotonic` | Drop strict advancement in `CommitChange` by replacing `emailState' = emailState + 1` with `emailState' = emailState`. | The first append stamps 1, equal to `priorHigh'`. |
| `NoUndoAndDeliver` | Remove `/\ ~handedOff` from `CanRetract`. | Mixed `Submit`, `RequestUndo`, `Retract` grants undo with a local copy. |
| `NoDoubleDeliveryOnRetry` | Remove the requirement for a definite refusal in `RefusalBackoff` by allowing `transfer \in {"marked", "received"}`. | After `PeerAccepts`, take the backoff without a checkpoint. Reach the retry deadline, select, claim, begin and accept again. |

4. When behavior changes, update guards, atomic steps, citations, bounds and
   view together. Compare the unmodified model with each scratch result.
   Distinguish the source sync revision from the last executed check.
