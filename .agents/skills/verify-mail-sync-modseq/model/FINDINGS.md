# A mixed submission can appear canceled after local delivery

**Suspected product defect from source inspection.** The expected violation is
`NoUndoAndDeliver`. This is a predicted counterexample, pending central execution.

1. An owner sends an unencrypted draft to one local mailbox and one external
   address with a positive undo window and no explicit send time. Assume normal
   Sent retention, no approval hold and no discard rule. The ordinary owner
   branch passes a future time to `send` and returns the Sent copy's ID
   (`sql/reducers/jmap_email_submission.sql:177-180,309-350,461-465`).
2. The submission commits. The sender's copy starts with a false handoff flag
   and a Sent tag (`sql/reducers/send.sql:402-432`). The local recipient already
   has a readable copy (`sql/reducers/send.sql:552-570`,
   `sql/reducers/mail_deliver_attributed.sql:290-299,472-488`).
   The external address alone enters the deferred queue. With a future send
   time and at least one external address, the condition that sets the handoff
   flag is false (`sql/reducers/send.sql:580-607`). The release trigger runs
   on a later status update (`sql/dbschema/V001__baseline.sql:51445`).
3. Before the cutoff, the sender requests cancellation for that Sent ID.
   The matching deferred row still has zero attempts. Its deletion succeeds,
   and the locked message recheck trusts the false handoff flag
   (`sql/reducers/message_lifecycle.sql:328-357`,
   `sql/reducers/rule_replay_eligible.sql:12-14`).
4. The sender sees a successful cancellation and the Drafts tag returns.
   The local recipient keeps the copy. The tag swap affects only the sender
   (`sql/reducers/message_lifecycle.sql:369-399`,
   `server/crates/domains/jmap/src/http/submission_actions.rs:105-116`).

The model trace is `Submit` with local delivery, `RequestUndo`, then `Retract`.
No SMTP worker needs to win a race. The flag tracks release of the external
queue item, while the cancellation promise covers every recipient.

For a product regression, use separate committed submission and cancellation
transactions. Check recipient visibility, the returned cancellation result and
the external queue row together. Compare an external-only control and a mixed
envelope. Successful cancellation must leave neither recipient with a copy.
A repair could defer both routes until release or refuse cancellation once
any recipient has received the message. Keep the original trace as evidence
until the product behavior changes.

## W129B Remediation (`cee7f7a6b`)

- `fvh-p2-mail-undo-sql` updates `sql/reducers/send.sql:551,572-575,607-612` to set `submission_handed_off = true` whenever immediate local delivery occurs, and adds pgTAP regression test `sql/tests/send_undo.pg`.
- Model `Submit` synced (`handedOff' = localCopy'`). Live OpenJDK 21 TLC (`MailSyncModseq.cfg`, `MaxAttempts = 2`): **`RC=0`**, 1,050 generated / 532 distinct states, 0 errors.
- Scratch mutation reverting `handedOff' = FALSE` caught **`RC=12`** (`NoUndoAndDeliver`, 55 generated / 44 distinct states).
