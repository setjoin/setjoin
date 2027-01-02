# Mail synchronization findings at `9c6074047`

Source inspection found no open violation of the four configured invariants
within the [modeled bounds](../SKILL.md#bounds-and-interpretation). No model
or product tests ran for this refresh.

## FIXED in `cee7f7a6b` — mixed delivery and undo

The shortest historical `NoUndoAndDeliver` counterexample was
`Submit(localCopy = TRUE) → RequestUndo → Retract`. A local recipient
already had the message, but the future external queue entry left the Sent
copy's handoff flag false. Before the deadline the sender could remove the
queue row and see successful cancellation. No SMTP claim was needed.

- The fix accumulates direct and group delivery outcomes and records handoff
  on the Sent copy in the submission transaction
  (`sql/reducers/send.sql:551,562-575,599-613`,
  `sql/reducers/mail_deliver_attributed.sql:487-492`).
- The locked recheck reads that flag and raises `BZ022`, rolling back the
  tentative deletion (`sql/reducers/message_lifecycle.sql:328-357`,
  `sql/reducers/rule_replay_eligible.sql:12-14`). The HTTP response is 410
  (`server/crates/domains/jmap/src/http/submission_actions.rs:121-127`).
  The shortest early mixed trace now ends in `RefuseUndo` with the local
  copy and deferred row intact. External-only mail can still take `Retract`.
  `sql/tests/send_undo.pg:24-56` covers both cases.

The W129B record for `cee7f7a6b` reports 1,050 generated and 532 distinct
states with two attempts and zero errors. Its scratch change setting
`handedOff' = FALSE` failed `NoUndoAndDeliver` after 55 generated and 44
distinct states. Those counts are historical. The staged model retains the
same transitions. The view now explains refusal before any worker runs.

## Source boundaries checked at HEAD

- `c21802023` introduced `jmap_email_read_state` before the prior sync. For a
  supplied ordinary actor it checks selection, lifecycle, enabled status and
  ownership or read/full access. A send grant alone fails with `BZ006`
  (`sql/reducers/jmap_email.sql:5-34`, `sql/tests/rls_jmap_v017_delegate.pg:107-118`).
  The location lookup change in `f3e7d34f5` affects `jmap_email_set_destroy`
  (`sql/reducers/jmap_email.sql:1026-1050`). IMAP expunge still bumps once
  and journals each removal at that state (`sql/reducers/jmap_email.sql:1377-1389`).
- W151 (`46bf1094d`) restricts the shared draft definer under BYPASSRLS.
  Send-only replacement rejects nonempty references and allows clearing or
  preserving the locked reply target. Only a reader can resolve a new parent
  in that branch (`sql/reducers/mail_draft_replace.sql:75-95,153-179`).
  The replacement stamp also covers old UID retirement and destruction
  (`sql/reducers/mail_draft_replace.sql:250,266-277`). This is outside
  the unencrypted owner submission branch.
- The approval fingerprint check and scheduled snooze removal affect the
  extended `send` overload (`sql/reducers/send.sql:754,929-934,1205-1224`).
  The owner fixture has no explicit send time and passes the undo deadline
  to the ordinary overload (`sql/reducers/jmap_email_submission.sql:309-350`).
- SMTP fixture cleanup preserved UID cascades in `463a59bad`
  (`server/crates/protocols/smtp/oracle/submission-cleanup.sql:29-61`).
  Its child `cb22608cf` added regression probes for unrelated UIDs, holds
  and the separate commits
  (`server/crates/protocols/smtp/tests/support/submission_cleanup.rs:179-225,241-279,333-355,379-416`).
  Both predate `cee7f7a6b`. Fixture teardown never authorizes a delivery retry.

## Caller obligations

- Bind the authenticated actor and mailbox. Exclude privileged and actorless
  read shortcuts from ordinary requests. Recheck writable selection under
  the mailbox lock, retain the active UID until expunge and enable purge
  notification. Assume valid unique targets, sufficient quota and no hold.
- Supply one authorized owner draft, retain the unique Sent copy and its
  non-null handoff flag, and undo by that returned ID. Commit submission
  before requesting undo. Report success only on a committed `undone = true`.
- Keep the queue identity and recipient ordinal stable. Use the selected
  version for claim and its live token for progress. Commit the in-flight
  marker before sending. Assume a complete negative final reply means no
  acceptance. Preserve an unresolved marker for manual review and settle
  a saved acceptance locally. Same-attempt releases, additional routes,
  multiple external slots and operator intervention remain outside the model.
