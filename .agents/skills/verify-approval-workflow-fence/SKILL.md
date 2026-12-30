---
name: verify-approval-workflow-fence
description: Check single-winner approval decisions, delegation clears, email link expiry and replay, and transactional audit when approval reducers or signed review paths change.
---

# Verify the approval workflow

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with [the model](model/ApprovalWorkflowFence.tla),
[configuration](model/ApprovalWorkflowFence.cfg) and [view](model/ApprovalWorkflowFence.view.mjs).
Read [the two expected failures](model/FINDINGS.md) first. The model follows
the source. The checks require live delegation and an unexpired link at the
decision write. A run that stops at the first violation leaves other checks open.

## Source map

| Boundary | Source and behavior |
| --- | --- |
| Initial assignment | `sql/reducers/approval_active_delegate.sql:14-25` (`approval_active_delegate`) selects one current substitute. `sql/reducers/approval_resolve_approver.sql:69-77` (`approval_resolve_approver`) substitutes a user. `sql/reducers/approval_request_create.sql:23-36` (`approval_request_create`) stores the resolved reference and deadline. |
| Delegation clear | `sql/reducers/set_approval_delegation.sql:18-21,34-56` (`set_approval_delegation`) locks the delegator, deletes the routing rule and advances the user's delegation revision. `sql/tests/set_approval_delegation.pg:23-32,49-52` asserts that the request keeps its reviewer. |
| Request version | `sql/dbschema/V001__baseline.sql:5879-5899` (`approval_requests`) starts pending at revision 1. `sql/dbschema/V001__baseline.sql:3584-3603,50929` (`trg_approval_request_revision`) counts the exit from pending once, including immediate application. |
| Drive transaction | `sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:4271-4289,4314-4353,4367-4395` (`drive_member_grant`, `drive_share_approval_decide`) routes the request, locks the space, calls the decision reducer and applies an approved share. |
| Online decision | `server/crates/domains/approvals/src/lib.rs:188-197,239-264` (`validated_status`, `decide_consumer`) validates the result inside the write. `sql/reducers/approval_decide.sql:17-38,44-71` (`approval_decide`) locks the pending row, checks the assigned user and wall clock, writes the decision, audits and queues the notification. |
| Competing closures | `sql/reducers/approval_request_cancel.sql:9-27` (`approval_request_cancel`) requires the requester and time remaining. `sql/reducers/approval_expire_due.sql:8-34` (`approval_expire_due`) skips locked rows and checks the due cutoff again. Both audit the winning change. |
| Signed approval | `server/crates/domains/approvals/src/notify.rs:51-76` (`ApprovalNotify::deliver`) signs the projected expiry and revision. `server/crates/domains/approvals/src/email.rs:63-78,97-129` (`Capability::verify`, `bindings`, `decide`) verifies the claims and runs two checks before the consumer call. |
| Lock and recheck | `server/crates/domains/approvals/src/sql.rs:136-145,325-377,393-405` (`DECIDE_DRIVE_SHARE`, `email_eligible!`, `email_request!`, `EMAIL_LOCK`, `EMAIL_REQUEST`, `NOTIFY_REQUEST_LOOKUP`) binds the pending row, reviewer, consumer, revision and exclusive whole-second expiry. Only the first two decision queries carry the signed expiry. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every request, clock, link attempt, decision and log entry has a known shape and value. | A reviewer could mistake an unrecognized state for a safe refusal. |
| `SingleTerminalDecision` | One decision suffices. At most one approval, denial, withdrawal or expiry wins, with one version increase. Only expiry can win once the request is due. | A cancelled share could grant access or two users could see conflicting outcomes. |
| `NoRevokedDelegateApproval` | Authority must still be active when the substitute grants access. A later clear leaves an earlier grant valid. | A former delegate could grant access after the owner withdrew authority. |
| `NoExpiredOrReplayedTokenApproval` | The link can grant access only as the first decision, for its signed version and reviewer, strictly before its deadline. | An old message could grant access late or twice. |
| `AuditMatchesCommittedDecision` | Each committed outcome has exactly one corresponding request event with the right actor. A rollback leaves neither. | Investigators could miss a grant or attribute it to the wrong person. |

## Bounds and assumptions

- One pending `drive.share` request, a requester, a distinct delegator and
  one enabled substitute with an active primary mailbox. Quorum is one.
  One genuine approve link binds that substitute and request at revision 1.
  Repeated submissions reuse it. Pending status and revision enforce single
  use. There is no separate spent-token table in this path.
- `LinkEnd = 1` and `RequestEnd = 2` are ordered boundaries. At 0 both are
  open. At 1 the floored link deadline has arrived while the fractional
  request deadline is ahead. At 2 the request is due. The ranks represent
  no fixed duration. Assume a shared monotone clock and a fractional expiry.
- One permanent clear can interleave even while email holds the request
  lock. The stored assignment stays fixed. The four link phases are idle,
  locked, checked and refused. Failed transactions can retry. A terminal
  request and a refused submission end observation.
- A decision samples time and delegation at the guarded row update. Only
  successful transactions publish the request, version, consumer result and
  request audit together. The history records those samples separately from
  the audit. Both sequences allow two entries to expose a duplicate in a
  mutation. Normal histories have zero or one. The expiry worker projects
  one row of a batch. A skipped lock or losing online write has no effect.
- **Not covered** — policy selection, request edits, re-delegation, role
  groups, multi-reviewer workflows, other consumers, email denial links,
  signature implementation, clock skew, user or mailbox changes, separate
  Drive audit events, delivery, lock fairness and eventual completion.
  Callers must authenticate the bound actors, enforce scope, validate the
  consumer result and roll back the whole write on failure.

## Review and maintenance

1. Check the unmodified configuration first. Record each failure separately
   with its shortest trace. In scratch copies select each invariant alone
   with deadlock checking enabled. Use the type check alone to inspect the
   full graph. Keep the checked-in configuration strict.
2. Expect 148 distinct states by enumeration. Pending gives 22 (three
   pre-refusal phases at all three times and refusal at two times, each
   with two delegation values). Closed gives 126. At decision times 0, 1
   and 2 there are respectively four, four and one possible outcomes
   counting online and link grants separately. Multiply each by the
   remaining clock choices, three possible pairs of decision-time and
   current authority, and two link phases. Reconcile any count change.
3. Reach online approval and denial, requester cancellation, worker expiry
   and a successful link followed by refusal at time 0. Check that expiry
   waits for lock release, a deadline before recheck blocks the link,
   rollback allows retry, and clearing after a grant preserves its history.
   Compare the single request event and actor on every winning path.
4. For mutation checks only, start each row from a fresh scratch copy with
   two hypothetical repairs. In `DecideOnline` guard the existential body
   with `(result = "denied" \/ delegated) /\ Publish(result, "delegate", FALSE)`.
   In `ApproveByEmail` add `/\ delegated /\ now < LinkEnd`. Check that this
   reference passes first. Run each mutation separately and require the
   named failure. These guards describe stronger behavior than the source.

| Selector | Exact scratch guard mutation | Required witness |
| --- | --- | --- |
| `TypeOK` | In `AdvanceTime` replace `now < RequestEnd` with `now <= RequestEnd`. | Three ticks reach 3. |
| `SingleTerminalDecision` | Remove `status = "pending"` from `CancelRequest`. | Deny online, then withdraw the same request. |
| `NoRevokedDelegateApproval` | Replace the scratch `(result = "denied" \/ delegated)` guard in `DecideOnline` with `TRUE`. | Clear delegation, then approve online. |
| `NoExpiredOrReplayedTokenApproval` | Remove only the scratch `now < LinkEnd` guard from `ApproveByEmail`. | Lock, recheck, reach the link deadline, then grant through the link. |
| `NoExpiredOrReplayedTokenApproval` | In a separate copy replace the entire guard preceding `Publish` in `ApproveByEmail` with `(post = "checked" \/ (\E i \in DOMAIN commits : commits[i].email)) /\ delegated /\ now < LinkEnd`. | Submit successfully, then use the same link again at time 0. Isolate this selector because the duplicate also breaks the single-winner rule. |
| `AuditMatchesCommittedDecision` | In the `Publish` audit expression replace the `IF` guard `result = "applied"` with `result \in {"applied", "denied"}`. | A denial is logged as an approval. |

Discard the mutations. Reconcile reducer guards, transaction boundaries,
view labels, clock ranks, findings and source lines together before advancing
the sync marker. Rerun the original checks after every change.
