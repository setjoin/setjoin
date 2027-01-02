# Approval decision findings

These traces describe the expected behavior of one pending Drive share
at revision 1. The requester and the assigned substitute are distinct.
The substitute and primary mailbox remain enabled. All other grant
conditions hold.

## Policy diagnostic for an existing assignment

`NoRevokedDelegateApproval` asks for immediate revocation. Keep this strict
diagnostic enabled. The documented policy preserves the assigned reviewer
when the delegator clears future routing
(`sql/REFERENCE.md:2785-2788`, `sql/tests/set_approval_delegation.pg:23-32,49-52`).

1. **ClearDelegation.** The delegator clears the rule.
   `sql/reducers/set_approval_delegation.sql:18-21,37-56` locks the user,
   deletes the rule and increments the delegation revision. The pending
   request still names the substitute chosen at creation
   (`sql/reducers/approval_resolve_approver.sql:69-77`,
   `sql/reducers/approval_request_create.sql:23-29`).
2. **DecideOnline.** The substitute approves while the request is live.
   The stored reviewer satisfies `sql/reducers/approval_decide.sql:17-38,46-63`.
   The Drive wrapper applies the share
   (`sql/reducers/drive_share_approval_decide.sql:40-41,52-87`).

This is the expected two-step counterexample. Clearing after a grant
preserves its decision-time history. A timely link can also grant after
a clear. Check signed expiry independently in both delegation states.

## Signed expiry at the decision write

A link can expire after its second eligibility check while the request
remains live. For example, a request due at second 100.750 yields an
exclusive signed cutoff of 100
(`server/crates/domains/approvals/src/sql.rs:421-432`,
`server/crates/domains/approvals/src/notify.rs:55-75`).

1. **LockForEmail.** Before second 100, the verified POST locks the pending
   request for the bound reviewer, consumer and revision.
2. **RecheckEmail.** At 99.990, the second statement confirms eligibility.
   `Capability::decision_bindings` carries the verified epoch second into
   `EMAIL_DECIDE_DRIVE_SHARE` (`server/crates/domains/approvals/src/email.rs:97-134`,
   `server/crates/domains/approvals/src/sql.rs:339-377,400-405`).
3. **AdvanceTime.** The transaction waits for the Drive tree lock until
   second 100.010. The signed cutoff has arrived. The request lock still
   excludes competing decisions. The wrapper forwards the signed cutoff
   after the wait (`sql/reducers/drive_share_approval_decide.sql:40-41`).
4. **RefuseEmail.** The decision update requires the signed cutoff to exceed
   the current wall time (`sql/reducers/approval_decide.sql:46-75`). Equality
   also fails. The transaction returns `BZ108` and releases the lock with
   the request pending at revision 1. No grant or decision event commits.

The [scratch mutation](../SKILL.md#restore-the-deadline-bug-in-scratch)
removes only `now < LinkEnd` from `ApproveByEmail`. The same first three
steps then allow **ApproveByEmail** at rank 1. The history records
`email = TRUE` and `at = LinkEnd`, which must violate
`NoExpiredOrReplayedTokenApproval` even when delegation remains active.

## Regression checks

- In `server/bins/setjoind/tests/approvals/races.rs`, use
  `signed_share_expires_while_waiting_for_drive_tree` to observe a signed
  POST blocked before the cutoff. Release the lock after the cutoff with
  the request still live. Compare the request, membership, change sequence,
  journal, audit records and notification intents with their initial values.
  A fresh link should grant once at revision 2. Its replay must leave the
  entire result unchanged.
- Use `sql/tests/approval_decide.pg:19-49` for invalid and current deadlines,
  independent request expiry, signed denial, replay and the unsigned member
  path. The model projects one signed approval link. Other signed consumers
  share the reducer check through the contracts in
  `server/crates/domains/approvals/src/sql.rs:393-418`.
- Check rollback and duplicate decisions in `sql/tests/approval_lifecycle.pg:61-79,84-95`.
  The model counts only the core request event. Drive access and delegation
  changes have their own audits.

## Verified run

All 5 scratch mutations produced their named counterexample with exit 12.

The unchanged strict delegate diagnostic stops the full run at 15
distinct states in 0.81 seconds. `ClearDelegation` followed by `DecideOnline`
still produces `NoRevokedDelegateApproval` with exit 12 as required by
the assignment policy. Each of the other four checks reached 136 distinct
states with exit 0 when selected independently. The signed expiry check
took 0.80 seconds. One reachability probe reaches expiry before locking. Another shows a
timely decision surviving later expiry. The late-write mutation and the
HTTP race in `approvals/races.rs` cover expiry after the locked recheck.
