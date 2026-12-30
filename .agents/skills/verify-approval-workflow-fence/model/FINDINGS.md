# Approval decision findings

Source inspection at `9c6074047` predicts two violations of the ticket's
strict decision-time rules. The traces below are derived by hand. TLC and
database tests have not run here.

Both start with an unexpired, pending Drive share at revision 1. The
requester differs from the assigned delegate. The delegate and primary
mailbox remain enabled, the grant is valid and no other consumer check
fails. The requester reached this state through `drive_member_grant`
(`sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:4271-4289`).
The notifier has issued the delegate's approval link.

## A clear leaves the assigned delegate able to approve

`NoRevokedDelegateApproval` fails in two transitions.

1. **ClearDelegation.** The delegator commits `set_approval_delegation` with
   a null delegate. It locks the user, deletes the delegation and advances
   the user's delegation revision (`sql/reducers/set_approval_delegation.sql:18-21,37-56`).
   The pending request still names the substitute.
2. **DecideOnline.** The same substitute approves online through
   `decide_consumer` (`server/crates/domains/approvals/src/lib.rs:239-264`).
   The pending row lock, requester exclusion, deadline, enabled user and
   stored reviewer checks all pass (`sql/reducers/approval_decide.sql:17-38,46-69`).
   The wrapper grants membership and commits the applied share
   (`sql/reducers/drive_share_approval_decide.sql:39-40,63-86`).

The resolver substitutes a user before insertion
(`sql/reducers/approval_resolve_approver.sql:69-77`,
`sql/reducers/approval_request_create.sql:23-29`). The decision sees only
that assignment. A clear changes future routing. This behavior is explicit
in `sql/REFERENCE.md:2775-2778` and `sql/tests/set_approval_delegation.pg:23-32,49-52`.
The ticket requires the stronger ability to withdraw existing authority.
The shortest trace needs one clear and one grant. The reverse order is valid.

For a regression, keep the request pending across a committed clear and
require both direct and signed approvals by the old delegate to fail with
no membership change or decision event. Enforcing that rule requires a
way to distinguish a delegated assignment from a direct one and serialize
the decision with changes to its original grant.

## The signed deadline can pass after the locked recheck

`NoExpiredOrReplayedTokenApproval` fails in four transitions. Take the
request deadline as second 100 plus 750 milliseconds. The notifier signs
100 as the exclusive expiry (`server/crates/domains/approvals/src/sql.rs:393-405`,
`server/crates/domains/approvals/src/notify.rs:55-75`).

1. **LockForEmail.** Before second 100, the signed POST passes verification
   and `EMAIL_LOCK` locks the matching pending row
   (`server/crates/admin-adapters/src/approvals.rs:68-109`,
   `server/crates/domains/approvals/src/email.rs:63-78,116-124`).
2. **RecheckEmail.** At 99.990 seconds, `EMAIL_REQUEST` repeats eligibility
   under the lock. The signed expiry exceeds the current whole second
   (`server/crates/domains/approvals/src/sql.rs:339-357,362-377`).
3. **AdvanceTime.** The clock crosses 100 before the decision update.
   The transaction can wait for the Drive space lock here
   (`sql/reducers/drive_share_approval_decide.sql:30-40`,
   `sql/reducers/drive_tree_lock.sql:4-9`). The request lock cannot stop time.
4. **ApproveByEmail.** At 100.010 seconds the request is still live.
   The consumer receives request, actor, decision and comment
   (`server/crates/domains/approvals/src/email.rs:125-128`,
   `server/crates/domains/approvals/src/sql.rs:136-145`).
   `approval_decide` checks the full request timestamp alone
   (`sql/reducers/approval_decide.sql:32-34,46-53`). The grant and request
   audit can commit after the signed cutoff.

Both eligibility statements must precede the cutoff and the decision must
follow it. Expiry before the second statement causes refusal. At or beyond
100.750 the request check also refuses. The gap concerns a first use that
was timely at admission and late at the write. A replay after success finds
a closed request at revision 2.

For a regression, hold the space lock until the signed deadline passes
after the recheck, release it before the request deadline and require
rollback with revision 1 and no grant or decision audit. A decision-time
check needs the verified signed deadline at the guarded write.

## Other checks and caller obligations

The pending predicates, revision trigger and transactional request audit
support a single winner. Compare `sql/tests/approval_lifecycle.pg:61-79,84-95`
for rollback and duplicate-decision assertions on the common lifecycle.
The model assumes the trusted caller preserves actor and request bindings,
rejects a failed projection and commits the consumer effect and audit in
one transaction. It counts the core request event alone. A separate Drive
access audit and the delegation clear's own audit target different objects.
