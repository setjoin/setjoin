# Submission fence findings

Source review at `9c6074047`. These are predicted shortest paths from the
model's initial states. No checker, database or transport test was run.
The original model retains both failures.

## Released draft can reach the queue

**Property** — `NoSendOnRevokedLease`. Two transitions from the JMAP start.

Assume an active shared draft, matching session, epoch 1, revision and source
locator, a valid send grant and identity, and one immediate external delivery.
The editor has no full access. All other checks succeed.

1. **Release the draft.** `mail_draft_lease_action` clears the holder and
   expiry together, leaving the session active and its epoch unchanged
   (`sql/reducers/mail_draft_lease_action.sql:34-49`).
2. **Submit that revision.** The active-row check and complete tuple admit
   the call to `mail_draft_submission_authorize`
   (`sql/reducers/jmap_email_submission.sql:126-134,159-171`). Both the holder
   inequality and expiry comparison evaluate to SQL NULL. With all other
   rejection conditions false, the PL/pgSQL branch does not raise. The grant
   and identity still pass. The holder-qualified update affects zero rows,
   yet the routine notifies and returns true
   (`sql/reducers/mail_draft_submission_authorize.sql:11-30`). The same
   transaction can call extended `send`, pass DLP, stage the external row
   and remove the source (`sql/reducers/jmap_email_submission.sql:318-328,424-449`,
   `sql/reducers/send.sql:1017-1020,1303-1308`).

This fails at submission commit, before any worker action. An initially held
lease needs one release before the invalid commit. A changed epoch or a
non-null past expiry instead triggers the stale-lease exception.

The reducer should require a positively matching holder and unexpired lease,
then require exactly one consumed row before success. A regression should
assert rejection after release, no Sent or queue effect and a surviving draft.
Test ordinary commit and repeat refusal alongside it.

## Active signing key failure can leave mail unsigned

**Property** — `DkimMustPassBeforeSend`. Seven transitions from the JMAP
start with a valid lease. SMTP reaches the same worker after one extra
reservation step.

Assume aligned envelope and author domains, a locally authored unsigned
message, an active key whose loading fails, and a reachable accepting MX.
This review requires a signature for that case. The existing signer test
explicitly expects unchanged bytes for an invalid active key
(`server/crates/protocols/smtp/tests/mail_auth.rs:446-484`).

1. **Commit the draft submission.** Extended `send` passes DLP and inserts
   one pending row into logged staging
   (`sql/reducers/jmap_email_submission.sql:320-328`,
   `sql/reducers/send.sql:1017-1020,1303-1308`).
2. **Drain staging.** `drain_outbound_hot` moves that row into the delivery
   queue in one statement (`sql/reducers/drain_outbound_hot.sql:5-12`).
3. **Select the due row.** `pending` reads the envelope and row version
   (`server/crates/protocols/smtp/src/outbound/mod.rs:438-445`).
4. **Claim the row.** `smtp_outbound_claim` records sending and issues the
   worker token (`sql/reducers/smtp_outbound_claim.sql:14-37`).
5. **Prepare the message.** `load_signer` converts a load error to absence.
   `sign_outbound` returns the input bytes for that result or a header error
   (`server/crates/protocols/smtp/src/mail_auth/signing.rs:123-145,264-284`).
   `deliver_item` receives bytes through a successful I/O result and proceeds
   to `recipients` (`server/crates/protocols/smtp/src/outbound/mod.rs:646-660,943-948`).
6. **Authorize the body.** After envelope success, `Lease::send` commits
   the live claim's in-flight marker
   (`server/crates/protocols/smtp/src/outbound/lease.rs:108-126`,
   `sql/reducers/smtp_outbound_progress.sql:24-39,52-58`).
7. **Transmit the unsigned body.** `transfer` calls `write_body` on the
   prepared bytes (`server/crates/protocols/smtp/src/outbound/wire.rs:557-582`).
   The first body write violates the requirement even if the final reply is lost.

Each preceding step supplies a prerequisite for that write. No retry, lease
failure or remote acknowledgement is required. The transport needs a distinct
required-signing failure outcome before body authorization. A regression
should check that no body reaches a peer on load or signing failure while an
aligned message with a usable active key arrives signed.

## Aligned behavior and caller obligations

- The W151 non-full-access branch restricts mailbox lookup to a locked read
  grant. Without it, nonempty references and changed targets raise `BZ005`.
  Omission clears the parent and starts a thread. An exact string can reuse
  only locked metadata (`sql/reducers/mail_draft_replace.sql:38-45,75-96,153-179`).
  The caller must bind the authenticated actor, mailbox and draft revision.
- SMTP retries only after a confirmed retryable rollback. Receipt creation
  and commit sit outside that loop
  (`server/crates/protocols/smtp/src/submission.rs:1207-1232,1259-1268`).
  A new SMTP transaction has no cross-session idempotency guarantee.
- Callers must enable DLP, supply the applicable cleartext and attachment
  evidence and preserve the checked content through queueing. The claim
  reducer relies on trusted queue writers. A block or raised evaluation
  failure prevents staging on these routes. The worker requires durable
  checkpoints and holds unresolved transfers for reconciliation
  (`sql/reducers/smtp_outbound_settle.sql:71-100`).
