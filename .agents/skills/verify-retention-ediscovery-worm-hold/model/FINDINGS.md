# Retention worker can miss a newly committed hold policy

Source review at `9c6074047` predicts violations of `RetentionTagBlocksPurge`
and `PurgeOnlyWhenUnheld`. This is a source-derived trace. Neither the model
nor a concurrent database reproduction has been run here.

## Shortest counterexample

Start with one active message, one attachment and an expired tag whose policy
action is `delete`. Both the mailbox and item hold bits are false. Assume two
authorized transactions at read committed isolation and no unrelated blockers.

1. **The worker selects the message.** `enforce_retention` locks the mailbox
   and reads the expired delete action into the batch. Neither the tag nor the
   policy row is locked by this selection (`sql/reducers/retention.sql:61-103`).
   Pause before the tag delete, with the transaction still open.
2. **An administrator commits a hold.** The policy update request permits
   an action patch (`server/crates/http-adapters/src/retention_audit.rs:551-585`).
   `rust_compliance_retention_update` locks the policy, sets its action to
   `hold` and audits the update (`sql/reducers/rust_compliance_retention_update.sql:7-22`).
   The tag still references this policy. Its old deadline no longer authorizes deletion.
3. **The worker removes the tag and the message.** It deletes the tag using
   only message ID and receipt time, then deletes the message in the same
   transaction (`sql/reducers/retention.sql:103-111`). `recoverable_item_capture`
   would honor a hold action even after expiry, but its join now finds no tag
   (`sql/reducers/ex13_20_21_recoverable_quotas_pst.sql:147-158`). Both hold
   bits are clear, so no `BZ015` interrupts deletion. The attachment cascades
   (`sql/dbschema/V001__baseline.sql:54782-54786`). The worker counts a deletion
   and can commit (`sql/reducers/retention.sql:137-166`).

The migration copies have the same ordering and predicate
(`sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:13848-13878`
and `sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql:6896-6907`).

The model trace is `SelectExpired` → `ChangePolicyToHold` → `FinishRetention`.
All three transitions are necessary. An already held policy cannot enter
selection, and direct discovery and mailbox deletion inspect the intact tag.
A late item hold instead reaches `workerSkip` because the item bit remains
visible and the exception rolls back the tag deletion.

## Regression target

The missing protection is coordination between policy edits and deletion.
Before consuming the tag, lock the exact message, tag and policy and recheck
eligibility under those locks. The separate `purge_deleted_messages` path
illustrates locking and a fresh predicate at `sql/reducers/jmap_email.sql:1503-1533`.
Keep the model aligned with the actual lock boundary when the worker changes.

A two-session regression should order the policy commit before the worker's
final eligibility check. Require zero deletions, an intact tag, message and
attachment, and no destroyed journal entry. If selection locks the policy,
also check that the writer waits and the two transactions serialize.
Keep an uncontested expired deletion as a positive control.

Existing comparison cases include `sql/tests/retention.pg:114-126,159-173`
(expiry and rollback), `sql/tests/content_purge.pg:46-64,114-117` (held
counts and error propagation) and `sql/tests/ex13_20_21_recoverable_quotas_pst.pg:86-109,185-186`
(preimages, attachment roots and a hold past expiry).

## Other paths and caller obligations

- `content_purge_messages` catches only `BZ015` per row and counts a skip
  (`sql/reducers/content_purge.sql:53-81`). The item-only trigger can also
  raise that code (`sql/dbschema/V001__baseline.sql:4586-4595,51163`).
  Callers must authorize scope and resolve the intended message uniquely.
- `rust_admin_mailbox_delete` removes attachments first, but an uncaught
  message veto rolls back the entire transaction
  (`sql/reducers/rust_admin_mailbox_delete.sql:10-22`). Even after release,
  immutable evidence references the mailbox
  (`sql/dbschema/V029__ex13_20_21_recoverable_quotas_pst.sql:46-59,929-930`).
  Assume a mailbox otherwise eligible for direct deletion.
- A saved copy includes old attachment metadata and the MIME reference
  (`sql/reducers/ex13_20_21_recoverable_quotas_pst.sql:194-205`).
  `blob_has_live_reference` reads those roots (`sql/reducers/blob_gc.sql:436-444`).
  The caller must separately confirm object retention. The adapter starts
  `apply_legal_hold` after the item change commits and handles storage errors
  separately (`server/crates/http-adapters/src/compliance.rs:423-436,904-947`).
  The relational result alone cannot establish storage-level preservation.
