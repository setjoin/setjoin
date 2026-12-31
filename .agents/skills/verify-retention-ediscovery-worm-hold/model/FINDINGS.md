# A hold committed after selection blocks retention deletion

## Original failure

At `adb571b4f`, `enforce_retention` selected an expired delete tag while
holding the mailbox lock. It later deleted the tag by message ID and receipt
time before deleting the message (`sql/reducers/retention.sql:61-111`).
A policy writer could commit `hold` between those statements
(`sql/reducers/rust_compliance_retention_update.sql:7-22`).
With both hold bits clear, `recoverable_item_capture` could no longer find
the protective tag (`sql/reducers/ex13_20_21_recoverable_quotas_pst.sql:147-158`).
The worker could delete a protected message and its attachments.

## W158 lock boundary

At read committed isolation, the shortest policy race has three steps.

1. `SelectExpired` takes a candidate with an expired delete tag and both hold
   bits clear. The worker locks the mailbox. The tag and policy remain
   writable (`sql/reducers/retention.sql:57-80`).
2. `ChangePolicyToHold` commits the policy change before the worker locks
   the policy. The tag still points to that policy.
3. `FinishRetention` locks the exact message for update, then the tag and
   its policy for share in separate statements. These locks conflict with
   changes to the deadline or action. The delete requires both holds clear,
   the same policy, action `delete` and a non-null deadline at or before the
   batch cutoff (`sql/reducers/retention.sql:82-114`). The policy hold now
   produces `workerTagSkip`. The worker leaves the message and tag intact.

A late item hold produces `workerSkip`, including when a policy hold also
applies. `ChangeExpiry` can instead extend the deadline or set it to NULL.
Either change alone produces `workerTagSkip`. If the candidate remains
eligible, `workerGone` represents the message deletion. The tag stays
visible to the trigger until the foreign key cascade
(`sql/dbschema/V001__baseline.sql:54796-54807`).

The [scratch mutation](../SKILL.md#reproduce-the-late-hold) restores the
original outcome only for a late policy hold. It must violate both
`RetentionTagBlocksPurge` and `PurgeOnlyWhenUnheld`. The model assumes
the lock boundary. Database tests must exercise the waits and rollback.

## Database checks

- In `server/bins/mailctl/tests/v036_upgrade.py`, `exercise_retention`
  checks V036 before reducer reload. The late hold case locks the tag,
  waits for the worker to block and commits a policy hold. Require zero
  deletions, an intact tag and message, unchanged quota and state, and
  no destroyed journal entry, expiry trace or blob hint. Rollback permits
  deletion. The reverse order makes the policy writer wait for the worker.
- Check the same commit and rollback outcomes for deadline extension,
  NULL expiry and policy replacement. The policy deletion case must
  reject the referenced policy with `23503` without a deadlock.
  Release protection and require one deletion, then zero on retry.
- `sql/tests/retention.pg` covers the batch limit, late archive action,
  replacement, cutoff equality, hold release and rollback on queue failure.
  `sql/tests/ex13_20_21_recoverable_quotas_pst.pg` covers preimages,
  attachment roots and a hold past expiry.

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

## Verified run

TLC reached 442 distinct states in 0.82 seconds with exit 0.
All configured invariants and deadlock checking passed.
All 9 scratch mutations produced their named counterexample with exit 12.

The five reachability cases include an ordinary removal, a late message
hold, a policy hold, a future expiry and indefinite retention. PG17 also
exercised the V029 trigger veto on an otherwise eligible message and
continued with the next candidate. TLC may report the underlying `Edit`
action for any of its three aliases. The view uses the new edit to label it.
