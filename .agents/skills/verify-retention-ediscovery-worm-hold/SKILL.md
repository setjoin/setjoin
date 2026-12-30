---
name: verify-retention-ediscovery-worm-hold
description: Check retention expiry, litigation holds, recoverable versions, eDiscovery purge and mailbox deletion when changing mail protection or cleanup.
---

# Verify mail preservation and purge

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with [the model](model/RetentionEdiscoveryWormHold.tla),
[configuration](model/RetentionEdiscoveryWormHold.cfg) and [view](model/RetentionEdiscoveryWormHold.view.mjs).
Read [the policy change finding](model/FINDINGS.md) before interpreting failures.
Source inspection predicts a counterexample. Central verification is pending.

## Source map

| Source | Behavior represented |
| --- | --- |
| `sql/reducers/retention.sql:8-40` | `tag_retention` chooses a domain policy before the global default and stores the deadline. Start after tagging. |
| `sql/reducers/retention.sql:50-111,137-147` | `enforce_retention` locks mailboxes, selects expired delete tags, removes the tag before the message and skips a row on `BZ015`. |
| `sql/reducers/rust_compliance_retention_update.sql:7-22` | `rust_compliance_retention_update` locks and changes the policy action with an audit record. |
| `sql/reducers/rust_compliance_message_hold.sql:6-19` | `rust_compliance_message_hold` changes the item bit and audits the change together. |
| `sql/dbschema/V029__ex13_20_21_recoverable_quotas_pst.sql:46-59,923-941` | `recoverable_item_versions` references the mailbox. `trg_recoverable_message` covers subject, deletion flag and physical deletion. The history trigger bars changes and the two hold triggers restrict writers. |
| `sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql:12184-12186` | `trg_recoverable_attachment` runs before attachment writes, including deletion. |
| `sql/reducers/ex13_20_21_recoverable_quotas_pst.sql:82-158,194-207` | `recoverable_item_capture` locks the mailbox, rechecks the attachment parent, tests the old item, mailbox and tag, then rejects purge or saves the preimage with attachment metadata. |
| `sql/reducers/jmap_email.sql:976,1036-1054` | `jmap_email_set_destroy` sets the deleted flag when already in Trash or when Trash is absent. |
| `sql/reducers/content_purge.sql:14-19,33-81,84-106` | `content_purge_messages` locks mailboxes and counts a held row separately from a deletion. Other errors propagate. |
| `sql/reducers/rust_admin_mailbox_delete.sql:6-22` | `rust_admin_mailbox_delete` locks the mailbox and removes attachments, messages and the mailbox in one transaction. |
| `server/crates/domains/compliance/src/sql.rs:141-146,616-620,663-667` | `MESSAGE_HOLD`, `CONTENT_PURGE` and `RETENTION_UPDATE` identify the live reducer calls. |
| `server/crates/domains/compliance/src/content.rs:75-121` and `sql/reducers/rust_compliance_admin_ops.sql:9-28` | `purge` requires an audited result from `rust_compliance_content_purge` and decodes deleted, held and missing counts. |
| `server/crates/domains/compliance/src/retention.rs:74-106` | `update` sends the policy patch through an independent audited request. |
| `server/crates/http-adapters/src/compliance.rs:408-436` | The hold handler calls `apply_legal_hold` after the database commit when object protection is enabled. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Each state describes one allowed combination of holds, policy, changes, evidence and outcome within the edit limit. | An invalid trace can hide a real loss or suggest a false alarm. |
| `HeldMailNeverPurged` | Either an item hold or a mailbox hold keeps the message present, even after soft deletion. | A custodian loses evidence still under litigation hold. |
| `RetentionTagBlocksPurge` | An unexpired tag, indefinite retention or a hold policy prevents removal, even when the worker already selected the message. | Newly protected mail can disappear during scheduled cleanup. |
| `VersionCapturedBeforeHeldEdit` | A protected edit or attachment removal saves the original in Versions. A protected soft deletion saves it in Deletions. The copy survives release. | Reviewers cannot reconstruct the original message and its files. |
| `HoldSkipRequiresProtection` | Discovery reports a held row only with a protection in force. The worker can report a hold skip after removing the tag only if a hold bit remains. | An administrator may trust a false explanation for a missed purge. |
| `PurgeOnlyWhenUnheld` | Successful removal needs both holds clear and no protective tag. Scheduled deletion needs an expired delete policy. Mailbox removal also needs no preserved versions. | A stale decision can destroy mail or orphan its audit evidence. |

## Bounds and assumptions

- `MaxEdits = 1`. One mailbox, one existing message identified by a unique ID and receipt time, one attachment, at most one policy tag, one worker and one policy writer. Initial states cross both independent hold bits with five tag cases. They represent no tag, future delete, no deadline, expired delete and a hold action even past expiry.
- Choose at most one subject change, soft deletion or separate attachment removal per trace. A recorded folder represents the complete old message, MIME reference and attachment list. Whether capture was required is sampled before the change. Release and expiry leave that obligation and the saved copy intact.
- An authorized item writer can place a hold after worker selection. A mailbox hold can be present initially and released independently. Time advances only across the finite delete deadline. Ordinary purge and edit steps use stable policy inputs. Only the scheduled worker admits a concurrent policy switch.
- The selected worker still holds its mailbox lock. Selection and completion are two positions in one transaction. A failed delete rolls back the row changes. On success the terminal state remembers the protection facts immediately before removal, including the tag the worker consumed. No subsequent release can erase that evidence.
- **State bound** is 498 before invariant checking. Each protection combination has at most seven edit histories (unchanged or three edits with or without capture). Open, discovery skip and mailbox rollback contribute at most `3 × 4 × 5 × 7 = 420`. Selection adds at most 28 (two item values, two policies, seven histories). Worker skip, worker success and discovery success add at most 14 each. Mailbox success adds at most eight (two eligible tags and four histories without a copy).
- **Not covered** are repeated edits, recovery, delivery construction, archive scheduling, multiple rows or ID collisions, additional lifecycle blockers, unrelated transaction failures, authorization proofs, object-store WORM enforcement, byte integrity, GC execution and eventual progress. Assume valid worker authority, a stable owner and successful audit writes. See the caller obligations in the findings.

## Review and maintenance

Keep deadlock checking on. Record revision, runtime, distinct states and shortest traces.
Check all six predicates individually if the first violation stops exploration.
For full reachability use a scratch run without the two failing predicates after
capturing their traces. Keep the checked-in configuration strict.

1. Check all 20 initial combinations. Release one of two holds, retry discovery and confirm it still skips. Release the last hold with no tag and confirm deletion succeeds. A future tag can expire. Indefinite and hold policies keep blocking.
2. Try each change with and without protection. Check both folders, the empty history, the attachment reference and the soft-deleted row. After release, a message purge may succeed while mailbox deletion still rolls back because of history.
3. Observe both outcomes for discovery and mailbox deletion, including rollback with the attachment intact. For an expired delete tag, check worker success, a late item hold restoring the tag, and a late policy change producing the finding. Each removal ends in `Done`. Verify the chart distinguishes all of these states.
4. Apply one mutation at a time in scratch copies. Select the named invariant alone to isolate its witness. For the known race, require the mutation-specific trace below independently of the baseline trace.

| Invariant | Exact action guard mutation | Expected witness |
| --- | --- | --- |
| `TypeOK` | In `Edit` replace `Cardinality(edits) < MaxEdits` with `Cardinality(edits) <= MaxEdits`. | Change the subject, then soft-delete. Two distinct edits exceed the limit. |
| `HeldMailNeverPurged` | In `ContentPurge` replace `itemHold \/ boxHold \/ Tagged` with `itemHold \/ Tagged`. | Discovery removes untagged mail with only the mailbox held. |
| `RetentionTagBlocksPurge` | In `ContentPurge` replace `itemHold \/ boxHold \/ Tagged` with `itemHold \/ boxHold`. | Discovery removes a future-tagged message with both bits clear in one step. |
| `VersionCapturedBeforeHeldEdit` | In `Edit` replace only the `history'` condition `itemHold \/ boxHold \/ Tagged` with `boxHold \/ Tagged`. | Remove the attachment with only the item held. Capture is owed but missing. |
| `HoldSkipRequiresProtection` | In `ContentPurge` replace `itemHold \/ boxHold \/ Tagged` with `itemHold \/ boxHold \/ tag # "absent"`. | Discovery reports an expired delete tag as a hold with both bits clear. |
| `PurgeOnlyWhenUnheld` | In `DeleteMailbox` replace `Protected \/ history # "empty"` with `Protected`. | Edit under just an item hold, release it and delete the untagged mailbox despite its saved version. |

Recheck trigger bindings, predicates, lock order and rollback boundaries after source
changes. Update the source map, view, bounds and findings together. A changed
result needs a source explanation and a fresh witness for every affected guard.
