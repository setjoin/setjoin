---
name: verify-retention-ediscovery-worm-hold
description: Check retention expiry, litigation holds, recoverable versions, eDiscovery purge and mailbox deletion when changing mail protection or cleanup.
---

# Verify mail preservation and purge

Last confirmed sync commit: `f5b9bc78e7b2a093e6d00826b904cfec42ec0235`

Use the pstack `/statechart` skill with [the model](model/RetentionEdiscoveryWormHold.tla),
[configuration](model/RetentionEdiscoveryWormHold.cfg) and [view](model/RetentionEdiscoveryWormHold.view.mjs).
Read [the late hold regression](model/FINDINGS.md) for the original failure
and the database checks that complement the model.

## Source map

| Source | Behavior represented |
| --- | --- |
| `sql/reducers/retention.sql:8-40` | `tag_retention` chooses a domain policy before the global default and stores the deadline. Start after tagging. |
| `sql/reducers/retention.sql:46-114,137-147` | `enforce_retention` locks the selected mailboxes, then each message, tag and policy. The delete rechecks both holds, policy identity, action and deadline. A `BZ015` veto rolls back the row. |
| `sql/dbschema/V001__baseline.sql:54796-54807` | The message deletion cascades to its tag. The tag references the policy. |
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
| `HoldSkipRequiresProtection` | A discovery skip requires protection. `workerSkip` requires a hold bit. `workerTagSkip` requires a protective tag and both bits clear. | A false skip reason can hide an incorrect purge decision. |
| `PurgeOnlyWhenUnheld` | Successful removal needs both holds clear and no protective tag. Scheduled deletion needs an expired delete policy. Mailbox removal also needs no preserved versions. | A stale decision can destroy mail or orphan its audit evidence. |

## Bounds and assumptions

- `MaxEdits = 1`. One mailbox, one existing message identified by a unique ID and receipt time, one attachment, at most one policy tag, one worker and one policy writer. Initial states cross both independent hold bits with five tag cases. They represent no tag, future delete, no deadline, expired delete and a hold action even past expiry.
- Choose at most one subject change, soft deletion or separate attachment removal per trace. A recorded folder represents the complete old message, MIME reference and attachment list. Whether capture was required is sampled before the change. Release and expiry leave that obligation and the saved copy intact.
- A mailbox hold can start in force and be released. The worker holds the mailbox lock at `SelectExpired`. Before `FinishRetention`, an item hold can arrive and one writer can commit a policy hold, extend the deadline or clear it. A rolled-back change leaves the old values. Time can advance past a deadline between sweeps. Ordinary purge and edit steps use stable policy inputs.
- `FinishRetention` combines the remaining locks and the live delete predicate in one step. Assume the same message, tag and policy identities throughout. A hold bit takes precedence when both protections apply. Both skip phases keep the tag and permit retries. These phases explain a zero count inside the model. SQL returns only the deletion count. A successful removal records the protection facts immediately before deletion.
- **Not covered** are replacement or missing rows, archive actions, multiple policy writes per selection, lock waits, repeated edits, recovery, delivery construction, multiple rows or ID collisions, additional lifecycle blockers, unrelated transaction failures, authorization proofs, object-store WORM enforcement, byte integrity, GC execution and eventual progress. Assume valid worker authority, a stable owner and successful audit writes. See the caller obligations in the findings.

### Expected distinct states

With `MaxEdits = 1`, the model predicts **442** states. This is a derivation for comparison with TLC.

- Each of the 20 initial protection combinations admits no edit or one of three captured edits. A prior hold can be released. Only the ten combinations without a mailbox hold also admit three uncaptured edits. An expired tag can gain protection after such an edit, and toggling the item hold returns to `open`. This gives `20 × 4 + 10 × 3 = 110` open states.
- Discovery and mailbox deletion each partition those 110 states. Discovery removes `2 × 7 = 14` and skips 96. Mailbox deletion removes `2 × 4 = 8` without history and rolls back 102.
- Selection reaches seven histories with two item hold values and four tag values, or 56 states. Completion partitions these into 28 flag skips, 21 tag skips and seven removals. The total is `3 × 110 + 2 × 56 = 442`.

## Review and maintenance

Run TLC with the checked-in configuration. Require exit 0, all six invariants
and deadlock checking. Record revision, runtime, distinct states and shortest traces.

1. Check all 20 initial combinations. Release one of two holds, retry discovery and confirm it still skips. Release the last hold with no tag and confirm deletion succeeds. A future tag can expire. Indefinite and hold policies keep blocking.
2. Try each change with and without protection. Check both folders, the empty history, the attachment reference and the soft-deleted row. After release, a message purge may succeed while mailbox deletion still rolls back because of history.
3. Observe both outcomes for discovery and mailbox deletion, including rollback with the attachment intact. Check an uncontested expiry, a late item hold and each late tag protection. The chart must distinguish both skips. Each removal ends in `Done`.
4. Reproduce the original race with the scratch mutation below. For the other mutations, use a fresh copy for each and isolate the named invariant if needed.

### Reproduce the late hold

Copy the module and unchanged configuration into an empty scratch directory.
Run this command there to admit only the late hold as an extra deletion case.

```sh
python3 - <<'PY'
from pathlib import Path
path = Path("RetentionEdiscoveryWormHold.tla")
source = path.read_text(encoding="utf-8")
guard = 'ELSE IF tag = "expired" THEN "workerGone"'
if source.count(guard) != 1:
    raise SystemExit("Expected one locked finish guard")
mutant = r'ELSE IF tag = "expired" \/ tag = "hold" THEN "workerGone"'
path.write_text(source.replace(guard, mutant), encoding="utf-8")
PY
```

Run TLC on the copy. Require exit 12 and `RetentionTagBlocksPurge` on
`SelectExpired`, `ChangePolicyToHold`, `FinishRetention`. Both hold bits
stay clear, `tag = "hold"` and `phase = "workerGone"`. This state also
violates `PurgeOnlyWhenUnheld`. Check that predicate alone in another
scratch configuration to see its witness. An expiry edit cannot trigger
this mutant.

### Other guard mutations

| Invariant | Exact action guard mutation | Expected witness |
| --- | --- | --- |
| `TypeOK` | In `Edit` replace `Cardinality(edits) < MaxEdits` with `Cardinality(edits) <= MaxEdits`. | Change the subject, then soft-delete. Two distinct edits exceed the limit. |
| `HeldMailNeverPurged` | In `ContentPurge` replace `itemHold \/ boxHold \/ Tagged` with `itemHold \/ Tagged`. | Discovery removes untagged mail with only the mailbox held. |
| `RetentionTagBlocksPurge` | In `ContentPurge` replace `itemHold \/ boxHold \/ Tagged` with `itemHold \/ boxHold`. | Discovery removes a future-tagged message with both bits clear in one step. |
| `RetentionTagBlocksPurge` | In `FinishRetention` replace `tag = "expired"` with `tag # "hold"`. | `ChangeExpiry` extends or clears the deadline, but the worker removes the message. |
| `VersionCapturedBeforeHeldEdit` | In `Edit` replace only the `history'` condition `itemHold \/ boxHold \/ Tagged` with `boxHold \/ Tagged`. | Remove the attachment with only the item held. Capture is owed but missing. |
| `HoldSkipRequiresProtection` | In `ContentPurge` replace `itemHold \/ boxHold \/ Tagged` with `itemHold \/ boxHold \/ tag # "absent"`. | Discovery reports an expired delete tag as a hold with both bits clear. |
| `HoldSkipRequiresProtection` | In `FinishRetention` replace `"workerGone"` with `"workerTagSkip"`. | The worker skips an uncontested expired tag with both bits clear. |
| `PurgeOnlyWhenUnheld` | In `DeleteMailbox` replace `Protected \/ history # "empty"` with `Protected`. | Edit under a future tag, let it expire and delete the mailbox despite its saved version. |

Recheck trigger bindings, predicates, lock order and rollback boundaries after source
changes. Update the source map, view, bounds and findings together. A changed
result needs a source explanation and a fresh witness for every affected guard.
