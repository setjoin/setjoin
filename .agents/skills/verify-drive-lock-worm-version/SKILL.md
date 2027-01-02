---
name: verify-drive-lock-worm-version
description: Check Drive checkout ownership, protected version retention and concurrent Word saves when lock, protection, purge, versionToken or Office handoff logic changes.
---

# Verify Drive locks, retention and Word saves

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with `model/DriveLockWormVersion.tla`,
`model/DriveLockWormVersion.cfg` and `model/DriveLockWormVersion.view.mjs`.
Read [the findings](model/FINDINGS.md) before interpreting a result.
Source inspection predicts a failure of the strict replacement rule.
Check each selector independently so that failure cannot mask another.

## Properties and consequences

| Invariant | Required behavior | User harm if it fails |
| --- | --- | --- |
| `TypeOK` | Checkouts and pins are booleans. Editor stages, head, token and cleanup stay within their finite domains. | An unexpected state can hide a failed save or deletion. |
| `AtMostOneLockOwner` | At most one editor holds a live hard checkout for the file. | Both editors could believe they have exclusive access. |
| `NoProtectedVersionMutation` | Each of a deletion tag, legal hold and active WORM window independently blocks permanent deletion. The ticket also forbids replacing the protected original as current. | The original could disappear from main or retained evidence could be lost. |
| `NoLostUpdateOnCasSave` | At most one request from the opening pair advances main. The successor, winning save and changed receipt token must agree. | A stale edit could displace saved work or leave a stale token looking current. |

## Source map

Paths use the model's prefixes. SQL reducer filenames identify their functions.

- **D** = `server/crates/domains/drive/src`. `sql.rs:433-456,894-897,993-996,1114-1117,1520-1523,1539-1542`
  covers `SPACE_TREE`, `LIST_VERSIONS`, `DRIVE_VERSION_SET_DELETE_PROTECTION`,
  `PUT_VERSION`, `LOCK_PUT` and `LOCK_DELETE`. `part_b.rs:83-97,186-204,222-230,344-354`
  covers `simple_read`, `set_version_delete_protection` and `simple_write`.
  `sync_restore_history.rs:46-76` (`Protection::verified_retention`) and
  `dpv_or_precedence_guard.rs:74-92,95-146` (`plan_purge`, `plan`) require
  complete evidence and the exact retained version's strong reference.
- **O** = `server/crates/domains/office/src`. `docx_drive_handoff_guard.rs:49-96,141-159`
  covers `DriveHead::validate_and_advance` and its two-writer test.
  `docx_handoff.rs:393-445` (`DocxSave::submit`) passes its frozen base through
  `sql.rs:111-121,189-192` (`DOCX_SPACE_LOCK`, `WOPI_SAVE_ACCEPT`).
- **W** = `webmail/src/routes/office/word`. `+page.svelte:206-209,235-265,316-355`
  covers `canUpload`, `driveHead`, `load` and `save`.
  `wordCompatibility.ts:32-42` (`versionProtection`) requires one exact main
  version with all four flags explicitly false.
- **C** = `webmail/src/lib/office`. `nativeOfficeApi.ts:55-70,139-165,176-214`
  covers `NativePaths`, `request`, `receipt`, `document`, `openOfficeDocument`
  and `saveOfficeVersion`. These POSTs are provisional.
- **S** = `sql/dbschema`. `V001__baseline.sql:42348-42349,52853-52854` keys
  `drive_file_locks` by node and references a version by ID alone.
  `V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:3561-3570`
  includes the file and space check. `V001__baseline.sql:51379` and
  `V023__drive_delete_protected_version.sql:10004-10007,10019-10022` bind
  version and manifest triggers.
- **R** = `sql/reducers`. `drive_tree_lock.sql:4-9`,
  `drive_file_lock.sql:35-68,70-89,94-137` and `drive_file_unlock.sql:16-31`
  serialize checkout changes. A bad branch fails first. An explicit version
  must exist on the same file and in the same space, even on renewal.
  BZ141 precedes the holder lookup and all writes. Older matching revisions
  qualify. Omission resolves the branch or file head.
- **R** `office_save_accept.sql:34-68,85-136` and
  `drive_file_put_version.sql:47-73,98-130,258-270,293-336` decide the main
  write under lock or preserve a stale edit on a conflict branch.
- **R** `drive_file_versions_list.sql:32-53` and
  `drive_version_protection_state.sql:8-25` expose independent protections.
  `drive_version_set_delete_protection.sql:1-10`,
  `drive_version_delete_protection_write.sql:51-113` and
  `drive_space_set_classification.sql:15-38` change tag or retention policy.
  `drive_version_lock_holds.sql:22-60` and
  `drive_node_destroy_hard.sql:14-83,125-143` reserve and verify hold coverage,
  select survivors and recheck deletion. `trg_drive_version_worm_fn.sql:7-73`
  guards insert metadata, deletion, attribution, file scope and WORM updates.
  `trg_drive_protected_chunk_fn.sql:8-24` rechecks protection under a parent
  share lock for content unlink.

## Bounds and assumptions

- One file, two authorized editors, one distinct edit each, one original
  and one possible successor on main. The configuration needs no constants.
  For smaller scratch runs, split `Init` on `held` and check both values.
  No action changes that flag. Each slice has at most 452 states by inspection
  (four pin combinations, three checkout states, at most 25 stage pairs
  before a win and 12 after, plus eight maintenance states). Keep the full
  configuration for the final check.
  Zero denotes deletion. The two token values represent equality classes.
  Both editors keep the opening pair through dispatch. No retries or reopen.
- An editor can have an outstanding request while the other saves. A stale
  request can fork in Drive. The in-memory DOCX guard instead refuses it.
  Neither outcome advances main. The model uses Drive's branch outcome.
- The client validates a rotated receipt token. The server compares the
  locked base ID. Their composition assumes a native handler enforcing
  both contracts. See [caller obligations](model/FINDINGS.md#caller-obligations).
- Only hard checkouts on main are in scope. Rejected version IDs, contention
  and same-owner renewals preserve live ownership. The model projects these
  to stutters. Check stored provenance separately in the SQL regressions.
  Release and expiry both end live ownership.
- The eight flag combinations are input snapshots. A tag or retention
  upgrade may arrive after a clear refresh. Holds are fixed inputs. A bound
  space or a referencing Chat channel can supply a hold. Chat attachments
  and meeting recordings independently block Drive writes. Pin evidence
  freezes at the first main change to avoid retroactive violations.
- Maintenance starts separately on a purged single-version leaf without
  external references. The worker has complete evidence and ordered hold
  locks. Missing client evidence stops upload.
- Excludes soft locks, manager breaks, branch editing, partial purge across
  multiple versions, hold release, physical storage enforcement, token
  issuance, authorization changes, malformed responses and liveness.

## Reading and updating results

1. Check all four selectors, deadlocks, distinct states, runtime and shortest
   failing trace. Target less than 15 seconds. Keep the terminal `Done`
   self-loop. Inspect both owners in turn, two outstanding requests, peer
   refusal, stale branching, missing evidence and deletion with each pin
   alone and with none.
2. Replay each step against its cited read, transaction and lock. If a real
   constraint prevents it, correct the model boundary and cite the evidence.
   Otherwise preserve the invariant and record the trace. Confirm provisional
   routing before attributing a failure to the deployed Word client.
3. Keep separate labels for pending requests, owners, pin combinations,
   head, token and cleanup. In scratch copies isolate one selector at a time.
   Require the specific witness below. Restore each guard before continuing.
4. Recheck the original configuration and report any remaining failure.
   Record source reconciliation and execution evidence separately.

| Selector | Scratch mutation and expected witness |
| --- | --- |
| `TypeOK` | In a scratch `AdvanceMain`, expand `head' = 2` equivalently to `head' \in 2..3 /\ head' <= 2`. Check that baseline first. Remove only `head' <= 2`. A clear `Submit → AdvanceMain` can now publish ID 3 outside `0..2`. |
| `AtMostOneLockOwner` | Remove `~aliceLock` from `AcquireBob`. After `AcquireAlice → AcquireBob` both owners are live. |
| `NoProtectedVersionMutation` | Remove `Clear` from `DestroyVersion`. Start from pending cleanup with each pin alone. Require a one-step protected deletion for each, distinct from the three-step replacement. |
| `NoLostUpdateOnCasSave` | Remove `head = Opened.baseVersionId` from `AdvanceMain`. Submit both edits before either commits, then advance twice. Both stages become saved. Separately reuse the opening token on one win to check rotation. |
