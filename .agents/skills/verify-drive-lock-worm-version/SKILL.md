---
name: verify-drive-lock-worm-version
description: Check Drive checkout ownership, protected version retention and concurrent Word saves when lock, protection, purge, versionToken or Office handoff logic changes.
---

# Verify Drive locks, retention and Word saves

Last confirmed sync commit: `4bb53b4d7`

Use the pstack `/statechart` skill with `model/DriveLockWormVersion.tla`,
`model/DriveLockWormVersion.cfg` and `model/DriveLockWormVersion.view.mjs`.
Read [the suspected replacement race](model/FINDINGS.md) before interpreting a result.
The strict replacement rule is expected to fail by inspection. A run stopping
on that trace leaves the other properties unconfirmed.

## Properties and consequences

| Invariant | Required behavior | User harm if it fails |
| --- | --- | --- |
| `TypeOK` | Checkouts and pins are booleans. Every editor, file, token and purge outcome stays within its declared domain. | An unrecognized outcome can hide a failed save or a missing protection check from reviewers. |
| `AtMostOneLockOwner` | Only one editor can have a live hard checkout for the file at a time. | Two people could each believe they have exclusive editing rights. |
| `NoProtectedVersionMutation` | A deletion tag, legal hold or active write-once retention period independently blocks replacing the original as current or permanently deleting it, even with an unchanged version and token. | Users could see an unauthorized replacement as current or lose retained evidence. |
| `NoLostUpdateOnCasSave` | Of two saves carrying the same opening version and token, at most one advances main. A successful receipt must change the token. | A stale edit could displace someone's saved work or leave a stale token looking current. |

## Source map

The model comments use the prefixes below. SQL filenames under **R** name the
corresponding functions.

- **D** = `server/crates/domains/drive/src`. `sql.rs:421-444,882-885,981-984,1102-1105,1508-1530`
  covers `SPACE_TREE`, `LIST_VERSIONS`, `DRIVE_VERSION_SET_DELETE_PROTECTION`,
  `PUT_VERSION`, `LOCK_PUT` and `LOCK_DELETE`. `part_b.rs:83-97,186-200,222-226,344-353`
  covers `simple_read`, `set_version_delete_protection` and `simple_write`.
  `sync_restore_history.rs:46-76` (`Protection::verified_retention`) and
  `dpv_or_precedence_guard.rs:74-92,125-144` (`plan_purge`, `plan`) define
  retention for each version and the strong reference it needs.
- **O** = `server/crates/domains/office/src`. `docx_drive_handoff_guard.rs:49-96,141-159`
  covers `DriveHead::validate_and_advance` and its two-writer test.
  `docx_handoff.rs:393-445` (`DocxSave::submit`) passes its frozen base through
  `sql.rs:111-121,189-192` (`DOCX_SPACE_LOCK`, `WOPI_SAVE_ACCEPT`).
- **W** = `webmail/src/routes/office/word`. `+page.svelte:206-209,235-265,316-355`
  covers `canUpload`, `driveHead`, `load` and `save`.
  `wordCompatibility.ts:32-42` (`versionProtection`) requires one exact main
  version with all four flags explicitly false.
- **C** = `webmail/src/lib/office`. `nativeOfficeApi.ts:55-69,158-165,182-214`
  covers `NativePaths`, `request`, `document`, `openOfficeDocument` and
  `saveOfficeVersion`. These POSTs are provisional.
- **S** = `sql/dbschema`. `V001__baseline.sql:42348-42349` declares the
  `drive_file_locks` primary key on `node_id`.
- **R** = `sql/reducers`. `drive_tree_lock.sql:4-9`, `drive_file_lock.sql:35-48,70-128`
  and `drive_file_unlock.sql:16-31` serialize checkout changes.
  `office_save_accept.sql:34-42,116-136` and
  `drive_file_put_version.sql:47-73,98-130,258-270,298-330` decide the main
  write under lock or preserve the edit on a conflict branch.
- **R** protection and maintenance cover `drive_file_versions_list.sql:32-53`,
  `drive_version_protection_state.sql:8-25`, `drive_version_set_delete_protection.sql:1-10`,
  `drive_version_delete_protection_write.sql:51-75,94-111`,
  `drive_space_set_classification.sql:15-38`, `drive_version_lock_holds.sql:22-60`,
  `drive_node_destroy_hard.sql:14-83,125-143` and `trg_drive_version_worm_fn.sql:7-36`.

## Bounds and assumptions

- One file, two authorized editors, one distinct edit each, one original
  and one possible successor on main. The configuration needs no constants.
  Zero denotes deletion. The two token values represent equality classes.
  Both editors keep the opening pair through dispatch. No retries or reopen.
- An editor can have an outstanding request while the other saves. A stale
  request can fork in Drive. The in-memory DOCX guard instead refuses it.
  Neither outcome advances main. The model uses Drive's branch outcome.
- The client validates a rotated receipt token. The visible server comparison
  uses the locked base ID. The model pairs those contracts conditionally.
  It cannot establish native route wiring or server validation of opaque tokens.
- Only hard checkouts on main are in scope. Contention and renewal that
  preserve ownership are stutters. Release and expiry both end live ownership.
  Tree and file locks serialize the modeled write decisions.
- The eight flag combinations exercise the protection predicate as input
  snapshots. Some combinations may require different deployment policies.
  A tag or retention upgrade may arrive after a clear refresh. A legal hold
  is sampled at entry because referenced chat records already reject writes
  (`drive_file_put_version.sql:65-73`). Pin evidence freezes at the first
  main change so a later tag cannot retroactively invalidate an earlier save.
- Permanent deletion starts separately on an already purged, single-version
  leaf without external references. The maintenance worker has complete
  evidence and the required hold locks. Unknown client evidence stops upload.
- Excludes soft locks, manager breaks, branch editing, multiple versions
  during partial purge, hold release, storage enforcement, token issuance,
  authorization changes, malformed responses, transport retries and liveness.

## Reading and updating results

1. Check all four invariant names, deadlocks, state count, runtime and the
   shortest failing trace. Target less than 15 seconds. Inspect both checkout
   owners in turn, both requests outstanding together, a peer refusal, stale
   branching, missing evidence, clear deletion and retention by each pin alone.
2. Replay each step against its cited read, transaction and lock. If a real
   constraint prevents it, correct the model boundary and cite the evidence.
   If the sequence is allowed, preserve the invariant, record the trace and
   request a regression at the owning boundary. Confirm provisional routing
   before attributing a failure to the deployed Word client.
3. Update actions, citations, configuration and labels together. Keep every
   distinct pending request, lock owner and protection reason visible.
   In a scratch copy, isolate each selector below so a known failure cannot
   conceal a different one. Require the intended trace for each mutation.
4. Recheck the unmodified model and report any remaining failure. Advance the
   sync marker only after reconciling the covered source and rerunning the model.

| Selector | Scratch mutation and expected witness |
| --- | --- |
| `TypeOK` | Set the successor ID to 3 in `AdvanceMain`. A clear first save exceeds the bound. |
| `AtMostOneLockOwner` | Drop the peer check in `AcquireBob`. Alice acquires, then Bob acquires before release. |
| `NoProtectedVersionMutation` | Remove `Clear` from `DestroyVersion`. Each single pin must now expose a one-step permanent deletion, distinct from the replacement race. |
| `NoLostUpdateOnCasSave` | Remove the head comparison in `AdvanceMain`. Both editors submit before either commits and both win. Separately reuse the opening token on success to check receipt rotation. |
