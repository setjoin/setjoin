# Offline sync findings at `9c6074047`

Source review found no new violation of the four configured invariants
within the stated bounds. The previous skill still predicted the repaired
queue outage failure and cited the old page and native SQL line numbers.
The sync marker records source comparison only. TLC, view execution and
scratch mutations have not run for this revision.

## FIXED at `9c6074047` — a temporary outage could reopen a completed merge

Fix commit `cee7f7a6b`. Previously the page tied completion to the dialog
remaining open. A host could apply a merge and synchronously publish
`null` before returning. Hiding the dialog then lost the completion record.
Restoring the identical head admitted another callback.

The shortest historical outage trace assumes one session, head object,
resolver and target. The host applies each admitted request.

`OpenReview → RequestMerge → HostApplies → LosePublication → RestorePublication → OpenReview → RequestMerge → HostApplies`

At HEAD the page owns the pending request. The outage hides the dialog
without aborting that request
(`webmail/src/routes/drive/conflicts/+page.svelte:60-67,91-106,157-169`).
Dialog cleanup aborts its own controller
(`webmail/src/lib/components/drive/DriveSyncConflictDialog.svelte:117-124`).
The page checks the login and request signals and session identity, saves
the target, then releases the pending slot
(`webmail/src/routes/drive/conflicts/+page.svelte:169-175`).
The review button and callback both check pending and completed state
(`webmail/src/routes/drive/conflicts/+page.svelte:127-133,149-160`).

In `LosePublication`, an outstanding request becomes `gapRunning` and an
applied effect becomes `gapReturned`. Restoring first keeps the request
pending. Running `RememberSuccess` first preserves the completion through
restore. Neither order admits a second review. A matching snapshot with
`current: null` explicitly clears history at
`webmail/src/routes/drive/conflicts/+page.svelte:106`.

The regression cases are in `webmail/src/routes/drive/conflicts/conflicts-page.test.ts`.

- Lines 228-260 check a completed copy through a gap and a cloned head.
- Lines 262-289 count both invocations and effects when the host withdraws
  the queue immediately after applying the merge.
- Lines 291-308 check that pending requests block review and rejection permits retry.
  Commit `aa52eed80` changed the wait for rejection and re-enablement.
- Lines 310-324 exercise explicit cancellation, outside the outage trace.

The previous five-lane run recorded in `db3dc3f3a` reported 320 generated
and 138 distinct states with no errors. Dropping the returned request on
outage reproduced `NoDoubleConflictResolution`. Those results predate the
selective sync lane.

## FIXED at `9c6074047` — reopening could discard folder exclusions

Fix commit `9255d4695`. Previously, reopening initialized each exclusion list to empty
because mirror status omitted it. Exclude a folder, close and reopen the
sheet, then save another space. That full configuration could silently
drop the first exclusion.

`webmail/src/lib/components/drive/SelectiveSyncSheet.svelte:54-57,84-95,218-235`
now waits for a pending save, matches the captured login signal and copies
the confirmed exclusions by space ID. Only fulfillment replaces the cache.
`webmail/src/lib/components/drive/SelectiveSyncSheet.test.ts:62-105` covers
reopening, an unrelated save and both outcomes of a pending removal.

The new `selective` lane isolates the login check for a first save.
`RotateLogin → SettleConfig → ReopenSheet` with a successful old save
must yield no cache read for A2 or B2. Also check rotation after settlement.
Without rotation, success restores the exclusion and rejection restores
nothing. The model does not assess persistence across component recreation.

## Remaining caller obligations

- The native host authenticates the scope, chooses the vault and rechecks
  the scope across awaits (`clients/rust/capability-session/src/epoch.rs:1-17,184-188`).
  The shell must reserve the mirror parameter form for the main process
  (`clients/rust/offline-core/src/lib.rs:178-201,243-258`). Drive chunk
  transport and loopback response changes in
  `clients/rust/offline-core/src/drive.rs:236-274,304-323,789-818`
  do not participate in journal confirmation.
- The sheet relies on its parent closing it when the login changes
  (`webmail/src/lib/components/drive/DriveApp.svelte:1299-1313`) and a
  live bridge. `webmail/src/lib/drive/mirrorBridge.svelte.ts:83-88`
  returns early if unavailable. A resolved promise alone cannot establish
  durable storage.
- Replay callers retain the original login and lease through dispatch and
  settlement (`webmail/src/lib/jmap/offline-client.ts:232-253,269-289`).
  Already submitted work may finish. An uncertain claim needs reconciliation
  and stays out of automatic scans
  (`webmail/src/lib/offline/personalQueue.ts:203-220,313-322`).
- A host must honor cancellation, check access at write time and publish
  changed heads (`webmail/src/lib/components/drive/DriveSyncConflictDialog.svelte:23-24`,
  `webmail/src/routes/drive/conflicts/+page.svelte:8-16`). Reconcile an
  uncertain result before retrying. A second callback alone cannot prove
  a second durable effect. No production binding to the journal was found.
- `clients/rust/offline-core/src/conflict.rs:325-353` writes a decision
  only from pending. Reaffirmation can still return an append intent.
  The adapter must pin content, verify copy identity, persist checkpoints
  and atomically enforce the expected head and idempotency key
  (`clients/rust/offline-core/src/conflict.rs:3-7,270-281,355-357`).
  `clients/rust/offline-core/tests/f03_conflict.rs:291-357` checks all three
  choices across journal recovery.
