---
name: verify-offline-sync-conflicts
description: Check offline cache isolation, mail replay cancellation and Drive conflict resolution when changing login lifetimes, queue handling or conflict guards.
---

# Verify offline sync and conflicts

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill to inspect the graph and counterexamples.
The model checks six independent client boundaries. A result for one
boundary does not establish that another client calls it.

## Run and interpret

Use `model/OfflineSyncConflicts.tla` with `model/OfflineSyncConflicts.cfg`
and the labels in `model/OfflineSyncConflicts.view.mjs`. The central run
starts at `Init`, follows `Next` and checks all four invariants with deadlock
checking enabled. Target under 15 seconds. Record the revision, model inputs,
elapsed time, state counts and first failing trace. A skipped, truncated or
failed run gives no passing evidence.

Read [the fixed queue outage trace and caller obligations](model/FINDINGS.md).
Expect no invariant failure in the baseline. `Next` includes the terminal
`Done` self-loop. For diagnosis, restrict only the lane in `Init` in a
scratch copy. Keep all four invariants enabled. A passing
single lane cannot substitute for the full run.

| Invariant | Property | User harm |
| --- | --- | --- |
| `TypeOK` | Every step stays within the declared lifetimes, statuses and attempt bounds. | An invalid state can hide a stale send or make a lost edit appear settled. |
| `NoCrossLoginCacheLeak` | The caller and sign-in at use must agree. Native cores and cached folder exclusions belong to that exact login. Durable issues belong to the same origin, user and mailbox. | A later login could inherit folder selections, read private mail or discard another member's correction. |
| `NoReplayAfterLoginRotation` | The original sign-in must still hold when its batch claims, sends or settles a row. | Old mail could be sent under a new identity or silently marked delivered after logout. |
| `NoDoubleConflictResolution` | One reviewed head permits at most one journal decision write and, separately, one successful merge effect. | A second merge could duplicate edits or add an unintended file version. |

## Source map

Paths are relative to the repository root. Check the named functions at
the revision under review before trusting the line numbers.

- **Scoped store** — `clients/rust/capability-session/src/epoch.rs:9-17,50-54,72-114,142-145,158-189`
  covers `SessionScope`, `retire`, `install`, `authorize`, `require_scope`,
  `revoke` and `scoped_offline`.
  `clients/rust/capability-session/src/lib.rs:44-49,120-125` owns
  `CapabilitySession` and `cached_offline`.
  `clients/rust/offline-core/src/lib.rs:38-44,52-56,64-80,163-235,237-267,298-314`
  covers `SqlCaller`, `OfflineCore::for_shell`, `create`, `shell_sql`, `exec` and
  `query`. The model samples an allowed operation under the store lock.
  The shell authorizer now distinguishes Drive mirror and renderer writes.
- **Personal lease and issues** — `webmail/src/lib/offline/personalSession.ts:70-84,99-116,157-160,167-171,179-222`
  covers `captureMailLogin`, `rotateMailCredentials`, `pause`, `suspendMailPolicy`, `clearMailPolicy`,
  `startFreshMailLogin`, `revokeMailPolicy`, `endMailLogin` and `updateMailIdentity`.
  Lines 572-576,592-677,694-723 cover `setMailLock`, `admitted`,
  `verifyOpen`, `refreshPersonalMailbox`, `beginPersonalOperation`,
  `verifyPersonalLease`, `acceptsPersonalDiscovery`, `withIssueQueue`,
  `readPersonalIssues` and `resolvePersonalIssue`.
  `webmail/src/lib/offline/personalQueueRecords.ts:92-95` defines `sameOwner`.
  `webmail/src/lib/offline/personalQueue.ts:137-168,170-229,276-347`
  covers `read`, `commit`, `useHandle`, `change`, `issues`, `pending`, `claim`,
  `settle` and `discard`.
- **Replay** — `webmail/src/lib/jmap/offline-client.ts:80-82,185-220,222-289,321-339`
  covers `active`, `sendClaim`, `destination`, `dispatchClaim`, `dispatchable`, `replayBatch`
  and `resumeDrain`. The dispatch and settlement checks live in this caller.
- **Journal** — `clients/rust/offline-core/src/conflict.rs:90-130,222-241,259-268,284-297,307-353`
  covers `Provenance::compare`, `id`, `Entry::plan_copy`, `Journal::new`,
  `stage` and `confirm`. The adapter obligation in lines 3-7 and
  `Entry::append` at lines 270-281 mark the limit of this check.
- **Drive review** — `webmail/src/routes/drive/conflicts/+page.svelte:8-16,48-79,81-125,127-133,145-178`
  covers the queue contract, `current`, `closeReview`, subscription, `pending`, `completedTargets`,
  `resolved`, the inline `onResolve` and the `onClose` binding.
  `webmail/src/lib/components/drive/DriveSyncConflictDialog.svelte:23-24,37-41,112-146`
  covers the host contract, dialog cleanup, `close` and `resolve`.
- **Selective sync** — `webmail/src/lib/components/drive/SelectiveSyncSheet.svelte:51-57,65-113,206-236`
  covers `confirmed`, sheet cancellation, `loadSpaces`, `saveConfig` and
  `persistConfig`. `webmail/src/lib/offline/mailLogin.ts:5-22` supplies
  `mailLoginSignal` and `rotateLoginActivity`.
  `webmail/src/lib/components/drive/DriveApp.svelte:1299-1313,1446,1686`
  closes the sheet on login changes and wires reopening.
  `webmail/src/lib/drive/mirrorBridge.svelte.ts:83-88` delegates `configure`.

## Bounds and assumptions

- Two members, at most two login generations. Alice starts with a valid
  scope. One replacement signs Alice in again or switches to Bob. Logout
  can instead end the run. Credentials alone do not rotate the login
  (`personalSession.ts:70-84`). A valid host selects the correct vault.
  Each scoped borrow holds exclusive session access for one operation.
- One store, one protected issue or one personal command. A fresh grant
  requires successful checks and waits for the previous operation to
  release. A lock or revocation closes access for the rest of that login
  in this bound. A new Alice lease can read her durable row again. It
  cannot reuse her old handle. Effect samples describe the instant of use,
  so a later switch cannot retroactively invalidate a legitimate read.
- A1 submits the first exclusion save for one included space. Reopen
  the same sheet instance with the same space ID. Sample restoration after
  the save settles. Rejection leaves no prior entry in this bound. Success
  restores only for A1, even if the promise finishes during A2 or B2.
  Logout closes the sheet. Assume the native bridge is available.
- One replay worker starts under Alice's first lease. Assume matching
  discovery and claim bytes on success. Rotation can interrupt discovery,
  the interval after claim or the wait for a receipt. Before claim the row
  stays pending. After claim an uncertain outcome stays out of automatic
  replay. An earlier submission can finish after logout.
- One valid divergent base, local and remote triple, one scoped copy and
  two serialized confirmation attempts. Either version may win. The bound
  samples the two version choices and excludes `KeepBoth`. Repeating
  a choice writes nothing. The journal rejects disagreement. The page case
  uses two possible attempts on the same object and target in one session.
  Only temporary queue loss and restoration can interrupt a successful
  request here. A confirmed empty head ends the history outside this bound.
- Excludes clock and keystore faults, vault selection, raw storage contents,
  delegated or legacy rows, concurrent processes, cancellation of submitted
  native transactions, server receipts, merge algorithms, checkpoint
  recovery, durable adapter enforcement and liveness. The page host is an
  environment assumption. No production host wiring is established here.

## Check the model and update it

Follow a trace through the cited checks in order. Confirm the object identity,
lease, operation lifetime and order of synchronous publications and awaits.
If the code permits the order, preserve the trace and report the smallest
reproduction. If a real lock or guard excludes it, cite that site and fix
the transition. Keep the safety property intact. Distinguish a second
callback from a second durable write.

Exercise all six lanes. Inspect the labels for each owner, same-member
replacement, logout, denied access, accepted and rejected exclusion saves,
successful dispatch, ambiguous receipt, both journal choices and both orders
of publication loss versus completion. Keep the login and the event sample
distinct. In the page lane, distinguish a missing publication before and
after the host effect, and before and after the completion record.

Remove one guard per scratch copy. Require the named invariant to fail with
the indicated witness. An unrelated error or deadlock is inconclusive.

| Selector | Scratch mutation | Expected witness |
| --- | --- | --- |
| `TypeOK` | Remove `tries < 2` from `ConfirmChoice`. | Stage once and confirm three times. The third call sets `tries = 3`. |
| `NoCrossLoginCacheLeak` | Remove `caller' = login` from `UseScopedCache`. | Rotate to B2, then choose the delayed A1 caller. |
| `NoCrossLoginCacheLeak` | Remove the A1/A2 owner filter from the `FinishRead` condition, retaining the active gate. | Rotate to B2, issue its lease, read and finish. Bob receives Alice's issue. |
| `NoCrossLoginCacheLeak` | Remove `login = source` from the `ReopenSheet` condition, retaining the saved check. | Rotate to A2 or B2, settle the A1 save successfully, then reopen. The new login restores A1 exclusions. |
| `NoReplayAfterLoginRotation` | Remove `Current` from `SendRow` only. | Begin replay, claim, rotate or log out, then send. |
| `NoDoubleConflictResolution` | In `ConfirmChoice`, remove the pending-only guard by replacing the entire `CASE` with its first branch body. | Stage once and confirm twice. The second call writes another decision. |
| `NoDoubleConflictResolution` | Delete the `review = "returned"` arm of `LosePublication` so it falls through to `"gap"`. | The fixed outage trace in the findings reaches a second host effect. |

After a source change, update the references, guards, event samples, bounds,
configuration and view together. Repeat the central baseline and mutations.
Advance the sync marker only after comparing the new revision and retaining
the evidence.
