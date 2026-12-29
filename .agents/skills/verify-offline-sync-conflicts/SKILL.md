---
name: verify-offline-sync-conflicts
description: Check offline cache isolation, mail replay cancellation and Drive conflict resolution when changing login lifetimes, queue handling or conflict guards.
---

# Verify offline sync and conflicts

Last confirmed sync commit: `cee7f7a6b`

Use the pstack `/statechart` skill to inspect the graph and counterexamples.
The model checks five independent client boundaries. A result for one
boundary does not establish that another client calls it.

## Run and interpret

Use `model/OfflineSyncConflicts.tla` with `model/OfflineSyncConflicts.cfg`
and the labels in `model/OfflineSyncConflicts.view.mjs`. The central run
starts at `Init`, follows `Next` and checks all four invariants with deadlock
checking enabled. Target under 15 seconds. Record the revision, model inputs,
elapsed time, state counts and first failing trace. A skipped, truncated or
failed run gives no passing evidence.

Read [the suspected merge race](model/FINDINGS.md) first. Expect a page
counterexample if the host can apply each admitted request. Keep that failure
visible. For independent evidence on the other paths, use separate scratch
copies selecting each initial case in `Init` and retain every invariant.
Never infer coverage of the rest of the graph from the first failure.

| Invariant | Property | User harm |
| --- | --- | --- |
| `TypeOK` | Every step stays within the declared lifetimes, statuses and attempt bounds. | An invalid state can hide a stale send or make a lost edit appear settled. |
| `NoCrossLoginCacheLeak` | The caller and sign-in at use must agree. A native core must belong to that lifetime, and a personal issue must belong to that member. | A second member could read private mail or discard someone else's pending correction. |
| `NoReplayAfterLoginRotation` | The original sign-in must still hold when its batch claims, sends or settles a row. | Old mail could be sent under a new identity or silently marked delivered after logout. |
| `NoDoubleConflictResolution` | One reviewed head permits at most one journal decision write and, separately, one successful merge effect. | A second merge could duplicate edits or add an unintended file version. |

## Source map

Paths are relative to the repository root. Check the named functions at
the revision under review before trusting the line numbers.

- **Scoped store** — `clients/rust/capability-session/src/epoch.rs:9-17,50-54,72-113,142-145,158-188`
  covers `SessionScope`, `retire`, `install`, `authorize`, `require_scope`,
  `revoke` and `scoped_offline`.
  `clients/rust/capability-session/src/lib.rs:44-49,120-125` owns
  `CapabilitySession` and `cached_offline`.
  `clients/rust/offline-core/src/lib.rs:38-44,60-72,206-220,249-263`
  covers `OfflineCore::for_shell`, `create`, `exec` and `query`.
- **Personal lease and issues** — `webmail/src/lib/offline/personalSession.ts:70-73,99-116,157-160,167-171,179-221`
  covers `captureMailLogin`, `pause`, `suspendMailPolicy`, `clearMailPolicy`,
  `startFreshMailLogin`, `revokeMailPolicy`, `endMailLogin` and `updateMailIdentity`.
  Lines 572-575,592-677,694-723 cover `setMailLock`, `admitted`,
  `verifyOpen`, `refreshPersonalMailbox`, `beginPersonalOperation`,
  `verifyPersonalLease`, `acceptsPersonalDiscovery`, `withIssueQueue`,
  `readPersonalIssues` and `resolvePersonalIssue`.
  `webmail/src/lib/offline/personalQueueRecords.ts:92-95` defines `sameOwner`.
  `webmail/src/lib/offline/personalQueue.ts:137-165,170-224,276-346`
  covers `read`, `commit`, `useHandle`, `issues`, `pending`, `claim`,
  `settle` and `discard`.
- **Replay** — `webmail/src/lib/jmap/offline-client.ts:80-82,185-201,222-289,321-329`
  covers `active`, `sendClaim`, `dispatchClaim`, `dispatchable`, `replayBatch`
  and `resumeDrain`. The dispatch and settlement checks live in this caller.
- **Journal** — `clients/rust/offline-core/src/conflict.rs:90-130,222-241,259-267,284-297,307-353`
  covers `Provenance::compare`, `id`, `Entry::plan_copy`, `Journal::new`,
  `stage` and `confirm`. The adapter obligation in lines 3-7 and
  `Entry::append` at lines 270-280 mark the limit of this check.
- **Drive review** — `webmail/src/routes/drive/conflicts/+page.svelte:8-16,48-93,112-118,130-156`
  covers the queue contract, `current`, subscription, `completedTargets`,
  `resolved` and the inline `onResolve` and `onClose` handlers.
  `webmail/src/lib/components/drive/DriveSyncConflictDialog.svelte:23-24,36-40,112-145`
  covers the host contract, dialog cleanup and `resolve`.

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
- One replay worker starts under Alice's first lease. Assume matching
  discovery and claim bytes on success. Rotation can interrupt discovery,
  the interval after claim or the wait for a receipt. Before claim the row
  stays pending. After claim an uncertain outcome stays out of automatic
  replay. An earlier submission can finish after logout.
- One valid divergent base, local and remote triple, one scoped copy and
  two serialized confirmation attempts. Either version may win. Repeating
  a choice writes nothing and disagreement is rejected. The page case
  uses two possible attempts on the same object and target in one session.
  The host can finish before the page saves completion. Queue loss is
  distinct from a confirmed empty head.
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

Check that each declared status occurs across the five cases. Exercise
both owners, same-member replacement, logout, denied access, successful
dispatch, ambiguous receipt, both journal choices and both orders of
publication loss versus completion. Inspect the labels for each branch.
For regression sensitivity, change one scratch copy at a time.

| Selector | Scratch mutation | Expected witness |
| --- | --- | --- |
| `TypeOK` | Set the initial attempt count to 3. | The initial bound fails. |
| `NoCrossLoginCacheLeak` | In `RotateLogin`, retain the native engine. | Bob's first read or edit uses Alice's store. |
| `NoReplayAfterLoginRotation` | Remove the `Current` check from `SendRow` only. | Rotate or log out after claim, then send. |
| `NoDoubleConflictResolution` | In `ConfirmChoice`, allow the pending branch on the second call too. | The journal writes two decisions before any page race is needed. |

After a source change, update the references, guards, event samples, bounds,
configuration and view together. Repeat the central baseline and mutations.
Advance the sync marker only after comparing the new revision and retaining
the evidence.
