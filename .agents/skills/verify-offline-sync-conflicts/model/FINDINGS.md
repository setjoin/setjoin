# A temporary queue outage can reopen a completed merge

**Status** Source-derived counterexample for `NoDoubleConflictResolution`.
Central TLC and a host-backed reproduction are pending. The page can admit
a second callback. Whether that callback changes durable data twice depends
on the host.

## Reproduction

Use one authorized member, a single mounted page and a single
`ThreeWayMerge` object. Keep its resolver, names, login, authentication
generation and discovery revision unchanged.

1. Publish the matching snapshot, open the dialog and choose Merge changes.
   The page awaits the host at
   `webmail/src/routes/drive/conflicts/+page.svelte:133-149`.
2. Let the host check access and cancellation and perform the merge. Before
   the page resumes from the await, have the host publish `null` to report
   temporary unavailability. This can happen inside the resolver immediately
   after its side effect. There is no confirmed empty snapshot.
3. The subscriber derives an unavailable head and closes the dialog
   (`+page.svelte:68-71,83-93,130-135`). The continuation requires the
   original active review at `+page.svelte:150-154`. It therefore skips the
   completion entry. Canceling the dialog at
   `webmail/src/lib/components/drive/DriveSyncConflictDialog.svelte:117-124`
   cannot undo the host effect.
4. Restore the exact snapshot. The check at `+page.svelte:112-118` finds
   no completed target. The controls at `+page.svelte:134-149` can invoke
   the same resolver again. A host that applies each authorized request
   can now merge the same edits twice.

The expected model path is `OpenReview → RequestMerge → HostApplies →
LosePublication → RestorePublication → OpenReview → RequestMerge →
HostApplies`. The second application raises the count to two.

## How to distinguish the failure

In the control case, resume the page before withdrawing the queue.
`RememberSuccess` stores the target, which stays disabled through the gap.
The existing test at
`webmail/src/routes/drive/conflicts/conflicts-page.test.ts:227-259`
covers that ordering for a copy. A matching snapshot with `current: null`
explicitly ends the history at `+page.svelte:92`. A cloned head also has a
different identity. Neither is needed here.

For a regression test, count host effects and invocations separately. Publish
the outage synchronously after the first effect, settle the promise, then
restore the same object. Check that another application is impossible until
the host reconciles the result. Also run the control ordering above.

The page contract at `+page.svelte:8-15` assigns write checks to the host.
There is no demonstrated link from this callback to the Rust journal.
`clients/rust/offline-core/src/conflict.rs:325-352` permits reaffirmation
without another decision write. Its adapter contract at
`conflict.rs:3-7,270-280` requires atomic head and idempotency checks for
appends. Verify that protection in the actual host before claiming duplicate
versions. A durable per-head receipt would let the host reconcile uncertain
success without losing a retry after an actual failure.

## W129B Remediation (`cee7f7a6b`)

- `fvh-p3-offline-merge` decouples the page-owned `pending` `AbortController` from dialog visibility and transient `null` queue outages in `webmail/src/routes/drive/conflicts/+page.svelte`.
- Model synced (`gapRunning` and `gapReturned` states preserve in-flight merges across outages so `RememberSuccess` records completion). Live OpenJDK 21 TLC (`OfflineSyncConflicts.cfg`): **`RC=0`**, 320 generated / 138 distinct states, 0 errors.
- `OfflineSyncConflicts.view.mjs` passed Node 26 import + strict `/statechart` color palette (`VIEW_MISSING=0`, `BAD_COLORS=0`).
- Scratch mutation reverting `LosePublication` to drop `"returned" -> "gap"` caught **`RC=12`** (`NoDoubleConflictResolution`, 326 generated / 143 distinct states).
