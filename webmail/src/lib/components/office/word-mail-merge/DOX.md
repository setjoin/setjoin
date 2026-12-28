# Word mail merge approval

`WordMailMergePanel.svelte` stages local requests for the Word workflow
(#1026, #1131, #1160, #1172). It has no route, persistence or transport.
The host supplies a `MergeSnapshot`, an optional `readOnly` flag and an
`onStage(request)` callback. The callback may return a promise. The live
status follows the shared locale store through the local copy in `copy.ts`.

## Host contract

- Supply the number of recipients in the batch, from 1 through 1,000. The
  batch digest identifies the ordered content. Change it when that content
  changes. Advance the positive revision for every decision, transition and
  progress update, including a second pause at the same position.
- The cursor is the zero-based index of the next recipient. Record the
  digest, revision and cursor when a pause takes effect. Return that saved
  position as `checkpoint` with the paused snapshot. Resume requires an exact
  match. A cursor equal to the count leaves no work to resume.
- Stage only the requested action. Confirmation leaves the approval decision
  with the host, including the second review when required. Publish a fresh snapshot after
  staging or reconciling an uncertain result. A staged request is never a
  delivery receipt.
- Recheck permission, policy, digest, revision and cursor at the point of
  use. The panel's in-memory progress check covers the current batch only.
  The host owns durable duplicate prevention and reconciliation.

`mailMerge.test.ts` covers the pure decision rules. `WordMailMergePanel.test.ts`
covers review resets, live announcements, locale changes, duplicate actions,
late results, progress and absence of network calls.
