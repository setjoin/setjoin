---
name: verify-approval-workflow-fence
description: Check single-winner approval decisions, delegation clears, email link expiry and replay, and transactional audit when approval reducers or signed review paths change.
---

# Verify the approval workflow

Last confirmed sync commit: `f5b9bc78e7b2a093e6d00826b904cfec42ec0235`

Use the pstack `/statechart` skill with [the model](model/ApprovalWorkflowFence.tla),
[configuration](model/ApprovalWorkflowFence.cfg) and [view](model/ApprovalWorkflowFence.view.mjs).
Read [the policy note and deadline regression](model/FINDINGS.md) first.
Only `NoRevokedDelegateApproval` should produce a counterexample. It asks
whether a clear revokes an existing assignment. The product keeps that
assignment. Run every check independently so this diagnostic cannot hide
a late grant.

## Source map

| Boundary | Source and behavior |
| --- | --- |
| Initial assignment | `sql/reducers/approval_active_delegate.sql:14-25` (`approval_active_delegate`) selects one current substitute. `sql/reducers/approval_resolve_approver.sql:69-77` (`approval_resolve_approver`) substitutes a user. `sql/reducers/approval_request_create.sql:23-36` (`approval_request_create`) stores the resolved reference and deadline. |
| Delegation clear | `sql/reducers/set_approval_delegation.sql:18-21,34-56` (`set_approval_delegation`) locks the delegator, deletes the routing rule and advances the user's delegation revision. `sql/tests/set_approval_delegation.pg:23-32,49-52` asserts that the request keeps its reviewer. |
| Request version | `sql/dbschema/V001__baseline.sql:5879-5899` (`approval_requests`) starts pending at revision 1. `sql/dbschema/V001__baseline.sql:3584-3603,50929` (`trg_approval_request_revision`) counts the exit from pending once, including immediate application. |
| Drive transaction | `sql/reducers/drive_share_approval_decide.sql:30-41,52-87,97-103` takes the space lock, forwards `p_signed_exp` to `approval_decide` and applies an approved share. The four-argument member wrapper supplies `NULL::bigint`. |
| Online decision | `server/crates/domains/approvals/src/lib.rs:188-197,239-264` (`validated_status`, `decide_consumer`) validates the result inside the write. `sql/reducers/approval_decide.sql:17-38,44-85` (`approval_decide`) locks the pending row, checks the assigned user and wall clock, writes the decision, audits and queues the notification. |
| Competing closures | `sql/reducers/approval_request_cancel.sql:9-27` (`approval_request_cancel`) requires the requester and time remaining. `sql/reducers/approval_expire_due.sql:8-34` (`approval_expire_due`) skips locked rows and checks the due cutoff again. Both audit the winning change. |
| Signed approval | `server/crates/domains/approvals/src/notify.rs:51-76` signs the projected expiry and revision. `server/crates/domains/approvals/src/email.rs:63-78,97-134` verifies the claims and passes `c.e` through `Capability::decision_bindings`. |
| Lock and recheck | `server/crates/domains/approvals/src/sql.rs:325-377,393-418,421-432` binds the pending row, reviewer, consumer, revision and whole-second deadline. Each `EMAIL_DECIDE_*` statement supplies the signed expiry as the fifth reducer argument. |
| Decision write | `sql/reducers/approval_decide.sql:46-75` requires a live request. A signed decision also requires `clock_timestamp()` before the link deadline and the link deadline at or before request expiry. Expiry raises `BZ108` before audit or notification. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every request, clock, link attempt, decision and log entry has a known shape and value. | A reviewer could mistake an unrecognized state for a safe refusal. |
| `SingleTerminalDecision` | One decision suffices. At most one approval, denial, withdrawal or expiry wins, with one version increase. Only expiry can win once the request is due. | A cancelled share could grant access or two users could see conflicting outcomes. |
| `NoRevokedDelegateApproval` | The strict diagnostic requires active delegation when the substitute grants access. A later clear leaves an earlier grant valid. | A user who expects immediate revocation could overlook an existing pending assignment. |
| `NoExpiredOrReplayedTokenApproval` | The link can grant access only as the first decision, for its signed version and reviewer, strictly before its deadline. | An old message could grant access late or twice. |
| `AuditMatchesCommittedDecision` | Each committed outcome has exactly one corresponding request event with the right actor. A rollback leaves neither. | Investigators could miss a grant or attribute it to the wrong person. |

## Bounds and assumptions

- One pending `drive.share` request, a requester, a distinct delegator and
  one enabled substitute with an active primary mailbox. Quorum is one.
  One genuine approve link binds that substitute and request at revision 1.
  Repeated submissions reuse it. Pending status and revision enforce single
  use. There is no separate spent-token table in this path.
- `LinkEnd = 1` and `RequestEnd = 2` are ordered boundaries. At 0 both are
  open. At 1 the floored link deadline has arrived while the fractional
  request deadline is ahead. At 2 the request is due. The ranks represent
  no fixed duration. Assume a shared monotone clock and a fractional expiry.
- One permanent clear can interleave even while email holds the request
  lock. The stored assignment stays fixed. The four link phases are idle,
  locked, checked and refused. The checked phase includes any Drive tree
  wait. Time can advance and delegation can clear in that phase. A failed
  transaction can roll back and retry. Observation ends when the request
  is terminal and the link submission has been refused.
- A decision samples time and delegation at the guarded row update. Only
  successful transactions publish the request, version, consumer result and
  request audit together. The history records those samples separately from
  the audit. Both sequences allow two entries to expose a duplicate in a
  mutation. Normal histories have zero or one. The expiry worker projects
  one row of a batch. A skipped lock or losing online write has no effect.
- The model excludes policy selection, request edits, re-delegation, role
  groups, multi-reviewer workflows, other consumers, email denial links,
  signature implementation, clock skew, user or mailbox changes, separate
  Drive audit events, delivery, lock fairness and eventual completion.
  Callers must authenticate the bound actors, enforce scope, validate the
  consumer result and roll back the whole write on failure.

## Run each invariant independently

From the repository root, set `TLA2TOOLS_JAR` to the absolute path of the local
TLC jar. Set `TLC_DIR` to a new directory path and register it in the task ledger.
Run this Bash block. It keeps deadlock detection on and leaves the source
configuration intact.

```bash
set -eu
src="$PWD/.agents/skills/verify-approval-workflow-fence/model"
mkdir "${TLC_DIR:?use a new task directory}"
cd "$TLC_DIR"
model=ApprovalWorkflowFence
cp "$src/$model.tla" "$src/$model.cfg" .
tlc() {
    java -cp "${TLA2TOOLS_JAR:?set the local jar path}" tlc2.TLC -workers 1 -config "$1.cfg" "$model"
}
expect_violation() {
    if tlc "$1" >"$2.log" 2>&1; then
        echo "Missing counterexample in $2.log" >&2
        exit 1
    fi
    grep -F "Invariant $3 is violated" "$2.log"
}
policy=NoRevokedDelegateApproval
signed=NoExpiredOrReplayedTokenApproval
expect_violation "$model" combined "$policy"
for inv in TypeOK SingleTerminalDecision "$signed" AuditMatchesCommittedDecision "$policy"; do
    awk -v inv="$inv" '{sub(/\r$/, "")} $1 != "INVARIANT" || $2 == inv' "$model.cfg" >"$inv.cfg"
    grep -F "INVARIANT $inv" "$inv.cfg"
    if [ "$inv" = "$policy" ]; then
        expect_violation "$inv" "$inv" "$inv"
    else
        tlc "$inv" >"$inv.log" 2>&1
        grep -F "Model checking completed. No error has been found." "$inv.log"
    fi
done
```

Inspect both policy traces for a clear followed by an online grant. For the
other checks, expect 136 distinct states by hand enumeration. The pending
request has 22 states. At decision times 0, 1 and 2, respectively, there
are four, three and one outcomes. Only time 0 allows a link grant.
Multiply by the possible later clock values, three pairs of delegation
values at decision and observation, and two link phases. This gives
`(4 × 3 + 3 × 2 + 1) × 3 × 2 = 114` closed states.

Check refusal after a locked recheck at the cutoff. An online decision
can still win before request expiry. Check a timely grant followed by
replay refusal, rollback followed by retry, and worker expiry after lock
release. Compare each winning actor with the single request event.

## Restore the deadline bug in scratch

In the same shell, remove only the signed cutoff at the write. Keep both
eligibility checks, the independent request deadline and the strict
invariant. Require the late grant in [the trace](model/FINDINGS.md).

```bash
awk '{sub(/\r$/, "")} $1 == "/\\" && $2 == "now" && $3 == "<" && $4 == "LinkEnd" {next} {print}' \
    "$src/$model.tla" >"$model.tla"
expect_violation "$signed" late-grant "$signed"
cp "$src/$model.tla" .
```

For each additional mutation, start with the original module in scratch.
Run `tlc` with the named selector. Require the stated counterexample.

| Selector | Scratch change | Required witness |
| --- | --- | --- |
| `TypeOK` | In `AdvanceTime` replace `now < RequestEnd` with `now <= RequestEnd`. | Three ticks reach 3. |
| `SingleTerminalDecision` | Remove `status = "pending"` from `CancelRequest`. | Deny online, then withdraw the same request. |
| `NoExpiredOrReplayedTokenApproval` | Replace the guards before `Publish` in `ApproveByEmail` with `(post = "checked" \/ (\E i \in DOMAIN commits : commits[i].email)) /\ now < LinkEnd`. | Use the same link twice at time 0. |
| `AuditMatchesCommittedDecision` | In the `Publish` audit expression replace the `IF` guard `result = "applied"` with `result \in {"applied", "denied"}`. | The audit records a denial as an approval. |

Retain the logs and discard the scratch mutations. Reconcile reducer
guards, view labels, clock ranks and findings before advancing the sync
marker. Repeat the original checks after every change.
