---
name: verify-identity-transition-scim-sync
description: Review Identity v2 directory-to-local transfers racing SCIM updates and soft deletion. Check preview freshness, competing commits, grant and session revocation, and append-only event links.
---

# Identity transfers during SCIM synchronization

Last confirmed sync commit: `f5b9bc78e7b2a093e6d00826b904cfec42ec0235`

Use the pstack `/statechart` skill with [the model](model/IdentityTransitionScimSync.tla),
[configuration](model/IdentityTransitionScimSync.cfg) and [view](model/IdentityTransitionScimSync.view.mjs).
See the [original counterexample](model/FINDINGS.md). The current model must
reject a stale review even when the source and lifecycle generations match.

## Source map

| Boundary | Source and behavior |
|---|---|
| HTTP preconditions | `server/crates/admin-adapters/src/admin_identity_v2/transitions.rs:582` `preview` returns the digest ETag. At `:182` `digest_fence` and `:298` `authorized` enforce it for request and execute. At `:221` `command` routes cancel to `generation`, which compares the numeric tag at `:410`. |
| Dispatch | `server/crates/domains/admin-identity/src/idv2_transitions.rs:127` `Op::contract` selects the reducer. `server/crates/domains/admin-identity/src/sql.rs:2427-2431` `IDV2_TRANSITION_EXECUTE` checks reach and calls execute. |
| Snapshot | `sql/reducers/identity_transition_preview.sql:41` `identity_transition_preview` locks the person and authority. Lines 75–87 lock the source and provisioning link, 119–168 hash generations including the attribute list, and 182–235 persist the preview and event. |
| Authorization | `sql/reducers/identity_transition_request.sql:200` `identity_transition_request` authorizes an ordinary member. `sql/reducers/identity_transition_set_state.sql:29` `identity_transition_set_state` advances the revision. `sql/reducers/identity_transition_cancel.sql:39` `identity_transition_cancel` checks the caller's revision under lock. |
| Execution | `sql/reducers/identity_transition_execute.sql:44` `identity_transition_execute` locks the transition, checks the digest and handles replay before revalidation. Lines 125–203 lock and compare the current authority, field set, generations and override states before consuming the proof at line 238. Lines 278–345 move authority and close sessions. Line 427 records the committed transfer. |
| SCIM caller | `server/crates/admin-adapters/src/scim.rs:392` `replace_user` and `:518` `delete_user` use `apply`. Hard deletion returns 409 for a managed user. `server/crates/domains/directory-sync/src/scim/mod.rs:459` `build_apply_user_payload` maps inactive replacements to disable. `server/crates/admin-adapters/src/scim.rs:974` `scim_apply_user` passes the token's source fence. |
| Source fence | `sql/reducers/scim_token_lookup.sql:20` `scim_token_lookup` reads the active source generation. `sql/reducers/identity_source_lifecycle.sql:89` `identity_source_lifecycle` increments it on pause. `sql/reducers/identity_source_batch_begin.sql:51` `identity_source_batch_begin` locks and compares it. |
| SCIM transaction | `sql/reducers/identity_source_scim_apply.sql:20` `identity_source_scim_apply` wraps begin, apply and successful finish. `sql/reducers/identity_source_entry_apply.sql:130` `identity_source_entry_apply` checks the subject and tombstone, lines 305–352 check ownership and revoke on disable, and 397–412 apply updates. `sql/reducers/identity_source_attributes_apply.sql:89` `identity_source_attributes_apply` increments each matching field generation. |
| Event integrity | `sql/reducers/identity_source_entry_apply.sql:431` links the inserted event to the inbox at line 448. `sql/dbschema/V001__baseline.sql:1711` `identity_link_events_append_only` rejects changes through the trigger at line 51031. The link and inbox foreign keys are at lines 53736 and 53883. |

## What must hold

| Invariant | Property | User harm if broken |
|---|---|---|
| TypeOK | Every revision, decision, receipt and journal row fits its finite domain. | An impossible state could hide a failed transfer during review. |
| StaleGenerationRejected | Cancellation requires the current revision. SCIM needs the original active source and owner. Execution requires the authorized revision and the reviewed source, ownership and enabled-field generations. | An administrator could take control of an account whose status changed after review. |
| SingleCommittedTransition | At most one transfer commits for the original authority, and only that transfer reports a commit. | Competing requests could both report success or repeat the handoff. |
| NoOrphanEntitlementAfterDetach | No live grant from the detached link survives the transfer. | A former directory grant could still authorize access. |
| RevokedSessionsStayClosed | The last applied SCIM write determines account status. Neither re-enabling nor transfer restores a revoked session. | A disabled user's old session could remain usable. |
| AuditEventPerCommit | Every applied entry points to its own event and each transfer appends exactly one event for the winning transition and old link. Earlier rows retain their order and contents. | Operators could lose the history of a disable or attribute a transfer to the wrong request. |

## Bounds and assumptions

- `Base = 1` normalizes the initial source, link, lifecycle and enabled-field
  generations. `OldLink = 7` identifies the single provisioning link. Zero
  denotes an absent grant. One person has one primary mailbox, one tracked
  session and one live source grant. Link and lifecycle move together in
  this slice. The enabled field has no local override.
- Two transition slots A and B each have one preview. B may start after A
  is authorized. If B starts, both requests reach authorization before
  execution. Revisions are 0 absent, 2 previewed, 3 authorized, 4 cancelled
  and 6 effects pending. Draft starts at 1. Execute crosses three edges in
  one transaction. Cancellation samples tags 2 and 3 for A alone.
- One enable upsert and one soft DELETE have already resolved the same
  subject at generation 1. Each can apply once after A's preview, in either
  order. One source pause can race execution. A refusal, cancellation or
  replay ends the observation. A blocked batch may persist outside the
  projected fields. The follow-up `revoke` in
  `server/crates/admin-adapters/src/scim.rs:585` is asynchronous.
- Assume a reachable, unprotected member, an independent enabled administrator,
  fresh command-specific elevations, unexpired previews and a surviving
  recovery path. Request and execute each use their own transaction. Failed
  transactions contribute no committed changes. Lock order and waiting are
  abstracted to the order of visible results.
- The journal retains only applied entries and committed transfers for the
  fixed person and source. Positions stand for event IDs. Entry references
  1 and 2 identify the upsert and delete batches. Commit references 1 and 2
  identify A and B. Receipts record pre-write observations independently.
  Type bounds allow two writes, two commits and four events so a duplicate
  commit can fail the business property inside the type domain.

**Not covered** — Protected approval, re-preview, expiry, rollback, rebind,
new subjects, other attributes, group membership, grant creation, other
journal actions, physical event IDs, lock progress, external eviction and
worker delivery. The legacy `sql/reducers/scim_delete_user.sql:7`
`scim_delete_user` and `sql/reducers/scim_disable_user.sql:7`
`scim_disable_user` use external IDs outside this normalized route.

## Review and maintenance

Keep `Init`, `Next`, deadlock checking and all six checks selected. Record
the revision, state count, runtime and shortest trace. A first failure can
stop exploration early. Inspect the full graph separately with continued
exploration or the remaining checks in a scratch configuration. Keep the
shipped configuration strict.

The five SCIM histories are empty, either write alone and both orders.
A can win only without a write. B can win in every history if its preview
follows the last write. There are seven committed states, including both
possible winners in the empty two-ticket history. The 56 open states also
include one initial state, ten with A alone, 22 with B and 16 paused.
The 82 terminal observations include ten cancellations or old tags, 16
digest refusals, 13 blocked writes, 36 stale executions and seven replays.
Expect 138 distinct states.

Check both write orders, disable followed by re-enable with the session
still closed, A and B winning separately, a fresher B preview, a losing
execution, replay without a new event, both cancellation tags, a mismatched
digest, and pending writes blocked by pause or detach. Check every outcome
and revision, both grant states and both event kinds. Only terminal outcomes
may take `Done`. Investigate any missing witness or count above 500.

Use a fresh scratch copy per row and select the named check in isolation
to attribute each failure to the changed action. Restore the original
before the next change. Each row must yield a counterexample.

| Check | Exact action-guard mutation | Witness |
|---|---|---|
| TypeOK | In `PauseSource` replace `source = Base` with `source <= Base + 1`. | Pause twice after authorization. Source revision 3 exceeds the domain. |
| StaleGenerationRejected | Remove `field = preview[t]` from `Commit`. | Apply a SCIM write between preview and commit. |
| StaleGenerationRejected | In `Cancel` replace `IF tag = rev[1]` with `IF tag <= rev[1]`. | Cancel authorized A with preview revision 2. |
| SingleCommittedTransition | In `Commit` replace `ownership = Base` with `ownership <= Base + 1` and remove `field = preview[t]`. | Authorize A and B, commit A, then commit B against the detached link. |
| NoOrphanEntitlementAfterDetach | In `Commit` replace `IF grantLink = OldLink` with `IF grantLink # OldLink`. | Commit A with the grant still on link 7. |
| RevokedSessionsStayClosed | In `Apply` replace `live /\ op # "delete"` with `live /\ op = "delete"`. | Soft-delete after preview and observe a live session. |
| AuditEventPerCommit | In the `Entry` constructor used by `Apply` replace `IF op = "upsert"` with `IF op = "delete"`. | Apply an upsert and observe its inbox pointer lead to the other batch. |

Also check a scratch `Commit` that replaces `Detach(t)` with `Detach(3 - t)`.
The audit check must catch the wrong winner even when the row count matches.
Revisit the projection, bounds, view and finding together when any cited
lock, generation, event writer or caller changes.
