---
name: verify-conditional-access-agent-oauth
description: Check human approval, Conditional Access step-up, device lockdown and single-use execution when an OAuth grant or policy changes during an agent request.
---

# Verify Conditional Access and agent confirmation

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with `model/ConditionalAccessAgentOauth.tla`, `model/ConditionalAccessAgentOauth.cfg` and `model/ConditionalAccessAgentOauth.view.mjs`. Keep deadlock checking and all five invariants enabled. Read [the source finding](model/FINDINGS.md) before interpreting a failure. The execution-time access check is expected to fail on this revision.

## Source map

| Source | Decision represented |
| --- | --- |
| `server/crates/domains/agent/src/oauth.rs:721-773` and `sql/reducers/agent_oauth_code_exchange.sql:40-84,103-137,152-171` | `exchange_code` calls `agent_oauth_code_exchange`. It locks and burns the code, issues a scoped grant on success and revokes it on reuse. `resolve_agent_oauth_code_user` also resolves consumed codes at `server/crates/authz/src/principals.rs:2796-2815`. |
| `server/crates/domains/agent/src/chat.rs:710-740,902-914` and `server/crates/domains/agent/src/actions.rs:76-118` | `chat_post_message` requires `chat:act`. `stage_pending_action` binds the canonical payload to the principal's grant. |
| `sql/reducers/agent_pending_action_stage.sql:56-82,102-144` | `agent_pending_action_stage` locks the grant, checks lifetime and scope, caps outstanding actions and inserts the expiring proposal. |
| `server/crates/authz/src/policy_gate.rs:1296,1373-1384,1442-1452,2940-2953,2980-2999,3023-3046` | `PolicyGate::admit` separates agent and human credentials. `check_device_trust_and_lockdown` checks enrollment before `check_conditional_access` evaluates the verified assurance claim. |
| `server/crates/authz/src/policy/eval.rs:273-314` and `server/crates/authz/src/policy/grants.rs:40-53,92-109` | `evaluate` selects the first enforcing match. `grant` uses `acr_satisfies` for `require_acr`. An unconditional `step_up` has different semantics. |
| `server/crates/domains/conditional-access/src/policies.rs:446-467` and `sql/reducers/ca_policy_promote.sql:29-36,54-86` | `promote` calls `ca_policy_promote` to enforce a reporting rule and notify listeners. `feature_toggle_set` at `sql/reducers/feature_toggle_set.sql:39-47` can independently turn on device lockdown. |
| `server/crates/admin-adapters/src/agent.rs:311-354` and `server/crates/domains/agent/src/actions.rs:426-519,532-553,616-638` | The confirmation POST requires a non-guest human HTTP bearer. `confirm_decide` reads the owned action, handles rejection and revalidates the grant before a separate user write. `agent_pending_action_reject` checks pending status and expiry at `sql/reducers/agent_pending_action_reject.sql:45-53`. |
| `server/crates/authz/src/policy_gate.rs:2518-2542,2577-2644` and `server/crates/domains/agent/src/sql.rs:679-683,707-716` | `revalidate_agent_grant` checks eligibility, scope and application entitlement. `PENDING_ACTION_DECISION_INPUT` projects expiry. `PENDING_ACTION_CLAIM_AND_EXECUTE` passes the owner, action and client address. |
| `sql/reducers/agent_grant_revoke.sql:23-49` and `sql/reducers/agent_admin_policy_set.sql:128-148` | `agent_grant_revoke` cancels pending rows. `agent_admin_policy_set` removing a scope fires `trg_agent_org_policy_tighten_cancel` at `sql/dbschema/V001__baseline.sql:3535-3558,50911`. |
| `sql/reducers/agent_pending_action_claim_and_execute.sql:67-155,984-1004,1066-1101` | `agent_pending_action_claim_and_execute` claims once, locks the grant for share, checks deadlines and scopes, calls `chat_message_send` and records the outcome and success receipt in the same transaction. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Each decision, restriction and counter stays within its declared bounds. | An unknown outcome can hide a refusal or misstate how many posts succeeded. |
| `NoUnconfirmedAgentExecution` | A post requires the owner's explicit approval of this proposal. | A draft can reach a channel without consent. |
| `NoRevokedOrExpiredGrantExecution` | Revocation, lost scope or either deadline stops any further post. Earlier commits still count. | An agent can keep acting after its authority ends. |
| `NoExecutionWhenCaBlocks` | At execution the owner must still meet the assurance and device requirements and face no access ban. | An earlier admission can carry a post past a newly enforced restriction. |
| `SingleExecutionPerAction` | Two competing claims on one proposal commit at most one post. | Recipients can receive duplicate messages. |

## Bounds and assumptions

- `StrongAal = 2` and `MaxAttempts = 2` are the only constants. One owner starts at assurance level 1 with either an approved bound device or an unapproved device. One challenge can produce a fresh level 2 request. Conditional Access is on, the break-glass list is populated and the owner is outside it.
- One valid authorization code, one successful exchange, one OAuth grant, one immutable chat proposal and one human decision. The code and action claim are single-use. The grant can authorize other proposals. The agent surface has already admitted the proposer. Feature availability, account eligibility, app entitlement and chat permissions otherwise hold.
- At most one effective access change occurs before the device check or after HTTP admission. It requires level 2, blocks the owner or activates lockdown. A promotion represents an enforcing match visible to a fresh evaluation. Policy, device and assurance stay fixed after the post.
- After a successful grant preflight, at most one event ends authority. Owner revocation and scope removal cancel pending work. Code reuse leaves the row pending. The first deadline stands for proposal expiry or grant absolute or idle expiry at the write transaction's `now()`, including equality. Earlier read denials that prevent the write are omitted.
- A successful claim and its receipt commit together. The second claimant represents a competing request already past preflight. Only committed lock orderings are modeled. The count saved when authority ends distinguishes a late revocation from a post made after revocation. Approval and counts are observation history, with no extra durable approval record.

**Not covered** are token validation internals, multiple users or actions, break-glass changes, policy cache delays, changes between the two HTTP checks, deadlines crossed inside a transaction, lock waits and aborts, failed domain writes, separate organization approvals, worker delivery, session renewal and progress guarantees.

## Review and maintenance

1. Record revision, bounds, invariant results, deadlocks, distinct states, elapsed time and shortest failing traces. A first failure leaves coverage incomplete. Continue exploration for coverage or inspect the full transition graph separately. Keep the staged configuration strict.
2. Check both device choices, a denied device, a permitted bound device, a direct ban, a challenge followed by fresh admission, rejection, and a committed post followed by a losing claim. Compare revocation before and after the post. Check code reuse, loss of scope and both deadlines separately. Require all declared enum values and every action, including `Done`.
3. The hand count predicts 188 states. Per device there are two setup states, five waiting states, seven across device success, challenge and denial, fifteen across admission, approval and rejection, and five policy/assurance combinations with thirteen states each from grant preflight onward. Reconcile any difference and keep the full graph at or below 500 states.
4. In independent scratch copies, first restrict `CanTighten` to `gate = "waiting"` to isolate the known late-change failure. Check that control before applying one change below at a time. Require the named failure and the indicated trace. Discard the copies.
5. On a source change, compare transaction boundaries and the shortest trace against the cited branches. Update guards, bounds, view, findings and citations together. Recheck every witness before advancing the sync marker.

| Invariant | Scratch action-guard mutation | Required witness |
| --- | --- | --- |
| `TypeOK` | In `LoseDuplicate` replace `attempts < MaxAttempts` with `attempts <= MaxAttempts`. | A successful claim followed by two losing claims reaches three attempts. |
| `NoUnconfirmedAgentExecution` | Delete the `confirmed` conjunct of `CheckGrant`. | An admitted request skips `Approve` and commits a post. |
| `NoRevokedOrExpiredGrantExecution` | In `ClaimAndExecute` replace `fence = "clear"` with `fence \in {"clear", "replay", "grantExpired", "actionExpired"}`. | After preflight, reuse the code or reach either deadline and commit with zero earlier posts. |
| `NoExecutionWhenCaBlocks` | In `CheckPolicy` replace the `policy = "block"` case guard with `FALSE`. | Enforce the ban before the device check, admit the request and commit. |
| `SingleExecutionPerAction` | In `ClaimAndExecute` replace `phase = "pending"` with `phase \in {"pending", "executed"}`. | The second claimant commits another post using the same approval. |
