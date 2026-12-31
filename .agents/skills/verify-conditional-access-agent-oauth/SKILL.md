---
name: verify-conditional-access-agent-oauth
description: Check human approval, Conditional Access step-up, device lockdown and single-use execution when an OAuth grant or policy changes during an agent request.
---

# Verify Conditional Access and agent confirmation

Last confirmed sync commit: `e427dcfdf2074d194acb6a6648c19e935189c39b`

The model includes W158 A7 changes over `adb571b4f4d48d8e5ac7cfe90c4104df33ffd1bf`. The final execution check covers the original request and a fresh policy decision.

Use the pstack `/statechart` skill with `model/ConditionalAccessAgentOauth.tla`, `model/ConditionalAccessAgentOauth.cfg` and `model/ConditionalAccessAgentOauth.view.mjs`. Keep deadlock checking and all five invariants enabled. Read [the original failure and expected outcomes](model/FINDINGS.md). Require a complete run with no violations.

## Source map

| Source | Decision represented |
| --- | --- |
| `server/crates/domains/agent/src/oauth.rs:721-773` and `sql/reducers/agent_oauth_code_exchange.sql:40-84,103-137,152-171` | `exchange_code` calls `agent_oauth_code_exchange`. It locks and burns the code, issues a scoped grant on success and revokes it on reuse. `resolve_agent_oauth_code_user` also resolves consumed codes at `server/crates/authz/src/principals.rs:2796-2815`. |
| `server/crates/domains/agent/src/chat.rs:710-740,902-914` and `server/crates/domains/agent/src/actions.rs:76-118` | `chat_post_message` requires `chat:act`. `stage_pending_action` binds the canonical payload to the principal's grant. |
| `sql/reducers/agent_pending_action_stage.sql:56-82,102-144` | `agent_pending_action_stage` locks the grant, checks lifetime and scope, caps outstanding actions and inserts the expiring proposal. |
| `server/crates/authz/src/policy_gate.rs` | `PolicyGate::admit` checks device trust, lockdown and Conditional Access. `check_conditional_access` retains the verified HTTP evidence for a human confirmation. |
| `server/crates/authz/src/policy/eval.rs:273-314` and `server/crates/authz/src/policy/grants.rs:40-53,92-109` | `evaluate` selects the first enforcing match. `grant` uses `acr_satisfies` for `require_acr`. An unconditional `step_up` has different semantics. |
| `server/crates/domains/conditional-access/src/policies.rs:459-480` and `sql/reducers/ca_policy_promote.sql:28-36,55-96` | `PromotePolicy` represents the committed change from reporting to enforcement. The preview, distinct blocked people and sign-in audit counts are outside the model. `feature_toggle_set` at `sql/reducers/feature_toggle_set.sql:39-47` can independently turn on device lockdown. |
| `server/crates/admin-adapters/src/agent.rs` and `server/crates/domains/agent/src/actions.rs` | The confirmation POST requires a non-guest human HTTP bearer. `confirm_decide` reads the owned proposal, handles rejection and calls `revalidate_agent_grant` before the write. |
| `server/crates/domains/agent/src/{actions,sql}.rs` | `verified_approval_snapshot` checks the locked facts before the caller submits them in the same user, mailbox or mail worker transaction. |
| `sql/reducers/agent_pending_action_execution_policy.sql` | The projection binds current facts to the actor, action, grant, context and transaction. Locks order changes to policy, grant and device data. |
| `server/crates/authz/src/policy_gate/agent_approval.rs` | `GateAdmission::agent_execution_allowed` checks identity and evaluates the locked facts with verified assurance and device evidence. Refusal leaves the proposal pending. |
| `sql/reducers/agent_grant_revoke.sql:23-49` and `sql/reducers/agent_admin_policy_set.sql:128-148` | `agent_grant_revoke` cancels pending rows. `agent_admin_policy_set` removing a scope fires `trg_agent_org_policy_tighten_cancel` at `sql/dbschema/V001__baseline.sql:3535-3558,50911`. |
| `sql/reducers/agent_pending_action_claim_and_execute.sql` | The five-argument reducer compares the snapshot before claim and before publication. It checks deadlines and scopes, calls `chat_message_send` and records the receipt in one transaction. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | States and counters stay within bounds. A policy refusal or rollback leaves the proposal pending without effects. | A refusal can consume a proposal or leave a post behind. |
| `NoUnconfirmedAgentExecution` | A post requires the owner's explicit approval of this proposal. | A draft can reach a channel without consent. |
| `NoRevokedOrExpiredGrantExecution` | Revocation, lost scope or either deadline stops any further post. Earlier commits still count. | An agent can keep acting after its authority ends. |
| `NoExecutionWhenCaBlocks` | At execution the owner must still meet the assurance and device requirements and face no access ban. | An earlier admission can carry a post past a newly enforced restriction. |
| `SingleExecutionPerAction` | Two competing claims on one proposal commit at most one post. | Recipients can receive duplicate messages. |

## Bounds and assumptions

- One agent exchanges a valid code and stages one immutable chat proposal. One owner reviews it. Conditional Access is on. The owner is outside the populated break-glass list. Other eligibility and app permissions hold.
- The owner starts at level 1 with either device status. A challenge or late assurance refusal permits a new request at `StrongAal = 2`. The retry clears the old decision. The owner must approve again.
- One effective rule can replace open access before the device check, between HTTP checks, after admission, after approval or after grant preflight. A rule can require level 2, block access or enable lockdown. A checked device can also lose approval under lockdown. Policy changes represent the effective result of a fresh evaluation.
- `CheckExecutionPolicy` orders policy writers against the approval transaction. Once locked, a writer waits until the transaction ends. `TimeRuleStarts` represents an existing time rule taking effect while locked. The model combines both SQL snapshot comparisons into one decision about publication.
- At most one event ends authority after preflight. Revocation or loss of scope cancels pending work. Code reuse leaves it pending. The modeled deadline covers action expiry or absolute or idle grant expiry at the initial claim check, including equality. SQL also rechecks these deadlines after the domain write. The model represents late policy drift separately.
- `MaxAttempts = 2` counts calls to the claim reducer. A refusal before that call costs no attempt. A competing caller already past preflight can lose the second claim. A committed effect includes its success receipt. The model freezes the policy, device and assurance at commit and records the effect count at withdrawal.

The model omits token internals, multiple owners and proposals, exemptions, lock implementation, failed domain writes, separate organization approvals, delivery and progress guarantees. The model abstracts live risk, country lookup, issuer factors and the offline device registry into the current decision. It does not represent every time boundary. Use the database tests for actual waits, transaction identity and rollback.

## Review and maintenance

1. Record the revision, bounds, invariants, deadlocks, distinct states, elapsed time and shortest failing traces. A first failure leaves coverage incomplete.
2. Inspect every action, including `Done`, and every enum value. Compare both device choices and both writer orderings. Check early challenge, late refusal, fresh approval, rejection, time drift, code reuse, scope loss, both deadlines, duplicate claims and revocation before and after posting.
3. Compare the distinct states with the [hand count](model/FINDINGS.md#expected-state-count). Reconcile any difference and keep the full graph at or below 500 states.
4. Apply each mutation below to a separate scratch copy of the model. Keep the original configuration and allow every policy ordering. Require the named violation with its witness. Discard the scratch copies.
5. When the source changes, compare the transaction boundaries with the model. Update the guards, bounds, view and findings together. Recheck every witness before advancing the sync marker.

| Invariant | Scratch mutation | Required witness |
| --- | --- | --- |
| `TypeOK` | In `LoseDuplicate` replace `attempts < MaxAttempts` with `attempts <= MaxAttempts`. | Two losing claims after a successful claim reach three attempts. |
| `NoUnconfirmedAgentExecution` | Remove the `confirmed` conjunct of `CheckGrant`. | A caller skips approval and posts. |
| `NoRevokedOrExpiredGrantExecution` | In `ClaimAndExecute` replace `fence = "clear"` with `fence \in {"clear", "replay", "grantExpired", "actionExpired"}`. | Code reuse or a deadline precedes the post. |
| `NoExecutionWhenCaBlocks` | In `CheckExecutionPolicy` replace `CASE policy = "block"` with `CASE FALSE`. | A ban takes effect after admission and the stale request posts. |
| `NoExecutionWhenCaBlocks` | In `ClaimAndExecute` replace `gate = "locked"` with `gate \in {"locked", "drifted"}`. | A time rule takes effect under lock and the claim still commits. |
| `SingleExecutionPerAction` | In `ClaimAndExecute` replace `phase = "pending"` with `phase \in {"pending", "executed"}`. | The second caller posts again. |
