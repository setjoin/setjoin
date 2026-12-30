# Execution can outlive HTTP admission

At `9c6074047`, the confirmation path enforces Conditional Access on the incoming request. A new enforcement decision can take effect before the action write. Under the ticket's execution-time requirement this violates `NoExecutionWhenCaBlocks`. This is a source-derived counterexample. No model run or live reproduction is claimed.

## Shortest counterexample

Start with a valid unused authorization code, an eligible owner at assurance level 1, an allowed chat post and a matching block rule in reporting mode. Either device choice works.

| Step | Code event | Source |
| --- | --- | --- |
| 1 | Exchange the code. The reducer consumes it and issues the scoped OAuth grant. | `sql/reducers/agent_oauth_code_exchange.sql:81-84,132-171` |
| 2 | Stage the owner's chat proposal under that grant with time remaining. | `server/crates/domains/agent/src/chat.rs:902-914` and `sql/reducers/agent_pending_action_stage.sql:56-82,116-144` |
| 3 | The owner's HTTP request passes the device check with lockdown off. | `server/crates/authz/src/policy_gate.rs:1442-1446,2940-2953` |
| 4 | The reporting rule does not deny admission. The HTTP adapter returns the admission. | `server/crates/authz/src/policy/eval.rs:290-314` and `server/crates/http-adapters/src/http_gate.rs:399-407` |
| 5 | The non-guest owner approves the pending action. The handler accepts the human bearer and reads the owned row. | `server/crates/admin-adapters/src/agent.rs:311-354` and `server/crates/domains/agent/src/actions.rs:435-491` |
| 6 | Grant, scope and app checks succeed. The user write has yet to start. | `server/crates/domains/agent/src/actions.rs:512-520,616-626` and `server/crates/authz/src/policy_gate.rs:2577-2644` |
| 7 | An authorized administrator promotes the matching block rule. The change commits and a fresh evaluation would refuse this owner. | `server/crates/domains/conditional-access/src/policies.rs:446-467` and `sql/reducers/ca_policy_promote.sql:54-86` |
| 8 | The original handler submits the claim. The grant is still valid. The reducer posts the message and commits the receipt. | `server/crates/domains/agent/src/actions.rs:626-638` and `sql/reducers/agent_pending_action_claim_and_execute.sql:67-123,984-1004,1082-1101` |

The model path is `ExchangeCode → Propose → CheckDevice → CheckPolicy → Approve → CheckGrant → PromotePolicy → ClaimAndExecute`. The six preparation steps and the commit are mandatory. With the initial policy open, a violation also needs one change. Eight transitions are therefore minimal. Equally short traces require level 2 after admitting level 1, or enable lockdown after admitting an unapproved device. A change after admission can also precede approval or preflight.

## Why the grant fence does not cover this case

`PolicyGate::revalidate_agent_grant` reads runtime flags but tests registry readiness and agent access, then grant eligibility, scope and app entitlement (`server/crates/authz/src/policy_gate.rs:2584-2606,2623-2644`). `mint_user_for_agent_action` carries the existing admission into a grant-attributed principal (`server/crates/authz/src/policy_gate.rs:733-748`). The claim takes an owner, action ID and address (`server/crates/domains/agent/src/sql.rs:707-716`). Its organization policy read concerns agent scopes and idle lifetime. Neither the human assurance level nor an admission version is compared with current Conditional Access or device requirements.

The owner revoke transaction cancels pending work (`sql/reducers/agent_grant_revoke.sql:23-49`). Code reuse revokes the issued grant and refresh tokens (`sql/reducers/agent_oauth_code_exchange.sql:50-78`). The latter leaves a pending proposal, so the grant lock and live check at `sql/reducers/agent_pending_action_claim_and_execute.sql:103-129` matter independently. A later revocation cannot invalidate a previously committed effect.

## Regression and caller obligations

Keep the strict invariant until execution is fenced against a superseded admission. A caller must bind the human decision to the authenticated owner and exact proposal, and ensure an effective policy change before the write forces a fresh admission or a refusal. A second read alone still leaves a gap before the write.

For an integration regression, pause after grant preflight, make the new restriction effective, then resume. Require zero chat effects and zero success receipts. Repeat with a stronger assurance requirement and with lockdown on an unapproved device. As controls, allow a freshly admitted eligible owner to commit once, refuse the duplicate, and retain the earlier effect after a later revocation.

Existing comparison selectors include `surface_matrix_enforces_revocation_lockdown_guest_entitlement_and_lifecycle` in `server/crates/authz/tests/policy_gate_db.rs:1416,2111-2153`, `grants_combine_assurance_and_preserve_remediation` in `server/crates/domains/conditional-access/tests/evaluation.rs:71-88`, `sql/tests/agent_oauth21.pg:427-494`, `sql/tests/agent_pending_actions.pg:290,754-771`, `sql/tests/agent_admin_governance.pg:305-336` and `sql/tests/agent_drive_chat_act.pg:362-444`. These cover individual decisions. The cross-layer regression above remains a proposal outside this staging change.
