--------------------- MODULE ConditionalAccessAgentOauth ---------------------
EXTENDS Naturals

CONSTANTS StrongAal, MaxAttempts

VARIABLES phase, gate, confirmed, aal, approvedDevice, policy,
          fence, beforeFence, attempts, effects

admission == <<gate, confirmed, aal, approvedDevice, policy>>
history == <<fence, beforeFence, attempts, effects>>
vars == <<phase, admission, history>>

TypeOK ==
    /\ phase \in {"code", "issued", "pending", "rejected", "cancelled",
                  "expired", "executed"}
    /\ gate \in {"waiting", "devicePassed", "challenge", "denied",
                 "admitted", "checked"}
    /\ confirmed \in BOOLEAN
    /\ aal \in 1..StrongAal
    /\ approvedDevice \in BOOLEAN
    /\ policy \in {"open", "step", "block", "lockdown"}
    /\ fence \in {"clear", "revoked", "replay", "grantExpired",
                  "actionExpired", "scopeCut"}
    /\ attempts \in 0..MaxAttempts
    /\ effects \in 0..attempts
    /\ beforeFence \in 0..effects

Init ==
    /\ phase = "code" /\ gate = "waiting" /\ confirmed = FALSE
    /\ aal = 1 /\ approvedDevice \in BOOLEAN /\ policy = "open"
    /\ fence = "clear" /\ beforeFence = 0 /\ attempts = 0 /\ effects = 0

\* agent_oauth_code_exchange.sql:40-84,152-171. One successful exchange.
ExchangeCode ==
    /\ phase = "code"
    /\ phase' = "issued"
    /\ UNCHANGED <<admission, history>>

\* agent_pending_action_stage.sql:56-82,116-144. One immutable chat post.
Propose ==
    /\ phase = "issued"
    /\ phase' = "pending"
    /\ UNCHANGED <<admission, history>>

\* One effective change, before the request or after HTTP admission.
\* ca_policy_promote.sql:54-86 and feature_toggle_set.sql:39-47.
CanTighten ==
    /\ phase = "pending" /\ policy = "open" /\ fence = "clear"
    /\ gate \in {"waiting", "admitted", "checked"}

PromotePolicy ==
    /\ CanTighten
    /\ policy' \in {"step", "block"}
    /\ UNCHANGED <<phase, gate, confirmed, aal, approvedDevice, history>>

EnableLockdown ==
    /\ CanTighten
    /\ policy' = "lockdown"
    /\ UNCHANGED <<phase, gate, confirmed, aal, approvedDevice, history>>

\* policy_gate.rs:1442-1452,2940-2953. Non-exempt human, CA enabled.
CheckDevice ==
    /\ phase = "pending" /\ gate = "waiting"
    /\ gate' = IF policy = "lockdown" /\ ~approvedDevice
               THEN "denied" ELSE "devicePassed"
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, policy, history>>

\* policy/grants.rs:92-109. The step case uses require_acr.
CheckPolicy ==
    /\ gate = "devicePassed"
    /\ gate' = CASE policy = "block" -> "denied"
                 [] policy = "step" /\ aal < StrongAal -> "challenge"
                 [] OTHER -> "admitted"
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, policy, history>>

\* New verified HTTP request after the challenge. Repeat both checks.
StepUp ==
    /\ gate = "challenge"
    /\ aal' = StrongAal /\ gate' = "waiting"
    /\ UNCHANGED <<phase, confirmed, approvedDevice, policy, history>>

\* actions.rs:426-453,485-510. The decision is request evidence only.
Approve ==
    /\ gate = "admitted" /\ phase = "pending" /\ ~confirmed
    /\ confirmed' = TRUE
    /\ UNCHANGED <<phase, gate, aal, approvedDevice, policy, history>>

Reject ==
    /\ gate = "admitted" /\ phase = "pending" /\ ~confirmed
    /\ phase' = "rejected"
    /\ UNCHANGED <<admission, history>>

\* actions.rs:512-553. Successful read before the separate write.
CheckGrant ==
    /\ phase = "pending" /\ gate = "admitted"
    /\ confirmed
    /\ gate' = "checked"
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, policy, history>>

\* Remember how many effects had already committed when authority ended.
CloseAuthority(reason, result) ==
    /\ gate = "checked" /\ fence = "clear"
    /\ fence' = reason /\ beforeFence' = effects /\ phase' = result
    /\ UNCHANGED <<admission, attempts, effects>>

\* agent_grant_revoke.sql:23-49 cancels only still-pending rows.
RevokeGrant ==
    /\ phase \in {"pending", "executed"}
    /\ attempts < MaxAttempts
    /\ CloseAuthority("revoked", IF phase = "pending" THEN "cancelled" ELSE phase)

\* agent_admin_policy_set.sql:134-148 plus trg_agent_org_policy_tighten_cancel.
RemoveScope ==
    /\ phase = "pending"
    /\ CloseAuthority("scopeCut", "cancelled")

\* agent_oauth_code_exchange.sql:50-78 leaves the pending row in place.
ReplayCode ==
    /\ phase = "pending"
    /\ CloseAuthority("replay", phase)

\* First deadline reached before the write transaction's now().
ReachDeadline ==
    /\ phase = "pending"
    /\ \E reason \in {"grantExpired", "actionExpired"} :
           CloseAuthority(reason, phase)

\* agent_pending_action_claim_and_execute.sql:67-155,984-1004,1082-1101.
\* Commit the winning claim, domain effect and receipt together. The SQL
\* checks grant and action eligibility but never reads the human CA policy.
ClaimAndExecute ==
    /\ gate = "checked" /\ attempts < MaxAttempts
    /\ phase = "pending"
    /\ fence = "clear"
    /\ phase' = "executed"
    /\ attempts' = attempts + 1 /\ effects' = effects + 1
    /\ UNCHANGED <<admission, fence, beforeFence>>

RefuseClaim ==
    /\ gate = "checked" /\ phase = "pending"
    /\ fence \in {"replay", "grantExpired", "actionExpired"}
    /\ phase' = IF fence = "actionExpired" THEN "expired" ELSE "cancelled"
    /\ attempts' = attempts + 1
    /\ UNCHANGED <<admission, fence, beforeFence, effects>>

\* Second already-prepared caller loses the status comparison (lines 78-95).
LoseDuplicate ==
    /\ phase = "executed" /\ attempts < MaxAttempts
    /\ attempts' = attempts + 1
    /\ UNCHANGED <<phase, admission, fence, beforeFence, effects>>

Done ==
    /\ (gate = "denied" \/ phase \in {"rejected", "cancelled", "expired"}
        \/ (phase = "executed" /\ attempts = MaxAttempts))
    /\ UNCHANGED vars

Next ==
    \/ ExchangeCode \/ Propose \/ PromotePolicy \/ EnableLockdown
    \/ CheckDevice \/ CheckPolicy \/ StepUp \/ Approve \/ Reject \/ CheckGrant
    \/ RevokeGrant \/ RemoveScope \/ ReplayCode \/ ReachDeadline
    \/ ClaimAndExecute \/ RefuseClaim \/ LoseDuplicate \/ Done

NoUnconfirmedAgentExecution == effects = 0 \/ confirmed

NoRevokedOrExpiredGrantExecution == fence = "clear" \/ effects = beforeFence

\* Policy, device and assurance are frozen after execution. Test the live
\* requirement independently of the earlier HTTP decision.
NoExecutionWhenCaBlocks ==
    effects > 0 =>
        /\ policy # "block"
        /\ (policy = "step" => aal >= StrongAal)
        /\ (policy = "lockdown" => approvedDevice)

SingleExecutionPerAction == effects <= 1
=============================================================================
