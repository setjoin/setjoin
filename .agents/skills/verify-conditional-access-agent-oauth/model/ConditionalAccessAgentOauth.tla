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
                 "admitted", "checked", "locked", "refused", "drifted", "rolledBack"}
    /\ confirmed \in BOOLEAN
    /\ aal \in 1..StrongAal
    /\ approvedDevice \in BOOLEAN
    /\ policy \in {"open", "step", "block", "lockdown"}
    /\ fence \in {"clear", "revoked", "replay", "grantExpired",
                  "actionExpired", "scopeCut"}
    /\ attempts \in 0..MaxAttempts
    /\ effects \in 0..attempts
    /\ beforeFence \in 0..effects
    /\ (gate \in {"refused", "rolledBack"} => phase = "pending" /\ effects = 0)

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

\* A writer can win up to the point where execution locks its inputs.
\* ca_policy_promote.sql:28-36,55-96 and feature_toggle_set.sql:39-47.
CanTighten ==
    /\ phase = "pending" /\ policy = "open"
    /\ gate \in {"waiting", "devicePassed", "admitted", "checked"}

PromotePolicy ==
    /\ CanTighten
    /\ policy' \in {"step", "block"}
    /\ UNCHANGED <<phase, gate, confirmed, aal, approvedDevice, history>>

EnableLockdown ==
    /\ CanTighten
    /\ policy' = "lockdown"
    /\ UNCHANGED <<phase, gate, confirmed, aal, approvedDevice, history>>

\* A valid request proof may refer to a device that has since lost approval.
RevokeDevice ==
    /\ phase = "pending" /\ policy = "lockdown" /\ approvedDevice
    /\ gate \in {"devicePassed", "admitted", "checked"}
    /\ approvedDevice' = FALSE
    /\ UNCHANGED <<phase, gate, confirmed, aal, policy, history>>

\* PolicyGate::check_device_trust_and_lockdown. Non-exempt human, CA enabled.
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

\* confirm_decide. The decision is request evidence only.
Approve ==
    /\ gate = "admitted" /\ phase = "pending" /\ ~confirmed
    /\ confirmed' = TRUE
    /\ UNCHANGED <<phase, gate, aal, approvedDevice, policy, history>>

Reject ==
    /\ gate = "admitted" /\ phase = "pending" /\ ~confirmed
    /\ phase' = "rejected"
    /\ UNCHANGED <<admission, history>>

\* revalidate_agent_grant. Successful read before the separate write.
CheckGrant ==
    /\ phase = "pending" /\ gate = "admitted"
    /\ confirmed
    /\ gate' = "checked"
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, policy, history>>

\* Remember how many effects had already committed when authority ended.
CloseAuthority(reason, result) ==
    /\ (gate = "checked"
        \/ (gate = "locked" /\ (phase = "executed" \/ reason \in {"grantExpired", "actionExpired"})))
    /\ fence = "clear"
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

\* First deadline reached before the reducer checks the clock.
ReachDeadline ==
    /\ phase = "pending"
    /\ \E reason \in {"grantExpired", "actionExpired"} :
           CloseAuthority(reason, phase)

\* verified_approval_snapshot evaluates the locked facts against the verified
\* HTTP evidence. A refusal aborts this request before any claim.
CheckExecutionPolicy ==
    /\ phase = "pending" /\ gate = "checked"
    /\ gate' = CASE policy = "block" -> "refused"
                 [] policy = "step" /\ aal < StrongAal -> "refused"
                 [] policy = "lockdown" /\ ~approvedDevice -> "refused"
                 [] OTHER -> "locked"
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, policy, history>>

\* Retry the same pending proposal with a new request and a new decision.
RetryApproval ==
    /\ gate = "refused" /\ policy = "step" /\ fence = "clear"
    /\ aal' = StrongAal /\ gate' = "waiting" /\ confirmed' = FALSE
    /\ UNCHANGED <<phase, approvedDevice, policy, history>>

\* Locks exclude writers, but an existing time-of-day rule can take effect.
TimeRuleStarts ==
    /\ gate = "locked" /\ phase = "pending" /\ fence = "clear"
    /\ policy = "open" /\ policy' = "block" /\ gate' = "drifted"
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, history>>

\* The reducer compares the projection before claim and before publication.
\* Neither an aborted claim nor a provisional receipt becomes visible.
RollbackDrift ==
    /\ gate = "drifted"
    /\ gate' = "rolledBack" /\ attempts' = attempts + 1
    /\ UNCHANGED <<phase, confirmed, aal, approvedDevice, policy,
                   fence, beforeFence, effects>>

\* Commit the winning claim, domain effect and receipt together.
ClaimAndExecute ==
    /\ gate = "locked" /\ attempts < MaxAttempts
    /\ phase = "pending"
    /\ fence = "clear"
    /\ phase' = "executed"
    /\ attempts' = attempts + 1 /\ effects' = effects + 1
    /\ UNCHANGED <<admission, fence, beforeFence>>

RefuseClaim ==
    /\ gate = "locked" /\ phase = "pending"
    /\ fence \in {"replay", "grantExpired", "actionExpired"}
    /\ phase' = IF fence = "actionExpired" THEN "expired" ELSE "cancelled"
    /\ attempts' = attempts + 1
    /\ UNCHANGED <<admission, fence, beforeFence, effects>>

\* Second already-prepared caller loses the status comparison.
LoseDuplicate ==
    /\ phase = "executed" /\ attempts < MaxAttempts
    /\ attempts' = attempts + 1
    /\ UNCHANGED <<phase, admission, fence, beforeFence, effects>>

Done ==
    /\ (gate \in {"denied", "refused", "rolledBack"}
        \/ phase \in {"rejected", "cancelled", "expired"}
        \/ (phase = "executed" /\ attempts = MaxAttempts))
    /\ UNCHANGED vars

Next ==
    \/ ExchangeCode \/ Propose \/ PromotePolicy \/ EnableLockdown \/ RevokeDevice
    \/ CheckDevice \/ CheckPolicy \/ StepUp \/ Approve \/ Reject \/ CheckGrant
    \/ RevokeGrant \/ RemoveScope \/ ReplayCode \/ ReachDeadline
    \/ CheckExecutionPolicy \/ RetryApproval \/ TimeRuleStarts \/ RollbackDrift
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
