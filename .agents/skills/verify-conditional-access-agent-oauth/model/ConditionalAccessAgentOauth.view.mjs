export const title = "Who can approve an agent post when access changes?"

export const colors = {
  "Agent proposal": "blue",
  "Human review": "purple",
  "Ready for a claim": "yellow",
  "Access withdrawn": "orange",
  "Still pending": "tan",
  "Stopped": "tan",
  "Posted once": "teal",
  "Policy violation": "pink",
}

const progress = {
  code: "Authorization code unused",
  issued: "Grant issued",
  pending: "Post proposed",
  rejected: "Owner declined",
  cancelled: "Post cancelled",
  expired: "Proposal timed out",
  executed: "Post committed",
}

const review = {
  waiting: "awaiting a request",
  devicePassed: "device check passed",
  challenge: "stronger sign-in needed",
  denied: "request refused",
  admitted: "request admitted",
  checked: "awaiting the policy lock",
  locked: "execution policy passed",
  refused: "current policy refused approval",
  drifted: "time rule changed before publication",
  rolledBack: "claim rolled back",
}

const rules = {
  open: "ordinary sign-in allowed",
  step: "strong sign-in required",
  block: "access forbidden",
  lockdown: "approved devices only",
}

const restrictions = {
  clear: "no withdrawal",
  revoked: "owner revoked access",
  replay: "code reuse revoked access",
  grantExpired: "grant timed out",
  actionExpired: "proposal deadline reached",
  scopeCut: "organization removed permission",
}

function blocked(v) {
  return v.policy === "block" ||
    (v.policy === "step" && v.aal < 2) ||
    (v.policy === "lockdown" && !v.approvedDevice)
}

export function group(v) {
  if (v.effects > 0) {
    if (!v.confirmed || blocked(v) || v.effects > 1 ||
        (v.fence !== "clear" && v.effects > v.beforeFence)) {
      return "Policy violation"
    }
    return "Posted once"
  }
  if (v.phase === "code" || v.phase === "issued") return "Agent proposal"
  if (v.gate === "refused" || v.gate === "rolledBack") return "Still pending"
  if (v.phase !== "pending" || v.gate === "denied") return "Stopped"
  if (v.fence !== "clear" || v.gate === "drifted" ||
      (v.gate === "checked" && blocked(v))) return "Access withdrawn"
  return v.gate === "locked" ? "Ready for a claim" : "Human review"
}

export function state(v) {
  return [
    progress[v.phase],
    review[v.gate],
    v.confirmed ? "owner approved" : "no owner approval",
    v.aal === 1 ? "basic sign-in" : "strong sign-in",
    v.approvedDevice ? "approved device" : "unapproved device",
    rules[v.policy],
    restrictions[v.fence],
    v.attempts === 1 ? "one claim tried" : v.attempts + " claims tried",
    v.effects === 1 ? "one post committed" : v.effects + " posts committed",
    v.beforeFence === 1 ? "one post before withdrawal" : v.beforeFence + " posts before withdrawal",
  ].join(" · ")
}

export function step(action, from, to) {
  switch (action) {
    case "ExchangeCode": return "Redeem the code for access"
    case "Propose": return "Save the proposed message for review"
    case "PromotePolicy": return to.policy === "block"
      ? "Enforce the access ban" : "Require a stronger sign-in"
    case "EnableLockdown": return "Restrict access to approved devices"
    case "RevokeDevice": return "Revoke the device after its check"
    case "CheckDevice": return to.gate === "denied"
      ? "Turn away the unapproved device" : "Continue to the sign-in check"
    case "CheckPolicy":
      if (to.gate === "challenge") return "Ask for a stronger sign-in"
      return to.gate === "denied" ? "Refuse access" : "Admit the human request"
    case "StepUp": return "Try again with stronger proof"
    case "Approve": return "Owner agrees to this post"
    case "Reject": return "Owner declines this post"
    case "CheckGrant": return "Check the grant and chat permission"
    case "CheckExecutionPolicy": return to.gate === "refused"
      ? "Refuse this approval and keep the proposal pending"
      : "Lock current facts and verify this request"
    case "RetryApproval": return "Start a new approval with stronger proof"
    case "TimeRuleStarts": return "A time-based ban takes effect under lock"
    case "RollbackDrift": return "Roll back the claim and receipt"
    case "RevokeGrant": return from.effects > 0
      ? "Withdraw access after posting" : "Withdraw access and cancel the post"
    case "RemoveScope": return "Remove chat permission and cancel the post"
    case "ReplayCode": return "Code reuse invalidates the grant"
    case "ReachDeadline": return to.fence === "grantExpired"
      ? "Grant lifetime ends" : "Approval window closes"
    case "ClaimAndExecute": return blocked(from)
      ? "Commit despite the new restriction" : "Claim and commit the post"
    case "RefuseClaim": return to.phase === "expired"
      ? "Close the expired proposal" : "Cancel because access ended"
    case "LoseDuplicate": return "Refuse a second claim"
    case "Done": return "Observation ends"
    default: return "Observation begins"
  }
}
