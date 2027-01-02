export const title = "Shared draft permissions, submission retries and signed delivery"

export const colors = {
  Drafts: "blue",
  Submission: "purple",
  Queue: "yellow",
  Transport: "orange",
  Closed: "teal",
  Review: "tan",
  Violation: "pink",
}

const yes = value => value === true || String(value).toLowerCase() === "true"
const replies = {
  omitted: "no reply target",
  same: "same reply target",
  different: "different reply target",
  references: "references supplied without a reply target",
}
const phases = {
  request: "Request ready",
  root: "New thread without a parent",
  retained: "Locked draft links preserved",
  resolved: "Parent found through mailbox lookup",
  rejected: "Reply change refused",
  denied: "Draft submission refused",
  reserved: "Targets locked and verified",
  rollback: "Rollback confirmed",
  halt: "Stopped without retry",
  blocked: "Submission rolled back by policy",
  hot: "Saved in durable staging",
  lost: "Saved but commit reply lost",
  repeat: "Same draft requested again",
  duplicate: "Repeat refused, first row intact",
  pending: "Waiting in delivery queue",
  selected: "Due row selected without a lock",
  claimed: "Worker owns delivery",
  prepared: "Message prepared",
  marked: "Body checkpoint saved",
  written: "Body sent without saved reply",
  accepted: "Peer acceptance recorded",
  delivered: "Delivery settled",
  uncertain: "Unknown delivery held for review",
}
const policy = {
  unchecked: "DLP pending",
  pass: "DLP allowed",
  block: "DLP blocked",
  error: "DLP check failed",
}
const leases = {
  held: "editor held lease",
  released: "editor released lease",
  expired: "editor lease expired",
}
const signatures = {
  waiting: "DKIM pending",
  signed: "DKIM signed",
  failed: "DKIM failed, original bytes returned",
}
const sent = ["written", "accepted", "delivered", "uncertain"]
const marked = ["marked", ...sent]

export function group(v) {
  if (v.route === "edit") {
    if (!yes(v.canRead) && v.stage !== "request") {
      const required = { omitted: "root", same: "retained" }[v.reply] ?? "rejected"
      if (v.stage !== required) return "Violation"
    }
    return "Drafts"
  }
  if (Number(v.commits) > 1 ||
      (Number(v.commits) > 0 && (v.dlp !== "pass" || v.expected !== v.epoch ||
        (v.route === "jmap" && v.holder !== "held"))) ||
      (marked.includes(v.stage) && !yes(v.live)) ||
      (sent.includes(v.stage) && v.signing !== "signed")) return "Violation"
  if (v.stage === "uncertain") return "Review"
  if (["delivered", "blocked", "denied", "halt"].includes(v.stage) ||
      (v.stage === "rollback" && Number(v.attempts) === 2)) return "Closed"
  if (marked.includes(v.stage) || ["claimed", "prepared"].includes(v.stage)) return "Transport"
  return Number(v.commits) > 0 ? "Queue" : "Submission"
}

export function state(v) {
  if (v.route === "edit") {
    return [yes(v.canRead) ? "Send and read" : "Send only",
      replies[v.reply], phases[v.stage]].join(" · ")
  }
  const draft = v.route === "jmap"
  const parts = [
    draft ? "Shared draft" : "SMTP",
    phases[v.stage],
    `attempt ${v.attempts}`,
    `${draft ? "lease" : "plan"} version ${v.epoch}, requested ${v.expected}`,
    `committed submissions ${v.commits}`,
    policy[v.dlp],
  ]
  if (draft) parts.push(leases[v.holder])
  if (v.stage === "rollback") {
    parts.push(Number(v.attempts) < 2 ? "one retry available" : "retry limit reached")
  }
  if (["claimed", "prepared"].includes(v.stage) || marked.includes(v.stage)) {
    parts.push(signatures[v.signing])
    if (marked.includes(v.stage)) {
      parts.push(yes(v.live) ? "valid claim at checkpoint" : "stale claim at checkpoint")
    } else {
      parts.push(yes(v.live) ? "claim active" : "claim expired")
    }
  }
  return parts.join(" · ")
}

export function step(action, from, to) {
  switch (action) {
    case "ReplaceDraft": return phases[to.stage]
    case "AdvanceEpoch": return from.route === "jmap"
      ? "Editor reopens the draft" : "Routing changes before locking"
    case "LoseDraftLease": return to.holder === "released"
      ? "Editor releases the draft" : "Draft lease expires"
    case "RejectDraft": return "Refuse stale draft authority"
    case "Reserve": return "Verify locked targets and signed heads"
    case "Rollback": return from.stage === "request"
      ? "Roll back changed routing" : "Roll back a deadlock"
    case "StopSubmission": return "Stop without replay authority"
    case "Retry": return "Read a fresh plan for another attempt"
    case "Submit": return to.stage === "hot"
      ? "Commit submission and queue row" : policy[to.dlp]
    case "LoseCommitReply": return "Caller loses confirmation"
    case "RepeatDraft": return "Request another send of the same draft"
    case "RejectDuplicate": return "Refuse the consumed draft"
    case "Drain": return "Move the row to the delivery queue"
    case "SelectDue": return "Read the due row and its version"
    case "Claim": return "Acquire a delivery lease"
    case "PrepareWire": return signatures[to.signing]
    case "ExpireClaim": return "Worker lease expires"
    case "RecoverUnsent": return "Release unsent work for a fresh claim"
    case "BeginBody": return "Record the recipient before transfer"
    case "WriteBody": return "Transmit the message body"
    case "RecordAcceptance": return "Save a successful final reply"
    case "Settle": return to.stage === "delivered"
      ? "Close confirmed delivery" : "Hold unresolved transfer"
    case "Done": return "No further work"
    default: return "Review unrecognized transition"
  }
}
