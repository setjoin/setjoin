export const title = "Who can approve a Drive share, and until when?";

export const colors = {
  Waiting: "blue",
  Locked: "purple",
  Due: "orange",
  Closed: "teal",
  Violation: "pink",
};

const result = {
  pending: "Awaiting review",
  applied: "Access granted",
  denied: "Access denied",
  cancelled: "Request withdrawn",
  expired: "Request closed by the timer",
};
const person = { delegate: "substitute reviewer", requester: "sender", system: "expiry worker" };
const event = { approved: "approval", denied: "denial", cancelled: "withdrawal", expired: "expiry" };
const windowName = ["both deadlines ahead", "only the request is in time", "both deadlines reached"];
const progress = {
  idle: "No link submission in progress",
  locked: "Link holds the request lock",
  checked: "Request locked after recheck, awaiting the Drive decision write",
  refused: "Link refused and lock free",
};

function describeDecision(d) {
  return [
    result[d.result],
    person[d.who] + (d.email ? " through the link" : " without a link"),
    "on version " + d.version,
    d.live ? "before delegation clear" : "after delegation clear",
    "with " + windowName[d.at],
  ].join(", ");
}

export function state(v) {
  // Sequence keys start at 1. Keep every decision and its own time snapshot.
  const decisions = Object.values(v.commits).map(describeDecision);
  const entries = Object.values(v.audit).map(a => event[a.event] + " by " + person[a.who]);
  return [
    result[v.status] + " at version " + v.revision,
    v.delegated ? "Delegation active" : "Delegation cleared, assigned reviewer retained",
    windowName[v.now] ?? "Clock outside the model",
    progress[v.post],
    decisions.join(" then ") || "No decision",
    entries.length ? "Log shows " + entries.join(" then ") : "No decision logged",
  ].join(" | ");
}

export function group(v) {
  const decisions = Object.values(v.commits);
  const entries = Object.values(v.audit);
  const bad = decisions.some((d, i) =>
    (d.result === "applied" && !d.live) ||
    (d.email && (i !== 0 || d.version !== 1 || d.at >= 1 ||
      d.result !== "applied" || d.who !== "delegate")) ||
    (d.result === "expired") !== (d.at >= 2) ||
    entries[i]?.who !== d.who ||
    entries[i]?.event !== (d.result === "applied" ? "approved" : d.result)
  );
  if (bad || !windowName[v.now] || decisions.length > 1 ||
      entries.length !== decisions.length || v.revision !== decisions.length + 1 ||
      v.status !== (decisions[0]?.result ?? "pending")) return "Violation";
  if (v.status !== "pending") return "Closed";
  if (v.post === "locked" || v.post === "checked") return "Locked";
  return v.now === 2 ? "Due" : "Waiting";
}

export function step(action, from, to) {
  switch (action) {
    case "AdvanceTime": return to.now === 1 ? "Link deadline arrives" : "Request deadline arrives";
    case "ClearDelegation": return "Original reviewer clears future delegation";
    case "LockForEmail": return "Link submission locks the request";
    case "RecheckEmail": return "Second eligibility check succeeds";
    case "RefuseEmail":
      if (from.commits[1]?.email) return "Repeat submission has no effect";
      if (from.status !== "pending") return "Closed request blocks the link";
      if (from.post === "checked") return "Decision write refuses the expired link and releases the lock";
      return "Link deadline blocks submission";
    case "RollbackEmail": return "Failed transaction releases the lock";
    case "DecideOnline": return to.status === "applied" ? "Reviewer grants access online" : "Reviewer denies access online";
    case "ApproveByEmail": return "Reviewer grants access through the link at the decision write";
    case "CancelRequest": return "Sender withdraws the request";
    case "ExpireRequest": return "Worker closes the overdue request";
    case "Done": return "Review complete";
    default: throw new Error("Unknown approval transition");
  }
}
