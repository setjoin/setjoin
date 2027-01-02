export const title = "Two editors, one Drive file and protected versions";

const stages = {
  idle: "absent",
  review: "checking the original",
  sent: "original request in flight",
  stopped: "replacement refused",
  unknown: "evidence unavailable",
  locked: "blocked by peer",
  branch: "work on a separate branch",
  saved: "published to main",
};

const outcomes = {
  live: "Editing",
  pending: "Awaiting permanent deletion",
  kept: "Original retained",
  removed: "Permanently deleted",
};

function checkout(v) {
  if (v.aliceLock && v.bobLock) return "Both editors own the checkout";
  if (v.aliceLock) return "First editor owns the checkout";
  if (v.bobLock) return "Second editor owns the checkout";
  return "No checkout";
}

function protection(v) {
  const reasons = [];
  if (v.tagged) reasons.push("deletion protection");
  if (v.held) reasons.push("legal hold");
  if (v.worm) reasons.push("write-once retention");
  return reasons.join(" and ") || "no protection";
}

function violation(v) {
  if (v.aliceLock && v.bobLock) return true;
  const first = v.alice === "saved";
  const second = v.bob === "saved";
  if ((v.tagged || v.held || v.worm) && (v.head !== 1 || first || second || v.cleanup === "removed")) return true;
  return (first && second) || (v.head === 2) !== (first || second)
    || (v.versionToken !== 1) !== (v.head === 2);
}

export function state(vars) {
  const v = vars;
  const current = ["no current version", "original is current", "replacement is current"][v.head];
  const token = v.versionToken === 2 ? "new token"
    : v.cleanup === "live" ? "opening token" : "no editing session";
  return [
    outcomes[v.cleanup],
    current ?? "invalid version",
    token,
    checkout(v),
    protection(v),
    "First editor " + stages[v.alice],
    "Second editor " + stages[v.bob],
  ].join(" | ");
}

export function group(vars) {
  if (violation(vars)) return "Violation";
  if (vars.tagged || vars.held || vars.worm) return "Protected";
  if (vars.cleanup !== "live") return "Maintenance";
  if (vars.aliceLock || vars.bobLock) return "Checkout";
  return "Editing";
}

export const colors = {
  Violation: "pink",
  Protected: "purple",
  Maintenance: "orange",
  Checkout: "blue",
  Editing: "teal",
};

export function step(action, from, to) {
  const editor = from?.alice !== to?.alice ? "First editor" : "Second editor";
  switch (action) {
    case "AcquireAlice": return "First editor checks out the file";
    case "AcquireBob": return "Second editor checks out the file";
    case "EndCheckout": return (from.aliceLock ? "First" : "Second") + " editor's checkout ends";
    case "TagOriginal": return "Manager protects the original against deletion";
    case "StartRetention": return "Write-once retention takes effect";
    case "Submit": return editor + " sends the original version and token";
    case "StopUpload": return editor + (from.head === 1
      ? " stops because the original is protected" : " detects a newer version");
    case "MissingEvidence": return editor + " cannot verify protection and stops";
    case "RejectLocked": return editor + " cannot write during the other checkout";
    case "ForkConflict": return editor + " keeps the stale edit on a separate branch";
    case "AdvanceMain": return editor + " replaces the current version";
    case "DestroyVersion": return "Maintenance deletes the original";
    case "RetainVersion": return "Maintenance preserves the protected original";
    case "Done": return "No more requests";
    default: return "Unrecognized transition";
  }
}
