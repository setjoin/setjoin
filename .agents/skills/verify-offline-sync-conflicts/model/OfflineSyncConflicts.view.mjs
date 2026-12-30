export const title = "Offline mail and Drive conflicts across sign-ins";

const sessions = {
  A1: "Alice's first sign-in",
  A2: "Alice's next sign-in",
  B2: "Bob's sign-in",
  out: "signed out",
};

const admission = {
  active: "mailbox unlocked",
  waiting: "new mailbox awaiting a lease",
  blocked: "mailbox closed",
};

const progress = {
  saving: "first exclusion save pending",
  saved: "exclusions confirmed",
  failed: "save rejected",
  loaded: "sheet reopened",
  idle: "message waiting to be claimed",
  reading: "waiting for the issue list",
  checking: "checking fresh mailbox rights",
  claimed: "reserved for sending",
  sent: "sent, waiting for a reply",
  held: "unconfirmed, automatic retry blocked",
  acked: "receipt accepted",
};

const decisions = {
  absent: "no conflict saved",
  pending: "divergent edits awaiting a decision",
  local: "device version chosen",
  remote: "Drive version chosen",
};

const dialog = {
  listed: "conflict shown",
  open: "dialog open",
  running: "merge requested",
  returned: "host finished, page has yet to respond",
  gap: "queue unavailable",
  gapRunning: "queue unavailable, merge in flight",
  gapReturned: "queue unavailable, host finished",
};

function cacheEffect(v) {
  if (v.access === "none") return "no item used";
  const effect = v.access === "read" ? "read" : "changed";
  const item = v.lane === "issues" ? "Alice's issue" : `cache from ${sessions[v.source]}`;
  return `${item} ${effect} by ${sessions[v.caller]} during ${sessions[v.usedAt]}`;
}

export function state(vars) {
  const v = vars;
  const who = sessions[v.login];
  switch (v.lane) {
    case "native": {
      const store = v.engine === "empty" ? "no store open" : `store for ${sessions[v.engine]}`;
      return `${who} · ${store} · ${cacheEffect(v)}`;
    }
    case "selective": {
      const result = v.access === "read" ? `restored during ${sessions[v.usedAt]}` : "no exclusions restored";
      return `${who} · exclusions from ${sessions[v.source]} · ${progress[v.work]} · ${result}`;
    }
    case "issues": {
      const scan = v.work === "reading" ? progress.reading : "no scan running";
      return `${who} · ${admission[v.gate]} · ${scan} · ${cacheEffect(v)}`;
    }
    case "replay":
      return `${who} · ${admission[v.gate]} · ${progress[v.work]} · last check during ${sessions[v.replayAt]}`;
    case "journal":
      return `${decisions[v.choice]} · attempts ${v.tries} · decisions saved ${v.applied}`;
    case "page": {
      const memory = v.recorded ? "repeat blocked" : "no completion saved";
      return `${dialog[v.review]} · ${memory} · merges performed ${v.applied}`;
    }
    default:
      throw new Error("Unknown verification scenario");
  }
}

export function group(vars) {
  if (vars.applied > 1) return "Duplicate";
  return {
    native: "Storage",
    selective: "Exclusions",
    issues: "Issues",
    replay: "Delivery",
    journal: "Decisions",
    page: "Merging",
  }[vars.lane];
}

export const colors = {
  Storage: "teal",
  Exclusions: "tan",
  Issues: "blue",
  Delivery: "orange",
  Decisions: "purple",
  Merging: "pink",
  Duplicate: "orange",
};

export function step(action, from, to) {
  switch (action) {
    case "RotateLogin":
      return to.login === "out" ? "Sign out" : `Switch to ${sessions[to.login]}`;
    case "UseScopedCache":
      return to.access === "read" ? "Read a cached item" : "Change a cached item";
    case "SettleConfig":
      return to.work === "saved" ? "Confirm the exclusion save" : "Reject the exclusion save";
    case "ReopenSheet":
      return to.access === "read" ? "Restore exclusions for this login" : "Reopen without cached exclusions";
    case "IssueLease": return "Grant a fresh mailbox lease";
    case "WithdrawLease": return "Withdraw mailbox permission";
    case "ReadIssues": return "Request the issue list";
    case "FinishRead":
      return from.gate === "active" && from.login !== "B2" ? "Show Alice's issue" : "Withhold Alice's issue";
    case "DiscardIssue": return "Discard the selected issue";
    case "BeginReplay": return "Start Alice's queued delivery";
    case "ClaimRow": return "Reserve the exact queued message";
    case "SendRow": return "Send the message";
    case "AcknowledgeRow": return "Accept a matching receipt";
    case "StopReplay":
      return to.work === "held" ? "Stop and await reconciliation" : "Stop before reserving the message";
    case "StageConflict": return "Compare both edits with their common original";
    case "ConfirmChoice":
      if (to.applied === from.applied) return "Keep the earlier decision";
      return to.choice === "local" ? "Choose the device version" : "Choose the Drive version";
    case "OpenReview": return "Inspect the conflicting edits";
    case "RequestMerge": return "Ask the host to merge";
    case "HostApplies": return "The host performs the merge";
    case "RememberSuccess": return "Save completion and close the dialog";
    case "LosePublication": return "Lose the queue without confirming it is empty";
    case "RestorePublication": return "Show the same conflict again";
    case "Done": return "No further change";
    default: throw new Error("Unknown verification step");
  }
}
