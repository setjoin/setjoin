export const title = "Mailbox changes, cancellation and mail delivery";

const membership = {
  empty: "unused",
  live: "present",
  marked: "flagged for deletion",
  gone: "removed",
};

const status = {
  draft: "Draft ready",
  deferred: "Waiting for dispatch",
  sending: "Dispatch in progress",
  removed: "Dispatch withdrawn",
  delivered: "Receipt settled",
  uncertain: "Held for manual review",
};

const cancellation = {
  idle: "no request",
  early: "requested before cutoff",
  denied: "request refused",
  success: "request granted",
};

const progress = {
  clear: "no open body",
  marked: "body authorized",
  received: "peer accepted without a saved receipt",
  recorded: "receipt saved",
};

const yes = (value) => value === true || String(value).toLowerCase() === "true";
const selection = (n) => Number(n) === 0 ? "none" : `round ${n}`;

export function group(vars) {
  if (vars.queue === "off") {
    return Number(vars.priorHigh) < Number(vars.changedAt)
      && Number(vars.changedAt) === Number(vars.emailState) + 1 ? "Mailbox" : "Conflict";
  }
  if (Number(vars.deliveries) > 1
    || (vars.undo === "success" && (yes(vars.localCopy) || Number(vars.deliveries) > 0))) {
    return "Conflict";
  }
  if (vars.queue === "uncertain") return "Review";
  if (vars.queue === "sending") return "Dispatch";
  if (vars.queue === "delivered" || vars.queue === "removed") return "Closed";
  return "Waiting";
}

export const colors = {
  Mailbox: "blue",
  Waiting: "purple",
  Dispatch: "orange",
  Review: "pink",
  Closed: "teal",
  Conflict: "orange",
};

export function state(vars) {
  if (vars.queue === "off") {
    return [
      `A ${membership[vars.first]}, B ${membership[vars.second]}`,
      `previous high ${vars.priorHigh}, current high ${Number(vars.emailState) + 1}`,
      `latest stamp ${vars.changedAt}`,
    ].join(" · ");
  }
  const holder = ["no claim", "worker A holds claim", "worker B holds claim"][Number(vars.owner)]
    ?? "invalid claim holder";
  const deadline = vars.queue === "deferred"
    ? (yes(vars.due) ? "ready to send" : "waiting for deadline")
    : (yes(vars.due) ? "past cutoff" : "no active deadline");
  return [
    status[vars.queue],
    `completed rounds ${vars.attempts}`,
    deadline,
    cancellation[vars.undo],
    yes(vars.localCopy) ? "local copy delivered" : "no local copy",
    yes(vars.handedOff) ? "release recorded" : "release unrecorded",
    `A saw ${selection(vars.pickA)}, B saw ${selection(vars.pickB)}`,
    holder,
    progress[vars.transfer],
    `external copies accepted ${vars.deliveries}`,
  ].join(" · ");
}

export function step(action, from, to) {
  switch (action) {
    case "AppendFirst": return "Client A adds a message";
    case "AppendSecond": return "Client B adds a message";
    case "StoreFirst": return "Client A flags its message for deletion";
    case "StoreSecond": return "Client B flags its message for deletion";
    case "PurgeMarked": return from.first === "marked" && from.second === "marked"
      ? "Both messages leave in one change" : "The flagged message leaves";
    case "Submit": return yes(to.localCopy)
      ? "Local mail arrives while external mail waits" : "External mail waits for the cutoff";
    case "ReachDeadline": return Number(from.attempts) === 0
      ? "The cancellation window closes" : "The retry delay ends";
    case "RequestUndo": return to.undo === "early"
      ? "The sender asks to cancel before the cutoff" : "The cancellation request arrives too late";
    case "Retract": return "The sender gets a successful cancellation";
    case "RefuseUndo": return yes(from.localCopy)
      ? "Local delivery prevents cancellation" : "Dispatch won the race and cancellation fails";
    case "SelectA": return "Worker A reads the available message";
    case "SelectB": return "Worker B reads the available message";
    case "ClaimA": return "Worker A takes exclusive responsibility";
    case "ClaimB": return "Worker B takes exclusive responsibility";
    case "BeginTransfer": return "The worker saves permission to send the body";
    case "PeerAccepts": return "The receiving server accepts a copy";
    case "Checkpoint": return "The worker saves the positive reply";
    case "RefusalBackoff": return "A definite refusal permits a later retry";
    case "HoldUnknown": return "An unresolved reply stops automatic retries";
    case "SettleAccepted": return "The saved receipt completes delivery";
    case "Done": return null;
    default: throw new Error("Missing description for a mail event");
  }
}
