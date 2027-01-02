export const title = "Exchange ActiveSync provisioning and remote wipe";

const partnership = {
  new: "Awaiting provisioning",
  offer: "Temporary key offered",
  active: "Active device",
  blocked: "Blocked device",
  quarantined: "Quarantined device",
  pending: "Wipe queued",
  sent: "Wipe delivered",
  ack: "Device confirmed receipt",
  wiped: "Execution confirmed",
};

const policy = {
  first: "original policy",
  behind: "newer policy awaiting installation",
  second: "replacement policy installed",
};

const snapshot = {
  absent: "no device listed",
  new: "first setup listed",
  offer: "first offer listed",
  renew: "renewal listed",
  renewOffer: "renewal offer listed",
  current: "listed as active with a current key",
  stale: "listed as active with an outdated key",
  blocked: "listed as blocked",
  quarantined: "listed in quarantine",
  denied: "denial listed",
};

const interaction = {
  idle: "no dialog",
  review: "awaiting confirmation",
  sending: "waiting for a reply",
};

const submission = {
  none: "no outstanding call",
  waiting: "commit unresolved",
  recorded: "committed without a returned result",
};

const restriction = [
  "no local lock",
  "outcome unknown and retry locked",
  "host accepted the wipe",
  "panel reports a pending wipe",
  "panel reports receipt",
  "panel reports completion",
  "panel reports revocation",
];

// Keep the server, displayed snapshot, host call and both histories distinct.
// A missing lock after a lost reply must remain visible even with identical keys.
export function state(vars) {
  const parts = [
    partnership[vars.phase],
    policy[vars.version],
    vars.issued === 0 ? "no key yet" : `last key number ${vars.issued}`,
    vars.wasActive ? "activated before" : "never activated",
    vars.revoked ? "server access withdrawn" : "no revocation",
    `${vars.progress} of 4 wipe milestones`,
    snapshot[vars.row],
    interaction[vars.flow],
    submission[vars.request],
    restriction[vars.fence],
  ];
  if (vars.strongest !== (vars.fence === 1 ? 0 : vars.fence)) {
    parts.push(`prior evidence was “${restriction[vars.strongest]}”`);
  }
  if (vars.retired) parts.push("earlier result unresolved");
  return parts.join(" · ");
}

export function group(vars) {
  if (vars.retired && vars.fence === 0) return "Lost protection";
  if (vars.revoked || vars.fence === 6) return "Access withdrawn";
  if (vars.progress > 0 || vars.fence >= 2) return "Wipe recorded";
  if (vars.fence === 1 || vars.flow === "sending") return "Awaiting certainty";
  if (vars.phase === "active" && vars.version !== "behind") return "Data allowed";
  return "Data blocked";
}

export const colors = {
  "Lost protection": "pink",
  "Access withdrawn": "purple",
  "Wipe recorded": "orange",
  "Awaiting certainty": "blue",
  "Data allowed": "teal",
  "Data blocked": "tan",
};

export function step(action, from, to) {
  switch (action) {
    case "Init": return "Enroll a new device";
    case "AdvancePolicy": return "Publish a newer policy";
    case "ReplacePolicy": return "Retire the old policy and require provisioning";
    case "OfferPolicy": return "Issue a temporary key";
    case "ApplyPolicy": return "Accept the matching acknowledgement and issue a final key";
    case "DenyDevice": return to.phase === "blocked" ? "Block the device" : "Quarantine the device";
    case "CommitWipe": return from.retired ? "Commit after losing the reply" : "Record the requested wipe";
    case "ForceWipe": return "Record a wipe at the retry limit";
    case "DeliverWipe": return "Send the directive to the device";
    case "AcknowledgeWipe": return "Accept the device receipt";
    case "ConfirmExecution": return "Verify execution independently";
    case "Revoke": return "Withdraw server access";
    case "Refresh": return "Read the latest device listing";
    case "ReplayActive": return "Receive an older active listing";
    case "ReplayPending": return "Receive an earlier pending wipe";
    case "LoseContext": return "Replace the handler and retire the old interaction";
    case "WithdrawList": return "Remove the listing and retain local locks";
    case "Review": return "Open the confirmation dialog";
    case "Submit": return "Confirm the exact device and ask for a wipe";
    case "Refusal": return "Receive a definitive refusal";
    case "AcceptResult": return "Receive acceptance from the host";
    case "RevokedResult": return "Learn of revocation from the host";
    case "Timeout": return "Reach the deadline without a reply";
    case "Remount": return "Reopen settings with the same active enrollment";
    case "Done": return null;
    default: throw new Error("Missing description for a transition");
  }
}
