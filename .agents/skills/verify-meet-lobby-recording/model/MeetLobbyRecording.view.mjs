export const title = "Who can join the meeting and hear or read speech?";

const yes = value => value === true || value === "TRUE" || value === "true";

const people = {
  visitor: "Public guest",
  member: "Meeting member",
  account: "Signed-in guest",
};

const decisions = {
  waiting: "knock awaiting review",
  accepted: "host approved entry",
  refused: "host refused entry",
  direct: "direct entry",
};

const tickets = {
  none: "no credentials",
  grant: "approval saved for signing",
  valid: "unexpired room token",
  expired: "room token timed out",
};

const removals = {
  none: "no removal requested",
  pending: "removal requested",
  failed: "removal failed",
  removed: "removal acknowledged",
};

const permissions = {
  full: "original permission",
  withdrawn: "permission withdrawn",
  renewed: "live and transcript permission from 20 ms",
  liveOnly: "live permission only from 20 ms",
};

const cues = {
  0: "no speech submitted",
  1: "speech from 1 to 5 ms",
  19: "speech from 19 to 21 ms",
  20: "speech from 20 to 21 ms",
};

const audio = {
  none: "no audio processed",
  permitted: "speech before withdrawal",
  withoutPermission: "speech after withdrawal",
};

export function state(vars) {
  const v = vars;
  const permission = permissions[v.consent];
  if (v.path === "buffer") {
    return [
      "Caption filter", permission, cues[v.cue],
      yes(v.delivered) ? "shown live" : "nothing shown",
      yes(v.stored) ? "host can export text" : "no exportable text",
    ].join(" · ");
  }
  if (v.path === "bot") {
    return [
      "Room bot", permission, audio[v.capture],
      yes(v.cancelled) ? "worker stopped" : "worker running",
      yes(v.queued) ? "result waiting" : "queue empty",
      yes(v.delivered) ? "speech broadcast" : "nothing broadcast",
    ].join(" · ");
  }
  if (v.path === "archive") {
    return [
      "Recording", permission,
      yes(v.hold) ? "restricted by law" : "no legal restriction",
      Number(v.offset) === 9 ? "speech crosses the cut" : "speech starts at the cut",
      yes(v.planned) ? "output selected" : "awaiting review",
      yes(v.textVisible) ? "text available" : "text withheld",
      yes(v.firstVisible) ? "first clip available" : "first clip withheld",
      yes(v.secondVisible) ? "second clip available" : "second clip withheld",
    ].join(" · ");
  }
  return [
    people[v.path], decisions[v.decision],
    yes(v.locked) ? "lobby closed" : "lobby open",
    yes(v.revoked) ? "access withdrawn" : "no revocation",
    tickets[v.ticket],
    yes(v.lateIssue) ? "signed after revocation" : "no late signature",
    yes(v.connected) ? "media flowing" : "no media flowing",
    removals[v.eviction],
  ].join(" · ");
}

export function group(vars) {
  if (vars.path === "buffer") return "Caption filter";
  if (vars.path === "bot") return "Live broadcast";
  if (vars.path === "archive") return "Recording";
  return yes(vars.revoked) ? "Access withdrawn" : "Room entry";
}

export const colors = {
  "Room entry": "blue",
  "Access withdrawn": "pink",
  "Caption filter": "teal",
  "Live broadcast": "orange",
  Recording: "purple",
};

export function step(action, from, to) {
  switch (action) {
    case "ChangeLock": return yes(to.locked) ? "Host closes the lobby" : "Host reopens the lobby";
    case "Admit": return "Host approves the guest";
    case "Deny": return "Host refuses the guest";
    case "ReadGrant": return from.path === "visitor" ? "Poll returns approval" : "Join request succeeds";
    case "IssueToken": return yes(to.lateIssue) ? "Server signs after access ended" : "Server signs a room token";
    case "Connect": return from.eviction === "removed" ? "Room accepts entry after removal" : "Media starts";
    case "ExpireToken": return "Room token reaches its deadline";
    case "Revoke": return from.path === "account" ? "Administrator disables the account" : "Room access ends";
    case "RemovalFails": return "Room removal fails";
    case "RemoveParticipant": return from.eviction === "failed" ? "Retry succeeds" : "Room confirms removal";
    case "WithdrawPermission": return "Speaker withdraws caption permission";
    case "RenewPermission": return to.consent === "liveOnly" ? "Speaker allows live text only" : "Speaker allows live text and export again";
    case "OfferCaption": return yes(to.delivered) ? "Filter shows the caption" : "Filter rejects the speech interval";
    case "StopCaptions": return "Permission ends and the server requests a stop";
    case "CancelWorker": return "Bot receives the stop and discards work";
    case "QueueResult": return "Speech recognition returns text";
    case "PublishResult": return "Bot broadcasts the caption";
    case "WithdrawRecording": return "Speaker withdraws recording permission";
    case "PlanOutput": return yes(to.hold) ? "Restrict the whole copy" : "Select transcript and media for release";
    case "Done": return "Observation ends";
    default: return "Review this transition";
  }
}
