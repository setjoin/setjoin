export const title = "Delegated replies, calendar sharing and account deletion";

export const colors = {
  Pending: "blue",
  Protected: "purple",
  Revoking: "orange",
  Deleting: "yellow",
  Refused: "pink",
  Finished: "teal",
};

const replies = {
  start: "Reply pending",
  mailbox: "Reply holds mailbox",
  calendar: "Reply holds calendar",
  event: "Reply holds event",
  sent: "Reply committed",
  denied: "Reply refused",
  off: "No reply requested",
};

const revocations = {
  start: "Revocation pending",
  user: "Owner record locked",
  mailbox: "Owner holds mailbox",
  removed: "Grant removal pending commit",
  done: "Revocation finished",
  missing: "Owner unavailable",
  off: "No revocation requested",
};

const shares = {
  resolved: "Address resolved",
  checked: "Recipient checked",
  mailbox: "Share holds mailbox",
  calendar: "Share holds calendar",
  inserted: "Access added pending commit",
  done: "Share request committed",
  missing: "Share refused for missing mailbox",
};

const deletions = {
  ready: "User deletion pending",
  targetUser: "Admin holds recipient",
  targetBox: "Admin holds recipient mailbox",
  targetCascade: "Recipient removal pending commit",
  targetGone: "Recipient deleted",
  ownerUser: "Admin holds owner",
  ownerBox: "Admin holds primary mailbox",
  ownerCascade: "Primary removal pending commit",
  ownerGone: "Owner and mailbox deleted",
  secondary: "Secondary deletion pending",
  secondaryBox: "Admin holds secondary mailbox",
  secondaryCascade: "Secondary removal pending commit",
  secondaryGone: "Secondary mailbox deleted",
};

function label(labels, key) {
  if (!Object.hasOwn(labels, key)) throw new Error("Missing calendar trace label");
  return labels[key];
}

export function state(v) {
  const parts = [label(replies, v.reply)];
  if (v.pinned) parts.push(v.reply === "sent" ? "Grant verified at commit" : "Grant locked");
  if (v.writes > 0) {
    parts.push(v.writes === 1 ? "Attendee updated" : v.writes === 2 ? "Both updates made" : "Extra updates");
    if (!v.liveAtWrite) parts.push("Authority lost during update");
  }
  parts.push(label(revocations, v.revoke), label(shares, v.sharing));
  if (v.survivor) {
    parts.push(["done", "missing"].includes(v.sharing) ? "Recipient was locked" : "Recipient locked");
  } else if (v.sharing !== "resolved") {
    parts.push("Recipient skipped");
  }
  parts.push(label(deletions, v.deletion));
  return parts.join(" | ");
}

export function group(v) {
  if (v.reply === "denied" || v.sharing === "missing" || v.revoke === "missing") return "Refused";
  if (v.revoke === "mailbox" || v.revoke === "removed") return "Revoking";
  if (v.pinned && v.reply !== "sent") return "Protected";
  if (v.deletion.endsWith("Gone") && v.sharing === "done"
      && ["sent", "off"].includes(v.reply) && ["done", "off"].includes(v.revoke)) return "Finished";
  if (v.deletion !== "ready" && v.deletion !== "secondary" && !v.deletion.endsWith("Gone")) return "Deleting";
  return "Pending";
}

export function step(action, from, to) {
  switch (action) {
    case "Init": return "Resolve the recipient before taking locks";
    case "ReplyMailbox": return to.reply === "denied" ? "Refuse a missing mailbox" : "Protect the primary mailbox";
    case "LockGrant": return "Lock the delegate's permission";
    case "DenyReply": return "Refuse the reply without permission";
    case "ReplyLockCalendar": return "Take a shared calendar lock";
    case "ReplyLockEvent": return "Lock the event for editing";
    case "WriteReply": return from.writes === 0 ? "Update the attendee" : "Advance the event version";
    case "CommitReply": return "Commit both updates and release locks";
    case "LockOwner": return to.revoke === "missing" ? "Stop when the owner is gone" : "Lock the owner's user record";
    case "RevokeMailbox": return "Reserve the mailbox for revocation";
    case "RemoveGrant": return to.revoke === "done" ? "Finish with no grant left" : "Delete the delegation";
    case "CommitRevoke": return "Commit the revocation";
    case "CheckTarget": return to.survivor ? "Protect the recipient from deletion" : "Skip the deleted recipient";
    case "ShareMailbox": return to.sharing === "missing" ? "Reject the missing mailbox" : "Protect the calendar mailbox";
    case "ShareLockCalendar": return "Lock the calendar for sharing";
    case "WriteAcl": return "Grant calendar access to the locked recipient";
    case "CommitShare": return from.survivor ? "Commit calendar access" : "Finish without adding access";
    case "LockTargetForDelete": return "Reserve the recipient for deletion";
    case "LockTargetMailbox": return "Lock the recipient's own mailbox";
    case "CascadeTarget": return "Delete the recipient and dependent grants";
    case "LockOwnerForDelete": return "Reserve the owner for deletion";
    case "LockCalendarMailbox": return "Reserve the calendar mailbox for deletion";
    case "CascadeMailbox": return "Delete the mailbox and its calendars";
    case "CommitDelete": return "Commit deletion and release locks";
    case "Done": return null;
    default: throw new Error("Missing calendar transition label");
  }
}
