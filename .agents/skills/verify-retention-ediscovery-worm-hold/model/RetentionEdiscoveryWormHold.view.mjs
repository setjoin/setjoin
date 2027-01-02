export const title = "Can mail disappear while a hold applies?";

export const colors = {
  "Protection error": "pink",
  "Worker holds mailbox lock": "orange",
  "Delete refused": "yellow",
  "Under protection": "purple",
  "Available for removal": "blue",
  "Removal complete": "teal",
};

const positions = {
  open: "Message present",
  selected: "Expiry worker selected the message",
  contentSkip: "Discovery counted one held message",
  boxAbort: "Mailbox deletion rolled back",
  workerSkip: "A hold on the message or mailbox blocked expiry",
  workerTagSkip: "The current retention tag blocked expiry",
  contentGone: "Discovery removed the message",
  boxGone: "Mailbox and message removed",
  workerGone: "Expiry worker removed the message",
};

const policies = {
  absent: "No retention tag",
  future: "Deletion deadline ahead",
  forever: "No expiry date",
  expired: "Deletion deadline passed",
  hold: "Policy requires preservation even after expiry",
};

const changes = {
  subject: "Subject changed",
  soft: "Soft deletion recorded",
  detach: "Attachment removed separately",
};

const copies = {
  empty: "No preserved copy",
  version: "Versions holds the original and attachment",
  deletion: "Deletions holds the original and attachment",
};

const yes = (value) => value === true || value === "TRUE" || value === "true";
const gone = (v) => ["contentGone", "boxGone", "workerGone"].includes(v.phase);
const held = (v) => yes(v.itemHold) || yes(v.boxHold);
const tagged = (v) => ["future", "forever", "hold"].includes(v.tag);
const protectedMail = (v) => held(v) || tagged(v);

export function state(v) {
  const holds = [
    yes(v.itemHold) && "message",
    yes(v.boxHold) && "mailbox",
  ].filter(Boolean);
  return [
    positions[v.phase],
    (gone(v) ? "At removal · " : "") +
      (holds.length ? "Hold on " + holds.join(" and ") : "No individual or mailbox hold"),
    policies[v.tag],
    v.edits.length ? v.edits.map((edit) => changes[edit]).join(" and ") : "No prior change",
    yes(v.owed) ? "Copy required at change" : "No copy required",
    copies[v.history],
  ].join(" · ");
}

export function group(v) {
  const expected = v.edits.includes("soft") ? "deletion" : "version";
  if ((yes(v.owed) && v.history !== expected) ||
      (v.phase === "contentSkip" && !protectedMail(v)) ||
      (v.phase === "workerSkip" && !held(v)) ||
      (v.phase === "workerTagSkip" && (held(v) || !tagged(v))) ||
      (gone(v) && protectedMail(v)) ||
      (v.phase === "workerGone" && v.tag !== "expired") ||
      (v.phase === "boxGone" && v.history !== "empty")) return "Protection error";
  if (gone(v)) return "Removal complete";
  if (v.phase === "selected") return "Worker holds mailbox lock";
  if (v.phase !== "open") return "Delete refused";
  return protectedMail(v) ? "Under protection" : "Available for removal";
}

export function step(action, from, to) {
  switch (action) {
    case "PlaceItemHold": return "Place the message on hold";
    case "ReleaseItemHold": return "Release only the message hold";
    case "ReleaseMailboxHold": return "Release only the mailbox hold";
    case "ExpireDeleteTag": return "Reach the deletion deadline";
    case "Edit": {
      const added = to.edits.find((value) => !from.edits.includes(value));
      if (added === "subject") return "Change the subject";
      if (added === "soft") return "Mark the message deleted";
      if (added === "detach") return "Remove the attachment from the message";
      throw new Error("Missing edit kind");
    }
    case "EditSubject": return "Change the subject";
    case "SoftDelete": return "Mark the message deleted";
    case "DeleteAttachment": return "Remove the attachment from the message";
    case "ContentPurge": return gone(to)
      ? "Discovery purges the message" : "Discovery skips the protected message";
    case "DeleteMailbox": return gone(to) ? "Remove the entire mailbox"
      : protectedMail(from) ? "Message protection cancels mailbox deletion"
      : "Preserved copies prevent mailbox deletion";
    case "SelectExpired": return "Lock the mailbox and select expired mail";
    case "ChangePolicyToHold": return "Administrator switches the policy to preservation";
    case "ChangeExpiry": return to.tag === "forever"
      ? "Remove the deletion deadline" : "Extend the deletion deadline";
    case "FinishRetention": return gone(to)
      ? "Delete the message and cascade to its tag"
      : to.phase === "workerTagSkip" ? "Keep the message under the current tag"
      : "Keep the message and tag because a hold applies";
    case "Done": return "No further changes";
    default: throw new Error("Unknown mail transition");
  }
}
