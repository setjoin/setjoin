export const title = "Migration pauses, retries and mailbox charges";

export const colors = {
  Waiting: "tan",
  Reading: "blue",
  Writing: "purple",
  Pausing: "yellow",
  Suspended: "orange",
  Finished: "teal",
  Trouble: "pink",
};

const status = {
  pending: "Awaiting start",
  fetching: "Recorded as running",
  paused: "Pause saved",
  completed: "Migration complete",
  failed: "Migration failed",
};

const activity = {
  queued: "waiting for exclusive access",
  leased: "exclusive access granted",
  bind: "checking the source mailbox",
  fetch: "waiting for the source",
  fenced: "another server skipped this active worker",
  mail: "message ready to process",
  contact: "address book entry still pending",
  save: "page ready to mark complete",
  signal: "pause requested",
  pausing: "worker noticed the request",
  release: "worker still holds the lock",
  handoff: "lock released before worker exit",
  idle: "no worker remains",
  checked: "restart check finished",
  error: "operation rejected while the worker holds the lock",
  finish: "source exhausted",
  terminal: "final result saved",
};

const operation = {
  A: "original message",
  B: "equivalent request",
  C: "replacement",
  D: "address book entry",
};

const requested = (v) => String(v.wake).toLowerCase() === "true";

export function group(v) {
  if (v.job === "failed" || v.stage === "error"
      || (["release", "handoff"].includes(v.stage) && v.job !== "paused")
      || (Number(v.frozen) > 0 && (v.job !== "paused"
          || Number(v.cursor) + 1 !== Number(v.frozen)))) return "Trouble";
  if (v.job === "completed") return "Finished";
  if (v.job === "paused") return "Suspended";
  if (["signal", "pausing"].includes(v.stage)) return "Pausing";
  if (["mail", "contact", "save"].includes(v.stage)) return "Writing";
  if (["queued", "leased", "idle"].includes(v.stage)) return "Waiting";
  return "Reading";
}

export function state(v) {
  const saved = [...v.receipts].sort().map((key) => operation[key]).join(", ");
  return [
    status[v.job],
    activity[v.stage],
    requested(v) ? "resume waiting" : "no resume waiting",
    Number(v.frozen) ? `paused after page ${Number(v.frozen) - 1}` : "no saved pause",
    `pages saved ${v.cursor}`,
    `confirmed requests: ${saved || "none"}`,
    `live originals ${v.firstRows}, replacements ${v.newRows}`,
    `message writes ${v.imports}, address book entries ${v.contacts}`,
    `bytes charged ${v.used}`,
  ].join(" · ");
}

export function step(action, from, to) {
  switch (action) {
    case "ClaimLease": return "The worker takes the exclusive lock";
    case "StartJob": return from.job === "pending"
      ? "Start the migration" : "Restart an interrupted migration";
    case "ResumeJob": return "Resume from the saved position";
    case "BindSource": return "Confirm the source mailbox";
    case "RejectBinding": return "Refuse a changed source mailbox";
    case "RequestPause": return from.stage === "contact"
      ? "Request a pause between items" : "Request a pause during a read";
    case "ObservePause": return "The worker stops for the pause";
    case "QueueResume": return "Remember a resume request before exit";
    case "SavePause": return "Save the pause at the current position";
    case "PauseWriteFails": return "The pause could not be saved";
    case "ReleaseLease": return to.job === "paused"
      ? "Release the lock after saving" : "Release the lock despite the failed write";
    case "TakeResume": return "The same worker prepares to resume";
    case "LeaveActive": return "Remove the worker from the running list";
    case "RetryJob": return from.job === "paused"
      ? "Launch a new worker for the saved pause" : "Retry before restart cleanup";
    case "Crash": return "A crash drops the worker and its lock";
    case "Recover":
      if (from.stage === "fetch") return "The lock protects the running migration";
      return to.job === "paused"
        ? "Restart preserves the pause" : "Restart marks the orphaned migration failed";
    case "FetchPage": return `Read page ${Number(from.cursor) + 1}`;
    case "ImportFirst": return "Insert and charge for the original message";
    case "ReplayMail": return "Return the saved message result";
    case "RecordEquivalent": return "Confirm a different request for the same version";
    case "RejectConflict": return "Refuse different content under the same request";
    case "ReplaceMail": return "Replace the message and adjust its charge";
    case "RejectOversize": return "Roll back a replacement over quota";
    case "ImportContact": return "Save the address book entry";
    case "ReplayContact": return "Reuse the saved address book entry";
    case "RejectContact": return "Roll back an invalid address book entry";
    case "SaveCheckpoint": return `Save progress through page ${to.cursor}`;
    case "RejectCheckpoint": return "Reject the new position and retain the old one";
    case "FailJob": return "Record the migration failure";
    case "EndOfSource": return "The source has no more items";
    case "CompleteJob": return "Record successful completion";
    case "Done": return null;
    default: throw new Error("Missing description for a migration event");
  }
}
