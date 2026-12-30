export const title = "Office saves under shared and competing locks";

export const colors = {
  Editing: "blue",
  Locked: "purple",
  Saving: "yellow",
  Refused: "orange",
  Repeated: "teal",
  Conflict: "tan",
  Violation: "pink",
};

const editor = ["Neither editor", "Alice", "Bob"];
const token = ["no lock header", "first key", "second key"];
const row = ["unlocked", "first key active", "second key active", "lock expired"];

function dual(v) {
  return v.bHeld && (v.aLock === 1 || v.aLock === 2);
}

function office(v) {
  if (v.shared) return "Shared session " + row[v.aLock];
  return "Alice " + row[v.aLock] + (v.bHeld ? ", Bob holds the second key" : ", Bob unlocked");
}

function receipt(v, i) {
  const saved = v.receipt[i];
  const result = saved ? "saved version " + saved : "no save yet";
  return editor[i] + " on version " + v.base[i] + ", " + result;
}

function status(v) {
  const who = editor[v.actor];
  if (v.crossed) return who + " saved while the other session held a lock";
  if (dual(v) && v.phase === "ready") return "Both sessions hold live locks";
  switch (v.phase) {
    case "ready": return "Ready for requests";
    case "checked": return who + " passed the lock check with " + token[v.header];
    case "denied": return who + " was refused with " + token[v.header];
    case "contested": return "Bob cannot replace the shared lock";
    case "mismatch": return who + " reused a request key with different bytes";
    case "replay": return who + " got version " + v.answer +
      (v.branchAnswer ? " on branch " + v.branchAnswer : " on main");
    default: return "Unknown request status";
  }
}

export function state(v) {
  return [
    office(v) + ", Alice's lock generation " + v.epoch,
    "Main version " + v.head + (v.fork ? ", conflict branch " + v.fork : ", no branch"),
    receipt(v, 1),
    receipt(v, 2),
    status(v),
  ].join(" | ");
}

export function group(v) {
  if (dual(v) || v.crossed) return "Violation";
  if (v.phase === "checked") return "Saving";
  if (v.phase === "replay") return "Repeated";
  if (v.phase !== "ready") return "Refused";
  if (v.fork) return "Conflict";
  return v.bHeld || v.aLock === 1 || v.aLock === 2 ? "Locked" : "Editing";
}

export function step(action, from, to) {
  switch (action) {
    case "LockA": return from.phase === "checked"
      ? "Alice locks the file after Bob's check" : "Alice acquires a lock";
    case "LockB": return "Bob locks his own session";
    case "CompetingLock": return "Bob tries a different key and is refused";
    case "Refresh": return "Alice renews the current lock";
    case "Expire": return "Alice's lock times out";
    case "UnlockA": return "Alice releases the lock";
    case "UnlockB": return "Bob releases the lock";
    case "UnlockAndRelock": return "Alice replaces the key in one transaction";
    case "CheckPut": return editor[to.actor] + " passes the save checks";
    case "DenyPut": return editor[to.actor] + " cannot save under this lock";
    case "CommitPut": return editor[from.actor] +
      (to.head === from.head ? " saves a conflict copy" : " advances the main version");
    case "Replay": return editor[to.actor] + " retries the same edit";
    case "Mismatch": return editor[to.actor] + " gets a refusal for changed bytes";
    case "Done": return "Observation ends";
    default: return "Unknown transition";
  }
}
