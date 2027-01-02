export const title = "Restore ownership, backup publishing, manifest trust, upgrades, memory and federation";

const groups = {
  restore: "Restore slot",
  backup: "Backup publication",
  manifest: "Manifest trust",
  upgrade: "Recovery evidence",
  boot: "Database compatibility",
  memory: "Memory access",
  peer: "Message delivery",
  login: "Federated sign-in",
};

export const colors = {
  "Restore slot": "teal",
  "Backup publication": "orange",
  "Manifest trust": "yellow",
  "Recovery evidence": "purple",
  "Database compatibility": "blue",
  "Memory access": "pink",
  "Message delivery": "teal",
  "Federated sign-in": "purple",
};

const positions = {
  new: "waiting to start",
  locked: "holds the lock before checking",
  clear: "holds the lock with an empty slot observed",
  writing: "owns the restore slot and can write",
  refused: "turned away",
  finished: "work ended",
  lost: "lost direct advisory lock",
  scanning: "started and ready to search",
  ready: "found work but has no claim",
  publishing: "can publish the backup",
};

const statuses = { pending: "queued", running: "in progress", completed: "complete" };
const manifests = {
  signedV1: "valid v1 signature under the stated key",
  unsignedV0: "fully unsigned v0",
  incomplete: "incomplete signing metadata",
  badId: "wrong key ID",
  badSignature: "invalid signature",
  missing: "manifest absent",
  error: "read or parse error",
};
const pins = {
  unused: "no key comparison modeled",
  matches: "trusted key matches",
  other: "different signer",
  unavailable: "pin absent or malformed",
};
const decisions = { use: "use manifest", infer: "infer layout without a manifest", deny: "refuse" };
const responses = {
  none: "awaiting the first frame",
  applied: "delivered and acknowledged",
  duplicate: "acknowledged without delivery",
  gap: "missing message requested",
};

// Accept decoded values and the scalar spellings used in text traces.
function scalar(value) {
  if (value === "TRUE" || value === "true") return true;
  if (value === "FALSE" || value === "false") return false;
  if (typeof value === "string" && /^\d+$/.test(value)) return Number(value);
  if (typeof value === "string" && value.startsWith('"')) return JSON.parse(value);
  return value;
}

function decode(vars) {
  return Object.fromEntries(Object.entries(vars).map(([key, value]) => [key, scalar(value)]));
}

export function group(vars) {
  const label = groups[scalar(vars.lane)];
  if (!label) throw new Error("Unknown verification scenario");
  return label;
}

function workers(v) {
  if (!positions[v.a] || !positions[v.b]) throw new Error("Unknown worker position");
  return `First worker ${positions[v.a]}. Second worker ${positions[v.b]}.`;
}

function memory(v) {
  const entry = v.revoked ? "Access withdrawn" : v.resident ? "Entry retained" : "Entry expired";
  const floor = `Latest valid time ${v.clock}.`;
  if (!v.sample) return `${entry}. ${floor} No read in progress.`;
  const who = v.caller === 1 ? "Owner" : "Foreign user";
  const row = v.rowTenant === 1 ? "local row" : "foreign row";
  const result = v.disclosed ? "read allowed" : "read denied";
  return `${entry}. ${floor} ${who}, ${row}, time ${v.sample}, ${result}.`;
}

export function state(vars) {
  const v = decode(vars);
  switch (v.lane) {
    case "restore":
      return `Restore. ${workers(v)}`;
    case "backup":
      return `Backup record is ${statuses[v.job]}. Lock holder ${v.backupLock || "none"}. ${workers(v)}`;
    case "manifest":
      if (v.decision === "unchecked") return "Awaiting manifest verification.";
      return [
        v.incremental ? "Incremental backup." : "Restore.",
        v.allowLegacy ? "Legacy option on." : "Legacy option off.",
        `${manifests[v.manifestKind]}, ${pins[v.pin]}. Decision to ${decisions[v.decision]}.`,
      ].join(" ");
    case "upgrade":
      if (!v.pointTime) return "Recovery evidence awaits review.";
      return [
        v.registered ? "Registration matches." : "Registration differs.",
        v.pointTime === 1 ? "Recovery point still valid." : "Recovery point expired.",
        v.approved ? "Upgrade permitted." : "Upgrade blocked.",
      ].join(" ");
    case "boot":
      if (!v.head) return "Awaiting the database compatibility check.";
      return `Database version ${v.head}, program version ${v.binary}. Generation ${v.generationOK ? "matches" : "differs"}. Startup ${v.admitted ? "permitted" : "blocked"}.`;
    case "memory":
      return memory(v);
    case "peer":
      return `Frame ${v.attempts}, message ${v.seq}, ${responses[v.reply]}. Last recorded number ${v.cursor}. Total deliveries ${v.applications}.`;
    case "login":
      return [
        v.spent ? "Ticket already used." : "Ticket available.",
        v.imported ? "Prior use reported elsewhere." : "No outside report.",
        `Local presentations ${v.calls}. Sign-ins granted ${v.sessions}.`,
      ].join(" ");
    default:
      throw new Error("Unknown verification scenario");
  }
}

const work = {
  TakeRestoreLock: "takes the restore lock",
  CheckRestoreSlot: "checks for an existing restore",
  CommitRestore: "records the claim and releases the lock",
  FinishRestore: "closes the restore record",
  AcquireBackupLock: "acquires the direct advisory lock",
  StartEngine: "starts and checks for interrupted work",
  FindPendingRun: "finds the queued backup",
  ClaimBackup: "claims permission to publish",
  FinishBackup: "marks the backup complete and shuts down",
  LoseBackupLock: "loses the direct advisory lock",
};

export function step(action, from, to) {
  if (action === "Done") return null;
  const before = decode(from);
  const after = decode(to);
  if (Object.hasOwn(work, action)) {
    const worker = before.a !== after.a ? "First worker" : "Second worker";
    if (action === "StartEngine" && before.job !== after.job) {
      return `${worker} requeues an interrupted backup`;
    }
    return `${worker} ${work[action]}`;
  }
  switch (action) {
    case "CheckManifest": return after.incremental ? "Check the previous index against the worker signer" : "Check the restore manifest policy";
    case "CheckRecoveryPoint": return "Check the recovery point before a destructive upgrade";
    case "ProbeLedger": return "Compare the database history with the program";
    case "RevokeMemory": return "Withdraw access and clear the entry";
    case "ReadMemory": return after.disclosed ? "Allow the read" : "Deny the read";
    case "ReceiveChat": return `Message ${after.seq} ${responses[after.reply]}`;
    case "ImportSpend": return "Record earlier use of the same ticket elsewhere";
    case "PresentTicket": return after.sessions > before.sessions ? "Grant sign-in" : "Reject ticket reuse";
    default: throw new Error("Unknown verification step");
  }
}
