export const title = "Can cleanup remove a protected blob or an upload still in use?";

const rows = {
  absent: "No database row",
  active: "Active row",
  eligible: "Marked for collection",
  purging: "Purge claimed",
};
const collection = {
  idle: "Collector available",
  locked: "Digest and rows locked for deletion",
  denied: "Deletion refused, locks released, recording due",
  listed: "Every timestamp is old enough",
  screened: "First check found no work",
  cleared: "Final check passed, deletion can proceed",
  excluded: "Listing excluded by age or unknown time",
  deferred: "Temporary cleanup deferred with error",
  stopped: "Collector stopped",
};
const recovery = {
  new: "Admission pending",
  pending: "Recovery queued",
  leased: "Recovery leased",
  complete: "Recovery acknowledged",
  dead: "Recovery in dead letters, eligible for replay",
};
const verification = {
  none: "No verification outstanding",
  pending: "Verification queued",
  leased: "Second worker verifying",
  cleanup: "Verification acknowledged, cleanup due",
};
const progress = {
  idle: "waiting",
  claimed: "holding a claim",
  ready: "awaiting settlement",
  cleanup: "allowed to check for cleanup",
  done: "finished",
};

const flag = (value) => value === true || value === "TRUE" || value === "true";
const worker = (n) => ["No owner", "First worker", "Second worker"][Number(n)];

export function state(vars) {
  const describe = (pc, n) => {
    const stale = (pc === "claimed" || pc === "ready") &&
      (vars.job !== "leased" || Number(vars.gen) !== n || Number(vars.owner) !== n);
    return `${worker(n)} ${progress[pc]}${stale ? " with an obsolete claim" : ""}`;
  };
  return [
    rows[vars.gcState],
    flag(vars.liveRef) ? "Referenced" : "Unreferenced",
    flag(vars.canonical) ? "Stored copy present" : "Stored copy missing",
    flag(vars.staging) ? "Temporary copy present" : "Temporary copy missing",
    flag(vars.wormLocked) ? "Storage lock active" : "Storage unlocked",
    flag(vars.wormRecorded) ? "Retention recorded" : "No recorded retention",
    collection[vars.gcPc],
    recovery[vars.job],
    flag(vars.dlq) ? "Dead letter protects staging" : "No matching dead letter",
    `${worker(vars.owner)}, claim count ${vars.gen}`,
    verification[vars.verify],
    describe(vars.first, 1),
    describe(vars.second, 2),
    flag(vars.staleSettled) && "Obsolete claim settled or deleted bytes",
    flag(vars.stagingDeletedWhileNeeded) && "Temporary copy deleted while work or a dead letter needed it",
  ].filter(Boolean).join(" · ");
}

export function group(vars) {
  if (flag(vars.staleSettled) || flag(vars.stagingDeletedWhileNeeded) ||
      (flag(vars.liveRef) && !flag(vars.canonical) && !flag(vars.staging)) ||
      (flag(vars.wormLocked) && (!flag(vars.canonical) || vars.gcState === "absent"))) {
    return "Loss or invalid settlement";
  }
  if (flag(vars.wormLocked)) return "Protected";
  if (vars.job === "dead") return "Awaiting replay";
  if (vars.gcPc === "locked" || vars.gcPc === "cleared") return "Deletion authorized";
  if (vars.gcState === "absent") return "No row";
  return "Tracking upload";
}

export const colors = {
  "Loss or invalid settlement": "orange",
  Protected: "purple",
  "Awaiting replay": "pink",
  "Deletion authorized": "orange",
  "No row": "teal",
  "Tracking upload": "blue",
};

export function step(action, from, to) {
  const firstMoved = from.first !== to.first;
  const actor = firstMoved ? "First worker" : "Second worker";
  const acknowledged = (firstMoved ? to.first : to.second) === "cleanup";
  const removed = flag(from.staging) && !flag(to.staging);
  switch (action.split("(")[0].trim()) {
    case "AdmitUpload": return to.verify === "pending"
      ? "Reactivate and queue recovery plus delayed verification"
      : "Admit upload and queue recovery";
    case "AttachReference": return "A user links the upload";
    case "DropReference": return "The last reference disappears";
    case "ArmWorm": return "Storage starts enforcing retention";
    case "RecordArm": return "Record retention and acknowledge the arm request";
    case "GcMarkEligible": return "Mark unused bytes after the grace period";
    case "GcClaimPurging": return "Claim the purge after cooldown";
    case "GcPreparePurge": return "Lock the digest and rows and recheck protection";
    case "GcAbortReactivated": return "Restore the row after protection returns";
    case "GcDeleteS3AndCommit": return "Remove stored bytes and commit row deletion";
    case "GcDeleteS3Worm403": return "Storage refuses deletion and the transaction rolls back";
    case "GcRecord403": return "Record the retention deadline in a fresh transaction";
    case "GcStop": return "Stop this collection pass";
    case "GcListStaging": return to.gcPc === "excluded"
      ? "Skip every listing for a recent or undated key" : "Select the old temporary key once";
    case "GcCheckIntent": return "Find no jobs for the old temporary copy";
    case "GcRecheckIntent": return "Recheck jobs and confirm the collector lease";
    case "GcDeferStaging": return "Report deferred cleanup and retain the copy";
    case "GcSweepStaging": return removed ? "Collector deletes the temporary copy" : "Temporary copy already gone";
    case "WorkerClaim": return `${actor} leases recovery`;
    case "WorkerLeaseReclaim": return "Return the expired lease to the queue";
    case "WorkerPromoteCopy": return !flag(from.canonical) && flag(to.canonical)
      ? `${actor} copies the temporary bytes`
      : `${actor} finishes the check without copying`;
    case "WorkerComplete": return flag(to.staleSettled) ? "An obsolete claim settles"
      : acknowledged
        ? `${actor} receives acknowledgement` : `${actor} loses settlement and stops`;
    case "WorkerDeleteStaging": return removed
      ? `${actor} removes the temporary copy` : `${actor} finishes without deleting`;
    case "VerifyClaim": return "Second worker leases delayed verification";
    case "VerifyComplete": return "Second worker checks the bytes and completes verification";
    case "VerifyCleanup": return removed ? "Verifier removes the temporary copy" : "Verifier finishes without deleting";
    case "ExhaustRetries": return "Repeated copy failures send recovery to dead letters";
    case "ReplayRecovery": return "Replay recovery for the same temporary copy";
    case "PruneReplayed": return "Prune the last matching replayed dead letter";
    case "Done": return null;
    default: return "Unmapped transition";
  }
}
