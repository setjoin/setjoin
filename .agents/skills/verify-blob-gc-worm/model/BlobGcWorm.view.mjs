export const title = "Setjoin Blob GC + Deferred Promotion + WORM Fencing";

export const state = (v) => {
  if (v.blobRow === "purged") return "Purged";
  if (v.gcPc === "proceed_delete") return "GC Deleting S3";
  if (v.promoteJob === "leased") return `Promoting (${v.jobOwner}, g${v.jobGen})`;
  if (v.promoteJob === "pending") return "Pending Promote";
  if (v.wormLocked) return v.wormRecorded ? "WORM Recorded" : "WORM Armed";
  if (v.gcState === "purging") return "Purging Claimed";
  if (v.gcState === "reclaim_eligible") return "Reclaim Eligible";
  return v.liveRef ? "Active (Live)" : "Active (Unref)";
};

export const group = (v) => {
  if (v.blobRow === "purged") return "purged";
  if (v.wormLocked) return "worm";
  if (v.promoteJob === "pending" || v.promoteJob === "leased") return "promote";
  if (v.gcState === "reclaim_eligible" || v.gcState === "purging" || v.gcPc === "proceed_delete") return "gc";
  return "active";
};

export const colors = {
  active: "teal",
  promote: "blue",
  worm: "purple",
  gc: "orange",
  purged: "pink",
};

export const step = (action, from, to) => {
  switch (action) {
    case "UserDropRef": return "last ref dropped";
    case "ArmWorm": return "S3 WORM armed";
    case "GcMarkEligible": return "GC marks eligible";
    case "GcClaimPurging": return "GC claims purging";
    case "GcPreparePurge": return "GC checks & locks";
    case "GcAbortReactivated": return "GC aborts (live/held)";
    case "GcDeleteS3AndCommit": return "GC deletes S3 + row";
    case "GcDeleteS3Worm403": return "S3 403 -> records WORM";
    case "GcSweepStaging": return "GC sweeps staging";
    case "WorkerClaim": return `worker ${to.jobOwner} claims`;
    case "WorkerLeaseReclaim": return `peer ${to.jobOwner} reclaims`;
    case "WorkerPromoteCopy": return "promote copies staging";
    case "WorkerComplete": return "worker completes (fenced)";
    case "WorkerDeleteStaging": return "worker cleans staging";
    case "Done": return null;
    default: return action;
  }
};
