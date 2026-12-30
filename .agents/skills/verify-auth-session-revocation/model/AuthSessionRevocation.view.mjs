export const title = "Account revocation, repeated renewals and live connections";

export const colors = {
  "Access checks": "blue",
  "Request admission": "teal",
  "Renewal requests": "purple",
  "Disconnecting sessions": "orange",
};

export function group(vars) {
  switch (vars.scenario) {
    case "auth": return "Request admission";
    case "mirror": return "Access checks";
    case "rotate": return "Renewal requests";
    case "evict": return "Disconnecting sessions";
    default: throw new Error("Unknown verification case");
  }
}

// Accept a printed finite set or an iterable of issue ranks.
function ranks(value) {
  const entries = typeof value === "string" ? value.match(/\d+/g) ?? [] : Array.from(value);
  return entries.map(Number).sort((a, b) => a - b);
}

function issue(rank) {
  return rank === 1 ? "earlier" : "later";
}

function rows(value) {
  const entries = ranks(value);
  return entries.length === 0 ? "neither" : entries.map(issue).join(" and ");
}

const samples = {
  clean: "Eligible token and clear durable check",
  unloaded: "Snapshot never loaded",
  missingUid: "Missing user ID",
  zero: "Zero user ID",
  negative: "Negative user ID",
  badIat: "Missing or noninteger issue time",
  snapshot: "Revoked in the local snapshot",
  revoked: "Snapshot miss and durable revocation",
  unavailable: "Snapshot miss without a reliable durable result",
  different: "Handler checks a different, unlisted token",
  badProof: "Bound token with failed proof",
};

const admissions = {
  pending: "awaiting request checks",
  listed: "candidate recorded for this request",
  unlisted: "candidate excluded from this request",
  admitted: "handler accepts",
  denied: "handler refuses",
};

const requests = {
  ready: "awaiting review",
  original: "prepared against the original",
  successor: "prepared against its replacement",
  granted: "received a new pair",
  refused: "turned away",
};

const jobs = {
  idle: "account still active",
  queued: "access withdrawn, media work due",
  running: "worker handling media",
  failed: "media work failed",
  completed: "worker reported success",
};

const removals = {
  none: "no successful attempt",
  early: "only an early success",
  final: "success at or after the deadline",
};

export function state(vars) {
  const v = vars;
  switch (v.scenario) {
    case "auth": return samples[v.sample] + " · " + admissions[v.admission];
    case "mirror":
      return [
        v.inverted ? "Earlier cutoff lasts longer" : "Later cutoff lasts longer",
        v.clock === 0 ? "before either expiry" : "shorter lifetime ended",
        "announced " + rows(v.history),
        "database holds " + rows(v.durable),
        "access list holds " + rows(v.tokens),
        "protocol list holds " + rows(v.protocols),
        v.reloaded ? "snapshot installed" : "snapshot still available",
        v.probe === 0 ? "no decision yet" :
          issue(v.probe) + " credential " + (v.accepted ? "allowed" : "denied"),
      ].join(" · ");
    case "rotate":
      return [
        "Request A " + requests[v.first],
        "request B " + requests[v.second],
        v.age === 0 ? "no pair issued yet" :
          v.age === 30 ? "within the grace period" : "grace period over",
        v.revoked ? (v.prior === 0 ? "family invalidated before renewal" : "family invalidated after one renewal") : "family active",
      ].join(" · ");
    case "evict":
      return [
        jobs[v.effect],
        ["no notice yet", "notice awaiting the registry", "registry notified"][v.delivery],
        { waiting: "registration due", open: "socket active", closed: "close signalled" }[v.connection],
        v.horizon ? "deadline reached" : "before the deadline",
        removals[v.removal],
        ["idle", "completed"].includes(v.effect) ? "new media allowed" : "new media blocked",
      ].join(" · ");
    default: throw new Error("Unknown verification case");
  }
}

function renewal(who, before, after) {
  if (after === "ready") return who + " must start again after a change";
  if (after === "original" || after === "successor") return who + " " + requests[after];
  if (after === "granted" && before === "successor") return who + " received another pair for the same input";
  return who + " " + requests[after];
}

export function step(action, from, to) {
  switch (action) {
    case "PrepareAccess": return "Check the candidate and record only a permitted token";
    case "VerifyAccess": return "Require this token on the request and check any binding proof";
    case "Publish": return "Account revocation announced with the " + rows(to.durable) + " cutoff";
    case "Reload": return "Merge active storage rows into both local indexes";
    case "ReachExpiry": return "Shorter lifetime ends";
    case "CheckAccess": return "Check the " + issue(to.probe) + " credential";
    case "FirstCall": return renewal("Request A", from.first, to.first);
    case "SecondCall": return renewal("Request B", from.second, to.second);
    case "EndGrace": return "The retry window closes";
    case "RevokeFamilyAnchors": return "Administrator invalidates all renewals";
    case "CommitTransition": return "Account change revokes sessions and queues media work";
    case "Dispatch": return "Revocation notice leaves the local list";
    case "ApplyToProtocol": return "Registry records the cutoff and signals affected sockets";
    case "Register": return to.connection === "closed" ? "Late arrival gets a close signal" : "Socket joins the registry";
    case "Claim": return "Worker takes the media job";
    case "Remove": return to.horizon ? "Final media check succeeds" : "Early attempt succeeds, polling continues";
    case "ReachHorizon": return "Media admission deadline arrives";
    case "FailRemoval": return "Worker reports failure and new grants stay blocked";
    case "Complete": return "Worker confirms eviction and lifts the admission block";
    case "Done": return "Observation ends";
    default: return "Verification begins";
  }
}
