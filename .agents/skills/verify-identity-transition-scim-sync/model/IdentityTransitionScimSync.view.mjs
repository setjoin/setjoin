export const title = "Moving a SCIM account to local control"

export const colors = {
  Directory: "blue",
  Review: "yellow",
  Authorized: "teal",
  Paused: "orange",
  Local: "purple",
  Refused: "tan",
  Drift: "pink",
}

const phases = {
  0: "absent",
  2: "reviewed",
  3: "approved",
  4: "cancelled",
  6: "transferred",
}

const results = {
  open: "In progress",
  cancelled: "Cancellation accepted",
  oldTag: "Old cancellation tag refused",
  wrongDigest: "Mismatched review tag refused",
  blocked: "Directory write blocked",
  stale: "Review no longer matches the account",
  replayed: "Original result returned",
}

function name(id) {
  return id === 1 ? "A" : "B"
}

// Sequence keys are one-based. Only use array offsets after conversion.
function rows(sequence) {
  return Object.values(sequence)
}

function ticket(v, id) {
  const version = v.rev[id]
  if (version === 0) return ""
  return `${name(id)} ${phases[version]} v${version} for status v${v.preview[id]}`
}

function observed(row) {
  if (row.src === 1 && row.own === 1) return ""
  return ` at SCIM v${row.src} and owner v${row.own}`
}

function receipt(row) {
  const operation = row.op === "upsert" ? "Enable" : "Disable"
  return `${operation}${observed(row)} cites row ${row.pointer}`
}

function decision(v, row) {
  const drift = row.attr !== v.preview[row.ticket] ? " after status changed" : ""
  return `${name(row.ticket)} v${row.tag} saw status v${row.attr}${observed(row)}${drift}`
}

function event(row) {
  const label = row.kind === "commit"
    ? `Transfer ${name(row.ref)}`
    : row.ref === 1 ? "Enable" : "Disable"
  return `${label} on link ${row.link}`
}

function drifted(v) {
  return rows(v.commits).some(row => row.attr !== v.preview[row.ticket])
}

export function state(v) {
  const history = rows(v.events).map(event)
  return [
    ticket(v, 1) || "Before review",
    ticket(v, 2),
    v.source === 1 ? "SCIM active" : `SCIM paused v${v.source}`,
    v.ownership === 1 ? "Directory owner" : `Local owner v${v.ownership}`,
    `Account ${v.enabled ? "on" : "off"} v${v.field}`,
    v.live ? "Session active" : "Session revoked",
    v.grantLink ? `Grant on link ${v.grantLink}` : "Grant revoked",
    ...rows(v.writes).map(receipt),
    ...rows(v.commits).map(row => decision(v, row)),
    history.length ? `Log records ${history.join(" then ")}` : "Empty log",
    v.cancelTag ? `Cancellation tag ${v.cancelTag}` : "",
    results[v.outcome],
  ].filter(Boolean).join(". ")
}

export function group(v) {
  if (drifted(v)) return "Drift"
  if (["oldTag", "wrongDigest", "blocked", "stale"].includes(v.outcome)) return "Refused"
  if (v.ownership !== 1) return "Local"
  if (v.source !== 1) return "Paused"
  if (v.rev[1] === 2 || v.rev[2] === 2) return "Review"
  if (v.rev[1] === 3) return "Authorized"
  return "Directory"
}

export function step(action, from, to) {
  switch (action) {
    case "Init": return "Start with one directory account"
    case "Preview":
      return `Review the proposed transfer for ${from.rev[1] === 0 ? "A" : "B"}`
    case "Authorize":
      return `Accept the request for ${from.rev[1] === 2 ? "A" : "B"}`
    case "PauseSource": return "Pause provisioning and advance the SCIM revision"
    case "Cancel": return to.rev[1] === 4 ? "Accept cancellation at the current revision" : "Refuse the older tag"
    case "RejectDigest": return "Refuse a mismatched review tag"
    case "Apply": {
      if (to.outcome === "blocked") return "Block the pending directory write"
      const op = rows(to.writes).at(-1)?.op
      if (op === "upsert") return "Enable the directory account"
      if (op === "delete") return "Disable the account and revoke sessions"
      throw new Error("Missing directory operation")
    }
    case "ScimUpsert":
      return to.outcome === "blocked" ? "Block the pending update" : "Enable the directory account"
    case "ScimDelete":
      return to.outcome === "blocked" ? "Block the pending deletion" : "Disable the account and revoke sessions"
    case "Commit":
      return `Transfer control through ${to.rev[1] !== from.rev[1] ? "A" : "B"} and revoke access`
    case "RejectExecute":
      if (from.source !== 1) return "Refuse the old SCIM revision"
      if (from.ownership !== 1) return "Refuse the competing transfer"
      return "Refuse a review with outdated field versions"
    case "Replay": return "Return the prior result without writing again"
    case "Done": return null
    default: throw new Error("Missing transition description")
  }
}
