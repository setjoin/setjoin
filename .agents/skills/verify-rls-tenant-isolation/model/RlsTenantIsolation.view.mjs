export const title = "Row security, delegated access and competing mailbox requests"

export const colors = {
  Start: "teal",
  Connections: "blue",
  Administration: "purple",
  Platform: "tan",
  Sharing: "yellow",
  Inbox: "orange",
  Deletion: "pink",
  Invitations: "teal",
}

export function group(vars) {
  switch (vars.job) {
    case "start": return "Start"
    case "app":
    case "worker": return "Connections"
    case "getUser":
    case "getBox":
    case "updateBox": return "Administration"
    case "globalGate":
    case "domainGate": return "Platform"
    case "share": return "Sharing"
    case "readItem":
    case "editItem": return "Inbox"
    case "deleteUser": return "Deletion"
    case "respond": return "Invitations"
    default: throw new Error("Missing description for an operation")
  }
}

const observations = {
  clean: "other checks pass",
  login: "wrong configured login",
  emptyTag: "missing credential",
  sharedTag: "credential reused",
  session: "unexpected session identity",
  effective: "unexpected effective identity",
  staleTag: "connection credential differs",
  super: "superuser privileges",
  owns: "controls a protected table",
  defaultWrite: "read-only default unconfirmed",
  txWrite: "read-only transaction unconfirmed",
  zone: "UTC unconfirmed",
  roleChange: "attempt to switch roles",
}

const operations = {
  getUser: "Read account",
  getBox: "Read mailbox",
  updateBox: "Update mailbox",
  readItem: "Read message",
  editItem: "Edit message",
}

const evidence = {
  globalProof: "unrestricted permission, no domain filter",
  filtered: "positive domain restriction",
  confined: "object-only permission, no domain filter",
  invalidDomain: "nonpositive domain restriction",
  locked: "authorized, target and parents locked",
  lostUser: "resolved user gone before lock",
  lostMailbox: "caller or owner mailbox missing",
  movedCalendar: "calendar no longer in owner mailbox",
  noShareRight: "neither owner nor calendar administrator",
  outsideScope: "mailbox outside caller scope",
  bound: "matching primary mailbox, attendee and actor",
  notPrimary: "secondary mailbox",
  wrongAttendee: "attendee address differs",
  wrongActor: "actor differs from caller",
}

const scopes = {
  match: "same scope",
  foreignFolder: "another tenant's folder",
  foreignItem: "another tenant's message",
  wrongGrant: "permission belongs elsewhere",
}

const grants = {
  original: "original permission active",
  revoked: "permission revoked",
  suspended: "permission suspended",
  missing: "no reliable permission record",
  replacement: "new permission, old request",
}

const decisions = { pending: "awaiting check", allowed: "permitted", denied: "blocked" }
const changes = {
  open: "pending",
  refused: "refused",
  applied: "committed",
  unchanged: "already in that state",
}

function transactions(v) {
  const request = v.change === "grant" ? "Grant access" : "Revoke access"
  const caller = v.owner ? "mailbox holder" : "another caller"
  const other = v.job === "deleteUser" ? "account deletion" : "invitation reply"
  const status = {
    open: "pending",
    checked: "permission checked, write pending",
    answered: v.liveAtWrite ? "recorded with permission" : "recorded without permission",
    rejected: "refused",
    deleted: "committed",
  }
  const held = { free: "unlocked", manager: "locked for permissions", rival: "locked for " + other }
  return [
    request + " by " + caller + " " + changes[v.management],
    other + " " + status[v.peer] + (v.job === "respond" ? " · " + evidence[v.evidence] : ""),
    v.present ? "qualifying grant present" : "no qualifying grant",
    "account " + held[v.userLock],
    "mailbox " + held[v.boxLock],
  ].join(" · ")
}

export function state(vars) {
  const result = decisions[vars.outcome]
  switch (group(vars)) {
    case "Start": return "Choose a request"
    case "Connections":
      return [
        vars.job === "app" ? "Request connection" : "Background connection",
        vars.bypass ? "row security exemption on" : "row security exemption off",
        observations[vars.fault], result,
      ].join(" · ")
    case "Administration":
      return [operations[vars.job], Number(vars.target) === 1 ? "own domain" : "other domain", result].join(" · ")
    case "Platform":
      return [vars.job === "globalGate" ? "Global route" : "Domain route", evidence[vars.evidence], result].join(" · ")
    case "Sharing":
      return [
        "Calendar ACL", evidence[vars.evidence],
        vars.evidence === "lostUser" && vars.outcome === "denied" ? "target skipped" : result,
      ].join(" · ")
    case "Inbox":
      return [
        operations[vars.job], vars.editor ? "editing rights" : "reading rights only",
        scopes[vars.binding], grants[vars.live], result,
      ].join(" · ")
    case "Deletion":
    case "Invitations": return transactions(vars)
  }
}

export function step(action, from, to) {
  const other = to.job === "deleteUser" ? "Account deletion" : "Invitation reply"
  switch (action) {
    case "ObserveLease": return "Inspect connection and command"
    case "CheckPool": return to.outcome === "allowed" ? "Admit read" : "Refuse dispatch"
    case "ChooseTarget": return "Select a record by number"
    case "ApplyScope":
      if (to.outcome === "denied") return "Match no rows"
      return to.job === "updateBox" ? "Update one mailbox" : "Return one record"
    case "ObserveGate": return to.job === "share" ? "Inspect share locks and authority" : "Inspect platform grant"
    case "CheckPlatform": return to.outcome === "allowed" ? "Admit administrator" : "Refuse administrator"
    case "ApplyShare":
      if (to.outcome === "allowed") return "Apply ACL change"
      return to.evidence === "lostUser" ? "Skip vanished target" : "Reject share request"
    case "QueueItem": return "Remember the original permission"
    case "LoseGrant": return grants[to.live]
    case "ReissueGrant": return "Issue a new permission"
    case "UseItem": return to.outcome === "allowed" ? "Allow the message operation" : "Deny the message operation"
    case "BeginRace": return "Start two transactions"
    case "ManagerLocksUser": return "Permission request locks the account"
    case "ManagerLocksMailbox": return "Permission request locks the mailbox"
    case "PeerLocksUser": return "Account deletion locks the account"
    case "PeerLocksMailbox": return other + " locks the mailbox"
    case "RejectMailbox": return "No matching primary mailbox for attendee"
    case "RejectChange": return from.peer === "deleted" ? "Account no longer exists" : "Caller does not own mailbox"
    case "CommitChange":
      if (to.management === "unchanged") return "Finish without altering permissions"
      return to.present ? "Grant calendar access" : "Revoke calendar access"
    case "DeleteAccount": return "Remove account and mailbox"
    case "CheckResponse": return to.peer === "checked" ? "Confirm reply permission" : "Reject reply"
    case "WriteResponse": return "Record invitation response"
    case "Done": return null
    default: throw new Error("Missing description for a transition")
  }
}
