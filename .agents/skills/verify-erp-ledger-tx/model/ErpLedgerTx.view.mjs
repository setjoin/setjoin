export const title = "Posting, closing the books and settling a vendor bill";

export const colors = {
  Start: "teal",
  Posting: "blue",
  Locked: "purple",
  Purchasing: "teal",
  Settlement: "orange",
  Refused: "pink",
};

const posting = {
  request: "Entry requested, books unlocked",
  draft: "Draft holds a shared lock",
  checked: "Entry passed checks, shared lock held",
  posted: "Entry committed",
  rejected: "Entry rolled back",
};

const order = {
  approved: "Order approved",
  received: "Goods received",
  billed: "Order billed",
};

const comparison = {
  same: "Identical submissions",
  newDate: "Same reference, different dates",
  newRef: "Different references for one invoice",
  short: "Second amount too small",
};

const outcome = {
  checked: "ready to insert",
  invalid: "amount refused",
  inserted: "statement linked",
  conflict: "checking the winning reference",
  replay: "original statement returned",
  changed: "changed details refused",
  taken: "invoice already claimed",
};

function describe(labels, value) {
  if (!Object.hasOwn(labels, value)) throw new Error("Missing trace description");
  return labels[value];
}

function lines(v) {
  if (v.debit === 0 && v.credit === 0) return "No lines";
  const link = v.party === "absent" ? "no counterparty" : `counterparty in ${v.party}`;
  return `Debits ${v.debit}, credits ${v.credit}, ledger code in ${v.account}, ${link}`;
}

function bills(v) {
  if (v.billOne && v.billTwo) return "Both calls created bills";
  if (v.billOne) return "First call created a bill";
  if (v.billTwo) return "Second call created a bill";
  return "No bill";
}

function purchase(v) {
  const lock = v.phase === "matching" ? "order locked" : "order unlocked";
  const cost = v.receipts ? ` at ${v.unitCost} per unit` : "";
  return `${describe(order, v.po)}, ${v.receipts} of 2 deliveries${cost}, ${lock}. ${v.attempts} calls completed. ${bills(v)}`;
}

export function state(vars) {
  const v = vars;
  switch (v.phase) {
    case "ready": return "Company A is ready";
    case "buying":
    case "matching": return purchase(v);
    case "banking":
      return `${bills(v)}. ${describe(comparison, v.variant)}. First import ${describe(outcome, v.bankOne)}. Second import ${describe(outcome, v.bankTwo)}`;
    default: {
      const decided = v.phase === "posted" || v.phase === "rejected";
      const when = decided ? ` while books were ${v.atDecision}` : "";
      return `${describe(posting, v.phase)}${when}. Books now ${v.period}. ${lines(v)}`;
    }
  }
}

export function group(vars) {
  switch (vars.phase) {
    case "ready": return "Start";
    case "draft":
    case "checked":
    case "matching": return "Locked";
    case "buying": return "Purchasing";
    case "banking": return "Settlement";
    case "rejected": return "Refused";
    default: return "Posting";
  }
}

function insert(result) {
  return result === "inserted" ? "links the statement" : "finds a competing statement";
}

export function step(action, from, to) {
  switch (action) {
    case "Init": return "Start in company A";
    case "RequestPosting": return `Submit to company A. ${lines(to)}`;
    case "LockPeriod": return "Take a shared lock and create a draft";
    case "BeginClose": return "Begin closing the books";
    case "FinishClose": return "Finish closing the books";
    case "CheckDraft": return to.phase === "checked" ? "Accept the draft under lock" : "Roll back the draft";
    case "CommitPosting": return "Publish the entry and release the lock";
    case "ApproveOrder": return "A different person approves the order";
    case "ReceiveGoods": return `Record half the order at ${to.unitCost} per unit`;
    case "LockOrder": return "Lock the order to compare the bill and deliveries";
    case "ResolveMatch": return bills(from) !== bills(to) ? "Create a vendor bill" : "Refuse the bill";
    case "CheckImports": return `Check both amounts. ${describe(comparison, to.variant)}`;
    case "InsertFirst": return `First importer ${insert(to.bankOne)}`;
    case "InsertSecond": return `Second importer ${insert(to.bankTwo)}`;
    case "ResolveFirst": return `First import, ${describe(outcome, to.bankOne)}`;
    case "ResolveSecond": return `Second import, ${describe(outcome, to.bankTwo)}`;
    case "Done": return null;
    default: throw new Error("Missing transition description");
  }
}
