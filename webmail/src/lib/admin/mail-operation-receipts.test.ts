import { afterEach, describe, expect, it, vi } from "vitest";
import {
  adminExchangeAudit,
  adminExchangeDecision,
  adminExchangeDelete,
  adminExchangeResolveClaims,
  adminMailboxDeleteFolder,
  adminMailboxExport,
  adminMailboxImport,
  adminMailboxFolders,
  adminMailboxCreateFolder,
  adminMailboxList,
  adminUserList,
  adminUserQuota,
  adminUserSetQuota,
  type AdminMailbox,
  type AdminUser,
  adminCreateExchangeProject,
  adminCreateExchangeRun,
  adminExchangePublish,
  adminExchangeTransitionRun,
} from "./client";

const file = new File(["From: sender@example.test\r\n\r\nhello"], "synthetic.mbox", { type: "application/mbox" });
const runReceipt = { id: 31, run_id: 17, run_generation: 2, projection_digest: "b".repeat(64) };
const deleteReceipt = { id: 41, project_id: 9, scope: "run", run_id: 17, artifact_id: null };
const audit = { claims: [{ run_id: 17 }], evidence: [], attestations: [], publications: [] };
function wire(value: unknown, status = 200, contentType = "application/json"): Response {
  return new Response(JSON.stringify(value), { status, headers: { "content-type": contentType } });
}
function denied(): Response {
  return wire({ title: "Forbidden", status: 403, detail: "Synthetic policy denial" }, 403, "application/problem+json");
}
function stubFetch(response: Response) {
  const mock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => response);
  vi.stubGlobal("fetch", mock);
  return mock;
}
function jsonBody(init?: RequestInit): Record<string, unknown> {
  const body = init?.body;
  if (typeof body !== "string") throw new Error("Expected a JSON string request body");
  return JSON.parse(body) as Record<string, unknown>;
}
afterEach(() => vi.unstubAllGlobals());
describe("mailbox import and export", () => {
  it("normalizes a null import failure list and count", async () => {
    const fetchMock = stubFetch(wire({ imported: 2, failed: null }));
    await expect(adminMailboxImport(8, file)).resolves.toEqual({ imported: 2, failed: [] });
    expect(fetchMock.mock.calls[0]?.[1]?.method).toBe("POST");
  });
  it.each([
    ["malformed failure", { imported: 1, failed: [{ file: "synthetic.eml", error: 7 }] }],
    ["negative count", { imported: -1, failed: [] }],
  ])("rejects import response with %s", async (_name, payload) => {
    stubFetch(wire(payload));
    await expect(adminMailboxImport(8, file)).rejects.toThrow();
  });
  it("rejects wrong import HTTP status", async () => {
    stubFetch(wire({ imported: 1, failed: [] }, 201));
    await expect(adminMailboxImport(8, file)).rejects.toThrow();
  });
  it("rejects import denial", async () => {
    stubFetch(denied());
    await expect(adminMailboxImport(8, file)).rejects.toThrow();
  });
  it("returns an MBOX blob", async () => {
    stubFetch(new Response("From: sender@example.test\r\n\r\nhello\r\n", { status: 200, headers: { "content-type": "application/mbox" } }));
    const blob = await adminMailboxExport(8, "mbox");
    expect(blob.type).toBe("application/mbox");
    expect(await blob.text()).toContain("sender@example.test");
  });
  it("rejects JSON for MBOX", async () => {
    stubFetch(wire({ detail: "Synthetic JSON refusal" }, 200, "application/json"));
    await expect(adminMailboxExport(8, "mbox")).rejects.toThrow();
  });
  it("rejects export denial", async () => {
    stubFetch(denied());
    await expect(adminMailboxExport(8, "mbox")).rejects.toThrow();
  });
});
describe("mailbox folder deletion", () => {
  it("accepts only 204", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 204 }));
    await expect(adminMailboxDeleteFolder(8, 27)).resolves.toBeUndefined();
    expect(fetchMock.mock.calls[0]?.[1]?.method).toBe("DELETE");
  });
  it("rejects non-204", async () => {
    stubFetch(new Response(null, { status: 200 }));
    await expect(adminMailboxDeleteFolder(8, 27)).rejects.toThrow();
  });
  it("rejects denial", async () => {
    stubFetch(denied());
    await expect(adminMailboxDeleteFolder(8, 27)).rejects.toThrow();
  });
});
describe("exchange claims", () => {
  it("accepts matching 201 receipt", async () => {
    const fetchMock = stubFetch(wire(runReceipt, 201));
    await expect(adminExchangeResolveClaims(17, 2)).resolves.toEqual(runReceipt);
    const init = fetchMock.mock.calls[0]?.[1];
    expect(init?.method).toBe("POST");
    expect(jsonBody(init)).toEqual({ expectedGeneration: 2 });
  });
  it.each([
    ["run_id", { ...runReceipt, run_id: 18 }],
    ["run_generation", { ...runReceipt, run_generation: 3 }],
  ])("rejects mismatched %s", async (_name, payload) => {
    stubFetch(wire(payload, 201));
    await expect(adminExchangeResolveClaims(17, 2)).rejects.toThrow();
  });
  it("rejects wrong HTTP status", async () => {
    stubFetch(wire(runReceipt, 200));
    await expect(adminExchangeResolveClaims(17, 2)).rejects.toThrow();
  });
  it("rejects denial", async () => {
    stubFetch(denied());
    await expect(adminExchangeResolveClaims(17, 2)).rejects.toThrow();
  });
});
describe("exchange audit", () => {
  it("returns arrays", async () => {
    stubFetch(wire(audit));
    await expect(adminExchangeAudit(17)).resolves.toEqual(audit);
  });
  it.each([
    ["malformed arrays", { ...audit, evidence: "invalid" }],
    ["wrong run", { ...audit, claims: [{ run_id: 18 }] }],
  ])("rejects %s on 200", async (_name, payload) => {
    stubFetch(wire(payload));
    await expect(adminExchangeAudit(17)).rejects.toThrow();
  });
  it("rejects denial", async () => {
    stubFetch(denied());
    await expect(adminExchangeAudit(17)).rejects.toThrow();
  });
});
describe("exchange decision", () => {
  const input = { expectedGeneration: 2, capabilityId: "cap-synthetic", outcomeMapping: "native", decision: "accepted", reason: "Synthetic approval" };
  it("posts the decision and returns the 200 receipt", async () => {
    const decision = { run_id: 17, capability_id: "cap-synthetic", outcome_mapping: "native", decision: "accepted" };
    const fetchMock = stubFetch(wire(decision, 200));
    await expect(adminExchangeDecision(17, input)).resolves.toEqual(decision);
    const init = fetchMock.mock.calls[0]?.[1];
    expect(init?.method).toBe("POST");
    expect(jsonBody(init)).toEqual(input);
  });
  it("rejects denial", async () => {
    stubFetch(denied());
    await expect(adminExchangeDecision(17, input)).rejects.toThrow();
  });
});
describe("exchange deletion", () => {
  const input = { scope: "run" as const, runId: 17, reason: "Synthetic deletion" };
  it("returns a 202 receipt matching project, scope, and run", async () => {
    const fetchMock = stubFetch(wire(deleteReceipt, 202));
    const receipt = await adminExchangeDelete(9, input);
    expect(receipt).toEqual(deleteReceipt);
    expect(receipt).toMatchObject({ project_id: 9, scope: "run", run_id: 17 });
    const init = fetchMock.mock.calls[0]?.[1];
    expect(init?.method).toBe("POST");
    expect(jsonBody(init)).toEqual(input);
  });
  it("rejects a non-202 deletion", async () => {
    stubFetch(wire(deleteReceipt, 200));
    await expect(adminExchangeDelete(9, input)).rejects.toThrow();
  });
  it("rejects denial", async () => {
    stubFetch(denied());
    await expect(adminExchangeDelete(9, input)).rejects.toThrow();
  });
});

describe("scoped mailbox reads and effects", () => {
  it("does not issue a stale actor's request", async () => {
    const fetchMock = stubFetch(wire([]));
    await expect(adminMailboxFolders(8, { stillCurrent: () => false })).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("checks authority after reading export bytes", async () => {
    const response = new Response("synthetic", { headers: { "content-type": "application/mbox" } });
    let current = true;
    const readBlob = response.blob.bind(response);
    vi.spyOn(response, "blob").mockImplementation(async () => {
      const body = await readBlob();
      current = false;
      return body;
    });
    stubFetch(response);
    await expect(adminMailboxExport(8, "mbox", undefined, { stillCurrent: () => current })).rejects.toThrow();
  });

  it.each([0, -1, 2.5, Number.MAX_SAFE_INTEGER + 1])("rejects invalid folder creation id %s", async (id) => {
    stubFetch(wire({ id }, 201));
    await expect(adminMailboxCreateFolder(8, { name: "Sales" })).rejects.toThrow();
  });

  it("rejects a foreign folder before exposing it in a list", async () => {
    stubFetch(wire([{ id: 4, mailboxId: 9, name: "Sent", path: "Sent", totalCount: 1, unreadCount: 0, role: "sent" }]));
    await expect(adminMailboxFolders(8)).rejects.toThrow();
  });

  it("rejects an unrelated deletion acknowledgement", async () => {
    stubFetch(wire({ ...deleteReceipt, project_id: 10 }, 202));
    await expect(adminExchangeDelete(9, { scope: "run", runId: 17, reason: "Synthetic" })).rejects.toThrow();
  });
});

const liveRequest = { stillCurrent: () => true };
const requestModes: Array<[string, Parameters<typeof adminUserList>[3]]> = [
  ["without request options", undefined],
  ["with live request options", liveRequest],
  ["with a caller signal", new AbortController().signal],
];
const invalidIds = [0, -1, 2.5, Number.MAX_SAFE_INTEGER + 1];
const user: AdminUser = {
  id: 1,
  email: "sample@example.test",
  displayName: "Sample User",
  enabled: true,
  isLocalAdmin: false,
  departmentId: null,
  createdAt: "2026-01-01T00:00:00Z",
  mailboxId: 3,
  manageable: true,
  isSelf: false,
};
const mailbox: AdminMailbox = {
  id: 11,
  userId: 1,
  userEmail: "sample@example.test",
  email: "archive@example.test",
  displayName: "Archive",
  domainName: "example.test",
  isPrimary: true,
  type: "personal",
  quotaBytes: 1024,
  usedBytes: 512,
  enabled: true,
  deletedPurgeDays: null,
  spamPurgeDays: 30,
  litigationHold: false,
  createdAt: "2026-01-01T00:00:00Z",
};
const badUserFields: Array<[string, Partial<Record<keyof AdminUser, unknown>>]> = [
  ["non-numeric id", { id: "1" }],
  ["non-string email", { email: 42 }],
];
const badMailboxFields: Array<[string, Partial<Record<keyof AdminMailbox, unknown>>]> = [
  ["non-numeric id", { id: "11" }],
  ["non-string email", { email: 42 }],
  ["non-string displayName", { displayName: null }],
  ["non-string userEmail", { userEmail: false }],
  ["non-numeric userId", { userId: "1" }],
  ["non-boolean enabled", { enabled: "true" }],
  ["non-number usedBytes", { usedBytes: "512" }],
  ["non-number quotaBytes", { quotaBytes: "1024" }],
];
const userRequiredFields = ["id", "email"] as const;
const mailboxRequiredFields = ["id", "email", "displayName", "userEmail", "userId", "enabled", "usedBytes", "quotaBytes"] as const;
const negativeMailboxCounts: Array<[string, Partial<Record<keyof AdminMailbox, number>>]> = [
  ["quotaBytes", { quotaBytes: -1 }],
  ["usedBytes", { usedBytes: -1 }],
];

describe("user quota requests", () => {
  const quota = { quotaBytes: 8192, usedBytes: 1024, sendingQuotaDay: 50, sendingSentToday: 0 };

  it("does not dispatch a read or write for a retired selection", async () => {
    const fetchMock = stubFetch(wire(quota));
    const retired = { stillCurrent: () => false };
    await expect(adminUserQuota(5, retired)).rejects.toMatchObject({ name: "AbortError" });
    await expect(adminUserSetQuota(5, { quotaBytes: 4096 }, retired)).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rechecks write access at HTTP dispatch after the initial client check", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 204 }));
    const stillCurrent = vi.fn().mockReturnValueOnce(true).mockReturnValue(false);
    await expect(adminUserSetQuota(5, { sendingQuotaDay: 25 }, { stillCurrent })).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rechecks the selection after loading the response body", async () => {
    const response = wire(quota);
    let active = true;
    vi.spyOn(response, "json").mockImplementation(async () => {
      active = false;
      return quota;
    });
    const fetchMock = stubFetch(response);
    await expect(adminUserQuota(5, { stillCurrent: () => active })).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).toHaveBeenCalledWith("/api/admin/users/5/quota", expect.anything());
  });

  it.each([
    null, {}, { ...quota, quotaBytes: Number.MAX_SAFE_INTEGER + 1 }, { ...quota, usedBytes: -1 },
    { ...quota, sendingQuotaDay: 2147483648 }, { ...quota, sendingSentToday: "0" },
  ])("does not expose malformed quota data %j", async (invalid) => {
    stubFetch(wire(invalid));
    await expect(adminUserQuota(5, liveRequest)).rejects.toThrow("Unconfirmed administration response");
  });

  it.each([
    {}, { quotaBytes: NaN }, { quotaBytes: 0 }, { quotaBytes: Number.MAX_SAFE_INTEGER + 1 },
    { sendingQuotaDay: 1.5 }, { sendingQuotaDay: -1 }, { quotaBytes: 1, sendingQuotaDay: 2147483648 },
  ])("rejects invalid quota changes before dispatch %j", async (patch) => {
    const fetchMock = stubFetch(new Response(null, { status: 204 }));
    await expect(adminUserSetQuota(5, patch, liveRequest)).rejects.toThrow("Unconfirmed administration response");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends only writable limits at their inclusive maxima", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 204 }));
    const limits = { quotaBytes: Number.MAX_SAFE_INTEGER, sendingQuotaDay: 2147483647 };
    await adminUserSetQuota(5, { ...quota, ...limits }, liveRequest);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(jsonBody(fetchMock.mock.calls[0]?.[1])).toEqual(limits);
  });

  it("requires a 204 response to confirm the exact quota update", async () => {
    const fetchMock = stubFetch(wire({}));
    const patch = { quotaBytes: 4096, sendingQuotaDay: 25 };
    await expect(adminUserSetQuota(5, patch, liveRequest)).rejects.toThrow("Unconfirmed administration response");
    expect(fetchMock).toHaveBeenCalledWith("/api/admin/users/5/quota", expect.objectContaining({
      method: "PUT", body: JSON.stringify(patch),
    }));
  });
});

describe.each(requestModes)("adminUserList %s", (_mode, request) => {
  it("returns valid rows and preserves the GET request", async () => {
    const rows = [user, { ...user, id: 2, email: "second@example.test" }];
    const fetchMock = stubFetch(wire(rows));
    await expect(adminUserList("sample", 10, 5, request)).resolves.toEqual(rows);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/api/admin/users?q=sample&limit=10&offset=5");
    expect(fetchMock.mock.calls[0]?.[1]?.method ?? "GET").toBe("GET");
  });

  it("maps the legacy null user list to []", async () => {
    stubFetch(wire(null));
    await expect(adminUserList("sample", 10, 5, request)).resolves.toEqual([]);
  });

  it("rejects a non-array user list body", async () => {
    stubFetch(wire({ id: user.id, email: user.email }));
    await expect(adminUserList("sample", 10, 5, request)).rejects.toThrow();
  });

  it.each(badUserFields)("rejects a user row with %s", async (_name, patch) => {
    stubFetch(wire([{ ...user, ...patch }]));
    await expect(adminUserList("sample", 10, 5, request)).rejects.toThrow();
  });

  it.each(userRequiredFields)("rejects a user row missing %s", async (field) => {
    const row: Record<string, unknown> = { ...user };
    delete row[field];
    stubFetch(wire([row]));
    await expect(adminUserList("sample", 10, 5, request)).rejects.toThrow();
  });

  it.each(invalidIds)("rejects a user row with invalid id %s", async (id) => {
    stubFetch(wire([{ ...user, id }]));
    await expect(adminUserList("sample", 10, 5, request)).rejects.toThrow();
  });

  it("rejects duplicate user ids", async () => {
    stubFetch(wire([user, { ...user, email: "other@example.test" }]));
    await expect(adminUserList("sample", 10, 5, request)).rejects.toThrow();
  });

  it("rejects a wrong HTTP status for user rows", async () => {
    stubFetch(wire([user], 201));
    await expect(adminUserList("sample", 10, 5, request)).rejects.toThrow();
  });
});

describe.each(requestModes)("adminMailboxList %s", (_mode, request) => {
  it("returns valid owner-scoped rows and preserves the GET request", async () => {
    const rows = [
      { ...mailbox, userId: 7 },
      { ...mailbox, id: 12, userId: 7, email: "secondary@example.test", isPrimary: false },
    ];
    const fetchMock = stubFetch(wire(rows));
    await expect(adminMailboxList("sample", 7, request)).resolves.toEqual(rows);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/api/admin/mailboxes?q=sample&user_id=7");
    expect(fetchMock.mock.calls[0]?.[1]?.method ?? "GET").toBe("GET");
  });

  it("allows nullable userId for unfiltered shared/retained mailbox listings", async () => {
    const rows = [{ ...mailbox, id: 12, userId: null, email: "shared@example.test", isPrimary: false }];
    const fetchMock = stubFetch(wire(rows));
    await expect(adminMailboxList("sample", undefined, request)).resolves.toEqual(rows);
    expect(String(fetchMock.mock.calls[0]?.[0])).not.toContain("user_id=");
  });

  it.each([
    ["a null mailbox body", null],
    ["an object mailbox body", { id: mailbox.id }],
  ])("rejects %s", async (_name, payload) => {
    stubFetch(wire(payload));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it.each(badMailboxFields)("rejects a mailbox row with %s", async (_name, patch) => {
    stubFetch(wire([{ ...mailbox, ...patch }]));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it.each(mailboxRequiredFields)("rejects a mailbox row missing %s", async (field) => {
    const row: Record<string, unknown> = { ...mailbox };
    delete row[field];
    stubFetch(wire([row]));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it.each(invalidIds)("rejects a mailbox row with invalid id %s", async (id) => {
    stubFetch(wire([{ ...mailbox, id }]));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it.each(invalidIds)("rejects a mailbox row with invalid userId %s", async (userId) => {
    stubFetch(wire([{ ...mailbox, userId }]));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it.each(negativeMailboxCounts)("rejects negative %s", async (_field, patch) => {
    stubFetch(wire([{ ...mailbox, ...patch }]));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it("rejects duplicate mailbox ids", async () => {
    stubFetch(wire([mailbox, { ...mailbox, email: "other@example.test" }]));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });

  it("rejects a wrong HTTP status for mailbox rows", async () => {
    stubFetch(wire([mailbox], 201));
    await expect(adminMailboxList("sample", 7, request)).rejects.toThrow();
  });
});

describe("exchange write receipts and EML export", () => {
  const projectInput = { domainId: 5, name: "Synthetic project" };
  const runInput = {
    supportCellId: "cell-synthetic",
    supportCellDigest: "a".repeat(64),
    registryVersion: 1,
    registryDigest: "b".repeat(64),
    catalogVersion: 1,
    collectorVersion: "collector-synthetic",
  };
  const projectionDigest = "c".repeat(64);

  it("creates an exchange project with the exact POST target", async () => {
    const fetchMock = stubFetch(wire({ id: 9, domain_id: 5 }, 201));
    await expect(adminCreateExchangeProject(projectInput)).resolves.toEqual({ id: 9, domain_id: 5 });
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe("/api/admin/exchange-replacement/projects");
    expect(call?.[1]?.method).toBe("POST");
    expect(jsonBody(call?.[1])).toEqual(projectInput);
    expect(call?.[1]?.headers).toMatchObject({ "X-Audit-Reason": "Create Exchange replacement assessment project" });
  });

  it.each([
    ["missing id", { domain_id: 5 }],
    ["zero id", { id: 0, domain_id: 5 }],
    ["string id", { id: "9", domain_id: 5 }],
  ])("rejects malformed exchange project receipt (%s)", async (_name, payload) => {
    stubFetch(wire(payload, 201));
    await expect(adminCreateExchangeProject(projectInput)).rejects.toThrow("Unconfirmed administration response");
  });

  it("rejects an exchange project receipt for another target", async () => {
    stubFetch(wire({ id: 9, domain_id: 6 }, 201));
    await expect(adminCreateExchangeProject(projectInput)).rejects.toThrow("Unconfirmed administration response");
  });

  it("rejects a wrong HTTP status for exchange project creation", async () => {
    stubFetch(wire({ id: 9, domain_id: 5 }, 200));
    await expect(adminCreateExchangeProject(projectInput)).rejects.toThrow("Unconfirmed administration response");
  });

  it("creates an exchange run with the exact POST target", async () => {
    const createdRun = { id: 31, project_id: 9, generation: 1 };
    const fetchMock = stubFetch(wire(createdRun, 201));
    await expect(adminCreateExchangeRun(9, runInput)).resolves.toEqual(createdRun);
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe("/api/admin/exchange-replacement/projects/9/runs");
    expect(call?.[1]?.method).toBe("POST");
    expect(jsonBody(call?.[1])).toEqual(runInput);
    expect(call?.[1]?.headers).toMatchObject({ "X-Audit-Reason": "Create Exchange replacement assessment run" });
  });

  it.each([
    ["missing id", { project_id: 9, generation: 1 }],
    ["zero generation", { id: 31, project_id: 9, generation: 0 }],
    ["string generation", { id: 31, project_id: 9, generation: "1" }],
  ])("rejects malformed exchange run receipt (%s)", async (_name, payload) => {
    stubFetch(wire(payload, 201));
    await expect(adminCreateExchangeRun(9, runInput)).rejects.toThrow("Unconfirmed administration response");
  });

  it("rejects an exchange run receipt for another project", async () => {
    stubFetch(wire({ id: 31, project_id: 10, generation: 1 }, 201));
    await expect(adminCreateExchangeRun(9, runInput)).rejects.toThrow("Unconfirmed administration response");
  });

  it("rejects a wrong HTTP status for exchange run creation", async () => {
    stubFetch(wire({ id: 31, project_id: 9, generation: 1 }, 200));
    await expect(adminCreateExchangeRun(9, runInput)).rejects.toThrow("Unconfirmed administration response");
  });

  it("transitions an exchange run with the exact POST target", async () => {
    const transitionedRun = { id: 31, project_id: 9, generation: 3, state: "completed" };
    const fetchMock = stubFetch(wire(transitionedRun, 200));
    await expect(adminExchangeTransitionRun(31, 2, "completed"))
      .resolves.toEqual({ id: 31, project_id: 9, generation: 3 });
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe("/api/admin/exchange-replacement/runs/31/transition");
    expect(call?.[1]?.method).toBe("POST");
    expect(jsonBody(call?.[1])).toEqual({ expectedGeneration: 2, state: "completed" });
    expect(call?.[1]?.headers).toMatchObject({ "X-Audit-Reason": "Transition Exchange assessment run to completed" });
  });

  it.each([
    ["missing state", { id: 31, project_id: 9, generation: 3 }],
    ["invalid project", { id: 31, project_id: 0, generation: 3, state: "completed" }],
    ["invalid generation", { id: 31, project_id: 9, generation: 0, state: "completed" }],
    ["state mismatch", { id: 31, project_id: 9, generation: 3, state: "failed" }],
  ])("rejects malformed exchange transition receipt (%s)", async (_name, payload) => {
    stubFetch(wire(payload, 200));
    await expect(adminExchangeTransitionRun(31, 2, "completed")).rejects.toThrow("Unconfirmed administration response");
  });

  it.each([
    ["run id", { id: 32, project_id: 9, generation: 3, state: "completed" }],
    ["generation", { id: 31, project_id: 9, generation: 2, state: "completed" }],
  ])("rejects exchange transition receipt with wrong %s", async (_name, payload) => {
    stubFetch(wire(payload, 200));
    await expect(adminExchangeTransitionRun(31, 2, "completed")).rejects.toThrow("Unconfirmed administration response");
  });

  it("rejects a wrong HTTP status for exchange run transition", async () => {
    stubFetch(wire({ id: 31, project_id: 9, generation: 3, state: "completed" }, 201));
    await expect(adminExchangeTransitionRun(31, 2, "completed")).rejects.toThrow("Unconfirmed administration response");
  });

  it("publishes an exchange comparison and accepts an exact 200 replay", async () => {
    const publication = { id: 41, run_id: 17, projection_digest: projectionDigest };
    const fetchMock = vi.fn();
    fetchMock
      .mockResolvedValueOnce(wire(publication, 201))
      .mockResolvedValueOnce(wire(publication, 200));
    vi.stubGlobal("fetch", fetchMock);
    await expect(adminExchangePublish(17, projectionDigest)).resolves.toEqual(publication);
    await expect(adminExchangePublish(17, projectionDigest)).resolves.toEqual(publication);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    for (const call of fetchMock.mock.calls) {
      expect(call[0]).toBe("/api/admin/exchange-replacement/runs/17/publications");
      expect(call[1]?.method).toBe("POST");
      expect(jsonBody(call[1])).toEqual({ projectionDigest });
      expect(call[1]?.headers).toMatchObject({ "X-Audit-Reason": "Publish evidence-derived Exchange comparison" });
    }
  });

  it.each([
    ["missing digest", { id: 41, run_id: 17 }],
    ["non-string digest", { id: 41, run_id: 17, projection_digest: 7 }],
  ])("rejects malformed exchange publication receipt (%s)", async (_name, payload) => {
    stubFetch(wire(payload, 201));
    await expect(adminExchangePublish(17, projectionDigest)).rejects.toThrow("Unconfirmed administration response");
  });

  it.each([
    ["run id", { id: 41, run_id: 18, projection_digest: projectionDigest }],
    ["projection digest", { id: 41, run_id: 17, projection_digest: "d".repeat(64) }],
  ])("rejects exchange publication receipt with wrong %s", async (_name, payload) => {
    stubFetch(wire(payload, 201));
    await expect(adminExchangePublish(17, projectionDigest)).rejects.toThrow("Unconfirmed administration response");
  });

  it("rejects a wrong HTTP status for exchange publication", async () => {
    stubFetch(wire({ id: 41, run_id: 17, projection_digest: projectionDigest }, 202));
    await expect(adminExchangePublish(17, projectionDigest)).rejects.toThrow("Unconfirmed administration response");
  });

  it("returns an EML ZIP blob with the exact export query", async () => {
    const body = "synthetic EML ZIP payload";
    const fetchMock = stubFetch(new Response(body, { status: 200, headers: { "content-type": "application/zip" } }));
    const blob = await adminMailboxExport(8, "eml", 12);
    expect(blob.type).toBe("application/zip");
    expect(await blob.text()).toBe(body);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/admin/mailboxes/8/export?format=eml&folder_id=12");
  });

  it.each([
    ["JSON", "application/json"],
    ["MBOX", "application/mbox"],
  ])("rejects %s content for an EML export", async (_name, contentType) => {
    stubFetch(wire({ detail: "Synthetic content type refusal" }, 200, contentType));
    await expect(adminMailboxExport(8, "eml")).rejects.toThrow("Unconfirmed administration response");
  });
});

describe.each([
  ["owners", (signal: AbortSignal) => adminUserList("sample", 10, 5, signal)],
  ["mailboxes", (signal: AbortSignal) => adminMailboxList("sample", 7, signal)],
] as const)("caller cancellation for %s", (_name, list) => {
  it("rejects an already cancelled lookup before fetch", async () => {
    const fetchMock = stubFetch(wire([]));
    const controller = new AbortController();
    controller.abort();
    await expect(list(controller.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("forwards caller cancellation to an in-flight fetch", async () => {
    const started = Promise.withResolvers<AbortSignal>();
    vi.stubGlobal("fetch", (_url: RequestInfo | URL, init?: RequestInit) => {
      const signal = init?.signal;
      if (!signal) throw new Error("Missing effective signal");
      started.resolve(signal);
      return new Promise<Response>((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(new DOMException("Fetch aborted", "AbortError")), { once: true });
      });
    });
    const controller = new AbortController();
    const pending = list(controller.signal);
    const effective = await started.promise;
    expect(effective.aborted).toBe(false);
    controller.abort();
    expect(effective.aborted).toBe(true);
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });
});
