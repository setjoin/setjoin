import { afterEach, describe, expect, it, vi } from "vitest";
import { adminExchangeAudit, adminExchangeDecision, adminExchangeDelete, adminExchangeResolveClaims, adminMailboxDeleteFolder, adminMailboxExport, adminMailboxImport, adminMailboxFolders, adminMailboxCreateFolder } from "./client";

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
