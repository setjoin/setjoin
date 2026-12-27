import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  adminConfigSet,
  adminLogRetentionSet,
  adminRetentionCreate,
  adminRetentionDelete,
  adminRetentionUpdate,
  adminRetentionPrune,
  adminHealth,
  adminLDAPTestConnection,
  adminSystemVersion,
  adminOfficeGet,
  adminOfficeConfigureProvider,
  adminOfficeQualifyProvider,
  adminOfficeActivateProvider,
  adminOfficeRemoveProvider,
  adminOfficeAppsGet,
  adminMailboxLifecycleTransition,
  adminMailboxPurgeSchedule,
  adminMailboxPurgeCancel,
  adminExchangeRegistry,
  adminExchangeProjects,
  adminCreateExchangeProject,
  adminExchangeRuns,
  adminCreateExchangeRun,
  adminExchangeTransitionRun,
  adminExchangeDecision,
  adminExchangeAttest,
  adminExchangeResolveClaims,
  adminExchangeAudit,
  adminExchangePublish,
  adminExchangeDelete,
  adminUserList,
  adminUserCreate,
  adminUserResetPassword,
  adminUserAliases,
  adminUserAddAlias,
  adminUserRemoveAlias,
  adminUserQuota,
  adminUserSetQuota,
  adminRuleList,
  adminDeptTree,
  adminDeptCreate,
  adminDeptUpdate,
  adminDeptDelete,
  adminCreateEAPolicy,
  adminUpdateEAPolicy,
  adminDeleteEAPolicy,
  adminReorderEAPolicies,
  adminPreviewEAPolicy,
  adminUpdateGroupMappings,
  adminIdentitySources,
  adminIdentitySourcesPage,
  adminIdentityPeople,
  adminIdentityPeoplePage,
  adminIdentityConflicts,
  adminIdentityConflictsPage,
  adminIdentityTransitions,
  adminIdentityTransitionsPage,
  adminIdentityEvents,
  adminIdentityEventsPage,
  adminIdentitySourceDetail,
  adminIdentitySourcePlan,
  adminIdentitySourceApply,
  adminIdentitySourceDryRun,
  adminIdentitySourceActivate,
  adminIdentitySourcePause,
  adminIdentitySourceResume,
  adminIdentitySourceRetire,
  adminIdentitySourceSecret,
  adminIdentityPersonDetail,
  adminIdentityConflictDetail,
  adminIdentityConflictDecide,
  adminIdentityUpgradeStatus,
  adminIdentityTransitionPreview,
  adminIdentityTransitionDetail,
  adminIdentityTransitionChallenge,
  adminIdentityTransitionChallengeComplete,
  adminIdentityTransitionRequest,
  adminIdentityTransitionApprove,
  adminIdentityTransitionDeny,
  adminIdentityTransitionExecute,
  adminIdentityTransitionCancel,
  adminIdentityTransitionRetry,
  adminIdentityTransitionRollbackPreview,
  adminIdentityTransitionRollback,
  adminIdentityTransitionReport,
  chatChannelAuditCsvUrl,
  getM365ConnectUrl,
  type GroupMapping,
  type IdentityConflictDetail,
  type IdentitySourceDocument,
  type IdentityTransitionDetail,
  type IdentityTransitionPreview,
} from "./client";

describe("admin client", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
    vi.stubGlobal("window", { location: { href: "" } });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  // #797. Public ConnClass responses from the Rust LDAP dry-run oracle.
  describe("LDAP test connection", () => {
    const network = "Could not reach the directory server. Check the host, port, and network path.";
    function respond(body: string, status = 500, type = "application/problem+json; charset=utf-8") {
      const response = new Response(body, { status, headers: { "Content-Type": type } });
      vi.mocked(fetch).mockResolvedValueOnce(response);
    }

    it.each([
      network,
      "Bind failed. Check the bind DN and password.",
      "Directory search failed. Check the base DN and user filter.",
    ])("recognizes the public class %s", async (detail) => {
      respond(JSON.stringify({ status: 500, detail, title: "internal diagnostics" }));
      await expect(adminLDAPTestConnection()).rejects.toMatchObject({ message: detail });
    });

    it.each([
      [500, JSON.stringify({ status: 500, detail: network + " internal diagnostics" })],
      [500, JSON.stringify({ status: 500, title: network })],
      [500, JSON.stringify({ status: 400, detail: network })],
      [500, JSON.stringify({ status: 500, detail: [network] })],
      [503, JSON.stringify({ status: 500, detail: network })],
      [500, "not json"],
    ] as const)("keeps an unrecognized %i response private (%s)", async (status, body) => {
      respond(body, status);
      await expect(adminLDAPTestConnection()).rejects.toMatchObject({ message: "Request failed" });
    });

    it("ignores a proxy body but keeps the existing 4xx handling", async () => {
      respond(JSON.stringify({ status: 500, detail: network }), 500, "text/html");
      await expect(adminLDAPTestConnection()).rejects.toMatchObject({ message: "Request failed" });
      respond(JSON.stringify({ status: 400, detail: "Invalid filter" }), 400);
      await expect(adminLDAPTestConnection()).rejects.toMatchObject({ message: "Invalid filter" });
    });
  });

  it("keeps unrelated configuration callers compatible while retention opts into 204 receipts", async () => {
    const send = vi.fn()
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", send);
    await expect(adminConfigSet("other_config", "unchanged")).resolves.toBeUndefined();
    const strict = { requireNoContent: true };
    await expect(adminConfigSet("spam_purge_days", "0", false, strict)).rejects.toThrow();
    await expect(adminConfigSet("spam_purge_days", "0", false, strict)).resolves.toBeUndefined();
    expect(send).toHaveBeenCalledTimes(3);
    expect(send.mock.calls[2][0]).toBe("/api/admin/system/config/spam_purge_days");
    expect(send.mock.calls[2][1].method).toBe("PUT");
    expect(JSON.parse(send.mock.calls[2][1].body)).toEqual({ value: "0", encrypted: false });
  });

  it("preserves all four nullable log fields on the wire and requires no content", async () => {
    const settings = { messageTraceDays: 16, mailboxAuditLogDays: null, authEventDays: null, webhookDeliveryDays: 72 };
    const send = vi.fn().mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", send);
    await expect(adminLogRetentionSet(settings)).rejects.toThrow();
    await expect(adminLogRetentionSet(settings)).resolves.toBeUndefined();
    expect(send.mock.calls[1][0]).toBe("/api/admin/retention/logs");
    expect(send.mock.calls[1][1].method).toBe("PUT");
    expect(JSON.parse(send.mock.calls[1][1].body)).toEqual(settings);
  });

  it("requires the documented retention receipts before reporting success", async () => {
    const send = vi.fn()
      .mockResolvedValueOnce(Response.json({ id: 4 }))
      .mockResolvedValueOnce(Response.json({}, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ id: 4 }, { status: 201 }))
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(Response.json([], { status: 202 }));
    vi.stubGlobal("fetch", send);
    const policy = { name: "Records", retainDays: 42, action: "hold" as const, isDefault: false };
    await expect(adminRetentionCreate(policy)).rejects.toThrow();
    await expect(adminRetentionCreate(policy)).rejects.toThrow();
    await expect(adminRetentionCreate(policy)).resolves.toEqual({ id: 4 });
    await expect(adminRetentionUpdate(4, policy)).rejects.toThrow();
    await expect(adminRetentionDelete(4)).rejects.toThrow();
    await expect(adminRetentionPrune()).rejects.toThrow();
    expect(send).toHaveBeenCalledTimes(6);
  });

  it("adminHealth returns parsed response", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        status: "ok",
        checks: [{
          check_name: "db_ping",
          status: "ok",
          value: 12,
          threshold: 100,
          details: "healthy",
          checked_at: "2026-02-01T00:00:00Z",
        }],
      }),
    });
    vi.stubGlobal("fetch", mockFetch);

    const data = await adminHealth();
    expect(data.status).toBe("ok");
    expect(data.checks).toHaveLength(1);
    expect(mockFetch).toHaveBeenCalledWith(
      expect.stringContaining("/admin/health"),
      expect.objectContaining({ credentials: "include" }),
    );
  });

  it("Office control-plane clients preserve encoded identity, audit reason, and trimmed URLs", async () => {
    const payload = {
      providers: [],
      qualifications: [],
      health: [],
      operations: [],
      features: {
        officeEditing: false,
        officeLocalOpen: false,
        officeManagedDelivery: false,
      },
    };
    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => payload })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          providerId: "collabora/code",
          generation: 4,
          routeState: "connected_inactive",
          configSha256: "a".repeat(64),
          qualified: false,
        }),
      })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminOfficeGet()).resolves.toEqual(payload);
    await adminOfficeConfigureProvider(
      "collabora/code",
      {
        expectedGeneration: 3,
        profile: "existing-provider",
        entitlementState: "valid",
        buildId: "24.04.7",
        proofDiscoveryUrl: " https://office.test/hosting/discovery ",
        wopiPublicBaseUrl: " https://setjoin.test ",
        editorUrl: " https://office.test/browser/editor.html ",
        privateAllowHosts: [],
        privateAllowCidrs: [],
      },
      "approve pinned provider",
    );
    await adminOfficeRemoveProvider("collabora/code", "retire pinned provider");

    expect(mockFetch.mock.calls[0][0]).toBe("/api/admin/office");
    expect(mockFetch.mock.calls[1][0]).toBe(
      "/api/admin/office/providers/collabora%2Fcode",
    );
    const setOptions = mockFetch.mock.calls[1][1] as RequestInit;
    expect(setOptions.method).toBe("PUT");
    expect(setOptions.headers).toEqual(
      expect.objectContaining({ "X-Audit-Reason": "approve pinned provider" }),
    );
    expect(JSON.parse(String(setOptions.body))).toEqual(
      expect.objectContaining({
        config: {
          proofDiscoveryUrl: "https://office.test/hosting/discovery",
          wopiPublicBaseUrl: "https://setjoin.test",
          editorUrl: "https://office.test/browser/editor.html",
          profile: "existing-provider",
          privateAllowHosts: [],
          privateAllowCidrs: [],
        },
      }),
    );
    expect(mockFetch.mock.calls[2][1]).toEqual(
      expect.objectContaining({
        method: "DELETE",
        headers: expect.objectContaining({
          "X-Audit-Reason": "retire pinned provider",
        }),
      }),
    );
  });

  it("Office application clients decode readiness and actions from read-only apps endpoint", async () => {
    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          app: {
            appId: "collabora-code",
            name: "Collabora CODE",
            channel: "test",
            managedDeliveryEnabled: false,
            allowedActions: [],
            providerReadiness: {
              providerId: "collabora",
              generation: 4,
              ready: true,
              state: "connected_inactive",
              remedy: "ready",
            },
          },
          revisions: [],
          operations: [],
        }),
      });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminOfficeAppsGet()).resolves.toMatchObject({
      app: { allowedActions: [], providerReadiness: { ready: true } },
    });
    expect(mockFetch.mock.calls[0][0]).toBe("/api/admin/apps");
  });

  it("Office qualification and mailbox lifecycle mutations preserve every audit and generation fence", async () => {
    const qualificationId = "11111111-1111-4111-8111-111111111111";
    const responses = [
      { providerId: "collabora/code", generation: 5, routeState: "connected_inactive", qualificationId, expiresAt: "2026-08-26T00:00:00Z", qualified: true },
      { providerId: "collabora/code", generation: 6, routeState: "active_for_scope", qualificationId, scope: { type: "all" } },
      { mailboxId: "7", state: "suspended", generation: "4" },
      { purgeRequestId: "8", approvalRequestId: 9, eligibleAt: "2026-09-01T00:00:00Z" },
      { purgeRequestId: "8", mailboxId: "7", state: "cancelled", generation: "2" },
    ];
    const mockFetch = vi.fn();
    for (const payload of responses) mockFetch.mockResolvedValueOnce({ ok: true, status: 200, json: async () => payload });
    vi.stubGlobal("fetch", mockFetch);

    await adminOfficeQualifyProvider("collabora/code", { expectedGeneration: 4, syntheticReceiptId: 17, routeRevision: 3 }, "qualify provider");
    await adminOfficeActivateProvider("collabora/code", { expectedGeneration: 5, qualificationId, scope: { type: "all" } }, "activate provider");
    await adminMailboxLifecycleTransition(7, "suspend", "3", "suspend mailbox", { note: "case-7" });
    await adminMailboxPurgeSchedule(7, "4", "digest", 11, "schedule purge");
    await adminMailboxPurgeCancel("8", "cancel purge");

    expect(mockFetch.mock.calls.map((call) => call[0])).toEqual([
      "/api/admin/office/providers/collabora%2Fcode/qualify",
      "/api/admin/office/providers/collabora%2Fcode/activate",
      "/api/admin/mailboxes/7/lifecycle",
      "/api/admin/mailboxes/7/purge",
      "/api/admin/mailbox-purges/8/cancel",
    ]);
    expect(JSON.parse(String(mockFetch.mock.calls[2][1].body))).toEqual(expect.objectContaining({ action: "suspend", expectedGeneration: "3", note: "case-7" }));
    expect(JSON.parse(String(mockFetch.mock.calls[3][1].body))).toEqual(expect.objectContaining({ expectedGeneration: "4", previewDigest: "digest", approverUserId: "11" }));
    for (const call of mockFetch.mock.calls) expect(call[1]).toEqual(expect.objectContaining({ method: "POST", headers: expect.objectContaining({ "X-Audit-Reason": expect.any(String) }) }));
  });

  it("Exchange comparison clients exercise every read, transition, evidence, publish, and deletion contract", async () => {
    // The assessment reducers return database column names for writes.
    // Only GET projections are camelCase.
    const project = { id: 11, domainId: 7, name: "Migration", state: "active" };
    const run = { id: 12, projectId: 11, generation: 3, state: "partial" };
    const digest = "a".repeat(64);
    const mockFetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ registryVersion: 1, sourceDigest: digest, capabilities: [], supportCells: [] }))
      .mockResolvedValueOnce(Response.json([project]))
      .mockResolvedValueOnce(Response.json({ id: 11, domain_id: 7 }, { status: 201 }))
      .mockResolvedValueOnce(Response.json([run]))
      .mockResolvedValueOnce(Response.json({ id: 12, project_id: 11, generation: 3 }, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ id: 12, project_id: 11, generation: 4, state: "ready" }))
      .mockResolvedValueOnce(Response.json({ run_id: 12, capability_id: "calendar", decision: "accepted", outcome_mapping: "native" }))
      .mockResolvedValueOnce(Response.json({ run_id: 12, kind: "completeness", subject_digest: digest }, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ run_id: 12, run_generation: 5, projection_digest: digest }, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ claims: [{ run_id: 12 }], attestations: [], evidence: [], publications: [] }))
      .mockResolvedValueOnce(Response.json({ run_id: 12, projection_digest: digest }, { status: 201 }))
      .mockResolvedValueOnce(Response.json({ project_id: 11, run_id: 12, artifact_id: null, scope: "run" }, { status: 202 }));
    vi.stubGlobal("fetch", mockFetch);
    await adminExchangeRegistry();
    expect(await adminExchangeProjects()).toEqual([project]);
    expect(await adminCreateExchangeProject({ domainId: 7, name: "Migration" })).toEqual({ id: 11, domain_id: 7 });
    expect(await adminExchangeRuns(11)).toEqual([run]);
    expect(await adminCreateExchangeRun(11, {
      supportCellId: "cell",
      supportCellDigest: "digest",
      registryVersion: 1,
      registryDigest: "registry",
      catalogVersion: 1,
      collectorVersion: "1.0.0",
    })).toEqual({ id: 12, project_id: 11, generation: 3 });
    expect(await adminExchangeTransitionRun(12, 3, "ready")).toEqual({ id: 12, project_id: 11, generation: 4 });
    await adminExchangeDecision(12, {
      expectedGeneration: 4,
      capabilityId: "calendar",
      outcomeMapping: "native",
      decision: "accepted",
      reason: "兼容性已验证",
    });
    await adminExchangeAttest(12, {
      kind: "completeness",
      subjectDigest: digest,
      statement: { verified: true },
    });
    await adminExchangeResolveClaims(12, 5);
    await adminExchangeAudit(12);
    await adminExchangePublish(12, digest);
    await adminExchangeDelete(11, {
      scope: "run",
      runId: 12,
      reason: "expired evidence",
    });

    expect(mockFetch).toHaveBeenCalledTimes(12);
    expect(mockFetch.mock.calls.map((call) => call[0])).toContain(
      "/api/admin/exchange-replacement/runs/12/publications",
    );
    const decision = mockFetch.mock.calls.find((call) =>
      String(call[0]).endsWith("/decisions"),
    )?.[1] as RequestInit;
    expect(decision.headers).toEqual(
      expect.objectContaining({
        "X-Audit-Reason": "Record Exchange assessment decision",
      }),
    );
    expect(JSON.parse(String(decision.body)).reason).toBe("兼容性已验证");
  });

  it("redirects to login on 401", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 401,
      text: async () => "Unauthorized",
    });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminHealth()).rejects.toThrow("Session expired");
    expect(window.location.href).toBe("/login");
  });

  it("throws on 403", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 403,
      text: async () => "Forbidden",
    });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminHealth()).rejects.toThrow("Admin access required");
  });

  it("adminUserList builds query params", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => [{ id: 1, email: "a@b.com" }],
    });
    vi.stubGlobal("fetch", mockFetch);

    await adminUserList("search", 10, 5);
    const url = mockFetch.mock.calls[0][0] as string;
    expect(url).toContain("q=search");
    expect(url).toContain("limit=10");
    expect(url).toContain("offset=5");
  });

  it("adminUserList normalizes a null body (Go nil slice) to []", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => null,
    });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminUserList("no-match")).resolves.toEqual([]);
  });

  it("adminDeptTree normalizes a null body (zero departments) to []", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => null,
    });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminDeptTree()).resolves.toEqual([]);
  });

  it("adminUserCreate sends POST with body", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 201,
      json: async () => ({ id: 42 }),
    });
    vi.stubGlobal("fetch", mockFetch);

    const result = await adminUserCreate({
      email: "new@example.com",
      password: "secret88",
    });
    expect(result.id).toBe(42);
    const opts = mockFetch.mock.calls[0][1];
    expect(opts.method).toBe("POST");
    expect(JSON.parse(opts.body)).toEqual({
      email: "new@example.com",
      password: "secret88",
    });
  });

  it("adminUserResetPassword sends correct payload", async () => {
    const mockFetch = vi.fn().mockResolvedValue({ ok: true, status: 204 });
    vi.stubGlobal("fetch", mockFetch);

    await adminUserResetPassword(7, "newpass88", true);
    const url = mockFetch.mock.calls[0][0] as string;
    expect(url).toContain("/admin/users/7/password");
    const opts = mockFetch.mock.calls[0][1];
    expect(opts.method).toBe("PUT");
    expect(JSON.parse(opts.body)).toEqual({
      password: "newpass88",
      mustChange: true,
    });
  });

  it("adminUserResetPassword defaults mustChange to true", async () => {
    const mockFetch = vi.fn().mockResolvedValue({ ok: true, status: 204 });
    vi.stubGlobal("fetch", mockFetch);

    await adminUserResetPassword(7, "newpass88");
    const opts = mockFetch.mock.calls[0][1];
    expect(JSON.parse(opts.body).mustChange).toBe(true);
  });

  it("adminUserResetPassword surfaces the server's password policy rejection", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 400,
      json: async () => ({
        title: "Bad Request",
        detail: "Password must be at least 12 characters",
      }),
    });
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminUserResetPassword(7, "short")).rejects.toThrow(
      "Password must be at least 12 characters",
    );
  });

  it("adminUserResetPassword never leaks 500/503 detail and ignores blank 400 detail", async () => {
    for (const [status, detail] of [
      [500, "database error"],
      [503, "password hashing failed"],
    ] as const) {
      const mockFetch = vi.fn().mockResolvedValue({
        ok: false,
        status,
        json: async () => ({ detail }),
      });
      vi.stubGlobal("fetch", mockFetch);
      let message = "";
      try {
        await adminUserResetPassword(7, "newpass88");
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toBe("Request failed");
      expect(message).not.toContain(detail);
    }

    const blankDetail = vi.fn().mockResolvedValue({
      ok: false,
      status: 400,
      json: async () => ({ detail: "   " }),
    });
    vi.stubGlobal("fetch", blankDetail);
    await expect(adminUserResetPassword(7, "newpass88")).rejects.toThrow("Request failed");
  });

  it("identity v2 list clients preserve bounded items and reject missing items", async () => {
    const responses = [
      { items: [{ sourceKey: "legacy:ad" }] },
      { items: [{ userId: "42" }] },
      { items: [{ id: "conflict-1" }] },
      { items: [{ id: "transition-1" }] },
      {},
    ];
    const mockFetch = vi.fn().mockImplementation(async () => ({
      ok: true,
      status: 200,
      json: async () => responses.shift(),
    }));
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminIdentitySources()).resolves.toEqual([
      { sourceKey: "legacy:ad" },
    ]);
    await expect(adminIdentityPeople()).resolves.toEqual([{ userId: "42" }]);
    await expect(adminIdentityConflicts()).resolves.toEqual([
      { id: "conflict-1" },
    ]);
    await expect(adminIdentityTransitions()).resolves.toEqual([
      { id: "transition-1" },
    ]);
    await expect(adminIdentityEvents()).rejects.toThrow("Invalid identity list response");
    expect(mockFetch.mock.calls.map((call) => call[0])).toEqual([
      "/api/admin/identity/v2/sources",
      "/api/admin/identity/v2/people",
      "/api/admin/identity/v2/conflicts",
      "/api/admin/identity/v2/transitions",
      "/api/admin/identity/v2/events",
    ]);
  });

  it("checks sparse identity pages before reporting zero and rejects a cursor loop", async () => {
    const fetchPage = vi.fn()
      .mockResolvedValueOnce(Response.json({ items: [], nextCursor: "more" }))
      .mockResolvedValueOnce(Response.json({ items: [{ userId: "42" }] }))
      .mockImplementation(() => Response.json({ items: [], nextCursor: "loop" }));
    vi.stubGlobal("fetch", fetchPage);
    await expect(adminIdentityPeople("Ada")).resolves.toEqual([{ userId: "42" }]);
    expect(fetchPage.mock.calls[1][0]).toBe("/api/admin/identity/v2/people?filter=Ada&cursor=more");
    await expect(adminIdentitySources()).rejects.toThrow("Incomplete identity list");
    expect(fetchPage).toHaveBeenCalledTimes(4);
  });

  it("identity v2 page clients preserve nextCursor and forward cursor while array clients stay compatible", async () => {
    const mockFetch = vi.fn().mockImplementation(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ items: [{ id: "row-1" }], nextCursor: "next-page" }),
    }));
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminIdentitySourcesPage("active", "cursor-1")).resolves.toEqual({
      items: [{ id: "row-1" }],
      nextCursor: "next-page",
    });
    await expect(adminIdentityPeoplePage("alice", "cursor-2")).resolves.toEqual({
      items: [{ id: "row-1" }],
      nextCursor: "next-page",
    });
    await expect(adminIdentityConflictsPage("open", "cursor-3")).resolves.toEqual({
      items: [{ id: "row-1" }],
      nextCursor: "next-page",
    });
    await expect(adminIdentityTransitionsPage("open", "cursor-4")).resolves.toEqual({
      items: [{ id: "row-1" }],
      nextCursor: "next-page",
    });
    await expect(adminIdentityEventsPage("audit", "cursor-5")).resolves.toEqual({
      items: [{ id: "row-1" }],
      nextCursor: "next-page",
    });
    expect(mockFetch.mock.calls.map((call) => call[0])).toEqual([
      "/api/admin/identity/v2/sources?filter=active&cursor=cursor-1",
      "/api/admin/identity/v2/people?filter=alice&cursor=cursor-2",
      "/api/admin/identity/v2/conflicts?filter=open&cursor=cursor-3",
      "/api/admin/identity/v2/transitions?filter=open&cursor=cursor-4",
      "/api/admin/identity/v2/events?filter=audit&cursor=cursor-5",
    ]);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ items: [{ id: "row-1" }], nextCursor: "ignored-by-array-wrapper" }),
    });
    await expect(adminIdentitySources()).resolves.toEqual([{ id: "row-1" }]);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ items: [] }),
    });
    await expect(adminIdentitySourcesPage()).resolves.toEqual({ items: [] });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ items: [], nextCursor: "a".repeat(4095) + "\u{1F600}" }),
    });
    await expect(adminIdentitySourcesPage()).resolves.toEqual({
      items: [],
      nextCursor: "a".repeat(4095) + "\u{1F600}",
    });

    for (const invalid of [
      null,
      [],
      { items: null },
      { items: {} },
      { items: Array.from({ length: 501 }, () => ({})) },
      { items: [], nextCursor: null },
      { items: [], nextCursor: "" },
      { items: [], nextCursor: "a".repeat(4097) },
      { items: [], nextCursor: 123 },
    ]) {
      mockFetch.mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => invalid,
      });
      await expect(adminIdentitySourcesPage()).rejects.toThrow("Invalid identity list response");
    }
  });

  it("identity transition clients require challenge, elevation, and exact mutation fences", async () => {
    const preview: IdentityTransitionPreview = {
      transitionId: "transition/id",
      state: "previewed",
      transitionGeneration: "2",
      previewDigest: "a".repeat(64),
      previewExpiresAt: "2026-07-25T12:05:00Z",
      protected: false,
      recoveryReady: true,
      sourceGeneration: "3",
      linkGeneration: "4",
      lifecycleGeneration: "1",
      replayed: false,
    };
    const detail: IdentityTransitionDetail = {
      transitionId: preview.transitionId,
      correlationId: "correlation-id",
      personId: "42",
      type: "directory_to_local",
      state: "authorized",
      transitionGeneration: "4",
      previewVersion: "1",
      previewDigest: preview.previewDigest,
      previewExpiresAt: preview.previewExpiresAt,
      protected: false,
      rollback: { boundary: "not_committed" },
      effects: [],
    };
    const challenge = {
      challengeId: "challenge-id",
      transitionId: preview.transitionId,
      transitionGeneration: preview.transitionGeneration,
      previewDigest: preview.previewDigest,
      expiresAt: preview.previewExpiresAt,
      handoffMethod: "browser" as const,
      displayCode: "ABC12345",
      completed: false,
      invalidated: false,
    };
    const elevation = {
      challengeId: challenge.challengeId,
      elevationId: "elevation-id",
      transitionId: preview.transitionId,
      transitionGeneration: preview.transitionGeneration,
      expiresAt: preview.previewExpiresAt,
      consumed: false,
      invalidated: false,
      replayed: false,
    };
    const report = new Blob(["{}"], { type: "application/json" });
    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => preview,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => challenge,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => elevation,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 202,
        json: async () => detail,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 202,
        json: async () => detail,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        blob: async () => report,
      });
    vi.stubGlobal("fetch", mockFetch);

    await expect(
      adminIdentityTransitionPreview("42", "approved migration", "idem-1"),
    ).resolves.toEqual(preview);
    await expect(
      adminIdentityTransitionChallenge(preview, "idem-2"),
    ).resolves.toEqual(challenge);
    await expect(
      adminIdentityTransitionChallengeComplete(
        preview,
        challenge.challengeId,
        "idem-3",
      ),
    ).resolves.toEqual(elevation);
    await adminIdentityTransitionRequest(
      preview,
      elevation.elevationId,
      "approved migration",
      "idem-4",
    );
    await adminIdentityTransitionExecute(
      detail,
      elevation.elevationId,
      "approved migration",
      "idem-5",
      "9007199254740993",
    );
    await expect(
      adminIdentityTransitionReport(preview.transitionId),
    ).resolves.toBe(report);

    const previewOptions = mockFetch.mock.calls[0][1];
    expect(previewOptions.headers).toEqual(
      expect.objectContaining({
        "X-Audit-Reason": "approved migration",
        "Idempotency-Key": "idem-1",
      }),
    );
    expect(JSON.parse(previewOptions.body)).toEqual({
      userId: "42",
      reason: "approved migration",
      idempotencyKey: "idem-1",
    });
    expect(mockFetch.mock.calls[1][0]).toBe(
      "/api/admin/identity/v2/transitions/transition%2Fid/step-up/challenge",
    );
    expect(mockFetch.mock.calls[1][1].headers).toEqual(
      expect.objectContaining({
        "Idempotency-Key": "idem-2",
        "If-Match": `"${preview.previewDigest}"`,
      }),
    );
    expect(JSON.parse(mockFetch.mock.calls[2][1].body)).toEqual({
      challengeId: challenge.challengeId,
      previewDigest: preview.previewDigest,
      idempotencyKey: "idem-3",
    });
    expect(JSON.parse(mockFetch.mock.calls[3][1].body)).toEqual({
      previewDigest: preview.previewDigest,
      elevationId: elevation.elevationId,
      reason: "approved migration",
      idempotencyKey: "idem-4",
    });
    expect(JSON.parse(mockFetch.mock.calls[4][1].body)).toEqual({
      previewDigest: preview.previewDigest,
      elevationId: elevation.elevationId,
      reason: "approved migration",
      idempotencyKey: "idem-5",
      approvalRequestId: "9007199254740993",
    });
    expect(mockFetch.mock.calls[5][0]).toBe(
      "/api/admin/identity/v2/transitions/transition%2Fid/report",
    );
  });

  it("identity clients preserve safe reducer code and remediation evidence", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 409,
        json: async () => ({
          title: "Conflict",
          detail: "identity transition preview is stale",
          code: "BZ235",
          retryable: false,
          remediation: "Generate a new preview and authorize its exact digest.",
        }),
      }),
    );
    await expect(
      adminIdentityTransitionPreview("42", "approved", "idem-2"),
    ).rejects.toThrow(
      "identity transition preview is stale — BZ235 · Generate a new preview and authorize its exact digest.",
    );
  });

  it("identity source clients preserve plan/apply, generation, reason, and secret fences", async () => {
    const document: IdentitySourceDocument = {
      apiVersion: "setjoin.io/v1",
      kind: "IdentitySource",
      metadata: { sourceKey: "corp/ad", displayName: "Corporate AD" },
      spec: { type: "ad" },
    };
    const response = { sourceKey: "corp/ad", state: "draft", generation: "8" };
    const mockFetch = vi.fn().mockImplementation(async () => ({
      ok: true,
      status: 200,
      json: async () => response,
    }));
    vi.stubGlobal("fetch", mockFetch);

    await adminIdentitySourceDetail("corp/ad");
    await adminIdentitySourcePlan(document);
    await adminIdentitySourceApply(
      document,
      "approved source update",
      "source-1",
      "7",
    );
    await adminIdentitySourceActivate(
      "corp/ad",
      "8",
      "approved source activation",
      "source-2",
    );
    await adminIdentitySourceSecret(
      "corp/ad",
      "bind/password",
      "top-secret-test-value",
      "9",
      "approved secret rotation",
      "source-3",
      true,
    );

    expect(mockFetch.mock.calls.map((call) => call[0])).toEqual([
      "/api/admin/identity/v2/sources/corp%2Fad",
      "/api/admin/identity/v2/sources/plan",
      "/api/admin/identity/v2/sources/corp%2Fad",
      "/api/admin/identity/v2/sources/corp%2Fad/activate",
      "/api/admin/identity/v2/sources/corp%2Fad/secrets/bind%2Fpassword/rotate",
    ]);
    expect(mockFetch.mock.calls[2][1]).toEqual(
      expect.objectContaining({
        method: "PUT",
        headers: expect.objectContaining({
          "Idempotency-Key": "source-1",
          "If-Match": '"7"',
          "X-Audit-Reason": "approved source update",
        }),
      }),
    );
    expect(JSON.parse(mockFetch.mock.calls[3][1].body)).toEqual({
      expectedGeneration: "8",
      reason: "approved source activation",
      idempotencyKey: "source-2",
    });
    expect(mockFetch.mock.calls[4][1]).toEqual(
      expect.objectContaining({
        method: "POST",
        body: "top-secret-test-value",
        headers: expect.objectContaining({
          "Content-Type": "application/octet-stream",
          "Idempotency-Key": "source-3",
          "If-Match": '"9"',
          "X-Audit-Reason": "approved secret rotation",
          "X-Identity-Reason": "approved secret rotation",
        }),
      }),
    );
  });

  it("identity detail, conflict decision, and upgrade status use stable IDs and exact generations", async () => {
    const conflict: IdentityConflictDetail = {
      id: "candidate/id",
      source: {
        sourceKey: "legacy:ad",
        displayName: "Legacy AD",
        kind: "ad",
        state: "active",
        generation: "4",
      },
      subjectFingerprint: "fingerprint",
      evidenceClass: "immutable",
      evidenceDigest: "digest",
      explanation: "immutable anchor match",
      state: "pending",
      generation: "5",
      createdAt: "2026-07-25T00:00:00Z",
      expiresAt: "2026-07-26T00:00:00Z",
      allowedDecisions: ["link"],
      decisionHistory: [],
    };
    const responses: unknown[] = [
      { userId: "42" },
      conflict,
      { decision: "link", status: "resolved" },
      { schemaVersion: 164, masterEnabled: false },
    ];
    const mockFetch = vi.fn().mockImplementation(async () => ({
      ok: true,
      status: 200,
      json: async () => responses.shift(),
    }));
    vi.stubGlobal("fetch", mockFetch);

    await adminIdentityPersonDetail("42/primary");
    await adminIdentityConflictDetail(conflict.id);
    await adminIdentityConflictDecide(
      conflict,
      "link",
      "approved immutable match",
      "decision-1",
      "42",
    );
    await adminIdentityUpgradeStatus();

    expect(mockFetch.mock.calls.map((call) => call[0])).toEqual([
      "/api/admin/identity/v2/people/42%2Fprimary",
      "/api/admin/identity/v2/conflicts/candidate%2Fid",
      "/api/admin/identity/v2/conflicts/candidate%2Fid/decision",
      "/api/admin/identity/v2/upgrade/status",
    ]);
    expect(mockFetch.mock.calls[2][1].headers).toEqual(
      expect.objectContaining({
        "If-Match": '"5"',
        "Idempotency-Key": "decision-1",
        "X-Audit-Reason": "approved immutable match",
      }),
    );
    expect(JSON.parse(mockFetch.mock.calls[2][1].body)).toEqual({
      decision: "link",
      personId: "42",
      expectedGeneration: "5",
      reason: "approved immutable match",
      idempotencyKey: "decision-1",
    });
  });

  it("reads server version and nullable advisory metadata without caching", async () => {
    const payload = {
      version: "2027.1.0",
      stagedVersion: null,
      advisory: { status: "unknown", latestVersion: null, publishedAt: null, expiresAt: null },
    };
    const request = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => payload });
    vi.stubGlobal("fetch", request);
    await expect(adminSystemVersion()).resolves.toEqual(payload);
    expect(request).toHaveBeenCalledExactlyOnceWith(
      "/api/admin/system/version",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    );
    request.mockResolvedValueOnce(new Response("denied", { status: 400 }));
    await expect(adminSystemVersion()).rejects.toThrow();
  });

  it("identity v2 clients cover create, lifecycle, decision, and rollback variants", async () => {
    const document: IdentitySourceDocument = {
      apiVersion: "setjoin.io/v1",
      kind: "IdentitySource",
      metadata: { sourceKey: "corp/ldap", displayName: "Corporate LDAP" },
      spec: { type: "ldap" },
    };
    const preview = {
      transitionId: "transition/variant",
      state: "previewed",
      transitionGeneration: "2",
      previewDigest: "b".repeat(64),
      previewExpiresAt: "2026-07-25T12:05:00Z",
      protected: false,
      recoveryReady: true,
      sourceGeneration: "3",
      linkGeneration: "4",
      lifecycleGeneration: "1",
      replayed: false,
    } satisfies IdentityTransitionPreview;
    const detail = {
      transitionId: preview.transitionId,
      correlationId: "correlation-variant",
      personId: "42",
      type: "directory_to_local",
      state: "failed",
      transitionGeneration: "7",
      previewVersion: "1",
      previewDigest: preview.previewDigest,
      previewExpiresAt: preview.previewExpiresAt,
      protected: false,
      rollback: {
        boundary: "committed",
        previewDigest: "c".repeat(64),
      },
      effects: [
        {
          effectId: "effect/1",
          kind: "auth_sessions",
          state: "failed",
          attemptCount: 1,
          nextAttemptAt: "",
        },
      ],
    } satisfies IdentityTransitionDetail;
    const conflict = {
      id: "candidate/variant",
      source: {
        sourceKey: "corp/ldap",
        displayName: "Corporate LDAP",
        kind: "ldap",
        state: "active",
        generation: "4",
      },
      subjectFingerprint: "fingerprint",
      evidenceClass: "immutable",
      evidenceDigest: "digest",
      explanation: "immutable anchor match",
      state: "pending",
      generation: "5",
      createdAt: "2026-07-25T00:00:00Z",
      expiresAt: "2026-07-26T00:00:00Z",
      allowedDecisions: ["create"],
      decisionHistory: [],
    } satisfies IdentityConflictDetail;
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => detail,
    });
    vi.stubGlobal("fetch", mockFetch);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ items: [] }),
    });
    await adminIdentitySources("active");
    await adminIdentitySourceApply(document, "create", "create-1");
    await adminIdentitySourceDryRun("corp/ldap", "1", "dry run", "dry-1");
    await adminIdentitySourcePause("corp/ldap", "2", "pause", "pause-1");
    await adminIdentitySourceResume("corp/ldap", "3", "resume", "resume-1");
    await adminIdentitySourceRetire("corp/ldap", "4", "retire", "retire-1");
    await adminIdentitySourceSecret(
      "corp/ldap",
      "bind/password",
      "secret",
      "5",
      "set secret",
      "secret-1",
      false,
    );
    await adminIdentityConflictDecide(
      conflict,
      "create",
      "create person",
      "decision-2",
    );
    await adminIdentityTransitionDetail(detail.transitionId);
    await adminIdentityTransitionApprove(
      detail,
      "elevation-1",
      "approve",
      "approve-1",
    );
    await adminIdentityTransitionDeny(detail, "elevation-1", "deny", "deny-1");
    await adminIdentityTransitionCancel(detail, "cancel", "cancel-1");
    await adminIdentityTransitionRetry(detail, "effect/1", "retry", "retry-1");
    await adminIdentityTransitionRollbackPreview(
      detail,
      "rollback preview",
      "rollback-preview-1",
    );
    await adminIdentityTransitionRollback(
      detail,
      "elevation-2",
      "rollback",
      "rollback-1",
      "approval-1",
    );

    expect(mockFetch.mock.calls[0][0]).toBe(
      "/api/admin/identity/v2/sources?filter=active",
    );
    expect(mockFetch.mock.calls[1][0]).toBe("/api/admin/identity/v2/sources");
    expect(mockFetch.mock.calls[1][1].method).toBe("POST");
    expect(mockFetch.mock.calls[2][0]).toContain("/dry-run");
    expect(mockFetch.mock.calls[3][0]).toContain("/pause");
    expect(mockFetch.mock.calls[4][0]).toContain("/resume");
    expect(mockFetch.mock.calls[5][0]).toContain("/retire");
    expect(mockFetch.mock.calls[6][0]).not.toContain("/rotate");
    expect(JSON.parse(mockFetch.mock.calls[7][1].body)).not.toHaveProperty(
      "personId",
    );
    expect(mockFetch.mock.calls[12][0]).toContain("/effects/effect%2F1/retry");
    expect(mockFetch.mock.calls[14][0]).toContain("/rollback");
  });

  it("identity problem responses keep safe fallbacks and retry evidence", async () => {
    const responses = [
      {
        json: async () => {
          throw new Error("invalid JSON");
        },
      },
      { json: async () => ({ title: "Identity denied" }) },
      {
        json: async () => ({
          detail: "Identity state is busy",
          code: "BZ236",
          retryable: true,
        }),
      },
    ];
    const mockFetch = vi.fn().mockImplementation(async () => ({
      ok: false,
      status: 409,
      ...(responses.shift() ?? { json: async () => ({}) }),
    }));
    vi.stubGlobal("fetch", mockFetch);

    await expect(adminIdentityPeople()).rejects.toThrow(
      "Identity operation failed",
    );
    await expect(adminIdentityConflicts()).rejects.toThrow("Identity denied");
    await expect(adminIdentityTransitions()).rejects.toThrow(
      "Identity state is busy — BZ236 · Retry is safe without changing the request.",
    );
  });

  it("identity rollback refuses a missing rollback preview digest before network I/O", async () => {
    const mockFetch = vi.fn();
    vi.stubGlobal("fetch", mockFetch);
    const detail = {
      transitionId: "transition-no-rollback-preview",
      correlationId: "correlation-id",
      personId: "42",
      type: "directory_to_local",
      state: "failed",
      transitionGeneration: "7",
      previewVersion: "1",
      previewDigest: "d".repeat(64),
      previewExpiresAt: "2026-07-25T12:05:00Z",
      protected: false,
      rollback: { boundary: "committed" },
      effects: [],
    } satisfies IdentityTransitionDetail;
    await expect(
      adminIdentityTransitionRollback(
        detail,
        "elevation-1",
        "rollback",
        "rollback-1",
        "approval-1",
      ),
    ).rejects.toThrow("Rollback preview is missing or stale.");
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("adminUserAliases returns parsed list", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => [
        { id: 1, email: "alias@example.com", isPrimary: false },
      ],
    });
    vi.stubGlobal("fetch", mockFetch);

    const data = await adminUserAliases(3);
    expect(data).toHaveLength(1);
    expect(data[0].email).toBe("alias@example.com");
  });

  it("adminUserAddAlias sends POST", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 201,
      json: async () => ({ id: 99 }),
    });
    vi.stubGlobal("fetch", mockFetch);

    const result = await adminUserAddAlias(3, "alias@example.com");
    expect(result.id).toBe(99);
    const opts = mockFetch.mock.calls[0][1];
    expect(opts.method).toBe("POST");
  });

  it("adminUserRemoveAlias sends DELETE", async () => {
    const mockFetch = vi.fn().mockResolvedValue({ ok: true, status: 204 });
    vi.stubGlobal("fetch", mockFetch);

    await adminUserRemoveAlias(3, 99);
    const url = mockFetch.mock.calls[0][0] as string;
    expect(url).toContain("/admin/users/3/aliases/99");
    expect(mockFetch.mock.calls[0][1].method).toBe("DELETE");
  });

  it("adminUserQuota returns parsed quota", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        quotaBytes: 1073741824,
        usedBytes: 1048576,
        sendingQuotaDay: 500,
        sendingSentToday: 10,
      }),
    });
    vi.stubGlobal("fetch", mockFetch);

    const data = await adminUserQuota(1);
    expect(data.quotaBytes).toBe(1073741824);
  });

  it("adminUserSetQuota sends PUT", async () => {
    const mockFetch = vi.fn().mockResolvedValue({ ok: true, status: 204 });
    vi.stubGlobal("fetch", mockFetch);

    await adminUserSetQuota(1, { quotaBytes: 2147483648 });
    const opts = mockFetch.mock.calls[0][1];
    expect(opts.method).toBe("PUT");
    expect(JSON.parse(opts.body)).toEqual({ quotaBytes: 2147483648 });
  });

  it("adminRuleList returns rules", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => [{ id: 1, name: "Test Rule", enabled: true }],
    });
    vi.stubGlobal("fetch", mockFetch);

    const data = await adminRuleList();
    expect(data).toHaveLength(1);
  });

  it("aborts on timeout", async () => {
    const mockFetch = vi.fn().mockImplementation(() => {
      return new Promise((_resolve, reject) => {
        // Never resolves, should be aborted
        setTimeout(() => reject(new Error("should be aborted")), 100);
      });
    });
    vi.stubGlobal("fetch", mockFetch);

    // We can't easily test the timeout without actually waiting 30s,
    // but we can verify AbortController is passed.
    await adminHealth().catch(() => {});
    const opts = mockFetch.mock.calls[0][1];
    expect(opts.signal).toBeInstanceOf(AbortSignal);
  });
});

describe("admin 4xx-only problem detail on directory and EAP mutations", () => {
  beforeEach(() => {
    vi.stubGlobal("window", { location: { href: "" } });
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const scenarios = [
    {
      name: "adminUserAddAlias",
      method: "POST",
      path: "/api/admin/users/3/aliases",
      invoke: () => adminUserAddAlias(3, "alias@example.com"),
    },
    {
      name: "adminDeptCreate",
      method: "POST",
      path: "/api/admin/departments",
      invoke: () => adminDeptCreate({ name: "Engineering" }),
    },
    {
      name: "adminDeptUpdate",
      method: "PUT",
      path: "/api/admin/departments/4",
      invoke: () => adminDeptUpdate(4, { name: "Platform" }),
    },
    {
      name: "adminDeptDelete",
      method: "DELETE",
      path: "/api/admin/departments/4",
      invoke: () => adminDeptDelete(4),
    },
    {
      name: "adminCreateEAPolicy",
      method: "POST",
      path: "/api/admin/email-address-policies",
      invoke: () =>
        adminCreateEAPolicy({ name: "Engineering", primaryTemplate: "{user_name}@{domain}" }),
    },
    {
      name: "adminUpdateEAPolicy",
      method: "PUT",
      path: "/api/admin/email-address-policies/7",
      invoke: () =>
        adminUpdateEAPolicy(7, { name: "Engineering", primaryTemplate: "{user_name}@{domain}" }),
    },
    {
      name: "adminDeleteEAPolicy",
      method: "DELETE",
      path: "/api/admin/email-address-policies/7",
      invoke: () => adminDeleteEAPolicy(7),
    },
    {
      name: "adminReorderEAPolicies",
      method: "POST",
      path: "/api/admin/email-address-policies/reorder",
      invoke: () => adminReorderEAPolicies([2, 1]),
    },
    {
      name: "adminPreviewEAPolicy",
      method: "POST",
      path: "/api/admin/email-address-policies/7/preview",
      invoke: () => adminPreviewEAPolicy(7, 5, 9),
    },
  ] as const;

  for (const scenario of scenarios) {
    it(`${scenario.name} surfaces trimmed 4xx detail and suppresses 5xx detail`, async () => {
      const detail = "  Actionable validation failure  ";
      const badRequest = vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        json: async () => ({ detail }),
      });
      vi.stubGlobal("fetch", badRequest);
      await expect(scenario.invoke()).rejects.toThrow(/^Actionable validation failure$/);
      expect(badRequest).toHaveBeenCalledTimes(1);
      expect(badRequest.mock.calls[0][0]).toBe(scenario.path);
      expect(badRequest.mock.calls[0][1].method).toBe(scenario.method);

      for (const [status, secret] of [
        [500, "database error"],
        [503, "password hashing failed"],
      ] as const) {
        const serverError = vi.fn().mockResolvedValue({
          ok: false,
          status,
          json: async () => ({ detail: secret }),
        });
        vi.stubGlobal("fetch", serverError);
        let message = "";
        try {
          await scenario.invoke();
        } catch (error) {
          message = (error as Error).message;
        }
        expect(message).toBe("Request failed");
        expect(message).not.toContain(secret);
        expect(serverError).toHaveBeenCalledTimes(1);
      }
    });
  }
});

// ── adminUpdateGroupMappings — X-Audit-Reason header (identity area) ─────────

describe("adminUpdateGroupMappings — X-Audit-Reason header", () => {
  beforeEach(() => {
    vi.stubGlobal("window", { location: { href: "" } });
  });
  afterEach(() => vi.unstubAllGlobals());

  const mappings: GroupMapping[] = [
    { idp_group: "Engineering", admin_role: "super_admin" },
  ];

  it("sends X-Audit-Reason when reason is provided", async () => {
    const mockFetch = vi
      .fn()
      .mockResolvedValue({ ok: true, status: 200, json: async () => ({}) });
    vi.stubGlobal("fetch", mockFetch);

    await adminUpdateGroupMappings("saml", "okta", mappings, "identity review");

    const [, opts] = mockFetch.mock.calls[0];
    const headers = opts?.headers ?? {};
    expect(headers["X-Audit-Reason"]).toBe("identity review");
  });

  it("does NOT send X-Audit-Reason when no reason provided", async () => {
    const mockFetch = vi
      .fn()
      .mockResolvedValue({ ok: true, status: 200, json: async () => ({}) });
    vi.stubGlobal("fetch", mockFetch);

    await adminUpdateGroupMappings("saml", "okta", mappings);

    const [, opts] = mockFetch.mock.calls[0];
    const headers = opts?.headers ?? {};
    expect(headers["X-Audit-Reason"]).toBeUndefined();
  });

  // Pure same-origin URL builders (no transport): the migration connect link
  // percent-encodes the caller-supplied cloud selector so it cannot inject
  // query/segment delimiters, and the chat audit evidence CSV is a plain
  // cookie-auth GET under the gateway's /api mux.
  describe("url builders", () => {
    it("getM365ConnectUrl encodes the cloud selector into the connect URL", () => {
      expect(getM365ConnectUrl("global")).toBe(
        "/admin/migration/m365/connect?cloud=global"
      );
      expect(getM365ConnectUrl("china")).toBe(
        "/admin/migration/m365/connect?cloud=china"
      );
      // Delimiter-bearing values cannot cross the query boundary.
      expect(getM365ConnectUrl("global&evil=1")).toBe(
        "/admin/migration/m365/connect?cloud=global%26evil%3D1"
      );
    });

    it("chatChannelAuditCsvUrl targets the audit evidence CSV endpoint", () => {
      expect(chatChannelAuditCsvUrl(7)).toBe(
        "/api/admin/chat-channels/7/audit?format=csv"
      );
    });
  });
});
