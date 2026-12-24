import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/svelte/svelte5";
import { renderAsUser, resetStores, mockSessionLoad } from "$lib/test-utils";
import { jmapSession } from "$lib/stores/session";
const api = vi.hoisted(() => ({
  apps: vi.fn(),
}));
vi.mock("$lib/admin/client", () => ({
  adminOfficeAppsGet: api.apps,
}));
import Page from "./+page.svelte";

function grant(permissions: string[]) {
  jmapSession.set({
    accounts: {},
    primaryAccounts: {},
    capabilities: {
      "urn:setjoin:params:jmap:mail": {
        admin: { consoles: ["system"], permissions },
      },
    },
  } as never);
}

const recoverableOperation = {
  operationId: "operation-1",
  kind: "install",
  state: "paused_recoverable",
  stateGeneration: 4,
  phase: "recover",
  progress: { step: 4, steps: 7 },
  error: { code: "runtime_uncertain" },
  providerId: "collabora",
  allowedActions: ["recover"],
  recovery: {
    problem: "Runtime state is uncertain",
    effect: "New launches remain disabled",
    remedy: "Restore Docker access and recover",
  },
  createdAt: "2026-08-25T00:00:00Z",
  updatedAt: "2026-08-25T00:02:00Z",
};

describe("curated Collabora app", () => {
  beforeEach(() => {
    resetStores();
    mockSessionLoad();
    vi.clearAllMocks();
    api.apps.mockResolvedValue({
      app: {
        appId: "collabora-code",
        name: "Collabora CODE",
        channel: "test",
        managedDeliveryEnabled: true,
        allowedActions: ["install"],
        providerReadiness: {
          providerId: "collabora",
          generation: 2,
          ready: true,
          state: "connected_inactive",
          remedy: "ready",
        },
      },
      revisions: [],
      operations: [recoverableOperation],
    });
  });

  it("retires managed install and recovery controls even when apps.manage and server actions exist, and gates Office link on office permissions", async () => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.manage"]);
    expect(
      await screen.findByText("Managed Collabora installation is retired"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Ask an Office administrator to configure an externally managed provider in Office settings.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "Open Office configuration" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Install" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /recover/i }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByText("operation-1")).toBeInTheDocument();
  });

  it("does not present the retired fixed Docker address and distinguishes reported readiness from an unconfirmed runtime", async () => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.view", "office.view"]);
    expect(
      await screen.findByText("Managed Collabora installation is retired"),
    ).toBeInTheDocument();
    expect(screen.queryByText(/127\.0\.0\.1:9980/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Docker ·/)).not.toBeInTheDocument();
    const runtime = document.querySelector('[data-managed-runtime="unconfirmed"]');
    expect(runtime).toBeTruthy();
    expect(runtime?.textContent).toContain("Not confirmed");
    expect(runtime?.textContent).toContain("no current managed runtime");
    const readiness = document.querySelector(
      '[data-provider-readiness="connected_inactive"]',
    );
    expect(readiness?.textContent).toContain("collabora");
  });

  it("links to /admin/office when office.view is granted and keeps revisions and operation history readable", async () => {
    api.apps.mockResolvedValue({
      app: {
        appId: "collabora-code",
        name: "Collabora CODE",
        channel: "test",
        managedDeliveryEnabled: false,
        allowedActions: [],
        providerReadiness: null,
      },
      revisions: [
        {
          revisionId: "revision-1",
          revision: 1,
          providerId: "collabora",
          state: "active",
          imageReference: "collabora/code",
          imageDigest: `sha256:${"a".repeat(64)}`,
          artifactReceipt: {},
          runtimeConfig: {},
          createdAt: "2026-08-25T00:00:00Z",
          updatedAt: "2026-08-25T00:00:00Z",
        },
      ],
      operations: [recoverableOperation],
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.view", "office.view"]);

    expect(
      await screen.findByText(
        "You can inspect application state, but you cannot request changes.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Managed Collabora installation is retired"),
    ).toBeInTheDocument();
    const officeLink = screen.getByRole("link", {
      name: "Open Office configuration",
    });
    expect(officeLink).toHaveAttribute("href", "/admin/office");
    expect(
      screen.getByRole("columnheader", { name: "Image digest" }),
    ).toBeInTheDocument();
    expect(screen.getByText(`sha256:${"a".repeat(64)}`)).toBeInTheDocument();
    expect(
      screen.getByText("Auto-refreshing active operation"),
    ).toBeInTheDocument();
    expect(screen.getByText("operation-1")).toBeInTheDocument();
    expect(
      screen.getByText("Restore Docker access and recover"),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Install" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /recover/i }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows a loading status until the first apps response arrives", async () => {
    let resolveApps!: (value: unknown) => void;
    api.apps.mockReturnValue(new Promise((resolve) => { resolveApps = resolve; }));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.view"]);
    expect(await screen.findByRole("status", { name: "Loading..." })).toBeInTheDocument();
    resolveApps({
      app: {
        appId: "collabora-code",
        name: "Collabora CODE",
        channel: "test",
        managedDeliveryEnabled: false,
        allowedActions: [],
        providerReadiness: null,
      },
      revisions: [],
      operations: [],
    });
    expect(await screen.findByText("Collabora CODE")).toBeInTheDocument();
  });

  it("reports an initial load failure and retries with the Refresh control", async () => {
    api.apps
      .mockRejectedValueOnce(new Error("apps offline"))
      .mockResolvedValueOnce({
        app: {
          appId: "collabora-code",
          name: "Collabora CODE",
          channel: "test",
          managedDeliveryEnabled: false,
          allowedActions: [],
          providerReadiness: null,
        },
        revisions: [],
        operations: [],
      });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.view"]);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("apps offline");
    expect(screen.queryByText("Collabora CODE")).not.toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Collabora CODE")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(api.apps).toHaveBeenCalledTimes(2);
  });

  it("keeps the previous app state when a refresh fails and retries without presenting old data as fresh", async () => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.view"]);
    expect(await screen.findByText("Collabora CODE")).toBeInTheDocument();

    api.apps.mockRejectedValueOnce(new Error("refresh offline"));
    await fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("refresh offline");
    expect(screen.getByText("Collabora CODE")).toBeInTheDocument();
    expect(screen.getByText("operation-1")).toBeInTheDocument();

    api.apps.mockResolvedValueOnce({
      app: {
        appId: "collabora-code",
        name: "Collabora CODE 2",
        channel: "test",
        managedDeliveryEnabled: false,
        allowedActions: [],
        providerReadiness: null,
      },
      revisions: [],
      operations: [],
    });
    await fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(screen.getByText("Collabora CODE 2")).toBeInTheDocument());
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(api.apps).toHaveBeenCalledTimes(3);
  });

  it("renders explicit empty revision and operation states instead of blank sections", async () => {
    api.apps.mockResolvedValue({
      app: {
        appId: "collabora-code",
        name: "Collabora CODE",
        channel: "test",
        managedDeliveryEnabled: false,
        allowedActions: [],
        providerReadiness: null,
      },
      revisions: [],
      operations: [],
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["apps.view"]);
    expect(
      await screen.findByText("No application revision has been installed."),
    ).toBeInTheDocument();
    expect(screen.getByText("No application operations yet.")).toBeInTheDocument();
  });
});
