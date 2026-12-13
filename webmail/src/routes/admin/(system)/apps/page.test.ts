import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/svelte/svelte5";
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
});
