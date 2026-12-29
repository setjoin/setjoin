import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/svelte/svelte5";
import { renderAsUser, resetStores, mockSessionLoad } from "$lib/test-utils";
import { jmapSession } from "$lib/stores/session";
import { clearToasts, toasts } from "$lib/components/ui";
import { setLocale } from "$lib/i18n";

const api = vi.hoisted(() => ({
  get: vi.fn(),
  configure: vi.fn(),
  qualify: vi.fn(),
  activate: vi.fn(),
  remove: vi.fn(),
  feature: vi.fn(),
}));
vi.mock("$lib/admin/client", () => ({
  adminOfficeGet: api.get,
  adminOfficeConfigureProvider: api.configure,
  adminOfficeQualifyProvider: api.qualify,
  adminOfficeActivateProvider: api.activate,
  adminOfficeRemoveProvider: api.remove,
  adminFeatureSet: api.feature,
}));
import Page from "./+page.svelte";

const provider = {
  providerId: "collabora",
  enabled: false,
  draining: false,
  generation: 3,
  routeState: "connected_inactive",
  configSha256: "a".repeat(64),
  activeQualificationId: null,
  allowedClassifications: ["regular"],
  allowedPlatforms: ["web"],
  allowedFileFamilies: ["word"],
  entitlementState: "unknown",
  entitlementRef: null,
  buildId: "25.04",
  proofDiscoveryUrl: "https://office.test/hosting/discovery",
  wopiPublicBaseUrl: "https://setjoin.test",
  editorUrl: "https://office.test/browser/editor.html",
  removedAt: null,
  updatedAt: "2026-08-24T00:00:00Z",
};
const state = {
  providers: [provider],
  qualifications: [],
  health: [],
  operations: [],
  features: {
    officeEditing: false,
    officeLocalOpen: false,
    officeManagedDelivery: true,
  },
};
const qualificationId = "11111111-1111-4111-8111-111111111111";
const validQualification = {
  qualificationId,
  providerId: "collabora",
  providerGeneration: 3,
  configSha256: "a".repeat(64),
  status: "passed",
  profile: "existing-provider",
  checks: { discovery: "pass" },
  buildDigest: null,
  routeRevision: 1,
  createdAt: "2026-08-24T00:00:00Z",
  expiresAt: "2099-08-25T00:00:00Z",
};
const configureResult = {
  providerId: "collabora",
  generation: 4,
  routeState: "connected_inactive",
  configSha256: "c".repeat(64),
  qualified: false,
};
const passedQualificationId = "22222222-2222-4222-8222-222222222222";
const qualifyResult = {
  providerId: "collabora",
  generation: 4,
  routeState: "connected_inactive",
  qualificationId: passedQualificationId,
  expiresAt: "2099-08-25T00:00:00Z",
  qualified: true,
};
const configuredProvider = {
  ...provider,
  generation: 4,
  configSha256: "c".repeat(64),
};
const configuredState = {
  ...structuredClone(state),
  providers: [configuredProvider],
};
const qualifiedState = {
  ...structuredClone(configuredState),
  providers: [{ ...configuredProvider, activeQualificationId: passedQualificationId }],
  qualifications: [
    {
      ...validQualification,
      qualificationId: passedQualificationId,
      providerGeneration: 4,
      configSha256: "c".repeat(64),
    },
  ],
};
const activeState = {
  ...structuredClone(qualifiedState),
  providers: [
    {
      ...configuredProvider,
      generation: 4,
      configSha256: "a".repeat(64),
      activeQualificationId: qualificationId,
      routeState: "active_for_scope",
      enabled: true,
    },
  ],
  qualifications: [structuredClone(validQualification)],
};
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
function grant(perms: string[]) {
  jmapSession.set({
    accounts: {},
    primaryAccounts: {},
    capabilities: {
      "urn:setjoin:params:jmap:mail": {
        admin: { consoles: ["system"], permissions: perms },
      },
    },
  } as never);
}

describe("Office provider qualification UI", () => {
  beforeEach(() => {
    resetStores();
    clearToasts();
    mockSessionLoad();
    vi.clearAllMocks();
    api.get.mockResolvedValue(structuredClone(state));
    api.configure.mockResolvedValue(structuredClone(configureResult));
    api.qualify.mockResolvedValue(structuredClone(qualifyResult));
    api.activate.mockReset();
  });
  it("shows inactive routing and separates managed installation", async () => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.view"]);
    expect(
      await screen.findByText("Preview and download available"),
    ).toBeInTheDocument();
    expect(screen.getByText("connected_inactive")).toBeInTheDocument();
    expect(screen.getByText("You can inspect Office state, but you cannot change provider routing.")).toBeInTheDocument();
  });
  it("configures without direct activation", async () => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(
      await screen.findByRole("button", { name: "Configure" }),
    );
    const dialog = screen.getByRole("dialog", {
      name: "Connect an existing Collabora provider",
    });
    expect(within(dialog).getByRole("list", { name: "Office connection progress" })).toBeInTheDocument();
    expect(within(dialog).getByRole("heading", { name: "Endpoints" })).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "approve existing provider endpoints" },
    });
    await fireEvent.click(
      within(dialog).getByRole("button", { name: "Save configuration" }),
    );
    await waitFor(() => expect(api.configure).toHaveBeenCalled());
    expect(api.activate).not.toHaveBeenCalled();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    expect(within(dialog).getByText("Save proof comes from the synthetic Drive document receipt; it is not reported as a network probe.")).toBeInTheDocument();
  });
  it("qualifies the configured generation with a synthetic Drive receipt", async () => {
    api.get
      .mockResolvedValueOnce(structuredClone(state))
      .mockResolvedValueOnce(structuredClone(configuredState))
      .mockResolvedValueOnce(structuredClone(qualifiedState));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = screen.getByRole("dialog", { name: "Connect an existing Collabora provider" });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "configure then qualify" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    await waitFor(() => expect(api.configure).toHaveBeenCalled());
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    for (const value of ["17.0000000000000001", "0x11", "1e2"]) {
      await fireEvent.input(within(dialog).getByLabelText("Synthetic save receipt ID"), { target: { value } });
      await fireEvent.click(within(dialog).getByRole("button", { name: "Run qualification" }));
      expect(api.qualify).not.toHaveBeenCalled();
    }
    await fireEvent.input(within(dialog).getByLabelText("Synthetic save receipt ID"), { target: { value: "17" } });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "accept synthetic save" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Run qualification" }));
    await waitFor(() => expect(api.qualify).toHaveBeenCalledWith("collabora", { expectedGeneration: 4, syntheticReceiptId: 17 }, "accept synthetic save"));
    expect(within(dialog).getByText("Qualified and connected inactive. Existing routing is unchanged.")).toBeInTheDocument();
  });
  it("activates only a passed qualification through the audited confirmation dialog", async () => {
    api.get
      .mockResolvedValueOnce({
        ...structuredClone(state),
        providers: [{ ...provider, activeQualificationId: qualificationId }],
        qualifications: [validQualification],
      })
      .mockResolvedValueOnce(structuredClone(activeState));
    api.activate.mockResolvedValue({ providerId: "collabora", generation: 4, routeState: "active_for_scope", qualificationId, scope: { type: "all" } });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    expect(await screen.findByText("Passed")).toBeInTheDocument();
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "activate qualified provider" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));
    await waitFor(() => expect(api.activate).toHaveBeenCalledWith("collabora", {
      expectedGeneration: 3, qualificationId, scope: { type: "all" },
    }, "activate qualified provider"));
    expect(await screen.findByText("Online editing available")).toBeInTheDocument();
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(true);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
  it("rechecks qualification expiry at submit and sends no request after it expires in the open dialog", async () => {
    api.get.mockResolvedValueOnce({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    });
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-08-24T12:00:00Z"));
    try {
      await renderAsUser(Page, {}, { isAdmin: true });
      grant(["office.manage"]);
      await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
      const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
      await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
        target: { value: "activate qualified provider" },
      });
      nowSpy.mockReturnValue(Date.parse("2099-08-25T00:00:01Z"));
      await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));

      expect(await within(dialog).findByRole("alert")).toHaveTextContent("Expired");
      expect(api.activate).not.toHaveBeenCalled();
      expect(screen.getByRole("dialog", { name: "Activate Office routing" })).toBeInTheDocument();
      expect(within(dialog).queryByText("Passed")).not.toBeInTheDocument();
      expect(within(dialog).getByRole("button", { name: "Activate routing" })).toBeDisabled();
      expect(toasts).toHaveLength(0);
    } finally {
      nowSpy.mockRestore();
    }
  });
  it.each([
    { label: "generation", patch: { generation: 4 } },
    { label: "configuration digest", patch: { configSha256: "b".repeat(64) } },
  ])("rechecks qualification binding at submit and blocks a changed $label", async ({ patch }) => {
    const eligibleState = {
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    };
    const changedState = {
      ...structuredClone(eligibleState),
      providers: [{ ...provider, ...patch, activeQualificationId: qualificationId }],
    };
    api.get
      .mockResolvedValueOnce(structuredClone(eligibleState))
      .mockResolvedValueOnce(structuredClone(changedState));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "activate qualified provider" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Not qualified");
    expect(api.activate).not.toHaveBeenCalled();
    expect(toasts).toHaveLength(0);
  });
  it.each([
    {
      label: "an expired passed qualification",
      qualification: { ...validQualification, expiresAt: "2020-01-01T00:00:00Z" },
      activeQualificationId: qualificationId,
      expected: "Expired",
    },
    {
      label: "a qualification with an impossible expiry date",
      qualification: { ...validQualification, expiresAt: "2099-02-29T00:00:00Z" },
      activeQualificationId: qualificationId,
      expected: "Expired",
    },
    {
      label: "a failed qualification",
      qualification: { ...validQualification, status: "failed" },
      activeQualificationId: qualificationId,
      expected: "Failed",
    },
    {
      label: "a fallback qualification with no valid creation time",
      qualification: { ...validQualification, createdAt: "2026-02-29T12:00:00Z" },
      activeQualificationId: null,
      expected: "Not qualified",
    },
    {
      label: "a passed qualification that is not the active one",
      qualification: validQualification,
      activeQualificationId: null,
      expected: "Not current",
    },
    {
      label: "a passed qualification superseded by another active qualification",
      qualification: validQualification,
      activeQualificationId: "22222222-2222-4222-8222-222222222222",
      expected: "Not current",
    },
    {
      label: "a qualification bound to a different configuration digest",
      qualification: { ...validQualification, configSha256: "b".repeat(64) },
      activeQualificationId: qualificationId,
      expected: "Not qualified",
    },
    {
      label: "a qualification for an earlier provider generation",
      qualification: { ...validQualification, providerGeneration: 2 },
      activeQualificationId: qualificationId,
      expected: "Not qualified",
    },
    {
      label: "a pending qualification",
      qualification: { ...validQualification, status: "pending" },
      activeQualificationId: qualificationId,
      expected: "Pending",
    },
    {
      label: "an unrecognized qualification status",
      qualification: { ...validQualification, status: "unrecognized" },
      activeQualificationId: qualificationId,
      expected: "Pending",
    },
  ])("does not offer activation for $label", async ({ qualification, activeQualificationId, expected }) => {
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId }],
      qualifications: [qualification],
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    expect(await screen.findByText("connected_inactive")).toBeInTheDocument();
    expect(screen.getByText(expected)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Activate routing" })).not.toBeInTheDocument();
    expect(api.activate).not.toHaveBeenCalled();
  });
  it("selects the newest valid fallback even when an impossible date sorts first", async () => {
    api.get.mockResolvedValue({
      ...structuredClone(state),
      qualifications: [
        { ...validQualification, createdAt: "2026-02-29T12:00:00Z" },
        { ...validQualification, qualificationId: passedQualificationId, createdAt: "2026-02-28T23:00:00Z", status: "failed" },
        { ...validQualification, qualificationId: "33333333-3333-4333-8333-333333333333", createdAt: "2026-03-01T00:30:00+02:00" },
      ],
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    expect(await screen.findByText("Failed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Activate routing" })).not.toBeInTheDocument();
  });
  it.each([
    { action: "Configure", revoked: "office.manage" },
    { action: "Activate routing", revoked: "office.manage" },
    { action: "Enable", revoked: "system.config" },
  ])("retires the $action dialog when $revoked is revoked", async ({ action, revoked }) => {
    api.get.mockResolvedValue(structuredClone(qualifiedState));
    await renderAsUser(Page, {}, { isAdmin: true });
    const permissions = ["office.view", "office.manage", "system.config"];
    grant(permissions);
    await fireEvent.click((await screen.findAllByRole("button", { name: action }))[0]);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    grant(permissions.filter((permission) => permission !== revoked));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    grant(permissions);
    await screen.findAllByRole("button", { name: action });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.configure).not.toHaveBeenCalled();
    expect(api.activate).not.toHaveBeenCalled();
    expect(api.feature).not.toHaveBeenCalled();
  });
  it("uses an audited dialog for feature changes", async () => {
    api.feature.mockResolvedValue({});
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["system.config"]);
    const enableButtons = await screen.findAllByRole("button", { name: "Enable" });
    await fireEvent.click(enableButtons[0]);
    const dialog = screen.getByRole("dialog", { name: "Release controls" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "enable controlled test cohort" },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Enable" }));
    await waitFor(() => expect(api.feature).toHaveBeenCalledWith(
      "feature.office_editing",
      true,
      "enable controlled test cohort",
    ));
  });
  it("never exposes retired managed delivery controls, install links, or recovery actions", async () => {
    api.get.mockResolvedValue({
      ...structuredClone(state),
      operations: [
        {
          operationId: "operation-1",
          appId: "collabora-code",
          kind: "install",
          state: "paused_recoverable",
          stateGeneration: 4,
          phase: "recover",
          progress: { step: 4, steps: 7 },
          error: { code: "EXECUTION_INTERRUPTED" },
          allowedActions: ["recover"],
          recovery: {
            problem: "EXECUTION_INTERRUPTED",
            effect: "provider routing remains unchanged",
            remedy: "run the guarded recovery action after inspecting runtime state",
          },
          createdAt: "2026-08-25T00:00:00Z",
          updatedAt: "2026-08-25T00:02:00Z",
        },
      ],
      features: {
        officeEditing: false,
        officeLocalOpen: false,
        officeManagedDelivery: true,
      },
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage", "system.config"]);

    expect(
      await screen.findByRole("button", { name: "Connect existing editor" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /install/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/managed code delivery/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /recover/i })).not.toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Enable" })).toHaveLength(2);
    expect(screen.getByText("Web editing")).toBeInTheDocument();
    expect(screen.getByText("App local open")).toBeInTheDocument();
  });
  it.each([
    { entry: "Connect existing editor", initial: "" },
    { entry: "Configure", initial: provider.proofDiscoveryUrl },
  ])("returns from trust to endpoints without saving a $entry draft", async ({ entry, initial }) => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: entry }));
    const dialog = screen.getByRole("dialog", {
      name: "Connect an existing Collabora provider",
    });
    expect(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)")).toHaveValue(initial);
    await fireEvent.input(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)"), {
      target: { value: "https://discovery.example.test/v1" },
    });
    await fireEvent.input(within(dialog).getByLabelText("Public Setjoin WOPI base URL (HTTPS)"), {
      target: { value: "https://wopi.example.test/base" },
    });
    await fireEvent.input(within(dialog).getByLabelText("Exact build ID"), {
      target: { value: "25.04" },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Private target hosts (comma separated)"), {
      target: { value: "office.example.test" },
    });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "correct provider endpoint" },
    });
    if (entry === "Configure") {
      expect(within(dialog).getByText(/existing private allow hosts and cidrs are not returned by the api/i)).toBeInTheDocument();
      expect(within(dialog).getByRole("group", { name: "Review before saving" })).toHaveTextContent("Not provided");
    } else {
      expect(within(dialog).queryByText(/existing private allow hosts and cidrs are not returned by the api/i)).not.toBeInTheDocument();
    }
    await fireEvent.click(within(dialog).getByRole("button", { name: /back|previous/i }));
    expect(within(dialog).getByRole("heading", { name: "Endpoints" })).toBeInTheDocument();
    expect(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)")).toHaveValue("https://discovery.example.test/v1");
    expect(within(dialog).getByLabelText("Public Setjoin WOPI base URL (HTTPS)")).toHaveValue("https://wopi.example.test/base");
    expect(within(dialog).getByLabelText("Exact build ID")).toHaveValue("25.04");
    await fireEvent.input(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)"), {
      target: { value: "https://discovery.example.test/v2" },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    expect(within(dialog).getByLabelText("Private target hosts (comma separated)")).toHaveValue("office.example.test");
    expect(within(dialog).getByLabelText("Audit reason")).toHaveValue("correct provider endpoint");
    await fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog", { name: "Connect an existing Collabora provider" })).not.toBeInTheDocument();
    expect(api.configure).not.toHaveBeenCalled();
    expect(api.qualify).not.toHaveBeenCalled();
    expect(api.activate).not.toHaveBeenCalled();
    expect(api.feature).not.toHaveBeenCalled();
    expect(api.remove).not.toHaveBeenCalled();
    expect(api.get).toHaveBeenCalledTimes(1);
    await fireEvent.click(await screen.findByRole("button", { name: entry }));
    const reopened = screen.getByRole("dialog", {
      name: "Connect an existing Collabora provider",
    });
    expect(within(reopened).getByLabelText("WOPI discovery URL (HTTPS)")).toHaveValue(initial);
    await fireEvent.click(within(reopened).getByRole("button", { name: "Next" }));
    expect(within(reopened).getByLabelText("Private target hosts (comma separated)")).toHaveValue("");
    expect(within(reopened).getByLabelText("Audit reason")).toHaveValue("");
  });
  it("shows the activation target and available build before enabling routing", async () => {
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    expect(within(dialog).getByText("collabora")).toBeInTheDocument();
    expect(within(dialog).getByText("25.04")).toBeInTheDocument();
  });

  it("reviews the complete provider configuration before the trust step saves it", async () => {
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Connect existing editor" }));
    const dialog = screen.getByRole("dialog", { name: "Connect an existing Collabora provider" });
    await fireEvent.input(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)"), { target: { value: "https://discovery.example.test/v1" } });
    await fireEvent.input(within(dialog).getByLabelText("Public Setjoin WOPI base URL (HTTPS)"), { target: { value: "https://wopi.example.test/base" } });
    await fireEvent.input(within(dialog).getByLabelText("Collabora editor launch URL (HTTPS)"), { target: { value: "https://office.example.test/editor" } });
    await fireEvent.input(within(dialog).getByLabelText("Exact build ID"), { target: { value: "25.04" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Private target hosts (comma separated)"), { target: { value: "office.example.test, 10.0.0.5" } });
    await fireEvent.input(within(dialog).getByLabelText("Private target CIDRs (comma separated)"), { target: { value: "10.0.0.0/24" } });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "approve existing provider endpoints" } });

    let review = within(dialog).getByRole("group", { name: "Review before saving" });
    expect(review).toHaveTextContent("collabora");
    expect(review).toHaveTextContent("https://discovery.example.test/v1");
    expect(review).toHaveTextContent("https://wopi.example.test/base");
    expect(review).toHaveTextContent("https://office.example.test/editor");
    expect(review).toHaveTextContent("25.04");
    expect(review).toHaveTextContent("office.example.test, 10.0.0.5");
    expect(review).toHaveTextContent("10.0.0.0/24");
    expect(review).toHaveTextContent("approve existing provider endpoints");
    expect(review).toHaveTextContent(/saving this step writes the provider configuration/i);
    expect(api.configure).not.toHaveBeenCalled();

    await fireEvent.click(within(dialog).getByRole("button", { name: "Back" }));
    await fireEvent.input(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)"), { target: { value: "https://discovery.example.test/v2" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    review = within(dialog).getByRole("group", { name: "Review before saving" });
    expect(review).toHaveTextContent("https://discovery.example.test/v2");
    expect(review).not.toHaveTextContent("https://discovery.example.test/v1");
    expect(review).toHaveTextContent("approve existing provider endpoints");

    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    await waitFor(() => expect(api.configure).toHaveBeenCalledWith("collabora", {
      expectedGeneration: 0,
      profile: "existing-provider",
      entitlementState: "unknown",
      buildId: "25.04",
      proofDiscoveryUrl: "https://discovery.example.test/v2",
      wopiPublicBaseUrl: "https://wopi.example.test/base",
      editorUrl: "https://office.example.test/editor",
      privateAllowHosts: ["office.example.test", "10.0.0.5"],
      privateAllowCidrs: ["10.0.0.0/24"],
    }, "approve existing provider endpoints"));
    expect(within(dialog).getByRole("heading", { name: "Review" })).toBeInTheDocument();
    expect(api.activate).not.toHaveBeenCalled();
  });

  it("keeps the reviewed draft on the trust step after a save failure and retries once", async () => {
    const secondSave = deferred<typeof configureResult>();
    let saveCalls = 0;
    api.configure.mockImplementation(() => {
      saveCalls += 1;
      if (saveCalls === 1) return Promise.reject(new Error("provider policy rejected"));
      return secondSave.promise;
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Connect existing editor" }));
    const dialog = screen.getByRole("dialog", { name: "Connect an existing Collabora provider" });
    await fireEvent.input(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)"), { target: { value: "https://discovery.example.test/v1" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Enter an audit reason.");
    expect(saveCalls).toBe(0);
    await fireEvent.input(within(dialog).getByLabelText("Private target hosts (comma separated)"), { target: { value: "office.example.test" } });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "retry provider save" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("provider policy rejected");
    expect(within(dialog).getByRole("heading", { name: "Trust" })).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Private target hosts (comma separated)")).toHaveValue("office.example.test");
    expect(within(dialog).getByLabelText("Audit reason")).toHaveValue("retry provider save");
    expect(saveCalls).toBe(1);
    expect(api.qualify).not.toHaveBeenCalled();

    await fireEvent.click(within(dialog).getByRole("button", { name: "Back" }));
    expect(within(dialog).getByLabelText("WOPI discovery URL (HTTPS)")).toHaveValue("https://discovery.example.test/v1");
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    expect(within(dialog).getByLabelText("Private target hosts (comma separated)")).toHaveValue("office.example.test");
    expect(within(dialog).getByLabelText("Audit reason")).toHaveValue("retry provider save");
    const save = within(dialog).getByRole("button", { name: "Save configuration" });
    await fireEvent.click(save);
    await fireEvent.click(save);
    expect(saveCalls).toBe(2);
    expect(save).toBeDisabled();
    secondSave.resolve(structuredClone(configureResult));
    expect(await within(dialog).findByRole("heading", { name: "Review" })).toBeInTheDocument();
    expect(api.activate).not.toHaveBeenCalled();
  });

  it("shows the qualification, scope and conditions before activation and sends nothing on cancel", async () => {
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    expect(within(dialog).getByText("collabora")).toBeInTheDocument();
    expect(within(dialog).getByText("25.04")).toBeInTheDocument();
    expect(within(dialog).getByText("Passed")).toBeInTheDocument();
    expect(within(dialog).getByText(qualificationId)).toBeInTheDocument();
    expect(within(dialog).getByText("All Office sessions")).toBeInTheDocument();
    expect(within(dialog).getByText(/passed, unexpired and bound to the current generation/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/routing stays unchanged/i)).toBeInTheDocument();
    const expiry = dialog.querySelector("time");
    expect(expiry).toHaveAttribute("datetime", "2099-08-25T00:00:00Z");
    expect(expiry?.textContent?.trim().length).toBeGreaterThan(0);
    await fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.activate).not.toHaveBeenCalled();
    expect(screen.getByText("Preview and download available")).toBeInTheDocument();
    expect(toasts).toHaveLength(0);
  });

  it("keeps the activation dialog open with the server error and never reports success", async () => {
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    });
    api.activate.mockRejectedValueOnce(new Error("activation rejected by server"));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "activate qualified provider" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("activation rejected by server");
    expect(screen.getByRole("dialog", { name: "Activate Office routing" })).toBeInTheDocument();
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(false);
    expect(screen.getByText("Preview and download available")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Activate routing" })).toBeEnabled();
  });

  it("formats the qualification expiry with the active locale and a 24-hour clock", async () => {
    const expiryIso = "2099-08-25T13:45:00Z";
    const qualification = { ...validQualification, expiresAt: expiryIso };
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [qualification],
    });
    setLocale("de");
    try {
      await renderAsUser(Page, {}, { isAdmin: true });
      grant(["office.manage"]);
      await fireEvent.click(await screen.findByRole("button", { name: "Routing aktivieren" }));
      const dialog = screen.getByRole("dialog", { name: "Office-Routing aktivieren" });
      const expected = new Intl.DateTimeFormat("de-DE", {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }).format(new Date(expiryIso));
      expect(dialog.querySelector("time")?.textContent?.trim()).toBe(expected);
    } finally {
      setLocale("en");
    }
  });

  it("does not report activation success when the confirming reload fails", async () => {
    api.get
      .mockResolvedValueOnce({
        ...structuredClone(state),
        providers: [{ ...provider, activeQualificationId: qualificationId }],
        qualifications: [validQualification],
      })
      .mockRejectedValueOnce(new Error("read failed"));
    api.activate.mockResolvedValueOnce({ providerId: "collabora", generation: 3, routeState: "active_for_scope", qualificationId, scope: { type: "all" } });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "activate qualified provider" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));
    await waitFor(() => expect(api.activate).toHaveBeenCalled());
    expect(await screen.findByRole("alert")).toHaveTextContent("read failed");
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(false);
    expect(screen.getByText("Preview and download available")).toBeInTheDocument();
  });

  it("does not report activation success when the confirming reload is superseded", async () => {
    const eligibleState = {
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    };
    const confirmationReload = deferred<any>();
    const supersedingReload = deferred<any>();
    let getCalls = 0;
    api.get.mockReset();
    api.get.mockImplementation(() => {
      getCalls += 1;
      if (getCalls === 1) return Promise.resolve(structuredClone(eligibleState));
      if (getCalls === 2) return confirmationReload.promise;
      return supersedingReload.promise;
    });
    api.activate.mockResolvedValueOnce({
      providerId: "collabora",
      generation: 4,
      routeState: "active_for_scope",
      qualificationId,
      scope: { type: "all" },
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "activate qualified provider" },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));
    await waitFor(() => expect(api.activate).toHaveBeenCalled());
    await waitFor(() => expect(getCalls).toBe(2));

    await fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(getCalls).toBe(3);
    confirmationReload.resolve(structuredClone(activeState));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Activation was accepted, but routing is not confirmed as active. Reload before trying again.",
    );
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(false);

    supersedingReload.resolve(structuredClone(activeState));
    await waitFor(() => expect(screen.getByText("Online editing available")).toBeInTheDocument());
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(false);
  });

  it.each([
    { field: "generation", patch: { generation: activeState.providers[0].generation + 1 } },
    { field: "active qualification", patch: { activeQualificationId: passedQualificationId } },
  ])("does not report activation success when the reloaded provider has a different $field", async ({ patch }) => {
    const eligibleState = {
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    };
    const mismatchedState = {
      ...structuredClone(activeState),
      providers: activeState.providers.map((candidate) => ({
        ...candidate,
        ...patch,
      })),
    };
    api.get
      .mockResolvedValueOnce(structuredClone(eligibleState))
      .mockResolvedValueOnce(structuredClone(mismatchedState));
    api.activate.mockResolvedValueOnce({
      providerId: "collabora",
      generation: 4,
      routeState: "active_for_scope",
      qualificationId,
      scope: { type: "all" },
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "activate qualified provider" },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));

    await waitFor(() => expect(api.activate).toHaveBeenCalled());
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Activation was accepted, but routing is not confirmed as active. Reload before trying again.",
    );
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(false);
  });

  it.each([
    { label: "a different scope", scope: { type: "team", teamId: "team-1" } },
    { label: "an unexpected extra scope field", scope: { type: "all", extra: true } },
    { label: "an unexpected scope type", scope: { type: "selected" } },
    { label: "a missing scope", scope: undefined },
    { label: "a non-object scope", scope: "all" },
  ])("does not claim all-session activation when the server returns $label", async ({ scope }) => {
    const eligibleState = {
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [validQualification],
    };
    api.get
      .mockResolvedValueOnce(structuredClone(eligibleState))
      .mockResolvedValueOnce(structuredClone(activeState));
    const activation: Record<string, unknown> = {
      providerId: "collabora",
      generation: 4,
      routeState: "active_for_scope",
      qualificationId,
    };
    if (scope !== undefined) activation.scope = scope;
    api.activate.mockResolvedValueOnce(activation);
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Activate routing" }));
    const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), {
      target: { value: "activate qualified provider" },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Activate routing" }));
    await waitFor(() => expect(api.activate).toHaveBeenCalled());

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Activation was accepted, but the reported scope does not match all Office sessions.",
    );
    expect(toasts.some((item) => item.message === "Office routing activated")).toBe(false);
  });

  it("transitions out of Passed and removes activation when the qualification expires while idle", async () => {
    const qualification = {
      ...validQualification,
      expiresAt: "2026-08-24T12:05:00Z",
    };
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [qualification],
    });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    try {
      const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
      grant(["office.manage"]);
      await vi.advanceTimersByTimeAsync(0);
      expect(screen.getByText("Passed")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Activate routing" })).toBeInTheDocument();
      expect(vi.getTimerCount()).toBeGreaterThan(0);

      await vi.advanceTimersByTimeAsync(5 * 60 * 1000);
      expect(screen.queryByText("Passed")).not.toBeInTheDocument();
      expect(screen.getByText("Expired")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Activate routing" })).not.toBeInTheDocument();

      unmount();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("updates an open activation dialog to Expired and disables confirmation when the qualification expires", async () => {
    const qualification = {
      ...validQualification,
      expiresAt: "2026-08-24T12:05:00Z",
    };
    api.get.mockResolvedValue({
      ...structuredClone(state),
      providers: [{ ...provider, activeQualificationId: qualificationId }],
      qualifications: [qualification],
    });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    try {
      const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
      grant(["office.manage"]);
      await vi.advanceTimersByTimeAsync(0);
      await fireEvent.click(screen.getByRole("button", { name: "Activate routing" }));
      const dialog = screen.getByRole("dialog", { name: "Activate Office routing" });
      expect(within(dialog).getByText("Passed")).toBeInTheDocument();
      expect(within(dialog).getByRole("button", { name: "Activate routing" })).toBeEnabled();

      await vi.advanceTimersByTimeAsync(5 * 60 * 1000);
      expect(within(dialog).queryByText("Passed")).not.toBeInTheDocument();
      expect(within(dialog).getByText("Expired")).toBeInTheDocument();
      expect(within(dialog).getByRole("button", { name: "Activate routing" })).toBeDisabled();
      expect(api.activate).not.toHaveBeenCalled();

      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not show qualification complete when the qualification request fails", async () => {
    api.get
      .mockResolvedValueOnce(structuredClone(state))
      .mockResolvedValueOnce(structuredClone(configuredState));
    api.qualify.mockRejectedValueOnce(new Error("discovery check failed"));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Connect existing editor" }));
    const dialog = screen.getByRole("dialog", { name: "Connect an existing Collabora provider" });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "configure then qualify" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    expect(await within(dialog).findByRole("heading", { name: "Review" })).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Synthetic save receipt ID"), { target: { value: "17" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Run qualification" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("discovery check failed");
    expect(within(dialog).getByRole("heading", { name: "Qualification" })).toBeInTheDocument();
    expect(within(dialog).queryByText("Qualification complete")).not.toBeInTheDocument();
    expect(api.activate).not.toHaveBeenCalled();
    expect(toasts).toHaveLength(0);
  });

  it("does not show qualification complete when the reload cannot confirm the new qualification", async () => {
    api.get
      .mockResolvedValueOnce(structuredClone(state))
      .mockResolvedValueOnce(structuredClone(configuredState))
      .mockRejectedValueOnce(new Error("read failed"));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Connect existing editor" }));
    const dialog = screen.getByRole("dialog", { name: "Connect an existing Collabora provider" });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "configure then qualify" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    expect(await within(dialog).findByRole("heading", { name: "Review" })).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Synthetic save receipt ID"), { target: { value: "17" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Run qualification" }));
    await waitFor(() => expect(api.qualify).toHaveBeenCalled());
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("read failed");
    expect(within(dialog).queryByText("Qualification complete")).not.toBeInTheDocument();
    expect(within(dialog).getByRole("heading", { name: "Qualification" })).toBeInTheDocument();
    expect(api.activate).not.toHaveBeenCalled();
  });

  it.each([
    { label: "missing", reloaded: configuredState },
    {
      label: "superseded",
      reloaded: {
        ...qualifiedState,
        providers: [{ ...configuredProvider, activeQualificationId: qualificationId }],
        qualifications: [...qualifiedState.qualifications, { ...qualifiedState.qualifications[0], qualificationId }],
      },
    },
    {
      label: "expired",
      reloaded: {
        ...qualifiedState,
        qualifications: [{ ...qualifiedState.qualifications[0], expiresAt: "2020-01-01T00:00:00Z" }],
      },
    },
  ])("surfaces an unconfirmed qualification inside the wizard when it is $label on reload", async ({ reloaded }) => {
    api.get
      .mockResolvedValueOnce(structuredClone(state))
      .mockResolvedValueOnce(structuredClone(configuredState))
      .mockResolvedValueOnce(structuredClone(reloaded));
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    await fireEvent.click(await screen.findByRole("button", { name: "Connect existing editor" }));
    const dialog = screen.getByRole("dialog", { name: "Connect an existing Collabora provider" });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Audit reason"), { target: { value: "configure then qualify" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Save configuration" }));
    expect(await within(dialog).findByRole("heading", { name: "Review" })).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
    await fireEvent.input(within(dialog).getByLabelText("Synthetic save receipt ID"), { target: { value: "17" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Run qualification" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "The new qualification could not be confirmed from the reloaded state. Reload before continuing.",
    );
    expect(within(dialog).queryByText("Qualification complete")).not.toBeInTheDocument();
    expect(within(dialog).getByRole("heading", { name: "Qualification" })).toBeInTheDocument();
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    expect(api.activate).not.toHaveBeenCalled();
  });

  it("drops a stale initial read when a later refresh resolves first", async () => {
    const first = deferred<any>();
    const second = deferred<any>();
    let calls = 0;
    api.get.mockReset();
    api.get.mockImplementation(() => {
      calls += 1;
      return calls === 1 ? first.promise : second.promise;
    });
    await renderAsUser(Page, {}, { isAdmin: true });
    grant(["office.manage"]);
    const refresh = await screen.findByRole("button", { name: "Refresh" });
    await fireEvent.click(refresh);
    expect(calls).toBe(2);
    second.resolve(structuredClone(activeState));
    expect(await screen.findByText("Online editing available")).toBeInTheDocument();
    first.reject(new Error("stale read failed"));
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    await waitFor(() => {
      expect(screen.getByText("Online editing available")).toBeInTheDocument();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });
  });
});
