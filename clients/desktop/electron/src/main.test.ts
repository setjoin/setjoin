import { describe, it, expect, vi, type Mock } from "vitest";
import fs from "node:fs";
import { createHash } from "node:crypto";
import { buildBridge } from "./bridge";
import type { DriveMirrorSpaceStatus } from "../../../../webmail/src/lib/native/types.js";
import type { MirrorServiceDeps } from "./drive/service";
import type { DriveTokenOwner } from "./handlers/drive";
import type { NativeBinding } from "./native";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// C6 (2026-07-11 codebase review): main.ts re-registered every IPC handler on
// every createWindow() call. macOS re-runs createWindow() from the 'activate'
// handler whenever the app is reactivated with zero windows open (a normal mac
// flow: window-all-closed does not quit on darwin). ipc.ts's real
// registerHandler throws on a duplicate channel — so a second activation used
// to crash the reactivation path. This test drives that exact flow against the
// real (unmocked) ipc.ts and asserts it no longer throws.
//
// Everything electron-touching is mocked (electron itself, the native binding,
// every handler-factory module, session lockdown, and the Drive mirror
// service) so the composition root in main.ts can run outside a real Electron
// process; ipc.ts is deliberately left real since it is what the bug lives in.

const loadedFile = vi.hoisted(() => vi.fn());
let activeWindow: {
  webContents: { mainFrame: { url: string; detached: boolean }; on: Mock };
  options: Electron.BrowserWindowConstructorOptions;
  close: () => void;
};
function senderEvent(url: string): Electron.IpcMainInvokeEvent {
  const sender = activeWindow.webContents;
  sender.mainFrame.url = url;
  return { sender, senderFrame: sender.mainFrame } as unknown as Electron.IpcMainInvokeEvent;
}
const tray = vi.hoisted(() => ({
  setToolTip: vi.fn(),
  setContextMenu: vi.fn<(items: Electron.MenuItemConstructorOptions[]) => void>(),
}));
let mirrorDeps: MirrorServiceDeps;
let rendererDb: NativeBinding;
let chunkOwner: DriveTokenOwner;
const handoff = vi.hoisted(() => vi.fn());
const setWakeupConnected = vi.hoisted(() => vi.fn());
const appListeners: Record<string, Array<(...args: unknown[]) => void>> = {};
const mamOwner = vi.hoisted(() => ({
  start: vi.fn(),
  pause: vi.fn(),
  resume: vi.fn(),
  stop: vi.fn(),
}));
// Astra desktop-drive-bridge-unconfined r2 item 1: the composition root calls
// the trusted-policy seam on the REAL binding surface — the mock carries the
// (now required) driveSetConfinement member so the wiring can be asserted.
const enrollment = new Map<string, string>();
const nativeBindingMock = vi.hoisted(() => ({
  driveSetConfinement: vi.fn(),
  dbExec: vi.fn<NativeBinding["dbExec"]>(() => 1),
  attachmentCacheOffset: vi.fn(() => 1),
  attachmentCacheAppend: vi.fn(() => 3),
  secureStoreGet: (key: string) => enrollment.get(key) ?? null,
  secureStoreSet: (key: string, value: string) => enrollment.set(key, value),
  mamClearWiped: vi.fn(), mamStoreDeviceId: vi.fn(), mamIsWiped: () => false,
}));

vi.mock("electron", () => {
  class BrowserWindowMock {
    webContents = {
      mainFrame: { url: "", detached: false },
      isDestroyed: () => false,
      getURL: (): string => this.webContents.mainFrame.url,
      on: vi.fn(),
    };
    close = vi.fn();
    once(_event: "closed", listener: () => void) { this.close.mockImplementation(listener); }
    constructor(readonly options: Electron.BrowserWindowConstructorOptions) { activeWindow = this; }
    loadFile = loadedFile;
    loadURL = vi.fn();
    static getAllWindows = vi.fn(() => [] as unknown[]);
  }
  return {
    app: {
      get isPackaged() { return false; },
      whenReady: () => Promise.resolve(),
      on: vi.fn((event: string, cb: (...args: unknown[]) => void) => {
        (appListeners[event] ??= []).push(cb);
      }),
      getPath: () => "/tmp/setjoin-electron-test",
      getLocale: () => "en",
      quit: vi.fn(),
    },
    BrowserWindow: BrowserWindowMock,
    Menu: { buildFromTemplate: (items: Electron.MenuItemConstructorOptions[]) => items },
    Notification: class {
      show(): void {}
    },
    Tray: class {
      setToolTip = tray.setToolTip;
      setContextMenu = tray.setContextMenu;
    },
    dialog: {
      showOpenDialog: vi.fn(async () => ({ canceled: true, filePaths: [] })),
    },
    nativeImage: { createEmpty: () => ({}) },
    session: {
      defaultSession: {
        cookies: { get: vi.fn() }, fetch: vi.fn(),
        clearStorageData: vi.fn(async () => {}),
        clearCache: vi.fn(async () => {}),
      },
    },
    shell: { openPath: vi.fn(), openExternal: vi.fn(async () => {}) },
    ipcMain: { handle: vi.fn(), removeHandler: vi.fn() },
  };
});

vi.mock("./native", () => ({ loadNativeBinding: () => nativeBindingMock }));
vi.mock("./handlers/vault", () => ({
  makeVaultHandlers: () => ({ vault_open: () => {} }),
}));
vi.mock("./handlers/securestore", () => ({
  makeSecureStoreHandlers: () => ({ secure_store_get: () => {} }),
}));
vi.mock("./handlers/db", () => ({
  makeDbHandlers: (native: NativeBinding) => {
    rendererDb = native;
    return { db_open: () => {} };
  },
}));
vi.mock("./handlers/drive", () => ({
  makeDriveHandlers: (_native: unknown, _policy: unknown, owner: DriveTokenOwner) => {
    chunkOwner = owner;
    return { drive_import_file: () => {} };
  },
}));
vi.mock("./handlers/os", () => ({
  makeOsHandlers: () => ({ notify: () => {} }),
}));
vi.mock("./mamLifecycleOwner", () => ({
  DEFAULT_MAM_ROLLOUT_MODE: "off",
  MamLifecycleOwner: class {
    start = mamOwner.start;
    pause = mamOwner.pause;
    resume = mamOwner.resume;
    stop = mamOwner.stop;
  },
}));
vi.mock("./security/session-lockdown", () => ({
  applySessionLockdown: () => vi.fn(),
}));
// Keep the real tray strings and locale selection without loading a native watcher.
vi.mock("@parcel/watcher", () => ({}));
vi.mock("./drive/service", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./drive/service")>()),
  MirrorService: class {
    constructor(deps: MirrorServiceDeps) { mirrorDeps = deps; }
    activeRoots() { return []; }
    isRunning(): boolean {
      return false;
    }
    stop(): Promise<void> {
      return Promise.resolve();
    }
    setPaused(): void {}
    setWakeupConnected = setWakeupConnected;
  },
  makeDriveMirrorHandlers: () => ({
    drive_mirror_status: () => {},
    drive_mirror_configure: async () => {},
    drive_mirror_refresh_token: handoff,
  }),
}));

/** Flush the microtask queue so `app.whenReady().then(...)` has run. */
async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

describe("main.ts IPC registration on macOS reactivation (C6)", () => {
  it("registers handlers once and does not throw when activate re-fires with zero windows", async () => {
    vi.resetModules();
    for (const key of Object.keys(appListeners)) delete appListeners[key];

    await import("./main");
    await flushMicrotasks();

    const { app, BrowserWindow, ipcMain } = await import("electron");
    const activateCb = (appListeners.activate ?? [])[0];
    expect(activateCb).toBeTypeOf("function");
    expect(app.on).toHaveBeenCalled();

    // Simulate the real macOS flow: user closes every window, then clicks
    // the dock icon — activate fires with getAllWindows() === [].
    (BrowserWindow.getAllWindows as unknown as Mock).mockReturnValue([]);

    const registrations = vi.mocked(ipcMain.handle).mock.calls.length;
    activeWindow.close();
    // Pre-fix this threw "duplicate IPC channel registration: vault_open"
    // on the very first reactivation; assert it survives two.
    expect(() => activateCb()).not.toThrow();
    expect(() => activateCb()).not.toThrow();
    expect(mamOwner.start).toHaveBeenCalledTimes(1);
    expect(ipcMain.handle).toHaveBeenCalledTimes(registrations);

    (appListeners["browser-window-blur"] ?? [])[0]?.();
    (appListeners["browser-window-focus"] ?? [])[0]?.();
    expect(mamOwner.pause).toHaveBeenCalledTimes(1);
    expect(mamOwner.resume).toHaveBeenCalledTimes(1);

    const { ipcSenderSignal } = await import("./ipc");
    expect(ipcSenderSignal().aborted).toBe(false);
    activeWindow.close();
    const beforeQuit = appListeners["before-quit"][0];
    const pending = { preventDefault: vi.fn() };
    beforeQuit(pending);
    activateCb();
    expect(() => ipcSenderSignal()).toThrow("ipc: sender retired");
    beforeQuit(pending);
    expect(pending.preventDefault).toHaveBeenCalledTimes(2);
    expect(app.quit).not.toHaveBeenCalled();
    await flushMicrotasks();
    expect(app.quit).toHaveBeenCalledOnce();
    const ready = { preventDefault: vi.fn() };
    beforeQuit(ready);
    expect(ready.preventDefault).not.toHaveBeenCalled();
    expect(mamOwner.stop).toHaveBeenCalledTimes(1);
    appListeners["will-quit"][0]();
    expect(ipcMain.removeHandler).toHaveBeenCalledTimes(registrations);
  });
});

it("retires IPC started during navigation and restores Drive polling on document commit", async () => {
  vi.resetModules();
  await import("./main");
  await flushMicrotasks();
  const { ipcSenderSignal } = await import("./ipc");
  const listeners = activeWindow.webContents.on.mock.calls;
  const start = listeners.find(([name]) => name === "did-start-navigation")![1];
  const commit = listeners.find(([name]) => name === "did-navigate")![1];
  setWakeupConnected.mockClear();
  const original = ipcSenderSignal();
  expect(mirrorDeps.officeSenderSignal?.()).toBe(original);
  start({ isMainFrame: true, isSameDocument: true });
  start({ isMainFrame: false, isSameDocument: false });
  expect(original.aborted).toBe(false);
  start({ isMainFrame: true, isSameDocument: false });
  expect(original.aborted).toBe(true);
  const outgoing = ipcSenderSignal();
  expect(setWakeupConnected).not.toHaveBeenCalled();
  commit();
  expect(outgoing.aborted).toBe(true);
  expect(ipcSenderSignal().aborted).toBe(false);
  expect(mirrorDeps.officeSenderSignal?.()).toBe(ipcSenderSignal());
  expect(setWakeupConnected).toHaveBeenCalledExactlyOnceWith(false);
});

it("reports Drive folder open failures without forwarding OS details", async () => {
  vi.resetModules();
  await import("./main");
  await flushMicrotasks();
  const { shell } = await import("electron");
  const open = vi.mocked(shell.openPath);
  open.mockResolvedValueOnce("OS detail").mockRejectedValueOnce(new Error("OS detail")).mockResolvedValueOnce("");
  await expect(mirrorDeps.openPath("folder")).rejects.toThrow(/^Drive folder could not be opened$/);
  await expect(mirrorDeps.openPath("folder")).rejects.toThrow(/^Drive folder could not be opened$/);
  await expect(mirrorDeps.openPath("folder")).resolves.toBeUndefined();
  expect(open.mock.calls).toEqual([["folder"], ["folder"], ["folder"]]);
});

// Astra desktop-drive-bridge-unconfined r2 item 1: production composition of
// the drive confinement binding. The r1 wiring called the seam through an
// optional projection (`confinementCapable.driveSetConfinement?.(...)`),
// which can never supply a missing native export — a packaged app would run
// every chunk transfer against the native fail-closed floor. Both tests below
// pin the REQUIRED wiring: the call is direct on the binding, and the real
// composition root actually invokes it at mirror construction.
describe("main.ts drive confinement composition (Astra r2 item 1)", () => {
  it("reserves Drive mirror writes for the main-process binding", async () => {
    vi.resetModules();
    nativeBindingMock.dbExec.mockClear();
    await import("./main");
    await flushMicrotasks();

    const sql = "INSERT INTO dc_mirror (rel_path) VALUES (?)";
    const params = '["file.txt"]';
    const mirrorParams = '{"mirror":["file.txt"]}';
    mirrorDeps.native.dbExec("drive", sql, params);
    expect(nativeBindingMock.dbExec).toHaveBeenLastCalledWith("drive", sql, mirrorParams);
    rendererDb.dbExec("drive", sql, params);
    expect(nativeBindingMock.dbExec).toHaveBeenLastCalledWith("drive", sql, params);
    expect(() => rendererDb.dbExec("drive", sql, mirrorParams)).toThrow(/array/);
    expect(nativeBindingMock.dbExec).toHaveBeenCalledTimes(2);
  });

  it("uses only tokens accepted by the mirror for the admitted chunk origin", async () => {
    vi.resetModules();
    const origin = "https://drive.example.test";
    vi.stubEnv("ELECTRON_DEV_SERVER_URL", origin);
    const wire = vi.fn(async () => Response.json({ token: "superseded" }));
    vi.stubGlobal("fetch", wire);
    const { ipcMain } = await import("electron");
    vi.mocked(ipcMain.handle).mockClear();
    try {
      await import("./main");
      await flushMicrotasks();
      const invoke = (channel: string, ...args: unknown[]) => {
        const handler = vi.mocked(ipcMain.handle).mock.calls.find(([name]) => name === channel)?.[1];
        if (!handler) throw new Error("missing IPC handler " + channel);
        return handler(senderEvent(origin), ...args);
      };
      const bridge = buildBridge(invoke).driveMirror;
      mirrorDeps.onTokenChange?.(origin, "unbound");
      await expect(bridge.configure({ serverOrigin: "https://other.example", spaces: [] }))
        .rejects.toThrow(/Untrusted Drive origin/);
      await bridge.configure({ serverOrigin: origin, spaces: [] });
      expect(await chunkOwner.getBearer()).toBeNull();

      let finish!: () => void;
      handoff.mockImplementationOnce(() => new Promise<void>((resolve) => { finish = resolve; }));
      const pending = bridge.refreshToken("first", new Date(Date.now() + 60_000).toISOString());
      mirrorDeps.onTokenChange?.(origin, "fresh");
      finish();
      await pending;
      expect(await chunkOwner.getBearer()).toBe("fresh");
      const url = origin + "/api/drive/native-token";
      const res = await mirrorDeps.fetchFn(url, { method: "POST" });
      expect(wire).toHaveBeenCalledExactlyOnceWith(url, { method: "POST", redirect: "error" });
      expect(await res.json()).toEqual({ token: "superseded" });
      expect(await chunkOwner.getBearer()).toBe("fresh");
      mirrorDeps.onTokenChange?.("https://other.example.test", "unrelated");
      expect(await chunkOwner.getBearer()).toBe("fresh");
      mirrorDeps.onTokenChange?.(origin, null);
      expect(await chunkOwner.getBearer()).toBeNull();
    } finally {
      vi.unstubAllGlobals();
      vi.unstubAllEnvs();
    }
  });

  it("installs the trusted policy natively through the required driveSetConfinement seam", async () => {
    vi.resetModules();
    for (const key of Object.keys(appListeners)) delete appListeners[key];
    nativeBindingMock.driveSetConfinement.mockClear();

    await import("./main");
    await flushMicrotasks();

    // Mirror construction widens the shell policy and forwards it to the
    // offline-core floor natively (import roots only — the server origin is
    // admitted later, post-validation, via drive_mirror_configure).
    expect(nativeBindingMock.driveSetConfinement).toHaveBeenCalledTimes(1);
    expect(nativeBindingMock.driveSetConfinement).toHaveBeenCalledWith(
      process.platform === "win32" ? [] : ["/tmp/setjoin-electron-test/setjoin Drive"],
      [],
    );
  });

  it("wires the seam non-optionally (no `?.` projection on the required member)", () => {
    const source = fs.readFileSync(
      fileURLToPath(new URL("./main.ts", import.meta.url)),
      "utf8",
    );
    expect(source).toMatch(/native\.driveSetConfinement\(/);
    expect(source).not.toMatch(/driveSetConfinement\s*\?\./);
    expect(source).not.toContain("confinementCapable");
  });
});

it("pairs the bundled file sender with the enrolled HTTPS gateway for both transfer requests", async () => {
  vi.resetModules();
  const { app, ipcMain, session } = await import("electron");
  const resources = Object.getOwnPropertyDescriptor(process, "resourcesPath");
  Object.defineProperty(process, "resourcesPath", { configurable: true, value: "/packaged/resources" });
  vi.spyOn(app, "isPackaged", "get").mockReturnValue(true);
  const origin = "https://gateway.example:9443";
  vi.stubEnv("SETJOIN_GATEWAY_ORIGIN", origin);
  vi.stubEnv("ELECTRON_DEV_SERVER_URL", "https://ignored.example");
  vi.mocked(ipcMain.handle).mockClear();
  enrollment.clear();
  try {
    await import("./main");
    await flushMicrotasks();
    const entry = join(process.resourcesPath, "webmail", "index.html");
    const entryUrl = pathToFileURL(entry).href;
    expect(loadedFile).toHaveBeenCalledWith(entry);
    expect(activeWindow.options.webPreferences).toMatchObject({
      contextIsolation: true, nodeIntegration: false, sandbox: true,
      additionalArguments: ["--setjoin-app-origin=" + entryUrl],
    });
    const dispatch = (sender: string, channel: string, ...args: unknown[]) => {
      const handler = vi.mocked(ipcMain.handle).mock.calls.find(([name]) => name === channel)?.[1];
      if (!handler) throw new Error("missing IPC handler " + channel);
      return handler(senderEvent(sender), ...args);
    };
    const invoke = (channel: string, ...args: unknown[]) => dispatch(entryUrl, channel, ...args);
    for (const operation of ["write_begin","write_chunk","write_commit","write_abort","read_open","read_chunk","read_close","ref","unref"]) {
      expect(() => invoke("recovery_blob_" + operation)).toThrow(/missing IPC handler/);
    }
    const transfer = buildBridge(invoke).attachmentTransfer;
    await expect(dispatch(entryUrl + ".other", "attachment_transfer_context")).rejects.toThrow(/sender origin/);
    await expect(dispatch("https://ignored.example", "attachment_transfer_context")).rejects.toThrow(/sender origin/);
    await expect(transfer.context()).rejects.toThrow(/enrollment/);
    await expect(invoke("mam_enroll", "https://ignored.example", 5, "fixture")).rejects.toThrow(/gateway origin/);
    expect(enrollment.size).toBe(0);
    await invoke("mam_enroll", origin, 5, "fixture-secret");
    const sha = "a".repeat(64);
    const etag = '"' + sha + '"';
    const path = "/mail-attachment/" + sha;
    const range = { accountId: "7", sha, size: 4, start: 1, length: 2 };
    const id = crypto.randomUUID();
    const cookie = { value: "native-session" } as Electron.Cookie;
    vi.mocked(session.defaultSession.cookies.get).mockResolvedValue([cookie]);
    const context = await transfer.context();
    expect(context).toEqual({ origin, ath: createHash("sha256").update(cookie.value).digest("base64url") });
    const mintUrl = origin + "/api/mail/attachment-transfer-token";
    expect(session.defaultSession.cookies.get).toHaveBeenCalledWith({ name: "access_token", url: mintUrl });
    const wire = vi.mocked(session.defaultSession.fetch);
    wire.mockReset();
    await expect(transfer.read(id, "https://other.example", range)).rejects.toThrow(/server changed/);
    await expect(dispatch("https://other.example", "attachment_transfer_read", id, origin, range)).rejects.toThrow(/sender origin/);
    expect(wire).not.toHaveBeenCalled();
    const minted = { token: "scoped", path, sha256: sha, etag, size: "4" };
    wire.mockResolvedValueOnce(Response.json({ ...minted, path: "/wrong" }));
    await expect(transfer.read(id, origin, range)).rejects.toThrow(/binding/);
    expect(wire).toHaveBeenCalledTimes(1);
    wire.mockClear();
    wire.mockResolvedValueOnce(Response.json(minted)).mockResolvedValueOnce(
      new Response(new Uint8Array([1, 2]), { status: 206, headers: { ETag: etag, "Content-Range": "bytes 1-2/4" } }),
    );
    await expect(transfer.read(id, origin, range, "signed-mint-proof")).resolves.toEqual(new Uint8Array([1, 2]));
    const [[mint, mintInit], [get, getInit]] = wire.mock.calls;
    expect(mint).toBe(mintUrl);
    expect(mintInit).toMatchObject({ method: "POST", redirect: "error", credentials: "include" });
    expect(new Headers(mintInit?.headers).get("DPoP")).toBe("signed-mint-proof");
    expect(get).toBe(origin + path);
    expect(getInit).toMatchObject({ redirect: "error", credentials: "omit", cache: "no-store" });
    expect(Object.fromEntries(new Headers(getInit?.headers))).toEqual({
      authorization: "Bearer scoped", "if-range": etag, range: "bytes=1-2",
    });
    // ARCH-042 #777. The only cache write input is a one-use request ID.
    // Even the bundled renderer cannot supply arbitrary bytes to the host.
    const cache = buildBridge(invoke).attachmentCache;
    await expect(cache.offset(sha, 4)).resolves.toBe(1);
    await expect(cache.commit(id)).rejects.toThrow(/staged/);
    await expect(cache.stage(id, origin, {...range, length: 262145}, "proof")).rejects.toThrow(/invalid/);
    await expect(cache.stage(id, "https://other.example", range, "proof")).rejects.toThrow(/server changed/);
    await expect(dispatch("https://other.example", "attachment_cache_stage", id, origin, range)).rejects.toThrow(/sender origin/);
    expect(nativeBindingMock.attachmentCacheAppend).not.toHaveBeenCalled();

    const stage = async () => {
      wire.mockResolvedValueOnce(Response.json(minted)).mockResolvedValueOnce(
        new Response(new Uint8Array([1, 2]), { status: 206, headers: { ETag: etag, "Content-Range": "bytes 1-2/4" } }),
      );
      await cache.stage(id, origin, range, "proof");
    };
    await stage();
    await transfer.cancel(id);
    await expect(cache.commit(id)).rejects.toThrow(/staged/);
    await stage();
    vi.mocked(session.defaultSession.cookies.get).mockResolvedValueOnce([{ value: "another-session" } as Electron.Cookie]);
    await expect(cache.commit(id)).rejects.toThrow(/session changed/);
    await expect(cache.commit(id)).rejects.toThrow(/staged/);
    expect(nativeBindingMock.attachmentCacheAppend).not.toHaveBeenCalled();
    const competingId = crypto.randomUUID();
    wire.mockClear();
    const pendingStage = stage();
    await expect(cache.stage(competingId, origin, range, "proof")).rejects.toThrow("attachment cache busy");
    await pendingStage;
    await expect(cache.stage(competingId, origin, range, "proof")).rejects.toThrow("attachment cache busy");
    expect(wire).toHaveBeenCalledTimes(2);
    await expect(cache.commit(competingId)).rejects.toThrow(/staged/);
    await expect(cache.commit(id)).resolves.toBe(3);
    expect(nativeBindingMock.attachmentCacheAppend).toHaveBeenCalledExactlyOnceWith(sha, 4, 1, Buffer.from([1, 2]));
    await expect(cache.commit(id)).rejects.toThrow(/staged/);

    let running!: AbortSignal;
    wire.mockImplementationOnce((_url, init) => new Promise((_resolve, reject) => {
      running = init!.signal!;
      running.addEventListener("abort", () => reject(running.reason));
    }));
    const cancelled = transfer.read(id, origin, range);
    await transfer.cancel(id);
    await expect(cancelled).rejects.toThrow();
    expect(running.aborted).toBe(true);

    wire.mockImplementationOnce((_url, init) => new Promise((_resolve, reject) => {
      running = init!.signal!;
      running.addEventListener("abort", () => reject(running.reason));
    }));
    const closing = transfer.read(id, origin, range);
    activeWindow.close();
    expect(running.aborted).toBe(true);
    await expect(closing).rejects.toThrow();
    await expect(transfer.context()).rejects.toThrow(/sender origin/);
  } finally {
    if (resources) Object.defineProperty(process, "resourcesPath", resources);
    else Reflect.deleteProperty(process, "resourcesPath");
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  }
});

it.each([
  {
    locale: "fr-CA", language: "en", off: "Drive: not syncing", initial: "Drive: not synced yet",
    locked: "Drive: unlock to sync", expired: "Drive: waiting for sign-in",
    blocked: "Drive: sync blocked", pending: "Drive: changes pending",
  },
  {
    locale: "de-AT", language: "de", off: "Drive: keine Synchronisierung", initial: "Drive: noch nicht synchronisiert",
    locked: "Drive: zum Synchronisieren entsperren", expired: "Drive: Anmeldung ausstehend",
    blocked: "Drive: Synchronisierung blockiert", pending: "Drive: ausstehende Änderungen",
  },
  {
    locale: "zh-Hans", language: "zh", off: "Drive：同步未启动", initial: "Drive：尚未同步",
    locked: "Drive：解锁以同步", expired: "Drive：等待登录",
    blocked: "Drive：同步受阻", pending: "Drive：有更改待同步",
  },
] as const)("updates both Drive tray labels as spaces change ($locale)", async (copy) => {
  vi.resetModules();
  const { app } = await import("electron");
  const { TRAY_STRINGS } = await import("./drive/service");
  const strings = TRAY_STRINGS[copy.language];
  const check = (label: string) => {
    expect(tray.setToolTip).toHaveBeenLastCalledWith(label);
    expect(tray.setContextMenu.mock.lastCall?.[0][0]).toEqual({ label, enabled: false });
  };
  const idle: DriveMirrorSpaceStatus = {
    spaceId: 1, name: "Team", state: "idle", lastSyncMs: 1000, pendingUploads: 0, issues: 0,
  };
  const syncing: DriveMirrorSpaceStatus = { ...idle, spaceId: 2, state: "syncing" };
  tray.setToolTip.mockClear();
  tray.setContextMenu.mockClear();
  const locale = vi.spyOn(app, "getLocale").mockReturnValue(copy.locale);
  try {
    await import("./main");
    await flushMicrotasks();
    check(copy.off);
    const update = (perSpace: DriveMirrorSpaceStatus[], paused = false) => {
      mirrorDeps.onStateChange?.({ running: !paused, paused, perSpace, issues: [] });
    };
    update([{ ...idle, lastSyncMs: null }]);
    check(copy.initial);
    // A failed wakeup followed by withdrawing approval leaves no active mirror
    // to refresh the label, even though the space is still selected.
    update([{ ...idle, state: "error", lastSyncMs: null }]);
    check(strings.error);
    update([{ ...idle, state: "policy-blocked", lastSyncMs: null, unmanagedAclRiskAccepted: false }]);
    check(copy.blocked);
    update([]);
    check(copy.off);
    mirrorDeps.onStateChange?.({
      running: false, paused: false, perSpace: [{ ...idle, state: "vault-locked" }], issues: [],
    });
    check(copy.locked);
    // Polling can confirm loss of one space while the member remains signed in.
    const detached: DriveMirrorSpaceStatus = {
      spaceId: 1, name: "space-1", state: "policy-blocked", lastSyncMs: null,
      pendingUploads: 0, issues: 0, aclMode: "acl", unmanagedAclRiskAccepted: false,
    };
    update([idle]);
    check(strings.idle);
    update([detached]);
    check(copy.blocked);
    update([syncing, detached]);
    check(copy.blocked);
    update([syncing, { ...idle, state: "auth-expired" }]);
    check(copy.expired);
    update([{ ...idle, state: "policy-blocked" }, syncing]);
    check(copy.blocked);
    update([syncing, { ...idle, state: "error" }]);
    check(strings.error);
    update([idle, syncing], true);
    check(strings.paused);
    expect(tray.setContextMenu.mock.lastCall?.[0]).toContainEqual(expect.objectContaining({ label: strings.resume }));
    update([{ ...idle, pendingUploads: 1 }]);
    check(copy.pending);
    // A delete-only retry in the second space uses the same counter as an upload.
    const second = { ...idle, spaceId: 2, name: "Two" };
    update([idle, { ...second, pendingUploads: 1 }]);
    check(copy.pending);
    update([idle, second]);
    check(strings.idle);
    update([idle, syncing]);
    check(strings.syncing);
    update([idle]);
    check(strings.idle);
    update([]);
    check(copy.off);
  } finally {
    locale.mockRestore();
    for (const key of Object.keys(appListeners)) delete appListeners[key];
    vi.clearAllMocks();
  }
});
