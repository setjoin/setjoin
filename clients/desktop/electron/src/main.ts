//! Electron main process — composition root. Creates the hardened BrowserWindow,
//! loads the webmail SPA, loads the native binding, wires every IPC handler
//! through the single origin-gated `registerHandler` wrapper, and applies session
//! lockdown. Mostly not unit-tested (it is the wiring); the pieces it composes
//! are. The one exception is `main.test.ts`, which pins the macOS-reactivation
//! IPC-registration-once invariant (C6, 2026-07-11 codebase review) since that
//! bug lived in the wiring itself, not in any composed piece.

import {
	app,
	BrowserWindow,
	Menu,
	Notification,
	Tray,
	dialog,
	nativeImage,
	session,
	shell,
} from "electron";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import type { DriveMirrorStatus } from "../../../../webmail/src/lib/native/types.js";
import { SqlMirrorIndex } from "../../../../webmail/src/lib/drive/sync/schema.js";
import { bindIpcSender, disposeIpc, ipcSenderSignal, registerHandlers } from "./ipc";
import { APP_ORIGIN_ARGUMENT, isSenderAllowed } from "./security/ipc-origin";
import { WindowsRoots } from "./drive/windowsRoot";
import { rootDialogs, spacePickerLabel } from "./drive/rootDialogs";
import { packagedDriveChoices } from "./drive/packagedDrive";
import { loadNativeBinding } from "./native";
import type { NativeBinding } from "./native";
import { makeVaultHandlers } from "./handlers/vault";
import { makeSecureStoreHandlers } from "./handlers/securestore";
import { appKeyDbFile, makeDbHandlers } from "./handlers/db";
import type { HandlerMap } from "./handlers/db";
import { makeDriveHandlers } from "./handlers/drive";
import type { DriveConfinement, DriveTokenOwner } from "./handlers/drive";
import { makeAttachmentTransferHandlers } from "./handlers/attachmentTransfer";
import { makeOsHandlers } from "./handlers/os";
import { enrolledGatewayOrigin, makeMamHandlers } from "./mam";
import { DEFAULT_MAM_ROLLOUT_MODE, MamLifecycleOwner } from "./mamLifecycleOwner";
import { applySessionLockdown } from "./security/session-lockdown";
import {
	MirrorService,
	TRAY_STRINGS,
	makeDriveMirrorHandlers,
	normalizeLocale,
	type TrayLocale,
} from "./drive/service";
import { createLocalOfficeLauncher } from "./office/local";
import { DEFAULT_MEET_LOCAL_RECORDING_ROLLOUT_MODE } from "./meet/rollout";
import { makeElectronPreflightDeps } from "./meet/electronDeps";
import { makeFetchMeetTransport, makeMeetLocalCaptureHandlers } from "./meet/localCapture";
// ── Drive P2 tray (module-scope: shared across window-all-closed/before-quit,
// and rebuilt in place rather than per-window since sync keeps running with
// every window closed — arch D5/D6) ─────────────────────────────────────────
let mirrorService: MirrorService | undefined;
let tray: Tray | undefined;
let trayLocale: TrayLocale = "en";
let mirrorBaseDir = "";
let pickDriveSpace: (() => void) | undefined;

// ── Drive P3 trusted wiring (deep-scan package desktop-drive-bridge-──────────
// unconfined, Astra items 3/4 + r2 items 1/4: "Preserve the empty fail-closed
// fallback, but complete the trusted wiring"). The composition root owns:
//   - the byte-plane CONFINEMENT (trusted mirror membership + configured
//     server origin), consulted per IPC call via the provider below — the
//     server origin is ADMITTED only after the underlying drive_mirror_configure
//     handler accepted the configuration AND the endpoint passed trusted
//     validation (r2 item 4): renderer input never widens the policy directly;
//   - the chunk-transfer BEARER (token-owner pattern, C3/C14/C15): the token
//     the renderer mints arrives via drive_mirror_refresh_token and is kept
//     alive by MirrorService's native-token renewals. Only accepted changes
//     reach onTokenChange below. The bearer's LIFETIME is bound to the
//     admitted origin (r2 item 4): the owner only vouches for a token minted
//     for the currently-admitted origin, so a re-configuration never sends the
//     previous origin's bearer to the new one. Renderer-supplied bearers are
//     ignored by the handlers; with no matching owner token they fail closed.
let driveTokenValue: string | null = null;
/** The origin `driveTokenValue` was minted for — empty when no bound token is
 * held. getBearer() vouches only for a same-origin pair (fail-closed). */
let driveTokenOrigin = "";
let driveServerOrigin = "";
let driveConfinement: DriveConfinement = { importRoots: [], approvedOrigins: [] };
let driveIndex: SqlMirrorIndex | null = null;

const driveTokenOwner: DriveTokenOwner = {
	getBearer: async () =>
		driveTokenValue !== null && driveTokenOrigin !== "" && driveTokenOrigin === driveServerOrigin
			? driveTokenValue
			: null,
};

// Only the main-process mirror can send offline-core's mirror parameter object.
// Reject non-array IPC parameters before crossing the shared dbExec binding.
function sqlBinding(native: NativeBinding, caller: "renderer" | "mirror"): NativeBinding {
	return {
		...native,
		dbExec(appKey, sql, paramsJson) {
			if (appKey !== "drive") return native.dbExec(appKey, sql, paramsJson);
			const params: unknown = JSON.parse(paramsJson);
			if (!Array.isArray(params)) throw new Error("Drive SQL parameters must be an array");
			const args = caller === "mirror" ? JSON.stringify({ mirror: params }) : paramsJson;
			return native.dbExec(appKey, sql, args);
		},
	};
}

/** Lazily open the same drive metadata store MirrorService uses and wrap it
 * in the shared mirror index (dc_*), so the membership checker consults the
 * authoritative disk index. Locked/failed opens deny (fail-closed). */
function driveMetadataIndex(native: NativeBinding, userDataDir: string): SqlMirrorIndex | null {
	if (driveIndex) return driveIndex;
	try {
		native.dbOpen(path.join(userDataDir, appKeyDbFile("drive")), "drive", "standard");
		// Mirrors service.ts's nativeDbLike glue (private there; one tiny adapter).
		const db = sqlBinding(native, "mirror");
		driveIndex = new SqlMirrorIndex({
			exec: async (sql, params = []) => db.dbExec("drive", sql, JSON.stringify(params)),
			query: async (sql, params = []) =>
				JSON.parse(native.dbQuery("drive", sql, JSON.stringify(params))) as never,
		});
		return driveIndex;
	} catch {
		return null; // vault locked or store unavailable → nothing is registered
	}
}

/** Trusted mirror-INDEX membership (Astra item 1): true only when the file
 * resolves inside some actively-mirrored space's root at a registered
 * dc_mirror rel_path. Realpath on both sides keeps legal ancestor symlinks
 * working and rejects escapes; any store/index/status failure denies. */
async function isTrustedMirrorFile(
	native: NativeBinding,
	userDataDir: string,
	srcPath: string,
): Promise<boolean> {
	let real: string;
	try {
		real = fs.realpathSync(srcPath);
	} catch {
		return false;
	}
	const index = driveMetadataIndex(native, userDataDir);
	if (!index || !mirrorService) return false;
	let perSpace: DriveMirrorStatus["perSpace"];
	try {
		perSpace = (await mirrorService.status()).perSpace;
	} catch {
		return false;
	}
	for (const space of perSpace) {
		// Only spaces the mirror actively serves can vouch for a file.
		if (
			space.state === "vault-locked" ||
			space.state === "auth-expired" ||
			space.state === "policy-blocked"
		) {
			continue;
		}
		const root = mirrorService.activeRoot(space.spaceId);
		if (!root) continue;
		let rootReal: string;
		try {
			rootReal = fs.realpathSync(root);
		} catch {
			continue; // space not on disk (yet) → approves nothing
		}
		const rel = path.relative(rootReal, real);
		if (rel === "" || rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
			continue;
		}
		try {
			if (await index.findByPathCI(space.spaceId, rel.split(path.sep).join("/"))) {
				return true;
			}
		} catch {
			return false; // store vanished mid-check → deny
		}
	}
	return false;
}

/** Install the current trusted confinement on the byte-plane handlers. Called
 * at mirror construction and again whenever a server origin is admitted
 * (drive_mirror_configure, post-validation). */
function widenDriveConfinement(native: NativeBinding, userDataDir: string): void {
	driveConfinement = {
		importRoots: process.platform === "win32"
			? (mirrorService?.activeRoots() ?? [])
			: mirrorBaseDir ? [mirrorBaseDir] : [],
		approvedOrigins: driveServerOrigin ? [driveServerOrigin] : [],
		isTrustedMirrorFile: (srcPath) => isTrustedMirrorFile(native, userDataDir, srcPath),
	};
	// Defense-in-depth forwarding to the offline-core floor (drive.rs): install
	// the same trusted policy natively so both native bindings inherit it.
	// Astra r2 item 1: `driveSetConfinement` is a REQUIRED member of the
	// binding contract (native_impl.rs exports it in both napi twins) — the
	// call is direct, never an optional projection, so a packaged app cannot
	// silently run against the native fail-closed floor while the shell policy
	// looks wide.
	try {
		native.driveSetConfinement(driveConfinement.importRoots.slice(), [
			...driveConfinement.approvedOrigins,
		]);
	} catch (err) {
		console.error("drive: native confinement install failed", err);
	}
}

/** Validate a configured server endpoint into an ADMITTABLE origin (Astra r2
 * item 4). The endpoint is admitted only in origin form: an absolute http(s)
 * URL with no userinfo, no path/query/hash, and — mirroring the native
 * transport floor — cleartext http only for loopback hosts. Returns the
 * normalized origin, or null when the shape is not admissible (the previous
 * admitted origin then stays in force; nothing is widened). */
function parseTrustedServerOrigin(input: unknown): string | null {
	if (typeof input !== "string" || input === "") return null;
	let parsed: URL;
	try {
		parsed = new URL(input);
	} catch {
		return null;
	}
	if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
	if (parsed.username !== "" || parsed.password !== "") return null;
	if (parsed.pathname !== "/" && parsed.pathname !== "") return null;
	if (parsed.search !== "" || parsed.hash !== "") return null;
	if (parsed.hostname === "") return null;
	if (
		parsed.protocol === "http:" &&
		!["127.0.0.1", "::1", "localhost"].includes(parsed.hostname) &&
		!parsed.hostname.endsWith(".localhost")
	) {
		return null; // cleartext http is loopback-only (the bearer must not leak)
	}
	return parsed.origin;
}

/** Publish a configured server endpoint into the trusted policy — but ONLY
 * after validation (Astra r2 item 4): the renderer never widens the policy
 * directly. Admitting a DIFFERENT origin retires the previous bearer (its
 * lifetime was bound to the old origin); a rejected shape leaves both the
 * policy and the token binding untouched. */
function admitConfiguredDriveOrigin(
	native: NativeBinding,
	userDataDir: string,
	cfg: unknown,
): void {
	const parsed = cfg as { serverOrigin?: unknown } | null;
	const admitted = parseTrustedServerOrigin(parsed?.serverOrigin);
	if (admitted === null) return;
	if (admitted !== driveServerOrigin) {
		// Token lifetime is bound to the admitted origin: do not retain the
		// previous origin's bearer for the new one.
		driveTokenValue = null;
		driveTokenOrigin = "";
		driveServerOrigin = admitted;
		widenDriveConfinement(native, userDataDir);
	}
}

// IPC handlers are process-wide singletons — ipc.ts's registeredChannels set
// throws on re-registration (by design, to catch copy-paste collisions).
// Both the tray and macOS activation can recreate the window, so handlers
// register once per process (C6, 2026-07-11 codebase review). currentWindow
// tracks the live window for handlers (pickFilePath's dialog parent) that need
// "whichever window is open now" — the window live when handlers were first
// registered may since have closed.
let ipcHandlersRegistered = false;
let currentWindow: BrowserWindow | undefined;
let mamLifecycleOwner: MamLifecycleOwner | undefined;

const trayLabels = {
	en: {
		openWebmail: "Open Webmail",
		off: "Drive: not syncing",
		vaultLocked: "Drive: unlock to sync",
		authExpired: "Drive: waiting for sign-in",
		policyBlocked: "Drive: sync blocked",
		pending: "Drive: changes pending",
		initial: "Drive: not synced yet",
	},
	de: {
		openWebmail: "Webmail öffnen",
		off: "Drive: keine Synchronisierung",
		vaultLocked: "Drive: zum Synchronisieren entsperren",
		authExpired: "Drive: Anmeldung ausstehend",
		policyBlocked: "Drive: Synchronisierung blockiert",
		pending: "Drive: ausstehende Änderungen",
		initial: "Drive: noch nicht synchronisiert",
	},
	zh: {
		openWebmail: "打开网页版邮箱",
		off: "Drive：同步未启动",
		vaultLocked: "Drive：解锁以同步",
		authExpired: "Drive：等待登录",
		policyBlocked: "Drive：同步受阻",
		pending: "Drive：有更改待同步",
		initial: "Drive：尚未同步",
	},
};

function openWebmail(): void {
	if (mirrorShutdown) return;
	const win = currentWindow;
	if (!win || win.isDestroyed()) {
		createWindow();
		return;
	}
	if (win.isMinimized()) win.restore();
	win.show();
	win.focus();
}

function trayStatusLabel({ running, paused, perSpace }: DriveMirrorStatus): string {
	const strings = TRAY_STRINGS[trayLocale];
	const labels = trayLabels[trayLocale];
	if (paused) return strings.paused;
	if (perSpace.some((s) => s.state === "error")) return strings.error;
	if (perSpace.some((s) => s.state === "vault-locked")) return labels.vaultLocked;
	if (perSpace.some((s) => s.state === "auth-expired")) return labels.authExpired;
	if (perSpace.some((s) => s.state === "policy-blocked")) return labels.policyBlocked;
	if (!running || perSpace.length === 0) return labels.off;
	if (perSpace.some((s) => s.state === "syncing")) return strings.syncing;
	// The legacy pendingUploads count includes queued deletes, moves and renames.
	if (perSpace.some((s) => s.pendingUploads > 0)) return labels.pending;
	if (perSpace.some((s) => s.lastSyncMs === null)) return labels.initial;
	return strings.idle;
}

async function openDriveFolder(root: string): Promise<void> {
	// Electron resolves with an error string on failure. Keep OS paths out of IPC.
	try {
		if (await shell.openPath(root) === "") return;
	} catch {
		// A rejected call has the same outcome.
	}
	throw new Error("Drive folder could not be opened");
}

function renderTrayMenu(status: DriveMirrorStatus): void {
	if (!tray) return;
	const strings = TRAY_STRINGS[trayLocale];
	const label = trayStatusLabel(status);
	tray.setToolTip(label);
	tray.setContextMenu(
		Menu.buildFromTemplate([
			{ label, enabled: false },
			{ type: "separator" },
			{ label: trayLabels[trayLocale].openWebmail, click: openWebmail },
			...(pickDriveSpace ? [{ label: spacePickerLabel[trayLocale], click: pickDriveSpace }] : []),
			{ label: strings.open, click: () => {
				const root = process.platform === "win32" ? mirrorService?.activeRoots()[0] : mirrorBaseDir;
				if (root) void openDriveFolder(root).catch(error => console.error(error.message));
			} },
			{
				label: status.paused ? strings.resume : strings.pause,
				click: () => void mirrorService?.setPaused(!status.paused),
			},
			{ type: "separator" },
			{ label: strings.quit, click: () => app.quit() },
		]),
	);
}

/** Absolute path to the built webmail entry (adapter-static output). */
function webmailIndexPath(): string {
	// Packaged: the webmail build is shipped as an electron-builder extraResource
	// at `<resources>/webmail/`. Dev: dist/main.js → up 4 to repo root → webmail.
	if (app.isPackaged) {
		return path.join(process.resourcesPath, "webmail", "index.html");
	}
	return path.resolve(__dirname, "../../../../webmail/build/index.html");
}

/** Base dir of the napi native module (packaged: an extraResource; dev: undefined = repo tree). */
function nativeModuleDir(): string | undefined {
	return app.isPackaged ? path.join(process.resourcesPath, "desktop-native") : undefined;
}

function createWindow(): void {
	const devServerUrl = app.isPackaged ? undefined : process.env.ELECTRON_DEV_SERVER_URL;
	const indexPath = webmailIndexPath();

	const origin = devServerUrl ? new URL(devServerUrl).origin : pathToFileURL(indexPath).href;
	if (devServerUrl && !isSenderAllowed(devServerUrl, [origin])) throw new Error("Invalid dev server");
	const appOrigins = [origin];

	const win = new BrowserWindow({
		width: 1280,
		height: 860,
		webPreferences: {
			contextIsolation: true,
			sandbox: true,
			nodeIntegration: false,
			preload: path.join(__dirname, "preload.js"),
			additionalArguments: [APP_ORIGIN_ARGUMENT + origin],
		},
	});
	currentWindow = win;
	const releasePermissions = applySessionLockdown(session.defaultSession, win.webContents, appOrigins);
	let retire = bindIpcSender(win.webContents, origin);
	win.webContents.on("did-start-navigation", ({ isMainFrame, isSameDocument }) => {
		if (currentWindow === win && isMainFrame && !isSameDocument) {
			retire = bindIpcSender(win.webContents, origin);
		}
	});
	win.webContents.on("did-navigate", () => {
		if (currentWindow !== win) return;
		// The outgoing document could still invoke IPC until the main frame committed.
		retire = bindIpcSender(win.webContents, origin);
		mirrorService?.setWakeupConnected(false);
	});
	win.once("closed", () => {
		retire();
		if (currentWindow !== win) return;
		releasePermissions();
		currentWindow = undefined;
		mirrorService?.setWakeupConnected(false);
	});
	win.webContents.on("render-process-gone", () => {
		retire();
		if (currentWindow === win) mirrorService?.setWakeupConnected(false);
	});

	// ── Native binding + handlers (all through the origin-gated wrapper) ──
	const native = loadNativeBinding(nativeModuleDir());
	const userDataDir = app.getPath("userData");

	// Register once (see ipcHandlersRegistered doc above) — not on every
	// createWindow() call, since macOS 'activate' can re-run this with zero
	// windows open.
	if (!ipcHandlersRegistered) {
		ipcHandlersRegistered = true;
		registerHandlers(makeVaultHandlers(native, userDataDir));
		registerHandlers(makeSecureStoreHandlers(native));
		registerHandlers(makeDbHandlers(sqlBinding(native, "renderer"), userDataDir));
		registerHandlers(makeAttachmentTransferHandlers(native, session.defaultSession, ipcSenderSignal));
		// Trusted wiring (Astra item 3): the confinement provider is consulted per
		// call — production is NOT permanently empty; it widens when the mirror
		// service is constructed below and when drive_mirror_configure arrives.
		// Bearer ownership stays here: the token owner is main's, never the
		// renderer's.
		registerHandlers(makeDriveHandlers(native, () => driveConfinement, driveTokenOwner));
		registerHandlers(
			makeOsHandlers({
				showNotification: (title, body) => new Notification({ title, body }).show(),
				pickFilePath: async () => {
					if (!currentWindow) return null;
					const signal = ipcSenderSignal();
					const r = await dialog.showOpenDialog(currentWindow, {
						properties: ["openFile"],
					});
					signal.throwIfAborted();
					return r.canceled || r.filePaths.length === 0 ? null : r.filePaths[0];
				},
				openExternalUrl: (url) => shell.openExternal(url),
			}),
		);
		const mamHandlers = makeMamHandlers(native, {
			allowedOrigin: process.env.SETJOIN_GATEWAY_ORIGIN,
			clearStorage: async () => {
				await session.defaultSession.clearStorageData();
				await session.defaultSession.clearCache();
			},
		});
		registerHandlers(mamHandlers);
		// Connectivity E4's process-wide composition seam. Production remains
		// explicitly OFF; a later trusted rollout narrows onto this same owner.
		mamLifecycleOwner = new MamLifecycleOwner(
			DEFAULT_MAM_ROLLOUT_MODE,
			async () => {
				await mamHandlers.mam_checkin();
			},
			(error) => console.error("mam lifecycle check-in failed", error),
		);
		mamLifecycleOwner.start();
		// MEET M5 slice 2's process-wide composition seam (the MAM genre):
		// makeElectronPreflightDeps + the secure-store consent binding + the
		// main→server wire, composed here and registered through the same
		// origin-gated choke point. The substrate is INERT under the shipped
		// default rollout mode `off` (no probes, no store reads, no transport
		// calls); only a separate trusted rollout to `execute` — through this
		// same owner, never a second wiring — activates the wire, and its
		// transport stays fail-closed until BOTH an admitted server origin and
		// a session credential are provable (the driveServerOrigin pattern:
		// main owns the credential, the renderer only passes frames).
		registerHandlers(
			makeMeetLocalCaptureHandlers({
				native,
				preflightDeps: makeElectronPreflightDeps(),
				mode: DEFAULT_MEET_LOCAL_RECORDING_ROLLOUT_MODE,
				transport: makeFetchMeetTransport({
					getOrigin: () => driveServerOrigin,
					getAccessToken: async () => {
						const cookies = await session.defaultSession.cookies.get({
							name: "access_token",
						});
						return (
							cookies.find(
								(c) =>
									(driveServerOrigin !== "" && `https://${c.domain}` === driveServerOrigin) ||
									`http://${c.domain}` === driveServerOrigin,
							)?.value ?? null
						);
					},
				}),
			}),
		);
	}

	// ── Drive P2: FolderMirror (constructed once — createWindow can re-run via
	// the 'activate' handler on macOS, but sync must not restart per window) ──
	if (!mirrorService) {
		mirrorBaseDir = path.join(app.getPath("home"), "setjoin Drive");
		trayLocale = normalizeLocale(app.getLocale());
		mirrorService = new MirrorService({
			native: sqlBinding(native, "mirror"),
			userDataDir,
			// Raw, un-authenticated fetch — main has no server-origin cookie
			// (C3/C14/C15: the renderer mints a bearer token via
			// POST /api/drive/native-token and hands it over through
			// driveMirror.refreshToken; MirrorService slides it forward itself).
			fetchFn: async (input, init) => {
				if (process.platform === "win32" && !devServerUrl &&
					new URL(input).origin !== enrolledGatewayOrigin(native)) throw new Error("Unpaired Drive origin");
				return fetch(input, { ...init, redirect: "error" });
			},
			// A raw response or a late IPC completion cannot authorize chunk
			// transfers. MirrorService checks the session before publishing.
			onTokenChange: (origin, token) => {
				if (!driveServerOrigin || origin !== driveServerOrigin) return;
				driveTokenValue = token;
				driveTokenOrigin = token ? origin : "";
			},
			mirrorBase: mirrorBaseDir,
			windowsRoots: process.platform === "win32" ? new WindowsRoots(userDataDir, rootDialogs(trayLocale)) : undefined,
			// The hosted renderer can hand off a bearer before the first configure.
			serverOrigin: process.platform === "win32" && devServerUrl ? parseTrustedServerOrigin(appOrigins[0]) ?? "" : "",
			deviceLabel: os.hostname(),
			locale: app.getLocale(),
			openPath: openDriveFolder,
			localOffice: createLocalOfficeLauncher(),
			officeSenderSignal: ipcSenderSignal,
			onStateChange: (s) => renderTrayMenu(s),
		});
		// Complete the bounded composition-root integration (Astra item 3 + r2
		// item 4): the handlers gain trusted mirror membership + the ADMITTED
		// server origin, and the mirror bridge is wrapped so MAIN captures the
		// server origin and the renderer-minted bearer — never directly from
		// renderer input: the endpoint is published only AFTER the underlying
		// configure handler accepted the configuration and the origin passed
		// trusted validation, and the bearer's lifetime is bound to the admitted
		// origin.
		widenDriveConfinement(native, userDataDir);
		const mirrorHandlers = makeDriveMirrorHandlers(mirrorService);
		if (process.platform === "win32" && !devServerUrl) {
			const service = mirrorService;
			const failed = rootDialogs(trayLocale).failed;
			pickDriveSpace = () => {
				void packagedDriveChoices(session.defaultSession, () => enrolledGatewayOrigin(native), service)
					.then((choices) => {
						if (!choices.length) return failed();
						tray?.popUpContextMenu(Menu.buildFromTemplate(choices.map(({ label, select }) => ({
							label,
							click: () => void select().then(() => widenDriveConfinement(native, userDataDir)).catch(failed),
						}))));
					}).catch(failed);
			};
		}
		const mirrorHandlersWithOwner: HandlerMap = {
			...mirrorHandlers,
			drive_mirror_configure: async (cfg: unknown) => {
				// Validate before changing mirror state. Only publish accepted configurations.
				const server = (cfg as { serverOrigin: string }).serverOrigin;
				if (parseTrustedServerOrigin(server) !== server || (devServerUrl && server !== origin) ||
					(process.platform === "win32" && !devServerUrl)) throw new Error("Untrusted Drive origin");
				const result = await mirrorHandlers.drive_mirror_configure(cfg);
				admitConfiguredDriveOrigin(native, userDataDir, cfg);
				if (process.platform === "win32") widenDriveConfinement(native, userDataDir);
				return result;
			},
			drive_mirror_refresh_token: async (token: unknown, expiresAt: unknown, selection: unknown) => {
				if (process.platform === "win32" && !devServerUrl) throw new Error("Use paired Drive session");
				if (typeof token !== "string" || !token || typeof expiresAt !== "string") throw new Error("Invalid Drive bearer");
				const result = await mirrorHandlers.drive_mirror_refresh_token(token, expiresAt, selection);
				if (process.platform === "win32") widenDriveConfinement(native, userDataDir);
				return result;
			},
		};
		registerHandlers(mirrorHandlersWithOwner);
		tray = new Tray(nativeImage.createEmpty());
		renderTrayMenu({ running: false, paused: false, perSpace: [], issues: [] });
	}

	if (devServerUrl) {
		void win.loadURL(devServerUrl);
	} else {
		void win.loadFile(indexPath);
	}
}

app.whenReady().then(() => {
	createWindow();
	app.on("activate", () => {
		if (!mirrorShutdown && BrowserWindow.getAllWindows().length === 0) createWindow();
	});
});

app.on("browser-window-blur", () => mamLifecycleOwner?.pause());
app.on("will-quit", disposeIpc);
app.on("browser-window-focus", () => mamLifecycleOwner?.resume());

app.on("window-all-closed", () => {
	// Window-closed resilience (#555): ensure main-process polling is active even
	// if the renderer window closed without delivering a wakeup disconnect event.
	mirrorService?.setWakeupConnected(false);
	// Keep syncing with every window closed (arch D5/D6, the tray is the
	// affordance) — quit only when there's no mirror running to keep alive for.
	if (process.platform !== "darwin" && !mirrorService?.isRunning()) app.quit();
});

let mirrorShutdown: Promise<void> | undefined;
app.on("before-quit", event => {
	if (!mirrorService) {
		mamLifecycleOwner?.stop();
		return;
	}
	event.preventDefault();
	if (mirrorShutdown) return;
	mirrorShutdown = mirrorService.stop().then(() => {
		mirrorService = undefined;
		app.quit();
	}).catch(error => {
		mirrorShutdown = undefined;
		console.error("Drive mirror shutdown failed", error);
	});
});
