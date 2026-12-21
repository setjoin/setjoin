import { jmapSession } from '../stores/session';
import type { JmapSession } from '../types/jmap';
import { subscribeControl, subscribeReconnect } from '../jmap/websocket';
import { httpRequest } from '../http';
import { getNative, isNative, hasCapability } from '../native';
import { NATIVE_DB_APP_KEYS, type NativeDbAppKey } from '../native/types';
import { readOwnDeviceId } from '../native/deviceId';
import {
	getPreWipeHooks,
	registerPreWipeHook,
	type PreWipeHook,
	type PreWipeRelease,
} from './criticalScope';
import { isOfflineAvailable } from './store';
import { get } from 'svelte/store';
import { parseOfflineCaps } from './caps';
import {
	beginMailTeardown, captureMailLogin, captureMailRequest, mailAuthorityRevision, pairedDiscovery,
	publishMailPolicy, revokeMailPolicy, suspendMailPolicy
} from './personalSession';
import { offline } from './state.svelte';

export { registerPreWipeHook, type PreWipeHook, type PreWipeRelease };

export interface WipeDeps {
	/** Tears down the session (drops cookies/tokens, navigates to security-event screen). */
	logout: () => void;
	/** Optional pre-wipe abort/fence hook (runs after deviceId match, before clearOfflineCache). */
	beforeWipe?: PreWipeHook;
	/** Override the cache-clear (tests). Defaults to wiping the targeted native SQLCipher store (`'mail'` when `appKey` omitted). */
	clearOfflineCache?: (appKey: NativeDbAppKey) => Promise<void>;
	/**
	 * Best-effort server ack: called after the local store is cleared so the server
	 * can set wipe_acked_at and stop re-issuing the wipe push. Defaults to a
	 * keepalive POST to /offline/wipe-ack (persists past the navigation that follows
	 * logout). Fire-and-forget — not awaited; logout proceeds regardless of ack outcome.
	 */
	postAck?: (deviceId: number) => Promise<void>;
}

function parseWipeAppKey(raw: unknown): NativeDbAppKey | null {
	if (raw === undefined) return 'mail';
	if (typeof raw !== 'string') return null;
	return (NATIVE_DB_APP_KEYS as readonly string[]).includes(raw) ? (raw as NativeDbAppKey) : null;
}

// Match the canonical secure-store value exactly. A malformed targeted
// event is never the device-independent event with an omitted deviceId.
function captureWipeTarget(app: NativeDbAppKey, override?: WipeDeps['clearOfflineCache']) {
	const native = isNative() ? getNative() : null;
	const db = native?.db;
	const wipe = db?.wipe;
	const secure = native?.secureStore;
	const read = secure?.get;
	const capabilities = native?.capabilities;
	const supported = () => hasCapability('mailDb') || (app === 'drive' && hasCapability('drive'));
	const canClear = !!native && !!db && typeof wipe === 'function' && supported();
	const clear = override ? () => override(app) :
		canClear ? () => wipe.call(db, app) : null;
	function bound(): boolean {
		try {
			if (!native) return !isNative();
			return getNative() === native && native.db === db && db?.wipe === wipe &&
				native.secureStore === secure && secure?.get === read && native.capabilities === capabilities &&
				(!canClear || supported());
		} catch {
			return false;
		}
	}
	return { bound, clear };
}

// Abort admitted writes before calling the bridge. Keep every acquired
// coordinator fence until the clear settles, including on rejection.
async function acquireWipeFences(hooks: PreWipeHook[]) {
	const settled = await Promise.allSettled(hooks.map(hook => Promise.resolve().then(() => hook())));
	return () => {
		for (const item of settled) {
			if (item.status !== 'fulfilled' || typeof item.value !== 'function') continue;
			try { item.value(); } catch { /* Release the remaining fences independently. */ }
		}
	};
}

async function acknowledge(deps: WipeDeps, id: number, current: () => boolean) {
	if (deps.postAck) return deps.postAck(id);
	await httpRequest('/api/offline/wipe-ack', {
		method: 'POST', keepalive: true, loginRedirect: null, stillCurrent: current,
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ device_id: id }),
	});
}

// A targeted wipe must survive a second sign-out while a hook drains.
// An actual new login, a different device, or a replaced database never
// inherits this clearance. An already submitted IPC cannot be recalled.
export function installWipeHandler(deps: WipeDeps): () => void {
	const sameLogin = captureMailLogin();
	let installed = true;
	async function handleWipe(payload: Record<string, unknown>): Promise<void> {
		if (!installed || !sameLogin()) return;
		const app = parseWipeAppKey(payload.appKey);
		if (app === null) return;
		const targeted = Object.hasOwn(payload, 'deviceId');
		const id = payload.deviceId;
		if (targeted && (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0)) return;
		const target = captureWipeTarget(app, deps.clearOfflineCache);
		const device = targeted ? String(id) : null;
		if (device !== null && await readOwnDeviceId() !== device) return;
		if (!installed || !sameLogin() || !target.bound()) return;

		const ending = beginMailTeardown();
		try {
			const hooks = [...getPreWipeHooks()];
			if (deps.beforeWipe) hooks.unshift(deps.beforeWipe);
			const release = hooks.length ? await acquireWipeFences(hooks) : undefined;
			let cleared = false;
			try {
				if (!ending.sameOwner()) return;
				const stillTarget = target.bound() &&
					(!release || device === null || await readOwnDeviceId() === device);
				if (stillTarget && ending.sameOwner() && target.bound() && target.clear) {
					await target.clear();
					cleared = true;
				}
			} catch {
				// The server retains the durable denial. Never mark a failed
				// native clear as acknowledged or log raw bridge diagnostics.
				console.error('offline wipe: native cache clear failed (continuing to logout)');
			} finally {
				release?.();
			}

			// A separate logout may have removed the credentials during cleanup.
			// The initiating logout below must not cancel its own signed keepalive.
			if (!ending.current()) return;
			if (cleared && targeted && typeof id === 'number' && target.bound()) {
				void acknowledge(deps, id, () => ending.sameOwner() && target.bound())
					.catch(error => console.error('offline wipe: server ack failed (wipe_acked_at not set)', error));
			}
			if (ending.current()) deps.logout();
		} finally {
			ending.release();
		}
	}

	const unsubscribe = subscribeControl('offline.wipe', payload => {
		void handleWipe(payload).catch(error => console.error('offline wipe: handler failed', error));
	});
	return () => {
		installed = false;
		unsubscribe();
	};
}

let capsOwner: symbol | undefined;

// installCapsHandler subscribes to the server's capsChanged control push.
// When an admin flips the offline-mail toggle the server broadcasts
// {"type":"capsChanged"} (no embedded data) and each client re-fetches its
// own caps so the gate + watermark policy update without a page reload.
// Bootstrap: also fetches caps immediately on mount so watermarkEnabled is set
// from the initial payload — not just on a mid-session capsChanged push.
// ponytail: same WS subscription pattern as installWipeHandler; deps.fetch
// is injectable for test isolation.
export function installCapsHandler(deps?: {
	fetch?: typeof globalThis.fetch;
	available?: () => boolean;
}): () => void {
	// Offline mail is native-only. A plain authenticated browser has no
	// SQLCipher store to govern, so it must not probe a native capability
	// endpoint on every page load (or subscribe to refresh a capability it
	// cannot consume). The injected predicate keeps this boundary executable in
	// unit tests without fabricating a window.setjoinNative bridge.
	if (!(deps?.available ?? isOfflineAvailable)()) return () => {};

	const owner = Symbol();
	capsOwner = owner;
	const sameLogin = captureMailLogin();
	let generation = 0;
	let waiting: { response: JmapSession; current: () => boolean } | null = null;
	const stopAuthority = mailAuthorityRevision.subscribe(() => {
		if (capsOwner !== owner) return;
		generation++;
		waiting = null;
		offline.capsAllowed = false;
		offline.watermarkEnabled = false;
	});

	function applyWhenReady(session: JmapSession | null) {
		if (!session || !waiting) return;
		const { response, current } = waiting;
		waiting = null;
		if (!current()) return;
		const policy = parseOfflineCaps(response.effectiveCapabilities?.offline);
		if (!publishMailPolicy(response, session) || !policy || !current()) return;
		const raw = response.effectiveCapabilities?.offline as { watermark?: unknown };
		offline.watermarkEnabled = raw.watermark === true;
		offline.capsAllowed = true;
		// Never let an old registration overwrite a newer session.
		if (current() && get(jmapSession) === session) {
			jmapSession.set({ ...session, effectiveCapabilities: response.effectiveCapabilities });
		}
	}
	const stopSession = jmapSession.subscribe(applyWhenReady);

	async function applyCaps(replaceRotatedRequest = true): Promise<void> {
		if (capsOwner !== owner || !sameLogin()) return;
		const request = ++generation;
		const valid = captureMailRequest();
		const latest = () => sameLogin() && request === generation && capsOwner === owner;
		const current = () => latest() && valid();
		waiting = null;
		offline.capsAllowed = false;
		offline.watermarkEnabled = false;
		suspendMailPolicy();
		let replace = () => false;
		const response = await pairedDiscovery(async active => {
			const path = '/.well-known/jmap';
			const res = deps?.fetch
				? await deps.fetch(path, { credentials: 'include' })
				: await httpRequest(path, { credentials: 'include', loginRedirect: null, stillCurrent: active });
			if (!active() || !res.ok) throw new Error('Offline discovery unavailable');
			return await res.json() as JmapSession;
		}, current, { latest, allowReplacement(check) { replace = check; } });
		if (!current()) {
			// Only a valid preflight can issue a one-use replacement. No
			// implicit refresh after dispatch, denial, revocation or disposal.
			if (replaceRotatedRequest && latest() && replace()) await applyCaps(false);
			return;
		}
		if (!response) return;
		waiting = { response, current };
		applyWhenReady(get(jmapSession));
	}

	const refresh = () => { void applyCaps(); };
	refresh();
	const stopCaps = subscribeControl('capsChanged', refresh);
	const stopReconnect = subscribeReconnect(refresh);
	return () => {
		generation++;
		waiting = null;
		stopCaps();
		stopReconnect();
		stopSession();
		stopAuthority();
		if (capsOwner !== owner) return;
		capsOwner = undefined;
		offline.capsAllowed = false;
		offline.watermarkEnabled = false;
		if (sameLogin()) revokeMailPolicy();
	};
}
