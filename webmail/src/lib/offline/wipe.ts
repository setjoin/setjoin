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
	captureMailLogin, captureMailRequest, endMailLogin, mailAuthorityRevision, pairedDiscovery,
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

// ownDeviceId reads this device's canonical devices.id from the native secure
// store under 'device_id' (shared readOwnDeviceId — the CA-2 identity the
// native shell provisions at enrollment and presents as X-Device-ID, see
// native/deviceId.ts), verified server-side against devices.hmac_secret. This
// is the ONLY id the client knows about itself, so it is what offline.wipe
// payloads target it by.
// Returns undefined for a plain browser (no bridge / no id) or on a read error —
// callers treat undefined as "not the target" for a targeted wipe (fail closed).
async function ownDeviceId(): Promise<number | undefined> {
	const raw = await readOwnDeviceId();
	if (raw === null) return undefined;
	const n = Number(raw);
	return Number.isFinite(n) ? n : undefined;
}

// installWipeHandler subscribes to the server's offline.wipe control push and,
// on receipt, drops the offline-core 'mail' store (window.setjoinNative.db.wipe('mail')
// — offline-core deletes the 'mail' store file + destroys its key, the key being
// held via guard-core) then acks the server and logs out. The wipe and ack are
// best-effort: even if they reject (or there is no native bridge — a plain
// online-only browser has no offline store), we STILL log out. The DURABLE
// guarantee is the server withholding the cache seed on the next session (#2a F4),
// so the cache is unreadable regardless.
//
// TARGETING (SECURITY): the push fans out on the user's shared tag:{mailbox}
// channel to every connected session. A payload carrying a specific `deviceId`
// is an admin single-device wipe and fires ONLY on the device whose own
// `device_id` matches — a sibling session no-ops (no wipe, no ack, no logout).
// A payload with no `deviceId` is the explicit all-my-devices wipe and fires
// everywhere (a plain browser then logs out too). See ownDeviceId (fail closed).
//
// The logout passed in MUST navigate to /security-event?reason=remote-wipe (not
// the plain login form) — the bootstrap composes this; installWipeHandler does not
// assume the destination (DESIGN: honest-recovery-path requirement, brief §DESIGN).
//
// Returns an unsubscribe function.
export function installWipeHandler(deps: WipeDeps): () => void {
	// ponytail: default clear = direct bridge call (brief §Reconcile note: do NOT
	// go through the store facade; the wipe handler owns session teardown
	// independently).
	const clear =
		deps.clearOfflineCache ??
		(async (appKey: NativeDbAppKey) => {
			if (!isNative()) return;
			const native = getNative();
			if (!native.db) return;
			if (appKey === 'mail' && hasCapability('mailDb')) {
				await native.db.wipe('mail');
			} else if (appKey === 'drive' && (hasCapability('drive') || hasCapability('mailDb'))) {
				await native.db.wipe('drive');
			}
			// plain browser or missing capability: no offline store → nothing to clear.
		});

	// ponytail: default ack = keepalive POST so the request survives the navigation
	// that follows logout. Best-effort: errors are logged but never block logout.
	const ack =
		deps.postAck ??
		((deviceId: number) =>
			httpRequest('/api/offline/wipe-ack', {
				method: 'POST',
				keepalive: true,
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ device_id: deviceId }),
				loginRedirect: null,
			}).then(() => {}));

	const sameLogin = captureMailLogin();
	async function handleWipe(payload: Record<string, unknown>): Promise<void> {
		if (!sameLogin()) return;
		const deviceId = typeof payload.deviceId === 'number' ? payload.deviceId : undefined;
		const appKey = parseWipeAppKey(payload.appKey);
		if (appKey === null) {
			console.warn('offline wipe: ignoring payload with invalid appKey', payload.appKey);
			return;
		}

		// Targeting (SECURITY): an admin wipe of ONE device carries that device's
		// canonical devices.id (server pushes user_devices.device_id). The push fans
		// out on the user's shared tag:{mbox} channel to EVERY connected session, so
		// each recipient must fire only if its own devices.id matches. A payload with
		// NO deviceId is the explicit all-my-devices
		// wipe and fires everywhere. Fail CLOSED: a device that can't read its own
		// id no-ops on a targeted wipe (the real target has its id and wipes) — never
		// over-wipe a sibling.
		if (deviceId !== undefined && (await ownDeviceId()) !== deviceId) {
			return;
		}

		if (!sameLogin()) return;
		endMailLogin();
		const stillWiping = captureMailLogin();

		// Security lane: acquire wipe admission fences and abort in-flight
		// SyncCoordinator work before wiping SQLCipher
		// storage, holding fences closed across the entire clear() call so late
		// writes or newly-admitted wakeups can never race db.wipe.
		const releases: PreWipeRelease[] = [];
		try {
			const registeredHooks = getPreWipeHooks();
			if (deps.beforeWipe || registeredHooks.length > 0) {
				const hookPromises: Array<Promise<PreWipeRelease | void>> = [];
				if (deps.beforeWipe) {
					hookPromises.push(Promise.resolve().then(() => deps.beforeWipe!()));
				}
				for (const hook of registeredHooks) {
					hookPromises.push(Promise.resolve().then(() => hook()));
				}
				const settled = await Promise.allSettled(hookPromises);
				for (const item of settled) {
					if (item.status === 'fulfilled' && typeof item.value === 'function') {
						releases.push(item.value);
					}
				}

			}

			if (!stillWiping()) return;
			try {
				await clear(appKey);
			} catch (e) {
				console.error('offline wipe: native cache clear failed (continuing to logout)', e);
			}
		} finally {
			for (const release of releases) {
				try {
					release();
				} catch {
					// isolate fence-release errors
				}
			}
		}

		// ponytail: fire-and-forget — logout must not block on ack, and keepalive
		// ensures the POST survives the navigation. Errors are logged only.
		if (!stillWiping()) return;
		if (deviceId != null) {
			void ack(deviceId).catch((e) =>
				console.error('offline wipe: server ack failed (wipe_acked_at not set)', e)
			);
		}

		deps.logout();
	}

	return subscribeControl('offline.wipe', (payload) => {
		void handleWipe(payload).catch((e) => {
			console.error('offline wipe: handler failed', e);
		});
	});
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
