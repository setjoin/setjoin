//! MAM (Mobile Application Management) native-host adapter. The adjacent pure
//! `mamLifecycle.ts` owns signed request construction and response reduction;
//! this module owns HTTP and executes its ordered native/storage effects. The
//! native module owns the cached VALUES
//! (mamStore*/mamGetPolicy/mamMarkWiped/mamIsWiped); the enrolment
//! credentials live in the vault secure store under `mam:*` keys.
//!
//! HMAC is computed inside the main-process lifecycle module with Node's stdlib
//! `crypto`; the secret never crosses preload/IPC into the renderer.

import type { NativeBinding } from './native';
import type { HandlerMap } from './handlers/db';
import {
	buildCheckinRequest,
	deviceHmac,
	knownPolicyVersion,
	reduceCheckinResponse,
	type CheckinOutcome,
	type MamEffectIntent,
	type MamPolicy,
} from './mamLifecycle';

export { defaultPolicy, deviceHmac, policyFromMap } from './mamLifecycle';
export type { MamPolicy } from './mamLifecycle';

/** Secure-store keys under which enrolment credentials are kept (mirror `mam.rs`). */
const SS_DEVICE_ID = 'mam:device_id';
const SS_HMAC_SECRET = 'mam:hmac_secret';
const SS_SERVER_URL = 'mam:server_url';

/** Current unix-seconds timestamp as a string (matches `mam.rs::unix_timestamp`). */
export function unixTimestamp(): string {
	return Math.floor(Date.now() / 1000).toString();
}

// Main owns this pin. Never derive it from IPC arguments or legacy enrolment.
const gatewayOrigins = new WeakMap<NativeBinding, string | null>();

function gatewayOrigin(raw: unknown): string | null {
	// Check the original shape too. URL can normalize dot paths, empty
	// credentials and backslashes into seemingly valid origins.
	if (typeof raw !== 'string' || !/^https:\/\/[^/?#@\\\s]+\/?$/i.test(raw)) return null;
	try {
		const url = new URL(raw);
		if (url.protocol !== 'https:' || !url.hostname || url.username || url.password ||
			url.pathname !== '/' || url.search || url.hash) return null;
		return url.origin;
	} catch {
		return null;
	}
}

function pinnedGateway(native: NativeBinding, serverUrl: unknown): string {
	const origin = gatewayOrigins.get(native);
	if (!origin || gatewayOrigin(serverUrl) !== origin) {
		throw new Error('mam_enroll: server_url must match the configured HTTPS gateway origin');
	}
	return origin;
}

function validateEnrolmentTriple(
	native: NativeBinding,
	serverUrl: unknown,
	deviceId: unknown,
	hmacSecret: unknown,
): {
	serverUrl: string;
	deviceId: string;
	hmacSecret: string;
} {
	if (typeof deviceId !== 'number' && typeof deviceId !== 'string') {
		throw new Error('mam_enroll: device_id must be a number or decimal string');
	}
	const id = String(deviceId);
	if (!/^[0-9]+$/.test(id) || !Number.isSafeInteger(Number.parseInt(id, 10))) {
		throw new Error('mam_enroll: device_id must be a non-negative decimal integer');
	}
	if (typeof hmacSecret !== 'string' || hmacSecret.length === 0) {
		throw new Error('mam_enroll: hmac_secret must be a non-empty string');
	}
	return { serverUrl: pinnedGateway(native, serverUrl), deviceId: id, hmacSecret };
}

interface Enrolment {
	serverUrl: string;
	deviceId: number;
	hmacSecret: string;
}

/** Load enrolment from the secure store, or null when locked / not enrolled. */
function loadEnrolment(native: NativeBinding): Enrolment | null {
	const serverUrl = native.secureStoreGet(SS_SERVER_URL);
	const deviceIdS = native.secureStoreGet(SS_DEVICE_ID);
	const hmacSecret = native.secureStoreGet(SS_HMAC_SECRET);
	if (serverUrl == null || deviceIdS == null || hmacSecret == null) return null;
	const deviceId = Number.parseInt(deviceIdS, 10);
	if (Number.isNaN(deviceId)) return null;
	return { serverUrl: pinnedGateway(native, serverUrl), deviceId, hmacSecret };
}

/** The paired gateway is held in the native-only enrollment namespace. */
export function enrolledGatewayOrigin(native: NativeBinding): string {
	const enrollment = loadEnrolment(native);
	if (!enrollment || native.mamIsWiped()) throw new Error('native attachment enrollment unavailable');
	return enrollment.serverUrl;
}

/** Injected effects: HTTP + storage-clear (electron session in production). */
export interface MamDeps {
	/** Trusted main-process configuration. Missing or malformed pins deny enrolment. */
	readonly allowedOrigin: string | undefined;
	/** Defaults to the global fetch (Node 26). Injectable for tests. */
	fetch?: typeof fetch;
	/** Clear the renderer's session storage/cache on remote wipe. */
	clearStorage(): Promise<void>;
}

export function makeMamHandlers(native: NativeBinding, deps: MamDeps): HandlerMap {
	const doFetch = deps.fetch ?? fetch;
	gatewayOrigins.set(native, gatewayOrigin(deps.allowedOrigin));

	return {
		// IPC has no authenticated re-enrolment proof and cannot re-arm a wiped device.
		mam_enroll: (serverUrl: unknown, deviceId: unknown, hmacSecret: unknown) => {
			if (native.mamIsWiped()) throw new Error('mam_enroll: device is wiped');
			const t = validateEnrolmentTriple(native, serverUrl, deviceId, hmacSecret);
			native.secureStoreSet(SS_SERVER_URL, t.serverUrl);
			native.secureStoreSet(SS_DEVICE_ID, t.deviceId);
			native.secureStoreSet(SS_HMAC_SECRET, t.hmacSecret);
			native.mamStoreDeviceId(t.deviceId);
		},

		mam_checkin: async (): Promise<CheckinOutcome> => {
			if (native.mamIsWiped()) {
				return { ran: false, policy_version: 0, wiped: true };
			}
			const enr = loadEnrolment(native);
			if (!enr) return { ran: false, policy_version: 0, wiped: false };

			const knownVersion = knownPolicyVersion(native.mamGetPolicy());
			const timestamp = unixTimestamp();
			const request = buildCheckinRequest(
				enr.serverUrl,
				enr.deviceId,
				enr.hmacSecret,
				timestamp,
				knownVersion,
			);

			const resp = await doFetch(request.url, {
				method: 'POST',
				redirect: 'error',
				headers: request.headers,
				body: JSON.stringify(request.body),
			});

			const parsed = resp.status === 304 || !resp.ok ? null : ((await resp.json()) as object);
			const transition = reduceCheckinResponse(resp.status, knownVersion, enr.deviceId, parsed);
			for (const effect of transition.effects) {
				await executeEffect(effect, native, deps);
			}
			return transition.outcome;
		},

		mam_get_policy: (): MamPolicy | null => {
			const raw = native.mamGetPolicy();
			if (!raw) return null;
			try {
				return JSON.parse(raw) as MamPolicy;
			} catch {
				return null;
			}
		},

		mam_is_wiped: () => native.mamIsWiped(),

		// The bridge-visible device proof: only the HMAC hex, never the secret.
		device_proof: (deviceId: unknown, timestamp: unknown): { hmac: string } | null => {
			const idNum = Number.parseInt(String(deviceId), 10);
			if (Number.isNaN(idNum)) {
				throw new Error(`device_proof: invalid device_id: ${String(deviceId)}`);
			}
			if (native.mamIsWiped()) return null;
			const enr = loadEnrolment(native);
			if (!enr) return null;
			return { hmac: deviceHmac(enr.hmacSecret, idNum, String(timestamp)) };
		},
	} as HandlerMap;
}

async function executeEffect(effect: MamEffectIntent, native: NativeBinding, deps: MamDeps): Promise<void> {
	switch (effect.type) {
		case 'latch_wipe':
			native.mamMarkWiped();
			return;
		case 'clear_web_storage':
			await deps.clearStorage();
			return;
		case 'cache_device':
			native.mamStoreDeviceId(effect.deviceId);
			return;
		case 'cache_policy':
			native.mamStorePolicy(JSON.stringify(effect.policy));
			return;
		case 'enforce_policy':
			// Electron has no platform screen-capture-block API.
			return;
	}
}
