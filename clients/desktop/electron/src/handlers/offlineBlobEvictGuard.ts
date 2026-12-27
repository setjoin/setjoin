import { createHash } from "node:crypto";
import { addAbortListener } from "node:events";
import { types } from "node:util";

// Independent quotas bound retained payloads to 64 MiB per enrolled origin.
export const MAX_BLOB_ACCOUNTS = 8;
export const MAX_ACCOUNT_BLOB_BYTES = 8 * 1024 * 1024;
export const MAX_ACCOUNT_BLOBS = 1024;
export const MAX_ACCOUNT_DRAFT_PINS = 4096;

export interface OfflineBlobEvictOptions {
	readonly enabled?: boolean;
	readonly maxAccountBytes?: number;
}

export interface OfflineBlobEvictReceipt {
	readonly evictedCount: number;
	readonly evictedBytes: number;
	readonly retainedBytes: number;
}

export interface OfflineDraftPin {
	readonly pinned: true;
}

function accountQuota(options: OfflineBlobEvictOptions): number | null {
	if (
		!options ||
		typeof options !== "object" ||
		types.isProxy(options) ||
		Object.getPrototypeOf(options) !== Object.prototype ||
		Object.getOwnPropertyDescriptor(options, "enabled")?.value !== true ||
		Reflect.ownKeys(options).some((key) => key !== "enabled" && key !== "maxAccountBytes")
	) {
		return null;
	}
	const limit = Object.getOwnPropertyDescriptor(options, "maxAccountBytes");
	if (!limit) return MAX_ACCOUNT_BLOB_BYTES;
	const bytes: unknown = limit.value;
	return typeof bytes === "number" &&
		Number.isSafeInteger(bytes) &&
		bytes > 0 &&
		bytes <= MAX_ACCOUNT_BLOB_BYTES
		? bytes
		: null;
}

function validAccount(id: string): boolean {
	return (
		typeof id === "string" &&
		/^[1-9][0-9]{0,15}$/.test(id) &&
		Number.isSafeInteger(Number(id))
	);
}

function liveLogin(signal: AbortSignal): boolean {
	try {
		return (
			!types.isProxy(signal) &&
			Object.getPrototypeOf(signal) === AbortSignal.prototype &&
			!Object.hasOwn(signal, "aborted") &&
			!Object.hasOwn(signal, "addEventListener") &&
			!Object.hasOwn(signal, "removeEventListener") &&
			Reflect.get(AbortSignal.prototype, "aborted", signal) === false
		);
	} catch {
		return false;
	}
}

function validHash(hash: string): boolean {
	return typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash);
}

function verified(hash: string, bytes: Uint8Array): boolean {
	try {
		return createHash("sha256").update(bytes).digest("hex") === hash;
	} catch {
		return false;
	}
}

function snapshot(hash: string, bytes: Uint8Array, quota: number): Uint8Array | null {
	if (!types.isUint8Array(bytes)) return null;
	// Use intrinsic bounds even on pooled Buffers with shadowed view properties.
	const buffer = Reflect.get(Uint8Array.prototype, "buffer", bytes);
	const size: number = Reflect.get(Uint8Array.prototype, "byteLength", bytes);
	if (types.isSharedArrayBuffer(buffer) || size === 0 || size > quota) return null;
	const copy = new Uint8Array(bytes);
	if (verified(hash, copy)) return copy;
	copy.fill(0);
	return null;
}

function createStore(quota: number, active: () => boolean) {
	// Map order is least to most recently used. Only verified puts and hits promote.
	const blobs = new Map<string, Uint8Array>();
	const pins = new Map<OfflineDraftPin, string>();
	let used = 0;

	function purge() {
		for (const bytes of blobs.values()) bytes.fill(0);
		blobs.clear();
		pins.clear();
		used = 0;
	}

	// Acquire one handle per draft reference, even before its download arrives.
	// Main must retain that exact handle until the reference is removed.
	function pinDraft(...args: [sha256: string]): OfflineDraftPin | null {
		const [hash] = args;
		if (args.length !== 1 || !active() || !validHash(hash) || pins.size >= MAX_ACCOUNT_DRAFT_PINS) {
			return null;
		}
		const pin = Object.freeze({ pinned: true });
		pins.set(pin, hash);
		return pin;
	}

	function unpinDraft(...args: [pin: OfflineDraftPin]): boolean {
		return args.length === 1 && active() && pins.delete(args[0]);
	}

	function promote(hash: string, bytes: Uint8Array) {
		blobs.delete(hash);
		blobs.set(hash, bytes);
	}

	function get(...args: [sha256: string]): Uint8Array | null {
		const [hash] = args;
		if (args.length !== 1 || !active() || !validHash(hash)) return null;
		const bytes = blobs.get(hash);
		if (!bytes || !verified(hash, bytes)) return null;
		promote(hash, bytes);
		return bytes.slice();
	}

	function put(...args: [sha256: string, bytes: Uint8Array]): OfflineBlobEvictReceipt | null {
		const [hash, bytes] = args;
		if (args.length !== 2 || !active() || !validHash(hash)) return null;
		const copy = snapshot(hash, bytes, quota);
		if (!copy) return null;

		const prior = blobs.get(hash);
		if (prior) {
			// A retry can refresh recency, never replace a pinned object or change its charge.
			const same = Buffer.compare(prior, copy) === 0;
			copy.fill(0);
			if (!same) return null;
			promote(hash, prior);
			return Object.freeze({ evictedCount: 0, evictedBytes: 0, retainedBytes: used });
		}

		const victims: string[] = [];
		let evictedBytes = 0;
		if (used + copy.length > quota || blobs.size >= MAX_ACCOUNT_BLOBS) {
			// Plan first. A pinned working set or failed verification must leave the LRU intact.
			const pinned = new Set(pins.values());
			for (const [key, candidate] of blobs) {
				if (pinned.has(key)) continue;
				if (!verified(key, candidate)) {
					copy.fill(0);
					return null;
				}
				victims.push(key);
				evictedBytes += candidate.length;
				if (used - evictedBytes + copy.length <= quota) break;
			}
			if (!victims.length || used - evictedBytes + copy.length > quota) {
				copy.fill(0);
				return null;
			}
		}

		for (const key of victims) {
			blobs.get(key)?.fill(0);
			blobs.delete(key);
		}
		blobs.set(hash, copy);
		used += copy.length - evictedBytes;
		return Object.freeze({ evictedCount: victims.length, evictedBytes, retainedBytes: used });
	}

	return { purge, put, get, pinDraft, unpinDraft };
}

/**
 * ADR-013, main process only. Bind one guard per enrolled origin and one fresh
 * login signal per authenticated account. Keep all handles and bytes off IPC.
 * Logout, revocation and abort synchronously purge even draft-pinned data.
 */
export function createOfflineBlobEvictGuard(options: OfflineBlobEvictOptions = {}) {
	const quota = accountQuota(options);
	const accounts = new Map<string, () => void>();
	const logins = new WeakSet<AbortSignal>();

	function openAccount(...args: [accountId: string, login: AbortSignal]) {
		const [id, login] = args;
		if (
			args.length !== 2 ||
			quota === null ||
			!validAccount(id) ||
			accounts.has(id) ||
			accounts.size >= MAX_BLOB_ACCOUNTS ||
			logins.has(login) ||
			!liveLogin(login)
		) {
			return null;
		}

		let listener: ReturnType<typeof addAbortListener>;
		const active = () => accounts.get(id) === logout && liveLogin(login);
		const { purge, ...store } = createStore(quota, active);

		function logout() {
			if (accounts.get(id) !== logout) return;
			accounts.delete(id);
			purge();
			try {
				listener[Symbol.dispose]();
			} catch {
				// A stale abort cannot affect a later login.
			}
		}

		try {
			listener = addAbortListener(login, logout);
		} catch {
			return null;
		}
		logins.add(login);
		accounts.set(id, logout);
		return Object.freeze({ ...store, logout });
	}

	function revokeAccount(...args: [accountId: string]): boolean {
		if (args.length !== 1 || !validAccount(args[0])) return false;
		const logout = accounts.get(args[0]);
		if (!logout) return false;
		logout();
		return true;
	}

	return Object.freeze({ openAccount, revokeAccount });
}
