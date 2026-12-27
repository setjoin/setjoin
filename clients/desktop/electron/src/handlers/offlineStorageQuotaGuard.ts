import { isProxy } from "node:util/types";

// Match the offline blob cache defaults. Main can set larger disk budgets.
const DEFAULT_ACCOUNT_BYTES = 8 * 1024 * 1024;
const DEFAULT_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_PENDING_ACCOUNTS = 64;

export interface OfflineStorageQuotaOptions {
	readonly enabled?: boolean;
	readonly maxAccountBytes?: number;
	readonly maxTotalBytes?: number;
}

/** Committed disk usage, including protected data and all signed-out accounts in totalBytes. */
export interface OfflineStorageUsage {
	readonly accountId: string;
	readonly accountBytes: number;
	readonly totalBytes: number;
}

export interface OfflineEvictionCandidate {
	readonly accountId: string;
	readonly bytes: number;
	readonly pinned: boolean;
	readonly unsynced: boolean;
}

function plain(value: unknown): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		Object.getPrototypeOf(value) === Object.prototype
	);
}

function own(record: object, key: string): unknown {
	const descriptor = Object.getOwnPropertyDescriptor(record, key);
	return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

function byteCount(value: unknown): value is number {
	return (
		typeof value === "number" &&
		Number.isSafeInteger(value) &&
		value >= 0 &&
		!Object.is(value, -0)
	);
}

function limits(options: OfflineStorageQuotaOptions) {
	if (
		!plain(options) ||
		own(options, "enabled") !== true ||
		Reflect.ownKeys(options).some(
			(key) => key !== "enabled" && key !== "maxAccountBytes" && key !== "maxTotalBytes",
		)
	) {
		return null;
	}
	const total = Object.hasOwn(options, "maxTotalBytes")
		? own(options, "maxTotalBytes")
		: DEFAULT_TOTAL_BYTES;
	if (!byteCount(total) || total === 0) return null;
	const account = Object.hasOwn(options, "maxAccountBytes")
		? own(options, "maxAccountBytes")
		: Math.min(DEFAULT_ACCOUNT_BYTES, total);
	if (!byteCount(account) || account === 0 || account > total) return null;
	return { account, total };
}

function readUsage(input: OfflineStorageUsage, accountId: string) {
	if (
		!plain(input) ||
		Reflect.ownKeys(input).length !== 3 ||
		own(input, "accountId") !== accountId
	) {
		return null;
	}
	const account = own(input, "accountBytes");
	const total = own(input, "totalBytes");
	if (!byteCount(account) || !byteCount(total) || account > total) return null;
	return { account, total };
}

// Compare against remaining space before adding, even at MAX_SAFE_INTEGER.
function fits(cap: number, used: number, held: number, bytes: number): boolean {
	const available = cap - used;
	return held <= available && bytes <= available - held;
}

/**
 * ADR-013 main only. Share one guard across the disk budget. Main binds the login
 * and supplies a fresh native usage snapshot under the storage lock for each call.
 * Never accept renderer totals, paths or content. Keep reservations off IPC.
 */
export function createOfflineStorageQuotaGuard(...config: [options?: OfflineStorageQuotaOptions]) {
	const policy = config.length === 1 && config[0] ? limits(config[0]) : null;
	const pending = new Map<string, number>();
	let pendingTotal = 0;
	let session: ReturnType<typeof bind> | null = null;

	function bind(accountId: string, caps: NonNullable<typeof policy>) {
		let active = true;

		function reserveWrite(...args: [usage: OfflineStorageUsage, bytes: number]) {
			const [usage, bytes] = args;
			if (!active || args.length !== 2 || !byteCount(bytes) || bytes === 0) return null;
			const used = readUsage(usage, accountId);
			const held = pending.get(accountId) ?? 0;
			if (
				!used ||
				(held === 0 && pending.size >= MAX_PENDING_ACCOUNTS) ||
				!fits(caps.account, used.account, held, bytes) ||
				!fits(caps.total, used.total, pendingTotal, bytes)
			) {
				return null;
			}
			pending.set(accountId, held + bytes);
			pendingTotal += bytes;

			// A late write can settle after logout. Release exactly once, only after
			// rollback or when the committed bytes are visible to subsequent snapshots.
			let released = false;
			function release(...input: []): boolean {
				const current = pending.get(accountId);
				if (released || input.length !== 0 || current === undefined || current < bytes) {
					return false;
				}
				released = true;
				const remaining = current - bytes;
				if (remaining === 0) pending.delete(accountId);
				else pending.set(accountId, remaining);
				pendingTotal -= bytes;
				return true;
			}
			return Object.freeze({ release });
		}

		// Check the native row immediately before deletion under the same lock.
		// Never credit a planned eviction against a write, even when already over quota.
		function canEvict(...args: [usage: OfflineStorageUsage, candidate: OfflineEvictionCandidate]) {
			const [usage, candidate] = args;
			if (!active || args.length !== 2 || !plain(candidate)) return false;
			const used = readUsage(usage, accountId);
			const bytes = own(candidate, "bytes");
			return (
				used !== null &&
				Reflect.ownKeys(candidate).length === 4 &&
				own(candidate, "accountId") === accountId &&
				byteCount(bytes) &&
				bytes > 0 &&
				bytes <= used.account &&
				own(candidate, "pinned") === false &&
				own(candidate, "unsynced") === false
			);
		}

		function revoke() {
			active = false;
		}

		return Object.freeze({ reserveWrite, canEvict, revoke });
	}

	function switchAccount(...args: [accountId: string | null]) {
		session?.revoke();
		const [id] = args;
		session =
			policy &&
			args.length === 1 &&
			typeof id === "string" &&
			/^[1-9][0-9]{0,15}$/.test(id) &&
			Number.isSafeInteger(Number(id))
				? bind(id, policy)
				: null;
		return session;
	}

	return Object.freeze({ switchAccount, logout: () => switchAccount(null) });
}
