import { isProxy } from "node:util/types";

export const MIN_IDLE_TIMEOUT_MS = 60_000;
export const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60_000;
export const MAX_IDLE_TIMEOUT_MS = 30 * 60_000;

export interface OfflineSessionLockOptions {
	readonly enabled?: boolean;
	readonly idleTimeoutMs?: number;
}

type LockReason =
	| "disabled"
	| "initial"
	| "manual"
	| "suspend"
	| "revoked"
	| "idle"
	| "invalid-clock"
	| "clock-regression";

function locked(reason: LockReason) {
	return Object.freeze({ state: "locked", reason, evictCache: true, evictKeys: true } as const);
}

function unlocked(remainingMs: number) {
	return Object.freeze({
		state: "unlocked",
		remainingMs,
		evictCache: false,
		evictKeys: false,
	} as const);
}

export type OfflineSessionLockDecision = ReturnType<typeof locked> | ReturnType<typeof unlocked>;

function milliseconds(value: unknown): value is number {
	return (
		typeof value === "number" &&
		Number.isSafeInteger(value) &&
		value >= 0 &&
		!Object.is(value, -0)
	);
}

function readTimeout(options: OfflineSessionLockOptions): number | null {
	if (
		typeof options !== "object" ||
		options === null ||
		isProxy(options) ||
		Object.getPrototypeOf(options) !== Object.prototype ||
		Reflect.ownKeys(options).some((key) => key !== "enabled" && key !== "idleTimeoutMs")
	) {
		return null;
	}
	const enabled = Object.getOwnPropertyDescriptor(options, "enabled");
	if (!enabled || !Object.hasOwn(enabled, "value") || enabled.value !== true) return null;
	const timeout = Object.getOwnPropertyDescriptor(options, "idleTimeoutMs");
	if (!timeout) return DEFAULT_IDLE_TIMEOUT_MS;
	if (!Object.hasOwn(timeout, "value") || !milliseconds(timeout.value)) return null;
	return Math.max(MIN_IDLE_TIMEOUT_MS, Math.min(timeout.value, MAX_IDLE_TIMEOUT_MS));
}

/**
 * ADR-013 main only. Create one guard per login, revoke it before replacement,
 * and call unlock only after successful native authentication. Supply whole
 * monotonic milliseconds from main. Check before access and on a timer armed
 * for remainingMs. Only trusted user activity may renew the idle interval.
 * On every locked decision clear plaintext caches and drop native keys.
 */
export function createOfflineSessionLockGuard(...config: [options?: OfflineSessionLockOptions]) {
	const timeout = config.length === 1 && config[0] ? readTimeout(config[0]) : null;
	let reason: LockReason | null = timeout === null ? "disabled" : "initial";
	let lastSeenMs = 0;
	let lastActivityMs = 0;

	function lock(next: LockReason) {
		if (reason !== "revoked" && reason !== "disabled") reason = next;
		lastActivityMs = 0;
		return locked(reason);
	}

	function observe(
		event: "unlock" | "activity" | "check",
		args: [nowMs: number],
	): OfflineSessionLockDecision {
		if (timeout === null) return locked("disabled");
		if (reason === "revoked") return locked(reason);
		const [nowMs] = args;
		if (args.length !== 1 || !milliseconds(nowMs)) return lock("invalid-clock");
		// Keep the high-water mark across locks, including checks with no activity.
		if (nowMs < lastSeenMs) return lock("clock-regression");
		lastSeenMs = nowMs;

		if (reason !== null) {
			if (event !== "unlock") return locked(reason);
			reason = null;
			lastActivityMs = nowMs;
		}
		// Expire before processing late input. Subtraction avoids deadline overflow.
		if (nowMs - lastActivityMs >= timeout) return lock("idle");
		if (event === "activity") lastActivityMs = nowMs;
		return unlocked(timeout - (nowMs - lastActivityMs));
	}

	return Object.freeze({
		unlock: (...args: [nowMs: number]) => observe("unlock", args),
		activity: (...args: [nowMs: number]) => observe("activity", args),
		check: (...args: [nowMs: number]) => observe("check", args),
		lock: () => lock("manual"),
		suspend: () => lock("suspend"),
		revoke: () => lock("revoked"),
	});
}
