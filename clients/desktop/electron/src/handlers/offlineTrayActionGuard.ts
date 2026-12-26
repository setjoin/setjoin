import { isProxy } from "node:util/types";

export const TRAY_ACTION_COOLDOWN_MS = 500;

export interface OfflineTrayActionOptions {
	readonly enabled?: boolean;
}

export type OfflineTrayActionId = "open" | "pause" | "resume" | "quit";

type SessionState = "locked" | "unlocked" | "suspended" | "revoked";
type DenialReason =
	| Exclude<SessionState, "unlocked">
	| "disabled"
	| "invalid-action"
	| "invalid-clock"
	| "clock-regression"
	| "rate-limited";

function deny(reason: DenialReason) {
	return Object.freeze({ allowed: false, reason } as const);
}

function allow(actionId: OfflineTrayActionId) {
	return Object.freeze({ allowed: true, actionId } as const);
}

export type OfflineTrayActionDecision = ReturnType<typeof allow> | ReturnType<typeof deny>;

function optedIn(options: unknown): boolean {
	if (
		typeof options !== "object" ||
		options === null ||
		isProxy(options) ||
		Object.getPrototypeOf(options) !== Object.prototype ||
		Reflect.ownKeys(options).length !== 1
	) {
		return false;
	}
	const flag = Object.getOwnPropertyDescriptor(options, "enabled");
	return flag?.enumerable === true && Object.hasOwn(flag, "value") && flag.value === true;
}

/**
 * ADR-013 main only. Bind callbacks to one guard per login, mirror native lock
 * and suspend events, unlock only after authentication and revoke before logout.
 * Supply whole monotonic milliseconds at click time. Dispatch only the returned
 * ID to a fixed main-process handler, never a caller-supplied path or command.
 */
export function createOfflineTrayActionGuard(...config: [options?: OfflineTrayActionOptions]) {
	const enabled = config.length === 1 && optedIn(config[0]);
	let state: SessionState = "locked";
	let lastSeenMs = 0;
	let lastAllowedMs: number | null = null;

	function dispatch(...args: [actionId: unknown, nowMs: number]): OfflineTrayActionDecision {
		if (!enabled) return deny("disabled");
		if (state === "revoked") return deny("revoked");
		const [id, nowMs] = args;
		if (
			args.length !== 2 ||
			(id !== "open" && id !== "pause" && id !== "resume" && id !== "quit")
		) {
			return deny("invalid-action");
		}
		if (!Number.isSafeInteger(nowMs) || nowMs < 0 || Object.is(nowMs, -0)) {
			return deny("invalid-clock");
		}
		if (nowMs < lastSeenMs) return deny("clock-regression");
		lastSeenMs = nowMs;

		// Only quit is independent of the Drive folder and sync state.
		if (id !== "quit" && state !== "unlocked") return deny(state);
		// All IDs share one budget. Denials never extend the cooldown.
		if (lastAllowedMs !== null && nowMs - lastAllowedMs < TRAY_ACTION_COOLDOWN_MS) {
			return deny("rate-limited");
		}
		lastAllowedMs = nowMs;
		return allow(id);
	}

	function unlock(...args: []) {
		if (enabled && state !== "revoked" && args.length === 0) state = "unlocked";
	}

	function lock() {
		if (state === "unlocked") state = "locked";
	}

	function suspend() {
		if (state !== "revoked") state = "suspended";
	}

	function revoke() {
		state = "revoked";
	}

	return Object.freeze({ dispatch, unlock, lock, suspend, revoke });
}
