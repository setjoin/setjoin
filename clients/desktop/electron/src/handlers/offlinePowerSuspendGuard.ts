import { isProxy } from "node:util/types";
import {
	createOfflineSessionLockGuard,
	type OfflineSessionLockDecision,
} from "./offlineSessionLockGuard";

export interface OfflinePowerSuspendOptions {
	readonly enabled?: boolean;
}

type PowerReason = "suspend" | "lock-screen" | "lid-close" | "shutdown" | "revoked";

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

function powerLocked(reason: PowerReason) {
	return Object.freeze({ state: "locked", reason, evictCache: true, evictKeys: true } as const);
}

export type OfflinePowerSuspendDecision =
	| OfflineSessionLockDecision
	| ReturnType<typeof powerLocked>;

/**
 * ADR-013 main only. Create one guard per login. Shutdown and revocation are
 * terminal. Bind powerMonitor events and native lid-close signals in main.
 * On every lock immediately clear plaintext caches and evict native in-memory keys.
 * Only native authentication may call unlock. Supply whole monotonic milliseconds
 * from main and report only trusted activity. Resume checks the existing idle
 * interval even if the OS delivered no suspend event. It never renews access.
 */
export function createOfflinePowerSuspendGuard(...config: [options?: OfflinePowerSuspendOptions]) {
	const enabled = config.length === 1 && optedIn(config[0]);
	const session = createOfflineSessionLockGuard({ enabled });
	let cause: PowerReason = "suspend";

	// The session owns the clock and lock state. Preserve the originating OS event
	// when several power events share the same session transition.
	function decision(result: OfflineSessionLockDecision): OfflinePowerSuspendDecision {
		if (result.state === "unlocked") return result;
		if (result.reason === "suspend" || result.reason === "revoked") {
			return powerLocked(cause);
		}
		return result;
	}

	function lock(reason: PowerReason) {
		if (cause !== "shutdown" && cause !== "revoked") cause = reason;
		const terminal = cause === "shutdown" || cause === "revoked";
		return decision(terminal ? session.revoke() : session.suspend());
	}

	return Object.freeze({
		unlock: (...args: [nowMs: number]) => decision(session.unlock(...args)),
		activity: (...args: [nowMs: number]) => decision(session.activity(...args)),
		resume: (...args: [nowMs: number]) => decision(session.check(...args)),
		suspend: () => lock("suspend"),
		lockScreen: () => lock("lock-screen"),
		lidClose: () => lock("lid-close"),
		shutdown: () => lock("shutdown"),
		revoke: () => lock("revoked"),
	});
}
