import { describe, expect, it, vi } from "vitest";
import {
	createOfflineSessionLockGuard,
	DEFAULT_IDLE_TIMEOUT_MS,
	MAX_IDLE_TIMEOUT_MS,
	MIN_IDLE_TIMEOUT_MS,
	type OfflineSessionLockDecision,
} from "./offlineSessionLockGuard";

const enabled = { enabled: true } as const;

function expectLocked(decision: OfflineSessionLockDecision, reason: string) {
	expect(decision).toStrictEqual({ state: "locked", reason, evictCache: true, evictKeys: true });
	expect(Object.isFrozen(decision)).toBe(true);
}

function expectOpen(decision: OfflineSessionLockDecision, remainingMs: number) {
	expect(decision).toStrictEqual({
		state: "unlocked",
		remainingMs,
		evictCache: false,
		evictKeys: false,
	});
	expect(Object.isFrozen(decision)).toBe(true);
}

describe("offline session lock policy", () => {
	it("requires an explicit, plain opt-in without invoking getters or proxy traps", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		expectLocked(createOfflineSessionLockGuard().unlock(0), "disabled");
		for (const options of [
			null,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ ...enabled, extra: "private-marker" },
			{ ...enabled, [Symbol()]: true },
			Object.create(enabled),
			Object.defineProperty({}, "enabled", { get: trap }),
			Object.defineProperty({ ...enabled }, "idleTimeoutMs", { get: trap }),
			new Proxy(enabled, { getPrototypeOf: trap, ownKeys: trap }),
		]) {
			const guard = Reflect.apply(createOfflineSessionLockGuard, null, [options]);
			expectLocked(guard.unlock(0), "disabled");
			expectLocked(guard.lock(), "disabled");
			expectLocked(guard.suspend(), "disabled");
			expectLocked(guard.revoke(), "disabled");
		}
		const extra = Reflect.apply(createOfflineSessionLockGuard, null, [enabled, enabled]);
		expectLocked(extra.unlock(0), "disabled");
		expect(trap).not.toHaveBeenCalled();
	});

	it("snapshots a bounded idle interval and never treats zero as unlimited", () => {
		expectOpen(createOfflineSessionLockGuard(enabled).unlock(0), DEFAULT_IDLE_TIMEOUT_MS);
		for (const [input, expected] of [
			[0, MIN_IDLE_TIMEOUT_MS],
			[MIN_IDLE_TIMEOUT_MS - 1, MIN_IDLE_TIMEOUT_MS],
			[MIN_IDLE_TIMEOUT_MS + 1, MIN_IDLE_TIMEOUT_MS + 1],
			[MAX_IDLE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS],
			[Number.MAX_SAFE_INTEGER, MAX_IDLE_TIMEOUT_MS],
		]) {
			const options = { ...enabled, idleTimeoutMs: input };
			const guard = createOfflineSessionLockGuard(options);
			options.idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;
			expectOpen(guard.unlock(0), expected);
			expectOpen(guard.check(expected - 1), 1);
			expectLocked(guard.check(expected), "idle");
		}
	});

	it("fails closed on malformed policy or time without coercing or echoing input", () => {
		const coerce = vi.fn(() => {
			throw new Error("private-marker");
		});
		for (const value of [
			undefined,
			null,
			-1,
			-0,
			0.5,
			NaN,
			Infinity,
			Number.MAX_SAFE_INTEGER + 1,
			"private-marker",
			{ valueOf: coerce, toString: coerce },
		]) {
			const options = { ...enabled, idleTimeoutMs: value };
			const disabled = Reflect.apply(createOfflineSessionLockGuard, null, [options]);
			expectLocked(disabled.unlock(0), "disabled");
			const guard = createOfflineSessionLockGuard(enabled);
			expectLocked(Reflect.apply(guard.unlock, null, [value]), "invalid-clock");
			expectOpen(guard.unlock(0), DEFAULT_IDLE_TIMEOUT_MS);
			expectLocked(Reflect.apply(guard.activity, null, [value]), "invalid-clock");
			expectLocked(guard.check(1), "invalid-clock");
		}
		expect(coerce).not.toHaveBeenCalled();
	});
});

describe("offline session lifetime", () => {
	it("starts locked and only renews the interval on activity before expiry", () => {
		const guard = createOfflineSessionLockGuard(enabled);
		const limit = DEFAULT_IDLE_TIMEOUT_MS;
		expectLocked(guard.check(0), "initial");
		expectLocked(guard.activity(0), "initial");
		expectOpen(guard.unlock(0), limit);
		expectOpen(guard.check(1), limit - 1);
		expectOpen(guard.unlock(2), limit - 2);
		expectOpen(guard.activity(limit - 1), limit);
		expectOpen(guard.check(limit), limit - 1);
		expectLocked(guard.activity(2 * limit - 1), "idle");
		expectLocked(guard.activity(2 * limit), "idle");
		expectOpen(guard.unlock(2 * limit), limit);
		expectLocked(guard.check(3 * limit + 1), "idle");
	});

	it("detects regression from the latest observation and preserves it across locks", () => {
		for (const event of ["check", "activity", "unlock"] as const) {
			const guard = createOfflineSessionLockGuard(enabled);
			guard.unlock(10);
			expectOpen(guard.check(20), DEFAULT_IDLE_TIMEOUT_MS - 10);
			expectLocked(guard[event](19), "clock-regression");
			expectLocked(guard.unlock(19), "clock-regression");
			expectLocked(guard.activity(20), "clock-regression");
			expectOpen(guard.unlock(20), DEFAULT_IDLE_TIMEOUT_MS);
			guard.suspend();
			expectLocked(guard.unlock(19), "clock-regression");
		}
	});

	it("rejects missing or extra clock arguments on a live session", () => {
		const guard = createOfflineSessionLockGuard(enabled);
		for (const args of [[], [1, "private-marker"]]) {
			guard.unlock(0);
			expectLocked(Reflect.apply(guard.check, null, args), "invalid-clock");
			expectLocked(guard.activity(0), "invalid-clock");
		}
	});

	it("computes elapsed time exactly near the safe integer limit", () => {
		const guard = createOfflineSessionLockGuard(enabled);
		const end = Number.MAX_SAFE_INTEGER;
		guard.unlock(end - DEFAULT_IDLE_TIMEOUT_MS);
		expectOpen(guard.check(end - 1), 1);
		expectLocked(guard.check(end), "idle");
	});

	it("always requests both evictions and makes revocation terminal for captured handles", () => {
		const guard = createOfflineSessionLockGuard(enabled);
		const { unlock, activity } = guard;
		for (const event of ["lock", "suspend"] as const) {
			const reason = event === "lock" ? "manual" : "suspend";
			expectOpen(unlock(0), DEFAULT_IDLE_TIMEOUT_MS);
			expectLocked(guard[event](), reason);
			expectLocked(guard[event](), reason);
			expectLocked(activity(0), reason);
		}
		expectOpen(unlock(0), DEFAULT_IDLE_TIMEOUT_MS);
		expectLocked(guard.revoke(), "revoked");
		expectLocked(guard.revoke(), "revoked");
		expectLocked(guard.lock(), "revoked");
		expectLocked(guard.suspend(), "revoked");
		expectLocked(unlock(1), "revoked");
		expectLocked(activity(1), "revoked");
		expectLocked(guard.check(1), "revoked");
	});
});
