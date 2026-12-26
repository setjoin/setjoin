import { describe, expect, it, vi } from "vitest";
import {
	createOfflinePowerSuspendGuard,
	type OfflinePowerSuspendDecision,
} from "./offlinePowerSuspendGuard";
import { DEFAULT_IDLE_TIMEOUT_MS as timeout } from "./offlineSessionLockGuard";

const enabled = Object.freeze({ enabled: true });

function expectLocked(decision: OfflinePowerSuspendDecision, reason: string) {
	expect(decision).toStrictEqual({ state: "locked", reason, evictCache: true, evictKeys: true });
	expect(Object.isFrozen(decision)).toBe(true);
}

function expectOpen(decision: OfflinePowerSuspendDecision, remainingMs: number) {
	expect(decision).toStrictEqual({
		state: "unlocked",
		remainingMs,
		evictCache: false,
		evictKeys: false,
	});
	expect(Object.isFrozen(decision)).toBe(true);
}

describe("offline power event policy", () => {
	it("requires exactly one plain opt-in without reading accessors or entering proxies", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const revoked = Proxy.revocable(enabled, {});
		revoked.revoke();
		expectLocked(createOfflinePowerSuspendGuard().unlock(0), "disabled");
		for (const options of [
			null,
			undefined,
			[],
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ ...enabled, idleTimeoutMs: timeout },
			{ ...enabled, [Symbol()]: true },
			Object.create(enabled),
			Object.assign(Object.create(null), enabled),
			Object.defineProperty({}, "enabled", { value: true }),
			Object.defineProperty({}, "enabled", { enumerable: true, get: trap }),
			Object.defineProperty({ ...enabled }, "extra", { get: trap }),
			new Proxy(enabled, {
				get: trap,
				getPrototypeOf: trap,
				ownKeys: trap,
				getOwnPropertyDescriptor: trap,
			}),
			revoked.proxy,
		]) {
			const guard = Reflect.apply(createOfflinePowerSuspendGuard, null, [options]);
			expectLocked(guard.unlock(0), "disabled");
			expectLocked(guard.resume(0), "disabled");
			expectLocked(guard.suspend(), "disabled");
			expectLocked(guard.revoke(), "disabled");
		}
		const extra = Reflect.apply(createOfflinePowerSuspendGuard, null, [enabled, "private-marker"]);
		expectLocked(extra.unlock(0), "disabled");
		expect(trap).not.toHaveBeenCalled();
	});

	it("snapshots opt-in and starts locked until authenticated", () => {
		const options = { enabled: true };
		const guard = createOfflinePowerSuspendGuard(options);
		options.enabled = false;
		expect(Object.isFrozen(guard)).toBe(true);
		expectLocked(guard.resume(0), "initial");
		expectLocked(guard.activity(0), "initial");
		expectOpen(guard.unlock(0), timeout);
	});

	it("locks immediately on suspend, screen lock and lid close even with stray payloads", () => {
		const guard = createOfflinePowerSuspendGuard(enabled);
		for (const [event, reason] of [
			["suspend", "suspend"],
			["lockScreen", "lock-screen"],
			["lidClose", "lid-close"],
		] as const) {
			expectOpen(guard.unlock(10), timeout);
			expectLocked(Reflect.apply(guard[event], null, ["private-marker"]), reason);
			expectLocked(guard[event](), reason);
			expectLocked(guard.resume(10), reason);
			expectLocked(guard.activity(10), reason);
		}
	});

	it("fences captured callbacks permanently after shutdown or revocation", () => {
		for (const event of ["shutdown", "revoke"] as const) {
			const guard = createOfflinePowerSuspendGuard(enabled);
			const { unlock, resume, activity } = guard;
			const reason = event === "revoke" ? "revoked" : "shutdown";
			expectOpen(unlock(1), timeout);
			expectLocked(guard[event](), reason);
			expectLocked(guard.suspend(), reason);
			expectLocked(guard.shutdown(), reason);
			expectLocked(guard.revoke(), reason);
			expectLocked(resume(NaN), reason);
			expectLocked(activity(2), reason);
			expectLocked(unlock(2), reason);
		}
	});
});

describe("offline resume clock", () => {
	it("expires without a suspend event and never counts resume as activity", () => {
		const guard = createOfflinePowerSuspendGuard(enabled);
		expectOpen(guard.unlock(0), timeout);
		expectOpen(guard.activity(1), timeout);
		expectOpen(guard.resume(1), timeout);
		expectOpen(guard.resume(timeout), 1);
		expectLocked(guard.resume(timeout + 1), "idle");
		expectLocked(guard.resume(timeout + 2), "idle");
	});

	it("tracks the latest observation across locks and refuses regressed authentication", () => {
		const guard = createOfflinePowerSuspendGuard(enabled);
		guard.unlock(10);
		expectOpen(guard.resume(20), timeout - 10);
		expectLocked(guard.resume(19), "clock-regression");
		expectLocked(guard.resume(20), "clock-regression");
		expectOpen(guard.unlock(20), timeout);
		guard.suspend();
		expectLocked(guard.resume(30), "suspend");
		expectLocked(guard.resume(29), "clock-regression");
		expectLocked(guard.unlock(29), "clock-regression");
		expectOpen(guard.unlock(30), timeout);
	});

	it("compares elapsed milliseconds exactly at the safe integer limit", () => {
		const guard = createOfflinePowerSuspendGuard(enabled);
		const end = Number.MAX_SAFE_INTEGER;
		expectOpen(guard.unlock(end - timeout), timeout);
		expectOpen(guard.resume(end - 1), 1);
		expectLocked(guard.resume(end), "idle");
	});

	it("locks on unsafe clocks and wrong arity without coercion or disclosure", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const guard = createOfflinePowerSuspendGuard(enabled);
		for (const args of [
			[],
			[0, "private-marker"],
			[undefined],
			[null],
			[-1],
			[-0],
			[0.5],
			[NaN],
			[Infinity],
			[Number.MAX_SAFE_INTEGER + 1],
			[1n],
			["private-marker"],
			[{ valueOf: trap, toString: trap }],
			[new Proxy({}, { get: trap })],
		]) {
			expectOpen(guard.unlock(0), timeout);
			expectLocked(Reflect.apply(guard.resume, null, args), "invalid-clock");
			expectLocked(guard.resume(0), "invalid-clock");
		}
		expect(trap).not.toHaveBeenCalled();
	});
});
