import { describe, expect, it, vi } from "vitest";
import {
	createOfflineTrayActionGuard,
	type OfflineTrayActionDecision,
	TRAY_ACTION_COOLDOWN_MS,
} from "./offlineTrayActionGuard";

const enabled = { enabled: true } as const;
const sensitive = ["open", "pause", "resume"] as const;
const cooldown = TRAY_ACTION_COOLDOWN_MS;

function expectDenied(decision: OfflineTrayActionDecision, reason: string) {
	expect(decision).toStrictEqual({ allowed: false, reason });
	expect(Object.isFrozen(decision)).toBe(true);
}

function expectAllowed(decision: OfflineTrayActionDecision, actionId: string) {
	expect(decision).toStrictEqual({ allowed: true, actionId });
	expect(Object.isFrozen(decision)).toBe(true);
}

describe("offline tray action policy", () => {
	it("requires a single plain opt-in without running accessors or proxy traps", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const revoked = Proxy.revocable(enabled, {});
		revoked.revoke();
		expectDenied(createOfflineTrayActionGuard().dispatch("quit", 0), "disabled");
		for (const options of [
			undefined,
			null,
			{},
			[],
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ ...enabled, command: "private-marker" },
			{ ...enabled, [Symbol()]: true },
			Object.defineProperty({ ...enabled }, "token", { value: "private-marker" }),
			Object.defineProperty({}, "enabled", { enumerable: true, get: trap }),
			Object.create(enabled),
			Object.assign(Object.create(null), enabled),
			new Proxy(enabled, { getPrototypeOf: trap, ownKeys: trap, getOwnPropertyDescriptor: trap }),
			revoked.proxy,
		]) {
			const guard = Reflect.apply(createOfflineTrayActionGuard, null, [options]);
			guard.unlock();
			expectDenied(guard.dispatch("open", 0), "disabled");
			expectDenied(guard.dispatch("quit", 0), "disabled");
		}
		const extra = Reflect.apply(createOfflineTrayActionGuard, null, [enabled, enabled]);
		expectDenied(extra.dispatch("quit", 0), "disabled");
		expect(trap).not.toHaveBeenCalled();
	});

	it("snapshots opt-in and returns only the exact menu ID on success", () => {
		const options = { enabled: true };
		const guard = createOfflineTrayActionGuard(options);
		options.enabled = false;
		expect(Object.isFrozen(guard)).toBe(true);
		guard.unlock();
		for (const [index, id] of [...sensitive, "quit"].entries()) {
			expectAllowed(guard.dispatch(id, index * cooldown), id);
		}
	});

	it("rejects commands, URLs and payloads without coercion, disclosure or clock changes", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const guard = createOfflineTrayActionGuard(enabled);
		guard.unlock();
		for (const id of [
			null,
			undefined,
			true,
			0,
			"",
			"OPEN",
			" open",
			"open\n",
			"open\u0000",
			"re\u202esume",
			"__proto__",
			"constructor",
			"open; private-marker",
			"https://example.invalid/?token=private-marker",
			"setjoin://private-marker",
			["open"],
			{ actionId: "open", command: "private-marker" },
			{ toString: trap, valueOf: trap },
			Object.defineProperty({}, "actionId", { get: trap }),
			new Proxy({}, { get: trap, getPrototypeOf: trap }),
		]) {
			expectDenied(guard.dispatch(id, Number.MAX_SAFE_INTEGER), "invalid-action");
		}
		for (const args of [[], ["open"], ["open", 10, { token: "private-marker" }]]) {
			expectDenied(Reflect.apply(guard.dispatch, null, args), "invalid-action");
		}
		expect(trap).not.toHaveBeenCalled();
		expectAllowed(guard.dispatch("open", 0), "open");
	});
});

describe("offline tray session", () => {
	it("permits only quit until authentication and after lock or suspend", () => {
		const guard = createOfflineTrayActionGuard(enabled);
		Reflect.apply(guard.unlock, null, ["private-marker"]);
		for (const id of sensitive) expectDenied(guard.dispatch(id, 0), "locked");
		expectAllowed(guard.dispatch("quit", 0), "quit");
		guard.unlock();
		expectAllowed(guard.dispatch("open", cooldown), "open");
		guard.lock();
		for (const id of sensitive) expectDenied(guard.dispatch(id, 2 * cooldown), "locked");
		guard.unlock();
		guard.suspend();
		for (const id of sensitive) expectDenied(guard.dispatch(id, 2 * cooldown), "suspended");
		expectAllowed(guard.dispatch("quit", 2 * cooldown), "quit");
		guard.unlock();
		expectAllowed(guard.dispatch("resume", 3 * cooldown), "resume");
	});

	it("permanently fences captured callbacks on revocation", () => {
		const guard = createOfflineTrayActionGuard(enabled);
		const { unlock, dispatch } = guard;
		unlock();
		guard.revoke();
		guard.lock();
		guard.suspend();
		unlock();
		for (const id of [...sensitive, "quit"]) expectDenied(dispatch(id, 0), "revoked");
	});
});

describe("offline tray monotonic cooldown", () => {
	it("shares the cap across IDs and lock transitions without charging denied clicks", () => {
		const guard = createOfflineTrayActionGuard(enabled);
		guard.unlock();
		expectAllowed(guard.dispatch("open", 0), "open");
		expectDenied(guard.dispatch("open", 0), "rate-limited");
		guard.lock();
		expectDenied(guard.dispatch("quit", 1), "rate-limited");
		guard.unlock();
		expectDenied(guard.dispatch("pause", cooldown - 1), "rate-limited");
		expectDenied(guard.dispatch("resume", cooldown - 2), "clock-regression");
		expectAllowed(guard.dispatch("resume", cooldown), "resume");
	});

	it("remembers the latest clock across session denials without consuming the budget", () => {
		const guard = createOfflineTrayActionGuard(enabled);
		expectDenied(guard.dispatch("open", 10), "locked");
		guard.unlock();
		expectDenied(guard.dispatch("open", 9), "clock-regression");
		expectAllowed(guard.dispatch("open", 10), "open");
	});

	it("rejects unsafe clocks without coercion or resetting an existing cooldown", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const guard = createOfflineTrayActionGuard(enabled);
		expectAllowed(guard.dispatch("quit", 0), "quit");
		for (const time of [
			-0,
			-1,
			0.5,
			NaN,
			Infinity,
			Number.MAX_SAFE_INTEGER + 1,
			"private-marker",
			1n,
			undefined,
			null,
			{ valueOf: trap },
		]) {
			expectDenied(Reflect.apply(guard.dispatch, null, ["quit", time]), "invalid-clock");
		}
		expect(trap).not.toHaveBeenCalled();
		expectDenied(guard.dispatch("quit", cooldown - 1), "rate-limited");
		expectAllowed(guard.dispatch("quit", cooldown), "quit");
	});

	it("compares elapsed time exactly at the safe integer limit", () => {
		const { dispatch } = createOfflineTrayActionGuard(enabled);
		const end = Number.MAX_SAFE_INTEGER;
		expectAllowed(dispatch("quit", end - cooldown), "quit");
		expectDenied(dispatch("quit", end - 1), "rate-limited");
		expectAllowed(dispatch("quit", end), "quit");
		expectDenied(dispatch("quit", end), "rate-limited");
	});
});
