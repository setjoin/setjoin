import { describe, expect, it, vi } from "vitest";
import {
	createOfflineCredentialEvictGuard,
	type OfflineCredentialWiper,
} from "./offlineCredentialEvictGuard";

const complete = { cancelled: true, tokensWiped: true, keysWiped: true };

function fixture(wipe: OfflineCredentialWiper = () => true) {
	const native = vi.fn(wipe);
	const guard = createOfflineCredentialEvictGuard(native, { enabled: true });
	const login = new AbortController();
	const session = guard.openAccount("1", login.signal)!;
	return { native, guard, login, session };
}

describe("offline credential admission", () => {
	it("requires explicit main policy and a synchronous wiper without invoking getters", () => {
		const { signal } = new AbortController();
		const wipe = vi.fn(() => true);
		const getter = vi.fn(() => true);
		expect(createOfflineCredentialEvictGuard(wipe).openAccount("1", signal)).toBeNull();
		for (const options of [
			null,
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: true, extra: true },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			new Proxy({ enabled: true }, {}),
		]) {
			const guard = createOfflineCredentialEvictGuard(wipe, options);
			expect(guard.openAccount("1", signal)).toBeNull();
		}
		for (const invalid of [null, {}, async () => true, new Proxy(wipe, {})]) {
			const guard = createOfflineCredentialEvictGuard(invalid as OfflineCredentialWiper, {
				enabled: true,
			});
			expect(guard.openAccount("1", signal)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(wipe).not.toHaveBeenCalled();
	});

	it("rejects ambiguous accounts, forged or dead logins and extra arguments", () => {
		const { guard, native, session } = fixture();
		const { signal } = new AbortController();
		for (const id of ["", "0", "01", "-1", "1.0", " 1", "1\n", "9007199254740992", "../1"]) {
			expect(guard.openAccount(id, signal)).toBeNull();
			expect(guard.revokeAccount(id)).toBeNull();
		}
		const getter = vi.fn(() => false);
		for (const fake of [
			null,
			{ aborted: false },
			Object.create(AbortSignal.prototype),
			AbortSignal.abort(),
			new Proxy(signal, {}),
			Object.defineProperty(new AbortController().signal, "aborted", { get: getter }),
		]) {
			expect(guard.openAccount("2", fake)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(Reflect.apply(guard.openAccount, null, ["2", signal, "1"])).toBeNull();
		expect(Reflect.apply(guard.revokeAccount, null, ["1", "2"])).toBeNull();
		expect(guard.revokeAccount("2")).toBeNull();
		expect(native).not.toHaveBeenCalled();
		expect(session.isActive()).toBe(true);
		expect(guard.openAccount("9007199254740991", signal)).not.toBeNull();
	});

	it("bounds account state without displacing another login", () => {
		const { guard, session, native } = fixture();
		for (let i = 2; i <= 64; i++) {
			expect(guard.openAccount(String(i), new AbortController().signal)).not.toBeNull();
		}
		const { signal } = new AbortController();
		expect(guard.openAccount("65", signal)).toBeNull();
		expect(native).not.toHaveBeenCalled();
		session.logout();
		expect(guard.openAccount("65", signal)).not.toBeNull();
	});
});

describe("offline credential custody", () => {
	it("zeroes replaced and current token buffers in place without trusting view overrides", () => {
		const { session } = fixture();
		const access = Uint8Array.of(1, 2);
		const refresh = Uint8Array.of(3);
		const replacement = new Uint8Array(16 * 1024).fill(4);
		const getter = vi.fn();
		Object.defineProperty(access, "fill", { get: getter });
		Object.defineProperty(access, "buffer", { get: getter });
		expect(session.setToken("access", access)).toBe(true);
		expect(session.setToken("refresh", refresh)).toBe(true);
		expect(() => structuredClone(refresh, { transfer: [refresh.buffer] })).toThrow();
		expect(session.setToken("access", replacement)).toBe(true);
		expect([...access]).toEqual([0, 0]);
		expect([...refresh]).toEqual([3]);
		expect(session.logout()).toStrictEqual(complete);
		expect(replacement.every((byte) => byte === 0)).toBe(true);
		expect([...refresh]).toEqual([0]);
		expect(getter).not.toHaveBeenCalled();
	});

	it("rejects shared, aliased, oversized and malformed token buffers", () => {
		const { session, guard } = fixture();
		const other = guard.openAccount("2", new AbortController().signal)!;
		const bytes = Uint8Array.of(1, 2);
		expect(other.setToken("access", bytes)).toBe(true);
		const oversized = new Uint8Array(16 * 1024 + 1);
		Object.defineProperty(oversized, "byteLength", { value: 1 });
		for (const value of [
			null,
			"invalid",
			[1],
			new Uint8Array(),
			new Uint8Array(new SharedArrayBuffer(2)),
			new Uint8Array(bytes.buffer),
			new Uint8Array(3).subarray(1),
			new Proxy(bytes, {}),
			oversized,
		]) {
			expect(session.setToken("access", value as Uint8Array)).toBe(false);
		}
		expect(Reflect.apply(session.setToken, null, ["other", Uint8Array.of(1)])).toBe(false);
		expect(Reflect.apply(session.setToken, null, ["access", Uint8Array.of(1), "2"])).toBe(false);
		session.logout();
		expect([...bytes]).toEqual([1, 2]);
		other.logout();
		expect([...bytes]).toEqual([0, 0]);
	});
});

describe("account-scoped synchronous eviction", () => {
	it("cancels all in-flight work and wipes only the revoked account before returning", async () => {
		const keys = new Map([
			["1", Uint8Array.of(5)],
			["2", Uint8Array.of(6)],
		]);
		const { guard, login, session, native } = fixture((id, target) => {
			if (target === "keys") keys.get(id)!.fill(0);
			return true;
		});
		expect(guard.openAccount("2", login.signal)).toBeNull();
		const other = guard.openAccount("2", new AbortController().signal)!;
		const first = Uint8Array.of(7);
		const second = Uint8Array.of(8);
		session.setToken("access", first);
		other.setToken("access", second);
		const cancel = vi.fn();
		for (const work of ["read", "refresh"]) {
			session.signal.addEventListener("abort", () => cancel(work, session.isActive(), first[0]));
		}
		const lateWrite = Promise.resolve().then(() => session.setToken("access", Uint8Array.of(9)));
		const receipt = guard.revokeAccount("1");
		expect(cancel.mock.calls).toEqual([
			["read", false, 0],
			["refresh", false, 0],
		]);
		expect(session.signal.aborted).toBe(true);
		expect(other.signal.aborted).toBe(false);
		expect(other.isActive()).toBe(true);
		expect([...second]).toEqual([8]);
		expect(keys.get("1")![0]).toBe(0);
		expect(keys.get("2")![0]).toBe(6);
		expect(receipt).toStrictEqual(complete);
		expect(Object.isFrozen(receipt)).toBe(true);
		expect(session.logout()).toBe(receipt);
		expect(guard.revokeAccount("1")).toBe(receipt);
		login.abort();
		expect(native.mock.calls).toEqual([
			["1", "tokens"],
			["1", "keys"],
		]);
		expect(await lateWrite).toBe(false);
	});

	it("fences earlier login listeners and never forwards a sensitive abort reason", () => {
		const login = new AbortController();
		const guard = createOfflineCredentialEvictGuard(() => true, { enabled: true });
		const duringAbort = vi.fn((event: Event) => {
			event.stopImmediatePropagation();
			return session.setToken("refresh", Uint8Array.of(4));
		});
		login.signal.addEventListener("abort", duringAbort);
		const session = guard.openAccount("1", login.signal)!;
		const bytes = Uint8Array.of(3);
		session.setToken("access", bytes);
		login.abort(new Error("private marker"));
		expect(duringAbort).toHaveReturnedWith(false);
		expect(session.signal.aborted).toBe(true);
		expect(session.signal.reason).toBe("revoked");
		expect([...bytes]).toEqual([0]);
		expect(session.logout()).toStrictEqual(complete);
	});

	it("blocks reentry and makes stale logout and abort harmless after a fresh login", () => {
		const { guard, login, session, native } = fixture();
		const next = new AbortController();
		const reenter = vi.fn(() => [
			guard.revokeAccount("1"),
			session.logout(),
			guard.openAccount("1", next.signal),
		]);
		session.signal.addEventListener("abort", reenter);
		expect(guard.openAccount("1", next.signal)).toBeNull();
		const receipt = session.logout();
		expect(reenter).toHaveReturnedWith([null, null, null]);
		expect(guard.openAccount("1", login.signal)).toBeNull();
		expect(guard.openAccount("2", login.signal)).toBeNull();
		const fresh = guard.openAccount("1", next.signal)!;
		login.abort();
		expect(session.logout()).toBe(receipt);
		expect(session.isActive()).toBe(false);
		expect(fresh.isActive()).toBe(true);
		expect(native).toHaveBeenCalledTimes(2);
	});

	it("still wipes both targets when transport cancellation throws", () => {
		const { guard, session, native } = fixture();
		const abort = vi.spyOn(AbortController.prototype, "abort").mockImplementationOnce(() => {
			throw new Error("private marker");
		});
		try {
			expect(session.logout()).toStrictEqual({ ...complete, cancelled: false });
		} finally {
			abort.mockRestore();
		}
		expect(session.isActive()).toBe(false);
		expect(guard.openAccount("1", new AbortController().signal)).toBeNull();
		expect(guard.revokeAccount("1")).toStrictEqual(complete);
		expect(session.signal.aborted).toBe(true);
		expect(native).toHaveBeenCalledTimes(2);
	});

	it.each(["tokens", "keys"] as const)("retries only failed %s without leaks", (failed) => {
		const stringify = vi.fn(() => "private marker");
		let retry = false;
		const { guard, session, native } = fixture((_id, target) => {
			if (target === failed && !retry) {
				throw Object.assign(new Error("private marker"), { toString: stringify });
			}
			return true;
		});
		const receipt = session.logout();
		expect(receipt).toStrictEqual({
			cancelled: true,
			tokensWiped: failed !== "tokens",
			keysWiped: failed !== "keys",
		});
		expect(stringify).not.toHaveBeenCalled();
		expect(session.signal.aborted).toBe(true);
		expect(session.isActive()).toBe(false);
		expect(guard.openAccount("1", new AbortController().signal)).toBeNull();
		expect(guard.openAccount("2", new AbortController().signal)).not.toBeNull();
		retry = true;
		const done = guard.revokeAccount("1");
		expect(done).toStrictEqual(complete);
		expect(session.logout()).toBe(done);
		expect(native.mock.calls).toEqual([
			["1", "tokens"],
			["1", "keys"],
			["1", failed],
		]);
		expect(guard.openAccount("1", new AbortController().signal)).not.toBeNull();
	});

	it("fails closed on misleading native results and rejected promises", () => {
		const bad = (_id: string, target: string): unknown =>
			target === "keys" ? Promise.reject(new Error("private marker")) : "private marker";
		const { guard, session } = fixture(bad as OfflineCredentialWiper);
		expect(session.logout()).toStrictEqual({
			cancelled: true,
			tokensWiped: false,
			keysWiped: false,
		});
		expect(guard.openAccount("1", new AbortController().signal)).toBeNull();
	});
});
