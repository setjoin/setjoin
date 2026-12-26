import { createHash, Hash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
	createOfflineBlobEvictGuard,
	MAX_ACCOUNT_BLOB_BYTES,
	MAX_ACCOUNT_BLOBS,
	MAX_ACCOUNT_DRAFT_PINS,
	MAX_BLOB_ACCOUNTS,
	type OfflineBlobEvictOptions,
} from "./offlineBlobEvictGuard";

function blob(text: string): [string, Uint8Array] {
	const bytes = Buffer.from(text);
	return [createHash("sha256").update(bytes).digest("hex"), bytes];
}

const a = blob("a");
const b = blob("b");
const c = blob("c");
const two = blob("é");
const three = blob("abc");

function fixture(maxAccountBytes = 3) {
	const guard = createOfflineBlobEvictGuard({ enabled: true, maxAccountBytes });
	const login = new AbortController();
	const session = guard.openAccount("41", login.signal)!;
	return { guard, login, session };
}

// Observe the private snapshot through the hash input without adding a test API.
function captureSnapshot(put: () => unknown): Uint8Array {
	const update = vi.spyOn(Hash.prototype, "update");
	try {
		put();
		const bytes = update.mock.calls[0]?.[0];
		if (!(bytes instanceof Uint8Array)) throw new Error("Missing hash input");
		return bytes;
	} finally {
		update.mockRestore();
	}
}

describe("offline blob admission", () => {
	it("requires an explicit main policy and snapshots a bounded integer quota", () => {
		const { signal } = new AbortController();
		const getter = vi.fn(() => true);
		expect(createOfflineBlobEvictGuard().openAccount("41", signal)).toBeNull();
		for (const policy of [
			null,
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: true, accountId: "42" },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			Object.defineProperty({ enabled: true }, "maxAccountBytes", { get: getter }),
			new Proxy({ enabled: true }, { get: getter }),
		]) {
			const guard = createOfflineBlobEvictGuard(policy as OfflineBlobEvictOptions);
			expect(guard.openAccount("41", signal)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		for (const maxAccountBytes of [0, -1, 1.5, NaN, Infinity, MAX_ACCOUNT_BLOB_BYTES + 1, "1"]) {
			const policy = { enabled: true, maxAccountBytes } as OfflineBlobEvictOptions;
			expect(createOfflineBlobEvictGuard(policy).openAccount("41", signal)).toBeNull();
		}
		const policy = { enabled: true, maxAccountBytes: 1 };
		const guard = createOfflineBlobEvictGuard(policy);
		policy.maxAccountBytes = 2;
		expect(guard.openAccount("41", signal)!.put(...two)).toBeNull();
	});

	it("binds canonical accounts to unique live signals without invoking supplied getters", () => {
		const { guard, login } = fixture();
		const { signal } = new AbortController();
		for (const id of ["", "0", "041", "-1", "41.0", "41\n", "../41", "9007199254740992"]) {
			expect(guard.openAccount(id, signal)).toBeNull();
			expect(guard.revokeAccount(id)).toBe(false);
		}
		const getter = vi.fn(() => false);
		for (const fake of [
			null,
			{ aborted: false },
			Object.create(AbortSignal.prototype),
			Object.defineProperty(new AbortController().signal, "aborted", { get: getter }),
			new Proxy(signal, { get: getter }),
			AbortSignal.abort(),
		]) {
			expect(guard.openAccount("42", fake)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(guard.openAccount("41", signal)).toBeNull();
		expect(guard.openAccount("42", login.signal)).toBeNull();
		expect(Reflect.apply(guard.openAccount, null, ["42", signal, "41"])).toBeNull();
		expect(Reflect.apply(guard.revokeAccount, null, ["41", "42"])).toBe(false);
		expect(guard.openAccount("9007199254740991", signal)).not.toBeNull();
	});

	it("rejects malformed digests, ambiguous arguments and unsafe views before eviction", () => {
		const { session } = fixture();
		const [hash, bytes] = three;
		expect(session.put(...three)).not.toBeNull();
		for (const bad of [hash.toUpperCase(), hash.slice(1), hash + "\n", "g".repeat(64), "../"]) {
			expect(session.put(bad, bytes)).toBeNull();
			expect(session.pinDraft(bad)).toBeNull();
			expect(session.get(bad)).toBeNull();
		}
		const shared = new Uint8Array(new SharedArrayBuffer(1));
		shared.set(a[1]);
		Object.defineProperty(shared, "buffer", { value: new ArrayBuffer(1) });
		const [largeHash, large] = blob("abcd");
		Object.defineProperty(large, "byteLength", { value: 1 });
		expect(session.put(largeHash, large)).toBeNull();
		expect(session.put(...blob(""))).toBeNull();
		for (const bad of [null, [97], "a", new DataView(bytes.buffer), shared, new Proxy(a[1], {})]) {
			expect(Reflect.apply(session.put, null, [a[0], bad])).toBeNull();
		}
		expect(Reflect.apply(session.put, null, [...a, "42"])).toBeNull();
		expect(Reflect.apply(session.get, null, [hash, "42"])).toBeNull();
		expect(Reflect.apply(session.pinDraft, null, [hash, "42"])).toBeNull();
		expect(session.get(hash)).toEqual(new Uint8Array(bytes));
	});

	it("verifies the exact input view and returns independent, reverified copies", () => {
		const { session } = fixture();
		const [hash, bytes] = three;
		const source = Buffer.from("xabcx").subarray(1, 4);
		const owned = captureSnapshot(() => session.put(hash, source));
		source.fill(0);
		const hit = session.get(hash)!;
		expect(hit).toEqual(new Uint8Array(bytes));
		expect(hit.buffer.byteLength).toBe(3);
		hit.fill(0);
		expect(session.get(hash)).toEqual(new Uint8Array(bytes));
		owned[0] ^= 1;
		expect(session.get(hash)).toBeNull();
		expect(session.put(...a)).toBeNull();
	});
});

describe("account-local LRU and draft references", () => {
	it("promotes only the hit without consulting a clock", () => {
		const { session } = fixture(2);
		session.put(...a);
		session.put(...b);
		expect(session.get(a[0])).not.toBeNull();
		expect(session.put(...c)?.evictedCount).toBe(1);
		expect(session.get(b[0])).toBeNull();
		expect(session.get(a[0])).not.toBeNull();
		expect(session.get(c[0])).not.toBeNull();
	});

	it("promotes verified retries and returns only frozen byte and eviction totals", () => {
		const { session } = fixture(4);
		session.put(...a);
		session.put(...two);
		const full = session.put(...b);
		expect(full).toEqual({ evictedCount: 0, evictedBytes: 0, retainedBytes: 4 });
		expect(session.get(a[0])).not.toBeNull();
		expect(session.put(...two)).toEqual(full);
		const receipt = session.put(...three);
		expect(Object.isFrozen(receipt)).toBe(true);
		expect(receipt).toStrictEqual({ evictedCount: 3, evictedBytes: 4, retainedBytes: 3 });
		expect(session.get(three[0])).toEqual(new Uint8Array(three[1]));
		for (const [hash] of [a, b, two]) expect(session.get(hash)).toBeNull();
	});

	it("leaves recency and contents intact on digest mismatch, including retries", () => {
		const { session } = fixture(2);
		session.put(...a);
		session.put(...b);
		expect(session.put(a[0], b[1])).toBeNull();
		expect(session.put(c[0], b[1])).toBeNull();
		expect(session.put(...c)?.evictedBytes).toBe(1);
		expect(session.get(a[0])).toBeNull();
		expect(session.get(b[0])).not.toBeNull();
		expect(session.get(c[0])).not.toBeNull();
	});

	it("does not partially evict when pins prevent admission or a later victim is corrupt", () => {
		const { session } = fixture();
		const first = captureSnapshot(() => session.put(...a));
		const second = captureSnapshot(() => session.put(...b));
		session.put(...c);
		const pin = session.pinDraft(c[0])!;
		expect(session.put(...three)).toBeNull();
		expect(session.unpinDraft(pin)).toBe(true);
		second[0] ^= 1;
		expect(session.put(...three)).toBeNull();
		expect(first).toEqual(new Uint8Array(a[1]));
		second[0] ^= 1;
		expect(session.put(...two)?.evictedCount).toBe(2);
		expect(first[0]).toBe(0);
		expect(second[0]).toBe(0);
		expect(session.get(c[0])).not.toBeNull();
	});

	it("protects references acquired before and after admission until exact release", () => {
		const { session } = fixture(2);
		const first = session.pinDraft(a[0])!;
		const owned = captureSnapshot(() => session.put(...a));
		const second = session.pinDraft(a[0])!;
		const retry = captureSnapshot(() => session.put(...a));
		expect(retry[0]).toBe(0);
		expect(owned).toEqual(new Uint8Array(a[1]));
		expect(Object.isFrozen(first)).toBe(true);
		expect(first).toStrictEqual({ pinned: true });
		expect(first).not.toBe(second);
		expect(session.unpinDraft({ ...first })).toBe(false);
		expect(session.unpinDraft(first)).toBe(true);
		expect(session.unpinDraft(first)).toBe(false);
		expect(Reflect.apply(session.unpinDraft, null, [second, "42"])).toBe(false);
		session.put(...b);
		session.put(...c);
		expect(session.get(b[0])).toBeNull();
		expect(session.put(...two)).toBeNull();
		expect(session.get(a[0])).not.toBeNull();
		expect(session.unpinDraft(second)).toBe(true);
		expect(session.put(...two)?.evictedBytes).toBe(2);
		expect(owned[0]).toBe(0);
	});

	it("isolates identical digests, quotas, receipts and pins across concurrent accounts", () => {
		const { guard, session } = fixture(1);
		const other = guard.openAccount("42", new AbortController().signal)!;
		const receipt = session.put(...a);
		const pin = session.pinDraft(a[0])!;
		expect(other.get(a[0])).toBeNull();
		expect(other.put(...a)).toEqual(receipt);
		const foreign = other.pinDraft(a[0])!;
		expect(other.unpinDraft(pin)).toBe(false);
		expect(session.unpinDraft(foreign)).toBe(false);
		expect(other.unpinDraft(foreign)).toBe(true);
		expect(other.put(...b)?.evictedCount).toBe(1);
		expect(session.get(b[0])).toBeNull();
		expect(session.put(...b)).toBeNull();
		expect(session.get(a[0])).not.toBeNull();
		guard.revokeAccount("41");
		expect(other.get(b[0])).not.toBeNull();
	});

	it("enforces entry, pin and account ceilings even for tiny blobs", () => {
		const guard = createOfflineBlobEvictGuard({ enabled: true });
		const session = guard.openAccount("1", new AbortController().signal)!;
		for (let i = 2; i <= MAX_BLOB_ACCOUNTS; i++) {
			expect(guard.openAccount(String(i), new AbortController().signal)).not.toBeNull();
		}
		const next = new AbortController();
		expect(guard.openAccount("999", next.signal)).toBeNull();
		for (let i = 0; i < MAX_ACCOUNT_BLOBS; i++) session.put(...blob(String(i)));
		const [oldest] = blob("0");
		const pin = session.pinDraft(oldest)!;
		for (let i = 1; i < MAX_ACCOUNT_DRAFT_PINS; i++) session.pinDraft(a[0]);
		expect(session.pinDraft(b[0])).toBeNull();
		expect(session.put(...b)?.evictedCount).toBe(1);
		expect(session.get(oldest)).not.toBeNull();
		expect(session.get(blob("1")[0])).toBeNull();
		expect(session.unpinDraft(pin)).toBe(true);
		expect(session.pinDraft(b[0])).not.toBeNull();
		session.logout();
		expect(guard.openAccount("999", next.signal)).not.toBeNull();
	});
});

describe("offline blob lifecycle", () => {
	it.each(["abort", "logout", "revoke"])("wipes pins and fences old handles on %s", (end) => {
		const { guard, session, login } = fixture();
		const owned = captureSnapshot(() => session.put(...three));
		const pin = session.pinDraft(three[0])!;
		if (end === "abort") login.abort();
		if (end === "logout") session.logout();
		if (end === "revoke") expect(guard.revokeAccount("41")).toBe(true);
		expect(owned).toEqual(new Uint8Array(3));
		expect(guard.revokeAccount("41")).toBe(false);
		expect(guard.openAccount("41", login.signal)).toBeNull();
		const fresh = guard.openAccount("41", new AbortController().signal)!;
		expect(fresh.get(three[0])).toBeNull();
		expect(fresh.unpinDraft(pin)).toBe(false);
		expect(fresh.put(...three)?.evictedCount).toBe(0);
		session.logout();
		login.abort();
		expect(session.put(...a)).toBeNull();
		expect(session.get(three[0])).toBeNull();
		expect(session.pinDraft(three[0])).toBeNull();
		expect(session.unpinDraft(pin)).toBe(false);
		expect(fresh.put(...a)?.evictedCount).toBe(1);
	});

	it("denies earlier abort listeners and purges even if propagation stops", () => {
		const guard = createOfflineBlobEvictGuard({ enabled: true });
		const login = new AbortController();
		const before = vi.fn((event: Event) => {
			event.stopImmediatePropagation();
			return session.get(a[0]);
		});
		login.signal.addEventListener("abort", before);
		const session = guard.openAccount("41", login.signal)!;
		const owned = captureSnapshot(() => session.put(...a));
		login.abort();
		expect(before).toHaveReturnedWith(null);
		expect(owned[0]).toBe(0);
	});

	it("suppresses private crypto diagnostics without losing or promoting data", () => {
		const { session } = fixture(2);
		session.put(...a);
		session.put(...b);
		const digest = vi.spyOn(Hash.prototype, "digest").mockImplementation(() => {
			throw new Error("private diagnostic");
		});
		try {
			expect(session.get(a[0])).toBeNull();
			expect(session.put(...c)).toBeNull();
		} finally {
			digest.mockRestore();
		}
		expect(session.put(...c)?.evictedCount).toBe(1);
		expect(session.get(a[0])).toBeNull();
		expect(session.get(b[0])).not.toBeNull();
	});
});
