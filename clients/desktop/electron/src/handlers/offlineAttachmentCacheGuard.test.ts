import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
	createOfflineAttachmentCacheGuard,
	type OfflineAttachmentCacheOptions,
} from "./offlineAttachmentCacheGuard";

const abc = Buffer.from("abc");
const hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const plain = "text/plain";

function digest(bytes: Uint8Array): string {
	return createHash("sha256").update(bytes).digest("hex");
}

function fixture(maxFileBytes = 3, maxTotalBytes = 6) {
	const cache = createOfflineAttachmentCacheGuard({ enabled: true, maxFileBytes, maxTotalBytes });
	const login = new AbortController();
	const inbox = cache.openMailbox("1", "12", login.signal)!;
	return { cache, login, inbox };
}

describe("offline attachment cache admission", () => {
	it("defaults off and only accepts an explicit main-process policy without getters", () => {
		const { signal } = new AbortController();
		expect(createOfflineAttachmentCacheGuard().openMailbox("1", "2", signal)).toBeNull();
		const getter = vi.fn(() => true);
		for (const options of [
			null,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ enabled: true, path: "ignored" },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			Object.defineProperty({ enabled: true }, "maxFileBytes", { get: getter }),
			new Proxy({ enabled: true }, {}),
		]) {
			const cache = createOfflineAttachmentCacheGuard(options as OfflineAttachmentCacheOptions);
			expect(cache.openMailbox("1", "2", signal)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
	});

	it("rejects forged signals without binding the account", () => {
		const cache = createOfflineAttachmentCacheGuard({ enabled: true });
		const forged: AbortSignal = Object.create(AbortSignal.prototype);
		expect(cache.openMailbox("1", "12", forged)).toBeNull();
		Object.defineProperty(forged, "aborted", { value: false });
		expect(cache.openMailbox("1", "12", forged)).toBeNull();
		expect(cache.openMailbox("1", "12", new AbortController().signal)).not.toBeNull();
	});

	it("refuses malformed or excessive budgets and snapshots valid limits", () => {
		const { signal } = new AbortController();
		for (const key of ["maxFileBytes", "maxTotalBytes"]) {
			for (const value of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER, "3", null]) {
				const cache = createOfflineAttachmentCacheGuard({ enabled: true, [key]: value });
				expect(cache.openMailbox("1", "2", signal)).toBeNull();
			}
		}
		const options = { enabled: true, maxFileBytes: 2 };
		const cache = createOfflineAttachmentCacheGuard(options);
		options.maxFileBytes = 4;
		expect(cache.openMailbox("1", "2", signal)!.put(hash, abc, plain)).toBe(false);
	});

	it("rejects paths, noncanonical scopes, malformed addresses and extra arguments", () => {
		const { cache, login, inbox } = fixture();
		for (const id of ["", "0", "01", "-1", "1.0", " 1", "1\n", "9223372036854775808"]) {
			expect(cache.openMailbox(id, "12", login.signal)).toBeNull();
			expect(cache.openMailbox("1", id, login.signal)).toBeNull();
		}
		expect(cache.openMailbox("9007199254740992", "12", login.signal)).toBeNull();
		expect(cache.openMailbox("1", "9223372036854775807", login.signal)).not.toBeNull();
		for (const path of ["..", "../12", "..\\12", "%2e%2e%2f12", "/12", "X:12", "12\0"]) {
			expect(cache.openMailbox(path, "12", login.signal)).toBeNull();
			expect(cache.openMailbox("1", path, login.signal)).toBeNull();
			expect(inbox.put(path + hash, abc, plain)).toBe(false);
			expect(inbox.get(path + hash)).toBeNull();
		}
		for (const bad of [hash.toUpperCase(), hash.slice(1), hash + "\n", "g".repeat(64)]) {
			expect(inbox.put(bad, abc, plain)).toBe(false);
			expect(inbox.get(bad)).toBeNull();
		}
		expect(Reflect.apply(inbox.put, null, [hash, abc, plain, "../file"])).toBe(false);
		expect(inbox.get(hash)).toBeNull();
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(Reflect.apply(inbox.get, null, [hash, { accountId: "2" }])).toBeNull();
	});

	it("verifies the exact view and isolates the cache from input and output mutations", () => {
		const { inbox } = fixture();
		const source = Buffer.from("xabcx").subarray(1, 4);
		expect(inbox.put(hash, Buffer.from("abd"), plain)).toBe(false);
		expect(inbox.get(hash)).toBeNull();
		expect(inbox.put(hash, source, plain)).toBe(true);
		source.fill(0);
		const hit = inbox.get(hash)!;
		expect(hit.bytes).toEqual(new Uint8Array(abc));
		expect(hit.bytes.buffer.byteLength).toBe(3);
		hit.bytes.fill(0);
		expect(inbox.put(hash, source, plain)).toBe(false);
		expect(inbox.get(hash)?.bytes).toEqual(new Uint8Array(abc));
	});

	it("rejects empty, shared, spoofed and oversized inputs before admission", () => {
		const { inbox } = fixture();
		const empty = new Uint8Array();
		const shared = new Uint8Array(new SharedArrayBuffer(3));
		shared.set(abc);
		const oversized = Buffer.from("abcd");
		Object.defineProperty(oversized, "byteLength", { value: 1 });
		expect(inbox.put(digest(empty), empty, plain)).toBe(false);
		expect(inbox.put(hash, shared, plain)).toBe(false);
		expect(inbox.put(digest(Buffer.from("abcd")), oversized, plain)).toBe(false);
		for (const fake of [null, "abc", [97, 98, 99], new DataView(abc.buffer), { byteLength: 3 }]) {
			expect(inbox.put(hash, fake as Uint8Array, plain)).toBe(false);
		}
		expect(inbox.get(hash)).toBeNull();
	});
});

describe("offline attachment ownership and quotas", () => {
	it("isolates identical hashes and charges each mailbox against the same total", () => {
		const { cache, inbox, login } = fixture();
		const sent = cache.openMailbox("1", "13", login.signal)!;
		const other = cache.openMailbox("2", "12", new AbortController().signal)!;
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(sent.get(hash)).toBeNull();
		expect(other.get(hash)).toBeNull();
		expect(sent.put(hash, abc, "text/html")).toBe(true);
		expect(inbox.get(hash)?.headers["Content-Type"]).toBe(plain);
		expect(sent.get(hash)?.headers["Content-Type"]).toBe("application/octet-stream");
		expect(other.put(hash, abc, plain)).toBe(false);
		cache.revokeAccount("1");
		expect(inbox.get(hash)).toBeNull();
		expect(sent.get(hash)).toBeNull();
		expect(other.put(hash, abc, plain)).toBe(true);
	});

	it("counts actual bytes, permits exact fits and verifies retries without double charging", () => {
		const { inbox } = fixture(3, 5);
		const two = Buffer.from("é");
		const one = Buffer.from("a");
		const four = Buffer.from("éé");
		expect(inbox.put(digest(four), four, plain)).toBe(false);
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(inbox.put(digest(two), two, plain)).toBe(true);
		expect(inbox.put(digest(one), one, plain)).toBe(false);
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(inbox.put(hash, two, plain)).toBe(false);
		expect(inbox.put(hash, abc, "image/png")).toBe(false);
		expect(inbox.get(hash)?.headers["Content-Type"]).toBe(plain);
		expect(inbox.get(digest(two))?.bytes).toEqual(new Uint8Array(two));
	});

	it("bounds tiny entries independently of the byte quota and releases capacity on purge", () => {
		const { cache, login, inbox } = fixture(4, 8192);
		for (let i = 0; i < 1024; i++) {
			const bytes = Buffer.from(String(i));
			expect(inbox.put(digest(bytes), bytes, plain)).toBe(true);
		}
		expect(inbox.put(hash, abc, plain)).toBe(false);
		login.abort();
		const fresh = cache.openMailbox("1", "12", new AbortController().signal)!;
		expect(fresh.put(hash, abc, plain)).toBe(true);
	});

	it("blocks earlier abort listeners and immediately purges only the aborted account", () => {
		const cache = createOfflineAttachmentCacheGuard({ enabled: true, maxTotalBytes: 6 });
		const login = new AbortController();
		const duringAbort = vi.fn(() => inbox.get(hash));
		login.signal.addEventListener("abort", duringAbort);
		const inbox = cache.openMailbox("1", "12", login.signal)!;
		const other = cache.openMailbox("2", "12", new AbortController().signal)!;
		const next = new AbortController();
		expect(cache.openMailbox("1", "12", next.signal)).toBeNull();
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(other.put(hash, abc, plain)).toBe(true);
		login.abort();
		expect(duringAbort).toHaveReturnedWith(null);
		expect(cache.openMailbox("1", "12", login.signal)).toBeNull();
		expect(other.get(hash)?.bytes).toEqual(new Uint8Array(abc));
		const fresh = cache.openMailbox("1", "12", next.signal)!;
		expect(fresh.get(hash)).toBeNull();
		expect(fresh.put(hash, abc, plain)).toBe(true);
		expect(inbox.put(hash, abc, plain)).toBe(false);
		expect(inbox.get(hash)).toBeNull();
	});

	it("keeps stale handles and aborts fenced across an explicit revoke and re-login", () => {
		const { cache, login, inbox } = fixture();
		expect(inbox.put(hash, abc, plain)).toBe(true);
		expect(cache.openMailbox("2", "12", login.signal)).toBeNull();
		cache.revokeAccount("1");
		cache.revokeAccount("1");
		expect(cache.openMailbox("1", "12", login.signal)).toBeNull();
		expect(cache.openMailbox("1", "13", login.signal)).toBeNull();
		const fresh = cache.openMailbox("1", "12", new AbortController().signal)!;
		expect(inbox.put(hash, abc, plain)).toBe(false);
		expect(fresh.get(hash)).toBeNull();
		expect(fresh.put(hash, abc, plain)).toBe(true);
		login.abort();
		expect(fresh.get(hash)?.bytes).toEqual(new Uint8Array(abc));
		expect(inbox.get(hash)).toBeNull();
	});
});

describe("offline attachment download headers", () => {
	it.each([
		"Text/HTML; charset=UTF-8",
		"image/svg+xml",
		"application/xhtml+xml",
		"text/xml",
		"application/javascript",
		"text/css",
		"application/pdf",
		"application/unknown",
	])("forces a sandboxed binary download for %s", (mime) => {
		const { inbox } = fixture();
		expect(inbox.put(hash, abc, mime)).toBe(true);
		expect(inbox.get(hash)?.headers).toEqual({
			"Content-Type": "application/octet-stream",
			"Content-Disposition": "attachment",
			"X-Content-Type-Options": "nosniff",
			"Content-Security-Policy": "default-src 'none'; sandbox",
			"Cache-Control": "no-store",
		});
	});

	it("rejects header injection and only emits a normalized, immutable passive type", () => {
		const { inbox } = fixture();
		for (const mime of ["", "text/plain\r\nX-Fake: 1", "image/png\0", "x".repeat(256)]) {
			expect(inbox.put(hash, abc, mime)).toBe(false);
		}
		expect(inbox.put(hash, abc, "IMAGE/PNG; name=untrusted")).toBe(true);
		const { headers } = inbox.get(hash)!;
		expect(headers["Content-Type"]).toBe("image/png");
		expect(Object.isFrozen(headers)).toBe(true);
	});
});
