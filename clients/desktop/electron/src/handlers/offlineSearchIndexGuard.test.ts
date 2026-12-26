import { describe, expect, it, vi } from "vitest";
import {
	createOfflineSearchIndexGuard,
	MAX_CACHED_QUERIES,
	MAX_SEARCH_QUERY_BYTES,
	MAX_SEARCH_RESULTS,
	MAX_SEARCH_TERMS,
	MAX_SEARCH_WILDCARDS,
	type OfflineSearchReader,
} from "./offlineSearchIndexGuard";

function setup() {
	const read = vi.fn<OfflineSearchReader>(async (accountId) => [{ accountId, id: "m1" }]);
	const guard = createOfflineSearchIndexGuard(read, { enabled: true });
	const session = guard.switchAccount("41")!;
	return { read, guard, session };
}

describe("offline search admission", () => {
	it("requires an explicit main-process opt-in without evaluating getters", () => {
		const read = vi.fn<OfflineSearchReader>();
		const getter = vi.fn(() => true);
		for (const options of [
			undefined,
			null,
			{},
			{ enabled: false },
			{ enabled: "true" },
			{ enabled: 1 },
			{ enabled: true, accountId: "42" },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
		]) {
			expect(createOfflineSearchIndexGuard(read, options).switchAccount("41")).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(read).not.toHaveBeenCalled();
	});

	it("requires the canonical account spelling and fences a failed switch", async () => {
		const { read, guard, session } = setup();
		for (const id of ["", "0", "041", "-1", "41 ", "41\0", "9007199254740992"]) {
			expect(guard.switchAccount(id)).toBeNull();
		}
		await expect(session.search("words")).rejects.toThrow(/revoked/);
		expect(read).not.toHaveBeenCalled();
	});

	it("accepts only the positional query and optional bounded limit", async () => {
		const { session, read } = setup();
		for (const args of [
			[],
			[null],
			["words", undefined],
			[{ accountId: "42", query: "words" }],
			["words", { accountId: "42" }],
			["42", "words", 1],
			["words", 1, "42"],
		]) {
			await expect(session.search(...args)).rejects.toThrow(/Invalid/);
		}
		for (const limit of [0, -1, 1.5, NaN, Infinity, "1", null, MAX_SEARCH_RESULTS + 1]) {
			await expect(session.search("words", limit)).rejects.toThrow(/Invalid/);
		}
		expect(read).not.toHaveBeenCalled();
	});

	it("strips controls and emits only quoted FTS5 words and bounded prefixes", async () => {
		const { session, read } = setup();
		await session.search(" \0ca\u0007fe\u0301*\tOR\n收\u0080件\u202e箱* ");
		expect(read).toHaveBeenCalledWith(
			"41",
			'"café"* "OR" "收件箱"*',
			MAX_SEARCH_RESULTS,
			expect.any(AbortSignal),
		);
	});

	it("bounds raw UTF-8 before cleaning and rejects unsupported syntax", async () => {
		const { session, read } = setup();
		const bytes = "é".repeat(MAX_SEARCH_QUERY_BYTES / 2);
		const terms = Array(MAX_SEARCH_TERMS).fill("a").join(" ");
		const prefixes = Array(MAX_SEARCH_WILDCARDS).fill("abc*").join(" ");
		for (const query of [
			"",
			" \0\n\u007f",
			`${bytes}x`,
			`${"\0".repeat(MAX_SEARCH_QUERY_BYTES)}x`,
			`${terms} b`,
			`${prefixes} def*`,
			"*",
			"*word",
			"ab*",
			"ab*cd",
			"abc**",
			"a?c",
			"%word%",
			"accountId:42",
			'foo" OR "bar',
			"NEAR(foo bar)",
			"foo; --",
			"\ud800",
		]) {
			await expect(session.search(query)).rejects.toThrow(/Invalid/);
		}
		expect(read).not.toHaveBeenCalled();
		for (const query of [bytes, terms, prefixes]) await session.search(query);
		expect(read).toHaveBeenCalledTimes(3);
	});
});

describe("offline search results and revocation", () => {
	it("rejects a whole batch on mixed ownership, malformed IDs or excess rows", async () => {
		const { read, session } = setup();
		const own = { accountId: "41", id: "m1" };
		for (const rows of [
			[own, { accountId: "42", id: "m2" }],
			[Object.create(own)],
			[{ ...own, id: "" }],
			[{ ...own, id: "a\0b" }],
			[{ ...own, id: "é".repeat(129) }],
			[own, own, own],
		]) {
			read.mockResolvedValueOnce(rows);
			await expect(session.search("words", 2)).rejects.toThrow(/^Offline search failed$/);
			expect(session.cachedQueryCount).toBe(0);
		}
		read.mockRejectedValueOnce(new Error("sensitive index details"));
		await expect(session.search("words", 2)).rejects.toMatchObject({
			message: "Offline search failed",
			stack: undefined,
		});
		await expect(session.search("words", 2)).resolves.toEqual(["m1"]);
	});

	it("bounds concurrent reads and releases slots when they settle", async () => {
		const { read, session } = setup();
		const reads = Array.from({ length: 8 }, (_, i) => session.search(String(i)));
		await expect(session.search("overflow")).rejects.toThrow(/busy/);
		expect(read).toHaveBeenCalledTimes(8);
		await Promise.all(reads);
		await expect(session.search("overflow")).resolves.toEqual(["m1"]);
	});

	it("caches only frozen ID snapshots keyed by normalized query and limit", async () => {
		const { read, session } = setup();
		const row = { accountId: "41", id: "m2", body: "private" };
		read.mockResolvedValueOnce([row]);
		const ids = await session.search("words", 1);
		expect(Object.isFrozen(ids)).toBe(true);
		row.id = "changed";
		await expect(session.search(" words\0 ", 1)).resolves.toEqual(["m2"]);
		await expect(session.search("words", 2)).resolves.toEqual(["m1"]);
		expect(read).toHaveBeenCalledTimes(2);
		for (let i = 0; i < MAX_CACHED_QUERIES; i++) await session.search(String(i));
		expect(session.cachedQueryCount).toBe(MAX_CACHED_QUERIES);
		await expect(session.search("words", 1)).resolves.toEqual(["m1"]);
	});

	it.each(["switch", "logout", "revoke"])("clears IDs immediately on %s", async (action) => {
		const { guard, session, read } = setup();
		await session.search("words");
		const signal = read.mock.calls[0][3];
		const observed = vi.fn(() => session.cachedQueryCount);
		signal.addEventListener("abort", observed);
		if (action === "switch") guard.switchAccount("42");
		else if (action === "logout") guard.logout();
		else session.revoke();
		expect(observed).toHaveReturnedWith(0);
		expect(session.cachedQueryCount).toBe(0);
		await expect(session.search("words")).rejects.toThrow(/revoked/);
		expect(read).toHaveBeenCalledTimes(1);
	});

	it("fences reentrant revocation while projecting results", async () => {
		const { read, session } = setup();
		const rows = [{ accountId: "41", id: "m1" }];
		Object.defineProperty(rows, 0, {
			get() {
				session.revoke();
				return { accountId: "41", id: "stale" };
			},
		});
		read.mockResolvedValueOnce(rows);
		await expect(session.search("words")).rejects.toThrow(/revoked/);
		expect(session.cachedQueryCount).toBe(0);
	});

	it("keeps late reads out of both the old and new sessions", async () => {
		const { guard, session, read } = setup();
		let finish!: (rows: Awaited<ReturnType<OfflineSearchReader>>) => void;
		read.mockReturnValueOnce(
			new Promise((resolve) => {
				finish = resolve;
			}),
		);
		const pending = session.search("words");
		const other = guard.switchAccount("42")!;
		expect(read.mock.calls[0][3].aborted).toBe(true);
		await expect(other.search("words")).resolves.toEqual(["m1"]);
		const fresh = guard.switchAccount("41")!;
		finish([{ accountId: "41", id: "stale" }]);
		await expect(pending).rejects.toThrow(/revoked/);
		expect(session.cachedQueryCount).toBe(0);
		expect(fresh.cachedQueryCount).toBe(0);
		session.revoke();
		await expect(fresh.search("words")).resolves.toEqual(["m1"]);
		expect(read.mock.calls.map(([account]) => account)).toEqual(["41", "42", "41"]);
	});
});
