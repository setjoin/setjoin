import { describe, expect, it, vi } from "vitest";
import {
	createOfflineStorageQuotaGuard,
	type OfflineStorageQuotaOptions,
} from "./offlineStorageQuotaGuard";

const empty = { accountId: "41", accountBytes: 0, totalBytes: 0 };
const full = { accountId: "41", accountBytes: 6, totalBytes: 10 };
const clean = { accountId: "41", bytes: 2, pinned: false, unsynced: false };
const invalidBytes = [-0, -1, 0.5, NaN, Infinity, 2 ** 53, "1", 1n, true, null, undefined];

function fixture() {
	const options = { enabled: true, maxAccountBytes: 6, maxTotalBytes: 10 };
	const guard = createOfflineStorageQuotaGuard(options);
	return { guard, session: guard.switchAccount("41")!, options };
}

describe("offline storage policy", () => {
	it("requires explicit opt-in and snapshots only own data properties", () => {
		const getter = vi.fn(() => true);
		expect(createOfflineStorageQuotaGuard().switchAccount("41")).toBeNull();
		const extra = Reflect.apply(createOfflineStorageQuotaGuard, null, [{ enabled: true }, {}]);
		expect(extra.switchAccount("41")).toBeNull();
		for (const options of [
			null,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ enabled: true, accountId: "41" },
			{ enabled: true, [Symbol()]: true },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			Object.defineProperty({ enabled: true }, "maxAccountBytes", { get: getter }),
			Object.defineProperty({ enabled: true }, "maxTotalBytes", { get: getter }),
			new Proxy({ enabled: true }, { get: getter }),
		]) {
			const guard = createOfflineStorageQuotaGuard(options as OfflineStorageQuotaOptions);
			expect(guard.switchAccount("41")).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		const { guard, options } = fixture();
		options.maxAccountBytes = 7;
		options.maxTotalBytes = 11;
		const next = guard.switchAccount("41")!;
		expect(next.reserveWrite(empty, 7)).toBeNull();
		expect(next.reserveWrite({ ...empty, totalBytes: 10 }, 1)).toBeNull();
	});

	it("rejects zero, noncanonical and inconsistent caps", () => {
		for (const key of ["maxAccountBytes", "maxTotalBytes"]) {
			for (const value of [0, ...invalidBytes]) {
				const guard = createOfflineStorageQuotaGuard({ enabled: true, [key]: value });
				expect(guard.switchAccount("41")).toBeNull();
			}
		}
		const guard = createOfflineStorageQuotaGuard({
			enabled: true,
			maxAccountBytes: 2,
			maxTotalBytes: 1,
		});
		expect(guard.switchAccount("41")).toBeNull();
	});

	it("bounds default budgets and honors a tighter global cap alone", () => {
		const session = createOfflineStorageQuotaGuard({ enabled: true }).switchAccount("41")!;
		const mib = 1024 * 1024;
		expect(session.reserveWrite(empty, 8 * mib + 1)).toBeNull();
		expect(session.reserveWrite({ ...empty, totalBytes: 64 * mib }, 1)).toBeNull();
		expect(session.reserveWrite({ ...empty, totalBytes: 56 * mib }, 8 * mib)).not.toBeNull();
		const guard = createOfflineStorageQuotaGuard({ enabled: true, maxTotalBytes: 2 });
		expect(guard.switchAccount("41")!.reserveWrite(empty, 2)).not.toBeNull();
	});

	it("fences stale sessions even on malformed switches and same-account logins", () => {
		for (const id of [
			null,
			"",
			"0",
			"041",
			"-1",
			"41.0",
			"41\n",
			"41\u202e",
			"41\u2028",
			"41\u2029",
			"../41",
			"9007199254740992",
		]) {
			const { guard, session } = fixture();
			expect(guard.switchAccount(id)).toBeNull();
			expect(session.reserveWrite(empty, 1)).toBeNull();
			expect(session.canEvict(full, clean)).toBe(false);
		}
		const { guard, session } = fixture();
		const next = guard.switchAccount("41")!;
		expect(session.reserveWrite(empty, 1)).toBeNull();
		expect(Reflect.apply(guard.switchAccount, null, ["41", "42"])).toBeNull();
		expect(next.canEvict(full, clean)).toBe(false);
		expect(guard.switchAccount("9007199254740991")).not.toBeNull();
	});
});

describe("offline storage reservations", () => {
	it("admits exact fits and charges neither budget on rejection", () => {
		const { session } = fixture();
		const usage = { ...full, accountBytes: 4, totalBytes: 8 };
		expect(session.reserveWrite({ ...usage, accountBytes: 5 }, 2)).toBeNull();
		expect(session.reserveWrite({ ...usage, totalBytes: 9 }, 2)).toBeNull();
		const first = session.reserveWrite(usage, 1)!;
		expect(session.reserveWrite(usage, 2)).toBeNull();
		const second = session.reserveWrite(usage, 1)!;
		expect(session.reserveWrite(usage, 1)).toBeNull();
		expect(second.release()).toBe(true);
		expect(second.release()).toBe(false);
		expect(session.reserveWrite(usage, 2)).toBeNull();
		expect(first.release()).toBe(true);
		expect(session.reserveWrite(full, 1)).toBeNull();
		expect(session.reserveWrite(usage, 2)).not.toBeNull();
	});

	it("retains in-flight charges across logout without transferring account ownership", () => {
		const { guard, session } = fixture();
		const first = session.reserveWrite(empty, 6)!;
		guard.logout();
		expect(session.reserveWrite(empty, 1)).toBeNull();
		const other = guard.switchAccount("42")!;
		const otherUsage = { ...empty, accountId: "42" };
		expect(other.reserveWrite(empty, 1)).toBeNull();
		expect(other.reserveWrite(otherUsage, 5)).toBeNull();
		const second = other.reserveWrite(otherUsage, 4)!;
		const fresh = guard.switchAccount("41")!;
		expect(second.release()).toBe(true);
		expect(fresh.reserveWrite(empty, 1)).toBeNull();
		expect(Reflect.apply(first.release, null, ["42"])).toBe(false);
		expect(first.release()).toBe(true);
		expect(fresh.reserveWrite({ ...empty, totalBytes: 4 }, 6)).not.toBeNull();
		expect(first.release()).toBe(false);
		expect(fresh.reserveWrite(empty, 1)).toBeNull();
	});

	it("checks both limits before adding even at the safe integer ceiling", () => {
		const max = Number.MAX_SAFE_INTEGER;
		const guard = createOfflineStorageQuotaGuard({
			enabled: true,
			maxAccountBytes: max,
			maxTotalBytes: max,
		});
		const session = guard.switchAccount("41")!;
		const usage = { ...empty, totalBytes: max - 1 };
		expect(session.reserveWrite(usage, 2)).toBeNull();
		expect(session.reserveWrite(usage, 1)!.release()).toBe(true);
		expect(session.reserveWrite(empty, max)).not.toBeNull();
		expect(session.reserveWrite(empty, 1)).toBeNull();
	});

	it("bounds pending accounts and recovers capacity only on settlement", () => {
		const guard = createOfflineStorageQuotaGuard({ enabled: true });
		function reserve(accountId: string) {
			return guard.switchAccount(accountId)!.reserveWrite({ ...empty, accountId }, 1);
		}
		const first = reserve("1")!;
		for (let id = 2; id <= 64; id++) expect(reserve(String(id))).not.toBeNull();
		expect(reserve("65")).toBeNull();
		expect(first.release()).toBe(true);
		expect(reserve("65")).not.toBeNull();
	});
});

describe("offline storage eviction safety", () => {
	it("never borrows planned space or evicts protected, foreign or oversized items", () => {
		const { session } = fixture();
		for (const candidate of [
			{ ...clean, pinned: true },
			{ ...clean, unsynced: true },
			{ ...clean, pinned: true, unsynced: true },
			{ ...clean, accountId: "42" },
			{ ...clean, bytes: 7 },
		]) {
			expect(session.canEvict(full, candidate)).toBe(false);
		}
		expect(session.canEvict(full, clean)).toBe(true);
		expect(session.reserveWrite(full, 1)).toBeNull();
		const over = { ...full, accountBytes: 7, totalBytes: 11 };
		expect(session.reserveWrite(over, 1)).toBeNull();
		expect(session.canEvict(over, clean)).toBe(true);
		expect(session.reserveWrite({ ...full, accountBytes: 5, totalBytes: 9 }, 1)).not.toBeNull();
	});

	it("rejects noncanonical sizes in every position and requires explicit safety flags", () => {
		const { session } = fixture();
		for (const bytes of [0, ...invalidBytes]) {
			expect(Reflect.apply(session.reserveWrite, null, [empty, bytes])).toBeNull();
			expect(Reflect.apply(session.canEvict, null, [full, { ...clean, bytes }])).toBe(false);
		}
		for (const value of invalidBytes) {
			for (const key of ["accountBytes", "totalBytes"]) {
				expect(session.reserveWrite({ ...empty, [key]: value }, 1)).toBeNull();
				expect(session.canEvict({ ...full, [key]: value }, clean)).toBe(false);
			}
		}
		for (const key of ["pinned", "unsynced"]) {
			for (const value of [undefined, null, 0, "false"]) {
				expect(session.canEvict(full, { ...clean, [key]: value })).toBe(false);
			}
		}
		expect(session.reserveWrite(empty, 6)).not.toBeNull();
	});

	it("rejects ambiguous totals without reading private fields or emitting details", () => {
		const { session } = fixture();
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		for (const usage of [
			null,
			{ ...empty, accountId: "42" },
			{ ...empty, accountBytes: 1 },
			{ ...empty, path: "private-marker" },
			{ ...empty, totalBytes: { valueOf: trap } },
			Object.create(empty),
			Object.defineProperty({ ...empty }, "accountBytes", { get: trap }),
			new Proxy(empty, { ownKeys: trap }),
		]) {
			expect(session.reserveWrite(usage, 1)).toBeNull();
			expect(session.canEvict(usage, clean)).toBe(false);
		}
		expect(session.canEvict({ ...full, accountId: "42" }, clean)).toBe(false);
		for (const candidate of [
			null,
			{ ...clean, content: "private-marker" },
			Object.create(clean),
			Object.defineProperty({ ...clean }, "pinned", { get: trap }),
			new Proxy(clean, { getPrototypeOf: trap }),
		]) {
			expect(session.canEvict(full, candidate)).toBe(false);
		}
		expect(Reflect.apply(session.reserveWrite, null, [empty, 1, "42"])).toBeNull();
		expect(Reflect.apply(session.canEvict, null, [full, clean, "42"])).toBe(false);
		expect(trap).not.toHaveBeenCalled();
		const receipt = session.reserveWrite(empty, 6)!;
		expect(Object.isFrozen(receipt)).toBe(true);
		expect(Reflect.ownKeys(receipt)).toEqual(["release"]);
	});
});
