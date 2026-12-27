import { Hash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
	createOfflineSyncCheckpointGuard,
	MAX_ACCOUNT_CHECKPOINTS,
	MAX_ACCOUNT_CURSOR_BYTES,
	MAX_CHECKPOINT_ACCOUNTS,
	MAX_CHECKPOINT_STREAMS,
	MAX_CURSOR_BYTES,
} from "./offlineSyncCheckpointGuard";

function fixture() {
	const guard = createOfflineSyncCheckpointGuard({ enabled: true });
	const login = new AbortController();
	const session = guard.openAccount("41", login.signal)!;
	const initial = session.head("mail")!;
	return { guard, login, session, initial };
}

describe("offline checkpoint admission", () => {
	it("requires an exact main-process opt-in without invoking callers", () => {
		const { signal } = new AbortController();
		const getter = vi.fn(() => true);
		expect(createOfflineSyncCheckpointGuard().openAccount("41", signal)).toBeNull();
		for (const options of [
			null,
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: true, accountId: "42" },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			new Proxy({ enabled: true }, { get: getter }),
		]) {
			expect(createOfflineSyncCheckpointGuard(options).openAccount("41", signal)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
	});

	it("binds canonical accounts to unique live logins", () => {
		const { guard, login } = fixture();
		const { signal } = new AbortController();
		for (const id of ["", "0", "041", "-1", " 41", "41\n", "41.0", "9007199254740992"]) {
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

	it("rejects embedded line and paragraph separators without advancing the cursor", () => {
		const { session, initial } = fixture();
		const prior = session.advance("mail", initial, 1, "first")!;
		for (const cursor of ["a\u2028b", "a\u2029b"]) {
			expect(session.advance("mail", prior, 2, cursor)).toBeNull();
			expect(session.head("mail")).toBe(prior);
			expect(session.read("mail", prior)).toBe("first");
		}
	});

	it("rejects malformed streams, unsafe sequences and ambiguous input without coercion", () => {
		const { session, initial } = fixture();
		const getter = vi.fn(() => {
			throw new Error("private marker");
		});
		const foreign = new Proxy({}, { get: getter });
		for (const name of ["", "41", "Mail", "a/b", "a\0b", "x".repeat(65), foreign]) {
			expect(Reflect.apply(session.head, null, [name])).toBeNull();
		}
		for (const sequence of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "1", foreign]) {
			expect(Reflect.apply(session.advance, null, ["mail", initial, sequence, "a"])).toBeNull();
		}
		for (const cursor of ["", " a", "a\n", "a\0b", "a\u202eb", "\ud800", null, foreign]) {
			expect(Reflect.apply(session.advance, null, ["mail", initial, 1, cursor])).toBeNull();
		}
		for (const args of [
			["mail", initial, 1],
			["mail", initial, 1, "a", { accountId: "42" }],
			["mail", foreign, 1, "a"],
		]) {
			expect(Reflect.apply(session.advance, null, args)).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(session.head("mail")).toBe(initial);
		expect(session.read("mail", initial)).toBeNull();
	});
});

describe("account-scoped sync checkpoints", () => {
	it("requires a current receipt and rejects rollback, replay and recycled cursors", () => {
		const { session, initial } = fixture();
		const first = session.advance("mail", initial, 9, "state:z")!;
		expect(session.advance("mail", initial, 11, "late")).toBeNull();
		expect(session.advance("mail", { ...first }, 10, "state:a")).toBeNull();
		expect(session.advance("mail", first, 9, "state:z")).toBeNull();
		expect(session.advance("mail", first, 9, "different")).toBeNull();
		expect(session.advance("mail", first, 8, "older")).toBeNull();
		expect(session.advance("mail", first, 10, "state:z")).toBeNull();
		expect(session.read("mail", first)).toBe("state:z");
		const next = session.advance("mail", first, 10, "state:a")!;
		expect(session.read("mail", first)).toBeNull();
		expect(session.advance("mail", next, 11, "state:z")).toBeNull();
		expect(session.head("mail")).toBe(next);
		expect(session.read("mail", next)).toBe("state:a");
		expect(session.advance("mail", next, Number.MAX_SAFE_INTEGER, "end")).not.toBeNull();
	});

	it("isolates even identical initial and committed receipts by stream and account", () => {
		const { guard, session, initial } = fixture();
		const other = guard.openAccount("42", new AbortController().signal)!;
		const theirs = other.head("mail")!;
		const drive = session.head("drive")!;
		expect(other.advance("mail", initial, 1, "wrong")).toBeNull();
		expect(session.advance("drive", initial, 1, "wrong")).toBeNull();
		const mine = session.advance("mail", initial, 1, "same")!;
		const separate = other.advance("mail", theirs, 1, "same")!;
		const independent = session.advance("drive", drive, 1, "same")!;
		for (const receipt of [separate, independent, { ...mine }]) {
			expect(session.read("mail", receipt)).toBeNull();
			expect(session.advance("mail", receipt, 2, "wrong")).toBeNull();
		}
		expect(guard.revokeAccount("41")).toBe(true);
		expect(session.read("drive", independent)).toBeNull();
		expect(other.read("mail", separate)).toBe("same");
		expect(other.advance("mail", separate, 2, "new")).not.toBeNull();
	});

	it("only returns frozen sequence receipts and never echoes private input on failure", () => {
		const { session, initial, login } = fixture();
		const receipt = session.advance("mail", initial, 7, "private marker")!;
		expect(Reflect.ownKeys(receipt)).toEqual(["sequence"]);
		expect(receipt).toStrictEqual({ sequence: 7 });
		expect(Object.isFrozen(receipt)).toBe(true);
		expect(Reflect.apply(session.read, null, ["mail", receipt, "42"])).toBeNull();
		expect(session.advance("mail", receipt, 8, "private marker")).toBeNull();
		login.abort(new Error("private marker"));
		expect(session.read("mail", receipt)).toBeNull();
		expect(session.advance("mail", receipt, 8, "private marker")).toBeNull();
	});

	it("preserves the last checkpoint and suppresses private hash errors", () => {
		const { session, initial } = fixture();
		const prior = session.advance("mail", initial, 1, "first")!;
		const digest = vi.spyOn(Hash.prototype, "digest").mockImplementationOnce(() => {
			throw new Error("private marker");
		});
		try {
			expect(session.advance("mail", prior, 2, "second")).toBeNull();
		} finally {
			digest.mockRestore();
		}
		expect(session.read("mail", prior)).toBe("first");
		expect(session.advance("mail", prior, 2, "second")).not.toBeNull();
	});
});

describe("checkpoint limits", () => {
	it("never displaces a live login or stream at capacity", () => {
		const { guard, session, initial } = fixture();
		for (let i = 1; i < MAX_CHECKPOINT_ACCOUNTS; i++) {
			expect(guard.openAccount(String(i + 100), new AbortController().signal)).not.toBeNull();
		}
		const { signal } = new AbortController();
		expect(guard.openAccount("42", signal)).toBeNull();
		for (let i = 1; i < MAX_CHECKPOINT_STREAMS; i++) {
			expect(session.head(`stream:${i}`)).not.toBeNull();
		}
		expect(session.head("extra")).toBeNull();
		expect(session.head("mail")).toBe(initial);
		expect(session.advance("mail", initial, 1, "ok")).not.toBeNull();
		session.logout();
		expect(guard.openAccount("42", signal)).not.toBeNull();
	});

	it("counts UTF-8 bytes and reclaims the replaced cursor's space atomically", () => {
		const { session, initial } = fixture();
		const full = "é".repeat(MAX_CURSOR_BYTES / 2);
		expect(session.advance("mail", initial, 1, `${full}x`)).toBeNull();
		const first = session.advance("mail", initial, 1, full)!;
		for (let i = 1; i < MAX_ACCOUNT_CURSOR_BYTES / MAX_CURSOR_BYTES; i++) {
			const name = `mail:${i}`;
			expect(session.advance(name, session.head(name)!, 1, full)).not.toBeNull();
		}
		const extra = session.head("extra")!;
		expect(session.advance("extra", extra, 1, "x")).toBeNull();
		expect(session.read("mail", first)).toBe(full);
		const smaller = session.advance("mail", first, 2, "x")!;
		expect(session.advance("extra", extra, 1, full)).toBeNull();
		expect(session.read("mail", smaller)).toBe("x");
		expect(session.advance("extra", extra, 1, "x")).not.toBeNull();
	});

	it("fails closed at the account history cap without evicting replay decisions", () => {
		const { session, initial } = fixture();
		const other = session.head("drive")!;
		let head = initial;
		for (let i = 1; i < MAX_ACCOUNT_CHECKPOINTS; i++) {
			head = session.advance("mail", head, i, String(i))!;
		}
		expect(session.advance("mail", head, MAX_ACCOUNT_CHECKPOINTS, "1")).toBeNull();
		expect(session.advance("drive", other, 1, "last")).not.toBeNull();
		expect(session.advance("mail", head, MAX_ACCOUNT_CHECKPOINTS, "new")).toBeNull();
		expect(session.read("mail", head)).toBe(String(MAX_ACCOUNT_CHECKPOINTS - 1));
	});
});

describe("synchronous checkpoint eviction", () => {
	it.each(["logout", "revoke", "abort"])("zeroes cursors and replay digests on %s", (action) => {
		const { guard, login, session, initial } = fixture();
		const alloc = vi.spyOn(Buffer, "alloc");
		const digest = vi.spyOn(Hash.prototype, "digest");
		const cursors: Buffer[] = [];
		const hashes: Buffer[] = [];
		try {
			const first = session.advance("mail", initial, 1, "old")!;
			session.advance("mail", first, 2, "current");
			for (const result of alloc.mock.results) {
				if (result.type === "return" && Buffer.isBuffer(result.value)) cursors.push(result.value);
			}
			for (const result of digest.mock.results) {
				if (result.type === "return" && Buffer.isBuffer(result.value)) hashes.push(result.value);
			}
		} finally {
			digest.mockRestore();
			alloc.mockRestore();
		}
		expect(cursors).toEqual([Buffer.alloc(3), Buffer.from("current")]);
		expect(hashes).toHaveLength(2);
		for (const hash of hashes) expect(hash.some((byte) => byte !== 0)).toBe(true);
		if (action === "logout") session.logout();
		else if (action === "revoke") guard.revokeAccount("41");
		else login.abort();
		for (const bytes of [...cursors, ...hashes]) expect(bytes).toEqual(Buffer.alloc(bytes.length));
		expect(session.head("mail")).toBeNull();
	});

	it("fences earlier abort listeners even when propagation stops", () => {
		const guard = createOfflineSyncCheckpointGuard({ enabled: true });
		const login = new AbortController();
		const duringAbort = vi.fn((event: Event) => {
			event.stopImmediatePropagation();
			return [session.read("mail", receipt), session.advance("mail", receipt, 2, "late")];
		});
		login.signal.addEventListener("abort", duringAbort);
		const session = guard.openAccount("41", login.signal)!;
		const receipt = session.advance("mail", session.head("mail")!, 1, "old")!;
		login.abort();
		expect(duringAbort).toHaveReturnedWith([null, null]);
		expect(guard.openAccount("41", new AbortController().signal)).not.toBeNull();
	});

	it("rejects delayed work and stale logout after same-account reauthentication", async () => {
		const { guard, session, initial, login } = fixture();
		const { advance, logout } = session;
		const receipt = advance("mail", initial, 1, "old")!;
		const late = Promise.resolve().then(() => advance("mail", receipt, 2, "late"));
		expect(guard.revokeAccount("41")).toBe(true);
		expect(guard.openAccount("41", login.signal)).toBeNull();
		expect(guard.openAccount("42", login.signal)).toBeNull();
		const fresh = guard.openAccount("41", new AbortController().signal)!;
		const start = fresh.head("mail")!;
		expect(fresh.advance("mail", initial, 1, "stale")).toBeNull();
		const current = fresh.advance("mail", start, 1, "new")!;
		expect(fresh.advance("mail", receipt, 2, "late")).toBeNull();
		expect(fresh.read("mail", receipt)).toBeNull();
		login.abort();
		logout();
		expect(await late).toBeNull();
		expect(fresh.read("mail", current)).toBe("new");
	});
});
