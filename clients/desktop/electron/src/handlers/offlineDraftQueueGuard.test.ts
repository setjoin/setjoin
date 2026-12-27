import { describe, expect, it, vi } from "vitest";
import { MAX_MAIL_BODY_BYTES, MAX_PENDING_MAIL } from "./mailOutbox";
import {
	createOfflineDraftQueueGuard,
	MAX_DRAFT_KEYS,
	MAX_DRAFT_QUEUE_BYTES,
	MAX_DRAFT_RECIPIENT_BYTES,
	MAX_DRAFT_RECIPIENTS,
	MAX_DRAFT_RECIPIENTS_BYTES,
} from "./offlineDraftQueueGuard";

function key(n: number) {
	return `abcdef01-2345-4678-9012-${String(n).padStart(12, "0")}`;
}

function setup() {
	const guard = createOfflineDraftQueueGuard({ enabled: true });
	const session = guard.switchAccount("41")!;
	return { guard, session };
}

const to = ["one@example.test", "two@example.test"];
const draft = ["d1", 1, key(1), to, "first"] as const;

describe("offline draft admission", () => {
	it("requires an explicit main-process opt-in without evaluating accessors", () => {
		const getter = vi.fn(() => true);
		expect(createOfflineDraftQueueGuard().switchAccount("41")).toBeNull();
		for (const options of [
			null,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ enabled: true, accountId: "42" },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			new Proxy({ enabled: true }, { get: getter }),
		]) {
			expect(createOfflineDraftQueueGuard(options).switchAccount("41")).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
	});

	it("only admits canonical authenticated accounts and retires a failed switch", () => {
		const { session, guard } = setup();
		session.enqueue(...draft);
		for (const id of ["", "0", "-1", "041", "41 ", "41\0", "9007199254740992"]) {
			expect(guard.switchAccount(id)).toBeNull();
		}
		expect(session.pendingCount).toBe(0);
		expect(() => session.enqueue(...draft)).toThrow(/revoked/);
	});

	it("rejects account injection, malformed IDs, keys and unsafe revisions", () => {
		const { session } = setup();
		for (const args of [
			[],
			[{ accountId: "42", draftId: "d1" }],
			["42", ...draft],
			[...draft, { accountId: "42" }],
			["d1", 1, key(1), to],
		]) {
			expect(() => session.enqueue(...args)).toThrow(/Invalid/);
		}
		for (const id of [
			"",
			" d1",
			"a/b",
			"a\u2028b",
			"a\u2029b",
			"a\u202eb",
			"é".repeat(129),
			{ accountId: "42" },
		]) {
			expect(() => session.enqueue(id, 1, key(1), to, "a")).toThrow(/Invalid/);
		}
		for (const id of [null, "", "uuid", `${key(1)}\n`, "00000000-0000-0000-0000-000000000000"]) {
			expect(() => session.enqueue("d1", 1, id, to, "a")).toThrow(/Invalid/);
		}
		for (const revision of ["1", 0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(() => session.enqueue("d1", revision, key(1), to, "a")).toThrow(/Invalid/);
		}
		expect(session.pendingCount).toBe(0);
	});

	it("rejects malformed, sparse or accessor-backed lists without running caller code", () => {
		const { session } = setup();
		const getter = vi.fn(() => to[0]);
		for (const list of [
			null,
			to[0],
			[null],
			[""],
			["name"],
			["a@b\r\nBcc:c@d"],
			["a@b,c@d"],
			["a\u202e@b"],
			["a\ud800@b"],
			Array(1),
			Object.defineProperty([], 0, { get: getter }),
			Object.assign([...to], { accountId: "42" }),
			new Proxy([...to], { get: getter }),
		]) {
			expect(() => session.enqueue("d1", 1, key(1), list, "a")).toThrow(/Invalid/);
		}
		expect(getter).not.toHaveBeenCalled();
		expect(session.pendingCount).toBe(0);
	});

	it("counts UTF-8 bytes per address, across recipients and for the body", () => {
		const { session } = setup();
		const address = `${"é".repeat((MAX_DRAFT_RECIPIENT_BYTES - 2) / 2)}@b`;
		const batch = Array(MAX_DRAFT_RECIPIENTS_BYTES / 128).fill(`${"é".repeat(63)}@b`);
		const full = Array(MAX_DRAFT_RECIPIENTS).fill("a@b");
		for (const list of [[`x${address}`], [...batch, "a@b"], [...full, "a@b"]]) {
			expect(() => session.enqueue("d1", 1, key(1), list, "a")).toThrow(/Invalid/);
		}
		const body = "é".repeat(MAX_MAIL_BODY_BYTES / 2);
		for (const invalid of [null, {}, "a\0b", "\ud800", `${body}a`]) {
			expect(() => session.enqueue("d1", 1, key(1), to, invalid)).toThrow(/Invalid/);
		}
		expect(() => session.enqueue("d1", 1, key(1), [], "")).toThrow(/Invalid/);
		expect(session.enqueue("d1", 1, key(1), [address], body)).toBe(true);
		expect(session.enqueue("d2", 1, key(2), batch, "")).toBe(true);
		expect(session.enqueue("d3", 1, key(3), full, "")).toBe(true);
	});
});

describe("offline draft queue", () => {
	it("binds a canonical UUID to the entire immutable edit in one account", () => {
		const { session } = setup();
		const input = [...to];
		expect(session.enqueue("d1", 1, key(1).toUpperCase(), input, "first")).toBe(true);
		input.reverse();
		expect(session.enqueue(...draft)).toBe(false);
		for (const changed of [
			["d2", 1, key(1), to, "first"],
			["d1", 2, key(1), to, "first"],
			["d1", 1, key(1), input, "first"],
			["d1", 1, key(1), to, "other"],
		]) {
			expect(() => session.enqueue(...changed)).toThrow(/idempotency conflict/);
		}
		const head = session.peek()!;
		expect(Object.isFrozen(head)).toBe(true);
		expect(head).toEqual({ accountId: "41", draftId: "d1", revision: 1, idempotencyKey: key(1) });
		expect(session.read({ ...head })).toBeNull();
		expect(session.acknowledge({ ...head })).toBe(false);
		session.read(head)!.recipients.reverse();
		expect(session.read(head)).toEqual({ recipients: to, body: "first" });
		expect(session.pendingCount).toBe(1);
	});

	it("coalesces revisions in FIFO order and rejects late edits and stale acknowledgements", () => {
		const { session } = setup();
		session.enqueue(...draft);
		const old = session.peek()!;
		session.enqueue("d2", 1, key(2), to, "second");
		expect(session.enqueue("d1", 3, key(3), [], "new")).toBe(true);
		expect(session.enqueue(...draft)).toBe(false);
		expect(session.acknowledge(old)).toBe(false);
		expect(session.read(old)).toBeNull();
		for (const revision of [2, 3]) {
			expect(() => session.enqueue("d1", revision, key(4), to, "x")).toThrow(/revision conflict/);
		}
		const latest = session.peek()!;
		expect(latest.revision).toBe(3);
		expect(session.read(latest)).toEqual({ recipients: [], body: "new" });
		expect(session.acknowledge(latest)).toBe(true);
		expect(session.acknowledge(latest)).toBe(false);
		expect(session.enqueue("d1", 3, key(3), [], "new")).toBe(false);
		expect(() => session.enqueue("d1", 3, key(4), [], "late")).toThrow(/revision conflict/);
		expect(session.enqueue("d1", 4, key(4), [], "newer")).toBe(true);
		expect(session.peek()?.draftId).toBe("d2");
	});

	it("bounds pending drafts without evicting or blocking replacements", () => {
		const { session } = setup();
		for (let i = 1; i <= MAX_PENDING_MAIL; i++) session.enqueue(`d${i}`, 1, key(i), to, "a");
		expect(() => session.enqueue("extra", 1, key(0), to, "a")).toThrow(/full/);
		expect(session.enqueue("d1", 2, key(0), to, "b")).toBe(true);
		expect(session.pendingCount).toBe(MAX_PENDING_MAIL);
	});

	it("accounts for retained bytes and releases space on replacement and acknowledgement", () => {
		const { session } = setup();
		const body = "x".repeat(MAX_MAIL_BODY_BYTES);
		for (let i = 1; i <= MAX_DRAFT_QUEUE_BYTES / MAX_MAIL_BODY_BYTES; i++) {
			session.enqueue(`d${i}`, 1, key(i), [], body);
		}
		expect(() => session.enqueue("d1", 2, key(0), to, body)).toThrow(/full/);
		expect(session.peek()?.revision).toBe(1);
		expect(session.enqueue("d1", 2, key(0), to, "")).toBe(true);
		expect(session.acknowledge(session.peek()!)).toBe(true);
		expect(session.enqueue("extra", 1, key(100), [], body)).toBe(true);
	});

	it("fails closed at the history limit while preserving old replay decisions", () => {
		const { session } = setup();
		for (let i = 1; i <= MAX_DRAFT_KEYS; i++) session.enqueue("d1", i, key(i), to, "first");
		expect(() => session.enqueue("d1", MAX_DRAFT_KEYS + 1, key(0), to, "new")).toThrow(/full/);
		expect(session.enqueue(...draft)).toBe(false);
		expect(session.peek()?.revision).toBe(MAX_DRAFT_KEYS);
	});

	it("overwrites the retained recipient and body bytes before logout returns", () => {
		const { guard, session } = setup();
		const buffers: Buffer[] = [];
		const from = vi.spyOn(Buffer, "from");
		try {
			session.enqueue(...draft);
			for (const result of from.mock.results) {
				if (result.type === "return" && Buffer.isBuffer(result.value)) buffers.push(result.value);
			}
		} finally {
			from.mockRestore();
		}
		expect(buffers.map((bytes) => bytes.toString())).toEqual([to.join("\0"), "first"]);
		guard.logout();
		for (const bytes of buffers) expect(bytes.equals(Buffer.alloc(bytes.length))).toBe(true);
	});

	it.each(["revoke", "logout", "switch", "reauthenticate"])("wipes immediately on %s", (action) => {
		const { guard, session } = setup();
		const enqueue = session.enqueue;
		enqueue(...draft);
		enqueue("d2", 1, key(2), to, "second");
		const old = session.peek()!;
		const nextId = action === "switch" ? "42" : "41";
		if (action === "revoke") session.revoke();
		else if (action === "logout") guard.logout();
		const next =
			action === "switch" || action === "reauthenticate" ? guard.switchAccount(nextId) : null;
		expect(session.pendingCount).toBe(0);
		expect(session.peek()).toBeNull();
		expect(session.read(old)).toBeNull();
		expect(session.acknowledge(old)).toBe(false);
		expect(() => enqueue(...draft)).toThrow(/revoked/);
		const fresh = next ?? guard.switchAccount(nextId)!;
		expect(fresh.pendingCount).toBe(0);
		expect(fresh.enqueue("d1", 1, key(1), [], "fresh")).toBe(true);
		session.revoke();
		expect(fresh.read(old)).toBeNull();
		expect(fresh.acknowledge(old)).toBe(false);
		expect(fresh.peek()?.accountId).toBe(nextId);
		expect(fresh.read(fresh.peek()!)?.body).toBe("fresh");
	});
});
