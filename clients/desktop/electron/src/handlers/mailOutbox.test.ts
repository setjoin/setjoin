import { describe, expect, it } from "vitest";
import {
	createMailOutbox,
	MAX_MAIL_BODY_BYTES,
	MAX_PENDING_MAIL,
	type MailOutboxEvent,
} from "./mailOutbox";

function uuid(n: number) {
	return `abcdef01-2345-4678-9012-${String(n).padStart(12, "0")}`;
}

const first = uuid(1);
const second = uuid(2);
const body = "private message";

function fixture(accountId = "account-a", maxTombstones?: number) {
	let time = 100;
	const session = new AbortController();
	const events: MailOutboxEvent[] = [];
	const queue = createMailOutbox({
		accountId,
		maxTombstones,
		signal: session.signal,
		now: () => time,
		onEvent: (event) => events.push(event),
	});
	function advance(ms: number) {
		time += ms;
	}
	return { queue, session, events, advance };
}

describe("session mail outbox", () => {
	it("canonicalizes UUIDs and refuses to replace an immutable submission", () => {
		const { queue, events } = fixture();
		expect(queue.enqueue(first.toUpperCase(), body)).toBe(true);
		expect(queue.enqueue(first, body)).toBe(false);
		expect(() => queue.enqueue(first, "different message")).toThrow("mail client UUID conflict");
		expect(queue.peekDue()).toEqual({ clientId: first, attempts: 0, dueAt: 100 });
		const claim = queue.markSending(first)!;
		expect(claim).toMatchObject({ accountId: "account-a", clientId: first, body, attempt: 1 });
		expect(Object.isFrozen(claim)).toBe(true);
		expect(queue.enqueue(first, body)).toBe(false);
		expect(queue.markSending(first)).toBeNull();
		expect(queue.cancel(first)).toBe(false);
		expect(queue.peekDue()).toBeNull();
		expect(queue.markSent({ ...claim })).toBe(false);
		expect(queue.markSent(claim)).toBe(true);
		expect(queue.markSent(claim)).toBe(false);
		expect(queue.markRetry(claim)).toBeNull();
		expect(queue.enqueue(first, body)).toBe(false);
		expect(queue.peekDue()).toBeNull();
		expect(events).toHaveLength(5);
		expect(events.slice(-2)).toEqual([
			{ type: "status", state: "sent", clientId: first, attempts: 1, pending: 0, dueAt: null },
			{ type: "toast", code: "sent", clientId: first },
		]);
	});

	it("peeks without claiming and skips sending and delayed items in due-time order", () => {
		const { queue, advance } = fixture();
		queue.enqueue(second, body);
		queue.enqueue(first, body);
		expect(queue.peekDue()?.clientId).toBe(second);
		expect(queue.peekDue()?.clientId).toBe(second);
		const claim = queue.markSending(second)!;
		expect(queue.peekDue()?.clientId).toBe(first);
		queue.markRetry(claim);
		advance(1_000);
		expect(queue.peekDue()?.clientId).toBe(first);
		expect(queue.cancel(first)).toBe(true);
		expect(queue.peekDue()?.clientId).toBe(second);
	});

	it("backs off from failure time, caps at one minute and rejects stale completions", () => {
		const { queue, advance } = fixture();
		queue.enqueue(first, body);
		let time = 100;
		let claim = queue.markSending(first)!;
		for (const delay of [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]) {
			advance(17);
			time += 17 + delay;
			expect(queue.markRetry(claim)).toBe(time);
			expect(queue.markRetry(claim)).toBeNull();
			expect(queue.enqueue(first, body)).toBe(false);
			advance(delay - 1);
			expect(queue.peekDue()).toBeNull();
			expect(queue.markSending(first)).toBeNull();
			advance(1);
			expect(queue.peekDue()).toEqual({ clientId: first, attempts: claim.attempt, dueAt: time });
			const next = queue.markSending(first)!;
			expect(next).toMatchObject({ clientId: first, body, attempt: claim.attempt + 1 });
			expect(queue.markSent(claim)).toBe(false);
			expect(queue.markRetry(claim)).toBeNull();
			claim = next;
		}
		expect(queue.markSent(claim)).toBe(true);
	});

	it("never reissues an unresolved submission just because time passed", () => {
		const { queue, advance } = fixture();
		queue.enqueue(first, body);
		const claim = queue.markSending(first)!;
		advance(86_400_000);
		expect(queue.peekDue()).toBeNull();
		expect(queue.markSending(first)).toBeNull();
		expect(queue.markSent(claim)).toBe(true);
	});

	it("counts sending and delayed mail against capacity but admits exact replays", () => {
		const { queue } = fixture();
		for (let i = 1; i <= MAX_PENDING_MAIL; i++) queue.enqueue(uuid(i), body);
		const sending = queue.markSending(first)!;
		queue.markRetry(queue.markSending(second)!);
		expect(queue.enqueue(first, body)).toBe(false);
		expect(() => queue.enqueue(uuid(0), body)).toThrow("mail outbox full");
		expect(queue.cancel(second)).toBe(true);
		expect(queue.cancel(second)).toBe(false);
		expect(queue.enqueue(second, body)).toBe(false);
		expect(queue.enqueue(uuid(0), body)).toBe(true);
		queue.markSent(sending);
		expect(queue.enqueue(uuid(MAX_PENDING_MAIL + 1), body)).toBe(true);
	});

	it("evicts by completion order without refreshing replays or evicting pending keys", () => {
		const { queue } = fixture("account-a", 2);
		const delayed = uuid(3);
		const sent = uuid(4);
		const cancelled = uuid(5);
		const newest = uuid(6);
		for (const id of [first, second, delayed, sent, cancelled, newest]) queue.enqueue(id, body);
		const sending = queue.markSending(second)!;
		queue.markRetry(queue.markSending(delayed)!);

		expect(queue.cancel(cancelled)).toBe(true);
		expect(queue.markSent(queue.markSending(sent)!)).toBe(true);
		expect(queue.enqueue(cancelled, body)).toBe(false);
		expect(queue.cancel(newest)).toBe(true);

		for (const id of [first, second, delayed, sent, newest]) {
			expect(queue.enqueue(id, body)).toBe(false);
			expect(() => queue.enqueue(id, "changed")).toThrow("mail client UUID conflict");
		}
		expect(queue.enqueue(cancelled, body)).toBe(true);
		expect(queue.markSent(sending)).toBe(true);
		expect(queue.enqueue(sent, body)).toBe(true);
		expect(queue.enqueue(newest, body)).toBe(false);
	});

	it("keeps completed history local to each account", () => {
		const a = fixture("account-a", 1).queue;
		const b = fixture("account-b", 1).queue;
		a.enqueue(first, body);
		a.cancel(first);
		expect(b.enqueue(first, "another message")).toBe(true);
		b.cancel(first);
		a.enqueue(second, body);
		a.cancel(second);
		expect(a.enqueue(first, body)).toBe(true);
		a.purgeAccount();
		expect(b.enqueue(first, "another message")).toBe(false);
	});

	it("allows zero completed history while rejecting invalid limits", () => {
		for (const limit of [-1, 0.5, Number.NaN, Number.POSITIVE_INFINITY]) {
			expect(() => fixture("account-a", limit)).toThrow("invalid mail tombstone limit");
		}
		const { queue } = fixture("account-a", 0);
		expect(queue.enqueue(first, body)).toBe(true);
		expect(queue.enqueue(first, body)).toBe(false);
		expect(queue.cancel(first)).toBe(true);
		expect(queue.enqueue(first, body)).toBe(true);
	});

	it("validates IDs and bounds UTF-8 bytes before retaining a message", () => {
		const { queue, events } = fixture();
		const exact = "é".repeat(MAX_MAIL_BODY_BYTES / 2);
		expect(() => queue.enqueue(body, body)).toThrow("invalid mail client UUID");
		expect(() => queue.enqueue(first, "")).toThrow("invalid mail body size");
		expect(() => queue.enqueue(first, exact + "a")).toThrow("invalid mail body size");
		expect(events).toEqual([]);
		expect(queue.enqueue(first, exact)).toBe(true);
	});

	it("emits only metadata and fixed toast codes for accepted transitions", () => {
		const { queue, events } = fixture();
		queue.enqueue(first, body);
		queue.markRetry(queue.markSending(first)!);
		queue.cancel(first);
		queue.purgeAccount();
		queue.purgeAccount();
		const status = { type: "status", clientId: first, attempts: 1, pending: 1, dueAt: null };
		expect(events).toEqual([
			{ ...status, state: "queued", attempts: 0, dueAt: 100 },
			{ type: "toast", code: "queued", clientId: first },
			{ ...status, state: "sending" },
			{ ...status, state: "retry", dueAt: 1_100 },
			{ type: "toast", code: "retry", clientId: first },
			{ ...status, state: "cancelled", pending: 0 },
			{ type: "toast", code: "cancelled", clientId: first },
			{ type: "status", state: "purged", pending: 0 },
		]);
	});

	it("purges on session loss and isolates the next account even for the same UUID", () => {
		const { queue, session, events } = fixture();
		queue.enqueue(first, body);
		queue.enqueue(second, body);
		queue.enqueue(uuid(3), body);
		queue.markRetry(queue.markSending(second)!);
		const old = queue.markSending(first)!;
		const next = fixture("account-b").queue;
		next.enqueue(first, "another message");
		const current = next.markSending(first)!;
		session.abort();
		expect(old.signal.aborted).toBe(true);
		expect(queue.peekDue()).toBeNull();
		expect(queue.markSending(second)).toBeNull();
		expect(queue.markSent(old)).toBe(false);
		expect(queue.markRetry(old)).toBeNull();
		expect(() => queue.enqueue(first, body)).toThrow("mail account inactive");
		expect(events.at(-1)).toEqual({ type: "status", state: "purged", pending: 0 });
		expect(current.signal.aborted).toBe(false);
		expect(next.markSent(old)).toBe(false);
		expect(next.markSent(current)).toBe(true);
	});

	it("fails closed when already revoked or revoked during a send claim", () => {
		const session = new AbortController();
		const options = { accountId: "account-a", signal: session.signal };
		const queue = createMailOutbox({
			...options,
			onEvent(event) {
				if (event.type === "status" && event.state === "sending") session.abort();
			},
		});
		queue.enqueue(first, body);
		expect(queue.markSending(first)).toBeNull();
		expect(() => createMailOutbox(options).enqueue(first, body)).toThrow("mail account inactive");
	});

	it("blocks reads and transitions from a session listener registered before the purge hook", () => {
		const session = new AbortController();
		const events: MailOutboxEvent[] = [];
		const results: unknown[] = [];
		session.signal.addEventListener("abort", () => {
			results.push(
				queue.peekDue(),
				queue.markSending(first),
				queue.markSent(sending),
				queue.markRetry(retrying),
				queue.cancel(first),
			);
		});
		const queue = createMailOutbox({
			accountId: "account-a",
			signal: session.signal,
			onEvent: (event) => events.push(event),
		});
		queue.enqueue(first, body);
		queue.enqueue(second, body);
		queue.enqueue(uuid(3), body);
		const sending = queue.markSending(second)!;
		const retrying = queue.markSending(uuid(3))!;
		const beforeAbort = events.length;
		session.abort();
		expect(results).toEqual([null, null, false, null, false]);
		expect(events.slice(beforeAbort)).toEqual([{ type: "status", state: "purged", pending: 0 }]);
		expect(queue.peekDue()).toBeNull();
	});

	it("keeps a successful send terminal if the notification sink fails", () => {
		const queue = createMailOutbox({
			accountId: "account-a",
			signal: new AbortController().signal,
			onEvent() {
				throw new Error("notification unavailable");
			},
		});
		queue.enqueue(first, body);
		expect(queue.markSent(queue.markSending(first)!)).toBe(true);
		expect(queue.enqueue(first, body)).toBe(false);
	});
});
