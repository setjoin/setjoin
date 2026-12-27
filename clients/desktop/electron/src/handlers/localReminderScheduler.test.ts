import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	createLocalReminderScheduler,
	type LocalReminder,
	MAX_PENDING_REMINDERS,
	MAX_SNOOZE_MS,
	MAX_SNOOZES,
	MAX_TRACKED_REMINDERS,
	type QuietHours,
	REMINDER_HISTORY_MS,
	type ReminderClock,
	type ReminderDelivery,
} from "./localReminderScheduler";

const start = Date.parse("2026-01-01T12:00:00Z");
const minute = 60_000;
const day = 1440 * minute;
const alarm: LocalReminder = {
	accountId: "a",
	reminderId: "r1",
	occurrence: "2026-01-01T12:00",
	fireAtMs: start + minute,
};
const overnight = { timeZone: "America/New_York", startMinute: 22 * 60, endMinute: 7 * 60 };

function setup(hours?: QuietHours, clock?: ReminderClock) {
	const notify = vi.fn<(delivery: ReminderDelivery) => void>();
	const owner = createLocalReminderScheduler(notify, clock);
	const session = owner.switchAccount("a", hours)!;
	return { owner, session, notify };
}

beforeEach(() => {
	vi.useFakeTimers({ now: start });
});

afterEach(() => {
	vi.useRealTimers();
});

describe("local calendar reminders", () => {
	it("snapshots only identifiers, orders deadlines and cancels individual occurrences", () => {
		const { session, notify } = setup();
		const source = {
			...alarm,
			get title(): never {
				throw new Error("unexpected access");
			},
		};
		expect(session.schedule(source)).toBe(true);
		source.reminderId = "changed";
		source.fireAtMs = start;
		const earlier = { ...alarm, reminderId: "early", fireAtMs: start + 1 };
		expect(session.schedule(earlier)).toBe(true);
		expect(session.schedule({ ...alarm, occurrence: "2026-01-02T12:00" })).toBe(true);
		expect(session.cancel({ ...alarm, occurrence: "2026-01-02T12:00" })).toBe(true);
		expect(session.cancel({ ...alarm, accountId: "b" })).toBe(false);
		expect(vi.getTimerCount()).toBe(1);
		vi.advanceTimersByTime(minute - 1);
		expect(notify).toHaveBeenCalledTimes(1);
		expect(notify.mock.calls[0][0].reminderId).toBe("early");
		vi.advanceTimersByTime(1);
		expect(notify).toHaveBeenLastCalledWith({
			accountId: "a",
			reminderId: "r1",
			occurrence: alarm.occurrence,
			snoozeCount: 0,
		});
		expect(Object.isFrozen(notify.mock.calls[1][0])).toBe(true);
		expect(session.pendingCount).toBe(0);
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each(["switch", "logout", "revoke"] as const)(
		"purges timers and history synchronously on %s and fences late callbacks",
		(action) => {
			const callbacks: Array<() => void> = [];
			const { owner, session, notify } = setup(undefined, {
				now: () => Date.now(),
				setTimeout(callback, delay) {
					callbacks.push(callback);
					return setTimeout(callback, delay);
				},
				clearTimeout: (timer) => clearTimeout(timer),
			});
			expect(session.schedule(alarm)).toBe(true);
			vi.advanceTimersByTime(minute);
			const first = notify.mock.calls[0][0];
			expect(session.snooze(first, minute)).toBe(true);
			expect(session.schedule({ ...alarm, reminderId: "other" })).toBe(true);
			if (action === "switch") {
				const next = owner.switchAccount("b")!;
				expect(next.schedule(alarm)).toBe(false);
				expect(next.snooze(first, minute)).toBe(false);
			} else if (action === "logout") owner.logout();
			else session.revoke();
			expect(vi.getTimerCount()).toBe(0);
			expect(session.pendingCount).toBe(0);
			const stale = callbacks.slice();
			const fresh = owner.switchAccount("a")!;
			expect(session.schedule(alarm)).toBe(false);
			expect(session.snooze(first, minute)).toBe(false);
			expect(fresh.schedule(alarm)).toBe(true);
			for (const callback of stale) callback();
			expect(notify).toHaveBeenCalledTimes(1);
			vi.advanceTimersByTime(0);
			expect(notify).toHaveBeenCalledTimes(2);
			expect(fresh.snooze(first, minute)).toBe(false);
		},
	);

	it("stops a due batch when the first delivery logs out", () => {
		const { owner, session, notify } = setup();
		notify.mockImplementationOnce(owner.logout);
		session.schedule(alarm);
		session.schedule({ ...alarm, reminderId: "r2" });
		vi.advanceTimersByTime(minute);
		expect(notify).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("defers an overnight batch from the inclusive start to the exclusive end", () => {
		const { session, notify } = setup(overnight);
		const boundary = Date.parse("2026-01-02T03:00:00Z");
		session.schedule({ ...alarm, fireAtMs: boundary - 1 });
		session.schedule({ ...alarm, reminderId: "r2", fireAtMs: boundary });
		session.schedule({ ...alarm, reminderId: "r3", fireAtMs: boundary + minute });
		vi.advanceTimersByTime(boundary - start);
		expect(notify).toHaveBeenCalledOnce();
		expect(session.snooze(notify.mock.calls[0][0], minute)).toBe(true);
		vi.advanceTimersByTime(9 * 60 * minute - 1);
		expect(session.pendingCount).toBe(3);
		expect(vi.getTimerCount()).toBe(1);
		vi.advanceTimersByTime(1);
		expect(notify).toHaveBeenCalledTimes(4);
		expect(vi.getTimerCount()).toBe(0);
	});

	it("deduplicates both offsets of a fall-back occurrence before and after delivery", () => {
		const { session, notify } = setup({ ...overnight, startMinute: 60, endMinute: 105 });
		const first = {
			...alarm,
			occurrence: "2026-11-01T01:30",
			fireAtMs: Date.parse("2026-11-01T01:30:00-04:00"),
		};
		const second = { ...first, fireAtMs: Date.parse("2026-11-01T01:30:00-05:00") };
		vi.setSystemTime(first.fireAtMs);
		expect(session.schedule(first)).toBe(true);
		expect(session.schedule(second)).toBe(false);
		vi.advanceTimersByTime(15 * minute);
		expect(notify).toHaveBeenCalledOnce();
		expect(session.schedule(second)).toBe(false);
		expect(session.schedule({ ...second, reminderId: "r2" })).toBe(true);
		vi.advanceTimersByTime(60 * minute - 1);
		expect(notify).toHaveBeenCalledOnce();
		vi.advanceTimersByTime(1);
		expect(notify).toHaveBeenCalledTimes(2);
	});

	it("uses the first real minute after a skipped quiet end and preserves the gap key", () => {
		const { session, notify } = setup({ ...overnight, endMinute: 150 });
		const fireAtMs = Date.parse("2026-03-08T01:59:40-05:00");
		const gap = { ...alarm, occurrence: "2026-03-08T02:10", fireAtMs };
		vi.setSystemTime(fireAtMs);
		expect(session.schedule(gap)).toBe(true);
		vi.advanceTimersByTime(19_999);
		expect(notify).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1);
		expect(notify.mock.calls[0][0].occurrence).toBe(gap.occurrence);
		expect(session.schedule({ ...gap, fireAtMs: fireAtMs + 30 * minute })).toBe(false);
		expect(session.schedule({ ...gap, occurrence: "2026-03-08T03:10" })).toBe(true);
		vi.advanceTimersByTime(0);
		expect(notify).toHaveBeenCalledTimes(2);
	});

	it("rechecks quiet hours after a late wake and cancels a deferred timer on revoke", () => {
		const { session, notify } = setup(overnight);
		session.schedule(alarm);
		vi.setSystemTime("2026-01-02T03:00:00Z");
		vi.advanceTimersByTime(minute);
		expect(notify).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(1);
		session.revoke();
		expect(vi.getTimerCount()).toBe(0);
		vi.advanceTimersByTime(day);
		expect(notify).not.toHaveBeenCalled();
	});

	it("caps snooze duration and count, rejecting replay and duplicate refreshes", () => {
		const { session, notify } = setup();
		session.schedule(alarm);
		vi.advanceTimersByTime(minute);
		const first = notify.mock.calls[0][0];
		for (const delay of [0, -1, 1.5, Number.NaN, Infinity, MAX_SNOOZE_MS + 1]) {
			expect(session.snooze(first, delay)).toBe(false);
		}
		for (let count = 0; count < MAX_SNOOZES; count++) {
			const delivery = notify.mock.calls[count][0];
			expect(delivery.snoozeCount).toBe(count);
			expect(session.snooze(delivery, MAX_SNOOZE_MS)).toBe(true);
			expect(session.snooze(delivery, minute)).toBe(false);
			expect(session.schedule(alarm)).toBe(false);
			vi.advanceTimersByTime(MAX_SNOOZE_MS);
			expect(session.snooze(first, minute)).toBe(false);
		}
		expect(session.snooze(notify.mock.calls[MAX_SNOOZES][0], minute)).toBe(false);
		expect(vi.getTimerCount()).toBe(0);
	});

	it("bounds pending work, including snoozes, without evicting admitted reminders", () => {
		const { session, notify } = setup();
		session.schedule(alarm);
		vi.advanceTimersByTime(minute);
		for (let i = 0; i < MAX_PENDING_REMINDERS; i++) {
			expect(session.schedule({ ...alarm, reminderId: String(i) })).toBe(true);
		}
		expect(session.schedule({ ...alarm, reminderId: "overflow" })).toBe(false);
		expect(session.snooze(notify.mock.calls[0][0], minute)).toBe(false);
		expect(session.cancel({ ...alarm, reminderId: "0" })).toBe(true);
		expect(session.snooze(notify.mock.calls[0][0], minute)).toBe(true);
		expect(session.pendingCount).toBe(MAX_PENDING_REMINDERS);
		expect(vi.getTimerCount()).toBe(1);
		vi.advanceTimersByTime(minute);
		expect(notify).toHaveBeenCalledTimes(MAX_PENDING_REMINDERS + 1);
	});

	it("chunks long waits without early delivery or a timer overflow", () => {
		const { session, notify } = setup();
		session.schedule({ ...alarm, fireAtMs: start + 40 * day });
		vi.advanceTimersByTime(40 * day - 1);
		expect(notify).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1);
		expect(notify).toHaveBeenCalledOnce();
	});

	it("keeps live history under pressure and releases its budget on expiry", () => {
		const { session, notify } = setup();
		for (let i = 0; i < MAX_TRACKED_REMINDERS; i++) {
			const input = { ...alarm, reminderId: String(i), fireAtMs: start };
			expect(session.schedule(input)).toBe(true);
			if (session.pendingCount === MAX_PENDING_REMINDERS) vi.advanceTimersByTime(0);
		}
		vi.advanceTimersByTime(0);
		expect(notify).toHaveBeenCalledTimes(MAX_TRACKED_REMINDERS);
		expect(session.pendingCount).toBe(0);
		expect(session.schedule(alarm)).toBe(false);
		vi.advanceTimersByTime(REMINDER_HISTORY_MS - 1);
		expect(session.schedule({ ...alarm, reminderId: "0" })).toBe(false);
		vi.advanceTimersByTime(1);
		expect(session.snooze(notify.mock.calls[0][0], minute)).toBe(false);
		expect(session.schedule(alarm)).toBe(true);
	});

	it("fails closed if the clock breaks while a reminder is pending", () => {
		let now = start;
		const { session, notify } = setup(undefined, {
			now: () => now,
			setTimeout: (callback, delay) => setTimeout(callback, delay),
			clearTimeout: (timer) => clearTimeout(timer),
		});
		expect(session.schedule(alarm)).toBe(true);
		now = Number.NaN;
		vi.advanceTimersByTime(minute);
		expect(session.pendingCount).toBe(0);
		expect(vi.getTimerCount()).toBe(0);
		expect(notify).not.toHaveBeenCalled();
		now = start;
		expect(session.schedule(alarm)).toBe(false);
	});

	it("rejects malformed inputs and drops the previous account on an invalid switch", () => {
		const { owner, session } = setup();
		for (const bad of [
			{ accountId: "b" },
			{ reminderId: "" },
			{ reminderId: "x".repeat(129) },
			{ occurrence: "2026-02-30T12:00" },
			{ occurrence: "2026-01-01T24:00" },
			{ fireAtMs: Number.NaN },
			{ fireAtMs: -1 },
			{ fireAtMs: 0.1 },
			{ fireAtMs: Number.MAX_SAFE_INTEGER },
		]) {
			expect(session.schedule({ ...alarm, ...bad })).toBe(false);
		}
		expect(vi.getTimerCount()).toBe(0);
		expect(session.schedule(alarm)).toBe(true);
		for (const invalid of [
			{ timeZone: "private" },
			{ startMinute: -1 },
			{ endMinute: 1440 },
			{ startMinute: overnight.endMinute },
		]) {
			expect(owner.switchAccount("b", { ...overnight, ...invalid })).toBeNull();
			expect(vi.getTimerCount()).toBe(0);
		}
		expect(owner.switchAccount("")).toBeNull();
		expect(session.schedule(alarm)).toBe(false);
	});

	it("contains notification failures without logging or retrying private data", async () => {
		const { session, notify } = setup();
		const error = vi.spyOn(console, "error").mockImplementation(() => {});
		try {
			notify.mockImplementationOnce(() => {
				throw new Error("private");
			});
			notify.mockImplementationOnce(async () => {
				throw new Error("private");
			});
			for (const reminderId of ["r1", "r2", "r3"]) session.schedule({ ...alarm, reminderId });
			await vi.advanceTimersByTimeAsync(minute);
			expect(notify).toHaveBeenCalledTimes(3);
			expect(session.schedule(alarm)).toBe(false);
			expect(error).not.toHaveBeenCalled();
		} finally {
			error.mockRestore();
		}
	});
});
