/** In-memory only. Calendar resolves recurrences and supplies absolute fire times. */
export interface ReminderOccurrence {
	readonly accountId: string;
	/** Stable alarm identifier within the account. */
	readonly reminderId: string;
	/** Original local recurrence minute (YYYY-MM-DDTHH:mm), before DST resolution. */
	readonly occurrence: string;
}

export interface LocalReminder extends ReminderOccurrence {
	readonly fireAtMs: number;
}

export interface ReminderDelivery extends ReminderOccurrence {
	readonly snoozeCount: number;
}

/** Local minutes from midnight, start inclusive and end exclusive. Omit to disable. */
export interface QuietHours {
	readonly timeZone: string;
	readonly startMinute: number;
	readonly endMinute: number;
}

type Timer = ReturnType<typeof setTimeout>;
export interface ReminderClock {
	now(): number;
	setTimeout(callback: () => void, delayMs: number): Timer;
	clearTimeout(timer: Timer): void;
}

const systemClock: ReminderClock = {
	now: () => Date.now(),
	setTimeout: (callback, delay) => setTimeout(callback, delay),
	clearTimeout: (timer) => clearTimeout(timer),
};

const MINUTE = 60_000;
const DAY = 1440 * MINUTE;
const MAX_TIMER_MS = 2_147_483_647;
const MAX_DATE_MS = 8_640_000_000_000_000;
export const MAX_PENDING_REMINDERS = 256;
export const MAX_SNOOZES = 3;
export const MAX_SNOOZE_MS = 2 * DAY;
// Reserve history on admission. Keep delivered keys for 48 hours and refuse
// overflow instead of evicting a key that can still be replayed or snoozed.
export const MAX_TRACKED_REMINDERS = 4 * MAX_PENDING_REMINDERS;
export const REMINDER_HISTORY_MS = 2 * DAY;

function validId(id: string): boolean {
	return typeof id === "string" && id.length <= 128 && /^[\w.:-]+$/.test(id);
}

function validTime(ms: number): boolean {
	return Number.isSafeInteger(ms) && ms >= 0 && ms <= MAX_DATE_MS;
}

function validOccurrence(value: string): boolean {
	if (typeof value !== "string" || value.length !== 16) return false;
	// Validate calendar fields without applying the host zone or normalizing a DST gap.
	const iso = `${value}:00.000Z`;
	const ms = Date.parse(iso);
	return Number.isFinite(ms) && new Date(ms).toISOString() === iso;
}

function quietWindow(hours: QuietHours) {
	const { timeZone, startMinute, endMinute } = hours;
	const minute = (n: number) => Number.isInteger(n) && n >= 0 && n < 1440;
	if (
		typeof timeZone !== "string" ||
		!timeZone.length ||
		timeZone.length > 64 ||
		!minute(startMinute) ||
		!minute(endMinute) ||
		startMinute === endMinute
	) {
		throw new RangeError("Invalid quiet hours");
	}
	const format = new Intl.DateTimeFormat("en-GB", {
		timeZone,
		hourCycle: "h23",
		hour: "2-digit",
		minute: "2-digit",
	});
	function quiet(at: number): boolean {
		const parts = format.formatToParts(at);
		const hour = Number(parts.find((part) => part.type === "hour")?.value);
		const min = Number(parts.find((part) => part.type === "minute")?.value);
		const local = hour * 60 + min;
		if (!minute(local)) throw new RangeError("Invalid local time");
		return startMinute < endMinute
			? local >= startMinute && local < endMinute
			: local >= startMinute || local < endMinute;
	}
	return (now: number) => {
		if (!quiet(now)) return now;
		// Walk real minutes once for the whole queue. A gap can skip the end
		// entirely and a fold can repeat it. Recheck on wake even after a long jump.
		let next = now - (now % MINUTE) + MINUTE;
		for (let i = 0; i < 26 * 60 && quiet(next); i++) next += MINUTE;
		return next;
	};
}

interface Entry {
	delivery: ReminderDelivery;
	due: number | null;
	deliveredAt: number;
}

type Notify = (delivery: ReminderDelivery) => void | Promise<void>;

function createSession(
	accountId: string,
	notify: Notify,
	clock: ReminderClock,
	hours?: QuietHours,
) {
	const deferUntil = hours === undefined ? undefined : quietWindow(hours);
	const entries = new Map<string, Entry>();
	let active = true;
	let pending = 0;
	let quietUntil = 0;
	let wake: { timer: Timer; at: number } | undefined;

	function disarm() {
		const old = wake;
		wake = undefined;
		if (old) clock.clearTimeout(old.timer);
	}

	function revoke() {
		active = false;
		entries.clear();
		pending = 0;
		try {
			disarm();
		} catch {
			// Already fenced, even if the timer backend cannot cancel a queued callback.
		}
	}

	function nowMs() {
		const now = clock.now();
		if (!validTime(now)) throw new RangeError("Invalid clock");
		return now;
	}

	// One host timer, including while the whole queue is deferred or far in the future.
	function arm(now: number) {
		let earliest = Infinity;
		for (const { due } of entries.values()) {
			if (due !== null) earliest = Math.min(earliest, due);
		}
		const at = Math.max(earliest, quietUntil);
		if (wake?.at === at) return;
		disarm();
		if (!active || !Number.isFinite(at)) return;
		const delay = Math.min(MAX_TIMER_MS, Math.max(0, at - now));
		const ticket = {
			at,
			timer: clock.setTimeout(() => {
				if (!active || wake !== ticket) return;
				wake = undefined;
				dispatch();
			}, delay),
		};
		wake = ticket;
	}

	function dispatch() {
		try {
			quietUntil = 0;
			// A synchronous notification can switch accounts, cancel or snooze.
			for (const [key, entry] of [...entries]) {
				if (!active) return;
				if (entry.due === null) continue;
				const now = nowMs();
				if (!active) return;
				if (entry.due > now || entries.get(key) !== entry) continue;
				const allowedAt = deferUntil?.(now) ?? now;
				if (allowedAt > now) {
					quietUntil = allowedAt;
					break;
				}
				entry.due = null;
				entry.deliveredAt = now;
				pending--;
				try {
					// Count the attempt before invoking the sink. Never log its errors.
					void Promise.resolve(notify(entry.delivery)).catch(() => {});
				} catch {
					// A failed notification must not block other reminders.
				}
			}
			if (active) arm(nowMs());
		} catch {
			revoke();
		}
	}

	function update(
		input: ReminderOccurrence,
		apply: (key: string, now: number, id: ReminderOccurrence) => boolean,
	): boolean {
		try {
			if (!active || !input) return false;
			const { accountId: owner, reminderId, occurrence } = input;
			if (owner !== accountId || !validId(reminderId) || !validOccurrence(occurrence)) {
				return false;
			}
			// Offset, resolved instant, quiet hours and snooze time never enter the key.
			const key = `${reminderId}/${occurrence}`;
			const now = nowMs();
			if (!active) return false;
			for (const [id, entry] of entries) {
				if (entry.due === null && now - entry.deliveredAt >= REMINDER_HISTORY_MS) {
					entries.delete(id);
				}
			}
			if (!apply(key, now, { accountId, reminderId, occurrence })) return false;
			arm(now);
			return true;
		} catch {
			revoke();
			return false;
		}
	}

	function schedule(input: LocalReminder): boolean {
		return update(input, (key, _now, id) => {
			const due = input.fireAtMs;
			if (
				!active ||
				!validTime(due) ||
				entries.has(key) ||
				pending >= MAX_PENDING_REMINDERS ||
				entries.size >= MAX_TRACKED_REMINDERS
			) {
				return false;
			}
			const delivery = Object.freeze({ ...id, snoozeCount: 0 });
			entries.set(key, { delivery, due, deliveredAt: 0 });
			pending++;
			return true;
		});
	}

	function cancel(input: ReminderOccurrence): boolean {
		return update(input, (key) => {
			const current = entries.get(key);
			if (!current || current.due === null) return false;
			if (current.delivery.snoozeCount === 0) entries.delete(key);
			else current.due = null;
			pending--;
			return true;
		});
	}

	/** Only the latest delivery object from this session can authorize a snooze. */
	function snooze(delivery: ReminderDelivery, delayMs: number): boolean {
		return update(delivery, (key, now) => {
			const current = entries.get(key);
			if (
				!current ||
				current.due !== null ||
				current.delivery !== delivery ||
				delivery.snoozeCount >= MAX_SNOOZES ||
				pending >= MAX_PENDING_REMINDERS ||
				!Number.isSafeInteger(delayMs) ||
				delayMs <= 0 ||
				delayMs > MAX_SNOOZE_MS ||
				!validTime(now + delayMs)
			) {
				return false;
			}
			current.due = now + delayMs;
			current.delivery = Object.freeze({ ...delivery, snoozeCount: delivery.snoozeCount + 1 });
			pending++;
			return true;
		});
	}

	return {
		revoke,
		schedule,
		cancel,
		snooze,
		get pendingCount() {
			return pending;
		},
	};
}

/** Only the trusted login owner switches accounts. Keep async work on its original session. */
export function createLocalReminderScheduler(notify: Notify, clock = systemClock) {
	let session: ReturnType<typeof createSession> | null = null;
	function logout() {
		session?.revoke();
		session = null;
	}
	function switchAccount(accountId: string, hours?: QuietHours) {
		logout();
		if (!validId(accountId) || typeof notify !== "function") return null;
		try {
			session = createSession(accountId, notify, clock, hours);
			return session;
		} catch {
			// Intl errors can include the supplied zone. Reject the entire login policy.
			return null;
		}
	}
	return { switchAccount, logout };
}
