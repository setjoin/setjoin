// CalendarEventsStore — the calendar's reactive events bag (Svelte 5 $state rune class).
//
// Replaces the legacy `events` writable in stores/calendar.ts. Owns the loaded
// event window, the loading flag, and the mutation-support patches (optimistic
// drag preview/rollback + shared-calendar merge). Consumed by CalendarApp
// directly and by CalendarActionStore through its `CalendarActionHost` seam
// (mirroring how InboxStore backs EmailActionStore's ActionHost).

import { SvelteDate, SvelteSet } from 'svelte/reactivity';
import { get, writable } from 'svelte/store';
import { parseEditableRrule, WEEKDAYS } from '$lib/calendar/rrule';
import {
	calendarEventQuery, calendarEventGet, calendarEventGetShared, getAccountId, jmapCall, JmapMethodError
} from '$lib/jmap/client';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { personalPrimary } from '$lib/offline/personalSession';
import type { CalendarEvent } from '$lib/types/jmap';
import { jmapSession } from './session';

const PAGE_SIZE = 256;
const DAY = 86_400_000;
// Same maximum span as expand_recurrence_tz. Personal query filters stored
// timestamps only, so the left edge must include earlier series masters.
const MAX_SERIES_DAYS = 36_600;

type WindowBounds = { after: string; before: string };

// Only remember which earlier rows were masters. Re-read their details, and
// discard the index on any change to the login, mailbox or CalendarEvent state.
type SeriesIndex = {
	login: AbortSignal;
	accountId: string;
	state: string;
	through: number;
	ids: string[];
};

// Do calendar arithmetic in the series' local clock, independent of the
// browser zone. As in calendar_wall_instant, prefer the earlier fold instant
// and the pre-transition offset for a skipped time.
function seriesClock(timeZone?: string) {
	const format = timeZone && timeZone !== 'UTC' ? new Intl.DateTimeFormat('en-US', {
		timeZone, year: 'numeric', month: '2-digit', day: '2-digit',
		hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
	}) : null;
	function wall(instant: number): number {
		if (!format) return instant;
		const p = Object.fromEntries(format.formatToParts(instant).map(({ type, value }) => [type, Number(value)]));
		return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, new SvelteDate(instant).getUTCMilliseconds());
	}
	function instant(local: number): number {
		if (!format) return local;
		const early = local - (wall(local - DAY) - (local - DAY));
		const late = local - (wall(local + DAY) - (local + DAY));
		return wall(early) === local || wall(late) !== local ? early : late;
	}
	return { wall, instant };
}

function projectEvent(event: CalendarEvent, after: number, before: number): CalendarEvent[] {
	if (event.status === 'cancelled') return [];
	const start = Date.parse(event.start);
	const duration = event.end ? Date.parse(event.end) - start : 0;
	const overlaps = (at: number) => at < before && (duration ? at + duration > after : at >= after);
	const stored = overlaps(start) ? [event] : [];
	if (!event.recurrenceRule || start >= before) return stored;

	// Split series can end at a precise UTC second. Preserve that instant
	// separately from the editor's date-only UNTIL representation.
	const source = event.recurrenceRule.trim().toUpperCase().replace(/^RRULE:/, '').split(';').map(s => s.trim());
	const cutoff = /^UNTIL=(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(
		source.find(part => part.startsWith('UNTIL=')) ?? ''
	);
	const rule = parseEditableRrule(source.join(';').replace(/(UNTIL=\d{8})T\d{6}Z/, '$1T000000Z'));
	if (!rule || !Number.isSafeInteger(rule.interval) || rule.interval < 1) return stored;
	const until = cutoff
		? Date.UTC(+cutoff[1], +cutoff[2] - 1, +cutoff[3], +cutoff[4], +cutoff[5], +cutoff[6])
		: Infinity;
	const count = rule.end.type === 'count' ? rule.end.count : Infinity;
	if (until + duration < after || count < 1) return [];

	const clock = seriesClock(event.timeZone);
	const anchor = new SvelteDate(clock.wall(start));
	const mondayIndex = (anchor.getUTCDay() + 6) % 7;
	const offsets = rule.byDay
		? WEEKDAYS.flatMap(({ token }, day) => rule.byDay?.includes(token) ? [(day + 6) % 7 - mondayIndex] : [])
			.sort((a, b) => a - b)
		: [0];
	const events: CalendarEvent[] = [];
	let generated = 0;
	const days = rule.freq === 'WEEKLY' ? 7 : rule.freq === 'DAILY' ? 1 : 0;
	// Jump to the first possible week/day for unending fixed-interval rules.
	const skip = days && count === Infinity
		? Math.max(0, Math.floor((after - duration - start - 7 * DAY) / (days * rule.interval * DAY))) : 0;
	for (let delta = skip * rule.interval; delta <= MAX_SERIES_DAYS; delta += rule.interval) {
		let base = anchor.getTime() + delta * days * DAY;
		if (!days) {
			const date = new SvelteDate(anchor.getTime());
			if (rule.freq === 'MONTHLY') date.setUTCMonth(anchor.getUTCMonth() + delta);
			else date.setUTCFullYear(anchor.getUTCFullYear() + delta);
			// Skip invalid month ends and leap days without consuming COUNT.
			if (date.getUTCDate() !== anchor.getUTCDate()) continue;
			base = date.getTime();
		}
		if (base > before + 7 * DAY || base - anchor.getTime() > MAX_SERIES_DAYS * DAY) break;
		for (const offset of offsets) {
			const local = base + offset * DAY;
			if (local < anchor.getTime()) continue;
			if (++generated > count) return events;
			if (local + duration < after - DAY) continue;
			const at = local === anchor.getTime() ? start : clock.instant(local);
			if (at >= before || at > until) return events;
			if (!overlaps(at)) continue;
			// The master indexes both EXDATEs and detached rows by the original
			// local time. The latter are fetched at their actual (possibly moved) start.
			if (event.recurrenceOverrides) {
				const key = new SvelteDate(clock.wall(at)).toISOString().slice(0, 19);
				if (Object.hasOwn(event.recurrenceOverrides, key)) continue;
			}
			events.push(at === start ? event : {
				...event, start: new SvelteDate(at).toISOString(), end: new SvelteDate(at + duration).toISOString()
			});
		}
	}
	return events;
}

async function readPersonalEvents(
	window: WindowBounds, login: AbortSignal, current: () => boolean, previous?: SeriesIndex
): Promise<{ events: CalendarEvent[]; index?: SeriesIndex } | undefined> {
	const session = get(jmapSession);
	const primary = session && personalPrimary(session);
	const calendar = session?.primaryAccounts?.['urn:ietf:params:jmap:calendars'];
	if (session && (!primary || (calendar !== undefined && calendar !== primary))) {
		throw new Error('Missing personal calendar account');
	}
	if (!session) {
		// The calendar client can finish discovery before the app session is
		// published. Keep that read confined to the requested dates. A full
		// page needs a fresh query from position zero to retain its state.
		const ids = await calendarEventQuery(window, PAGE_SIZE);
		if (!current()) return;
		const requested = new SvelteSet(ids);
		if (requested.size !== ids.length || ids.some(id => typeof id !== 'string' || !id)) {
			throw new Error('Invalid calendar event IDs');
		}
		if (ids.length < PAGE_SIZE) {
			const events = ids.length ? await calendarEventGet(ids) : [];
			if (!current()) return;
			if (events.some(event => !requested.has(event.id)) || new SvelteSet(events.map(e => e.id)).size !== ids.length) {
				throw new Error('Incomplete calendar result');
			}
			return { events };
		}
	}

	const accountId = await getAccountId();
	if (!current()) return;
	if (!accountId || (primary && primary !== accountId)) throw new Error('Calendar account changed');
	const after = Date.parse(window.after);
	const historyStart = primary ? new SvelteDate(after - MAX_SERIES_DAYS * DAY).toISOString() : window.after;
	let cached = primary && previous?.login === login && previous.accountId === accountId &&
		previous.through <= after ? previous : undefined;
	const read = async (method: 'CalendarEvent/query' | 'CalendarEvent/get', args: object) => {
		const { methodResponses } = await jmapCall([[method, { accountId, ...args }, '0']], undefined, login, current);
		if (methodResponses.length !== 1 || methodResponses[0][2] !== '0') throw new Error('Unexpected calendar reply');
		const [name, body] = methodResponses[0];
		if (body.type) throw new JmapMethodError(body.type, body.description);
		if (name !== method || body.accountId !== accountId || typeof body.state !== 'string' || !body.state) {
			throw new Error('Invalid calendar reply');
		}
		return body;
	};

	const events: CalendarEvent[] = [];
	const masters: string[] = [];
	const fetchRows = async (ids: string[], state: string) => {
		const result = await read('CalendarEvent/get', { ids });
		if (!current()) return;
		if (result.state !== state || !Array.isArray(result.list) || result.list.length !== ids.length) {
			throw new Error('Incomplete calendar result');
		}
		const pending = new SvelteSet(ids);
		for (const event of result.list as CalendarEvent[]) {
			if (!event || !pending.delete(event.id) || typeof event.calendarId !== 'string' || !event.calendarId ||
				!Number.isFinite(Date.parse(event.start))) throw new Error('Unexpected calendar event');
			const end = Date.parse(event.end ?? event.start);
			if (!Number.isFinite(end)) throw new Error('Invalid calendar event end');
			// The reducer uses a strict end > after predicate.
			if (end <= after && event.recurrenceRule) masters.push(event.id);
			if (end < after && !event.recurrenceRule) continue;
			events.push(event);
		}
	};

	const seen = new SvelteSet<string>();
	let snapshot: { state: string; total: number } | undefined;
	do {
		const position = seen.size;
		const filter = { after: cached ? new SvelteDate(cached.through).toISOString() : historyStart, before: window.before };
		const page = await read('CalendarEvent/query', { filter, position, limit: PAGE_SIZE });
		if (!current()) return;
		const { ids, state, total } = page;
		if (page.position !== position || typeof total !== 'number' || !Number.isSafeInteger(total) ||
			!state || !Array.isArray(ids) || ids.length !== Math.min(PAGE_SIZE, total - position)) {
			throw new Error('Invalid calendar page');
		}
		if (!snapshot && cached && cached.state !== state) {
			// A new or edited master may now precede the cached boundary.
			cached = undefined;
			continue;
		}
		snapshot ??= { state, total };
		if (state !== snapshot.state || total !== snapshot.total) throw new Error('Calendar query changed');
		if (!ids.length) break;
		for (const id of ids) {
			if (typeof id !== 'string' || !id || seen.has(id)) throw new Error('Invalid calendar event IDs');
			seen.add(id);
		}
		await fetchRows(ids, state);
		if (!current()) return;
	} while (!snapshot || seen.size < snapshot.total);
	if (cached) {
		for (let i = 0; i < cached.ids.length; i += PAGE_SIZE) {
			const ids = cached.ids.slice(i, i + PAGE_SIZE);
			if (ids.some(id => seen.has(id))) throw new Error('Overlapping calendar results');
			await fetchRows(ids, cached.state);
			if (!current()) return;
		}
	}
	const index = primary ? { login, accountId, state: snapshot.state, through: after, ids: masters } : undefined;
	return { events, index };
}

export interface PatchEventTimesGuard {
	expectedStart?: string;
	expectedEnd?: string;
	expectedVersion?: number;
	occurrenceToken?: symbol;
}

export class CalendarEventsStore {
	readonly sharedOwners = writable<string[]>([]);
	events = $state.raw<CalendarEvent[]>([]);
	loading = $state(false);

	// Monotonic load token: concurrent loads (post-save refresh racing a push-triggered
	// one) can resolve OUT OF ORDER, letting a query that STARTED pre-commit land last
	// and overwrite the store with stale results. Only the newest load may write.
	#loadSeq = 0;
	#invalidatedCalendars = new SvelteSet<string>();
	#dataVersion = 0;
	#lastRange: { start: Date; end: Date } | null = null;
	#loadedRangeKey: string | null = null;
	#seriesIndex?: SeriesIndex;
	#lastIsActive: (() => boolean) | undefined = undefined;
	#occurrenceTokens = new WeakMap<CalendarEvent, symbol>();

	get loadSeq(): number {
		return this.#loadSeq;
	}

	get dataVersion(): number {
		return this.#dataVersion;
	}

	occurrenceToken(event: CalendarEvent): symbol {
		let tok = this.#occurrenceTokens.get(event);
		if (!tok) {
			tok = Symbol('cal-occ');
			this.#occurrenceTokens.set(event, tok);
		}
		return tok;
	}

	/** Load the events overlapping [startDate, endDate). Session must be loaded by the caller. */
	async load(startDate: Date, endDate: Date, opts?: { isActive?: () => boolean }): Promise<void> {
		this.#lastRange = { start: startDate, end: endDate };
		this.#lastIsActive = opts?.isActive;
		const rangeKey = `${startDate.toISOString()}..${endDate.toISOString()}`;
		const seq = ++this.#loadSeq;
		const login = mailLoginSignal();
		const session = get(jmapSession);
		const isCurrent = () => !login.aborted && seq === this.#loadSeq &&
			(!session || session === get(jmapSession)) && (opts?.isActive?.() ?? true);
		if (this.#loadedRangeKey !== null && this.#loadedRangeKey !== rangeKey) {
			this.events = [];
			this.#loadedRangeKey = null;
		}
		this.loading = true;
		try {
			const filter = {
				after: startDate.toISOString(),
				before: endDate.toISOString()
			};
			const result = await readPersonalEvents(filter, login, isCurrent, this.#seriesIndex);
			if (!result || !isCurrent()) return;
			const after = Date.parse(filter.after);
			const before = Date.parse(filter.before);
			this.events = result.events.flatMap((event) => projectEvent(event, after, before));
			this.#seriesIndex = result.index;
			this.#loadedRangeKey = rangeKey;
			this.#dataVersion += 1;
			// Both bounds are required for server-side occurrence expansion. Replace
			// the previous overlay even when the new window is empty or revoked.
			const owners = get(this.sharedOwners);
			if (owners.length) {
				this.#invalidatedCalendars.clear();
				const windows = await Promise.allSettled(owners.map((owner) =>
					calendarEventGetShared(owner, filter.after, filter.before)
				));
				if (!isCurrent()) return;
				const active = get(this.sharedOwners);
				const current = windows.filter((_, index) => active.includes(owners[index]));
				this.mergeShared(current.flatMap((window) => {
					if (window.status === 'rejected') return [];
					return window.value.filter((event) => !this.#invalidatedCalendars.has(event.calendarId));
				}));
				const failure = current.find((window) => window.status === 'rejected');
				if (failure) throw failure.reason;
			}
		} catch (err) {
			if (!isCurrent()) return;
			throw err;
		} finally {
			if (seq === this.#loadSeq) {
				this.loading = false;
			}
		}
	}

	/** Re-run the last load range (post-mutation refresh; the view owns range changes). */
	async reload(): Promise<void> {
		if (this.#lastRange) {
			await this.load(
				this.#lastRange.start,
				this.#lastRange.end,
				this.#lastIsActive ? { isActive: this.#lastIsActive } : undefined
			);
		}
	}

	/**
	 * Patch one event's times in the grid (optimistic drag preview + the drag rollback paths).
	 * When `guard` is supplied, matches the occurrence token (if given) and still-expected
	 * dataVersion and current start/end instants so late failures cannot clobber newer data.
	 */
	patchEventTimes(id: string, start: string, end: string, guard?: PatchEventTimesGuard): boolean {
		if (guard?.expectedVersion !== undefined && this.#dataVersion !== guard.expectedVersion) {
			return false;
		}
		let patched = false;
		this.events = this.events.map((x) => {
			if (x.id !== id) return x;
			if (!guard) {
				patched = true;
				const next = { ...x, start, end };
				const tok = this.#occurrenceTokens.get(x);
				if (tok) this.#occurrenceTokens.set(next, tok);
				return next;
			}
			if (patched) return x;
			if (guard.occurrenceToken !== undefined && this.#occurrenceTokens.get(x) !== guard.occurrenceToken) {
				return x;
			}
			if (guard.expectedStart !== undefined && x.start !== guard.expectedStart) return x;
			if (guard.expectedEnd !== undefined && (x.end ?? x.start) !== guard.expectedEnd) return x;
			patched = true;
			const next = { ...x, start, end };
			const tok = this.#occurrenceTokens.get(x);
			if (tok) this.#occurrenceTokens.set(next, tok);
			return next;
		});
		return patched;
	}

	/** Expanded occurrences share a master id. Keep each distinct start once. */
	mergeShared(shared: CalendarEvent[]): void {
		const existing = new Set(this.events.map((e) => e.id));
		const seen = new SvelteSet<string>();
		const merged = shared
			.filter((e) => {
				const key = `${e.id}/${e.start}`;
				if (existing.has(e.id) || seen.has(key)) return false;
				seen.add(key);
				return true;
			})
			.map((e) => ({ ...e, isReadOnly: true }));
		if (merged.length > 0) {
			this.events = [...this.events, ...merged];
		}
	}

	removeCalendars(ids: ReadonlySet<string>): void {
		// Fence only stale occurrences in the current window. Other calendars still load.
		for (const id of ids) this.#invalidatedCalendars.add(id);
		this.events = this.events.filter((event) => !ids.has(event.calendarId));
	}

	reset(): void {
		this.#loadSeq++; // invalidate any in-flight load so it can't resurrect cleared events
		this.sharedOwners.set([]);
		this.#invalidatedCalendars.clear();
		this.#dataVersion++;
		this.#lastRange = null;
		this.#seriesIndex = undefined;
		this.#loadedRangeKey = null;
		this.#lastIsActive = undefined;
		this.events = [];
		this.loading = false;
	}
}

// Module singleton shared by CalendarApp and the calendar actions.
export const calendarEvents = new CalendarEventsStore();
