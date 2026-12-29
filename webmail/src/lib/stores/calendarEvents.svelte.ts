// CalendarEventsStore — the calendar's reactive events bag (Svelte 5 $state rune class).
//
// Replaces the legacy `events` writable in stores/calendar.ts. Owns the loaded
// event window, the loading flag, and the mutation-support patches (optimistic
// drag preview/rollback + shared-calendar merge). Consumed by CalendarApp
// directly and by CalendarActionStore through its `CalendarActionHost` seam
// (mirroring how InboxStore backs EmailActionStore's ActionHost).

import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';
import { get, writable } from 'svelte/store';
import { parseEditableRrule, WEEKDAYS } from '$lib/calendar/rrule';
import { originalSlot, type CalendarOccurrence } from '$lib/calendar/occurrence';
import { getAccountId, jmapCall, JmapMethodError, loadSession } from '$lib/jmap/client';
import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { personalPrimary } from '$lib/offline/personalSession';
import type { CalendarEvent, JmapMethodResponse, JmapSession } from '$lib/types/jmap';
import { user } from './auth';
import { discoveryRevision, jmapSession } from './session';

const PAGE_SIZE = 256;
const DAY = 86_400_000;
// Match expand_recurrence_tz and retain the history fallback for servers
// that filter stored timestamps instead of matching later occurrences.
const MAX_SERIES_DAYS = 36_600;
const CALENDAR = 'urn:ietf:params:jmap:calendars';

type WindowBounds = { after: string; before: string };

type WindowRead = {
	accountId: string;
	viewerId?: number;
	login: AbortSignal;
	current: () => boolean;
};

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.trim() !== '' && value === value.trim();
}

function personalCalendar(session: JmapSession, email?: string) {
	const primary = personalPrimary(session);
	const calendar = session?.primaryAccounts?.[CALENDAR];
	if (!primary || (calendar !== undefined && calendar !== primary) ||
		!validId(session.username) || (email && session.username !== email) ||
		session.isGuest || session.effectiveCapabilities?.apps?.calendar === false) return null;
	return primary;
}

function eventTime(value: unknown): number {
	// Date.parse alone accepts numbers and normalizes impossible dates such as February 30.
	const date = typeof value === 'string' &&
		/^(\d{4})-(\d{2})-(\d{2})(?:T(?:[01]\d|2[0-3]):\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?$/.exec(value);
	if (!date || (+date[3] > 28 && +date[3] > new SvelteDate(Date.UTC(+date[1], +date[2], 0)).getUTCDate())) {
		throw new Error('Invalid calendar event date');
	}
	const instant = Date.parse(date[0]);
	if (!Number.isFinite(instant)) throw new Error('Invalid calendar event date');
	return instant;
}

function checkedEvents(body: JmapMethodResponse): CalendarOccurrence[] {
	const missing = 'notFound' in body ? body.notFound : null;
	if (!Array.isArray(body.list) || (missing != null && (!Array.isArray(missing) || missing.length))) {
		throw new Error('Incomplete calendar result');
	}
	const events = body.list as CalendarOccurrence[];
	for (const event of events) {
		if (!event || !validId(event.id) || !validId(event.calendarId) ||
			(event.recurrenceRule != null && typeof event.recurrenceRule !== 'string') ||
			(event.recurrenceOverrides != null && (typeof event.recurrenceOverrides !== 'object' ||
				Array.isArray(event.recurrenceOverrides)))) throw new Error('Unexpected calendar event');
		const start = eventTime(event.start);
		if (event.end !== undefined && eventTime(event.end) < start) throw new Error('Invalid calendar event end');
	}
	return events;
}

// A window needs the original envelope, including state and pagination
// metadata even on a short or empty page.
async function readWindow(
	scope: WindowRead,
	method: 'CalendarEvent/query' | 'CalendarEvent/get' | 'CalendarEvent/getShared',
	args: Record<string, unknown>
) {
	const { accountId, login, current } = scope;
	const { methodResponses } = await jmapCall([[method, { accountId, ...args }, '0']], undefined, login, current);
	if (methodResponses.length !== 1 || methodResponses[0][2] !== '0') throw new Error('Unexpected calendar reply');
	const [name, body] = methodResponses[0];
	if ('type' in body) {
		if (!validId(body.type)) throw new Error('Invalid calendar error');
		throw new JmapMethodError(body.type, body.description);
	}
	if (name !== method || Array.isArray(body)) throw new Error('Invalid calendar reply');
	if (method === 'CalendarEvent/getShared') {
		// The sharing reducer echoes the authenticated viewer's user id, which
		// can differ from their personal mailbox id, and has no state field.
		if (!isPositiveBigIntId(body.accountId) ||
			(scope.viewerId !== undefined && body.accountId !== String(scope.viewerId)) ||
			!('ownerEmail' in body) || body.ownerEmail !== args.ownerEmail) throw new Error('Invalid shared calendar reply');
	} else if (body.accountId !== accountId || !validId(body.state)) {
		throw new Error('Invalid calendar reply');
	}
	return body;
}

// Remember only IDs of earlier masters and detached exceptions. Re-read their details, and
// discard the index on any change to the login, mailbox or CalendarEvent state.
type SeriesIndex = Readonly<{
	login: AbortSignal;
	accountId: string;
	state: string;
	through: number;
	ids: readonly string[];
	exceptions: ReadonlySet<string>;
}>;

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

function projectEvent(event: CalendarEvent, after: number, before: number, clock: SeriesClock): CalendarEvent[] {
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
			events.push(at === start ? event : {
				...event, start: new SvelteDate(at).toISOString(), end: new SvelteDate(at + duration).toISOString()
			});
		}
	}
	return events;
}

type SeriesClock = ReturnType<typeof seriesClock>;

// The SQL getter keys exceptions in the local clock of the row being read.
// The first slot retains DTSTART's exact instant, even in the later DST fold.
function slotInstant(first: string, key: string, clock: SeriesClock): string {
	if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(key)) throw new Error('Invalid occurrence key');
	const local = eventTime(key + 'Z');
	const anchor = clock.wall(Date.parse(first));
	const fraction = new SvelteDate(anchor).getUTCMilliseconds();
	if (local === anchor - fraction) return first;
	return new SvelteDate(clock.instant(local + fraction)).toISOString();
}

function movedEvent(
	event: CalendarEvent, original: string, value: unknown, after: number, before: number
): CalendarOccurrence | undefined {
	if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid occurrence');
	const patch = value as Record<string, unknown>;
	if (patch.excluded === true || patch.status === 'cancelled') return;
	if (patch.excluded !== undefined && patch.excluded !== false) throw new Error('Invalid occurrence exclusion');
	const offset = /(?:Z|[+-]\d\d:\d\d)$/;
	if (typeof patch.start !== 'string' || !offset.test(patch.start)) throw new Error('Invalid occurrence start');
	const start = eventTime(patch.start);
	// A legacy entry lacking both UID and end describes only a suppressed
	// original slot. Its independently returned row supplies the actual event.
	if (!event.uid && patch.end === undefined) return;
	if (typeof patch.end !== 'string' || !offset.test(patch.end)) throw new Error('Invalid occurrence end');
	const end = eventTime(patch.end);
	if (end < start) throw new Error('Invalid occurrence interval');
	if (start >= before || (start === end ? start < after : end <= after)) return;

	const moved: CalendarOccurrence = { ...event, start: patch.start, end: patch.end, [originalSlot]: original };
	for (const key of ['title', 'description', 'location', 'status', 'freeBusyStatus'] as const) {
		const field = patch[key];
		if (field === undefined) continue;
		if (typeof field !== 'string') throw new Error('Invalid occurrence field');
		moved[key] = field;
	}
	return moved;
}

function projectPersonalEvents(rows: CalendarOccurrence[], after: number, before: number): CalendarEvent[] {
	// Older servers can return detached rows independently, including on a
	// different page. Do not confuse unrelated appointments at the same time.
	const seriesKey = (event: CalendarEvent) => JSON.stringify([event.calendarId, event.uid]);
	const detached = new SvelteMap<string, { key: string; zone?: string }[]>();
	for (const row of rows) {
		if (!row.uid || !row.recurrenceId) continue;
		const key = seriesKey(row);
		const group = detached.get(key) ?? [];
		group.push({ key: row.recurrenceId, zone: row.timeZone });
		detached.set(key, group);
	}

	const utc = seriesClock();
	return rows.flatMap((event) => {
		if (event.status === 'cancelled') return [];
		if (!event.recurrenceRule) return projectEvent(event, after, before, utc);
		const clock = seriesClock(event.timeZone);
		const generated = projectEvent(event, after, before, clock);
		const independent = detached.get(seriesKey(event));
		if (!independent && !event.recurrenceOverrides) return generated;
		const represented = new SvelteSet(independent?.map(({ key, zone }) =>
			Date.parse(slotInstant(event.start, key, seriesClock(zone)))));
		const overrides = event.recurrenceOverrides ?? {};
		const shown = generated.filter((slot) => {
			const at = Date.parse(slot.start);
			const key = new SvelteDate(clock.wall(at)).toISOString().slice(0, 19);
			return !represented.has(at) && !Object.hasOwn(overrides, key);
		});
		// An exception can move into this window from before or after it,
		// including when the master itself has not started yet.
		for (const [key, patch] of Object.entries(overrides)) {
			const original = slotInstant(event.start, key, clock);
			if (represented.has(Date.parse(original))) continue;
			const moved = movedEvent(event, original, patch, after, before);
			if (moved) shown.push(moved);
		}
		return shown.sort((a, b) => Date.parse(a.start) - Date.parse(b.start));
	});
}

async function readPersonalEvents(
	window: WindowBounds, scope: WindowRead, published: boolean, previous?: SeriesIndex
): Promise<{ events: CalendarEvent[]; index?: SeriesIndex } | undefined> {
	const { accountId, login, current } = scope;
	const after = Date.parse(window.after);
	// Until UI discovery confirms the personal account, confine every page
	// to the requested dates and never read or retain a historical index.
	const historyStart = published ? new SvelteDate(after - MAX_SERIES_DAYS * DAY).toISOString() : window.after;
	let cached = published && previous?.login === login && previous.accountId === accountId &&
		previous.through <= after ? previous : undefined;

	const events: CalendarEvent[] = [];
	const masters: string[] = [];
	const exceptions = new SvelteSet<string>();
	const priorMasters = new SvelteSet(cached?.ids);
	const fetchRows = async (ids: string[], state: string) => {
		const result = await readWindow(scope, 'CalendarEvent/get', { ids });
		if (!current()) return;
		const list = checkedEvents(result);
		if (result.state !== state || list.length !== ids.length) {
			throw new Error('Incomplete calendar result');
		}
		const pending = new SvelteSet(ids);
		for (const event of list) {
			if (!pending.delete(event.id)) throw new Error('Unexpected calendar event');
			const end = Date.parse(event.end ?? event.start);
			const rule = event.recurrenceRule?.trim();
			if (cached && priorMasters.has(event.id) && (!rule || end > cached.through)) {
				throw new Error('Inconsistent calendar master');
			}
			if (end <= after && rule) masters.push(event.id);
			// A legacy detached row moved into the past still replaces its
			// original slot. A master-only index would lose it on reload.
			if (cached?.exceptions.has(event.id) && (end > cached.through || !event.uid || !event.recurrenceId)) {
				throw new Error('Inconsistent calendar exception');
			}
			if (end <= after && !rule && event.uid && event.recurrenceId) exceptions.add(event.id);
			if (end < after && !rule && !event.recurrenceId) continue;
			events.push(event);
		}
	};

	// Only IDs from this query count toward pagination. An indexed master
	// may match once here even when its stored interval predates the filter.
	const queryIds = new SvelteSet<string>();
	let snapshot: { state: string; total: number } | undefined;
	do {
		const position = queryIds.size;
		const filter = { after: cached ? new SvelteDate(cached.through).toISOString() : historyStart, before: window.before };
		const page = await readWindow(scope, 'CalendarEvent/query', { filter, position, limit: PAGE_SIZE });
		if (!current()) return;
		const { ids, state, total } = page;
		if (page.position !== position || typeof total !== 'number' || !Number.isSafeInteger(total) ||
			total < position || total > 2_147_483_647 ||
			!state || !Array.isArray(ids) || ids.length !== Math.min(PAGE_SIZE, total - position)) {
			throw new Error('Invalid calendar page');
		}
		for (const id of ids) {
			if (!validId(id) || queryIds.has(id)) throw new Error('Invalid calendar event IDs');
			queryIds.add(id);
		}
		if (!snapshot && cached && cached.state !== state) {
			// A new or edited master may now precede the cached boundary.
			cached = undefined;
			queryIds.clear();
			continue;
		}
		snapshot ??= { state, total };
		if (state !== snapshot.state || total !== snapshot.total) throw new Error('Calendar query changed');
		if (!ids.length) break;
		await fetchRows(ids, state);
		if (!current()) return;
	} while (!snapshot || queryIds.size < snapshot.total);
	if (cached) {
		const missing = [...cached.ids, ...cached.exceptions].filter(id => !queryIds.has(id));
		for (let i = 0; i < missing.length; i += PAGE_SIZE) {
			await fetchRows(missing.slice(i, i + PAGE_SIZE), cached.state);
			if (!current()) return;
		}
	}
	const index = published ? { login, accountId, state: snapshot.state, through: after, ids: masters, exceptions } : undefined;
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
	#sameSession?: () => boolean;
	#stopWatching?: () => void;
	#loadedAccount?: string;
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

	/** Load events overlapping [startDate, endDate) for one login and discovery. */
	async load(startDate: Date, endDate: Date, opts?: { isActive?: () => boolean }): Promise<void> {
		if (this.#sameSession && !this.#sameSession()) this.reset();
		if (!(startDate.getTime() < endDate.getTime())) throw new Error('Invalid calendar range');
		const filter = { after: startDate.toISOString(), before: endDate.toISOString() };
		this.#lastRange = { start: new SvelteDate(filter.after), end: new SvelteDate(filter.before) };
		this.#lastIsActive = opts?.isActive;
		const rangeKey = `${filter.after}..${filter.before}`;
		const seq = ++this.#loadSeq;
		const login = mailLoginSignal();
		const session = get(jmapSession);
		const revision = get(discoveryRevision);
		const username = session?.username;
		const viewerId = get(user)?.userId;
		const email = get(user)?.email;
		const primary = session && personalCalendar(session, email);
		const sameLogin = () => !login.aborted && login === mailLoginSignal() &&
			viewerId === get(user)?.userId && email === get(user)?.email;
		const sameSession = () => sameLogin() && session === get(jmapSession) &&
			revision === get(discoveryRevision) && username === session?.username &&
			primary === (session && personalCalendar(session, email));
		this.#sameSession = sameSession;
		// Retire visible rows immediately, including while an overlay or a
		// provider which ignores cancellation is still pending.
		if (!this.#stopWatching) {
			const sameMailbox = () => {
				const next = get(jmapSession);
				return sameLogin() && !!primary && !!next && next.username === username &&
					personalCalendar(next, email) === primary;
			};
			const expire = () => {
				if (!this.#sameSession || this.#sameSession()) return;
				// A rediscovery of this mailbox can reload the same dates. A
				// previous user's callbacks must never refresh a different mailbox.
				if (!sameMailbox()) return this.reset();
				this.#sameSession = sameMailbox;
				this.#clearWindow();
			};
			const offSession = jmapSession.subscribe(expire);
			const offUser = user.subscribe(expire);
			this.#stopWatching = () => { offSession(); offUser(); };
		}
		const isCurrent = () => seq === this.#loadSeq && sameSession() && (opts?.isActive?.() ?? true);
		this.#invalidatedCalendars.clear();
		if (this.#loadedRangeKey !== null && this.#loadedRangeKey !== rangeKey) {
			this.events = [];
			this.#loadedRangeKey = null;
		}
		this.loading = true;
		let accountChanged = false;
		let readingShared = false;
		try {
			if (!isCurrent()) return;
			if (session && !primary) throw new Error('Missing personal calendar account');
			// Without a published identity, a cached mailbox alone cannot prove
			// ownership. A failed bootstrap read must not use stale discovery.
			const accountId = session ? await getAccountId() : personalCalendar(
				await loadSession({ fresh: true, signal: login, stillCurrent: isCurrent }), email
			);
			if (!isCurrent()) return;
			if (!isPositiveBigIntId(accountId) || (primary && primary !== accountId) ||
				(this.#loadedAccount && this.#loadedAccount !== accountId)) {
				accountChanged = true;
				throw new Error('Calendar account changed');
			}
			const scope = { accountId, login, current: isCurrent, viewerId };
			const result = await readPersonalEvents(filter, scope, !!session, this.#seriesIndex);
			if (!result || !isCurrent()) return;
			const after = Date.parse(filter.after);
			const before = Date.parse(filter.before);
			this.events = projectPersonalEvents(result.events, after, before);
			this.#seriesIndex = result.index;
			this.#loadedAccount = accountId;
			this.#loadedRangeKey = rangeKey;
			this.#dataVersion += 1;
			// Both bounds are required for server-side occurrence expansion. Replace
			// the previous overlay even when the new window is empty or revoked.
			const owners = get(this.sharedOwners);
			if (owners.length) {
				readingShared = true;
				const windows = await Promise.allSettled(owners.map(async (ownerEmail) => {
					const body = await readWindow(scope, 'CalendarEvent/getShared', { ownerEmail, ...filter });
					// Shared occurrences are already expanded by the server.
					return checkedEvents(body).filter(event => {
						const start = Date.parse(event.start);
						const end = Date.parse(event.end ?? event.start);
						return event.status !== 'cancelled' && start < before && (end === start ? start >= after : end > after);
					});
				}));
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
			if (!readingShared && err instanceof JmapMethodError &&
				(err.jmapType === 'forbidden' || err.jmapType === 'accountNotFound')) {
				this.#clearWindow();
			}
			throw err;
		} finally {
			if (seq === this.#loadSeq) {
				if (accountChanged || !sameSession()) this.reset();
				else this.loading = false;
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

	#clearWindow(): void {
		this.#loadSeq++; // invalidate any in-flight load so it can't resurrect cleared events
		this.#invalidatedCalendars.clear();
		this.#dataVersion++;
		this.#seriesIndex = undefined;
		this.#loadedAccount = undefined;
		this.#loadedRangeKey = null;
		this.events = [];
		this.loading = false;
	}

	reset(): void {
		this.#stopWatching?.();
		this.#stopWatching = undefined;
		this.#sameSession = undefined;
		this.#lastRange = null;
		this.#lastIsActive = undefined;
		this.#clearWindow();
		this.sharedOwners.set([]);
	}
}

// Module singleton shared by CalendarApp and the calendar actions.
export const calendarEvents = new CalendarEventsStore();
