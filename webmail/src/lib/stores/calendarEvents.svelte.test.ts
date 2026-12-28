import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { CalendarEvent } from '$lib/types/jmap';

const calendarEventQuery = vi.fn();
const calendarEventGet = vi.fn();
const getAccountId = vi.fn();
const jmapCall = vi.fn();

vi.mock('$lib/jmap/client', () => ({
	calendarEventQuery: (...a: unknown[]) => calendarEventQuery(...a),
	calendarEventGet: (...a: unknown[]) => calendarEventGet(...a),
	getAccountId: () => getAccountId(),
	jmapCall: (...a: unknown[]) => jmapCall(...a),
}));

vi.mock('./session', async () => ({ jmapSession: (await import('svelte/store')).writable(null) }));

import { jmapSession } from './session';
import { CalendarEventsStore } from './calendarEvents.svelte';

function ev(id: string, overrides: Partial<CalendarEvent> = {}): CalendarEvent {
	return { id, calendarId: 'cal1', title: id, start: '2026-07-06T09:00:00.000Z', ...overrides };
}

const RANGE = { start: new Date('2026-07-01'), end: new Date('2026-08-01') };

beforeEach(() => {
	jmapSession.set(null);
	getAccountId.mockReset().mockResolvedValue('71');
	jmapCall.mockReset();
	calendarEventQuery.mockReset().mockResolvedValue(['e1']);
	calendarEventGet.mockReset().mockResolvedValue([ev('e1')]);
});

describe('CalendarEventsStore.load', () => {
	it('queries the range, fetches the ids, and sets events (loading toggles)', async () => {
		const store = new CalendarEventsStore();

		const p = store.load(RANGE.start, RANGE.end);
		expect(store.loading).toBe(true);
		await p;

		expect(calendarEventQuery).toHaveBeenCalledWith(
			{ after: RANGE.start.toISOString(), before: RANGE.end.toISOString() },
			256,
		);
		expect(store.events.map((e) => e.id)).toEqual(['e1']);
		expect(store.loading).toBe(false);
	});

	it('skips the get when the query matches nothing', async () => {
		calendarEventQuery.mockResolvedValueOnce([]);
		const store = new CalendarEventsStore();
		await store.load(RANGE.start, RANGE.end);
		expect(calendarEventGet).not.toHaveBeenCalled();
		expect(store.events).toEqual([]);
	});

	it('restarts a full initial page with metadata and stops exactly at the reported total', async () => {
		const ids = Array.from({ length: 256 }, (_, i) => String(i + 1));
		const scope = { accountId: '71', state: 's1' };
		calendarEventQuery.mockResolvedValueOnce(ids);
		jmapCall
			.mockResolvedValueOnce({ methodResponses: [['CalendarEvent/query', { ...scope, position: 0, total: 256, ids }, '0']] })
			.mockResolvedValueOnce({ methodResponses: [['CalendarEvent/get', { ...scope, list: ids.map(id => ev(id)) }, '0']] });
		const store = new CalendarEventsStore();
		await store.load(RANGE.start, RANGE.end);
		expect(jmapCall.mock.calls[0][0][0][1]).toMatchObject({ position: 0, limit: 256 });
		expect(jmapCall).toHaveBeenCalledTimes(2);
		expect(store.events.map(event => event.id)).toEqual(ids);
	});

	it('monotonic load token: an older load resolving AFTER a newer one never overwrites', async () => {
		// Load A starts first but resolves LAST (e.g. a pre-commit query racing the
		// post-save refresh). Only the newest load may write.
		let releaseA!: (ids: string[]) => void;
		calendarEventQuery
			.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseA = res; }))
			.mockResolvedValueOnce(['fresh']);
		calendarEventGet.mockImplementation(async (ids: string[]) =>
			(ids as string[]).map((id) => ev(id)),
		);
		const store = new CalendarEventsStore();

		const a = store.load(RANGE.start, RANGE.end); // stale load, held open
		const b = store.load(RANGE.start, RANGE.end); // newer load
		await b;
		expect(store.events.map((e) => e.id)).toEqual(['fresh']);

		releaseA(['stale']);
		await a;
		expect(store.events.map((e) => e.id)).toEqual(['fresh']); // stale result dropped
	});

	it('reload re-runs the last load range', async () => {
		const store = new CalendarEventsStore();
		await store.load(RANGE.start, RANGE.end);
		calendarEventQuery.mockClear();

		await store.reload();

		expect(calendarEventQuery).toHaveBeenCalledWith(
			{ after: RANGE.start.toISOString(), before: RANGE.end.toISOString() },
			256,
		);
	});

	it('reload before any load is a no-op', async () => {
		const store = new CalendarEventsStore();
		await store.reload();
		expect(calendarEventQuery).not.toHaveBeenCalled();
	});
});

describe('CalendarEventsStore personal windows', () => {
	const first = Array.from({ length: 256 }, (_, i) => String(i + 1));
	function reply(method: 'query' | 'get', body: Record<string, unknown>) {
		return { methodResponses: [[`CalendarEvent/${method}`, { accountId: '71', state: 's1', ...body }, '0']] };
	}
	function rows(list: CalendarEvent[]) {
		jmapCall
			.mockResolvedValueOnce(reply('query', { position: 0, total: list.length, ids: list.map(e => e.id) }))
			.mockResolvedValueOnce(reply('get', { list }));
	}
	function firstPage() {
		jmapCall
			.mockResolvedValueOnce(reply('query', { position: 0, total: 257, ids: first }))
			.mockResolvedValueOnce(reply('get', { list: first.map(id => ev(id)) }));
	}

	beforeEach(() => {
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '1',
			username: 'owner@example.test', capabilities: {},
			primaryAccounts: { 'urn:ietf:params:jmap:mail': '71', 'urn:ietf:params:jmap:calendars': '71' },
			accounts: { '71': { name: 'Owner', isPersonal: true, accountCapabilities: {} } }
		});
	});

	it('loads every page under the same filter and batches gets without publishing partial results', async () => {
		const store = new CalendarEventsStore();
		firstPage();
		jmapCall
			.mockResolvedValueOnce(reply('query', { position: 256, total: 257, ids: ['257'] }))
			.mockImplementationOnce(async () => {
				expect(store.events).toEqual([]);
				return reply('get', { list: [ev('257')] });
			});
		await store.load(RANGE.start, RANGE.end);
		const filter = jmapCall.mock.calls[0][0][0][1].filter;
		expect(jmapCall.mock.calls.map(([calls]) => calls[0])).toEqual([
			['CalendarEvent/query', { accountId: '71', filter, position: 0, limit: 256 }, '0'],
			['CalendarEvent/get', { accountId: '71', ids: first }, '0'],
			['CalendarEvent/query', { accountId: '71', filter, position: 256, limit: 256 }, '0'],
			['CalendarEvent/get', { accountId: '71', ids: ['257'] }, '0']
		]);
		expect(store.events.map(e => e.id)).toEqual([...first, '257']);
		expect(store.dataVersion).toBe(1);
	});

	it.each([
		{ state: 's2' }, { position: 0 }, { accountId: '72' }, { total: 258, ids: ['257', '258'] },
		{ ids: ['1'] }, { ids: [] }
	])('rejects an inconsistent continuation %j and retains the confirmed range', async (change) => {
		const store = new CalendarEventsStore();
		rows([ev('confirmed')]);
		await store.load(RANGE.start, RANGE.end);
		firstPage();
		jmapCall.mockResolvedValueOnce(reply('query', { position: 256, total: 257, ids: ['257'], ...change }));
		await expect(store.reload()).rejects.toThrow();
		expect(store.events).toEqual([ev('confirmed')]);
		expect(store.dataVersion).toBe(1);
		expect(store.loading).toBe(false);
		expect(jmapCall).toHaveBeenCalledTimes(5);
	});

	it.each([
		{ state: 's2', list: [ev('1')] }, { list: [] }, { list: [ev('2')] }
	])('rejects a changed or incomplete get %j', async (body) => {
		const store = new CalendarEventsStore();
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 1, ids: ['1'] }))
			.mockResolvedValueOnce(reply('get', body));
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow();
		expect(store.events).toEqual([]);
	});

	it('stops before the next page when reset during a get', async () => {
		const store = new CalendarEventsStore();
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 257, ids: first }))
			.mockImplementationOnce(async () => {
				store.reset();
				return reply('get', { list: first.map(id => ev(id)) });
			});
		await store.load(RANGE.start, RANGE.end);
		expect(jmapCall).toHaveBeenCalledTimes(2);
		expect(store.events).toEqual([]);
	});

	it('rejects a client account different from the published personal mailbox before querying', async () => {
		const store = new CalendarEventsStore();
		getAccountId.mockResolvedValueOnce('72');
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow('Calendar account changed');
		expect(jmapCall).not.toHaveBeenCalled();
		expect(calendarEventQuery).not.toHaveBeenCalled();
	});

	it('rechecks only earlier masters until a state change requires rediscovery', async () => {
		const store = new CalendarEventsStore();
		const master = ev('monthly', {
			start: '2026-06-30T23:00:00Z', end: RANGE.start.toISOString(), recurrenceRule: 'FREQ=MONTHLY'
		});
		rows([master, ev('historical', { start: '2026-06-30T08:00:00Z' })]);
		await store.load(RANGE.start, RANGE.end);
		expect(store.events.map(e => e.start)).toEqual(['2026-07-30T23:00:00.000Z']);
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 0, ids: [] }))
			.mockResolvedValueOnce(reply('get', { list: [master] }));
		await store.reload();
		expect(jmapCall.mock.calls[2][0][0][1].filter.after).toBe(RANGE.start.toISOString());
		expect(jmapCall.mock.calls[3][0][0][1].ids).toEqual(['monthly']);
		expect(store.events.map(e => e.start)).toEqual(['2026-07-30T23:00:00.000Z']);

		const empty = reply('query', { position: 0, total: 0, ids: [], state: 's2' });
		jmapCall.mockResolvedValueOnce(empty).mockResolvedValueOnce(empty);
		await store.reload();
		expect(jmapCall.mock.calls[5][0][0][1].filter).toEqual(jmapCall.mock.calls[0][0][0][1].filter);
		expect(store.events).toEqual([]);
	});

	it('projects an earlier weekly master with distinct starts and respects moved and excluded slots', async () => {
		const store = new CalendarEventsStore();
		const master = ev('series', {
			start: '2026-06-29T09:00:00Z', end: '2026-06-29T10:00:00Z', recurrenceRule: 'FREQ=WEEKLY',
			recurrenceOverrides: {
				'2026-07-13T09:00:00': { excluded: true },
				'2026-07-20T09:00:00': { start: '2026-07-21T11:00:00Z' }
			}
		});
		const moved = ev('detached', { start: '2026-07-21T11:00:00Z', end: '2026-07-21T12:00:00Z' });
		rows([master, moved, ev('past', { start: master.start }), ev('cancelled', { status: 'cancelled' })]);
		await store.load(RANGE.start, RANGE.end);
		const filter = jmapCall.mock.calls[0][0][0][1].filter;
		expect(Date.parse(filter.after)).toBeLessThan(Date.parse(master.start));
		expect(filter.before).toBe(RANGE.end.toISOString());
		expect(store.events).toEqual([
			{ ...master, start: '2026-07-06T09:00:00.000Z', end: '2026-07-06T10:00:00.000Z' },
			{ ...master, start: '2026-07-27T09:00:00.000Z', end: '2026-07-27T10:00:00.000Z' },
			moved
		]);
		expect(store.occurrenceToken(store.events[0])).not.toBe(store.occurrenceToken(store.events[1]));
	});

	it('counts slots before exclusions and preserves local time through a DST transition', async () => {
		const store = new CalendarEventsStore();
		rows([ev('series', {
			start: '2026-03-02T14:00:00Z', end: '2026-03-02T15:00:00Z', timeZone: 'America/New_York',
			recurrenceRule: 'FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4',
			recurrenceOverrides: { '2026-03-09T09:00:00': { excluded: true } }
		})]);
		await store.load(new Date('2026-03-03'), new Date('2026-04-01'));
		expect(store.events.map(e => e.start)).toEqual(['2026-03-04T14:00:00.000Z', '2026-03-11T13:00:00.000Z']);
	});

	it('does not simplify unsupported rules or expand cancelled series', async () => {
		const store = new CalendarEventsStore();
		const imported = ev('advanced', { recurrenceRule: 'FREQ=WEEKLY;BYMONTH=7' });
		rows([imported, ev('cancelled', { recurrenceRule: 'FREQ=DAILY', status: 'cancelled' })]);
		await store.load(RANGE.start, RANGE.end);
		expect(store.events).toEqual([imported]);
	});

	it('includes overlapping starts, honors an inclusive split cutoff and excludes the right edge', async () => {
		const store = new CalendarEventsStore();
		rows([
			ev('night', { start: '2026-06-29T23:00:00Z', end: '2026-06-30T01:00:00Z',
				recurrenceRule: 'FREQ=DAILY;UNTIL=20260701T230000Z' }),
			ev('right', { start: '2026-07-31T00:00:00Z', end: '2026-08-01T00:00:00Z', recurrenceRule: 'FREQ=DAILY' })
		]);
		await store.load(RANGE.start, RANGE.end);
		expect(store.events.map(e => e.start)).toEqual([
			'2026-06-30T23:00:00.000Z', '2026-07-01T23:00:00.000Z', '2026-07-31T00:00:00Z'
		]);
	});
});

describe('CalendarEventsStore — patches', () => {
	it('patchEventTimes patches only the target event', () => {
		const store = new CalendarEventsStore();
		store.events = [ev('e1'), ev('e2')];

		store.patchEventTimes('e1', '2026-07-07T10:00:00.000Z', '2026-07-07T11:00:00.000Z');

		expect(store.events[0].start).toBe('2026-07-07T10:00:00.000Z');
		expect(store.events[0].end).toBe('2026-07-07T11:00:00.000Z');
		expect(store.events[1].start).toBe('2026-07-06T09:00:00.000Z');
	});

	it('mergeShared dedupes by id and tags the merged events read-only', () => {
		const store = new CalendarEventsStore();
		store.events = [ev('e1')];

		store.mergeShared([ev('e1', { title: 'dup' }), ev('shared-1')]);

		expect(store.events.map((e) => e.id)).toEqual(['e1', 'shared-1']);
		expect(store.events[0].isReadOnly).toBeUndefined(); // the existing event is untouched
		expect(store.events[1].isReadOnly).toBe(true);
	});

	it('reset clears events and invalidates any in-flight load', async () => {
		let release!: (ids: string[]) => void;
		calendarEventQuery.mockImplementationOnce(
			() => new Promise<string[]>((res) => { release = res; }),
		);
		calendarEventGet.mockImplementation(async (ids: string[]) =>
			(ids as string[]).map((id) => ev(id)),
		);
		const store = new CalendarEventsStore();

		const p = store.load(RANGE.start, RANGE.end);
		store.reset();
		release(['late']);
		await p;

		expect(store.events).toEqual([]); // the cleared bag was not resurrected
		expect(store.loading).toBe(false);
	});

	it('superseded load skips calendarEventGet and keeps loading true until newer load finishes', async () => {
		let releaseA!: (ids: string[]) => void;
		let releaseB!: (ids: string[]) => void;
		calendarEventQuery
			.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseA = res; }))
			.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseB = res; }));
		calendarEventGet.mockImplementation(async (ids: string[]) =>
			(ids as string[]).map((id) => ev(id)),
		);
		const store = new CalendarEventsStore();

		const a = store.load(RANGE.start, RANGE.end);
		const b = store.load(RANGE.start, RANGE.end);
		expect(store.loading).toBe(true);

		releaseA(['stale']);
		await a;
		// Superseded load must not call calendarEventGet or drop loading while B is still active.
		expect(calendarEventGet).not.toHaveBeenCalled();
		expect(store.loading).toBe(true);

		releaseB(['fresh']);
		await b;
		expect(store.loading).toBe(false);
		expect(store.events.map((e) => e.id)).toEqual(['fresh']);
	});

	it('respects isActive predicate and skips writing when caller becomes inactive', async () => {
		let release!: (ids: string[]) => void;
		calendarEventQuery.mockImplementationOnce(
			() => new Promise<string[]>((res) => { release = res; }),
		);
		const store = new CalendarEventsStore();
		store.events = [ev('existing')];
		let active = true;

		const p = store.load(RANGE.start, RANGE.end, { isActive: () => active });
		active = false;
		release(['stale']);
		await p;

		expect(calendarEventGet).not.toHaveBeenCalled();
		expect(store.events.map((e) => e.id)).toEqual(['existing']);
		expect(store.loading).toBe(false);
	});

	it('reload preserves isActive predicate and swallows superseded rejections', async () => {
		let rejectFirst!: (reason?: unknown) => void;
		calendarEventQuery
			.mockImplementationOnce(() => new Promise<string[]>((_res, rej) => { rejectFirst = rej; }))
			.mockResolvedValueOnce(['fresh']);
		calendarEventGet.mockImplementation(async (ids: string[]) =>
			(ids as string[]).map((id) => ev(id)),
		);
		const store = new CalendarEventsStore();
		let active = true;

		const first = store.load(RANGE.start, RANGE.end, { isActive: () => active });
		const second = store.load(RANGE.start, RANGE.end, { isActive: () => active });
		await second;
		expect(store.events.map((e) => e.id)).toEqual(['fresh']);

		// Superseded rejection resolves cleanly without throwing.
		rejectFirst(new Error('stale query failure'));
		await expect(first).resolves.toBeUndefined();

		// Direct reload() while mounted publishes fresh events.
		calendarEventQuery.mockResolvedValueOnce(['reloaded']);
		await store.reload();
		expect(store.events.map((e) => e.id)).toEqual(['reloaded']);

		// reload() preserves the caller's isActive predicate and discards results after unmount.
		let releaseReload!: (ids: string[]) => void;
		calendarEventQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseReload = res; }));
		const reloaded = store.reload();
		active = false;
		releaseReload(['after-unmount']);
		await reloaded;
		expect(store.events.map((e) => e.id)).toEqual(['reloaded']);
	});

	it('clears previous-range events when switching ranges and a query fails, while keeping same-range events on failed reload', async () => {
		const juneRange = { start: new Date('2026-06-01'), end: new Date('2026-07-01') };
		const store = new CalendarEventsStore();
		await store.load(RANGE.start, RANGE.end);
		expect(store.events.map((e) => e.id)).toEqual(['e1']);

		// Same-range reload failure preserves existing events.
		calendarEventQuery.mockRejectedValueOnce(new Error('transient same-range error'));
		await expect(store.reload()).rejects.toThrow('transient same-range error');
		expect(store.events.map((e) => e.id)).toEqual(['e1']);

		// Switching to June clears July's events even when June's query rejects.
		calendarEventQuery.mockRejectedValueOnce(new Error('june range unavailable'));
		await expect(store.load(juneRange.start, juneRange.end)).rejects.toThrow('june range unavailable');
		expect(store.events).toEqual([]);
	});

	it('guarded patchEventTimes targets only matching occurrence and rejects stale version or mismatched times', async () => {
		const store = new CalendarEventsStore();
		const occ1 = ev('rec-1', { start: '2026-07-06T09:00:00.000Z', end: '2026-07-06T10:00:00.000Z' });
		const occ2 = ev('rec-1', { start: '2026-07-13T09:00:00.000Z', end: '2026-07-13T10:00:00.000Z' });
		calendarEventQuery.mockResolvedValueOnce(['rec-1']);
		calendarEventGet.mockResolvedValueOnce([occ1, occ2]);
		await store.load(RANGE.start, RANGE.end);
		const ver = store.dataVersion;

		// Moving occurrence 1 only updates occurrence 1, leaving occurrence 2 untouched.
		expect(
			store.patchEventTimes('rec-1', '2026-07-06T11:00:00.000Z', '2026-07-06T12:00:00.000Z', {
				expectedStart: occ1.start,
				expectedEnd: occ1.end,
				expectedVersion: ver,
			}),
		).toBe(true);
		expect(store.events[0].start).toBe('2026-07-06T11:00:00.000Z');
		expect(store.events[1].start).toBe('2026-07-13T09:00:00.000Z');

		// Mismatched expectedStart/End is rejected.
		expect(
			store.patchEventTimes('rec-1', occ1.start, occ1.end!, {
				expectedStart: occ1.start,
				expectedEnd: occ1.end,
				expectedVersion: ver,
			}),
		).toBe(false);

		// A subsequent load increments dataVersion and blocks stale-version rollback.
		calendarEventQuery.mockResolvedValueOnce(['rec-1']);
		calendarEventGet.mockResolvedValueOnce([
			ev('rec-1', { start: '2026-07-06T14:00:00.000Z', end: '2026-07-06T15:00:00.000Z' }),
		]);
		await store.load(RANGE.start, RANGE.end);
		expect(store.dataVersion).toBeGreaterThan(ver);
		expect(
			store.patchEventTimes('rec-1', occ1.start, occ1.end!, {
				expectedStart: '2026-07-06T14:00:00.000Z',
				expectedEnd: '2026-07-06T15:00:00.000Z',
				expectedVersion: ver,
			}),
		).toBe(false);
		expect(store.events[0].start).toBe('2026-07-06T14:00:00.000Z');
	});

	it('mergeShared preserves pending drag version and occurrenceToken disambiguates colliding times even when dragged occurrence trails', async () => {
		const store = new CalendarEventsStore();
		const occ2 = ev('rec-1', { start: '2026-07-06T14:00:00.000Z', end: '2026-07-06T15:00:00.000Z' });
		const occ1 = ev('rec-1', { start: '2026-07-06T10:00:00.000Z', end: '2026-07-06T11:00:00.000Z' });
		calendarEventQuery.mockResolvedValueOnce(['rec-1']);
		// Put occ2 at index 0 so linear scan without occurrenceToken would hit index 0 on collision.
		calendarEventGet.mockResolvedValueOnce([occ2, occ1]);
		await store.load(RANGE.start, RANGE.end);

		const ver = store.dataVersion;
		const tok1 = store.occurrenceToken(store.events[1]);

		// Move trailing occurrence 1 (index 1) onto occurrence 2's identical 14:00–15:00 instant, then append shared event.
		expect(
			store.patchEventTimes('rec-1', occ2.start, occ2.end!, {
				expectedStart: occ1.start,
				expectedEnd: occ1.end,
				expectedVersion: ver,
				occurrenceToken: tok1,
			}),
		).toBe(true);
		store.mergeShared([ev('shared-1')]);

		// Rollback with tok1 must restore ONLY index 1 (leaving index 0 untouched despite identical times).
		expect(
			store.patchEventTimes('rec-1', occ1.start, occ1.end!, {
				expectedStart: occ2.start,
				expectedEnd: occ2.end,
				expectedVersion: ver,
				occurrenceToken: tok1,
			}),
		).toBe(true);
		expect(store.events[0].start).toBe(occ2.start);
		expect(store.events[1].start).toBe(occ1.start);
	});
});
