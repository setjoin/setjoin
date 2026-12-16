import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { CalendarEvent } from '$lib/types/jmap';

const calendarEventQuery = vi.fn();
const calendarEventGet = vi.fn();

vi.mock('$lib/jmap/client', () => ({
	calendarEventQuery: (...a: unknown[]) => calendarEventQuery(...a),
	calendarEventGet: (...a: unknown[]) => calendarEventGet(...a),
}));

import { CalendarEventsStore } from './calendarEvents.svelte';

function ev(id: string, overrides: Partial<CalendarEvent> = {}): CalendarEvent {
	return { id, calendarId: 'cal1', title: id, start: '2026-07-06T09:00:00.000Z', ...overrides };
}

const RANGE = { start: new Date('2026-07-01'), end: new Date('2026-08-01') };

beforeEach(() => {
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
			500,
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
			500,
		);
	});

	it('reload before any load is a no-op', async () => {
		const store = new CalendarEventsStore();
		await store.reload();
		expect(calendarEventQuery).not.toHaveBeenCalled();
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
