import { describe, it, expect, vi, beforeEach } from 'vitest';
import { SvelteDate, SvelteSet } from 'svelte/reactivity';
import { get } from 'svelte/store';
import type { CalendarEvent, JmapSession } from '$lib/types/jmap';

const calendarEventQuery = vi.fn();
const calendarEventGet = vi.fn();
const getAccountId = vi.fn();
const loadSession = vi.fn();
const jmapCall = vi.fn();
const updateOccurrence = vi.fn();

vi.mock('$lib/stores/calendar', () => ({
	updateOccurrence: (...args: unknown[]) => updateOccurrence(...args)
}));

vi.mock('$lib/jmap/client', async (importOriginal) => ({
	...(await importOriginal<typeof import('$lib/jmap/client')>()),
	getAccountId: () => getAccountId(),
	loadSession: (...a: unknown[]) => loadSession(...a),
	jmapCall: (...a: unknown[]) => jmapCall(...a),
}));

vi.mock('./auth', async () => ({ user: (await import('svelte/store')).writable(null) }));

import { user } from './auth';
import { jmapSession } from './session';
import { CalendarEventsStore } from './calendarEvents.svelte';
import { CalendarActionStore } from './calendarActionStore.svelte';

function ev(id: string, overrides: Partial<CalendarEvent> = {}): CalendarEvent {
	return { id, calendarId: 'cal1', title: id, start: '2026-07-06T09:00:00.000Z', ...overrides };
}

const RANGE = { start: new SvelteDate('2026-07-01'), end: new SvelteDate('2026-08-01') };

function session(accountId = '71'): JmapSession {
	return {
		apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '1',
		username: 'owner@example.test', capabilities: {},
		primaryAccounts: { 'urn:ietf:params:jmap:mail': accountId, 'urn:ietf:params:jmap:calendars': accountId },
		accounts: { [accountId]: { name: 'Owner', isPersonal: true, accountCapabilities: {} } }
	};
}

function reply(method: 'query' | 'get' | 'getShared', body: Record<string, unknown>) {
	return { methodResponses: [[`CalendarEvent/${method}`, { accountId: '71', state: 's1', ...body }, '0']] };
}

beforeEach(() => {
	user.set(null);
	jmapSession.set(null);
	updateOccurrence.mockReset().mockResolvedValue({});
	getAccountId.mockReset().mockResolvedValue('71');
	loadSession.mockReset().mockResolvedValue(session());
	jmapCall.mockReset().mockImplementation(async ([[method, args]]) => {
		if (method === 'CalendarEvent/query') {
			const ids = await calendarEventQuery(args.filter, args.limit);
			return reply('query', { position: args.position, total: ids.length, ids });
		}
		if (method === 'CalendarEvent/get') return reply('get', { list: await calendarEventGet(args.ids) });
		throw new Error(`Unexpected ${method}`);
	});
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

	it('reads a full initial page once and stops exactly at the reported total', async () => {
		const ids = Array.from({ length: 256 }, (_, i) => String(i + 1));
		const scope = { accountId: '71', state: 's1' };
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
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledOnce());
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

describe('CalendarEventsStore before UI discovery', () => {
	it.each([
		['missing ids', { ids: undefined, total: 0 }],
		['wrong account', { accountId: '72' }],
		['missing account', { accountId: undefined }],
		['missing state', { state: undefined }],
		['empty state', { state: ' ' }],
		['missing total', { total: undefined }],
		['fractional total', { total: 1.5 }],
		['oversized total', { total: 2 ** 31 }],
		['missing position', { position: undefined }],
		['wrong position', { position: 1 }],
		['truncated page', { total: 2 }],
		['duplicate ids', { total: 2, ids: ['a', 'a'] }],
		['blank id', { ids: [' '] }]
	] as const)('rejects a short query with %s', async (_, patch) => {
		const store = new CalendarEventsStore();
		await store.load(RANGE.start, RANGE.end);
		jmapCall.mockResolvedValueOnce(reply('query', { ids: ['a'], position: 0, total: 1, ...patch }));
		await expect(store.reload()).rejects.toThrow();
		expect(store.events).toEqual([ev('e1')]);
		expect(store.dataVersion).toBe(1);
		expect(jmapCall).toHaveBeenCalledTimes(3);
	});

	it.each([
		['missing collection', {}],
		['missing event', { list: [] }],
		['wrong state', { list: [ev('a')], state: 's2' }],
		['wrong account', { list: [ev('a')], accountId: '72' }],
		['contradictory miss', { list: [ev('a')], notFound: ['a'] }],
		['unexpected row', { list: [ev('b')] }],
		['duplicate row', { list: [ev('a'), ev('a')] }],
		['missing calendar', { list: [ev('a', { calendarId: '' })] }],
		['malformed start', { list: [ev('a', { start: '2026-02-30T00:00:00Z' })] }],
		['numeric start', { list: [{ ...ev('a'), start: 1 }] }],
		['backwards interval', { list: [ev('a', { end: '2026-07-01T00:00:00Z' })] }]
	] as const)('rejects a short get with %s', async (_, patch) => {
		jmapCall.mockResolvedValueOnce(reply('query', { ids: ['a'], position: 0, total: 1 }))
			.mockResolvedValueOnce(reply('get', patch));
		const store = new CalendarEventsStore();
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow();
		expect(store.events).toEqual([]);
		expect(store.loading).toBe(false);
	});

	it.each(['query', 'get'] as const)('matches the method and call id on a short %s', async (method) => {
		const valid = { accountId: '71', state: 's1', ids: ['a'], position: 0, total: 1, list: [ev('a')] };
		const name = `CalendarEvent/${method}`;
		for (const responses of [
			[['Calendar/get', valid, '0']],
			[[name, valid, '1']],
			[[name, valid, '0'], [name, valid, '1']],
			[['error', { type: 'forbidden' }, '0']]
		]) {
			if (method === 'get') jmapCall.mockResolvedValueOnce(reply('query', valid));
			jmapCall.mockResolvedValueOnce({ methodResponses: responses });
			const store = new CalendarEventsStore();
			await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow();
			expect(store.events).toEqual([]);
		}
	});

	it('keeps the exact requested dates on every page and expands each master only once', async () => {
		const ids = Array.from({ length: 256 }, (_, i) => String(i + 1));
		const filter = { after: RANGE.start.toISOString(), before: RANGE.end.toISOString() };
		const store = new CalendarEventsStore();
		jmapCall.mockResolvedValueOnce(reply('query', { ids, position: 0, total: 257 }))
			.mockResolvedValueOnce(reply('get', { list: ids.map(id => ev(id)), notFound: null }))
			.mockResolvedValueOnce(reply('query', { ids: ['weekly'], position: 256, total: 257 }))
			.mockImplementationOnce(async () => {
				expect(store.events).toEqual([]);
				return reply('get', { list: [ev('weekly', { recurrenceRule: 'FREQ=WEEKLY;COUNT=2' })] });
			});
		await store.load(RANGE.start, RANGE.end);
		expect(jmapCall.mock.calls.map(([calls]) => calls[0])).toEqual([
			['CalendarEvent/query', { accountId: '71', filter, position: 0, limit: 256 }, '0'],
			['CalendarEvent/get', { accountId: '71', ids }, '0'],
			['CalendarEvent/query', { accountId: '71', filter, position: 256, limit: 256 }, '0'],
			['CalendarEvent/get', { accountId: '71', ids: ['weekly'] }, '0']
		]);
		expect(store.events).toHaveLength(258);
		expect(store.events.slice(-2).map(event => event.start)).toEqual([
			'2026-07-06T09:00:00.000Z', '2026-07-13T09:00:00.000Z'
		]);
	});

	it.each(['account', 'query', 'get', 'overlay'] as const)('drops work when a different session appears during %s', async (phase) => {
		const store = new CalendarEventsStore();
		const ownerEmail = 'shared@example.test';
		store.sharedOwners.set([ownerEmail]);
		loadSession.mockImplementationOnce(async () => {
			if (phase === 'account') jmapSession.set(session('72'));
			return session();
		});
		jmapCall.mockImplementationOnce(async () => {
			if (phase === 'query') jmapSession.set(session('72'));
			return reply('query', { position: 0, total: 1, ids: ['a'] });
		}).mockImplementationOnce(async () => {
			if (phase === 'get') jmapSession.set(session('72'));
			return reply('get', { list: [ev('a')] });
		}).mockImplementationOnce(async () => {
			jmapSession.set(session('72'));
			return reply('getShared', { ownerEmail, list: [ev('shared')] });
		});
		await store.load(RANGE.start, RANGE.end);
		await store.reload();
		expect(jmapCall).toHaveBeenCalledTimes({ account: 0, query: 1, get: 2, overlay: 3 }[phase]);
		expect(store.events).toEqual([]);
		expect(store.loading).toBe(false);
	});

	it('does not submit a calendar request without a discovered personal account', async () => {
		const delegated = session();
		delegated.accounts['71'].isPersonal = false;
		loadSession.mockResolvedValueOnce(delegated);
		const store = new CalendarEventsStore();
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow('Calendar account changed');
		expect(jmapCall).not.toHaveBeenCalled();
	});

	it('does not fall back to the cached account after discovery fails', async () => {
		loadSession.mockRejectedValueOnce(new Error('Discovery failed'));
		const store = new CalendarEventsStore();
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow('Discovery failed');
		expect(loadSession).toHaveBeenCalledWith(expect.objectContaining({ fresh: true }));
		expect(getAccountId).not.toHaveBeenCalled();
		expect(jmapCall).not.toHaveBeenCalled();
	});

	it('snapshots caller dates before discovery and reuses those dates on reload', async () => {
		const store = new CalendarEventsStore();
		const start = new SvelteDate(RANGE.start.getTime());
		const end = new SvelteDate(RANGE.end.getTime());
		const pending = store.load(start, end);
		start.setUTCMonth(7);
		end.setUTCMonth(8);
		await pending;
		await store.reload();
		const window = { after: RANGE.start.toISOString(), before: RANGE.end.toISOString() };
		expect(calendarEventQuery.mock.calls).toEqual([[window, 256], [window, 256]]);
	});

	it('clears visible personal rows immediately on discovery while a shared call is pending', async () => {
		const store = new CalendarEventsStore();
		const ownerEmail = 'shared@example.test';
		store.sharedOwners.set([ownerEmail]);
		let release!: () => void;
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 1, ids: ['mine'] }))
			.mockResolvedValueOnce(reply('get', { list: [ev('mine')] }))
			.mockImplementationOnce(() => new Promise(resolve => {
				release = () => resolve(reply('getShared', { ownerEmail, list: [ev('old')] }));
			}));
		const pending = store.load(RANGE.start, RANGE.end);
		await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledTimes(3));
		expect(store.events).toEqual([ev('mine')]);
		jmapSession.set(session('72'));
		expect(store.events).toEqual([]);
		expect(store.loading).toBe(false);
		release();
		await pending;
		expect(store.events).toEqual([]);
	});
});

describe('CalendarEventsStore personal windows', () => {
	const first = Array.from({ length: 256 }, (_, i) => String(i + 1));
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
		jmapSession.set(session());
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

	it('stops on replacement even if the original session object is restored before the query finishes', async () => {
		const original = session();
		jmapSession.set(original);
		const store = new CalendarEventsStore();
		jmapCall.mockImplementationOnce(async () => {
			jmapSession.set(session('72'));
			jmapSession.set(original);
			return reply('query', { position: 0, total: 1, ids: ['stale'] });
		});
		await store.load(RANGE.start, RANGE.end);
		expect(jmapCall).toHaveBeenCalledOnce();
		expect(store.events).toEqual([]);
	});

	it('rebuilds the historical index after rediscovery even with the same mailbox and state', async () => {
		const store = new CalendarEventsStore();
		rows([ev('old', { start: '2026-06-29T09:00:00Z', recurrenceRule: 'FREQ=WEEKLY' })]);
		await store.load(RANGE.start, RANGE.end);
		expect(store.events).toHaveLength(4);
		jmapSession.set(session());
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 0, ids: [] }));
		await store.reload();
		expect(jmapCall.mock.calls[2][0][0][1].filter).toEqual(jmapCall.mock.calls[0][0][0][1].filter);
		expect(jmapCall).toHaveBeenCalledTimes(3);
		expect(store.events).toEqual([]);
	});

	it.each([
		{ list: undefined }, { ownerEmail: 'different@example.test' }, { accountId: '71' },
		{ list: [ev('bad', { start: 'bad-date' })] }, { notFound: ['bad'] }
	])('drops a malformed shared response %j and retains personal and valid shared occurrences', async (change) => {
		const store = new CalendarEventsStore();
		user.set({ userId: 97, email: 'owner@example.test', isAdmin: false, hasMailbox: true });
		store.sharedOwners.set(['a@example.test', 'b@example.test']);
		const shared = ev('shared', { recurrenceRule: 'FREQ=DAILY', calendarId: 'b' });
		rows([ev('mine')]);
		jmapCall.mockResolvedValueOnce(reply('getShared', {
			accountId: '97', ownerEmail: 'a@example.test', list: [ev('bad')], ...change
		})).mockResolvedValueOnce(reply('getShared', {
			accountId: '97', ownerEmail: 'b@example.test', list: [shared, ev('cancelled', { status: 'cancelled' })]
		}));
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toThrow();
		expect(store.events).toEqual([ev('mine'), { ...shared, isReadOnly: true }]);
		expect(store.loading).toBe(false);
	});

	it('refreshes shared owners after same-mailbox discovery and retires them on a switch before reload', async () => {
		const store = new CalendarEventsStore();
		const ownerEmail = 'shared@example.test';
		store.sharedOwners.set([ownerEmail]);
		for (const id of ['initial', 'fresh']) {
			jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 0, ids: [] }))
				.mockResolvedValueOnce(reply('getShared', { ownerEmail, list: [ev(id)] }));
		}
		await store.load(RANGE.start, RANGE.end);
		expect(store.events).toEqual([{ ...ev('initial'), isReadOnly: true }]);
		jmapSession.set(session());
		expect(store.events).toEqual([]);
		await store.reload();
		expect(store.events).toEqual([{ ...ev('fresh'), isReadOnly: true }]);
		jmapSession.set(session());
		expect(get(store.sharedOwners)).toEqual([ownerEmail]);
		jmapSession.set(session('72'));
		expect(get(store.sharedOwners)).toEqual([]);
		await store.reload();
		expect(jmapCall).toHaveBeenCalledTimes(4);
		expect(store.events).toEqual([]);
	});

	it('includes a zero-duration shared event at the lower bound only', async () => {
		const store = new CalendarEventsStore();
		const ownerEmail = 'shared@example.test';
		store.sharedOwners.set([ownerEmail]);
		const start = RANGE.start.toISOString();
		const end = RANGE.end.toISOString();
		const point = ev('point', { start, end: start });
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 0, ids: [] }))
			.mockResolvedValueOnce(reply('getShared', { ownerEmail, list: [
				ev('prior', { start: '2026-06-30T23:00:00Z', end: start }), point, ev('next', { start: end, end })
			] }));
		await store.load(RANGE.start, RANGE.end);
		expect(store.events).toEqual([{ ...point, isReadOnly: true }]);
	});

	it('remembers revoked calendars while personal pages load for an owner with other grants', async () => {
		const store = new CalendarEventsStore();
		const ownerEmail = 'shared@example.test';
		store.sharedOwners.set([ownerEmail]);
		jmapCall.mockImplementationOnce(async () => {
			store.removeCalendars(new SvelteSet(['retired']));
			return reply('query', { position: 0, total: 0, ids: [] });
		}).mockResolvedValueOnce(reply('getShared', {
			ownerEmail, list: [ev('retired', { calendarId: 'retired' }), ev('current', { calendarId: 'current' })]
		}));
		await store.load(RANGE.start, RANGE.end);
		expect(store.events.map(event => event.id)).toEqual(['current']);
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

	// sql/tests/jmap_calendar.pg:789–796,823–832 returns one master ID for all
	// matching occurrences, even if the series began before the query window.
	const weekly = ev('59310', {
		start: '2026-06-29T09:00:00Z', end: '2026-06-29T10:00:00Z', timeZone: 'UTC', recurrenceRule: 'FREQ=WEEKLY'
	});
	const july8 = new SvelteDate('2026-07-08T00:00:00Z');
	const july15 = new SvelteDate('2026-07-15T00:00:00Z');
	const firstStart = '2026-07-06T09:00:00.000Z';
	const nextStart = '2026-07-13T09:00:00.000Z';
	const history = new SvelteDate(RANGE.start.getTime() - 36_600 * 86_400_000);

	function queryCall(after: Date, before: Date, position = 0) {
		const filter = { after: after.toISOString(), before: before.toISOString() };
		return ['CalendarEvent/query', { accountId: '71', filter, position, limit: 256 }, '0'];
	}

	function getCall(...ids: string[]) {
		return ['CalendarEvent/get', { accountId: '71', ids }, '0'];
	}

	function indexedReply(event: CalendarEvent, matched: boolean) {
		const ids = matched ? [event.id] : [];
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: ids.length, ids }))
			.mockResolvedValueOnce(reply('get', { list: [event] }));
	}

	it('reads an indexed master once on reload and forward navigation and retains it for fallback', async () => {
		const store = new CalendarEventsStore();
		rows([weekly]);
		await store.load(RANGE.start, july8);
		expect(store.events.map(e => e.start)).toEqual([firstStart]);
		expect(store.dataVersion).toBe(1);

		rows([weekly]);
		await store.reload();
		expect(store.events.map(e => e.start)).toEqual([firstStart]);
		expect(store.dataVersion).toBe(2);

		rows([weekly]);
		await store.load(july8, july15);
		expect(store.events.map(e => e.start)).toEqual([nextStart]);
		expect(store.dataVersion).toBe(3);

		indexedReply(weekly, false);
		await store.reload();
		expect(store.events.map(e => e.start)).toEqual([nextStart]);
		expect(store.dataVersion).toBe(4);
		expect(jmapCall.mock.calls.map(([calls]) => calls[0])).toEqual([
			queryCall(history, july8), getCall(weekly.id),
			queryCall(RANGE.start, july8), getCall(weekly.id),
			queryCall(RANGE.start, july15), getCall(weekly.id),
			queryCall(july8, july15), getCall(weekly.id)
		]);
	});

	it('publishes fresh matched and fallback occurrences together only after a complete retry', async () => {
		const store = new CalendarEventsStore();
		const other = ev('59312', {
			start: '2026-06-30T23:00:00Z', end: RANGE.start.toISOString(), timeZone: 'UTC', recurrenceRule: 'FREQ=WEEKLY'
		});
		rows([weekly, other]);
		await store.load(RANGE.start, july8);
		const confirmed = store.events;
		const otherStart = '2026-07-07T23:00:00.000Z';
		expect(confirmed.map(e => e.start)).toEqual([firstStart, otherStart]);

		const matched = { ...weekly, title: 'Matched' };
		const fallback = { ...other, title: 'Fallback' };
		rows([matched]);
		jmapCall.mockResolvedValueOnce(reply('get', { list: [] }));
		await expect(store.reload()).rejects.toThrow('Incomplete calendar result');
		expect(store.events).toBe(confirmed);
		expect(store.dataVersion).toBe(1);
		expect(store.loading).toBe(false);

		rows([matched]);
		jmapCall.mockResolvedValueOnce(reply('get', { list: [fallback] }));
		await store.reload();
		const calls = [queryCall(RANGE.start, july8), getCall(weekly.id), getCall(other.id)];
		expect(jmapCall.mock.calls.slice(2).map(([batch]) => batch[0])).toEqual([...calls, ...calls]);
		expect(store.events.map(e => [e.id, e.start, e.title])).toEqual([
			[weekly.id, firstStart, matched.title], [other.id, otherStart, fallback.title]
		]);
		expect(store.dataVersion).toBe(2);
		expect(store.loading).toBe(false);
	});

	it('fetches only the missing earlier master after an indexed match on the second page', async () => {
		const store = new CalendarEventsStore();
		const ended = ev('59311', {
			start: '2026-06-23T08:00:00Z', end: '2026-06-23T09:00:00Z', recurrenceRule: 'FREQ=WEEKLY;COUNT=1'
		});
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 2, ids: [weekly.id, ended.id] }))
			.mockResolvedValueOnce(reply('get', { list: [ended, weekly] }));
		await store.load(RANGE.start, july8);
		firstPage();
		jmapCall.mockResolvedValueOnce(reply('query', { position: 256, total: 257, ids: [weekly.id] }))
			.mockResolvedValueOnce(reply('get', { list: [weekly] }))
			.mockResolvedValueOnce(reply('get', { list: [ended] }));
		await store.reload();
		expect(jmapCall.mock.calls.slice(2).map(([calls]) => calls[0])).toEqual([
			queryCall(RANGE.start, july8), getCall(...first),
			queryCall(RANGE.start, july8, 256), getCall(weekly.id), getCall(ended.id)
		]);
		expect(store.events.map(e => e.id)).toEqual([...first, weekly.id]);
		expect(store.events.at(-1)?.start).toBe(firstStart);
		expect(store.dataVersion).toBe(2);
	});

	it.each(['one page', 'two pages', 'get'] as const)('rejects a duplicated indexed ID in %s', async (where) => {
		const store = new CalendarEventsStore();
		rows([weekly]);
		await store.load(RANGE.start, july8);
		const confirmed = store.events;
		if (where === 'two pages') {
			const page = [weekly, ...first.slice(1).map(id => ev(id))];
			jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 257, ids: page.map(e => e.id) }))
				.mockResolvedValueOnce(reply('get', { list: page }))
				.mockResolvedValueOnce(reply('query', { position: 256, total: 257, ids: [weekly.id] }));
		} else if (where === 'get') {
			jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 2, ids: [weekly.id, '1'] }))
				.mockResolvedValueOnce(reply('get', { list: [weekly, weekly] }));
		} else {
			jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 2, ids: [weekly.id, weekly.id] }));
		}
		await expect(store.reload()).rejects.toThrow(where === 'get' ? 'Unexpected calendar event' : 'Invalid calendar event IDs');
		expect(store.events).toBe(confirmed);
		expect(store.dataVersion).toBe(1);
		expect(store.loading).toBe(false);
	});

	it.each([true, false])('rejects incompatible same-state master details and retries with the prior index (query match %s)', async (matched) => {
		const store = new CalendarEventsStore();
		rows([weekly]);
		await store.load(RANGE.start, july8);
		const confirmed = store.events;
		for (const recurrenceRule of [null, '  ']) {
			indexedReply({ ...weekly, recurrenceRule }, matched);
			await expect(store.reload()).rejects.toThrow('Inconsistent calendar master');
			expect(store.events).toBe(confirmed);
			expect(store.dataVersion).toBe(1);
			expect(store.loading).toBe(false);
		}

		indexedReply({ ...weekly, start: '2026-07-02T09:00:00Z', end: '2026-07-02T10:00:00Z' }, matched);
		await expect(store.load(july8, july15)).rejects.toThrow('Inconsistent calendar master');
		expect(store.events).toEqual([]);
		expect(store.dataVersion).toBe(1);
		expect(store.loading).toBe(false);

		indexedReply(weekly, false);
		await store.reload();
		expect(jmapCall.mock.calls.slice(-2).map(([calls]) => calls[0])).toEqual([
			queryCall(RANGE.start, july15), getCall(weekly.id)
		]);
		expect(store.events.map(e => e.start)).toEqual([nextStart]);
		expect(store.dataVersion).toBe(2);
	});

	it('restarts before fetching an indexed ID that became an ordinary event at a new state', async () => {
		const store = new CalendarEventsStore();
		rows([weekly]);
		await store.load(RANGE.start, july8);
		const ordinary = ev(weekly.id);
		const page = reply('query', { position: 0, total: 1, ids: [weekly.id], state: 's2' });
		jmapCall.mockResolvedValueOnce(page).mockResolvedValueOnce(page)
			.mockResolvedValueOnce(reply('get', { list: [ordinary], state: 's2' }));
		await store.reload();
		expect(jmapCall.mock.calls.slice(2).map(([calls]) => calls[0])).toEqual([
			queryCall(RANGE.start, july8), queryCall(history, july8), getCall(weekly.id)
		]);
		expect(store.events).toEqual([ordinary]);
		expect(store.dataVersion).toBe(2);
	});

	// sql/tests/jmap_calendar.pg 770–802 and 918–937. The bounded query
	// returns the master alone and the getter embeds the actual interval.
	const moved = {
		title: 'Moved', location: 'West', description: 'Review', status: 'tentative', freeBusyStatus: 'tentative',
		start: '2026-03-09T12:00:00+00:00', end: '2026-03-09T13:00:00+00:00'
	};
	const later = ev('59322', {
		calendarId: '59301', uid: 'later', title: 'From later', timeZone: 'UTC',
		start: '2026-03-10T12:00:00Z', end: '2026-03-10T13:00:00Z', recurrenceRule: 'FREQ=WEEKLY;COUNT=2',
		recurrenceOverrides: { '2026-03-10T12:00:00': moved }
	});

	it('renders a moved occurrence from a master-only bounded query and suppresses the original date', async () => {
		const store = new CalendarEventsStore();
		rows([later]);
		await store.load(new SvelteDate('2026-03-09'), new SvelteDate('2026-03-10'));
		expect(store.events).toMatchObject([{ ...moved, id: later.id, calendarId: later.calendarId }]);
		expect(jmapCall.mock.calls[1][0][0]).toEqual(getCall('59322'));
		rows([later]);
		await store.load(new SvelteDate('2026-03-10'), new SvelteDate('2026-03-11'));
		expect(store.events).toEqual([]);
	});

	it('resolves a moved later slot with its own DST offset and keeps the original instant local to the store', async () => {
		const store = new CalendarEventsStore();
		const master = ev('spring', {
			uid: 'spring', timeZone: 'America/New_York', recurrenceRule: 'FREQ=WEEKLY;COUNT=2',
			start: '2026-03-02T14:00:00Z', end: '2026-03-02T15:00:00Z',
			recurrenceOverrides: { '2026-03-09T09:00:00': moved }
		});
		rows([master]);
		await store.load(new SvelteDate('2026-03-09'), new SvelteDate('2026-03-10'));
		expect(store.events).toHaveLength(1);
		expect(JSON.parse(JSON.stringify(store.events[0]))).toEqual({ ...master, ...moved });
		const actions = new CalendarActionStore({ reload: vi.fn(), patchEventTimes: vi.fn() });
		actions.requestScope(store.events[0]);
		await actions.dispatch({ type: 'applyScope', scope: 'this', eventData: () => ({ title: 'Revised' }) });
		expect(updateOccurrence).toHaveBeenCalledWith('spring', '2026-03-09T13:00:00.000Z', 'this', { title: 'Revised' });
	});

	it('matches a legacy detached row on a different page by calendar, UID and zoned original slot', async () => {
		const store = new CalendarEventsStore();
		const interval = { start: '2026-07-07T11:00:00Z', end: '2026-07-07T12:00:00Z' };
		const master = { ...weekly, uid: 'same', recurrenceOverrides: { '2026-07-06T09:00:00': interval } };
		const other = { ...master, id: 'other', calendarId: 'cal2' };
		const ordinary = ev('ordinary', interval);
		const page = [master, other, ordinary, ...first.slice(3).map(id => ev(id, { start: weekly.start }))];
		const detached = {
			...ev('legacy', { ...interval, uid: 'same', timeZone: 'America/New_York' }),
			recurrenceId: '2026-07-06T05:00:00'
		};
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 257, ids: page.map(event => event.id) }))
			.mockResolvedValueOnce(reply('get', { list: page }))
			.mockResolvedValueOnce(reply('query', { position: 256, total: 257, ids: [detached.id] }))
			.mockResolvedValueOnce(reply('get', { list: [detached] }));
		await store.load(RANGE.start, july8);
		expect(store.events.map(event => [event.id, event.start])).toEqual([
			['other', interval.start], ['ordinary', interval.start], ['legacy', interval.start]
		]);
	});

	it('suppresses a slot when its only detached row moved before the window', async () => {
		const store = new CalendarEventsStore();
		const master = { ...weekly, uid: 'moved-earlier' };
		const detached = {
			...ev('legacy', { uid: master.uid, start: '2026-06-30T11:00:00Z', end: '2026-06-30T12:00:00Z' }),
			recurrenceId: '2026-07-06T09:00:00'
		};
		rows([detached, master]);
		await store.load(RANGE.start, july15);
		expect(store.events.map(event => event.start)).toEqual([nextStart]);
		rows([master]);
		jmapCall.mockResolvedValueOnce(reply('get', { list: [detached] }));
		await store.reload();
		expect(jmapCall.mock.calls.slice(2).map(([calls]) => calls[0])).toEqual([
			queryCall(RANGE.start, july15), getCall(master.id), getCall(detached.id)
		]);
		expect(store.events.map(event => event.start)).toEqual([nextStart]);
		rows([master]);
		jmapCall.mockResolvedValueOnce(reply('get', { list: [ev(detached.id, { start: detached.start })] }));
		await expect(store.reload()).rejects.toThrow('Inconsistent calendar exception');
		expect(store.events.map(event => event.start)).toEqual([nextStart]);
	});

	it('keeps an overnight move once on reload, fallback and adjoining windows with the same state', async () => {
		const store = new CalendarEventsStore();
		const night = { start: '2026-07-07T23:30:00Z', end: '2026-07-08T00:30:00Z' };
		const edge = { start: '2026-07-08T00:00:00Z', end: '2026-07-08T01:00:00Z' };
		const master = {
			...weekly, uid: 'exceptions', start: '2026-06-01T09:00:00Z', end: '2026-06-01T10:00:00Z',
			recurrenceRule: 'FREQ=WEEKLY;UNTIL=20260630T000000Z',
			recurrenceOverrides: {
				'2026-06-01T09:00:00': { start: '2026-06-30T23:30:00Z', end: '2026-07-01T00:00:00Z' },
				'2026-06-08T09:00:00': night,
				'2026-06-15T09:00:00': edge,
				'2026-06-22T09:00:00': { excluded: true },
				'2026-06-29T09:00:00': { ...night, status: 'cancelled' }
			}
		};
		rows([master]);
		await store.load(RANGE.start, july8);
		expect(store.events).toMatchObject([night]);
		for (const matched of [true, false]) {
			indexedReply(master, matched);
			await store.reload();
			expect(store.events).toMatchObject([night]);
		}
		indexedReply(master, true);
		await store.load(july8, july15);
		expect(store.events).toMatchObject([night, edge]);
		const confirmed = store.events;
		let active = true;
		jmapCall.mockResolvedValueOnce(reply('query', { position: 0, total: 1, ids: [master.id] }))
			.mockImplementationOnce(async () => {
				active = false;
				return reply('get', { list: [{ ...master, recurrenceOverrides: {} }] });
			});
		await store.load(july8, july15, { isActive: () => active });
		expect(store.events).toBe(confirmed);
		expect(store.dataVersion).toBe(4);
	});

	it('keeps explicit changes to an unsupported rule without inventing its other slots', async () => {
		const store = new CalendarEventsStore();
		const actual = { start: '2026-07-09T12:00:00Z', end: '2026-07-09T13:00:00Z' };
		rows([ev('advanced', {
			recurrenceRule: 'FREQ=WEEKLY;BYMONTH=7', recurrenceOverrides: { '2026-07-06T09:00:00': actual }
		})]);
		await store.load(RANGE.start, RANGE.end);
		expect(store.events).toMatchObject([actual]);
	});

	it.each([
		['invalid date', '2026-02-30T12:00:00', moved],
		['bad key', '2026-03-10', moved],
		['null override', '2026-03-10T12:00:00', null],
		['invalid exclusion', '2026-03-10T12:00:00', { excluded: 'no' }],
		['unqualified start', '2026-03-10T12:00:00', { ...moved, start: '2026-03-09T12:00:00' }],
		['missing end', '2026-03-10T12:00:00', { start: moved.start }],
		['backwards interval', '2026-03-10T12:00:00', { ...moved, end: '2026-03-09T11:59:00Z' }],
		['invalid title', '2026-03-10T12:00:00', { ...moved, title: 42 }]
	] as const)('retains the confirmed window on a malformed move with %s', async (_, key, value) => {
		const store = new CalendarEventsStore();
		rows([later]);
		await store.load(new SvelteDate('2026-03-09'), new SvelteDate('2026-03-10'));
		const confirmed = store.events;
		rows([{ ...later, recurrenceOverrides: { [key]: value } }]);
		await expect(store.reload()).rejects.toThrow();
		expect(store.events).toBe(confirmed);
		expect(store.dataVersion).toBe(1);
		expect(store.loading).toBe(false);
	});

	it.each(['this', 'following'] as const)('uses the exact later-fold first slot for a moved %s edit', async (scope) => {
		const original = scope === 'this' ? '2026-11-01T06:30:00Z' : '2026-11-01T06:30:00.125Z';
		const store = new CalendarEventsStore();
		rows([ev('fold', {
			uid: 'fall', timeZone: 'America/New_York', start: original, end: '2026-11-01T07:30:00Z',
			recurrenceRule: 'FREQ=WEEKLY;COUNT=1',
			recurrenceOverrides: {
				'2026-11-01T01:30:00': { start: '2026-11-02T14:00:00Z', end: '2026-11-02T15:00:00Z' }
			}
		})]);
		await store.load(new SvelteDate('2026-11-02'), new SvelteDate('2026-11-03'));
		expect(store.events).toHaveLength(1);
		const actions = new CalendarActionStore({ reload: vi.fn(), patchEventTimes: vi.fn() });
		actions.requestScope(store.events[0]);
		await actions.dispatch({ type: 'applyScope', scope, eventData: () => ({ title: 'Edited' }) });
		expect(updateOccurrence).toHaveBeenCalledWith('fold', original, scope, { title: 'Edited' });
	});

	it('targets the original slot after a second drag and rolls back to the actual pre-drag display', async () => {
		const store = new CalendarEventsStore();
		const master = {
			...weekly, uid: 'repeat', timeZone: 'America/New_York', recurrenceRule: 'FREQ=WEEKLY;COUNT=2',
			recurrenceOverrides: {
				'2026-07-06T05:00:00': { start: '2026-07-07T11:00:00Z', end: '2026-07-07T12:00:00Z' }
			}
		};
		rows([master]);
		await store.load(RANGE.start, july8);
		const shown = store.events[0];
		expect(shown.start).toBe('2026-07-07T11:00:00Z');
		const guard = { expectedVersion: store.dataVersion, occurrenceToken: store.occurrenceToken(shown) };
		const patch = { start: '2026-07-07T14:00:00Z', end: '2026-07-07T15:00:00Z' };
		expect(store.patchEventTimes(shown.id, patch.start, patch.end, guard)).toBe(true);
		const actions = new CalendarActionStore(store);
		await actions.dispatch({
			type: 'dragCommit', event: store.events[0], patch,
			snapshot: { ...guard, id: shown.id, start: shown.start, end: shown.end!,
				expectedStart: patch.start, expectedEnd: patch.end }
		});
		updateOccurrence.mockRejectedValueOnce(new Error('rejected'));
		await expect(actions.dispatch({ type: 'applyScope', scope: 'this', eventData: () => ({}) }))
			.rejects.toThrow('rejected');
		expect(updateOccurrence).toHaveBeenCalledWith(master.id, firstStart, 'this', patch);
		expect(store.events).toEqual([shown]);
		expect(store.occurrenceToken(store.events[0])).toBe(guard.occurrenceToken);
		expect(store.dataVersion).toBe(1);
		await actions.dispatch({ type: 'delete', event: store.events[0] });
		const empty = reply('query', { position: 0, total: 0, ids: [], state: 's2' });
		jmapCall.mockResolvedValueOnce(empty).mockResolvedValueOnce(empty);
		await actions.dispatch({ type: 'applyScope', scope: 'this', eventData: () => ({}) });
		expect(updateOccurrence).toHaveBeenLastCalledWith(master.id, firstStart, 'this', { excluded: true });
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
		await store.load(new SvelteDate('2026-03-03'), new SvelteDate('2026-04-01'));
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
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledOnce());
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
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledOnce());
		const b = store.load(RANGE.start, RANGE.end);
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledTimes(2));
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
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledOnce());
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
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledOnce());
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
		await vi.waitFor(() => expect(calendarEventQuery).toHaveBeenCalledTimes(4));
		active = false;
		releaseReload(['after-unmount']);
		await reloaded;
		expect(store.events.map((e) => e.id)).toEqual(['reloaded']);
	});

	it.each(['forbidden', 'accountNotFound'])('withdraws a loaded window on personal %s and allows a fresh reload', async type => {
		const store = new CalendarEventsStore();
		await store.load(RANGE.start, RANGE.end);
		expect(store.events).toEqual([ev('e1')]);
		jmapCall.mockResolvedValueOnce({ methodResponses: [['error', { type }, '0']] });
		await expect(store.reload()).rejects.toMatchObject({ jmapType: type });
		expect(store.events).toEqual([]);
		expect(store.loading).toBe(false);
		await store.reload();
		expect(store.events).toEqual([ev('e1')]);
	});

	it('retains the verified personal window when only a shared owner denies access', async () => {
		const store = new CalendarEventsStore();
		store.sharedOwners.set(['shared@example.test']);
		jmapCall.mockResolvedValueOnce(reply('query', { ids: ['e1'], position: 0, total: 1 }))
			.mockResolvedValueOnce(reply('get', { list: [ev('e1')] }))
			.mockResolvedValueOnce({ methodResponses: [['error', { type: 'forbidden' }, '0']] });
		await expect(store.load(RANGE.start, RANGE.end)).rejects.toMatchObject({ jmapType: 'forbidden' });
		expect(store.events).toEqual([ev('e1')]);
	});

	it('clears previous-range events when switching ranges and a query fails, while keeping same-range events on failed reload', async () => {
		const juneRange = { start: new SvelteDate('2026-06-01'), end: new SvelteDate('2026-07-01') };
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
		calendarEventQuery.mockResolvedValueOnce(['rec-1']);
		calendarEventGet.mockResolvedValueOnce([{ ...occ1, recurrenceRule: 'FREQ=WEEKLY;COUNT=2' }]);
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
		// Put occ2 at index 0 so linear scan without occurrenceToken would hit index 0 on collision.
		store.events = [occ2, occ1];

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
