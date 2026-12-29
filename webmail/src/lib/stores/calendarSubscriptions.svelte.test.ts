import { describe, it, expect, vi, beforeEach } from 'vitest';
import { SvelteDate } from 'svelte/reactivity';

const typedFetch = vi.fn();
const httpRequest = vi.fn();
const auth = vi.hoisted(() => ({ teardown: null as null | (() => void) }));

vi.mock('$lib/stores/auth', () => ({
	registerAuthSessionTeardown: (fn: () => void) => { auth.teardown = fn; }
}));

vi.mock('$lib/http', () => ({
	typedFetch: (...a: unknown[]) => typedFetch(...a),
	httpRequest: (...a: unknown[]) => httpRequest(...a)
}));

import { calendarSubscriptions, formatSyncedAgo, type CalendarSubscription } from './calendarSubscriptions.svelte';

function sub(overrides: Partial<CalendarSubscription> = {}): CalendarSubscription {
	return {
		id: 1,
		calendarId: 'cal-sub-1',
		calendarName: 'Team Holidays',
		url: 'https://example.test/feed.ics',
		lastFetchAt: null,
		lastStatus: 'pending',
		lastError: null,
		refreshIntervalMinutes: 15,
		...overrides
	};
}

describe('calendarSubscriptions store', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		calendarSubscriptions.reset();
	});

	it('load() populates subscriptions from GET /api/calendar/subscriptions', async () => {
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub()] });
		await calendarSubscriptions.load();
		expect(typedFetch).toHaveBeenCalledWith('/api/calendar/subscriptions', { loginRedirect: null, signal: expect.any(AbortSignal) });
		expect(calendarSubscriptions.subscriptions).toHaveLength(1);
		expect(calendarSubscriptions.loaded).toBe(true);
	});

	it('load() tolerates a null subscriptions field (treats as empty)', async () => {
		typedFetch.mockResolvedValueOnce({ subscriptions: null });
		await calendarSubscriptions.load();
		expect(calendarSubscriptions.subscriptions).toEqual([]);
	});

	it('retires the previous login’s rows and pending read without releasing the new read', async () => {
		const old = Promise.withResolvers<{ subscriptions: CalendarSubscription[] }>();
		const fresh = Promise.withResolvers<{ subscriptions: CalendarSubscription[] }>();
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub()] })
			.mockReturnValueOnce(old.promise).mockReturnValueOnce(fresh.promise);
		await calendarSubscriptions.load();
		const stale = calendarSubscriptions.load();
		expect(auth.teardown).toBeTypeOf('function');
		auth.teardown!();
		expect(calendarSubscriptions.subscriptions).toEqual([]);
		expect(calendarSubscriptions.loaded).toBe(false);
		const current = calendarSubscriptions.load();
		old.resolve({ subscriptions: [sub()] });
		await stale;
		expect(calendarSubscriptions.subscriptions).toEqual([]);
		expect(calendarSubscriptions.loaded).toBe(false);
		const joined = calendarSubscriptions.load();
		expect(typedFetch).toHaveBeenCalledTimes(3);
		const next = sub({ id: 2, calendarId: 'cal-2' });
		fresh.resolve({ subscriptions: [next] });
		await Promise.all([current, joined]);
		expect(calendarSubscriptions.subscriptions).toEqual([next]);
		expect(calendarSubscriptions.loaded).toBe(true);
	});

	it('forCalendar() finds the subscription for a given calendarId', async () => {
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub({ calendarId: 'cal-42' })] });
		await calendarSubscriptions.load();
		expect(calendarSubscriptions.forCalendar('cal-42')?.calendarName).toBe('Team Holidays');
		expect(calendarSubscriptions.forCalendar('cal-99')).toBeUndefined();
	});

	it('subscribe() POSTs the url/name, then reloads the list', async () => {
		typedFetch
			.mockResolvedValueOnce({ id: 7, calendarId: 'cal-7', url: 'https://ex.test/a.ics', status: 'pending' })
			.mockResolvedValueOnce({ subscriptions: [sub({ id: 7, calendarId: 'cal-7' })] });

		const created = await calendarSubscriptions.subscribe('https://ex.test/a.ics', 'Team');

		expect(typedFetch).toHaveBeenNthCalledWith(1, '/api/calendar/subscriptions', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ url: 'https://ex.test/a.ics', name: 'Team' }),
			loginRedirect: null, signal: expect.any(AbortSignal)
		});
		expect(created.calendarId).toBe('cal-7');
		expect(calendarSubscriptions.subscriptions).toHaveLength(1);
	});

	it('reloads after a successful POST even when a pre-POST snapshot is pending', async () => {
		const old = Promise.withResolvers<{ subscriptions: CalendarSubscription[] }>();
		const created = sub({ id: 2, calendarId: 'cal-2' });
		typedFetch.mockReturnValueOnce(old.promise).mockResolvedValueOnce(created)
			.mockResolvedValueOnce({ subscriptions: [created] });
		const stale = calendarSubscriptions.load();
		const pending = calendarSubscriptions.subscribe(created.url);
		old.resolve({ subscriptions: [] });
		await stale;
		expect(await pending).toEqual(created);
		expect(calendarSubscriptions.subscriptions).toEqual([created]);
	});

	it.each(['POST', 'reload'])('aborts a subscription reset during %s', async (phase) => {
		const response = Promise.withResolvers<unknown>();
		if (phase === 'reload') typedFetch.mockResolvedValueOnce(sub());
		typedFetch.mockReturnValueOnce(response.promise);
		const pending = calendarSubscriptions.subscribe(sub().url);
		if (phase === 'reload') await vi.waitFor(() => expect(typedFetch).toHaveBeenCalledTimes(2));
		calendarSubscriptions.reset();
		for (const [, options] of typedFetch.mock.calls) expect(options.signal.aborted).toBe(true);
		response.resolve(phase === 'POST' ? sub() : { subscriptions: [sub()] });
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(typedFetch).toHaveBeenCalledTimes(phase === 'POST' ? 1 : 2);
		expect(calendarSubscriptions.subscriptions).toEqual([]);
		expect(calendarSubscriptions.loaded).toBe(false);
	});

	it('subscribe() falls back to a synthetic pending row if the reload race misses it', async () => {
		typedFetch
			.mockResolvedValueOnce({ id: 8, calendarId: 'cal-8', url: 'https://ex.test/b.ics', status: 'pending' })
			.mockResolvedValueOnce({ subscriptions: [] }); // reload didn't see it yet

		const created = await calendarSubscriptions.subscribe('https://ex.test/b.ics');
		expect(created).toEqual(
			expect.objectContaining({ id: 8, calendarId: 'cal-8', lastStatus: 'pending' })
		);
	});

	it('unsubscribe() removes optimistically, then DELETEs', async () => {
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub({ id: 3, calendarId: 'cal-3' })] });
		await calendarSubscriptions.load();
		httpRequest.mockResolvedValueOnce({});

		await calendarSubscriptions.unsubscribe(3);

		expect(httpRequest).toHaveBeenCalledWith('/api/calendar/subscriptions/3', {
			method: 'DELETE',
			loginRedirect: null, signal: expect.any(AbortSignal)
		});
		expect(calendarSubscriptions.subscriptions).toHaveLength(0);
	});

	it('aborts both callers of a shared deletion when the login ends', async () => {
		const reply = Promise.withResolvers<void>();
		httpRequest.mockReturnValueOnce(reply.promise);
		const first = calendarSubscriptions.unsubscribe(1);
		const joined = calendarSubscriptions.unsubscribe(1);
		auth.teardown!();
		expect(httpRequest).toHaveBeenCalledOnce();
		expect(httpRequest.mock.calls[0][1].signal.aborted).toBe(true);
		reply.resolve();
		await expect(first).rejects.toMatchObject({ name: 'AbortError' });
		await expect(joined).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('unsubscribe() rolls back the optimistic removal on failure', async () => {
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub({ id: 4, calendarId: 'cal-4' })] });
		await calendarSubscriptions.load();
		httpRequest.mockRejectedValueOnce(new Error('network error'));

		await expect(calendarSubscriptions.unsubscribe(4)).rejects.toThrow('network error');
		expect(calendarSubscriptions.subscriptions).toHaveLength(1);
	});

	it.each([true, false])('rolls a failed removal back to the latest refresh (still present %s)', async present => {
		const deletion = Promise.withResolvers<void>();
		const other = sub({ id: 2, calendarId: 'cal-2' });
		const latest = present ? [other, sub({ lastStatus: 'ok' })] : [other];
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub()] }).mockResolvedValueOnce({ subscriptions: latest });
		httpRequest.mockReturnValueOnce(deletion.promise);
		await calendarSubscriptions.load();
		const removing = calendarSubscriptions.unsubscribe(1);
		await calendarSubscriptions.load();
		expect(calendarSubscriptions.subscriptions).toEqual([other]);
		deletion.reject(new Error('refused'));
		await expect(removing).rejects.toThrow('refused');
		expect(calendarSubscriptions.subscriptions).toEqual(latest);
	});

	it('restores only the failed removal and keeps a confirmed deletion out of an older GET', async () => {
		const rows = [sub(), sub({ id: 2, calendarId: 'cal-2' })];
		const failure = Promise.withResolvers<void>();
		const read = Promise.withResolvers<{ subscriptions: CalendarSubscription[] }>();
		typedFetch.mockResolvedValueOnce({ subscriptions: rows }).mockReturnValueOnce(read.promise);
		httpRequest.mockReturnValueOnce(failure.promise).mockResolvedValueOnce({});
		await calendarSubscriptions.load();
		const refresh = calendarSubscriptions.load();
		const first = calendarSubscriptions.unsubscribe(1);
		const duplicate = calendarSubscriptions.unsubscribe(1);
		await calendarSubscriptions.unsubscribe(2);
		expect(httpRequest).toHaveBeenCalledTimes(2);
		read.resolve({ subscriptions: rows });
		await refresh;
		expect(calendarSubscriptions.subscriptions).toEqual([]);
		failure.reject(new Error('refused'));
		await expect(first).rejects.toThrow('refused');
		await expect(duplicate).rejects.toThrow('refused');
		expect(calendarSubscriptions.subscriptions).toEqual([rows[0]]);
	});

	it('never restores a failed removal into the next session', async () => {
		const failure = Promise.withResolvers<void>();
		const next = sub({ id: 2, calendarId: 'cal-2' });
		typedFetch.mockResolvedValueOnce({ subscriptions: [sub()] })
			.mockResolvedValueOnce({ subscriptions: [next] });
		httpRequest.mockReturnValueOnce(failure.promise);
		await calendarSubscriptions.load();
		const pending = calendarSubscriptions.unsubscribe(1);
		calendarSubscriptions.reset();
		await calendarSubscriptions.load();
		failure.reject(new Error('refused'));
		await expect(pending).rejects.toThrow('refused');
		expect(calendarSubscriptions.subscriptions).toEqual([next]);
	});
});

describe('formatSyncedAgo', () => {
	it('reports "not synced yet" when lastFetchAt is null', () => {
		expect(formatSyncedAgo(null)).toBe('Not synced yet');
	});

	it('reports "just now" for a fetch under a minute old', () => {
		const now = new SvelteDate().toISOString();
		expect(formatSyncedAgo(now)).toBe('Updated just now');
	});

	it('reports minutes for a fetch under an hour old', () => {
		const t = new SvelteDate(Date.now() - 5 * 60_000).toISOString();
		expect(formatSyncedAgo(t)).toBe('Updated 5m ago');
	});

	it('reports hours for a fetch under a day old', () => {
		const t = new SvelteDate(Date.now() - 3 * 3600_000).toISOString();
		expect(formatSyncedAgo(t)).toBe('Updated 3h ago');
	});

	it('reports days for a fetch a day or more old', () => {
		const t = new SvelteDate(Date.now() - 2 * 86400_000).toISOString();
		expect(formatSyncedAgo(t)).toBe('Updated 2d ago');
	});
});
