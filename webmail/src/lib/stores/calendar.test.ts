import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { SvelteDate } from 'svelte/reactivity';
import type { JmapResponse } from '$lib/types/jmap';

// Mock the JMAP client so the store actions can be asserted against the right helpers.
vi.mock('$lib/jmap/client', () => ({
	resetJmapAuthContext: vi.fn(),
	getAccountId: vi.fn(async () => '71'),
	jmapCall: vi.fn(),
	loadSession: vi.fn(async () => ({
		username: 'owner@example.test',
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '71', 'urn:ietf:params:jmap:calendars': '71' },
		accounts: { '71': { name: 'Owner', isPersonal: true, accountCapabilities: {} } }
	})),
	calendarGet: vi.fn(async () => []),
	calendarEventQuery: vi.fn(async () => []),
	calendarEventGet: vi.fn(async () => []),
	calendarEventSet: vi.fn(async () => ({})),
	calendarEventRsvp: vi.fn(async () => ({})),
	calendarEventCounter: vi.fn(async () => ({})),
	calendarEventQueryFreeSlots: vi.fn(async () => ({ list: [] })),
	identityGet: vi.fn(async () => []),
	// A3 helpers:
	calendarGetShared: vi.fn(async () => [{ id: 'c9', name: 'Alice', isShared: true, isReadOnly: true }]),
	calendarEventGetShared: vi.fn(async () => [{ id: 'e9', calendarId: 'c9', start: '2026-06-15T10:00:00Z', title: 'Busy' }]),
	calendarShareGet: vi.fn(async () => ({ list: [{ userEmail: 'bob@x.test', level: 'read' }] })),
	calendarShareSet: vi.fn(async () => ({ ok: true })),
	calendarDelegateList: vi.fn(async () => ({ list: [{ email: 'm@x.test', name: 'Manager', permission: 'full_access' }] })),
	calendarEventSetOccurrence: vi.fn(async () => ({ ok: true })),
	calendarEventResourceList: vi.fn(async () => ({ list: [{ id: 'r1', name: 'Room', resourceType: 'room', capacity: 8, bookingPolicy: 'auto-accept' }] })),
	calendarEventSendUpdate: vi.fn(async () => ({ sequence: 1 })),
	calendarEventQueryAvailability: vi.fn(async () => ({})),
	calendarDirectorySearch: vi.fn(async () => []),
	calendarEventRsvpOnBehalf: vi.fn(async () => ({}))
}));

import { clearLocalAuthSession } from '$lib/stores/auth';
import { endMailLogin } from '$lib/offline/personalSession';
import * as client from '$lib/jmap/client';
import {
	createEvent,
	shareCalendar,
	revokeShare,
	loadShares,
	openSharedCalendar,
	listDelegations,
	rsvpOnBehalf,
	proposeNewTime,
	findFreeSlots,
	readCalendarEvent,
	updateOccurrence,
	listResources,
	sendMeetingUpdate,
	calendars,
	selectedCalendarIds,
	visibleCalendarIds,
	toggleCalendarVisibility,
	identities,
	loadCalendars,
	loadIdentities,
	reset
} from './calendar';
import { calendarEvents } from './calendarEvents.svelte';

describe('calendar store — A3 actions', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		localStorage.clear();
		reset();
		vi.mocked(client.jmapCall).mockImplementation(async ([[method, request, id]]): Promise<JmapResponse> => {
			const args = request as {
				accountId: string; filter: Record<string, unknown>; limit: number; position: number;
				ids: string[]; ownerEmail: string; after: string; before: string;
			};
			const scope = { accountId: args.accountId, state: 's1' };
			if (method === 'CalendarEvent/query') {
				const ids = await client.calendarEventQuery(args.filter, args.limit);
				return { methodResponses: [[method, { ...scope, ids, total: ids.length, position: args.position }, id]] };
			}
			if (method === 'CalendarEvent/get') {
				return { methodResponses: [[method, { ...scope, list: await client.calendarEventGet(args.ids) }, id]] };
			}
			if (method === 'CalendarEvent/getShared') {
				const list = await client.calendarEventGetShared(args.ownerEmail, args.after, args.before);
				const body = { accountId: '97', ownerEmail: args.ownerEmail, list };
				return { methodResponses: [[method, body, id]] };
			}
			throw new Error(`Unexpected ${method}`);
		});
	});

	it.each(['reset', 'logout'])('stops calendar writes during discovery on %s', async reason => {
		const creating = createEvent({ title: 'prior login' });
		const sharing = shareCalendar('cal1', 'bob@example.test', 'write');
		if (reason === 'logout') endMailLogin();
		else reset();
		await expect(creating).rejects.toMatchObject({ name: 'AbortError' });
		await expect(sharing).rejects.toMatchObject({ name: 'AbortError' });
		expect(client.calendarEventSet).not.toHaveBeenCalled();
		expect(client.calendarShareSet).not.toHaveBeenCalled();
	});

	it('drops a share list returned after logout', async () => {
		const late = Promise.withResolvers<Awaited<ReturnType<typeof client.calendarShareGet>>>();
		vi.mocked(client.calendarShareGet).mockReturnValueOnce(late.promise);
		const read = loadShares('cal1');
		await vi.waitFor(() => expect(client.calendarShareGet).toHaveBeenCalledOnce());
		endMailLogin();
		late.resolve({ list: [] });
		await expect(read).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('shareCalendar calls calendarShareSet with a grant and no revokes', async () => {
		await shareCalendar('cal1', 'bob@x.test', 'write');
		expect(client.calendarShareSet).toHaveBeenCalledWith(
			'cal1',
			[{ userEmail: 'bob@x.test', level: 'write' }],
			[]
		);
	});

	it('revokeShare calls calendarShareSet with a revoke and no grants', async () => {
		await revokeShare('cal1', 'bob@x.test');
		expect(client.calendarShareSet).toHaveBeenCalledWith('cal1', [], [{ userEmail: 'bob@x.test' }]);
	});

	it('loadShares calls calendarShareGet and returns the list', async () => {
		const shares = await loadShares('cal1');
		expect(client.calendarShareGet).toHaveBeenCalledWith('cal1');
		expect(shares).toEqual([{ userEmail: 'bob@x.test', level: 'read' }]);
	});

	it('openSharedCalendar passes ownerEmail (never a viewer id) and merges read-only calendars', async () => {
		calendars.set([{ id: 'mine', name: 'Mine' }]);
		selectedCalendarIds.set(['mine']);
		await openSharedCalendar('alice@x.test');
		expect(client.calendarGetShared).toHaveBeenCalledWith('alice@x.test', undefined);
		expect(get(visibleCalendarIds)).toEqual(['mine', 'c9']);
		const start = new Date('2026-06-01');
		const end = new Date('2026-07-01');
		await calendarEvents.load(start, end);
		expect(client.calendarEventGetShared).toHaveBeenCalledTimes(1);
		expect(client.calendarEventGetShared).toHaveBeenCalledWith('alice@x.test', start.toISOString(), end.toISOString());
		// The returned shared calendar is merged into the store, tagged read-only.
		const cals = get(calendars);
		expect(cals.some((c) => c.id === 'c9' && c.isReadOnly)).toBe(true);
		expect(calendarEvents.events.some((e) => e.id === 'e9' && e.isReadOnly)).toBe(true);
	});

	it('preserves an intentional empty selection across refresh, reset and shared owner changes', async () => {
		// Personal calendars can be shared out. Only opened calendars carry an ownerEmail.
		const mine = [{ id: 'mine', name: 'Mine', isShared: true }, { id: 'other', name: 'Other' }];
		vi.mocked(client.calendarGet).mockResolvedValueOnce(mine).mockResolvedValueOnce(mine)
			.mockResolvedValueOnce(mine).mockResolvedValueOnce(mine);
		await loadCalendars();
		expect(get(visibleCalendarIds)).toEqual(['mine', 'other']);
		toggleCalendarVisibility('other');
		toggleCalendarVisibility('mine');
		expect(get(visibleCalendarIds)).toEqual([]);
		await loadCalendars();
		expect(get(selectedCalendarIds)).toEqual([]);
		reset();
		await loadCalendars();
		expect(get(visibleCalendarIds)).toEqual([]);
		await openSharedCalendar('alice@x.test');
		expect(get(visibleCalendarIds)).toEqual(['c9']);
		toggleCalendarVisibility('c9');
		await loadCalendars();
		expect(get(visibleCalendarIds)).toEqual([]);
		toggleCalendarVisibility('mine');
		expect(get(visibleCalendarIds)).toEqual(['mine']);
		expect(JSON.parse(localStorage.getItem('selected_calendar_ids:71')!)).toEqual(['mine']);
	});

	it('is selective by mailbox and tolerates malformed preferences', async () => {
		const mine = [{ id: 'mine', name: 'Mine' }];
		localStorage.setItem('selected_calendar_ids:71', '[]');
		localStorage.setItem('selected_calendar_ids:72', '{malformed');
		vi.mocked(client.calendarGet).mockResolvedValueOnce(mine).mockResolvedValueOnce(mine);
		await loadCalendars();
		expect(get(visibleCalendarIds)).toEqual([]);
		reset();
		const session = await client.loadSession();
		vi.mocked(client.loadSession).mockResolvedValueOnce({
			...session, primaryAccounts: { 'urn:ietf:params:jmap:mail': '72', 'urn:ietf:params:jmap:calendars': '72' },
			accounts: { '72': session.accounts['71'] }
		});
		await loadCalendars();
		expect(get(visibleCalendarIds)).toEqual(['mine']);
	});

	it('replaces read access and drops cached details when reopened through an alias', async () => {
		const calendar = { id: 'c9', name: 'Alice' };
		vi.mocked(client.calendarGetShared)
			.mockResolvedValueOnce([{ ...calendar, shareLevel: 'read' }])
			.mockResolvedValueOnce([{ ...calendar, shareLevel: 'freebusy' }]);
		await openSharedCalendar('alice@x.test');
		vi.mocked(client.calendarEventGetShared).mockResolvedValueOnce([
			{ id: 'e9', calendarId: 'c9', start: '2026-06-15T10:00:00Z', title: 'Private details' }
		]);
		await calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'));
		expect(calendarEvents.events[0].title).toBe('Private details');

		await openSharedCalendar('alias@x.test');
		expect(get(calendars)).toEqual([expect.objectContaining({ id: 'c9', shareLevel: 'freebusy' })]);
		expect(get(calendarEvents.sharedOwners)).toEqual(['alias@x.test']);
		expect(calendarEvents.events).toEqual([]);
	});

	it.each(['freebusy', 'revoked'] as const)('ignores a late alias grant after a primary refresh returns %s', async (access) => {
		const calendar = { id: 'c9', name: 'Alice' };
		await openSharedCalendar('alice@x.test');
		let release!: () => void;
		vi.mocked(client.calendarGetShared).mockImplementationOnce(() => new Promise((resolve) => {
			release = () => resolve([{ ...calendar, shareLevel: 'read' }]);
		}));
		const opening = openSharedCalendar('alias@x.test');
		await vi.waitFor(() => expect(client.calendarGetShared).toHaveBeenCalledTimes(2));
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce(
			access === 'revoked' ? [] : [{ ...calendar, shareLevel: access }]
		);
		await loadCalendars();
		release();
		expect(await opening).toEqual([]);
		expect(get(calendars)).toEqual(access === 'revoked' ? [] : [
			expect.objectContaining({ id: 'c9', shareLevel: access, ownerEmail: 'alice@x.test' })
		]);
		expect(get(calendarEvents.sharedOwners)).toEqual(access === 'revoked' ? [] : ['alice@x.test']);
	});

	it('drops a failed permission refresh and continues loading personal and authorized events', async () => {
		const mine = { id: 'mine', name: 'Mine' };
		const bob = { id: 'b', name: 'Bob' };
		vi.mocked(client.calendarGet).mockResolvedValueOnce([mine]).mockResolvedValueOnce([mine]);
		await loadCalendars();
		await openSharedCalendar('alice@x.test');
		await calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'));
		expect(calendarEvents.events[0].calendarId).toBe('c9');
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([bob])
			.mockRejectedValueOnce(new Error('unavailable')).mockResolvedValueOnce([bob]);
		await openSharedCalendar('bob@x.test');
		await loadCalendars();
		expect(calendarEvents.events).toEqual([]);
		expect(get(calendarEvents.sharedOwners)).toEqual(['bob@x.test']);
		expect(get(visibleCalendarIds)).toEqual(['mine', 'b']);

		const start = '2026-06-15T10:00:00Z';
		const personal = { id: 'personal', calendarId: 'mine', start };
		const shared = { id: 'other', calendarId: 'b', start };
		vi.mocked(client.calendarEventQuery).mockResolvedValueOnce([personal.id]);
		vi.mocked(client.calendarEventGet).mockResolvedValueOnce([personal]);
		vi.mocked(client.calendarEventGetShared).mockResolvedValueOnce([shared]);
		await calendarEvents.reload();
		expect(calendarEvents.events).toEqual([personal, { ...shared, isReadOnly: true }]);
	});

	it('clears shared calendars and cached events through production auth teardown', async () => {
		await openSharedCalendar('alice@x.test');
		await calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'));
		expect(calendarEvents.events).toHaveLength(1);
		clearLocalAuthSession();
		expect(get(calendarEvents.sharedOwners)).toEqual([]);
		expect(get(calendars)).toEqual([]);
		expect(calendarEvents.events).toEqual([]);
		await calendarEvents.reload();
		expect(client.calendarEventGetShared).toHaveBeenCalledTimes(1);
	});

	it.each(['reopen', 'refresh'])('removes revoked calendars and cached details on %s', async (action) => {
		const owner = 'alice@x.test';
		await openSharedCalendar(owner);
		await calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'));
		expect(calendarEvents.events).toHaveLength(1);
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([]);
		if (action === 'refresh') await loadCalendars();
		else await openSharedCalendar(owner);
		expect(get(calendarEvents.sharedOwners)).toEqual([]);
		expect(get(calendars)).toEqual([]);
		expect(get(selectedCalendarIds)).toEqual([]);
		expect(calendarEvents.events).toEqual([]);
	});

	it('keeps the new date range for personal and remaining shared calendars during an empty reopen', async () => {
		const owner = 'alice@x.test';
		await openSharedCalendar(owner);
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([{ id: 'b', name: 'Bob' }]);
		await openSharedCalendar('bob@x.test');
		await calendarEvents.load(new SvelteDate('2026-05-01'), new SvelteDate('2026-06-01'));

		let release!: () => void;
		vi.mocked(client.calendarEventQuery).mockImplementationOnce(() => new Promise((resolve) => {
			release = () => resolve(['personal']);
		}));
		const start = '2026-06-10T10:00:00Z';
		vi.mocked(client.calendarEventGet).mockResolvedValueOnce([{ id: 'personal', calendarId: 'mine', start }]);
		vi.mocked(client.calendarEventGetShared).mockResolvedValueOnce([{ id: 'other', calendarId: 'b', start }]);
		const loading = calendarEvents.load(new SvelteDate('2026-06-01'), new SvelteDate('2026-07-01'));
		await vi.waitFor(() => expect(client.calendarEventQuery).toHaveBeenCalledTimes(2));
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([]);
		await openSharedCalendar(owner);
		release();
		await loading;
		expect(calendarEvents.events.map((event) => event.id)).toEqual(['personal', 'other']);
		expect(client.calendarEventGetShared).toHaveBeenLastCalledWith('bob@x.test', expect.any(String), expect.any(String));
		expect(calendarEvents.loading).toBe(false);
	});

	it.each(['revoked', 'freebusy'])('discards in-flight details when access becomes %s', async (access) => {
		const owner = 'alice@x.test';
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([{ id: 'c9', name: 'Alice', shareLevel: 'read' }]);
		await openSharedCalendar(owner);
		let release!: () => void;
		vi.mocked(client.calendarEventGetShared).mockImplementationOnce(() => new Promise((resolve) => {
			release = () => resolve([{ id: 'old', calendarId: 'c9', start: '2026-06-10T10:00:00Z' }]);
		}));
		const loading = calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'));
		await vi.waitFor(() => expect(client.calendarEventGetShared).toHaveBeenCalledOnce());
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce(access === 'revoked'
			? []
			: [{ id: 'c9', name: 'Alice', shareLevel: 'freebusy' }]);
		await openSharedCalendar(owner);
		release();
		await loading;
		expect(calendarEvents.events).toEqual([]);
		expect(calendarEvents.loading).toBe(false);
	});

	it('keeps a newer owner and rejects a stale grant after revocation', async () => {
		await openSharedCalendar('alice@x.test');
		let release!: () => void;
		vi.mocked(client.calendarGetShared).mockImplementationOnce(() => new Promise((resolve) => {
			release = () => resolve([{ id: 'c9', name: 'Alice' }]);
		}));
		const refreshing = loadCalendars();
		await vi.waitFor(() => expect(client.calendarGetShared).toHaveBeenCalledTimes(2));
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([{ id: 'b', name: 'Bob' }]);
		await openSharedCalendar('bob@x.test');
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([]);
		await openSharedCalendar('alice@x.test');
		release();
		await refreshing;
		expect(get(visibleCalendarIds)).toEqual(['b']);
		expect(get(selectedCalendarIds)).toEqual(['b']);
		expect(get(calendarEvents.sharedOwners)).toEqual(['bob@x.test']);
	});

	it('renders successful shared windows even when another owner returns invalidArguments', async () => {
		await openSharedCalendar('alice@x.test');
		vi.mocked(client.calendarGetShared).mockResolvedValueOnce([{ id: 'b', name: 'Bob' }]);
		await openSharedCalendar('bob@x.test');
		const error = new Error('invalidArguments');
		const event = { id: 'other', calendarId: 'b', start: '2026-06-15T10:00:00Z' };
		vi.mocked(client.calendarEventGetShared).mockRejectedValueOnce(error).mockResolvedValueOnce([event]);
		await expect(calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'))).rejects.toBe(error);
		expect(calendarEvents.events).toEqual([{ ...event, isReadOnly: true }]);
		expect(calendarEvents.loading).toBe(false);
	});

	it('propagates invalid shared timing through the event load', async () => {
		await openSharedCalendar('alice@x.test');
		const error = new Error('invalidArguments');
		vi.mocked(client.calendarEventGetShared).mockRejectedValueOnce(error);
		await expect(calendarEvents.load(new Date('2026-06-01'), new Date('2026-07-01'))).rejects.toBe(error);
		expect(calendarEvents.loading).toBe(false);
	});

	it('refreshes shared occurrences after a move and cancellation without replaying invitations', async () => {
		const owner = 'alice@x.test';
		await openSharedCalendar(owner);
		await openSharedCalendar(owner);
		await loadCalendars();
		expect(get(visibleCalendarIds)).toEqual(['c9']);
		const first = { id: 'series', calendarId: 'c9', start: '2026-03-02T14:00:00Z' };
		const second = { ...first, start: '2026-03-09T13:00:00Z' };
		const moved = { ...second, id: 'override', start: '2026-03-09T15:00:00Z' };
		vi.mocked(client.calendarEventGetShared)
			.mockResolvedValueOnce([first, second])
			.mockResolvedValueOnce([first, moved, moved])
			.mockResolvedValueOnce([first])
			.mockResolvedValueOnce([]);
		await calendarEvents.load(new Date('2026-03-01'), new Date('2026-04-01'));
		expect(calendarEvents.events.map((e) => e.start)).toEqual([first.start, second.start]);
		await calendarEvents.reload();
		expect(calendarEvents.events.map((e) => e.start)).toEqual([first.start, moved.start]);
		await calendarEvents.reload();
		expect(calendarEvents.events.map((e) => e.start)).toEqual([first.start]);
		await calendarEvents.reload();
		expect(calendarEvents.events).toEqual([]);
		expect(client.calendarEventGetShared).toHaveBeenCalledTimes(4);
		expect(client.calendarEventSendUpdate).not.toHaveBeenCalled();
		expect(client.calendarEventSetOccurrence).not.toHaveBeenCalled();
		expect(client.calendarEventSet).not.toHaveBeenCalled();
	});

	it('drops a late shared response after a newer empty window and forgets owners on reset', async () => {
		await openSharedCalendar('alice@x.test');
		let release!: () => void;
		vi.mocked(client.calendarEventGetShared)
			.mockImplementationOnce(() => new Promise((resolve) => {
				release = () => resolve([{ id: 'old', calendarId: 'c9', start: '2026-03-09T13:00:00Z' }]);
			}))
			.mockResolvedValueOnce([]);
		const pending = calendarEvents.load(new Date('2026-03-01'), new Date('2026-04-01'));
		await vi.waitFor(() => expect(client.calendarEventGetShared).toHaveBeenCalledTimes(1));
		await calendarEvents.reload();
		release();
		await pending;
		expect(calendarEvents.events).toEqual([]);
		reset();
		await calendarEvents.load(new Date('2026-03-01'), new Date('2026-04-01'));
		expect(client.calendarEventGetShared).toHaveBeenCalledTimes(2);
	});

	it('does not open a previous session’s shared calendar after reset', async () => {
		let release!: () => void;
		vi.mocked(client.calendarGetShared).mockImplementationOnce(() => new Promise((resolve) => {
			release = () => resolve([{ id: 'c9', name: 'Previous' }]);
		}));
		const opening = openSharedCalendar('alice@x.test');
		await vi.waitFor(() => expect(client.calendarGetShared).toHaveBeenCalledTimes(1));
		reset();
		release();
		expect(await opening).toEqual([]);
		expect(get(calendars)).toEqual([]);
		expect(get(selectedCalendarIds)).toEqual([]);
		await calendarEvents.load(new Date('2026-03-01'), new Date('2026-04-01'));
		expect(client.calendarEventGetShared).not.toHaveBeenCalled();
	});

	it('listDelegations calls calendarDelegateList and returns the list', async () => {
		const dels = await listDelegations();
		expect(client.calendarDelegateList).toHaveBeenCalled();
		expect(dels[0].email).toBe('m@x.test');
	});

	it('rsvpOnBehalf passes onBehalfOf through to the client', async () => {
		await rsvpOnBehalf('evt1', 'accepted', 'm@x.test');
		expect(client.calendarEventRsvpOnBehalf).toHaveBeenCalledWith('evt1', 'accepted', 'm@x.test');
	});

	it('proposeNewTime passes the proposed start/end through to CalendarEvent/counter', async () => {
		await proposeNewTime('evt1', '2026-07-02T10:00:00Z', '2026-07-02T10:30:00Z');
		expect(client.calendarEventCounter).toHaveBeenCalledWith(
			'evt1',
			'2026-07-02T10:00:00Z',
			'2026-07-02T10:30:00Z'
		);
	});

	it('returns ranked calendar slots from the JMAP array response (#899)', async () => {
		// CalendarEvent/queryFreeSlots returns its ranked list directly.
		const slots = [{
			start: '2020-06-15T09:45:00+00:00',
			end: '2020-06-15T10:15:00+00:00',
			score: 70, conflictCount: 0, contiguousFreeMinutes: 480
		}];
		vi.mocked(client.calendarEventQueryFreeSlots).mockResolvedValueOnce(
			slots as unknown as Awaited<ReturnType<typeof client.calendarEventQueryFreeSlots>>
		);
		await expect(findFreeSlots({
			userIds: ['901'], start: '2020-06-15T00:00:00Z', end: '2020-06-16T00:00:00Z',
			durationMinutes: 30, maxSlots: 5
		})).resolves.toEqual(slots);
	});

	it('distinguishes empty slots from a method error (#899)', async () => {
		const query = { userIds: ['901'], start: '2026-06-15T00:00:00Z', end: '2026-06-16T00:00:00Z' };
		await expect(findFreeSlots(query)).resolves.toEqual([]);
		vi.mocked(client.calendarEventQueryFreeSlots).mockResolvedValueOnce({
			type: 'invalidArguments', description: 'Invalid work hours'
		});
		await expect(findFreeSlots(query)).rejects.toThrow('Invalid work hours');
	});

	it('verifies a meeting only against the intended calendar event (#899)', async () => {
		const other = { id: '31', calendarId: '1', start: '2026-06-15T10:00:00Z', isMeeting: true };
		const target = { ...other, id: '32', isMeeting: false };
		vi.mocked(client.calendarEventGet).mockResolvedValueOnce([other, target]).mockResolvedValueOnce([other]);
		await expect(readCalendarEvent('32')).resolves.toEqual(target);
		await expect(readCalendarEvent('32')).resolves.toBeUndefined();
		expect(client.calendarEventGet).toHaveBeenCalledWith(['32']);
	});

	it('updateOccurrence passes the scope through', async () => {
		await updateOccurrence('master1', '2026-06-22T09:00:00Z', 'this', { title: 'Moved' });
		expect(client.calendarEventSetOccurrence).toHaveBeenCalledWith(
			'master1',
			'2026-06-22T09:00:00Z',
			'this',
			{ title: 'Moved' }
		);
	});

	it('listResources calls calendarEventResourceList and returns the rooms', async () => {
		const rooms = await listResources();
		expect(client.calendarEventResourceList).toHaveBeenCalled();
		expect(rooms[0].id).toBe('r1');
	});

	it('sendMeetingUpdate calls calendarEventSendUpdate with the eventId', async () => {
		await sendMeetingUpdate('evt1');
		expect(client.calendarEventSendUpdate).toHaveBeenCalledWith('evt1');
	});

	it('loadCalendars and loadIdentities drop stale out-of-order responses and respect reset()', async () => {
		let releaseCalA!: (list: Array<{ id: string; name: string }>) => void;
		let releaseCalB!: (list: Array<{ id: string; name: string }>) => void;
		vi.mocked(client.calendarGet)
			.mockImplementationOnce(() => new Promise((res) => { releaseCalA = res as typeof releaseCalA; }))
			.mockImplementationOnce(() => new Promise((res) => { releaseCalB = res as typeof releaseCalB; }));

		const calA = loadCalendars();
		await vi.waitFor(() => expect(client.calendarGet).toHaveBeenCalledTimes(1));
		const calB = loadCalendars();
		await vi.waitFor(() => expect(client.calendarGet).toHaveBeenCalledTimes(2));

		releaseCalB([{ id: 'cal-fresh', name: 'Fresh' }]);
		await calB;
		expect(get(calendars).map((c) => c.id)).toEqual(['cal-fresh']);

		releaseCalA([{ id: 'cal-stale', name: 'Stale' }]);
		await calA;
		expect(get(calendars).map((c) => c.id)).toEqual(['cal-fresh']);

		// reset() invalidates pending loadIdentities() too.
		let releaseIdents!: (list: Array<{ id: string; email: string; name: string }>) => void;
		vi.mocked(client.identityGet).mockImplementationOnce(
			() => new Promise((res) => { releaseIdents = res as typeof releaseIdents; })
		);
		const identLoad = loadIdentities();
		await vi.waitFor(() => expect(client.identityGet).toHaveBeenCalledTimes(1));
		reset();
		releaseIdents([{ id: 'id-stale', email: 'stale@x.test', name: 'Stale' }]);
		await identLoad;
		expect(get(identities)).toEqual([]);
	});
	type Session = Awaited<ReturnType<typeof client.loadSession>>;
	type AvailabilityQuery = Parameters<typeof client.calendarEventQueryAvailability>[1];
	type AvailabilityResult = Awaited<ReturnType<typeof client.calendarEventQueryAvailability>>;
	type DirectoryPeople = Awaited<ReturnType<typeof client.calendarDirectorySearch>>;

	const primaryAccountId = '9231';
	const delegatedAccountId = '9232';
	const organizerEmail = 'organizer-923@example.test';
	const mailboxCapabilities = () => ({
		'urn:ietf:params:jmap:mail': {},
		'urn:ietf:params:jmap:calendars': {},
		'urn:ietf:params:jmap:contacts': {}
	});
	const makeSession = (options?: {
		accounts?: Session['accounts'];
		primaryAccounts?: Record<string, string>;
	}): Session => ({
		apiUrl: 'https://jmap.example.test/api',
		downloadUrl: 'https://jmap.example.test/download/{accountId}/{blobId}/{name}',
		uploadUrl: 'https://jmap.example.test/upload/{accountId}',
		eventSourceUrl: 'https://jmap.example.test/eventsource',
		state: 'state-923',
		accounts: options?.accounts ?? {
			[delegatedAccountId]: {
				name: 'Delegated mailbox 923',
				isPersonal: false,
				isReadOnly: false,
				accountCapabilities: mailboxCapabilities()
			},
			[primaryAccountId]: {
				name: 'Primary mailbox 923',
				isPersonal: true,
				isReadOnly: false,
				accountCapabilities: mailboxCapabilities()
			}
		},
		primaryAccounts: options?.primaryAccounts ?? {
			'urn:ietf:params:jmap:mail': primaryAccountId,
			'urn:ietf:params:jmap:calendars': primaryAccountId,
			'urn:ietf:params:jmap:contacts': primaryAccountId
		},
		username: organizerEmail,
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:ietf:params:jmap:mail': {},
			'urn:ietf:params:jmap:calendars': {},
			'urn:ietf:params:jmap:contacts': {}
		},
		effectiveCapabilities: {
			features: {},
			apps: {
				calendar: true,
				contacts: true
			}
		}
	});
	const availabilityQuery: AvailabilityQuery = {
		personIds: ['9007199254740993123', null],
		windows: [{ start: '2026-06-15T09:00:00-07:00', end: '2026-06-15T17:00:00-07:00' }],
		timeZone: 'America/Los_Angeles',
		durationMinutes: 30
	};
	const actorBinding = { accountId: primaryAccountId, username: organizerEmail };

	it('readCalendarAvailability uses the primary calendar account and delegates with signal and guard', async () => {
		const calendar = await import('./calendar');
		const session = makeSession();
		const controller = new AbortController();
		const stillCurrent = vi.fn(() => true);
		const availability: AvailabilityResult = {
			accountId: primaryAccountId,
			durationMinutes: 30,
			windows: [{
				...availabilityQuery.windows[0],
				people: [
					{ index: 0, state: 'known', busy: [] },
					{
						index: 1,
						state: 'known',
						busy: [{ start: '2026-06-15T16:00:00-07:00', end: '2026-06-15T17:00:00-07:00' }]
					},
					{ index: 2, state: 'unknown' }
				]
			}],
			slots: []
		};
		vi.mocked(client.loadSession).mockResolvedValueOnce(session);
		vi.mocked(client.calendarEventQueryAvailability).mockResolvedValueOnce(availability);

		await expect(
			calendar.readCalendarAvailability(availabilityQuery, controller.signal, stillCurrent, actorBinding)
		).resolves.toEqual(availability);

		expect(client.loadSession).toHaveBeenCalledWith({
			fresh: true,
			signal: controller.signal,
			stillCurrent
		});
		expect(client.calendarEventQueryAvailability).toHaveBeenCalledWith(
			primaryAccountId,
			availabilityQuery,
			controller.signal,
			stillCurrent
		);
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it('readCalendarAvailability rejects an unavailable primary calendar account', async () => {
		const calendar = await import('./calendar');
		const session = makeSession({
			primaryAccounts: {
				'urn:ietf:params:jmap:mail': primaryAccountId,
				'urn:ietf:params:jmap:contacts': primaryAccountId
			}
		});
		vi.mocked(client.loadSession).mockResolvedValueOnce(session);

		await expect(
			calendar.readCalendarAvailability(availabilityQuery, undefined, undefined, actorBinding)
		).rejects.toThrow();

		expect(client.calendarEventQueryAvailability).not.toHaveBeenCalled();
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it('readCalendarAvailability rejects a session that becomes stale while loading', async () => {
		const calendar = await import('./calendar');
		let releaseSession!: (session: Session) => void;
		vi.mocked(client.loadSession).mockImplementationOnce(
			() => new Promise<Session>((resolve) => { releaseSession = resolve; })
		);
		let current = true;
		const stillCurrent = vi.fn(() => current);
		const pending = calendar.readCalendarAvailability(
			availabilityQuery,
			undefined,
			stillCurrent,
			actorBinding
		);
		await vi.waitFor(() => expect(client.loadSession).toHaveBeenCalledTimes(1));
		current = false;
		releaseSession(makeSession());

		await expect(pending).rejects.toThrow();

		expect(client.calendarEventQueryAvailability).not.toHaveBeenCalled();
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it('searchCalendarPeople uses matching primary accounts and delegates explicit GAL search with signal and guard', async () => {
		const calendar = await import('./calendar');
		const session = makeSession();
		const controller = new AbortController();
		const stillCurrent = vi.fn(() => true);
		const people: DirectoryPeople = [];
		vi.mocked(client.loadSession).mockResolvedValueOnce(session);
		vi.mocked(client.calendarDirectorySearch).mockResolvedValueOnce(people);

		await expect(
			calendar.searchCalendarPeople(
				'Peer 923',
				controller.signal,
				stillCurrent,
				actorBinding
			)
		).resolves.toEqual(people);

		expect(client.loadSession).toHaveBeenCalledWith({
			fresh: true,
			signal: controller.signal,
			stillCurrent
		});
		expect(client.calendarDirectorySearch).toHaveBeenCalledWith(
			primaryAccountId,
			'Peer 923',
			controller.signal,
			stillCurrent
		);
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it('searchCalendarPeople rejects an unavailable contacts primary account', async () => {
		const calendar = await import('./calendar');
		const session = makeSession({
			primaryAccounts: {
				'urn:ietf:params:jmap:mail': primaryAccountId,
				'urn:ietf:params:jmap:calendars': primaryAccountId
			}
		});
		vi.mocked(client.loadSession).mockResolvedValueOnce(session);

		await expect(
			calendar.searchCalendarPeople('Peer 923', undefined, undefined, actorBinding)
		).rejects.toThrow();

		expect(client.calendarDirectorySearch).not.toHaveBeenCalled();
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it('searchCalendarPeople rejects mismatched primary calendar and contacts accounts', async () => {
		const calendar = await import('./calendar');
		const session = makeSession({
			primaryAccounts: {
				'urn:ietf:params:jmap:mail': primaryAccountId,
				'urn:ietf:params:jmap:calendars': primaryAccountId,
				'urn:ietf:params:jmap:contacts': delegatedAccountId
			}
		});
		vi.mocked(client.loadSession).mockResolvedValueOnce(session);

		await expect(
			calendar.searchCalendarPeople('Peer 923', undefined, undefined, actorBinding)
		).rejects.toThrow();

		expect(client.calendarDirectorySearch).not.toHaveBeenCalled();
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it('searchCalendarPeople rejects a session that becomes stale while loading', async () => {
		const calendar = await import('./calendar');
		let releaseSession!: (session: Session) => void;
		vi.mocked(client.loadSession).mockImplementationOnce(
			() => new Promise<Session>((resolve) => { releaseSession = resolve; })
		);
		let current = true;
		const stillCurrent = vi.fn(() => current);
		const pending = calendar.searchCalendarPeople(
			'Peer 923',
			undefined,
			stillCurrent,
			actorBinding
		);
		await vi.waitFor(() => expect(client.loadSession).toHaveBeenCalledTimes(1));
		current = false;
		releaseSession(makeSession());

		await expect(pending).rejects.toThrow();

		expect(client.calendarDirectorySearch).not.toHaveBeenCalled();
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});

	it.each([
		'changed user', 'changed primary', 'changed mail primary', 'missing username', 'missing grants',
		'mismatched contacts', 'missing contacts capability', 'missing calendar capability',
		'calendar absent', 'calendar off', 'contacts absent', 'contacts off'
	])('stops both scheduling reads before dispatch on %s', async (condition) => {
		const calendar = await import('./calendar');
		const session: Session = makeSession();
		if (!session.effectiveCapabilities) throw new Error('Missing fixture');
		const apps = session.effectiveCapabilities.apps;
		const caps = session.accounts[primaryAccountId].accountCapabilities;
		if (!caps) throw new Error('Missing capabilities');
		const primary = session.primaryAccounts;
		switch (condition) {
			case 'changed user': session.username = 'second.actor@example.test'; break;
			case 'changed primary':
				session.accounts[delegatedAccountId].isPersonal = true;
				for (const key of Object.keys(primary)) primary[key] = delegatedAccountId;
				break;
			case 'changed mail primary':
				session.accounts[delegatedAccountId].isPersonal = true;
				primary['urn:ietf:params:jmap:mail'] = delegatedAccountId;
				break;
			case 'missing username': session.username = ''; break;
			case 'missing grants': delete session.effectiveCapabilities; break;
			case 'mismatched contacts': primary['urn:ietf:params:jmap:contacts'] = delegatedAccountId; break;
			case 'missing contacts capability': delete caps['urn:ietf:params:jmap:contacts']; break;
			case 'missing calendar capability': delete caps['urn:ietf:params:jmap:calendars']; break;
			case 'calendar absent': delete apps.calendar; break;
			case 'calendar off': apps.calendar = false; break;
			case 'contacts absent': delete apps.contacts; break;
			case 'contacts off': apps.contacts = false; break;
			default: throw new Error('Unknown test case');
		}
		const { signal } = new AbortController();
		const current = () => true;
		vi.mocked(client.loadSession).mockResolvedValueOnce(session).mockResolvedValueOnce(session);
		await expect(
			calendar.readCalendarAvailability(availabilityQuery, signal, current, actorBinding)
		).rejects.toThrow();
		await expect(
			calendar.searchCalendarPeople('Peer 923', signal, current, actorBinding)
		).rejects.toThrow();
		expect(client.loadSession).toHaveBeenCalledTimes(2);
		expect(client.calendarEventQueryAvailability).not.toHaveBeenCalled();
		expect(client.calendarDirectorySearch).not.toHaveBeenCalled();
		expect(client.calendarEventQueryFreeSlots).not.toHaveBeenCalled();
	});
});
