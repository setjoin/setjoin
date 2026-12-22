import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

// Mock the JMAP client so the store actions can be asserted against the right helpers.
vi.mock('$lib/jmap/client', () => ({
	loadSession: vi.fn(async () => ({})),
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
	calendarEventRsvpOnBehalf: vi.fn(async () => ({}))
}));

import * as client from '$lib/jmap/client';
import {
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
	identities,
	loadCalendars,
	loadIdentities,
	reset
} from './calendar';
import { calendarEvents } from './calendarEvents.svelte';

describe('calendar store — A3 actions', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		reset();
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
		await openSharedCalendar('alice@x.test');
		expect(client.calendarGetShared).toHaveBeenCalledWith('alice@x.test');
		expect(client.calendarEventGetShared).toHaveBeenCalledWith('alice@x.test');
		// The returned shared calendar is merged into the store, tagged read-only.
		const cals = get(calendars);
		expect(cals.some((c) => c.id === 'c9' && c.isReadOnly)).toBe(true);
		expect(calendarEvents.events.some((e) => e.id === 'e9' && e.isReadOnly)).toBe(true);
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
});
