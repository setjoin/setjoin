import { describe, it, expect, vi, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import CalendarApp from './CalendarApp.svelte';
import type { CalendarEvent } from '$lib/types/jmap';
import {
	calendars,
	importEvents,
	loadCalendars,
	loadIdentities,
	createEvent,
	deleteEvent,
	proposeNewTime,
	readCalendarEvent,
	rsvpEvent,
	toggleCalendarVisibility,
	updateEvent,
	updateOccurrence,
	findFreeSlots,
	openSharedCalendar,
	listResources
} from '$lib/stores/calendar';
import { selectedDate, viewMode } from '$lib/stores/calendar';
import { fetchTasks } from '$lib/stores/tasks';
import { calendarEvents } from '$lib/stores/calendarEvents.svelte';
import { createMeeting, MeetError } from '$lib/meet/api';
import { user } from '$lib/stores/auth';
import { localeCode, setLocale } from '$lib/i18n';
import { jmapSession } from '$lib/stores/session';
import { getWebmailSyncCoordinator, resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';

vi.mock('$lib/meet/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
	return { ...actual, createMeeting: vi.fn() };
});

function mockStore<T>(initial: T) {
	let val = initial;
	const subs = new Set<(v: T) => void>();
	return {
		subscribe: vi.fn((cb: (v: T) => void) => { cb(val); subs.add(cb); return () => subs.delete(cb); }),
		set: vi.fn((v: T) => { val = v; for (const cb of subs) cb(v); }),
		update: vi.fn(),
	};
}

vi.mock('$lib/stores/calendar', () => ({
	calendars: mockStore([{id:'cal1', name:'Personal', color:'#4A90D9'}]),
	selectedDate: mockStore(new Date('2026-06-15')),
	selectedCalendarIds: mockStore(['cal1']),
	viewMode: mockStore('month'),
	visibleCalendarIds: mockStore(['cal1']),
	identities: mockStore([]),
	sharedOwners: mockStore([]),
	loadCalendars: vi.fn(),
	importEvents: vi.fn(),
	createEvent: vi.fn(),
	updateEvent: vi.fn(),
	deleteEvent: vi.fn(),
	rsvpEvent: vi.fn(),
	proposeNewTime: vi.fn(async () => ({})),
	readCalendarEvent: vi.fn(),
	toggleCalendarVisibility: vi.fn(),
	getViewRange: vi.fn(() => ({ start: new Date('2026-06-01'), end: new Date('2026-07-01') })),
	findFreeSlots: vi.fn(async () => []),
	loadIdentities: vi.fn(),
	openSharedCalendar: vi.fn(async () => []),
	shareCalendar: vi.fn(async () => {}),
	revokeShare: vi.fn(async () => {}),
	loadShares: vi.fn(async () => []),
	listDelegations: vi.fn(async () => []),
	rsvpOnBehalf: vi.fn(async () => ({})),
	updateOccurrence: vi.fn(async () => ({ ok: true })),
	listResources: vi.fn(async () => []),
	sendMeetingUpdate: vi.fn(async () => ({ sequence: 1 })),
	readCalendarAvailability: vi.fn(async () => ({ accountId: '93', durationMinutes: 30, windows: [], slots: [] })),
	searchCalendarPeople: vi.fn(async () => []),
}));

// The events bag is a rune-class store (CalendarEventsStore); the mock is a plain
// object with the same surface — tests assign `calendarEvents.events` before render.
vi.mock('$lib/stores/calendarEvents.svelte', () => ({
	calendarEvents: {
		events: [],
		loading: false,
		load: vi.fn(async () => {}),
		reload: vi.fn(async () => {}),
		patchEventTimes: vi.fn(),
		mergeShared: vi.fn(),
		reset: vi.fn(),
	},
}));

// QoL #16 — task-due feed into the calendar grid.
vi.mock('$lib/stores/tasks', () => ({
	fetchTasks: vi.fn(async () => []),
	priorityColor: (p: number) => (p >= 9 ? 'var(--danger-fg)' : p >= 5 ? 'var(--warning-fg)' : 'var(--success-fg)'),
}));

vi.mock('$lib/jmap/websocket', () => ({
	connect: vi.fn(),
	disconnect: vi.fn(),
	subscribe: vi.fn(() => () => {}),
}));

// Webcal/ICS subscribe (WAVE-5 #10) — a real forCalendar() over a
// test-controlled `subscriptions` array (mirrors the real store's field), so
// each test can preset "this calendar is subscribed" without a network call.
// vi.hoisted: vi.mock factories are hoisted above all imports/consts, so the
// mock object referenced inside must be created through vi.hoisted (a plain
// top-level const would throw "Cannot access before initialization").
import type { CalendarSubscription } from '$lib/stores/calendarSubscriptions.svelte';
const calendarSubscriptionsMock = vi.hoisted(() => ({
	subscriptions: [] as CalendarSubscription[],
	loaded: false,
	forCalendar(this: { subscriptions: CalendarSubscription[] }, calendarId: string) {
		return this.subscriptions.find((s) => s.calendarId === calendarId);
	},
	load: vi.fn(async () => {}),
	subscribe: vi.fn(async (url: string, name?: string) => ({
		id: 99, calendarId: 'cal-new', calendarName: name ?? 'Subscribed calendar',
		url, lastFetchAt: null, lastStatus: 'pending' as const, lastError: null, refreshIntervalMinutes: 15
	})),
	unsubscribe: vi.fn(async () => {}),
	reset: vi.fn(),
}));
vi.mock('$lib/stores/calendarSubscriptions.svelte', () => ({
	calendarSubscriptions: calendarSubscriptionsMock,
	formatSyncedAgo: (v: string | null) => (v ? 'Updated 2h ago' : 'Not synced yet'),
}));

describe('CalendarApp', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		const previousUser = get(user);
		user.set({ email: 'a@b.com', isAdmin: false, hasMailbox: true, userId: 14 });
		vi.mocked(importEvents).mockReset();
		vi.mocked(loadCalendars).mockReset();
		vi.mocked(fetchTasks).mockResolvedValue([]);
		viewMode.set('month');
		calendars.set([{ id: 'cal1', name: 'Personal', color: '#4A90D9' }]);
		selectedDate.set(new Date(2026, 5, 15));
		calendarEvents.events = [];
		calendarSubscriptionsMock.subscriptions = [];
		jmapSession.set({
			username: 'a@b.com',
			primaryAccounts: { 'urn:ietf:params:jmap:calendars': '93', 'urn:ietf:params:jmap:mail': '93' },
			accounts: {
				'93': { name: 'a@b.com', isPersonal: true, accountCapabilities: { 'urn:ietf:params:jmap:calendars': {} } },
				'9': { name: 'delegated@example.test', isPersonal: false, accountCapabilities: {} }
			},
			effectiveCapabilities: {
				apps: { calendar: true, meet: true },
				features: {}
			}
		} as never);
		return () => {
			user.set(previousUser);
			setLocale('en');
		};
	});

	it('keeps Import inert until the mounted view has a writable calendar', async () => {
		const pending = Promise.withResolvers<void>();
		vi.mocked(loadCalendars).mockReturnValueOnce(pending.promise);
		const readOnly = { id: 'feed', name: 'Feed', isReadOnly: true };
		// A previously displayed calendar must not unlock a new view before its load.
		const { unmount } = render(CalendarApp);
		const open = screen.getByRole('button', { name: 'Import' });
		try {
			expect(loadCalendars).toHaveBeenCalledOnce();
			expect(open).toBeDisabled();
			await fireEvent.click(open);
			expect(screen.queryByRole('dialog', { name: 'Import calendar (.ics)' })).toBeNull();

			calendars.set([readOnly]);
			pending.resolve();
			await waitFor(() => expect(loadIdentities).toHaveBeenCalledOnce());
			expect(open).toBeDisabled();

			calendars.set([readOnly, { id: 'work', name: 'Work' }, { id: 'home', name: 'Home' }]);
			await waitFor(() => expect(open).toBeEnabled());
			await fireEvent.click(open);
			const target = screen.getByRole('combobox', { name: 'Into calendar' });
			expect(target).toHaveValue('work');
			expect(screen.queryByRole('option', { name: 'Feed' })).toBeNull();
			await fireEvent.change(target, { target: { value: 'home' } });
			expect(target).toHaveValue('home');
		} finally {
			pending.resolve();
			unmount();
		}
	});

	describe('ICS import', () => {
		const work = { id: 'work', name: 'Work' };
		const home = { id: 'home', name: 'Home' };

		async function prepareImport(read: () => Promise<string>) {
			calendars.set([work, home]);
			const view = render(CalendarApp);
			const open = screen.getByRole('button', { name: 'Import' });
			await waitFor(() => expect(open).toBeEnabled());
			await fireEvent.click(open);
			const dialog = within(screen.getByRole('dialog', { name: 'Import calendar (.ics)' }));
			const file = new File(['calendar data'], 'sample.ics');
			Object.defineProperty(file, 'text', { value: read });
			const input = dialog.getByLabelText('ICS file');
			await fireEvent.change(input, { target: { files: [file] } });
			const target = dialog.getByLabelText('Into calendar');
			await fireEvent.change(target, { target: { value: home.id } });
			const strategy = dialog.getByLabelText('On conflict');
			await fireEvent.change(strategy, { target: { value: 'rename' } });
			return {
				...view, dialog, input, target, strategy,
				submit: dialog.getByRole('button', { name: 'Import' }),
				form: input.closest('form')!
			};
		}

		it.each(['initial', 'latest'])('gates import on the newest overlapping list when %s resolves first', async (first) => {
			const initial = Promise.withResolvers<void>();
			const latest = Promise.withResolvers<void>();
			vi.mocked(loadCalendars).mockReturnValueOnce(initial.promise).mockReturnValueOnce(latest.promise);
			render(CalendarApp);
			const open = screen.getByRole('button', { name: 'Import' });
			try {
				await fireEvent.click(screen.getByRole('button', { name: 'Subscribe to calendar' }));
				await fireEvent.input(screen.getByLabelText('Calendar URL'), { target: { value: 'webcal://example.test/work.ics' } });
				await fireEvent.click(screen.getByRole('button', { name: 'Subscribe' }));
				await waitFor(() => expect(loadCalendars).toHaveBeenCalledTimes(2));
				if (first === 'initial') {
					initial.resolve();
					await waitFor(() => expect(loadIdentities).toHaveBeenCalledOnce());
					expect(open).toBeDisabled();
				}
				calendars.set([work]);
				latest.resolve();
				await waitFor(() => expect(open).toBeEnabled());
				if (first === 'latest') {
					initial.resolve();
					await waitFor(() => expect(loadIdentities).toHaveBeenCalledOnce());
				}
				await fireEvent.click(open);
				expect(screen.getByLabelText('Into calendar')).toHaveValue(work.id);
			} finally {
				initial.resolve();
				latest.resolve();
			}
		});

		it.each(['closed', 'unmounted'])('settles an already sent import once when %s', async (end) => {
			const result = Promise.withResolvers<{ imported: number; skipped: number }>();
			vi.mocked(importEvents).mockReturnValueOnce(result.promise);
			const { dialog, submit, unmount } = await prepareImport(async () => 'calendar data');
			try {
				await fireEvent.click(submit);
				await waitFor(() => expect(importEvents).toHaveBeenCalledOnce());
				vi.mocked(calendarEvents.load).mockClear();
				if (end === 'closed') {
					await fireEvent.click(dialog.getByText('Close', { exact: true }));
					expect(screen.getByRole('button', { name: 'Import' })).toBeDisabled();
				} else {
					unmount();
				}
				result.resolve({ imported: 1, skipped: 0 });
				await result.promise;
				await tick();
				if (end === 'closed') {
					const open = screen.getByRole('button', { name: 'Import' });
					await waitFor(() => expect(open).toBeEnabled());
					expect(calendarEvents.load).toHaveBeenCalledOnce();
					await fireEvent.click(open);
					expect(screen.queryByText('1 imported, 0 skipped.')).toBeNull();
				} else {
					expect(calendarEvents.load).not.toHaveBeenCalled();
				}
				expect(importEvents).toHaveBeenCalledOnce();
			} finally {
				result.resolve({ imported: 1, skipped: 0 });
			}
		});

		it('uses the chosen target once and displays the returned counts', async () => {
			const read = Promise.withResolvers<string>();
			const result = Promise.withResolvers<{ imported: number; skipped: number }>();
			const refresh = Promise.withResolvers<void>();
			vi.mocked(importEvents).mockReturnValueOnce(result.promise);
			const { dialog, input, target, strategy, submit, form } = await prepareImport(() => read.promise);
			try {
				calendars.set([home, work]);
				await fireEvent.click(submit);
				expect(target).toBeDisabled();
				expect(strategy).toBeDisabled();
				expect(input).toBeDisabled();
				await fireEvent.submit(form);
				read.resolve('calendar data');
				await waitFor(() => expect(importEvents).toHaveBeenCalledWith(home.id, 'calendar data', 'rename'));
				expect(submit).toBeDisabled();
				await fireEvent.submit(form);
				vi.mocked(calendarEvents.load).mockReturnValueOnce(refresh.promise);
				result.resolve({ imported: 3, skipped: 1 });
				expect(await dialog.findByText('3 imported, 1 skipped.')).toBeVisible();
				expect(submit).toBeDisabled();
				await fireEvent.submit(form);
				refresh.resolve();
				await waitFor(() => expect(submit).toBeEnabled());
				expect(importEvents).toHaveBeenCalledOnce();
			} finally {
				read.resolve('calendar data');
				result.resolve({ imported: 3, skipped: 1 });
				refresh.resolve();
			}
		});

		it('keeps the chosen calendar available for a user retry after a failed read', async () => {
			const read = vi.fn().mockRejectedValueOnce(new Error('File read failed')).mockResolvedValueOnce('data');
			const { dialog, target, submit } = await prepareImport(read);
			await fireEvent.click(submit);
			expect(await dialog.findByText('File read failed')).toBeVisible();
			expect(importEvents).not.toHaveBeenCalled();
			expect(target).toHaveValue(home.id);
			vi.mocked(importEvents).mockResolvedValueOnce({ imported: 1, skipped: 0 });
			await fireEvent.click(submit);
			expect(await dialog.findByText('1 imported, 0 skipped.')).toBeVisible();
			expect(importEvents).toHaveBeenCalledOnce();
			expect(importEvents).toHaveBeenCalledWith(home.id, 'data', 'rename');
		});

		it('rejects form submission if the chosen calendar has become read-only', async () => {
			const read = vi.fn(async () => 'calendar data');
			const { dialog, submit, form } = await prepareImport(read);
			calendars.set([work, { ...home, isReadOnly: true }]);
			await waitFor(() => expect(submit).toBeDisabled());
			await fireEvent.submit(form);
			expect(dialog.getByText('Choose a calendar to import into.')).toBeVisible();
			expect(read).not.toHaveBeenCalled();
			expect(importEvents).not.toHaveBeenCalled();
		});

		it.each(['removed', 'closed', 'unmounted'])('does not submit after the file read if %s', async (end) => {
			const pending = Promise.withResolvers<string>();
			const read = vi.fn(() => pending.promise);
			const { dialog, submit, unmount } = await prepareImport(read);
			try {
				await fireEvent.click(submit);
				expect(read).toHaveBeenCalledOnce();
				if (end === 'removed') calendars.set([work]);
				if (end === 'closed') await fireEvent.click(dialog.getByText('Close', { exact: true }));
				if (end === 'unmounted') unmount();
				pending.resolve('calendar data');
				await pending.promise;
				await tick();
				if (end === 'removed') {
					expect(dialog.getByText('Choose a calendar to import into.')).toBeVisible();
					expect(submit).toBeDisabled();
				}
				expect(importEvents).not.toHaveBeenCalled();
			} finally {
				pending.resolve('calendar data');
			}
		});
	});

	it('renders the calendar-app root element', () => {
		const { container } = render(CalendarApp);
		const root = container.querySelector('.calendar-app');
		expect(root).toBeTruthy();
	});

	it('renders the pim topbar title "Calendar"', () => {
		render(CalendarApp);
		const title = screen.getByText('Calendar');
		expect(title).toBeTruthy();
		expect(title.classList.contains('pim-topbar__title')).toBe(true);
	});

	it('renders month grid with clickable cells', async () => {
		const { container } = render(CalendarApp);
		await vi.waitFor(() => {
			const cells = container.querySelectorAll('.month-cell');
			expect(cells.length).toBeGreaterThan(0);
		});
		// Month cells should be keyboard-accessible
		const firstCell = container.querySelector('.month-cell') as HTMLElement;
		expect(firstCell.getAttribute('role')).toBe('button');
		expect(firstCell.getAttribute('tabindex')).toBe('0');
	});

	it('renders a task-pill on the day the task is due, and only that day', async () => {
		vi.mocked(fetchTasks).mockResolvedValue([
			{
				id: 't1',
				title: 'File report',
				status: 'needs-action',
				priority: 9,
				dueAt: '2026-06-15T12:00:00Z'
			} as import('$lib/types/jmap').Task
		]);
		const { container } = render(CalendarApp);
		await vi.waitFor(() => {
			expect(container.querySelectorAll('.month-cell').length).toBeGreaterThan(0);
			expect(container.querySelectorAll('.task-pill').length).toBe(1);
		});
		const pills = container.querySelectorAll('.task-pill');
		expect(pills[0].textContent).toContain('File report');
	});

	it('month cell responds to Space key (not only Enter)', async () => {
		const { container } = render(CalendarApp);
		await vi.waitFor(() => {
			expect(container.querySelectorAll('.month-cell').length).toBeGreaterThan(0);
		});
		const firstCell = container.querySelector('.month-cell') as HTMLElement;
		// A keydown handler (not deprecated keypress) must be present and handle Space.
		await fireEvent.keyDown(firstCell, { key: ' ' });
		await waitFor(() => {
			// The create dialog is open only when its Title input is rendered.
			expect(screen.getByLabelText('Title')).toBeTruthy();
		});
	});

	it('clicking Create in the event dialog calls createEvent', async () => {
		render(CalendarApp);
		// Open the create dialog via the New event button
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => {
			expect(screen.getByLabelText('Title')).toBeTruthy();
		});
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Test Event' } });
		// Click the primary Create button in the dialog footer
		const createBtn = screen.getByText('Create').closest('button')!;
		await fireEvent.click(createBtn);
		await waitFor(() => {
			expect(createEvent).toHaveBeenCalled();
		});
	});

	it('Meet B1 Task 16: checking "Add setjoin Meet" on a new event creates a bound meeting after the event saves', async () => {
		vi.mocked(createEvent).mockResolvedValue({ created: { k1: '777' } } as unknown as Awaited<ReturnType<typeof createEvent>>);
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Standup' } });
		await fireEvent.click(screen.getByLabelText('Add setjoin Meet'));
		await fireEvent.click(screen.getByText('Create').closest('button')!);
		await waitFor(() => expect(createEvent).toHaveBeenCalled());
		await waitFor(() =>
			expect(createMeeting).toHaveBeenCalledWith(expect.objectContaining({ title: 'Standup', calendarEventId: 777 })),
		);
	});

	it('clicking Find slots in the scheduling dialog calls findFreeSlots', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('Find a time').closest('button')!);
		await waitFor(() => {
			expect(screen.getByLabelText('Attendees (emails)')).toBeTruthy();
		});
		await fireEvent.input(screen.getByLabelText('Attendees (emails)'), { target: { value: 'a@b.com' } });
		const findBtn = screen.getByText('Find slots').closest('button')!;
		await fireEvent.click(findBtn);
		await waitFor(() => {
			expect(findFreeSlots).toHaveBeenCalledWith(expect.objectContaining({
				userIds: ['93'],
				start: new Date(2026, 5, 15, 9).toISOString(),
				end: new Date(2026, 5, 15, 17).toISOString(),
			}));
		});
	});

	// QoL #19 — scheduling assistant conflict ranking.
	it('renders a conflict badge when findFreeSlots returns a slot with conflictCount > 0', async () => {
		vi.mocked(findFreeSlots).mockResolvedValueOnce([
			{
				start: new Date(2026, 5, 15, 10).toISOString(),
				end: new Date(2026, 5, 15, 10, 30).toISOString(),
				score: 42,
				contiguousFreeMinutes: 30,
				conflictCount: 1
			}
		]);
		render(CalendarApp);
		await fireEvent.click(screen.getByText('Find a time').closest('button')!);
		await waitFor(() => {
			expect(screen.getByLabelText('Attendees (emails)')).toBeTruthy();
		});
		await fireEvent.input(screen.getByLabelText('Attendees (emails)'), { target: { value: 'a@b.com' } });
		await fireEvent.click(screen.getByText('Find slots').closest('button')!);
		await waitFor(() => {
			expect(document.querySelector('.slot-conflict')).toBeTruthy();
			expect(screen.getByRole('dialog')).toHaveTextContent(Intl.DateTimeFormat().resolvedOptions().timeZone);
		});
	});

	describe('directory participant availability (#923)', () => {
		async function enabledDirectoryMocks() {
			jmapSession.set({
				username: 'a@b.com',
				apiUrl: '/jmap',
				downloadUrl: '/download',
				uploadUrl: '/upload',
				eventSourceUrl: '/events',
				state: 'fixture',
				capabilities: {},
				primaryAccounts: {
					'urn:ietf:params:jmap:mail': '93',
					'urn:ietf:params:jmap:calendars': '93',
					'urn:ietf:params:jmap:contacts': '93'
				},
				accounts: {
					'93': {
						name: 'a@b.com',
						isPersonal: true,
						accountCapabilities: {
							'urn:ietf:params:jmap:calendars': {},
							'urn:ietf:params:jmap:contacts': {}
						}
					}
				},
				effectiveCapabilities: {
					apps: { calendar: true, meet: true, contacts: true },
					features: {}
				}
			});
			const store = await import('$lib/stores/calendar');
			return {
				availability: vi.mocked(store.readCalendarAvailability).mockReset(),
				search: vi.mocked(store.searchCalendarPeople).mockReset()
			};
		}

		it('selects a directory person by card ID and checks the proposed window', async () => {
			const day15Start = new Date(2026, 5, 15, 9).toISOString();
			const day15End = new Date(2026, 5, 15, 17).toISOString();
			const { availability, search } = await enabledDirectoryMocks();
			search.mockResolvedValueOnce([{
				id: '41',
				displayName: 'Riley Chen',
				email: 'riley.chen@example.test',
				addresses: [{ email: 'riley.chen@example.test', type: 'primary', isPrimary: true }]
			}]);
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: day15Start,
					end: day15End,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] }
					]
				}],
				slots: [{
					windowIndex: 0,
					start: new Date(2026, 5, 15, 10).toISOString(),
					end: new Date(2026, 5, 15, 10, 30).toISOString(),
					score: 80,
					contiguousFreeMinutes: 120,
					conflictCount: 0
				}]
			});
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			expect(search).not.toHaveBeenCalled();
			await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: 'Riley' } });
			await waitFor(() => expect(search).toHaveBeenCalled());
			expect(search.mock.calls[0]?.[0]).toBe('Riley');
			await fireEvent.click(await lookup.findByText(/Riley Chen/));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByRole('button', { name: /10:00.*10:30/ })).toBeVisible();
			const query = availability.mock.calls[0]?.[0];
			expect(availability.mock.calls[0]?.[3]).toEqual({ accountId: '93', username: 'a@b.com' });
			expect(query).toEqual({
				personIds: ['41'],
				windows: [{ start: day15Start, end: day15End }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
		});

		it('sends one null for an unresolved required entry and treats verified unknown as not free', async () => {
			const day15Start = new Date(2026, 5, 15, 9).toISOString();
			const day15End = new Date(2026, 5, 15, 17).toISOString();
			const { availability, search } = await enabledDirectoryMocks();
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: day15Start,
					end: day15End,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'unknown' }
					]
				}],
				slots: []
			});
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
			await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), { target: { value: 'outside@example.test' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await tick();
			expect(search).not.toHaveBeenCalled();
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await waitFor(() => expect(availability).toHaveBeenCalled());
			expect(availability.mock.calls[0]?.[0]?.personIds).toEqual([null]);
			expect(availability.mock.calls[0]?.[0]).toEqual({
				personIds: [null],
				windows: [{ start: day15Start, end: day15End }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
			expect(await lookup.findByText(/^Unknown$/i)).toBeVisible();
			expect(lookup.queryByRole('button', { name: /score/i })).toBeNull();
			expect(lookup.getByLabelText('From')).toBeEnabled();
		});

		it('clears a prior slot before rechecking a changed proposed time with the same selected person', async () => {
			const day15Start = new Date(2026, 5, 15, 9).toISOString();
			const day15End = new Date(2026, 5, 15, 17).toISOString();
			const day16Start = new Date(2026, 5, 16, 9).toISOString();
			const day16End = new Date(2026, 5, 16, 17).toISOString();
			const { availability, search } = await enabledDirectoryMocks();
			search.mockResolvedValueOnce([{
				id: '41',
				displayName: 'Riley Chen',
				email: 'riley.chen@example.test',
				addresses: [{ email: 'riley.chen@example.test', type: 'primary', isPrimary: true }]
			}]);
			availability
				.mockResolvedValueOnce({
					accountId: '93',
					durationMinutes: 30,
					windows: [{
						start: day15Start,
						end: day15End,
						people: [
							{ index: 0, state: 'known', busy: [] },
							{ index: 1, state: 'known', busy: [] }
						]
					}],
					slots: [{
						windowIndex: 0,
						start: new Date(2026, 5, 15, 10).toISOString(),
						end: new Date(2026, 5, 15, 10, 30).toISOString(),
						score: 80,
						contiguousFreeMinutes: 120,
						conflictCount: 0
					}]
				})
				.mockResolvedValueOnce({
					accountId: '93',
					durationMinutes: 30,
					windows: [{
						start: day16Start,
						end: day16End,
						people: [
							{ index: 0, state: 'known', busy: [] },
							{ index: 1, state: 'known', busy: [] }
						]
					}],
					slots: [{
						windowIndex: 0,
						start: new Date(2026, 5, 16, 11).toISOString(),
						end: new Date(2026, 5, 16, 11, 30).toISOString(),
						score: 78,
						contiguousFreeMinutes: 120,
						conflictCount: 0
					}]
				});
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: 'Riley' } });
			await fireEvent.click(await lookup.findByText(/Riley Chen/));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByRole('button', { name: /10:00.*10:30/ })).toBeVisible();
			expect(availability.mock.calls[0]?.[0]).toEqual({
				personIds: ['41'],
				windows: [{ start: day15Start, end: day15End }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-16T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-16T17:00' } });
			expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByRole('button', { name: /11:00.*11:30/ })).toBeVisible();
			expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
			const query = availability.mock.calls[1]?.[0];
			expect(availability.mock.calls[1]?.[3]).toEqual({ accountId: '93', username: 'a@b.com' });
			expect(query).toEqual({
				personIds: ['41'],
				windows: [{ start: day16Start, end: day16End }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
		});

		type DirectoryMocks = Awaited<ReturnType<typeof enabledDirectoryMocks>>;
		const rosterDayStart = new Date(2026, 5, 15, 9).toISOString();
		const rosterDayEnd = new Date(2026, 5, 15, 17).toISOString();
		const rosterSlotStart = new Date(2026, 5, 15, 10).toISOString();
		const rosterSlotEnd = new Date(2026, 5, 15, 10, 30).toISOString();

		function draftDetails() {
			const value = (label: string) => (screen.getByLabelText(label) as HTMLInputElement).value;
			return {
				title: value('Title'),
				location: value('Location'),
				attendees: value('Attendees (comma-separated emails)'),
				startDate: value('Start date'),
				startTime: value('Start time'),
				endTime: value('End time')
			};
		}

		function expectRecheckRequest(availability: DirectoryMocks['availability']) {
			expect(availability.mock.calls[1]?.[0]).toEqual({
				personIds: ['41', '42'],
				windows: [{ start: rosterSlotStart, end: rosterSlotEnd }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
		}

		async function openMultiPersonEditor(
			availability: DirectoryMocks['availability'],
			search: DirectoryMocks['search']
		) {
			search
				.mockResolvedValueOnce([
					{
						id: '41',
						displayName: 'Riley Chen',
						email: 'riley.chen@example.test',
						addresses: [{ email: 'riley.chen@example.test', type: 'primary', isPrimary: true }]
					},
					{
						id: '42',
						displayName: 'Morgan Diaz',
						email: 'morgan.diaz@example.test',
						addresses: [{ email: 'morgan.diaz@example.test', type: 'primary', isPrimary: true }]
					}
				])
				.mockResolvedValueOnce([
					{
						id: '41',
						displayName: 'Riley Chen',
						email: 'riley.chen@example.test',
						addresses: [{ email: 'riley.chen@example.test', type: 'primary', isPrimary: true }]
					},
					{
						id: '42',
						displayName: 'Morgan Diaz',
						email: 'morgan.diaz@example.test',
						addresses: [{ email: 'morgan.diaz@example.test', type: 'primary', isPrimary: true }]
					}
				]);
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots: [{
					windowIndex: 0,
					start: rosterSlotStart,
					end: rosterSlotEnd,
					score: 80,
					contiguousFreeMinutes: 120,
					conflictCount: 0
				}]
			});
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Quarterly planning' } });
			await fireEvent.input(screen.getByLabelText('Location'), { target: { value: 'Studio 3' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			for (const [query, name] of [['Riley', 'Riley Chen'], ['Morgan', 'Morgan Diaz']] as const) {
				await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: query } });
				await waitFor(() => expect(search).toHaveBeenCalledWith(
					query, expect.any(AbortSignal), expect.any(Function), { accountId: '93', username: 'a@b.com' }
				));
				await fireEvent.click(await lookup.findByText(name));
			}
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByRole('button', { name: /10:00.*10:30/ })).toBeVisible();
			return lookup;
		}

		it.each(['refused', 'malformed'] as const)(
			'keeps a 7-day directory page and retries a %s continuation only on demand',
			async (failure) => {
				const { availability, search } = await enabledDirectoryMocks();
				const lookup = await openMultiPersonEditor(availability, search);
				const firstDay = new Date(2032, 0, 12);
				const dayAt = (offset: number, hour: number) => new Date(firstDay.getFullYear(), firstDay.getMonth(), firstDay.getDate() + offset, hour);
				const localInput = (day: Date) =>
					new Date(day.getTime() - day.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
				const from = localInput(dayAt(0, 9));
				const to = localInput(dayAt(8, 17));
				const pageResponse = (
					query: Parameters<DirectoryMocks['availability']>[0]
				): Awaited<ReturnType<DirectoryMocks['availability']>> => ({
					accountId: '93',
					durationMinutes: query.durationMinutes,
					windows: query.windows.map((window) => ({
						start: window.start,
						end: window.end,
						people: [null, ...query.personIds].map((_, index) => ({ index, state: 'known' as const, busy: [] }))
					})),
					slots: query.windows.map((window, windowIndex) => ({
						windowIndex,
						start: window.start,
						end: new Date(Date.parse(window.start) + query.durationMinutes * 60000).toISOString(),
						score: 80,
						contiguousFreeMinutes: query.durationMinutes,
						conflictCount: 0
					}))
				});
				availability.mockImplementation(async (query) => pageResponse(query));
				await fireEvent.input(lookup.getByLabelText('From'), { target: { value: from } });
				await fireEvent.input(lookup.getByLabelText('To'), { target: { value: to } });
				await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
				const firstPage = availability.mock.calls[1]?.[0];
				if (!firstPage) throw new Error('expected a first-page request');
				expect(firstPage.personIds).toEqual(['41', '42']);
				expect(firstPage.durationMinutes).toBe(30);
				expect(firstPage.windows.map((window) => localInput(new Date(window.start)).slice(0, 10))).toEqual(
					[0, 1, 2, 3, 4, 5, 6].map((offset) => localInput(dayAt(offset, 0)).slice(0, 10))
				);
				const fullDay = firstPage.windows[1];
				if (!fullDay) throw new Error('expected a full-day window');
				const fullDayStart = new Date(fullDay.start);
				const fullDayEnd = new Date(fullDay.end);
				const localTimeAt = (offset: number, time: Date) =>
					new Date(dayAt(offset, time.getHours()).setMinutes(time.getMinutes())).toISOString();
				const nextPageQuery = {
					personIds: firstPage.personIds,
					windows: [
						{ start: localTimeAt(7, fullDayStart), end: localTimeAt(7, fullDayEnd) },
						{ start: localTimeAt(8, fullDayStart), end: localTimeAt(8, fullDayEnd) }
					],
					durationMinutes: firstPage.durationMinutes,
					timeZone: firstPage.timeZone
				};
				expect(await lookup.findByRole('button', { name: 'Check next dates' })).toBeVisible();
				const expectRosterAndRange = () => {
					const roster = within(lookup.getByRole('list', { name: 'Required people' }));
					expect(roster.getByRole('button', { name: 'Remove Riley Chen' })).toBeVisible();
					expect(roster.getByRole('button', { name: 'Remove Morgan Diaz' })).toBeVisible();
					expect((lookup.getByLabelText('From') as HTMLInputElement).value).toBe(from);
					expect((lookup.getByLabelText('To') as HTMLInputElement).value).toBe(to);
				};
				expectRosterAndRange();
				if (failure === 'refused') {
					availability.mockRejectedValueOnce(new Error('continuation refused'));
				} else {
					availability.mockImplementationOnce(async (query) => {
						const response = pageResponse(query);
						return {
							...response,
							accountId: '94',
							windows: response.windows.map((window) => ({
								...window,
								start: new Date(Date.parse(window.start) + 60_000).toISOString()
							}))
						};
					});
				}
				await fireEvent.click(lookup.getByRole('button', { name: 'Check next dates' }));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(3));
				expect(availability.mock.calls[2]?.[0]).toEqual(nextPageQuery);
				expect(availability.mock.calls[2]?.[3]).toEqual({ accountId: '93', username: 'a@b.com' });
				const alert = await lookup.findByRole('alert');
				expect(alert.textContent).toContain(
					failure === 'refused' ? 'Availability check failed. Try again.' : 'The availability response could not be verified'
				);
				const retry = within(alert).getByRole('button', { name: 'Retry' });
				expect(retry).toBeVisible();
				await tick();
				expect(availability).toHaveBeenCalledTimes(3);
				expectRosterAndRange();
				await fireEvent.click(retry);
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(4));
				expect(availability.mock.calls[3]?.[0]).toEqual(nextPageQuery);
				expect(availability.mock.calls[3]?.[3]).toEqual({ accountId: '93', username: 'a@b.com' });
				await waitFor(() => expect(lookup.queryByRole('button', { name: 'Check next dates' })).toBeNull());
				expect(availability).toHaveBeenCalledTimes(4);
				expect(lookup.queryByRole('alert')).toBeNull();
				expect(lookup.getByRole('heading', { name: 'Recommended times (2)' })).toBeVisible();
				expectRosterAndRange();
			}
		);

		it.each([
			['transient failure', 'Availability check failed. Try again.'],
			['malformed response', 'The availability response could not be verified']
		])('retries the first page after %s and keeps unknown limitation with known peers', async (variant, expectedError) => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			const firstQuery = availability.mock.calls[0]?.[0];
			expect(firstQuery?.personIds).toEqual(['41', '42']);
			if (variant === 'transient failure') {
				availability.mockRejectedValueOnce(new Error('temporary availability outage'));
			} else {
				availability.mockResolvedValueOnce({
					accountId: '93',
					durationMinutes: 15,
					windows: [{ start: rosterDayStart, end: rosterDayEnd, people: [] }],
					slots: []
				});
			}
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			const alert = await lookup.findByRole('alert');
			expect(alert.textContent).toContain(expectedError);
			const rosterBefore = lookup.getByRole('list', { name: 'Required people' });
			expect(within(rosterBefore).getByText('Riley Chen')).toBeVisible();
			expect(within(rosterBefore).getByText('Morgan Diaz')).toBeVisible();
			const busyEnd = new Date(2026, 5, 15, 10).toISOString();
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [{ start: rosterDayStart, end: busyEnd }] },
						{ index: 1, state: 'unknown' },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots: []
			});
			await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(availability).toHaveBeenCalledTimes(3));
			expect(availability.mock.calls[2]?.[0]).toEqual({
				personIds: ['41', '42'],
				windows: [{ start: rosterDayStart, end: rosterDayEnd }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
			expect(availability.mock.calls[2]?.[3]).toEqual({
				accountId: '93',
				username: 'a@b.com'
			});
			expect(await lookup.findByText('Times are hidden because availability is unknown for at least one person.')).toBeVisible();
			expect(lookup.queryByRole('alert')).toBeNull();
			expect(lookup.queryByRole('heading', { name: /Recommended times/ })).toBeNull();
			const people = lookup.getByRole('list', { name: 'People' });
			expect(within(people).getByText('Unknown')).toBeVisible();
			expect(within(people).getByText('Busy')).toBeVisible();
			expect(within(people).getByText('Free')).toBeVisible();
			expect(within(people).getByText(/^Busy:/)).toBeVisible();
			expect(within(people).getAllByText(/^Free:/)).toHaveLength(2);
			const rosterAfter = lookup.getByRole('list', { name: 'Required people' });
			expect(within(rosterAfter).getByRole('button', { name: 'Remove Riley Chen' })).toBeVisible();
			expect(within(rosterAfter).getByRole('button', { name: 'Remove Morgan Diaz' })).toBeVisible();
			expect(lookup.queryByText('No slots found during these working hours.')).toBeNull();
			expect(findFreeSlots).not.toHaveBeenCalled();
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		type DirectoryPeople = Awaited<ReturnType<DirectoryMocks['search']>>;

		it('ignores a late directory result after the query changes', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			let resolveStale: ((people: DirectoryPeople) => void) | undefined;
			search.mockImplementationOnce(() => new Promise<DirectoryPeople>((resolve) => {
				resolveStale = resolve;
			}));
			await fireEvent.input(lookup.getByLabelText('Search directory'), { target: { value: 'Riley' } });
			await waitFor(() => expect(search).toHaveBeenCalledTimes(3));
			expect(search.mock.calls[2]?.[0]).toBe('Riley');
			const currentPerson: DirectoryPeople = [{
				id: '42',
				displayName: 'Morgan Diaz',
				email: 'morgan.diaz@example.test',
				addresses: [{ email: 'morgan.diaz@example.test', type: 'primary', isPrimary: true }]
			}];
			search.mockResolvedValueOnce(currentPerson);
			await fireEvent.input(lookup.getByLabelText('Search directory'), { target: { value: 'Morgan' } });
			await waitFor(() => expect(search).toHaveBeenCalledTimes(4));
			expect(search.mock.calls[3]?.[0]).toBe('Morgan');
			expect(search.mock.calls[2]?.[1]?.aborted).toBe(true);
			const suggestions = await lookup.findByRole('list', { name: 'Directory suggestions' });
			expect(within(suggestions).getByText('Morgan Diaz')).toBeVisible();
			if (!resolveStale) throw new Error('expected a pending directory search');
			resolveStale([{
				id: '43',
				displayName: 'Taylor Brooks',
				email: 'taylor.brooks@example.test',
				addresses: [{ email: 'taylor.brooks@example.test', type: 'primary', isPrimary: true }]
			}]);
			await tick();
			const choices = lookup.getByRole('list', { name: 'Directory suggestions' });
			expect(within(choices).getAllByRole('button')).toHaveLength(1);
			expect(within(choices).getByText('Morgan Diaz')).toBeVisible();
			expect(within(choices).queryByText('Taylor Brooks')).toBeNull();
		});

		it('removes a selected directory person from the roster', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			expect(lookup.getByRole('button', { name: 'Remove Riley Chen' })).toBeVisible();
			await fireEvent.click(lookup.getByRole('button', { name: 'Remove Riley Chen' }));
			await tick();
			expect(lookup.queryByRole('button', { name: 'Remove Riley Chen' })).toBeNull();
			expect(lookup.getByRole('button', { name: 'Remove Morgan Diaz' })).toBeVisible();
		});

		it('ignores a late directory result after the scheduling dialog closes', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			let resolveStale: ((people: DirectoryPeople) => void) | undefined;
			search.mockImplementationOnce(() => new Promise<DirectoryPeople>((resolve) => {
				resolveStale = resolve;
			}));
			await fireEvent.input(lookup.getByLabelText('Search directory'), { target: { value: 'Riley' } });
			await waitFor(() => expect(search).toHaveBeenCalledTimes(3));
			await fireEvent.click(lookup.getByRole('button', { name: 'Cancel' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Find a meeting time' })).toBeNull());
			expect(search.mock.calls[2]?.[1]?.aborted).toBe(true);
			if (!resolveStale) throw new Error('expected a pending directory search');
			resolveStale([{
				id: '43',
				displayName: 'Taylor Brooks',
				email: 'taylor.brooks@example.test',
				addresses: [{ email: 'taylor.brooks@example.test', type: 'primary', isPrimary: true }]
			}]);
			await tick();
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const reopened = within(await screen.findByRole('dialog', { name: 'Find a meeting time' }));
			expect(reopened.queryByText('Taylor Brooks')).toBeNull();
		});

		it.each(['change the date criteria', 'remove a selected person', 'close the dialog'] as const)(
			'aborts an in-flight directory availability search and ignores its late reply when I %s',
			async (gesture) => {
				const { availability, search } = await enabledDirectoryMocks();
				const lookup = await openMultiPersonEditor(availability, search);
				const before = draftDetails();
				let resolveLate: ((value: RaceAvailabilityResult) => void) | undefined;
				availability.mockImplementationOnce(() => new Promise<RaceAvailabilityResult>((resolve) => {
					resolveLate = resolve;
				}));
				await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
				const signal = availability.mock.calls[1]?.[1];
				if (gesture === 'change the date criteria') {
					await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-16T09:00' } });
				} else if (gesture === 'remove a selected person') {
					await fireEvent.click(lookup.getByRole('button', { name: 'Remove Riley Chen' }));
				} else {
					await fireEvent.click(lookup.getByRole('button', { name: 'Cancel' }));
					await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Find a meeting time' })).toBeNull());
				}
				expect(signal?.aborted).toBe(true);
				expect(resolveLate).toBeDefined();
				resolveLate?.(raceSlotResult());
				await tick();
				expect(screen.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
				expect(draftDetails()).toEqual(before);
			}
		);

		it('removes an unresolved attendee from the roster and the availability request', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			search.mockResolvedValue([
				{
					id: '41',
					displayName: 'Riley Chen',
					email: 'riley.chen@example.test',
					addresses: [{ email: 'riley.chen@example.test', type: 'primary', isPrimary: true }]
				},
				{
					id: '42',
					displayName: 'Morgan Diaz',
					email: 'morgan.diaz@example.test',
					addresses: [{ email: 'morgan.diaz@example.test', type: 'primary', isPrimary: true }]
				}
			]);
			availability.mockResolvedValueOnce(raceSlotResult());
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
			await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), {
				target: { value: 'pending.guest@example.test' }
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			for (const [query, name] of [['Riley', 'Riley Chen'], ['Morgan', 'Morgan Diaz']] as const) {
				await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: query } });
				await waitFor(() => expect(search).toHaveBeenCalledWith(
					query, expect.any(AbortSignal), expect.any(Function), { accountId: '93', username: 'a@b.com' }
				));
				await fireEvent.click(await lookup.findByText(name));
			}
			expect(lookup.getByText('pending.guest@example.test')).toBeVisible();
			expect(lookup.getByText('Unresolved')).toBeVisible();
			await fireEvent.click(lookup.getByRole('button', { name: 'Remove pending.guest@example.test' }));
			expect(lookup.queryByText('pending.guest@example.test')).toBeNull();
			expect(lookup.getByText('Riley Chen')).toBeVisible();
			expect(lookup.getByText('Morgan Diaz')).toBeVisible();
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await waitFor(() => expect(availability).toHaveBeenCalledTimes(1));
			expect(availability.mock.calls[0]?.[0]).toEqual({
				personIds: ['41', '42'],
				windows: [{ start: rosterDayStart, end: rosterDayEnd }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
			expect(availability.mock.calls[0]?.[3]).toEqual({ accountId: '93', username: 'a@b.com' });
			expect(await lookup.findByRole('button', { name: /10:00.*10:30/ })).toBeVisible();
		});

		it('rechecks a recommended multi-person slot against one exact window and updates only the edited draft times', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			expect(availability.mock.calls[0]?.[0]).toEqual({
				personIds: ['41', '42'],
				windows: [{ start: rosterDayStart, end: rosterDayEnd }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterSlotStart,
					end: rosterSlotEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots: []
			});
			await fireEvent.click(lookup.getByRole('button', { name: /10:00.*10:30/ }));
			await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
			expectRecheckRequest(availability);
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Find a meeting time' })).toBeNull());
			expect(draftDetails()).toEqual({
				title: 'Quarterly planning',
				location: 'Studio 3',
				attendees: '',
				startDate: '2026-06-15',
				startTime: '10:00',
				endTime: '10:30'
			});
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it('keeps the edited draft and sends no invites when a multi-person attendee is busy during recheck', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			const before = draftDetails();
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterSlotStart,
					end: rosterSlotEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [{ start: rosterSlotStart, end: rosterSlotEnd }] },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots: []
			});
			await fireEvent.click(lookup.getByRole('button', { name: /10:00.*10:30/ }));
			await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
			expectRecheckRequest(availability);
			await waitFor(() => expect(lookup.getByRole('alert')).toBeVisible());
			expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
			expect(screen.getByRole('dialog', { name: 'Find a meeting time' })).toBeVisible();
			expect(draftDetails()).toEqual(before);
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it('suppresses recommendations and keeps the draft when a multi-person attendee is unknown during recheck', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			const before = draftDetails();
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterSlotStart,
					end: rosterSlotEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'unknown' }
					]
				}],
				slots: []
			});
			await fireEvent.click(lookup.getByRole('button', { name: /10:00.*10:30/ }));
			await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
			expectRecheckRequest(availability);
			await waitFor(() => expect(lookup.getByRole('alert')).toBeVisible());
			expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
			expect(lookup.getByText(/^Unknown$/i)).toBeVisible();
			expect(screen.getByRole('dialog', { name: 'Find a meeting time' })).toBeVisible();
			expect(draftDetails()).toEqual(before);
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it('keeps the edited draft and sends no invites when the recheck is revoked', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			const before = draftDetails();
			availability.mockRejectedValueOnce(new Error('forbidden'));
			await fireEvent.click(lookup.getByRole('button', { name: /10:00.*10:30/ }));
			await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
			expectRecheckRequest(availability);
			await waitFor(() => expect(lookup.getByRole('alert')).toBeVisible());
			expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
			expect(screen.getByRole('dialog', { name: 'Find a meeting time' })).toBeVisible();
			expect(lookup.getByRole('button', { name: 'Find slots' })).toBeEnabled();
			expect(lookup.getByRole('button', { name: 'Retry' })).toBeEnabled();
			expect(draftDetails()).toEqual(before);
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it('keeps a saved alias unresolved instead of reusing its directory person ID after directory activation is lost and restored', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			search.mockResolvedValueOnce([{
				id: '41',
				displayName: 'Riley Chen',
				email: 'riley.primary@example.test',
				addresses: [
					{ email: 'riley.primary@example.test', type: 'primary', isPrimary: true },
					{ email: 'riley.alias@example.test', type: 'alias', isPrimary: false }
				]
			}]);
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
			await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), {
				target: { value: 'riley.alias@example.test' }
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await tick();
			await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: 'Riley' } });
			await waitFor(() => expect(search).toHaveBeenCalled());
			await fireEvent.click(await lookup.findByText(/Riley Chen/));
			expect(lookup.getByText('Riley Chen')).toBeVisible();

			const prior = get(jmapSession);
			if (!prior) throw new Error('Missing calendar login');
			jmapSession.set({
				...prior,
				effectiveCapabilities: {
					apps: { calendar: true, meet: true, contacts: false },
					features: {}
				}
			});
			await tick();
			await waitFor(() => expect(lookup.queryByLabelText(/search/i)).toBeNull());

			jmapSession.set(prior);
			await tick();
			expect(await lookup.findByText('riley.alias@example.test')).toBeVisible();

			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'unknown' }
					]
				}],
				slots: []
			});
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await waitFor(() => expect(availability).toHaveBeenCalled());
			expect(availability.mock.calls[0]?.[0]).toEqual({
				personIds: [null],
				windows: [{ start: rosterDayStart, end: rosterDayEnd }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
			expect(await lookup.findByText(/^Unknown$/i)).toBeVisible();
		});

		it('withdraws recommendations and ignores a late recheck response when the personal mailbox scope is revoked', async () => {
			resetWebmailSyncRuntimeForTests();
			const coordinator = getWebmailSyncCoordinator('member');
			const { availability, search } = await enabledDirectoryMocks();
			type AvailabilityResult = Awaited<ReturnType<DirectoryMocks['availability']>>;
			let resolveLate: ((value: AvailabilityResult) => void) | undefined;
			try {
				const lookup = await openMultiPersonEditor(availability, search);
				const before = draftDetails();
				availability.mockImplementationOnce(() => new Promise<AvailabilityResult>((resolve) => {
					resolveLate = resolve;
				}));
				await fireEvent.click(lookup.getByRole('button', { name: /10:00.*10:30/ }));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
				expectRecheckRequest(availability);
				const revoked = coordinator.handleScopeRevoked({
					type: 'scope_revoked',
					scopeKind: 'mailbox',
					scopeId: '93'
				});
				await tick();
				expect(lookup.getByRole('alert')).toBeVisible();
				expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
				await revoked;
				const release = resolveLate;
				if (!release) throw new Error('expected a pending directory recheck');
				release({
					accountId: '93',
					durationMinutes: 30,
					windows: [{
						start: rosterSlotStart,
						end: rosterSlotEnd,
						people: [
							{ index: 0, state: 'known', busy: [] },
							{ index: 1, state: 'known', busy: [] },
							{ index: 2, state: 'known', busy: [] }
						]
					}],
					slots: [{
						windowIndex: 0,
						start: rosterSlotStart,
						end: rosterSlotEnd,
						score: 80,
						contiguousFreeMinutes: 120,
						conflictCount: 0
					}]
				});
				await tick();
				expect(lookup.getByRole('alert')).toBeVisible();
				expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
				expect(screen.getByRole('dialog', { name: 'Find a meeting time' })).toBeVisible();
				expect(draftDetails()).toEqual(before);
				expect(createEvent).not.toHaveBeenCalled();
				expect(updateEvent).not.toHaveBeenCalled();
			} finally {
				resetWebmailSyncRuntimeForTests();
			}
		});

		it('drops selected contacts and ignores a stale pick across an A-B-A personal calendar account change', async () => {
			resetWebmailSyncRuntimeForTests();
			const { availability, search } = await enabledDirectoryMocks();
			type AvailabilityResult = Awaited<ReturnType<DirectoryMocks['availability']>>;
			let resolveLate: ((value: AvailabilityResult) => void) | undefined;
			try {
				const prior = get(jmapSession);
				if (!prior) throw new Error('Missing calendar login');
				const alternate = {
					...prior,
					primaryAccounts: {
						...prior.primaryAccounts,
						'urn:ietf:params:jmap:calendars': '94',
						'urn:ietf:params:jmap:contacts': '94'
					},
					accounts: {
						...prior.accounts,
						'94': {
							name: 'other@example.test',
							isPersonal: true,
							accountCapabilities: {
								'urn:ietf:params:jmap:calendars': {},
								'urn:ietf:params:jmap:contacts': {}
							}
						}
					}
				};
				const lookup = await openMultiPersonEditor(availability, search);
				const slot = lookup.getByRole('button', { name: /10:00.*10:30/ });
				const before = draftDetails();
				availability.mockImplementationOnce(() => new Promise<AvailabilityResult>((resolve) => {
					resolveLate = resolve;
				}));
				await fireEvent.click(slot);
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
				jmapSession.set(alternate);
				jmapSession.set(prior);
				await tick();
				expect(lookup.queryByText('Riley Chen')).toBeNull();
				expect(lookup.queryByText('Morgan Diaz')).toBeNull();
				const release = resolveLate;
				if (!release) throw new Error('expected a pending directory pick verification');
				release({
					accountId: '93',
					durationMinutes: 30,
					windows: [{
						start: rosterSlotStart,
						end: rosterSlotEnd,
						people: [
							{ index: 0, state: 'known', busy: [] },
							{ index: 1, state: 'known', busy: [] },
							{ index: 2, state: 'known', busy: [] }
						]
					}],
					slots: [{
						windowIndex: 0,
						start: rosterSlotStart,
						end: rosterSlotEnd,
						score: 80,
						contiguousFreeMinutes: 120,
						conflictCount: 0
					}]
				});
				await tick();
				expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
				expect(draftDetails()).toEqual(before);
				expect(createEvent).not.toHaveBeenCalled();
				expect(updateEvent).not.toHaveBeenCalled();
			} finally {
				resetWebmailSyncRuntimeForTests();
			}
		});

		it('does not restore personally entered aliases after a mailbox revocation and later activation', async () => {
			resetWebmailSyncRuntimeForTests();
			const coordinator = getWebmailSyncCoordinator('member');
			await enabledDirectoryMocks();
			try {
				const prior = get(jmapSession);
				if (!prior) throw new Error('Missing calendar login');
				render(CalendarApp);
				await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
				await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
				await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), {
					target: { value: 'revoked.gamma@example.test, revoked.delta@example.test' }
				});
				const before = draftDetails();
				await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
				const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
				await tick();
				expect(lookup.getByText('revoked.gamma@example.test')).toBeVisible();
				await coordinator.handleScopeRevoked({
					type: 'scope_revoked',
					scopeKind: 'mailbox',
					scopeId: '93'
				});
				await tick();
				jmapSession.set({
					...prior,
					effectiveCapabilities: {
						apps: { calendar: true, meet: true, contacts: false },
						features: {}
					}
				});
				await tick();
				jmapSession.set(prior);
				await tick();
				expect(lookup.queryByText('revoked.gamma@example.test')).toBeNull();
				expect(lookup.queryByText('revoked.delta@example.test')).toBeNull();
				expect(lookup.queryByText(/unresolved/i)).toBeNull();
				expect(draftDetails()).toEqual(before);
				expect(createEvent).not.toHaveBeenCalled();
				expect(updateEvent).not.toHaveBeenCalled();
			} finally {
				resetWebmailSyncRuntimeForTests();
			}
		});


		type RaceAvailabilityResult = Awaited<ReturnType<DirectoryMocks['availability']>>;
		function raceSlotResult(exact = false): RaceAvailabilityResult {
			return {
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: exact ? rosterSlotStart : rosterDayStart,
					end: exact ? rosterSlotEnd : rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots: [{
					windowIndex: 0,
					start: rosterSlotStart,
					end: rosterSlotEnd,
					score: 80,
					contiguousFreeMinutes: 30,
					conflictCount: 0
				}]
			};
		}

		it('expires a pending recommendation recheck, ignores the late reply and recovers with a new search', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const timeoutSpy = vi.spyOn(globalThis, 'setTimeout');
			const fixed = new Date(2026, 5, 15, 8, 9, 12);
			const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(fixed.getTime());
			let resolveLate: ((value: RaceAvailabilityResult) => void) | undefined;
			try {
				const lookup = await openMultiPersonEditor(availability, search);
				const before = draftDetails();
				const expiryCall = timeoutSpy.mock.calls.findIndex(([, delay]) => delay === 60_000);
				const expiryHandler = timeoutSpy.mock.calls[expiryCall]?.[0];
				const expiryId = timeoutSpy.mock.results[expiryCall]?.value;
				if (typeof expiryHandler !== 'function' || expiryId === undefined) {
					throw new Error('expected a 60s availability expiry timer');
				}
				clearTimeout(expiryId);
				availability.mockImplementationOnce(() => new Promise<RaceAvailabilityResult>((resolve) => {
					resolveLate = resolve;
				}));
				await fireEvent.click(lookup.getByRole('button', { name: /10:00.*10:30/ }));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
				expectRecheckRequest(availability);
				(expiryHandler as () => void)();
				await tick();
				expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
				expect(lookup.getByText('Results expired at 08:10:12. Check again.')).toBeVisible();
				expect(lookup.getByRole('button', { name: 'Find slots' })).not.toBeDisabled();
				if (!resolveLate) throw new Error('expected a pending recommendation recheck');
				expect(availability.mock.calls[1]?.[1]?.aborted).toBe(true);
				resolveLate(raceSlotResult(true));
				await tick();
				expect(draftDetails()).toEqual(before);
				expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
				availability.mockResolvedValueOnce(raceSlotResult());
				await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(3));
				expect(availability.mock.calls[2]?.[0]).toEqual(availability.mock.calls[0]?.[0]);
				expect(await lookup.findByRole('button', { name: /10:00.*10:30/ })).toBeVisible();
				expect(draftDetails()).toEqual(before);
			} finally {
				for (const [index, [, delay]] of timeoutSpy.mock.calls.entries()) {
					if (delay === 60_000) clearTimeout(timeoutSpy.mock.results[index]?.value);
				}
				nowSpy.mockRestore();
				timeoutSpy.mockRestore();
			}
		});

		it.each([5_000, 61_000])('refreshes the displayed range once after %i ms away even if the expiry timer did not fire', async (elapsed) => {
			const { availability, search } = await enabledDirectoryMocks();
			const timeoutSpy = vi.spyOn(globalThis, 'setTimeout');
			const nowSpy = vi.spyOn(Date, 'now');
			const originalVisibility = Object.getOwnPropertyDescriptor(document, 'visibilityState');
			let visibility: DocumentVisibilityState = 'hidden';
			try {
				Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility });
				const lookup = await openMultiPersonEditor(availability, search);
				const checkedAt = Date.now();
				document.dispatchEvent(new Event('visibilitychange'));
				await tick();
				expect(availability).toHaveBeenCalledTimes(1);
				availability.mockResolvedValueOnce(raceSlotResult());
				nowSpy.mockReturnValue(checkedAt + elapsed);
				visibility = 'visible';
				document.dispatchEvent(new Event('visibilitychange'));
				window.dispatchEvent(new Event('focus'));
				await waitFor(() => expect(availability).toHaveBeenCalledTimes(2));
				expect(availability.mock.calls[1]?.[0]).toEqual(availability.mock.calls[0]?.[0]);
				expect(availability.mock.calls[1]?.[3]).toEqual({
					accountId: '93',
					username: 'a@b.com'
				});
				expect(await lookup.findByRole('button', { name: /10:00.*10:30/ })).toBeVisible();
				expect(availability).toHaveBeenCalledTimes(2);
			} finally {
				for (const [index, [, delay]] of timeoutSpy.mock.calls.entries()) {
					if (delay === 60_000) clearTimeout(timeoutSpy.mock.results[index]?.value);
				}
				if (originalVisibility) Object.defineProperty(document, 'visibilityState', originalVisibility);
				else Reflect.deleteProperty(document, 'visibilityState');
				nowSpy.mockRestore();
				timeoutSpy.mockRestore();
			}
		});

		it('collapses two known aliases of one directory card to a single person ID', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const primary = 'riley.chen@example.test';
			const alias = 'riley.chen.work@example.test';
			search.mockResolvedValueOnce([{
				id: '41',
				displayName: 'Riley Chen',
				email: primary,
				addresses: [
					{ email: primary, type: 'primary', isPrimary: true },
					{ email: alias, type: 'alias', isPrimary: false }
				]
			}]);
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] }
					]
				}],
				slots: []
			});
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
			await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), {
				target: { value: `${primary}, ${alias}` }
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: 'Riley' } });
			await waitFor(() => expect(search).toHaveBeenCalled());
			await fireEvent.click(await lookup.findByText(/Riley Chen/));
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await waitFor(() => expect(availability).toHaveBeenCalledOnce());
			expect(availability.mock.calls[0]?.[0]).toEqual({
				personIds: ['41'],
				windows: [{ start: rosterDayStart, end: rosterDayEnd }],
				durationMinutes: 30,
				timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone
			});
		});

		it('refuses more than 32 unresolved attendees without truncating or looking them up', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const unresolved = Array.from({ length: 33 }, (_, index) => `unresolved-${index + 1}@example.test`);
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
			await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), {
				target: { value: unresolved.join(', ') }
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			expect(lookup.getAllByText('Unresolved').length).toBe(33);
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByText('At most 32 required people can be checked at once')).toBeVisible();
			expect(availability).not.toHaveBeenCalled();
			expect(search).not.toHaveBeenCalled();
		});

		it('refuses an unknown availability method without falling back to local free-slot search', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const address = 'jordan.lee@example.test';
			search.mockResolvedValueOnce([{
				id: '41',
				displayName: 'Jordan Lee',
				email: address,
				addresses: [{ email: address, type: 'primary', isPrimary: true }]
			}]);
			availability.mockRejectedValueOnce(new Error('Unknown method'));
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: 'Jordan' } });
			await waitFor(() => expect(search).toHaveBeenCalled());
			await fireEvent.click(await lookup.findByText(/Jordan Lee/));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-15T09:00' } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-15T17:00' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByText('This server does not support directory availability checks')).toBeVisible();
			expect(availability).toHaveBeenCalledOnce();
			expect(findFreeSlots).not.toHaveBeenCalled();
			expect(lookup.queryByRole('button', { name: 'Retry' })).toBeNull();
		});

		it('shows a verified no-match result without a retry alert', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots: []
			});
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByText('No verified match')).toBeVisible();
			expect(lookup.queryByRole('alert')).toBeNull();
			expect(lookup.queryByRole('button', { name: 'Retry' })).toBeNull();
		});

		it('explains that times are hidden when a person is unknown', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'unknown' }
					]
				}],
				slots: []
			});
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByText('Times are hidden because availability is unknown for at least one person.')).toBeVisible();
			expect(lookup.queryByText('No verified match')).toBeNull();
			expect(lookup.queryByText('No verified conflicts')).toBeNull();
			expect(lookup.queryByRole('alert')).toBeNull();
		});

		it('retires checked times on a duration change even without an input event', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			const duration = lookup.getByLabelText('Duration (min)');
			await fireEvent.change(duration, { target: { value: '60' } });
			expect(duration).toHaveValue('60');
			expect(lookup.queryByRole('button', { name: /10:00.*10:30/ })).toBeNull();
			expect(availability).toHaveBeenCalledTimes(1);
			expect(lookup.getByRole('button', { name: 'Find slots' })).toBeEnabled();
		});

		it('shows the catalog limit for exactly 20 valid slots on a 15-minute grid', async () => {
			const { availability, search } = await enabledDirectoryMocks();
			const lookup = await openMultiPersonEditor(availability, search);
			const slots = Array.from({ length: 20 }, (_, index) => {
				const start = new Date(2026, 5, 15, 9, index * 15);
				return {
					windowIndex: 0,
					start: start.toISOString(),
					end: new Date(start.getTime() + 30 * 60000).toISOString(),
					score: 80,
					contiguousFreeMinutes: 30,
					conflictCount: 0
				};
			});
			availability.mockResolvedValueOnce({
				accountId: '93',
				durationMinutes: 30,
				windows: [{
					start: rosterDayStart,
					end: rosterDayEnd,
					people: [
						{ index: 0, state: 'known', busy: [] },
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'known', busy: [] }
					]
				}],
				slots
			});
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByRole('button', { name: /09:00.*09:30/ })).toBeVisible();
			expect(lookup.getAllByRole('button', { name: /\d{2}:\d{2}.*\d{2}:\d{2}/ })).toHaveLength(20);
			expect(lookup.getByText(/Showing the first 20 suggestions\. Move the start time forward to check later hours\./)).toBeVisible();
		});

		it('preserves a separate event at the accepted slot minute with nonzero seconds', async () => {
			const slotStart = new Date(2026, 5, 15, 10, 0, 0);
			const slotEnd = new Date(2026, 5, 15, 10, 30, 0);
			const existing = {
				id: '732', calendarId: 'cal1', title: 'Seconds hold',
				start: new Date(2026, 5, 15, 10, 0, 30).toISOString(),
				end: new Date(2026, 5, 15, 10, 30, 30).toISOString(),
			};
			const dayStart = new Date(2026, 5, 15, 9, 0);
			const dayEnd = new Date(2026, 5, 15, 17, 0);
			const localInput = (value: Date): string => {
				const pad = (part: number) => String(part).padStart(2, '0');
				return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}T${pad(value.getHours())}:${pad(value.getMinutes())}`;
			};
			const { availability, search } = await enabledDirectoryMocks();
			search.mockResolvedValueOnce([{
				id: '41', displayName: 'Riley Chen', email: 'riley.chen@example.test',
				addresses: [{ email: 'riley.chen@example.test', type: 'primary', isPrimary: true }]
			}]);
			const result = {
				accountId: '93', durationMinutes: 30,
				windows: [{
					start: dayStart.toISOString(), end: dayEnd.toISOString(),
					people: [
						{ index: 0, state: 'known' as const, busy: [] },
						{ index: 1, state: 'known' as const, busy: [] }
					]
				}],
				slots: [{
					windowIndex: 0, start: slotStart.toISOString(), end: slotEnd.toISOString(),
					score: 80, contiguousFreeMinutes: 120, conflictCount: 0
				}]
			};
			availability.mockResolvedValueOnce(result).mockResolvedValueOnce({
				...result,
				windows: [{
					start: slotStart.toISOString(),
					end: slotEnd.toISOString(),
					people: result.windows[0].people
				}],
				slots: []
			});
			calendarEvents.events = [existing];
			const { container } = render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(await screen.findByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText(/search/i), { target: { value: 'Riley' } });
			await waitFor(() => expect(search).toHaveBeenCalled());
			await fireEvent.click(await lookup.findByText(/Riley Chen/));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: localInput(dayStart) } });
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: localInput(dayEnd) } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await fireEvent.click(await lookup.findByRole('button', { name: /10:00.*10:30/ }));
			await waitFor(() => expect(screen.getByLabelText('Start time')).toHaveValue('10:00'));
			const editor = screen.getByRole('dialog');
			expect(within(editor).getByLabelText('Attendees (comma-separated emails)')).toHaveValue('riley.chen@example.test');
			await fireEvent.click(within(editor).getByRole('button', { name: 'Cancel' }));
			expect(screen.queryByRole('button', { name: 'Discard changes' })).toBeNull();
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			await fireEvent.click(eventPill(container, existing.title)!);
			const detail = await screen.findByRole('dialog', { name: existing.title });
			await fireEvent.click(within(detail).getByRole('button', { name: 'Edit' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
			await waitFor(() => expect(updateEvent).toHaveBeenCalledWith(existing.id, expect.objectContaining({
				start: existing.start,
				end: existing.end,
			})));
		});
	});
	describe('scheduling availability (#899)', () => {
		it('closes a pristine editor opened from a suggested toolbar slot without discarding', async () => {
			const slotStart = new Date(2026, 5, 15, 10, 15);
			const slotEnd = new Date(2026, 5, 15, 10, 45);
			vi.mocked(findFreeSlots).mockResolvedValueOnce([{
				start: slotStart.toISOString(), end: slotEnd.toISOString(),
				score: 90, contiguousFreeMinutes: 30, conflictCount: 0,
			}]);
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(await screen.findByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.input(lookup.getByLabelText('Attendees (emails)'), { target: { value: 'a@b.com' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await fireEvent.click(await lookup.findByRole('button', { name: /10:15.*10:45/ }));
			await waitFor(() => expect(screen.getByLabelText('Start time')).toHaveValue('10:15'));
			const editor = screen.getByRole('dialog');
			expect(within(editor).getByLabelText('Start date')).toHaveValue('2026-06-15');
			expect(within(editor).getByLabelText('Start time')).toBeVisible();
			expect(within(editor).getByLabelText('End date')).toHaveValue('2026-06-15');
			expect(within(editor).getByLabelText('End time')).toHaveValue('10:45');
			expect(within(editor).getByLabelText('Attendees (comma-separated emails)')).toHaveValue('a@b.com');
			expect(within(editor).getByLabelText('Title')).toHaveValue('');
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('button', { name: 'Discard changes' })).toBeNull();
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it('keeps the editor baseline for an editor-launched slot pick and prompts before discard', async () => {
			const slotStart = new Date(2026, 5, 15, 11, 15);
			const slotEnd = new Date(2026, 5, 15, 11, 45);
			vi.mocked(findFreeSlots).mockResolvedValueOnce([{
				start: slotStart.toISOString(), end: slotEnd.toISOString(),
				score: 80, contiguousFreeMinutes: 30, conflictCount: 0,
			}]);
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			const editor = screen.getByRole('dialog');
			expect(within(editor).getByLabelText('Title')).toHaveValue('');
			await fireEvent.click(within(editor).getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(await screen.findByRole('dialog', { name: 'Find a meeting time' }));
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await fireEvent.click(await lookup.findByRole('button', { name: /11:15.*11:45/ }));
			await waitFor(() => expect(screen.getByLabelText('Start time')).toHaveValue('11:15'));
			expect(screen.getByLabelText('Title')).toHaveValue('');
			expect(screen.getByLabelText('End time')).toHaveValue('11:45');
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.getByRole('button', { name: 'Discard changes' })).toBeVisible();
			await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(createEvent).not.toHaveBeenCalled();
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it('uses the chosen local date and work window and preserves the editor when a slot is picked', async () => {
			vi.mocked(findFreeSlots).mockResolvedValueOnce([{
				start: new Date(2026, 5, 21, 14, 15).toISOString(),
				end: new Date(2026, 5, 21, 14, 45).toISOString(),
				score: 67, contiguousFreeMinutes: 60, conflictCount: 0,
			}]);
			render(CalendarApp);
			await fireEvent.click(screen.getByText('21'));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Retain this title' } });
			await fireEvent.input(screen.getByLabelText('Location'), { target: { value: 'Studio' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Add Scheduling Assistant' }));
			const lookup = within(screen.getByRole('dialog', { name: 'Find a meeting time' }));
			expect(lookup.getByLabelText('From')).toHaveValue('2026-06-21T09:00');
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-06-21T18:00' } });
			await fireEvent.input(lookup.getByLabelText('Start of working hours'), { target: { value: '14:15' } });
			await fireEvent.input(lookup.getByLabelText('End of working hours'), { target: { value: '15:15' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(findFreeSlots).toHaveBeenCalledWith(expect.objectContaining({
				userIds: ['93'],
				start: new Date(2026, 5, 21, 14, 15).toISOString(),
				end: new Date(2026, 5, 21, 15, 15).toISOString(),
			}));
			await fireEvent.click(await lookup.findByRole('button', { name: /14:15.*14:45/ }));
			expect(screen.getByLabelText('Title')).toHaveValue('Retain this title');
			expect(screen.getByLabelText('Location')).toHaveValue('Studio');
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-06-21');
			expect(screen.getByLabelText('Start time')).toHaveValue('14:15');
			expect(screen.getByLabelText('End time')).toHaveValue('14:45');
			expect(createEvent).not.toHaveBeenCalled();
		});

		it.each(['delegated@example.test', 'a@b.com, outside@example.test', '14'])(
			'never treats an unresolved address or person ID as an available mailbox (%s)', async (attendees) => {
				render(CalendarApp);
				await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
				const lookup = within(screen.getByRole('dialog'));
				await fireEvent.input(lookup.getByLabelText('Attendees (emails)'), { target: { value: attendees } });
				await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
				expect(findFreeSlots).not.toHaveBeenCalled();
				expect(lookup.getByRole('alert')).toHaveTextContent(/own calendar/i);
				expect(lookup.getByLabelText('From')).toBeEnabled();
				expect(lookup.getByLabelText('Attendees (emails)')).toHaveValue(attendees);
			}
		);

		it('does not replace edited criteria with a delayed slot response', async () => {
			const pending = Promise.withResolvers<Awaited<ReturnType<typeof findFreeSlots>>>();
			vi.mocked(findFreeSlots).mockReturnValueOnce(pending.promise);
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog'));
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-16T09:00' } });
			pending.resolve([{
				start: '2026-06-15T09:00:00Z', end: '2026-06-15T09:30:00Z',
				score: 81, contiguousFreeMinutes: 30, conflictCount: 0,
			}]);
			await tick();
			expect(lookup.queryByText(/available slots/i)).toBeNull();
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(lookup.getByRole('alert')).toHaveTextContent(/time range/i);
			expect(findFreeSlots).toHaveBeenCalledTimes(1);
		});

		it('recomputes local work boundaries across a time-zone offset change', async () => {
			selectedDate.set(new Date(2026, 2, 7));
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog'));
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-03-09T00:00' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(await lookup.findByRole('alert')).toHaveTextContent(/no slots/i);
			expect(findFreeSlots).toHaveBeenCalledTimes(2);
			for (const day of [7, 8]) {
				expect(findFreeSlots).toHaveBeenCalledWith(expect.objectContaining({
					start: new Date(2026, 2, day, 9).toISOString(),
					end: new Date(2026, 2, day, 17).toISOString(),
				}));
			}
		});

		async function searchThrough(to: string) {
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog'));
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: to } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			return lookup;
		}

		it('searches at most seven local dates per action and continues across DST without changing the range', async () => {
			selectedDate.set(new Date(2026, 2, 7));
			const lookup = await searchThrough('2026-03-16T13:15');
			expect(await lookup.findByRole('alert')).toHaveTextContent(/no slots/i);
			expect(findFreeSlots).toHaveBeenCalledTimes(7);
			expect(lookup.getByRole('status')).toHaveTextContent(/Mar 7.*Mar 13/);
			await fireEvent.click(lookup.getByRole('button', { name: /next dates/i }));
			expect(await lookup.findByRole('alert')).toHaveTextContent(/no slots/i);
			expect(lookup.getByRole('status')).toHaveTextContent(/Mar 14.*Mar 16/);
			expect(lookup.queryByRole('button', { name: /next dates/i })).toBeNull();
			expect(findFreeSlots).toHaveBeenCalledTimes(10);
			for (let day = 7; day <= 16; day++) {
				expect(findFreeSlots).toHaveBeenNthCalledWith(day - 6, expect.objectContaining({
					start: new Date(2026, 2, day, 9).toISOString(),
					end: new Date(2026, 2, day, day === 16 ? 13 : 17, day === 16 ? 15 : 0).toISOString(),
				}));
			}
			expect(lookup.getByLabelText('From')).toHaveValue('2026-03-07T00:00');
			expect(lookup.getByLabelText('To')).toHaveValue('2026-03-16T13:15');
		});

		it('explains a work window shorter than the meeting before searching any date', async () => {
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			const lookup = within(screen.getByRole('dialog'));
			await fireEvent.input(lookup.getByLabelText('To'), { target: { value: '2026-12-31T00:00' } });
			await fireEvent.input(lookup.getByLabelText('End of working hours'), { target: { value: '09:15' } });
			await fireEvent.click(lookup.getByRole('button', { name: 'Find slots' }));
			expect(lookup.getByRole('alert')).toHaveTextContent(/working hours.*30 min/i);
			expect(lookup.getByLabelText('End of working hours')).toHaveValue('09:15');
			expect(lookup.queryByRole('button', { name: /next dates/i })).toBeNull();
			expect(findFreeSlots).not.toHaveBeenCalled();
		});

		it('checks later dates when the first day has only conflicts and ranks free times before conflicts', async () => {
			const slot = (day: number, minute: number, score: number, conflictCount: number) => ({
				start: new Date(2026, 5, day, 9, minute).toISOString(),
				end: new Date(2026, 5, day, 9, minute + 30).toISOString(),
				score, conflictCount, contiguousFreeMinutes: 30,
			});
			vi.mocked(findFreeSlots)
				.mockResolvedValueOnce(Array.from({ length: 20 }, (_, i) => slot(15, i * 15, 90 - i, 1)))
				.mockResolvedValueOnce([slot(16, 75, 52, 0)])
				.mockResolvedValueOnce([slot(17, 150, 81, 0)]);
			const lookup = await searchThrough('2026-06-18T00:00');
			await lookup.findByText(/available slots \(20\)/i);
			expect(findFreeSlots).toHaveBeenCalledTimes(3);
			for (const args of vi.mocked(findFreeSlots).mock.calls) {
				expect(args[0].maxSlots).toBe(20);
			}
			const results = lookup.getAllByRole('button', { name: /score/i });
			expect(results).toHaveLength(20);
			expect(results[0]).toHaveTextContent(/11:30.*12:00/);
			expect(results[1]).toHaveTextContent(/10:15.*10:45/);
			expect(results[2]).toHaveTextContent(/09:00.*09:30/);
			expect(lookup.queryByRole('button', { name: /next dates/i })).toBeNull();
		});

		it('discloses the first 20 slots and continues on the first unchecked date', async () => {
			vi.mocked(findFreeSlots).mockResolvedValueOnce(Array.from({ length: 20 }, (_, i) => ({
				start: new Date(2026, 5, 15, 9, 15 * i).toISOString(),
				end: new Date(2026, 5, 15, 9, 15 * i + 30).toISOString(),
				score: 75, contiguousFreeMinutes: 480, conflictCount: 0,
			})));
			const lookup = await searchThrough('2026-06-18T00:00');
			expect(await lookup.findByText(/available slots \(20\)/i)).toBeVisible();
			expect(lookup.getByRole('status')).toHaveTextContent(/first 20/i);
			expect(lookup.getByRole('status')).toHaveTextContent(/Jun 15/);
			expect(lookup.getByRole('status')).not.toHaveTextContent(/Jun 16/);
			expect(findFreeSlots).toHaveBeenCalledTimes(1);
			await fireEvent.click(lookup.getByRole('button', { name: /next dates/i }));
			expect(await lookup.findByRole('alert')).toHaveTextContent(/no slots/i);
			expect(findFreeSlots).toHaveBeenCalledTimes(3);
			expect(findFreeSlots).toHaveBeenNthCalledWith(2, expect.objectContaining({
				start: new Date(2026, 5, 16, 9).toISOString(), maxSlots: 20,
			}));
			expect(lookup.queryByText(/available slots/i)).toBeNull();
			expect(lookup.queryByRole('button', { name: /next dates/i })).toBeNull();
		});

		it.each(['criteria', 'owner', 'close'])('clears previous results and continuation on %s change', async (change) => {
			vi.mocked(findFreeSlots).mockResolvedValueOnce([{
				start: new Date(2026, 5, 15, 9).toISOString(), end: new Date(2026, 5, 15, 9, 30).toISOString(),
				score: 85, contiguousFreeMinutes: 30, conflictCount: 0,
			}]);
			const lookup = await searchThrough('2026-06-25T00:00');
			expect(await lookup.findByText(/available slots \(1\)/i)).toBeVisible();
			expect(lookup.getByRole('button', { name: /next dates/i })).toBeEnabled();
			if (change === 'criteria') {
				await fireEvent.input(lookup.getByLabelText('From'), { target: { value: '2026-06-17T00:00' } });
			} else if (change === 'owner') {
				user.set({ email: 'new@example.test', isAdmin: false, hasMailbox: true, userId: 41 });
				await tick();
			} else {
				await fireEvent.keyDown(document, { key: 'Escape' });
				await fireEvent.click(screen.getByRole('button', { name: 'Find a time' }));
			}
			expect(screen.queryByText(/available slots/i)).toBeNull();
			expect(screen.queryByRole('button', { name: /next dates/i })).toBeNull();
			expect(findFreeSlots).toHaveBeenCalledTimes(7);
		});
	});

	// ── A3 wiring ──

	it('the event editor renders the RecurrenceEditor (interval/BYDAY/end), not a fixed Repeat select', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		// RecurrenceEditor exposes a "Repeat" frequency select with a "does not repeat" option,
		// and (when weekly) interval + weekday toggles — none of which the old fixed select had.
		const repeat = screen.getByLabelText('Repeat') as HTMLSelectElement;
		expect(Array.from(repeat.options).some((o) => o.value === 'WEEKLY')).toBe(true);
		await fireEvent.change(repeat, { target: { value: 'WEEKLY' } });
		await waitFor(() => expect(screen.getByLabelText('Every')).toBeTruthy());
		expect(screen.getByRole('button', { name: 'Mo' })).toBeTruthy();
	});

	it('a toolbar "Open shared calendar" action calls openSharedCalendar with the owner email', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('Open shared calendar').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText("Owner's email")).toBeTruthy());
		await fireEvent.input(screen.getByLabelText("Owner's email"), { target: { value: 'alice@x.test' } });
		await fireEvent.click(screen.getByText('Open').closest('button')!);
		await waitFor(() => {
			expect(openSharedCalendar).toHaveBeenCalledWith('alice@x.test');
		});
	});

	it('the editor "Add room" action opens the RoomFinder', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		await fireEvent.click(screen.getByText('Add room').closest('button')!);
		await waitFor(() => {
			expect(listResources).toHaveBeenCalled();
		});
	});

	it('the editor has an "Add Scheduling Assistant" affordance that opens the scheduling dialog prefilled', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), { target: { value: 'x@y.com' } });
		await fireEvent.click(screen.getByText('Add Scheduling Assistant').closest('button')!);
		await waitFor(() => {
			// The scheduling dialog is open (its Attendees field is rendered), prefilled.
			const sched = screen.getByLabelText('Attendees (emails)') as HTMLInputElement;
			expect(sched.value).toContain('x@y.com');
		});
	});

	// ── per-event color ──

	function eventPill(container: HTMLElement, title: string): HTMLElement | undefined {
		return Array.from(container.querySelectorAll<HTMLElement>('.event-pill')).find((p) =>
			p.textContent?.includes(title)
		);
	}

	describe('calendar actions across local dates and partial saves (#899)', () => {
		// These are local wall times. Run this file with TZ=Asia/Shanghai and
		// TZ=America/Los_Angeles to cover both directions of the UTC date boundary.
		const overnight = {
			id: '712', calendarId: 'cal1', title: 'Night shift',
			start: new Date(2026, 5, 15, 23, 30).toISOString(),
			end: new Date(2026, 5, 16, 0, 30).toISOString(),
		};

		beforeEach(() => {
			const previous = get(user);
			user.set({ email: 'guest@example.test', isAdmin: false, hasMailbox: true });
			vi.mocked(createEvent).mockReset().mockResolvedValue({
				created: { k1: '712' },
			} as unknown as Awaited<ReturnType<typeof createEvent>>);
			vi.mocked(createMeeting).mockReset();
			return () => {
				user.set(previous);
				vi.mocked(createEvent).mockReset();
				vi.mocked(createMeeting).mockReset();
			};
		});

		async function openOvernight() {
			calendarEvents.events = [{
				...overnight,
				attendees: [{ email: 'guest@example.test', participationStatus: 'needs-action' }],
				organizer: { email: 'host@example.test' },
			}];
			const { container } = render(CalendarApp);
			await fireEvent.click(eventPill(container, overnight.title)!);
			return screen.findByRole('dialog', { name: overnight.title });
		}

		async function editEvent(fields: Partial<CalendarEvent>) {
			calendarEvents.events = [{ ...overnight, ...fields }];
			const { container } = render(CalendarApp);
			await fireEvent.click(eventPill(container, overnight.title)!);
			await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
			return within(await screen.findByRole('dialog', { name: 'Edit event' }));
		}

		async function saveRecurring() {
			await fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
			return within(await screen.findByRole('dialog', { name: 'Edit recurring event' }));
		}

		// Monday 09:00 in New York, before and after the 2026 spring transition.
		// CalendarEventsStore projects both starts under one master ID.
		const beforeDst = {
			id: '731', calendarId: 'cal1', title: 'Weekly planning',
			start: '2026-03-02T14:00:00.000Z', end: '2026-03-02T15:00:00.000Z',
			timeZone: 'America/New_York', recurrenceRule: 'FREQ=WEEKLY;COUNT=2',
			organizer: { email: 'host@example.test' },
			attendees: [{ email: 'guest@example.test', participationStatus: 'needs-action' }]
		};
		const afterDst = { ...beforeDst, start: '2026-03-09T13:00:00.000Z', end: '2026-03-09T14:00:00.000Z' };

		async function openLaterOccurrence(rows: CalendarEvent[] = [beforeDst, afterDst]) {
			selectedDate.set(new Date(2026, 1, 27));
			viewMode.set('agenda');
			calendarEvents.events = rows;
			render(CalendarApp);
			await waitFor(() => expect(calendarEvents.load).toHaveBeenCalled());
			const entries = screen.getAllByRole('button', { name: /^Weekly planning/ });
			expect(entries).toHaveLength(2);
			await fireEvent.click(entries[1]);
			return within(await screen.findByRole('dialog', { name: beforeDst.title }));
		}

		it('keeps the post-DST occurrence through an RSVP retry and a subsequent occurrence edit', async () => {
			const detail = await openLaterOccurrence();
			const when = () => detail.getByText('When').parentElement?.textContent;
			const selected = when();
			vi.mocked(rsvpEvent).mockRejectedValueOnce(new Error('Reply refused'));
			await fireEvent.click(detail.getByRole('button', { name: 'Accept' }));
			expect(await detail.findByRole('alert')).toHaveTextContent('Reply refused');

			vi.mocked(calendarEvents.load).mockImplementationOnce(async () => {
				calendarEvents.events = [beforeDst, afterDst].map(event => ({
					...event, attendees: [{ email: 'guest@example.test', participationStatus: 'accepted' }]
				}));
			});
			await fireEvent.click(detail.getByRole('button', { name: 'Accept' }));
			expect(await detail.findByText('accepted')).toBeVisible();
			expect(detail.queryByRole('alert')).toBeNull();
			expect(when()).toBe(selected);
			expect(rsvpEvent).toHaveBeenCalledTimes(2);
			expect(rsvpEvent).toHaveBeenLastCalledWith(beforeDst.id, 'accepted');

			await fireEvent.click(detail.getByRole('button', { name: 'Edit' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Later session' } });
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'This occurrence' }));
			expect(updateOccurrence).toHaveBeenCalledWith(beforeDst.id, afterDst.start, 'this', expect.objectContaining({
				title: 'Later session', start: afterDst.start, end: afterDst.end
			}));
			expect(updateEvent).not.toHaveBeenCalled();
		});

		it.each([false, true])('shows a failed RSVP after Close with another detail open (%s)', async (reopen) => {
			const detail = await openLaterOccurrence();
			const pending = Promise.withResolvers<void>();
			vi.mocked(rsvpEvent).mockImplementationOnce(async () => {
				await pending.promise;
				throw new Error('Reply could not be sent');
			});
			try {
				await fireEvent.click(detail.getByRole('button', { name: 'Accept' }));
				expect(rsvpEvent).toHaveBeenCalledWith(beforeDst.id, 'accepted');
				await fireEvent.click(detail.getByRole('button', { name: 'Close' }));
				expect(screen.queryByRole('dialog')).toBeNull();
				if (reopen) {
					await fireEvent.click(screen.getAllByRole('button', { name: /^Weekly planning/ })[0]);
					expect(screen.getByRole('dialog', { name: beforeDst.title })).toBeInTheDocument();
				}
				pending.resolve();
				const warning = await screen.findByText('Reply could not be sent');
				expect(warning.closest('[role="dialog"]')).toBeNull();
				if (reopen) {
					const other = screen.getByRole('dialog', { name: beforeDst.title });
					expect(within(other).queryByRole('alert')).toBeNull();
					expect(other).not.toHaveTextContent('Reply could not be sent');
				} else expect(screen.queryByRole('dialog')).toBeNull();
			} finally {
				pending.resolve();
			}
		});

		it('closes details if the selected occurrence disappears during RSVP refresh', async () => {
			const detail = await openLaterOccurrence();
			vi.mocked(calendarEvents.load).mockImplementationOnce(async () => {
				calendarEvents.events = [beforeDst];
			});
			await fireEvent.click(detail.getByRole('button', { name: 'Decline' }));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(rsvpEvent).toHaveBeenCalledWith(beforeDst.id, 'declined');
		});

		it('renames all events from the post-DST occurrence without moving the series start', async () => {
			const detail = await openLaterOccurrence();
			await fireEvent.click(detail.getByRole('button', { name: 'Edit' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Weekly check-in' } });
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			expect(updateEvent).toHaveBeenCalledOnce();
			const [id, patch] = vi.mocked(updateEvent).mock.calls[0];
			expect(id).toBe(beforeDst.id);
			expect(patch.title).toBe('Weekly check-in');
			expect(patch).not.toHaveProperty('start');
			expect(patch).not.toHaveProperty('end');
			expect(updateOccurrence).not.toHaveBeenCalled();
		});

		// Load the supplied master through the real projection before opening
		// and after applying the edit. Only the query/get transport is faked.
		async function marchWindow(master: CalendarEvent) {
			const { CalendarEventsStore } = await vi.importActual<typeof import('$lib/stores/calendarEvents.svelte')>(
				'$lib/stores/calendarEvents.svelte'
			);
			const client = await import('$lib/jmap/client');
			const store = new CalendarEventsStore();
			const account = vi.spyOn(client, 'getAccountId').mockResolvedValue('93');
			const scope = { accountId: '93', state: '1' };
			const read = vi.spyOn(client, 'jmapCall')
				.mockRejectedValue(new Error('Unexpected calendar read'))
				.mockResolvedValueOnce({ methodResponses: [['CalendarEvent/query', {
					...scope, position: 0, total: 1, ids: [master.id]
				}, '0']] })
				.mockResolvedValueOnce({ methodResponses: [['CalendarEvent/get', { ...scope, list: [master] }, '0']] });
			try {
				await store.load(new Date('2026-02-27'), new Date('2026-04-01'));
				return [...store.events];
			} finally {
				store.reset();
				read.mockRestore();
				account.mockRestore();
			}
		}

		const personalSeries: CalendarEvent = {
			id: '732', calendarId: beforeDst.calendarId, title: beforeDst.title,
			timeZone: beforeDst.timeZone, recurrenceRule: beforeDst.recurrenceRule,
			start: beforeDst.start, end: beforeDst.end
		};

		async function editProjectedSeries(master: CalendarEvent) {
			user.set({ email: 'a@b.com', isAdmin: false, hasMailbox: true, userId: 14 });
			const detail = await openLaterOccurrence(await marchWindow(master));
			await fireEvent.click(detail.getByRole('button', { name: 'Edit' }));
			vi.mocked(calendarEvents.load).mockImplementationOnce(async () => {
				const [, patch] = vi.mocked(updateEvent).mock.calls[0];
				calendarEvents.events = await marchWindow({ ...master, ...patch });
			});
			return within(await screen.findByRole('dialog', { name: 'Edit event' }));
		}

		it.each(['reminder', 'Meet'])('keeps the chosen date and %s together when removing recurrence after DST', async (kind) => {
			const editor = await editProjectedSeries(personalSeries);
			await fireEvent.change(editor.getByLabelText('Repeat'), { target: { value: 'none' } });
			if (kind === 'reminder') {
				await fireEvent.change(editor.getByLabelText('Remind me'), { target: { value: '15' } });
			} else {
				vi.mocked(createMeeting)
					.mockRejectedValueOnce(new MeetError({ status: 422, code: '', detail: 'Meeting rejected' }))
					.mockResolvedValueOnce({ meetingId: 314, slug: 'plan', roomName: 'Planning', chatChannelId: null });
				await fireEvent.click(editor.getByLabelText('Add setjoin Meet'));
			}
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			if (kind === 'Meet') {
				expect(await screen.findByRole('alert')).toHaveTextContent('Meeting rejected');
				await fireEvent.click(screen.getByRole('button', { name: /retry.*meet/i }));
			}
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(updateEvent).toHaveBeenCalledOnce();
			expect(calendarEvents.events).toHaveLength(1);
			const [saved] = calendarEvents.events;
			expect(saved).toMatchObject({ start: afterDst.start, end: afterDst.end, recurrenceRule: null });
			if (kind === 'reminder') {
				expect(saved.valarm).toEqual([{ trigger: '2026-03-09T12:45:00.000Z', action: 'DISPLAY' }]);
				expect(Date.parse(saved.start) - Date.parse(saved.valarm![0].trigger)).toBe(15 * 60_000);
				expect(createMeeting).not.toHaveBeenCalled();
			} else {
				expect(createMeeting).toHaveBeenCalledTimes(2);
				for (const [meeting] of vi.mocked(createMeeting).mock.calls) {
					expect(meeting).toMatchObject({
						calendarEventId: Number(saved.id), scheduledStart: saved.start, scheduledEnd: saved.end
					});
				}
			}
		});

		it('retains both all-day dates after a title-only edit across spring DST', async () => {
			// In New York, the second 24-hour projection ends at 01:00 on March 9.
			const master = {
				...personalSeries, isAllDay: true,
				start: '2026-03-01T05:00:00.000Z', end: '2026-03-02T05:00:00.000Z'
			};
			const editor = await editProjectedSeries(master);
			await fireEvent.input(editor.getByLabelText('Title'), { target: { value: 'All-day planning' } });
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(calendarEvents.events.map(({ title, start }) => [title, start])).toEqual([
				['All-day planning', master.start], ['All-day planning', '2026-03-08T05:00:00.000Z']
			]);
			const [, patch] = vi.mocked(updateEvent).mock.calls[0];
			expect(patch).not.toHaveProperty('start');
			expect(patch).not.toHaveProperty('end');
		});

		it('keeps an explicit time change when saving all events', async () => {
			const editor = await editEvent({ recurrenceRule: 'FREQ=WEEKLY' });
			await fireEvent.input(editor.getByLabelText('Start time'), { target: { value: '23:45' } });
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			expect(updateEvent).toHaveBeenCalledWith(overnight.id, expect.objectContaining({
				start: new Date(2026, 5, 15, 23, 45).toISOString(), end: overnight.end
			}));
		});

		it.each([
			'RRULE:FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-1;WKST=SU',
			'FREQ=DAILY;UNTIL=20261101T154523Z',
			'FREQ=HOURLY;COUNT=7'
		])('keeps the exact imported rule and zone on title edits to %s', async (recurrenceRule) => {
			const editor = await editEvent({ recurrenceRule, timeZone: 'America/New_York' });
			expect(editor.getByLabelText('Repeat')).toHaveValue(recurrenceRule);
			expect(editor.getByLabelText('Repeat')).toHaveAttribute('readonly');
			await fireEvent.input(editor.getByLabelText('Title'), { target: { value: 'Renamed' } });
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			await waitFor(() => expect(updateEvent).toHaveBeenCalledTimes(1));
			const [id, patch] = vi.mocked(updateEvent).mock.calls[0];
			expect(id).toBe(overnight.id);
			expect(patch.title).toBe('Renamed');
			expect(patch).not.toHaveProperty('recurrenceRule');
			expect(patch).not.toHaveProperty('timeZone');
		});

		it.each([
			['WEEKLY', undefined], ['MONTHLY', 'FREQ=MONTHLY'], ['none', null]
		] as const)('only patches the existing weekly rule for an explicit change to %s', async (value, expected) => {
			const editor = await editEvent({ recurrenceRule: 'rrule:interval=1;freq=weekly', timeZone: 'Europe/Paris' });
			await fireEvent.change(editor.getByLabelText('Repeat'), { target: { value } });
			const scope = await saveRecurring();
			if (expected === undefined) expect(scope.getByRole('button', { name: 'This occurrence' })).toBeEnabled();
			else expect(scope.getByRole('button', { name: 'This occurrence' })).toBeDisabled();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			await waitFor(() => expect(updateEvent).toHaveBeenCalledTimes(1));
			const patch = vi.mocked(updateEvent).mock.calls[0][1];
			if (expected === undefined) expect(patch).not.toHaveProperty('recurrenceRule');
			else expect(patch.recurrenceRule).toBe(expected);
			expect(patch).not.toHaveProperty('timeZone');
		});

		it('creates a tentative local series with its IANA zone, calendar and attendees', async () => {
			const options = Intl.DateTimeFormat().resolvedOptions();
			const zone = vi.spyOn(Intl.DateTimeFormat.prototype, 'resolvedOptions')
				.mockReturnValue({ ...options, timeZone: 'America/Los_Angeles' });
			try {
				render(CalendarApp);
			} finally {
				zone.mockRestore();
			}
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Standup' } });
			await fireEvent.change(screen.getByLabelText('Repeat'), { target: { value: 'WEEKLY' } });
			await fireEvent.change(screen.getByLabelText('Show as'), { target: { value: 'tentative' } });
			await fireEvent.input(screen.getByLabelText('Attendees (comma-separated emails)'), {
				target: { value: 'person@example.test' }
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			expect(createEvent).toHaveBeenCalledWith(expect.objectContaining({
				calendarId: 'cal1', timeZone: 'America/Los_Angeles', recurrenceRule: 'FREQ=WEEKLY',
				freeBusyStatus: 'tentative', status: 'tentative',
				attendees: [{ email: 'person@example.test', participationStatus: 'needs-action' }]
			}));
		});

		it('shows existing participants and calendar without offering unsupported mutations', async () => {
			const editor = await editEvent({
				status: 'needs-action',
				attendees: [
					{ email: 'person@example.test' },
					{ email: 'optional@example.test', role: 'optional' },
					{ email: 'room@example.test', role: 'resource' }
				]
			});
			expect(editor.getByLabelText('Calendar')).toBeDisabled();
			expect(editor.queryByRole('option', { name: 'Tentative' })).toBeNull();
			expect(editor.getByLabelText('Attendees (comma-separated emails)')).toHaveAttribute('readonly');
			expect(editor.getByLabelText('Optional attendees (comma-separated emails)')).toHaveAttribute('readonly');
			expect(editor.getByRole('button', { name: 'Add room' })).toBeDisabled();
			expect(editor.getByText('room@example.test').parentElement?.querySelector('button')).toBeDisabled();
			await fireEvent.input(editor.getByLabelText('Title'), { target: { value: 'Updated' } });
			await fireEvent.click(editor.getByRole('button', { name: 'Save changes' }));
			const patch = vi.mocked(updateEvent).mock.calls[0][1];
			expect(patch).not.toHaveProperty('calendarId');
			expect(patch).not.toHaveProperty('attendees');
			expect(patch).not.toHaveProperty('status');
			expect(patch).not.toHaveProperty('freeBusyStatus');
		});

		it.each([
			['tentative', 'busy', 'confirmed'],
			['tentative', 'free', 'confirmed'],
			['free', 'tentative', 'tentative']
		])('updates both availability fields from %s to %s', async (before, after, status) => {
			const editor = await editEvent({
				status: before === 'tentative' ? 'tentative' : 'confirmed', freeBusyStatus: before
			});
			await fireEvent.change(editor.getByLabelText('Show as'), { target: { value: after } });
			await fireEvent.click(editor.getByRole('button', { name: 'Save changes' }));
			expect(updateEvent).toHaveBeenCalledWith(overnight.id, expect.objectContaining({ freeBusyStatus: after, status }));
		});

		it('only offers a master update when a change needs transparency written', async () => {
			const editor = await editEvent({ recurrenceRule: 'FREQ=WEEKLY', status: 'tentative' });
			expect(editor.getByLabelText('Show as')).toHaveValue('tentative');
			await fireEvent.change(editor.getByLabelText('Show as'), { target: { value: 'free' } });
			const scope = await saveRecurring();
			expect(scope.getByRole('button', { name: 'This occurrence' })).toBeDisabled();
			expect(scope.getByRole('button', { name: 'This and following events' })).toBeDisabled();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			expect(updateEvent).toHaveBeenCalledWith(overnight.id, expect.objectContaining({
				freeBusyStatus: 'free', status: 'confirmed'
			}));
		});

		it('retries a refused series Meet attachment without repeating the master update', async () => {
			vi.mocked(createMeeting)
				.mockRejectedValueOnce(new MeetError({ status: 422, code: '', detail: 'Meeting rejected' }))
				.mockResolvedValueOnce({ meetingId: 314, slug: 'night', roomName: 'Night', chatChannelId: null });
			const editor = await editEvent({ recurrenceRule: 'FREQ=WEEKLY' });
			await fireEvent.click(editor.getByLabelText('Add setjoin Meet'));
			const scope = await saveRecurring();
			expect(scope.getByRole('button', { name: 'This occurrence' })).toBeDisabled();
			expect(scope.getByRole('button', { name: 'This and following events' })).toBeDisabled();
			expect(createMeeting).not.toHaveBeenCalled();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			expect(await screen.findByRole('alert')).toHaveTextContent('Meeting rejected');
			await fireEvent.click(screen.getByRole('button', { name: /retry.*meet/i }));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(createMeeting).toHaveBeenCalledTimes(2);
			expect(createMeeting).toHaveBeenLastCalledWith({
				calendarEventId: 712, title: overnight.title, scheduledStart: overnight.start, scheduledEnd: overnight.end
			});
			expect(updateEvent).toHaveBeenCalledTimes(1);
			expect(updateOccurrence).not.toHaveBeenCalled();
		});

		it('detaches Meet only after the recurring event save succeeds', async () => {
			const editor = await editEvent({ recurrenceRule: 'FREQ=DAILY', isMeeting: true });
			await fireEvent.click(editor.getByLabelText('Add setjoin Meet'));
			vi.mocked(updateEvent).mockRejectedValueOnce(new Error('Series rejected'));
			const scope = await saveRecurring();
			await fireEvent.click(scope.getByRole('button', { name: 'All events' }));
			expect(await screen.findByRole('alert')).toHaveTextContent('Series rejected');
			expect(updateEvent).toHaveBeenCalledTimes(1);
			const retry = await saveRecurring();
			await fireEvent.click(retry.getByRole('button', { name: 'All events' }));
			await waitFor(() => expect(updateEvent).toHaveBeenNthCalledWith(3, overnight.id, { isMeeting: false }));
			expect(createMeeting).not.toHaveBeenCalled();
		});

		it.each(['week', 'workweek', 'day'] as const)('clips overnight events to each local %s column', async (mode) => {
			selectedDate.set(new Date(2026, 5, 16));
			viewMode.set(mode);
			calendarEvents.events = [
				overnight,
				{ ...overnight, id: '713', title: 'Ends at midnight', end: new Date(2026, 5, 16).toISOString() }
			];
			const { container } = render(CalendarApp);
			const second = container.querySelector<HTMLElement>('[data-day="2026-06-16"]')!;
			const tail = second.querySelector<HTMLElement>('.timed-event')!;
			expect(second.querySelectorAll('.timed-event')).toHaveLength(1);
			expect(tail).toHaveTextContent(overnight.title);
			expect(tail).toHaveTextContent('00:00');
			expect(parseFloat(tail.style.top)).toBe(0);
			expect(parseFloat(tail.style.height)).toBeCloseTo(30 / 1440 * 100);
			if (mode !== 'day') {
				const head = container.querySelector<HTMLElement>('[data-day="2026-06-15"] .timed-event')!;
				expect(parseFloat(head.style.top)).toBeCloseTo(1410 / 1440 * 100);
				expect(parseFloat(head.style.height)).toBeCloseTo(30 / 1440 * 100);
				expect(head.querySelector('.resize-handle')).toBeNull();
			}
			await fireEvent.click(tail);
			await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
			expect(screen.getByLabelText('Start time')).toHaveValue('23:30');
			expect(screen.getByLabelText('End time')).toHaveValue('00:30');
		});

		it.each([false, true])('moves absolute alarms with a dragged continuation and rolls back on rejection (%s)', async (reject) => {
			const instant = (minutes: number) => new Date(2026, 5, 15, 23, minutes).toISOString();
			const alarms = [
				{ trigger: instant(15), action: 'DISPLAY' },
				{ trigger: instant(23), action: 'EMAIL' },
				{ trigger: '-PT10M' }
			];
			const shifted = [
				{ trigger: instant(30), action: 'DISPLAY' },
				{ trigger: instant(38), action: 'EMAIL' },
				{ trigger: '-PT10M' }
			];
			viewMode.set('week');
			calendarEvents.events = [{ ...overnight, valarm: alarms }];
			if (reject) vi.mocked(updateEvent).mockRejectedValueOnce(new Error('Move refused'));
			const { container } = render(CalendarApp);
			const column = container.querySelector<HTMLElement>('[data-day="2026-06-16"]')!;
			const event = column.querySelector<HTMLElement>('.timed-event')!;
			const rect = vi.spyOn(column, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 240, 1440));
			const previous = document.elementFromPoint;
			document.elementFromPoint = () => column;
			const patch = vi.mocked(calendarEvents.patchEventTimes).mockImplementation((id, start, end, guard) => {
				const current = calendarEvents.events[0];
				if (!guard || current.id !== id || current.start !== guard.expectedStart || current.end !== guard.expectedEnd) return false;
				calendarEvents.events = [{ ...current, start, end }];
				return true;
			});
			try {
				event.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, clientY: 5 }));
				window.dispatchEvent(new MouseEvent('pointermove', { bubbles: true, clientY: 20, cancelable: true }));
				window.dispatchEvent(new MouseEvent('pointerup', { bubbles: true, clientY: 20 }));
				await waitFor(() => expect(updateEvent).toHaveBeenCalledWith(overnight.id, {
					start: instant(45), end: instant(105), valarm: shifted
				}));
				await waitFor(() => expect(calendarEvents.events[0]).toMatchObject(reject
					? { ...overnight, valarm: alarms }
					: { start: instant(45), end: instant(105), valarm: shifted }));
			} finally {
				patch.mockReset();
				rect.mockRestore();
				document.elementFromPoint = previous;
			}
		});

		it('shifts custom alarms when editing an occurrence and blocks a split that would discard them', async () => {
			const editor = await editEvent({
				recurrenceRule: 'FREQ=DAILY',
				valarm: [{ trigger: new Date(2026, 5, 15, 23, 23).toISOString() }]
			});
			await fireEvent.input(editor.getByLabelText('Start time'), { target: { value: '23:45' } });
			const scope = await saveRecurring();
			expect(scope.getByRole('button', { name: 'This and following events' })).toBeDisabled();
			await fireEvent.click(scope.getByRole('button', { name: 'This occurrence' }));
			expect(updateOccurrence).toHaveBeenCalledWith(overnight.id, overnight.start, 'this', expect.objectContaining({
				valarm: [{ trigger: new Date(2026, 5, 15, 23, 38).toISOString() }]
			}));
			expect(updateEvent).not.toHaveBeenCalled();
			expect(createMeeting).not.toHaveBeenCalled();
		});

		it('prefills the date selected on the month, even east of UTC', async () => {
			render(CalendarApp);
			await fireEvent.click(screen.getByText('15'));
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-06-15');
			expect(screen.getByLabelText('End date')).toHaveValue('2026-06-15');
		});

		it('keeps an all-day entry at the two requested local midnights', async () => {
			render(CalendarApp);
			await fireEvent.click(screen.getByText('15'));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Company day' } });
			await fireEvent.click(screen.getByLabelText('All day'));
			await fireEvent.input(screen.getByLabelText('End date'), { target: { value: '2026-06-16' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			expect(createEvent).toHaveBeenCalledWith(expect.objectContaining({
				isAllDay: true,
				start: new Date(2026, 5, 15).toISOString(),
				end: new Date(2026, 5, 16).toISOString(),
			}));
		});

		it.each([
			['Title', 0, /title/i], ['Start date', 0, /start date/i],
			['End date', 0, /end date/i], ['Start time', 0, /start time/i], ['End time', 0, /end time/i],
		] as const)('identifies missing %s input %s while keeping the other fields', async (label, index, message) => {
			render(CalendarApp);
			await fireEvent.click(screen.getByText('15'));
			const title = screen.getByLabelText('Title');
			await fireEvent.input(title, { target: { value: 'Review' } });
			await fireEvent.input(screen.getByLabelText('Location'), { target: { value: 'Workshop' } });
			const field = screen.getAllByLabelText(label)[index];
			await fireEvent.input(field, { target: { value: '' } });
			await fireEvent.submit(title.closest('form')!);
			expect(screen.getByRole('alert')).toHaveTextContent(message);
			expect(field).toHaveFocus();
			expect(field).toHaveAttribute('aria-invalid', 'true');
			expect(screen.getByLabelText('Location')).toHaveValue('Workshop');
			expect(createEvent).not.toHaveBeenCalled();
		});

		it('requires a writable destination without trying a read-only calendar', async () => {
			calendars.set([{ id: 'cal1', name: 'Read only', isReadOnly: true }]);
			render(CalendarApp);
			await fireEvent.click(screen.getByText('15'));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Review' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			expect(screen.getByRole('alert')).toHaveTextContent(/writable calendar/i);
			expect(createEvent).not.toHaveBeenCalled();
		});

		it('creates a local 23:00 slot ending at midnight on the next day', async () => {
			viewMode.set('day');
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Create event at 23:00' }));
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-06-15');
			expect(screen.getByLabelText('End date')).toHaveValue('2026-06-16');
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Last hour' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			expect(createEvent).toHaveBeenCalledWith(expect.objectContaining({
				start: new Date(2026, 5, 15, 23).toISOString(),
				end: new Date(2026, 5, 16).toISOString(),
			}));
		});

		it('round-trips both instants when editing an overnight event', async () => {
			const detail = await openOvernight();
			await fireEvent.click(within(detail).getByRole('button', { name: 'Edit' }));
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-06-15');
			expect(screen.getByLabelText('End date')).toHaveValue('2026-06-16');
			await fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
			expect(updateEvent).toHaveBeenCalledWith(overnight.id, expect.objectContaining({
				start: overnight.start, end: overnight.end,
			}));
		});

		it('sends the same instants when the attendee accepts the prefilled proposal', async () => {
			const detail = await openOvernight();
			await fireEvent.click(within(detail).getByRole('button', { name: 'Propose new time' }));
			expect(screen.getByLabelText('Proposed start')).toHaveValue('2026-06-15T23:30');
			expect(screen.getByLabelText('Proposed end')).toHaveValue('2026-06-16T00:30');
			await fireEvent.click(screen.getByRole('button', { name: 'Send proposal' }));
			expect(proposeNewTime).toHaveBeenCalledWith(overnight.id, overnight.start, overnight.end);
		});

		it.each(['Enter', ' '])('activating an event with %j never starts a new event', async (key) => {
			calendarEvents.events = [overnight];
			const { container } = render(CalendarApp);
			const target = eventPill(container, overnight.title)!;
			target.focus();
			// jsdom does not synthesize the native button click for a keyboard event.
			const down = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
			const allowed = target.dispatchEvent(down);
			await tick();
			expect(screen.queryByLabelText('Title')).toBeNull();
			await fireEvent.keyUp(target, { key });
			if (allowed) await fireEvent.click(target);
			expect(screen.getByRole('dialog', { name: overnight.title })).toBeInTheDocument();
			expect(createEvent).not.toHaveBeenCalled();
		});

		it.each(['button', 'form'])('rejects reversed dates via the %s and preserves the draft', async (source) => {
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			const title = screen.getByLabelText('Title');
			await fireEvent.input(title, { target: { value: 'Do not lose' } });
			await fireEvent.input(screen.getByLabelText('End date'), { target: { value: '2026-06-13' } });
			if (source === 'button') await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			else await fireEvent.submit(title.closest('form')!);
			expect(createEvent).not.toHaveBeenCalled();
			expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent(/end/i);
			expect(title).toHaveValue('Do not lose');
		});

		it('keeps a rejected deletion visible and focused inside the original dialog', async () => {
			vi.mocked(deleteEvent).mockRejectedValueOnce(new Error('Calendar refused deletion'));
			const detail = await openOvernight();
			await fireEvent.click(within(detail).getByRole('button', { name: 'Delete' }));
			const alert = await within(detail).findByRole('alert');
			expect(alert).toHaveTextContent('Calendar refused deletion');
			expect(alert).toHaveFocus();
		});

		it('retries only a refused meeting after the event has been committed', async () => {
			vi.mocked(createMeeting)
				.mockRejectedValueOnce(new MeetError({ status: 422, code: '', detail: 'Meeting rejected' }))
				.mockResolvedValueOnce({ meetingId: 314, slug: 'night', roomName: 'Night', chatChannelId: null });
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Night shift' } });
			await fireEvent.click(screen.getByLabelText('Add setjoin Meet'));
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			const editor = within(screen.getByRole('dialog'));
			const alert = await editor.findByRole('alert');
			expect(alert).toHaveTextContent(/event.*saved/i);
			expect(alert).toHaveTextContent(/meeting rejected/i);
			expect(editor.queryByRole('button', { name: 'Create' })).toBeNull();
			await fireEvent.click(editor.getByRole('button', { name: /retry.*meet/i }));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(createEvent).toHaveBeenCalledTimes(1);
			expect(createMeeting).toHaveBeenCalledTimes(2);
			expect(createMeeting).toHaveBeenLastCalledWith(expect.objectContaining({ calendarEventId: 712 }));
		});

		it('checks the saved event after a lost meeting response without replaying either write', async () => {
			vi.mocked(createMeeting).mockRejectedValueOnce(new TypeError('Connection interrupted'));
			vi.mocked(readCalendarEvent)
				.mockRejectedValueOnce(new Error('Could not read the calendar'))
				.mockResolvedValueOnce({ ...overnight, isMeeting: false })
				.mockResolvedValueOnce({ ...overnight, isMeeting: true });
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Night shift' } });
			await fireEvent.click(screen.getByLabelText('Add setjoin Meet'));
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			expect(await screen.findByRole('alert')).toHaveTextContent(/unconfirmed/i);
			expect(screen.queryByRole('button', { name: /retry.*meet/i })).toBeNull();
			const check = screen.getByRole('button', { name: 'Check meeting status' });
			await fireEvent.click(check);
			expect(await screen.findByRole('alert')).toHaveTextContent(/could not read/i);
			await fireEvent.click(check);
			expect(await screen.findByRole('alert')).toHaveTextContent(/unconfirmed/i);
			await fireEvent.click(check);
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(readCalendarEvent).toHaveBeenLastCalledWith('712');
			expect(createEvent).toHaveBeenCalledTimes(1);
			expect(createMeeting).toHaveBeenCalledTimes(1);
		});

		it('confirms a detached meeting only after explicit false, without replaying writes', async () => {
			const detachEvent = {
				id: '8991', calendarId: 'cal1', title: 'Detach rehearsal',
				start: new Date(2026, 5, 17, 9, 0).toISOString(),
				end: new Date(2026, 5, 17, 10, 0).toISOString(),
				attendees: [{ email: 'guest@example.test', participationStatus: 'needs-action' }],
				organizer: { email: 'guest@example.test' },
			};
			calendarEvents.events = [{ ...detachEvent, isMeeting: true }];
			vi.mocked(updateEvent).mockReset()
				.mockResolvedValueOnce({ updated: { [detachEvent.id]: null } })
				.mockRejectedValueOnce(new TypeError('Connection interrupted'));
			vi.mocked(readCalendarEvent).mockReset()
				.mockResolvedValueOnce(undefined)
				.mockResolvedValueOnce(detachEvent)
				.mockResolvedValueOnce({ ...detachEvent, isMeeting: false });
			const { container } = render(CalendarApp);
			await fireEvent.click(eventPill(container, detachEvent.title)!);
			const detail = within(await screen.findByRole('dialog', { name: detachEvent.title }));
			await fireEvent.click(detail.getByRole('button', { name: /^edit(?: event)?$/i }));
			const editor = within(screen.getByRole('dialog'));
			const meet = await editor.findByLabelText('Add setjoin Meet');
			expect(meet).toBeChecked();
			await fireEvent.click(meet);
			await fireEvent.click(editor.getByRole('button', { name: /^save(?: changes)?$/i }));
			expect(await screen.findByRole('alert')).toHaveTextContent(/unconfirmed/i);
			expect(screen.queryByRole('button', { name: /retry.*meet/i })).toBeNull();
			const checkStatus = () => screen.getByRole('button', { name: 'Check meeting status' });
			for (const expectedRead of [1, 2]) {
				await fireEvent.click(checkStatus());
				await waitFor(() => expect(readCalendarEvent).toHaveBeenCalledTimes(expectedRead));
				await waitFor(() => expect(checkStatus()).toBeEnabled());
				expect(await screen.findByRole('alert')).toHaveTextContent(/unconfirmed/i);
				expect(screen.getByRole('dialog')).not.toBeNull();
				expect(updateEvent).toHaveBeenCalledTimes(2);
			}
			await fireEvent.click(checkStatus());
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(vi.mocked(readCalendarEvent).mock.calls).toEqual([['8991'], ['8991'], ['8991']]);
			expect(updateEvent).toHaveBeenCalledTimes(2);
			expect(updateEvent).toHaveBeenNthCalledWith(1, '8991', expect.objectContaining({ title: 'Detach rehearsal' }));
			expect(updateEvent).toHaveBeenNthCalledWith(2, '8991', { isMeeting: false });
			expect(createEvent).not.toHaveBeenCalled();
			expect(createMeeting).not.toHaveBeenCalled();
		});

		it('does not allow another save or close during the second write', async () => {
			const pending = Promise.withResolvers<Awaited<ReturnType<typeof createMeeting>>>();
			vi.mocked(createMeeting).mockReturnValueOnce(pending.promise);
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Handover' } });
			await fireEvent.click(screen.getByLabelText('Add setjoin Meet'));
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			await waitFor(() => expect(createMeeting).toHaveBeenCalledTimes(1));
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('button', { name: 'Create' })).toBeNull();
			expect(screen.getByRole('dialog')).toHaveTextContent(/updating the meeting/i);
			pending.resolve({ meetingId: 3, slug: 'shift', roomName: 'Shift', chatChannelId: null });
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(createEvent).toHaveBeenCalledTimes(1);
		});

		it('never requests a meeting when creation did not confirm an event ID', async () => {
			vi.mocked(createEvent).mockResolvedValueOnce({ created: {} });
			render(CalendarApp);
			await fireEvent.click(screen.getByText('15'));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Night shift' } });
			await fireEvent.click(screen.getByLabelText('Add setjoin Meet'));
			await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
			expect(await screen.findByRole('alert')).toHaveTextContent(/No event ID/i);
			expect(screen.queryByRole('button', { name: 'Create' })).toBeNull();
			expect(screen.queryByRole('button', { name: /retry.*meet/i })).toBeNull();
			expect(createMeeting).not.toHaveBeenCalled();
		});

		it('keeps a rejected save actionable in the editor, then accepts a corrected submission', async () => {
			vi.mocked(createEvent).mockRejectedValueOnce(new Error('Event was refused'));
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			const title = screen.getByLabelText('Title');
			await fireEvent.input(title, { target: { value: 'Review' } });
			await fireEvent.submit(title.closest('form')!);
			const alert = await within(screen.getByRole('dialog')).findByRole('alert');
			expect(alert).toHaveFocus();
			expect(alert).toHaveTextContent('Event was refused');
			expect(title).toHaveValue('Review');
			await fireEvent.input(title, { target: { value: 'Release review' } });
			await fireEvent.submit(title.closest('form')!);
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(createEvent).toHaveBeenLastCalledWith(expect.objectContaining({ title: 'Release review' }));
		});

		it.each(['Escape', 'backdrop', 'close'])('supports continuing or discarding an attendee edit via %s', async (exit) => {
			render(CalendarApp);
			const open = screen.getByRole('button', { name: 'New event' });
			await fireEvent.click(open);
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('dialog')).toBeNull();
			await fireEvent.click(open);
			const editor = screen.getByRole('dialog');
			const field = within(editor).getByLabelText('Attendees (comma-separated emails)');
			await fireEvent.input(field, { target: { value: 'person@example.test' } });
			if (exit === 'Escape') await fireEvent.keyDown(document, { key: 'Escape' });
			else if (exit === 'backdrop') await fireEvent.mouseDown(editor.parentElement!);
			else await fireEvent.click(within(editor).getByRole('button', { name: 'Close' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
			expect(field).toHaveValue('person@example.test');
			await fireEvent.click(within(editor).getByRole('button', { name: 'Cancel' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(createEvent).not.toHaveBeenCalled();
		});

		it('limits a shared read-only event to inspection', async () => {
			calendars.set([{ id: 'cal1', name: 'Read only', isReadOnly: true, isShared: true }]);
			const detail = await openOvernight();
			expect(within(detail).queryByRole('button', { name: 'Edit' })).toBeNull();
			expect(within(detail).queryByRole('button', { name: 'Delete' })).toBeNull();
			expect(screen.queryByRole('button', { name: 'Share' })).toBeNull();
		});
	});

	describe('calendar navigation and inclusive controls (#899)', () => {
		it.each(['week', 'workweek'] as const)('distinguishes the same hour on both sides of New Year in %s', async (mode) => {
			selectedDate.set(new Date(2026, 11, 31, 23, 45));
			viewMode.set(mode);
			render(CalendarApp);
			const last = screen.getByRole('button', { name: /December 31, 2026 Create event at 23:00/ });
			const next = screen.getByRole('button', { name: /January 1, 2027 Create event at 23:00/ });
			last.focus();
			await fireEvent.click(last);
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-12-31');
			expect(screen.getByLabelText('Start time')).toHaveValue('23:00');
			expect(screen.getByLabelText('End date')).toHaveValue('2027-01-01');
			expect(screen.getByLabelText('End time')).toHaveValue('00:00');
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(last).toHaveFocus();
			setLocale('zh');
			await tick();
			expect(next).toHaveAccessibleName(/2027年1月1日.*23:00.*新建事件/);
		});

		it('announces the selected local day when navigating an empty grid past midnight', async () => {
			selectedDate.set(new Date(2026, 11, 15));
			const { container } = render(CalendarApp);
			const cell = screen.getByRole('button', { name: /Create event on .*December 31/ });
			cell.focus();
			await fireEvent.keyDown(cell, { key: ' ' });
			await fireEvent.keyDown(document, { key: 'Escape' });
			await fireEvent.click(screen.getByRole('button', { name: 'Day' }));
			const midnight = () => screen.getByRole('button', { name: 'Create event at 00:00' });
			expect(midnight()).toHaveAccessibleDescription('Thursday, December 31, 2026');
			await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
			expect(screen.getByText('Friday, January 1, 2027')).toHaveAttribute('aria-live', 'polite');
			expect(midnight()).toHaveAccessibleDescription('Friday, January 1, 2027');
			await fireEvent.click(midnight());
			expect(screen.getByLabelText('Start date')).toHaveValue('2027-01-01');
			expect(screen.getByLabelText('Start time')).toHaveValue('00:00');
			await fireEvent.keyDown(document, { key: 'Escape' });
			await fireEvent.click(screen.getByRole('button', { name: 'Today' }));
			expect(container.querySelector('.day-column')).toHaveClass('today');
			await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
			expect(container.querySelector('.day-column')).not.toHaveClass('today');
		});

		it.each(['week', 'day'] as const)('aligns %s slots and the second clock at midnight and a spring transition', (mode) => {
			const zone = 'America/New_York';
			const saved = localStorage.getItem('sj-cal-tz2');
			localStorage.setItem('sj-cal-tz2', zone);
			try {
				selectedDate.set(new Date(2026, 2, 8));
				viewMode.set(mode);
				const { container } = render(CalendarApp);
				const slots = container.querySelectorAll<HTMLButtonElement>('[data-day="2026-03-08"] .hour-slot');
				const labels = container.querySelectorAll('.time-gutter + .time-gutter .time-label');
				expect(slots).toHaveLength(24);
				expect(labels).toHaveLength(24);
				const clock = new Intl.DateTimeFormat(localeCode(), {
					timeZone: zone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
				});
				// 02:00 is skipped in Los Angeles, but remains selectable in UTC and Shanghai.
				for (const hour of [0, 1, 2, 3]) {
					const local = new Date(2026, 2, 8, hour);
					const skipped = local.getHours() !== hour;
					expect(slots[hour].disabled).toBe(skipped);
					expect(labels[hour].textContent).toBe(skipped ? '' : clock.format(local));
				}
			} finally {
				if (saved === null) localStorage.removeItem('sj-cal-tz2');
				else localStorage.setItem('sj-cal-tz2', saved);
			}
		});

		it.each(['Asia/Tokyo', 'America/New_York'])('anchors the Work Week clock to a visible date after selecting Sunday (%s)', async (zone) => {
			const saved = localStorage.getItem('sj-cal-tz2');
			localStorage.setItem('sj-cal-tz2', zone);
			try {
				selectedDate.set(new Date(2026, 2, 1));
				const { container } = render(CalendarApp);
				const sunday = screen.getByRole('button', { name: /Create event on .*March 8, 2026/ });
				sunday.focus();
				await fireEvent.keyDown(sunday, { key: 'Enter' });
				await fireEvent.keyDown(document, { key: 'Escape' });
				await fireEvent.click(screen.getByRole('button', { name: 'Work Week' }));

				const columns = Array.from(container.querySelectorAll<HTMLElement>('.week-grid .day-column'));
				expect(columns.map((column) => column.dataset.day)).toEqual([
					'2026-03-02', '2026-03-03', '2026-03-04', '2026-03-05', '2026-03-06'
				]);
				for (const column of columns) {
					expect(within(column).getByRole('button', { name: /Create event at 02:00/ })).toBeEnabled();
				}
				const labels = container.querySelectorAll('.time-gutter + .time-gutter .time-label');
				const clock = new Intl.DateTimeFormat(localeCode(), {
					timeZone: zone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
				});
				const losAngeles = Intl.DateTimeFormat().resolvedOptions().timeZone === 'America/Los_Angeles';
				expect(labels[2].textContent).toBe(losAngeles && zone === 'Asia/Tokyo'
					? '19:00' : clock.format(new Date(2026, 2, 2, 2)));
				// New York's Sunday offset differs even when the viewer's zone is UTC.
				expect(labels[18].textContent).toBe(clock.format(new Date(2026, 2, 2, 18)));
				await fireEvent.click(screen.getByRole('button', { name: 'Day' }));
				expect(container.querySelector('.day-grid .day-column')).toHaveAttribute('data-day', '2026-03-08');
			} finally {
				if (saved === null) localStorage.removeItem('sj-cal-tz2');
				else localStorage.setItem('sj-cal-tz2', saved);
			}
		});

		it('retains the date selected with Enter when switching from month to day', async () => {
			render(CalendarApp);
			const cell = screen.getByRole('button', { name: /Create event on .*June 19/ });
			await fireEvent.keyDown(cell, { key: 'Enter' });
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-06-19');
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(cell).toHaveAttribute('aria-pressed', 'true');
			await fireEvent.click(screen.getByRole('button', { name: 'Day' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Create event at 12:00' }));
			expect(screen.getByLabelText('Start date')).toHaveValue('2026-06-19');
			expect(screen.getByLabelText('Start time')).toHaveValue('12:00');
		});

		it('shows midnight and noon on a 24-hour clock', async () => {
			calendarEvents.events = [{
				id: '801', calendarId: 'cal1', title: 'First shift',
				start: '2026-06-15T00:00:00', end: '2026-06-15T12:00:00',
			}];
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: /First shift/ }));
			expect(screen.getByRole('dialog')).toHaveTextContent('00:00 – 12:00');
		});

		it('moves by calendar month from a long month and back, then returns to today', async () => {
			selectedDate.set(new Date(2026, 0, 31));
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
			expect(screen.getByText('February 2026')).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
			expect(screen.getByText('January 2026')).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('button', { name: 'Today' }));
			const today = screen.getByRole('button', { current: 'date' });
			expect(today).toHaveAttribute('aria-pressed', 'true');
			expect(today).toHaveAccessibleName(/create event on/i);
		});

		it.each(['Enter', ' '])('opens the exact due task with %j, with a way back to the day', async (key) => {
			vi.mocked(fetchTasks).mockResolvedValueOnce([{
				id: 'task-77', title: 'File report', description: 'Collect feedback first',
				dueAt: '2026-06-15T15:10:00', priority: 3, status: 'needs-action',
			} as import('$lib/types/jmap').Task]);
			render(CalendarApp);
			const task = await screen.findByRole('button', { name: /File report/ });
			task.focus();
			const down = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
			const allowed = task.dispatchEvent(down);
			await tick();
			expect(screen.queryByLabelText('Title')).toBeNull();
			await fireEvent.keyUp(task, { key });
			if (allowed) await fireEvent.click(task);
			const detail = screen.getByRole('dialog', { name: 'File report' });
			expect(detail).toHaveTextContent('Collect feedback first');
			expect(detail).toHaveTextContent('15:10');
			await fireEvent.keyDown(detail, { key: 'Escape' });
			expect(task).toHaveFocus();
			expect(screen.getByText('June 2026')).toBeInTheDocument();
		});

		it('opens a fourth event and a task from the full-day list without creating anything', async () => {
			calendarEvents.events = [1, 2, 3, 4].map((id) => ({
				id: String(id), title: 'Appointment ' + id, calendarId: 'cal1',
				start: '2026-06-15T10:00:00', end: '2026-06-15T10:30:00',
			}));
			vi.mocked(fetchTasks).mockResolvedValueOnce([{
				id: 't4', title: 'Package notes', status: 'needs-action', dueAt: '2026-06-15T13:00:00',
				priority: 3,
			} as import('$lib/types/jmap').Task]);
			render(CalendarApp);
			const more = await screen.findByRole('button', { name: '+2 more' });
			more.focus();
			await fireEvent.click(more);
			const day = within(screen.getByRole('dialog', { name: /all items for .*June 15/i }));
			expect(day.getAllByRole('button', { name: /Appointment/ })).toHaveLength(4);
			await fireEvent.click(day.getByRole('button', { name: /Appointment 4/ }));
			expect(screen.getByRole('dialog', { name: 'Appointment 4' })).toBeInTheDocument();
			await fireEvent.keyDown(document, { key: 'Escape' });
			await fireEvent.click(day.getByRole('button', { name: 'Package notes' }));
			expect(screen.getByRole('dialog', { name: 'Package notes' })).toHaveTextContent('t4');
			await fireEvent.keyDown(document, { key: 'Escape' });
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(more).toHaveFocus();
			expect(screen.queryByLabelText('Title')).toBeNull();
			expect(createEvent).not.toHaveBeenCalled();
		});

		it('exposes visibility, sharing, work hours and secondary commands in the calendar panel', async () => {
			render(CalendarApp);
			const opener = screen.getByLabelText('Calendar options');
			opener.focus();
			await fireEvent.click(opener);
			const panel = within(screen.getByRole('dialog', { name: 'Calendar options' }));
			await fireEvent.click(panel.getByRole('checkbox', { name: 'Personal' }));
			expect(toggleCalendarVisibility).toHaveBeenCalledWith('cal1');
			expect(panel.getByRole('button', { name: 'Share' })).toBeEnabled();
			expect(panel.getByRole('button', { name: 'Import' })).toBeEnabled();
			expect(panel.getByRole('button', { name: 'Print' })).toBeEnabled();
			const work = panel.getByLabelText('Start of working hours');
			await fireEvent.input(work, { target: { value: '08:15' } });
			await fireEvent.change(work);
			expect(localStorage.getItem('sj-cal-work-start')).toBe('08:15');
			localStorage.removeItem('sj-cal-work-start');
			localStorage.removeItem('sj-cal-work-end');
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(opener).toHaveFocus();
			const view = screen.getByLabelText('Calendar view');
			await fireEvent.change(view, { target: { value: 'day' } });
			expect(screen.getByRole('button', { name: 'Create event at 14:00' })).toBeEnabled();
		});

		it('keeps subscription failures and partial results readable without hover', async () => {
			calendars.set([{ id: 'feed', name: 'Holidays' }, { id: 'team', name: 'Team' }]);
			calendarSubscriptionsMock.subscriptions = [
				{ id: 1, calendarId: 'feed', calendarName: 'Holidays', url: 'https://example.test/feed.ics',
					lastFetchAt: null, lastStatus: 'error', lastError: 'Feed unavailable', refreshIntervalMinutes: 15 },
				{ id: 2, calendarId: 'team', calendarName: 'Team', url: 'https://example.test/team.ics',
					lastFetchAt: null, lastStatus: 'partial', lastError: 'One invalid item', refreshIntervalMinutes: 15 },
			];
			render(CalendarApp);
			expect(screen.getByText('Sync failed').parentElement).toHaveTextContent('Feed unavailable');
			expect(screen.getByText('Partially synced').parentElement).toHaveTextContent('One invalid item');
		});

		it('updates view names, navigation, editor and month without losing draft values on a language change', async () => {
			render(CalendarApp);
			await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Keep this title' } });
			setLocale('zh');
			await tick();
			expect(screen.getByRole('dialog', { name: '新建事件' })).toBeInTheDocument();
			expect(screen.getByLabelText('标题')).toHaveValue('Keep this title');
			expect(screen.getByLabelText('开始日期')).toHaveValue('2026-06-15');
			expect(screen.getByRole('button', { name: '工作周' })).toBeInTheDocument();
			expect(screen.getByText('2026年6月')).toBeInTheDocument();
			setLocale('de');
			await tick();
			expect(screen.getByRole('button', { name: 'Nächster Zeitraum' })).toBeInTheDocument();
			expect(screen.getByText('Juni 2026')).toBeInTheDocument();
			expect(screen.getByLabelText('Startdatum')).toHaveValue('2026-06-15');
		});
	});

	it('an event with its own color renders with that (safeColor-guarded) color', async () => {
		calendarEvents.events = [
			{ id: 'e1', calendarId: 'cal1', title: 'Colored', start: '2026-06-15T10:00:00Z', end: '2026-06-15T11:00:00Z', color: '#ff0000' }
		];
		const { container } = render(CalendarApp);
		await vi.waitFor(() => expect(eventPill(container, 'Colored')).toBeTruthy());
		// jsdom serializes the inline style's #hex to rgb().
		expect(eventPill(container, 'Colored')!.getAttribute('style')).toContain('rgb(255, 0, 0)');
	});

	it('an event without a color falls back to the calendar color', async () => {
		calendarEvents.events = [
			{ id: 'e2', calendarId: 'cal1', title: 'Plain', start: '2026-06-15T10:00:00Z', end: '2026-06-15T11:00:00Z' }
		];
		const { container } = render(CalendarApp);
		await vi.waitFor(() => expect(eventPill(container, 'Plain')).toBeTruthy());
		// cal1's color from the mocked store (#4A90D9 → rgb).
		expect(eventPill(container, 'Plain')!.getAttribute('style')).toContain('rgb(74, 144, 217)');
	});

	it('a malicious (non-hex) event color is dropped, not interpolated raw', async () => {
		calendarEvents.events = [
			{ id: 'e3', calendarId: 'cal1', title: 'Evil', start: '2026-06-15T10:00:00Z', end: '2026-06-15T11:00:00Z', color: 'red;position:fixed;inset:0' }
		];
		const { container } = render(CalendarApp);
		await vi.waitFor(() => expect(eventPill(container, 'Evil')).toBeTruthy());
		const style = eventPill(container, 'Evil')!.getAttribute('style') ?? '';
		expect(style).not.toContain('position:fixed');
		expect(style).toContain('var(--app-calendar)');
	});

	it('picking a color in the editor includes it in the created event patch', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Party' } });
		await fireEvent.input(screen.getByLabelText('Color'), { target: { value: '#00ff00' } });
		await fireEvent.click(screen.getByText('Create').closest('button')!);
		await waitFor(() => {
			expect(createEvent).toHaveBeenCalledWith(expect.objectContaining({ color: '#00ff00' }));
		});
	});

	// ── Show-as (organizer free/busy status) ──

	it('defaults freeBusyStatus to busy and includes the chosen value in the created event patch', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Focus' } });
		const showAs = screen.getByLabelText('Show as') as HTMLSelectElement;
		expect(showAs.value).toBe('busy');
		await fireEvent.change(showAs, { target: { value: 'free' } });
		await fireEvent.click(screen.getByText('Create').closest('button')!);
		await waitFor(() => {
			expect(createEvent).toHaveBeenCalledWith(expect.objectContaining({ freeBusyStatus: 'free' }));
		});
	});

	it('editing an event pre-selects its freeBusyStatus in the Show-as select', async () => {
		calendarEvents.events = [
			{ id: 'e5', calendarId: 'cal1', title: 'Tentative one', start: '2026-06-15T10:00:00Z', end: '2026-06-15T11:00:00Z', freeBusyStatus: 'tentative' }
		];
		const { container } = render(CalendarApp);
		await vi.waitFor(() => expect(eventPill(container, 'Tentative one')).toBeTruthy());
		await fireEvent.click(eventPill(container, 'Tentative one')!);
		// Detail dialog → Edit opens the editor.
		await waitFor(() => expect(screen.getByText('Edit').closest('button')).toBeTruthy());
		await fireEvent.click(screen.getByText('Edit').closest('button')!);
		await waitFor(() => {
			const showAs = screen.getByLabelText('Show as') as HTMLSelectElement;
			expect(showAs.value).toBe('tentative');
		});
	});

	// ── Private (event privacy) ──

	it('checking the Private box sets privacy:private in the created event patch', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('New event').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Secret' } });
		const priv = screen.getByLabelText('Private') as HTMLInputElement;
		expect(priv.checked).toBe(false); // defaults to public (unchecked)
		await fireEvent.click(priv);
		await fireEvent.click(screen.getByText('Create').closest('button')!);
		await waitFor(() => {
			expect(createEvent).toHaveBeenCalledWith(expect.objectContaining({ privacy: 'private' }));
		});
	});

	it('editing a private event pre-checks the Private box', async () => {
		calendarEvents.events = [
			{ id: 'e6', calendarId: 'cal1', title: 'Hidden', start: '2026-06-15T10:00:00Z', end: '2026-06-15T11:00:00Z', privacy: 'private' }
		];
		const { container } = render(CalendarApp);
		await vi.waitFor(() => expect(eventPill(container, 'Hidden')).toBeTruthy());
		await fireEvent.click(eventPill(container, 'Hidden')!);
		await waitFor(() => expect(screen.getByText('Edit').closest('button')).toBeTruthy());
		await fireEvent.click(screen.getByText('Edit').closest('button')!);
		await waitFor(() => {
			const priv = screen.getByLabelText('Private') as HTMLInputElement;
			expect(priv.checked).toBe(true);
		});
	});

	// ── Webcal/ICS subscribe (WAVE-5 #10) ──

	it('clicking "Subscribe to calendar" opens the subscribe dialog', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('Subscribe to calendar').closest('button')!);
		await waitFor(() => {
			expect(screen.getByLabelText('Calendar URL')).toBeTruthy();
		});
	});

	it('submitting the subscribe dialog calls calendarSubscriptions.subscribe with the URL and name', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('Subscribe to calendar').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Calendar URL')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Calendar URL'), { target: { value: 'webcal://ex.test/feed.ics' } });
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Team Holidays' } });
		await fireEvent.click(screen.getByText('Subscribe').closest('button')!);
		await waitFor(() => {
			expect(calendarSubscriptionsMock.subscribe).toHaveBeenCalledWith('webcal://ex.test/feed.ics', 'Team Holidays');
		});
	});

	it('submitting the subscribe dialog with an empty URL shows a validation error and does not call subscribe', async () => {
		render(CalendarApp);
		await fireEvent.click(screen.getByText('Subscribe to calendar').closest('button')!);
		await waitFor(() => expect(screen.getByLabelText('Calendar URL')).toBeTruthy());
		await fireEvent.click(screen.getByText('Subscribe').closest('button')!);
		await waitFor(() => {
			expect(screen.getByText('Enter a calendar URL first.')).toBeTruthy();
		});
		expect(calendarSubscriptionsMock.subscribe).not.toHaveBeenCalled();
	});

	it("a subscribed calendar's row renders a Globe icon and its synced-ago text", async () => {
		calendarSubscriptionsMock.subscriptions = [{
			id: 1, calendarId: 'cal1', calendarName: 'Personal', url: 'https://ex.test/a.ics',
			lastFetchAt: '2026-06-15T08:00:00Z', lastStatus: 'ok', lastError: null, refreshIntervalMinutes: 15
		}];
		const { container } = render(CalendarApp);
		await waitFor(() => {
			expect(container.querySelector('.cal-sub-icon')).toBeTruthy();
			expect(screen.getByText('Updated 2h ago')).toBeTruthy();
		});
	});

	it("a subscribed calendar's row shows a failure dot when the last sync errored", async () => {
		calendarSubscriptionsMock.subscriptions = [{
			id: 1, calendarId: 'cal1', calendarName: 'Personal', url: 'https://ex.test/a.ics',
			lastFetchAt: '2026-06-15T08:00:00Z', lastStatus: 'error', lastError: "Couldn't reach that URL", refreshIntervalMinutes: 15
		}];
		const { container } = render(CalendarApp);
		await waitFor(() => {
			expect(container.querySelector('.cal-sub-dot--error')).toBeTruthy();
		});
		expect(container.querySelector('.cal-sub-dot--partial')).toBeFalsy();
	});

	it('a non-subscribed calendar row shows the ordinary Share button, not the subscription controls', () => {
		const { container } = render(CalendarApp);
		expect(container.querySelector('.cal-sub-icon')).toBeFalsy();
		expect(screen.getByLabelText('Share')).toBeTruthy();
	});

	it('clicking Unsubscribe opens a localized Dialog and confirms unsubscribe with the subscription id', async () => {
		calendarSubscriptionsMock.subscriptions = [{
			id: 42, calendarId: 'cal1', calendarName: 'Personal', url: 'https://ex.test/a.ics',
			lastFetchAt: null, lastStatus: 'pending', lastError: null, refreshIntervalMinutes: 15
		}];
		const confirmSpy = vi.spyOn(window, 'confirm').mockImplementation(() => {
			throw new Error('window.confirm must not be called');
		});
		const { container } = render(CalendarApp);
		await waitFor(() => expect(container.querySelector('.cal-sub-icon')).toBeTruthy());
		await fireEvent.click(screen.getByLabelText('Unsubscribe'));
		expect(confirmSpy).not.toHaveBeenCalled();
		const dialog = await screen.findByRole('dialog', { name: 'Unsubscribe' });
		expect(dialog).toHaveTextContent('Unsubscribe from "Personal"? Its events will be removed.');
		await fireEvent.click(dialog.querySelector('button.sj-btn--danger')!);
		await waitFor(() => {
			expect(calendarSubscriptionsMock.unsubscribe).toHaveBeenCalledWith(42);
		});
		expect(screen.queryByRole('dialog', { name: 'Unsubscribe' })).toBeNull();
	});

	it('declining the unsubscribe Dialog does not call unsubscribe', async () => {
		calendarSubscriptionsMock.subscriptions = [{
			id: 42, calendarId: 'cal1', calendarName: 'Personal', url: 'https://ex.test/a.ics',
			lastFetchAt: null, lastStatus: 'pending', lastError: null, refreshIntervalMinutes: 15
		}];
		const confirmSpy = vi.spyOn(window, 'confirm').mockImplementation(() => {
			throw new Error('window.confirm must not be called');
		});
		const { container } = render(CalendarApp);
		await waitFor(() => expect(container.querySelector('.cal-sub-icon')).toBeTruthy());
		await fireEvent.click(screen.getByLabelText('Unsubscribe'));
		const dialog = await screen.findByRole('dialog', { name: 'Unsubscribe' });
		await fireEvent.click(dialog.querySelector('button:not(.sj-btn--danger)')!);
		expect(confirmSpy).not.toHaveBeenCalled();
		expect(calendarSubscriptionsMock.unsubscribe).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog', { name: 'Unsubscribe' })).toBeNull();
	});

	it('renders week, work-week, and day time grids and opens a time-specific editor', async () => {
		calendarEvents.events = [
			{ id: 'timed', calendarId: 'cal1', title: 'Design review', start: '2026-06-15T10:00:00', end: '2026-06-15T11:30:00', location: 'Room 4' },
			{ id: 'all-day', calendarId: 'cal1', title: 'Holiday', start: '2026-06-15T00:00:00', end: '2026-06-16T00:00:00', isAllDay: true },
		];
		const { container } = render(CalendarApp);
		await fireEvent.click(screen.getByRole('button', { name: 'Week' }));
		await waitFor(() => expect(container.querySelectorAll('.week-grid .day-column')).toHaveLength(7));
		expect(screen.getByText('Design review')).toBeInTheDocument();
		expect(screen.getAllByText('Holiday').length).toBeGreaterThan(0);
		expect(container.querySelectorAll('.off-hours').length).toBeGreaterThan(0);

		await fireEvent.click(screen.getByRole('button', { name: 'Work Week' }));
		await waitFor(() => expect(container.querySelectorAll('.week-grid .day-column')).toHaveLength(5));
		await fireEvent.click(screen.getByRole('button', { name: 'Day' }));
		await waitFor(() => expect(container.querySelector('.day-grid')).toBeInTheDocument());
		expect(screen.getByText('Room 4')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Create event at 14:00' }));
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeInTheDocument());
		expect(screen.getByLabelText('Start time')).toHaveValue('14:00');
	});

	it('renders agenda event/task variants and follows empty agenda state', async () => {
		calendarEvents.events = [
			{ id: 'timed', calendarId: 'cal1', title: 'Customer call', start: '2026-06-15T10:00:00', end: '2026-06-15T11:00:00', location: 'Online' },
			{ id: 'all-day', calendarId: 'cal1', title: 'Offsite', start: '2026-06-16T00:00:00', end: '2026-06-17T00:00:00', isAllDay: true },
		];
		vi.mocked(fetchTasks).mockResolvedValue([{ id: 'task-1', title: 'Submit report', status: 'needs-action', priority: 5, dueAt: '2026-06-17T12:00:00' } as never]);
		const { container } = render(CalendarApp);
		await fireEvent.click(screen.getByRole('button', { name: 'Agenda' }));
		await waitFor(() => expect(container.querySelectorAll('.agenda-item')).toHaveLength(3));
		expect(screen.getByText('Customer call')).toBeInTheDocument();
		expect(screen.getByText(/All day/)).toBeInTheDocument();
		expect(screen.getByText('Submit report')).toBeInTheDocument();
	});

	it('renders complete event detail metadata and transitions to edit mode', async () => {
		calendarEvents.events = [{
			id: 'detail', calendarId: 'cal1', title: 'Planning', start: '2026-06-15T10:00:00', end: '2026-06-15T11:00:00',
			location: 'Board room', description: 'Quarterly plan', recurrenceRule: 'FREQ=WEEKLY',
			organizer: { email: 'owner@test', name: 'Owner' },
			attendees: [
				{ email: 'a@test', name: 'Alice', role: 'required', participationStatus: 'accepted' },
				{ email: 'b@test', name: 'Bob', role: 'optional', participationStatus: 'declined' },
			],
		} as never];
		const { container } = render(CalendarApp);
		await waitFor(() => expect(eventPill(container, 'Planning')).toBeTruthy());
		await fireEvent.click(eventPill(container, 'Planning')!);
		await waitFor(() => expect(screen.getByRole('dialog', { name: 'Planning' })).toBeInTheDocument());
		expect(screen.getByText('Board room')).toBeInTheDocument();
		expect(screen.getByText('Quarterly plan')).toBeInTheDocument();
		expect(screen.getByText('Owner')).toBeInTheDocument();
		expect(screen.getByText('Alice')).toBeInTheDocument();
		expect(screen.getByText('FREQ=WEEKLY')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		await waitFor(() => expect(screen.getByRole('dialog', { name: 'Edit event' })).toBeInTheDocument());
		expect(screen.getByLabelText('Location')).toHaveValue('Board room');
	});

	it('renders ListSkeleton instead of a centered spinner while calendar events load', () => {
		calendarEvents.loading = true;
		try {
			const { container } = render(CalendarApp);
			expect(container.querySelector('.sj-skeleton')).not.toBeNull();
			expect(container.querySelector('.sj-spinner')).toBeNull();
			expect(screen.getByRole('status', { name: 'Loading calendar…' }).getAttribute('aria-busy')).toBe('true');
		} finally {
			calendarEvents.loading = false;
		}
	});
});
