import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import CalendarApp from './CalendarApp.svelte';
import ContactsApp from './ContactsApp.svelte';
import TasksApp from './TasksApp.svelte';
import { Toast, clearToasts } from '$lib/components/ui';
import { calendars, openSharedCalendar, reset as resetCalendar, selectedDate, viewMode as calViewMode } from '$lib/stores/calendar';
import { calendarEvents } from '$lib/stores/calendarEvents.svelte';
import { addressBooks, reset as resetContacts } from '$lib/stores/contacts';
import { resetGroups } from '$lib/stores/contactGroups';
import { reset as resetTasks, viewMode as tasksViewMode } from '$lib/stores/tasks';
import { onTaskListPush, reset as resetTaskLists } from '$lib/stores/taskLists';
import { calendarSubscriptions } from '$lib/stores/calendarSubscriptions.svelte';
import { resetJmapAuthContext } from '$lib/jmap/client';
import { disconnect as disconnectWebSocket } from '$lib/jmap/websocket';
import { getWebmailSyncCoordinator, resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import { resetSharedCriticalActivityForTests } from '$lib/offline/criticalScope';
import type { CalendarEvent, ContactCard, Task, TaskList } from '$lib/types/jmap';

interface Deferred<T> {
	promise: Promise<T>;
	resolve: (value: T) => void;
	reject: (reason?: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

async function flushMicrotasks(turns = 60): Promise<void> {
	for (let i = 0; i < turns; i++) {
		await Promise.resolve();
	}
}

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSED = 3;
	static instances: FakeWebSocket[] = [];
	readyState = FakeWebSocket.CONNECTING;
	sent: string[] = [];
	onopen: (() => void) | null = null;
	onmessage: ((ev: { data: string }) => void) | null = null;
	onclose: (() => void) | null = null;
	onerror: (() => void) | null = null;
	constructor(_url: string) {
		FakeWebSocket.instances.push(this);
	}
	open(): void {
		this.readyState = FakeWebSocket.OPEN;
		this.onopen?.();
	}
	send(data: string): void {
		this.sent.push(data);
	}
	close(): void {
		this.readyState = FakeWebSocket.CLOSED;
		this.onclose?.();
	}
}

function jsonResponse(body: unknown, status = 200): Response {
	return {
		ok: status >= 200 && status < 300,
		status,
		json: async () => body,
		text: async () => JSON.stringify(body),
	} as unknown as Response;
}

const PRIMARY_SCOPE = { kind: 'mailbox' as const, id: 'primary' };

const CAL_INIT_EVENT: CalendarEvent = {
	id: 'ev-init',
	calendarId: 'cal1',
	title: 'Cal Initial Event',
	start: '2026-06-15T10:00:00',
	end: '2026-06-15T11:00:00',
};

const CAL_RECONNECT_EVENT: CalendarEvent = {
	id: 'ev-reconn',
	calendarId: 'cal1',
	title: 'Cal Reconnected Event',
	start: '2026-06-15T13:00:00',
	end: '2026-06-15T14:00:00',
};

const CONTACT_INIT: ContactCard = {
	id: 'ct-init',
	addressbookId: 'ab1',
	displayName: 'Alice Initial',
	emails: [{ type: 'work', address: 'alice@test.local' }],
};

const CONTACT_RECONNECT: ContactCard = {
	id: 'ct-reconn',
	addressbookId: 'ab1',
	displayName: 'Bob Reconnected',
	emails: [{ type: 'work', address: 'bob@test.local' }],
};

const TASK_INIT: Task = {
	id: '81',
	title: 'Task Initial Item',
	status: 'needs-action',
	priority: 5,
};

const TASK_RECONNECT: Task = {
	id: 'tk-reconn',
	title: 'Task Reconnected Item',
	status: 'needs-action',
	priority: 9,
};

function createLifecycleHarness() {
	let sharedAccess: 'read' | 'freebusy' | null = 'read';
	let sharedOccurrence: 'public' | 'private' | 'removed' = 'public';
	let currentEvents: CalendarEvent[] = [CAL_INIT_EVENT];
	let currentContacts: ContactCard[] = [CONTACT_INIT];
	let currentTasks: Task[] = [TASK_INIT];
	let currentTaskLists: TaskList[] = [];
	const currentListTasks: Record<string, Task[]> = {};
	const knownTasksById: Record<string, Task> = { [TASK_INIT.id]: TASK_INIT };

	const pendingCalendarGet: Deferred<Array<{ id: string; name: string; color: string }>>[] = [];
	const pendingCalendarSet: Deferred<Record<string, unknown>>[] = [];
	const pendingAddressBookGet: Deferred<Array<{ id: string; name: string }>>[] = [];
	const pendingContactQuery: Deferred<ContactCard[]>[] = [];
	const pendingGalSearch: Array<{ text: string; deferred: Deferred<ContactCard[]> }> = [];
	const pendingTaskListGet: Deferred<unknown[]>[] = [];
	const pendingListTaskReads: Array<{ listId: string; deferred: Deferred<Task[]> }> = [];
	const pendingTaskQuery: Array<{ filter: Record<string, unknown>; deferred: Deferred<Task[]> }> = [];
	const pendingTaskSet: Deferred<void>[] = [];
	const recordedContactFilters: Array<Record<string, unknown>> = [];
	const recordedGalQueries: string[] = [];

	let holdNextCalendarGet = false;
	let holdNextCalendarSet = false;
	let holdNextAddressBookGet = false;
	let holdNextContactQuery = false;
	let holdNextGalSearch = false;
	let holdNextTaskListGet = false;
	let holdAllListTaskReads = false;
	let holdAllTaskQueries = false;
	let holdNextTaskSet = false;
	let nextTaskSetError: Error | null = null;
	let nextCalendarQueryError: Error | null = null;
	const restoredTitles: string[] = [];

	const counts = {
		calendarRefresh: 0,
		contactsRefresh: 0,
		galSearch: 0,
		tasksRefresh: 0,
		taskGet: 0,
	};

	const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
		const url = typeof input === 'string' ? input : input.toString();

		if (url.includes('/.well-known/jmap')) {
			return jsonResponse({
				apiUrl: '/jmap',
				downloadUrl: '/blobs',
				uploadUrl: '/blobs',
				username: 'alice@test.local',
				accounts: { '71': { name: 'alice@test.local', isPersonal: true, accountCapabilities: {} } },
				primaryAccounts: {
					'urn:ietf:params:jmap:mail': '71',
					'urn:ietf:params:jmap:calendars': '71',
					'urn:ietf:params:jmap:contacts': '71',
					'urn:ietf:params:jmap:tasks': '71',
				},
				capabilities: { 'urn:ietf:params:jmap:core': {} },
			});
		}

		if (url.includes('/api/calendar/subscriptions')) {
			return jsonResponse({ subscriptions: [] });
		}

		if (url.includes('/jmap')) {
			const body = init?.body ? JSON.parse(init.body as string) : {};
			const methodCalls: Array<[string, Record<string, unknown>, string]> = body.methodCalls || [];
			const responses: unknown[] = [];

			for (const [name, args, callId] of methodCalls) {
				if (name === 'Calendar/get') {
					if (holdNextCalendarGet) {
						holdNextCalendarGet = false;
						const d = createDeferred<Array<{ id: string; name: string; color: string }>>();
						pendingCalendarGet.push(d);
						const list = await d.promise;
						responses.push([name, { accountId: '71', list, state: 'c1' }, callId]);
					} else {
						responses.push([name, { accountId: '71', list: [{ id: 'cal1', name: 'Personal', color: '#4A90D9' }], state: 'c1' }, callId]);
					}
				} else if (name === 'Calendar/getShared') {
					const list = sharedAccess ? [{ id: 'shared', name: 'Shared', shareLevel: sharedAccess }] : [];
					responses.push([name, { accountId: '97', ownerEmail: args.ownerEmail, list }, callId]);
				} else if (name === 'CalendarEvent/getShared') {
					const event = { ...CAL_INIT_EVENT, id: 'other', calendarId: 'shared',
						isReadOnly: true, isAllDay: false, timeZone: 'UTC', status: 'confirmed', recurrenceRule: null,
						...(sharedAccess === 'read' && sharedOccurrence === 'public'
							? { title: 'Shared appointment', location: 'Private room', description: 'Private notes' }
							: { title: 'Busy', location: null, description: null }) };
					responses.push([name, {
						accountId: '97', ownerEmail: args.ownerEmail, list: sharedOccurrence === 'removed' ? [] : [event]
					}, callId]);
				} else if (name === 'Identity/get') {
					responses.push([name, { list: [], state: 'i1' }, callId]);
				} else if (name === 'Calendar/delegateList') {
					responses.push([name, { list: [] }, callId]);
				} else if (name === 'CalendarEvent/query') {
					counts.calendarRefresh += 1;
					if (nextCalendarQueryError) {
						const error = nextCalendarQueryError;
						nextCalendarQueryError = null;
						throw error;
					}
					responses.push([name, {
						accountId: '71', state: 'ce1', position: args.position,
						ids: currentEvents.map((e) => e.id), total: currentEvents.length
					}, callId]);
				} else if (name === 'CalendarEvent/get') {
					const ids = new Set((args.ids as string[]) || []);
					responses.push([name, { accountId: '71', list: currentEvents.filter((e) => ids.has(e.id)), state: 'ce1' }, callId]);
				} else if (name === 'CalendarEvent/set') {
					if (holdNextCalendarSet) {
						holdNextCalendarSet = false;
						const d = createDeferred<Record<string, unknown>>();
						pendingCalendarSet.push(d);
						const payload = await d.promise;
						responses.push([name, payload, callId]);
					} else {
						responses.push([name, { updated: args.update ?? {} }, callId]);
					}
				} else if (name === 'AddressBook/get') {
					if (holdNextAddressBookGet) {
						holdNextAddressBookGet = false;
						const d = createDeferred<Array<{ id: string; name: string }>>();
						pendingAddressBookGet.push(d);
						const list = await d.promise;
						responses.push([name, { accountId: '71', list, state: 'ab1' }, callId]);
					} else {
						responses.push([name, { accountId: '71', list: [{ id: 'ab1', name: 'Personal' }], state: 'ab1' }, callId]);
					}
				} else if (name === 'ContactCard/directoryTree') {
					responses.push([name, { list: [], state: 'dt1' }, callId]);
				} else if (name === 'ContactGroup/query') {
					responses.push([name, { ids: [] }, callId]);
				} else if (name === 'ContactCard/query') {
					counts.contactsRefresh += 1;
					const page = { accountId: '71', state: 'cg1', position: args.position };
					const filter = (args.filter ?? {}) as Record<string, unknown>;
					recordedContactFilters.push(filter);
					if (holdNextContactQuery) {
						holdNextContactQuery = false;
						const d = createDeferred<ContactCard[]>();
						pendingContactQuery.push(d);
						const list = await d.promise;
						responses.push([name, { ...page, ids: list.map((c) => c.id), total: list.length }, callId]);
					} else {
						const q = typeof filter.text === 'string' ? filter.text.trim().toLowerCase() : '';
						const matched = q
							? currentContacts.filter((c) => (c.displayName || '').toLowerCase().includes(q))
							: currentContacts;
						const position = Number(args.position);
						const ids = matched.slice(position, position + Number(args.limit)).map((c) => c.id);
						responses.push([name, { ...page, ids, total: matched.length }, callId]);
					}
				} else if (name === 'ContactCard/get') {
					const ids = new Set((args.ids as string[]) || []);
					responses.push([name, { accountId: '71', list: currentContacts.filter((c) => ids.has(c.id)), state: 'cg1' }, callId]);
				} else if (name === 'ContactCard/galSearch') {
					counts.galSearch += 1;
					const text = typeof args.text === 'string' ? args.text : '';
					recordedGalQueries.push(text);
					if (holdNextGalSearch) {
						holdNextGalSearch = false;
						const deferred = createDeferred<ContactCard[]>();
						pendingGalSearch.push({ text, deferred });
						const list = await deferred.promise;
						responses.push([name, { accountId: '71', list }, callId]);
					} else {
						responses.push([name, { accountId: '71', list: currentContacts }, callId]);
					}
				} else if (name === 'TaskList/get') {
					if (holdNextTaskListGet) {
						holdNextTaskListGet = false;
						const d = createDeferred<unknown[]>();
						pendingTaskListGet.push(d);
						const list = await d.promise;
						responses.push([name, { lists: list, state: 'tl1' }, callId]);
					} else {
						responses.push([name, { lists: currentTaskLists, state: 'tl1' }, callId]);
					}
				} else if (name === 'TaskList/tasks') {
					const listId = String(args.listId ?? '');
					if (holdAllListTaskReads) {
						const deferred = createDeferred<Task[]>();
						pendingListTaskReads.push({ listId, deferred });
						const list = await deferred.promise;
						responses.push([name, { list, state: 'lt1' }, callId]);
					} else {
						responses.push([name, { list: currentListTasks[listId] ?? [], state: 'lt1' }, callId]);
					}
				} else if (name === 'TaskList/taskSet') {
					responses.push([name, {
						updated: args.update ? Object.keys(args.update as Record<string, unknown>) : [],
						created: args.create ?? {},
						destroyed: args.destroy ?? [],
					}, callId]);
				} else if (name === 'Task/query') {
					const filter = (args.filter ?? {}) as Record<string, unknown>;
					const isCalendarDueQuery = 'afterDue' in filter || 'beforeDue' in filter;
					if (isCalendarDueQuery) {
						responses.push([name, { accountId: '71', state: 'tk1', position: args.position, ids: [], total: 0 }, callId]);
					} else {
						counts.tasksRefresh += 1;
						if (holdAllTaskQueries) {
							const deferred = createDeferred<Task[]>();
							pendingTaskQuery.push({ filter, deferred });
							const list = await deferred.promise;
							for (const t of list) knownTasksById[t.id] = t;
							responses.push([name, { ids: list.map((t) => t.id), total: list.length }, callId]);
						} else {
							const q = typeof filter.text === 'string' ? filter.text.trim().toLowerCase() : '';
							const matched = q
								? currentTasks.filter((t) => (t.title || '').toLowerCase().includes(q))
								: currentTasks;
							responses.push([name, { ids: matched.map((t) => t.id), total: matched.length }, callId]);
						}
					}
				} else if (name === 'Task/get') {
					counts.taskGet += 1;
					const ids = (args.ids as string[]) || [];
					const currentById: Record<string, Task> = {};
					for (const t of currentTasks) currentById[t.id] = t;
					const resolved = ids.map((id) => currentById[id] ?? knownTasksById[id]).filter(Boolean);
					responses.push([name, { list: resolved, state: 'tk1' }, callId]);
				} else if (name === 'Task/set') {
					if (holdNextTaskSet) {
						holdNextTaskSet = false;
						const d = createDeferred<void>();
						pendingTaskSet.push(d);
						await d.promise;
					}
					if (nextTaskSetError) {
						const err = nextTaskSetError;
						nextTaskSetError = null;
						throw err;
					}
					if (args.create) {
						const created = args.create as { k1: { title: string } };
						restoredTitles.push(created.k1.title);
						responses.push([name, { created: { k1: { id: '82' } } }, callId]);
					} else if (args.destroy) {
						responses.push([name, { destroyed: args.destroy }, callId]);
					} else {
						responses.push([name, { updated: args.update ? Object.keys(args.update as Record<string, unknown>) : [] }, callId]);
					}
				} else {
					responses.push([name, {}, callId]);
				}
			}

			return jsonResponse({ methodResponses: responses });
		}

		throw new Error(`Unexpected fetch in PimSyncLifecycle.test.ts: ${url}`);
	});

	vi.stubGlobal('fetch', fetchMock);

	return {
		counts,
		pendingCalendarGet,
		pendingCalendarSet,
		pendingAddressBookGet,
		pendingContactQuery,
		pendingGalSearch,
		pendingTaskListGet,
		pendingListTaskReads,
		pendingTaskQuery,
		pendingTaskSet,
		recordedContactFilters,
		recordedGalQueries,
		setSharedOccurrence(state: 'private' | 'removed') {
			sharedOccurrence = state;
		},
		setSharedAccess(level: 'freebusy' | null) {
			sharedAccess = level;
		},
		holdCalendarInitOnce() {
			holdNextCalendarGet = true;
		},
		holdCalendarSetOnce() {
			holdNextCalendarSet = true;
		},
		holdAddressBookInitOnce() {
			holdNextAddressBookGet = true;
		},
		holdContactQueryOnce() {
			holdNextContactQuery = true;
		},
		holdGalSearchOnce() {
			holdNextGalSearch = true;
		},
		holdTaskListInitOnce() {
			holdNextTaskListGet = true;
		},
		setHoldTaskQueries(hold: boolean) {
			holdAllTaskQueries = hold;
		},
		setHoldListTaskReads(hold: boolean) {
			holdAllListTaskReads = hold;
		},
		holdNextTaskSetOnce() {
			holdNextTaskSet = true;
		},
		restoredTitles,
		rejectNextCalendarQueryOnce(err: Error) {
			nextCalendarQueryError = err;
		},
		rejectNextTaskSetOnce(err: Error) {
			nextTaskSetError = err;
		},
		setEvents(list: CalendarEvent[]) {
			currentEvents = list;
		},
		setContacts(list: ContactCard[]) {
			currentContacts = list;
		},
		setTasks(list: Task[]) {
			currentTasks = list;
			for (const t of list) knownTasksById[t.id] = t;
		},
		setTaskLists(lists: TaskList[], tasksByList: Record<string, Task[]> = {}) {
			currentTaskLists = lists;
			for (const [id, list] of Object.entries(tasksByList)) currentListTasks[id] = list;
		},
		snapshotCounts() {
			return { ...counts };
		},
	};
}

async function triggerControlledReconnect(): Promise<void> {
	const coord = getWebmailSyncCoordinator('member');
	coord.handleReconnect();
	await coord.flush();
}

describe('Calendar, Contacts, and Tasks SyncCoordinator lifecycle (#845)', () => {
	beforeEach(() => {
		FakeWebSocket.instances = [];
		vi.stubGlobal('WebSocket', FakeWebSocket as unknown as typeof WebSocket);
		localStorage.clear();
		localStorage.setItem('directoryMode', 'false');
		resetWebmailSyncRuntimeForTests();
		disconnectWebSocket();
		resetSharedCriticalActivityForTests();
		resetJmapAuthContext();
		resetCalendar();
		calendarEvents.reset();
		resetContacts();
		resetGroups();
		resetTasks();
		resetTaskLists();
		calendarSubscriptions.reset();
		calViewMode.set('month');
		selectedDate.set(new Date('2026-06-15T12:00:00'));
		tasksViewMode.set('list');
	});

	afterEach(() => {
		clearToasts();
		resetWebmailSyncRuntimeForTests();
		disconnectWebSocket();
		resetSharedCriticalActivityForTests();
		resetJmapAuthContext();
		resetCalendar();
		calendarEvents.reset();
		resetContacts();
		resetGroups();
		resetTasks();
		resetTaskLists();
		calendarSubscriptions.reset();
		vi.unstubAllGlobals();
	});

	describe('CalendarApp', () => {
		it('keeps the last calendar hidden on reconnect and shows it again only when checked', async () => {
			createLifecycleHarness();
			render(CalendarApp);
			await screen.findByText(/Cal Initial Event/);
			const checkbox = screen.getByRole('checkbox', { name: 'Personal' });
			expect(checkbox).toBeChecked();
			await fireEvent.click(checkbox);
			expect(checkbox).not.toBeChecked();
			expect(screen.queryByText(/Cal Initial Event/)).toBeNull();
			await triggerControlledReconnect();
			expect(screen.queryByText(/Cal Initial Event/)).toBeNull();
			await fireEvent.click(screen.getByRole('checkbox', { name: 'Personal' }));
			await screen.findByText(/Cal Initial Event/);
		});

		it.each(['freebusy', null, 'private', 'removed'] as const)('clears shared details on reconnect after %s', async (level) => {
			const h = createLifecycleHarness();
			const view = render(CalendarApp);
			await screen.findByText(/Cal Initial Event/);
			await openSharedCalendar('alice@example.test');
			await calendarEvents.reload();
			await fireEvent.click(await screen.findByText(/Shared appointment/));
			const dialog = await screen.findByRole('dialog');
			expect(dialog).toHaveTextContent('Private room');
			expect(dialog).toHaveTextContent('Private notes');

			if (level === 'private' || level === 'removed') h.setSharedOccurrence(level);
			else h.setSharedAccess(level);
			await triggerControlledReconnect();
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
			expect(screen.queryByText(/Shared appointment/)).toBeNull();
			expect(calendarEvents.events).toEqual(level && level !== 'removed'
				? [CAL_INIT_EVENT, expect.objectContaining({ calendarId: 'shared', title: 'Busy' })]
				: [CAL_INIT_EVENT]);
			expect(get(calendarEvents.sharedOwners)).toEqual(level ? ['alice@example.test'] : []);
			if (level === 'private' || level === 'removed') {
				expect(get(calendars).find((c) => c.id === 'shared')?.shareLevel).toBe('read');
			}
			view.unmount();
		});

		it('reconciles the same attendee copy on reconnect after a move and a retained cancellation', async () => {
			const h = createLifecycleHarness();
			const view = render(CalendarApp);
			await screen.findByText(/Cal Initial Event/);

			const moved = { ...CAL_RECONNECT_EVENT, id: CAL_INIT_EVENT.id, status: 'confirmed' };
			h.setEvents([moved]);
			await triggerControlledReconnect();
			await screen.findByText(/Cal Reconnected Event/);
			expect(screen.queryByText(/Cal Initial Event/)).toBeNull();
			expect(calendarEvents.events).toEqual([moved]);

			h.setEvents([{ ...moved, status: 'cancelled' }]);
			await triggerControlledReconnect();
			await waitFor(() => expect(screen.queryByText(/Cal Reconnected Event/)).toBeNull());
			expect(calendarEvents.events).toEqual([]);
			view.unmount();
		});

		it('normal-order control: live view refreshes once on reconnect, closed view refreshes zero times', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			const view = render(CalendarApp);

			await waitFor(() => {
				expect(screen.getByText(/Cal Initial Event/)).toBeInTheDocument();
				expect(coord.getState('pim:calendar', PRIMARY_SCOPE)).not.toBeNull();
			});
			const initialTraffic = h.snapshotCounts();
			expect(initialTraffic.calendarRefresh).toBe(1);

			// Reconnect #1 while open -> refreshes once and displays updated event.
			h.setEvents([CAL_RECONNECT_EVENT]);
			await triggerControlledReconnect();
			await waitFor(() => {
				expect(screen.getByText(/Cal Reconnected Event/)).toBeInTheDocument();
			});
			expect(h.counts.calendarRefresh - initialTraffic.calendarRefresh).toBe(1);

			// Close view -> unregisters consumer; reconnect #2 triggers 0 refreshes.
			view.unmount();
			expect(coord.getState('pim:calendar', PRIMARY_SCOPE)).toBeNull();
			const afterClose = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.calendarRefresh - afterClose.calendarRefresh).toBe(0);
		});

		it('leaving during delayed initial load registers no consumer and issues zero refreshes on reconnect', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			h.holdCalendarInitOnce();

			const view = render(CalendarApp);
			await waitFor(() => expect(h.pendingCalendarGet).toHaveLength(1));

			view.unmount();
			h.pendingCalendarGet[0].resolve([{ id: 'cal1', name: 'Personal', color: '#4A90D9' }]);
			await flushMicrotasks();

			expect(coord.getState('pim:calendar', PRIMARY_SCOPE)).toBeNull();
			const beforeReconnect = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.calendarRefresh - beforeReconnect.calendarRefresh).toBe(0);
		});

		it('closing slow first instance and opening fast second instance keeps reconnect bound only to second until closed', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');

			h.holdCalendarInitOnce();
			const slowView = render(CalendarApp);
			await waitFor(() => expect(h.pendingCalendarGet).toHaveLength(1));
			slowView.unmount();

			const fastView = render(CalendarApp);
			await waitFor(() => {
				expect(screen.getByText(/Cal Initial Event/)).toBeInTheDocument();
				expect(coord.getState('pim:calendar', PRIMARY_SCOPE)).not.toBeNull();
			});

			// Complete old first instance's slow init load AFTER second instance is already live (with distinguishable stale calendar).
			h.pendingCalendarGet[0].resolve([{ id: 'cal-stale', name: 'Stale Cal', color: '#000000' }]);
			await flushMicrotasks();
			expect(get(calendars).map((c) => c.id)).toEqual(['cal1']);

			const beforeReconnect = h.snapshotCounts();
			h.setEvents([CAL_RECONNECT_EVENT]);
			await triggerControlledReconnect();

			await waitFor(() => {
				expect(screen.getByText(/Cal Reconnected Event/)).toBeInTheDocument();
			});
			expect(h.counts.calendarRefresh - beforeReconnect.calendarRefresh).toBe(1);

			// Close second instance -> neither instance refreshes on subsequent reconnect.
			fastView.unmount();
			expect(coord.getState('pim:calendar', PRIMARY_SCOPE)).toBeNull();
			const afterClose = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.calendarRefresh - afterClose.calendarRefresh).toBe(0);
		});

		it('repeated entry/exit keeps sibling consumer on the same mailbox refreshing once per reconnect', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			let siblingRefreshCount = 0;
			const offSibling = coord.register({
				consumerId: 'inbox:primary',
				scope: PRIMARY_SCOPE,
				lane: 'background',
				debounceMs: 0,
				runDeltaStep: async () => {
					siblingRefreshCount += 1;
					return { kind: 'complete', recordsProcessed: 1 };
				},
			});

			try {
				// Early exit cycle
				h.holdCalendarInitOnce();
				const v1 = render(CalendarApp);
				await waitFor(() => expect(h.pendingCalendarGet).toHaveLength(1));
				v1.unmount();
				h.pendingCalendarGet[0].resolve([{ id: 'cal1', name: 'Personal', color: '#4A90D9' }]);
				await flushMicrotasks();

				await triggerControlledReconnect();
				expect(siblingRefreshCount).toBe(1);
				expect(coord.getAttachedScopes()).toEqual([PRIMARY_SCOPE]);

				// Normal open -> reconnect -> close -> reconnect -> reopen -> reconnect -> close -> reconnect
				const v2 = render(CalendarApp);
				await waitFor(() => expect(screen.getByText(/Cal Initial Event/)).toBeInTheDocument());
				const snap2 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.calendarRefresh - snap2.calendarRefresh).toBe(1);
				expect(siblingRefreshCount).toBe(2);

				v2.unmount();
				const snap3 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.calendarRefresh - snap3.calendarRefresh).toBe(0);
				expect(siblingRefreshCount).toBe(3);

				const v3 = render(CalendarApp);
				await waitFor(() => expect(screen.getByText(/Cal Initial Event/)).toBeInTheDocument());
				const snap4 = h.snapshotCounts();
				h.setEvents([CAL_RECONNECT_EVENT]);
				await triggerControlledReconnect();
				await waitFor(() => expect(screen.getByText(/Cal Reconnected Event/)).toBeInTheDocument());
				expect(h.counts.calendarRefresh - snap4.calendarRefresh).toBe(1);
				expect(siblingRefreshCount).toBe(4);

				v3.unmount();
				const snap5 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.calendarRefresh - snap5.calendarRefresh).toBe(0);
				expect(siblingRefreshCount).toBe(5);
			} finally {
				offSibling();
			}
		});

		it.each([false, true])('discards a failed drag when a same-range reload also fails (rejectBeforeReopen=%s)', async (rejectBeforeReopen) => {
			calViewMode.set('day');
			const h = createLifecycleHarness();
			h.holdCalendarSetOnce();
			const first = render(CalendarApp);
			await screen.findByText('Cal Initial Event');
			const event = first.container.querySelector('.timed-event') as HTMLElement;
			const column = event.closest('.day-column') as HTMLElement;
			const originalTime = event.querySelector('.ev-time')?.textContent;
			const rect = vi.spyOn(column, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 240, 1440));
			const previous = document.elementFromPoint;
			document.elementFromPoint = () => column;
			try {
				await fireEvent.pointerDown(event, { pointerId: 4, clientX: 30, clientY: 600 });
				window.dispatchEvent(new MouseEvent('pointermove', { clientX: 30, clientY: 660, bubbles: true, cancelable: true }));
				await flushMicrotasks();
				expect(event.querySelector('.ev-time')?.textContent).not.toBe(originalTime);
				window.dispatchEvent(new MouseEvent('pointerup', { clientX: 30, clientY: 660, bubbles: true }));
				await waitFor(() => expect(h.pendingCalendarSet).toHaveLength(1));
			} finally {
				document.elementFromPoint = previous;
				rect.mockRestore();
			}
			first.unmount();
			// Route navigation preserves the singleton. Only an actual session reset clears it.
			const rejectDrag = async () => {
				h.pendingCalendarSet[0].reject(new Error('drag failed'));
				await flushMicrotasks();
			};
			if (rejectBeforeReopen) await rejectDrag();
			h.rejectNextCalendarQueryOnce(new Error('reopen failed'));
			const current = render(CalendarApp);
			await screen.findByText('reopen failed');
			if (!rejectBeforeReopen) await rejectDrag();
			expect(current.container.querySelector('.timed-event .ev-time')?.textContent).toBe(originalTime);
		});

		it('late drag failure after unmount/reopen or same-instance refresh does not roll back newer times, while live drag failure still rolls back', async () => {
			calViewMode.set('day');
			const h = createLifecycleHarness();

			// 1. Live failure (same instance, not superseded) still rolls back to 10:00 - 11:00 and shows error.
			h.holdCalendarSetOnce();
			const vLive = render(CalendarApp);
			await waitFor(() => expect(screen.getByText('Cal Initial Event')).toBeInTheDocument());
			const liveEventEl = vLive.container.querySelector('.timed-event') as HTMLElement;
			const liveColumn = liveEventEl.closest('.day-column') as HTMLElement;
			const origElementFromPoint = document.elementFromPoint;
			const liveColSpy = vi.spyOn(liveColumn, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 240, 1440));
			document.elementFromPoint = () => liveColumn;
			try {
				await fireEvent.pointerDown(liveEventEl, { pointerId: 1, clientX: 30, clientY: 600 });
				window.dispatchEvent(new MouseEvent('pointermove', { clientX: 30, clientY: 660, bubbles: true, cancelable: true }));
				await flushMicrotasks();
				window.dispatchEvent(new MouseEvent('pointerup', { clientX: 30, clientY: 660, bubbles: true }));
				await waitFor(() => expect(h.pendingCalendarSet).toHaveLength(1));

				// Starting a second pointer drag on the same occurrence while its save is in flight is ignored.
				await fireEvent.pointerDown(liveEventEl, { pointerId: 10, clientX: 30, clientY: 660 });
				window.dispatchEvent(new MouseEvent('pointermove', { clientX: 30, clientY: 720, bubbles: true, cancelable: true }));
				await flushMicrotasks();
				window.dispatchEvent(new MouseEvent('pointerup', { clientX: 30, clientY: 720, bubbles: true }));
				expect(vLive.container.querySelector('.timed-event .ev-time')?.textContent).toBe('11:00 – 12:00');

				h.pendingCalendarSet[0].reject(new Error('live drag rejected'));
				await waitFor(() => {
					expect(vLive.container.querySelector('.cal-error')?.textContent).toContain('live drag rejected');
					expect(vLive.container.querySelector('.timed-event .ev-time')?.textContent).toBe('10:00 – 11:00');
				});
			} finally {
				document.elementFromPoint = origElementFromPoint;
				liveColSpy.mockRestore();
			}
			vLive.unmount();

			// 2. Same-instance subsequent refresh before late drag failure must NOT roll back refreshed 14:00 - 15:00 times.
			calendarEvents.reset();
			h.pendingCalendarSet.length = 0;
			h.setEvents([CAL_INIT_EVENT]);
			h.holdCalendarSetOnce();
			const vSame = render(CalendarApp);
			await waitFor(() => expect(screen.getByText('Cal Initial Event')).toBeInTheDocument());
			const sameEventEl = vSame.container.querySelector('.timed-event') as HTMLElement;
			const sameColumn = sameEventEl.closest('.day-column') as HTMLElement;
			const sameColSpy = vi.spyOn(sameColumn, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 240, 1440));
			document.elementFromPoint = () => sameColumn;
			try {
				await fireEvent.pointerDown(sameEventEl, { pointerId: 2, clientX: 30, clientY: 600 });
				window.dispatchEvent(new MouseEvent('pointermove', { clientX: 30, clientY: 660, bubbles: true, cancelable: true }));
				await flushMicrotasks();
				window.dispatchEvent(new MouseEvent('pointerup', { clientX: 30, clientY: 660, bubbles: true }));
				await waitFor(() => expect(h.pendingCalendarSet).toHaveLength(1));

				h.setEvents([
					{ ...CAL_INIT_EVENT, title: 'Refreshed Event', start: '2026-06-15T14:00:00', end: '2026-06-15T15:00:00' },
				]);
				await triggerControlledReconnect();
				await waitFor(() => expect(screen.getByText('Refreshed Event')).toBeInTheDocument());
				const refreshedTime = vSame.container.querySelector('.timed-event .ev-time')?.textContent;
				expect(refreshedTime).toBe('14:00 – 15:00');

				h.pendingCalendarSet[0].reject(new Error('superseded drag failure'));
				await flushMicrotasks();
				expect(vSame.container.querySelector('.timed-event .ev-time')?.textContent).toBe('14:00 – 15:00');
			} finally {
				document.elementFromPoint = origElementFromPoint;
				sameColSpy.mockRestore();
			}
			vSame.unmount();

			// 3. Drag failure after old CalendarApp unmounts and new CalendarApp loads 14:00 - 15:00 must NOT roll back.
			calendarEvents.reset();
			h.pendingCalendarSet.length = 0;
			h.setEvents([CAL_INIT_EVENT]);
			h.holdCalendarSetOnce();
			const vOld = render(CalendarApp);
			await waitFor(() => expect(screen.getByText('Cal Initial Event')).toBeInTheDocument());
			const oldEventEl = vOld.container.querySelector('.timed-event') as HTMLElement;
			const oldColumn = oldEventEl.closest('.day-column') as HTMLElement;
			const oldColSpy = vi.spyOn(oldColumn, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 240, 1440));
			document.elementFromPoint = () => oldColumn;
			try {
				await fireEvent.pointerDown(oldEventEl, { pointerId: 3, clientX: 30, clientY: 600 });
				window.dispatchEvent(new MouseEvent('pointermove', { clientX: 30, clientY: 660, bubbles: true, cancelable: true }));
				await flushMicrotasks();
				window.dispatchEvent(new MouseEvent('pointerup', { clientX: 30, clientY: 660, bubbles: true }));
				await waitFor(() => expect(h.pendingCalendarSet).toHaveLength(1));

				vOld.unmount();
				calendarEvents.reset();
				h.setEvents([
					{ ...CAL_INIT_EVENT, title: 'Fresh copy', start: '2026-06-15T14:00:00', end: '2026-06-15T15:00:00' },
				]);
				const vReopened = render(CalendarApp);
				await waitFor(() => expect(screen.getByText('Fresh copy')).toBeInTheDocument());
				const visibleTime = () => vReopened.container.querySelector('.timed-event .ev-time')?.textContent;
				expect(visibleTime()).toBe('14:00 – 15:00');

				h.pendingCalendarSet[0].reject(new Error('old drag rejected after close'));
				await flushMicrotasks();
				expect(visibleTime()).toBe('14:00 – 15:00');
				expect(vReopened.container.querySelector('.cal-error')).toBeNull();
			} finally {
				document.elementFromPoint = origElementFromPoint;
				oldColSpy.mockRestore();
			}
		});
	});

	describe('ContactsApp', () => {
		it('normal-order control: live view refreshes once on reconnect, closed view refreshes zero times', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			const view = render(ContactsApp);

			await waitFor(() => {
				expect(screen.getByText('Alice Initial')).toBeInTheDocument();
				expect(coord.getState('pim:contacts', PRIMARY_SCOPE)).not.toBeNull();
			});
			const initialTraffic = h.snapshotCounts();
			expect(initialTraffic.contactsRefresh).toBe(1);

			h.setContacts([CONTACT_RECONNECT]);
			await triggerControlledReconnect();
			await waitFor(() => {
				expect(screen.getByText('Bob Reconnected')).toBeInTheDocument();
			});
			expect(h.counts.contactsRefresh - initialTraffic.contactsRefresh).toBe(1);

			view.unmount();
			expect(coord.getState('pim:contacts', PRIMARY_SCOPE)).toBeNull();
			const afterClose = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.contactsRefresh - afterClose.contactsRefresh).toBe(0);
		});

		it('leaving during delayed initial load (AddressBook/get or ContactCard/query) registers no consumer and issues zero reconnect refreshes', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');

			// Case A: delayed AddressBook/get
			h.holdAddressBookInitOnce();
			const v1 = render(ContactsApp);
			await waitFor(() => expect(h.pendingAddressBookGet).toHaveLength(1));
			v1.unmount();
			h.pendingAddressBookGet[0].resolve([{ id: 'ab1', name: 'Personal' }]);
			await flushMicrotasks();

			expect(coord.getState('pim:contacts', PRIMARY_SCOPE)).toBeNull();
			const snapA = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.contactsRefresh - snapA.contactsRefresh).toBe(0);

			// Case B: delayed ContactCard/query during initial load
			resetContacts();
			h.holdContactQueryOnce();
			const v2 = render(ContactsApp);
			await waitFor(() => expect(h.pendingContactQuery).toHaveLength(1));
			v2.unmount();
			h.pendingContactQuery[0].resolve([CONTACT_INIT]);
			await flushMicrotasks();

			expect(coord.getState('pim:contacts', PRIMARY_SCOPE)).toBeNull();
			const snapB = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.contactsRefresh - snapB.contactsRefresh).toBe(0);
		});

		it('closing slow first instance and opening fast second instance keeps reconnect bound only to second until closed', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');

			h.holdAddressBookInitOnce();
			const slowView = render(ContactsApp);
			await waitFor(() => expect(h.pendingAddressBookGet).toHaveLength(1));
			slowView.unmount();

			const fastView = render(ContactsApp);
			await waitFor(() => {
				expect(screen.getByText('Alice Initial')).toBeInTheDocument();
				expect(coord.getState('pim:contacts', PRIMARY_SCOPE)).not.toBeNull();
			});

			// Complete slow first instance AFTER second instance finished (with distinguishable stale address book).
			h.pendingAddressBookGet[0].resolve([{ id: 'ab-stale', name: 'Stale Book' }]);
			await flushMicrotasks();
			expect(get(addressBooks).map((ab) => ab.id)).toEqual(['ab1']);

			const beforeReconnect = h.snapshotCounts();
			h.setContacts([CONTACT_RECONNECT]);
			await triggerControlledReconnect();
			await waitFor(() => {
				expect(screen.getByText('Bob Reconnected')).toBeInTheDocument();
			});
			expect(h.counts.contactsRefresh - beforeReconnect.contactsRefresh).toBe(1);

			fastView.unmount();
			expect(coord.getState('pim:contacts', PRIMARY_SCOPE)).toBeNull();
			const afterClose = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.contactsRefresh - afterClose.contactsRefresh).toBe(0);
		});

		it('repeated entry/exit keeps sibling consumer on the same mailbox refreshing once per reconnect', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			let siblingRefreshCount = 0;
			const offSibling = coord.register({
				consumerId: 'inbox:primary',
				scope: PRIMARY_SCOPE,
				lane: 'background',
				debounceMs: 0,
				runDeltaStep: async () => {
					siblingRefreshCount += 1;
					return { kind: 'complete', recordsProcessed: 1 };
				},
			});

			try {
				h.holdAddressBookInitOnce();
				const v1 = render(ContactsApp);
				await waitFor(() => expect(h.pendingAddressBookGet).toHaveLength(1));
				v1.unmount();
				h.pendingAddressBookGet[0].resolve([{ id: 'ab1', name: 'Personal' }]);
				await flushMicrotasks();

				await triggerControlledReconnect();
				expect(siblingRefreshCount).toBe(1);
				expect(coord.getAttachedScopes()).toEqual([PRIMARY_SCOPE]);

				const v2 = render(ContactsApp);
				await waitFor(() => expect(screen.getByText('Alice Initial')).toBeInTheDocument());
				const snap2 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.contactsRefresh - snap2.contactsRefresh).toBe(1);
				expect(siblingRefreshCount).toBe(2);

				v2.unmount();
				const snap3 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.contactsRefresh - snap3.contactsRefresh).toBe(0);
				expect(siblingRefreshCount).toBe(3);

				const v3 = render(ContactsApp);
				await waitFor(() => expect(screen.getByText('Alice Initial')).toBeInTheDocument());
				const snap4 = h.snapshotCounts();
				h.setContacts([CONTACT_RECONNECT]);
				await triggerControlledReconnect();
				await waitFor(() => expect(screen.getByText('Bob Reconnected')).toBeInTheDocument());
				expect(h.counts.contactsRefresh - snap4.contactsRefresh).toBe(1);
				expect(siblingRefreshCount).toBe(4);

				v3.unmount();
				const snap5 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.contactsRefresh - snap5.contactsRefresh).toBe(0);
				expect(siblingRefreshCount).toBe(5);
			} finally {
				offSibling();
			}
		});

		it('renders tied names beyond the first 100 personal contacts through the real query and get adapters', async () => {
			const h = createLifecycleHarness();
			h.setContacts(Array.from({ length: 103 }, (_, i) => ({
				id: String(60001 + i), addressbookId: 'ab1', displayName: 'Same name',
				emails: [{ type: 'work', address: 'member' + i + '@example.test' }]
			})));
			render(ContactsApp);
			await screen.findByText('member102@example.test');
			expect(screen.getAllByText('Same name')).toHaveLength(103);
			expect(h.counts.contactsRefresh).toBe(2);
		});

		it('replays a search change made while initial ContactCard/query is still in flight and drops obsolete initial errors', async () => {
			const h = createLifecycleHarness();
			h.holdContactQueryOnce();

			const { container } = render(ContactsApp);
			await waitFor(() => expect(h.pendingContactQuery).toHaveLength(1));

			// User types a search filter before the initial contact query settles.
			h.setContacts([CONTACT_INIT, CONTACT_RECONNECT]);
			await fireEvent.input(screen.getByLabelText('Search contacts'), { target: { value: 'bob' } });

			// Reject the obsolete initial query; replay must still run with text: 'bob' and show no stale error.
			h.pendingContactQuery[0].reject(new Error('obsolete initial contact failure'));
			await waitFor(() => {
				expect(screen.getByText('Bob Reconnected')).toBeInTheDocument();
			});
			expect(screen.queryByText('Alice Initial')).toBeNull();
			expect(container.querySelector('.contacts-error')).toBeNull();
			expect(h.counts.contactsRefresh).toBe(2);
			expect(h.recordedContactFilters).toEqual([
				{ inAddressBook: 'ab1' },
				{ inAddressBook: 'ab1', text: 'bob' },
			]);
		});

		it('toggling GAL issues one owned request and ignores late older GAL responses after reconnect', async () => {
			const h = createLifecycleHarness();
			render(ContactsApp);

			await waitFor(() => {
				expect(screen.getByText('Alice Initial')).toBeInTheDocument();
			});

			// Enter non-empty search text and let its debounced address-book search finish.
			await fireEvent.input(screen.getByLabelText('Search contacts'), { target: { value: 'alice' } });
			await waitFor(() => {
				expect(h.counts.contactsRefresh).toBe(2);
			});

			// Toggle to GAL while holding the toggle-triggered GAL request open.
			h.holdGalSearchOnce();
			const directory = screen.getByRole('button', { name: 'Global address list' });
			expect(directory).toHaveAttribute('aria-pressed', 'false');
			await fireEvent.click(directory);
			expect(directory).toHaveAttribute('aria-pressed', 'true');
			await waitFor(() => expect(h.pendingGalSearch).toHaveLength(1));
			await flushMicrotasks();
			expect(h.counts.galSearch).toBe(1);
			expect(h.recordedGalQueries).toEqual(['alice']);

			// Reconnect fires a newer GAL search which succeeds first.
			const galWinner: ContactCard = {
				id: 'gal-winner',
				displayName: 'GAL Reconnect Winner',
				emails: [{ type: 'work', address: 'winner@example.com' }],
			};
			const galStale: ContactCard = {
				id: 'gal-stale',
				displayName: 'GAL Stale Result',
				emails: [{ type: 'work', address: 'stale@example.com' }],
			};
			h.setContacts([galWinner]);
			await triggerControlledReconnect();

			await waitFor(() => {
				expect(screen.getByText('GAL Reconnect Winner')).toBeInTheDocument();
			});
			expect(h.counts.galSearch).toBe(2);

			// Releasing the older GAL request must NOT overwrite the reconnect winner.
			h.pendingGalSearch[0].deferred.resolve([galStale]);
			await flushMicrotasks();

			expect(screen.getByText('GAL Reconnect Winner')).toBeInTheDocument();
			expect(screen.queryByText('GAL Stale Result')).toBeNull();
		});
	});

	describe('TasksApp', () => {
		it.each([
			'active',
			'before-feedback-disposed',
			'before-feedback-reset-session',
			'before-restore-reset-session',
			'in-flight-restore-resolve',
			'in-flight-restore-reject'
		])(
			'keeps Restore copy across navigation only for the originating session (%s)',
			async (phase) => {
				const h = createLifecycleHarness();
				clearToasts();
				render(Toast);
				const tasks = render(TasksApp);
				await screen.findByText('Task Initial Item');
				h.setHoldTaskQueries(true);
				await fireEvent.click(screen.getByRole('button', { name: 'Delete task — Task Initial Item' }));
				expect(h.pendingTaskQuery).toHaveLength(0);
				const confirmDialog = screen.getByRole('dialog', { name: 'Delete task — Task Initial Item' });
				await fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Delete' }));
				await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(1));
				tasks.unmount();
				if (phase === 'before-feedback-disposed') resetWebmailSyncRuntimeForTests();
				if (phase === 'before-feedback-reset-session') getWebmailSyncCoordinator('member').resetSession();
				h.pendingTaskQuery[0].deferred.resolve([]);
				await flushMicrotasks();
				const restore = screen.queryByRole('button', { name: 'Restore copy' });
				if (phase === 'before-feedback-disposed' || phase === 'before-feedback-reset-session') {
					expect(restore).toBeNull();
					expect(h.restoredTitles).toEqual([]);
					return;
				}
				expect(restore).toBeInTheDocument();
				if (phase === 'before-restore-reset-session') {
					getWebmailSyncCoordinator('member').resetSession();
					await fireEvent.click(restore!);
					await flushMicrotasks();
					expect(h.restoredTitles).toEqual([]);
					return;
				}
				if (phase === 'in-flight-restore-resolve' || phase === 'in-flight-restore-reject') {
					h.holdNextTaskSetOnce();
					await fireEvent.click(restore!);
					await waitFor(() => expect(h.pendingTaskSet).toHaveLength(1));
					getWebmailSyncCoordinator('member').resetSession();
					if (phase === 'in-flight-restore-resolve') h.pendingTaskSet[0].resolve();
					else h.pendingTaskSet[0].reject(new Error('Late restore failed'));
					await flushMicrotasks();
					expect(screen.queryByText('Task copy restored')).toBeNull();
					expect(screen.queryByText('Late restore failed')).toBeNull();
					return;
				}
				await fireEvent.click(restore!);
				await flushMicrotasks();
				expect(h.restoredTitles).toEqual([TASK_INIT.title]);
				expect(screen.getByText('Task copy restored')).toBeInTheDocument();
			}
		);

		it('normal-order control: live view refreshes once on reconnect, closed view refreshes zero times', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			const view = render(TasksApp);

			await waitFor(() => {
				expect(screen.getByText('Task Initial Item')).toBeInTheDocument();
				expect(coord.getState('pim:tasks', PRIMARY_SCOPE)).not.toBeNull();
			});
			const initialTraffic = h.snapshotCounts();
			expect(initialTraffic.tasksRefresh).toBe(1);

			h.setTasks([TASK_RECONNECT]);
			await triggerControlledReconnect();
			await waitFor(() => {
				expect(screen.getByText('Task Reconnected Item')).toBeInTheDocument();
			});
			expect(h.counts.tasksRefresh - initialTraffic.tasksRefresh).toBe(1);

			view.unmount();
			expect(coord.getState('pim:tasks', PRIMARY_SCOPE)).toBeNull();
			const afterClose = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.tasksRefresh - afterClose.tasksRefresh).toBe(0);
		});

		it('leaving during delayed initial load registers no consumer and issues zero refreshes on reconnect', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			h.holdTaskListInitOnce();

			const view = render(TasksApp);
			await waitFor(() => expect(h.pendingTaskListGet).toHaveLength(1));

			view.unmount();
			h.pendingTaskListGet[0].resolve([]);
			await flushMicrotasks();

			expect(coord.getState('pim:tasks', PRIMARY_SCOPE)).toBeNull();
			const beforeReconnect = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.tasksRefresh - beforeReconnect.tasksRefresh).toBe(0);
		});

		it('closing slow first instance and opening fast second instance keeps reconnect bound only to second until closed', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');

			h.holdTaskListInitOnce();
			const slowView = render(TasksApp);
			await waitFor(() => expect(h.pendingTaskListGet).toHaveLength(1));
			slowView.unmount();

			const fastView = render(TasksApp);
			await waitFor(() => {
				expect(screen.getByText('Task Initial Item')).toBeInTheDocument();
				expect(coord.getState('pim:tasks', PRIMARY_SCOPE)).not.toBeNull();
			});

			h.pendingTaskListGet[0].resolve([]);
			await flushMicrotasks();

			const beforeReconnect = h.snapshotCounts();
			h.setTasks([TASK_RECONNECT]);
			await triggerControlledReconnect();
			await waitFor(() => {
				expect(screen.getByText('Task Reconnected Item')).toBeInTheDocument();
			});
			expect(h.counts.tasksRefresh - beforeReconnect.tasksRefresh).toBe(1);

			fastView.unmount();
			expect(coord.getState('pim:tasks', PRIMARY_SCOPE)).toBeNull();
			const afterClose = h.snapshotCounts();
			await triggerControlledReconnect();
			expect(h.counts.tasksRefresh - afterClose.tasksRefresh).toBe(0);
		});

		it('repeated entry/exit keeps sibling consumer on the same mailbox refreshing once per reconnect', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			let siblingRefreshCount = 0;
			const offSibling = coord.register({
				consumerId: 'inbox:primary',
				scope: PRIMARY_SCOPE,
				lane: 'background',
				debounceMs: 0,
				runDeltaStep: async () => {
					siblingRefreshCount += 1;
					return { kind: 'complete', recordsProcessed: 1 };
				},
			});

			try {
				h.holdTaskListInitOnce();
				const v1 = render(TasksApp);
				await waitFor(() => expect(h.pendingTaskListGet).toHaveLength(1));
				v1.unmount();
				h.pendingTaskListGet[0].resolve([]);
				await flushMicrotasks();

				await triggerControlledReconnect();
				expect(siblingRefreshCount).toBe(1);
				expect(coord.getAttachedScopes()).toEqual([PRIMARY_SCOPE]);

				const v2 = render(TasksApp);
				await waitFor(() => expect(screen.getByText('Task Initial Item')).toBeInTheDocument());
				const snap2 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.tasksRefresh - snap2.tasksRefresh).toBe(1);
				expect(siblingRefreshCount).toBe(2);

				v2.unmount();
				const snap3 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.tasksRefresh - snap3.tasksRefresh).toBe(0);
				expect(siblingRefreshCount).toBe(3);

				const v3 = render(TasksApp);
				await waitFor(() => expect(screen.getByText('Task Initial Item')).toBeInTheDocument());
				const snap4 = h.snapshotCounts();
				h.setTasks([TASK_RECONNECT]);
				await triggerControlledReconnect();
				await waitFor(() => expect(screen.getByText('Task Reconnected Item')).toBeInTheDocument());
				expect(h.counts.tasksRefresh - snap4.tasksRefresh).toBe(1);
				expect(siblingRefreshCount).toBe(4);

				v3.unmount();
				const snap5 = h.snapshotCounts();
				await triggerControlledReconnect();
				expect(h.counts.tasksRefresh - snap5.tasksRefresh).toBe(0);
				expect(siblingRefreshCount).toBe(5);
			} finally {
				offSibling();
			}
		});

		it('closing TasksApp mid-reconnect aborts follow-up Task/get and never writes into a newly mounted board while preserving sibling consumers', async () => {
			const h = createLifecycleHarness();
			const coord = getWebmailSyncCoordinator('member');
			let siblingRefreshCount = 0;
			const offSibling = coord.register({
				consumerId: 'inbox:primary',
				scope: PRIMARY_SCOPE,
				lane: 'background',
				debounceMs: 0,
				runDeltaStep: async () => {
					siblingRefreshCount += 1;
					return { kind: 'complete', recordsProcessed: 1 };
				},
			});

			try {
				const v1 = render(TasksApp);
				await waitFor(() => expect(screen.getByText('Task Initial Item')).toBeInTheDocument());

				h.setTasks([TASK_RECONNECT]);
				h.setHoldTaskQueries(true);
				const reconnectPromise = triggerControlledReconnect();
				await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(1));

				// Unmount old TasksApp while Task/query is in flight, and mount a fresh instance stalled on TaskList/get.
				v1.unmount();
				const snapAfterClose = h.snapshotCounts();
				h.holdTaskListInitOnce();
				const v2 = render(TasksApp);
				await waitFor(() => expect(h.pendingTaskListGet).toHaveLength(1));

				// Resolve the stale Task/query from the closed instance: must issue 0 Task/get calls and never show stale title.
				h.pendingTaskQuery[0].deferred.resolve([TASK_RECONNECT]);
				await reconnectPromise;
				await flushMicrotasks();

				expect(h.counts.taskGet - snapAfterClose.taskGet).toBe(0);
				expect(screen.queryByText('Task Reconnected Item')).toBeNull();
				expect(siblingRefreshCount).toBe(1);

				// Let the second instance finish mounting and load its own data normally.
				h.setHoldTaskQueries(false);
				h.setTasks([TASK_INIT]);
				h.pendingTaskListGet[0].resolve([]);
				await waitFor(() => expect(screen.getByText('Task Initial Item')).toBeInTheDocument());

				await triggerControlledReconnect();
				expect(siblingRefreshCount).toBe(2);
				v2.unmount();
			} finally {
				offSibling();
			}
		});

		it('post-action refresh respects search ordering across all four settle orders, loading indicator, and recovery', async () => {
			tasksViewMode.set('kanban');
			const h = createLifecycleHarness();
			const boardTask: Task = { ...TASK_RECONNECT, title: 'Review board task' };
			const staleTask: Task = { ...TASK_INIT, id: 'tk-stale', title: 'Stale Start Task' };

			// 1. Late stale REJECT after search 'board' succeeds.
			const vA = render(TasksApp);
			await waitFor(() => expect(screen.getByText('Task Initial Item')).toBeInTheDocument());

			h.setHoldTaskQueries(true);
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Task Initial Item' }));
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(1));

			h.setHoldTaskQueries(false);
			h.setTasks([boardTask]);
			await fireEvent.input(screen.getByLabelText('Search tasks'), { target: { value: 'board' } });
			await waitFor(() => expect(screen.getByText('Review board task')).toBeInTheDocument());
			expect(vA.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'false');

			h.pendingTaskQuery[0].deferred.reject(new Error('Obsolete post-action read failed'));
			await flushMicrotasks();
			expect(screen.getByText('Review board task')).toBeInTheDocument();
			expect(vA.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'false');
			expect(vA.container.querySelector('.error-banner')).toBeNull();

			// 2. Late stale RESOLVE after a newer search settles must NOT overwrite fresh search results.
			h.setHoldTaskQueries(true);
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Review board task' }));
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(2));

			const lateWinTask: Task = { ...TASK_RECONNECT, id: 'tk-late-win', title: 'Latest Search Winner' };
			await fireEvent.input(screen.getByLabelText('Search tasks'), { target: { value: 'latest' } });
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(3));
			expect(vA.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'true');

			h.pendingTaskQuery[2].deferred.resolve([lateWinTask]);
			await waitFor(() => expect(screen.getByText('Latest Search Winner')).toBeInTheDocument());
			expect(vA.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'false');

			h.pendingTaskQuery[1].deferred.resolve([staleTask]);
			await flushMicrotasks();
			expect(screen.getByText('Latest Search Winner')).toBeInTheDocument();
			expect(screen.queryByText('Stale Start Task')).toBeNull();
			expect(vA.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'false');
			vA.unmount();

			// 3 & 4. Reverse orders (early stale resolve + early stale reject) while search is STILL pending.
			resetTasks();
			resetTaskLists();
			tasksViewMode.set('kanban');
			h.setHoldTaskQueries(false);
			h.pendingTaskQuery.length = 0;
			h.setTasks([TASK_INIT]);
			const vB = render(TasksApp);
			await waitFor(() => expect(screen.getByText('Task Initial Item')).toBeInTheDocument());

			h.setHoldTaskQueries(true);
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Task Initial Item' }));
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(1));

			await fireEvent.input(screen.getByLabelText('Search tasks'), { target: { value: 'board' } });
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(2));
			expect(vB.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'true');

			// 3. Early stale RESOLVE (staleTask is actually available from Task/get) -> ignored & keeps aria-busy=true.
			h.pendingTaskQuery[0].deferred.resolve([staleTask]);
			await flushMicrotasks();
			expect(screen.queryByText('Stale Start Task')).toBeNull();
			expect(vB.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'true');
			expect(vB.container.querySelector('.error-banner')).toBeNull();

			h.pendingTaskQuery[1].deferred.resolve([boardTask]);
			await waitFor(() => expect(screen.getByText('Review board task')).toBeInTheDocument());
			expect(vB.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'false');
			expect(vB.container.querySelector('.error-banner')).toBeNull();

			// 4. Early stale REJECT before search settles -> no error banner & keeps aria-busy=true.
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Review board task' }));
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(3));
			await fireEvent.input(screen.getByLabelText('Search tasks'), { target: { value: 'board-2' } });
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(4));
			expect(vB.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'true');

			h.pendingTaskQuery[2].deferred.reject(new Error('Early obsolete post-action read failed'));
			await flushMicrotasks();
			expect(vB.container.querySelector('.error-banner')).toBeNull();
			expect(vB.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'true');

			const boardTask2: Task = { ...TASK_RECONNECT, id: 'tk-board-2', title: 'Board follow-up task' };
			h.pendingTaskQuery[3].deferred.resolve([boardTask2]);
			await waitFor(() => expect(screen.getByText('Board follow-up task')).toBeInTheDocument());
			expect(vB.container.querySelector('.kanban')).toHaveAttribute('aria-busy', 'false');
			expect(vB.container.querySelector('.error-banner')).toBeNull();

			// 5. Un-superseded post-action refresh failure surfaces error, and subsequent search clears it.
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Board follow-up task' }));
			await waitFor(() => expect(h.pendingTaskQuery).toHaveLength(5));
			h.pendingTaskQuery[4].deferred.reject(new Error('Current refresh failed'));
			await waitFor(() => {
				expect(vB.container.querySelector('.error-banner')?.textContent).toContain('Current refresh failed');
			});

			const recoveredTask: Task = { ...boardTask, id: 'tk-recovered', title: 'Recovered board task' };
			h.setHoldTaskQueries(false);
			h.setTasks([recoveredTask]);
			await fireEvent.input(screen.getByLabelText('Search tasks'), { target: { value: 'recovered' } });
			await waitFor(() => {
				expect(screen.getByText('Recovered board task')).toBeInTheDocument();
				expect(vB.container.querySelector('.error-banner')).toBeNull();
			});

			// 6. Real write failure (un-superseded) still surfaces `.error-banner`.
			h.rejectNextTaskSetOnce(new Error('Task status update denied'));
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Recovered board task' }));
			await waitFor(() => {
				expect(vB.container.querySelector('.error-banner')?.textContent).toContain('Task status update denied');
			});
			vB.unmount();
		});

		it.each(['resolve-after-mutation-failure', 'resolve-while-mutation-pending'] as const)(
			'preserves newer shared-list refresh failures against an older pre-mutation push (%s)',
			async (ordering) => {
				const h = createLifecycleHarness();
				tasksViewMode.set('kanban');
				const listItem: Task = { ...TASK_INIT, id: 'lt-1', title: 'Team initial task', status: 'needs-action' };
				h.setTaskLists([{ id: 'team', name: 'Team Plan', color: null, role: 'owner', members: [], state: '0' }], {
					team: [listItem]
				});
				const view = render(TasksApp);
				const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
				if (!sidebar) throw new Error('Expected PimShell sidebar');
				await within(sidebar).findByText('Team Plan');
				await fireEvent.click(within(sidebar).getByText('Team Plan').closest('button')!);
				await screen.findByText('Team initial task');

				h.setHoldListTaskReads(true);
				onTaskListPush('team');
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(1));

				await fireEvent.click(screen.getByRole('button', { name: 'Start — Team initial task' }));
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(2));

				const stalePushTask: Task = { ...listItem, id: 'lt-stale', title: 'Stale pre-mutation push task' };
				if (ordering === 'resolve-after-mutation-failure') {
					h.pendingListTaskReads[1].deferred.reject(new Error('Mutation refresh failed'));
					await waitFor(() => {
						expect(view.container.querySelector('.error-banner')?.textContent).toContain('Mutation refresh failed');
					});
					h.pendingListTaskReads[0].deferred.resolve([stalePushTask]);
					await flushMicrotasks();
					expect(view.container.querySelector('.error-banner')?.textContent).toContain('Mutation refresh failed');
					expect(screen.queryByText('Stale pre-mutation push task')).toBeNull();
				} else {
					h.pendingListTaskReads[0].deferred.resolve([stalePushTask]);
					await flushMicrotasks();
					expect(screen.queryByText('Stale pre-mutation push task')).toBeNull();

					h.pendingListTaskReads[1].deferred.reject(new Error('Mutation refresh failed'));
					await waitFor(() => {
						expect(view.container.querySelector('.error-banner')?.textContent).toContain('Mutation refresh failed');
					});
				}

				// Positive recovery: a newer post-error push clears the error banner and renders fresh data.
				const freshTask: Task = { ...listItem, status: 'in-progress', title: 'Fresh post-error push task' };
				onTaskListPush('team');
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(3));
				h.pendingListTaskReads[2].deferred.resolve([freshTask]);
				await waitFor(() => {
					expect(screen.getByText('Fresh post-error push task')).toBeInTheDocument();
					expect(view.container.querySelector('.error-banner')).toBeNull();
				});
				view.unmount();
			}
		);

		it.each([false, true] as const)(
			'keeps existing errors across discarded targeted refreshes and surfaces rejected newer push failures (withPriorError=%s)',
			async (withPriorError) => {
				const h = createLifecycleHarness();
				tasksViewMode.set('kanban');
				const listItem: Task = { ...TASK_INIT, id: 'lt-rev-1', title: 'Team reverse initial', status: 'needs-action' };
				h.setTaskLists([{ id: 'team', name: 'Team Plan', color: null, role: 'owner', members: [], state: '0' }], {
					team: [listItem]
				});
				const view = render(TasksApp);
				const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
				if (!sidebar) throw new Error('Expected PimShell sidebar');
				await within(sidebar).findByText('Team Plan');
				await fireEvent.click(within(sidebar).getByText('Team Plan').closest('button')!);
				await screen.findByText('Team reverse initial');

				h.setHoldListTaskReads(true);

				if (withPriorError) {
					await fireEvent.click(screen.getByRole('button', { name: 'Start — Team reverse initial' }));
					await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(1));
					h.pendingListTaskReads[0].deferred.reject(new Error('Prior refresh failed'));
					await waitFor(() => {
						expect(view.container.querySelector('.error-banner')?.textContent).toContain('Prior refresh failed');
					});
					h.pendingListTaskReads.length = 0;
				}

				// Mutation targeted refresh starts, then a newer push supersedes it before settling.
				await fireEvent.click(screen.getByRole('button', { name: 'Start — Team reverse initial' }));
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(1));
				onTaskListPush('team');
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(2));

				// Targeted refresh resolves cleanly but is discarded because push #2 superseded it -> must NOT clear Prior error.
				h.pendingListTaskReads[0].deferred.resolve([
					{ ...listItem, status: 'in-progress', title: 'Superseded targeted row' }
				]);
				await flushMicrotasks();
				if (withPriorError) {
					expect(view.container.querySelector('.error-banner')?.textContent).toContain('Prior refresh failed');
				} else {
					expect(view.container.querySelector('.error-banner')).toBeNull();
				}

				// When the newer push subsequently fails, the board surfaces the push error instead of leaving silent stale rows.
				h.pendingListTaskReads[1].deferred.reject(new Error('Newer push refresh failed'));
				await waitFor(() => {
					expect(view.container.querySelector('.error-banner')?.textContent).toContain('Newer push refresh failed');
				});

				// Superseded push rejection control: a newer successful targeted refresh clears errors and resists stale push failure.
				h.pendingListTaskReads.length = 0;
				onTaskListPush('team');
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(1));
				await fireEvent.click(screen.getByRole('button', { name: 'Start — Team reverse initial' }));
				await waitFor(() => expect(h.pendingListTaskReads).toHaveLength(2));
				h.pendingListTaskReads[1].deferred.resolve([
					{ ...listItem, status: 'in-progress', title: 'Fresh post-write row' }
				]);
				await waitFor(() => {
					expect(screen.getByText('Fresh post-write row')).toBeInTheDocument();
					expect(view.container.querySelector('.error-banner')).toBeNull();
				});
				h.pendingListTaskReads[0].deferred.reject(new Error('Superseded push failed'));
				await flushMicrotasks();
				expect(screen.getByText('Fresh post-write row')).toBeInTheDocument();
				expect(view.container.querySelector('.error-banner')).toBeNull();

				view.unmount();
			}
		);
	});
});
