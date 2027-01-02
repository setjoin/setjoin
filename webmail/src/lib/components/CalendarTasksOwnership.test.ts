import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import CalendarApp from './CalendarApp.svelte';
import TasksApp from './TasksApp.svelte';
import { reset as resetCalendar, selectedDate, viewMode as calViewMode } from '$lib/stores/calendar';
import {
	reset as resetTasks,
	searchText as tasksSearchText,
	statusFilter as tasksStatusFilter,
	tasks as tasksStore,
	viewMode as tasksViewMode,
} from '$lib/stores/tasks';
import { reset as resetTaskLists } from '$lib/stores/taskLists';
import { calendarSubscriptions } from '$lib/stores/calendarSubscriptions.svelte';
import { resetJmapAuthContext } from '$lib/jmap/client';
import { getWebmailSyncCoordinator, resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import { resetSharedCriticalActivityForTests } from '$lib/offline/criticalScope';
import type { CalendarEvent, Task } from '$lib/types/jmap';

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

class StubWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSED = 3;
	readyState = StubWebSocket.CONNECTING;
	onopen: (() => void) | null = null;
	onmessage: ((ev: { data: string }) => void) | null = null;
	onclose: (() => void) | null = null;
	onerror: (() => void) | null = null;
	send(_data: string): void {}
	close(): void {
		this.readyState = StubWebSocket.CLOSED;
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

function jmapOk(methodResponses: unknown[]): Response {
	return jsonResponse({ methodResponses });
}

function rangeMonthKey(startIso: unknown, endIso: unknown): '2026-06' | '2026-07' | 'other' {
	if (typeof startIso !== 'string' || typeof endIso !== 'string') return 'other';
	const mid = new Date((new Date(startIso).getTime() + new Date(endIso).getTime()) / 2);
	const ym = `${mid.getFullYear()}-${String(mid.getMonth() + 1).padStart(2, '0')}`;
	if (ym === '2026-06' || ym === '2026-07') return ym;
	return 'other';
}

const JUNE_EVENT: CalendarEvent = {
	id: 'ev-june-1',
	calendarId: 'cal1',
	title: 'June Review',
	start: '2026-06-15T10:00:00',
	end: '2026-06-15T11:00:00',
};

const JUNE_EVENT_LATE: CalendarEvent = {
	id: 'ev-june-2',
	calendarId: 'cal1',
	title: 'June Latest Sync',
	start: '2026-06-15T14:00:00',
	end: '2026-06-15T15:00:00',
};

const JULY_EVENT: CalendarEvent = {
	id: 'ev-july-1',
	calendarId: 'cal1',
	title: 'July Summit',
	start: '2026-07-20T10:00:00',
	end: '2026-07-20T11:00:00',
};

const JUNE_TASK: Task = {
	id: 't-june-1',
	title: 'June Deadline',
	status: 'needs-action',
	priority: 5,
	dueAt: '2026-06-15T12:00:00',
};

// June 30 falls inside BOTH June's and July's 42-day month grids (July starts June 28),
// so empty July must genuinely clear calendarTasks rather than hiding it by cell date alone.
const JUNE_OVERLAP_TASK: Task = {
	id: 't-june-overlap',
	title: 'June 30 Overlap Task',
	status: 'needs-action',
	priority: 9,
	dueAt: '2026-06-30T12:00:00',
};

const JUNE_TASK_LATE: Task = {
	id: 't-june-2',
	title: 'June Latest Task',
	status: 'needs-action',
	priority: 9,
	dueAt: '2026-06-15T16:00:00',
};

const JULY_TASK: Task = {
	id: 't-july-1',
	title: 'July Deadline',
	status: 'needs-action',
	priority: 9,
	dueAt: '2026-07-20T12:00:00',
};

const BOARD_TASK: Task = {
	id: 't-board-1',
	title: 'Prepare board deck',
	status: 'needs-action',
	priority: 9,
	dueAt: '2026-07-22T12:00:00',
};

const OTHER_TASK: Task = {
	id: 't-other-1',
	title: 'Archive invoices',
	status: 'completed',
	priority: 1,
	dueAt: '2026-07-24T12:00:00',
};

interface PendingEventQuery {
	month: string;
	filter: Record<string, unknown>;
	deferred: Deferred<CalendarEvent[]>;
}

interface PendingTaskQuery {
	kind: 'calendar' | 'board';
	month: string;
	filter: Record<string, unknown>;
	deferred: Deferred<Task[] | 'forbidden' | 'accountNotFound'>;
}

function createHarness() {
	const pendingEventQueries: PendingEventQuery[] = [];
	const pendingTaskQueries: PendingTaskQuery[] = [];
	const recordedEventQueries: Array<Record<string, unknown>> = [];
	const recordedTaskQueries: Array<Record<string, unknown>> = [];

	let autoEventHandler: ((filter: Record<string, unknown>) => CalendarEvent[] | null) | null = null;
	let autoTaskHandler: ((filter: Record<string, unknown>) => Task[] | null) | null = null;
	let eventSetHandler: ((args: Record<string, unknown>) => Record<string, unknown>) | null = null;

	const eventsById = new Map<string, CalendarEvent>();
	const tasksById = new Map<string, Task>();

	function indexEvents(list: CalendarEvent[]) {
		for (const ev of list) eventsById.set(ev.id, ev);
	}
	function taskPage(list: Task[], args: Record<string, unknown>) {
		const position = Number(args.position ?? 0);
		// The gateway falls back to 50 for out-of-range Task/query limits.
		const limit = typeof args.limit === 'number' && args.limit > 0 && args.limit <= 256 ? args.limit : 50;
		const rows = list.slice(position, position + limit);
		for (const task of rows) tasksById.set(task.id, task);
		return { accountId: '71', state: 'tk1', position, ids: rows.map(task => task.id), total: list.length };
	}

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
					responses.push([name, { accountId: '71', list: [{ id: 'cal1', name: 'Personal', color: '#4A90D9' }], state: 'c1' }, callId]);
				} else if (name === 'Identity/get') {
					responses.push([name, { list: [], state: 'i1' }, callId]);
				} else if (name === 'Calendar/delegateList') {
					responses.push([name, { list: [] }, callId]);
				} else if (name === 'TaskList/get') {
					responses.push([name, { list: [], state: 'tl1' }, callId]);
				} else if (name === 'CalendarEvent/query') {
					const filter = (args.filter ?? {}) as Record<string, unknown>;
					const page = { accountId: '71', state: 'ce1', position: args.position };
					recordedEventQueries.push(filter);
					const auto = autoEventHandler?.(filter) ?? null;
					if (auto !== null) {
						indexEvents(auto);
						responses.push([name, { ...page, ids: auto.map((e) => e.id), total: auto.length }, callId]);
					} else {
						const deferred = createDeferred<CalendarEvent[]>();
						pendingEventQueries.push({
							month: rangeMonthKey(filter.after, filter.before),
							filter,
							deferred,
						});
						const list = await deferred.promise;
						indexEvents(list);
						responses.push([name, { ...page, ids: list.map((e) => e.id), total: list.length }, callId]);
					}
				} else if (name === 'CalendarEvent/get') {
					const ids = (args.ids as string[]) || [];
					const list = ids.map((id) => eventsById.get(id)).filter((e): e is CalendarEvent => Boolean(e));
					responses.push([name, { accountId: '71', list, state: 'ce1' }, callId]);
				} else if (name === 'CalendarEvent/set') {
					const res = eventSetHandler
						? eventSetHandler(args)
						: { created: { k1: 'ev-created' }, updated: {}, destroyed: [] };
					responses.push([name, res, callId]);
				} else if (name === 'Task/query') {
					const filter = (args.filter ?? {}) as Record<string, unknown>;
					recordedTaskQueries.push(filter);
					const auto = autoTaskHandler?.(filter) ?? null;
					if (auto !== null) {
						responses.push([name, taskPage(auto, args), callId]);
					} else {
						const isCal = 'afterDue' in filter || 'beforeDue' in filter;
						const deferred = createDeferred<Task[] | 'forbidden' | 'accountNotFound'>();
						pendingTaskQueries.push({
							kind: isCal ? 'calendar' : 'board',
							month: isCal ? rangeMonthKey(filter.afterDue, filter.beforeDue) : 'board',
							filter,
							deferred,
						});
						const list = await deferred.promise;
						if (typeof list === 'string') return jmapOk([['error', { type: list }, callId]]);
						responses.push([name, taskPage(list, args), callId]);
					}
				} else if (name === 'Task/get') {
					const ids = (args.ids as string[]) || [];
					const list = ids.map((id) => tasksById.get(id)).filter((t): t is Task => Boolean(t));
					responses.push([name, { accountId: '71', list, state: 'tk1', notFound: null }, callId]);
				} else {
					responses.push([name, {}, callId]);
				}
			}
			return jmapOk(responses);
		}

		throw new Error(`Unexpected fetch in CalendarTasksOwnership.test.ts: ${url}`);
	});

	vi.stubGlobal('fetch', fetchMock);

	return {
		pendingEventQueries,
		pendingTaskQueries,
		recordedEventQueries,
		recordedTaskQueries,
		setAutoEvents(fn: ((filter: Record<string, unknown>) => CalendarEvent[] | null) | null) {
			autoEventHandler = fn;
		},
		setAutoTasks(fn: ((filter: Record<string, unknown>) => Task[] | null) | null) {
			autoTaskHandler = fn;
		},
		setEventSetHandler(fn: ((args: Record<string, unknown>) => Record<string, unknown>) | null) {
			eventSetHandler = fn;
		},
	};
}

describe('Calendar result ownership and Tasks board isolation (#844)', () => {
	beforeEach(() => {
		vi.stubGlobal('WebSocket', StubWebSocket as unknown as typeof WebSocket);
		localStorage.clear();
		resetWebmailSyncRuntimeForTests();
		resetSharedCriticalActivityForTests();
		resetJmapAuthContext();
		resetCalendar();
		resetTasks();
		resetTaskLists();
		calendarSubscriptions.reset();
		calViewMode.set('month');
		selectedDate.set(new Date('2026-06-15T12:00:00'));
		tasksViewMode.set('kanban');
	});

	afterEach(() => {
		resetWebmailSyncRuntimeForTests();
		resetSharedCriticalActivityForTests();
		resetJmapAuthContext();
		resetCalendar();
		resetTasks();
		resetTaskLists();
		calendarSubscriptions.reset();
		vi.unstubAllGlobals();
	});

	it.each([
		['forbidden', false], ['forbidden', true],
		['accountNotFound', false], ['accountNotFound', true],
	] as const)('clears same-range deadlines and the drawer on %s (overlap %s)', async (error, overlap) => {
		const h = createHarness();
		h.setAutoEvents(() => []);
		h.setAutoTasks(() => [{ ...JUNE_TASK, reminderAt: '2026-06-15T10:00:00Z' }]);
		render(CalendarApp);
		await fireEvent.click(await screen.findByText(JUNE_TASK.title));
		await screen.findByRole('dialog', { name: JUNE_TASK.title });

		h.setAutoTasks(null);
		selectedDate.set(new Date('2026-06-16T12:00:00'));
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		if (overlap) {
			selectedDate.set(new Date('2026-06-17T12:00:00'));
			await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(2));
		}
		h.pendingTaskQueries[0].deferred.resolve(error);
		await waitFor(() => expect(screen.queryAllByText(JUNE_TASK.title)).toHaveLength(0));
		expect(screen.queryByRole('dialog', { name: JUNE_TASK.title })).toBeNull();
		if (overlap) {
			h.pendingTaskQueries[1].deferred.resolve([JUNE_TASK]);
			await flushMicrotasks();
			expect(screen.queryByText(JUNE_TASK.title)).toBeNull();
		}
	});

	it.each([
		['completed', { status: 'completed' }],
		['cancelled', { status: 'cancelled' }],
		['rescheduled outside the view', { dueAt: '2026-08-15T12:00:00' }],
	] as const)('updates the open calendar reminder and closes it when %s', async (_, change) => {
		const h = createHarness();
		const reminderAt = '2026-06-15T00:15:00+08:00';
		h.setAutoEvents(() => []);
		h.setAutoTasks(() => [{ ...JUNE_TASK, reminderAt }]);
		render(CalendarApp);
		await fireEvent.click(await screen.findByText(JUNE_TASK.title));
		const localTime = new Date(reminderAt).toLocaleTimeString('en-US', {
			hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
		});
		const drawer = await screen.findByRole('dialog', { name: JUNE_TASK.title });
		expect(drawer).toHaveTextContent('Reminder');
		expect(drawer).toHaveTextContent(localTime);

		const coordinator = getWebmailSyncCoordinator('member');
		async function refresh(seq: number) {
			coordinator.handleWakeup({ scopeKind: 'mailbox', scopeId: 'primary', seq, dataTypes: ['Task'] });
			await coordinator.flush();
		}
		h.setAutoTasks(() => [{ ...JUNE_TASK, reminderAt: null }]);
		await refresh(1);
		await waitFor(() => expect(drawer).not.toHaveTextContent('Reminder'));
		expect(drawer).toBeVisible();
		h.setAutoTasks(() => [{ ...JUNE_TASK, ...change }]);
		await refresh(2);
		await waitFor(() => expect(screen.queryByText(JUNE_TASK.title)).toBeNull());
	});

	it('shows an open deadline after a full page of completed tasks without replacing the board', async () => {
		const h = createHarness();
		h.setAutoEvents(() => []);
		const completed = Array.from({ length: 256 }, (_, i): Task => ({
			...JUNE_TASK, id: String(i + 1), status: 'completed', title: 'Finished task',
		}));
		h.setAutoTasks(() => [...completed, JUNE_TASK]);
		tasksStore.set([BOARD_TASK]);

		render(CalendarApp);

		await screen.findByText(JUNE_TASK.title);
		expect(screen.queryByText('Finished task')).toBeNull();
		expect(h.recordedTaskQueries).toHaveLength(2);
		expect(h.recordedTaskQueries[0]).toMatchObject({ afterDue: expect.any(String), beforeDue: expect.any(String) });
		expect(h.recordedTaskQueries[1]).toEqual(h.recordedTaskQueries[0]);
		expect(get(tasksStore)).toEqual([BOARD_TASK]);
	});

	it('refreshes calendar deadlines on a task-only wakeup', async () => {
		const h = createHarness();
		h.setAutoEvents(() => [JUNE_EVENT]);
		h.setAutoTasks(() => [JUNE_TASK]);
		render(CalendarApp);
		await screen.findByText('June Deadline');
		h.setAutoTasks(() => [{ ...JUNE_TASK, title: 'Revised deadline' }]);
		const coordinator = getWebmailSyncCoordinator('member');
		coordinator.handleWakeup({ scopeKind: 'mailbox', scopeId: 'primary', seq: 1, dataTypes: ['Task'] });
		await coordinator.flush();
		await screen.findByText('Revised deadline');
		expect(screen.queryByText('June Deadline')).toBeNull();
	});

	it('normal-order control: June -> July displays July event and deadline cleanly', async () => {
		const h = createHarness();
		h.setAutoEvents((f) => (rangeMonthKey(f.after, f.before) === '2026-07' ? [JULY_EVENT] : [JUNE_EVENT]));
		h.setAutoTasks((f) => (rangeMonthKey(f.afterDue, f.beforeDue) === '2026-07' ? [JULY_TASK] : [JUNE_TASK]));

		const { container } = render(CalendarApp);

		await waitFor(() => {
			expect(screen.getByText('June 2026')).toBeInTheDocument();
			expect(screen.getByText(/June Review/)).toBeInTheDocument();
			expect(screen.getByText('June Deadline')).toBeInTheDocument();
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));

		await waitFor(() => {
			expect(screen.getByText('July 2026')).toBeInTheDocument();
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});
		expect(screen.queryByText(/June Review/)).toBeNull();
		expect(screen.queryByText('June Deadline')).toBeNull();
		expect(h.recordedEventQueries.map((f) => rangeMonthKey(f.after, f.before))).toEqual([
			'2026-06',
			'2026-07',
		]);
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('delayed June event released after July settles does not launch June tasks or overwrite July', async () => {
		const h = createHarness();
		const { container } = render(CalendarApp);

		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));
		expect(h.pendingEventQueries[0].month).toBe('2026-06');

		// Move to July while June event request is still in flight.
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(2));
		expect(h.pendingEventQueries[1].month).toBe('2026-07');
		expect(screen.getByText('July 2026')).toBeInTheDocument();

		// Release July events then July due tasks.
		h.pendingEventQueries[1].deferred.resolve([JULY_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		expect(h.pendingTaskQueries[0].month).toBe('2026-07');
		h.pendingTaskQueries[0].deferred.resolve([JULY_TASK]);

		await waitFor(() => {
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
			expect(container.querySelector('.sj-skeleton')).toBeNull();
		});

		const taskCountBeforeLateJune = h.recordedTaskQueries.length;

		// Release the slow June event response last.
		h.pendingEventQueries[0].deferred.resolve([JUNE_EVENT]);
		await Promise.resolve();
		await Promise.resolve();
		await flushMicrotasks();

		// Late June event must NOT launch a late June Task/query or alter July's display.
		expect(h.recordedTaskQueries).toHaveLength(taskCountBeforeLateJune);
		expect(screen.getByText('July 2026')).toBeInTheDocument();
		expect(screen.getByText(/July Summit/)).toBeInTheDocument();
		expect(screen.getByText('July Deadline')).toBeInTheDocument();
		expect(screen.queryByText(/June Review/)).toBeNull();
		expect(screen.queryByText('June Deadline')).toBeNull();
		expect(h.recordedEventQueries.map((f) => rangeMonthKey(f.after, f.before))).toEqual([
			'2026-06',
			'2026-07',
		]);
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('in-flight older June due-task response resolving or rejecting late leaves July intact', async () => {
		const h = createHarness();
		const { container } = render(CalendarApp);

		// Resolve June events so June due-task query is already in flight.
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));
		h.pendingEventQueries[0].deferred.resolve([JUNE_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		expect(h.pendingTaskQueries[0].month).toBe('2026-06');

		// Switch to July and resolve July events + July due tasks.
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(2));
		h.pendingEventQueries[1].deferred.resolve([JULY_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(2));
		expect(h.pendingTaskQueries[1].month).toBe('2026-07');
		h.pendingTaskQueries[1].deferred.resolve([JULY_TASK]);

		await waitFor(() => {
			expect(screen.getByText('July 2026')).toBeInTheDocument();
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});

		// Late success of June's already-in-flight due-task request must not replace July's task.
		h.pendingTaskQueries[0].deferred.resolve([JUNE_TASK]);
		await flushMicrotasks();

		expect(screen.getByText('July 2026')).toBeInTheDocument();
		expect(screen.getByText(/July Summit/)).toBeInTheDocument();
		expect(screen.getByText('July Deadline')).toBeInTheDocument();
		expect(screen.queryByText('June Deadline')).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();

		// Now navigate back to June -> July -> test late FAILURE of an older due-task request.
		await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(3));
		h.pendingEventQueries[2].deferred.resolve([JUNE_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(3));

		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(4));
		h.pendingEventQueries[3].deferred.resolve([JULY_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(4));
		h.pendingTaskQueries[3].deferred.resolve([JULY_TASK]);

		await waitFor(() => {
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});

		// Reject the older in-flight June due-task request.
		h.pendingTaskQueries[2].deferred.reject(new Error('stale june task failure'));
		await flushMicrotasks();

		expect(screen.getByText('July 2026')).toBeInTheDocument();
		expect(screen.getByText(/July Summit/)).toBeInTheDocument();
		expect(screen.getByText('July Deadline')).toBeInTheDocument();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('stale June event failure does not prematurely clear loading while July is still loading or show error after July succeeds', async () => {
		const h = createHarness();
		const { container } = render(CalendarApp);

		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(2));

		// July is still loading — skeleton must stay visible even after June fails.
		expect(container.querySelector('.sj-skeleton')).not.toBeNull();
		h.pendingEventQueries[0].deferred.reject(new Error('late june event error'));
		await flushMicrotasks();

		expect(container.querySelector('.sj-skeleton')).not.toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();

		// Finish July cleanly.
		h.pendingEventQueries[1].deferred.resolve([JULY_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		h.pendingTaskQueries[0].deferred.resolve([JULY_TASK]);

		await waitFor(() => {
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
			expect(container.querySelector('.sj-skeleton')).toBeNull();
		});
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('rapid June -> July -> June keeps latest June results in both normal and reversed response order', async () => {
		// Normal-order control
		const hNormal = createHarness();
		hNormal.setAutoEvents((f) => (rangeMonthKey(f.after, f.before) === '2026-07' ? [JULY_EVENT] : [JUNE_EVENT]));
		hNormal.setAutoTasks((f) => (rangeMonthKey(f.afterDue, f.beforeDue) === '2026-07' ? [JULY_TASK] : [JUNE_TASK]));

		const first = render(CalendarApp);
		await waitFor(() => expect(screen.getByText(/June Review/)).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(screen.getByText(/July Summit/)).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
		await waitFor(() => {
			expect(screen.getByText('June 2026')).toBeInTheDocument();
			expect(screen.getByText(/June Review/)).toBeInTheDocument();
			expect(screen.getByText('June Deadline')).toBeInTheDocument();
		});
		first.unmount();

		// Reversed order: June #1 (slow), July #2 (slow), June #3 (fast)
		resetCalendar();
		resetTasks();
		resetJmapAuthContext();
		selectedDate.set(new Date('2026-06-15T12:00:00'));

		const h = createHarness();
		const { container } = render(CalendarApp);
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(2));
		await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(3));

		// Resolve #3 (latest June) first.
		h.pendingEventQueries[2].deferred.resolve([JUNE_EVENT_LATE]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		h.pendingTaskQueries[0].deferred.resolve([JUNE_TASK_LATE]);

		await waitFor(() => {
			expect(screen.getByText('June 2026')).toBeInTheDocument();
			expect(screen.getByText(/June Latest Sync/)).toBeInTheDocument();
			expect(screen.getByText('June Latest Task')).toBeInTheDocument();
		});

		// Release #2 (July) and #1 (old June) last.
		h.pendingEventQueries[1].deferred.resolve([JULY_EVENT]);
		h.pendingEventQueries[0].deferred.resolve([JUNE_EVENT]);
		await flushMicrotasks();

		expect(h.pendingTaskQueries).toHaveLength(1);
		expect(screen.getByText('June 2026')).toBeInTheDocument();
		expect(screen.getByText(/June Latest Sync/)).toBeInTheDocument();
		expect(screen.getByText('June Latest Task')).toBeInTheDocument();
		expect(screen.queryByText(/July Summit/)).toBeNull();
		expect(screen.queryByText(/June Review/)).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('genuinely empty current month clears previous month event and task pills', async () => {
		const h = createHarness();
		const { container } = render(CalendarApp);

		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));
		h.pendingEventQueries[0].deferred.resolve([JUNE_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		h.pendingTaskQueries[0].deferred.resolve([JUNE_OVERLAP_TASK]);

		await waitFor(() => {
			expect(screen.getByText(/June Review/)).toBeInTheDocument();
			expect(screen.getByText('June 30 Overlap Task')).toBeInTheDocument();
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(2));
		h.pendingEventQueries[1].deferred.resolve([]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(2));
		h.pendingTaskQueries[1].deferred.resolve([]);

		await waitFor(() => {
			expect(screen.getByText('July 2026')).toBeInTheDocument();
			expect(container.querySelectorAll('.event-pill')).toHaveLength(0);
			expect(container.querySelectorAll('.task-pill')).toHaveLength(0);
		});
		expect(screen.queryByText('June 30 Overlap Task')).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();

		// A late older June due-task response arriving after an empty month must not resurrect June pills.
		await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(3));
		h.pendingEventQueries[2].deferred.resolve([JUNE_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(3));

		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(4));
		h.pendingEventQueries[3].deferred.resolve([]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(4));
		h.pendingTaskQueries[3].deferred.resolve([]);

		await waitFor(() => {
			expect(screen.getByText('July 2026')).toBeInTheDocument();
			expect(container.querySelectorAll('.task-pill')).toHaveLength(0);
		});

		h.pendingTaskQueries[2].deferred.resolve([JUNE_OVERLAP_TASK]);
		await flushMicrotasks();

		expect(screen.getByText('July 2026')).toBeInTheDocument();
		expect(screen.queryByText('June 30 Overlap Task')).toBeNull();
		expect(container.querySelectorAll('.task-pill')).toHaveLength(0);
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('leaving Calendar mid-load for Tasks Kanban search preserves board search/cards, and returning to Calendar loads date-range tasks independently', async () => {
		const h = createHarness();

		// 1a) Leave Calendar while June event query is in flight.
		const calView = render(CalendarApp);
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));
		calView.unmount();

		// 1b) Also mount a second Calendar whose due-task query is ALREADY in flight, then unmount.
		selectedDate.set(new Date('2026-06-15T12:00:00'));
		const calTaskPendingView = render(CalendarApp);
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(2));
		h.pendingEventQueries[1].deferred.resolve([JUNE_EVENT]);
		await waitFor(() => expect(h.pendingTaskQueries).toHaveLength(1));
		const inFlightCalTask = h.pendingTaskQueries[0];
		expect(inFlightCalTask.kind).toBe('calendar');
		calTaskPendingView.unmount();

		// 2) Open Tasks Kanban board, filter by status + search "board".
		h.setAutoTasks((filter) => {
			if ('afterDue' in filter || 'beforeDue' in filter) return [JUNE_TASK];
			if (filter.text === 'board' && filter.status === 'needs-action') return [BOARD_TASK];
			if (filter.text === 'board') return [BOARD_TASK];
			return [BOARD_TASK, OTHER_TASK];
		});

		const tasksView = render(TasksApp);
		await waitFor(() => expect(screen.getByText('Archive invoices')).toBeInTheDocument());

		// The shell exposes a compact toolbar and a desktop sidebar. jsdom
		// does not apply container queries, so check both projections explicitly.
		const shell = tasksView.container.querySelector<HTMLElement>('[data-pim-shell]')!;
		const sidebar = shell.querySelector<HTMLElement>('aside')!;
		const topbar = shell.querySelector<HTMLElement>('header')!;
		const statusSelect = within(sidebar).getByLabelText('Filter by status') as HTMLSelectElement;
		const compactStatus = within(topbar).getByLabelText('Filter by status');
		expect(screen.getAllByLabelText('Filter by status')).toHaveLength(2);
		await fireEvent.change(statusSelect, { target: { value: 'needs-action' } });
		const searchInput = screen.getByLabelText('Search tasks') as HTMLInputElement;
		await fireEvent.input(searchInput, { target: { value: 'board' } });

		await waitFor(() => {
			expect(screen.getByText('Prepare board deck')).toBeInTheDocument();
			expect(screen.queryByText('Archive invoices')).toBeNull();
		});
		expect(searchInput.value).toBe('board');
		expect(statusSelect.value).toBe('needs-action');
		expect(compactStatus).toHaveValue('needs-action');
		expect(get(tasksSearchText)).toBe('board');
		expect(get(tasksStatusFilter)).toBe('needs-action');

		// 3) Release BOTH the delayed Calendar event request AND the in-flight Calendar task query.
		h.pendingEventQueries[0].deferred.resolve([JUNE_EVENT]);
		inFlightCalTask.deferred.resolve([JUNE_TASK]);
		await flushMicrotasks();

		// Search input, active filter, and matching Kanban card must stay intact.
		expect(searchInput.value).toBe('board');
		expect(statusSelect.value).toBe('needs-action');
		expect(compactStatus).toHaveValue('needs-action');
		expect(get(tasksSearchText)).toBe('board');
		expect(get(tasksStatusFilter)).toBe('needs-action');
		expect(screen.getByText('Prepare board deck')).toBeInTheDocument();
		expect(get(tasksStore).map((t) => t.id)).toEqual(['t-board-1']);

		// 4) Unmount Tasks and return to Calendar (July).
		tasksView.unmount();

		h.setAutoEvents((f) => (rangeMonthKey(f.after, f.before) === '2026-07' ? [JULY_EVENT] : [JUNE_EVENT]));
		h.setAutoTasks((f) => {
			if ('afterDue' in f && 'beforeDue' in f) {
				return rangeMonthKey(f.afterDue, f.beforeDue) === '2026-07' ? [JULY_TASK] : [];
			}
			return [BOARD_TASK];
		});
		selectedDate.set(new Date('2026-07-20T12:00:00'));

		const calReturn = render(CalendarApp);
		await waitFor(() => {
			expect(screen.getByText('July 2026')).toBeInTheDocument();
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});
		// Calendar must NOT show the Tasks board's search result or restrict Task/query by text/status.
		expect(screen.queryByText('Prepare board deck')).toBeNull();
		const lastCalTaskQuery = [...h.recordedTaskQueries].reverse().find((f) => 'afterDue' in f);
		expect(lastCalTaskQuery).toBeDefined();
		expect(lastCalTaskQuery).not.toHaveProperty('text');
		expect(lastCalTaskQuery).not.toHaveProperty('status');

		// Tasks store remains isolated from Calendar's due-task read.
		expect(get(tasksStore).map((t) => t.id)).toEqual(['t-board-1']);

		// Navigating to an empty month clears July's task labels from Calendar without clearing Tasks store.
		h.setAutoEvents(() => []);
		h.setAutoTasks((f) => ('afterDue' in f ? [] : [BOARD_TASK]));
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		await waitFor(() => {
			expect(screen.getByText('August 2026')).toBeInTheDocument();
			expect(calReturn.container.querySelectorAll('.task-pill')).toHaveLength(0);
		});
		expect(get(tasksStore).map((t) => t.id)).toEqual(['t-board-1']);
	});

	it('post-mutation reload supersedes an in-flight refresh and keeps current deadlines loaded', async () => {
		const h = createHarness();
		h.setAutoTasks((f) => (rangeMonthKey(f.afterDue, f.beforeDue) === '2026-07' ? [JULY_TASK] : [JUNE_TASK]));
		const { container } = render(CalendarApp);

		// Hold the initial June event query open.
		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));

		// Create an event while that initial refresh is in flight -> actionHost.reload() refreshes BOTH events and due tasks.
		const savedEvent: CalendarEvent = {
			id: 'ev-created',
			calendarId: 'cal1',
			title: 'Mutated Event',
			start: '2026-06-15T09:00:00',
			end: '2026-06-15T10:00:00',
		};
		h.setAutoEvents(() => (h.recordedEventQueries.length >= 2 ? [savedEvent] : null));
		await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Mutated Event' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

		await waitFor(() => {
			expect(screen.getByText(/Mutated Event/)).toBeInTheDocument();
			expect(screen.getByText('June Deadline')).toBeInTheDocument();
		});
		expect(h.recordedTaskQueries).toHaveLength(1);

		// Late resolution of the superseded pre-mutation query must NOT launch a second Task/query or overwrite Mutated Event.
		h.pendingEventQueries[0].deferred.resolve([JUNE_EVENT]);
		await flushMicrotasks();

		expect(h.recordedTaskQueries).toHaveLength(1);
		expect(screen.getByText(/Mutated Event/)).toBeInTheDocument();
		expect(screen.getByText('June Deadline')).toBeInTheDocument();
		expect(screen.queryByText(/June Review/)).toBeNull();
		expect(container.querySelector('.cal-error')).toBeNull();

		// Also verify saving while an old due-task query is already in flight keeps winning deadlines and drops stale task failure.
		h.setAutoEvents(() => [JULY_EVENT]);
		h.setAutoTasks(null);
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		const inFlightJulyTask = await waitFor(() => {
			const q = h.pendingTaskQueries.find((p) => p.month === '2026-07');
			expect(q).toBeDefined();
			return q!;
		});

		h.setAutoTasks(() => [JULY_TASK]);
		await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'July Created' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

		await waitFor(() => {
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});

		inFlightJulyTask.deferred.reject(new Error('superseded pre-reload task failure'));
		await flushMicrotasks();

		expect(container.querySelector('.cal-error')).toBeNull();
		expect(screen.getByText('July Deadline')).toBeInTheDocument();
	});

	it('superseded post-save reload rejection does not surface error after a newer reconnect refresh succeeds', async () => {
		const h = createHarness();
		h.setAutoEvents(() => [JUNE_EVENT]);
		h.setAutoTasks(() => [JUNE_TASK]);
		const { container } = render(CalendarApp);

		await waitFor(() => expect(screen.getByText(/June Review/)).toBeInTheDocument());

		// Hold the post-save reload's CalendarEvent/query open after CalendarEvent/set commits.
		h.setAutoEvents(null);
		await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Saved Before Reconnect' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

		await waitFor(() => expect(h.pendingEventQueries).toHaveLength(1));

		// Trigger a newer reconnect refresh that succeeds while the post-save reload is still pending.
		const reconnEvent: CalendarEvent = {
			id: 'ev-reconn',
			calendarId: 'cal1',
			title: 'Reconnect Winner',
			start: '2026-06-15T16:00:00',
			end: '2026-06-15T17:00:00',
		};
		h.setAutoEvents(() => [reconnEvent]);
		const coord = getWebmailSyncCoordinator('member');
		coord.handleReconnect();
		await coord.flush();

		await waitFor(() => {
			expect(screen.getByText(/Reconnect Winner/)).toBeInTheDocument();
		});

		// Reject the superseded post-save reload -> must NOT overwrite results or show an error banner.
		h.pendingEventQueries[0].deferred.reject(new Error('stale post-save reload failure'));
		await flushMicrotasks();

		expect(screen.getByText(/Reconnect Winner/)).toBeInTheDocument();
		expect(container.querySelector('.cal-error')).toBeNull();
	});

	it('backward navigation in Agenda clears previous-range tasks when current-range task fetch fails', async () => {
		const h = createHarness();
		calViewMode.set('agenda');
		selectedDate.set(new Date('2026-07-01T12:00:00'));
		h.setAutoEvents((f) => (rangeMonthKey(f.after, f.before) === '2026-07' ? [JULY_EVENT] : [JUNE_EVENT]));
		h.setAutoTasks((f) => (rangeMonthKey(f.afterDue, f.beforeDue) === '2026-07' ? [JULY_TASK] : []));

		const { container } = render(CalendarApp);
		await waitFor(() => {
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});

		// Navigate backward by 30 days (to June 1) where the task fetch fails.
		h.setAutoTasks(null);
		await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
		await waitFor(() => expect(h.pendingTaskQueries.length).toBeGreaterThanOrEqual(1));

		const failedTaskQuery = h.pendingTaskQueries[h.pendingTaskQueries.length - 1];
		failedTaskQuery.deferred.reject(new Error('june agenda tasks unavailable'));
		await flushMicrotasks();

		// July Deadline (due July 20 >= June 1) must NOT remain visible on the failed June Agenda.
		await waitFor(() => {
			expect(container.querySelector('.cal-error')?.textContent).toContain('june agenda tasks unavailable');
		});
		expect(screen.queryByText('July Deadline')).toBeNull();
	});

	it('backward navigation in Agenda clears previous-range events and tasks when current-range event query fails', async () => {
		const h = createHarness();
		calViewMode.set('agenda');
		selectedDate.set(new Date('2026-07-01T12:00:00'));
		h.setAutoEvents((f) => (rangeMonthKey(f.after, f.before) === '2026-07' ? [JULY_EVENT] : []));
		h.setAutoTasks((f) => (rangeMonthKey(f.afterDue, f.beforeDue) === '2026-07' ? [JULY_TASK] : []));

		const { container } = render(CalendarApp);
		await waitFor(() => {
			expect(screen.getByText(/July Summit/)).toBeInTheDocument();
			expect(screen.getByText('July Deadline')).toBeInTheDocument();
		});

		// Navigate backward by 30 days (to June 1) where the event query fails.
		h.setAutoEvents(null);
		await fireEvent.click(screen.getByRole('button', { name: 'Previous period' }));
		await waitFor(() => expect(h.pendingEventQueries.length).toBeGreaterThanOrEqual(1));

		const failedEventQuery = h.pendingEventQueries[h.pendingEventQueries.length - 1];
		failedEventQuery.deferred.reject(new Error('june agenda events unavailable'));
		await flushMicrotasks();

		// Neither July Summit (start July 20 >= June 1) nor July Deadline may remain on failed June Agenda.
		await waitFor(() => {
			expect(container.querySelector('.cal-error')?.textContent).toContain('june agenda events unavailable');
		});
		expect(screen.queryByText(/July Summit/)).toBeNull();
		expect(screen.queryByText('July Deadline')).toBeNull();
	});

	it('successful background refresh does not clear an active mutation error', async () => {
		const h = createHarness();
		h.setAutoEvents(() => [JUNE_EVENT]);
		h.setAutoTasks(() => [JUNE_TASK]);
		h.setEventSetHandler(() => ({ notCreated: { k1: { type: 'forbidden', description: 'Save rejected' } } }));

		const { container } = render(CalendarApp);
		await waitFor(() => {
			expect(screen.getByText(/June Review/)).toBeInTheDocument();
			expect(screen.getByText('June Deadline')).toBeInTheDocument();
		});

		// Trigger a failed save while July's due-task fetch is still pending, then let refresh settle.
		h.setAutoTasks(null);
		await fireEvent.click(screen.getByRole('button', { name: 'Next period' }));
		const julyTaskQuery = await waitFor(() => {
			const q = h.pendingTaskQueries.find((p) => p.month === '2026-07');
			expect(q).toBeDefined();
			return q!;
		});

		await fireEvent.click(screen.getByRole('button', { name: 'New event' }));
		await waitFor(() => expect(screen.getByLabelText('Title')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Denied Event' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

		await waitFor(() => {
			expect(container.querySelector('.cal-error')?.textContent).toContain('Save rejected');
		});

		// Complete the pending refresh cleanly -> the actionable save error must stay visible!
		julyTaskQuery.deferred.resolve([JULY_TASK]);
		await waitFor(() => expect(screen.getByText('July Deadline')).toBeInTheDocument());

		expect(container.querySelector('.cal-error')?.textContent).toContain('Save rejected');
	});
});
