import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { settled } from 'svelte';
import { get } from 'svelte/store';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { endMailLogin } from '$lib/offline/personalSession';
import {
	fetchTaskOrder, loadTasks, myDaySnapshot, reset as resetTasks, searchText, statusFilter, tasks, viewMode,
} from '$lib/stores/tasks';
import { TasksActionCoordinator } from '$lib/tasks/actionCoordinator.svelte';
import { reset as resetLists } from '$lib/stores/taskLists';
import { resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import type { Task } from '$lib/types/jmap';
import TasksApp from './TasksApp.svelte';

const api = vi.hoisted(() => ({
	loadSession: vi.fn(), jmapCall: vi.fn(), taskQuery: vi.fn(), taskGet: vi.fn(), taskSet: vi.fn(),
	taskListGet: vi.fn(), taskListTasks: vi.fn(), taskListTaskSet: vi.fn(),
}));
vi.mock('$lib/jmap/client', async (importOriginal) => ({
	...(await importOriginal<typeof import('$lib/jmap/client')>()),
	...api,
}));

function task(id: string, sortOrder: number, extra: Partial<Task> = {}): Task {
	return { id, title: `Task ${id}`, status: 'needs-action', priority: 0, sortOrder, ...extra };
}

type Updates = Record<string, Partial<Task>>;

function page(ids: string[], position = 0, total = ids.length, state = '1') {
	return { methodResponses: [['Task/query', { accountId: '72', ids, position, total, state }, '0']] };
}

// Model ascending sort_order and descending priority on ties (Tasks QoL #20).
// The component, stores and action coordinator handle the actual drops.
function serveBoard(initial: Task[], shared = false) {
	let rows = initial;
	function update(patches: Updates) {
		rows = rows.map(row => ({ ...row, ...patches[row.id] }))
			.sort((a, b) => (a.sortOrder ?? 0) - (b.sortOrder ?? 0) || b.priority - a.priority);
		return { updated: Object.keys(patches) };
	}

	if (shared) {
		api.taskListGet.mockResolvedValue([{ id: '71', name: 'Launch', role: 'member' }]);
		api.taskListTasks.mockImplementation(async () => ({ state: '1', list: rows }));
		api.taskListTaskSet.mockImplementation(async (_list: string, _create: null, patches: Updates) => update(patches));
	} else {
		api.taskQuery.mockImplementation(async (filter: { status?: string; text?: string }) =>
			rows.filter(row => (!filter.status || row.status === filter.status) &&
				(!filter.text || row.title.includes(filter.text))).map(row => row.id));
		api.jmapCall.mockImplementation(async (calls: [string, { position: number; limit: number }][]) => {
			const { position, limit } = calls[0][1];
			return page(rows.slice(position, position + limit).map(row => row.id), position, rows.length);
		});
		api.taskGet.mockImplementation(async (ids: string[]) => rows.filter(row => ids.includes(row.id)));
		api.taskSet.mockImplementation(async (_create: null, patches: Updates) => update(patches));
	}
}

function visibleIds() {
	return Array.from(document.querySelectorAll<HTMLElement>('[data-task-id]'), node => node.dataset.taskId);
}

function item(id: string) {
	const node = document.querySelector<HTMLElement>(`[data-task-id="${id}"]`);
	if (!node) throw new Error(`Missing rendered task ${id}`);
	return node;
}

async function drop(id: string, target: HTMLElement) {
	await fireEvent.dragStart(item(id));
	await fireEvent.drop(target);
	await settled();
}

describe('TasksApp manual ordering', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		viewMode.set('list');
		api.loadSession.mockResolvedValue({
			capabilities: {}, primaryAccounts: { 'urn:ietf:params:jmap:mail': '72' },
			accounts: { '72': { isPersonal: true } },
		});
		api.taskQuery.mockResolvedValue([]);
		api.taskListGet.mockResolvedValue([]);
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		resetWebmailSyncRuntimeForTests();
		resetTasks();
		resetLists();
	});

	it('allows dropping before a matching subtask whose parent was filtered out by Task/query', async () => {
		serveBoard([task('1', 10, { status: 'completed' }), task('2', 20), task('3', 30, { parentId: '1' }), task('4', 40)]);
		statusFilter.set('needs-action');
		const first = render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['2', '3', '4']));
		await drop('4', item('3'));
		await waitFor(() => expect(visibleIds()).toEqual(['2', '4', '3']));
		expect(api.taskSet).toHaveBeenCalledWith(null, { '4': { sortOrder: 25 } }, null, { verify: true });
		expect(api.taskQuery).toHaveBeenCalledTimes(2);

		first.unmount();
		resetTasks();
		viewMode.set('list');
		statusFilter.set('needs-action');
		render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['2', '4', '3']));
	});

	it('uses the preceding visible parent even when a later subtask is hidden by the shared filter', async () => {
		serveBoard([task('1', 10), task('2', 20), task('3', 30), task('4', 40, { parentId: '1', status: 'completed' })], true);
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Launch' }));
		await waitFor(() => expect(visibleIds()).toEqual(['1', '4', '2', '3']));
		const filter = within(screen.getByRole('complementary')).getByLabelText('Filter by status');
		await fireEvent.change(filter, { target: { value: 'needs-action' } });
		expect(visibleIds()).toEqual(['1', '2', '3']);
		await drop('3', item('2'));
		await waitFor(() => expect(visibleIds()).toEqual(['1', '3', '2']));
		expect(api.taskListTaskSet).toHaveBeenCalledWith('71', null, { '3': { sortOrder: 15 } }, null, { verify: true });
		expect(api.taskSet).not.toHaveBeenCalled();
		await fireEvent.change(filter, { target: { value: '' } });
		expect(visibleIds()).toEqual(['1', '4', '3', '2']);
	});

	it.each(['shared list', 'personal list', 'personal kanban'])('keeps hidden keys free for the next drop in a %s', async (scope) => {
		const shared = scope === 'shared list';
		const kanban = scope === 'personal kanban';
		serveBoard([
			task('1', 1),
			task('2', 2, { title: 'Hidden', priority: 9, status: kanban ? 'needs-action' : 'completed' }),
			task('3', 3), task('4', 4, { priority: 5 }),
		], shared);
		if (kanban) {
			viewMode.set('kanban');
			searchText.set('Task');
		} else if (!shared) statusFilter.set('needs-action');
		render(TasksApp);
		const filter = () => within(screen.getByRole('complementary')).getByLabelText('Filter by status');
		if (shared) {
			await fireEvent.click(await screen.findByRole('button', { name: 'Launch' }));
			await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '3', '4']));
			await fireEvent.change(filter(), { target: { value: 'needs-action' } });
		}
		await waitFor(() => expect(visibleIds()).toEqual(['1', '3', '4']));
		await drop('4', item('3'));
		await waitFor(() => expect(visibleIds()).toEqual(['1', '4', '3']));
		const patchAt = (index: number) => shared
			? api.taskListTaskSet.mock.calls[index][2]
			: api.taskSet.mock.calls[index][1];
		expect(patchAt(0)).toEqual({ '4': { sortOrder: 2.5 } });
		if (kanban) searchText.set('');
		else await fireEvent.change(filter(), { target: { value: '' } });
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '4', '3']));
		await drop('3', item('4'));
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '3', '4']));
		expect(patchAt(1)).toEqual({ '3': { sortOrder: 2.25 } });
		expect(api.jmapCall).toHaveBeenCalledTimes(shared ? 0 : 1);
	});

	it.each([false, true])('drops a child at the next parent boundary and keeps it there across remount (later keys=%s)', async (later) => {
		const parent = task('1', 1);
		const first = task('2', later ? 3 : 2, { parentId: '1' });
		const last = task('3', later ? 4 : 3, { parentId: '1' });
		const next = task('4', later ? 2 : 4);
		serveBoard(later ? [parent, next, first, last] : [parent, first, last, next]);
		const view = render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '3', '4']));
		await drop('2', item('4'));
		await waitFor(() => expect(visibleIds()).toEqual(['1', '3', '2', '4']));
		expect(api.taskSet).toHaveBeenCalledWith(null, { '2': { sortOrder: later ? 5 : 3.5 } }, null, { verify: true });

		view.unmount();
		resetTasks();
		viewMode.set('list');
		render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['1', '3', '2', '4']));
		expect(get(tasks).find(row => row.id === '2')?.parentId).toBe('1');
		await drop('2', item('4'));
		expect(api.taskSet).toHaveBeenCalledTimes(1);
		expect(api.taskQuery).toHaveBeenCalledTimes(3);
	});

	it('inserts before the first child even when the parent has a later sort key', async () => {
		serveBoard([task('2', 10, { parentId: '1' }), task('3', 20, { parentId: '1' }), task('1', 40)]);
		render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '3']));
		await drop('3', item('2'));
		await waitFor(() => expect(visibleIds()).toEqual(['1', '3', '2']));
		expect(api.taskSet).toHaveBeenCalledWith(null, { '3': { sortOrder: 9 } }, null, { verify: true });
	});

	it.each(['list', 'kanban'] as const)('keeps an adjacent %s drop in place without rewriting its fractional key', async (mode) => {
		serveBoard([task('1', 1), task('2', 1.25), task('3', 1.5)]);
		viewMode.set(mode);
		render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '3']));
		await drop('2', item('3'));
		expect(api.taskSet).not.toHaveBeenCalled();
		expect(visibleIds()).toEqual(['1', '2', '3']);
	});

	it('appends beyond existing destination cards on retry without publishing hidden cards', async () => {
		serveBoard([task('1', 1), task('2', 2), task('3', 3, { status: 'completed' }), task('4', 4, { status: 'completed' })]);
		api.jmapCall.mockRejectedValueOnce(new TypeError('Offline'));
		viewMode.set('kanban');
		statusFilter.set('needs-action');
		render(TasksApp);
		const done = await screen.findByRole('group', { name: 'Done' });
		const publications: string[][] = [];
		const unsubscribe = tasks.subscribe(rows => publications.push(rows.map(row => row.id)));
		try {
			await drop('1', done);
			expect(await screen.findByRole('alert')).toHaveTextContent('The task list could not be loaded');
			expect(api.taskSet).not.toHaveBeenCalled();
			expect(item('1').draggable).toBe(true);
			expect(visibleIds()).toEqual(['1', '2']);
			await drop('1', done);
			await waitFor(() => expect(visibleIds()).toEqual(['2']));
			expect(publications).toEqual([['1', '2'], ['2']]);
			expect(screen.queryByRole('alert')).toBeNull();
			expect(within(done).getByText('0')).toBeVisible();
		} finally {
			unsubscribe();
		}
		expect(api.jmapCall).toHaveBeenLastCalledWith(
			[['Task/query', { accountId: '72', filter: {}, position: 0, limit: 256 }, '0']],
			undefined, expect.any(AbortSignal), expect.any(Function)
		);
		expect(api.taskSet).toHaveBeenCalledWith(null, { '1': { status: 'completed', sortOrder: 5 } }, null, { verify: true });
		statusFilter.set(null);
		await waitFor(() => expect(visibleIds()).toEqual(['2', '3', '4', '1']));
		expect(within(screen.getByRole('list', { name: 'Done' })).getByText('3')).toBeVisible();
	});

	it('uses the maximum from the final page of a filtered personal board', async () => {
		const hidden = Array.from({ length: 255 }, (_, i) => task(String(i + 3), i + 3, { status: 'completed' }));
		serveBoard([task('1', 1), task('2', 2), ...hidden]);
		viewMode.set('kanban');
		statusFilter.set('needs-action');
		render(TasksApp);
		await drop('1', await screen.findByRole('group', { name: 'Done' }));
		await waitFor(() => expect(visibleIds()).toEqual(['2']));
		expect(api.jmapCall.mock.calls.map(([calls]) => calls[0][1].position)).toEqual([0, 256]);
		expect(api.taskGet.mock.calls[2]).toEqual([['257'], { verify: true }]);
		expect(api.taskSet).toHaveBeenCalledWith(null, { '1': { status: 'completed', sortOrder: 258 } }, null, { verify: true });
	});

	it.each(['source missing', 'target missing', 'short get', 'missing key', 'short first page', 'missing state', 'changed state'])(
		'rejects an incomplete filtered lookup without writing or refreshing (%s)', async (reason) => {
			const visible = [task('1', 1), task('2', 2), task('3', 3)];
			serveBoard([...visible, task('4', 4, { status: 'completed' })]);
			statusFilter.set('needs-action');
			render(TasksApp);
			await waitFor(() => expect(visibleIds()).toEqual(['1', '2', '3']));
			if (reason === 'source missing') api.jmapCall.mockResolvedValueOnce(page(['1', '2', '4']));
			if (reason === 'target missing') api.jmapCall.mockResolvedValueOnce(page(['1', '3', '4']));
			if (reason === 'short get') api.taskGet.mockResolvedValueOnce(visible);
			if (reason === 'missing key') api.taskGet.mockResolvedValueOnce([...visible, task('4', 4, { sortOrder: undefined })]);
			if (reason === 'short first page') api.jmapCall.mockResolvedValueOnce(page(['1', '2', '3'], 0, 4));
			if (reason === 'missing state') api.jmapCall.mockResolvedValueOnce(page(['1', '2', '3'], 0, 3, ''));
			if (reason === 'changed state') {
				const ids = Array.from({ length: 256 }, (_, i) => String(i + 1));
				api.jmapCall.mockResolvedValueOnce(page(ids, 0, 257)).mockResolvedValueOnce(page(['257'], 256, 257, '2'));
			}
			await drop('3', item('2'));
			expect(await screen.findByRole('alert')).toHaveTextContent('The task list could not be loaded');
			expect(api.taskSet).not.toHaveBeenCalled();
			expect(api.taskQuery).toHaveBeenCalledTimes(1);
			if (reason === 'changed state' || reason === 'short first page' || reason === 'missing state') {
				expect(api.taskGet).toHaveBeenCalledTimes(1);
			}
			expect(visibleIds()).toEqual(['1', '2', '3']);
		}
	);

	it.each(['unmount', 'session change'])('retires a pending lookup after %s without a write, refresh or stale banner', async reason => {
		serveBoard([task('1', 1), task('2', 2)]);
		const update = vi.spyOn(TasksActionCoordinator.prototype, 'update');
		const read = Promise.withResolvers<ReturnType<typeof page>>();
		api.jmapCall.mockReturnValueOnce(read.promise);
		statusFilter.set('needs-action');
		const view = render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2']));
		await drop('2', item('1'));
		await waitFor(() => expect(api.jmapCall).toHaveBeenCalledOnce());
		expect(item('2').draggable).toBe(false);
		await drop('2', item('1'));
		expect(update).toHaveBeenCalledOnce();
		if (reason === 'unmount') view.unmount();
		else resetWebmailSyncRuntimeForTests();
		read.resolve(page(['1', '2']));
		await expect(update.mock.results[0].value).rejects.toMatchObject({ name: 'AbortError' });
		await settled();
		expect(api.taskSet).not.toHaveBeenCalled();
		expect(api.taskGet).toHaveBeenCalledTimes(1);
		expect(api.taskQuery).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('keeps a verified My Day snapshot and visible store unchanged while reading hidden keys', async () => {
		const session = {
			apiUrl: '/jmap', uploadUrl: '', downloadUrl: '', eventSourceUrl: '', state: '1',
			username: 'member@example.test', capabilities: {},
			accounts: { '72': { name: 'Personal', isPersonal: true, accountCapabilities: {} } },
			primaryAccounts: { 'urn:ietf:params:jmap:mail': '72', 'urn:ietf:params:jmap:tasks': '72' },
			effectiveCapabilities: { apps: { tasks: true }, features: {} },
		};
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(new Date('2026-04-22T12:00:00Z'));
		try {
			authenticated.set(true);
			authInitializing.set(false);
			user.set({ userId: 1, email: session.username, isAdmin: false, hasMailbox: true, accountType: 'member' });
			jmapSession.set(session);
			sessionResolved.set(true);
			api.loadSession.mockResolvedValue(session);
			const visible = task('1', 1);
			serveBoard([visible]);
			await loadTasks();
			const original = get(myDaySnapshot);
			expect(original?.tasks.map(row => row.id)).toEqual(['1']);
			const published = vi.fn();
			const unsubscribe = myDaySnapshot.subscribe(published);
			try {
				serveBoard([visible, task('2', 9)]);
				const order = await fetchTaskOrder(() => true);
				expect(order.map(row => row.sortOrder)).toEqual([1, 9]);
				expect(get(tasks)).toEqual([visible]);
				expect(get(myDaySnapshot)).toBe(original);
				expect(published).toHaveBeenCalledOnce();
			} finally {
				unsubscribe();
			}
		} finally {
			sessionResolved.set(false);
			jmapSession.set(null);
			user.set(null);
			authInitializing.set(true);
			authenticated.set(false);
			vi.useRealTimers();
		}
	});

	it.each(['different login', 'task reset'])('preserves replacement rows after a late denial on %s', async (reason) => {
		const read = Promise.withResolvers<ReturnType<typeof page>>();
		api.jmapCall.mockReturnValueOnce(read.promise);
		const pending = fetchTaskOrder(() => true);
		await waitFor(() => expect(api.jmapCall).toHaveBeenCalledOnce());
		if (reason === 'different login') endMailLogin();
		else resetTasks();
		const replacement = task('1', 5, { title: 'Replacement' });
		tasks.set([replacement]);
		read.reject({ status: 403 });
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(get(tasks)).toEqual([replacement]);
	});

	it('withdraws stale personal rows on a denied order read', async () => {
		serveBoard([task('1', 1), task('2', 2)]);
		api.jmapCall.mockRejectedValueOnce({ status: 403 });
		statusFilter.set('needs-action');
		render(TasksApp);
		await waitFor(() => expect(visibleIds()).toEqual(['1', '2']));
		await drop('2', item('1'));
		expect(await screen.findByRole('alert')).toHaveTextContent('The task list could not be loaded');
		expect(get(tasks)).toEqual([]);
		expect(api.taskSet).not.toHaveBeenCalled();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
	});

	it('clears a failed drop on retry and counts only cards matching the active filter', async () => {
		serveBoard([task('1', 1), task('2', 2)]);
		api.taskSet.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		viewMode.set('kanban');
		statusFilter.set('needs-action');
		render(TasksApp);
		const todo = await screen.findByRole('list', { name: 'To Do' });
		const done = screen.getByRole('group', { name: 'Done' });
		await drop('1', done);
		expect(await screen.findByRole('alert')).toHaveTextContent(/Network error/);
		expect(api.taskQuery).toHaveBeenCalledTimes(1);
		expect(within(todo).getByText('2')).toBeVisible();
		await drop('1', done);
		await waitFor(() => expect(visibleIds()).toEqual(['2']));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(within(todo).getByText('1')).toBeVisible();
		expect(within(done).getByText('0')).toBeVisible();
		statusFilter.set(null);
		await waitFor(() => expect(visibleIds()).toEqual(['2', '1']));
		expect(within(done).getByText('1')).toBeVisible();
		expect(api.taskSet).toHaveBeenCalledTimes(2);
		expect(api.taskSet).toHaveBeenLastCalledWith(null, { '1': { status: 'completed', sortOrder: 3 } }, null, { verify: true });
	});
});
