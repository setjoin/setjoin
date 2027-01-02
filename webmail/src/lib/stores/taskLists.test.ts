import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { endMailLogin } from '$lib/offline/personalSession';
import type { AssignedTask, Task, TaskList } from '$lib/types/jmap';

const taskListGet = vi.fn();
const taskListSet = vi.fn();
const taskListMemberSet = vi.fn();
const taskListTasks = vi.fn();
const taskListTaskSet = vi.fn();
const taskAssignedGet = vi.fn();
const taskAssignedSetStatus = vi.fn();

vi.mock('$lib/jmap/client', () => ({
	taskListGet: (...a: unknown[]) => taskListGet(...a),
	taskListSet: (...a: unknown[]) => taskListSet(...a),
	taskListMemberSet: (...a: unknown[]) => taskListMemberSet(...a),
	taskListTasks: (...a: unknown[]) => taskListTasks(...a),
	taskListTaskSet: (...a: unknown[]) => taskListTaskSet(...a),
	taskAssignedGet: (...a: unknown[]) => taskAssignedGet(...a),
	taskAssignedSetStatus: (...a: unknown[]) => taskAssignedSetStatus(...a)
}));

import {
	taskLists,
	activeView,
	assignedTasks,
	listTasks,
	listState,
	listLoadError,
	reset,
	loadLists,
	loadActiveView,
	revokeTaskMailLinks,
	setActiveView,
	createListTask,
	createTaskList,
	renameTaskList,
	deleteTaskList,
	addTaskListMember,
	removeTaskListMember,
	updateListTask,
	deleteListTask,
	refreshListTaskTarget,
	setAssignedStatus,
	onTaskListPush
} from './taskLists';

function assignedRow(id: string, overrides: Partial<AssignedTask> = {}): AssignedTask {
	return {
		id,
		title: id,
		status: 'needs-action',
		priority: 0,
		listId: null,
		listName: null,
		ownerEmail: 'owner@example.com',
		ownerName: 'Owner',
		...overrides
	};
}

function listRow(id: string): TaskList {
	return { id, name: id, color: null, state: '0' };
}

function taskRow(id: string): Task {
	return { id, title: id, status: 'needs-action', priority: 0 };
}

beforeEach(() => {
	reset();
	taskListGet.mockReset().mockResolvedValue([]);
	taskListSet.mockReset();
	taskListMemberSet.mockReset();
	taskListTasks.mockReset().mockResolvedValue({ state: '1', list: [] });
	taskListTaskSet.mockReset();
	taskAssignedGet.mockReset().mockResolvedValue([]);
	taskAssignedSetStatus.mockReset().mockResolvedValue(undefined);
});

it('withdraws shared rows and ignores pending list discovery when the login ends', async () => {
	const pending = Promise.withResolvers<TaskList[]>();
	taskListGet.mockReturnValueOnce(pending.promise);
	taskLists.set([listRow('previous')]);
	activeView.set({ kind: 'list', listId: 'previous' });
	listTasks.set([taskRow('old')]);
	assignedTasks.set([assignedRow('old')]);
	const read = loadLists();
	endMailLogin();
	expect(get(taskLists)).toEqual([]);
	expect(get(listTasks)).toEqual([]);
	expect(get(assignedTasks)).toEqual([]);
	expect(get(activeView)).toEqual({ kind: 'personal' });
	pending.resolve([listRow('late')]);
	await expect(read).resolves.toBe(false);
	expect(get(taskLists)).toEqual([]);
});

it('rejects both old view and direct list responses after revocation', async () => {
	const linked = { ...taskRow('1'), linkedMessageId: '77', linkedMessageReceivedAt: '2026-01-01T00:00:00Z' };
	activeView.set({ kind: 'list', listId: '10' });
	listTasks.set([linked]);
	const pending = Promise.withResolvers<{ state: string; list: Task[] }>();
	taskListTasks.mockReturnValue(pending.promise);
	const view = loadActiveView();
	const direct = refreshListTaskTarget('10');
	expect(taskListTasks).toHaveBeenCalledTimes(2);
	revokeTaskMailLinks();
	pending.resolve({ state: 'old', list: [linked] });
	await Promise.all([view, direct]);
	expect(get(listTasks)).toEqual([taskRow('1')]);
	expect(get(listState)).not.toBe('old');
});

describe('view switching', () => {
	it('only confirms the summary that published after unlock', async () => {
		const stale = loadLists();
		const current = loadLists();
		await expect(stale).resolves.toBe(false);
		await expect(current).resolves.toBe(true);
	});

	it('checks assigned rows before publishing and clears a confirmed read denial', async () => {
		activeView.set({ kind: 'assigned' });
		assignedTasks.set([assignedRow('42')]);
		taskAssignedGet.mockRejectedValueOnce(Object.assign(new Error('Denied'), { status: 403 }));
		await expect(loadActiveView()).rejects.toThrow();
		expect(get(assignedTasks)).toEqual([]);
		expect(taskAssignedGet).toHaveBeenCalledWith({ verify: true });
	});

	it('personal view is the default and loads nothing', async () => {
		expect(get(activeView)).toEqual({ kind: 'personal' });
		await loadActiveView();
		expect(taskAssignedGet).not.toHaveBeenCalled();
		expect(taskListTasks).not.toHaveBeenCalled();
	});

	it('switching to assigned loads TaskAssigned/get', async () => {
		taskAssignedGet.mockResolvedValue([assignedRow('a1')]);
		setActiveView({ kind: 'assigned' });
		await loadActiveView(); // setActiveView's own fire-and-forget load may still be in flight; await explicitly
		expect(get(activeView)).toEqual({ kind: 'assigned' });
		expect(get(assignedTasks).map((t) => t.id)).toEqual(['a1']);
	});

	it('switching to a list loads TaskList/tasks and resets on re-entry', async () => {
		taskListTasks.mockResolvedValue({ state: '5', list: [taskRow('t1')] });
		setActiveView({ kind: 'list', listId: 'L1' });
		await loadActiveView();
		expect(taskListTasks).toHaveBeenCalledWith('L1', { verify: true });
		expect(get(listTasks).map((t) => t.id)).toEqual(['t1']);
		expect(get(listState)).toBe('5');
	});
});

describe('monotonic load token (the tasks.ts pin, ported to taskLists)', () => {
	it('an older resolve after a newer one is discarded', async () => {
		let releaseFirst!: (v: { state: string; list: Task[] }) => void;
		taskListTasks
			.mockImplementationOnce(() => new Promise((res) => { releaseFirst = res; }))
			.mockResolvedValueOnce({ state: '2', list: [taskRow('fresh')] });

		activeView.set({ kind: 'list', listId: 'L1' });
		const first = loadActiveView(); // stale, held open
		const second = loadActiveView(); // newer
		await second;
		expect(get(listTasks).map((t) => t.id)).toEqual(['fresh']);

		releaseFirst({ state: '1', list: [taskRow('stale')] });
		await first;
		expect(get(listTasks).map((t) => t.id)).toEqual(['fresh']); // stale result dropped
	});
});

describe('captured-list action seam', () => {
	it('can mutate without an implicit current-view refresh', async () => {
		taskListTaskSet
			.mockResolvedValueOnce({ created: { k1: { id: 'new-id' } } })
			.mockResolvedValue(undefined);
		await expect(createListTask('L1', { title: 'A' }, false)).resolves.toBe('new-id');
		await updateListTask('L1', 'T1', { title: 'B' }, false);
		await deleteListTask('L1', 'T1', false);
		expect(taskListTaskSet).toHaveBeenCalledWith('L1', { k1: { title: 'A' } }, null, null, { verify: true });
		expect(taskListTaskSet).toHaveBeenNthCalledWith(2, 'L1', null, { T1: { title: 'B' } }, null, { verify: true });
		expect(taskListTaskSet).toHaveBeenLastCalledWith('L1', null, null, ['T1'], { verify: true });
		expect(taskListTasks).not.toHaveBeenCalled();
	});

	it.each(['success', 'failure'])('does not publish a late %s after the create owner is gone', async (outcome) => {
		activeView.set({ kind: 'list', listId: 'L1' });
		listTasks.set([taskRow('current')]);
		const pending = Promise.withResolvers<{ list: Task[]; state: string }>();
		taskListTasks.mockReturnValueOnce(pending.promise);
		let current = true;
		const reading = refreshListTaskTarget('L1', () => current);
		current = false;
		if (outcome === 'success') pending.resolve({ list: [taskRow('old')], state: '4' });
		else pending.reject(new Error('old list read'));
		await expect(reading).resolves.toBe(false);
		expect(get(listTasks)).toEqual([taskRow('current')]);
		expect(get(listState)).toBe('0');
		expect(get(listLoadError)).toBeNull();
	});

	it('refreshes the captured list but does not overwrite a different current view', async () => {
		listTasks.set([taskRow('current')]);
		activeView.set({ kind: 'personal' });
		taskListTasks.mockResolvedValue({ state: '9', list: [taskRow('hidden-list')] });
		await expect(refreshListTaskTarget('L1')).resolves.toBe(false);
		expect(taskListTasks).toHaveBeenCalledWith('L1', { verify: true });
		expect(get(listTasks).map((task) => task.id)).toEqual(['current']);
	});

	it('applies a captured refresh when that list is still current', async () => {
		activeView.set({ kind: 'list', listId: 'L1' });
		taskListTasks.mockResolvedValue({ state: '9', list: [taskRow('fresh')] });
		await expect(refreshListTaskTarget('L1')).resolves.toBe(true);
		expect(get(listTasks).map((task) => task.id)).toEqual(['fresh']);
		expect(get(listState)).toBe('9');
	});

	it('discards an older loadActiveView push when a newer refreshListTaskTarget supersedes it', async () => {
		let releasePush!: (v: { state: string; list: Task[] }) => void;
		let rejectTargeted!: (err: Error) => void;
		taskListTasks
			.mockImplementationOnce(() => new Promise((res) => { releasePush = res; }))
			.mockImplementationOnce(() => new Promise((_, rej) => { rejectTargeted = rej; }));

		activeView.set({ kind: 'list', listId: 'L1' });
		listTasks.set([taskRow('current')]);
		const olderPush = loadActiveView();
		const newerTargeted = refreshListTaskTarget('L1');

		rejectTargeted(new Error('targeted refresh failed'));
		await expect(newerTargeted).rejects.toThrow('targeted refresh failed');

		releasePush({ state: '1', list: [taskRow('stale-push')] });
		await olderPush;
		expect(get(listTasks).map((task) => task.id)).toEqual(['current']);
	});

	it('discards an older refreshListTaskTarget when a newer loadActiveView resolves', async () => {
		let releaseTargeted!: (v: { state: string; list: Task[] }) => void;
		taskListTasks
			.mockImplementationOnce(() => new Promise((res) => { releaseTargeted = res; }))
			.mockResolvedValueOnce({ state: '8', list: [taskRow('newer-push')] });

		activeView.set({ kind: 'list', listId: 'L1' });
		const olderTargeted = refreshListTaskTarget('L1');
		const newerPush = loadActiveView();

		await newerPush;
		expect(get(listTasks).map((task) => task.id)).toEqual(['newer-push']);

		releaseTargeted({ state: '3', list: [taskRow('stale-targeted')] });
		await expect(olderTargeted).resolves.toBe(false);
		expect(get(listTasks).map((task) => task.id)).toEqual(['newer-push']);
	});

	it('returns false for superseded refreshListTaskTarget and surfaces only current onTaskListPush failures', async () => {
		let releaseTargeted!: (v: { state: string; list: Task[] }) => void;
		let rejectNewerPush!: (err: Error) => void;
		taskListTasks
			.mockImplementationOnce(() => new Promise((res) => { releaseTargeted = res; }))
			.mockImplementationOnce(() => new Promise((_, rej) => { rejectNewerPush = rej; }));

		activeView.set({ kind: 'list', listId: 'L1' });
		listTasks.set([taskRow('current')]);

		const targeted = refreshListTaskTarget('L1');
		onTaskListPush('L1');

		releaseTargeted({ state: '4', list: [taskRow('superseded-targeted')] });
		await expect(targeted).resolves.toBe(false);
		expect(get(listTasks).map((task) => task.id)).toEqual(['current']);

		rejectNewerPush(new Error('push refresh failed'));
		await new Promise<void>((r) => setTimeout(r, 0));
		expect(get(listLoadError)?.listId).toBe('L1');
		expect((get(listLoadError)?.cause as Error).message).toBe('push refresh failed');

		// Superseded push rejection must not overwrite newer data or set listLoadError.
		let rejectStalePush!: (err: Error) => void;
		taskListTasks
			.mockImplementationOnce(() => new Promise((_, rej) => { rejectStalePush = rej; }))
			.mockResolvedValueOnce({ state: '10', list: [taskRow('fresh-targeted')] });

		onTaskListPush('L1');
		await expect(refreshListTaskTarget('L1')).resolves.toBe(true);
		expect(get(listLoadError)).toBeNull();
		expect(get(listTasks).map((task) => task.id)).toEqual(['fresh-targeted']);

		rejectStalePush(new Error('stale push failed'));
		await new Promise<void>((r) => setTimeout(r, 0));
		expect(get(listLoadError)).toBeNull();
		expect(get(listTasks).map((task) => task.id)).toEqual(['fresh-targeted']);
	});

	it.each([['reset', reset], ['logout', endMailLogin]] as const)('%s invalidates in-flight loadLists, loadActiveView, and refreshListTaskTarget responses and rejections', async (_, retire) => {
		let resolveLists!: (v: TaskList[]) => void;
		let resolveAssigned!: (v: AssignedTask[]) => void;
		let resolveListView!: (v: { state: string; list: Task[] }) => void;
		let rejectTargeted!: (err: Error) => void;

		taskListGet.mockImplementationOnce(() => new Promise((res) => { resolveLists = res; }));
		taskAssignedGet.mockImplementationOnce(() => new Promise((res) => { resolveAssigned = res; }));
		taskListTasks
			.mockImplementationOnce(() => new Promise((res) => { resolveListView = res; }))
			.mockImplementationOnce(() => new Promise((_, rej) => { rejectTargeted = rej; }));

		const listsP = loadLists();
		activeView.set({ kind: 'assigned' });
		const assignedP = loadActiveView();
		activeView.set({ kind: 'list', listId: 'L1' });
		const listViewP = loadActiveView();
		const targetedP = refreshListTaskTarget('L1');

		retire();
		expect(get(activeView)).toEqual({ kind: 'personal' });

		resolveLists([listRow('L-stale')]);
		resolveAssigned([assignedRow('a-stale')]);
		resolveListView({ state: '7', list: [taskRow('stale-view')] });
		rejectTargeted(new Error('stale-targeted-error'));

		await listsP;
		await assignedP;
		await listViewP;
		await expect(targetedP).resolves.toBe(false);

		expect(get(taskLists)).toEqual([]);
		expect(get(assignedTasks)).toEqual([]);
		expect(get(listTasks)).toEqual([]);
		expect(get(listLoadError)).toBeNull();
	});
});

describe('onTaskListPush', () => {
	it('refetches the on-screen list when the pushed list matches', async () => {
		taskListTasks.mockResolvedValue({ state: '1', list: [] });
		activeView.set({ kind: 'list', listId: 'L1' });
		onTaskListPush('L1');
		await Promise.resolve();
		await Promise.resolve();
		expect(taskListTasks).toHaveBeenCalledWith('L1', { verify: true });
	});

	it('does NOT refetch a different list that is not on screen', async () => {
		activeView.set({ kind: 'list', listId: 'L1' });
		onTaskListPush('L2');
		await Promise.resolve();
		await Promise.resolve();
		expect(taskListTasks).not.toHaveBeenCalled();
	});

	it('a null listId (the real push granularity today) refetches the on-screen list unconditionally', async () => {
		taskListTasks.mockResolvedValue({ state: '1', list: [] });
		activeView.set({ kind: 'list', listId: 'L1' });
		onTaskListPush(null);
		await Promise.resolve();
		await Promise.resolve();
		expect(taskListTasks).toHaveBeenCalledWith('L1', { verify: true });
	});

	it('refetches the assigned view regardless of which list changed (it may reference any)', async () => {
		activeView.set({ kind: 'assigned' });
		onTaskListPush('L1');
		await Promise.resolve();
		await Promise.resolve();
		expect(taskAssignedGet).toHaveBeenCalled();
	});

	it('always refreshes the list summary (counts changed)', async () => {
		activeView.set({ kind: 'personal' });
		onTaskListPush(null);
		await Promise.resolve();
		expect(taskListGet).toHaveBeenCalled();
	});
});

describe('setAssignedStatus — optimistic update with rollback', () => {
	it('applies the status immediately, keeps it on success', async () => {
		assignedTasks.set([assignedRow('a1', { status: 'needs-action' })]);
		await setAssignedStatus('a1', 'in-progress');
		expect(get(assignedTasks)[0].status).toBe('in-progress');
	});

	it('rolls back to the prior state on failure', async () => {
		assignedTasks.set([assignedRow('a1', { status: 'needs-action' })]);
		taskAssignedSetStatus.mockRejectedValue(new Error('denied'));
		await expect(setAssignedStatus('a1', 'in-progress')).rejects.toThrow('denied');
		expect(get(assignedTasks)[0].status).toBe('needs-action');
	});

	it.each(['confirmed', 'rejected', 'refreshed'])('restores only the valid row on overlapping edits (%s)', async outcome => {
		const original = assignedRow('a1');
		let expected = original;
		assignedTasks.set([original]);
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		taskAssignedSetStatus.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const editing = setAssignedStatus('a1', 'in-progress');
		const completing = setAssignedStatus('a1', 'completed');
		if (outcome === 'confirmed') {
			first.resolve();
			await editing;
			expected = { ...original, status: 'in-progress' };
		} else {
			first.reject(new Error('edit failed'));
			await expect(editing).rejects.toThrow('edit failed');
		}
		expect(get(assignedTasks)[0].status).toBe('completed');
		if (outcome === 'refreshed') {
			expected = assignedRow('a1', { title: 'Fresh' });
			assignedTasks.set([expected]);
		}
		second.reject(new Error('completion failed'));
		await expect(completing).rejects.toThrow('completion failed');
		expect(get(assignedTasks)).toEqual([expected]);
	});
});

describe('loadLists', () => {
	it('populates taskLists from TaskList/get', async () => {
		taskListGet.mockResolvedValue([listRow('L1'), listRow('L2')]);
		await loadLists();
		expect(get(taskLists).map((l) => l.id)).toEqual(['L1', 'L2']);
	});
	it.each([
		{ status: 403, type: 'forbidden' },
		{ status: 200, type: 'accountNotFound' },
		{ status: 404, type: 'notFound' }
	])('withdraws the selected list when TaskList/tasks denies read access', async ({ status, type }) => {
		taskListGet
			.mockResolvedValueOnce([listRow('denied-list.test'), listRow('kept-list.test')])
			.mockResolvedValue([listRow('kept-list.test')]);
		await loadLists();
		listTasks.set([taskRow('pending-shared.test')]);
		listState.set('6');
		const retainedAssigned = [
			assignedRow('personal-assigned.test', { listId: null }),
			assignedRow('kept-assigned.test', { listId: 'kept-list.test', listName: 'kept-list.test' })
		];
		assignedTasks.set([
			retainedAssigned[0],
			assignedRow('denied-assigned.test', { listId: 'denied-list.test', listName: 'denied-list.test' }),
			retainedAssigned[1]
		]);
		taskAssignedGet.mockResolvedValue(retainedAssigned);
		taskListTasks.mockRejectedValueOnce(Object.assign(new Error(type), { status, jmapType: type }));

		setActiveView({ kind: 'list', listId: 'denied-list.test' });
		await vi.waitFor(() => expect(get(activeView)).toEqual({ kind: 'personal' }));

		expect(get(taskLists).map((list) => list.id)).toEqual(['kept-list.test']);
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
		expect(get(assignedTasks).map((task) => task.id)).toEqual([
			'personal-assigned.test',
			'kept-assigned.test'
		]);
		expect(get(listLoadError)).toBeNull();
	});

	it('withdraws a selected list removed from a successful summary refresh', async () => {
		taskListGet
			.mockResolvedValueOnce([listRow('denied-list.test'), listRow('kept-list.test')])
			.mockResolvedValue([listRow('kept-list.test')]);
		await loadLists();
		activeView.set({ kind: 'list', listId: 'denied-list.test' });
		listTasks.set([taskRow('pending-shared.test')]);
		listState.set('3');
		const retainedAssigned = [
			assignedRow('personal-assigned.test', { listId: null }),
			assignedRow('kept-assigned.test', { listId: 'kept-list.test', listName: 'kept-list.test' })
		];
		assignedTasks.set([
			retainedAssigned[0],
			assignedRow('denied-assigned.test', { listId: 'denied-list.test', listName: 'denied-list.test' }),
			retainedAssigned[1]
		]);
		taskAssignedGet.mockResolvedValue(retainedAssigned);

		await loadLists();

		expect(get(taskLists).map((list) => list.id)).toEqual(['kept-list.test']);
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
		expect(get(assignedTasks).map((task) => task.id)).toEqual([
			'personal-assigned.test',
			'kept-assigned.test'
		]);
	});

	it('does not republish stale rows after a list is withdrawn from summaries', async () => {
		const pending = Promise.withResolvers<{ state: string; list: Task[] }>();
		taskListGet
			.mockResolvedValueOnce([listRow('denied-list.test'), listRow('kept-list.test')])
			.mockResolvedValue([listRow('kept-list.test')]);
		await loadLists();
		activeView.set({ kind: 'list', listId: 'denied-list.test' });
		taskListTasks.mockReturnValueOnce(pending.promise);
		const reading = loadActiveView();
		await loadLists();

		pending.resolve({ state: '9', list: [taskRow('stale-shared.test')] });
		await reading;

		expect(get(taskLists).map((list) => list.id)).toEqual(['kept-list.test']);
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
	});

	it('keeps last usable list rows and summary through a transient failure and retries cleanly', async () => {
		taskListGet.mockResolvedValue([listRow('denied-list.test'), listRow('kept-list.test')]);
		await loadLists();
		activeView.set({ kind: 'list', listId: 'denied-list.test' });
		listTasks.set([taskRow('kept-task.test')]);
		listState.set('4');
		taskListTasks.mockRejectedValueOnce(Object.assign(new Error('timeout'), { status: 503 }));

		onTaskListPush('denied-list.test');
		await vi.waitFor(() => expect(get(listLoadError)?.listId).toBe('denied-list.test'));

		expect(get(taskLists).map((list) => list.id)).toEqual(['denied-list.test', 'kept-list.test']);
		expect(get(activeView)).toEqual({ kind: 'list', listId: 'denied-list.test' });
		expect(get(listTasks).map((task) => task.id)).toEqual(['kept-task.test']);
		expect(get(listState)).toBe('4');
		expect(get(listLoadError)?.listId).toBe('denied-list.test');

		taskListTasks.mockResolvedValueOnce({ state: '5', list: [taskRow('fresh-task.test')] });
		onTaskListPush('denied-list.test');
		await vi.waitFor(() => expect(get(listState)).toBe('5'));

		expect(get(listLoadError)).toBeNull();
		expect(get(listTasks).map((task) => task.id)).toEqual(['fresh-task.test']);
		expect(get(listState)).toBe('5');
	});
});

describe('view switching while reads are pending (#901)', () => {
	it('discards an old shared-list read after setActiveView switches lists', async () => {
		const oldRead = Promise.withResolvers<{ state: string; list: Task[] }>();
		const newRead = Promise.withResolvers<{ state: string; list: Task[] }>();
		taskListTasks
			.mockImplementationOnce(() => oldRead.promise)
			.mockImplementationOnce(() => newRead.promise);

		setActiveView({ kind: 'list', listId: 'old-list-901.test' });
		expect(get(activeView)).toEqual({ kind: 'list', listId: 'old-list-901.test' });
		expect(taskListTasks).toHaveBeenCalledWith('old-list-901.test', { verify: true });

		// The last verified snapshot must disappear before the next list can accept writes.
		listTasks.set([taskRow('old-visible')]);
		listState.set('6');
		setActiveView({ kind: 'list', listId: 'new-list-901.test' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
		expect(get(activeView)).toEqual({ kind: 'list', listId: 'new-list-901.test' });
		expect(taskListTasks).toHaveBeenCalledWith('new-list-901.test', { verify: true });

		oldRead.resolve({ state: '1', list: [taskRow('old-row-901.test')] });
		await oldRead.promise;
		await Promise.resolve();
		expect(get(activeView)).toEqual({ kind: 'list', listId: 'new-list-901.test' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
		expect(get(listLoadError)).toBeNull();

		newRead.resolve({ state: '7', list: [taskRow('new-row-901.test')] });
		await vi.waitFor(() => expect(get(listTasks).map((task) => task.id)).toEqual(['new-row-901.test']));
		expect(get(activeView)).toEqual({ kind: 'list', listId: 'new-list-901.test' });
		expect(get(listState)).toBe('7');
	});

	it('lets only a current assigned read clear rows after a stale denial', async () => {
		const staleRead = Promise.withResolvers<AssignedTask[]>();
		taskAssignedGet
			.mockReturnValueOnce(staleRead.promise)
			.mockResolvedValueOnce([assignedRow('fresh-assigned-901.test')]);

		setActiveView({ kind: 'assigned' });
		await loadActiveView();
		expect(get(activeView)).toEqual({ kind: 'assigned' });
		expect(get(assignedTasks).map((task) => task.id)).toEqual(['fresh-assigned-901.test']);

		staleRead.reject(Object.assign(new Error('stale denial'), { status: 403 }));
		await expect(staleRead.promise).rejects.toThrow('stale denial');
		expect(get(assignedTasks).map((task) => task.id)).toEqual(['fresh-assigned-901.test']);

		taskAssignedGet.mockRejectedValueOnce(Object.assign(new Error('current denial'), { status: 403 }));
		await expect(loadActiveView()).rejects.toThrow('current denial');
		expect(get(activeView)).toEqual({ kind: 'assigned' });
		expect(get(assignedTasks)).toEqual([]);
	});
});

describe('access recovery and reset ownership (#901)', () => {
	it('drops previously visible A and re-admits previously withdrawn B in one fresh list read', async () => {
		const listA = listRow('visible-list-a.test');
		const listB = listRow('withdrawn-list-b.test');
		taskListGet.mockResolvedValueOnce([listA, listB]);
		await loadLists();
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id, listB.id]);

		activeView.set({ kind: 'list', listId: listB.id });
		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await loadActiveView();
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);

		taskListGet.mockResolvedValueOnce([listB]);
		await loadLists();

		expect(get(taskLists).map((list) => list.id)).toEqual([listB.id]);
	});

	it('does not reopen a list when a denial lands during a fresh membership read', async () => {
		const listA = listRow('kept-list-901.test');
		const listB = listRow('denied-list-901.test');
		taskListGet.mockResolvedValueOnce([listA, listB]);
		await loadLists();

		const pendingSummary = Promise.withResolvers<TaskList[]>();
		taskListGet.mockReturnValueOnce(pendingSummary.promise);
		const summaryRead = loadLists();

		activeView.set({ kind: 'list', listId: listB.id });
		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await loadActiveView();
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);

		pendingSummary.resolve([listA, listB]);
		await summaryRead;

		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);
		await expect(refreshListTaskTarget(listB.id)).resolves.toBe(false);
	});
});

describe('reset ownership of outstanding task writes (#901)', () => {
	it.each([
		['create', () => createTaskList('Schedule'), taskListSet],
		['rename', () => renameTaskList('20', 'Schedule'), taskListSet],
		['remove', () => deleteTaskList('20'), taskListSet],
		['invite', () => addTaskListMember('20', 'guest@example.test'), taskListMemberSet],
		['uninvite', () => removeTaskListMember('20', '7'), taskListMemberSet],
	] as const)('does not refresh a replacement list after %s', async (_label, send, method) => {
		const pending = Promise.withResolvers<Record<string, unknown>>();
		method.mockReturnValueOnce(pending.promise);
		const write = send();
		expect(method).toHaveBeenCalledTimes(1);
		reset();
		activeView.set({ kind: 'list', listId: '20' });
		pending.resolve({ created: { k1: { id: '20' } } });
		await write;
		expect(get(activeView)).toEqual({ kind: 'list', listId: '20' });
		expect(taskListGet).not.toHaveBeenCalled();
		expect(taskListTasks).not.toHaveBeenCalled();
	});

	it('does not run a late default refresh after reset when an outstanding create settles', async () => {
		const pendingWrite = Promise.withResolvers<{ created: { k1: { id: string } } }>();
		taskListTaskSet.mockReturnValueOnce(pendingWrite.promise);
		const creating = createListTask('L1', { title: 'A' });
		expect(taskListTaskSet).toHaveBeenCalledWith('L1', { k1: { title: 'A' } }, null, null, { verify: true });

		reset();
		activeView.set({ kind: 'list', listId: 'new-list-901.test' });
		pendingWrite.resolve({ created: { k1: { id: 'created-task-901.test' } } });

		await expect(creating).resolves.toBe('created-task-901.test');
		expect(taskListTasks).not.toHaveBeenCalled();
	});

	it('does not run a late default refresh after reset when an outstanding update settles', async () => {
		const pendingWrite = Promise.withResolvers<void>();
		taskListTaskSet.mockReturnValueOnce(pendingWrite.promise);
		const updating = updateListTask('L1', 'T1', { title: 'B' });
		expect(taskListTaskSet).toHaveBeenCalledWith('L1', null, { T1: { title: 'B' } }, null, { verify: true });

		reset();
		activeView.set({ kind: 'list', listId: 'new-list-901.test' });
		pendingWrite.resolve();

		await expect(updating).resolves.toBeUndefined();
		expect(taskListTasks).not.toHaveBeenCalled();
	});

	it('does not run a late default refresh after reset when an outstanding delete settles', async () => {
		const pendingWrite = Promise.withResolvers<void>();
		taskListTaskSet.mockReturnValueOnce(pendingWrite.promise);
		const deleting = deleteListTask('L1', 'T1');
		expect(taskListTaskSet).toHaveBeenCalledWith('L1', null, null, ['T1'], { verify: true });

		reset();
		activeView.set({ kind: 'list', listId: 'new-list-901.test' });
		pendingWrite.resolve();

		await expect(deleting).resolves.toBeUndefined();
		expect(taskListTasks).not.toHaveBeenCalled();
	});
});

describe('shared task list member write confirmation (#901)', () => {
	it.each([
		['invite', () => addTaskListMember('20', 'guest@example.test'), ['20', ['guest@example.test'], []]],
		['uninvite', () => removeTaskListMember('20', '7'), ['20', [], ['7']]]
	] as const)('propagates an unconfirmed %s write without refreshing lists', async (_label, send, args) => {
		taskListMemberSet.mockRejectedValueOnce(new Error('not an internal user'));
		await expect(send()).rejects.toThrow('not an internal user');
		expect(taskListMemberSet).toHaveBeenCalledExactlyOnceWith(...args);
		expect(taskListGet).not.toHaveBeenCalled();
	});
});

describe('independent membership retirement (#901)', () => {
	it('filters assigned rows from a retired membership even after readmission', async () => {
		const lists = [listRow('L1'), listRow('L2')];
		taskLists.set(lists);
		activeView.set({ kind: 'assigned' });
		const pending = Promise.withResolvers<AssignedTask[]>();
		taskAssignedGet.mockReturnValueOnce(pending.promise);
		const reading = loadActiveView();
		taskListGet.mockResolvedValueOnce([lists[1]]).mockResolvedValueOnce(lists);
		await loadLists();
		await loadLists();
		expect(get(taskLists)).toEqual(lists);

		const personal = assignedRow('personal');
		const kept = assignedRow('kept', { listId: 'L2' });
		pending.resolve([personal, assignedRow('stale', { listId: 'L1' }), kept]);
		await reading;
		expect(get(assignedTasks)).toEqual([personal, kept]);
		const fresh = assignedRow('fresh', { listId: 'L1' });
		taskAssignedGet.mockResolvedValueOnce([personal, fresh, kept]);
		await loadActiveView();
		expect(get(assignedTasks)).toEqual([personal, fresh, kept]);
	});

	it('withdraws only a confirmed deletion even if refreshing the summary fails', async () => {
		const lists = [listRow('L1'), listRow('L2')];
		const rows = [assignedRow('removed', { listId: 'L1' }), assignedRow('kept', { listId: 'L2' })];
		taskLists.set(lists);
		assignedTasks.set(rows);
		activeView.set({ kind: 'list', listId: 'L1' });
		listTasks.set([taskRow('visible')]);
		listState.set('2');
		taskListSet.mockRejectedValueOnce(new Error('denied')).mockResolvedValueOnce({ destroyed: ['L1'] });
		await expect(deleteTaskList('L1')).rejects.toThrow('denied');
		expect(get(taskLists)).toEqual(lists);
		expect(get(assignedTasks)).toEqual(rows);
		expect(taskListGet).not.toHaveBeenCalled();

		taskListGet.mockRejectedValueOnce(new Error('offline'));
		await expect(deleteTaskList('L1')).rejects.toThrow('offline');
		expect(get(taskLists)).toEqual([lists[1]]);
		expect(get(assignedTasks)).toEqual([rows[1]]);
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
	});

	it('refreshes granted list A after a write when another list B is withdrawn', async () => {
		const listA = listRow('granted-list-a-901.test');
		const listB = listRow('withdrawn-list-b-901.test');
		taskListGet.mockResolvedValueOnce([listA, listB]);
		await loadLists();
		activeView.set({ kind: 'list', listId: listA.id });
		listTasks.set([taskRow('current-a-901.test')]);
		listState.set('1');

		const pendingWrite = Promise.withResolvers<{ created: { k1: { id: string } } }>();
		taskListTaskSet.mockReturnValueOnce(pendingWrite.promise);
		const creating = createListTask(listA.id, { title: 'write on granted list A' });
		expect(taskListTaskSet).toHaveBeenCalledWith(
			listA.id,
			{ k1: { title: 'write on granted list A' } },
			null,
			null,
			{ verify: true }
		);

		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await expect(refreshListTaskTarget(listB.id)).resolves.toBe(false);
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);
		expect(get(activeView)).toEqual({ kind: 'list', listId: listA.id });

		taskListTasks.mockResolvedValueOnce({ state: '2', list: [taskRow('refreshed-a-901.test')] });
		pendingWrite.resolve({ created: { k1: { id: 'created-a-901.test' } } });
		await expect(creating).resolves.toBe('created-a-901.test');

		expect(taskListTasks).toHaveBeenCalledWith(listA.id, { verify: true });
		expect(get(listTasks).map((task) => task.id)).toEqual(['refreshed-a-901.test']);
		expect(get(listState)).toBe('2');
	});

	it('resets active list A on deletion even after an unrelated list B is withdrawn', async () => {
		const listA = listRow('deleted-list-a-901.test');
		const listB = listRow('unrelated-list-b-901.test');
		taskListGet.mockResolvedValueOnce([listA, listB]);
		await loadLists();
		activeView.set({ kind: 'list', listId: listA.id });
		listTasks.set([taskRow('active-a-901.test')]);
		listState.set('3');

		const pendingDelete = Promise.withResolvers<void>();
		taskListSet.mockReturnValueOnce(pendingDelete.promise);
		const deleting = deleteTaskList(listA.id);
		expect(taskListSet).toHaveBeenCalledWith(null, null, [listA.id], { verify: true });

		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await expect(refreshListTaskTarget(listB.id)).resolves.toBe(false);
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);
		expect(get(activeView)).toEqual({ kind: 'list', listId: listA.id });

		pendingDelete.resolve();
		await deleting;

		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(listTasks)).toEqual([]);
		expect(get(listState)).toBe('0');
		expect(get(listLoadError)).toBeNull();
	});

	it('re-admits B from a fresh summary without reviving D after its concurrent denial', async () => {
		const listA = listRow('kept-list-a-901.test');
		const listB = listRow('readded-list-b-901.test');
		const listD = listRow('denied-list-d-901.test');
		taskListGet.mockResolvedValueOnce([listA, listB, listD]);
		await loadLists();

		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await expect(refreshListTaskTarget(listB.id)).resolves.toBe(false);
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id, listD.id]);

		const pendingSummary = Promise.withResolvers<TaskList[]>();
		taskListGet.mockReturnValueOnce(pendingSummary.promise);
		const summaryRead = loadLists();

		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await expect(refreshListTaskTarget(listD.id)).resolves.toBe(false);
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);

		pendingSummary.resolve([listA, listB, listD]);
		await summaryRead;

		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id, listB.id]);
		await expect(refreshListTaskTarget(listD.id)).resolves.toBe(false);
	});

	it('does not return a created list id after reset()', async () => {
		const pendingCreate = Promise.withResolvers<{ created: { k1: { id: string } } }>();
		taskListSet.mockReturnValueOnce(pendingCreate.promise);
		const creating = createTaskList('Schedule');

		reset();
		pendingCreate.resolve({ created: { k1: { id: 'created-list-901.test' } } });

		await expect(creating).resolves.toBeUndefined();
		expect(taskListGet).not.toHaveBeenCalled();
	});

	it('does not revive an earlier write when membership is retired and renewed on the same active list', async () => {
		const listA = listRow('renewed-list-a-901.test');
		const listView = { kind: 'list' as const, listId: listA.id };
		taskListGet.mockResolvedValueOnce([listA]);
		await loadLists();
		activeView.set(listView);
		listTasks.set([taskRow('before-renewal-901.test')]);
		listState.set('1');

		const pendingWrite = Promise.withResolvers<{ created: { k1: { id: string } } }>();
		taskListTaskSet.mockReturnValueOnce(pendingWrite.promise);
		const creating = createListTask(listA.id, { title: 'earlier write' });

		taskListTasks.mockRejectedValueOnce(
			Object.assign(new Error('forbidden'), { status: 403, jmapType: 'forbidden' })
		);
		await expect(refreshListTaskTarget(listA.id)).resolves.toBe(false);
		expect(get(activeView)).toEqual({ kind: 'personal' });
		expect(get(listTasks)).toEqual([]);

		taskListGet.mockResolvedValueOnce([listA]);
		await loadLists();
		expect(get(taskLists).map((list) => list.id)).toEqual([listA.id]);

		activeView.set(listView);
		taskListTasks.mockResolvedValueOnce({ state: '5', list: [taskRow('renewed-a-901.test')] });
		await loadActiveView();
		const callsBefore = taskListTasks.mock.calls.length;
		expect(get(listTasks).map((task) => task.id)).toEqual(['renewed-a-901.test']);
		expect(get(listState)).toBe('5');

		pendingWrite.resolve({ created: { k1: { id: 'late-created-901.test' } } });
		await expect(creating).resolves.toBe('late-created-901.test');

		expect(taskListTasks).toHaveBeenCalledTimes(callsBefore);
		expect(get(listTasks).map((task) => task.id)).toEqual(['renewed-a-901.test']);
		expect(get(listState)).toBe('5');
	});

	it('does not navigate to a confirmed creation if its list read outlives reset', async () => {
		taskListSet.mockResolvedValueOnce({ created: { k1: { id: '41' } } });
		const listing = Promise.withResolvers<TaskList[]>();
		taskListGet.mockReturnValueOnce(listing.promise);
		const creation = createTaskList('Fixture');
		await vi.waitFor(() => expect(taskListGet).toHaveBeenCalledTimes(1));
		reset();
		listing.resolve([listRow('41')]);
		await expect(creation).resolves.toBeUndefined();
		expect(get(taskLists)).toEqual([]);
	});
});
