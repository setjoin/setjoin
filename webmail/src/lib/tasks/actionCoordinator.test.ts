import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Task } from '$lib/types/jmap';
import {
	TasksActionConflictError,
	TasksActionCoordinator,
	captureActionTarget,
	type ActionTarget,
	type TasksActionAdapter,
} from './actionCoordinator.svelte';

function deferred<T = void>() {
	let resolve!: (value: T | PromiseLike<T>) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function makeAdapter(): TasksActionAdapter & {
	create: ReturnType<typeof vi.fn>;
	update: ReturnType<typeof vi.fn>;
	remove: ReturnType<typeof vi.fn>;
	refresh: ReturnType<typeof vi.fn>;
} {
	return {
		create: vi.fn().mockResolvedValue('new-task-id'),
		update: vi.fn().mockResolvedValue(undefined),
		remove: vi.fn().mockResolvedValue(undefined),
		refresh: vi.fn().mockResolvedValue(undefined),
	};
}

const personal: ActionTarget = { kind: 'personal' };
const shared: ActionTarget = { kind: 'list', listId: 'list-a' };

describe('TasksActionCoordinator', () => {
	it('keeps legacy component routing, busy sets, and false Undo copy deleted', () => {
		const source = readFileSync(join(process.cwd(), 'src/lib/components/TasksApp.svelte'), 'utf8');
		for (const legacy of ['createInView', 'updateInView', 'deleteInView', 'refreshCurrentView']) {
			expect(source).not.toContain(legacy);
		}
		expect(source).not.toContain("actionLabel: 'Undo'");
	});

	it('captures an immutable mutation target from the active view', () => {
		expect(captureActionTarget({ kind: 'personal' })).toEqual(personal);
		expect(captureActionTarget({ kind: 'list', listId: 'list-a' })).toEqual(shared);
		expect(captureActionTarget({ kind: 'assigned' })).toBeNull();
	});

	it('coalesces the same action and refreshes its captured origin exactly once', async () => {
		const adapter = makeAdapter();
		const pending = deferred<void>();
		adapter.remove.mockReturnValue(pending.promise);
		const coordinator = new TasksActionCoordinator(adapter);
		const task = { id: 'task-a', title: 'Delete me' } as Task;

		const first = coordinator.remove(shared, task);
		const duplicate = coordinator.remove(shared, task);

		expect(duplicate).toBe(first);
		expect(coordinator.isTaskBusy(shared, task.id)).toBe(true);
		expect(adapter.remove).toHaveBeenCalledTimes(1);

		pending.resolve();
		await first;

		expect(adapter.refresh).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledWith(shared);
		expect(coordinator.isTaskBusy(shared, task.id)).toBe(false);
	});

	it('owns a deferred reorder through lookup and rechecks its lifetime before writing', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		const lookup = deferred<Partial<Task>>();
		const resolvePatch = vi.fn(() => lookup.promise);
		let current = true;
		const start = () => coordinator.update(personal, 'a', resolvePatch, 'reorder', () => current);
		const first = start();
		expect(start()).toBe(first);
		expect(resolvePatch).toHaveBeenCalledOnce();
		expect(coordinator.isTaskBusy(personal, 'a')).toBe(true);
		await expect(coordinator.update(personal, 'a', { title: 'Busy' })).rejects.toBeInstanceOf(TasksActionConflictError);

		const other = coordinator.update(personal, 'b', { title: 'Independent' });
		expect(adapter.update).toHaveBeenCalledWith(personal, 'b', { title: 'Independent' });
		await other;
		current = false;
		lookup.resolve({ sortOrder: 7 });
		await expect(first).rejects.toMatchObject({ name: 'AbortError' });
		expect(adapter.update).toHaveBeenCalledOnce();
		expect(adapter.refresh).toHaveBeenCalledOnce();
		expect(coordinator.isTaskBusy(personal, 'a')).toBe(false);
	});

	it('keeps a deferred reorder and refresh on the list captured before lookup', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		const target = { kind: 'list' as const, listId: 'list-a' };
		const lookup = deferred<Partial<Task>>();
		const pending = coordinator.update(target, 'a', () => lookup.promise, 'reorder');
		target.listId = 'list-b';
		lookup.resolve({ sortOrder: 7 });
		expect((await pending).target).toEqual(shared);
		expect(adapter.update).toHaveBeenCalledOnce();
		expect(adapter.update).toHaveBeenCalledWith(shared, 'a', { sortOrder: 7 });
		expect(adapter.refresh).toHaveBeenCalledOnce();
		expect(adapter.refresh).toHaveBeenCalledWith(shared);
	});

	it('rejects retired callers before lookup, dispatch or joining a live action', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		const retired = () => false;
		const task = { id: 'a', title: 'Original' } as Task;
		const recipe = coordinator.restoreRecipe(shared, task);
		const lookup = vi.fn(() => Promise.resolve({ sortOrder: 7 }));
		const aborted = { name: 'AbortError' };
		await expect(coordinator.create(personal, task, retired)).rejects.toMatchObject(aborted);
		await expect(coordinator.update(shared, 'a', { status: 'completed' }, 'move', retired)).rejects.toMatchObject(aborted);
		await expect(coordinator.update(personal, 'a', lookup, 'reorder', retired)).rejects.toMatchObject(aborted);
		await expect(coordinator.remove(shared, task, retired)).rejects.toMatchObject(aborted);
		await expect(coordinator.restoreCopy(recipe, retired)).rejects.toMatchObject(aborted);
		expect(lookup).not.toHaveBeenCalled();
		expect(adapter.create).not.toHaveBeenCalled();
		expect(adapter.update).not.toHaveBeenCalled();
		expect(adapter.remove).not.toHaveBeenCalled();
		expect(adapter.refresh).not.toHaveBeenCalled();

		const live = coordinator.restoreCopy(recipe, () => true);
		expect(coordinator.restoreCopy(recipe, () => true)).toBe(live);
		const other = coordinator.restoreRecipe(shared, task);
		const conflict = coordinator.restoreCopy(other, () => true);
		await expect(coordinator.restoreCopy(recipe, retired)).rejects.toMatchObject(aborted);
		await expect(conflict).rejects.toBeInstanceOf(TasksActionConflictError);
		expect((await live).value).toBe('new-task-id');
		expect(adapter.create).toHaveBeenCalledOnce();
	});

	it('never hands a retired deletion receipt to a new session with the same task ID', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		let current = true;
		const old = coordinator.remove(personal, { id: 'a', title: 'Old' } as Task, () => current);
		current = false;
		const task = { id: 'a', title: 'New' } as Task;
		await expect(coordinator.remove(personal, task, () => true)).rejects.toBeInstanceOf(TasksActionConflictError);
		await old;
		expect(adapter.remove).toHaveBeenCalledOnce();
		expect(adapter.refresh).not.toHaveBeenCalled();
		expect((await coordinator.remove(personal, task, () => true)).value.fields.title).toBe('New');
	});

	it('coalesces duplicate completions but rejects a concurrent reopen and releases the failed move', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		const write = deferred<void>();
		adapter.update.mockReturnValueOnce(write.promise);
		const complete = () => coordinator.update(shared, 'a', { status: 'completed' }, 'move');
		const pending = complete();
		expect(complete()).toBe(pending);
		const reopen = coordinator.update(shared, 'a', { status: 'needs-action' }, 'move');
		expect(reopen).not.toBe(pending);
		await expect(reopen).rejects.toBeInstanceOf(TasksActionConflictError);
		expect(adapter.update).toHaveBeenCalledOnce();
		write.reject(new Error('offline'));
		await expect(pending).rejects.toThrow('offline');
		expect(coordinator.isActionBusy(shared, 'a', 'move')).toBe(false);
		expect(coordinator.isTaskBusy(shared, 'a')).toBe(false);
		expect(adapter.refresh).not.toHaveBeenCalled();
		await complete();
		expect(adapter.update).toHaveBeenCalledTimes(2);
		expect(adapter.refresh).toHaveBeenCalledOnce();
	});

	it('rejects conflicting mutations of one task while allowing different tasks', async () => {
		const adapter = makeAdapter();
		const firstPending = deferred<void>();
		const secondPending = deferred<void>();
		adapter.update
			.mockReturnValueOnce(firstPending.promise)
			.mockReturnValueOnce(secondPending.promise);
		const coordinator = new TasksActionCoordinator(adapter);

		const first = coordinator.update(personal, 'task-a', { title: 'A' });
		const second = coordinator.update(personal, 'task-b', { title: 'B' });
		await expect(
			coordinator.remove(personal, { id: 'task-a', title: 'A' } as Task),
		).rejects.toBeInstanceOf(TasksActionConflictError);

		expect(adapter.update).toHaveBeenCalledTimes(2);
		expect(adapter.remove).not.toHaveBeenCalled();

		firstPending.resolve();
		secondPending.resolve();
		await Promise.all([first, second]);
		expect(adapter.refresh).toHaveBeenCalledTimes(2);
	});

	it('restores only the promised creatable fields as a new identity', async () => {
		const adapter = makeAdapter();
		adapter.create.mockResolvedValue('replacement-id');
		const coordinator = new TasksActionCoordinator(adapter);
		const deleted = {
			id: 'original-id',
			title: 'Original',
			description: 'Body',
			status: 'in-progress',
			priority: 7,
			dueAt: '2026-08-20T00:00:00Z',
			reminderAt: '2026-08-19T00:00:00Z',
			categories: ['alpha', 'beta'],
			startAt: '2026-08-18T00:00:00Z',
			assigneeId: 'user-a',
			recurrence: { frequency: 'weekly' },
			parentId: 'parent-a',
			checklist: [{ id: 'item-a', title: 'Nested' }],
		} as unknown as Task;

		const recipe = coordinator.restoreRecipe(shared, deleted);
		const completion = await coordinator.restoreCopy(recipe);

		expect(completion.value).toBe('replacement-id');
		expect(completion.target).toEqual(shared);
		expect(adapter.create).toHaveBeenCalledWith(shared, {
			title: 'Original',
			description: 'Body',
			status: 'in-progress',
			priority: 7,
			dueAt: '2026-08-20T00:00:00Z',
			reminderAt: '2026-08-19T00:00:00Z',
			categories: ['alpha', 'beta'],
		});
		expect(adapter.refresh).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledWith(shared);
	});

	it('does not refresh on mutation failure and always releases the key', async () => {
		const adapter = makeAdapter();
		adapter.update.mockRejectedValue(new Error('offline'));
		const coordinator = new TasksActionCoordinator(adapter);

		await expect(coordinator.update(personal, 'task-a', { title: 'A' })).rejects.toThrow(
			'offline',
		);
		expect(adapter.refresh).not.toHaveBeenCalled();
		expect(coordinator.isTaskBusy(personal, 'task-a')).toBe(false);
	});

	it('coalesces only until the create ID is known and keeps the old read independent', async () => {
		const adapter = makeAdapter();
		const write = deferred<string>();
		const read = deferred();
		adapter.create.mockReturnValueOnce(write.promise).mockResolvedValueOnce('second');
		adapter.refresh.mockReturnValueOnce(read.promise);
		const coordinator = new TasksActionCoordinator(adapter);
		const first = coordinator.create(personal, { title: 'First' });
		expect(coordinator.create(personal, { title: 'First' })).toBe(first);
		const different = coordinator.create(personal, { title: 'Second' });
		expect(different).not.toBe(first);
		await expect(different).rejects.toBeInstanceOf(TasksActionConflictError);
		expect(adapter.create).toHaveBeenCalledTimes(1);
		expect(coordinator.isTaskBusy(personal, 'new')).toBe(true);
		expect(adapter.refresh).not.toHaveBeenCalled();
		write.resolve('first');
		try {
			await vi.waitFor(() => expect(coordinator.isTaskBusy(personal, 'new')).toBe(false));
			expect(adapter.refresh).toHaveBeenCalledTimes(1);
			expect((await first).value).toBe('first');
			const second = await coordinator.create(personal, { title: 'Second' });
			expect(second.value).toBe('second');
			expect(adapter.create).toHaveBeenCalledTimes(2);
			expect(adapter.refresh).toHaveBeenCalledTimes(2);
		} finally {
			read.resolve();
		}
	});

	it('does not claim create success when the adapter returns no new identity', async () => {
		const adapter = makeAdapter();
		adapter.create.mockResolvedValue(undefined);
		const coordinator = new TasksActionCoordinator(adapter);
		await expect(coordinator.create(personal, { title: 'A' })).rejects.toThrow(
			'Task creation was not confirmed',
		);
		expect(adapter.refresh).toHaveBeenCalledTimes(1);
	});

	it('reports a post-commit refresh failure without inviting a duplicate mutation', async () => {
		const adapter = makeAdapter();
		adapter.refresh.mockRejectedValue(new Error('refresh offline'));
		const coordinator = new TasksActionCoordinator(adapter);
		const completion = await coordinator.create(personal, { title: 'A' });
		expect(completion.value).toBe('new-task-id');
		await expect(completion.refresh).resolves.toEqual(new Error('refresh offline'));
		expect(adapter.create).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledTimes(1);
	});
	it('rejects copy restoration that reuses the original task identity', async () => {
		const adapter = makeAdapter();
		adapter.create.mockResolvedValue('7101');
		const coordinator = new TasksActionCoordinator(adapter);
		const recipe = coordinator.restoreRecipe(personal, {
			id: '7101',
			title: 'Original',
		} as Task);

		await expect(coordinator.restoreCopy(recipe)).rejects.toThrow();
		expect(adapter.create).toHaveBeenCalledTimes(1);
	});

	it('does not retry an uncertain copy restoration on the same recipe', async () => {
		const adapter = makeAdapter();
		adapter.create
			.mockRejectedValueOnce(new Error('network offline'))
			.mockResolvedValueOnce('7202');
		const coordinator = new TasksActionCoordinator(adapter);
		const recipe = coordinator.restoreRecipe(personal, {
			id: '7201',
			title: 'Original',
		} as Task);

		await expect(coordinator.restoreCopy(recipe)).rejects.toThrow('network offline');
		await expect(coordinator.restoreCopy(recipe)).rejects.toThrow();
		expect(adapter.create).toHaveBeenCalledTimes(1);
	});

	it('does not copy again after a confirmed restoration is manually repeated', async () => {
		const adapter = makeAdapter();
		adapter.create.mockResolvedValue('7302');
		const coordinator = new TasksActionCoordinator(adapter);
		const recipe = coordinator.restoreRecipe(personal, {
			id: '7301',
			title: 'Original',
		} as Task);

		const completion = await coordinator.restoreCopy(recipe);
		expect(completion.value).toBe('7302');
		await expect(coordinator.restoreCopy(recipe)).rejects.toThrow();
		expect(adapter.create).toHaveBeenCalledTimes(1);
	});
	it('skips personal and shared refresh for a late successful update after fence invalidation', async () => {
		for (const target of [personal, shared]) {
			const adapter = makeAdapter();
			const write = deferred<void>();
			adapter.update.mockReturnValueOnce(write.promise);
			const coordinator = new TasksActionCoordinator(adapter);
			let current = true;
			const pending = coordinator.update(
				target,
				'task-a',
				{ title: 'A' },
				'reorder',
				() => current,
			);
			current = false;
			write.resolve();
			await pending;
			expect(adapter.update).toHaveBeenCalledTimes(1);
			expect(adapter.refresh).not.toHaveBeenCalled();
		}
	});

	it('skips personal and shared refresh for a late successful removal after fence invalidation', async () => {
		for (const target of [personal, shared]) {
			const adapter = makeAdapter();
			const write = deferred<void>();
			adapter.remove.mockReturnValueOnce(write.promise);
			const coordinator = new TasksActionCoordinator(adapter);
			let current = true;
			const pending = coordinator.remove(
				target,
				{ id: 'task-a', title: 'Delete me' } as Task,
				() => current,
			);
			current = false;
			write.resolve();
			await pending;
			expect(adapter.remove).toHaveBeenCalledTimes(1);
			expect(adapter.refresh).not.toHaveBeenCalled();
		}
	});

	it('skips personal and shared refresh for a late successful copy restoration after fence invalidation', async () => {
		for (const target of [personal, shared]) {
			const adapter = makeAdapter();
			const write = deferred<string>();
			adapter.create.mockReturnValueOnce(write.promise);
			const coordinator = new TasksActionCoordinator(adapter);
			const recipe = coordinator.restoreRecipe(target, {
				id: 'original-id',
				title: 'Original',
			} as Task);
			let current = true;
			const pending = coordinator.restoreCopy(recipe, () => current);
			current = false;
			write.resolve('replacement-id');
			await expect(pending).resolves.toMatchObject({ target, value: 'replacement-id' });
			expect(adapter.create).toHaveBeenCalledTimes(1);
			expect(adapter.refresh).not.toHaveBeenCalled();
		}
	});

	it('forwards the original fence through update refresh while another modal is open', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		const isCurrent = vi.fn(() => true);
		await coordinator.update(shared, 'task-a', { title: 'A' }, 'move', isCurrent);
		expect(adapter.refresh).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledWith(shared, isCurrent);
	});

	it('forwards the original fence through remove refresh while another modal is open', async () => {
		const adapter = makeAdapter();
		const coordinator = new TasksActionCoordinator(adapter);
		const isCurrent = vi.fn(() => true);
		await coordinator.remove(shared, { id: 'task-a', title: 'Task' } as Task, isCurrent);
		expect(adapter.refresh).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledWith(shared, isCurrent);
	});

	it('restores a copy after leaving Tasks while the session, mailbox, and list fence remains current', async () => {
		const adapter = makeAdapter();
		adapter.create.mockResolvedValue('replacement-id');
		const coordinator = new TasksActionCoordinator(adapter);
		const recipe = coordinator.restoreRecipe(shared, {
			id: 'original-id',
			title: 'Original',
		} as Task);
		const isCurrent = vi.fn(() => true);
		const completion = await coordinator.restoreCopy(recipe, isCurrent);
		expect(completion.value).toBe('replacement-id');
		expect(adapter.create).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledTimes(1);
		expect(adapter.refresh).toHaveBeenCalledWith(shared, isCurrent);
	});
});
