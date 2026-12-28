import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

const loadSession = vi.fn<() => Promise<Record<string, unknown>>>(async () => ({}));
const jmapCall = vi.fn();
const taskQuery = vi.fn();
const taskGet = vi.fn();
const taskSet = vi.fn();

vi.mock('$lib/jmap/client', async (importOriginal) => ({
	JmapMethodError: (await importOriginal<typeof import('$lib/jmap/client')>()).JmapMethodError,
	jmapCall: (...a: unknown[]) => jmapCall(...a),
	loadSession: () => loadSession(),
	resetJmapAuthContext: vi.fn(),
	taskQuery: (...a: unknown[]) => taskQuery(...a),
	taskGet: (...a: unknown[]) => taskGet(...a),
	taskSet: (...a: unknown[]) => taskSet(...a),
}));

import { computeReorderSortOrder, createTask, deleteTask, fetchTasks, loadTasks, reset, tasks, updateTask } from './tasks';
import type { Task } from '$lib/types/jmap';

// QoL #20: the drag/reorder fractional-key math, unit-tested without DragEvents.
describe('computeReorderSortOrder', () => {
	it('returns the midpoint between two neighbours', () => {
		expect(computeReorderSortOrder(2, 4)).toBe(3);
		expect(computeReorderSortOrder(1, 2)).toBe(1.5);
	});

	it('drops at the top (only a next neighbour) → next - 1', () => {
		expect(computeReorderSortOrder(undefined, 5)).toBe(4);
	});

	it('drops at the bottom (only a prev neighbour) → prev + 1', () => {
		expect(computeReorderSortOrder(3, undefined)).toBe(4);
	});

	it('empty list (no neighbours) → 0', () => {
		expect(computeReorderSortOrder(undefined, undefined)).toBe(0);
	});

	it('preserves strict ordering after a midpoint insert', () => {
		const mid = computeReorderSortOrder(1, 2);
		expect(mid).toBeGreaterThan(1);
		expect(mid).toBeLessThan(2);
	});
});

describe('fetchTasks and loadTasks isolation', () => {
	const mkTask = (id: string): Task => ({ id, title: id, status: 'needs-action', priority: 0 });

	beforeEach(() => {
		reset();
		loadSession.mockReset().mockResolvedValue({});
		jmapCall.mockReset();
		taskQuery.mockReset().mockResolvedValue([]);
		taskGet.mockReset().mockResolvedValue([]);
		taskSet.mockReset().mockResolvedValue({});
	});

	it('refuses an unexpected discovery scope before querying after unlock', async () => {
		await expect(loadTasks({}, { acceptSession: () => false })).rejects.toMatchObject({ name: 'AbortError' });
		expect(taskQuery).not.toHaveBeenCalled();
	});

	describe('board pagination', () => {
		const first = Array.from({ length: 256 }, (_, i) => String(i + 1));
		const page = { accountId: '71', position: 256, total: 257, ids: ['257'] };

		beforeEach(() => {
			loadSession.mockResolvedValueOnce({
				primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
				accounts: { '71': { isPersonal: true } },
			});
			taskQuery.mockResolvedValueOnce(first);
		});

		it('continues the filtered query and fetches verified batches of at most 256 IDs', async () => {
			const filter = { text: 'board' };
			jmapCall.mockResolvedValueOnce({ methodResponses: [['Task/query', page, '0']] });
			taskGet.mockImplementation(async (ids: string[]) => ids.map(mkTask));

			await expect(loadTasks(filter)).resolves.toBe(true);
			expect(taskQuery).toHaveBeenCalledWith(filter, 256, { verify: true });
			expect(jmapCall).toHaveBeenCalledWith(
				[['Task/query', { accountId: '71', filter, position: 256, limit: 256 }, '0']],
				undefined, expect.any(AbortSignal), expect.any(Function)
			);
			expect(taskGet.mock.calls).toEqual([[first, { verify: true }], [page.ids, { verify: true }]]);
			expect(get(tasks)).toEqual([...first, ...page.ids].map(mkTask));
		});

		it('rejects a continuation for another account before fetching any rows', async () => {
			jmapCall.mockResolvedValueOnce({ methodResponses: [['Task/query', { ...page, accountId: '72' }, '0']] });
			await expect(loadTasks()).rejects.toThrow('Invalid task page');
			expect(taskGet).not.toHaveBeenCalled();
			expect(get(tasks)).toEqual([]);
		});

		it('withdraws visible rows when a continuation denies access', async () => {
			tasks.set([mkTask('visible')]);
			jmapCall.mockResolvedValueOnce({ methodResponses: [['error', { type: 'forbidden' }, '0']] });
			await expect(loadTasks()).rejects.toMatchObject({ jmapType: 'forbidden' });
			expect(taskGet).not.toHaveBeenCalled();
			expect(get(tasks)).toEqual([]);
		});
	});

	it('retires pending personal writes, including restore, during discovery on reset', async () => {
		const pending = [createTask(mkTask('copy')), updateTask('11', { status: 'completed' }), deleteTask('11')];
		reset();
		for (const operation of pending) await expect(operation).rejects.toMatchObject({ name: 'AbortError' });
		expect(taskSet).not.toHaveBeenCalled();
	});

	it('fetchTasks returns queried tasks without mutating the shared tasks store', async () => {
		tasks.set([mkTask('board-1')]);
		taskQuery.mockResolvedValueOnce(['cal-1']);
		taskGet.mockResolvedValueOnce([mkTask('cal-1')]);

		const res = await fetchTasks({ afterDue: '2026-07-01', beforeDue: '2026-08-01' });

		expect(res.map((t) => t.id)).toEqual(['cal-1']);
		expect(get(tasks).map((t) => t.id)).toEqual(['board-1']);
	});

	it('fetchTasks stops before taskGet when isCurrent becomes false', async () => {
		let releaseQuery!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseQuery = res; }));
		let current = true;

		const p = fetchTasks({ text: 'board' }, () => current);
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(1));
		current = false;
		releaseQuery(['t1']);

		expect(await p).toEqual([]);
		expect(taskGet).not.toHaveBeenCalled();
	});

	it('loadTasks drops superseded responses and reset invalidates in-flight loads', async () => {
		let releaseA!: (ids: string[]) => void;
		taskQuery
			.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseA = res; }))
			.mockResolvedValueOnce(['fresh']);
		taskGet.mockImplementation(async (ids: string[]) => ids.map((id) => mkTask(id)));

		const a = loadTasks({ text: 'old' });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(1));
		const b = loadTasks({ text: 'fresh' });
		await b;
		expect(get(tasks).map((t) => t.id)).toEqual(['fresh']);

		releaseA(['old']);
		await a;
		expect(get(tasks).map((t) => t.id)).toEqual(['fresh']);

		let releaseC!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseC = res; }));
		const c = loadTasks({ text: 'reset-me' });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(3));
		reset();
		releaseC(['stale-after-reset']);
		await c;
		expect(get(tasks)).toEqual([]);
	});

	it('loadTasks aborts before Task/get and skips store mutation when signal aborts or isCurrent becomes false', async () => {
		let releaseBySignal!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseBySignal = res; }));
		const controller = new AbortController();
		tasks.set([mkTask('existing')]);

		const pSignal = loadTasks({ text: 'reconnect' }, { signal: controller.signal });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(1));
		controller.abort();
		releaseBySignal(['stale-signal']);
		await pSignal;
		expect(taskGet).not.toHaveBeenCalled();
		expect(get(tasks).map((t) => t.id)).toEqual(['existing']);

		let releaseByPredicate!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseByPredicate = res; }));
		let active = true;
		const pPred = loadTasks({ text: 'reconnect-2' }, { isCurrent: () => active });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(2));
		active = false;
		releaseByPredicate(['stale-predicate']);
		await pPred;
		expect(taskGet).not.toHaveBeenCalled();
		expect(get(tasks).map((t) => t.id)).toEqual(['existing']);
	});

	it('uses verified task reads and single-item receipts for creation, update and deletion', async () => {
		taskQuery.mockResolvedValueOnce(['11']);
		taskGet.mockResolvedValueOnce([mkTask('11')]);
		await fetchTasks();
		expect(taskQuery).toHaveBeenCalledWith({}, 500, { verify: true });
		expect(taskGet).toHaveBeenCalledWith(['11'], { verify: true });
		taskSet.mockResolvedValueOnce({ created: { k1: { id: '123' } } });
		await expect(createTask({ title: 'Copy' })).resolves.toBe('123');
		expect(taskSet).toHaveBeenCalledWith({ k1: { title: 'Copy' } }, null, null, { verify: true });
		await updateTask('11', { title: 'Edited' });
		expect(taskSet).toHaveBeenLastCalledWith(null, { '11': { title: 'Edited' } }, null, { verify: true });
		await deleteTask('11');
		expect(taskSet).toHaveBeenLastCalledWith(null, null, ['11'], { verify: true });
	});

	it('propagates an unconfirmed update so callers do not refresh it as success', async () => {
		taskSet.mockRejectedValueOnce(new Error('Unconfirmed task operation'));
		await expect(updateTask('11', { status: 'completed' })).rejects.toThrow('Unconfirmed task operation');
	});

	it.each([401, 403])('withdraws verified personal rows on a current %s read failure', async (status) => {
		tasks.set([mkTask('11')]);
		taskQuery.mockRejectedValueOnce(Object.assign(new Error('not available'), { status }));
		await expect(loadTasks()).rejects.toThrow();
		expect(get(tasks)).toEqual([]);
	});

	it.each(['accountNotFound', 'forbidden'])('clears rows and fences overlapping reads on superseded %s', async jmapType => {
		tasks.set([mkTask('visible')]);
		let deny!: (error: unknown) => void;
		let finish!: (rows: Task[]) => void;
		taskQuery.mockReturnValueOnce(new Promise((_, reject) => { deny = reject; }))
			.mockResolvedValueOnce(['late']);
		taskGet.mockReturnValueOnce(new Promise<Task[]>(resolve => { finish = resolve; }));
		let current = true;
		const older = loadTasks({}, { isCurrent: () => current });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledOnce());
		current = false;
		const newer = loadTasks();
		await vi.waitFor(() => expect(taskGet).toHaveBeenCalledOnce());

		deny({ jmapType });
		await expect(older).resolves.toBe(false);
		expect(get(tasks)).toEqual([]);
		finish([mkTask('late')]);
		await expect(newer).resolves.toBe(false);
		expect(get(tasks)).toEqual([]);
	});

	it('ignores a delayed denial from before a reset', async () => {
		let deny!: (error: unknown) => void;
		taskQuery.mockReturnValueOnce(new Promise((_, reject) => { deny = reject; }));
		const prior = loadTasks();
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledOnce());
		reset();
		tasks.set([mkTask('replacement')]);
		deny({ jmapType: 'forbidden' });
		await expect(prior).resolves.toBe(false);
		expect(get(tasks)).toEqual([mkTask('replacement')]);
	});

	it('reports true only when the current read publishes, including an empty list', async () => {
		let releaseSuperseded!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseSuperseded = res; }));
		const superseded = loadTasks({ text: 'superseded-empty' });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(1));
		taskQuery.mockResolvedValueOnce([]);

		await expect(loadTasks({ text: 'current-empty' })).resolves.toBe(true);
		expect(get(tasks)).toEqual([]);

		releaseSuperseded([]);
		await expect(superseded).resolves.toBe(false);
		expect(get(tasks)).toEqual([]);
	});

	it('reports false for aborted or retired reads without publishing', async () => {
		let releaseAborted!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseAborted = res; }));
		const controller = new AbortController();
		tasks.set([mkTask('keep')]);
		const aborted = loadTasks({ text: 'aborted' }, { signal: controller.signal });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(1));
		controller.abort();
		releaseAborted(['stale-aborted']);
		await expect(aborted).resolves.toBe(false);
		expect(taskGet).not.toHaveBeenCalled();
		expect(get(tasks).map((t) => t.id)).toEqual(['keep']);

		let releaseRetired!: (ids: string[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseRetired = res; }));
		let active = true;
		const retired = loadTasks({ text: 'retired' }, { isCurrent: () => active });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(2));
		active = false;
		releaseRetired(['stale-retired']);
		await expect(retired).resolves.toBe(false);
		expect(taskGet).not.toHaveBeenCalled();
		expect(get(tasks).map((t) => t.id)).toEqual(['keep']);
	});

	it('reports false when a taskGet settles late without overwriting a current read', async () => {
		let releaseQuery!: (ids: string[]) => void;
		let releaseGet!: (list: Task[]) => void;
		taskQuery.mockImplementationOnce(() => new Promise<string[]>((res) => { releaseQuery = res; }));
		taskGet.mockImplementationOnce(() => new Promise<Task[]>((res) => { releaseGet = res; }));
		const older = loadTasks({ text: 'older' });
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledTimes(1));
		releaseQuery(['old']);
		await vi.waitFor(() => expect(taskGet).toHaveBeenCalledTimes(1));

		taskQuery.mockResolvedValueOnce(['fresh']);
		taskGet.mockResolvedValueOnce([mkTask('fresh')]);
		await expect(loadTasks({ text: 'fresh' })).resolves.toBe(true);
		expect(get(tasks).map((t) => t.id)).toEqual(['fresh']);

		releaseGet([mkTask('old')]);
		await expect(older).resolves.toBe(false);
		expect(get(tasks).map((t) => t.id)).toEqual(['fresh']);
	});
});
