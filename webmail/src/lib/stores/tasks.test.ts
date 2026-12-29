import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

const loadSession = vi.fn<(options?: unknown) => Promise<Record<string, unknown>>>(async () => ({}));
const jmapCall = vi.fn();
const taskQuery = vi.fn();
const taskGet = vi.fn();
const taskSet = vi.fn();

vi.mock('$lib/jmap/client', async (importOriginal) => ({
	JmapMethodError: (await importOriginal<typeof import('$lib/jmap/client')>()).JmapMethodError,
	jmapCall: (...a: unknown[]) => jmapCall(...a),
	loadSession: (options?: unknown) => loadSession(options),
	resetJmapAuthContext: vi.fn(),
	taskQuery: (...a: unknown[]) => taskQuery(...a),
	taskGet: (...a: unknown[]) => taskGet(...a),
	taskSet: (...a: unknown[]) => taskSet(...a),
}));

import { computeReorderSortOrder, createTask, deleteTask, fetchTaskOrder, fetchTasks, loadTasks, myDaySnapshot, reset, tasks, updateTask } from './tasks';
import { authenticated, authInitializing, user } from './auth';
import { jmapSession, sessionResolved } from './session';
import { endMailLogin } from '$lib/offline/personalSession';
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

	it.each(['reset', 'logout'])('retires pending personal writes, including restore, during discovery on %s', async reason => {
		const pending = [createTask(mkTask('copy')), updateTask('11', { status: 'completed' }), deleteTask('11')];
		if (reason === 'logout') endMailLogin();
		else reset();
		for (const operation of pending) await expect(operation).rejects.toMatchObject({ name: 'AbortError' });
		expect(taskSet).not.toHaveBeenCalled();
	});

	// task.rs resets a limit above 256 to 50. jmap_task.sql returns state
	// and total from page zero. build_jmap_get_response.sql allows null notFound.
	const session = {
		apiUrl: '/jmap', uploadUrl: '', downloadUrl: '', eventSourceUrl: '', state: '1',
		username: 'member@example.test', capabilities: {},
		accounts: { '71': { name: 'Personal', isPersonal: true, accountCapabilities: {} } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '71', 'urn:ietf:params:jmap:tasks': '71' },
		effectiveCapabilities: { apps: { tasks: true }, features: {} },
	};
	const range = { afterDue: '2026-07-01T00:00:00Z', beforeDue: '2026-08-01T00:00:00Z' };
	function reply(method: 'query' | 'get', fields: Record<string, unknown>) {
		return { methodResponses: [[`Task/${method}`, { accountId: '71', state: '0', ...fields }, '0']] };
	}
	function page(ids: string[], position = 0, total = ids.length) {
		return reply('query', { ids, position, total });
	}
	function details(ids: string[]) {
		return reply('get', { list: ids.map(mkTask), notFound: null });
	}

	describe('standalone Calendar task pages', () => {
		const first = Array.from({ length: 256 }, (_, i) => String(i + 1));

		beforeEach(() => {
			loadSession.mockResolvedValue(session);
		});

		it('fetchTasks returns queried tasks without mutating the shared tasks store or My Day', async () => {
			vi.useFakeTimers({ toFake: ['Date'] });
			vi.setSystemTime(Date.parse('2026-07-02T12:00:00Z'));
			try {
				authenticated.set(true);
				authInitializing.set(false);
				user.set({ userId: 1, email: session.username, isAdmin: false, hasMailbox: true, accountType: 'member' });
				jmapSession.set(session);
				sessionResolved.set(true);
				taskQuery.mockResolvedValueOnce(['board-1']);
				taskGet.mockResolvedValueOnce([mkTask('board-1')]);
				await loadTasks();
				const previous = get(myDaySnapshot);
				expect(previous?.tasks.map(task => task.id)).toEqual(['board-1']);

				jmapCall.mockResolvedValueOnce(page(['cal-1'])).mockResolvedValueOnce(details(['cal-1']));
				const res = await fetchTasks(range);
				expect(res.map(t => t.id)).toEqual(['cal-1']);
				expect(get(tasks).map(t => t.id)).toEqual(['board-1']);
				expect(get(myDaySnapshot)).toBe(previous);
			} finally {
				sessionResolved.set(false);
				jmapSession.set(null);
				user.set(null);
				authInitializing.set(true);
				authenticated.set(false);
				vi.useRealTimers();
			}
		});

		it.each([0, 51, 256, 257, 512, 513])('returns all %i tasks with the original filter and bounded requests', async total => {
			const ids = Array.from({ length: total }, (_, i) => String(i + 1));
			const expected: unknown[] = [];
			for (let position = 0; position < Math.max(1, total); position += 256) {
				const batch = ids.slice(position, position + 256);
				jmapCall.mockResolvedValueOnce(page(batch, position, total));
				expected.push([['Task/query', { accountId: '71', filter: range, position, limit: 256 }, '0']]);
				if (batch.length) {
					jmapCall.mockResolvedValueOnce(details(batch));
					expected.push([['Task/get', { accountId: '71', ids: batch }, '0']]);
				}
			}
			const filter = { ...range };
			const pending = fetchTasks(filter);
			filter.afterDue = '2026-06-01T00:00:00Z';
			await expect(pending).resolves.toEqual(ids.map(mkTask));
			expect(jmapCall.mock.calls.map(([calls]) => calls)).toEqual(expected);
			expect(loadSession).toHaveBeenCalledWith({
				fresh: true, signal: expect.any(AbortSignal), stillCurrent: expect.any(Function),
			});
			expect(taskQuery).not.toHaveBeenCalled();
			expect(taskGet).not.toHaveBeenCalled();
		});

		it('accepts reordered complete details and an empty notFound array', async () => {
			jmapCall.mockResolvedValueOnce(page(['1', '2']))
				.mockResolvedValueOnce(reply('get', { list: ['2', '1'].map(mkTask), notFound: [] }));
			await expect(fetchTasks(range)).resolves.toEqual(['2', '1'].map(mkTask));
		});

		it.each([
			['wrong account', { accountId: '72' }], ['missing account', { accountId: undefined }],
			['missing state', { state: undefined }], ['blank state', { state: ' ' }],
			['wrong position', { position: 1 }], ['missing total', { total: undefined }],
			['negative total', { total: -1 }], ['fractional total', { total: 1.5 }],
			['oversized total', { total: 2 ** 31, ids: first }],
			['short page', { total: 2 }], ['empty page', { ids: [] }],
			['overrun', { ids: ['1', '2'] }], ['blank ID', { ids: [' '] }],
			['duplicate ID', { ids: ['1', '1'], total: 2 }],
		] as const)('rejects a first query with %s before reading details', async (_, patch) => {
			jmapCall.mockResolvedValueOnce(reply('query', { ids: ['1'], position: 0, total: 1, ...patch }));
			await expect(fetchTasks(range)).rejects.toThrow();
			expect(jmapCall).toHaveBeenCalledOnce();
		});

		it.each([
			['drifting state', { state: '1' }], ['changed total', { total: 258, ids: ['257', '258'] }],
			['repeated position', { position: 0 }], ['repeated ID', { ids: ['1'] }],
			['changed account', { accountId: '72' }], ['missing state', { state: undefined }],
		] as const)('discards the first page on %s in the next query', async (_, patch) => {
			jmapCall.mockResolvedValueOnce(page(first, 0, 257)).mockResolvedValueOnce(details(first))
				.mockResolvedValueOnce(reply('query', { ids: ['257'], position: 256, total: 257, ...patch }));
			await expect(fetchTasks(range)).rejects.toThrow();
			expect(jmapCall).toHaveBeenCalledTimes(3);
		});

		it.each([
			['wrong account', { accountId: '72' }], ['missing state', { state: undefined }],
			['blank state', { state: ' ' }], ['changed state', { state: '1' }],
			['missing list', { list: undefined }], ['missing row', { list: [mkTask('1')] }],
			['extra row', { list: ['1', '2', '3'].map(mkTask) }],
			['duplicate row', { list: ['1', '1'].map(mkTask) }],
			['foreign row', { list: ['1', '3'].map(mkTask) }],
			['reported miss', { notFound: ['1'] }], ['invalid notFound', { notFound: {} }],
		] as const)('rejects a detail response with %s', async (_, patch) => {
			jmapCall.mockResolvedValueOnce(page(['1', '2']))
				.mockResolvedValueOnce(reply('get', { list: ['1', '2'].map(mkTask), ...patch }));
			await expect(fetchTasks(range)).rejects.toThrow();
			expect(jmapCall).toHaveBeenCalledTimes(2);
		});

		it('rejects the whole range if the last detail page belongs to a newer state', async () => {
			tasks.set([mkTask('board-1')]);
			jmapCall.mockResolvedValueOnce(page(first, 0, 257)).mockResolvedValueOnce(details(first))
				.mockResolvedValueOnce(page(['257'], 256, 257))
				.mockResolvedValueOnce(reply('get', { list: [mkTask('257')], state: '1' }));
			await expect(fetchTasks(range)).rejects.toThrow('Incomplete task result');
			expect(get(tasks)).toEqual([mkTask('board-1')]);
		});

		it.each(['query', 'get'] as const)('requires exactly one matching Task/%s response', async method => {
			const args = { accountId: '71', state: '0', ids: ['1'], position: 0, total: 1, list: [mkTask('1')] };
			const name = `Task/${method}`;
			for (const methodResponses of [
				[['Calendar/get', args, '0']], [[name, args, '1']], [[name, args, '0'], [name, args, '1']],
			]) {
				if (method === 'get') jmapCall.mockResolvedValueOnce(page(['1']));
				jmapCall.mockResolvedValueOnce({ methodResponses });
				await expect(fetchTasks(range)).rejects.toThrow('task');
			}
		});

		it.each(['query', 'get'] as const)('retries from zero after a later Task/%s fails', async method => {
			tasks.set([mkTask('board-1')]);
			jmapCall.mockResolvedValueOnce(page(first, 0, 257)).mockResolvedValueOnce(details(first));
			if (method === 'get') jmapCall.mockResolvedValueOnce(page(['257'], 256, 257));
			jmapCall.mockRejectedValueOnce(new Error('Interrupted'));
			await expect(fetchTasks(range)).rejects.toThrow('Interrupted');
			expect(get(tasks)).toEqual([mkTask('board-1')]);

			jmapCall.mockClear().mockResolvedValueOnce(page(['fresh'])).mockResolvedValueOnce(details(['fresh']));
			await expect(fetchTasks(range)).resolves.toEqual([mkTask('fresh')]);
			expect(jmapCall.mock.calls[0][0]).toEqual([['Task/query', {
				accountId: '71', position: 0, limit: 256, filter: range,
			}, '0']]);
			expect(get(tasks)).toEqual([mkTask('board-1')]);
		});

		it('rejects failed or unaccepted discovery before sending a request', async () => {
			loadSession.mockRejectedValueOnce(new Error('Discovery failed'));
			await expect(fetchTasks(range)).rejects.toThrow('Discovery failed');
			await expect(fetchTasks(range, undefined, () => false)).rejects.toMatchObject({ name: 'AbortError' });
			expect(jmapCall).not.toHaveBeenCalled();
		});

		it.each([
			['missing', {}],
			['unnamed', { ...session, username: ' ' }],
			['guest', { ...session, isGuest: true }],
			['delegated', { ...session, accounts: { '71': { isPersonal: false } } }],
			['different task', { ...session, primaryAccounts: { ...session.primaryAccounts, 'urn:ietf:params:jmap:tasks': '72' } }],
		] as const)('does not query a %s mailbox', async (_, discovery) => {
			loadSession.mockResolvedValueOnce(discovery);
			await expect(fetchTasks(range)).rejects.toThrow('Missing personal task account');
			expect(jmapCall).not.toHaveBeenCalled();
		});

		it('does not borrow a different personal mailbox than the published discovery', async () => {
			jmapSession.set(session);
			try {
				loadSession.mockResolvedValueOnce({
					...session, primaryAccounts: { 'urn:ietf:params:jmap:mail': '72' },
					accounts: { '72': { isPersonal: true } },
				});
				await expect(fetchTasks(range)).rejects.toThrow('Missing personal task account');
				expect(jmapCall).not.toHaveBeenCalled();
			} finally {
				jmapSession.set(null);
			}
		});

		it('fetchTasks stops before taskGet when isCurrent becomes false', async () => {
			const query = Promise.withResolvers<ReturnType<typeof page>>();
			jmapCall.mockReturnValueOnce(query.promise);
			let current = true;

			const pending = fetchTasks({ text: 'board' }, () => current);
			await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledOnce());
			current = false;
			query.resolve(page(['t1']));

			expect(await pending).toEqual([]);
			expect(jmapCall).toHaveBeenCalledOnce();
			expect(taskGet).not.toHaveBeenCalled();
		});

		for (const method of ['query', 'get'] as const) {
			it.each(['range', 'reset', 'login', 'rediscovery'])('drops a late Task/' + method + ' after %s retirement', async reason => {
				const late = Promise.withResolvers<unknown>();
				let active = true;
				jmapCall.mockResolvedValueOnce(page(first, 0, 257)).mockResolvedValueOnce(details(first));
				if (method === 'get') jmapCall.mockResolvedValueOnce(page(['257'], 256, 257));
				jmapCall.mockReturnValueOnce(late.promise);
				const pending = fetchTasks(range, () => active);
				const calls = method === 'query' ? 3 : 4;
				await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledTimes(calls));
				if (reason === 'range') active = false;
				if (reason === 'reset') reset();
				if (reason === 'login') endMailLogin();
				if (reason === 'rediscovery') {
					jmapSession.set(session);
					jmapSession.set(null);
				}
				tasks.set([mkTask('replacement')]);
				const sameSession = jmapCall.mock.calls[calls - 1][3] as () => boolean;
				expect(sameSession()).toBe(reason === 'range');
				late.resolve(method === 'query' ? page(['257'], 256, 257) : details(['257']));
				await expect(pending).resolves.toEqual([]);
				expect(jmapCall).toHaveBeenCalledTimes(calls);
				expect(get(tasks)).toEqual([mkTask('replacement')]);
			});
		}

		it.each(['forbidden', 'accountNotFound', 401, 403])('preserves a superseded same-login %s denial', async denial => {
			const late = Promise.withResolvers<unknown>();
			let current = true;
			jmapCall.mockResolvedValueOnce(page(['1'])).mockReturnValueOnce(late.promise);
			const pending = fetchTasks(range, () => current);
			await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledTimes(2));
			current = false;
			if (typeof denial === 'string') late.resolve({ methodResponses: [['error', { type: denial }, '0']] });
			else late.reject({ status: denial });
			await expect(pending).rejects.toMatchObject(typeof denial === 'string' ? { jmapType: denial } : { status: denial });
		});

		it('drops a denial from an earlier login', async () => {
			const late = Promise.withResolvers<unknown>();
			jmapCall.mockReturnValueOnce(late.promise);
			const pending = fetchTasks(range);
			await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledOnce());
			endMailLogin();
			late.reject({ status: 403 });
			await expect(pending).resolves.toEqual([]);
			expect(jmapCall).toHaveBeenCalledOnce();
		});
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

	it('does not let an already cancelled task load supersede a live board read', async () => {
		const controller = new AbortController();
		controller.abort();
		taskQuery.mockResolvedValueOnce(['fresh']);
		taskGet.mockResolvedValueOnce([mkTask('fresh')]);
		const live = loadTasks();
		await expect(loadTasks({}, { signal: controller.signal })).resolves.toBe(false);
		await expect(live).resolves.toBe(true);
		expect(get(tasks)).toEqual([mkTask('fresh')]);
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
		loadSession.mockResolvedValueOnce(session);
		jmapCall.mockResolvedValueOnce(page(['11'])).mockResolvedValueOnce(details(['11']));
		await expect(fetchTasks()).resolves.toEqual([mkTask('11')]);
		expect(jmapCall.mock.calls).toEqual([
			[[['Task/query', { accountId: '71', filter: {}, position: 0, limit: 256 }, '0']],
				undefined, expect.any(AbortSignal), expect.any(Function)],
			[[['Task/get', { accountId: '71', ids: ['11'] }, '0']],
				undefined, expect.any(AbortSignal), expect.any(Function)],
		]);
		taskQuery.mockResolvedValueOnce(['11']);
		taskGet.mockResolvedValueOnce([mkTask('11')]);
		await expect(loadTasks()).resolves.toBe(true);
		expect(taskQuery).toHaveBeenCalledWith({}, 256, { verify: true });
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

	it.each(['view', 'reset', 'logout'])('limits a late order denial to the same session after %s retirement', async reason => {
		loadSession.mockResolvedValueOnce(session);
		const denied = Promise.withResolvers<never>();
		jmapCall.mockReturnValueOnce(denied.promise);
		let current = true;
		const order = fetchTaskOrder(() => current);
		await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledOnce());
		current = false;
		if (reason === 'reset') reset();
		if (reason === 'logout') endMailLogin();
		tasks.set([mkTask('visible')]);
		const rows = Promise.withResolvers<Task[]>();
		taskQuery.mockResolvedValueOnce(['late']);
		taskGet.mockReturnValueOnce(rows.promise);
		const loading = loadTasks();
		await vi.waitFor(() => expect(taskGet).toHaveBeenCalledOnce());
		denied.reject({ jmapType: 'forbidden' });
		await expect(order).rejects.toMatchObject({ name: 'AbortError' });
		expect(get(tasks)).toEqual(reason === 'view' ? [] : [mkTask('visible')]);
		rows.resolve([mkTask('late')]);
		await expect(loading).resolves.toBe(reason !== 'view');
		expect(get(tasks)).toEqual(reason === 'view' ? [] : [mkTask('late')]);
	});

	it.each(['reset', 'logout'])('ignores a delayed denial from before %s', async reason => {
		let deny!: (error: unknown) => void;
		taskQuery.mockReturnValueOnce(new Promise((_, reject) => { deny = reject; }));
		tasks.set([mkTask('previous')]);
		const prior = loadTasks();
		await vi.waitFor(() => expect(taskQuery).toHaveBeenCalledOnce());
		if (reason === 'logout') endMailLogin();
		else reset();
		expect(get(tasks)).toEqual([]);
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
