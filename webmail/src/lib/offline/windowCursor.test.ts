import { describe, expect, it, vi } from 'vitest';
import { createMemoryOfflineStore } from '$lib/native/testing/backgroundWorkHarness';
import { createSyncWindowStep, type WindowQueryClient, type WindowStepFactoryOptions } from './steps';
import type { SyncCheckpoint } from './work-contract';

function cursor(position: number, evidence: { queryState?: string; total?: number } = {}): SyncCheckpoint {
	return { version: 1, cursor: 'window:page:' + JSON.stringify({ windowCutoffMs: -1, position, ...evidence }) };
}

function history(query: WindowQueryClient['emailQuery'], options: Partial<WindowStepFactoryOptions> = {}, maxRecords = 1) {
	const store = createMemoryOfflineStore();
	const get = vi.fn(async ({ ids }: { ids: string[] }) => ({
		list: ids.map(id => ({ id, mailboxIds: {}, receivedAt: '2026-12-01T00:00:00Z' })), state: '17',
	}));
	const run = (checkpoint: SyncCheckpoint | null, signal = new AbortController().signal) =>
		createSyncWindowStep({ emailQuery: query, emailGet: get }, { windowCutoffMs: null, ...options })({
			store, accountId: '42', checkpoint, signal,
			budget: { maxRecords, maxBytes: 2048, deadlineMonoMs: Number.MAX_SAFE_INTEGER },
		});
	return { run, get, store };
}

describe('mail window cursor', () => {
	it('resumes a position-only checkpoint with no query markers', async () => {
		const query = vi.fn<WindowQueryClient['emailQuery']>(async (_filter, _sort, _limit, position) =>
			({ ids: position === 2 ? ['1'] : [] }));
		const { run } = history(query);
		const next = await run(cursor(2));
		expect(next.checkpoint).toEqual(cursor(3));
		expect(await run(next.checkpoint)).toMatchObject({ outcome: 'complete', checkpoint: cursor(3) });
		expect(query.mock.calls.map(call => call[3])).toEqual([2, 3]);
	});

	it.each([{ total: 2 }, { queryState: 'q2' }])('retains markers across an omitted page before %o', async change => {
		const { run, get } = history(async (_filter, _sort, _limit, position) => {
			if (position === 0) return { ids: ['3'], queryState: 'q1', total: 3 };
			if (position === 1) return { ids: ['2'] };
			return { ids: [], ...change };
		});
		const first = await run(null);
		const second = await run(first.checkpoint);
		expect(second.checkpoint).toEqual(cursor(2, { queryState: 'q1', total: 3 }));
		expect(await run(second.checkpoint)).toMatchObject({
			outcome: 'partial', checkpoint: cursor(0), progress: { done: 0, chargedUnits: 0, appliedBytes: 0 },
		});
		expect(get).toHaveBeenCalledTimes(2);
	});

	it('takes a fresh observation at position zero', async () => {
		const { run } = history(async () => ({ ids: ['4'], queryState: 'q2', total: 4 }));
		const next = await run(cursor(0, { queryState: 'q1', total: 3 }));
		expect(next.checkpoint).toEqual(cursor(1, { queryState: 'q2', total: 4 }));
	});

	it('preserves the committed cursor if cancelled while an empty shifted tail arrives', async () => {
		const controller = new AbortController();
		const { run, get } = history(async () => {
			controller.abort();
			return { ids: [], total: 1 };
		});
		const prior = cursor(2, { total: 3 });
		expect(await run(prior, controller.signal)).toMatchObject({ outcome: 'partial', checkpoint: prior });
		expect(get).not.toHaveBeenCalled();
	});

	it('reserves the nested cursor even when query state and anchor need JSON escaping', async () => {
		const queryState = '"\\'.repeat(128);
		const { run, store } = history(async () => ({ ids: ['2'], queryState, total: 2 }), {
			windowCutoffMs: 1234,
			durableCheckpoint: (checkpoint, complete) => ({
				...checkpoint, cursor: complete ? 'days:30:delta:state:17' : 'days:30:scan:' + JSON.stringify({
					anchor: queryState, cutoff: 1234, days: 30, cursor: checkpoint.cursor,
				}),
			}),
		});
		const reserve = vi.fn<(checkpoint: SyncCheckpoint) => void>();
		store.reservePageCheckpoint = reserve;
		const page = await run(null);
		expect(page.outcome).toBe('partial');
		expect(JSON.parse(page.checkpoint.cursor!.slice('window:page:'.length))).toEqual({
			windowCutoffMs: 1234, position: 1, queryState, total: 2,
		});
		const wrapped = 'days:30:scan:' + JSON.stringify({
			anchor: queryState, cutoff: 1234, days: 30, cursor: page.checkpoint.cursor,
		});
		const bytes = (value: string | null) => new TextEncoder().encode(JSON.stringify([value])).length;
		expect(reserve).toHaveBeenCalledOnce();
		expect(bytes(reserve.mock.calls[0][0].cursor)).toBe(bytes(wrapped));
	});

	it.each([
		{ queryState: '' }, { queryState: 'bad state' }, { queryState: 'q'.repeat(257) },
		{ total: -1 }, { total: 2.5 }, { total: Number.MAX_SAFE_INTEGER + 1 },
	])('rejects invalid page evidence and restarts a malformed saved cursor %#', async bad => {
		const { run, get } = history(async () => ({ ids: ['1'], ...bad }));
		await expect(run(cursor(1))).rejects.toThrow('Invalid mail window response');
		expect(get).not.toHaveBeenCalled();
		const query = vi.fn(async () => ({ ids: [] }));
		expect(await history(query).run(cursor(1, bad))).toMatchObject({ outcome: 'complete', checkpoint: cursor(0) });
		expect(query).toHaveBeenCalledExactlyOnceWith({}, expect.any(Array), 1, 0, expect.anything());
	});

	it('restarts an old position when the gateway can now identify the population', async () => {
		const { run, get } = history(async () => ({ ids: [], total: 2, queryState: 'q2' }));
		expect(await run(cursor(2))).toMatchObject({
			outcome: 'partial', checkpoint: cursor(0), progress: { done: 0, appliedBytes: 0 },
		});
		expect(get).not.toHaveBeenCalled();
	});

	it.each([{ ids: [], total: 3 }, { ids: ['2'], total: 4 }])(
		'rejects a short tail ending before total $total even when markers agree', async ({ ids, total }) => {
			const { run, get } = history(async () => ({ ids, total, queryState: 'q1' }), {}, 2);
			expect(await run(cursor(2, { total, queryState: 'q1' }))).toMatchObject({
				outcome: 'partial', checkpoint: cursor(0), progress: { done: 0, appliedBytes: 0 },
			});
			expect(get).not.toHaveBeenCalled();
		}
	);

	it('compares opaque Email states separately from query states', async () => {
		const { run, store, get } = history(async () => ({ ids: ['4'], queryState: 'q1', total: 1 }),
			{ anchorState: 'state-A' }, 2);
		get.mockResolvedValueOnce({
			state: 'state-A', list: [{ id: '4', mailboxIds: {}, receivedAt: '2026-12-01T00:00:00Z' }],
		});
		expect((await run(null)).outcome).toBe('complete');
		expect(await store.getMessage('4')).not.toBeNull();
	});

	it.each([0, 1])('rejects a metadata state change at offset %i before staging a newer row', async position => {
		const changed = vi.fn();
		const { run, get, store } = history(async () => ({ ids: ['4'], queryState: 'q1', total: 2 }), {
			anchorState: 'state-A', onWindowChanged: changed,
		});
		get.mockResolvedValueOnce({
			state: 'state-B', list: [{ id: '4', mailboxIds: {}, receivedAt: '2026-12-01T00:00:00Z' }],
		});
		const before = position ? cursor(position, { total: 2, queryState: 'q1' }) : null;
		expect(await run(before)).toMatchObject({
			outcome: 'partial', checkpoint: cursor(0), progress: { done: 0, appliedBytes: 0 },
		});
		expect(get).toHaveBeenCalledOnce();
		expect(changed).toHaveBeenCalledOnce();
		expect(await store.getMessage('4')).toBeNull();
	});
});
