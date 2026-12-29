import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createMemoryOfflineStore } from '$lib/native/testing/backgroundWorkHarness';
import { createMemoryJobPersistence } from '$lib/offline/jobStore';
import { SyncCoordinator } from '../core/coordinator';
import type { SyncScopeAdapter } from '../core/types';
import { createOfflineMailSyncAdapter } from './adapters/offlineMail';

beforeEach(() => { vi.useFakeTimers({ now: Date.parse('2026-12-29T00:00:00Z') }); });
afterEach(() => { vi.useRealTimers(); });

const unchanged = (newState: string) => ({
	newState, hasMoreChanges: false, created: [] as string[], updated: [] as string[], destroyed: [] as string[],
});

function limited(adapter: SyncScopeAdapter): SyncScopeAdapter {
	// A page may be smaller than the coordinator's remaining dispatch budget.
	const limit = (step: SyncScopeAdapter['runDeltaStep']): SyncScopeAdapter['runDeltaStep'] =>
		ctx => step({ ...ctx, budget: { ...ctx.budget, maxRecords: Math.min(2, ctx.budget.maxRecords) } });
	return { ...adapter, runDeltaStep: limit(adapter.runDeltaStep), runFullResyncStep: limit(adapter.runFullResyncStep!) };
}

function context(adapter: SyncScopeAdapter, maxRecords: number, maxBytes: number, signal = new AbortController().signal) {
	return {
		scope: adapter.scope, trigger: 'reconnect' as const, signal,
		budget: { maxRecords, maxBytes, deadlineMonoMs: Number.MAX_SAFE_INTEGER },
		fence: {
			sessionGeneration: 1, revocationEpoch: 0, isCommitAllowed: () => !signal.aborted,
			assertCommitAllowed() { signal.throwIfAborted(); },
		},
	};
}

async function interruptedHistory(firstLimit = 2) {
	const store = createMemoryOfflineStore();
	let jobs = createMemoryJobPersistence();
	const now = Date.now();
	// Message 3 starts pinned above two newer messages with equal timestamps.
	const email = (id: string) => ({
		id, threadId: id, mailboxIds: {}, keywords: {},
		receivedAt: new Date(now - (id === '3' ? 60_000 : 0)).toISOString(),
	});
	const twoRecords = new TextEncoder().encode(JSON.stringify(email('3'))).length * 2;
	const server = { ids: ['3', '2', '1'], state: '31', includeState: true };
	const query = vi.fn(async (_filter: Record<string, unknown>, _sort: unknown, limit: number, position = 0) => ({
		ids: server.ids.slice(position, position + limit), total: server.ids.length,
		queryState: server.includeState ? server.state : undefined,
	}));
	const get = vi.fn(async ({ ids }: { ids: string[] }) => ({
		list: [...ids].reverse().map(email),
		state: server.state,
	}));
	const changes = vi.fn(async ({ sinceState }: { sinceState: string; maxChanges: number }) => {
		const page = unchanged(server.state);
		if (sinceState !== server.state && server.state === '33') {
			if (server.ids.includes('3')) page.updated.push('3');
			else page.destroyed.push('3');
		}
		return page;
	});
	function makeAdapter() {
		return createOfflineMailSyncAdapter({
			mailboxScopeId: '42', store, jobs, maxOfflineDays: 30, maySync: () => true,
			client: { emailQuery: query, emailGet: get, emailChanges: changes },
		});
	}
	function open() {
		const adapter = makeAdapter();
		return (maxRecords = 2) => adapter.runDeltaStep(context(adapter, maxRecords, twoRecords));
	}

	const first = open();
	const page = await first(firstLimit);
	expect(page).toMatchObject({ kind: 'partial', recordsProcessed: 2, bytesProcessed: twoRecords });
	get.mockRejectedValueOnce(new Error('connection interrupted'));
	await expect(first()).rejects.toThrow('connection interrupted');
	const interrupted = await jobs.readJob('sync-mail:42');
	expect(interrupted?.checkpoint?.cursor).toBe(page.cursor);
	expect(interrupted?.leaseOwner).toBeNull();
	expect((await store.listByReceivedDesc(10)).map(row => row.id).sort()).toEqual(['2', '3']);
	expect(changes).not.toHaveBeenCalled();
	// Reopen the adapter with only the committed job and the cached messages.
	jobs = createMemoryJobPersistence();
	await jobs.enqueueJob(structuredClone(interrupted!));
	return { server, store, jobs, open, makeAdapter, query, get, changes };
}

describe('desktop history after an interrupted metadata load', () => {
	it.each([2, 3])('resumes after two committed records from a page of %i IDs', async firstLimit => {
		const { open, query, get, changes, store, server } = await interruptedHistory(firstLimit);
		const resume = open();
		expect(await resume()).toMatchObject({ kind: 'deltaCatchup', recordsProcessed: 1, cursor: 'days:30:delta:state:31' });
		expect(query.mock.calls.map(call => call[3])).toEqual([0, 2, 2]);
		expect(query.mock.calls[2][0]).toEqual(query.mock.calls[0][0]);
		expect(get.mock.calls.map(([args]) => args.ids)).toEqual([
			[], ['3', '2', '1'].slice(0, firstLimit), ['1'], ['1'],
		]);
		expect((await store.getMessage('1'))?.version).toBe(31);
		server.state = '32';
		expect(await resume()).toMatchObject({ kind: 'complete', cursor: 'days:30:delta:state:32' });
		expect(changes).toHaveBeenCalledExactlyOnceWith({ sinceState: '31', maxChanges: 2 }, expect.anything());
	});

	it.each([
		{ change: 'one earlier message disappeared', ids: ['2', '1'], includeState: false },
		{ change: 'an earlier message was unpinned', ids: ['2', '1', '3'], includeState: true },
	])('recovers unchanged mail when $change before retry', async ({ ids, includeState }) => {
		const { open, server, query, get, changes, store } = await interruptedHistory(3);
		Object.assign(server, { ids, state: '33', includeState });
		const reads = get.mock.calls.length;
		const retry = open();
		expect(await retry()).toMatchObject({ kind: 'partial', recordsProcessed: 0, bytesProcessed: 0 });
		expect(get).toHaveBeenCalledTimes(reads);
		expect(changes).not.toHaveBeenCalled();

		// Even a second restart must remember that the old position is invalid.
		const resume = open();
		expect(await resume()).toMatchObject({ kind: 'partial', recordsProcessed: 1 });
		expect(changes).toHaveBeenCalledExactlyOnceWith({ sinceState: '31', maxChanges: 2 }, expect.anything());
		expect(await resume()).toMatchObject({ kind: 'partial', recordsProcessed: 2 });
		expect((await store.getMessage('1'))?.version).toBe(33);
		expect((await resume()).kind).toBe('deltaCatchup');
		expect(query.mock.calls[3][0]).toEqual(query.mock.calls[0][0]);
		expect(query.mock.calls.map(call => call[3])).toEqual([0, 2, 2, 0, 2]);
		expect((await resume()).kind).toBe('complete');
		expect(changes.mock.calls.map(([args]) => args.sinceState)).toEqual(['31', '33']);
		expect((await store.listByReceivedDesc(10)).map(row => row.id).sort()).toEqual([...ids].sort());
	});

	it('keeps the old position if committing the reset fails', async () => {
		const { server, open, jobs, query, changes, get } = await interruptedHistory();
		const previous = (await jobs.readJob('sync-mail:42'))?.checkpoint;
		server.ids = ['2', '1'];
		const commit = vi.spyOn(jobs, 'commitCheckpoint').mockRejectedValueOnce(new Error('write failed'));
		const resume = open();
		try {
			await expect(resume()).rejects.toThrow('write failed');
			expect((await jobs.readJob('sync-mail:42'))?.checkpoint).toEqual(previous);
			expect(await resume()).toMatchObject({ kind: 'partial', recordsProcessed: 0 });
			expect(commit).toHaveBeenCalledTimes(2);
		} finally {
			commit.mockRestore();
		}
		expect(query.mock.calls.map(call => call[3])).toEqual([0, 2, 2, 2]);
		expect(get).toHaveBeenCalledTimes(3);
		expect(changes).not.toHaveBeenCalled();
	});

	it('backs off after a second shift in one dispatch and finishes the original wakeup on retry', async () => {
		const { server, makeAdapter, query, changes, store } = await interruptedHistory();
		const adapter = makeAdapter();
		server.state = '35';
		query.mockResolvedValueOnce({ ids: ['1'], total: 3, queryState: '33' })
			.mockResolvedValueOnce({ ids: ['3', '2'], total: 3, queryState: '34' });
		const coordinator = new SyncCoordinator({ random: () => 0.5 });
		try {
			coordinator.register(limited(adapter));
			const status = () => coordinator.getState(adapter.consumerId, adapter.scope);
			coordinator.handleWakeup({ scopeKind: 'mailbox', scopeId: '42', seq: 8 });
			await coordinator.flush();
			expect(status()).toMatchObject({ backoffAttempt: 1, lastAppliedSeq: 0, storageFull: false });
			expect(changes.mock.calls.map(([args]) => args.sinceState)).toEqual(['31']);
			await vi.advanceTimersByTimeAsync(499);
			expect(query.mock.calls.map(call => call[3])).toEqual([0, 2, 2, 0, 2]);

			await vi.advanceTimersByTimeAsync(1);
			await coordinator.flush();
			expect(query.mock.calls.map(call => call[3])).toEqual([0, 2, 2, 0, 2, 2, 0, 2]);
			expect(status()).toMatchObject({ backoffAttempt: 0, lastAppliedSeq: 8 });
			expect(changes.mock.calls.map(([args]) => args.sinceState)).toEqual(['31', '35', '35']);
			expect(await store.getMessage('1')).not.toBeNull();
		} finally {
			coordinator.dispose();
		}
	});

	it.each(['anchor', 'commit'])('recovers a pruned replay across a failed replacement %s and restart', async failure => {
		const { server, open, makeAdapter, jobs, get, changes, query, store } = await interruptedHistory();
		server.state = '41';
		const initial = open();
		expect((await initial()).kind).toBe('partial');
		const prior = (await jobs.readJob('sync-mail:42'))?.checkpoint;
		const pruned = Object.assign(new Error('pruned'), { type: 'cannotCalculateChanges' });
		changes.mockRejectedValueOnce(pruned);
		expect((await initial()).kind).toBe('cannotCalculateChanges');
		expect((await jobs.readJob('sync-mail:42'))?.checkpoint).toEqual(prior);

		// A fresh adapter has no in-memory record of the first rejection.
		// Each coordinator may transition from delta to full resync only once.
		for (const firstTry of [true, false]) {
			const adapter = limited(makeAdapter());
			const coordinator = new SyncCoordinator();
			const state = () => coordinator.getState(adapter.consumerId, adapter.scope);
			const beforeCatchup: number[] = [];
			changes.mockImplementation(async ({ sinceState }) => {
				if (sinceState === '31') throw pruned;
				beforeCatchup.push(state()?.lastAppliedSeq ?? -1);
				return unchanged('42');
			});
			const commit = vi.spyOn(jobs, 'commitCheckpoint');
			if (firstTry && failure === 'anchor') get.mockRejectedValueOnce(new Error('interrupted anchor'));
			if (firstTry && failure === 'commit') commit.mockRejectedValueOnce(new Error('interrupted commit'));
			try {
				coordinator.register(adapter);
				coordinator.handleWakeup({ scopeKind: 'mailbox', scopeId: '42', seq: 9 });
				await coordinator.flush();
				const job = await jobs.readJob('sync-mail:42');
				if (firstTry) {
					expect(job?.checkpoint).toEqual(prior);
					expect(state()).toMatchObject({ lastAppliedSeq: 0, backoffAttempt: 1 });
					expect(beforeCatchup).toEqual([]);
				} else {
					expect(query.mock.calls.slice(-2).map(call => call[3])).toEqual([0, 2]);
					expect((await store.getMessage('1'))?.version).toBe(41);
					expect(beforeCatchup).toEqual([0]);
					expect(job?.checkpoint?.cursor).toBe('days:30:delta:state:42');
					expect(state()).toMatchObject({ lastAppliedSeq: 9, backoffAttempt: 0 });
				}
			} finally {
				commit.mockRestore();
				coordinator.dispose();
			}
		}
		expect(get.mock.calls.filter(([args]) => !args.ids.length)).toHaveLength(3);
		expect(changes.mock.calls.map(([args]) => args.sinceState)).toEqual(['31', '31', '31', '41']);
	});

	it('does not replace a newer replay after a different checkpoint was rejected', async () => {
		const { server, jobs, open, makeAdapter, get, changes } = await interruptedHistory();
		server.state = '41';
		const reset = open();
		await reset();
		const adapter = makeAdapter();
		changes.mockRejectedValueOnce(new Error('cannotCalculateChanges'));
		expect((await adapter.runDeltaStep(context(adapter, 2, 1024))).kind).toBe('cannotCalculateChanges');
		const prior = (await jobs.readJob('sync-mail:42'))!.checkpoint!.cursor!;
		const newer = prior.replace('delta:state:31', 'delta:state:40');
		expect(newer).not.toBe(prior);
		await jobs.commitCheckpoint('sync-mail:42', 1, { version: 1, cursor: newer });
		const reads = get.mock.calls.length;
		expect((await adapter.runFullResyncStep!(context(adapter, 2, 1024))).kind).toBe('partial');
		expect(get).toHaveBeenCalledTimes(reads);
		expect(changes.mock.calls.map(([args]) => args.sinceState)).toEqual(['31', '40']);
	});

	it.each([null, '', 'delta:state:', 'delta:page:{', 'delta:page:{"state":"5"}'])(
		'never re-anchors a malformed nested delta %#', async replay => {
			const { server, open, jobs, changes, get } = await interruptedHistory();
			server.state = '41';
			const load = open();
			await load();
			const prefix = 'days:30:scan:';
			const prior = (await jobs.readJob('sync-mail:42'))!.checkpoint!.cursor!;
			const scan = JSON.parse(prior.slice(prefix.length));
			const bad = prefix + JSON.stringify({ ...scan, replay });
			await jobs.commitCheckpoint('sync-mail:42', 1, { version: 1, cursor: bad });
			await expect(load()).rejects.toThrow('Invalid mail replay cursor');
			expect((await jobs.readJob('sync-mail:42'))?.checkpoint?.cursor).toBe(bad);
			expect(changes).not.toHaveBeenCalled();
			expect(get).toHaveBeenCalledTimes(3);
		}
	);

	it('preserves a queued row and its replay through lease loss and cancellation', async () => {
		const { server, open, jobs, store, changes, makeAdapter } = await interruptedHistory();
		Object.assign(server, { ids: ['2', '1'], state: '33' });
		const load = open();
		await load();
		const prior = (await jobs.readJob('sync-mail:42'))?.checkpoint;
		const pending = vi.spyOn(store, 'pendingMessageIds').mockResolvedValueOnce(new Set(['3']));
		const commit = vi.spyOn(jobs, 'commitCheckpoint').mockResolvedValueOnce({ kind: 'stale-generation' });
		try {
			expect((await load()).kind).toBe('deferred');
			expect(commit).not.toHaveBeenCalled();
			await expect(load()).rejects.toThrow('mail page lease lost');
			expect((await jobs.readJob('sync-mail:42'))?.checkpoint).toEqual(prior);
			const controller = new AbortController();
			const adapter = makeAdapter();
			changes.mockImplementationOnce(async () => {
				controller.abort(new Error('interrupted replay'));
				return { ...unchanged('33'), destroyed: ['3'] };
			});
			await expect(adapter.runDeltaStep(context(adapter, 2, 1024, controller.signal))).rejects.toThrow('interrupted replay');
			expect((await jobs.readJob('sync-mail:42'))?.checkpoint).toEqual(prior);
			expect(await store.getMessage('3')).not.toBeNull();
			await vi.advanceTimersByTimeAsync(60_001);
			expect((await load()).kind).toBe('partial');
			expect(await store.getMessage('3')).toBeNull();
		} finally {
			pending.mockRestore();
			commit.mockRestore();
		}
	});
});
