import { describe, expect, it, vi } from 'vitest';
import { createMemoryOfflineStore } from '$lib/native/testing/backgroundWorkHarness';
import { createMemoryJobPersistence } from '$lib/offline/jobStore';
import { SyncCoordinator, SyncFenceAbortedError } from '../core/coordinator';
import { createOfflineMailSyncAdapter, executeSecurityOfflineWipe } from './adapters/offlineMail';

it.each([
	{ deviceId: 7, own: '7e0' },
	{ deviceId: 7, own: '7.0000000000000001' },
	{ deviceId: 0, own: '' },
	{ deviceId: Number.MAX_SAFE_INTEGER + 1, own: '9007199254740993' },
])('rejects a lossy wipe target match between $deviceId and $own', async ({ deviceId, own }) => {
	const abortSyncCoordinator = vi.fn();
	const wipeDb = vi.fn();
	const logout = vi.fn();
	expect(await executeSecurityOfflineWipe({
		event: { deviceId }, readDeviceId: async () => own, abortSyncCoordinator, wipeDb, logout,
	})).toBe(false);
	expect(abortSyncCoordinator).not.toHaveBeenCalled();
	expect(wipeDb).not.toHaveBeenCalled();
	expect(logout).not.toHaveBeenCalled();
});

// ARCH-032: a revoked step must not issue new storage calls. A rejected
// cleanup can neither replace the original cancellation nor undo a checkpoint.
function mailboxStep(canReleaseLease?: () => boolean) {
	const store = createMemoryOfflineStore();
	const jobs = createMemoryJobPersistence();
	const controller = new AbortController();
	const expired = new SyncFenceAbortedError();
	let permitted = true;
	const revoke = () => { permitted = false; };
	const isCommitAllowed = () => permitted && !controller.signal.aborted;
	const isOpen = vi.spyOn(store, 'isOpen').mockImplementation(async () => {
		if (!isCommitAllowed()) throw new Error('metadata no longer available');
		return true;
	});
	const release = vi.spyOn(jobs, 'releaseLease');
	const committed = vi.fn();
	const failed = vi.fn();
	const maySync = vi.fn(async () => true);
	const emailGet = vi.fn(async () => ({ list: [], state: '31' }));
	const adapter = createOfflineMailSyncAdapter({
		mailboxScopeId: '42', store, jobs, maxOfflineDays: 30,
		initIfOpen: async () => true, maySync, canReleaseLease,
		onCommitted: committed, onFailure: failed,
		client: {
			emailGet, emailQuery: async () => ({ ids: [] }),
			emailChanges: async () => ({ newState: '32', hasMoreChanges: false, created: [], updated: [], destroyed: [] })
		}
	});
	const step = () => adapter.runDeltaStep({
		scope: adapter.scope, trigger: 'reconnect', signal: controller.signal,
		budget: { maxRecords: 64, maxBytes: 2 * 1024 * 1024, deadlineMonoMs: performance.now() + 5000 },
		fence: {
			sessionGeneration: 1, revocationEpoch: 0, isCommitAllowed,
			assertCommitAllowed() { if (!isCommitAllowed()) throw expired; }
		}
	});
	return { step, expired, controller, emailGet, revoke, isOpen, release, committed, failed, maySync, jobs,
		job: () => jobs.readJob('sync-mail:42') };
}

describe('mail page lease cleanup', () => {
	const checkpoint = { kind: 'deltaCatchup', cursor: 'days:30:delta:state:31' };

	it('does not probe the store after revocation during a policy check', async () => {
		const f = mailboxStep();
		f.maySync.mockImplementationOnce(async () => { f.revoke(); return false; });
		await expect(f.step()).rejects.toBe(f.expired);
		expect(f.isOpen).not.toHaveBeenCalled();
		expect(f.emailGet).not.toHaveBeenCalled();
	});

	it('does not read a checkpoint after cancellation during lease acquisition', async () => {
		const f = mailboxStep();
		const read = vi.spyOn(f.jobs, 'readJob');
		const claim = f.jobs.claimLease.bind(f.jobs);
		vi.spyOn(f.jobs, 'claimLease').mockImplementationOnce(async (...args) => {
			const lease = await claim(...args);
			read.mockClear();
			f.controller.abort();
			return lease;
		});
		await expect(f.step()).rejects.toBe(f.expired);
		expect(read).not.toHaveBeenCalled();
		expect(f.emailGet).not.toHaveBeenCalled();
		expect(f.release).not.toHaveBeenCalled();
		expect(f.failed).not.toHaveBeenCalled();
	});

	it.each(['abort', 'fence'])('preserves the original %s without probing a revoked store', async cause => {
		const f = mailboxStep();
		const aborted = new DOMException('interrupted', 'AbortError');
		f.emailGet.mockImplementationOnce(async () => {
			if (cause === 'abort') {
				f.controller.abort(aborted);
				throw aborted;
			}
			f.revoke();
			return { list: [], state: '31' };
		});
		await expect(f.step()).rejects.toBe(cause === 'abort' ? aborted : f.expired);
		expect(f.isOpen).not.toHaveBeenCalled();
		expect(f.release).not.toHaveBeenCalled();
		expect(f.failed).not.toHaveBeenCalled();
		expect((await f.job())?.checkpoint).toBeNull();
	});

	it('preserves a real checkpoint if the commit notification revokes the consumer', async () => {
		const f = mailboxStep();
		f.committed.mockImplementationOnce(f.revoke);
		await expect(f.step()).resolves.toMatchObject(checkpoint);
		expect((await f.job())?.checkpoint?.cursor).toBe(checkpoint.cursor);
		expect(f.isOpen).not.toHaveBeenCalled();
		expect(f.release).not.toHaveBeenCalled();
	});

	it.each(['open', 'rejected'])('stops cleanup on revocation while an %s probe settles', async outcome => {
		const f = mailboxStep();
		const probe = Promise.withResolvers<boolean>();
		f.isOpen.mockReturnValueOnce(probe.promise);
		const result = f.step();
		await vi.waitFor(() => expect(f.isOpen).toHaveBeenCalledOnce());
		expect(f.committed).toHaveBeenCalledOnce();
		f.revoke();
		if (outcome === 'open') probe.resolve(true);
		else probe.reject(new Error('metadata no longer available'));
		await expect(result).resolves.toMatchObject(checkpoint);
		expect(f.release).not.toHaveBeenCalled();
		expect((await f.job())?.checkpoint?.cursor).toBe(checkpoint.cursor);
	});

	it('stops before the store probe if metadata authority alone expires', async () => {
		let active = true;
		const f = mailboxStep(() => active);
		f.committed.mockImplementationOnce(() => { active = false; });
		await expect(f.step()).resolves.toMatchObject(checkpoint);
		expect(f.controller.signal.aborted).toBe(false);
		expect(f.isOpen).not.toHaveBeenCalled();
		expect(f.release).not.toHaveBeenCalled();
		expect((await f.job())?.checkpoint?.cursor).toBe(checkpoint.cursor);
	});

	it('releases the active lease after a committed step', async () => {
		const f = mailboxStep();
		await expect(f.step()).resolves.toMatchObject(checkpoint);
		expect(f.release).toHaveBeenCalledExactlyOnceWith('sync-mail:42', expect.any(String));
		expect((await f.job())?.leaseOwner).toBeNull();
	});

	it.each(['open', 'release'])('surfaces a genuine %s failure while still authorized', async stage => {
		const f = mailboxStep();
		const failure = new Error('storage unavailable');
		if (stage === 'open') f.isOpen.mockRejectedValueOnce(failure);
		else f.release.mockRejectedValueOnce(failure);
		await expect(f.step()).rejects.toBe(failure);
		expect(f.release).toHaveBeenCalledTimes(stage === 'open' ? 0 : 1);
		expect((await f.job())?.checkpoint?.cursor).toBe(checkpoint.cursor);
	});
});

describe('native mailbox pages', () => {
	it('does not acknowledge a wakeup before its real metadata page and checkpoint commit', async () => {
		const store = createMemoryOfflineStore();
		const jobs = createMemoryJobPersistence();
		const scope = { kind: 'mailbox' as const, id: '42' };
		const started = Promise.withResolvers<void>();
		const response = Promise.withResolvers<{ ids: string[] }>();
		const client = {
			emailQuery: vi.fn(async () => { started.resolve(); return response.promise; }),
			emailGet: vi.fn(async () => ({ list: [], state: '31' })),
			emailChanges: vi.fn(async () => ({ newState: '32', hasMoreChanges: false, created: [], updated: [], destroyed: [] })),
		};
		const adapter = createOfflineMailSyncAdapter({
			mailboxScopeId: '42', store, jobs, client, maxOfflineDays: 30, maySync: () => true,
		});
		const coordinator = new SyncCoordinator();
		coordinator.register(adapter);
		coordinator.handleWakeup({ scopeKind: 'mailbox', scopeId: '42', seq: 11 });
		await vi.waitFor(() => expect(client.emailQuery).toHaveBeenCalledOnce());
		await started.promise;
		expect(coordinator.getState(adapter.consumerId, scope)?.lastAppliedSeq).toBe(0);
		response.resolve({ ids: [] });
		await coordinator.flush();
		expect(coordinator.getState(adapter.consumerId, scope)?.lastAppliedSeq).toBe(11);
		expect(client.emailChanges).toHaveBeenCalledWith({ sinceState: '31', maxChanges: 64 }, expect.anything());
		coordinator.dispose();

		const reopened = new SyncCoordinator();
		reopened.register(createOfflineMailSyncAdapter({
			mailboxScopeId: '42', store, jobs, client, maxOfflineDays: 30, maySync: () => true,
		}));
		reopened.handleReconnect();
		await reopened.flush();
		expect(client.emailChanges).toHaveBeenLastCalledWith({ sinceState: '32', maxChanges: 64 }, expect.anything());
		expect(client.emailQuery).toHaveBeenCalledOnce();
		reopened.dispose();
	});
});

it('reopens a narrowed window, evicts aged mail, and refuses an expired delta on reconnect', async () => {
	const store = createMemoryOfflineStore();
	const jobs = createMemoryJobPersistence();
	const now = Date.now();
	const ages = new Map([['old', 14], ['aging', 6], ['current', 1]]);
	const date = vi.spyOn(Date, 'now').mockReturnValue(now);
	const email = (id: string) => ({
		id, threadId: id, receivedAt: new Date(now - ages.get(id)! * 86_400_000).toISOString(),
		subject: id, mailboxIds: {}, keywords: {},
	});
	const client = {
		emailQuery: vi.fn(async (filter: Record<string, unknown>) => ({
			ids: [...ages.keys()].filter(id => Date.parse(email(id).receivedAt) >= Date.parse(String(filter.after))),
		})),
		emailGet: vi.fn(async ({ ids }: { ids: string[] }) => ({ list: ids.map(email), state: '31' })),
		emailChanges: vi.fn(async () => ({ newState: '32', hasMoreChanges: false, created: [], updated: ['old'], destroyed: [] })),
	};
	const reopen = async (days: number) => {
		const coordinator = new SyncCoordinator();
		coordinator.register(createOfflineMailSyncAdapter({
			mailboxScopeId: '42', store, jobs, client, maxOfflineDays: days, maySync: () => true,
		}));
		coordinator.handleReconnect();
		await coordinator.flush();
		coordinator.dispose();
	};
	try {
		await reopen(30);
		expect(await store.getMessage('old')).not.toBeNull();
		await reopen(7);
		expect(await store.getMessage('old')).toBeNull();
		expect(await store.getMessage('aging')).not.toBeNull();
		expect(client.emailQuery).toHaveBeenCalledTimes(2);
		date.mockReturnValue(now + 2 * 86_400_000);
		await reopen(7);
		expect(await store.getMessage('aging')).toBeNull();
		expect(await store.getMessage('old')).toBeNull();
		expect(await store.getMessage('current')).not.toBeNull();
		expect(client.emailQuery).toHaveBeenCalledTimes(2);
	} finally { date.mockRestore(); }
});

it('admits one explicit refresh while reconnect and focus are disabled by the background preference', async () => {
	const store = createMemoryOfflineStore();
	const jobs = createMemoryJobPersistence();
	const client = {
		emailGet: vi.fn(async () => ({state: '3', list: []})),
		emailQuery: vi.fn(async () => ({ids: []})),
		emailChanges: vi.fn(async () => ({newState: '4', hasMoreChanges: false, created: [], updated: [], destroyed: []})),
	};
	const adapter = createOfflineMailSyncAdapter({
		mailboxScopeId: '7', store, jobs, client, maxOfflineDays: 30, maySync: userInitiated => userInitiated,
	});
	const coordinator = new SyncCoordinator();
	coordinator.register(adapter);
	coordinator.handleReconnect();
	await coordinator.flush();
	expect(client.emailChanges).not.toHaveBeenCalled();
	coordinator.trigger(adapter.scope, { consumerId: adapter.consumerId, userInitiated: true });
	await coordinator.flush();
	expect(client.emailChanges).toHaveBeenCalledWith({sinceState: '3', maxChanges: 64}, expect.anything());
	coordinator.trigger(adapter.scope);
	await coordinator.flush();
	expect(client.emailChanges).toHaveBeenCalledOnce();
	coordinator.dispose();
});
