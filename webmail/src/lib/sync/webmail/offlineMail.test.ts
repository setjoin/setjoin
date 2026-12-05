import { describe, expect, it, vi } from 'vitest';
import { createMemoryOfflineStore } from '$lib/native/testing/backgroundWorkHarness';
import { createMemoryJobPersistence } from '$lib/offline/jobStore';
import { SyncCoordinator } from '../core/coordinator';
import { createOfflineMailSyncAdapter } from './adapters/offlineMail';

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
