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
