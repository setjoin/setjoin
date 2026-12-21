// #756. Public login discovery → coordinator → persistent v3 cursor.
// The bridge is intentionally too narrow for personal conflict recovery.
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { get } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { NativeBatchStatement } from '$lib/native/types';
import type { JmapSession } from '$lib/types/jmap';
import { MAIL_MIGRATION_MANIFEST } from './migrations';
import { SyncCoordinator } from '$lib/sync/core/coordinator';

const jobId = 'sync-mail:42';
const initial = 'days:30:delta:state:10';
const next = 'days:30:delta:state:11';

function discovery() {
	return {
		apiUrl: '/jmap',
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '42' },
		accounts: { '42': { isPersonal: true } },
		effectiveCapabilities: {
			apps: { mail: true }, features: {},
			offline: {
				allowed: true, approvalState: 'approved', maxOfflineDays: 30,
				syncQoS: {
					schemaVersion: 1, backgroundAllowed: true,
					requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'never' },
					effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' }
				}
			}
		}
	};
}

const cleanups: Array<() => void> = [];
afterEach(() => {
	for (const dispose of cleanups.splice(0).reverse()) dispose();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	vi.doUnmock('$lib/jmap/websocket');
	vi.doUnmock('$lib/http');
	vi.resetModules();
});

async function setup(accountType?: 'member') {
	const sqlite = new DatabaseSync(':memory:');
	cleanups.push(() => sqlite.close());
	for (const step of MAIL_MIGRATION_MANIFEST.steps) for (const sql of step.statements) sqlite.exec(sql);
	const db = {
		isOpen: vi.fn(async () => true), open: vi.fn(), wipe: vi.fn(async () => {}),
		migrateStore: vi.fn(async () => ({ version: 3 })),
		query: vi.fn(async (_app: string, sql: string, params: SQLInputValue[] = []) =>
			sqlite.prepare(sql).all(...params)),
		transactionBatch: vi.fn(async (_app: string, statements: NativeBatchStatement[]) => {
			sqlite.exec('BEGIN');
			try {
				let count = 0;
				for (const row of statements) {
					count += Number(sqlite.prepare(row.sql).run(...(row.params ?? []) as SQLInputValue[]).changes);
				}
				sqlite.exec('COMMIT');
				return count;
			} catch (error) {
				sqlite.exec('ROLLBACK');
				throw error;
			}
		})
	};
	const cost = vi.fn(async () => 'metered');
	const host = { version: 2, capabilities: ['mailDb'], db, networkCost: cost };
	vi.stubGlobal('location', new URL('https://inbox.example.test/apps'));
	vi.stubGlobal('setjoinNative', host);
	const request = vi.fn(async (_path: string) => Response.json(discovery()));
	const caps = new Set<() => void>();
	const reconnects = new Set<() => void>();
	vi.doMock('$lib/http', async () => ({
		...await vi.importActual<typeof import('$lib/http')>('$lib/http'), httpRequest: request
	}));
	vi.doMock('$lib/jmap/websocket', () => ({
		subscribeControl: (name: string, fn: () => void) => {
			expect(name).toBe('capsChanged');
			caps.add(fn);
			return () => caps.delete(fn);
		},
		subscribeReconnect: (fn: () => void) => {
			reconnects.add(fn);
			return () => reconnects.delete(fn);
		}
	}));
	const accounts = await import('./personalSession');
	const session = await import('$lib/stores/session');
	const { installMetadataSync } = await import('./metadataSync');
	const { createDurableJobPersistence } = await import('./jobStore');
	const { offline } = await import('./state.svelte');
	const { e5ui } = await import('./e5ui.svelte');
	const { refreshOfflineMail } = await import('./boot');
	const jmap = await import('$lib/jmap/client');
	const changes = vi.spyOn(jmap, 'emailChanges').mockResolvedValue({
		newState: '11', created: [], updated: [], destroyed: [], hasMoreChanges: false,
	});
	const jobs = createDurableJobPersistence(db as unknown as import('$lib/native/types').OfflineDbBridge);
	await jobs.enqueueJob({
		jobId, accountId: '42', coalescingKey: jobId, triggerGeneration: 1,
		state: 'queued', workClass: 'background', stepKind: 'delta', checkpoint: { version: 1, cursor: initial },
		attempts: 0, queuedAtUtcMs: Date.now(), retryAtUtcMs: null, leaseOwner: null, leaseExpiresAtMs: null,
		deadlineUtc: new Date(Date.now() + 86_400_000).toISOString()
	});
	db.transactionBatch.mockClear();
	const coordinator = new SyncCoordinator();
	cleanups.push(() => coordinator.dispose());
	const registered = vi.spyOn(coordinator, 'register');
	const user = { email: 'member@example.test', userId: 7, accountType, hasMailbox: true };
	accounts.updateMailIdentity(user, true, false);
	cleanups.push(accounts.endMailLogin);
	const mount = () => {
		const dispose = installMetadataSync(coordinator);
		cleanups.push(dispose);
		return dispose;
	};
	const cursor = async () => (await jobs.readJob(jobId))?.checkpoint?.cursor;
	const publish = async () => {
		await session.loadSessionStore();
		await coordinator.flush();
	};
	const emit = (event: 'caps' | 'reconnect') => {
		const listeners = event === 'caps' ? caps : reconnects;
		expect(listeners.size).toBe(1);
		for (const handler of listeners) handler();
	};
	return { accounts, user, session, host, offline, e5ui, refreshOfflineMail, coordinator,
		db, cost, registered, changes, request, cursor, mount, publish, emit };
}

describe('cost-aware cache on a metadata-only desktop', () => {
	it.each([undefined, 'member'] as const)('resumes one cursor but never grants issue controls (profile %s)', async type => {
		const f = await setup(type);
		const unmount = f.mount();
		await f.publish();
		expect(f.registered).toHaveBeenCalledOnce();
		expect(f.cost).toHaveBeenCalled();
		expect(f.changes).not.toHaveBeenCalled();
		expect(await f.cursor()).toBe(initial);
		f.cost.mockResolvedValue('unmetered');
		window.dispatchEvent(new Event('focus'));
		await f.coordinator.flush();
		expect(f.changes).toHaveBeenCalledExactlyOnceWith('10', 64, expect.any(AbortSignal), {
			accountId: '42', errorPolicy: 'throw', stillCurrent: expect.any(Function)
		});
		expect(await f.cursor()).toBe(next);
		expect(f.db.migrateStore).toHaveBeenCalledWith('mail', 3);
		expect(f.db.open).not.toHaveBeenCalled();
		expect(get(f.accounts.personalLease)).toBeNull();
		expect(f.accounts.hasMailMember()).toBe(false);
		expect(f.offline.controlsActive).toBe(false);
		expect(f.offline.featureEnabled).toBe(false);
		expect(f.e5ui.active).toBe(false);
		expect(await f.refreshOfflineMail()).toBe(false);
		unmount();
		expect(f.coordinator.getAttachedScopes()).toEqual([]);
	});

	it.each(['caps', 'reconnect'] as const)('detaches synchronously and never trusts the retained UI after a failed %s refresh', async event => {
		const f = await setup();
		await f.publish();
		const stop = f.mount();
		await f.coordinator.flush();
		expect(f.registered).toHaveBeenCalledOnce();
		const stale = get(f.session.jmapSession);
		f.request.mockRejectedValueOnce(new Error('unavailable'));
		f.emit(event);
		expect(f.coordinator.getAttachedScopes()).toEqual([]);
		await vi.waitFor(() => expect(f.request).toHaveBeenCalledTimes(2));
		stop();
		f.mount();
		expect(get(f.session.jmapSession)).toBe(stale);
		expect(f.registered).toHaveBeenCalledOnce();
		expect(f.coordinator.getAttachedScopes()).toEqual([]);
		f.emit(event);
		await vi.waitFor(() => expect(f.registered).toHaveBeenCalledTimes(2));
		await f.coordinator.flush();
		expect(f.coordinator.getAttachedScopes()).toHaveLength(1);
	});

	it('retires the original cache listener across same-tick policy loss and readmission', async () => {
		const f = await setup('member');
		const off = f.mount();
		await f.publish();
		const prior = get(f.session.metadataSession)!;
		const live = f.accounts.captureMailLogin();
		f.accounts.revokeMailPolicy();
		expect(f.coordinator.getAttachedScopes()).toEqual([]);
		expect(get(f.session.metadataSession)).toBeNull();
		f.accounts.updateMailIdentity(f.user, true, false);
		expect(live()).toBe(true);
		expect(prior.current()).toBe(false);
		f.emit('caps');
		f.emit('reconnect');
		await f.coordinator.flush();
		expect(f.request).toHaveBeenCalledOnce();
		expect(f.registered).toHaveBeenCalledOnce();
		off();
		f.mount();
		await f.publish();
		expect(f.request).toHaveBeenCalledTimes(2);
		expect(f.registered).toHaveBeenCalledTimes(2);
		expect(get(f.session.metadataSession)).not.toBe(prior);
	});

	it('preserves the coordinator purge without reviving the revoked proof on remount', async () => {
		const f = await setup('member');
		const stop = f.mount();
		await f.publish();
		await f.coordinator.handleScopeRevoked({ scopeKind: 'mailbox', scopeId: 'other' });
		expect(f.db.wipe).not.toHaveBeenCalled();
		await f.coordinator.handleScopeRevoked({ scopeKind: 'mailbox', scopeId: '42' });
		expect(f.db.wipe).toHaveBeenCalledExactlyOnceWith('mail');
		stop();
		f.mount();
		expect(f.registered).toHaveBeenCalledOnce();
		expect(f.coordinator.getAttachedScopes()).toEqual([]);
	});

	it('rejects a late scope purge from the previous login', async () => {
		const f = await setup();
		f.mount();
		await f.publish();
		const pending = f.coordinator.handleScopeRevoked({ scopeKind: 'mailbox', scopeId: '42' });
		f.accounts.updateMailIdentity({ ...f.user, userId: 92 }, true, false);
		await pending;
		expect(f.db.wipe).not.toHaveBeenCalled();
	});

	it('does not send after the login changes while waiting for an unmetered link', async () => {
		const f = await setup();
		f.cost.mockImplementationOnce(async () => {
			f.accounts.endMailLogin();
			return 'unmetered';
		});
		f.mount();
		await f.publish();
		expect(f.changes).not.toHaveBeenCalled();
		expect(f.db.transactionBatch).not.toHaveBeenCalled();
		expect(f.coordinator.getAttachedScopes()).toEqual([]);
		expect(await f.cursor()).toBe(initial);
	});

	it('defers a closed store without cost, opening, migration or profile traffic', async () => {
		const f = await setup('member');
		f.db.isOpen.mockResolvedValue(false);
		f.mount();
		await f.publish();
		expect(f.db.isOpen).toHaveBeenCalled();
		expect(f.db.open).not.toHaveBeenCalled();
		expect(f.db.migrateStore).not.toHaveBeenCalled();
		expect(f.request.mock.calls.map(a => a[0])).toEqual(['/.well-known/jmap']);
		expect(f.changes).not.toHaveBeenCalled();
		expect(f.cost).not.toHaveBeenCalled();
		expect(f.db.transactionBatch).not.toHaveBeenCalled();
		expect(await f.cursor()).toBe(initial);
	});

	it('cannot reopen a store that closes while observing link cost', async () => {
		const f = await setup();
		f.cost.mockImplementationOnce(async () => {
			f.db.isOpen.mockResolvedValue(false);
			return 'unmetered';
		});
		f.mount();
		await f.publish();
		expect(f.cost).toHaveBeenCalledOnce();
		expect(f.db.open).not.toHaveBeenCalled();
		expect(f.request.mock.calls.map(a => a[0])).toEqual(['/.well-known/jmap']);
		expect(f.changes).not.toHaveBeenCalled();
		expect(f.db.transactionBatch).not.toHaveBeenCalled();
		expect(await f.cursor()).toBe(initial);
	});

	it.each(['account', 'credential', 'bridge', 'session', 'policy'] as const)(
		'keeps the prior checkpoint if the %s changes as the network response arrives', async event => {
			const f = await setup();
			f.cost.mockResolvedValue('unmetered');
			f.changes.mockImplementationOnce(async () => {
				if (event === 'account') f.accounts.updateMailIdentity({ ...f.user, userId: 9 }, true, false);
				if (event === 'credential') f.accounts.rotateMailCredentials();
				if (event === 'bridge') f.host.capabilities.push('vault');
				if (event === 'session') f.session.jmapSession.set(discovery() as unknown as JmapSession);
				if (event === 'policy') get(f.session.jmapSession)!.effectiveCapabilities!.apps.mail = false;
				return { newState: '11', created: [], updated: [], destroyed: [], hasMoreChanges: false };
			});
			f.mount();
			await f.publish();
			expect(f.changes).toHaveBeenCalledOnce();
			expect(await f.cursor()).toBe(initial);
			expect(f.db.wipe).not.toHaveBeenCalled();
			expect(get(f.accounts.personalLease)).toBeNull();
		}
	);
});
