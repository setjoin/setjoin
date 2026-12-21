import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { NativeBatchStatement } from '$lib/native/types';

// Match the limited bridge in e2e/offline-policy.spec.ts. No open/exec or
// privileged surface is required to resume an existing metadata cursor.
function install(origin = 'https://mail.example.test/apps') {
	const db = {
		isOpen: vi.fn(async () => true),
		migrateStore: vi.fn(async (_app: string, target: number) => ({ version: target })),
		query: vi.fn(async (_app: string, sql: string): Promise<unknown[]> =>
			sql.includes('WHERE job_id = ?') ? [{
				job_id: 'sync-mail:42', account_id: '42', coalescing_key: 'sync-mail:42',
				trigger_generation: 1, state: 'queued', work_class: 'background',
				checkpoint_version: 1, checkpoint_cursor: 'days:30:delta:state:10',
				step_kind: 'delta', attempts: 0
			}] : []),
		transactionBatch: vi.fn(async (_app: string, _statements: NativeBatchStatement[]) => 1)
	};
	const host = {
		version: 2, capabilities: ['mailDb'], db,
		deviceProof: vi.fn(), secureStore: { get: vi.fn() },
		networkCost: vi.fn(async () => 'metered')
	};
	vi.stubGlobal('setjoinNative', host);
	vi.stubGlobal('location', new URL(origin));
	return host;
}

const identity = {
	jobId: 'sync-mail:42', accountId: '42', generation: 1,
	fence: { owner: 'page', leaseExpiresAtMs: 5000 }, nowUtcMs: 1000
};
const checkpoint = { version: 1, cursor: 'days:30:delta:state:11' } as const;

beforeEach(() => {
	vi.resetModules();
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('metadata-only host selection', () => {
	it('does not enroll a bridge injected after startup', async () => {
		vi.stubGlobal('setjoinNative', undefined);
		const m = await import('./metadataBridge');
		install();
		expect(m.metadataOnlyHost).toBe(false);
		expect(m.metadataHostCurrent()).toBe(false);
		expect(() => m.createMetadataAccess(() => true)).toThrow();
	});

	it.each(['vault', 'attachmentTransfer', 'attachmentCache'])(
		'refuses a declared or supplied %s even after it disappears', async (privilege) => {
			const host = install();
			host.capabilities.push(privilege);
			const declared = await import('./metadataBridge');
			host.capabilities.pop();
			expect(declared.metadataOnlyHost).toBe(false);
			expect(declared.metadataHostCurrent()).toBe(false);

			vi.resetModules();
			const context = vi.fn();
			Object.assign(host, { [privilege]: { context } });
			const supplied = await import('./metadataBridge');
			Reflect.deleteProperty(host, privilege);
			expect(supplied.metadataOnlyHost).toBe(false);
			expect(supplied.metadataHostCurrent()).toBe(false);
			expect(context).not.toHaveBeenCalled();
			expect(host.db.isOpen).not.toHaveBeenCalled();
		}
	);

	it.each(['isOpen', 'query', 'migrateStore', 'transactionBatch', 'networkCost', 'mailDb', 'version'])(
		'requires %s on the original bridge', async (entry) => {
			const host = install();
			if (entry === 'mailDb') host.capabilities.length = 0;
			else if (entry === 'version') host.version = 1;
			else Reflect.deleteProperty(entry === 'networkCost' ? host : host.db, entry);
			const m = await import('./metadataBridge');
			expect(m.metadataOnlyHost).toBe(false);
			expect(m.metadataHostCurrent()).toBe(false);
		}
	);

	it.each([
		'file:///app/index.html',
		'http://public.example.test',
		Object.assign(new URL('https://mail.example.test/'), { username: 'user' }).href
	])(
		'refuses unsafe page %#', async (origin) => {
			install(origin);
			const m = await import('./metadataBridge');
			expect(m.metadataOnlyHost).toBe(false);
		}
	);

	it.each(['https://mail.example.test', 'http://127.0.0.1:4173', 'http://localhost:5173'])(
		'uses the original open v3 bridge on %s', async (origin) => {
			const host = install(origin);
			const m = await import('./metadataBridge');
			expect(m.metadataOnlyHost).toBe(true);
			expect(m.metadataHostCurrent()).toBe(true);
			const access = m.createMetadataAccess(() => true);
			const fence = vi.fn();
			expect(await access.initIfOpen(fence)).toBe(true);
			expect(host.db.migrateStore).toHaveBeenCalledExactlyOnceWith('mail', 3);
			expect(await access.networkCost()).toBe('metered');
			host.networkCost.mockResolvedValue('unmetered');
			expect(await access.networkCost()).toBe('unmetered');
			const job = await access.jobs.readJob(identity.jobId);
			expect(job?.checkpoint?.cursor).toBe('days:30:delta:state:10');
			expect(await access.store.commitMailPage!([], identity, checkpoint)).toEqual({ kind: 'committed' });
			const [app, statements] = host.db.transactionBatch.mock.calls[0];
			expect(app).toBe('mail');
			expect(statements).toHaveLength(1);
			expect(statements[0].sql).toContain('SET checkpoint_version');
			// The receipt must bind both the update target and the owner of the live lease.
			expect(statements[0].sql).toContain('WHERE job_id = ? AND EXISTS');
			expect(statements[0].params).toEqual([
				1, checkpoint.cursor, identity.jobId, identity.jobId, '42', 1, 'page', 5000, 1000,
			]);
			expect(fence).toHaveBeenCalled();
			expect(fetch).not.toHaveBeenCalled();
			expect(host.deviceProof).not.toHaveBeenCalled();
			expect(host.secureStore.get).not.toHaveBeenCalled();
		}
	);
});

describe('closed stores and ownership changes', () => {
	// The #756 bridge contract binds both the authorized function and its
	// receiver. Method discovery and dispatch must not be separate lookups.
	it('uses the authorized query on its original receiver even with a volatile accessor', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		const original = host.db.query;
		const substitute = vi.fn(async (_app: string, _sql: string): Promise<unknown[]> => []);
		let advertised = original;
		const access = createMetadataAccess(() => {
			// Every authority check sees the original entry. A fresh lookup
			// outside the check would obtain a different implementation.
			advertised = original;
			return true;
		});
		Object.defineProperty(host.db, 'query', {
			get() {
				const entry = advertised;
				advertised = substitute;
				return entry;
			}
		});
		const job = await access.jobs.readJob(identity.jobId);
		expect(substitute).not.toHaveBeenCalled();
		expect(original).toHaveBeenCalledOnce();
		expect(original.mock.contexts[0]).toBe(host.db);
		expect(job?.checkpoint?.cursor).toBe('days:30:delta:state:10');
	});

	it('refuses a query replacement while the open check is pending', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		const access = createMetadataAccess(() => true);
		const original = host.db.query;
		const ready = Promise.withResolvers<boolean>();
		host.db.isOpen.mockReturnValueOnce(ready.promise);
		const read = access.jobs.readJob(identity.jobId);
		await vi.waitFor(() => expect(host.db.isOpen).toHaveBeenCalled());
		host.db.query = vi.fn(async (_app: string, _sql: string): Promise<unknown[]> => []);
		ready.resolve(true);
		await expect(read).rejects.toThrow();
		expect(original).not.toHaveBeenCalled();
		expect(host.db.query).not.toHaveBeenCalled();
	});
	it('never opens, probes crypto, observes cost or writes when initially closed', async () => {
		const host = install();
		const open = vi.fn();
		Object.assign(host.db, { open });
		host.db.isOpen.mockResolvedValue(false);
		const { createMetadataAccess } = await import('./metadataBridge');
		const access = createMetadataAccess(() => true);
		expect(await access.store.isOpen()).toBe(false);
		expect(await access.initIfOpen(vi.fn())).toBe(false);
		expect(await access.networkCost()).toBe('unknown');
		await expect(access.store.init()).rejects.toThrow();
		await expect(access.jobs.readJob(identity.jobId)).rejects.toThrow();
		await expect(access.store.commitMailPage!([], identity, checkpoint)).rejects.toThrow();
		expect(open).not.toHaveBeenCalled();
		expect(fetch).not.toHaveBeenCalled();
		expect(host.networkCost).not.toHaveBeenCalled();
		expect(host.db.migrateStore).not.toHaveBeenCalled();
		expect(host.db.query).not.toHaveBeenCalled();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
	});

	it('cleanly defers a close between a successful probe and initialization', async () => {
		const host = install();
		const open = vi.fn();
		Object.assign(host.db, { open });
		const { createMetadataAccess } = await import('./metadataBridge');
		const access = createMetadataAccess(() => true);
		expect(await access.store.isOpen()).toBe(true);
		host.db.isOpen.mockResolvedValue(false);
		expect(await access.initIfOpen(vi.fn())).toBe(false);
		await expect(access.store.init()).rejects.toThrow();
		expect(host.db.migrateStore).not.toHaveBeenCalled();
		expect(host.networkCost).not.toHaveBeenCalled();
		expect(fetch).not.toHaveBeenCalled();
		expect(open).not.toHaveBeenCalled();
	});

	it('does not give the metadata adapter personal, raw mutation or purge authority', async () => {
		const host = install();
		const exec = vi.fn();
		const wipe = vi.fn();
		Object.assign(host.db, { exec, wipe });
		const { createMetadataAccess } = await import('./metadataBridge');
		const access = createMetadataAccess(() => true);
		expect(access).not.toHaveProperty('db');
		expect(access.store.personalQueue).toBeUndefined();
		await expect(access.store.wipe()).rejects.toThrow();
		await expect(access.jobs.cancelAccountJobs('42', 1000)).rejects.toThrow();
		await expect(access.jobs.purgeTerminalBefore(1000)).rejects.toThrow();
		await expect(access.store.enqueueOptimisticEdit('1', {}, { type: 'edit', payload: {} })).rejects.toThrow();
		await expect(access.store.listSyncIssues()).rejects.toThrow();
		await expect(access.store.listPendingOps()).rejects.toThrow();
		await expect(access.store.ackOp(1)).rejects.toThrow();
		await expect(access.store.setMeta('x', 'y')).rejects.toThrow();
		expect(exec).not.toHaveBeenCalled();
		expect(wipe).not.toHaveBeenCalled();
		expect(host.db.query).not.toHaveBeenCalled();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
	});

	it('keeps legacy F2 IDs while refusing a personal or ambiguous outbox scan', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		const { store } = createMetadataAccess(() => true);
		const text = (s: string) => Buffer.from(s).toString('hex').toUpperCase();
		const payload = { id: 'message-7', patch: {}, acct: null };
		const row = {
			id: 1, type: text('emailSetUpdate'), status: text('pending'),
			payload: text(JSON.stringify(payload)), attempts: 0, last_error: '', created_at: 1
		};
		host.db.query.mockResolvedValueOnce([row]);
		expect(await store.pendingMessageIds()).toEqual(new Set(['message-7']));
		host.db.query.mockResolvedValueOnce([{ ...row, payload: text(JSON.stringify({
			...payload, _sjOwner: { v: 1, origin: 'https://mail.example.test', userId: 7, mailboxId: '42' }
		})) }]);
		await expect(store.pendingMessageIds()).rejects.toThrow();
		host.db.query.mockResolvedValueOnce([{ ...row, payload: null }]);
		await expect(store.pendingMessageIds()).rejects.toThrow();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
	});

	it('permanently rejects in-place capability drift even if restored', async () => {
		const host = install();
		const m = await import('./metadataBridge');
		const access = m.createMetadataAccess(() => true);
		host.capabilities.push('vault');
		expect(m.metadataHostCurrent()).toBe(false);
		host.capabilities.pop();
		expect(m.metadataOnlyHost).toBe(true);
		expect(m.metadataHostCurrent()).toBe(false);
		await expect(access.networkCost()).rejects.toThrow();
		expect(host.networkCost).not.toHaveBeenCalled();
		expect(host.db.isOpen).not.toHaveBeenCalled();
	});

	it.each(['host', 'db', 'query', 'batch', 'cost', 'open', 'vault', 'origin'])(
		'rejects retained operations after %s replacement', async (change) => {
			const host = install();
			const { createMetadataAccess, metadataHostCurrent } = await import('./metadataBridge');
			const access = createMetadataAccess(() => true);
			switch (change) {
				case 'host': vi.stubGlobal('setjoinNative', { ...host }); break;
				case 'db': host.db = { ...host.db }; break;
				case 'query':
					host.db.query = vi.fn(async (_app: string, _sql: string): Promise<unknown[]> => []);
					break;
				case 'batch':
					host.db.transactionBatch = vi.fn(async (_app: string, _batch: NativeBatchStatement[]) => 1);
					break;
				case 'cost': host.networkCost = vi.fn(async () => 'unmetered'); break;
				case 'open': Object.assign(host.db, { open: vi.fn() }); break;
				case 'vault': Object.assign(host, { vault: {} }); break;
				case 'origin': vi.stubGlobal('location', new URL('https://other.example.test')); break;
			}
			await expect(access.jobs.readJob(identity.jobId)).rejects.toThrow();
			expect(metadataHostCurrent()).toBe(false);
			expect(host.db.query).not.toHaveBeenCalled();
		}
	);

	it('checks the migration fence after waiting and refuses a mismatched version', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		const access = createMetadataAccess(() => true);
		const open = Promise.withResolvers<boolean>();
		host.db.isOpen.mockReturnValueOnce(open.promise);
		let active = true;
		const init = access.initIfOpen(() => { if (!active) throw new Error('step canceled'); });
		active = false;
		open.resolve(true);
		await expect(init).rejects.toThrow('step canceled');
		expect(host.db.migrateStore).not.toHaveBeenCalled();
		host.db.migrateStore.mockResolvedValueOnce({ version: 2 });
		await expect(access.store.init()).rejects.toThrow();
		expect(fetch).not.toHaveBeenCalled();
	});

	it('does not advance the checkpoint when authority changes during the open probe', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		let active = true;
		const access = createMetadataAccess(() => active);
		const ready = Promise.withResolvers<boolean>();
		host.db.isOpen.mockReturnValueOnce(ready.promise);
		const commit = access.store.commitMailPage!([], identity, checkpoint);
		active = false;
		ready.resolve(true);
		await expect(commit).rejects.toThrow();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
	});

	it('rechecks job eligibility after a delayed open before claiming a lease', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		let observed = 1000;
		const access = createMetadataAccess(() => observed < identity.fence.leaseExpiresAtMs);
		host.db.isOpen.mockImplementationOnce(async () => {
			observed = identity.fence.leaseExpiresAtMs;
			return true;
		});
		await expect(access.jobs.claimLease(identity.jobId, 'page', 1000)).rejects.toThrow();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
	});

	it('rejects a closed store during migration without consulting a profile', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		const access = createMetadataAccess(() => true);
		host.db.migrateStore.mockImplementationOnce(async () => {
			host.db.isOpen.mockResolvedValue(false);
			return { version: 3 };
		});
		await expect(access.initIfOpen(vi.fn())).rejects.toThrow();
		expect(host.networkCost).not.toHaveBeenCalled();
		expect(host.db.query).not.toHaveBeenCalled();
		expect(host.db.transactionBatch).not.toHaveBeenCalled();
		expect(fetch).not.toHaveBeenCalled();
	});

	it('rejects late reads, costs and issued writes without pretending to roll back IPC', async () => {
		const host = install();
		const { createMetadataAccess } = await import('./metadataBridge');
		let current = true;
		const access = createMetadataAccess(() => current);
		host.db.query.mockImplementationOnce(async () => { current = false; return []; });
		await expect(access.jobs.readJob(identity.jobId)).rejects.toThrow();
		current = true;
		host.networkCost.mockImplementationOnce(async () => {
			host.db.isOpen.mockResolvedValue(false);
			return 'unmetered';
		});
		await expect(access.networkCost()).rejects.toThrow();
		host.db.isOpen.mockResolvedValue(true);
		host.db.transactionBatch.mockImplementationOnce(async () => { current = false; return 1; });
		await expect(access.store.commitMailPage!([], identity, checkpoint)).rejects.toThrow();
		expect(host.db.transactionBatch).toHaveBeenCalledOnce();
	});
});
