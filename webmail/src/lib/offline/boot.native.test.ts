import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, expect, it, vi } from 'vitest';
import * as jmap from '$lib/jmap/client';
import type { NativeBatchStatement } from '$lib/native/types';
import { jmapSession } from '$lib/stores/session';
import { SyncCoordinator } from '$lib/sync/core/coordinator';
import type { Email, JmapSession } from '$lib/types/jmap';
import { refreshOfflineMail, registerOfflineMail } from './boot';
import { cacheActivity } from './cacheActivity.svelte';
import { MAIL_MIGRATION_MANIFEST } from './migrations';
import { offline } from './state.svelte';

// Observe the real module's first evaluation, including an accidental eager
// import from boot. Keep every controller and its shared state intact.
const uiLoaded = vi.hoisted(() => vi.fn());
vi.mock('./e5ui.svelte', async (importOriginal) => {
	const ui = await importOriginal<typeof import('./e5ui.svelte')>();
	uiLoaded(ui.e5ui.active);
	return ui;
});

afterEach(() => {
	jmapSession.set(null);
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

it('registers the native primary account, applies only admitted work, and releases its focus listener on logout', async () => {
	const sqlite = new DatabaseSync(':memory:');
	for (const step of MAIL_MIGRATION_MANIFEST.steps) for (const sql of step.statements) sqlite.exec(sql);
	const db = {
		isOpen: async () => true, migrateStore: async () => ({version: 3}),
		query: async (_key: string, sql: string, params: SQLInputValue[] = []) => sqlite.prepare(sql).all(...params),
		transactionBatch: async (_key: string, statements: NativeBatchStatement[]) => {
			sqlite.exec('BEGIN');
			try {
				let changed = 0;
				for (const {sql, params} of statements) changed += Number(sqlite.prepare(sql).run(...(params ?? []) as SQLInputValue[]).changes);
				sqlite.exec('COMMIT');
				return changed;
			} catch (error) { sqlite.exec('ROLLBACK'); throw error; }
		},
	};
	let cost = 'metered';
	const hash = 'a'.repeat(64);
	const stage = vi.fn(async (_id: string) => undefined);
	const commit = vi.fn(async () => 2);
	const offset = vi.fn(async () => commit.mock.calls.length ? null : 0);
	const context = vi.fn(async () => ({origin: 'https://enrolled.example', ath: 'fixture-digest'}));
	const wire = vi.fn();
	vi.stubGlobal('fetch', wire);
	vi.stubGlobal('location', new URL('file:///application/webmail/index.html'));
	vi.stubGlobal('setjoinNative', { version: 2, capabilities: ['mailDb','attachmentCache'], db,
		attachmentTransfer: { context, cancel: vi.fn() }, attachmentCache: { stage, commit, offset },
		networkCost: async () => cost });
	const session = {primaryAccounts: {'urn:ietf:params:jmap:mail': '42'}, accounts: {'1': {}, '42': {}},
		effectiveCapabilities: { offline: {
			allowed: true, approvalState: 'approved', maxOfflineDays: 30,
			syncQoS: {schemaVersion: 1, backgroundAllowed: false,
				requested: {backgroundSyncEnabled: false, automaticNetwork: 'any', attachmentPrefetch: 'never'},
				effective: {automaticNetwork: 'unmetered', attachmentPrefetch: 'never'}},
		}},
	} as unknown as JmapSession;
	jmapSession.set(session);
	offline.capsAllowed = true;
	const changes = vi.spyOn(jmap, 'emailChanges').mockResolvedValue({
		newState: '32', hasMoreChanges: false, created: [], updated: [], destroyed: [],
	});
	const get = vi.spyOn(jmap, 'emailGetWithState').mockImplementation(async ids => ({
		state: '31', list: ids?.length ? [{ id: 'e1', threadId: 't1', keywords: {}, mailboxIds: {}, hasAttachment: true, attachments: [{ blobId: hash, size: 2 }],
			receivedAt: new Date().toISOString(), subject: 'from scoped page' } as Email] : [],
	}));
	const query = vi.spyOn(jmap, 'emailQuery').mockResolvedValue({ ids: ['e1'] });
	const coordinator = new SyncCoordinator();
	expect(cacheActivity.active).toBe(false);
	const dispose = registerOfflineMail(coordinator, session);
	let e5ui: typeof import('./e5ui.svelte').e5ui;
	try {
		expect(dispose).toBeTypeOf('function');
		expect(cacheActivity.active).toBe(true);
		expect(uiLoaded).not.toHaveBeenCalled();
		e5ui = (await import('./e5ui.svelte')).e5ui;
		expect(uiLoaded).toHaveBeenCalledExactlyOnceWith(true);
		expect(e5ui.active).toBe(true);
		await coordinator.flush();
		expect(query).not.toHaveBeenCalled();
		expect(await refreshOfflineMail()).toBe(false);
		expect(query).not.toHaveBeenCalled();
		cost = 'unmetered';
		window.dispatchEvent(new Event('focus'));
		await coordinator.flush();
		expect(query).not.toHaveBeenCalled();
		expect(await refreshOfflineMail()).toBe(true);
		expect(query).toHaveBeenCalledWith(expect.objectContaining({ after: expect.any(String) }), expect.any(Array),
			64, 0, expect.any(AbortSignal), { accountId: '42', errorPolicy: 'throw' });
		expect(get).toHaveBeenCalledWith(['e1'], expect.any(Array), expect.any(AbortSignal), { accountId: '42', errorPolicy: 'throw' });
		expect(changes).toHaveBeenCalledWith('31', 63, expect.any(AbortSignal), { accountId: '42', errorPolicy: 'throw' });
		expect(sqlite.prepare('SELECT subject FROM messages WHERE id=?').get('e1')).toEqual({subject: 'from scoped page'});
		expect(sqlite.prepare('SELECT checkpoint_cursor FROM optional_jobs WHERE job_id=?').get('sync-mail:42'))
			.toEqual({checkpoint_cursor: 'days:30:delta:state:32'});
	} finally { dispose?.(); }
	try {
		expect(e5ui.active).toBe(false);
		expect(coordinator.getAttachedScopes()).toEqual([]);
		window.dispatchEvent(new Event('focus'));
		expect(await refreshOfflineMail()).toBe(false);
		await coordinator.flush();
		expect(changes).toHaveBeenCalledTimes(1);
		expect(stage).not.toHaveBeenCalled();

		// A device-bound settings acknowledgement re-registers the same mailbox
		// with automatic metadata and attachment discovery independently enabled.
		const updated = { ...session, effectiveCapabilities: { ...session.effectiveCapabilities, offline: {
			allowed: true, approvalState: 'approved', maxOfflineDays: 30, syncQoS: {
				schemaVersion: 1, backgroundAllowed: true,
				requested: {backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'always'},
				effective: {automaticNetwork: 'any', attachmentPrefetch: 'always'},
			},
		} } } as JmapSession;
		jmapSession.set(updated);
		changes.mockRejectedValueOnce(new jmap.JmapMethodError('cannotCalculateChanges'));
		const unregister = registerOfflineMail(coordinator, updated);
		try {
			expect(e5ui.active).toBe(true);
			dispose?.(); // A stale cleanup cannot clear the new registration.
			expect(e5ui.active).toBe(true);
			await coordinator.flush();
			expect(query).toHaveBeenCalledTimes(2);
			expect(get).toHaveBeenCalledWith(['e1'], ['id', 'attachments'], expect.any(AbortSignal), {accountId: '42', errorPolicy: 'throw'});
			expect(stage).toHaveBeenCalledExactlyOnceWith(expect.any(String), 'https://enrolled.example',
				{ accountId: '42', sha: hash, size: 2, start: 0, length: 2 }, undefined);
			expect(commit).toHaveBeenCalledExactlyOnceWith(stage.mock.calls[0][0]);
			expect(wire).not.toHaveBeenCalled();
			changes.mockRejectedValueOnce(new Error('temporarily unavailable'));
			expect(await refreshOfflineMail()).toBe(false);
			expect(offline.syncError).toBe('temporarily unavailable');
		} finally { unregister?.(); }
		expect(e5ui.active).toBe(false);

		// A current shell without the optional cache must still unregister
		// metadata sync on logout and release all attached scopes.
		vi.stubGlobal('setjoinNative', { version: 2, capabilities: ['mailDb'], db });
		const metadataOnly = registerOfflineMail(coordinator, updated);
		expect(metadataOnly).toBeTypeOf('function');
		metadataOnly?.();
		expect(coordinator.getAttachedScopes()).toEqual([]);
		expect(await refreshOfflineMail()).toBe(false);
	} finally { coordinator.dispose(); sqlite.close(); }
});
