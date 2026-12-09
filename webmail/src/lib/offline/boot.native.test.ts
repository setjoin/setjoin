import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, expect, it, vi } from 'vitest';
import * as jmap from '$lib/jmap/client';
import type { NativeBatchStatement } from '$lib/native/types';
import { jmapSession } from '$lib/stores/session';
import { SyncCoordinator } from '$lib/sync/core/coordinator';
import type { Email, JmapSession } from '$lib/types/jmap';
import { refreshOfflineMail, registerOfflineMail } from './boot';
import { e5ui } from './e5ui.svelte';
import { MAIL_MIGRATION_MANIFEST } from './migrations';
import { offline } from './state.svelte';

afterEach(() => {
	jmapSession.set(null);
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

it('registers the native primary account, applies only admitted work, and releases its focus listener on logout', async () => {
	const sqlite = new DatabaseSync(':memory:');
	for (const step of MAIL_MIGRATION_MANIFEST.steps) for (const sql of step.statements) sqlite.exec(sql);
	const db = {
		isOpen: async () => true, migrateStore: async () => ({version: 2}),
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
	vi.stubGlobal('setjoinNative', { version: 1, capabilities: ['mailDb'], db, recoveryBlob: {},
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
		state: '31', list: ids?.length ? [{ id: 'e1', threadId: 't1', keywords: {}, mailboxIds: {}, hasAttachment: true,
			receivedAt: new Date().toISOString(), subject: 'from scoped page' } as Email] : [],
	}));
	const query = vi.spyOn(jmap, 'emailQuery').mockResolvedValue({ ids: ['e1'] });
	const coordinator = new SyncCoordinator();
	const dispose = registerOfflineMail(coordinator, session);
	try {
		expect(dispose).toBeTypeOf('function');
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
			await coordinator.flush();
			expect(query).toHaveBeenCalledTimes(2);
			expect(get).toHaveBeenCalledWith(['e1'], ['id', 'attachments'], expect.any(AbortSignal), {accountId: '42', errorPolicy: 'throw'});
			changes.mockRejectedValueOnce(new Error('temporarily unavailable'));
			expect(await refreshOfflineMail()).toBe(false);
			expect(offline.syncError).toBe('temporarily unavailable');
		} finally { unregister?.(); }
	} finally { coordinator.dispose(); sqlite.close(); }
});
