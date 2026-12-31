import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, describe, it, expect, vi, beforeEach } from 'vitest';
import type { OfflineDbBridge } from '$lib/native/types';
import { MAIL_MIGRATION_MANIFEST, MAIL_SCHEMA_VERSION } from './migrations';
import { admitBatch, admitOrdinaryStatement, tokenizeStatement } from './nativeBatch';

vi.mock('$lib/jmap/client', () => ({
	emailQuery: vi.fn(),
	emailGet: vi.fn(),
	getAccountId: vi.fn(async () => null),
}));
vi.mock('./leader', () => ({ withSyncOwnership: (fn: () => Promise<unknown>) => fn() }));
vi.mock('./reconcile', () => ({ resolveId: vi.fn(async (id: string) => id) }));
vi.mock('$lib/offline/network', () => ({
	isOnline: vi.fn(() => true),
	onNetworkChange: vi.fn(() => () => {})
}));

const windowCutoff = '2026-05-24T00:00:00.000Z';

function mailDb(sqlite: DatabaseSync): Partial<OfflineDbBridge> {
	for (const step of MAIL_MIGRATION_MANIFEST.steps) for (const sql of step.statements) sqlite.exec(sql);
	sqlite.prepare('INSERT INTO meta_mail(key,value) VALUES (?,?)').run('schema_version', String(MAIL_SCHEMA_VERSION));

	function prepare(app: string, sql: string) {
		expect(app).toBe('mail');
		expect(admitOrdinaryStatement(sql).kind).toBe('ok');
		return sqlite.prepare(sql);
	}
	return {
		async isOpen(app) { expect(app).toBe('mail'); return true; },
		async migrateStore(app, version) {
			expect([app, version]).toEqual(['mail', MAIL_SCHEMA_VERSION]);
			return { version: MAIL_SCHEMA_VERSION };
		},
		async query<T>(app: string, sql: string, params: unknown[] = []) {
			return prepare(app, sql).all(...params as SQLInputValue[]) as T[];
		},
		async exec(app, sql, params = []) {
			return Number(prepare(app, sql).run(...params as SQLInputValue[]).changes);
		},
		async transactionBatch(app, statements, budget) {
			expect(app).toBe('mail');
			expect(budget).toEqual({ maxStatements: 64, maxParamBytes: 1_048_576 });
			expect(admitBatch('mail', app, budget, statements)).toMatchObject({ kind: 'admitted', statementCount: 4 });
			for (const { sql, params } of statements) {
				expect(tokenizeStatement(sql).leadingKeyword).toBe('delete');
				expect(params).toStrictEqual([Date.parse(windowCutoff)]);
			}
			sqlite.exec('BEGIN IMMEDIATE');
			try {
				let changed = 0;
				for (const { sql, params } of statements) {
					changed += Number(sqlite.prepare(sql).run(...params as SQLInputValue[]).changes);
				}
				sqlite.exec('COMMIT');
				return changed;
			} catch (error) {
				sqlite.exec('ROLLBACK');
				throw error;
			}
		}
	};
}

import { emailQuery, emailGet } from '$lib/jmap/client';

describe('windowed sync', () => {
	let sync: typeof import('./sync');
	let sqlite: DatabaseSync;
	afterEach(() => {
		vi.unstubAllGlobals();
		sqlite.close();
	});
	beforeEach(async () => {
		vi.resetModules();
		sqlite = new DatabaseSync(':memory:');
		vi.stubGlobal('setjoinNative', { version: 2, capabilities: ['mailDb'], db: mailDb(sqlite) });
		vi.mocked(emailQuery).mockResolvedValue({ ids: ['10'], total: 1 } as never);
		vi.mocked(emailGet).mockResolvedValue([
			{ id: '10', threadId: 't', mailboxIds: { Inbox: true }, keywords: { $seen: true }, receivedAt: '2026-06-20T00:00:00Z', hasAttachment: false, preview: 'p', subject: 'S', from: [{ email: 'a@x' }], to: [{ email: 'b@y' }] }
		] as never);
		sync = await import('./sync');
	});

	it('queries with the window cutoff and metadata props', async () => {
		await sync.syncWindow({ window: '30d', now: Date.parse('2026-06-23T00:00:00Z') });
		expect(emailGet).toHaveBeenCalledWith(['10'], sync.METADATA_PROPS, undefined);
		const filter = vi.mocked(emailQuery).mock.calls[0][0] as { after?: string };
		expect(filter.after).toBe(windowCutoff);
	});

	it('evicts rows older than the window', async () => {
		const store = (await import('./store')).getStore()!;
		const old = {
			id: 'old', threadId: 't', receivedAt: Date.parse(windowCutoff) - 1, flags: [], hasAttachment: false,
			cacheState: 'full' as const, syncedAt: 0, from: '', to: '', cc: '', bcc: '', subject: 'o', preview: '', tagIds: ['Inbox']
		};
		const boundary = { ...old, id: 'boundary', receivedAt: Date.parse(windowCutoff) };
		const children = [
			'SELECT id FROM bodies WHERE id = ?', 'SELECT id FROM messages_fts WHERE id = ?',
			'SELECT message_id FROM message_tags WHERE message_id = ?'
		].map(sql => sqlite.prepare(sql));
		for (const row of [old, boundary]) {
			await store.upsertMessage(row);
			sqlite.prepare('INSERT INTO bodies(id) VALUES (?)').run(row.id);
			expect(await store.getMessage(row.id)).toMatchObject(row);
			for (const query of children) expect(query.all(row.id)).toHaveLength(1);
		}
		const res = await sync.syncWindow({ window: '30d', now: Date.parse('2026-06-23T00:00:00Z') });
		expect(res!.evicted).toBe(1);
		expect(await store.getMessage('old')).toBeNull();
		expect(await store.getMessage('boundary')).toMatchObject(boundary);
		for (const query of children) {
			expect(query.all('old')).toHaveLength(0);
			expect(query.all('boundary')).toHaveLength(1);
		}
		expect(await store.getMessage('10')).toMatchObject({ id: '10', subject: 'S' });
	});

	it('F2 barrier: a mid-replay StateChange does not clobber an optimistic row', async () => {
		// '10' has an un-acked offline edit in the SQLCipher action_queue; the resync
		// returns a server delta for it. The barrier must SKIP it (no merge/upsert).
		const store = (await import('./store')).getStore()!;
		vi.spyOn(store, 'pendingMessageIds').mockResolvedValueOnce(new Set(['10']));
		const mergeSpy = vi.spyOn(store, 'mergeServerDelta');
		const upsertSpy = vi.spyOn(store, 'upsertMessage');
		await sync.syncWindow({ window: '30d', now: Date.parse('2026-06-23T00:00:00Z') });
		// id '10' is pending → neither merged nor upserted this pass (held behind
		// the drained-queue checkpoint; it resyncs after ack).
		expect(mergeSpy).not.toHaveBeenCalledWith('10', expect.anything(), expect.anything());
		expect(upsertSpy).not.toHaveBeenCalledWith(expect.objectContaining({ id: '10' }));
	});

	it('UI-UX-PRO-MAX: tallies auto-merged flag/keyword/mailbox conflicts and confirms once', async () => {
		// '10' is cached with an un-acked offline flag edit (dirtyFields includes 'flags');
		// the resync returns a server delta for it that mergeServerDelta auto-reconciles.
		const store = (await import('./store')).getStore()!;
		await store.upsertMessage({ id: '10', threadId: 't', receivedAt: Date.now(), flags: ['\\Seen'], hasAttachment: false, cacheState: 'full', syncedAt: 0, from: '', to: '', cc: '', bcc: '', subject: 'S', preview: '', tagIds: [], version: 1, dirtyFields: ['flags'] } as never);
		vi.spyOn(store, 'mergeServerDelta').mockResolvedValue('merged');
		const { offline } = await import('./state.svelte');
		const notifySpy = vi.spyOn(offline, 'notifyAutoMerged');
		const res = await sync.syncWindow({ window: '30d', now: Date.parse('2026-06-23T00:00:00Z') });
		expect(res!.autoMerged).toBe(1);
		// ONE aggregate confirmation, not per-item.
		expect(notifySpy).toHaveBeenCalledTimes(1);
		expect(notifySpy).toHaveBeenCalledWith(1);
	});

	it('UI-UX-PRO-MAX: no auto-merge confirmation when nothing was dirty (notify(0) is a no-op)', async () => {
		const { offline } = await import('./state.svelte');
		offline.autoMergedCount = 0;
		await sync.syncWindow({ window: '30d', now: Date.parse('2026-06-23T00:00:00Z') });
		// a clean pass (no dirty flag/keyword/mailbox edits) leaves autoMergedCount at 0.
		expect(offline.autoMergedCount).toBe(0);
	});

	it('Fix 1: invalidates the delta watermark (sets emailState="") so syncDelta re-anchors', async () => {
		// syncWindow uses a receivedAt epoch cursor; syncDelta uses a JMAP state token.
		// The two domains are incomparable — after a windowed resync, emailState must be
		// cleared so syncDelta never treats a receivedAt value as a valid sinceState.
		const store = (await import('./store')).getStore()!;
		await store.setMeta('emailState', 'prior');
		expect(await store.getMeta('emailState')).toBe('prior');
		const spy = vi.spyOn(store, 'setMeta');
		await sync.syncWindow({ window: '30d', now: Date.parse('2026-06-23T00:00:00Z') });
		expect(spy).toHaveBeenCalledWith('emailState', '');
		expect(await store.getMeta('emailState')).toBe('');
	});
});

// ── incremental delta apply (offline #3 §8.5) ────────────────────────────────

import { pendingMessageIds, syncDelta } from './sync';

function mockClient(pages: { newState: string; hasMoreChanges: boolean; created: string[]; updated: string[]; destroyed: string[] }[], getResult: { list: { id: string; subject?: string; receivedAt?: string; [k: string]: unknown }[]; state?: string }) {
	let i = 0;
	return {
		emailChanges: vi.fn(async () => pages[i++]),
		// state must be present: JmapClient.emailGet returns { list, state } per JMAP spec.
		emailGet: vi.fn(async () => ({ state: '0', ...getResult })),
	};
}

// A minimal OfflineStore stub exposing the #1a F1/F4 seam. mergeServerDelta is
// spied; getMeta/setMeta back emailState; deleteMessage evicts destroyed ids.
function storeStub(meta: Record<string, string> = { emailState: '3' }) {
	return {
		mergeServerDelta: vi.fn(async () => 'merged' as const),
		upsertMessage: vi.fn(async () => {}),
		deleteMessage: vi.fn(async () => {}),
		getMeta: vi.fn(async (k: string) => meta[k] ?? null),
		setMeta: vi.fn(async (k: string, v: string) => { meta[k] = v; }),
		pendingMessageIds: vi.fn(async () => new Set<string>()),
		_meta: meta,
	};
}

describe('incremental delta apply (F1 per-field merge)', () => {
	it('retains original and mapped IDs for adapters that only report raw pending IDs', async () => {
		const store = storeStub({ 'idmap:tmp_a': '11' });
		store.pendingMessageIds.mockResolvedValueOnce(new Set(['tmp_a', 'tmp_b', '12']));
		expect(await pendingMessageIds(store as never)).toEqual(new Set(['tmp_a', 'tmp_b', '11', '12']));
		expect(store.getMeta.mock.calls).toEqual([['idmap:tmp_a'], ['idmap:tmp_b']]);
		expect(store.setMeta).not.toHaveBeenCalled();
	});

	it('holds an incoming deletion and its checkpoint until the pending edit settles', async () => {
		const changes = { newState: '9', hasMoreChanges: false, created: [], updated: [], destroyed: ['10'] };
		const store = storeStub();
		const first = mockClient([changes], { list: [] });
		store.pendingMessageIds.mockResolvedValueOnce(new Set(['10']));
		await syncDelta(first as never, store as never);
		expect(store.deleteMessage).not.toHaveBeenCalled();
		expect(store._meta.emailState).toBe('3');
		expect(first.emailChanges).toHaveBeenCalledTimes(1);
		await syncDelta(mockClient([changes], { list: [] }) as never, store as never);
		expect(store.deleteMessage).toHaveBeenCalledExactlyOnceWith('10');
		expect(store._meta.emailState).toBe('9');
	});

	it('MERGES created/updated per-field (never whole-record), evicts destroyed, loops, stores newState', async () => {
		const client = mockClient([
			{ newState: '5', hasMoreChanges: true,  created: ['1'], updated: [], destroyed: ['9'] },
			{ newState: '7', hasMoreChanges: false, created: [],    updated: ['2'], destroyed: [] },
		], { list: [{ id: '1', subject: 'A', receivedAt: '2026-06-01T00:00:00Z' }, { id: '2', subject: 'B', receivedAt: '2026-06-02T00:00:00Z' }] });
		const store = storeStub();
		await syncDelta(client as never, store as never);
		expect(store.deleteMessage).toHaveBeenCalledWith('9');       // destroyed evicted
		// F1: per-field merge with the journal state_seq as the watermark, NOT a
		// whole-record put. The `changed` arg is a Partial<StoredMessage>, never the
		// raw email object, and serverVersion = Number(newState).
		expect(store.mergeServerDelta).toHaveBeenCalledWith('1', expect.objectContaining({ subject: 'A' }), 5);
		expect(store.mergeServerDelta).toHaveBeenCalledWith('2', expect.objectContaining({ subject: 'B' }), 7);
		expect(store._meta.emailState).toBe('7');                    // final newState
		expect(client.emailChanges).toHaveBeenCalledTimes(2);        // looped
	});

	it('F2: a delta for an id with an un-acked outbound op is held (not merged)', async () => {
		const client = mockClient(
			[{ newState: '5', hasMoreChanges: false, created: [], updated: ['10'], destroyed: [] }],
			{ list: [{ id: '10', subject: 'X', receivedAt: '2026-06-01T00:00:00Z' }] }
		);
		const store = storeStub();
		// F2: id '10' has an un-acked op in the SQLCipher action_queue — store.pendingMessageIds()
		// is the correct seam (covers native; was broken when syncDelta used getPendingActions only).
		store.pendingMessageIds.mockResolvedValueOnce(new Set(['10']));
		await syncDelta(client as never, store as never);
		expect(store.mergeServerDelta).not.toHaveBeenCalledWith('10', expect.anything(), expect.anything());
	});

	it('absent row → full upsert with the journal watermark', async () => {
		const client = mockClient(
			[{ newState: '9', hasMoreChanges: false, created: ['3'], updated: [], destroyed: [] }],
			{ list: [{ id: '3', subject: 'C', receivedAt: '2026-06-03T00:00:00Z' }] }
		);
		const store = storeStub();
		store.mergeServerDelta.mockResolvedValueOnce('absent' as never);
		await syncDelta(client as never, store as never);
		expect(store.upsertMessage).toHaveBeenCalledWith(expect.objectContaining({ id: '3', version: 9 }));
	});

	it('falls back to full resync on cannotCalculateChanges', async () => {
		const err = Object.assign(new Error('x'), { jmapType: 'cannotCalculateChanges' });
		const client = { emailChanges: vi.fn(async () => { throw err; }), emailGet: vi.fn(async () => ({ list: [], state: '42' })) };
		const store = storeStub();
		// syncWindow is the #1a full-resync fallback; spy on the module export.
		const syncMod = await import('./sync');
		const spy = vi.spyOn(syncMod, 'syncWindow').mockResolvedValue(null as never);
		await syncDelta(client as never, store as never);
		expect(spy).toHaveBeenCalled();
	});

	it('Fix 2: BZ011 re-anchors emailState after fallback so next sync is incremental', async () => {
		// Without this fix: every subsequent syncDelta uses the same pruned sinceState
		// → permanent full-resync loop. Fix: after the windowed fallback, query the
		// server's current Email state and store it as the new delta watermark.
		const err = Object.assign(new Error('x'), { jmapType: 'cannotCalculateChanges' });
		const client = {
			emailChanges: vi.fn(async () => { throw err; }),
			emailGet: vi.fn(async () => ({ list: [], state: '99' })),
		};
		const store = storeStub({ emailState: 'old-pruned' });
		const syncMod = await import('./sync');
		vi.spyOn(syncMod, 'syncWindow').mockResolvedValue(null as never);
		await syncDelta(client as never, store as never);
		// emailState must be the server's current state, not the pruned token.
		expect(store._meta.emailState).toBe('99');
	});

	it('Fix 1+2: re-anchors at start when emailState is absent (first run) or empty (post-windowed-resync)', async () => {
		// Empty/absent emailState = no valid delta anchor. syncDelta must fetch the current
		// server state via emailGet(ids=[]) before entering the changes loop, so the first
		// emailChanges call starts from a correct base — never from '0'/pruned.
		const client = mockClient(
			[{ newState: '11', hasMoreChanges: false, created: [], updated: [], destroyed: [] }],
			{ list: [], state: '11' }
		);
		// Simulate post-windowed-resync: emailState cleared to ''.
		const store = storeStub({ emailState: '' });
		await syncDelta(client as never, store as never);
		// emailGet called once to re-anchor, then the loop used '11' as sinceState.
		expect(client.emailGet).toHaveBeenCalledWith({ ids: [], properties: [] });
		expect(store._meta.emailState).toBe('11');
	});
});
