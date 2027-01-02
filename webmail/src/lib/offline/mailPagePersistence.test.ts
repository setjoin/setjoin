/** Real SQLite composition tests. These are NOT SQLCipher/shell crash qualification. */
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { get } from 'svelte/store';
import type { OfflineDbBridge, NativeBatchStatement } from '$lib/native/types';
import type { Email, JmapSession } from '$lib/types/jmap';
import { pendingMessageIds, syncDelta, toStored } from './sync';
import {
	captureMailRequest, endMailLogin, pairedDiscovery, personalLease,
	publishMailPolicy, registerPersonalMailbox, updateMailIdentity
} from './personalSession';
import { MAIL_MIGRATION_MANIFEST, MAIL_SCHEMA_VERSION } from './migrations';
import { makeNativeStore } from './store-native';
import { createDurableJobPersistence, type OptionalJobRecord } from './jobStore';
import { createMailPagePersistence, mailPageStatements, MailPageCapacityError } from './mailPagePersistence';
import { createSyncDeltaStep, createSyncWindowStep } from './steps';
import { admitBatch, DEFAULT_BATCH_BUDGET } from './nativeBatch';
import type { SyncCheckpoint } from './work-contract';
import type { ScopeKey } from '$lib/sync/core/types';
import { SyncCoordinator } from '$lib/sync/core/coordinator';
import { createOfflineMailSyncAdapter } from '$lib/sync/webmail/adapters/offlineMail';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const job: OptionalJobRecord = {
	jobId: 'job-1', accountId: 'account-1', workClass: 'background', state: 'queued',
	triggerGeneration: 1, coalescingKey: 'window:account-1', attempts: 0,
	deadlineUtc: '2099-01-01T00:00:00Z', queuedAtUtcMs: 0, retryAtUtcMs: null,
	stepKind: 'window', checkpoint: null, leaseOwner: null, leaseExpiresAtMs: null,
};
function email(id: string, tags = ['inbox']): Email {
	return { id, threadId: `thread-${id}`, receivedAt: '2026-09-01T00:00:00Z',
		mailboxIds: Object.fromEntries(tags.map((tag) => [tag, true])), keywords: {}, size: 1,
		hasAttachment: false, subject: `subject-${id}`, preview: `preview-${id}`,
		from: [{ email: 'sender@example.test' }], to: [], cc: [], bcc: [],
	} as Email;
}
function nativeStore(path = ':memory:', reopen = false) {
	const sqlite = new DatabaseSync(path);
	databases.push(sqlite);
	if (!reopen) {
		for (const step of MAIL_MIGRATION_MANIFEST.steps) for (const sql of step.statements) sqlite.exec(sql);
		sqlite.prepare('INSERT INTO meta_mail(key,value) VALUES (?,?)').run('schema_version', String(MAIL_SCHEMA_VERSION));
	}
	const controls: { before?: () => void; failStatement?: number; failCommit?: boolean } = {};
	const batches: NativeBatchStatement[][] = [];
	const bridge = {
		isOpen: async () => true,
		migrateStore: async () => ({ version: MAIL_SCHEMA_VERSION }),
		query: async (_app: string, sql: string, params: unknown[] = []) => sqlite.prepare(sql).all(...params as never[]),
		exec: async (_app: string, sql: string, params: unknown[] = []) => Number(sqlite.prepare(sql).run(...params as never[]).changes),
		transactionBatch: async (_app: string, statements: readonly NativeBatchStatement[]) => {
			controls.before?.();
			batches.push([...statements]);
			sqlite.exec('BEGIN IMMEDIATE');
			try {
				let changed = 0;
				for (const [index, statement] of statements.entries()) {
					if (controls.failStatement === index) sqlite.exec('INSERT INTO nonexistent_table VALUES (1)');
					changed += Number(sqlite.prepare(statement.sql).run(...(statement.params ?? []) as never[]).changes);
				}
				if (controls.failCommit) throw new Error('injected commit failure');
				sqlite.exec('COMMIT');
				return changed;
			} catch (error) { sqlite.exec('ROLLBACK'); throw error; }
		},
	} as unknown as OfflineDbBridge;
	return { sqlite, bridge, store: makeNativeStore(bridge), controls, batches };
}

async function authorize({ bridge, store }: ReturnType<typeof nativeStore>) {
	const origin = 'https://mail.example.test';
	const member = { userId: 19, email: 'member@example.test', hasMailbox: true, accountType: 'member' } as const;
	const prefs = { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' };
	const session: JmapSession = {
		apiUrl: origin + '/jmap', username: member.email, state: 'fixture',
		downloadUrl: '', uploadUrl: '', eventSourceUrl: '', capabilities: {},
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '42' },
		accounts: { '42': { isPersonal: true, name: member.email, accountCapabilities: {} } },
		effectiveCapabilities: { apps: { mail: true }, features: {}, offline: {
			allowed: true, approvalState: 'approved', maxOfflineDays: 30,
			wipeOnLogout: 'never', requireApproval: false,
			syncQoS: { schemaVersion: 1, backgroundAllowed: false,
				requested: { ...prefs, backgroundSyncEnabled: false }, effective: prefs }
		} }
	};
	vi.stubGlobal('location', new URL(origin));
	vi.stubGlobal('setjoinNative', {
		version: 2, capabilities: ['mailDb', 'vault', 'attachmentCache'], db: bridge,
		attachmentTransfer: { context: async () => ({ origin }) },
		vault: { version: 2, isUnlocked: async () => true }
	});
	onTestFinished(() => { endMailLogin(); vi.unstubAllGlobals(); });
	updateMailIdentity(member, true, false);
	const proof = await pairedDiscovery(async () => session, captureMailRequest());
	if (!proof || !publishMailPolicy(proof, session)) throw new Error('Mailbox admission failed');
	onTestFinished(registerPersonalMailbox(session, store, () => true));
	return vi.waitFor(() => {
		const lease = get(personalLease);
		if (!lease) throw new Error('Waiting for mailbox admission');
		return lease;
	});
}

async function fixture(path = ':memory:') {
	const { sqlite, bridge, store, controls, batches } = nativeStore(path);
	const jobs = createDurableJobPersistence(bridge, { nowUtcMs: () => 1_000 });
	await jobs.enqueueJob({ ...job });
	const fence = (await jobs.claimLease(job.jobId, 'owner', 1_000))!;
	const page = createMailPagePersistence(store, jobs, job, fence, () => 1_001);
	const runWindow = (items: Email[], checkpoint: SyncCheckpoint | null = null) => createSyncWindowStep({
		emailQuery: async (_f, _s, limit, position = 0) => ({ ids: items.slice(position, position + limit).map((e) => e.id) }),
		// Deliberately reversed: Email/get order is not a query-position cursor.
		emailGet: async ({ ids }) => ({ list: items.filter((e) => ids.includes(e.id)).reverse(), state: '9' }),
	}, { windowCutoffMs: null, nowMonoMs: () => 0 })({ store: page.store, accountId: job.accountId,
		signal: new AbortController().signal, budget: { maxRecords: 64, maxBytes: 2 * 1024 * 1024, deadlineMonoMs: 5_000 }, checkpoint });
	return { sqlite, bridge, store, jobs, fence, page, controls, batches, runWindow };
}

describe('CQ-DP1 native page/checkpoint composition on real SQLite', () => {
	it('evicts expired bodies with their messages and rolls back all four tables on failure', async () => {
		const { sqlite, store, controls } = nativeStore();
		for (const receivedAt of [99, 100]) {
			const id = String(receivedAt);
			await store.upsertMessage({ ...toStored(email(id)), receivedAt });
			sqlite.prepare('INSERT INTO bodies(id,text_body) VALUES (?,?)').run(id, 'cached');
		}
		const checkIds = (expected: string[]) => {
			for (const query of [
				'SELECT id FROM messages', 'SELECT id FROM messages_fts',
				'SELECT id FROM bodies', 'SELECT message_id AS id FROM message_tags'
			]) {
				expect(sqlite.prepare(query).all().map(row => row.id).sort()).toEqual(expected);
			}
		};
		controls.failCommit = true;
		await expect(store.deleteOutOfWindow(100)).rejects.toThrow('injected commit failure');
		checkIds(['100', '99']);
		controls.failCommit = false;
		expect(await store.deleteOutOfWindow(100)).toBe(1);
		checkIds(['100']);
		expect(await store.deleteOutOfWindow(100)).toBe(0);
		checkIds(['100']);
	});

	it('commits page, tags, FTS and checkpoint in exactly one native batch', async () => {
		const f = await fixture();
		const result = await f.runWindow([email('1', ['a', 'b'])]);
		expect(await f.store.getMessage('1')).toBeNull();
		const previous = f.batches.length;
		expect(await f.page.commit(result.checkpoint)).toEqual({ kind: 'committed' });
		expect(f.batches).toHaveLength(previous + 1);
		expect((await f.store.getMessage('1'))?.tagIds).toEqual(['a', 'b']);
		expect(f.sqlite.prepare('SELECT subject FROM messages_fts').get()).toEqual({ subject: 'subject-1' });
		expect((await f.jobs.readJob(job.jobId))?.checkpoint).toEqual(result.checkpoint);
		// Optional retained input for the separately run SQLCipher process-termination proof.
		// It contains fixture data and the exact production-generated statements, never a pass.
		if (process.env.CQ_NATIVE_FIXTURE_PATH) writeFileSync(process.env.CQ_NATIVE_FIXTURE_PATH, JSON.stringify({
			schema: MAIL_MIGRATION_MANIFEST.steps.flatMap((step) => step.statements),
			seed: f.batches.slice(0, previous).flat(), page: f.batches.at(-1), budget: DEFAULT_BATCH_BUDGET,
			checkpoint: result.checkpoint,
		}, null, 2));
		// Unchanged checkpoint still matches one SQLite UPDATE; page effects are not the oracle.
		expect(await f.page.commit(result.checkpoint)).toEqual({ kind: 'committed' });
	});

	it('keeps labels per message when a thread update is retried and the cache reopens', async () => {
		// Gmail-style labels belong to each message. A shared thread and receivedAt
		// must neither duplicate an Inbox row nor admit its unlabelled sibling.
		const dir = mkdtempSync(join(tmpdir(), 'setjoin-mail-labels-'));
		onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
		const path = join(dir, 'mail.db');
		const f = await fixture(path);
		const original = { ...email('1', ['inbox', 'work']), threadId: 'shared', subject: 'Minutes' };
		const first = await f.runWindow([
			{ ...email('2', ['inbox', 'travel']), threadId: 'shared', subject: 'Minutes' },
			original,
			{ ...email('3', []), threadId: 'shared', subject: 'Minutes' },
		]);
		expect(await f.page.commit(first.checkpoint)).toEqual({ kind: 'committed' });

		const revised = { ...original, threadId: 'split', subject: 'Agenda' };
		const reply = { ...email('4', ['inbox', 'travel']), threadId: 'split', subject: 'Re: Agenda' };
		const step = createSyncDeltaStep({
			emailChanges: async () => ({ newState: '10', hasMoreChanges: false, created: ['4'], updated: ['1'], destroyed: [] }),
			emailGet: async ({ ids }) => ({ list: [revised, reply].filter(m => ids.includes(m.id)), state: '10' }),
		}, { nowMonoMs: () => 0 });
		const update = await step({
			store: f.page.store, accountId: job.accountId, signal: new AbortController().signal,
			budget: { maxRecords: 64, maxBytes: 2 * 1024 * 1024, deadlineMonoMs: 5_000 },
			checkpoint: { version: 1, cursor: 'delta:state:9' },
		});
		f.controls.failCommit = true;
		await expect(f.page.commit(update.checkpoint)).rejects.toThrow('injected commit failure');
		expect(await f.store.listInbox!('inbox', 10, 0, 'Minutes')).toMatchObject([
			{ id: '1', threadId: 'shared' }, { id: '2', threadId: 'shared' },
		]);
		expect(await f.store.listInbox!('inbox', 10, 0, 'Agenda')).toEqual([]);
		expect(await f.store.getMessage('4')).toBeNull();
		expect((await f.jobs.readJob(job.jobId))?.checkpoint).toEqual(first.checkpoint);

		delete f.controls.failCommit;
		expect(await f.page.commit(update.checkpoint)).toEqual({ kind: 'committed' });
		f.sqlite.close();
		databases.splice(databases.indexOf(f.sqlite), 1);
		const { store, bridge } = nativeStore(path, true);
		await store.init();
		expect(await store.listInbox!('inbox', 10, 0, 'Minutes')).toMatchObject([{ id: '2', threadId: 'shared' }]);
		expect(await store.listInbox!('inbox', 10, 0, 'Agenda')).toMatchObject([
			{ id: '1', threadId: 'split' }, { id: '4', threadId: 'split' },
		]);
		expect((await store.getMessage('1'))?.tagIds.sort()).toEqual(['inbox', 'work']);
		expect((await store.getMessage('2'))?.tagIds.sort()).toEqual(['inbox', 'travel']);
		expect(await store.getMessage('3')).toMatchObject({ threadId: 'shared', tagIds: [] });
		expect((await store.getMessage('4'))?.tagIds.sort()).toEqual(['inbox', 'travel']);
		const jobs = createDurableJobPersistence(bridge, { nowUtcMs: () => 1_002 });
		expect((await jobs.readJob(job.jobId))?.checkpoint).toEqual({ version: 1, cursor: 'delta:state:10' });
	});

	it.each(['generation', 'lease', 'expiry', 'account', 'terminal'] as const)('refuses all effects if %s moves at the commit seam', async (change) => {
		const f = await fixture();
		const result = await f.runWindow([email('1')]);
		f.controls.before = () => {
			const set = { generation: 'trigger_generation = 2', lease: "lease_owner = 'other'", expiry: 'lease_expires_at_ms = 1',
				account: "account_id = 'other'", terminal: "state = 'cancelled'" }[change];
			f.sqlite.exec(`UPDATE optional_jobs SET ${set}`);
		};
		expect(await f.page.commit(result.checkpoint)).toEqual({ kind: 'stale-generation' });
		for (const table of ['messages', 'message_tags', 'messages_fts', 'bodies']) {
			expect(f.sqlite.prepare(`SELECT count(*) AS n FROM ${table}`).get()).toEqual({ n: 0 });
		}
		expect(f.sqlite.prepare('SELECT checkpoint_cursor FROM optional_jobs').get()).toEqual({ checkpoint_cursor: null });
	});

	it.each([0, 2, 4, 5, 'commit'] as const)('rolls back a failure at %s and reuses the connection', async (point) => {
		const f = await fixture();
		const result = await f.runWindow([email('1')]);
		if (point === 'commit') f.controls.failCommit = true; else f.controls.failStatement = point;
		await expect(f.page.commit(result.checkpoint)).rejects.toThrow();
		expect(await f.store.getMessage('1')).toBeNull();
		expect((await f.jobs.readJob(job.jobId))?.checkpoint?.cursor).toBeNull();
		delete f.controls.failStatement; delete f.controls.failCommit;
		expect(await f.page.commit(result.checkpoint)).toEqual({ kind: 'committed' });
		expect(await f.store.getMessage('1')).not.toBeNull();
	});

	it('preserves a local row created after staging and derives FTS from protected fields', async () => {
		const f = await fixture();
		const result = await f.runWindow([email('1', ['server-tag'])]);
		f.sqlite.exec(`INSERT INTO messages (id, subject, version, dirty_fields) VALUES ('1', 'local subject', 0, '["subject","tagIds"]');
			INSERT INTO message_tags VALUES ('1','local-tag',0)`);
		await f.page.commit(result.checkpoint);
		expect((await f.store.getMessage('1'))?.subject).toBe('local subject');
		expect((await f.store.getMessage('1'))?.tagIds).toEqual(['local-tag']);
		expect(f.sqlite.prepare('SELECT subject FROM messages_fts').get()).toEqual({ subject: 'local subject' });
	});

	it('rechecks local watermark and queued edits inside the transaction', async () => {
		const f = await fixture();
		let result = await f.runWindow([email('1')]); await f.page.commit(result.checkpoint);
		result = await f.runWindow([{ ...email('1'), subject: 'server replacement' }]);
		const localVersion = (await f.store.getMessage('1'))!.version! + 1;
		f.sqlite.prepare(`UPDATE messages SET subject = 'local replacement', version = ?, dirty_fields = '["subject"]'`).run(localVersion);
		f.sqlite.exec(`
			DELETE FROM messages_fts; INSERT INTO messages_fts (id,subject) VALUES ('1','local replacement')`);
		await f.page.commit(result.checkpoint);
		expect((await f.store.getMessage('1'))?.version).toBe(localVersion);
		expect((await f.store.getMessage('1'))?.subject).toBe('local replacement');
		result = await f.runWindow([email('2')]);
		f.sqlite.exec(`INSERT INTO action_queue (type,payload,status) VALUES ('edit','{"id":"2"}','pending')`);
		await f.page.commit(result.checkpoint);
		expect(await f.store.getMessage('2')).toBeNull();
	});

	it('fits a 64-record query into advancing prefixes without skipping unordered get results', async () => {
		const f = await fixture();
		const items = Array.from({ length: 64 }, (_, i) => email(String(i)));
		let checkpoint: SyncCheckpoint | null = null;
		let count = 0;
		for (let turn = 0; turn < 8; turn++) {
			const result = await f.runWindow(items, checkpoint);
			expect(result.progress.done).toBeGreaterThan(0);
			expect(result.progress.done).toBeLessThanOrEqual(12);
			await f.page.commit(result.checkpoint);
			count += result.progress.done;
			expect(JSON.parse(result.checkpoint.cursor!.slice('window:page:'.length)).position).toBe(count);
			checkpoint = result.checkpoint;
			if (count === 64) break;
		}
		expect(count).toBe(64);
		expect(f.sqlite.prepare('SELECT count(*) AS n FROM messages').get()).toEqual({ n: 64 });
		for (const batch of f.batches) expect(admitBatch('mail', 'mail', DEFAULT_BATCH_BUDGET, batch).kind).toBe('admitted');
	});

	it('resumes a fitting delta prefix without advancing the terminal state early', async () => {
		const f = await fixture();
		const items = Array.from({ length: 64 }, (_, i) => email(String(i)));
		let changesCalls = 0;
		const step = createSyncDeltaStep({
			emailChanges: async () => { changesCalls++; return { newState: '9', hasMoreChanges: false, created: items.map((e) => e.id), updated: [], destroyed: [] }; },
			emailGet: async ({ ids }) => ({ list: items.filter((e) => ids.includes(e.id)), state: '9' }),
		}, { nowMonoMs: () => 0 });
		let checkpoint: SyncCheckpoint = { version: 1, cursor: 'delta:state:8' };
		for (let turn = 0; turn < 8; turn++) {
			const result = await step({ store: f.page.store, accountId: job.accountId, signal: new AbortController().signal,
				budget: { maxRecords: 64, maxBytes: 2 * 1024 * 1024, deadlineMonoMs: 5_000 }, checkpoint });
			expect(result.progress.done).toBeGreaterThan(0);
			if (result.outcome !== 'complete') expect(result.checkpoint.cursor).toMatch(/^delta:page:/);
			await f.page.commit(result.checkpoint); checkpoint = result.checkpoint;
			if (result.outcome === 'complete') break;
		}
		expect(checkpoint.cursor).toBe('delta:state:9'); expect(changesCalls).toBe(1);
		expect(f.sqlite.prepare('SELECT count(*) AS n FROM messages').get()).toEqual({ n: 64 });
	});

	it('counts repeated guards and serialized UTF-8 bytes; refuses a single oversized record before effects', async () => {
		const f = await fixture();
		await expect(f.runWindow([{ ...email('huge'), receivedAt: new Date().toISOString(), subject: '界'.repeat(360_000) }])).rejects.toBeInstanceOf(MailPageCapacityError);
		expect(await f.store.getMessage('huge')).toBeNull();
		expect((await f.jobs.readJob(job.jobId))?.checkpoint?.cursor).toBeNull();
		const statements = mailPageStatements([], { jobId: job.jobId, accountId: job.accountId, generation: 1, fence: f.fence, nowUtcMs: 1_001 }, { version: 1, cursor: '界' });
		const bytes = statements.reduce((n, s) => n + new TextEncoder().encode(s.sql).length + new TextEncoder().encode(JSON.stringify(s.params ?? [])).length, 0);
		expect(admitBatch('mail', 'mail', { maxStatements: 64, maxParamBytes: bytes }, statements).kind).toBe('admitted');
		expect(admitBatch('mail', 'mail', { maxStatements: 64, maxParamBytes: bytes - 1 }, statements).kind).toBe('refused');
	});

	it('chunks tag parameters and rejects a tag set that cannot fit one bounded batch', async () => {
		const f = await fixture();
		const result = await f.runWindow([email('tags', Array.from({ length: 800 }, (_, i) => `tag-${i}`))]);
		await f.page.commit(result.checkpoint);
		expect((await f.store.getMessage('tags'))?.tagIds).toHaveLength(800);
		expect(Math.max(...f.batches.at(-1)!.map((s) => s.params?.length ?? 0))).toBeLessThan(300);
		await expect(f.runWindow([email('too-many-tags', Array.from({ length: 16_000 }, (_, i) => `tag-${i}`))])).rejects.toBeInstanceOf(MailPageCapacityError);
	});

	it('refuses batch-less shells before staging any nonempty page', async () => {
		const f = await fixture();
		delete f.bridge.transactionBatch;
		await expect(f.runWindow([email('1')])).rejects.toThrow(/transactionBatch/);
		expect(await f.store.getMessage('1')).toBeNull();
	});

	it('uses one page-wide outbox check per statement for normal deletes', async () => {
		const f = await fixture();
		await f.page.store.deleteMessage('first');
		await f.page.store.deleteMessage('second');
		const batches = f.batches.length;
		expect(await f.page.commit({ version: 1, cursor: 'delta:state:10' })).toEqual({ kind: 'committed' });
		expect(f.batches).toHaveLength(batches + 1);
		const statements = f.batches.at(-1)!;
		expect(statements).toHaveLength(9); // four projections per deletion and the checkpoint
		for (const statement of statements) {
			expect(statement.sql.match(/FROM action_queue q/g)).toHaveLength(1);
			expect(statement.params).toEqual(expect.arrayContaining(['first', 'second']));
		}
	});

	it('observes one validated temporary mapping through the staged native store', async () => {
		const f = await fixture();
		await f.store.setMeta('idmap:tmp_7', '2');
		await f.store.enqueueOptimisticEdit('tmp_7', {}, {
			type: 'emailSetUpdate', payload: { id: 'tmp_7', patch: {}, acct: 'shared' }
		});
		const query = vi.spyOn(f.bridge, 'query');
		const generic = vi.spyOn(f.store, 'getMeta');
		expect(await pendingMessageIds(f.page.store)).toEqual(new Set(['tmp_7', '2']));
		expect(query.mock.calls.filter(([, , params]) => params?.[0] === 'idmap:tmp_7')).toHaveLength(1);
		expect(generic).not.toHaveBeenCalled();
	});

	it('rejects an obsolete lease during an outstanding barrier read', async () => {
		const f = nativeStore();
		const lease = await authorize(f);
		const held = Promise.withResolvers<Set<string>>();
		const scan = vi.spyOn(f.store, 'pendingMessageIds').mockReturnValueOnce(held.promise);
		const mapped = vi.spyOn(f.store, 'getMeta');
		const result = pendingMessageIds(f.store);
		await vi.waitFor(() => expect(scan).toHaveBeenCalledWith(lease));
		endMailLogin();
		held.resolve(new Set(['tmp_7']));
		await expect(result).rejects.toThrow('Mail scope changed');
		expect(mapped).not.toHaveBeenCalled();
		expect(f.batches).toHaveLength(0);
	});

	it('does not read the queue when the admitted store is no longer open', async () => {
		const f = nativeStore();
		const open = vi.spyOn(f.bridge, 'isOpen');
		await authorize(f);
		const scan = vi.spyOn(f.store, 'pendingMessageIds');
		open.mockResolvedValue(false);
		await expect(pendingMessageIds(f.store)).rejects.toThrow('Mail store unavailable');
		expect(scan).not.toHaveBeenCalled();
		expect(f.batches).toHaveLength(0);
	});

	it('holds updates and destroys after reopening a claim and acknowledging a second edit', async () => {
		const dir = mkdtempSync(join(tmpdir(), 'setjoin-f2-'));
		onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
		const path = join(dir, 'mail.db');
		const first = nativeStore(path);
		await first.store.init();
		const lease = await authorize(first);
		const queue = first.store.personalQueue!;
		await first.store.upsertMessage({ ...toStored(email('2')), subject: 'Local', version: 1 });
		await first.store.setMeta('emailState', '3');
		await first.store.setMeta('idmap:tmp_7', '2');
		const edits = ['tmp_7', '2'].map(id => ({
			type: 'emailSetUpdate', payload: { id, patch: { subject: 'Local' }, acct: null }
		}));
		expect(await queue.enqueue(lease, edits)).toBe('committed');
		const claim = await queue.claim(lease, (await queue.pending(lease)).rows[0]);
		if (typeof claim === 'string') throw new Error('First edit was not claimed');
		expect(await pendingMessageIds(first.store)).toEqual(new Set(['tmp_7', '2']));
		endMailLogin();
		first.sqlite.close();
		databases.splice(databases.indexOf(first.sqlite), 1);

		const next = nativeStore(path, true);
		await next.store.init();
		const renewed = await authorize(next);
		const reopened = next.store.personalQueue!;
		const scan = await reopened.pending(renewed);
		expect(scan).toMatchObject({ incomplete: false, unsettled: 1, rows: [{ payload: { id: '2' } }] });
		expect(await reopened.settle(renewed, claim, 'ack')).toBe('stale');
		const remaining = await reopened.claim(renewed, scan.rows[0]);
		if (typeof remaining === 'string') throw new Error('Second edit was not claimed');
		expect(await reopened.settle(renewed, remaining, 'ack')).toBe('committed');
		expect(await reopened.pending(renewed)).toEqual({ rows: [], incomplete: false, unsettled: 1 });
		expect(await pendingMessageIds(next.store)).toEqual(new Set(['tmp_7', '2']));

		const changes = vi.fn()
			.mockResolvedValueOnce({ created: [], updated: ['2'], destroyed: [], newState: '4', hasMoreChanges: false })
			.mockResolvedValueOnce({ created: [], updated: [], destroyed: ['2'], newState: '5', hasMoreChanges: false });
		const fetch = vi.fn(async () => ({ list: [{ ...email('2'), subject: 'Remote' }], state: '4' }));
		const client = { emailChanges: changes, emailGet: fetch };
		await syncDelta(client, next.store);
		expect((await next.store.getMessage('2'))?.subject).toBe('Local');
		expect(await next.store.getMeta('emailState')).toBe('4');
		await syncDelta(client, next.store);
		expect(changes).toHaveBeenCalledTimes(2);
		expect(fetch).toHaveBeenCalledOnce();
		expect((await next.store.getMessage('2'))?.subject).toBe('Local');
		expect(await next.store.getMeta('emailState')).toBe('4');
		expect(await reopened.pending(renewed)).toEqual({ rows: [], incomplete: false, unsettled: 1 });
	});

	it.each(['pending', 'awaiting_receipt'])('keeps the old cursor when a %s record takes ownership after staging', async (status) => {
		const f = await fixture();
		const previous = await f.runWindow([email('1'), email('2')]);
		await f.page.commit(previous.checkpoint);
		await f.page.store.deleteMessage('1');
		await f.page.store.deleteMessage('2');
		f.sqlite.prepare('INSERT INTO meta_mail(key,value) VALUES (?,?)').run('idmap:tmp_7', '2');
		f.sqlite.prepare('INSERT INTO action_queue(type,payload,status) VALUES (?,?,?)')
			.run('emailSetUpdate', '{"id":"tmp_7"}', status);
		expect(await f.page.commit({ version: 1, cursor: 'delta:state:10' })).toEqual({ kind: 'stale-generation' });
		expect((await f.jobs.readJob(job.jobId))?.checkpoint).toEqual(previous.checkpoint);
		expect(await f.store.getMessage('1')).not.toBeNull();
		expect(await f.store.getMessage('2')).not.toBeNull();
	});

	it('cannot overwrite a row when the outbox acquires a claim during the native read', async () => {
		const f = await fixture();
		const previous = await f.runWindow([email('1')]);
		await f.page.commit(previous.checkpoint);
		const changes = await f.runWindow([{ ...email('1'), subject: 'stale update' }]);
		f.sqlite.exec(`INSERT INTO action_queue(type,payload,status) VALUES('emailSetUpdate','{"id":"1"}','awaiting_receipt')`);
		await f.page.commit(changes.checkpoint);
		expect((await f.store.getMessage('1'))?.subject).toBe('subject-1');
		expect(f.sqlite.prepare('SELECT subject FROM messages_fts').get()).toEqual({ subject: 'subject-1' });
	});

	it('protects a concurrent local edit from a staged deletion and otherwise deletes all projections', async () => {
		const f = await fixture();
		const first = await f.runWindow([email('1')]); await f.page.commit(first.checkpoint);
		f.sqlite.exec(`INSERT INTO bodies (id,text_body) VALUES ('1','body')`);
		await f.page.store.deleteMessage('1');
		f.sqlite.exec('UPDATE messages SET version = version + 1');
		await f.page.commit({ version: 1, cursor: 'delta:state:10' });
		for (const table of ['messages', 'message_tags', 'messages_fts', 'bodies'])
			expect(f.sqlite.prepare(`SELECT count(*) AS n FROM ${table}`).get()).toEqual({ n: 1 });
		await f.page.store.deleteMessage('1');
		await f.page.commit({ version: 1, cursor: 'delta:state:11' });
		for (const table of ['messages', 'message_tags', 'messages_fts', 'bodies'])
			expect(f.sqlite.prepare(`SELECT count(*) AS n FROM ${table}`).get()).toEqual({ n: 0 });
	});

	it('preserves the previous checkpoint when a mixed merge/delete/upsert page fails', async () => {
		const f = await fixture();
		const first = await f.runWindow([email('merge'), email('delete')]); await f.page.commit(first.checkpoint);
		await f.page.store.mergeServerDelta('merge', { subject: 'next' }, Number.MAX_SAFE_INTEGER);
		await f.page.store.deleteMessage('delete');
		await f.page.store.upsertMessage({ ...(await f.store.getMessage('merge'))!, id: 'new' });
		f.controls.failCommit = true;
		await expect(f.page.commit({ version: 1, cursor: 'delta:state:next' })).rejects.toThrow();
		expect((await f.store.getMessage('merge'))?.subject).toBe('subject-merge');
		expect(await f.store.getMessage('delete')).not.toBeNull();
		expect(await f.store.getMessage('new')).toBeNull();
		expect((await f.jobs.readJob(job.jobId))?.checkpoint).toEqual(first.checkpoint);
	});

	it('does not delete a watermark-zero row created after an absent deletion snapshot', async () => {
		const f = await fixture();
		await f.page.store.deleteMessage('new-local');
		f.sqlite.exec(`INSERT INTO messages (id,version) VALUES ('new-local',0);
			INSERT INTO message_tags VALUES ('new-local','local',0)`);
		await f.page.commit({ version: 1, cursor: 'delta:state:10' });
		expect((await f.store.getMessage('new-local'))?.tagIds).toEqual(['local']);
	});

	it('evicts expired dirty cache rows while preserving queued operations and rechecking concurrent arrival dates', async () => {
		const f = await fixture();
		f.sqlite.exec(`INSERT INTO messages(id, received_at, dirty_fields) VALUES ('expired',10,'["subject"]'),('refreshed',10,'[]');
			INSERT INTO action_queue(type,payload,status) VALUES ('edit','{"id":"expired"}','pending')`);
		await f.page.store.deleteMessage('expired', 20);
		await f.page.store.deleteMessage('refreshed', 20);
		f.sqlite.prepare('UPDATE messages SET received_at=30 WHERE id=?').run('refreshed');
		await f.page.commit({version: 1, cursor: 'days:7:delta:state:5'});
		expect(await f.store.getMessage('expired')).toBeNull();
		expect(await f.store.getMessage('refreshed')).not.toBeNull();
		expect(f.sqlite.prepare('SELECT COUNT(*) n FROM action_queue').get()).toEqual({n: 1});
	});

	it('rebases the exact legacy receivedAt watermark without replacing a newer local revision', async () => {
		const f = await fixture();
		const timestamp = Date.now();
		for (const id of ['legacy','concurrent']) {
			f.sqlite.prepare('INSERT INTO messages(id, received_at, subject, version) VALUES (?,?,?,?)')
				.run(id, timestamp, 'old subject', timestamp);
			expect(await f.page.store.mergeServerDelta(id, {subject: 'new subject'}, 42)).toBe('merged');
		}
		f.sqlite.prepare('UPDATE messages SET version=version+1 WHERE id=?').run('concurrent');
		await f.page.commit({version: 1, cursor: 'days:7:delta:state:42'});
		expect(await f.store.getMessage('legacy')).toMatchObject({subject: 'new subject', version: 42});
		expect(await f.store.getMessage('concurrent')).toMatchObject({subject: 'old subject', version: timestamp+1});
	});

	it('records one finite nonretryable storage refusal through the actual coordinator', async () => {
		const f = await fixture();
		let fetched = 0;
		const coordinator = new SyncCoordinator();
		const adapter = createOfflineMailSyncAdapter({
			mailboxScopeId: job.accountId, maySync: () => true, maxOfflineDays: 30,
			jobs: f.jobs, store: f.store,
			client: {
				emailQuery: async () => ({ ids: [] }),
				emailChanges: async () => { fetched++; return { newState: '1', hasMoreChanges: false, created: ['huge'], updated: [], destroyed: [] }; },
				emailGet: async ({ ids }) => ({ list: ids.length ? [{ ...email('huge'), receivedAt: new Date().toISOString(), subject: '界'.repeat(360_000) }] : [], state: '0' }),
			},
		});
		coordinator.register(adapter);
		try {
			coordinator.trigger(adapter.scope);
			await coordinator.flush();
			expect(coordinator.getState(adapter.consumerId, adapter.scope)?.storageFull).toBe(true);
			expect(fetched).toBe(1);
			expect(await f.store.getMessage('huge')).toBeNull();
		} finally { coordinator.dispose(); }
	});
});

function historyContext(scope: ScopeKey, maxRecords: number) {
	return {
		scope, trigger: 'reconnect' as const, signal: new AbortController().signal,
		budget: { maxRecords, maxBytes: 2 * 1024 * 1024, deadlineMonoMs: Number.MAX_SAFE_INTEGER },
		fence: { sessionGeneration: 1, revocationEpoch: 0, isCommitAllowed: () => true, assertCommitAllowed() {} },
	};
}

describe('reopening desktop history on SQLite', () => {
	function fixtureHistory() {
		const now = Date.parse('2026-12-29T00:00:00Z');
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
		onTestFinished(() => { clock.mockRestore(); });
		const directory = mkdtempSync(join(tmpdir(), 'setjoin-window-'));
		onTestFinished(() => rmSync(directory, { recursive: true, force: true }));
		const path = join(directory, 'mail.db');
		let f = nativeStore(path);
		const server = { ids: ['3', '2', '1'], state: '31' };
		const get = vi.fn(async ({ ids }: { ids: string[] }) => ({
			state: server.state,
			list: ids.filter(id => server.ids.includes(id)).map(id => ({
				...email(id), receivedAt: new Date(now - (10 - Number(id)) * 1000).toISOString(),
			})),
		}));
		const changes = vi.fn(async ({ sinceState }: { sinceState: string; maxChanges: number }) => ({
			newState: server.state, hasMoreChanges: false, updated: [] as string[],
			// jmap_email.sql:496–516 and jmap_email_changes.pg:20–38 collapse
			// created + destroyed into no entry when both are on one page.
			created: sinceState === '31' && server.state === '32' ? ['4'] : [],
			destroyed: sinceState === '32' && server.state === '33' ? ['4'] : [],
		}));
		const jobs = () => createDurableJobPersistence(f.bridge);
		const step = (maxRecords = 2) => {
			const adapter = createOfflineMailSyncAdapter({
				mailboxScopeId: '42', store: f.store, jobs: jobs(), maxOfflineDays: 30, maySync: () => true,
				client: {
					emailQuery: async (_filter, _sort, limit, position = 0) => ({
						ids: server.ids.slice(position, position + limit), total: server.ids.length, queryState: 'q-' + server.state,
					}),
					emailGet: get, emailChanges: changes,
				},
			});
			return adapter.runDeltaStep(historyContext(adapter.scope, maxRecords));
		};
		const reopen = () => {
			f.sqlite.close();
			databases.splice(databases.indexOf(f.sqlite), 1);
			f = nativeStore(path, true);
		};
		const inbox = async () => (await f.store.listInbox!('inbox', 10, 0)).map(row => row.id);
		const saved = async () => (await jobs().readJob('sync-mail:42'))!.checkpoint!.cursor!;
		const replay = async () => JSON.parse((await saved()).slice('days:30:scan:'.length)).replay as string;
		return { step, server, get, changes, reopen, inbox, saved, replay };
	}

	it.each([true, false])('omits a transient creation after reopening, intervening delta %s', async intervening => {
		const f = fixtureHistory();
		expect((await f.step()).kind).toBe('partial');
		f.get.mockRejectedValueOnce(new Error('interrupted page'));
		await expect(f.step()).rejects.toThrow('interrupted page');
		f.reopen();
		expect(await f.inbox()).toEqual(['3', '2']);
		Object.assign(f.server, { ids: ['4', '3', '2', '1'], state: '32' });
		expect(await f.step()).toMatchObject({ kind: 'partial', recordsProcessed: 0 });
		f.reopen();
		expect(await f.replay()).toBe('delta:state:31');
		if (intervening) {
			expect(await f.step()).toMatchObject({ kind: 'partial', recordsProcessed: 1 });
			expect(await f.step()).toMatchObject({ kind: 'partial', recordsProcessed: 2 });
			f.reopen();
			expect(await f.inbox()).toEqual(['4', '3', '2']);
		}

		Object.assign(f.server, { ids: ['3', '2', '1'], state: '33' });
		if (intervening) {
			expect(await f.step()).toMatchObject({ kind: 'partial', recordsProcessed: 0 });
			f.reopen();
			expect(await f.replay()).toBe('delta:state:32');
		}
		expect(await f.step()).toMatchObject({ kind: 'partial', recordsProcessed: intervening ? 1 : 0 });
		f.reopen();
		expect(await f.inbox()).toEqual(['3', '2']);
		expect((await f.step()).kind).toBe('partial');
		expect((await f.step()).kind).toBe('deltaCatchup');
		expect((await f.step()).kind).toBe('complete');
		f.reopen();
		expect(await f.saved()).toBe('days:30:delta:state:33');
		expect(await f.inbox()).toEqual(['3', '2', '1']);
		expect(f.changes.mock.calls.map(([args]) => args.sinceState))
			.toEqual(intervening ? ['31', '32', '33'] : ['31', '33']);
	});

	it('reopens every split replay prefix through pending, destroyed and later changes', async () => {
		const f = fixtureHistory();
		await f.step();
		Object.assign(f.server, { ids: ['5', '4', '2', '1'], state: '34' });
		f.changes.mockResolvedValueOnce({
			newState: '33', hasMoreChanges: true, created: ['5', '4'], updated: [], destroyed: ['3'],
		}).mockResolvedValueOnce({
			newState: '34', hasMoreChanges: false, created: [], updated: ['2'], destroyed: [],
		});
		await f.step();
		for (const pending of [['4'], []]) {
			expect(await f.step(1)).toMatchObject({ kind: 'partial', recordsProcessed: 1 });
			f.reopen();
			expect(JSON.parse((await f.replay()).slice('delta:page:'.length))).toEqual({
				state: '33', hasMoreChanges: true, pending, destroyed: ['3'],
			});
			expect(f.changes).toHaveBeenCalledOnce();
		}
		await f.step(1);
		f.reopen();
		expect(await f.replay()).toBe('delta:state:33');
		expect(await f.inbox()).toEqual(['5', '4', '2']);
		expect((await f.step(1)).kind).toBe('partial');
		f.reopen();
		expect((await f.step()).kind).toBe('partial');
		expect((await f.step()).kind).toBe('partial');
		expect((await f.step()).kind).toBe('deltaCatchup');
		expect((await f.step()).kind).toBe('complete');
		f.reopen();
		expect(await f.inbox()).toEqual(['5', '4', '2', '1']);
		expect(f.changes.mock.calls.map(([args]) => args.sinceState)).toEqual(['31', '33', '34']);
	});
});

describe('desktop history native byte admission', () => {
	it.each([
		{ page: 'terminal', delta: -512 }, { page: 'terminal', delta: 0 }, { page: 'terminal', delta: 1 },
		{ page: 'skipped tail', delta: 0 },
		{ page: 'window', delta: 0 }, { page: 'window', delta: 1 },
		{ page: 'replay', delta: 0 }, { page: 'replay', delta: 1 },
	])('reserves the exact $page cursor at the byte limit plus $delta bytes', async ({ page, delta }) => {
		const now = Date.parse('2026-12-29T00:00:00Z');
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
		onTestFinished(() => { clock.mockRestore(); });
		const f = nativeStore();
		const jobs = createDurableJobPersistence(f.bridge);
		const message = { ...email('7'), subject: '', receivedAt: new Date(now).toISOString() };
		const row = { ...toStored(message), version: 31 };
		const cutoff = now - 30 * 86_400_000;
		const escaped = '"\\'.repeat(128);
		const encode = (position: number) => 'window:page:' + JSON.stringify({
			windowCutoffMs: cutoff, position, ...(position && { queryState: escaped, total: 2 }),
		});
		const scan = (anchor: string, position: number, replay?: string) => 'days:30:scan:' + JSON.stringify({
			anchor, cutoff, days: 30, cursor: encode(position), replay,
		});
		let expected = 'days:30:delta:state:31';
		if (page === 'window') expected = scan('31', 1);
		if (page === 'replay') {
			await jobs.enqueueJob({
				...job, accountId: '42', jobId: 'sync-mail:42', coalescingKey: 'sync-mail:42', stepKind: 'delta',
				checkpoint: { version: 1, cursor: scan(escaped, 0, 'delta:state:' + escaped) },
			});
			expected = scan(escaped, 0, 'delta:page:' + JSON.stringify({
				state: '31', hasMoreChanges: true, pending: ['8'], destroyed: ['9'],
			}));
		}
		const previous = (await jobs.readJob('sync-mail:42'))?.checkpoint?.cursor ?? null;
		// Same parameter widths as the adapter's UUID and frozen lease timestamps.
		const base = mailPageStatements([{ kind: 'upsert', message: row, postImage: row }], {
			jobId: 'sync-mail:42', accountId: '42', generation: 1, nowUtcMs: now,
			fence: { owner: 'x'.repeat(36), leaseExpiresAtMs: now + 60_000 },
		}, { version: 1, cursor: expected });
		const bytes = (batch: NativeBatchStatement[]) => batch.reduce((size, statement) =>
			size + new TextEncoder().encode(statement.sql).length +
			new TextEncoder().encode(JSON.stringify(statement.params ?? [])).length, 0);
		const targetBytes = DEFAULT_BATCH_BUDGET.maxParamBytes + delta;
		message.subject = 'x'.repeat(targetBytes - bytes(base));

		// The last two IDs on the skipped tail are pending and absent, respectively.
		const ids = page === 'skipped tail' ? ['7', '8', '9'] : ['7'];
		if (page === 'skipped tail') {
			const pending = vi.spyOn(f.store, 'pendingMessageIds').mockResolvedValueOnce(new Set(['8']));
			onTestFinished(() => { pending.mockRestore(); });
		}
		const adapter = createOfflineMailSyncAdapter({
			mailboxScopeId: '42', store: f.store, jobs, maxOfflineDays: 30, maySync: () => true,
			client: {
				emailQuery: async () => ({ ids, total: page === 'window' ? 2 : ids.length, queryState: escaped }),
				emailGet: async ({ ids }) => ({
					list: ids.filter(id => id !== '9').map(id => id === '7' ? message : email(id)), state: '31',
				}),
				emailChanges: async () => page === 'replay'
					? { newState: '31', hasMoreChanges: true, created: ['7', '8'], updated: [], destroyed: ['9'] }
					: { newState: '31', hasMoreChanges: false, created: [], updated: [], destroyed: [] },
			},
		});
		if (page === 'terminal') {
			const coordinator = new SyncCoordinator();
			coordinator.register(adapter);
			try {
				coordinator.trigger(adapter.scope);
				await coordinator.flush();
				expect(coordinator.getState(adapter.consumerId, adapter.scope)).toMatchObject({
					storageFull: delta > 0, backoffAttempt: 0,
				});
			} finally { coordinator.dispose(); }
		} else {
			const step = adapter.runDeltaStep(historyContext(adapter.scope, page === 'skipped tail' ? 64 : 1));
			if (delta > 0) await expect(step).rejects.toMatchObject({ name: 'MailPageCapacityError', canYield: false });
			else expect((await step).cursor).toBe(expected);
		}
		const saved = (await jobs.readJob('sync-mail:42'))?.checkpoint?.cursor ?? null;
		if (delta > 0) {
			expect(saved).toBe(previous);
			expect(await f.store.getMessage('7')).toBeNull();
		} else {
			expect(saved).toBe(expected);
			expect((await f.store.getMessage('7'))?.subject?.length).toBe(message.subject.length);
			const committed = f.batches.find(batch => batch.some(statement => statement.params?.includes(expected)));
			expect(bytes(committed ?? [])).toBe(targetBytes);
			expect(await f.store.getMessage('8')).toBeNull();
		}
	});
});
