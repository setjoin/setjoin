import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import type { NativeBatchStatement, OfflineDbBridge } from '$lib/native/types';
import { MAIL_MIGRATION_MANIFEST } from './migrations';
import { makeNativeStore } from './store-native';
import { assertQueueInput, type PersonalLease, type QueuedMail } from './personalQueue';

const fixture = JSON.parse(readFileSync(resolve(
	'../clients/rust/offline-core/tests/fixtures/personal_queue.json'
), 'utf8')) as {
	queries: { pending: string; issues: string };
	batches: Record<string, NativeBatchStatement[]>;
};
const owner = { origin: 'https://mail.example.test', userId: 7, mailboxId: '11' };
const action = { type: 'emailSetUpdate', payload: { id: 'tmp_draft', patch: { subject: '项目 🚲' }, acct: null } };
const raw = JSON.stringify({ ...action.payload, _sjOwner: { v: 1, ...owner } });
const text = (value: string) => Buffer.from(value).toString('hex').toUpperCase();
const pending = {
	id: 1, type: text(action.type), payload: text(raw), status: text('pending'),
	attempts: 0, last_error: '', created_at: 100
};
const issue = {
	id: 1, kind: text('stale'), action_type: text(action.type),
	payload: text(raw), error: text('stateMismatch'), created_at: 100
};

function setup() {
	let live = true;
	const lease: PersonalLease = { ...owner, isCurrent: () => live };
	const queue: Record<string, unknown>[] = [{ ...pending }];
	const issues: Record<string, unknown>[] = [{ ...issue }];
	const query = vi.fn(async (app: string, sql: string, params?: unknown[]) => {
		expect(app).toBe('mail');
		if (sql === fixture.queries.pending) return queue;
		if (sql === fixture.queries.issues) return issues;
		if (sql.includes('FROM meta_mail') && params?.[0] === 'idmap:tmp_draft') return [{value:'server-id'}];
		throw new Error('unexpected query');
	});
	const transactionBatch = vi.fn(async (_app: string, statements: NativeBatchStatement[]) => {
		if (statements[0].sql === fixture.batches.claim[0].sql) queue[0].status = text('awaiting_receipt');
		return statements.length;
	});
	const db = { query, transactionBatch, isOpen: vi.fn(async () => true), exec: vi.fn(async () => 1) };
	const store = makeNativeStore(db as unknown as OfflineDbBridge);
	return { db, store, api: store.personalQueue!, lease, queue, issues, expire: () => {live = false;} };
}

const bytes = (statements: NativeBatchStatement[]) => statements.reduce((sum, s) =>
	sum + Buffer.byteLength(s.sql) + Buffer.byteLength(JSON.stringify(s.params)), 0);

beforeEach(() => {vi.spyOn(Date, 'now').mockReturnValue(100);});
afterEach(() => {vi.restoreAllMocks();});

describe('registered mail queue statement parity', () => {
	it('binds every command to the actual SQLCipher fixture without a UI payload', async () => {
		for (const outcome of ['ack', 'transport', 'stateMismatch'] as const) {
			const { db, api, lease } = setup();
			expect(await api.enqueue(lease, [action])).toBe('committed');
			const row = (await api.pending(lease)).rows[0];
			expect(row).toEqual({id:1, personal:true,...action});
			const claimed = await api.claim(lease, row);
			if (typeof claimed === 'string') throw new Error('claim expected');
			expect(claimed).not.toBe(row);
			expect(await api.settle(lease, claimed, outcome)).toBe('committed');
			expect(await api.settle(lease, claimed, outcome)).toBe('stale');
			expect(db.transactionBatch.mock.calls.map(([, statements]) => statements)).toEqual([
				fixture.batches.enqueue,fixture.batches.claim,
				fixture.batches[outcome === 'stateMismatch' ? 'failure' : outcome]
			]);
		}
		for (const operation of ['retry','discard'] as const) {
			const { db, api, lease } = setup();
			const row = (await api.issues(lease)).rows[0];
			expect(row.subject).toBe('项目 🚲');
			expect(row).not.toHaveProperty('payload');
			expect(row).not.toHaveProperty('_sjOwner');
			expect(await api[operation](lease,row)).toBe('committed');
			expect(db.transactionBatch.mock.calls[0][1]).toEqual(fixture.batches[operation]);
			expect(db.exec).not.toHaveBeenCalled();
		}
	});

	it('keeps duplicate clicks, forged handles and replacement leases out of IPC',async () => {
		const { db, api, lease } = setup();
		const first = (await api.issues(lease)).rows[0];
		const second = (await api.issues(lease)).rows[0];
		expect(Object.isFrozen(first)).toBe(true);
		expect(await api.retry(lease,{...first})).toBe('stale');
		expect(await api.retry({...lease},first)).toBe('stale');
		const results = await Promise.all([api.retry(lease,first),api.discard(lease,second)]);
		expect(results).toEqual(['committed','stale']);
		expect(await api.retry(lease,second)).toBe('stale');
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
	});

	it('isolates identical row numbers across accounts and retires absent rows', async () => {
		const { db, api, lease, issues } = setup();
		const alice = (await api.issues(lease)).rows[0];
		const bob = { ...lease, userId: 8 };
		issues[0].payload = text(JSON.stringify({
			...action.payload, _sjOwner: { v: 1, ...owner, userId: 8 }
		}));
		const other = (await api.issues(bob)).rows[0];
		expect(await Promise.all([api.retry(lease, alice), api.discard(bob, other)]))
			.toEqual(['committed', 'committed']);
		expect(db.transactionBatch).toHaveBeenCalledTimes(2);
		const handle = (await api.issues(bob)).rows[0];
		issues.length = 0;
		expect((await api.issues(bob)).rows).toEqual([]);
		expect(await api.retry(bob, handle)).toBe('stale');
	});

	it('validates after open and treats a lost post-write receipt as unknown',async () => {
		const { db, api, lease, expire } = setup();
		db.isOpen.mockImplementationOnce(async () => { expire(); return true; });
		await expect(api.issues(lease)).rejects.toThrow();
		expect(db.query).not.toHaveBeenCalled();
		const other = setup();
		other.db.transactionBatch.mockImplementationOnce(async () => {other.expire();return 1;});
		expect(await other.api.enqueue(other.lease,[action])).toBe('unknown');
		const failed = setup();
		failed.db.transactionBatch.mockRejectedValueOnce(new Error('private bridge error'));
		const issue = (await failed.api.issues(failed.lease)).rows[0];
		expect(await failed.api.retry(failed.lease,issue)).toBe('unknown');
		expect(await failed.api.retry(failed.lease,issue)).toBe('stale');
	});

	it('keeps the issue actionable when admission fails before submitting IPC', async () => {
		const { api, db, lease } = setup();
		const handle = (await api.issues(lease)).rows[0];
		db.isOpen.mockResolvedValueOnce(false);
		await expect(api.retry(lease, handle)).rejects.toThrow('Mail queue unavailable');
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(await api.discard(lease, handle)).toBe('committed');
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		expect(db.transactionBatch.mock.calls[0][1]).toEqual(fixture.batches.discard);
	});

	it('requires the claim receipt AND an exact readback, never a second dispatch', async () => {
		for (const count of [0,1,2]) {
			const { db, api, lease } = setup();
			const row = (await api.pending(lease)).rows[0];
			db.transactionBatch.mockResolvedValueOnce(count);
			expect(await api.claim(lease,row)).toBe(count === 0 ? 'stale' : 'unknown');
			expect(await api.claim(lease,row)).toBe('stale');
			expect(await api.settle(lease,row,'ack')).toBe('stale');
			expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		}
		const { db, api, lease, queue } = setup();
		const row = (await api.pending(lease)).rows[0];
		queue[0].created_at = 101;
		expect(await api.claim(lease,row)).toBe('unknown');
		expect((await api.pending(lease)).unsettled).toBe(1);
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
	});

	it('keeps the exact claim through an unrelated discard but rejects a scan racing a write', async () => {
		const { db, api, lease, queue } = setup();
		const row = (await api.pending(lease)).rows[0];
		const conflict = (await api.issues(lease)).rows[0];
		db.query.mockImplementationOnce(async () => {
			expect(await api.discard(lease, conflict)).toBe('committed');
			return queue;
		});
		const claimed = await api.claim(lease, row);
		if (typeof claimed === 'string') throw new Error('claim expected');
		expect(await api.retry(lease, conflict)).toBe('stale');
		expect(await api.claim(lease, row)).toBe('stale');
		expect(await api.settle(lease, claimed, 'ack')).toBe('committed');
		expect(await api.settle(lease, claimed, 'ack')).toBe('stale');
		expect(db.transactionBatch.mock.calls.map(([, statements]) => statements)).toEqual([
			fixture.batches.claim, fixture.batches.discard, fixture.batches.ack
		]);
		db.query.mockImplementationOnce(async () => {
			await api.enqueue(lease, [action]);
			return queue;
		});
		await expect(api.pending(lease)).rejects.toThrow('Mail queue unavailable');
	});

	it('requires an explicit open receipt before reading or committing', async () => {
		const { db, api, lease } = setup();
		db.isOpen.mockResolvedValue('false' as never);
		await expect(api.pending(lease)).rejects.toThrow('Mail queue unavailable');
		await expect(api.enqueue(lease, [action])).rejects.toThrow('Mail queue unavailable');
		expect(db.query).not.toHaveBeenCalled();
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});

	it('reports closed, unavailable and incomplete reads rather than empty success', async () => {
		const { db, api, lease } = setup();
		db.isOpen.mockResolvedValueOnce(false);
		await expect(api.pending(lease)).rejects.toThrow();
		expect(db.query).not.toHaveBeenCalled();
		db.query.mockRejectedValueOnce(new Error('raw database error'));
		await expect(api.issues(lease)).rejects.toThrow(/^Mail queue unavailable$/);
		Reflect.deleteProperty(db,'transactionBatch');
		await expect(api.enqueue(lease,[action])).rejects.toThrow();
		expect(db.exec).not.toHaveBeenCalled();
	});
});

describe('personal routing and reconciliation',()=>{
	it('preserves all four payload shapes and never invents a submission key', async () => {
		const { api, db, lease, queue } = setup();
		const items: QueuedMail[] = [
			action,
			{ type: 'emailSetDestroy', payload: { id: 'msg-1', acct: null } },
			{ type: 'emailSetCreate', payload: { key: 'one', msg: { subject: 'review' }, acct: null } },
			{ type: 'emailSubmissionSet', payload: { key: 'send', sub: {}, idempotencyKey: 'once', acct: null } }
		];
		expect(await api.enqueue(lease, items)).toBe('committed');
		const submitted = db.transactionBatch.mock.calls[0][1];
		expect(submitted).toHaveLength(4);
		queue.length = 0;
		for (const [index, stmt] of submitted.entries()) {
			const [type, body] = stmt.params as string[];
			queue.push({ ...pending, id: index + 1, type: text(type), payload: text(body) });
		}
		expect((await api.pending(lease)).rows.map(({ type, payload }) => ({ type, payload })))
			.toEqual(items);
		const invalid = [
			{ type: 'emailSubmissionSet', payload: { key: 'send', sub: {}, acct: null } },
			{ type: 'emailSetCreate', payload: { key: '', msg: {}, acct: null } },
			{ type: 'emailSetDestroy', payload: { id: 'msg-1', acct: 'acct-delegate' } },
			{ type: 'emailSetUpdate', payload: { id: 'msg-1', patch: {}, acct: null, extra: true } },
			{ type: 'other', payload: { acct: null } }
		];
		for (const item of invalid) await expect(api.enqueue(lease, [item])).rejects.toThrow();
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
	});

	it('decodes an exact primary account without accepting explicit overrides at enqueue', async () => {
		const { api, db, lease, queue, issues, store } = setup();
		const payload = { ...action.payload, acct: owner.mailboxId };
		const expected = { type: action.type, payload };
		await expect(api.enqueue(lease, [expected])).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();

		const marked = (acct: string) => text(JSON.stringify({
			...payload, acct, _sjOwner: { v: 1, ...owner }
		}));
		queue[0].payload = issues[0].payload = marked(owner.mailboxId);
		queue.push({ ...pending, id: 2, payload: marked('12') });
		issues.push({ ...issue, id: 2, payload: marked('12') });
		const result = await api.pending(lease);
		expect(result.rows).toEqual([{ ...expected, id: 1, personal: true }]);
		expect(result.incomplete).toBe(true);
		const visible = await api.issues(lease);
		expect(visible.rows.map(row => row.id)).toEqual([1]);
		expect(visible.incomplete).toBe(true);
		expect(await store.listPendingOps()).toEqual([]);
		const claim = await api.claim(lease, result.rows[0]);
		if (typeof claim === 'string') throw new Error('expected a verified claim');
		expect(claim.payload).toEqual(payload);
		expect(claim.payload).not.toHaveProperty('_sjOwner');
		expect(db.transactionBatch).toHaveBeenCalledOnce();
	});

	it('refuses malformed mapping results instead of certifying an incomplete F2 barrier', async () => {
		const { db, store, lease, queue } = setup();
		for (const response of [{ length: 0 }, { value: 'server-id' }, [{ value: 17 }]]) {
			db.query.mockResolvedValueOnce(queue).mockResolvedValueOnce(response as unknown as typeof queue);
			await expect(store.pendingMessageIds(lease)).rejects.toThrow('Mail queue unavailable');
		}
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});

	it('distinguishes an absent mapping from a BLOB before the native bridge encodes it as text', async () => {
		const { db, store, lease, queue } = setup();
		const sqlite = new DatabaseSync(':memory:');
		try {
			sqlite.exec('CREATE TABLE meta_mail (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
			const put = sqlite.prepare('INSERT OR REPLACE INTO meta_mail VALUES (?, ?)');
			db.query.mockImplementation(async (_app, sql, params) => {
				if (sql === fixture.queries.pending) return queue;
				// Match offline-core::store::rusqlite_to_json at the public query boundary.
				return sqlite.prepare(sql).all(...(params as SQLInputValue[])).map(row => ({
					...row, value: ArrayBuffer.isView(row.value)
						? Buffer.from(row.value).toString('base64') : row.value
				}));
			});
			expect(await store.pendingMessageIds(lease)).toEqual(new Set(['tmp_draft']));
			put.run('idmap:tmp_draft', Buffer.from('server-id'));
			await expect(store.pendingMessageIds(lease)).rejects.toThrow('Mail queue unavailable');
			put.run('idmap:tmp_draft', 'server-id');
			expect(await store.pendingMessageIds(lease)).toEqual(new Set(['tmp_draft', 'server-id']));
		} finally {
			sqlite.close();
		}
	});

	it('distinguishes a valid unsettled claim from damaged or terminal receipts', async () => {
		const { api, lease, queue } = setup();
		queue[0] = { ...pending, attempts: 1, status: text('awaiting_receipt'), last_error: text('transport') };
		queue.push({ ...pending, id: 2, attempts: 3, status: text('failed'), last_error: text('transport') });
		expect(await api.pending(lease)).toEqual({ rows: [], incomplete: false, unsettled: 1 });
		queue.push({ ...pending, id: 3, attempts: 1 }, { ...pending, id: 4, status: text('failed') },
			{ ...pending, id: 5, last_error: text('transport') }, { ...pending, id: 6, attempts: 3 });
		expect(await api.pending(lease)).toEqual({ rows: [], incomplete: true, unsettled: 1 });
	});

	it('accepts valid rows beside damage without disclosing corrupt or foreign data', async () => {
		const { issues, queue, api, lease, store } = setup();
		const foreign = JSON.stringify({...action.payload,_sjOwner:{v:1,...owner,origin:'https://other.example.test'}});
		const unmarked = JSON.stringify(action.payload);
		issues.push({...issue,id:2,payload:text(foreign)}, {...issue,id:3,payload:text(unmarked)});
		expect(await api.issues(lease)).toMatchObject({incomplete:false,rows:[{id:1}]});
		const invalid = ['80',text('null'),text(raw+' '),text(raw.replace('"acct":null','"acct":null,"acct":null')),
			text(raw.replace('"v":1','"v":2')),text(raw.replace('"acct":null','"acct":"12"')),
			text(raw.replace('"acct":null,','')),text(raw.replace('"id":','"prototype":'))];
		for (const payload of invalid) {
			issues.push({...issue,id:issues.length+1,payload});
			queue.push({...pending,id:queue.length+1,payload});
		}
		issues.push({...issue,id:44,error:text('raw server details')}, {...issue,id:45,created_at:null});
		expect(await api.issues(lease)).toMatchObject({incomplete:true,rows:[{id:1}]});
		expect(await api.pending(lease)).toMatchObject({incomplete:true,rows:[{personal:true,id:1}]});
		expect(await store.listPendingOps()).toEqual([]);
	});
	// #756, Webmail DOX: historical primary edits protect cached messages
	// without granting any current login the right to replay or settle them.
	it('withholds unowned null-account handles while preserving the mapped inbound barrier', async () => {
		const { queue, issues, db, lease, store, api } = setup();
		const unowned = text(JSON.stringify(action.payload));
		queue[0].payload = issues[0].payload = unowned;
		const original = structuredClone({ queue, issues });
		for (const current of [lease, { ...lease, userId: 23, mailboxId: '42' }, lease]) {
			expect(await store.pendingMessageIds(current)).toEqual(new Set(['tmp_draft', 'server-id']));
			expect(await store.pendingMessageIds()).toEqual(new Set(['tmp_draft', 'server-id']));
			expect(await api.issues(current)).toEqual({ rows: [], incomplete: false });
			expect({
				personal: await api.pending(current),
				legacy: await store.listPendingOps()
			}).toEqual({ personal: { rows: [], incomplete: false, unsettled: 0 }, legacy: [] });
		}
		expect({ queue, issues }).toEqual(original);
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(db.exec).not.toHaveBeenCalled();
	});

	it('withholds both unowned account forms in a mixed scan without blocking a later quarantine', async () => {
		const { queue, lease, store, api } = setup();
		queue.push(
			{ ...pending, id: 2, payload: text(JSON.stringify(action.payload)) },
			{ ...pending, id: 3, payload: text(JSON.stringify({ id: 'delegated', patch: {}, acct: '22' })) },
			{ ...pending, id: 4, payload: text(JSON.stringify({ id: 'quarantine', patch: {} })) }
		);
		const mixed = await api.pending(lease);
		expect(mixed.incomplete).toBe(false);
		expect(mixed.unsettled).toBe(0);
		expect(mixed.rows.map(row => [row.id, row.personal])).toEqual([[1, true], [4, false]]);
		expect((await store.listPendingOps()).map(row => row.id)).toEqual([4]);
	});

	it('limits unmarked settlement to the original missing-account quarantine handle',async()=>{
		const { queue, db, lease, store, api } = setup();
		queue.push({...pending,id:2,payload:text(JSON.stringify({...action.payload,id:'msg-1',acct:'acct-delegate'}))},
			{...pending,id:3,payload:text(JSON.stringify({id:'old',patch:{}}))});
		const mixed = await api.pending(lease);
		expect(mixed.rows.map(r=>r.personal)).toEqual([true,false]);
		const rows = await store.listPendingOps();
		expect(rows.map(r=>r.id)).toEqual([3]);
		await expect(store.ackOp(2,rows[0])).rejects.toThrow();
		await expect(store.ackOp(3,{...rows[0]})).rejects.toThrow();
		await expect(store.failOp(1,'error',mixed.rows[0])).rejects.toThrow();
		expect(db.exec).not.toHaveBeenCalled();
		await store.ackOp(3,rows[0]);
		expect(db.exec.mock.calls[0]).toEqual(['mail',expect.stringContaining('COLLATE BINARY'),
			[3,action.type,JSON.stringify({id:'old',patch:{}}),'pending',0,'',100]]);
	});
	it('retains temporary and resolved IDs across unsettled work and a second edit', async()=>{
		const { queue, api, lease, store }=setup();
		queue[0].status=text('awaiting_receipt');
		queue.push({...pending,id:2},{...pending,id:3,status:text('failed'),attempts:3,last_error:text('transport')});
		expect(await api.pending(lease)).toMatchObject({unsettled:1,incomplete:false,rows:[{id:2}]});
		const expected = new Set(['tmp_draft','server-id']);
		expect(await store.pendingMessageIds(lease)).toEqual(expected);
		queue.splice(1,1);
		expect(await store.pendingMessageIds(lease)).toEqual(expected);
		await expect(store.pendingMessageIds()).rejects.toThrow();
	});
	it('rejects accessors, out-of-range numbers, prototypes, cycles and nested or reserved markers',async()=>{
		const { db, api, lease } = setup();
		const access=vi.fn(()=>true);
		const cycle: Record<string,unknown> = {};
		cycle.value=cycle;
		for(const invalid of [
			cycle,new Date(),Object.create({acct:null}),Object.defineProperty({},'acct',{get:access}),
			[undefined],NaN,Infinity,Number.MAX_SAFE_INTEGER+1,'\ud800',new Map(),
			{constructor:{}},JSON.parse('{"__proto__":{}}'),{nested:{_sjOwner:{}}}
		]){
			expect(()=>assertQueueInput(invalid)).toThrow();
			await expect(api.enqueue(lease,[action,{...action,payload:{...action.payload,patch:invalid}}])).rejects.toThrow();
		}
		expect(access).not.toHaveBeenCalled();
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});
});

// #756.9: two members may share one target without sharing its queued intent.
// Exercise production queue and page transactions against the managed schema.
function delegatedStore() {
	const sqlite = new DatabaseSync(':memory:');
	onTestFinished(() => sqlite.close());
	for (const step of MAIL_MIGRATION_MANIFEST.steps) {
		for (const statement of step.statements) sqlite.exec(statement);
	}
	const transactionBatch = vi.fn(async (_app: string, statements: readonly NativeBatchStatement[]) => {
		sqlite.exec('BEGIN IMMEDIATE');
		try {
			let changed = 0;
			for (const { sql, params } of statements) {
				changed += Number(sqlite.prepare(sql).run(...(params ?? []) as SQLInputValue[]).changes);
			}
			sqlite.exec('COMMIT');
			return changed;
		} catch (error) {
			sqlite.exec('ROLLBACK');
			throw error;
		}
	});
	const bridge = {
		isOpen: async () => true,
		query: async (_app: string, sql: string, params: SQLInputValue[]) => sqlite.prepare(sql).all(...params),
		exec: async (_app: string, sql: string, params: SQLInputValue[]) => Number(sqlite.prepare(sql).run(...params).changes),
		transactionBatch,
	} as unknown as OfflineDbBridge;
	const store = makeNativeStore(bridge);
	const lease = { ...owner, isCurrent: () => true };
	const bob = { ...lease, userId: 8, mailboxId: '12' };
	const stored = () => sqlite.prepare('SELECT * FROM action_queue ORDER BY id').all();
	return { sqlite, bridge, transactionBatch, store, api: store.personalQueue!, lease, bob, stored };
}

describe('delegated queue ownership', () => {
	const target = '22';
	const marker = { v: 2, ...owner, targetId: target };
	const update = { type: action.type, payload: { ...action.payload, acct: target } };
	const encoded = text(JSON.stringify({ ...update.payload, _sjOwner: marker }));
	const silent = { rows: [], incomplete: false, unsettled: 0 };

	it('keeps old explicit targets inert and binds all four new commands to A even when B uses the same target', async () => {
		const { sqlite, bridge, store, api, lease, bob, stored, transactionBatch } = delegatedStore();
		for (const acct of [target, owner.mailboxId, 'shared']) {
			sqlite.prepare('INSERT INTO action_queue(type,payload) VALUES (?,?)')
				.run(action.type, JSON.stringify({ id: 'old', patch: {}, acct }));
		}
		const legacy = stored();
		expect(await api.pending(bob)).toEqual(silent);
		expect(await store.listPendingOps()).toEqual([]);
		const commands = [
			update,
			{ type: 'emailSetDestroy', payload: { id: 'old-copy', acct: target } },
			{ type: 'emailSetCreate', payload: { key: 'draft', msg: { subject: 'private' }, acct: target } },
			{ type: 'emailSubmissionSet', payload: { key: 'send', sub: { emailId: 'draft-71' }, idempotencyKey: 'once', acct: target } }
		];
		expect(await api.enqueueDelegated!(lease, target, commands)).toBe('committed');
		expect(transactionBatch).toHaveBeenCalledOnce();
		const before = stored();
		expect(before.slice(0, 3)).toEqual(legacy);
		expect(before.slice(3).map(row => JSON.parse(String(row.payload))))
			.toEqual(commands.map(command => ({ ...command.payload, _sjOwner: marker })));
		const reopened = makeNativeStore(bridge).personalQueue!;
		for (const other of [bob, { ...lease, userId: 8 }, { ...lease, mailboxId: '12' },
			{ ...lease, origin: 'https://other.example.test' }]) {
			expect(await reopened.pending(other)).toEqual(silent);
		}
		const mine = await reopened.pending(lease);
		expect(mine.rows).toEqual(commands.map((command, index) => ({
			...command, id: index + 4, personal: true, delegatedTarget: target
		})));
		expect(await reopened.claim(bob, mine.rows[0])).toBe('stale');
		expect(await reopened.claim(lease, { ...mine.rows[0] })).toBe('stale');
		await expect(store.ackOp(4, mine.rows[0])).rejects.toThrow();
		await expect(store.failOp(4, 'error', mine.rows[0])).rejects.toThrow();
		expect(await store.listPendingOps()).toEqual([]);
		expect(stored()).toEqual(before);
	});

	it('keeps an exclusive claim alive across a scan without publishing unsettled or rejected work', async () => {
		const { sqlite, bridge, api, store, lease, bob, stored } = delegatedStore();
		expect(await api.enqueueDelegated!(lease, target, [update])).toBe('committed');
		const original = stored()[0].payload;
		const row = (await api.pending(lease)).rows[0];
		const [claim, loser] = await Promise.all([api.claim(lease, row), api.claim(lease, row)]);
		expect(loser).toBe('stale');
		if (typeof claim === 'string') throw new Error('expected a delegated claim');
		expect(claim).toEqual({ ...update, id: 1, personal: true, delegatedTarget: target });
		expect(Object.isFrozen(claim)).toBe(true);
		expect(Object.isFrozen(claim.payload.patch)).toBe(true);
		expect(await api.pending(lease)).toEqual(silent);
		expect(await makeNativeStore(bridge).personalQueue!.pending(lease)).toEqual(silent);
		expect(await api.settle(bob, claim, 'ack')).toBe('stale');
		expect(await api.settle(lease, claim, 'forbidden')).toBe('committed');
		expect(await api.settle(lease, claim, 'ack')).toBe('stale');
		expect(stored()).toEqual([]);
		const diagnostics = () => sqlite.prepare('SELECT * FROM sync_issues ORDER BY id').all();
		const before = diagnostics();
		expect(before).toEqual([expect.objectContaining({ id: 1, error: 'forbidden', payload: original })]);
		for (const current of [lease, bob]) {
			expect(await api.issues(current)).toEqual({ rows: [], incomplete: false });
			const fake = { id: 1, kind: 'rejected' as const, at: 100, actionType: update.type };
			expect(await api.retry(current, fake)).toBe('stale');
			expect(await api.discard(current, fake)).toBe('stale');
		}
		expect(await store.listSyncIssues()).toEqual([]);
		await expect(store.clearSyncIssue(1)).rejects.toThrow();
		expect(diagnostics()).toEqual(before);
	});

	it('protects both raw and mapped IDs at staging and commit for another delegate without giving B a handle', async () => {
		const { sqlite, store, api, lease, bob, stored } = delegatedStore();
		await store.setMeta('idmap:tmp_draft', 'mapped');
		await store.setMeta('idmap:tmp_old', 'mapped-old');
		await store.enqueueOptimisticEdit('tmp_old', {}, {
			type: 'emailSetDestroy', payload: { id: 'tmp_old', acct: target }
		});
		expect(await api.enqueueDelegated!(lease, target, [update])).toBe('committed');
		const ids = ['tmp_draft', 'mapped', 'tmp_old', 'mapped-old'];
		// Stage all five rows at the same version. A deletion without an
		// observed version must leave any subsequently inserted row alone.
		const version = 7;
		const insert = sqlite.prepare('INSERT INTO messages(id,version) VALUES (?,?)');
		for (const id of [...ids, 'neighbor']) insert.run(id, version);
		sqlite.exec("INSERT INTO optional_jobs(job_id,account_id,work_class,state,trigger_generation,coalescing_key,deadline_utc,lease_owner,lease_expires_at_ms) VALUES ('j','12','background','running',1,'job','2099-01-01','holder',200)");
		const remove = (id: string) => store.commitMailPage!([{ kind: 'delete', id, expectedVersion: version, postImage: null }], {
			jobId: 'j', accountId: bob.mailboxId, generation: 1, fence: { owner: 'holder', leaseExpiresAtMs: 200 }, nowUtcMs: 100
		}, { version: 1, cursor: 'after' });
		for (const status of ['pending', 'awaiting_receipt']) {
			const before = stored();
			expect(before[1].status).toBe(status);
			expect(await api.pending(bob)).toEqual(silent);
			await expect(store.pendingMessageIds()).rejects.toThrow();
			for (const actor of [lease, bob]) expect(await store.pendingMessageIds(actor)).toEqual(new Set(ids));
			for (const id of ids) expect((await remove(id)).kind).toBe('stale-generation');
			expect(sqlite.prepare('SELECT checkpoint_cursor FROM optional_jobs').get()?.checkpoint_cursor).toBeNull();
			expect(stored()).toEqual(before);
			if (status === 'pending') await api.claim(lease, (await api.pending(lease)).rows[0]);
		}
		expect((await remove('neighbor')).kind).toBe('committed');
		expect(sqlite.prepare('SELECT checkpoint_cursor FROM optional_jobs').get()?.checkpoint_cursor).toBe('after');
		expect(sqlite.prepare('SELECT id FROM messages').all().map(row => row.id).sort()).toEqual([...ids].sort());
	});

	it('hides a busy delegated claim and refuses readback redirected to a different target', async () => {
		const { queue, api, lease, db } = setup();
		queue[0].payload = encoded;
		const row = (await api.pending(lease)).rows[0];
		expect(row).toMatchObject({ id: 1, personal: true, delegatedTarget: target });
		let during: Awaited<ReturnType<typeof api.pending>> | undefined;
		db.transactionBatch.mockImplementationOnce(async () => {
			during = await api.pending(lease);
			queue[0].status = text('awaiting_receipt');
			queue[0].payload = text(JSON.stringify({
				...update.payload, acct: '23', _sjOwner: { ...marker, targetId: '23' }
			}));
			return 1;
		});
		expect(await api.claim(lease, row)).toBe('unknown');
		expect(during).toEqual(silent);
		expect(await api.pending(lease)).toEqual(silent);
		expect(await api.settle(lease, row, 'ack')).toBe('stale');
	});

	it('validates each delegated diagnostic before hiding it and leaves personal and quarantine neighbors intact', async () => {
		const { api, store, db, lease, issues } = setup();
		const delegated = { ...issue, id: 2, payload: encoded };
		issues.push(delegated, { ...issue, id: 3, payload: text(JSON.stringify(update.payload)) },
			{ ...issue, id: 4, payload: text(JSON.stringify({ id: 'missing', patch: {} })) });
		const before = structuredClone(issues);
		expect(await api.issues(lease)).toEqual({ rows: [expect.objectContaining({ id: 1 })], incomplete: false });
		expect((await store.listSyncIssues()).map(row => row.id)).toEqual([4]);
		for (const id of [1, 2, 3]) await expect(store.clearSyncIssue(id)).rejects.toThrow();
		expect(issues).toEqual(before);
		expect(db.exec).not.toHaveBeenCalled();
		for (const damaged of [
			{ kind: text('wrong') }, { error: text('private') }, { id: 0 }, { created_at: null },
			{ action_type: text('emailSetDestroy') }, { action_type: text('other') }
		]) {
			issues[1] = { ...delegated, ...damaged };
			expect(await api.issues(lease)).toEqual({ rows: [expect.objectContaining({ id: 1 })], incomplete: true });
		}
		await store.clearSyncIssue(4);
		expect(db.exec).toHaveBeenCalledOnce();
	});

	it('requires an exact, distinct target and canonical owner on enqueue and on disk', async () => {
		const { api, store, lease, db, queue } = setup();
		const rejected = async (payload: Record<string, unknown>, storedOwner: unknown, targetId = target) => {
			await expect(api.enqueueDelegated!(lease, targetId, [{ ...update, payload }])).rejects.toThrow('Mail queue unavailable');
			queue[0].payload = text(JSON.stringify({ ...payload, _sjOwner: storedOwner }));
			expect(await api.pending(lease)).toEqual({ ...silent, incomplete: true });
			expect(await store.listPendingOps()).toEqual([]);
		};
		for (const id of [owner.mailboxId, '0', '022', ' 22', '22 ', '-1', '9223372036854775808', 22, null]) {
			await rejected({ ...update.payload, acct: id }, { ...marker, targetId: id }, id as string);
		}
		for (const payload of [{ ...update.payload, acct: null }, { ...update.payload, acct: '23' },
			{ id: 'a', patch: {} }, { ...update.payload, patch: { _sjOwner: marker } }]) {
			await rejected(payload, marker);
		}
		for (const bad of [{ ...marker, v: 1 }, { ...marker, grants: [] }, { v: 2, ...owner },
			{ ...marker, userId: 0 }, { ...marker, origin: 'https://mail.example.test/path' }]) {
			queue[0].payload = text(JSON.stringify({ ...update.payload, _sjOwner: bad }));
			expect(await api.pending(lease)).toEqual({ ...silent, incomplete: true });
		}
		await expect(api.enqueueDelegated!(lease, target, [{
			...update, payload: { ...update.payload, _sjOwner: marker }
		}])).rejects.toThrow();
		await expect(api.enqueue(lease, [update])).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		const maximum = '9223372036854775807';
		expect(await api.enqueueDelegated!(lease, maximum, [{
			...update, payload: { ...update.payload, acct: maximum }
		}])).toBe('committed');
	});

	it('rejects unresolved submission references before enqueue and when decoding stored operations and issues', async () => {
		const { api, queue, db, issues, lease } = setup();
		const type = 'emailSubmissionSet';
		for (const emailId of [undefined, null, 17, '', '   ', 'tmp_1', '#draft', ' tmp_1', ' draft', 'draft ']) {
			const sub = emailId === undefined ? {} : { emailId };
			const payload = { key: 'send', sub, idempotencyKey: 'once', acct: target };
			await expect(api.enqueueDelegated!(lease, target, [update, { type, payload }])).rejects.toThrow('Mail queue unavailable');
			const body = text(JSON.stringify({ ...payload, _sjOwner: marker }));
			queue[0] = { ...pending, type: text(type), payload: body };
			issues[0] = { ...issue, action_type: text(type), payload: body };
			expect(await api.pending(lease)).toEqual({ ...silent, incomplete: true });
			expect(await api.issues(lease)).toEqual({ rows: [], incomplete: true });
		}
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});

	it('preflights the complete delegated batch and rolls back every insert on a second-row failure', async () => {
		const { sqlite, lease, api, transactionBatch, stored } = delegatedStore();
		const many = Array.from({ length: 65 }, () => update);
		const large = { ...update, payload: { ...update.payload, patch: { subject: 'a'.repeat(524_288) } } };
		for (const commands of [[], many, [large], [update, action]]) {
			await expect(api.enqueueDelegated!(lease, target, commands)).rejects.toThrow('Mail queue unavailable');
		}
		expect(transactionBatch).not.toHaveBeenCalled();
		sqlite.exec("CREATE TRIGGER refuse BEFORE INSERT ON action_queue WHEN NEW.type = 'emailSetDestroy' BEGIN SELECT RAISE(ABORT, 'quota'); END");
		expect(await api.enqueueDelegated!(lease, target, [
			update, { type: 'emailSetDestroy', payload: { id: 'delete', acct: target } }
		])).toBe('unknown');
		expect(transactionBatch).toHaveBeenCalledOnce();
		expect(stored()).toEqual([]);
	});
});

describe('full current and future transaction budget',()=>{
	it('refuses 65 statements and one byte over without splitting or early IPC',async()=>{
		const { db, api, lease } = setup();
		const repeated=Array.from({length:64},()=>action);
		await expect(api.enqueue(lease,[...repeated,action])).rejects.toThrow();
		const exactBytes=1_048_576;
		const slack=exactBytes-3*bytes(fixture.batches.enqueue);
		const actions=(extra:number): QueuedMail[]=>[0,1,2].map(index=>({
			...action,payload:{...action.payload,patch:{subject:action.payload.patch.subject+
			'a'.repeat(Math.floor(slack/3)+(index===0?slack%3+extra:0))}}
		}));
		await expect(api.enqueue(lease,actions(1))).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(await api.enqueue(lease,actions(0))).toBe('committed');
		expect(bytes(db.transactionBatch.mock.calls[0][1])).toBe(exactBytes);
		expect(await api.enqueue(lease,repeated)).toBe('committed');
		expect(db.transactionBatch).toHaveBeenCalledTimes(2);
	});
	it('reserves two claimed statuses and two transport errors before enqueue and Retry',async()=>{
		const {db,api,lease,issues}=setup();
		const maximum=Number.MAX_SAFE_INTEGER;
		const estimate=(payload:string,status:string,error:string)=>{
			const q=[maximum,action.type,payload,status,2,error,maximum];
			return bytes(fixture.batches.failure.map((s,i)=>({
				sql:s.sql,params:i===0?['stale','stateMismatch',maximum,...q]:q
			})));
		};
		const value='a'.repeat(Math.floor((1_048_576-estimate(raw,'pending',''))/2));
		const big={...action,payload:{...action.payload,patch:{subject:action.payload.patch.subject+value}}};
		const payload=JSON.stringify({...big.payload,_sjOwner:{v:1,...owner}});
		expect(estimate(payload,'pending','')).toBeLessThanOrEqual(1_048_576);
		expect(estimate(payload,'awaiting_receipt','transport')-estimate(payload,'pending','')).toBe(36);
		await expect(api.enqueue(lease,[big])).rejects.toThrow();
		issues[0].payload=text(payload);
		const handle=(await api.issues(lease)).rows[0];
		expect(Array.from(handle.subject!)).toHaveLength(256);
		await expect(api.retry(lease,handle)).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		// A confirmed single-row Discard can still fit after Retry failed preflight.
		expect(await api.discard(lease, handle)).toBe('committed');
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		expect(db.transactionBatch.mock.calls[0][1][0].sql).toBe(fixture.batches.discard[0].sql);
	});
});
