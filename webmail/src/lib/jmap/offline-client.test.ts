// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://mail.test/"}
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { Writable } from 'svelte/store';
import type { JmapSession } from '$lib/types/jmap';
import type { PersonalLease } from '$lib/offline/personalQueue';

const mail = 'urn:ietf:params:jmap:mail';
const vendor = 'urn:setjoin:params:jmap:mail';
const submission = 'urn:ietf:params:jmap:submission';
const target = '22';
const delegatedOwner = { v: 2, origin: 'https://mail.test', userId: 17, mailboxId: '71', targetId: target };

// Match the paired discovery emitted by the server. The real grant parser
// has its own tests in personalSession.test.ts. These fixtures let the
// dispatcher see different initial and fresh grants for the same account.
function discovery(primary = '71', grants = ['full_access', 'send_as']): JmapSession {
	const name = 'member' + primary + '@mail.test';
	return {
		apiUrl: 'https://mail.test/jmap', username: name, state: 'fixture',
		downloadUrl: '', uploadUrl: '', eventSourceUrl: '', capabilities: {},
		primaryAccounts: { [mail]: primary },
		accounts: {
			[primary]: { name, isPersonal: true, accountCapabilities: { [mail]: {} } },
			[target]: {
				name: 'shared@mail.test', isPersonal: false, isReadOnly: !grants.includes('full_access'),
				accountCapabilities: {
					[mail]: {}, [vendor]: { delegateGrants: grants },
					...(grants.some(g => g === 'send_as' || g === 'send_on_behalf') ? { [submission]: {} } : {}),
				},
			},
		},
	};
}

// b1r2-011 r3: the REAL JmapMethodError class rides along (importActual) so the
// structured-classification tests below throw exactly what client.ts throws —
// no mocked-class drift.
vi.mock('./client', async () => {
	const actual = await vi.importActual<typeof import('./client')>('./client');
	return {
		emailSet: vi.fn(),
		emailSubmissionSet: vi.fn(),
		loadSession: vi.fn(async () => discovery()),
		JmapMethodError: actual.JmapMethodError
	};
});

// Browser connectivity helpers live in $lib/offline/network; the offline
// action_queue routes through the SQLCipher store (native path, always active
// in these tests because window.setjoinNative.db is set in beforeEach).
vi.mock('$lib/offline/network', () => ({
	isOnline: vi.fn(() => false),
	onNetworkChange: vi.fn(() => () => {}),
}));

vi.mock('$lib/offline/personalSession', async () => {
	const { get, writable } = await import('svelte/store');
	const mailLoginGeneration = writable(1);
	const mailAuthorityRevision = writable(0);
	const lease = Object.freeze({ origin: 'https://mail.test', userId: 17, mailboxId: '71', isCurrent: () => true });
	const personalLease = writable<PersonalLease | null>(lease);
	return {
		personalLease, mailLoginGeneration, mailAuthorityRevision,
		mailLoginSignal: () => new AbortController().signal,
		isDisplayOnlySession: vi.fn((_session: JmapSession | null) => false),
		captureMailLogin() {
			const generation = get(mailLoginGeneration);
			return () => get(mailLoginGeneration) === generation;
		},
		beginPersonalOperation: (owner: PersonalLease) => owner === get(personalLease) ? () => {} : null,
		verifyPersonalLease: vi.fn(async (owner: PersonalLease) => owner === get(personalLease)),
		acceptsPersonalDiscovery: vi.fn((owner: PersonalLease, session: JmapSession) =>
			session?.primaryAccounts?.[mail] === owner.mailboxId),
		allowsDelegatedMail: vi.fn((owner: PersonalLease, id: string, send: boolean, fresh?: JmapSession) => {
			if (owner !== get(personalLease) || id !== target || id === owner.mailboxId) return false;
			const account = (fresh ?? discovery(owner.mailboxId)).accounts[id];
			if (!account || account.isPersonal !== false) return false;
			const caps = account.accountCapabilities;
			const rights = (caps[vendor] as { delegateGrants?: unknown } | undefined)?.delegateGrants;
			if (!caps[mail] || !Array.isArray(rights)) return false;
			return send ? !!caps[submission] && rights.some(g => g === 'send_as' || g === 'send_on_behalf')
				: !account.isReadOnly && rights.includes('full_access');
		}),
		notifyIssueChange: vi.fn(),
	};
});

// Exercise the production parameterized statements with a real SQLite engine.
// The managed SQLCipher tests independently enforce the native authorizer and v3 schema.
const databases = new Set<DatabaseSync>();
afterEach(() => {
	for (const handle of databases) handle.close();
	databases.clear();
});

type StoredOp = { id: number; type: string; payload: string; status: string; attempts: number; last_error: string; created_at: number };
function fakeDb() {
	const database = new DatabaseSync(':memory:');
	databases.add(database);
	database.exec(`
		CREATE TABLE messages(id TEXT PRIMARY KEY,thread_id,received_at,flags,has_attachment,cache_state,synced_at,
			from_,to_,cc,bcc,subject,preview,version,dirty_fields);
		CREATE TABLE messages_fts(id,subject,body,addrs);
		CREATE TABLE message_tags(message_id,tag_id,received_at);
		CREATE TABLE meta_mail(key TEXT PRIMARY KEY,value TEXT NOT NULL);
		CREATE TABLE action_queue(id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}',
			status TEXT NOT NULL DEFAULT 'pending',attempts INTEGER NOT NULL DEFAULT 0,last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0);
		CREATE TABLE sync_issues(id INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT NOT NULL,action_type TEXT NOT NULL,
			payload TEXT NOT NULL DEFAULT '{}',error TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL DEFAULT 0);
	`);
	const exec = vi.fn(async (app: string, sql: string, params: SQLInputValue[] = []) => {
		expect(app).toBe('mail');
		return Number(database.prepare(sql).run(...params).changes);
	});
	return {
		open: vi.fn(async () => {}),
		isOpen: vi.fn(async () => true),
		migrateStore: vi.fn(async (_app: string, version: number) => ({ version })),
		exec,
		query: vi.fn(async (app: string, sql: string, params: SQLInputValue[] = []) => {
			expect(app).toBe('mail');
			return database.prepare(sql).all(...params);
		}),
		transactionBatch: vi.fn(async (app: string, entries: { sql: string; params?: SQLInputValue[] }[]) => {
			database.exec('BEGIN IMMEDIATE');
			try {
				let count = 0;
				for (const row of entries) count += await exec(app, row.sql, row.params);
				database.exec('COMMIT');
				return count;
			} catch (error) {
				database.exec('ROLLBACK');
				throw error;
			}
		}),
		get _actionQueue() {
			return database.prepare('SELECT * FROM action_queue ORDER BY id').all() as StoredOp[];
		},
		get _issues() {
			return database.prepare('SELECT * FROM sync_issues ORDER BY id').all();
		},
		seed(row: Pick<StoredOp, 'id' | 'type' | 'payload' | 'status' | 'attempts'>) {
			database.prepare('INSERT INTO action_queue(id,type,payload,status,attempts,created_at) VALUES (?,?,?,?,?,10)')
				.run(row.id, row.type, row.payload, row.status, row.attempts);
		}
	};
}

describe('native outbox wiring', () => {
	let offlineClient: typeof import('./offline-client');
	let reconcile: typeof import('$lib/offline/reconcile');
	let client: typeof import('./client');
	let db: ReturnType<typeof fakeDb>;

	beforeEach(async () => {
		vi.resetAllMocks(); // clear persisted mock state (isOnline, client.emailSet, etc.) from prior test
		vi.resetModules();
		db = fakeDb();
		(window as unknown as { setjoinNative: object }).setjoinNative = { version: 2, capabilities: ['mailDb'], db };
		client = await import('./client');
		reconcile = await import('$lib/offline/reconcile');
		offlineClient = await import('./offline-client');
	});

	it('offline emailSet puts a bound personal action in the managed queue', async () => {
		await offlineClient.emailSet(null, { 'msg-1': { 'keywords/$seen': true } }, null);
		// Action is in the SQLCipher action_queue
		expect(db._actionQueue).toHaveLength(1);
		expect(db._actionQueue[0].type).toBe('emailSetUpdate');
		expect(JSON.parse(db._actionQueue[0].payload)).toMatchObject({ id: 'msg-1' });
	});

	it.each([null, target])('ATOMICITY: the native batch rolls back both edits on failure for account %s', async account => {
		// The personal path must never clear or modify an unrelated cache patch.
		const { getStore } = await import('$lib/offline/store');
		const store = getStore()!;
		await store.init();
		await store.upsertMessage({
			id: 'msg-a', threadId: 't', receivedAt: 1, flags: [], hasAttachment: false,
			cacheState: 'full', syncedAt: 0, from: '', to: '', cc: '', bcc: '',
			subject: 'S', preview: 'p', tagIds: []
		});
		// Fail the second INSERT after observing the first inside the transaction.
		// The DB proves rollback. The caller cannot distinguish this rejected IPC
		// from a commit with a lost receipt, so it must not report a queued edit.
		const realImpl = db.exec.getMockImplementation()!;
		let writes = 0;
		db.transactionBatch.mockClear();
		db.exec.mockImplementation(async (appKey: string, sql: string, params?: SQLInputValue[]) => {
			if (/INSERT INTO action_queue/i.test(sql) && ++writes === 2) {
				expect(db._actionQueue).toHaveLength(1);
				throw new Error('simulated crash before COMMIT');
			}
			return realImpl(appKey, sql, params);
		});
		const result = await offlineClient.emailSet(null, { 'msg-a': { flags: ['$seen'] }, 'msg-b': {} }, null, account);
		expect(result).toEqual({ kind: 'unknown' });
		expect(writes).toBe(2);
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		await expect(db.transactionBatch.mock.results[0].value).rejects.toThrow('simulated crash before COMMIT');
		expect(db._actionQueue).toHaveLength(0);
		expect(await store.getMessage('msg-a')).toMatchObject({ flags: [], subject: 'S' });
	});

	it.each([null, target])('preserves the committed batch without retrying when its receipt is lost for account %s', async account => {
		const batch = db.transactionBatch.getMockImplementation()!;
		db.transactionBatch.mockImplementationOnce(async (app, entries) => {
			await batch(app, entries);
			throw new Error('no receipt after COMMIT');
		});
		const result = await offlineClient.emailSubmissionSet({ send: { emailId: '103' } }, account);
		expect(result).toEqual({ kind: 'unknown' });
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(1);
		expect(db._actionQueue[0]).toMatchObject({ type: 'emailSubmissionSet', status: 'pending', attempts: 0 });
		expect(client.emailSubmissionSet).not.toHaveBeenCalled();
	});

	it('rewrites a temp-id to the server id before replaying an update', async () => {
		const tmp = reconcile.newTempId();
		await reconcile.mapTempId(tmp, 'srv-77');
		// Enqueue directly via the offline path (uses SQLCipher action_queue).
		await offlineClient.emailSet(null, { [tmp]: { 'keywords/$seen': true } }, null);
		vi.mocked(client.emailSet).mockResolvedValue({ accountId: '71', updated: { 'srv-77': null } });
		// Make isOnline return true so replayPendingActions goes online.
		const { isOnline } = await import('$lib/offline/network');
		vi.mocked(isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();
		expect(client.emailSet).toHaveBeenCalledWith(null, { 'srv-77': { 'keywords/$seen': true } }, null, '71', expect.any(Function));
	});

	it('routes a stale-state rejection to sync_issues (SQLCipher), not silent loss', async () => {
		await offlineClient.emailSet(null, { 'msg-5': {} }, null);
		vi.mocked(client.emailSet).mockRejectedValue(new client.JmapMethodError('stateMismatch'));
		const { isOnline } = await import('$lib/offline/network');
		vi.mocked(isOnline).mockReturnValue(true);

		await offlineClient.replayPendingActions();

		// recordSyncIssue must have inserted a row — not silent loss.
		expect(db._issues).toHaveLength(1);
		// Op is drained from the queue.
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	it('replay reads from SQLCipher action_queue and drains it', async () => {
		// Ensure client.emailSet resolves (not mocked to reject from prior test state).
		vi.mocked(client.emailSet).mockResolvedValue({ accountId: '71', updated: { 'msg-x': null } });
		await offlineClient.emailSet(null, { 'msg-x': {} }, null);
		const { isOnline } = await import('$lib/offline/network');
		vi.mocked(isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();
		// The op was replayed and removed from the SQLCipher queue.
		expect(db._actionQueue).toHaveLength(0);
	});
});

// #756. An explicit target alone cannot identify the initiating login.
// Keep unowned targets in place and quarantine rows without an acct key.
describe('b1r2-011 offline account persistence', () => {
	let offlineClient: typeof import('./offline-client');
	let client: typeof import('./client');
	let db: ReturnType<typeof fakeDb>;

	beforeEach(async () => {
		vi.resetAllMocks();
		vi.resetModules();
		db = fakeDb();
		(window as unknown as { setjoinNative: object }).setjoinNative = { version: 2, capabilities: ['mailDb'], db };
		client = await import('./client');
		offlineClient = await import('./offline-client');
	});

	it('every fresh enqueue path stores either a bound delegate or an explicit personal null', async () => {
		await expect(offlineClient.emailSet(
			{ k1: { subject: 'd' } }, { '101': { 'keywords/$seen': true } }, ['102'], target,
		)).resolves.toMatchObject({ kind: 'queued' });
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(3);
		await offlineClient.emailSubmissionSet({ k2: { identityId: '3', emailId: '103' } }, target);
		await offlineClient.emailSet(null, { '104': {} }, null, null);

		const rows = db._actionQueue.map(r => ({ type: r.type, payload: JSON.parse(r.payload) }));
		expect(rows.map(r => r.type)).toEqual([
			'emailSetUpdate', 'emailSetDestroy', 'emailSetCreate', 'emailSubmissionSet', 'emailSetUpdate'
		]);
		const binding = { acct: target, _sjOwner: delegatedOwner };
		expect(rows[0].payload).toEqual({ ...binding, id: '101', patch: { 'keywords/$seen': true } });
		expect(rows[1].payload).toEqual({ ...binding, id: '102' });
		expect(rows[2].payload).toEqual({ ...binding, key: 'k1', msg: { subject: 'd' } });
		expect(rows[3].payload).toEqual({
			...binding, key: 'k2', sub: { identityId: '3', emailId: '103' }, idempotencyKey: expect.any(String),
		});
		expect(rows[3].payload.idempotencyKey.length).toBeGreaterThan(0);
		expect(rows[4].payload).toEqual({
			id: '104', patch: {}, acct: null, _sjOwner: { v: 1, origin: 'https://mail.test', userId: 17, mailboxId: '71' },
		});
	});

	it('replays all four delegated commands once, without local metadata or personal cache writes', async () => {
		const { getStore } = await import('$lib/offline/store');
		const store = getStore()!;
		const clear = vi.spyOn(store, 'clearDirty');
		const legacy = vi.spyOn(store, 'enqueueOptimisticEdit');
		await offlineClient.emailSet({ k1: { subject: 'd' } }, { '101': { subject: 'edit' } }, ['102'], target);
		await offlineClient.emailSubmissionSet({ k2: { identityId: '3', emailId: '103' } }, target);
		const { idempotencyKey } = JSON.parse(db._actionQueue[3].payload);
		expect(await store.listPendingOps()).toEqual([]);
		expect(legacy).not.toHaveBeenCalled();
		vi.mocked(client.emailSet)
			.mockResolvedValueOnce({ accountId: target, updated: { '101': null } })
			.mockResolvedValueOnce({ accountId: target, destroyed: ['102'] })
			.mockResolvedValueOnce({ accountId: target, created: { k1: { id: '104' } } });
		const receipt = { id: '105', emailId: '103' };
		vi.mocked(client.emailSubmissionSet).mockResolvedValue({ accountId: target, created: { k2: receipt } });
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();
		await offlineClient.replayPendingActions();

		expect(vi.mocked(client.emailSet).mock.calls).toEqual([
			[null, { '101': { subject: 'edit' } }, null, target, expect.any(Function)],
			[null, null, ['102'], target, expect.any(Function)],
			[{ k1: { subject: 'd' } }, null, null, target, expect.any(Function)],
		]);
		expect(vi.mocked(client.emailSubmissionSet).mock.calls).toEqual([
			[{ k2: { identityId: '3', emailId: '103', idempotencyKey } }, target, expect.any(Function)],
		]);
		expect(clear).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual([]);
		expect(db._issues).toEqual([]);
	});

	it('a pre-fix legacy queue row with no serialized account is NOT replayed against the primary and lands in sync_issues', async () => {
		vi.mocked(client.emailSet).mockResolvedValue({} as never);
		// Legacy fixture: pre-fix row shape (no acct key in the payload).
		db.seed({
			id: 901, type: 'emailSetCreate',
			payload: JSON.stringify({ key: 'k-legacy', msg: { subject: 'old' } }),
			status: 'pending', attempts: 0
		});
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();

		// Never issued against any account — non-executable at replay.
		expect(client.emailSet).not.toHaveBeenCalled();
		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].kind).toBe('rejected');
		expect(db._issues[0].action_type).toBe('emailSetCreate');
		expect(JSON.parse(db._issues[0].payload as string)).toMatchObject({ key: 'k-legacy' });
		// Drained from the queue; user re-confirms or discards via sync_issues.
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	it('a per-item notUpdated failure in a RESOLVED setResponse routes to sync_issues before ack', async () => {
		// Real response path (the old test mocked `new Error('serverNotFound')`,
		// bypassing the bucket inspection): the gateway folds an updated-already-
		// gone id into notUpdated and RESOLVES — there is no throw to catch.
		vi.mocked(client.emailSet).mockResolvedValue({
			accountId: target, notUpdated: { '109': { type: 'notFound', description: 'Email not found' } }
		} as never);
		await offlineClient.emailSet(null, { '109': {} }, null, target);
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();

		// Recorded, not silently acked: kind/classification comes from the
		// STRUCTURED type field, not the description prose.
		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].kind).toBe('rejected');
		expect(db._issues[0].action_type).toBe('emailSetUpdate');
		expect(db._issues[0].error).toBe('rejected');
		expect(JSON.parse(db._issues[0].payload as string)).toMatchObject({ id: '109', _sjOwner: delegatedOwner });
		// Drained from the queue like the method-level rejection path.
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	it('a per-item notDestroyed failure in a RESOLVED setResponse routes to sync_issues before ack', async () => {
		// The gateway folds destroyed-already-gone ids into notDestroyed as
		// {"type":"notFound"} and still resolves (internal/jmap parse.go:108).
		vi.mocked(client.emailSet).mockResolvedValue({
			accountId: target, notDestroyed: { '107': { type: 'notFound' } }
		} as never);
		await offlineClient.emailSet(null, null, ['107'], target);
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();

		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].kind).toBe('rejected');
		expect(db._issues[0].action_type).toBe('emailSetDestroy');
		expect(db._issues[0].error).toBe('rejected');
		expect(JSON.parse(db._issues[0].payload as string)).toMatchObject({ id: '107', _sjOwner: delegatedOwner });
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	it('a method-level notFound with an innocent description routes to sync_issues (structured type, not prose)', async () => {
		// The r3 HOLD scenario, fixed at the source: client.ts now throws
		// JmapMethodError carrying the STRUCTURED type, so a notFound whose
		// description contains NO vocabulary token ("Message was deleted") still
		// classifies from err.jmapType — it can no longer reach the retry path
		// via description matching, because none happens.
		vi.mocked(client.emailSet).mockRejectedValue(
			new client.JmapMethodError('notFound', 'Message was deleted')
		);
		await offlineClient.emailSet(null, { '109': {} }, null, target);
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();

		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].kind).toBe('rejected');
		expect(db._issues[0].error).toBe('rejected');
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	it('a method-level error whose description OMITS the token still classifies from its structured type (r2 ceiling closed)', async () => {
		// The r2 flagged ceiling: 'forbidden' → description 'fixed:access denied'
		// carries no vocabulary token, so prose matching could never recover the
		// type. With JmapMethodError the classification reads jmapType directly.
		vi.mocked(client.emailSet).mockRejectedValue(
			new client.JmapMethodError('forbidden', 'fixed:access denied')
		);
		await offlineClient.emailSet(null, { '109': {} }, null, target);
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();

		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].kind).toBe('rejected');
		expect(db._issues[0].error).toBe('forbidden');
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	it('a method-level error with no description classifies from the type alone', async () => {
		// `description || type` fallback: the message IS the type; classification
		// reads jmapType either way.
		vi.mocked(client.emailSet).mockRejectedValue(new client.JmapMethodError('stateMismatch'));
		await offlineClient.emailSet(null, { '109': {} }, null, target);
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		await offlineClient.replayPendingActions();

		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].kind).toBe('stale');
		expect(db._issues[0].error).toBe('stateMismatch');
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);
	});

	// A new error type or transport prose is not a receipt. Repeating the
	// request could repeat a committed write (#756, RFC 8620 §3.6.2).
	it.each(['unknown method', 'spaced prose', 'HTTP 500', 'partial effect'] as const)(
		'keeps the original delegated claim awaiting a receipt after %s', async kind => {
			const failures = {
				'unknown method': new client.JmapMethodError('novelFutureType', 'something new'),
				'spaced prose': new Error('Email not found'),
				'HTTP 500': new Error('JMAP error: 500'),
				'partial effect': new client.JmapMethodError('serverPartialFail', 'forbidden'),
			};
			vi.mocked(client.emailSet).mockRejectedValue(failures[kind]);
			await offlineClient.emailSet(null, { '109': {} }, null, target);
			const [original] = db._actionQueue;
			vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
			await offlineClient.replayPendingActions();
			await offlineClient.replayPendingActions();
			expect(client.emailSet).toHaveBeenCalledOnce();
			expect(db._issues).toEqual([]);
			expect(db._actionQueue).toEqual([{ ...original, status: 'awaiting_receipt' }]);
		},
	);

	it.each(['serverUnavailable', 'rateLimit'])('only retries a definite %s refusal up to the bound', async type => {
		vi.mocked(client.emailSet).mockRejectedValue(new client.JmapMethodError(type, 'private details'));
		await offlineClient.emailSet(null, { '109': {} }, null, target);
		const [original] = db._actionQueue;
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		for (const attempts of [1, 2, 3]) {
			await offlineClient.replayPendingActions();
			expect(db._actionQueue).toEqual([{
				...original, status: attempts === 3 ? 'failed' : 'pending', attempts, last_error: 'transport',
			}]);
		}
		await offlineClient.replayPendingActions();
		expect(client.emailSet).toHaveBeenCalledTimes(3);
		expect(db._issues).toEqual([]);
	});
});

// A8: the drain is INVOKED at the lifecycle seams the owner chose — app
// bootstrap after the first successful JMAP Session acquisition and each
// reconnect transition (browser online/offline + the JMAP push websocket
// reconnection, tested in websocket.test.ts). There is no manual-UI replay.
// The identity-generation fence is replay-internal (acct passthrough,
// b1r2-011): these tests pin that triggers firing under a freshly acquired
// session never double-drain or retarget a queued op.
describe('A8 drain wiring (bootstrap + reconnect)', () => {
	let offlineClient: typeof import('./offline-client');
	let client: typeof import('./client');
	let db: ReturnType<typeof fakeDb>;

	beforeEach(async () => {
		vi.resetAllMocks(); // clear persisted mock state (isOnline, client.emailSet, etc.) from prior test
		vi.resetModules();
		db = fakeDb();
		(window as unknown as { setjoinNative: object }).setjoinNative = { version: 2, capabilities: ['mailDb'], db };
		client = await import('./client');
		offlineClient = await import('./offline-client');
	});

	it('a reconnect transition invokes the drain through the registered online/offline listener', async () => {
		const { onNetworkChange } = await import('$lib/offline/network');
		vi.mocked(client.emailSet).mockResolvedValue({ accountId: target, updated: { '301': null } });
		await offlineClient.emailSet(null, { '301': {} }, null, target);

		// Module init registered exactly one reconnect handler on the existing seam.
		expect(onNetworkChange).toHaveBeenCalledTimes(1);
		const onNetwork = vi.mocked(onNetworkChange).mock.calls[0][0];
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		onNetwork(true); // reconnect transition
		await vi.waitFor(() => expect(db._actionQueue).toEqual([]));
		expect(client.emailSet).toHaveBeenCalledWith(null, { '301': {} }, null, target, expect.any(Function));
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(0);

		// The offline transition never drains.
		onNetwork(false);
		expect(client.emailSet).toHaveBeenCalledTimes(1);
	});

	it('a drain failure is contained (fire-and-forget), not an unhandled rejection', async () => {
		const { onNetworkChange } = await import('$lib/offline/network');
		vi.mocked(client.loadSession).mockRejectedValue(new Error('JMAP error: 503'));
		await offlineClient.emailSet(null, { '302': {} }, null, target);
		const onNetwork = vi.mocked(onNetworkChange).mock.calls[0][0];
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		// The trigger never surfaces the failure (no throw, no unhandled rejection).
		expect(() => onNetwork(true)).not.toThrow();
		await new Promise((resolve) => setTimeout(resolve, 0)); // flush the rejection path
		// The op stays queued for the next trigger — the failed drain lost nothing.
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(1);
	});

	it('bootstrap: the first Session acquisition drains, once per page lifetime', async () => {
		const { isOnline } = await import('$lib/offline/network');
		const { jmapSession } = await import('$lib/stores/session');
		// Queue while offline (default isOnline → undefined = falsy), with a
		// transient failure so the op stays queued and a second drain would be
		// observable.
		vi.mocked(client.emailSet).mockRejectedValue(new client.JmapMethodError('serverUnavailable'));
		await offlineClient.emailSet(null, { '303': {} }, null, target);
		vi.mocked(isOnline).mockReturnValue(true);

		jmapSession.set({} as never); // first successful Session acquisition at app bootstrap
		await vi.waitFor(() => expect(db._actionQueue[0].attempts).toBe(1));
		expect(client.emailSet).toHaveBeenCalledTimes(1); // refused once and still queued

		// A later acquisition (token refresh re-loads caps) must NOT re-drain:
		// the bootstrap trigger is once per lifetime; reconnect seams own the rest.
		jmapSession.set({} as never);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(client.emailSet).toHaveBeenCalledTimes(1);
	});

	it('bootstrap stays quiet while offline (the reconnect seam owns the later drain)', async () => {
		const { isOnline } = await import('$lib/offline/network');
		const { jmapSession } = await import('$lib/stores/session');
		vi.mocked(isOnline).mockReturnValue(false);
		await offlineClient.emailSet(null, { '304': {} }, null, target);

		jmapSession.set({} as never);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(client.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue.filter((r) => r.status === 'pending')).toHaveLength(1);
	});

	it('overlapping triggers collapse on the in-flight guard (no double replay)', async () => {
		const { onNetworkChange } = await import('$lib/offline/network');
		let release!: () => void;
		vi.mocked(client.loadSession).mockReturnValue(
			new Promise((resolve) => { release = () => resolve(discovery()); }) as never
		);
		vi.mocked(client.emailSet).mockResolvedValue({ accountId: target, updated: { '305': null } });
		await offlineClient.emailSet(null, { '305': {} }, null, target);

		const onNetwork = vi.mocked(onNetworkChange).mock.calls[0][0];
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		onNetwork(true);
		onNetwork(true); // second trigger while the first drain is mid-flight
		release();
		await vi.waitFor(() => expect(db._actionQueue).toEqual([]));
		expect(client.emailSet).toHaveBeenCalledTimes(1); // exactly one drain issued the op
	});

	it('a bootstrap trigger during an in-flight reconnect drain neither double-replays nor re-targets the op (identity fence)', async () => {
		const { onNetworkChange, isOnline } = await import('$lib/offline/network');
		const { jmapSession } = await import('$lib/stores/session');
		vi.mocked(isOnline).mockReturnValue(false);
		let release!: () => void;
		vi.mocked(client.loadSession).mockReturnValue(
			new Promise((resolve) => { release = () => resolve(discovery()); }) as never
		);
		vi.mocked(client.emailSet).mockResolvedValue({ accountId: target, updated: { '306': null } });
		await offlineClient.emailSet(null, { '306': {} }, null, target);

		const onNetwork = vi.mocked(onNetworkChange).mock.calls[0][0];
		vi.mocked((await import('$lib/offline/network')).isOnline).mockReturnValue(true);
		onNetwork(true); // reconnect drain starts (gated inside loadSession)
		jmapSession.set({} as never); // bootstrap trigger arrives mid-flight — guard must absorb it
		release();
		await vi.waitFor(() => expect(db._actionQueue).toEqual([]));
		expect(client.emailSet).toHaveBeenCalledTimes(1);
		// The op replayed under the identity that queued it — the mid-flight
		// session acquisition never re-targeted or duplicated it.
		expect(client.emailSet).toHaveBeenCalledWith(null, { '306': {} }, null, target, expect.any(Function));
	});
});

// #756: positively owned operations use the primary mailbox bound at enqueue.
// Confirm wire identity and committed state independently of the decoder.
describe('personal offline mutations', () => {
	let offline: typeof import('./offline-client');
	let online: typeof import('./client');
	let lifecycle: typeof import('$lib/offline/personalSession');
	let network: typeof import('$lib/offline/network');
	let db: ReturnType<typeof fakeDb>;
	let owner: PersonalLease;
	let admission: Writable<PersonalLease | null>;

	beforeEach(async () => {
		vi.resetAllMocks();
		vi.resetModules();
		db = fakeDb();
		(window as unknown as { setjoinNative: object }).setjoinNative = { version: 2, capabilities: ['mailDb'], db };
		lifecycle = await import('$lib/offline/personalSession');
		network = await import('$lib/offline/network');
		online = await import('./client');
		offline = await import('./offline-client');
		admission = lifecycle.personalLease as Writable<PersonalLease | null>;
		owner = { origin: 'https://mail.test', userId: 17, mailboxId: '71', isCurrent: () => true };
		admission.set(owner);
		vi.mocked(network.isOnline).mockReturnValue(false);
		vi.mocked(online.loadSession).mockResolvedValue(discovery());
	});

	it('pins restored personal reply writes without changing their queued owner or delegated destination', async () => {
		const options = { personalAccountId: owner.mailboxId };
		const create = { draft: { subject: 'Saved reply', inReplyTo: '47' } };
		const send = { send: { emailId: '81' } };
		const other = { personalAccountId: '82' };
		await expect(offline.emailSet(create, null, null, null, other)).rejects.toThrow('unavailable');
		await expect(offline.emailSubmissionSet(send, null, other)).rejects.toThrow('unavailable');
		await expect(offline.emailSet(create, null, null, target, options)).rejects.toThrow('unavailable');
		await expect(offline.emailSubmissionSet(send, null, { personalAccountId: '01' })).rejects.toThrow('unavailable');
		expect(db._actionQueue).toHaveLength(0);
		await expect(offline.emailSet(create, null, null, null, options)).resolves.toMatchObject({ kind: 'queued' });
		await expect(offline.emailSubmissionSet(send, null, options)).resolves.toMatchObject({ kind: 'queued' });
		expect(db._actionQueue.map(row => JSON.parse(row.payload))).toEqual([
			expect.objectContaining({ acct: null, msg: create.draft, _sjOwner: expect.objectContaining({ v: 1, mailboxId: '71' }) }),
			expect.objectContaining({ acct: null, sub: send.send, _sjOwner: expect.objectContaining({ v: 1, mailboxId: '71' }) }),
		]);
	});

	it('sends a pinned personal reply to its explicit online mailbox through both stages', async () => {
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValueOnce({ accountId: '71', created: { draft: { id: '81' } } });
		vi.mocked(online.emailSubmissionSet).mockResolvedValueOnce({ accountId: '71', created: { send: { id: '82' } } });
		const options = { personalAccountId: '71' };
		const create = { draft: { inReplyTo: '47' } };
		const send = { send: { emailId: '81' } };
		await expect(offline.emailSet(create, null, null, null, options)).resolves.toMatchObject({ kind: 'online' });
		await expect(offline.emailSubmissionSet(send, null, options)).resolves.toMatchObject({ kind: 'online' });
		expect(online.emailSet).toHaveBeenCalledWith(create, null, null, '71', expect.any(Function));
		expect(online.emailSubmissionSet).toHaveBeenCalledWith(send, '71', expect.any(Function));
		await expect(offline.emailSubmissionSet(send, target, options)).rejects.toThrow('unavailable');
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(0);
	});

	it('refuses a native personal gesture without a verified registration and never downgrades a lost admission', async () => {
		admission.set(null);
		await expect(offline.emailSet(null, { one: {} }, null)).rejects.toThrow();
		await expect(offline.emailSubmissionSet({ s: { emailId: 'one' } })).rejects.toThrow();
		expect(db.exec).not.toHaveBeenCalled();
		admission.set(owner);
		vi.mocked(lifecycle.verifyPersonalLease).mockImplementationOnce(async () => {
			admission.set(null);
			return true;
		});
		await expect(offline.emailSet(null, { one: {} }, null)).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});

	async function cachedArchive() {
		const { getStore } = await import('$lib/offline/store');
		const { rememberInbox } = await import('$lib/offline/readpath');
		const { offline: state } = await import('$lib/offline/state.svelte');
		const { InboxStore } = await import('$lib/stores/inboxStore.svelte');
		const { EmailActionStore } = await import('$lib/stores/emailActionStore.svelte');
		await rememberInbox(owner, [{ id: '11', name: 'Inbox', role: 'inbox' }]);
		await getStore()!.upsertMessage({
			id: '42', threadId: '42', receivedAt: 10, flags: [], hasAttachment: false,
			cacheState: 'meta', syncedAt: 0, subject: 'Local copy', preview: '',
			from: 'a@x', to: 'b@y', cc: '', bcc: '', tagIds: ['11', '13'],
		});
		vi.mocked(network.isOnline).mockReturnValue(true);
		state.setWorkOffline(true);
		const inbox = new InboxStore();
		const actions = new EmailActionStore(inbox);
		await inbox.loadEmails();
		const email = inbox.emails[0];
		inbox.selectedEmail = email;
		expect(email.id).toBe('42');
		expect(email.mailboxIds).toEqual({});
		const archive = () => actions.dispatch({ type: 'archive', email });
		const close = () => { inbox.teardown(); state.setWorkOffline(false); };
		return { inbox, email, archive, close };
	}

	// #756, Webmail DOX, Personal queue receipts. Simulate a renderer module
	// reload while keeping the same in-memory SQLite database.
	async function replayCachedArchive(receiptId: string) {
		const local = await cachedArchive();
		let pending: StoredOp;
		try {
			await expect(local.archive()).resolves.toEqual({ pending: true });
			expect(local.inbox.selectedEmail).toBe(local.email);
			expect(online.loadSession).not.toHaveBeenCalled();
			expect(online.emailSet).not.toHaveBeenCalled();
			expect(db._actionQueue).toHaveLength(1);
			pending = db._actionQueue[0];
			expect(pending).toMatchObject({ type: 'emailSetUpdate', status: 'pending', attempts: 0, last_error: '' });
			expect(JSON.parse(pending.payload)).toEqual({
				id: '42', patch: { 'mailboxIds/11': null }, acct: null,
				_sjOwner: { v: 1, origin: owner.origin, userId: owner.userId, mailboxId: owner.mailboxId },
			});
		} finally {
			vi.mocked(network.isOnline).mockReturnValue(false);
			local.close();
		}

		// resetModules retains the mocked stores and their subscribers. Retire
		// any waiting drain before publishing the replacement lease.
		admission.set(null);
		(lifecycle.mailLoginGeneration as Writable<number>).update(n => n + 1);
		vi.resetModules();
		const link = vi.mocked((await import('$lib/offline/network')).isOnline);
		link.mockReturnValue(false);
		const resumed = await import('./offline-client');
		const session = await import('$lib/offline/personalSession');
		const wire = await import('./client');
		const queue = (await import('$lib/offline/store')).getStore()!.personalQueue!;
		const settle = vi.spyOn(queue, 'settle');
		let atDispatch: StoredOp[] | undefined;
		let currentAtDispatch: boolean | undefined;
		vi.mocked(wire.loadSession).mockResolvedValue(discovery());
		vi.mocked(wire.emailSet).mockImplementation(async (_create, _update, _destroy, _account, current) => {
			atDispatch = db._actionQueue;
			currentAtDispatch = current?.();
			return { accountId: '71', updated: { [receiptId]: null } };
		});
		const successor = { ...owner };
		(session.personalLease as Writable<PersonalLease | null>).set(successor);
		expect(wire.loadSession).not.toHaveBeenCalled();
		expect(wire.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual([pending]);

		link.mockReturnValue(true);
		await resumed.replayPendingActions();
		const claimed = [{ ...pending, status: 'awaiting_receipt' }];
		expect(wire.loadSession).toHaveBeenCalledExactlyOnceWith({ fresh: true, stillCurrent: expect.any(Function) });
		expect(currentAtDispatch).toBe(true);
		expect(atDispatch).toEqual(claimed);
		expect(wire.emailSet).toHaveBeenCalledTimes(1);
		const afterReply = db._actionQueue;
		expect(db._issues).toEqual([]);
		await resumed.replayPendingActions();
		expect(wire.emailSet).toHaveBeenCalledTimes(1);
		expect(wire.emailSet).toHaveBeenCalledWith(null, { '42': { 'mailboxIds/11': null } }, null, '71', expect.any(Function));
		expect(db._issues).toEqual([]);
		return { pending, claimed, afterReply, settle, successor };
	}

	it('queues only the cached Inbox removal and replays it exactly once after a restart', async () => {
		const { pending, afterReply, settle, successor } = await replayCachedArchive('42');
		expect(settle).toHaveBeenCalledExactlyOnceWith(successor, expect.objectContaining({
			id: pending.id, type: pending.type, personal: true,
		}), 'ack');
		await expect(settle.mock.results[0].value).resolves.toBe('committed');
		expect(afterReply).toEqual([]);
		expect(db._actionQueue).toEqual([]);
	});

	it('keeps the cached Inbox removal claimed without resending after a receipt for another message', async () => {
		const { claimed, afterReply, settle } = await replayCachedArchive('43');
		expect(settle).not.toHaveBeenCalled();
		expect(afterReply).toEqual(claimed);
		expect(db._actionQueue).toEqual(claimed);
	});

	it.each(['lease', 'workspace', 'logout', 'quota'])('does not claim a cached Archive after %s failure', async failure => {
		const local = await cachedArchive();
		try {
			if (failure === 'lease') admission.set({ ...owner });
			if (failure === 'workspace') local.inbox.accountOverride = target;
			if (failure === 'logout') vi.mocked(lifecycle.verifyPersonalLease).mockImplementationOnce(async () => {
				(lifecycle.mailLoginGeneration as Writable<number>).update(n => n + 1);
				return true;
			});
			if (failure === 'quota') db.transactionBatch.mockRejectedValueOnce(new Error('full'));
			if (failure === 'lease' || failure === 'workspace') await expect(local.archive()).resolves.toBeNull();
			else await expect(local.archive()).rejects.toThrow();
			expect(db._actionQueue).toEqual([]);
			expect(online.loadSession).not.toHaveBeenCalled();
			expect(online.emailSet).not.toHaveBeenCalled();
		} finally {
			local.close();
		}
	});

	it('distinguishes an uncommitted browser action, guarded online-only writes and a retained draft', async () => {
		delete (window as unknown as { setjoinNative?: object }).setjoinNative;
		await expect(offline.emailSet(null, { one: {} }, null)).resolves.toEqual({ offline: true });
		await expect(offline.emailSet(null, null, ['prior'], null, { onlineOnly: true })).rejects.toThrow();
		await expect(offline.emailSubmissionSet({ s: { emailId: 'two' } })).resolves.toEqual({ offline: true });
		await expect(offline.emailSet(null, null, ['601'], target)).resolves.toEqual({ offline: true });
		await expect(offline.emailSubmissionSet({ s: { emailId: '602' } }, target)).resolves.toEqual({ offline: true });
		expect(db.exec).not.toHaveBeenCalled();
	});

	it('rejects supplied metadata before any write and queues the full gesture in order', async () => {
		await expect(offline.emailSet(null, { one: { _sjOwner: {} } }, null)).rejects.toThrow();
		await expect(offline.emailSubmissionSet({ key: { emailId: '200', _sjOwner: {} } }, target)).rejects.toThrow();
		expect(db.exec).not.toHaveBeenCalled();
		const result = await offline.emailSet(null, { a: { subject: 'A' }, b: { subject: 'B' } }, ['c']);
		expect(result).toEqual({ kind: 'queued', offline: true, operation: 'edit' });
		expect(db.transactionBatch).toHaveBeenCalledTimes(1);
		expect(db._actionQueue.map(r => JSON.parse(r.payload).id)).toEqual(['a', 'b', 'c']);
		for (const row of db._actionQueue) {
			expect(JSON.parse(row.payload)).toMatchObject({
				acct: null, _sjOwner: { origin: 'https://mail.test', userId: 17, mailboxId: '71', v: 1 }
			});
		}
	});

	// #756, Webmail DOX: a historical null override identifies no owner.
	// Neither reconnect nor a newly approved primary can give it one.
	it('preserves all four unowned primary commands and their diagnostics across repeated A → B → A reconnects', async () => {
		const { getStore } = await import('$lib/offline/store');
		const store = getStore()!;
		const commands = [
			{ type: 'emailSetUpdate', payload: { id: 'tmp_old', patch: { subject: '旧稿' }, acct: null } },
			{ type: 'emailSetDestroy', payload: { id: 'old-message', acct: null } },
			{ type: 'emailSetCreate', payload: { key: 'draft', msg: { subject: 'old draft' }, acct: null } },
			{ type: 'emailSubmissionSet', payload: {
				key: 'send', sub: { emailId: 'old-draft' }, idempotencyKey: 'old-send', acct: null
			} }
		];
		for (const [index, command] of commands.entries()) {
			db.seed({
				id: index + 1, type: command.type, payload: JSON.stringify(command.payload),
				status: 'pending', attempts: index % 3
			});
		}
		await store.setMeta('idmap:tmp_old', 'mapped-old');
		await store.recordSyncIssue({
			kind: 'stale', actionType: commands[0].type, payload: commands[0].payload, error: 'stateMismatch'
		});
		const original = db._actionQueue;
		const diagnostics = db._issues;
		expect(original).toHaveLength(4);
		expect(diagnostics).toHaveLength(1);
		db.exec.mockClear();
		const lookup = vi.spyOn(store, 'getMeta');
		const reconnect = vi.mocked(network.onNetworkChange).mock.calls[0][0];
		vi.mocked(network.isOnline).mockReturnValue(true);
		for (const current of [owner, { ...owner, userId: 42, mailboxId: '83' }, { ...owner }]) {
			admission.set(null);
			(lifecycle.mailLoginGeneration as Writable<number>).update(n => n + 1);
			vi.mocked(online.loadSession).mockResolvedValue(discovery(current.mailboxId));
			admission.set(current);
			for (let pass = 0; pass < 2; pass++) {
				reconnect(true);
				await offline.replayPendingActions();
				expect(db._actionQueue).toEqual(original);
				expect(db._issues).toEqual(diagnostics);
				expect(await store.personalQueue!.issues(current)).toEqual({ rows: [], incomplete: false });
				expect(await store.pendingMessageIds(current)).toEqual(new Set(['tmp_old', 'mapped-old', 'old-message']));
			}
		}
		expect(online.loadSession).toHaveBeenCalledTimes(6);
		expect(lookup).not.toHaveBeenCalled();
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(online.emailSubmissionSet).not.toHaveBeenCalled();
		expect(lifecycle.notifyIssueChange).not.toHaveBeenCalled();
		expect(db.exec).not.toHaveBeenCalled();
		expect(db.transactionBatch).not.toHaveBeenCalled();
	});

	it('drains only verified personal and delegated neighbors beside unowned, foreign and damaged primary rows', async () => {
		const old = { id: 'old', patch: { subject: 'retain' }, acct: null };
		for (const [index, data] of [
			old, { ...old, _sjOwner: { v: 1, origin: owner.origin, userId: 31, mailboxId: '71' } },
			{ ...old, _sjOwner: null },
			{ ...old, acct: target, _sjOwner: { ...delegatedOwner, targetId: '23' } },
			{ ...old, acct: target, _sjOwner: { ...delegatedOwner, extra: 'untrusted' } },
			{ ...old, acct: target, _sjOwner: { ...delegatedOwner, v: 1 } },
			{ ...old, _sjOwner: delegatedOwner },
		].entries()) {
			db.seed({ id: index + 1, type: 'emailSetUpdate', payload: JSON.stringify(data), status: 'pending', attempts: 0 });
		}
		const retained = db._actionQueue;
		await offline.emailSet(null, { mine: { subject: 'personal' } }, null);
		await offline.emailSet(null, { '601': { subject: 'delegate' } }, null, target);
		vi.mocked(online.emailSet)
			.mockResolvedValueOnce({ accountId: '71', updated: { mine: null } })
			.mockResolvedValueOnce({ accountId: target, updated: { '601': null } });
		vi.mocked(network.isOnline).mockReturnValue(true);
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(vi.mocked(online.emailSet).mock.calls).toEqual([
			[null, { mine: { subject: 'personal' } }, null, '71', expect.any(Function)],
			[null, { '601': { subject: 'delegate' } }, null, target, expect.any(Function)]
		]);
		expect(online.emailSubmissionSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual(retained);
		expect(db._issues).toEqual([]);
	});

	it.each([
		{ acct: null }, { acct: undefined }, { acct: '' }, { acct: '  \t' }, { acct: 71 }, { acct: target }
	])('skips an invalid account supplied by an adapter before ID resolution and drains the next row, case %#', async ({ acct }) => {
		const { getStore } = await import('$lib/offline/store');
		const store = getStore()!;
		const queue = store.personalQueue!;
		await offline.emailSet({ valid: { subject: 'delegate' } }, null, null, '22');
		const batch = await queue.pending(owner);
		expect(batch.rows).toHaveLength(1);
		const invalid = {
			id: 90, type: 'emailSetUpdate', personal: false, payload: { id: 'tmp_unowned', patch: {}, acct }
		};
		vi.spyOn(queue, 'pending').mockResolvedValueOnce({ ...batch, rows: [invalid, ...batch.rows] });
		const lookup = vi.spyOn(store, 'getMeta');
		const clear = vi.spyOn(store, 'clearDirty');
		const ack = vi.spyOn(store, 'ackOp');
		const fail = vi.spyOn(store, 'failOp');
		const settle = vi.spyOn(queue, 'settle');
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: target, created: { valid: { id: '603' } } });
		vi.mocked(network.isOnline).mockReturnValue(true);
		await offline.replayPendingActions();
		expect(lookup).not.toHaveBeenCalled();
		expect(clear).not.toHaveBeenCalled();
		expect(fail).not.toHaveBeenCalled();
		expect(ack).not.toHaveBeenCalled();
		expect(settle).toHaveBeenCalledOnce();
		expect(settle).toHaveBeenCalledWith(owner, expect.objectContaining({
			id: batch.rows[0].id, personal: true, delegatedTarget: target,
		}), 'ack');
		expect(vi.mocked(online.emailSet).mock.calls).toEqual([
			[{ valid: { subject: 'delegate' } }, null, null, '22', expect.any(Function)]
		]);
		expect(online.emailSubmissionSet).not.toHaveBeenCalled();
		expect(db._issues).toEqual([]);
		expect(db._actionQueue).toEqual([]);
	});

	// #756.9. The same target can be present in two members' paired sessions.
	// A legacy acct identifies a destination but cannot attribute a command.
	it('withholds all old explicit rows across A → B → A and binds each new edit to its initiating login', async () => {
		const { getStore } = await import('$lib/offline/store');
		const store = getStore()!;
		const old = [
			{ type: 'emailSetUpdate', payload: { id: 'tmp_old', patch: { subject: 'legacy' }, acct: target } },
			{ type: 'emailSetDestroy', payload: { id: '502', acct: target } },
			{ type: 'emailSetCreate', payload: { key: 'old', msg: { subject: 'old draft' }, acct: target } },
			{ type: 'emailSubmissionSet', payload: { key: 'old', sub: { emailId: '503' }, idempotencyKey: 'old-key', acct: target } },
		];
		for (const [index, command] of old.entries()) {
			db.seed({ id: index + 1, type: command.type, payload: JSON.stringify(command.payload), status: 'pending', attempts: index % 3 });
		}
		await db.exec('mail', 'UPDATE action_queue SET last_error=? WHERE id=2', ['legacy detail']);
		await store.setMeta('idmap:tmp_old', '501');
		const original = db._actionQueue;
		expect(original).toHaveLength(4);
		expect(await store.listPendingOps()).toEqual([]);
		expect((await store.personalQueue!.pending(owner)).rows).toEqual([]);
		await offline.emailSet(null, { '504': { subject: 'A' } }, null, target);
		const a = db._actionQueue[4];
		const switchTo = (lease: PersonalLease) => {
			admission.set(null);
			(lifecycle.mailLoginGeneration as Writable<number>).update(n => n + 1);
			vi.mocked(online.loadSession).mockResolvedValue(discovery(lease.mailboxId));
			admission.set(lease);
		};
		vi.mocked(network.isOnline).mockReturnValue(true);
		for (const current of [
			{ ...owner, origin: 'https://other.test' }, { ...owner, userId: 42 }, { ...owner, mailboxId: '83' },
		]) {
			switchTo(current);
			await offline.replayPendingActions();
			expect(db._actionQueue).toEqual([...original, a]);
			expect(online.emailSet).not.toHaveBeenCalled();
		}

		const other = { ...owner, userId: 42, mailboxId: '83' };
		switchTo(other);
		expect(await store.pendingMessageIds(other)).toEqual(new Set(['tmp_old', '501', '502', '504']));
		vi.mocked(network.isOnline).mockReturnValue(false);
		await offline.emailSet(null, { '504': { subject: 'B' } }, null, target);
		expect(JSON.parse(db._actionQueue[5].payload)._sjOwner).toEqual({ ...delegatedOwner, userId: 42, mailboxId: '83' });
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: target, updated: { '504': null } });
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(db._actionQueue).toEqual([...original, a]);
		expect(online.emailSet).toHaveBeenCalledExactlyOnceWith(null, { '504': { subject: 'B' } }, null, target, expect.any(Function));
		switchTo({ ...owner });
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledTimes(2);
		expect(online.emailSet).toHaveBeenLastCalledWith(null, { '504': { subject: 'A' } }, null, target, expect.any(Function));
		expect(online.emailSubmissionSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual(original);
		expect(db._issues).toEqual([]);
		expect(lifecycle.notifyIssueChange).not.toHaveBeenCalled();
	});

	it('refuses explicit primary IDs, malformed targets, unapproved grants and injected metadata without a batch', async () => {
		for (const id of ['71', '', ' ', '0', '-1', '+22', '022', '22 ', ' 22', '9223372036854775808', 22, Number.MAX_SAFE_INTEGER + 1]) {
			await expect(offline.emailSet(null, null, ['601'], id as string)).rejects.toThrow();
			await expect(offline.emailSubmissionSet({ s: { emailId: '601' } }, id as string)).rejects.toThrow();
		}
		await expect(offline.emailSet(null, { '601': { nested: { _sjOwner: delegatedOwner } } }, null, target)).rejects.toThrow();
		await expect(offline.emailSet(null, null, ['601'], '99')).rejects.toThrow();
		vi.mocked(lifecycle.allowsDelegatedMail).mockReturnValueOnce(false);
		await expect(offline.emailSet(null, null, ['601'], target)).rejects.toThrow();
		vi.mocked(lifecycle.verifyPersonalLease).mockResolvedValueOnce(false);
		await expect(offline.emailSubmissionSet({ s: { emailId: '601' } }, target)).rejects.toThrow();
		admission.set(null);
		await expect(offline.emailSet(null, null, ['601'], target)).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual([]);
	});

	it('queues and replays edits but refuses submission with full_access alone', async () => {
		const paired = discovery('71', ['full_access']);
		const allows = vi.mocked(lifecycle.allowsDelegatedMail);
		const check = allows.getMockImplementation()!;
		allows.mockImplementation((lease, id, send, fresh) => check(lease, id, send, fresh ?? paired));
		await expect(offline.emailSubmissionSet({ send: { emailId: '601' } }, target)).rejects.toThrow();
		expect(db._actionQueue).toEqual([]);
		const edit = { '601': { subject: 'Shared draft' } };
		await expect(offline.emailSet(null, edit, null, target)).resolves.toMatchObject({ kind: 'queued' });
		expect(db._actionQueue).toHaveLength(1);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.loadSession).mockResolvedValue(paired);
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: target, updated: { '601': null } });
		await offline.replayPendingActions();
		expect(allows).toHaveBeenCalledWith(owner, target, false, paired);
		expect(online.emailSet).toHaveBeenCalledExactlyOnceWith(null, edit, null, target, expect.any(Function));
		expect(online.emailSubmissionSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual([]);
	});

	it.each(['send_as', 'send_on_behalf'])('a read-only %s grant permits submission but no edit at enqueue or replay', async grant => {
		const paired = discovery('71', [grant]);
		const allows = vi.mocked(lifecycle.allowsDelegatedMail);
		const check = allows.getMockImplementation()!;
		allows.mockImplementation((lease, id, send, fresh) => check(lease, id, send, fresh ?? paired));
		await expect(offline.emailSet(null, { '601': {} }, null, target)).rejects.toThrow();
		await expect(offline.emailSubmissionSet({ send: { emailId: '601' } }, target)).resolves.toMatchObject({ kind: 'queued' });
		const { idempotencyKey } = JSON.parse(db._actionQueue[0].payload);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.loadSession).mockResolvedValue(paired);
		const receipt = { id: '602', emailId: '601' };
		vi.mocked(online.emailSubmissionSet).mockResolvedValue({ accountId: target, created: { send: receipt } });
		await offline.replayPendingActions();
		expect(allows).toHaveBeenCalledWith(owner, target, true, paired);
		expect(online.emailSubmissionSet).toHaveBeenCalledExactlyOnceWith(
			{ send: { emailId: '601', idempotencyKey } }, target, expect.any(Function),
		);
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual([]);
	});

	it.each(['removed', 'read', 'malformed', 'missing submission capability', 'send_as'])(
		'uses fresh %s rights before claim and still drains unaffected neighbors', async mode => {
			await offline.emailSet(null, { '611': { subject: 'edit' } }, null, target);
			await offline.emailSubmissionSet({ send: { emailId: '612' } }, target);
			const [edit, send] = db._actionQueue;
			await offline.emailSet(null, null, ['613']);
			const fresh = discovery('71', mode === 'read' || mode === 'send_as' ? [mode] : undefined);
			if (mode === 'removed') delete fresh.accounts[target];
			if (mode === 'malformed') fresh.accounts[target].accountCapabilities[vendor] = { delegateGrants: 'full_access' };
			if (mode === 'missing submission capability') delete fresh.accounts[target].accountCapabilities[submission];
			vi.mocked(online.loadSession).mockResolvedValueOnce(fresh);
			vi.mocked(online.emailSet).mockImplementation(async (_create, _update, _destroy, id) =>
				id === target ? { accountId: target, updated: { '611': null } } : { accountId: '71', destroyed: ['613'] });
			vi.mocked(online.emailSubmissionSet).mockResolvedValue({ accountId: target, created: { send: { id: '614' } } });
			vi.mocked(network.isOnline).mockReturnValue(true);
			await offline.replayPendingActions();
			expect(online.loadSession).toHaveBeenCalledOnce();
			expect(lifecycle.allowsDelegatedMail).toHaveBeenCalledWith(owner, target, false, fresh);
			expect(lifecycle.allowsDelegatedMail).toHaveBeenCalledWith(owner, target, true, fresh);
			expect(online.emailSet).toHaveBeenCalledWith(null, null, ['613'], '71', expect.any(Function));
			expect(online.emailSet).toHaveBeenCalledTimes(mode === 'missing submission capability' ? 2 : 1);
			expect(online.emailSubmissionSet).toHaveBeenCalledTimes(mode === 'send_as' ? 1 : 0);
			expect(db._actionQueue).toEqual(mode === 'send_as' ? [edit] : mode === 'missing submission capability' ? [send] : [edit, send]);
			expect(db._issues).toEqual([]);

			await offline.replayPendingActions();
			expect(db._actionQueue).toEqual([]);
			expect(online.emailSet).toHaveBeenCalledTimes(2);
			expect(online.emailSubmissionSet).toHaveBeenCalledOnce();
		},
	);

	it.each([
		{}, { emailId: null }, { emailId: 71 }, { emailId: '' }, { emailId: ' \t' },
		{ emailId: 'tmp_1' }, { emailId: '#k1' }, { emailId: ' tmp_1' }, { emailId: ' 601' }, { emailId: '601 ' },
	])('refuses an unresolved delegated draft at enqueue, storage read and pre-claim, case %#', async sub => {
		const store = (await import('$lib/offline/store')).getStore()!;
		const queue = store.personalQueue!;
		await expect(offline.emailSubmissionSet({ send: sub }, target)).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		const payload = { key: 'send', sub, idempotencyKey: crypto.randomUUID(), acct: target };
		const type = 'emailSubmissionSet';
		db.seed({ id: 1, type, payload: JSON.stringify({ ...payload, _sjOwner: delegatedOwner }), status: 'pending', attempts: 0 });
		const original = db._actionQueue;
		expect((await queue.pending(owner)).rows).toEqual([]);
		expect(await store.listPendingOps()).toEqual([]);
		const claim = vi.spyOn(queue, 'claim');
		vi.spyOn(queue, 'pending').mockResolvedValueOnce({
			rows: [{ id: 1, type, payload, personal: true, delegatedTarget: target }],
			unsettled: 0, incomplete: false,
		});
		vi.mocked(network.isOnline).mockReturnValue(true);
		await offline.replayPendingActions();
		expect(claim).not.toHaveBeenCalled();
		expect(online.emailSubmissionSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual(original);
		expect(db._issues).toEqual([]);
	});

	it('never resolves delegated edits through a personal mapping and protects both IDs for both users', async () => {
		const store = (await import('$lib/offline/store')).getStore()!;
		await store.setMeta('idmap:tmp_edit', '621');
		await store.setMeta('idmap:tmp_delete', '622');
		await offline.emailSet(null, { tmp_edit: { subject: 'hold' } }, ['tmp_delete'], target);
		const original = db._actionQueue;
		expect(original).toHaveLength(2);
		const lookup = vi.spyOn(store, 'getMeta');
		const claim = vi.spyOn(store.personalQueue!, 'claim');
		vi.mocked(network.isOnline).mockReturnValue(true);
		for (const lease of [owner, { ...owner, mailboxId: '83', userId: 42 }]) {
			admission.set(lease);
			vi.mocked(online.loadSession).mockResolvedValue(discovery(lease.mailboxId));
			expect(await store.pendingMessageIds(lease)).toEqual(new Set(['tmp_edit', 'tmp_delete', '621', '622']));
			await offline.replayPendingActions();
		}
		await expect(store.pendingMessageIds()).rejects.toThrow();
		expect(lookup).not.toHaveBeenCalled();
		expect(claim).not.toHaveBeenCalled();
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual(original);
	});

	it('a concurrent scan keeps the active delegated claim private and lets its original receipt settle', async () => {
		const store = (await import('$lib/offline/store')).getStore()!;
		const queue = store.personalQueue!;
		await offline.emailSet(null, null, ['631'], target);
		vi.mocked(network.isOnline).mockReturnValue(true);
		let finish!: () => void;
		vi.mocked(online.emailSet).mockImplementationOnce(() => new Promise(resolve => {
			finish = () => resolve({ accountId: target, destroyed: ['631'] });
		}));
		const first = offline.replayPendingActions();
		await vi.waitFor(() => expect(online.emailSet).toHaveBeenCalledOnce());
		const overlap = offline.replayPendingActions();
		try {
			expect(db._actionQueue[0].status).toBe('awaiting_receipt');
			expect(await queue.pending(owner)).toEqual({ rows: [], unsettled: 0, incomplete: false });
			expect(await queue.issues(owner)).toEqual({ rows: [], incomplete: false });
			expect(await store.listPendingOps()).toEqual([]);
			expect(await store.pendingMessageIds(owner)).toEqual(new Set(['631']));
		} finally {
			finish();
			await Promise.all([first, overlap]);
		}
		expect(online.emailSet).toHaveBeenCalledOnce();
		expect(db._actionQueue).toEqual([]);
		expect(lifecycle.notifyIssueChange).not.toHaveBeenCalled();
	});

	it('hides protected delegated failures from both readers and only notifies about a personal neighbor', async () => {
		const store = (await import('$lib/offline/store')).getStore()!;
		const queue = store.personalQueue!;
		await offline.emailSet(null, { '641': { subject: 'private' } }, null, target);
		const raw = db._actionQueue[0].payload;
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockRejectedValue(new online.JmapMethodError('forbidden', 'private server detail'));
		await offline.replayPendingActions();
		const [issue] = db._issues;
		expect(db._issues).toHaveLength(1);
		expect(issue).toMatchObject({ action_type: 'emailSetUpdate', payload: raw, kind: 'rejected', error: 'forbidden' });
		expect(lifecycle.notifyIssueChange).not.toHaveBeenCalled();
		expect(await queue.issues(owner)).toEqual({ rows: [], incomplete: false });
		expect(await store.listSyncIssues()).toEqual([]);
		await expect(store.clearSyncIssue(Number(issue.id))).rejects.toThrow();
		const guessed = { id: Number(issue.id), kind: 'rejected' as const, actionType: 'emailSetUpdate', at: Number(issue.created_at) };
		expect(await queue.retry(owner, guessed)).toBe('stale');
		expect(await queue.discard(owner, guessed)).toBe('stale');
		expect(db._issues).toEqual([issue]);
		expect(db._actionQueue).toEqual([]);

		vi.mocked(network.isOnline).mockReturnValue(false);
		await offline.emailSet(null, { '642': { subject: 'personal' } }, null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		await offline.replayPendingActions();
		expect(lifecycle.notifyIssueChange).toHaveBeenCalledOnce();
		const personal = await queue.issues(owner);
		expect(personal.incomplete).toBe(false);
		expect(personal.rows).toHaveLength(1);
		expect(personal.rows[0]).toMatchObject({ subject: 'personal', error: 'forbidden' });
		expect(await store.listSyncIssues()).toEqual([]);
	});

	it('reports damaged delegated diagnostics as incomplete without showing their contents', async () => {
		const store = (await import('$lib/offline/store')).getStore()!;
		const queue = store.personalQueue!;
		const payload = { id: '650', patch: { subject: 'private' }, acct: target, _sjOwner: delegatedOwner };
		const raw = JSON.stringify(payload);
		for (const values of [
			[-1, 'rejected', 'emailSetUpdate', raw, 'forbidden', 10],
			[1, 'bad', 'emailSetUpdate', raw, 'forbidden', 10],
			[1, 'rejected', 'emailSetUpdate', raw, 'private server detail', 10],
			[1, 'rejected', 'emailSetUpdate', raw, 'forbidden', -1],
			[1, 'rejected', 'unknown', raw, 'forbidden', 10],
			[1, 'rejected', 'emailSetUpdate', JSON.stringify({ ...payload, acct: '23' }), 'forbidden', 10],
		]) {
			await db.exec('mail', 'INSERT INTO sync_issues(id,kind,action_type,payload,error,created_at) VALUES(?,?,?,?,?,?)', values);
			expect(await queue.issues(owner)).toEqual({ rows: [], incomplete: true });
			expect(await store.listSyncIssues()).toEqual([]);
			await db.exec('mail', 'DELETE FROM sync_issues WHERE id=?', [values[0]]);
		}
		expect(lifecycle.notifyIssueChange).not.toHaveBeenCalled();
	});

	it('preflights the entire delegated batch and reserves room for the eventual failure move', async () => {
		await expect(offline.emailSet(null, null, Array.from({ length: 65 }, (_, i) => String(i + 1)), target)).rejects.toThrow();
		// One INSERT fits, but a protected move binds this UTF-8 payload twice.
		await expect(offline.emailSet({ draft: { subject: '界'.repeat(180_000) } }, null, null, target)).rejects.toThrow();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual([]);
	});

	it('holds an approved delegated write in Work Offline and never downgrades it while locked', async () => {
		const { offline: state } = await import('$lib/offline/state.svelte');
		vi.mocked(network.isOnline).mockReturnValue(true);
		state.setWorkOffline(true);
		try {
			await expect(offline.emailSet(null, null, ['660'], target)).resolves.toMatchObject({ kind: 'queued' });
			await offline.replayPendingActions();
			expect(online.loadSession).not.toHaveBeenCalled();
			expect(online.emailSet).not.toHaveBeenCalled();
		} finally {
			state.setWorkOffline(false);
		}
		const original = db._actionQueue;
		vi.mocked(lifecycle.verifyPersonalLease).mockResolvedValueOnce(false);
		await offline.replayPendingActions();
		expect(db._actionQueue).toEqual(original);
		expect(online.emailSet).not.toHaveBeenCalled();
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: target, destroyed: ['660'] });
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledOnce();
		expect(db._actionQueue).toEqual([]);
	});

	it.each([
		...['target', 'account', 'email', 'idempotency key', 'logout'].map(change => ({ account: target, change })),
		{ account: null, change: 'email' },
		{ account: null, change: 'idempotency key' },
	])(
		'does not dispatch a submission for $account after a post-claim change to $change', async ({ account, change }) => {
			await offline.emailSubmissionSet({ send: { emailId: '671' } }, account);
			const original = db._actionQueue[0];
			const queue = (await import('$lib/offline/store')).getStore()!.personalQueue!;
			const claim = queue.claim.bind(queue);
			const intercepted = vi.spyOn(queue, 'claim').mockImplementationOnce(async (lease, row) => {
				const result = await claim(lease, row);
				if (typeof result === 'string') return result;
				if (change === 'logout') {
					admission.set(null);
					return result;
				}
				if (change === 'target') return { ...result, delegatedTarget: '23' };
				const payload = { ...result.payload };
				if (change === 'account') payload.acct = '23';
				if (change === 'email') payload.sub = { emailId: '672' };
				if (change === 'idempotency key') payload.idempotencyKey = 'changed';
				return { ...result, payload };
			});
			vi.mocked(network.isOnline).mockReturnValue(true);
			await offline.replayPendingActions();
			expect(intercepted).toHaveBeenCalledOnce();
			admission.set({ ...owner });
			await offline.replayPendingActions();
			expect(online.emailSubmissionSet).not.toHaveBeenCalled();
			expect(db._actionQueue).toEqual([{ ...original, status: 'awaiting_receipt' }]);
			expect(db._issues).toEqual([]);
		},
	);

	it.each(['missing reply', 'other account', 'other key', 'other draft', 'logout during send'])(
		'never resends a delegated submission after %s, even after reopening the queue', async reason => {
			await offline.emailSubmissionSet({ send: { emailId: '681' } }, target);
			const original = db._actionQueue[0];
			vi.mocked(network.isOnline).mockReturnValue(true);
			vi.mocked(online.emailSubmissionSet).mockImplementationOnce(async () => {
				if (reason === 'missing reply') throw new Error('connection closed');
				if (reason === 'logout during send') admission.set(null);
				const receipt = { id: '682', emailId: reason === 'other draft' ? '683' : '681' };
				return {
					accountId: reason === 'other account' ? '71' : target,
					created: { [reason === 'other key' ? 'unrelated' : 'send']: receipt },
				};
			});
			await offline.replayPendingActions();
			const stored = [{ ...original, status: 'awaiting_receipt' }];
			expect(db._actionQueue).toEqual(stored);
			const { getStore } = await import('$lib/offline/store');
			const originalStore = getStore();
			const native = (window as unknown as { setjoinNative: { db: typeof db } }).setjoinNative;
			native.db = { ...db };
			const reopened = getStore()!;
			expect(reopened).not.toBe(originalStore);
			const successor = { ...owner };
			admission.set(successor);
			await offline.replayPendingActions();
			expect(await reopened.personalQueue!.pending(successor)).toEqual({ rows: [], incomplete: false, unsettled: 0 });
			expect(online.emailSubmissionSet).toHaveBeenCalledExactlyOnceWith(
				{ send: { emailId: '681', idempotencyKey: JSON.parse(original.payload).idempotencyKey } },
				target, expect.any(Function),
			);
			expect(db._actionQueue).toEqual(stored);
			expect(db._issues).toEqual([]);
		},
	);

	it('will not settle corrupted or mismatched claims through the legacy reader', async () => {
		await offline.emailSet(null, { a: { subject: 'A' } }, null);
		const raw = JSON.parse(db._actionQueue[0].payload);
		for (const [index, payload] of [
			'broken', JSON.stringify({ ...raw, _sjOwner: { ...raw._sjOwner, userId: 83 } }),
			JSON.stringify({ ...raw, _sjOwner: null }),
			JSON.stringify({ ...raw, _sjOwner: { ...raw._sjOwner, v: 10 } })
		].entries()) {
			db.seed({ id: index + 20, type: 'emailSetUpdate', payload, status: 'pending', attempts: 0 });
		}
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', updated: { a: null } });
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue.map(row => row.id)).toEqual([20, 21, 22, 23]);
		expect(db._actionQueue.every(row => row.attempts === 0)).toBe(true);
	});

	it('requires fresh personal discovery and a current authority after resolving a temporary ID', async () => {
		const { newTempId } = await import('$lib/offline/reconcile');
		const id = newTempId();
		await offline.emailSet(null, { [id]: { subject: 'Draft A' } }, null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.loadSession).mockResolvedValueOnce(discovery('88'));
		await offline.replayPendingActions();
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue[0]).toMatchObject({ status: 'pending', attempts: 0 });
		const { getStore } = await import('$lib/offline/store');
		vi.spyOn(getStore()!, 'getMeta').mockImplementationOnce(async () => {
			admission.set(null);
			return 'other';
		});
		await offline.replayPendingActions();
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue[0]).toMatchObject({ status: 'pending', attempts: 0 });
	});

	it('respects Work Offline when the physical link remains up, including during a replay request', async () => {
		const { offline: state } = await import('$lib/offline/state.svelte');
		vi.mocked(network.isOnline).mockReturnValue(true);
		state.setWorkOffline(true);
		try {
			await expect(offline.emailSet(null, { m: {} }, null)).resolves.toMatchObject({ kind: 'queued' });
			await expect(offline.emailSubmissionSet({ send: { emailId: 'draft' } })).resolves.toMatchObject({ kind: 'queued' });
			await offline.replayPendingActions();
			expect(online.loadSession).not.toHaveBeenCalled();
			expect(online.emailSet).not.toHaveBeenCalled();
			expect(online.emailSubmissionSet).not.toHaveBeenCalled();
			expect(db._actionQueue.map(row => row.status)).toEqual(['pending', 'pending']);
		} finally {
			state.setWorkOffline(false);
		}
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', updated: { m: null } });
		const held = { id: 's', emailId: 'draft', heldForApproval: true };
		vi.mocked(online.emailSubmissionSet).mockResolvedValue({ accountId: '71', created: { send: held } });
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledTimes(1);
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(0);
	});

	it('drops the prior login’s manual mode without starting a replay for its successor', async () => {
		const { offline: state } = await import('$lib/offline/state.svelte');
		vi.mocked(network.isOnline).mockReturnValue(true);
		state.setWorkOffline(true);
		(lifecycle.mailLoginGeneration as Writable<number>).update(n => n + 1);
		expect(state.workOffline).toBe(false);
		expect(online.loadSession).not.toHaveBeenCalled();
	});

	it.each([
		{ id: 's', emailId: 'another-draft' },
		{ id: 's', emailId: 'draft', heldForApproval: 'yes' },
		{ id: '  ', emailId: 'draft' },
		{ id: 'bad id', emailId: 'draft' },
		{ id: '#send', emailId: 'draft' },
		{ id: 's'.repeat(256), emailId: 'draft' },
	])('preserves a submission with a contradictory receipt, case %#', async receipt => {
		await offline.emailSubmissionSet({ send: { emailId: 'draft' } });
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSubmissionSet).mockResolvedValue({ accountId: '71', created: { send: receipt } });
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(1);
		expect(db._actionQueue[0]).toMatchObject({ status: 'awaiting_receipt', attempts: 0 });
		expect(db._issues).toHaveLength(0);
	});

	// RFC 8620 §3.6.2 permits partial effects on serverPartialFail. Setjoin
	// additionally encodes an unknown commit as serverFail in the gateway's
	// http/submission.rs and http/mod.rs. Neither justifies a second send.
	const uncertain = [
		'serverPartialFail', 'urn:ietf:params:jmap:error:serverPartialFail',
		'serverFail', 'urn:ietf:params:jmap:error:serverFail',
		'newMethodFailure', 'urn:other:forbidden', 'rateLimit ', '', ' ',
	];

	it.each(uncertain)('leaves a method-level %j submission awaiting its original receipt', async (type) => {
		await offline.emailSubmissionSet({ send: { emailId: 'draft' } });
		const original = db._actionQueue[0];
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSubmissionSet).mockRejectedValue(new online.JmapMethodError(type, 'forbidden'));
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toEqual([{ ...original, status: 'awaiting_receipt' }]);
		expect(db._issues).toHaveLength(0);
		expect(lifecycle.notifyIssueChange).not.toHaveBeenCalled();
	});

	it.each(uncertain)('reports foreground create and submission as unknown for %j', async (type) => {
		vi.mocked(network.isOnline).mockReturnValue(true);
		const failure = new online.JmapMethodError(type, 'invalidArguments');
		vi.mocked(online.emailSet).mockRejectedValueOnce(failure);
		vi.mocked(online.emailSubmissionSet).mockRejectedValueOnce(failure);
		await expect(offline.emailSet({ draft: { subject: 'retain' } }, null, null)).resolves.toEqual({ kind: 'unknown' });
		await expect(offline.emailSubmissionSet({ send: { emailId: 'draft' } })).resolves.toEqual({ kind: 'unknown' });
		expect(online.emailSet).toHaveBeenCalledTimes(1);
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(0);
		expect(db._issues).toHaveLength(0);
	});

	it.each([
		['forbidden', 'forbidden'],
		['urn:ietf:params:jmap:error:forbidden', 'forbidden'],
		['urn:ietf:params:jmap:error:stateMismatch', 'stateMismatch'],
		['invalidArguments', 'rejected'],
		['urn:ietf:params:jmap:error:accountNotFound', 'rejected'],
	])('preserves the definite method rejection %s independent of prose', async (type, reason) => {
		await offline.emailSubmissionSet({ send: { emailId: 'draft' } });
		vi.mocked(network.isOnline).mockReturnValue(true);
		const denial = new online.JmapMethodError(type, 'serverPartialFail');
		vi.mocked(online.emailSubmissionSet).mockRejectedValue(denial);
		await offline.replayPendingActions();
		expect(db._actionQueue).toHaveLength(0);
		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].error).toBe(reason);
		await expect(offline.emailSubmissionSet({ send: { emailId: 'draft' } })).rejects.toBe(denial);
	});

	it.each(['rateLimit', 'urn:ietf:params:jmap:error:rateLimit', 'urn:ietf:params:jmap:error:serverUnavailable'])(
		'charges a single bounded attempt for the definite refusal %s',
		async (type) => {
			await offline.emailSet({ draft: { subject: 'synthetic' } }, null, null);
			vi.mocked(network.isOnline).mockReturnValue(true);
			vi.mocked(online.emailSet).mockRejectedValue(new online.JmapMethodError(type));
			await offline.replayPendingActions();
			expect(db._actionQueue[0]).toMatchObject({ status: 'pending', attempts: 1, last_error: 'transport' });
			expect(online.emailSet).toHaveBeenCalledOnce();
			expect(db._issues).toHaveLength(0);
		},
	);

	it('separates a correlated notCreated refusal from a method-level ambiguous failure', async () => {
		await offline.emailSubmissionSet({ send: { emailId: 'draft' } });
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSubmissionSet).mockResolvedValue({
			accountId: '71', notCreated: { send: { type: 'serverFail', description: 'synthetic detail' } },
		});
		await offline.replayPendingActions();
		expect(db._actionQueue).toHaveLength(0);
		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].error).toBe('rejected');
	});

	// The supported Email/set reducer returns an own ID-keyed null for an
	// update (sql/reducers/jmap_email.sql). Only Email/changes uses ID arrays.
	it.each([
		{ accountId: '71', updated: ['a'] },
		{ accountId: '71', updated: { a: { id: 'other' } } },
		{ accountId: '71', updated: Object.create({ a: null }) },
		Object.create({ accountId: '71', updated: { a: null } }),
	])('does not acknowledge a malformed or inherited update receipt %#', async (response) => {
		await offline.emailSet(null, { a: { keywords: { $seen: true } } }, null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValueOnce(response);
		await offline.replayPendingActions();
		expect(db._actionQueue[0]).toMatchObject({ status: 'awaiting_receipt', attempts: 0 });
		expect(db._issues).toHaveLength(0);
	});

	it.each(['offline publication', 'revoked waiting authority'])('does not arm startup from %s', async (phase) => {
		const { jmapSession } = await import('$lib/stores/session');
		await offline.emailSet(null, null, ['deferred']);
		admission.set(null);
		const link = vi.mocked(network.isOnline);
		link.mockReturnValue(phase !== 'offline publication');
		vi.mocked(lifecycle.verifyPersonalLease).mockClear();
		jmapSession.set({} as JmapSession);
		if (phase === 'revoked waiting authority') {
			(lifecycle.mailAuthorityRevision as Writable<number>).update(n => n + 1);
		}
		link.mockReturnValue(true);
		admission.set(owner);
		if (phase === 'revoked waiting authority') jmapSession.set({} as JmapSession);
		expect(lifecycle.verifyPersonalLease).not.toHaveBeenCalled();
		expect(online.loadSession).not.toHaveBeenCalled();
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(db._actionQueue[0].status).toBe('pending');
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', destroyed: ['deferred'] });
		vi.mocked(network.onNetworkChange).mock.calls[0][0](true);
		await vi.waitFor(() => expect(db._actionQueue).toHaveLength(0));
		expect(online.loadSession).toHaveBeenCalledTimes(1);
		expect(online.emailSet).toHaveBeenCalledTimes(1);
	});

	it('preserves an indeterminate result across another drain and never repeats the submission', async () => {
		await offline.emailSubmissionSet({ 'send-1': { emailId: 'draft-7' } });
		const original = JSON.parse(db._actionQueue[0].payload);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSubmissionSet).mockRejectedValue(new Error('response lost'));
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		const [body, account] = vi.mocked(online.emailSubmissionSet).mock.calls[0];
		expect(account).toBe('71');
		expect(body).toEqual({ 'send-1': { emailId: 'draft-7', idempotencyKey: original.idempotencyKey } });
		expect(db._actionQueue[0]).toMatchObject({ status: 'awaiting_receipt', attempts: 0 });
		expect(db._issues).toHaveLength(0);
	});

	it.each([
		{ accountId: 'other', updated: { a: null } },
		{ accountId: '71', updated: { b: null } },
		{ accountId: '71', updated: { a: null }, notUpdated: { a: { type: 'forbidden' } } },
		{ accountId: '71', updated: {} }
	])('will not acknowledge an unrelated or contradictory reply %#', async reply => {
		await offline.emailSet(null, { a: { subject: 'hello' } }, null);
		vi.mocked(online.emailSet).mockResolvedValue(reply as never);
		vi.mocked(network.isOnline).mockReturnValue(true);
		await offline.replayPendingActions();
		expect(db._actionQueue[0]).toMatchObject({ status: 'awaiting_receipt', attempts: 0 });
		expect(db._issues).toHaveLength(0);
	});

	it('preserves a rejected submission as a scoped issue with only a finite diagnostic', async () => {
		await offline.emailSubmissionSet({ send: { emailId: 'draft' } });
		const original = db._actionQueue[0].payload;
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSubmissionSet).mockResolvedValue({
			accountId: '71', notCreated: { send: { type: 'invalidProperties', description: 'sensitive detail' } }
		});
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(online.emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue).toHaveLength(0);
		expect(db._issues).toHaveLength(1);
		expect(db._issues[0]).toMatchObject({ kind: 'rejected', error: 'rejected', payload: original });
		expect(lifecycle.notifyIssueChange).toHaveBeenCalledTimes(1);
	});

	it('turns a matching per-item rejection into exactly one scoped issue without echoing server descriptions', async () => {
		await offline.emailSet(null, { a: { subject: 'hello' } }, null);
		vi.mocked(online.emailSet).mockResolvedValue({
			accountId: '71', notUpdated: { a: { type: 'forbidden', description: 'untrusted-value' } }
		});
		vi.mocked(network.isOnline).mockReturnValue(true);
		await offline.replayPendingActions();
		expect(db._actionQueue).toHaveLength(0);
		expect(db._issues).toHaveLength(1);
		expect(db._issues[0].error).toBe('forbidden');
		expect(lifecycle.notifyIssueChange).toHaveBeenCalledTimes(1);
	});

	it('losing the lease during a remote action preserves the claim without settlement', async () => {
		await offline.emailSet(null, null, ['a']);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockImplementationOnce(async () => {
			admission.set(null);
			return { accountId: '71', destroyed: ['a'] };
		});
		await offline.replayPendingActions();
		expect(db._actionQueue[0]).toMatchObject({ status: 'awaiting_receipt', attempts: 0 });
		expect(db._issues).toHaveLength(0);
	});

	it('keeps online writes working but never accesses the local queue from a display-only login', async () => {
		const { jmapSession } = await import('$lib/stores/session');
		vi.mocked(lifecycle.isDisplayOnlySession).mockReturnValue(true);
		jmapSession.set({} as JmapSession);
		// Even a visible synthetic lease and an open bridge do not authorize
		// an offline write. Explicit overrides must respect this boundary too.
		const stores = await import('$lib/offline/store');
		const access = vi.spyOn(stores, 'getStore');
		try {
			for (const account of [null, target]) {
				await expect(offline.emailSet(null, { m: {} }, null, account)).rejects.toThrow('unavailable');
				await expect(offline.emailSubmissionSet({ send: { emailId: 'm' } }, account)).rejects.toThrow('unavailable');
			}
			vi.mocked(network.isOnline).mockReturnValue(true);
			const response = { accountId: 'shared', updated: { m: null } };
			vi.mocked(online.emailSet).mockResolvedValueOnce(response);
			await expect(offline.emailSet(null, { m: {} }, null, 'shared')).resolves.toEqual({ kind: 'online', response });
			expect(online.emailSet).toHaveBeenCalledTimes(1);
			expect(online.emailSubmissionSet).not.toHaveBeenCalled();
			expect(access).not.toHaveBeenCalled();
			expect(db.isOpen).not.toHaveBeenCalled();
			expect(db.transactionBatch).not.toHaveBeenCalled();
			expect(db._actionQueue).toHaveLength(0);
		} finally {
			access.mockRestore();
		}
	});

	it.each(['display-only', 'paired again'])('does not resume a delegated enqueue after becoming %s', async (mode) => {
		const { jmapSession } = await import('$lib/stores/session');
		const displayOnly = vi.mocked(lifecycle.isDisplayOnlySession);
		vi.mocked(lifecycle.verifyPersonalLease).mockImplementationOnce(async () => {
			admission.set(null);
			displayOnly.mockReturnValue(true);
			jmapSession.set({} as JmapSession);
			if (mode === 'paired again') {
				displayOnly.mockReturnValue(false);
				admission.set({ ...owner });
				jmapSession.set({} as JmapSession);
			}
			return true;
		});
		await expect(offline.emailSet(null, null, ['401'], target)).rejects.toThrow('unavailable');
		expect(lifecycle.verifyPersonalLease).toHaveBeenCalledWith(owner);
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(db._actionQueue).toHaveLength(0);
	});

	// #756. A visible app session alone cannot start or defer queue replay.
	it.each(['initial', 'waiting'] as const)('leaves no replay intent from a display-only session (%s)', async (phase) => {
		const { jmapSession } = await import('$lib/stores/session');
		const displayOnly = vi.mocked(lifecycle.isDisplayOnlySession);
		const reconnect = vi.mocked(network.onNetworkChange).mock.calls[0][0];
		await offline.emailSet(null, null, ['personal']);
		await offline.emailSet(null, null, ['401'], target);
		const original = db._actionQueue;
		admission.set(null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(lifecycle.verifyPersonalLease).mockClear();
		db.isOpen.mockClear();
		db.query.mockClear();
		db.transactionBatch.mockClear();
		if (phase === 'waiting') jmapSession.set({} as JmapSession);

		// Model the same presentation across external copies and a null publication.
		displayOnly.mockReturnValue(true);
		jmapSession.set({} as JmapSession);
		reconnect(true);
		jmapSession.update((session) => session && { ...session });
		jmapSession.set(null);
		await offline.replayPendingActions();
		admission.set(owner);
		reconnect(true);
		await offline.replayPendingActions();
		expect(lifecycle.verifyPersonalLease).not.toHaveBeenCalled();
		expect(online.loadSession).not.toHaveBeenCalled();
		expect(online.emailSet).not.toHaveBeenCalled();
		expect(db.isOpen).not.toHaveBeenCalled();
		expect(db.query).not.toHaveBeenCalled();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(db._actionQueue).toEqual(original);

		// A registration is allowed to complete a genuine waiting request, but
		// cannot revive a reconnect from a display-only session.
		admission.set(null);
		displayOnly.mockReturnValue(false);
		admission.set(owner);
		expect(lifecycle.verifyPersonalLease).not.toHaveBeenCalled();
		vi.mocked(online.emailSet)
			.mockResolvedValueOnce({ accountId: '71', destroyed: ['personal'] })
			.mockResolvedValueOnce({ accountId: target, destroyed: ['401'] });
		jmapSession.set({} as JmapSession);
		await vi.waitFor(() => expect(db._actionQueue).toHaveLength(0));
		jmapSession.set({} as JmapSession);
		admission.set(owner);
		expect(online.loadSession).toHaveBeenCalledTimes(1);
		expect(online.emailSet).toHaveBeenCalledTimes(2);
		expect(online.emailSet).toHaveBeenNthCalledWith(1, null, null, ['personal'], '71', expect.any(Function));
		expect(online.emailSet).toHaveBeenNthCalledWith(2, null, null, ['401'], target, expect.any(Function));
	});

	it('retires in-flight discovery even if the same lease is visible before its reply', async () => {
		const { jmapSession } = await import('$lib/stores/session');
		const displayOnly = vi.mocked(lifecycle.isDisplayOnlySession);
		await offline.emailSet(null, null, ['pending']);
		vi.mocked(network.isOnline).mockReturnValue(true);
		let finishOld!: () => void;
		let finishFresh!: () => void;
		vi.mocked(online.loadSession)
			.mockImplementationOnce(() => new Promise((resolve) => {
				finishOld = () => resolve(discovery());
			}))
			.mockImplementationOnce(() => new Promise((resolve) => {
				finishFresh = () => resolve(discovery());
			}));
		db.query.mockClear();
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', destroyed: ['pending'] });
		const first = offline.replayPendingActions();
		await vi.waitFor(() => expect(online.loadSession).toHaveBeenCalledTimes(1));
		displayOnly.mockReturnValue(true);
		jmapSession.set({} as JmapSession);
		displayOnly.mockReturnValue(false);
		jmapSession.set({} as JmapSession);
		expect(online.emailSet).not.toHaveBeenCalled();
		finishOld();
		await first;
		await vi.waitFor(() => expect(online.loadSession).toHaveBeenCalledTimes(2));
		expect(db.query).not.toHaveBeenCalled();
		expect(online.emailSet).not.toHaveBeenCalled();
		finishFresh();
		await vi.waitFor(() => expect(db._actionQueue).toHaveLength(0));
		expect(online.loadSession).toHaveBeenCalledTimes(2);
		expect(online.emailSet).toHaveBeenCalledTimes(1);
	});

	it.each(['personal', 'delegated'])('leaves in-flight %s work unsettled after presentation changes', async (kind) => {
		const { jmapSession } = await import('$lib/stores/session');
		await offline.emailSet(null, null, ['410'], kind === 'personal' ? null : target);
		await offline.emailSet(null, null, ['411'], target);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockImplementationOnce(async () => {
			vi.mocked(lifecycle.isDisplayOnlySession).mockReturnValue(true);
			jmapSession.set({} as JmapSession);
			return { accountId: kind === 'personal' ? '71' : target, destroyed: ['410'] };
		});
		await offline.replayPendingActions();
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledTimes(1);
		expect(db._actionQueue.map((row) => row.status)).toEqual([
			'awaiting_receipt', 'pending',
		]);
		expect(db._issues).toHaveLength(0);
	});

	it('waits for personal admission after session publication and coalesces later publications', async () => {
		const { jmapSession } = await import('$lib/stores/session');
		await offline.emailSet(null, null, ['a']);
		admission.set(null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', destroyed: ['a'] });
		jmapSession.set({} as never);
		await Promise.resolve();
		expect(online.emailSet).not.toHaveBeenCalled();
		admission.set(owner);
		await vi.waitFor(() => expect(db._actionQueue).toHaveLength(0));
		jmapSession.set({} as never);
		admission.set(owner);
		expect(online.emailSet).toHaveBeenCalledTimes(1);
	});

	it('reports only confirmed online outcomes and keeps a lost result unknown', async () => {
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', updated: { a: null } });
		await expect(offline.emailSet(null, { a: {} }, null)).resolves.toMatchObject({
			kind: 'online', response: { updated: { a: null } }
		});
		await expect(offline.emailSet(null, { b: {} }, null, null, { current: () => false })).rejects.toThrow();
		expect(online.emailSet).toHaveBeenCalledTimes(1);
		vi.mocked(online.emailSubmissionSet).mockRejectedValueOnce(new Error('response missing'));
		await expect(offline.emailSubmissionSet({ s: { emailId: 'm' } })).resolves.toEqual({ kind: 'unknown' });
		const denied = new online.JmapMethodError('forbidden');
		vi.mocked(online.emailSubmissionSet).mockRejectedValueOnce(denied);
		await expect(offline.emailSubmissionSet({ s: { emailId: 'm' } })).rejects.toBe(denied);
		expect(db._actionQueue).toHaveLength(0);
	});

	it('never queues destructive replacement before its successor is durable', async () => {
		await expect(offline.emailSet({ draft: { subject: 'editing' } }, null, ['old'])).rejects.toThrow();
		expect(db._actionQueue).toHaveLength(0);
	});

	it('requires a claimed row for a definite retryable refusal and stops charging at three', async () => {
		await offline.emailSet(null, { a: { subject: 'edit' } }, null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockRejectedValue(new online.JmapMethodError('serverUnavailable'));
		for (const attempts of [1, 2, 3]) {
			await offline.replayPendingActions();
			expect(db._actionQueue[0]).toMatchObject({
				attempts, status: attempts === 3 ? 'failed' : 'pending', last_error: 'transport'
			});
		}
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledTimes(3);
		expect(db._issues).toHaveLength(0);
	});

	it('routes a stale result to one issue without leaking the stored local marker', async () => {
		await offline.emailSet({ draft: { subject: 'hello' } }, null, null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet).mockResolvedValue({
			accountId: '71', notCreated: { draft: { type: 'stateMismatch', description: 'no echo' } }
		});
		await offline.replayPendingActions();
		expect(online.emailSet).toHaveBeenCalledWith({ draft: { subject: 'hello' } }, null, null, '71', expect.any(Function));
		expect(db._issues[0]).toMatchObject({ kind: 'stale', error: 'stateMismatch' });
		expect(db._actionQueue).toHaveLength(0);
	});

	it('confirms individual creation keys and keeps malformed create receipts unsettled', async () => {
		await offline.emailSet({ a: { subject: 'one' }, b: { subject: 'two' } }, null, null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		vi.mocked(online.emailSet)
			.mockResolvedValueOnce({ accountId: '71', created: { a: { id: 'A-_'.repeat(85) } } })
			.mockResolvedValueOnce({ accountId: '71', created: { b: { id: '' } } });
		await offline.replayPendingActions();
		expect(db._actionQueue).toHaveLength(1);
		expect(JSON.parse(db._actionQueue[0].payload).key).toBe('b');
		expect(db._actionQueue[0].status).toBe('awaiting_receipt');
	});

	it('does not implicitly sense a new login as a repeat of an older, waiting bootstrap', async () => {
		const { jmapSession } = await import('$lib/stores/session');
		await offline.emailSet(null, null, ['m']);
		admission.set(null);
		vi.mocked(network.isOnline).mockReturnValue(true);
		jmapSession.set({} as never);
		const generation = lifecycle.mailLoginGeneration as Writable<number>;
		generation.update(n => n + 1);
		admission.set(owner);
		await Promise.resolve();
		expect(online.loadSession).not.toHaveBeenCalled();
		vi.mocked(online.emailSet).mockResolvedValue({ accountId: '71', destroyed: ['m'] });
		jmapSession.set({} as never);
		await vi.waitFor(() => expect(db._actionQueue).toHaveLength(0));
		expect(online.emailSet).toHaveBeenCalledTimes(1);
	});
});
