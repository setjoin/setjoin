import { describe, expect, it } from 'vitest';
import {
	revalidateOnlineArchiveSearch, searchOnlineArchive,
	type OnlineArchiveBatch, type OnlineArchiveFilter, type OnlineArchiveMessage,
	type OnlineArchiveResult, type OnlineArchiveSession
} from './onlineArchiveSearch';

const owner = { userId: 'member', accountId: 'personal', primaryMailboxId: 'main' };
const archive = {
	...owner, scope: 'online-archive', mailboxId: 'vault', retentionId: 'long',
	revision: 'r1', canRead: true, canRestore: true
} as const;
const primary = {
	...archive, scope: 'primary', mailboxId: 'main', retentionId: 'ordinary'
} as const;
const session = { ...owner, scope: archive.scope, generation: 7, source: archive } satisfies OnlineArchiveSession;
const mainSession = { ...session, scope: primary.scope, source: primary } satisfies OnlineArchiveSession;
const filter: OnlineArchiveFilter = { text: 'invoice', limit: 1 };

function message(id: string, changes: Partial<OnlineArchiveMessage> = {}): OnlineArchiveMessage {
	return {
		...archive, id, receivedOn: '2024-06-15', held: false, redacted: false,
		subject: 'Invoice ' + id, text: 'Synthetic receipt ' + id, ...changes
	};
}

const batch: OnlineArchiveBatch = {
	...archive, generation: session.generation,
	rows: [message('b'), message('a'), message('old', { receivedOn: '2014-01-01' })]
};
const mainBatch: OnlineArchiveBatch = {
	...primary, generation: mainSession.generation,
	rows: [message('a', { ...primary, subject: 'Primary invoice' }), ...batch.rows]
};

function expectCleared(result: OnlineArchiveResult, reason: string) {
	expect(result).toEqual({
		ok: false, reason, source: null, total: null, hits: [], nextCursor: null
	});
	expect(Object.isFrozen(result)).toBe(true);
	expect(Object.isFrozen(result.hits)).toBe(true);
}

describe('independent online archive search', () => {
	it('keeps identical message IDs separate and reports only the selected source and count', () => {
		const main = searchOnlineArchive(mainSession, mainBatch, filter);
		expect(main).toMatchObject({
			ok: true, source: { scope: 'primary', mailboxId: 'main' }, total: 1,
			hits: [{ id: 'a', subject: 'Primary invoice', canRestore: false }], nextCursor: null
		});
		const result = searchOnlineArchive(session, { ...batch, rows: mainBatch.rows }, filter);
		expect(result).toMatchObject({
			ok: true, source: { scope: 'online-archive', mailboxId: 'vault', retentionId: 'long' },
			total: 3, hits: [{ id: 'a', subject: 'Invoice a' }]
		});
		expectCleared(searchOnlineArchive(mainSession, batch, filter), 'stale');
		expectCleared(searchOnlineArchive(session, mainBatch, filter), 'stale');
	});

	it('rejects tiers, primary aliases, unrelated discovery and invalid identity fields', () => {
		for (const change of [
			{ scope: 'storage-tier' }, { scope: 'primary' }, { mailboxId: 'main' },
			{ primaryMailboxId: 'other' }, { userId: 'other' }, { accountId: 'other' },
			{ mailboxId: ' ' }, { retentionId: '' }, { revision: 'r\n2' }
		] as const) {
			const current = { ...session, source: { ...archive, ...change } };
			expectCleared(searchOnlineArchive(current, batch, filter), 'invalid-source');
		}
		const wrongMain = { ...mainSession, source: { ...primary, mailboxId: 'vault' } };
		expectCleared(searchOnlineArchive(wrongMain, mainBatch, filter), 'invalid-source');
	});

	it('never reads restricted content or includes those rows in totals or pagination', () => {
		const hidden = [
			{ userId: 'other' }, { accountId: 'other' }, { mailboxId: 'other' },
			{ scope: 'primary' }, { retentionId: 'ordinary' }, { canRead: false },
			{ held: true }, { redacted: true }
		] as const;
		const rows = hidden.map(change => ({
			...message('a', change),
			get subject(): string { throw new Error('restricted subject'); },
			get text(): string { throw new Error('restricted text'); }
		}));
		expect(searchOnlineArchive(session, { ...batch, rows }, filter)).toMatchObject({
			ok: true, total: 0, hits: [], nextCursor: null
		});
		expect(searchOnlineArchive(session, { ...batch, rows: [...rows, message('a')] }, filter))
			.toMatchObject({ ok: true, total: 1, hits: [{ id: 'a' }], nextCursor: null });
	});

	it('projects old mail as bounded plain text and requires both restore grants', () => {
		const rows = [
			message('old', { receivedOn: '2014-01-01', text: 'x'.repeat(160) + 'private tail' }),
			message('read-only', { subject: 'Receipt', text: '<b>INVOICE</b>', canRestore: false })
		];
		const query = { text: ' Invoice ', limit: 10 };
		const result = searchOnlineArchive(session, { ...batch, rows }, query);
		expect(result.hits).toEqual([
			{ id: 'read-only', receivedOn: '2024-06-15', subject: 'Receipt', snippet: '<b>INVOICE</b>', canRestore: false },
			{ id: 'old', receivedOn: '2014-01-01', subject: 'Invoice old', snippet: 'x'.repeat(160), canRestore: true }
		]);
		expect(JSON.stringify(result)).not.toContain('private tail');
		const readOnly = { ...session, source: { ...archive, canRestore: false } };
		expect(searchOnlineArchive(readOnly, batch, query).hits.map(hit => hit.canRestore))
			.toEqual([false, false, false]);
	});

	it('uses inclusive from and exclusive before calendar days with literal query text', () => {
		const rows = [
			message('before', { receivedOn: '2024-06-14' }), message('on'),
			message('after', { receivedOn: '2024-06-16' })
		];
		const query = { ...filter, from: '2024-06-15', before: '2024-06-16' };
		expect(searchOnlineArchive(session, { ...batch, rows }, query))
			.toMatchObject({ ok: true, total: 1, hits: [{ id: 'on' }] });
		expect(searchOnlineArchive(session, batch, { ...filter, text: 'in:all' }))
			.toMatchObject({ ok: true, total: 0 });
	});

	it('rejects empty, malformed, unbounded and scope-changing filters', () => {
		for (const change of [
			{ text: '  ' }, { text: 'x'.repeat(257) }, { text: 'a\u0000b' },
			{ from: '2023-02-29' }, { before: '2024-6-15' },
			{ from: '2024-06-15', before: '2024-06-15' }, { from: '2024-06-16', before: '2024-06-15' },
			{ limit: 0 }, { limit: 1.5 }, { limit: 101 }, { limit: NaN },
			{ inArchive: true }, { scope: 'primary' }, { accountId: 'other' }
		]) {
			expectCleared(searchOnlineArchive(session, batch, { ...filter, ...change }), 'invalid-filter');
		}
	});

	it('refuses duplicate visible IDs or malformed dates without a partial count', () => {
		for (const bad of [message('a'), message(''), message('b', { receivedOn: '2024-04-31' })]) {
			const rows = [message('a'), bad];
			expectCleared(searchOnlineArchive(session, { ...batch, rows }, filter), 'invalid-batch');
		}
	});

	it('pages deterministically across date ties without reordering the input or leaking query text', () => {
		const first = searchOnlineArchive(session, batch, filter);
		const second = searchOnlineArchive(session, batch, filter, first.nextCursor);
		const last = searchOnlineArchive(session, batch, filter, second.nextCursor);
		expect([first, second, last].map(page => page.hits[0]?.id)).toEqual(['a', 'b', 'old']);
		expect(last).toMatchObject({ total: 3, nextCursor: null });
		expect(batch.rows.map(row => row.id)).toEqual(['b', 'a', 'old']);
		expect(JSON.stringify(first.nextCursor)).toBe('{}');
		for (const part of [first, first.source, first.hits, first.hits[0], first.nextCursor]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
	});

	it('rejects fabricated cursors and replay across queries, sources or snapshots', () => {
		const cursor = searchOnlineArchive(session, batch, filter).nextCursor;
		for (const invalid of [null, '', -1, { offset: 1 }, {}]) {
			expectCleared(searchOnlineArchive(session, batch, filter, invalid), 'invalid-cursor');
		}
		for (const change of [{ text: 'receipt' }, { from: '2014-01-01' }, { limit: 2 }]) {
			expectCleared(searchOnlineArchive(session, batch, { ...filter, ...change }, cursor), 'invalid-cursor');
		}
		expectCleared(searchOnlineArchive(mainSession, mainBatch, filter, cursor), 'invalid-cursor');
		expectCleared(searchOnlineArchive(
			{ ...session, generation: 8 }, { ...batch, generation: 8 }, filter, cursor
		), 'invalid-cursor');
		for (const change of [{ retentionId: 'new' }, { mailboxId: 'new' }, { revision: 'r2' }]) {
			const current = { ...session, source: { ...archive, ...change } };
			expectCleared(searchOnlineArchive(current, { ...batch, ...change }, filter, cursor), 'invalid-cursor');
		}
	});

	it('clears the entire page on logout, loss of access or outage without a primary fallback', () => {
		const page = searchOnlineArchive(session, batch, filter);
		expect(revalidateOnlineArchiveSearch(session, page)).toBe(page);
		const revoked = { ...session, source: { ...archive, canRead: false } };
		for (const current of [null, revoked, { ...session, source: null }]) {
			const reason = current && !current.source ? 'unavailable' : 'revoked';
			const cleared = revalidateOnlineArchiveSearch(current, page);
			expectCleared(cleared, reason);
			expectCleared(searchOnlineArchive(current, mainBatch, filter), reason);
			expect(revalidateOnlineArchiveSearch(session, cleared)).toBe(cleared);
		}
	});

	it('discards late responses and cached hits after switches, policy changes and re-login', () => {
		const page = searchOnlineArchive(session, batch, filter);
		const changes: OnlineArchiveSession[] = [
			mainSession, { ...session, generation: 8 },
			{ ...session, accountId: 'new', source: { ...archive, accountId: 'new' } },
			{ ...session, source: { ...archive, retentionId: 'new' } },
			{ ...session, source: { ...archive, revision: 'r2' } }
		];
		for (const current of changes) {
			expectCleared(revalidateOnlineArchiveSearch(current, page), 'stale');
			expectCleared(searchOnlineArchive(current, batch, filter), 'stale');
		}
		const readOnly = { ...session, source: { ...archive, canRestore: false } };
		expectCleared(revalidateOnlineArchiveSearch(readOnly, page), 'stale');
	});
});
