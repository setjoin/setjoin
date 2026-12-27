import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MAIL_MIGRATION_MANIFEST } from './migrations';

vi.mock('$lib/jmap/client', () => ({ emailQuery: vi.fn(), emailGet: vi.fn() }));
vi.mock('./personalSession', async () => {
	const { readable } = await import('svelte/store');
	return { personalLease: readable(lease) };
});

const lease = { origin: location.origin, userId: 7, mailboxId: '200', isCurrent: () => true };
const inbox = { id: '11', role: 'inbox', name: 'Primary' };

describe('offline Inbox', () => {
	let db: DatabaseSync;
	let readpath: typeof import('./readpath');
	beforeEach(async () => {
		vi.resetModules();
		db = new DatabaseSync(':memory:');
		for (const sql of MAIL_MIGRATION_MANIFEST.steps[0].statements) db.exec(sql);
		vi.stubGlobal('setjoinNative', { version: 2, capabilities: ['mailDb'], db: {
			exec: async (_app: string, sql: string, params: SQLInputValue[] = []) =>
				db.prepare(sql).run(...params).changes,
			query: async (_app: string, sql: string, params: SQLInputValue[] = []) =>
				db.prepare(sql).all(...params),
		} });
		const store = (await import('./store')).getStore()!;
		for (const [id, subject, ...tagIds] of [
			['5', 'Cached sent', '14'], ['4', 'Cached archive'], ['3', 'Unrelated is:unread', '11'],
			['2', 'Cached personal', '11', '13'], ['1', 'Cached older', '11']
		]) {
			await store.upsertMessage({ id, threadId: id, receivedAt: Number(id), flags: [],
				hasAttachment: false, cacheState: 'meta', syncedAt: 0, from: 'a@x', to: 'b@y',
				cc: '', bcc: '', subject, preview: '', tagIds });
		}
		readpath = await import('./readpath');
		await readpath.rememberInbox(lease, [inbox]);
	});

	afterEach(() => {
		db.close();
		vi.unstubAllGlobals();
	});

	it('applies membership before offset and limit without duplicating labelled mail', async () => {
		const rows = await readpath.loadList({ limit: 2, offset: 1 });
		expect(rows.map(m => m.id)).toEqual(['2', '1']);
	});

	it('intersects actual FTS matches with Inbox before limiting results', async () => {
		const rows = await readpath.searchList('Cached', 1);
		expect(rows.map(m => m.subject)).toEqual(['Cached personal']);
		expect(await readpath.searchList('sent')).toEqual([]);
	});

	it('treats addresses and filter syntax as literal FTS text', async () => {
		expect((await readpath.searchList('a@x')).map(m => m.id)).toEqual(['3', '2', '1']);
		expect((await readpath.searchList('is:unread')).map(m => m.id)).toEqual(['3']);
		expect((await readpath.searchList('a@x "personal')).map(m => m.id)).toEqual(['2']);
	});

	it('refuses missing or ambiguous Inbox membership', async () => {
		for (const folders of [[], [inbox, { ...inbox, id: '99' }]]) {
			await readpath.rememberInbox(lease, folders);
			await expect(readpath.loadList({ limit: 10 })).rejects.toThrow('Inbox unavailable');
			await expect(readpath.searchList('Cached')).rejects.toThrow('Inbox unavailable');
		}
	});

	it('does not turn bridge loss into a server query or a confirmed miss', async () => {
		const { emailQuery, emailGet } = await import('$lib/jmap/client');
		vi.stubGlobal('setjoinNative', undefined);
		await expect(readpath.loadList({ limit: 10 })).rejects.toThrow('cache unavailable');
		await expect(readpath.searchList('Cached')).rejects.toThrow('cache unavailable');
		expect(emailQuery).not.toHaveBeenCalled();
		expect(emailGet).not.toHaveBeenCalled();
	});
});
