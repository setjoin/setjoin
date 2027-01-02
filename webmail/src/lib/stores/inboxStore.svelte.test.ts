import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { flushSync } from 'svelte';
import type { Email, Mailbox, SavedSearch } from '$lib/types/jmap';
import type { ViewId } from '$lib/components/mail/MailSidebar.svelte';

// ── JMAP client / websocket mocks ──
const loadSession = vi.fn();
const mailboxGet = vi.fn();
const emailQuery = vi.fn();
const emailGet = vi.fn();
const emailSet = vi.fn();
vi.mock('$lib/jmap/offline-client', () => ({
	emailSet: (...args: unknown[]) => emailSet(...args),
}));
const emailSubmissionQuery = vi.fn();
const emailSubmissionGet = vi.fn();
const emailBundles = vi.fn();
const searchSnippetGet = vi.fn();
const threadGet = vi.fn();
const loadList = vi.fn();
const searchList = vi.fn();
const offlineState = vi.hoisted(() => ({ effectiveOffline: false }));

vi.mock('$lib/jmap/client', () => ({
	loadSession: (...a: unknown[]) => loadSession(...a),
	mailboxGet: (...a: unknown[]) => mailboxGet(...a),
	emailQuery: (...a: unknown[]) => emailQuery(...a),
	emailGet: (...a: unknown[]) => emailGet(...a),
	emailGetWithState: async (...a: unknown[]) => ({ list: await emailGet(...a), state: '1' }),
	emailChanges: vi.fn(),
	mailboxState: vi.fn().mockResolvedValue('1'),
	isJmapMethodError: (error: { jmapType?: string } | null, type?: string) =>
		!!error?.jmapType && (!type || error.jmapType === type),
	emailSubmissionQuery: (...a: unknown[]) => emailSubmissionQuery(...a),
	emailSubmissionGet: (...a: unknown[]) => emailSubmissionGet(...a),
	emailBundles: (...a: unknown[]) => emailBundles(...a),
	searchSnippetGet: (...a: unknown[]) => searchSnippetGet(...a),
	threadGet: (...a: unknown[]) => threadGet(...a),
	FULL_EMAIL_PROPS: [],
}));

vi.mock('$lib/offline/readpath', () => ({
	loadList: (...a: unknown[]) => loadList(...a),
	searchList: (...a: unknown[]) => searchList(...a),
}));

vi.mock('$lib/offline/state.svelte', () => ({ offline: offlineState }));

// ── Saved-search client mock ──
const savedSearchList = vi.fn();
const savedSearchSet = vi.fn();
const savedSearchDelete = vi.fn();
vi.mock('$lib/jmap/savedsearches', () => ({
	savedSearchList: (...a: unknown[]) => savedSearchList(...a),
	savedSearchSet: (...a: unknown[]) => savedSearchSet(...a),
	savedSearchDelete: (...a: unknown[]) => savedSearchDelete(...a),
}));

import { protectRead, readMail } from '$lib/mail/protectedMail';
import { InboxStore } from './inboxStore.svelte';
import { EmailActionStore } from './emailActionStore.svelte';

// ── Fixtures ──
function mb(id: string, overrides: Partial<Mailbox> = {}): Mailbox {
	return { id, name: id, ...overrides };
}
function em(id: string, overrides: Partial<Email> = {}): Email {
	return { id, mailboxIds: {}, threadId: id, ...overrides };
}

const MAILBOXES: Mailbox[] = [
	mb('mb-inbox', { role: 'inbox', name: 'Inbox', unreadEmails: 5, totalEmails: 10 }),
	mb('mb-sent', { role: 'sent', name: 'Sent' }),
	mb('mb-trash', { role: 'trash', name: 'Trash' }),
	mb('mb-snoozed', { name: 'Snoozed', totalEmails: 3 }),
	mb('mb-scheduled', { name: 'Scheduled' }),
	mb('mb-finance', { name: 'Finance', color: 'green', totalEmails: 7 }),
];

beforeEach(() => {
	loadSession.mockReset().mockResolvedValue(undefined);
	mailboxGet.mockReset().mockResolvedValue(MAILBOXES);
	emailQuery.mockReset().mockResolvedValue({ ids: [], total: 0, position: 0 });
	emailGet.mockReset().mockResolvedValue([]);
	emailSubmissionQuery.mockReset().mockResolvedValue({ ids: [], total: 0, position: 0 });
	emailSubmissionGet.mockReset().mockResolvedValue([]);
	emailBundles.mockReset().mockResolvedValue({ bundles: [] });
	searchSnippetGet.mockReset().mockResolvedValue([]);
	threadGet.mockReset().mockResolvedValue([]);
	loadList.mockReset().mockResolvedValue([]);
	searchList.mockReset().mockResolvedValue([]);
	offlineState.effectiveOffline = false;
	savedSearchList.mockReset().mockResolvedValue([]);
	savedSearchSet.mockReset().mockResolvedValue({ id: '1', name: 'x', query: 'q', position: 0 });
	savedSearchDelete.mockReset().mockResolvedValue(undefined);
});

afterEach(() => {
	vi.useRealTimers();
});

it('revokes current and retained encrypted cards before returning to the same mailbox', () => {
	const store = new InboxStore();
	store.accountOverride = '42';
	const mail = em('1', { cryptoType: 'smime-encrypted', decryptState: 'decrypted', bodyText: 'private' });
	store.selectedEmail = protectRead(mail, '42', store.workspaceSignal);
	store.threadEmails = [store.selectedEmail];
	const retained = store.threadEmails[0];
	expect(readMail(retained, '42', 'preview').email.bodyText).toBe('private');
	store.accountOverride = null;
	expect(store.selectedEmail).toBeNull();
	expect(store.threadEmails).toEqual([]);
	store.accountOverride = '42';
	expect(readMail(retained, '42', 'preview').error?.code).toBe('unauthorized');
});

describe('InboxStore.loadEmails — standard Email/query path', () => {
	it('queries with the computed filter for the current view and fills emails + pagination', async () => {
		// position omitted → currentPosition advances by ids.length (the gateway window
		// semantics the page relies on); 2 of 2 consumed ⇒ no further pages.
		emailQuery.mockResolvedValue({ ids: ['e1', 'e2'], total: 2 });
		emailGet.mockResolvedValue([em('e1'), em('e2')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();

		expect(emailQuery).toHaveBeenCalledOnce();
		const filterArg = emailQuery.mock.calls[0][0] as Record<string, unknown>;
		expect(filterArg.inMailbox).toBe('mb-inbox');
		expect(s.emails.map((e) => e.id)).toEqual(['e1', 'e2']);
		expect(s.totalEmails).toBe(2);
		expect(s.hasMore).toBe(false);
		expect(s.loading).toBe(false);
	});

	it('keeps Email/query order when Email/get returns a different order or a message has disappeared', async () => {
		emailQuery.mockResolvedValue({ ids: ['e3', 'e2', 'e1'], total: 4, position: 0 });
		emailGet.mockResolvedValue([em('e1'), em('e3')]);
		const store = new InboxStore();
		store.mailboxes = MAILBOXES;
		await store.loadEmails();

		expect(store.emails.map(email => email.id)).toEqual(['e3', 'e1']);
		expect(store.currentPosition).toBe(3);
		expect(store.hasMore).toBe(true);
	});

	it('AND-merges a from: search fragment into the query filter', async () => {
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';
		s.rawSearch = 'from:alice report';

		await s.loadEmails();

		const filterArg = emailQuery.mock.calls[0][0] as Record<string, unknown>;
		expect(filterArg.inMailbox).toBe('mb-inbox');
		expect(filterArg.from).toBe('alice');
		expect(filterArg.text).toBe('report');
	});

	it('sets hasMore when the result is paginated', async () => {
		emailQuery.mockResolvedValue({ ids: ['e1'], total: 50, position: 0 });
		emailGet.mockResolvedValue([em('e1')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		await s.loadEmails();
		expect(s.hasMore).toBe(true);
	});

	it('advances the offset on load-more (regression: the gateway echoes position=0)', async () => {
		// The reducer returns the REQUESTED offset as `position` (0 on a reset load),
		// so the store must advance by the page size — pinning currentPosition at the
		// echoed 0 re-fetched page 1 and crashed the keyed list with duplicate ids.
		emailQuery
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 50, position: 0 })
			.mockResolvedValueOnce({ ids: ['e3', 'e4'], total: 50, position: 2 });
		emailGet
			.mockResolvedValueOnce([em('e1'), em('e2')])
			.mockResolvedValueOnce([em('e3'), em('e4')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;

		await s.loadEmails(); // reset
		expect(s.currentPosition).toBe(2);

		await s.loadEmails(false); // load more
		// the 2nd query requested offset 2 (the page size), NOT 0
		expect(emailQuery.mock.calls[1][3]).toBe(2);
		// ...and appended without re-fetching/duplicating page 1
		expect(s.emails.map((e) => e.id)).toEqual(['e1', 'e2', 'e3', 'e4']);
		expect(s.currentPosition).toBe(4);
	});

	it('restarts pagination when the Inbox search changed before load-more', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['old'], total: 2 })
			.mockResolvedValueOnce({ ids: ['new'], total: 2 });
		emailGet.mockResolvedValueOnce([em('old')]).mockResolvedValueOnce([em('new')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		await s.loadEmails();
		s.rawSearch = 'report';
		await s.loadEmails(false);
		expect(emailQuery.mock.calls[1][3]).toBeUndefined();
		expect(s.emails.map(row => row.id)).toEqual(['new']);
		expect(s.appliedSearch).toBe('report');
		expect(s.listConfirmed).toBe(true);
	});

	it('attaches SearchSnippet/get highlights to matching emails on a text search', async () => {
		emailQuery.mockResolvedValue({ ids: ['e1', 'e2'], total: 2, position: 0 });
		emailGet.mockResolvedValue([em('e1'), em('e2')]);
		searchSnippetGet.mockResolvedValue([
			{ emailId: 'e1', subject: 'hi <mark>report</mark>', preview: 'body <mark>report</mark>' },
		]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';
		s.rawSearch = 'report';

		await s.loadEmails();

		expect(searchSnippetGet).toHaveBeenCalledOnce();
		// filter passed carries the parsed text query; ids are the query result ids
		expect((searchSnippetGet.mock.calls[0][0] as { text?: string }).text).toBe('report');
		expect(searchSnippetGet.mock.calls[0][1]).toEqual(['e1', 'e2']);
		// e1 got its snippet; e2 (no match) is left untouched
		expect(s.emails.find((e) => e.id === 'e1')?.searchSubject).toBe('hi <mark>report</mark>');
		expect(s.emails.find((e) => e.id === 'e1')?.searchPreview).toBe('body <mark>report</mark>');
		expect(s.emails.find((e) => e.id === 'e2')?.searchPreview).toBeUndefined();
	});

	it('does NOT call SearchSnippet/get when there is no text query (plain inbox / from:-only)', async () => {
		emailQuery.mockResolvedValue({ ids: ['e1'], total: 1, position: 0 });
		emailGet.mockResolvedValue([em('e1')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';
		s.rawSearch = 'from:alice'; // from-only → parseSearch sets no `text`

		await s.loadEmails();

		expect(searchSnippetGet).not.toHaveBeenCalled();
		expect(s.emails[0].searchPreview).toBeUndefined();
	});

	it('falls back to plain emails when the snippet fetch fails (best-effort)', async () => {
		emailQuery.mockResolvedValue({ ids: ['e1'], total: 1, position: 0 });
		emailGet.mockResolvedValue([em('e1')]);
		searchSnippetGet.mockRejectedValue(new Error('boom'));
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';
		s.rawSearch = 'report';

		await s.loadEmails();

		expect(s.emails.map((e) => e.id)).toEqual(['e1']);
		expect(s.emails[0].searchPreview).toBeUndefined();
	});
});

describe('InboxStore.loadEmails — Scheduled view (B2 EmailSubmission path)', () => {
	it('drops an unapplied query and does not persist a search or sort for the submissions list', async () => {
		const s = new InboxStore();
		s.rawSearch = 'subject:earlier';
		await s.loadEmails();
		expect(s.appliedSearch).toBe('subject:earlier');
		s.rawSearch = 'is:unread';
		const previousSort = [s.sortProperty, s.sortAsc];
		s.view = 'scheduled';
		await s.loadEmails();
		expect(s.rawSearch).toBe('');
		expect(s.appliedSearch).toBe('');
		expect(s.listConfirmed).toBe(true);
		s.rawSearch = 'late input';
		s.setSort('subject', !s.sortAsc);
		await s.saveSearch('Unsupported', 'is:unread');
		expect(savedSearchSet).not.toHaveBeenCalled();
		expect([s.sortProperty, s.sortAsc]).toEqual(previousSort);
		expect(s.rawSearch).toBe('');
		expect(s.appliedSearch).toBe('');
		expect(s.listConfirmed).toBe(true);
		expect(emailSubmissionQuery).toHaveBeenCalledExactlyOnceWith({}, undefined, 50, expect.any(AbortSignal));
		expect(emailQuery).toHaveBeenCalledOnce();
	});

	it('discards an earlier search and retires a pending submission read on a mailbox switch', async () => {
		const search = Promise.withResolvers<{ ids: string[] }>();
		const submissions = Promise.withResolvers<{ ids: string[] }>();
		emailQuery.mockReturnValueOnce(search.promise);
		emailSubmissionQuery.mockReturnValueOnce(submissions.promise);
		const s = new InboxStore();
		s.rawSearch = 'report';
		const old = s.loadEmails();
		s.selectView('scheduled');
		expect(s.rawSearch).toBe('');
		search.resolve({ ids: ['old'] });
		await old;
		expect(s.appliedSearch).toBe('');
		expect(emailGet).not.toHaveBeenCalled();
		s.accountOverride = 'team';
		submissions.resolve({ ids: ['personal'] });
		await submissions.promise;
		expect(s.view).toBe('inbox');
		s.selectView('scheduled');
		expect(s.view).toBe('inbox');
		expect(s.listConfirmed).toBe(false);
		expect(emailSubmissionQuery).toHaveBeenCalledOnce();
		expect(emailSubmissionGet).not.toHaveBeenCalled();
		expect(s.emails).toEqual([]);
	});

	it('loads via EmailSubmission APIs and records sendAt in scheduledMap', async () => {
		emailSubmissionQuery.mockResolvedValue({ ids: ['sub1'], total: 1, position: 0 });
		emailSubmissionGet.mockResolvedValue([{ id: 'sub1', emailId: 'e9', sendAt: '2026-07-01T10:00:00Z' }]);
		emailGet.mockResolvedValue([em('e9')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'scheduled';

		await s.loadEmails();

		expect(emailSubmissionQuery).toHaveBeenCalledOnce();
		expect(emailQuery).not.toHaveBeenCalled();
		expect(s.emails.map((e) => e.id)).toEqual(['e9']);
		expect(s.scheduledMap['e9']).toBe('2026-07-01T10:00:00Z');
		s.selectTag('mb-finance');
		await vi.waitFor(() => expect(s.listConfirmed).toBe(true));
		expect(s.isScheduled).toBe(false);
		expect(s.scheduledMap).toEqual({});
		expect(emailQuery.mock.calls[0][0]).toEqual({ inMailbox: 'mb-finance' });
		s.rawSearch = 'receipt';
		await s.loadEmails();
		expect(emailQuery.mock.calls[1][0]).toEqual({ inMailbox: 'mb-finance', text: 'receipt' });
		expect(s.appliedSearch).toBe('receipt');
		expect(emailSubmissionQuery).toHaveBeenCalledOnce();
	});

	it('does not repeat a scheduled page or fetch an ambiguous set of submission IDs', async () => {
		const s = new InboxStore();
		s.view = 'scheduled';
		emailSubmissionQuery.mockResolvedValueOnce({ ids: [], total: 2 })
			.mockResolvedValueOnce({ ids: ['sub1', 'sub1'], total: 2 });
		await s.loadEmails();
		expect(s.hasMore).toBe(false);
		await expect(s.loadEmails()).rejects.toThrow('Invalid scheduled query');
		expect(emailSubmissionGet).not.toHaveBeenCalled();
	});

	it.each([null, 1, 'sub1', { id: 'other', emailId: 'e1' }, { id: 'sub1', emailId: '' }])(
		'rejects invalid scheduled submission %j before fetching mail', async (submission) => {
			const s = new InboxStore();
			s.view = 'scheduled';
			emailSubmissionQuery.mockResolvedValueOnce({ ids: ['sub1'], total: 1 });
			emailSubmissionGet.mockResolvedValueOnce([submission]);
			await expect(s.loadEmails()).rejects.toThrow('Invalid scheduled submissions');
			expect(emailGet).not.toHaveBeenCalled();
			expect(s.listConfirmed).toBe(false);
			expect(s.emails).toEqual([]);
			expect(s.scheduledMap).toEqual({});
		},
	);

	it('keeps scheduled query order and rejects an unrelated message without committing a partial page', async () => {
		const s = new InboxStore();
		s.view = 'scheduled';
		emailSubmissionQuery.mockResolvedValueOnce({ ids: ['sub1', 'sub2'], total: 3 })
			.mockResolvedValueOnce({ ids: ['sub3'], position: 2, total: 3 });
		emailSubmissionGet.mockResolvedValueOnce([{ id: 'sub2', emailId: 'e2' }, { id: 'sub1', emailId: 'e1' }])
			.mockResolvedValueOnce([{ id: 'sub3', emailId: 'e3', sendAt: '2026-07-01T10:00:00Z' }]);
		emailGet.mockResolvedValueOnce([em('e2'), em('e1')]).mockResolvedValueOnce([em('other')]);
		await s.loadEmails();
		expect(s.emails.map(row => row.id)).toEqual(['e1', 'e2']);
		await expect(s.loadEmails(false)).rejects.toThrow('Invalid scheduled messages');
		expect(s.emails.map(row => row.id)).toEqual(['e1', 'e2']);
		expect(s.scheduledMap).toEqual({});
		expect(s.currentPosition).toBe(2);
		expect(s.loadingMore).toBe(false);
	});

	it('handles empty reset and appends a later scheduled page without sendAt', async () => {
		const s = new InboxStore();
		s.view = 'scheduled';
		s.emails = [em('stale')];
		await s.loadEmails();
		expect(s.emails).toEqual([]);
		emailSubmissionQuery.mockResolvedValueOnce({ ids: ['sub2'], total: 2, position: 1 });
		emailSubmissionGet.mockResolvedValueOnce([{ id: 'sub2', emailId: 'e2' }]);
		emailGet.mockResolvedValueOnce([em('e2')]);
		await s.loadEmails(false);
		expect(s.emails.map((e) => e.id)).toEqual(['e2']);
		expect(s.scheduledMap.e2).toBeUndefined();
		expect(s.currentPosition).toBe(2);
	});
});

describe('InboxStore.loadEmails — offline and failure paths', () => {
	it('maps cached inbox rows and appends an offline page without offering load-more', async () => {
		offlineState.effectiveOffline = true;
		loadList
			.mockResolvedValueOnce([{ id: 'c1', receivedAt: 1_700_000_000_000, subject: 'Cached', from: 'a@x.test' }])
			.mockResolvedValueOnce([{ id: 'c2', receivedAt: 1_700_000_001_000, subject: 'Next', from: '' }]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		await s.loadEmails();
		expect(loadList).toHaveBeenCalledWith({ limit: 50, offset: 0 });
		expect(s.emails[0]).toMatchObject({ id: 'c1', subject: 'Cached', from: [{ email: 'a@x.test', name: 'a@x.test' }] });
		await s.loadEmails(false);
		expect(loadList).toHaveBeenLastCalledWith({ limit: 50, offset: 1 });
		expect(s.emails.map((e) => e.id)).toEqual(['c1', 'c2']);
		expect(s.emails[1].from).toBeUndefined();
		expect(s.hasMore).toBe(false);
	});

	it('uses the bounded cache search path for an offline text query', async () => {
		offlineState.effectiveOffline = true;
		searchList.mockResolvedValueOnce([{ id: 's1', receivedAt: 1_700_000_000_000, subject: 'Hit', from: null }]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.rawSearch = '  quarterly  ';
		await s.loadEmails();
		expect(searchList).toHaveBeenCalledWith('quarterly', 50);
		expect(loadList).not.toHaveBeenCalled();
	});

	it('swallows superseded aborts, flags shared access loss, and rethrows own-mail failures', async () => {
		const abort = Object.assign(new Error('superseded'), { name: 'AbortError' });
		emailQuery.mockRejectedValueOnce(abort);
		const s = new InboxStore();
		await expect(s.loadEmails()).resolves.toBeUndefined();
		expect(s.loading).toBe(false);

		emailQuery.mockRejectedValueOnce(new Error('forbidden'));
		s.accountOverride = 'shared-1';
		await expect(s.loadEmails()).resolves.toBeUndefined();
		expect(s.accessRevoked).toBe(true);

		emailQuery.mockRejectedValueOnce(new Error('database offline'));
		s.accountOverride = null;
		await expect(s.loadEmails()).rejects.toThrow('database offline');
		expect(s.loading).toBe(false);
	});
});

describe('InboxStore.selectView', () => {
	it('sets the view, clears tagFilter + selectedEmail, and reloads', async () => {
		emailQuery.mockResolvedValue({ ids: ['e1'], total: 1, position: 0 });
		emailGet.mockResolvedValue([em('e1')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.tagFilter = 'mb-finance';
		s.selectedEmail = em('old');

		s.selectView('sent' as ViewId);
		await Promise.resolve();
		await Promise.resolve();

		expect(s.view).toBe('sent');
		expect(s.tagFilter).toBeNull();
		expect(s.selectedEmail).toBeNull();
		expect(emailQuery).toHaveBeenCalled();
		const filterArg = emailQuery.mock.calls[0][0] as Record<string, unknown>;
		expect(filterArg.inMailbox).toBe('mb-sent');
	});
});

describe('InboxStore.selectTag', () => {
	it('sets the tag filter, clears selection, and reloads scoped to the tag', async () => {
		emailQuery.mockResolvedValue({ ids: [], total: 0, position: 0 });
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';
		s.selectedEmail = em('old');

		s.selectTag('mb-finance');
		await Promise.resolve();
		await Promise.resolve();

		expect(s.tagFilter).toBe('mb-finance');
		expect(s.selectedEmail).toBeNull();
		const filterArg = emailQuery.mock.calls[0][0] as Record<string, unknown>;
		expect(filterArg.inMailbox).toBe('mb-finance');
	});
});

describe('InboxStore — derived reactivity', () => {
	it('reacts to the first workspace’s in-place mutation locks', () => {
		const cleanup = $effect.root(() => {
			const s = new InboxStore();
			const busy = $derived(s.mutating.has('thread'));
			expect(busy).toBe(false);
			s.mutating.add('thread');
			expect(busy).toBe(true);
			s.mutating.delete('thread');
			expect(busy).toBe(false);
		});
		cleanup();
	});

	it('counts, flatForView, effectiveViewMode, selectedRole, and threadList recompute on state change', () => {
		const cleanup = $effect.root(() => {
			const s = new InboxStore();
			s.mailboxes = MAILBOXES;
			s.view = 'inbox';
			s.emails = [em('e1', { mailboxIds: { 'mb-inbox': true } })];
			s.viewMode = 'threaded';
			flushSync();

			// counts derived from mailboxes
			expect(s.counts.inboxUnread).toBe(5);
			expect(s.counts.snoozedTotal).toBe(3);
			expect(s.counts.tagCounts).toEqual({ 'mb-finance': 7 });

			// inbox view + threaded mode → not forced flat
			expect(s.flatForView).toBe(false);
			expect(s.effectiveViewMode).toBe('threaded');
			expect(s.selectedRole).toBe('inbox');

			// switching to the All Mail view forces flat
			s.view = 'all';
			flushSync();
			expect(s.flatForView).toBe(true);
			expect(s.effectiveViewMode).toBe('flat');

			// a sidebar tag filter forces flat; a non-location tag has no role of its
			// own, so selectedRole falls back to the underlying view's role (frozen
			// behavior from the page: tag-role ?? view-role ?? null).
			s.tagFilter = 'mb-finance';
			s.view = 'inbox';
			flushSync();
			expect(s.flatForView).toBe(true);
			expect(s.selectedRole).toBe('inbox');

			s.mailboxes = [...MAILBOXES, mb('label', { name: 'Archive', role: 'archive', myRights: { mayRename: true } })];
			s.tagFilter = 'label';
			flushSync();
			expect(s.selectedRole).toBe('inbox');
		});
		cleanup();
	});

	it('threadList reflects flat vs threaded mode', () => {
		const cleanup = $effect.root(() => {
			const s = new InboxStore();
			s.mailboxes = MAILBOXES;
			s.view = 'inbox';
			s.emails = [em('e1', { threadId: 't1' }), em('e2', { threadId: 't1' })];
			s.buildThreads();
			s.viewMode = 'threaded';
			flushSync();
			// threaded → one thread holding both emails
			expect(s.threadList).toHaveLength(1);
			expect(s.threadList[0].emails).toHaveLength(2);

			// flat → one entry per email
			s.viewMode = 'flat';
			flushSync();
			expect(s.threadList).toHaveLength(2);
		});
		cleanup();
	});
});

describe('InboxStore.handleSyncWakeup & teardown', () => {
	it('does not restore a personal deep link after a shared mailbox has loaded', async () => {
		const query = Promise.withResolvers<{ ids: string[] }>();
		emailQuery.mockReturnValueOnce(query.promise);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.onAfterPushReload = vi.fn();
		const wakeup = s.handleSyncWakeup({ Email: '2' });
		s.accountOverride = 'shared-1';
		s.mailboxes = MAILBOXES;
		await s.loadEmails();
		expect(s.listConfirmed).toBe(true);
		query.resolve({ ids: ['old'] });
		await wakeup;
		expect(s.onAfterPushReload).not.toHaveBeenCalled();
	});

	it('leaves the active read in control when a cancelled wakeup arrives', async () => {
		const query = Promise.withResolvers<{ ids: string[] }>();
		emailQuery.mockReturnValueOnce(query.promise);
		emailGet.mockResolvedValueOnce([em('current')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.onAfterPushReload = vi.fn();
		const active = s.loadEmails();
		const cancelled = new AbortController();
		cancelled.abort();
		await s.handleSyncWakeup({ Email: '2' }, { signal: cancelled.signal });
		expect(emailQuery).toHaveBeenCalledOnce();
		expect(s.onAfterPushReload).not.toHaveBeenCalled();
		expect(s.loading).toBe(true);
		query.resolve({ ids: ['current'] });
		await active;
		expect(s.emails.map(row => row.id)).toEqual(['current']);
		expect(s.loading).toBe(false);
		expect(s.loadingMore).toBe(false);
	});

	it('drops a personal reload hook after a shared mailbox has loaded', async () => {
		const query = Promise.withResolvers<{ ids: string[] }>();
		emailQuery.mockReturnValueOnce(query.promise).mockResolvedValueOnce({ ids: [] });
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.onAfterPushReload = vi.fn();
		const wakeup = s.handleSyncWakeup({ Email: '2' });
		expect(emailQuery).toHaveBeenCalledOnce();
		s.accountOverride = 'shared-1';
		s.mailboxes = MAILBOXES;
		await s.loadEmails();
		expect(s.listConfirmed).toBe(true);
		query.resolve({ ids: ['personal'] });
		await wakeup;
		expect(s.onAfterPushReload).not.toHaveBeenCalled();
	});

	it('ignores own-mail wakeups in shared context and runs the post-reload hook otherwise', async () => {
		emailQuery.mockResolvedValue({ ids: [], total: 0, position: 0 });
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.accountOverride = 'shared-1';
		s.onAfterPushReload = vi.fn();
		await s.handleSyncWakeup({ Email: '1' });
		expect(emailQuery).not.toHaveBeenCalled();
		s.accountOverride = null;
		await s.handleSyncWakeup({ Mailbox: '2' });
		expect(emailQuery).toHaveBeenCalledOnce();
		expect(s.onAfterPushReload).toHaveBeenCalledOnce();
	});

	it('teardown() aborts in-flight loads cleanly', () => {
		const s = new InboxStore();
		expect(() => s.teardown()).not.toThrow();
	});
});

describe('InboxStore ancillary data and controls', () => {
	it('builds sorted muted and unmuted thread buckets with id fallback', () => {
		const s = new InboxStore();
		s.mutedTagId = 'muted';
		s.emails = [
			em('new', { threadId: 't1', receivedAt: '2026-01-02T00:00:00Z' }),
			em('old', { threadId: 't1', receivedAt: '2026-01-01T00:00:00Z' }),
			{ id: 'solo', mailboxIds: { muted: true }, receivedAt: '2026-01-03T00:00:00Z' } as Email,
		];
		s.buildThreads();
		expect(s.threads.get('t1')?.emails.map((e) => e.id)).toEqual(['new', 'old']);
		expect(s.threads.get('solo')?.muted).toBe(true);
	});

	it('loads, disables, and clears newsletter bundles on failure', async () => {
		const s = new InboxStore();
		s.bundles = [{ id: 'old' }] as never;
		await s.loadBundles(false);
		expect(s.bundles).toEqual([]);
		emailBundles.mockResolvedValueOnce({ bundles: [{ id: 'b1' }] });
		await s.loadBundles(true);
		expect(loadSession).toHaveBeenCalled();
		expect(s.bundles).toEqual([{ id: 'b1' }]);
		emailBundles.mockRejectedValueOnce(new Error('offline'));
		await s.loadBundles(true);
		expect(s.bundles).toEqual([]);
	});

	it('stops a disabled bundle read during discovery', async () => {
		const session = Promise.withResolvers<void>();
		loadSession.mockReturnValueOnce(session.promise);
		const s = new InboxStore();
		const read = s.loadBundles(true);
		await s.loadBundles(false);
		session.resolve();
		await read;
		expect(emailBundles).not.toHaveBeenCalled();
		expect(s.bundles).toEqual([]);
	});

	it('ignores a late bundle response after opt-out and a stale failure after refresh', async () => {
		const first = Promise.withResolvers<{ bundles: { id: string }[] }>();
		const second = Promise.withResolvers<never>();
		emailBundles.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise)
			.mockResolvedValueOnce({ bundles: [{ id: 'latest' }] });
		const s = new InboxStore();
		const beforeDisable = s.loadBundles(true);
		await vi.waitFor(() => expect(emailBundles).toHaveBeenCalledOnce());
		await s.loadBundles(false);
		first.resolve({ bundles: [{ id: 'old' }] });
		await beforeDisable;
		expect(s.bundles).toEqual([]);

		const beforeRefresh = s.loadBundles(true);
		await vi.waitFor(() => expect(emailBundles).toHaveBeenCalledTimes(2));
		await s.loadBundles(true);
		second.reject(new Error('offline'));
		await beforeRefresh;
		expect(s.bundles).toEqual([{ id: 'latest' }]);
	});

	it('refreshes own and shared mailboxes with fail-closed shared access handling', async () => {
		const s = new InboxStore();
		await s.refreshMailboxes();
		expect(s.mailboxes).toEqual(MAILBOXES);
		mailboxGet.mockRejectedValueOnce(new Error('forbidden'));
		s.accountOverride = 'shared-1';
		await expect(s.refreshMailboxes()).resolves.toBeUndefined();
		expect(s.accessRevoked).toBe(true);
		mailboxGet.mockRejectedValueOnce(new Error('own failure'));
		s.accountOverride = null;
		await expect(s.refreshMailboxes()).rejects.toThrow('own failure');
	});

	it('persists sort, tolerates storage denial, and only reloads on a changed focus tab', async () => {
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		const setItem = vi.fn();
		vi.stubGlobal('localStorage', { getItem: vi.fn(), setItem });
		s.selectedEmail = em('selected');
		s.setSort('subject', true);
		await Promise.resolve();
		expect(setItem).toHaveBeenCalledWith('sj-inbox-sort', JSON.stringify({ property: 'subject', ascending: true }));
		expect(s.selectedEmail).toBeNull();
		const calls = emailQuery.mock.calls.length;
		s.setFocusTab('focused');
		expect(emailQuery).toHaveBeenCalledTimes(calls);
		s.setFocusTab('other');
		await Promise.resolve();
		expect(s.focusTab).toBe('other');
		expect(emailQuery.mock.calls.length).toBeGreaterThan(calls);
		setItem.mockImplementationOnce(() => { throw new Error('quota'); });
		expect(() => s.setSort('size', false)).not.toThrow();
		vi.unstubAllGlobals();
	});
});

describe('InboxStore — saved-search folders', () => {
	it('selectSavedSearch sets rawSearch + view=all and clears the tag filter', () => {
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';
		s.tagFilter = 'mb-finance';

		s.selectSavedSearch({ id: '7', name: 'Big', query: 'larger:5M has:attachment', position: 0 });

		expect(s.rawSearch).toBe('larger:5M has:attachment');
		expect(s.view).toBe('all');
		expect(s.tagFilter).toBeNull();
	});

	it('loadSavedSearches fills the list from the client', async () => {
		savedSearchList.mockResolvedValue([{ id: '1', name: 'Unread', query: 'is:unread', position: 0 }]);
		const s = new InboxStore();
		await s.loadSavedSearches();
		expect(savedSearchList).toHaveBeenCalledOnce();
		expect(s.savedSearches.map((x) => x.name)).toEqual(['Unread']);
	});

	it('loadSavedSearches clears the list on error (optional chrome)', async () => {
		savedSearchList.mockRejectedValue(new Error('boom'));
		const s = new InboxStore();
		s.savedSearches = [{ id: '1', name: 'stale', query: 'q', position: 0 }];
		await s.loadSavedSearches();
		expect(s.savedSearches).toEqual([]);
	});

	it('saveSearch persists the current rawSearch, then reloads the list', async () => {
		savedSearchList.mockResolvedValue([{ id: '9', name: 'Finance mail', query: 'tag:finance', position: 0 }]);
		const s = new InboxStore();
		s.rawSearch = 'tag:finance';

		await s.saveSearch('Finance mail');

		expect(savedSearchSet).toHaveBeenCalledWith('Finance mail', 'tag:finance', expect.any(Function));
		expect(savedSearchList).toHaveBeenCalledOnce();
		expect(s.savedSearches.map((x) => x.name)).toEqual(['Finance mail']);
	});
	it('keeps the confirmed saved search reopenable when the list read fails', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const created = { id: '2', name: 'Tagged', query: 'tag:finance', position: 1 };
		savedSearchSet.mockResolvedValueOnce(created);
		savedSearchList.mockRejectedValueOnce(new Error('list unavailable'));
		const s = new InboxStore();
		s.savedSearches = [existing];

		await s.saveSearch('Tagged', 'tag:finance');

		expect(savedSearchSet).toHaveBeenCalledOnce();
		expect(savedSearchList).toHaveBeenCalledOnce();
		expect(s.savedSearches).toEqual([existing, created]);
		s.view = 'inbox';
		s.tagFilter = 'mb-finance';
		s.selectSavedSearch(s.savedSearches[1]);
		expect(s.rawSearch).toBe('tag:finance');
		expect(s.view).toBe('all');
		expect(s.tagFilter).toBeNull();
	});

	it('does not install a late confirmed save after invalidation when the list read fails', async () => {
		const created = { id: '2', name: 'Tagged', query: 'tag:finance', position: 1 };
		let current = true;
		let rejectList!: (reason: Error) => void;
		savedSearchSet.mockResolvedValueOnce(created);
		savedSearchList.mockImplementationOnce(
			() => new Promise((_resolve, reject) => { rejectList = reject; }),
		);
		const s = new InboxStore();

		const pending = s.saveSearch('Tagged', 'tag:finance', () => current);
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalled());

		current = false;
		rejectList(new Error('list unavailable'));
		await pending;

		expect(savedSearchSet).toHaveBeenCalledOnce();
		expect(s.savedSearches).toEqual([]);
	});

	it('deleteSavedSearch deletes by id, then reloads the list', async () => {
		const s = new InboxStore();
		await s.deleteSavedSearch('9');
		expect(savedSearchDelete).toHaveBeenCalledWith('9', expect.any(Function));
		expect(savedSearchList).toHaveBeenCalledWith(expect.any(Function));
		expect(savedSearchList).toHaveBeenCalledOnce();
	});

	it('keeps the latest refresh when two concurrent deletes resolve their refreshes in reverse', async () => {
		const first = { id: '7', name: 'Unread', query: 'is:unread', position: 0 };
		const second = { id: '8', name: 'Attachments', query: 'has:attachment', position: 1 };
		const unrelated = { id: '9', name: 'Finance', query: 'tag:finance', position: 2 };
		let confirmFirst!: () => void;
		let confirmSecond!: () => void;
		savedSearchDelete
			.mockImplementationOnce(() => new Promise<void>((resolve) => { confirmFirst = () => resolve(); }))
			.mockImplementationOnce(() => new Promise<void>((resolve) => { confirmSecond = () => resolve(); }));
		let firstRefresh!: (rows: SavedSearch[]) => void;
		let secondRefresh!: (rows: SavedSearch[]) => void;
		savedSearchList
			.mockImplementationOnce(() => new Promise<SavedSearch[]>((resolve) => { firstRefresh = resolve; }))
			.mockImplementationOnce(() => new Promise<SavedSearch[]>((resolve) => { secondRefresh = resolve; }));
		const s = new InboxStore();
		s.savedSearches = [first, second, unrelated];

		const pendingFirst = s.deleteSavedSearch('7');
		const pendingSecond = s.deleteSavedSearch('8');
		await vi.waitFor(() => expect(savedSearchDelete).toHaveBeenCalledTimes(2));
		expect(savedSearchDelete).toHaveBeenNthCalledWith(1, '7', expect.any(Function));
		expect(savedSearchDelete).toHaveBeenNthCalledWith(2, '8', expect.any(Function));

		confirmFirst();
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledTimes(1));
		confirmSecond();
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledTimes(2));
		expect(savedSearchList).toHaveBeenNthCalledWith(1, expect.any(Function));
		expect(savedSearchList).toHaveBeenNthCalledWith(2, expect.any(Function));

		secondRefresh([unrelated]);
		await pendingSecond;
		firstRefresh([second, unrelated]);
		await pendingFirst;

		expect(s.savedSearches).toEqual([unrelated]);
	});

	it('keeps unrelated saved searches when the post-delete refresh fails', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const removed = { id: '2', name: 'Tagged', query: 'tag:finance', position: 1 };
		const keep = { id: '3', name: 'Starred', query: 'is:starred', position: 2 };
		savedSearchList.mockRejectedValueOnce(new Error('list unavailable'));
		const s = new InboxStore();
		s.savedSearches = [existing, removed, keep];

		await s.deleteSavedSearch('2');

		expect(savedSearchDelete).toHaveBeenCalledWith('2', expect.any(Function));
		expect(savedSearchList).toHaveBeenCalledWith(expect.any(Function));
		expect(s.savedSearches).toEqual([existing, keep]);
	});

	it('rejects a stale delete receipt without editing saved searches', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		let current = true;
		let confirmDelete!: () => void;
		savedSearchDelete.mockImplementationOnce(() => new Promise<void>((resolve) => { confirmDelete = () => resolve(); }));
		const s = new InboxStore();
		s.savedSearches = [existing];

		const pending = s.deleteSavedSearch('1', () => current);
		await vi.waitFor(() => expect(savedSearchDelete).toHaveBeenCalledWith('1', expect.any(Function)));
		const stillCurrent = savedSearchDelete.mock.calls[0][1] as () => boolean;
		expect(stillCurrent()).toBe(true);
		current = false;
		expect(stillCurrent()).toBe(false);
		confirmDelete();
		await pending;

		expect(s.savedSearches).toEqual([existing]);
	});

	it('rejects a stale post-delete list without editing saved searches', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const stale = { id: '2', name: 'Stale', query: 'has:attachment', position: 1 };
		let current = true;
		let resolveList!: (rows: SavedSearch[]) => void;
		savedSearchList.mockImplementationOnce(() => new Promise<SavedSearch[]>((resolve) => { resolveList = resolve; }));
		const s = new InboxStore();
		s.savedSearches = [existing];

		const pending = s.deleteSavedSearch('1', () => current);
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledWith(expect.any(Function)));
		current = false;
		resolveList([stale]);
		await pending;

		expect(savedSearchDelete).toHaveBeenCalledWith('1', expect.any(Function));
		expect(s.savedSearches).toEqual([existing]);
	});

	it('does not remove a saved search when a stale post-delete refresh fails', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		let current = true;
		let rejectList!: (reason: Error) => void;
		savedSearchList.mockImplementationOnce(
			() => new Promise<SavedSearch[]>((_resolve, reject) => { rejectList = reject; }),
		);
		const s = new InboxStore();
		s.savedSearches = [existing];

		const pending = s.deleteSavedSearch('1', () => current);
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledWith(expect.any(Function)));
		current = false;
		rejectList(new Error('list unavailable'));
		await pending;

		expect(s.savedSearches).toEqual([existing]);
	});

	it('keeps the latest list when concurrent create and delete refreshes resolve in reverse', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const created = { id: '2', name: 'Tagged', query: 'tag:finance', position: 1 };
		let confirmCreate!: (row: SavedSearch) => void;
		let confirmDelete!: () => void;
		savedSearchSet.mockImplementationOnce(() => new Promise<SavedSearch>((resolve) => { confirmCreate = (row) => resolve(row); }));
		savedSearchDelete.mockImplementationOnce(() => new Promise<void>((resolve) => { confirmDelete = () => resolve(); }));
		let createRefresh!: (rows: SavedSearch[]) => void;
		let deleteRefresh!: (rows: SavedSearch[]) => void;
		savedSearchList
			.mockImplementationOnce(() => new Promise<SavedSearch[]>((resolve) => { createRefresh = resolve; }))
			.mockImplementationOnce(() => new Promise<SavedSearch[]>((resolve) => { deleteRefresh = resolve; }));
		const s = new InboxStore();
		s.savedSearches = [existing];

		const createPending = s.saveSearch('Tagged', 'tag:finance');
		const deletePending = s.deleteSavedSearch('1');
		await vi.waitFor(() => expect(savedSearchSet).toHaveBeenCalledOnce());
		await vi.waitFor(() => expect(savedSearchDelete).toHaveBeenCalledOnce());
		expect(savedSearchSet).toHaveBeenCalledWith('Tagged', 'tag:finance', expect.any(Function));
		expect(savedSearchDelete).toHaveBeenCalledWith('1', expect.any(Function));

		confirmCreate(created);
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledTimes(1));
		confirmDelete();
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledTimes(2));
		expect(savedSearchList).toHaveBeenNthCalledWith(1, expect.any(Function));
		expect(savedSearchList).toHaveBeenNthCalledWith(2, expect.any(Function));

		deleteRefresh([created]);
		await deletePending;
		createRefresh([existing, created]);
		await createPending;

		expect(s.savedSearches).toEqual([created]);
	});

	it('does not dispatch saved-search mutations in shared context', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const s = new InboxStore();
		s.accountOverride = 'shared-1';
		s.savedSearches = [existing];

		await s.saveSearch('Tagged', 'tag:finance');
		await s.deleteSavedSearch('1');
		await s.loadSavedSearches();

		expect(savedSearchSet).not.toHaveBeenCalled();
		expect(savedSearchDelete).not.toHaveBeenCalled();
		expect(savedSearchList).not.toHaveBeenCalled();
		expect(s.savedSearches).toEqual([existing]);
	});

	it('retires an in-flight saved-search read when resetSavedSearches runs', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const stale = { id: '2', name: 'Stale', query: 'has:attachment', position: 1 };
		let resolveList!: (rows: SavedSearch[]) => void;
		savedSearchList.mockImplementationOnce(() => new Promise<SavedSearch[]>((resolve) => { resolveList = resolve; }));
		const s = new InboxStore();
		s.savedSearches = [existing];

		const pending = s.loadSavedSearches();
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledWith(expect.any(Function)));
		s.resetSavedSearches();
		expect(s.savedSearches).toEqual([]);
		resolveList([stale]);
		await pending;

		expect(s.savedSearches).toEqual([]);
	});

	it('retires an old saved-search read when a later confirmation arrives', async () => {
		const removed = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const remaining = { id: '2', name: 'Tagged', query: 'tag:finance', position: 1 };
		let rejectFirstRead!: (reason: Error) => void;
		savedSearchList
			.mockImplementationOnce(
				() => new Promise<SavedSearch[]>((_resolve, reject) => { rejectFirstRead = reject; }),
			)
			.mockResolvedValueOnce([remaining]);
		const s = new InboxStore();
		s.savedSearches = [removed, remaining];

		const firstRead = s.loadSavedSearches();
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledTimes(1));
		await s.deleteSavedSearch('1');
		expect(savedSearchDelete).toHaveBeenCalledWith('1', expect.any(Function));
		expect(savedSearchList).toHaveBeenNthCalledWith(1, expect.any(Function));
		expect(savedSearchList).toHaveBeenNthCalledWith(2, expect.any(Function));
		expect(s.savedSearches).toEqual([remaining]);

		rejectFirstRead(new Error('stale list failure'));
		await firstRead;

		expect(s.savedSearches).toEqual([remaining]);
	});

	it('ignores a stale delete receipt after reset when the same id is replaced', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const replacement = { id: '1', name: 'Tagged', query: 'tag:finance', position: 1 };
		let confirmDelete!: () => void;
		savedSearchDelete.mockImplementationOnce(() => new Promise<void>((resolve) => { confirmDelete = () => resolve(); }));
		savedSearchSet.mockResolvedValueOnce(replacement);
		savedSearchList.mockResolvedValueOnce([replacement]);
		const s = new InboxStore();
		s.savedSearches = [existing];

		const deletePending = s.deleteSavedSearch('1');
		await vi.waitFor(() => expect(savedSearchDelete).toHaveBeenCalledWith('1', expect.any(Function)));

		s.resetSavedSearches();
		await s.saveSearch('Tagged', 'tag:finance');
		expect(savedSearchSet).toHaveBeenCalledWith('Tagged', 'tag:finance', expect.any(Function));
		expect(savedSearchList).toHaveBeenCalledOnce();
		expect(s.savedSearches).toEqual([replacement]);

		confirmDelete();
		await deletePending;

		expect(savedSearchList).toHaveBeenCalledOnce();
		expect(s.savedSearches).toEqual([replacement]);
	});

	it('ignores a failed late list after reset while the same id is replaced', async () => {
		const existing = { id: '1', name: 'Unread', query: 'is:unread', position: 0 };
		const replacement = { id: '1', name: 'Tagged', query: 'tag:finance', position: 1 };
		let rejectFirstRead!: (reason: Error) => void;
		savedSearchSet.mockResolvedValueOnce(replacement);
		savedSearchList
			.mockImplementationOnce(
				() => new Promise<SavedSearch[]>((_resolve, reject) => { rejectFirstRead = reject; }),
			)
			.mockResolvedValueOnce([replacement]);
		const s = new InboxStore();
		s.savedSearches = [existing];

		const firstRead = s.loadSavedSearches();
		await vi.waitFor(() => expect(savedSearchList).toHaveBeenCalledTimes(1));
		s.resetSavedSearches();
		await s.saveSearch('Tagged', 'tag:finance');
		expect(savedSearchList).toHaveBeenCalledTimes(2);
		expect(s.savedSearches).toEqual([replacement]);

		rejectFirstRead(new Error('list unavailable'));
		await firstRead;

		expect(savedSearchList).toHaveBeenCalledTimes(2);
		expect(s.savedSearches).toEqual([replacement]);
	});
});

describe('InboxStore.loadEmails — concurrent list changes (A06 #977)', () => {
	it('re-anchors an Inbox page whose total moved after another client inserted mail (no duplicate rows)', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 3, position: 0, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['e2', 'e3'], total: 4, position: 2, queryState: 'q2' })
			.mockResolvedValueOnce({ ids: ['e0', 'e1'], total: 4, position: 0, queryState: 'q2' });
		emailGet
			.mockResolvedValueOnce([em('e1'), em('e2')])
			.mockResolvedValueOnce([em('e0'), em('e1')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();
		await s.loadEmails(false);

		// The stale second page is discarded and the list restarts at offset 0.
		expect(emailQuery).toHaveBeenCalledTimes(3);
		expect(emailQuery.mock.calls[2][3]).toBeUndefined();
		expect(s.emails.map((e) => e.id)).toEqual(['e0', 'e1']);
		expect(s.currentPosition).toBe(2);
		expect(s.totalEmails).toBe(4);
		expect(s.hasMore).toBe(true);
	});

	it.each([
		['q1', 'q2'],
		[undefined, undefined],
		['q1', undefined],
		[undefined, 'q2'],
	])('re-anchors after deletion of an earlier row (states %s → %s)', async (first, next) => {
		// Page 1 was [e1, e2] of 4; another client moves e1 out, so page 2 at
		// offset 2 is [e4] of 3. Appending would show e1 and never load e3.
		emailQuery
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 4, position: 0, queryState: first })
			.mockResolvedValueOnce({ ids: ['e4'], total: 3, position: 2, queryState: next })
			.mockResolvedValueOnce({ ids: ['e2', 'e3'], total: 3, position: 0, queryState: next });
		emailGet
			.mockResolvedValueOnce([em('e1'), em('e2')])
			.mockResolvedValueOnce([em('e2'), em('e3')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();
		await s.loadEmails(false);

		expect(emailQuery).toHaveBeenCalledTimes(3);
		expect(emailQuery.mock.calls[2][3]).toBeUndefined();
		expect(s.emails.map((e) => e.id)).toEqual(['e2', 'e3']);
		expect(s.currentPosition).toBe(2);
		expect(s.totalEmails).toBe(3);
		expect(s.hasMore).toBe(true);
	});

	it('re-anchors when the server query state moved even though the total did not', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 4, position: 0, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['e3', 'e4'], total: 4, position: 2, queryState: 'q2' })
			.mockResolvedValueOnce({ ids: ['e0', 'e2'], total: 4, position: 0, queryState: 'q2' });
		emailGet
			.mockResolvedValueOnce([em('e1'), em('e2')])
			.mockResolvedValueOnce([em('e0'), em('e2')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();
		await s.loadEmails(false);

		expect(emailQuery).toHaveBeenCalledTimes(3);
		expect(s.emails.map((e) => e.id)).toEqual(['e0', 'e2']);
	});

	it('restarts when query state changes across a page that omitted it', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['a'], total: 3, position: 0, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['b'], total: 3, position: 1 })
			.mockResolvedValueOnce({ ids: ['c'], total: 3, position: 2, queryState: 'q2' })
			.mockResolvedValueOnce({ ids: ['d'], total: 3, position: 0, queryState: 'q2' });
		emailGet
			.mockResolvedValueOnce([em('a')])
			.mockResolvedValueOnce([em('b')])
			.mockResolvedValueOnce([em('d')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;

		await s.loadEmails();
		await s.loadEmails(false);
		expect(s.emails.map(e => e.id)).toEqual(['a', 'b']);
		await s.loadEmails(false);

		expect(emailQuery.mock.calls.map(call => call[3])).toEqual([undefined, 1, 2, undefined]);
		expect(s.emails.map(e => e.id)).toEqual(['d']);
	});

	it('keeps the last total for pagination and change detection when a page omits it', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['a'], total: 3, position: 0 })
			.mockResolvedValueOnce({ ids: ['b'], position: 1 })
			.mockResolvedValueOnce({ ids: ['c'], total: 4, position: 2 })
			.mockResolvedValueOnce({ ids: ['d'], total: 4, position: 0 });
		emailGet
			.mockResolvedValueOnce([em('a')])
			.mockResolvedValueOnce([em('b')])
			.mockResolvedValueOnce([em('d')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;

		await s.loadEmails();
		await s.loadEmails(false);
		expect(s.totalEmails).toBe(3);
		expect(s.hasMore).toBe(true);
		expect(s.emails.map(e => e.id)).toEqual(['a', 'b']);
		await s.loadEmails(false);

		expect(emailQuery.mock.calls.map(call => call[3])).toEqual([undefined, 1, 2, undefined]);
		expect(s.emails.map(e => e.id)).toEqual(['d']);
	});

	it('stops paging when an omitted total accompanies an empty page', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['a'], total: 3, position: 0 })
			.mockResolvedValueOnce({ ids: [], position: 1 });
		emailGet.mockResolvedValueOnce([em('a')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;

		await s.loadEmails();
		await s.loadEmails(false);

		expect(s.totalEmails).toBe(3);
		expect(s.currentPosition).toBe(1);
		expect(s.hasMore).toBe(false);
	});

	it('restarts on duplicates within a continuation and deduplicates the reset page once', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['a'], total: 4, position: 0 })
			.mockResolvedValueOnce({ ids: ['b', 'b'], total: 4, position: 1 })
			.mockResolvedValueOnce({ ids: ['c', 'a', 'c'], total: 4, position: 0 });
		emailGet
			.mockResolvedValueOnce([em('a')])
			.mockResolvedValueOnce([em('a'), em('c')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;

		await s.loadEmails();
		await s.loadEmails(false);

		expect(emailQuery.mock.calls.map(call => call[3])).toEqual([undefined, 1, undefined]);
		expect(emailGet.mock.calls.map(call => call[0])).toEqual([['a'], ['c', 'a']]);
		expect(s.emails.map(e => e.id)).toEqual(['c', 'a']);
		expect(s.currentPosition).toBe(3);
		expect(s.hasMore).toBe(true);
	});

	it('appends a normal next page when total, query state and IDs are unchanged', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 5, position: 0, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['e3', 'e4'], total: 5, position: 2, queryState: 'q1' });
		emailGet
			.mockResolvedValueOnce([em('e1'), em('e2')])
			.mockResolvedValueOnce([em('e3'), em('e4')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();
		await s.loadEmails(false);

		expect(emailQuery).toHaveBeenCalledTimes(2);
		expect(emailQuery.mock.calls[1][3]).toBe(2);
		expect(s.emails.map((e) => e.id)).toEqual(['e1', 'e2', 'e3', 'e4']);
		expect(s.currentPosition).toBe(4);
		expect(s.hasMore).toBe(true);
	});

	it('keeps a shared mailbox re-anchor on the delegated account', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['s1', 's2'], total: 2, position: 0, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['s2'], total: 3, position: 2, queryState: 'q2' })
			.mockResolvedValueOnce({ ids: ['s2', 's3'], total: 3, position: 0, queryState: 'q2' });
		emailGet
			.mockResolvedValueOnce([em('s1'), em('s2')])
			.mockResolvedValueOnce([em('s2'), em('s3')]);
		const s = new InboxStore();
		s.accountOverride = 'shared-1';
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();
		await s.loadEmails(false);

		expect(emailQuery).toHaveBeenCalledTimes(3);
		expect(emailQuery.mock.calls.every((call) => call[5] === 'shared-1')).toBe(true);
		expect(s.emails.map((e) => e.id)).toEqual(['s2', 's3']);
		expect(s.currentPosition).toBe(2);
	});

	it.each(['q1', undefined])('re-anchors when a page repeats an id at the same total (query state %s)', async (queryState) => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 4, position: 0, queryState })
			.mockResolvedValueOnce({ ids: ['e2', 'e3'], total: 4, position: 2, queryState })
			.mockResolvedValueOnce({ ids: ['e1', 'e2'], total: 4, position: 0, queryState });
		emailGet
			.mockResolvedValueOnce([em('e1'), em('e2')])
			.mockResolvedValueOnce([em('e1'), em('e2')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'inbox';

		await s.loadEmails();
		await s.loadEmails(false);

		expect(emailQuery).toHaveBeenCalledTimes(3);
		expect(emailQuery.mock.calls[2][3]).toBeUndefined();
		expect(s.emails.map((e) => e.id)).toEqual(['e1', 'e2']);
		expect(s.currentPosition).toBe(2);
		expect(s.totalEmails).toBe(4);
		expect(s.hasMore).toBe(true);
	});

	it('pages the archive view with the combined filter and re-anchors a moved window', async () => {
		emailQuery
			.mockResolvedValueOnce({ ids: ['a1', 'a2'], total: 5, position: 0, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['a3', 'a4'], total: 5, position: 2, queryState: 'q1' })
			.mockResolvedValueOnce({ ids: ['a5', 'a1'], total: 5, position: 4, queryState: 'q2' })
			.mockResolvedValueOnce({ ids: ['a0', 'a1', 'a2'], total: 5, position: 0, queryState: 'q2' });
		emailGet
			.mockResolvedValueOnce([em('a1'), em('a2')])
			.mockResolvedValueOnce([em('a3'), em('a4')])
			.mockResolvedValueOnce([em('a0'), em('a1'), em('a2')]);
		const s = new InboxStore();
		s.mailboxes = MAILBOXES;
		s.view = 'archive';

		await s.loadEmails();
		expect(emailQuery.mock.calls[0][0]).toEqual({ inArchive: true, inAllMail: true });
		await s.loadEmails(false);
		expect(emailQuery.mock.calls[1][0]).toEqual({ inArchive: true, inAllMail: true });
		expect(emailQuery.mock.calls[1][3]).toBe(2);
		expect(s.emails.map((e) => e.id)).toEqual(['a1', 'a2', 'a3', 'a4']);
		expect(s.currentPosition).toBe(4);
		expect(s.hasMore).toBe(true);

		await s.loadEmails(false);

		expect(emailQuery).toHaveBeenCalledTimes(4);
		expect(emailQuery.mock.calls[2][0]).toEqual({ inArchive: true, inAllMail: true });
		expect(emailQuery.mock.calls[2][3]).toBe(4);
		expect(emailQuery.mock.calls[3][0]).toEqual({ inArchive: true, inAllMail: true });
		expect(emailQuery.mock.calls[3][3]).toBeUndefined();
		expect(s.emails.map((e) => e.id)).toEqual(['a0', 'a1', 'a2']);
		expect(s.currentPosition).toBe(3);
		expect(s.totalEmails).toBe(5);
		expect(s.hasMore).toBe(true);
	});
});

describe('InboxStore follow-up reads', () => {
	it.each([
		['snippet', 'forbidden'], ['detail', 'forbidden'], ['write', 'forbidden'],
		['snippet', 'urn:ietf:params:jmap:error:accountNotFound'],
		['detail', 'urn:ietf:params:jmap:error:forbidden'],
		['thread', 'urn:ietf:params:jmap:error:accountNotFound'],
	])('withdraws shared mail on a current %s denial (%s)', async (source, jmapType) => {
		const s = new InboxStore();
		s.accountOverride = 'team';
		s.mailboxes = MAILBOXES;
		const row = em('a', { bodyText: 'shared' });
		s.emails = [row];
		s.selectedEmail = row;
		s.threadEmails = [row];
		const workspace = s.workspaceSignal;
		const denial = Object.assign(new Error('denied'), { jmapType });
		if (source === 'snippet') {
			s.rawSearch = 'report';
			emailQuery.mockResolvedValueOnce({ ids: ['a'], total: 1, position: 0 });
			emailGet.mockResolvedValueOnce([row]);
			searchSnippetGet.mockRejectedValueOnce(denial);
			await s.loadEmails();
			expect(searchSnippetGet).toHaveBeenCalledOnce();
		} else if (source === 'detail') {
			emailGet.mockRejectedValueOnce(denial);
			await expect(s.loadSelectedEmail(row, () => true)).rejects.toBe(denial);
		} else if (source === 'thread') {
			threadGet.mockRejectedValueOnce(denial);
			await s.loadThread(row);
			expect(threadGet).toHaveBeenCalledOnce();
		} else {
			emailSet.mockRejectedValueOnce(denial);
			await expect(new EmailActionStore(s).dispatch({ type: 'star', email: row })).rejects.toBe(denial);
		}
		expect(workspace.aborted).toBe(true);
		expect(s.accessRevoked).toBe(true);
		expect(s.mailboxes).toEqual([]);
		expect(s.emails).toEqual([]);
		expect(s.selectedEmail).toBeNull();
		expect(s.threadEmails).toEqual([]);
	});

	it('retires a pending write across a mailbox round trip without blocking the new row', async () => {
		const s = new InboxStore();
		s.accountOverride = 'team';
		const actions = new EmailActionStore(s);
		const discovery = Promise.withResolvers<void>();
		loadSession.mockReturnValueOnce(discovery.promise);
		emailSet.mockReset().mockResolvedValue({ kind: 'online', response: { updated: { a: null } } });
		const pending = actions.dispatch({ type: 'star', email: em('a') });
		s.accountOverride = null;
		s.accountOverride = 'team';
		s.emails = [em('a')];
		await actions.dispatch({ type: 'star', email: s.emails[0] });
		discovery.resolve();
		await expect(pending).rejects.toMatchObject({ reason: 'stale' });
		expect(emailSet).toHaveBeenCalledOnce();
		expect(s.emails[0].keywords?.$flagged).toBe(true);
	});

	it('retires a superseded detail failure but still reports a current failure', async () => {
		const s = new InboxStore();
		const row = em('a');
		s.selectedEmail = row;
		const older = Promise.withResolvers<Email[]>();
		emailGet.mockReturnValueOnce(older.promise).mockRejectedValueOnce(new Error('current'));
		const pending = s.loadSelectedEmail(row, () => true, '41');
		await expect(s.loadSelectedEmail(row, () => true, '41')).rejects.toThrow('current');
		older.reject(new Error('superseded'));
		await expect(pending).resolves.toBeUndefined();
	});

	it.each(['thread', 'detail'])('keeps a newer reply address when an earlier %s read finishes last', async first => {
		const s = new InboxStore();
		const row = em('a');
		s.selectedEmail = row;
		const older = Promise.withResolvers<Email[]>();
		threadGet.mockResolvedValueOnce([{ id: 'a', emailIds: ['a', 'b'] }]);
		const other = em('b', { threadId: 'a' });
		const current = em('a', { replyTo: [{ email: 'current@example.test' }] });
		const old = em('a', { replyTo: [{ email: 'old@example.test' }] });
		emailGet.mockReturnValueOnce(older.promise)
			.mockResolvedValueOnce(first === 'thread' ? [current] : [current, other]);
		const detail = () => s.loadSelectedEmail(row, () => true, '41');
		const thread = () => s.loadThread(row, '41');
		const pending = first === 'thread' ? thread() : detail();
		await vi.waitFor(() => expect(emailGet).toHaveBeenCalledOnce());
		await (first === 'thread' ? detail() : thread());
		older.resolve(first === 'thread' ? [old, other] : [old]);
		await pending;
		expect(s.threadEmails.map(card => card.id)).toEqual(['a', 'b']);
		for (const copy of [s.selectedEmail, s.threadEmails[0], s.replyProjection]) {
			expect(copy?.replyTo).toEqual([{ email: 'current@example.test' }]);
		}
	});

	it.each(['reopen', 'refresh'])('discards older detail and reply data after a same-ID %s', async action => {
		const s = new InboxStore();
		const row = em('a');
		const stale = Promise.withResolvers<Email[]>();
		emailGet.mockReturnValueOnce(stale.promise).mockResolvedValueOnce([em('a', { bodyText: 'current' })]);
		s.selectedEmail = row;
		const pending = s.loadSelectedEmail(row, () => true, '41');
		if (action === 'reopen') {
			s.selectedEmail = null;
			s.selectedEmail = row;
		} else {
			await s.loadSelectedEmail(row, () => true, '41');
		}
		stale.resolve([em('a', { bodyText: 'stale' })]);
		await pending;
		const expected = action === 'reopen' ? undefined : 'current';
		expect(s.selectedEmail?.bodyText).toBe(expected);
		expect(s.replyProjection?.bodyText).toBe(expected);
	});

	it.each([true, false])('keeps an unflag when Email/get finishes before confirmation: %s', async readFirst => {
		const s = new InboxStore();
		const actions = new EmailActionStore(s);
		const scheduled = () => em('a', {
			keywords: { $flagged: true, $seen: true },
			flagDueAt: '2026-06-14T17:00:00Z', flagReminderAt: '2026-06-14T16:00:00Z',
			bodyText: 'Full message',
		});
		const row = { ...scheduled(), bodyText: undefined };
		emailSet.mockReset();
		s.selectedEmail = row;
		s.threadEmails = [scheduled()];
		let finishRead!: (emails: Email[]) => void;
		let finishWrite!: () => void;
		emailGet.mockReturnValueOnce(new Promise<Email[]>(resolve => { finishRead = resolve; }));
		emailSet.mockReturnValueOnce(new Promise<void>(resolve => { finishWrite = resolve; })
			.then(() => ({ kind: 'online', response: { updated: { a: null } } })));
		const read = s.loadSelectedEmail(row, () => true);
		const write = actions.dispatch({ type: 'star', email: row });
		await vi.waitFor(() => expect(emailSet).toHaveBeenCalled());
		if (readFirst) {
			finishRead([scheduled()]);
			await read;
		}
		finishWrite();
		await write;
		if (!readFirst) {
			finishRead([scheduled()]);
			await read;
		}
		expect(s.selectedEmail.bodyText).toBe('Full message');
		for (const copy of [s.selectedEmail, s.threadEmails[0]]) {
			expect(copy).toMatchObject({ keywords: { $flagged: false, $seen: true } });
			expect(copy.flagDueAt).toBeUndefined();
			expect(copy.flagReminderAt).toBeUndefined();
		}
		emailGet.mockResolvedValueOnce([scheduled()]);
		await s.loadSelectedEmail(row, () => true);
		expect(s.selectedEmail.flagDueAt).toBe(scheduled().flagDueAt);
	});
});

describe('InboxStore.loadThread — conversation-view depth', () => {
	it('fetches the thread and sorts messages oldest→newest into threadEmails', async () => {
		threadGet.mockResolvedValue([{ id: 't1', emailIds: ['a', 'b', 'c'] }]);
		emailGet.mockResolvedValue([
			em('c', { threadId: 't1', receivedAt: '2026-06-14T12:00:00Z' }),
			em('a', { threadId: 't1', receivedAt: '2026-06-14T10:00:00Z' }),
			em('b', { threadId: 't1', receivedAt: '2026-06-14T11:00:00Z' }),
		]);
		const s = new InboxStore();
		const opened = em('a', { threadId: 't1', receivedAt: '2026-06-14T10:00:00Z' });
		s.selectedEmail = opened;

		await s.loadThread(opened);

		expect(threadGet).toHaveBeenCalledWith(['t1'], null, expect.any(AbortSignal));
		expect(s.threadEmails.map((e) => e.id)).toEqual(['a', 'b', 'c']);
	});

	it.each([
		{ id: 'wrong', emailIds: ['opened', 'b'] },
		{ id: 't1', emailIds: ['b'] },
		{ id: 't1', emailIds: [] },
		{ id: 't1', emailIds: 'opened' },
		{ id: 't1', emailIds: ['opened', null] },
		{ id: 't1', emailIds: ['opened', 'opened'] },
	])('rejects mismatched Thread/get metadata %j before fetching cards', async (thread) => {
		threadGet.mockResolvedValue([thread]);
		const s = new InboxStore();
		const opened = em('opened', { threadId: 't1' });
		s.selectedEmail = opened;
		await s.loadThread(opened);
		expect(emailGet).not.toHaveBeenCalled();
		expect(s.threadEmails).toEqual([opened]);
	});

	it.each([
		[em('b', { threadId: 't1' })],
		[em('a', { threadId: 't1' }), em('b', { threadId: 'wrong' })],
		[em('a', { threadId: 't1' }), em('extra', { threadId: 't1' })],
		[em('a', { threadId: 't1' }), em('b', { threadId: 't1' }), em('b', { threadId: 't1' })],
	])('rejects inconsistent Email/get cards (case %#)', async (...cards) => {
		const s = new InboxStore();
		const opened = em('a', { threadId: 't1', subject: 'Selected' });
		s.selectedEmail = opened;
		threadGet.mockResolvedValue([{ id: 't1', emailIds: ['a', 'b'] }]);
		emailGet.mockResolvedValue(cards);
		await s.loadThread(opened);
		expect(s.threadEmails).toEqual([opened]);
	});

	it('keeps a pending conversation when an action refreshes the same selection', async () => {
		const s = new InboxStore();
		const opened = em('a', { threadId: 't1' });
		s.selectedEmail = opened;
		threadGet.mockResolvedValue([{ id: 't1', emailIds: ['a', 'b'] }]);
		emailGet.mockResolvedValue([opened, em('b', { threadId: 't1' })]);

		const pending = s.loadThread(opened);
		s.selectedEmail = { ...opened, keywords: { $seen: true } };
		await pending;

		expect(s.selectedEmail.keywords?.$seen).toBe(true);
		expect(s.threadEmails.map(e => e.id)).toEqual(['a', 'b']);
	});

	it.each([null, em('b')])('ignores a late read before the reopened message starts loading its thread (case %#)', async (intermediate) => {
		const s = new InboxStore();
		const opened = em('a');
		s.selectedEmail = opened;
		threadGet.mockResolvedValue([{ id: 'a', emailIds: ['a'] }]);
		emailGet.mockResolvedValue([opened]);
		const pending = s.loadThread(opened);
		s.selectedEmail = intermediate;
		s.selectedEmail = opened;
		await pending;
		expect(s.threadEmails).toEqual([]);
	});

	it('drops Email/get results when selection changes after Thread/get', async () => {
		let resolveEmails!: (value: Email[]) => void;
		threadGet.mockResolvedValue([{ id: 't1', emailIds: ['a'] }]);
		emailGet.mockImplementationOnce(() => new Promise((resolve) => { resolveEmails = resolve; }));
		const s = new InboxStore();
		const opened = em('a', { threadId: 't1' });
		s.selectedEmail = opened;
		const pending = s.loadThread(opened);
		await vi.waitFor(() => expect(emailGet).toHaveBeenCalled());
		s.selectedEmail = em('z', { threadId: 'tz' });
		resolveEmails([em('a', { threadId: 't1' })]);
		await pending;
		expect(s.threadEmails).toEqual([]);
	});

	it('ignores a late failure while opening another message in the same thread', async () => {
		const s = new InboxStore();
		const first = em('a', { threadId: 't1' });
		s.selectedEmail = first;
		threadGet.mockRejectedValueOnce(new Error('old read'));
		const pending = s.loadThread(first);
		s.selectedEmail = em('b', { threadId: 't1' });
		await pending;
		expect(s.threadEmails).toEqual([]);
	});

	it('keeps the refreshed conversation when an older read of the same message finishes last', async () => {
		const s = new InboxStore();
		const opened = em('a', { threadId: 't1' });
		s.selectedEmail = opened;
		let finish!: (rows: Email[]) => void;
		threadGet
			.mockResolvedValueOnce([{ id: 't1', emailIds: ['a', 'b'] }])
			.mockResolvedValueOnce([{ id: 't1', emailIds: ['a'] }]);
		emailGet
			.mockImplementationOnce(() => new Promise<Email[]>(resolve => { finish = resolve; }))
			.mockResolvedValueOnce([opened]);
		const pending = s.loadThread(opened);
		await vi.waitFor(() => expect(emailGet).toHaveBeenCalledOnce());
		await s.loadThread(opened);
		finish([opened, em('b', { threadId: 't1' })]);
		await pending;
		expect(s.threadEmails.map(email => email.id)).toEqual(['a']);
	});

	it('uses email.id as the thread id when threadId is absent (single-message thread)', async () => {
		threadGet.mockResolvedValue([{ id: 'solo', emailIds: ['solo'] }]);
		emailGet.mockResolvedValue([em('solo', { receivedAt: '2026-06-14T10:00:00Z' })]);
		const s = new InboxStore();
		const opened = em('solo');
		s.selectedEmail = opened;

		await s.loadThread(opened);

		expect(threadGet).toHaveBeenCalledWith(['solo'], null, expect.any(AbortSignal));
		expect(s.threadEmails.map((e) => e.id)).toEqual(['solo']);
	});

	it('replays a confirmed unflag on the detached fallback when the thread read fails', async () => {
		const s = new InboxStore();
		const opened = em('a', {
			threadId: 'tx', keywords: { $flagged: true, $seen: true },
			flagDueAt: '2026-06-14T17:00:00Z', flagReminderAt: '2026-06-14T16:00:00Z',
		});
		s.selectedEmail = opened;
		let fail!: (error: Error) => void;
		threadGet.mockReturnValueOnce(new Promise((_, reject) => { fail = reject; }));
		const read = s.loadThread(opened);
		s.selectedEmail = { ...opened, keywords: { ...opened.keywords } };
		emailSet.mockResolvedValueOnce({ kind: 'online', response: { updated: { a: null } } });
		await new EmailActionStore(s).dispatch({ type: 'star', email: s.selectedEmail });
		expect(opened.flagDueAt).toBeDefined();
		fail(new Error('thread unavailable'));
		await read;
		expect(s.threadEmails).toHaveLength(1);
		const [card] = s.threadEmails;
		expect(card).toMatchObject({ id: 'a', keywords: { $flagged: false, $seen: true } });
		expect(card.flagDueAt).toBeUndefined();
		expect(card.flagReminderAt).toBeUndefined();
	});

	it('falls back to the single email when the thread fetch fails', async () => {
		threadGet.mockRejectedValue(new Error('boom'));
		const s = new InboxStore();
		const opened = em('x', { threadId: 'tx' });
		s.selectedEmail = opened;

		await s.loadThread(opened);

		expect(s.threadEmails.map((e) => e.id)).toEqual(['x']);
	});

	it('drops the result when a newer open has superseded the thread (race guard)', async () => {
		threadGet.mockResolvedValue([{ id: 't1', emailIds: ['a'] }]);
		emailGet.mockResolvedValue([em('a', { threadId: 't1' })]);
		const s = new InboxStore();
		s.selectedEmail = em('a', { threadId: 't1' });
		const p = s.loadThread(em('a', { threadId: 't1' }));
		// A newer open switches the selection to a different thread before the fetch lands.
		s.selectedEmail = em('z', { threadId: 'tz' });
		await p;
		expect(s.threadEmails).toEqual([]);
	});
});
