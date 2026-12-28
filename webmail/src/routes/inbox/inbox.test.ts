import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get, type Writable } from 'svelte/store';
import { goto, replaceState } from '$app/navigation';
import { page } from '$app/stores';
import { clearToasts, toasts } from '$lib/components/ui';
import * as jmap from '$lib/jmap/client';
import { endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';
import { composeStore } from '$lib/stores/compose';
import { resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { taskFromEmail, computeListFilter, computeCounts, selectionFromUrl, isMonoBody, resendPrefill } from '$lib/stores/inboxModel';
import { parseSearch } from '$lib/stores/searchQuery';
import type { Mailbox, Email } from '$lib/types/jmap';
import InboxPage from './+page.svelte';

vi.mock('$app/navigation', () => ({
	goto: vi.fn(), replaceState: vi.fn(), invalidateAll: vi.fn(), beforeNavigate: vi.fn(),
}));

vi.mock('$app/stores', async (original) => {
	const { writable } = await import('svelte/store');
	return { ...await original<typeof import('$app/stores')>(), page: writable({ url: new URL('/inbox', location.origin) }) };
});

it('keeps shared message IDs out of personal tasks and carries personal follow-up times', () => {
	const email = {
		id: '17', subject: 'Review', receivedAt: '2026-07-01T03:00:00Z',
		flagDueAt: '2026-07-02T03:00:00Z', flagReminderAt: '2026-07-02T02:00:00Z',
	};
	expect(taskFromEmail(email, true)).toBeNull();
	expect(taskFromEmail(email, false)).toEqual({
		title: email.subject, linkedMessageId: email.id, linkedMessageReceivedAt: email.receivedAt,
		dueAt: email.flagDueAt, reminderAt: email.flagReminderAt,
	});
});

// ── Fixtures ──
function makeMailbox(id: string, overrides: Partial<Mailbox> = {}): Mailbox {
	return { id, name: id, ...overrides };
}

const MAILBOXES: Mailbox[] = [
	makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', unreadEmails: 5 }),
	makeMailbox('mb-sent', { role: 'sent', name: 'Sent' }),
	makeMailbox('mb-drafts', { role: 'drafts', name: 'Drafts' }),
	makeMailbox('mb-trash', { role: 'trash', name: 'Trash' }),
	makeMailbox('mb-spam', { role: 'spam', name: 'Spam' }),
	makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 3 }),
	makeMailbox('mb-scheduled', { name: 'Scheduled' }),
	makeMailbox('mb-finance', { name: 'Finance', color: 'green' }),
];

describe('mounted inbox commands', () => {
	const member = { email: 'reader@example.test', userId: 1, accountType: 'member' as const, hasMailbox: true };
	const row: Email = {
		id: 'e1', threadId: 't1', subject: 'Review', mailboxIds: { 'mb-inbox': true },
		from: [{ email: 'author@example.test' }], keywords: { $seen: true }, receivedAt: '2026-07-01T03:00:00Z',
	};
	const full: Email = {
		...row, replyTo: [{ email: ' ' }, { email: ' desk@example.test ' }],
		to: [{ email: member.email }, { email: 'Desk@example.test' }, { email: 'team@example.test' }],
		cc: [{ email: 'TEAM@example.test' }, { email: 'copy@example.test' }],
	};

	function navigate(query = '') {
		(page as unknown as Writable<{ url: URL }>).set({ url: new URL('/inbox' + query, location.origin) });
	}

	beforeEach(() => {
		resetStores();
		updateMailIdentity(member, true, false);
		navigate();
		vi.mocked(goto).mockClear();
		vi.mocked(replaceState).mockClear();
		vi.stubGlobal('fetch', async () => Response.json({ methodResponses: [] }));
		vi.spyOn(jmap, 'loadSession').mockResolvedValue({
			apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '1',
			username: member.email, primaryAccounts: { 'urn:ietf:params:jmap:mail': '1' },
			accounts: { '1': { name: member.email, isPersonal: true, accountCapabilities: {} } }, capabilities: {},
		});
		vi.spyOn(jmap, 'mailboxGet').mockResolvedValue(MAILBOXES);
		vi.spyOn(jmap, 'mailboxState').mockResolvedValue('1');
		vi.spyOn(jmap, 'emailQuery').mockResolvedValue({ ids: [row.id], total: 1 });
		vi.spyOn(jmap, 'emailGetWithState').mockResolvedValue({ list: [row], state: '1' });
		vi.spyOn(jmap, 'threadGet').mockResolvedValue([]);
		vi.spyOn(jmap, 'emailGet').mockResolvedValue([full]);
	});

	afterEach(() => {
		cleanup();
		clearToasts();
		resetWebmailSyncRuntimeForTests();
		endMailLogin();
		resetStores();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	});

	async function openDeepLink() {
		navigate('?t=t1');
		await renderAsUser(InboxPage, undefined, member);
		return screen.findByRole('button', { name: 'Reply' });
	}

	it('resolves Reply-To from full headers before opening a deep-linked reply', async () => {
		const pending = Promise.withResolvers<Email[]>();
		vi.mocked(jmap.emailGet).mockReturnValueOnce(pending.promise);
		const reply = await openDeepLink();
		await fireEvent.click(reply);
		await fireEvent.click(reply);
		expect(jmap.emailGet).toHaveBeenCalledOnce();
		expect(jmap.emailGet).toHaveBeenCalledWith([row.id], expect.arrayContaining(['replyTo', 'cc']),
			expect.any(AbortSignal), expect.objectContaining({ accountId: '1' }));
		expect(get(composeStore).sessions).toHaveLength(0);
		pending.resolve([full]);
		await waitFor(() => expect(get(composeStore).sessions[0]?.opts).toMatchObject({
			to: 'desk@example.test', replyTo: row.id, subject: 'Re: Review',
		}));
	});

	it('deduplicates Reply All against Reply-To, the reader and other copies', async () => {
		vi.mocked(jmap.threadGet).mockResolvedValue([{ id: 't1', emailIds: [row.id] }]);
		await openDeepLink();
		await waitFor(() => expect(jmap.emailGet).toHaveBeenCalledOnce());
		await fireEvent.keyDown(document.body, { key: 'a' });
		await waitFor(() => expect(get(composeStore).sessions[0]?.opts).toMatchObject({
			to: 'desk@example.test', cc: 'team@example.test, copy@example.test', replyTo: row.id,
		}));
		expect(jmap.emailGet).toHaveBeenCalledOnce();
	});

	it('hands the scheduled text and Reply-To to the expanded composer synchronously for a loaded message', async () => {
		await renderAsUser(InboxPage, undefined, member);
		await fireEvent.click(await screen.findByText('Review'));
		const input = document.querySelector('.sj-reading-body__reply textarea') as HTMLTextAreaElement;
		await fireEvent.input(input, { target: { value: 'Later today' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Schedule send' }));
		expect(get(composeStore).sessions[0]?.opts).toMatchObject({
			to: 'desk@example.test', replyTo: row.id, body: 'Later today', expanded: true,
		});
		expect(input.value).toBe('');
		expect(jmap.emailGet).toHaveBeenCalledOnce();
	});

	it('falls back to From only after confirming there is no usable Reply-To', async () => {
		vi.mocked(jmap.emailGet).mockResolvedValue([{ ...full, replyTo: [{ email: '  ' }] }]);
		await fireEvent.click(await openDeepLink());
		await waitFor(() => expect(get(composeStore).sessions[0]?.opts.to).toBe('author@example.test'));
	});

	it('does not address the list sender when the message cannot be verified', async () => {
		vi.mocked(jmap.emailGet).mockResolvedValue([]);
		await fireEvent.click(await openDeepLink());
		await waitFor(() => expect(toasts.some((toast) => toast.message === 'Reply context unavailable')).toBe(true));
		expect(get(composeStore).sessions).toHaveLength(0);
	});

	it('discards a pending reply when switching folders', async () => {
		const pending = Promise.withResolvers<Email[]>();
		vi.mocked(jmap.emailGet).mockReturnValueOnce(pending.promise);
		await fireEvent.click(await openDeepLink());
		expect(jmap.emailGet).toHaveBeenCalledOnce();
		navigate('?folder=sent');
		await tick();
		pending.resolve([full]);
		await tick();
		expect(get(composeStore).sessions).toHaveLength(0);
	});

	it.each([
		{ folder: 'sent', filter: { inMailbox: 'mb-sent' } },
		{ folder: 'drafts', filter: { inMailbox: 'mb-drafts' } },
		{ folder: 'starred', filter: { hasKeyword: '$flagged' } },
	])('selects $folder once on a mounted inbox and clears the old scope', async ({ folder, filter }) => {
		await renderAsUser(InboxPage, undefined, member);
		await screen.findByText('Review');
		const search = screen.getByPlaceholderText(/Search mail/);
		await fireEvent.input(search, { target: { value: 'in:trash' } });
		navigate('?folder=' + folder + '&keep=1');
		await tick();
		expect(search).toHaveValue('');
		expect(vi.mocked(jmap.emailQuery).mock.calls.at(-1)?.[0]).toEqual(filter);
		expect(String(vi.mocked(replaceState).mock.calls[0]?.[0])).toBe(location.origin + '/inbox?keep=1');
		navigate('?keep=1');
		await tick();
		expect(replaceState).toHaveBeenCalledOnce();
		expect(goto).not.toHaveBeenCalled();
		expect(jmap.emailQuery).toHaveBeenCalledTimes(2);
		expect(jmap.mailboxGet).toHaveBeenCalledOnce();
	});

	it('waits for mailbox discovery and uses only the latest folder command for the first query', async () => {
		const folders = Promise.withResolvers<Mailbox[]>();
		vi.mocked(jmap.mailboxGet).mockReturnValueOnce(folders.promise);
		navigate('?folder=sent');
		await renderAsUser(InboxPage, undefined, member);
		await waitFor(() => expect(jmap.mailboxGet).toHaveBeenCalledOnce());
		navigate('?folder=drafts');
		await tick();
		expect(jmap.emailQuery).not.toHaveBeenCalled();
		folders.resolve(MAILBOXES);
		await screen.findByText('Review');
		expect(jmap.emailQuery).toHaveBeenCalledOnce();
		expect(vi.mocked(jmap.emailQuery).mock.calls[0][0]).toEqual({ inMailbox: 'mb-drafts' });
		expect(replaceState).toHaveBeenCalledOnce();
	});
});

describe('inbox coordinator — filter precedence', () => {
	it('tag filter wins over view (inbox with Finance tag selected)', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: 'mb-finance',
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-finance');
	});

	it('tag filter does NOT override trash view', () => {
		const result = computeListFilter({
			view: 'trash',
			tagFilter: 'mb-finance',
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-trash');
	});

	it('all view has no inMailbox restriction', () => {
		const result = computeListFilter({
			view: 'all',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBeUndefined();
	});

	it('snoozed view resolves to Snoozed mailbox', () => {
		const result = computeListFilter({
			view: 'snoozed',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-snoozed');
	});

	it('scheduled view resolves to Scheduled mailbox', () => {
		const result = computeListFilter({
			view: 'scheduled',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-scheduled');
	});

	it('search from: operator AND-merges with view filter', () => {
		const searchFilter = parseSearch('from:alice report', MAILBOXES);
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter,
		});
		expect(result.inMailbox).toBe('mb-inbox');
		expect(result.from).toBe('alice');
		expect(result.text).toBe('report');
	});

	it('search tag: operator takes precedence over view', () => {
		const searchFilter = parseSearch('tag:Finance urgent', MAILBOXES);
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter,
		});
		expect(result.inMailbox).toBe('mb-finance');
		expect(result.text).toBe('urgent');
	});
});

describe('inbox coordinator — deep links', () => {
	it('selectionFromUrl returns first email of matched thread', () => {
		const threads = [{ id: 't1', emails: [{ id: 'e1' }, { id: 'e2' }], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't1')).toEqual({ id: 'e1' });
	});

	it('selectionFromUrl returns null for unknown threadId', () => {
		const threads = [{ id: 't1', emails: [{ id: 'e1' }], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't2')).toBeNull();
	});
});

describe('inbox coordinator — count rules (mail-kit §3)', () => {
	it('Snoozed badge shows totalEmails (not unread) from the Snoozed mailbox', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', unreadEmails: 5 }),
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4, unreadEmails: 1 }),
		];
		const result = computeCounts(mailboxes);
		// §3: Snoozed count must be total (4), not unread (1)
		expect(result.snoozedTotal).toBe(4);
		expect(result.inboxUnread).toBe(5);
	});

	it('Snoozed badge is zero when no Snoozed mailbox exists', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox' }),
		];
		const result = computeCounts(mailboxes);
		expect(result.snoozedTotal).toBe(0);
	});

	it('tagCounts includes only user-tag mailboxes (excludes location roles and system names)', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', totalEmails: 50 }),
			makeMailbox('mb-sent', { role: 'sent', name: 'Sent', totalEmails: 10 }),
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4 }),
			makeMailbox('mb-scheduled', { name: 'Scheduled', totalEmails: 2 }),
			makeMailbox('mb-muted', { name: 'Muted', totalEmails: 1 }),
			makeMailbox('mb-finance', { name: 'Finance', color: 'green', totalEmails: 8 }),
		];
		const result = computeCounts(mailboxes);
		expect(result.tagCounts).toEqual({ 'mb-finance': 8 });
	});
});

describe('isMonoBody (machine-mail detection)', () => {
	function makeEmail(overrides: Partial<Email> = {}): Email {
		return { id: 'e1', mailboxIds: { mb1: true }, ...overrides };
	}

	it('returns false for a null email', () => {
		expect(isMonoBody(null)).toBe(false);
	});

	it('returns false for ordinary human mail', () => {
		expect(isMonoBody(makeEmail({ from: [{ email: 'alice@example.com' }] }))).toBe(false);
	});

	it('returns true when the backend flags the email as machine-generated', () => {
		expect(isMonoBody(makeEmail({ mono: true }))).toBe(true);
	});

	it('returns true for a monitoring/no-reply sender heuristic', () => {
		expect(isMonoBody(makeEmail({ from: [{ email: 'alerts@monitoring.example.com' }] }))).toBe(true);
		expect(isMonoBody(makeEmail({ from: [{ email: 'no-reply@ci.example.com' }] }))).toBe(true);
	});
});

describe('parseSearch integration', () => {
	it('tag: operator resolves case-insensitively', () => {
		const result = parseSearch('tag:FINANCE', MAILBOXES);
		expect(result.inMailbox).toBe('mb-finance');
	});

	it('tag: operator returns sentinel for unknown tag', () => {
		const result = parseSearch('tag:Nonexistent', MAILBOXES);
		expect(result.inMailbox).toBe('__no_match__');
	});

	it('empty query returns empty filter', () => {
		const result = parseSearch('', MAILBOXES);
		expect(result).toEqual({});
	});
});

describe('resendPrefill (resend after NDR)', () => {
	const bounced: Email = {
		id: 'bounced-1',
		mailboxIds: { 'mb-sent': true },
		subject: 'Q3 report',
		to: [{ email: 'bob@bigcorp.com' }, { name: 'Carol', email: 'carol@x.com' }],
		cc: [{ email: 'cc@x.com' }],
		bcc: [{ email: 'bcc@x.com' }],
		bodyHTML: '<p>see attached</p>',
		bodyText: 'see attached',
	};

	it('seeds recipients + subject (no prefix) + body, and carries NO id (fresh submission)', () => {
		const opts = resendPrefill(bounced);
		expect(opts.to).toBe('bob@bigcorp.com, carol@x.com');
		expect(opts.cc).toBe('cc@x.com');
		expect(opts.bcc).toBe('bcc@x.com');
		// original subject verbatim — never a Re:/Fwd: prefix
		expect(opts.subject).toBe('Q3 report');
		// HTML body preferred over text
		expect(opts.body).toBe('<p>see attached</p>');
		// must not reuse the bounced queue row's id / Message-ID
		expect(opts).not.toHaveProperty('replyTo');
		expect(opts).not.toHaveProperty('draftId');
		expect(opts).not.toHaveProperty('id');
	});

	it('falls back to bodyText when no HTML, and tolerates missing cc/bcc', () => {
		const opts = resendPrefill({ id: 'x', mailboxIds: {}, subject: 'Hi', to: [{ email: 'a@x.com' }], bodyText: 'plain' });
		expect(opts.body).toBe('plain');
		expect(opts.cc).toBe('');
		expect(opts.bcc).toBe('');
	});
});
