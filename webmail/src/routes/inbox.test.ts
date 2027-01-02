import { describe, it, expect, vi, beforeEach, afterEach, onTestFinished } from 'vitest';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { toasts, clearToasts } from '$lib/components/ui';
import InboxPage from './inbox/+page.svelte';
import { page } from '$app/stores';
import { goto, replaceState } from '$app/navigation';
import { tick } from 'svelte';
import { SvelteSet } from 'svelte/reactivity';
import { get } from 'svelte/store';
import { composeStore, MAX_COMPOSE_SESSIONS } from '$lib/stores/compose';
import { jmapSession } from '$lib/stores/session';
import type { Email } from '$lib/types/jmap';
import { touRemediation } from '$lib/stores/touRemediation';
import { riskRemediation } from '$lib/stores/riskRemediation';
import * as jmap from '$lib/jmap/client';
import * as writes from '$lib/jmap/offline-client';
import * as mailWork from '$lib/mail/mailWork';
import * as inboxModel from '$lib/stores/inboxModel';
import { EmailActionStore } from '$lib/stores/emailActionStore.svelte';
import { InboxStore } from '$lib/stores/inboxStore.svelte';
import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
import { endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';

vi.mock('$app/stores', async (original) => {
	const { writable } = await import('svelte/store');
	return { ...await original<typeof import('$app/stores')>(), page: writable({ url: new URL('https://local.test/inbox') }) };
});

function mailbox(account?: string) {
	const url = new URL('/inbox', 'https://local.test');
	if (account) url.searchParams.set('mbx', account);
	(page as unknown as { set(value: { url: URL }): void }).set({ url });
}

// #924's All Mail reads require the confirmed primary personal account. The
// shared test auth helpers expose the login profile without that mail identity,
// so the inbox page tests opt into the same confirmation B's All Mail tests use.
const inboxMember = {
	email: 'alice@test.local',
	userId: 1,
	accountType: 'member' as const,
	hasMailbox: true,
};
const inboxSession = {
	username: 'alice@test.local',
	accounts: { '1': { name: 'alice@test.local', isPrimary: true, isPersonal: true } },
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '1' },
};
async function renderInbox() {
	return renderAsUser(InboxPage, undefined, undefined, inboxSession);
}

function savedDeleteButton(name: string): HTMLButtonElement {
	const row = screen.getByRole('button', { name }).closest('.sj-mail-sidebar__saved-row');
	const button = row instanceof HTMLElement ? within(row).getByRole('button', { name: 'Delete saved search' }) : null;
	if (!(button instanceof HTMLButtonElement)) throw new Error('Saved search delete button not found');
	return button;
}

// Mock websocket to noop
vi.mock('$lib/jmap/websocket', () => ({
	connect: vi.fn(),
	disconnect: vi.fn(),
	subscribe: vi.fn(() => () => {}),
}));

// Mock logger
vi.mock('$lib/logger', () => ({
	logger: { log: vi.fn(), error: vi.fn() },
}));

// Keep the mock narrow so plain-text messages fail if they invoke HTML-only helpers.
vi.mock('$lib/sanitize', () => ({
	sanitizeHTML: (h: string) => h,
}));

// Mock offline helpers
vi.mock('$lib/offline/network', () => ({
	isOnline: () => true,
	onNetworkChange: vi.fn(),
}));

function testEmail(overrides: Record<string, unknown> = {}) {
	return {
		id: 'e1',
		threadId: 't1',
		subject: 'Test Email',
		from: [{ email: 'sender@test.com', name: 'Sender' }],
		to: [{ email: 'user@test.com', name: 'User' }],
		receivedAt: '2026-01-01T09:00:00Z',
		mailboxIds: { mb1: true },
		keywords: {},
		preview: 'This is a test...',
		...overrides,
	};
}

const sessionResponse = {
	apiUrl: '/jmap',
	downloadUrl: '/blobs',
	uploadUrl: '/blobs',
	eventSourceUrl: '',
	state: 's1',
	accounts: { '1': { name: 'alice@test.local', isPersonal: true, accountCapabilities: {} } },
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '1' },
	username: 'alice@test.local',
	capabilities: { 'urn:ietf:params:jmap:core': {} },
};

const defaultMailboxes = [
	{ id: 'mb1', name: 'Inbox', role: 'inbox', totalEmails: 1, unreadEmails: 0 },
	{ id: 'mb2', name: 'Trash', role: 'trash', totalEmails: 0, unreadEmails: 0 },
	{ id: 'ut1', name: 'Personal', role: undefined as unknown as string, totalEmails: 0, unreadEmails: 0 },
];

type SavedSearchDeleteReply = { ok: true } | { ok: false; description: string };

/**
 * Set up a controllable fetch mock for inbox tests.
 */
function setupInboxTest(
	emails: any[] = [testEmail()],
	grants?: string[],
	submissionResponse?: Record<string, unknown>,
	extraFolders: { id: string; name: string; role?: string }[] = [],
	savedSearchSetFailure?: { description: string },
	initialSavedSearches: { id: string; name: string; query: string; position: number }[] = [],
) {
	const savedSearchRows = initialSavedSearches.map((row) => ({ ...row }));
	let nextSearchFailure = savedSearchSetFailure;
	const savedSearchSets: Array<{ name: string; query: string }> = [];
	const savedSearchLists: Array<{ method: string; accountId: string; callId: string }> = [];
	const savedSearchDeletes: Array<{ method: string; accountId: string; id: string; callId: string }> = [];
	const savedSearchDeleteReplies: Array<Promise<SavedSearchDeleteReply>> = [];
	const savedSearchDeleteResults: Array<{ id: string; deleted: boolean }> = [];
	const mailboxGetGates: Promise<void>[] = [];
	const mailboxRequests: string[] = [];
	// Thread/get membership is account-scoped and independent of the visible
	// Email/query page. Unseeded threads exercise the single-row reader fallback.
	const threads = new Map<string, Awaited<ReturnType<typeof jmap.threadGet>>>();
	const threadReads: { accountId: string; ids: string[] }[] = [];
	const savedSearchListReplies: Array<Promise<void>> = [];
	const savedSearchListResults: Array<{ method: string; accountId: string; callId: string }> = [];
	const sendAsAliases: string[] = [];
	const discovery = grants ? {
		...sessionResponse,
		accounts: {
			...sessionResponse.accounts,
			shared: {
				name: 'shared@example.test',
				isPersonal: false, isReadOnly: !grants.includes('full_access'),
				accountCapabilities: { 'urn:setjoin:params:jmap:mail': { delegateGrants: grants, sendAsAliases } },
			},
		},
	} : sessionResponse;
	let emailSetResolve: ((v: Response) => void) | null = null;
	let emailSetPromise: Promise<Response> | null = null;
	const emailSetRequests: { body: any }[] = [];
	const submissions: { accountId: string; create: Record<string, unknown> }[] = [];
	const cancellations: { accountId: string; emailId: string }[] = [];

	function createEmailSetPromise() {
		emailSetPromise = new Promise<Response>((resolve) => {
			emailSetResolve = resolve;
		});
	}
	createEmailSetPromise();

	const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input.toString();
		const reqBody = init?.body ? JSON.parse(init.body as string) : {};
		const methodCalls: any[] = reqBody.methodCalls || [];

		// Intercept Email/set calls with a controlled promise
		const hasEmailSet = methodCalls.some((mc: string[]) => mc[0] === 'Email/set');
		if (hasEmailSet) {
			emailSetRequests.push({ body: reqBody });
			return emailSetPromise!;
		}

		// Handle /.well-known/jmap
		if (url.includes('/.well-known/jmap')) {
			return {
				ok: true,
				status: 200,
				json: async () => discovery,
				text: async () => '',
			};
		}

		// Handle /jmap (non-Email/set calls)
		if (url.includes('/jmap') && !url.includes('/jmap/ws')) {
			const responses: any[] = [];
			for (const mc of methodCalls) {
				const [name, _args, callId] = mc;
				switch (name) {
					case 'Mailbox/query': {
						const ids = [...defaultMailboxes, ...extraFolders].map(folder => folder.id);
						responses.push([name, { accountId: _args.accountId, ids, position: 0, total: ids.length, state: 's1' }, callId]);
						break;
					}
					case 'Mailbox/get':
						mailboxRequests.push(_args.accountId);
						if (mailboxGetGates.length) await mailboxGetGates.shift();
						responses.push([name, { accountId: _args.accountId, list: [...defaultMailboxes, ...extraFolders], state: 's1' }, callId]);
						break;
					case 'Email/query': {
						const offset = _args.position ?? 0;
						const limit = _args.limit ?? 50;
						responses.push([name, {
							accountId: _args.accountId,
							ids: emails.slice(offset, offset + limit).map((e: any) => e.id),
							total: emails.length,
							position: offset,
							queryState: 's1',
						}, callId]);
						break;
					}
					case 'EmailSubmission/set': {
						submissions.push(_args);
						const { emailId, sendAt } = _args.create['sub-1'];
						responses.push([name, submissionResponse ?? {
							accountId: _args.accountId,
							created: { 'sub-1': { id: emailId, emailId, undoStatus: 'pending', sendAt } },
						}, callId]);
						break;
					}
					case 'EmailSubmission/cancel':
						cancellations.push(_args);
						responses.push([name, { cancelled: true, messageId: _args.emailId }, callId]);
						break;
					case 'Thread/get': {
						const { accountId, ids } = _args;
						threadReads.push({ accountId, ids });
						const list = (threads.get(accountId) ?? []).filter(thread => ids.includes(thread.id));
						responses.push([name, { accountId, list, state: 's1' }, callId]);
						break;
					}
					case 'Email/get': {
						const list = Array.isArray(_args.ids) ? emails.filter((email) => _args.ids.includes(email.id)) : emails;
						responses.push([name, { accountId: _args.accountId, list, state: 's1' }, callId]);
						break;
					}
					case 'SearchSnippet/get':
						responses.push([name, { accountId: _args.accountId, list: [] }, callId]);
						break;
					case 'SavedSearch/list': {
						savedSearchLists.push({ method: name, accountId: _args.accountId, callId });
						const list = [...savedSearchRows];
						const reply = savedSearchListReplies.shift();
						if (reply) await reply;
						responses.push([name, { accountId: _args.accountId, list }, callId]);
						savedSearchListResults.push({ method: name, accountId: _args.accountId, callId });
						break;
					}
					case 'SavedSearch/set':
						savedSearchSets.push({ name: _args.name, query: _args.query });
						if (nextSearchFailure) {
							responses.push(['error', { type: 'serverFail', description: nextSearchFailure.description }, callId]);
							nextSearchFailure = undefined;
						} else {
							const row = {
								id: `ss${savedSearchRows.length + 1}`,
								name: _args.name,
								query: _args.query,
								position: savedSearchRows.length,
							};
							savedSearchRows.push(row);
							responses.push([name, { accountId: _args.accountId, created: row }, callId]);
						}
						break;
					case 'SavedSearch/delete': {
						savedSearchDeletes.push({ method: name, accountId: _args.accountId, id: _args.id, callId });
						const reply = savedSearchDeleteReplies.shift();
						if (reply) {
							const outcome = await reply;
							if (!outcome.ok) {
								savedSearchDeleteResults.push({ id: _args.id, deleted: false });
								responses.push(['error', { type: 'serverFail', description: outcome.description }, callId]);
								break;
							}
						}
						const rowIndex = savedSearchRows.findIndex((row) => row.id === _args.id);
						const deleted = rowIndex !== -1;
						if (deleted) savedSearchRows.splice(rowIndex, 1);
						savedSearchDeleteResults.push({ id: _args.id, deleted });
						responses.push([name, { accountId: _args.accountId, result: { deleted, id: _args.id } }, callId]);
						break;
					}
					default:
						responses.push([name, {}, callId]);
				}
			}
			return {
				ok: true,
				status: 200,
				json: async () => ({ methodResponses: responses }),
				text: async () => '',
			};
		}

		// /quarantine/count and other endpoints
		return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
	});

	vi.stubGlobal('fetch', mockFetch);

	return {
		mockFetch,
		savedSearchSets,
		savedSearchLists,
		savedSearchDeletes,
		savedSearchDeleteResults,
		mailboxRequests,
		threads,
		threadReads,
		sendAsAliases,
		queueMailboxLoad: (gate: Promise<void>) => mailboxGetGates.push(gate),
		savedSearchListResults,
		emailSetRequests,
		submissions,
		cancellations,
		queueSavedSearchDelete: (reply: Promise<SavedSearchDeleteReply>) => {
			savedSearchDeleteReplies.push(reply);
		},
		queueSavedSearchList: (reply: Promise<void>) => {
			savedSearchListReplies.push(reply);
		},
		resolveEmailSet: (data?: any) => {
			emailSetResolve!({
				ok: true,
				status: 200,
				json: async () => ({
					methodResponses: [[
						'Email/set',
						{
							created: data?.created || {},
							updated: data?.updated ?? (data?.created ? {} : { e1: null }),
							destroyed: data?.destroyed || [],
							notCreated: {},
							notUpdated: {},
						},
						'0',
					]],
				}),
				text: async () => '',
			} as unknown as Response);
			createEmailSetPromise();
		},
		rejectEmailSet: () => {
			emailSetResolve!({
				ok: false,
				status: 500,
				json: async () => { throw new Error('Internal Server Error'); },
				text: async () => 'Internal Server Error',
			} as unknown as Response);
			createEmailSetPromise();
		},
	};
}

describe('Inbox reply sources and folder commands', () => {
	const actor = inboxMember.email;
	const row = testEmail({ keywords: { $seen: true } });
	const full: Email = {
		...row,
		replyTo: [{ email: ' desk@test.com ' }, { email: 'next@test.com' }, { email: 'DESK@test.com' }],
		to: [{ email: actor }, { email: 'Next@test.com' }, { email: 'team@test.com' }],
		cc: [{ email: 'Team@test.com' }, { email: ' copy@test.com ' }],
		bcc: [{ email: 'blind@test.com' }], sensitivity: 'private',
	};
	const folders = [{ id: 'sent', role: 'sent', name: 'Sent' }, { id: 'drafts', role: 'drafts', name: 'Drafts' }];
	const sessions = () => get(composeStore).sessions;
	const route = page as unknown as { set(value: { url: URL; state: unknown }): void };
	const navigate = (query: string) => route.set({ url: new URL('/inbox' + query, 'https://local.test'), state: {} });

	beforeEach(() => {
		resetStores();
		updateMailIdentity(inboxMember, true, false);
		clearToasts();
		navigate('');
		vi.mocked(goto).mockClear();
		vi.mocked(replaceState).mockReset().mockImplementation((url, state) => {
			route.set({ url: new URL(url, 'https://local.test'), state });
		});
	});

	afterEach(() => {
		endMailLogin();
		clearToasts();
		vi.mocked(replaceState).mockReset();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	});

	async function openLink(grant?: string) {
		const harness = setupInboxTest([row], grant ? [grant] : ['full_access'], undefined, folders);
		navigate(grant ? '?mbx=shared&t=t1' : '?t=t1');
		await renderInbox();
		await screen.findByRole('heading', { name: row.subject });
		return harness;
	}

	it('hydrates a deep link once, ignoring partial list addresses and preserving the sender', async () => {
		const deferred = Promise.withResolvers<Email[]>();
		const read = vi.spyOn(jmap, 'emailGet').mockReturnValueOnce(deferred.promise);
		const harness = await openLink();
		const reply = screen.getByRole('button', { name: 'Reply' });
		await fireEvent.click(reply);
		await fireEvent.click(reply);
		expect(read).toHaveBeenCalledOnce();
		expect(read).toHaveBeenCalledWith([row.id], expect.arrayContaining(['replyTo', 'cc', 'sensitivity', 'cryptoType']),
			expect.any(AbortSignal), expect.objectContaining({ accountId: '1', errorPolicy: 'throw', stillCurrent: expect.any(Function) }));
		expect(sessions()).toHaveLength(0);
		deferred.resolve([full]);
		await waitFor(() => expect(sessions()[0]?.opts).toMatchObject({
			to: 'desk@test.com, next@test.com', replyTo: row.id, replyAccountId: '1', subject: 'Re: Test Email', sensitivity: 'private',
		}));
		expect(sessions()[0].opts).not.toHaveProperty('cc');
		expect(sessions()[0].opts).not.toHaveProperty('accountId');
		expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ replyTo: row.id, replyAccountId: '1', accountId: null });
		expect(document.querySelector('.sj-reading-body__sender')).toHaveTextContent('Sender');
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	it('uses a complete thread card for Reply All and retains keyboard and IME guards', async () => {
		vi.spyOn(jmap, 'threadGet').mockResolvedValue([{ id: row.threadId, emailIds: [row.id] }]);
		const read = vi.spyOn(jmap, 'emailGet').mockResolvedValue([full]);
		await openLink();
		await waitFor(() => expect(read).toHaveBeenCalledOnce());
		for (const modifier of [{ ctrlKey: true }, { metaKey: true }, { isComposing: true }, { keyCode: 229 }, { repeat: true }]) {
			await fireEvent.keyDown(document.body, { key: 'a', ...modifier });
		}
		await fireEvent.keyDown(screen.getByRole('textbox', { name: 'Search mail' }), { key: 'a' });
		expect(sessions()).toHaveLength(0);
		await fireEvent.keyDown(document.body, { key: 'a' });
		await waitFor(() => expect(sessions()[0]?.opts).toMatchObject({
			to: 'desk@test.com, next@test.com', cc: 'team@test.com, copy@test.com', replyTo: row.id, sensitivity: 'private',
		}));
		expect(sessions()[0].opts).not.toHaveProperty('bcc');
		expect(read).toHaveBeenCalledOnce();
	});

	it('shares a pending pane read and falls back to From only after confirmation', async () => {
		const deferred = Promise.withResolvers<Email[]>();
		const read = vi.spyOn(jmap, 'emailGet').mockReturnValueOnce(deferred.promise);
		setupInboxTest([row]);
		await renderInbox();
		await fireEvent.click(await screen.findByText(row.subject));
		await fireEvent.keyDown(document.body, { key: 'r' });
		expect(sessions()).toHaveLength(0);
		expect(read).toHaveBeenCalledOnce();
		deferred.resolve([{ ...full, replyTo: [{ email: '  ' }], sensitivityPolicy: { kind: 'enforceable', blocked: ['print'] } }]);
		await waitFor(() => expect(sessions()[0]?.opts).toMatchObject({ to: 'sender@test.com', omitReplyQuote: true }));
		expect(read).toHaveBeenCalledOnce();
	});

	it.each(['wrong message', 'wrong thread', 'missing', 'duplicate', 'failure', 'encrypted', 'malformed'])(
		'does not fall back to a list sender on a %s source', async reason => {
			const read = vi.spyOn(jmap, 'emailGet');
			if (reason === 'failure') read.mockRejectedValueOnce(new Error('offline'));
			else read.mockResolvedValueOnce(
				reason === 'wrong message' ? [{ ...full, id: 'other' }] :
				reason === 'wrong thread' ? [{ ...full, threadId: 'other' }] :
				reason === 'missing' ? [] : reason === 'duplicate' ? [full, full] :
				reason === 'encrypted' ? [{ ...full, cryptoType: 'smime-encrypted' }] :
				[{ ...full, replyTo: [{ email: 'first@test.com,second@test.com' }] }],
			);
			const harness = await openLink();
			await fireEvent.keyDown(document.body, { key: 'r' });
			await waitFor(() => expect(toasts).toHaveLength(1));
			expect(sessions()).toHaveLength(0);
			expect(harness.emailSetRequests).toHaveLength(0);
		},
	);

	it.each(['folder', 'selection', 'mailbox', 'login', 'discovery', 'revoked'])(
		'discards a delayed projection after a change of %s, including a return to the same ID', async reason => {
			const pending = Promise.withResolvers<Email[]>();
			const read = vi.spyOn(jmap, 'emailGet').mockReturnValueOnce(pending.promise);
			const threads = vi.spyOn(InboxStore.prototype, 'loadThread');
			await openLink(reason === 'revoked' ? 'send_as' : undefined);
			await fireEvent.keyDown(document.body, { key: 'a' });
			expect(read).toHaveBeenCalledOnce();
			const options = read.mock.calls[0][3] as jmap.MailReadOptions;
			expect(options.stillCurrent?.()).toBe(true);
			if (reason === 'folder') navigate('?folder=sent');
			if (reason === 'login') endMailLogin();
			if (reason === 'discovery') jmapSession.set(get(jmapSession));
			if (reason === 'revoked') (threads.mock.contexts[0] as InboxStore).revokeSharedMailbox('shared');
			if (reason === 'selection') {
				await fireEvent.click(screen.getByRole('button', { name: 'Back' }));
				await fireEvent.click(await screen.findByText(row.subject));
			}
			if (reason === 'mailbox') {
				mailbox('shared');
				await waitFor(() => expect(document.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
				navigate('?t=t1');
				await screen.findByRole('heading', { name: row.subject });
			}
			await tick();
			expect(options.stillCurrent?.()).toBe(false);
			pending.resolve([full]);
			await pending.promise;
			await tick();
			expect(sessions()).toHaveLength(0);
			expect(toasts).toHaveLength(0);
		},
	);

	it.each(['read', 'send_as', 'send_on_behalf', 'full_access'])('respects %s for delegated replies', async grant => {
		const read = vi.spyOn(jmap, 'emailGet').mockResolvedValue([{ ...full, cc: [{ email: 'SHARED@example.test' }] }]);
		const harness = await openLink(grant);
		await fireEvent.keyDown(document.body, { key: 'a' });
		if (grant === 'read') {
			expect(read).not.toHaveBeenCalled();
			expect(sessions()).toHaveLength(0);
		} else {
			await waitFor(() => expect(sessions()[0]?.opts).toMatchObject({
				from: 'shared@example.test', accountId: 'shared', to: 'desk@test.com, next@test.com',
				cc: 'team@test.com', replyTo: row.id,
			}));
			expect(read.mock.calls[0][3]).toMatchObject({ accountId: 'shared' });
		}
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	async function openAliasReply(shared: boolean) {
		const harness = setupInboxTest([row], ['full_access', 'send_as'], undefined, folders);
		harness.sendAsAliases.push('desk@example.test', 'orders@example.test');
		navigate(shared ? '?mbx=shared&t=t1' : '?t=t1');
		await renderInbox();
		await screen.findByRole('heading', { name: row.subject });
		return harness;
	}

	it.each([
		{
			mailbox: 'shared',
			to: 'Zoe@example.test',
			cc: 'amy@example.test, desk+east@example.test, Bob@example.test',
		},
		{
			mailbox: 'personal',
			to: 'Desk@example.test, SHARED@example.test',
			cc: 'Zoe@example.test, amy@example.test, Orders@example.test, desk+east@example.test, Bob@example.test',
		},
	])('keeps Reply All recipient order for $mailbox mail with shared aliases after retry', async ({ mailbox, to, cc }) => {
		const read = vi.spyOn(jmap, 'emailGet').mockRejectedValueOnce(new Error('offline')).mockResolvedValue([{
			...full,
			replyTo: [
				{ email: ' Desk@example.test ' }, { email: actor.toUpperCase() },
				{ email: 'SHARED@example.test' }, { email: 'desk@example.test' },
			],
			to: [{ email: actor }, { email: ' Zoe@example.test ' }, { email: 'amy@example.test' }],
			cc: [
				{ email: 'ZOE@example.test' }, { email: 'Orders@example.test' }, { email: 'DESK@example.test' },
				{ email: 'desk+east@example.test' }, { email: 'AMY@example.test' }, { email: 'Bob@example.test' },
			],
		}]);
		const shared = mailbox === 'shared';
		const harness = await openAliasReply(shared);
		await fireEvent.keyDown(document.body, { key: 'a' });
		await waitFor(() => expect(toasts).toHaveLength(1));
		expect(sessions()).toHaveLength(0);
		clearToasts();

		await fireEvent.keyDown(document.body, { key: 'a' });
		await waitFor(() => expect(sessions()).toHaveLength(1));
		const [session] = sessions();
		expect(session.opts).toMatchObject({ to, cc, replyTo: row.id });
		expect(session.opts.accountId).toBe(shared ? 'shared' : undefined);
		expect(session.opts.replyAccountId).toBe(shared ? undefined : '1');
		expect(session.opts).not.toHaveProperty('bcc');

		// Reopening from the same projection must not consume the promoted recipient.
		composeStore.close(session.id);
		await fireEvent.keyDown(document.body, { key: 'a' });
		await waitFor(() => expect(sessions()[0]?.opts).toEqual(session.opts));
		expect(sessions()[0].id).not.toBe(session.id);
		expect(read).toHaveBeenCalledTimes(2);
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	it('keeps Reply All closed when only the actor and shared aliases remain', async () => {
		const read = vi.spyOn(jmap, 'emailGet').mockResolvedValueOnce([{
			...full,
			replyTo: [{ email: 'DESK@example.test' }],
			to: [{ email: actor }, { email: 'shared@example.test' }],
			cc: [{ email: ' Orders@example.test ' }, { email: 'desk@example.test' }],
		}]);
		const harness = await openAliasReply(true);
		await fireEvent.keyDown(document.body, { key: 'a' });
		await waitFor(() => expect(toasts).toHaveLength(1));
		expect(read).toHaveBeenCalledOnce();
		expect(sessions()).toHaveLength(0);
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	it.each(['stale_unanswered', 'no_reply_sent'] as const)('binds a %s nudge to its own source and policy', async kind => {
		const counterpart = 'counterpart@test.com';
		vi.spyOn(jmap, 'emailNudges').mockResolvedValue([{
			kind, counterpart, emailId: 'nudged', threadId: 'nudge-thread', subject: 'Follow-up', lastActivityAt: row.receivedAt,
		}]);
		const read = vi.spyOn(jmap, 'emailGet').mockResolvedValue([{
			...full, id: 'nudged', threadId: 'nudge-thread', subject: 'Confirmed subject',
			from: kind === 'no_reply_sent' ? [{ email: actor }] : full.from,
			sensitivityPolicy: { kind: 'enforceable', blocked: ['print'] },
		}]);
		const harness = setupInboxTest([row]);
		await renderInbox();
		await screen.findByText(row.subject);
		await fireEvent.click(await screen.findByRole('button', { name: kind === 'no_reply_sent' ? 'Follow up' : 'Reply' }));
		await waitFor(() => expect(sessions()[0]?.opts).toMatchObject({
			replyTo: 'nudged', replyAccountId: '1', subject: 'Re: Confirmed subject', omitReplyQuote: true,
			to: kind === 'no_reply_sent' ? counterpart : 'desk@test.com, next@test.com',
		}));
		expect(read.mock.calls[0][0]).toEqual(['nudged']);
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	it('keeps the vote and source in a new addressed editor without sending', async () => {
		const message = { ...full, voteOptions: ['Agree'] };
		vi.spyOn(jmap, 'emailGet').mockResolvedValue([message]);
		const harness = setupInboxTest([row]);
		await renderInbox();
		await fireEvent.click(await screen.findByText(row.subject));
		await fireEvent.click(await screen.findByRole('button', { name: 'Agree' }));
		await waitFor(() => expect(sessions()[0]?.opts).toMatchObject({
			to: 'desk@test.com, next@test.com', replyTo: row.id, voteResponse: 'Agree',
		}));
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	it('retires a shared mailbox on a denied reply read', async () => {
		vi.spyOn(jmap, 'emailGet').mockRejectedValueOnce(new jmap.JmapMethodError('forbidden'));
		await openLink('full_access');
		await fireEvent.keyDown(document.body, { key: 'r' });
		await screen.findByText('You no longer have access to this mailbox');
		expect(sessions()).toHaveLength(0);
	});

	it.each(['confirmed', 'edited', 'full', 'failure'])('handles a %s delayed Schedule transfer without sending', async state => {
		const pending = Promise.withResolvers<Email[]>();
		const read = vi.spyOn(jmap, 'emailGet').mockReturnValueOnce(pending.promise);
		const submit = vi.spyOn(writes, 'emailSubmissionSet');
		const harness = await openLink();
		if (state === 'full') for (let i = 0; i < MAX_COMPOSE_SESSIONS; i++) composeStore.open();
		const text = '  <literal>\nsecond line  ';
		const input = document.querySelector<HTMLTextAreaElement>('.sj-reading-body__reply textarea')!;
		const schedule = screen.getByRole('button', { name: 'Schedule send' });
		await fireEvent.input(input, { target: { value: text } });
		await fireEvent.click(schedule);
		await fireEvent.keyDown(input, { key: 'Enter', ctrlKey: true });
		expect(read).toHaveBeenCalledOnce();
		expect(schedule).toBeDisabled();
		expect(input).toHaveValue(text);
		if (state === 'edited') await fireEvent.input(input, { target: { value: 'newer' } });
		if (state === 'failure') pending.reject(new Error('read failed'));
		else pending.resolve([full]);
		await waitFor(() => expect(schedule).toBeEnabled());
		if (state === 'confirmed' || state === 'edited') {
			expect(sessions()[0]?.opts).toMatchObject({ expanded: true, body: text, replyTo: row.id, to: 'desk@test.com, next@test.com' });
		} else expect(sessions()).toHaveLength(state === 'full' ? MAX_COMPOSE_SESSIONS : 0);
		expect(input).toHaveValue(state === 'confirmed' ? '' : state === 'edited' ? 'newer' : text);
		expect(harness.emailSetRequests).toHaveLength(0);
		expect(submit).not.toHaveBeenCalled();
	});

	it.each([
		{ folder: 'sent', filter: { inMailbox: 'sent' } },
		{ folder: 'drafts', filter: { inMailbox: 'drafts' } },
		{ folder: 'starred', filter: { hasKeyword: '$flagged' } },
	])('applies mounted $folder once even after an active search, preserving unrelated state', async ({ folder, filter }) => {
		const query = vi.spyOn(jmap, 'emailQuery');
		const discovery = vi.spyOn(jmap, 'mailboxGet');
		setupInboxTest([row], undefined, undefined, folders);
		await renderInbox();
		await screen.findByText(row.subject);
		const input = screen.getByRole('textbox', { name: 'Search mail' });
		await fireEvent.input(input, { target: { value: 'in:Trash' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(query.mock.calls.at(-1)?.[0]).toEqual({ inMailbox: 'mb2' }));
		const state = { marker: 'retain' };
		route.set({ url: new URL('https://local.test/inbox?folder=' + folder + '&keep=1&keep=2#hash'), state });
		await waitFor(() => expect(query.mock.calls.at(-1)?.[0]).toEqual(filter));
		await tick();
		expect(input).toHaveValue('');
		expect(String(get(page).url)).toBe('https://local.test/inbox?keep=1&keep=2#hash');
		expect(get(page).state).toEqual(state);
		expect(replaceState).toHaveBeenCalledOnce();
		expect(goto).not.toHaveBeenCalled();
		expect(query).toHaveBeenCalledTimes(3);
		expect(discovery).toHaveBeenCalledOnce();
		// Cleaning the URL permits the same command again without remounting.
		navigate('?folder=' + folder);
		await waitFor(() => expect(query).toHaveBeenCalledTimes(4));
		expect(replaceState).toHaveBeenCalledTimes(2);
	});

	it.each([false, true])('waits for the latest command while loading folders (retry %s)', async retry => {
		const query = vi.spyOn(jmap, 'emailQuery');
		const discovery = vi.spyOn(jmap, 'mailboxGet');
		const pending = Promise.withResolvers<void>();
		const harness = setupInboxTest([row], undefined, undefined, folders);
		harness.queueMailboxLoad(pending.promise);
		if (retry) discovery.mockRejectedValueOnce(new Error('folders unavailable'));
		navigate('?folder=sent');
		await renderInbox();
		if (retry) {
			const button = await screen.findByRole('button', { name: /retry|try again/i });
			expect(replaceState).not.toHaveBeenCalled();
			await fireEvent.click(button);
		}
		await waitFor(() => expect(harness.mailboxRequests).toHaveLength(1));
		navigate('?folder=drafts&t=t1');
		await tick();
		expect(query).not.toHaveBeenCalled();
		expect(replaceState).not.toHaveBeenCalled();
		pending.resolve();
		await screen.findByRole('heading', { name: row.subject });
		expect(query).toHaveBeenCalledOnce();
		expect(query.mock.calls[0][0]).toEqual({ inMailbox: 'drafts' });
		expect(discovery).toHaveBeenCalledTimes(retry ? 2 : 1);
		expect(replaceState).toHaveBeenCalledOnce();
		expect(get(page).url.search).toBe('?t=t1');
	});

	it('uses only the current mailbox folders on a switch and refuses personal commands in shared context', async () => {
		const query = vi.spyOn(jmap, 'emailQuery');
		const pending = Promise.withResolvers<void>();
		const harness = setupInboxTest([row], ['read'], undefined, folders);
		await renderInbox();
		await screen.findByText(row.subject);
		harness.queueMailboxLoad(pending.promise);
		navigate('?mbx=shared&folder=sent');
		await waitFor(() => expect(harness.mailboxRequests.at(-1)).toBe('shared'));
		navigate('?mbx=shared&folder=drafts&keep=1');
		await tick();
		expect(query).toHaveBeenCalledOnce();
		pending.resolve();
		await screen.findByText(row.subject);
		expect(get(page).url.search).toBe('?mbx=shared&keep=1');
		expect(query.mock.calls[1][0]).toEqual({ inMailbox: 'drafts' });
		expect(query.mock.calls[1][5]).toBe('shared');
		navigate('?mbx=shared&folder=starred');
		await tick();
		expect(query).toHaveBeenCalledTimes(2);
		expect(get(page).url.search).toBe('?mbx=shared');
		navigate('?mbx=shared&folder=invalid');
		await tick();
		expect(query).toHaveBeenCalledTimes(2);
		expect(get(page).url.search).toBe('?mbx=shared&folder=invalid');
		navigate('?mbx=shared&folder=sent');
		await waitFor(() => expect(query).toHaveBeenCalledTimes(3));
		expect(query.mock.calls[2][0]).toEqual({ inMailbox: 'sent' });
		expect(query.mock.calls[2][5]).toBe('shared');
	});

	it('can turn off Flagged after a zero-result search without editing the quoted subject', async () => {
		const query = vi.spyOn(jmap, 'emailQuery');
		setupInboxTest([], undefined, undefined, folders);
		await renderInbox();
		await screen.findByText('Your inbox is empty');
		const search = screen.getByRole('textbox', { name: 'Search mail' });
		const chips = within(screen.getByRole('group', { name: 'Quick filters' }));
		const flagged = chips.getByRole('button', { name: 'Flagged' });
		const unread = chips.getByRole('button', { name: 'Unread' });
		const subject = 'Launch  is:unread notes';
		await fireEvent.input(search, { target: { value: `subject:"${subject}" IS:Flagged` } });
		await fireEvent.keyDown(search, { key: 'Enter' });

		await screen.findByText(/^No matches\./);
		expect(query.mock.calls.at(-1)?.[0]).toEqual({ inMailbox: 'mb1', subject, hasKeyword: '$flagged' });
		expect(search).toHaveValue(`subject:"${subject}" is:starred`);
		expect(flagged).toHaveAttribute('aria-pressed', 'true');
		expect(unread).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(flagged);
		await waitFor(() => expect(query.mock.calls.at(-1)?.[0]).toEqual({ inMailbox: 'mb1', subject }));
		expect(search).toHaveValue(`subject:"${subject}"`);
		expect(flagged).toHaveAttribute('aria-pressed', 'false');
		await screen.findByText(/^No matches\./);

		navigate('?folder=drafts');
		await screen.findByText('No drafts');
		expect(screen.queryByText(/^No matches\./)).toBeNull();
		expect(search).toHaveValue('');
		expect(query.mock.calls.at(-1)?.[0]).toEqual({ inMailbox: 'drafts' });
	});

	it.each(["O'Reilly", `O'Reilly  subject:"keep  is:flagged literal"`])(
		'preserves the raw search %s when toggling Flagged and saving',
		async raw => {
			const harness = setupInboxTest([]);
			await renderInbox();
			await screen.findByText('Your inbox is empty');
			const search = screen.getByRole('textbox', { name: 'Search mail' });
			const chips = within(screen.getByRole('group', { name: 'Quick filters' }));
			const flagged = chips.getByRole('button', { name: 'Flagged' });
			await fireEvent.input(search, { target: { value: raw } });
			expect(flagged).toHaveAttribute('aria-pressed', 'false');

			await fireEvent.click(flagged);
			await screen.findByText(/^No matches\./);
			expect(search).toHaveValue(`${raw} is:flagged`);
			expect(flagged).toHaveAttribute('aria-pressed', 'true');
			await fireEvent.click(flagged);
			await screen.findByText(/^No matches\./);
			expect(search).toHaveValue(raw);
			expect(flagged).toHaveAttribute('aria-pressed', 'false');

			await fireEvent.click(screen.getByRole('button', { name: 'Save search' }));
			const name = screen.getByLabelText('Name this saved search');
			await fireEvent.input(name, { target: { value: 'Reading list' } });
			await fireEvent.keyDown(name, { key: 'Enter' });
			await screen.findByRole('button', { name: 'Reading list' });
			expect(harness.savedSearchSets).toEqual([{ name: 'Reading list', query: raw }]);
		},
	);

	it('shows only the effective keyword and removes all equivalent quick-filter terms', async () => {
		const query = vi.spyOn(jmap, 'emailQuery');
		setupInboxTest([]);
		await renderInbox();
		await screen.findByText('Your inbox is empty');
		const search = screen.getByRole('textbox', { name: 'Search mail' });
		const chips = within(screen.getByRole('group', { name: 'Quick filters' }));
		const flagged = chips.getByRole('button', { name: 'Flagged' });
		const unread = chips.getByRole('button', { name: 'Unread' });
		await fireEvent.input(search, { target: { value: 'is:unread is:flagged IS:STARRED has:attachment' } });
		expect(unread).toHaveAttribute('aria-pressed', 'false');
		expect(flagged).toHaveAttribute('aria-pressed', 'true');
		await fireEvent.click(flagged);
		await screen.findByText(/^No matches\./);
		expect(search).toHaveValue('is:unread has:attachment');
		expect(flagged).toHaveAttribute('aria-pressed', 'false');
		expect(unread).toHaveAttribute('aria-pressed', 'true');
		expect(query.mock.calls.at(-1)?.[0]).toEqual({ inMailbox: 'mb1', hasKeyword: '$unseen', hasAttachment: true });
	});

	it('does not announce zero matches alongside results when a search omits the total', async () => {
		const query = vi.spyOn(jmap, 'emailQuery');
		setupInboxTest([row]);
		await renderInbox();
		await screen.findByText(row.subject);
		query.mockResolvedValueOnce({ ids: [row.id], position: 0 });
		const search = screen.getByRole('textbox', { name: 'Search mail' });
		await fireEvent.input(search, { target: { value: 'subject:"Test Email"' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		await waitFor(() => expect(query.mock.calls.at(-1)?.[0]).toEqual({ inMailbox: 'mb1', subject: row.subject }));
		await screen.findByText(row.subject);
		expect(screen.queryByText(/^No matches\./)).toBeNull();
		expect(screen.queryByText('No matching messages')).toBeNull();
	});

	it('restarts conversation shortcuts at the first row when a live refresh drops the open message', async () => {
		const emails = [row];
		setupInboxTest(emails);
		navigate('?t=t1');
		await renderInbox();
		expect(await screen.findByRole('grid')).toHaveAttribute('aria-rowcount', '1');
		await screen.findByRole('heading', { level: 1, name: row.subject });

		emails.splice(0, 1,
			{ ...row, id: 'e2', threadId: 't2', subject: 'First arrival' },
			{ ...row, id: 'e3', threadId: 't3', subject: 'Second arrival' },
		);
		const coordinator = getWebmailSyncCoordinator('member');
		coordinator.trigger({ kind: 'mailbox', id: 'primary' }, {
			wakeup: { scopeKind: 'mailbox', scopeId: 'primary', seq: 1, dataTypes: ['Email'], changed: { Email: 's2' } },
		});
		await coordinator.flush();
		const grid = await screen.findByRole('grid');
		expect(grid).toHaveAttribute('aria-rowcount', '2');
		expect(within(grid).queryByText(row.subject)).toBeNull();
		await fireEvent.keyDown(document.body, { key: 'k' });
		expect(goto).not.toHaveBeenCalled();
		await fireEvent.keyDown(document.body, { key: 'j' });
		await screen.findByRole('heading', { level: 1, name: 'First arrival' });
		expect(within(grid).getByRole('row', { selected: true })).toHaveAttribute('aria-rowindex', '1');
	});

	it('keeps conversation shortcuts within the refreshed shared work filter, including zero rows', async () => {
		navigate('?mbx=shared');
		setupInboxTest([
			row,
			{ ...row, id: 'e2', threadId: 't2', subject: 'Completed' },
			{ ...row, id: 'e3', threadId: 't3', subject: 'Another request' },
		], ['read']);
		vi.spyOn(mailWork, 'mailWorkGet')
			.mockResolvedValueOnce({ accountId: 'shared', state: 's1', list: [] })
			.mockResolvedValue({ accountId: 'shared', state: 's2', list: [
				{ id: 'w2', threadId: 't2', status: 'done', assigneeUserId: null, dueAt: null, generation: '2' },
			] });
		await renderInbox();
		expect(await screen.findByRole('grid')).toHaveAttribute('aria-rowcount', '3');
		await fireEvent.click(screen.getByRole('button', { name: 'Unassigned' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '2'));
		const grid = screen.getByRole('grid');
		expect(within(grid).queryByText('Completed')).toBeNull();
		for (const [key, subject, index] of [
			['j', row.subject, '1'], ['j', 'Another request', '2'], ['k', row.subject, '1'],
		]) {
			await fireEvent.keyDown(document.body, { key });
			await screen.findByRole('heading', { level: 1, name: subject });
			expect(within(grid).getByRole('row', { selected: true })).toHaveAttribute('aria-rowindex', index);
		}

		await fireEvent.click(screen.getByRole('button', { name: 'Waiting' }));
		await screen.findByText('No messages match this work filter');
		expect(screen.queryByRole('grid')).toBeNull();
		vi.mocked(goto).mockClear();
		await fireEvent.keyDown(document.body, { key: 'j' });
		await fireEvent.keyDown(document.body, { key: 'k' });
		expect(goto).not.toHaveBeenCalled();
	});

	it('keeps the new destination after a stale search failure and never replays a consumed command on retry', async () => {
		const query = vi.spyOn(jmap, 'emailQuery');
		const previous = Promise.withResolvers<Awaited<ReturnType<typeof jmap.emailQuery>>>();
		setupInboxTest([row], undefined, undefined, folders);
		await renderInbox();
		await screen.findByText(row.subject);
		query.mockReturnValueOnce(previous.promise).mockRejectedValueOnce(new Error('new query failed'));
		const input = screen.getByRole('textbox', { name: 'Search mail' });
		await fireEvent.input(input, { target: { value: 'previous' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(query).toHaveBeenCalledTimes(2));
		navigate('?folder=sent');
		const retry = await screen.findByRole('button', { name: /retry|try again/i });
		previous.reject(new Error('previous query failed'));
		await tick();
		await fireEvent.click(retry);
		await screen.findByText(row.subject);
		expect(input).toHaveValue('');
		expect(query.mock.calls.slice(2).map(([filter]) => filter)).toEqual([{ inMailbox: 'sent' }, { inMailbox: 'sent' }]);
		expect(replaceState).toHaveBeenCalledOnce();
		expect(screen.queryByText(/previous query failed/)).toBeNull();
	});
});

describe('Inbox Page - Coordinator', () => {
	beforeEach(() => {
		mailbox();
		resetStores();
		updateMailIdentity(inboxMember, true, false);
	});

	afterEach(() => {
		endMailLogin();
		vi.unstubAllGlobals();
	});

	it('cancels quarantine and receipt-policy reads before late denials can open remediation', async () => {
		const { mockFetch } = setupInboxTest();
		const gate = Promise.withResolvers<void>();
		const signals = new Map<string, AbortSignal>();
		vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url !== '/api/quarantine/count' && url !== '/api/user/notification-preferences') return mockFetch(input, init);
			signals.set(url, init!.signal!);
			await gate.promise;
			return Response.json({ remediation: url.includes('quarantine') ? 'terms' : 'risk' }, { status: 403 });
		});
		await renderInbox();
		await waitFor(() => expect(signals.size).toBe(2));
		endMailLogin();
		gate.resolve();
		await new Promise(resolve => setTimeout(resolve, 0));
		for (const signal of signals.values()) expect(signal.aborted).toBe(true);
		expect(get(touRemediation).pending).toBe(false);
		expect(get(riskRemediation).pending).toBe(false);
	});

	it.each(['message', 'failure'])('ignores a late newsletter %s after changing workspace', async outcome => {
		setupInboxTest([testEmail()], ['read']);
		const bundles = vi.spyOn(jmap, 'emailBundles').mockResolvedValue({
			bundles: [{ listId: 'digest@example.test', latestEmailId: 'digest', latestReceivedAt: '2024-06-15', count: 1 }],
			position: 0
		});
		const late = Promise.withResolvers<Awaited<ReturnType<typeof jmap.emailGet>>>();
		const read = vi.spyOn(jmap, 'emailGet').mockReturnValueOnce(late.promise);
		clearToasts();
		try {
			const { container } = await renderInbox();
			await fireEvent.click(await screen.findByText('Newsletters'));
			await fireEvent.click(screen.getByText('digest@example.test'));
			expect(read).toHaveBeenCalledWith(['digest'], undefined, expect.any(AbortSignal), {
				accountId: '1', errorPolicy: 'throw', stillCurrent: expect.any(Function),
			});
			const signal = read.mock.calls[0][2]!;
			const options = read.mock.calls[0][3] as jmap.MailReadOptions;
			expect(options.stillCurrent?.()).toBe(true);
			mailbox('shared');
			await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
			expect(signal.aborted).toBe(true);
			expect(options.stillCurrent?.()).toBe(false);
			if (outcome === 'message') late.resolve([{ ...testEmail(), id: 'digest', subject: 'Private newsletter' }]);
			else late.reject(new Error('retired'));
			await tick();
			expect(screen.queryByText('Private newsletter')).toBeNull();
			expect(read).toHaveBeenCalledOnce();
			expect(toasts).toHaveLength(0);
		} finally {
			bundles.mockRestore();
			read.mockRestore();
		}
	});

	it('mounts inbox page without crashing', async () => {
		const emails = [testEmail()];
		setupInboxTest(emails);

		const { container } = await renderInbox();
		expect(container).toBeTruthy();
	});

	it('shows email subjects after loading', async () => {
		const emails = [testEmail()];
		setupInboxTest(emails);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByText('Test Email')).toBeTruthy();
		});
	});

	it('gives the inbox entry and empty list state a single level-1 Mail heading', async () => {
		setupInboxTest([]);
		await renderAsUser(InboxPage);
		expect(await screen.findByRole('heading', { level: 1, name: 'Mail' })).toBeInTheDocument();
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('hands the single level-1 heading to the opened message detail', async () => {
		setupInboxTest([testEmail()]);
		await renderAsUser(InboxPage);
		await fireEvent.click(await screen.findByRole('button', { name: /message from .*Test Email/ }));
		expect(await screen.findByRole('heading', { level: 1, name: 'Test Email' })).toBeInTheDocument();
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.queryByRole('heading', { level: 1, name: 'Mail' })).toBeNull();
	});

	it('renders the MailSidebar with 7 kit views', async () => {
		const emails = [testEmail()];
		setupInboxTest(emails);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByText('Inbox')).toBeTruthy();
		});
		expect(screen.getByText('Snoozed')).toBeTruthy();
		expect(screen.getByText('Scheduled')).toBeTruthy();
		expect(screen.getByText('Drafts')).toBeTruthy();
		expect(screen.getByText('Sent')).toBeTruthy();
		expect(screen.getByText('All Mail')).toBeTruthy();
		expect(screen.getByText('Trash')).toBeTruthy();
	});

	it('renders search input', async () => {
		const emails = [testEmail()];
		setupInboxTest(emails);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByPlaceholderText(/Search mail/)).toBeTruthy();
		});
	});

	it('quick-filter chips update the query, execute it, and toggle off cleanly', async () => {
		const harness = setupInboxTest([testEmail()]);
		await renderInbox();
		await waitFor(() => expect(screen.getByPlaceholderText(/Search mail/)).toBeTruthy());

		const unread = screen.getByRole('button', { name: 'Unread' });
		const search = screen.getByPlaceholderText(/Search mail/) as HTMLInputElement;
		const callsBefore = harness.mockFetch.mock.calls.length;
		await fireEvent.click(unread);
		await waitFor(() => expect(harness.mockFetch.mock.calls.length).toBeGreaterThan(callsBefore));
		expect(search.value).toBe('is:unread');
		expect(unread).toHaveAttribute('aria-pressed', 'true');

		await fireEvent.click(unread);
		await waitFor(() => expect(search.value).toBe(''));
		expect(unread).toHaveAttribute('aria-pressed', 'false');
	});

	it('keeps the last result scope while a search is being typed, then clears it on empty Enter', async () => {
		setupInboxTest([]);
		await renderInbox();
		const search = await screen.findByRole('textbox', { name: 'Search mail' });
		expect(await screen.findByText('Your inbox is empty')).toBeVisible();
		await fireEvent.input(search, { target: { value: 'subject:quarterly' } });
		expect(screen.getByText('Your inbox is empty')).toBeVisible();
		expect(screen.queryByText('No matching messages')).toBeNull();
		await fireEvent.keyDown(search, { key: 'Enter' });
		expect(await screen.findByText('No matching messages')).toBeVisible();
		await fireEvent.input(search, { target: { value: '' } });
		expect(screen.getByText('No matching messages')).toBeVisible();
		await fireEvent.keyDown(search, { key: 'Enter' });
		expect(await screen.findByText('Your inbox is empty')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Clear search' })).toBeNull();
	});

	it('shows distinct empty states and clears a Drafts quick filter without leaving Drafts', async () => {
		setupInboxTest([], undefined, undefined, [{ id: 'dr1', name: 'Drafts', role: 'drafts' }]);
		await renderInbox();
		expect(await screen.findByText('Your inbox is empty')).toBeTruthy();

		await fireEvent.click(screen.getByText('Drafts'));
		expect(await screen.findByText('No drafts')).toBeTruthy();
		const search = screen.getByPlaceholderText(/Search mail/) as HTMLInputElement;

		await fireEvent.click(screen.getByRole('button', { name: 'Unread' }));
		expect(await screen.findByText('No matching messages')).toBeTruthy();
		expect(search.value).toBe('is:unread');

		await fireEvent.click(screen.getByRole('button', { name: 'Clear search' }));
		expect(await screen.findByText('No drafts')).toBeTruthy();
		expect(screen.queryByText('Your inbox is empty')).toBeNull();
		expect(screen.queryByText('No matching messages')).toBeNull();
		expect(screen.getByPlaceholderText(/Search mail/)).toBe(search);
		expect(search.value).toBe('');
	});

	it('returns to the shared mailbox when clearing a work filter', async () => {
		mailbox('shared');
		const harness = setupInboxTest([testEmail()], ['read']);
		await renderInbox();
		expect(await screen.findByText('Test Email')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Mine' }));
		expect(await screen.findByText('No messages match this work filter')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear work filter' }));
		expect(screen.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'true');
		expect(await screen.findByText('Test Email')).toBeTruthy();
		expect(harness.emailSetRequests).toHaveLength(0);
	});

	it('returns to the selected folder or tag after leaving the mail navigation drawer', async () => {
		vi.stubGlobal('matchMedia', (media: string) => ({
			matches: media === '(max-width: 1279px)', media,
			addEventListener: vi.fn(), removeEventListener: vi.fn(),
		}));
		setupInboxTest([], undefined, undefined, [{ id: 'dr1', name: 'Drafts', role: 'drafts' }]);
		await renderInbox();
		const opener = await screen.findByRole('button', { name: 'Mail folders, Inbox' });
		opener.focus();
		for (const label of ['Drafts', 'Personal']) {
			await fireEvent.click(opener);
			const drawer = screen.getByRole('dialog', { name: 'Mail folders' });
			await fireEvent.click(await within(drawer).findByRole('button', { name: label }));
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(opener).toHaveTextContent(label);
			expect(opener).toHaveFocus();
			await fireEvent.click(opener);
			const active = within(screen.getByRole('dialog')).getByRole('button', { name: label });
			expect(active).toHaveAttribute('aria-current', 'true');
			await fireEvent.keyDown(active, { key: 'Escape' });
			expect(screen.queryByRole('dialog')).toBeNull();
		}
	});

	it.each(['Cancel', 'Escape'])('keeps the search and performs no save on %s', async (action) => {
		const harness = setupInboxTest();
		await renderInbox();
		const search = await screen.findByRole('textbox', { name: 'Search mail' });
		await fireEvent.input(search, { target: { value: 'is:unread' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		const opener = screen.getByRole('button', { name: 'Save search' });
		opener.focus();
		await fireEvent.click(opener);
		const dialog = within(screen.getByRole('dialog', { name: 'Save search' }));
		const name = dialog.getByLabelText('Name this saved search');
		await fireEvent.input(name, { target: { value: 'Unread messages' } });
		expect(dialog.getByRole('button', { name: 'Save' })).toBeEnabled();
		if (action === 'Cancel') await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		else await fireEvent.keyDown(name, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(opener).toHaveFocus();
		expect(search).toHaveValue('is:unread');
		expect(harness.savedSearchSets).toHaveLength(0);
	});

	it('executes typed search, saves it by name, and changes sort direction', async () => {
		const harness = setupInboxTest([testEmail()]);
		await renderInbox();
		const search = await screen.findByPlaceholderText(/Search mail/);
		await fireEvent.input(search, { target: { value: 'from:sender@test.com' } });
		await fireEvent.keyDown(search, { key: 'Enter' });

		const save = await screen.findByRole('button', { name: 'Save search' });
		await fireEvent.click(save);
		const name = screen.getByLabelText('Name this saved search');
		await fireEvent.input(name, { target: { value: 'Sender mail' } });
		await fireEvent.keyDown(name, { key: 'Enter' });
		await waitFor(() => expect(screen.queryByLabelText('Name this saved search')).toBeNull());

		const sort = screen.getByLabelText(/Sort by/i) as HTMLSelectElement;
		await fireEvent.change(sort, { target: { value: 'subject' } });
		const direction = screen.getByRole('button', { name: /descending/i });
		await fireEvent.click(direction);
		await waitFor(() => {
			const bodies = harness.mockFetch.mock.calls
				.map((c: unknown[]) => (c[1] as RequestInit | undefined)?.body)
				.filter(Boolean)
				.map((b: unknown) => JSON.parse(String(b)));
			expect(bodies.some((b: any) => b.methodCalls?.some((m: any[]) =>
				m[0] === 'Email/query' && m[1]?.sort?.[0]?.property === 'subject'
			))).toBe(true);
		});
	});

	it('keeps a failed saved search and retries it from the saved-search list', async () => {
		const harness = setupInboxTest([testEmail()], undefined, undefined, [], {
			description: 'Temporary save failure',
		});
		await renderInbox();
		const search = await screen.findByPlaceholderText(/Search mail/) as HTMLInputElement;
		await fireEvent.input(search, { target: { value: 'hello' } });
		await fireEvent.keyDown(search, { key: 'Enter' });

		await fireEvent.click(await screen.findByRole('button', { name: 'Save search' }));
		const name = screen.getByLabelText('Name this saved search') as HTMLInputElement;
		await fireEvent.input(name, { target: { value: 'Hello search' } });
		await fireEvent.keyDown(name, { key: 'Enter' });

		expect(await screen.findByText(/Temporary save failure/)).toBeTruthy();
		expect(search.value).toBe('hello');
		expect((screen.getByLabelText('Name this saved search') as HTMLInputElement).value).toBe('Hello search');

		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await waitFor(() => expect(screen.queryByLabelText('Name this saved search')).toBeNull());

		expect(harness.savedSearchSets).toEqual([
			{ name: 'Hello search', query: 'hello' },
			{ name: 'Hello search', query: 'hello' },
		]);

		expect(await screen.findByText('Hello search')).toBeTruthy();
		await fireEvent.input(search, { target: { value: 'other' } });
		const callsBeforeReopen = harness.mockFetch.mock.calls.length;
		await fireEvent.click(screen.getByText('Hello search'));
		await waitFor(() => expect(search.value).toBe('hello'));
		await waitFor(() => expect(harness.mockFetch.mock.calls.length).toBeGreaterThan(callsBeforeReopen));
	});
	it('clears the active saved-search label when the filter is cleared and re-entered', async () => {
		const harness = setupInboxTest([]);
		await renderInbox();
		const search = await screen.findByRole('textbox', { name: 'Search mail' });
		await fireEvent.input(search, { target: { value: 'subject:quarterly' } });
		await fireEvent.keyDown(search, { key: 'Enter' });

		await fireEvent.click(await screen.findByRole('button', { name: 'Save search' }));
		const name = screen.getByLabelText('Name this saved search');
		await fireEvent.input(name, { target: { value: 'Quarterly mail' } });
		await fireEvent.keyDown(name, { key: 'Enter' });
		await waitFor(() => expect(screen.queryByLabelText('Name this saved search')).toBeNull());

		await fireEvent.click(await screen.findByText('Quarterly mail'));
		const savedRow = () => screen.getByRole('button', { name: 'Quarterly mail' });
		await waitFor(() => expect(savedRow()).toHaveAttribute('aria-current', 'true'));

		await fireEvent.click(await screen.findByRole('button', { name: 'Clear search' }));
		await waitFor(() => expect(search).toHaveValue(''));
		await waitFor(() => expect(savedRow()).not.toHaveAttribute('aria-current'));

		const callsBefore = harness.mockFetch.mock.calls.length;
		await fireEvent.input(search, { target: { value: 'subject:quarterly' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		await waitFor(() => expect(harness.mockFetch.mock.calls.length).toBeGreaterThan(callsBefore));
		expect(savedRow()).not.toHaveAttribute('aria-current');
	});

	it('disables only the pending saved-search delete and sends one exact delete before reloading', async () => {
		const harness = setupInboxTest([testEmail()], undefined, undefined, [], undefined, [
			{ id: 'ss1', name: 'First saved', query: 'is:unread', position: 0 },
			{ id: 'ss2', name: 'Second saved', query: 'from:sample@example.test', position: 1 },
		]);
		const pending = Promise.withResolvers<SavedSearchDeleteReply>();
		harness.queueSavedSearchDelete(pending.promise);
		await renderInbox();
		await screen.findByRole('button', { name: 'First saved' });
		const firstDelete = savedDeleteButton('First saved');
		const secondDelete = savedDeleteButton('Second saved');
		const listCallsBefore = harness.savedSearchLists.length;

		await fireEvent.click(firstDelete);
		await waitFor(() => expect(harness.savedSearchDeletes).toHaveLength(1));
		expect(firstDelete).toBeDisabled();
		expect(secondDelete).toBeEnabled();
		await fireEvent.click(firstDelete);
		await tick();
		expect(harness.savedSearchDeletes).toEqual([
			{ method: 'SavedSearch/delete', accountId: '1', id: 'ss1', callId: '0' },
		]);
		expect(harness.savedSearchDeleteResults).toHaveLength(0);

		pending.resolve({ ok: true });
		await waitFor(() => expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull());
		expect(screen.getByRole('button', { name: 'Second saved' })).toBeTruthy();
		expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted: true }]);
		expect(harness.savedSearchLists.slice(listCallsBefore)).toEqual([
			{ method: 'SavedSearch/list', accountId: '1', callId: '0' },
		]);
	});

	it('keeps other rows after a refused saved-search delete and retries only on an explicit click', async () => {
		const harness = setupInboxTest([testEmail()], undefined, undefined, [], undefined, [
			{ id: 'ss1', name: 'First saved', query: 'is:unread', position: 0 },
			{ id: 'ss2', name: 'Second saved', query: 'from:sample@example.test', position: 1 },
		]);
		harness.queueSavedSearchDelete(Promise.resolve<SavedSearchDeleteReply>({
			ok: false,
			description: 'Temporary delete failure',
		}));
		await renderInbox();
		await screen.findByRole('button', { name: 'First saved' });
		const listCallsBefore = harness.savedSearchLists.length;

		await fireEvent.click(savedDeleteButton('First saved'));
		expect(await screen.findByText('Temporary delete failure')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'First saved' })).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Second saved' })).toBeTruthy();
		expect(savedDeleteButton('First saved')).toBeEnabled();
		expect(harness.savedSearchDeletes).toEqual([
			{ method: 'SavedSearch/delete', accountId: '1', id: 'ss1', callId: '0' },
		]);
		expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted: false }]);
		expect(harness.savedSearchLists).toHaveLength(listCallsBefore);

		await fireEvent.click(savedDeleteButton('First saved'));
		await waitFor(() => expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull());
		expect(screen.getByRole('button', { name: 'Second saved' })).toBeTruthy();
		expect(harness.savedSearchDeletes).toEqual([
			{ method: 'SavedSearch/delete', accountId: '1', id: 'ss1', callId: '0' },
			{ method: 'SavedSearch/delete', accountId: '1', id: 'ss1', callId: '0' },
		]);
		expect(harness.savedSearchDeleteResults).toEqual([
			{ id: 'ss1', deleted: false },
			{ id: 'ss1', deleted: true },
		]);
		expect(harness.savedSearchLists.slice(listCallsBefore)).toEqual([
			{ method: 'SavedSearch/list', accountId: '1', callId: '0' },
		]);
	});

	it.each([
		{ label: 'confirmed', reply: { ok: true }, deleted: true },
		{ label: 'refused', reply: { ok: false, description: 'Expired delete failure' }, deleted: false },
	] as const)('does not reload or publish a late $label saved-search delete after a context change', async ({ reply, deleted }) => {
		const harness = setupInboxTest([testEmail()], ['read'], undefined, [], undefined, [
			{ id: 'ss1', name: 'First saved', query: 'is:unread', position: 0 },
			{ id: 'ss2', name: 'Second saved', query: 'from:sample@example.test', position: 1 },
		]);
		const pending = Promise.withResolvers<SavedSearchDeleteReply>();
		harness.queueSavedSearchDelete(pending.promise);
		const { container } = await renderInbox();
		await screen.findByRole('button', { name: 'First saved' });

		await fireEvent.click(savedDeleteButton('First saved'));
		await waitFor(() => expect(harness.savedSearchDeletes).toHaveLength(1));
		mailbox('shared');
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
		const listCallsAfterSwitch = harness.savedSearchLists.length;

		pending.resolve(reply);
		await waitFor(() => expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted }]));
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
		expect(screen.queryByText('Expired delete failure')).toBeNull();
		expect(harness.savedSearchLists).toHaveLength(listCallsAfterSwitch);

		mailbox();
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toBeNull());
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
		expect(await screen.findByRole('button', { name: 'Second saved' })).toBeTruthy();
		expect(harness.savedSearchLists).toHaveLength(listCallsAfterSwitch + 1);
		expect(harness.savedSearchDeletes).toHaveLength(1);
		const first = screen.queryByRole('button', { name: 'First saved' });
		if (deleted) expect(first).toBeNull();
		else expect(first).toBeTruthy();
	});

	it.each([
		{ label: 'confirmed', reply: { ok: true }, deleted: true },
		{ label: 'refused', reply: { ok: false, description: 'Expired delete failure' }, deleted: false },
	] as const)('keeps a re-started saved-search delete pending when an older $label delete settles after returning to personal', async ({ reply, deleted }) => {
		const harness = setupInboxTest([testEmail()], ['read'], undefined, [], undefined, [
			{ id: 'ss1', name: 'First saved', query: 'is:unread', position: 0 },
			{ id: 'ss2', name: 'Second saved', query: 'from:sample@example.test', position: 1 },
		]);
		const first = Promise.withResolvers<SavedSearchDeleteReply>();
		harness.queueSavedSearchDelete(first.promise);
		const { container } = await renderInbox();
		await screen.findByRole('button', { name: 'First saved' });

		await fireEvent.click(savedDeleteButton('First saved'));
		await waitFor(() => expect(harness.savedSearchDeletes).toHaveLength(1));
		mailbox('shared');
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
		mailbox();
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toBeNull());
		await screen.findByRole('button', { name: 'First saved' });

		const second = Promise.withResolvers<SavedSearchDeleteReply>();
		harness.queueSavedSearchDelete(second.promise);
		await fireEvent.click(savedDeleteButton('First saved'));
		await waitFor(() => expect(harness.savedSearchDeletes).toHaveLength(2));
		expect(harness.savedSearchDeletes).toEqual([
			{ method: 'SavedSearch/delete', accountId: '1', id: 'ss1', callId: '0' },
			{ method: 'SavedSearch/delete', accountId: '1', id: 'ss1', callId: '0' },
		]);
		expect(savedDeleteButton('First saved')).toBeDisabled();
		const listCallsBeforeOldSettles = harness.savedSearchLists.length;

		first.resolve(reply);
		await waitFor(() => expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted }]));
		await tick();
		expect(savedDeleteButton('First saved')).toBeDisabled();
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
		expect(screen.queryByText('Expired delete failure')).toBeNull();
		expect(harness.savedSearchLists).toHaveLength(listCallsBeforeOldSettles);
		expect(harness.savedSearchDeletes).toHaveLength(2);

		second.resolve({ ok: true });
		await waitFor(() => expect(harness.savedSearchDeleteResults).toEqual([
			{ id: 'ss1', deleted }, { id: 'ss1', deleted: !deleted }
		]));
		if (deleted) {
			// Only one server deletion can succeed; a false receipt is not confirmation.
			expect(await screen.findByText('Unexpected saved search response')).toBeVisible();
			expect(harness.savedSearchLists).toHaveLength(listCallsBeforeOldSettles);
		} else {
			await waitFor(() => expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull());
			expect(harness.savedSearchLists).toHaveLength(listCallsBeforeOldSettles + 1);
		}
		expect(screen.getByRole('button', { name: 'Second saved' })).toBeTruthy();
		expect(harness.savedSearchDeletes).toHaveLength(2);
	});

	it('ignores a held follow-up saved-search list after a shared replacement and reloads on return to personal', async () => {
		const harness = setupInboxTest([testEmail()], ['read'], undefined, [], undefined, [
			{ id: 'ss1', name: 'First saved', query: 'is:unread', position: 0 },
			{ id: 'ss2', name: 'Second saved', query: 'from:sample@example.test', position: 1 },
		]);
		const { container } = await renderInbox();
		await screen.findByRole('button', { name: 'First saved' });
		const listCallsBeforeDelete = harness.savedSearchLists.length;
		const listResultsBeforeDelete = harness.savedSearchListResults.length;
		const listGate = Promise.withResolvers<void>();
		harness.queueSavedSearchList(listGate.promise);
		harness.queueSavedSearchDelete(Promise.resolve<SavedSearchDeleteReply>({ ok: true }));

		await fireEvent.click(savedDeleteButton('First saved'));
		await waitFor(() => expect(harness.savedSearchLists).toHaveLength(listCallsBeforeDelete + 1));
		await waitFor(() => expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted: true }]));
		mailbox('shared');
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));

		listGate.resolve();
		await waitFor(() => expect(harness.savedSearchListResults).toHaveLength(listResultsBeforeDelete + 1));
		await tick();
		expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Second saved' })).toBeNull();
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
		expect(harness.savedSearchLists).toHaveLength(listCallsBeforeDelete + 1);

		mailbox();
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toBeNull());
		expect(await screen.findByRole('button', { name: 'Second saved' })).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull();
		expect(harness.savedSearchLists).toHaveLength(listCallsBeforeDelete + 2);
		expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted: true }]);
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
	});

	it('ignores a held follow-up saved-search list after a genuine login-generation replacement', async () => {
		const harness = setupInboxTest([testEmail()], undefined, undefined, [], undefined, [
			{ id: 'ss1', name: 'First saved', query: 'is:unread', position: 0 },
			{ id: 'ss2', name: 'Second saved', query: 'from:sample@example.test', position: 1 },
		]);
		const { container } = await renderInbox();
		await screen.findByRole('button', { name: 'First saved' });
		const listCallsBeforeDelete = harness.savedSearchLists.length;
		const listResultsBeforeDelete = harness.savedSearchListResults.length;
		const listGate = Promise.withResolvers<void>();
		harness.queueSavedSearchList(listGate.promise);
		harness.queueSavedSearchDelete(Promise.resolve<SavedSearchDeleteReply>({ ok: true }));

		await fireEvent.click(savedDeleteButton('First saved'));
		await waitFor(() => expect(harness.savedSearchLists).toHaveLength(listCallsBeforeDelete + 1));
		await waitFor(() => expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted: true }]));

		endMailLogin();
		await waitFor(() => expect(screen.queryByRole('button', { name: 'Second saved' })).toBeNull());
		expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull();

		listGate.resolve();
		await waitFor(() => expect(harness.savedSearchListResults).toHaveLength(listResultsBeforeDelete + 1));
		await tick();
		expect(screen.queryByRole('button', { name: 'First saved' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Second saved' })).toBeNull();
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
		expect(harness.savedSearchLists).toHaveLength(listCallsBeforeDelete + 1);
		expect(harness.savedSearchDeletes).toHaveLength(1);
		expect(harness.savedSearchDeleteResults).toEqual([{ id: 'ss1', deleted: true }]);
	});

	it('does not load personal saved queries on the initial delegated route', async () => {
		const harness = setupInboxTest([testEmail()], ['read']);
		mailbox('shared');
		const { container } = await renderInbox();
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
		expect(await screen.findByText('Test Email')).toBeVisible();
		expect(harness.savedSearchLists).toHaveLength(0);
	});

	it('does not start a saved query read after unmount during mailbox discovery', async () => {
		const gate = Promise.withResolvers<void>();
		const harness = setupInboxTest([testEmail()]);
		harness.queueMailboxLoad(gate.promise);
		const reads = vi.spyOn(InboxStore.prototype, 'refreshMailboxes');
		try {
			const { unmount } = await renderInbox();
			await waitFor(() => expect(harness.mailboxRequests).toHaveLength(1));
			expect(reads).toHaveBeenCalledTimes(1);
			const pending = reads.mock.results[0]?.value;
			unmount();
			gate.resolve();
			await pending;
			await tick();
			expect(harness.savedSearchLists).toEqual([]);
		} finally {
			gate.resolve();
			reads.mockRestore();
		}
	});

	it('archives from the reading pane and restores the same message through undo', async () => {
		clearToasts();
		const harness = setupInboxTest([testEmail()]);
		await renderInbox();
		await fireEvent.click(await screen.findByText('Test Email'));
		const archive = document.querySelector('.sj-reading-pane__toolbar [aria-label="Archive"]') as HTMLButtonElement;
		expect(archive).toBeTruthy();
		await fireEvent.click(archive);
		await waitFor(() => expect(harness.emailSetRequests.length).toBeGreaterThan(0));
		harness.resolveEmailSet();
		await waitFor(() => expect(toasts.some((toast) => toast.message === 'Conversation archived')).toBe(true));

		const toast = toasts.find((item) => item.message === 'Conversation archived');
		expect(toast?.onAction).toBeTypeOf('function');
		harness.emailSetRequests.length = 0;
		const undo = toast!.onAction!();
		await waitFor(() => expect(harness.emailSetRequests.length).toBeGreaterThan(0));
		harness.resolveEmailSet();
		await undo;
		expect(Object.keys(harness.emailSetRequests[0].body.methodCalls.find((m: any[]) => m[0] === 'Email/set')[1].update)).toContain('e1');
	});

	it('links to deleted mail from personal Trash and withdraws the link in a shared mailbox', async () => {
		setupInboxTest([testEmail()], ['full_access']);
		await renderInbox();
		await screen.findByText('Test Email');
		const recovery = () => screen.queryByRole('link', { name: 'Recover deleted mail' });
		expect(recovery()).toBeNull();
		await fireEvent.click(screen.getByText('Trash'));
		await waitFor(() => expect(recovery()).toHaveAttribute('href', '/recover'));
		mailbox('shared');
		await waitFor(() => expect(document.body.textContent).toContain('shared@example.test'));
		expect(recovery()).toBeNull();
	});

	it('reading pane toolbar renders with action buttons after selection', async () => {
		const emails = [testEmail()];
		setupInboxTest(emails);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByText('Test Email')).toBeTruthy();
		});

		// Click the MailRow to select it
		await fireEvent.click(screen.getByText('Test Email'));

		// Reading pane toolbar should render action buttons
		await waitFor(() => {
			const toolbar = document.querySelector('.sj-reading-pane__toolbar');
			expect(toolbar).toBeTruthy();
			// Verify key action buttons exist
			const actions = within(toolbar as HTMLElement);
			for (const name of ['Archive', 'Star', 'Move to Trash']) {
				expect(actions.getByRole('button', { name })).toBeInTheDocument();
			}
			expect(actions.queryByRole('button', { name: 'Delete permanently' })).toBeNull();
		});
	});

	it('email selection opens reading pane without HTML measurement for plain text', async () => {
		const emails = [testEmail({ bodyText: 'Plain message body' })];
		setupInboxTest(emails);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByText('Test Email')).toBeTruthy();
		});

		// Click the email row to select it
		await fireEvent.click(screen.getByText('Test Email'));

		// Reading pane sender block should show the sender name. Scope to the
		// sender block to avoid matching the MailRow sender text.
		await waitFor(() => {
			const senderBlock = document.querySelector('.sj-reading-body__sender');
			expect(senderBlock).toBeTruthy();
			expect(senderBlock!.textContent).toContain('Sender');
			expect(document.querySelector('.sj-reading-body__text')).toHaveTextContent('Plain message body');
		});
		expect(document.querySelector('.sj-msg-card__measurer, .sj-reading-body__html-frame')).toBeNull();
	});

	// The ordinary personal receipt in jmap_email_submission.sql has no
	// pending action. A Sent copy and a staged ID cannot prove cancellability.
	it('does not offer Cancel for an immediate personal reply', async () => {
		clearToasts();
		const harness = setupInboxTest([testEmail({ keywords: { $seen: true } })], undefined, {
			accountId: '1', created: { 'sub-1': { id: 'sent-copy', emailId: 'stage', heldForApproval: false } },
		});
		const { container } = await renderInbox();
		await fireEvent.click(await screen.findByText('Test Email'));
		const input = container.querySelector<HTMLTextAreaElement>('.sj-reading-body__reply textarea')!;
		await fireEvent.input(input, { target: { value: 'Got it' } });
		expect(input).toHaveValue('Got it');
		await fireEvent.click(screen.getByRole('button', { name: /^Send$/ }));
		await waitFor(() => expect(harness.emailSetRequests).toHaveLength(1));
		harness.resolveEmailSet({ created: { 'reply-1': { id: 'stage' } } });
		await waitFor(() => expect(input).toHaveValue(''));
		expect(harness.emailSetRequests).toHaveLength(1);
		expect(harness.submissions).toEqual([{
			accountId: '1', create: { 'sub-1': expect.objectContaining({ emailId: 'stage' }) },
		}]);
		expect(harness.cancellations).toEqual([]);
		expect(toasts.some(item => item.actionLabel === 'Cancel' || /Sending in/.test(item.message))).toBe(false);
		expect(toasts.some(item => item.message === 'Message sent')).toBe(true);
	});

	it('inline reply send submits via EmailSubmission and shows a Sending/Cancel toast', async () => {
		const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2030-01-01T00:00:00Z'));
		onTestFinished(() => { clock.mockRestore(); });
		clearToasts();
		const harness = setupInboxTest([testEmail({ keywords: { $seen: true } })]);

		await renderInbox();
		await waitFor(() => expect(screen.getByText('Test Email')).toBeTruthy());
		await fireEvent.click(screen.getByText('Test Email'));
		await waitFor(() => expect(document.querySelector('.sj-reading-body__reply')).toBeTruthy());

		// Type a quick reply and click Send.
		const textarea = document.querySelector('.sj-reading-body__reply textarea') as HTMLTextAreaElement;
		expect(textarea).toBeTruthy();
		await fireEvent.input(textarea, { target: { value: 'Got it, thanks!' } });
		const sendBtn = screen.getByRole('button', { name: /^Send$/ });
		expect(sendBtn).toBeEnabled();
		await fireEvent.click(sendBtn);

		// The draft Email/set is the controlled promise — resolve it so the
		// submission step can proceed.
		await waitFor(() => expect(harness.emailSetRequests[0]?.body.methodCalls[0][1].create['reply-1']).toMatchObject({
			to: [{ email: 'sender@test.com' }], inReplyTo: 'e1',
		}));
		harness.resolveEmailSet({ created: { 'reply-1': { id: 'reply-1' } } });

		await waitFor(() => expect(toasts.some(item => item.message === 'Sending in 5s…')).toBe(true));
		const sendToast = toasts.find(item => item.actionLabel === 'Cancel');
		expect(sendToast?.durationMs).toBe(5000);
		expect(toasts.some(item => item.message === 'Reply opened in composer')).toBe(false);
		expect(harness.submissions).toEqual([{
			accountId: '1', create: { 'sub-1': expect.objectContaining({
				emailId: 'reply-1', onSendUndoWindowSeconds: 5, sendAt: '2030-01-01T00:00:05.000Z',
			}) },
		}]);
		await sendToast!.onAction!();
		await sendToast!.onAction!();
		expect(harness.cancellations).toEqual([{ accountId: '1', emailId: 'reply-1' }]);
		expect(toasts.some(item => item.variant === 'danger')).toBe(false);
	});

	it('preserves edits during inline submission and ignores Cancel after switching mailboxes', async () => {
		clearToasts();
		const harness = setupInboxTest([testEmail({ id: 'source', keywords: { $seen: true } })], ['full_access']);
		const { container } = await renderInbox();
		await fireEvent.click(await screen.findByText('Test Email'));
		const input = container.querySelector('.sj-reading-body__reply textarea') as HTMLTextAreaElement;
		await fireEvent.input(input, { target: { value: 'First reply' } });
		await fireEvent.keyDown(input, { key: 'Enter', ctrlKey: true });
		await waitFor(() => expect(harness.emailSetRequests).toHaveLength(1));
		const created = harness.emailSetRequests[0].body.methodCalls[0][1].create['reply-1'];
		expect(created.bodyValues.text.value).toBe('First reply');
		await fireEvent.input(input, { target: { value: 'Following up' } });
		harness.resolveEmailSet({ created: { 'reply-1': { id: 'stage' } } });
		await waitFor(() => expect(toasts.some((item) => item.actionLabel === 'Cancel')).toBe(true));
		expect(input.value).toBe('Following up');
		const cancel = toasts.find((item) => item.actionLabel === 'Cancel')!.onAction!;
		mailbox('shared');
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
		await cancel();
		expect(harness.cancellations).toEqual([]);
	});

	it.each([
		{ status: 'held', response: { created: { 'sub-1': { id: 'hold', heldForApproval: true } } }, copy: /Held for approval/, retained: '' },
		{ status: 'unconfirmed', response: { accountId: '1', created: { 'sub-1': {
			id: 'stage', emailId: 'stage', undoStatus: 'pending',
		} } }, copy: /The result is unconfirmed/, retained: 'Keep my reply' },
		{ status: 'refused', response: { notCreated: { 'sub-1': { type: 'overQuota', description: 'internal detail' } } }, copy: /Could not submit the reply/, retained: 'Keep my reply' },
	])('offers no Cancel action for a $status inline reply', async ({ status, response, copy, retained }) => {
		clearToasts();
		const harness = setupInboxTest([testEmail({ id: status, keywords: { $seen: true } })], undefined, response);
		const { container } = await renderInbox();
		await fireEvent.click(await screen.findByText('Test Email'));
		const input = container.querySelector('.sj-reading-body__reply textarea') as HTMLTextAreaElement;
		await fireEvent.input(input, { target: { value: 'Keep my reply' } });
		await fireEvent.click(screen.getByRole('button', { name: /^Send$/ }));
		await waitFor(() => expect(harness.emailSetRequests).toHaveLength(1));
		harness.resolveEmailSet({ created: { 'reply-1': { id: 'stage' } } });
		await waitFor(() => expect(toasts.some((item) => copy.test(item.message))).toBe(true));
		expect(input.value).toBe(retained);
		if (status === 'unconfirmed') {
			expect(screen.getByRole('button', { name: /^Send$/ })).toBeDisabled();
			expect(screen.getByRole('button', { name: 'Schedule send' })).toBeDisabled();
			expect(harness.emailSetRequests).toHaveLength(1);
			expect(harness.submissions).toHaveLength(1);
		}
		expect(toasts.some((item) => item.actionLabel === 'Cancel' || item.message.includes('internal detail'))).toBe(false);
		expect(harness.cancellations).toEqual([]);
	});

	it.each(['full_access', 'send_as'])('preserves the %s boundary for thread archive and Undo', async (grant) => {
		clearToasts();
		mailbox('shared');
		const messages = [testEmail(), testEmail({ id: 'e2', subject: 'Second' })];
		const harness = setupInboxTest(messages, [grant]);
		harness.threads.set('shared', [{ id: 't1', emailIds: ['e1', 'e2'] }]);
		await renderInbox();
		await waitFor(() => expect(document.body.textContent).toContain('shared@example.test'));
		const button = await screen.findByRole('button', { name: 'Archive thread' });
		await fireEvent.click(button);
		if (grant === 'send_as') {
			await tick();
			expect(harness.threadReads).toHaveLength(0);
			expect(harness.emailSetRequests).toHaveLength(0);
			expect(toasts.some((item) => item.message === 'Conversation archived')).toBe(false);
			return;
		}
		await waitFor(() => expect(harness.emailSetRequests).toHaveLength(1));
		expect(harness.threadReads).toEqual([{ accountId: 'shared', ids: ['t1'] }]);
		const args = () => harness.emailSetRequests.at(-1)!.body.methodCalls[0][1];
		expect(args().accountId).toBe('shared');
		expect(Object.keys(args().update).sort()).toEqual(['e1', 'e2']);
		expect(args().update).toEqual({ e1: { 'mailboxIds/mb1': null }, e2: { 'mailboxIds/mb1': null } });
		harness.resolveEmailSet({ updated: { e1: null, e2: null } });
		await waitFor(() => expect(toasts.some((item) => item.message === 'Conversation archived')).toBe(true));
		const undo = toasts.find((item) => item.message === 'Conversation archived')!.onAction!;
		const done = undo();
		await waitFor(() => expect(harness.emailSetRequests).toHaveLength(2));
		expect(args().accountId).toBe('shared');
		expect(args().update).toEqual({ e1: { 'mailboxIds/mb1': true }, e2: { 'mailboxIds/mb1': true } });
		harness.resolveEmailSet({ updated: { e1: null, e2: null } });
		await done;
		await undo();
		expect(harness.emailSetRequests).toHaveLength(2);
	});

	it('Flat tab renders one row per email; Threaded tab groups them', async () => {
		// Two messages in the same thread.
		const e1 = testEmail({ id: 'e1', subject: 'Thread root', threadId: 'tA' });
		const e2 = testEmail({ id: 'e2', subject: 'Thread reply', threadId: 'tA' });
		setupInboxTest([e1, e2]);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByText('Thread root')).toBeTruthy();
		});

		// Default (threaded): a multi-message thread collapses into a thread header,
		// so the reply subject is not directly visible as its own row.
		await waitFor(() => {
			expect(document.querySelector('.sj-msglist__thread-header')).toBeTruthy();
		});

		// Switch to Flat: both messages must render as individual rows, no thread header.
		const flatTab = screen.getByText('Flat');
		await fireEvent.click(flatTab);
		await waitFor(() => {
			expect(document.querySelector('.sj-msglist__thread-header')).toBeNull();
		});
		const rows = document.querySelectorAll('.sj-mailrow');
		expect(rows.length).toBe(2);

		// Switch back to Threaded: thread header returns.
		const threadedTab = screen.getByText('Threaded');
		await fireEvent.click(threadedTab);
		await waitFor(() => {
			expect(document.querySelector('.sj-msglist__thread-header')).toBeTruthy();
		});
	});

	it('snooze undo targets the snoozed email even though selection was cleared', async () => {
		clearToasts();
		const harness = setupInboxTest([testEmail()]);

		await renderInbox();
		await waitFor(() => {
			expect(screen.getByText('Test Email')).toBeTruthy();
		});

		// Open the reading pane.
		await fireEvent.click(screen.getByText('Test Email'));
		await waitFor(() => {
			expect(document.querySelector('.sj-reading-pane__toolbar')).toBeTruthy();
		});

		// Open the snooze picker and pick the first preset.
		const snoozeBtn = document.querySelector('[aria-label="Snooze"]') as HTMLButtonElement;
		expect(snoozeBtn).toBeTruthy();
		await fireEvent.click(snoozeBtn);
		await waitFor(() => {
			expect(document.querySelector('.sj-snooze')).toBeTruthy();
		});
		const preset = document.querySelector('.sj-snooze__item') as HTMLButtonElement;
		expect(preset).toBeTruthy();
		await fireEvent.click(preset);
		// Resolve the snooze write (Email/set with snoozeUntil).
		await waitFor(() => expect(harness.emailSetRequests.length).toBeGreaterThan(0));
		harness.resolveEmailSet();

		// An undoable toast should be registered (selectedEmail is now null).
		await waitFor(() => {
			expect(toasts.some((t) => t.message.startsWith('Snoozed until'))).toBe(true);
		});

		// Clear prior emailSet requests so we observe only the undo write.
		harness.emailSetRequests.length = 0;

		// Trigger the undo — this must NOT throw on a null selectedEmail, and the
		// emailSet must target the snoozed email's id.
		const undoToast = toasts.find((t) => t.message.startsWith('Snoozed until'));
		expect(undoToast?.onAction).toBeTypeOf('function');
		const undoPromise = undoToast!.onAction!();
		await waitFor(() => expect(harness.emailSetRequests.length).toBeGreaterThan(0));
		harness.resolveEmailSet();
		await undoPromise;

		const undoCall = harness.emailSetRequests[0].body;
		const emailSetMethod = undoCall.methodCalls.find((mc: string[]) => mc[0] === 'Email/set');
		expect(emailSetMethod).toBeTruthy();
		// The update map must be keyed by the snoozed email's id ('e1').
		expect(Object.keys(emailSetMethod[1].update ?? {})).toContain('e1');
	});
});

// #756. Exercise the real InboxPage, ReadingPane and dispatch pipeline. Stub
// only the network or the offline writer's public result at each boundary.
describe('Inbox action receipts and lifetimes', () => {
	beforeEach(() => {
		mailbox();
		resetStores();
		updateMailIdentity(inboxMember, true, false);
		clearToasts();
	});

	afterEach(() => {
		endMailLogin();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		clearToasts();
	});

	function deferred<T>() {
		let resolve!: (result: T) => void;
		const promise = new Promise<T>((done) => { resolve = done; });
		return { promise, resolve };
	}

	// Wait for the page's own dispatch calls, including negative outcomes.
	// The spy delegates to the production implementation without altering it.
	function observeActions() {
		const calls = vi.spyOn(EmailActionStore.prototype, 'dispatch');
		return async () => {
			expect(calls).toHaveBeenCalled();
			await Promise.allSettled(calls.mock.results.map((result) => result.value));
			await tick();
		};
	}

	async function inbox(id: string, mode: 'spam' | 'thread' | 'sent' | 'pair' | 'inbox' = 'inbox', grant?: string) {
		if (mode === 'spam') {
			// Spam has no fixed sidebar entry. Supply just the selected folder
			// through the public view resolver, leaving grants and actions live.
			const resolve = inboxModel.resolveViewMailbox;
			vi.spyOn(inboxModel, 'resolveViewMailbox').mockImplementation((view, boxes) =>
				view === 'inbox' ? boxes.find((box) => box.role === 'spam') ?? null : resolve(view, boxes));
		}
		if (grant) mailbox('shared');
		const messages = [testEmail({ id, keywords: { $seen: true } })];
		if (mode === 'thread' || mode === 'pair') {
			messages.push(testEmail({
				id: 'second', subject: 'Other message', threadId: mode === 'thread' ? 't1' : 't2', keywords: { $seen: true },
			}));
		}
		const harness = setupInboxTest(messages, [grant ?? 'full_access'], undefined, [
			{ id: 'other', name: 'Other' }, { id: 'sent', name: 'Sent', role: 'sent' }, { id: 'junk', name: 'Spam', role: 'spam' },
		]);
		if (mode === 'thread') harness.threads.set(grant ? 'shared' : '1', [{ id: 't1', emailIds: [id, 'second'] }]);
		const view = await renderInbox();
		if (grant) await waitFor(() => expect(view.container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
		if (mode === 'sent') {
			// The sidebar renders before folder discovery enables view changes.
			await screen.findByRole('button', { name: /message from .*Test Email/ });
			const sent = screen.getByRole('button', { name: 'Sent' });
			await fireEvent.click(sent);
			expect(sent).toHaveAttribute('aria-current', 'true');
		}
		return { ...harness, ...view };
	}

	async function open(subject = 'Test Email') {
		await fireEvent.click(await screen.findByRole('button', { name: new RegExp('message from .*' + subject) }));
		await screen.findByRole('heading', { name: subject });
	}

	// Force each Email/get to return its own object, as it does over the wire.
	async function openReadThread(schedule?: Pick<Email, 'flagDueAt' | 'flagReminderAt'>) {
		const messages: Email[] = [
			testEmail({ keywords: { $seen: true, $answered: true, $flagged: !!schedule }, ...schedule }),
			testEmail({
				id: 'second', subject: 'Earlier email', receivedAt: '2025-12-31T09:00:00Z', keywords: { $seen: true },
			}),
		];
		const harness = setupInboxTest(messages);
		harness.threads.set('1', [{ id: 't1', emailIds: ['e1', 'second'] }]);
		const copies = (ids: string[]) => messages.filter(email => ids.includes(email.id))
			.map(email => ({ ...email, keywords: { ...email.keywords } }));
		vi.spyOn(jmap, 'emailGetWithState').mockImplementation(async ids => ({ list: copies(ids), state: 's1' }));
		vi.spyOn(jmap, 'emailGet').mockImplementation(async ids => copies(ids));
		const threads = vi.spyOn(InboxStore.prototype, 'loadThread');
		const { container } = await renderInbox();
		const openThread = async () => {
			await fireEvent.click(await screen.findByRole('button', { name: 'Test Email 2' }));
			await open();
			await waitFor(() => expect(container.querySelectorAll('.sj-msg-card')).toHaveLength(2));
		};
		await openThread();
		const store = threads.mock.contexts[0] as InboxStore;
		const projections = () => [store.emails[0], store.selectedEmail, store.threadEmails.find(email => email.id === 'e1')];
		expect(new SvelteSet(projections()).size).toBe(3);
		const child = () => container.querySelector<HTMLElement>('[data-vkey="child:t1:e1"]')!;
		const toolbar = () => within(screen.getByRole('toolbar', { name: 'Message actions' }));
		const expectReadState = (read: boolean) => {
			const unread = String(!read);
			expect(container.querySelector('.sj-msglist__thread-header')).toHaveAttribute('data-unread', unread);
			expect(child().querySelector('.sj-mailrow__subject')).toHaveAttribute('data-unread', unread);
			expect(toolbar().getByRole('button', { name: read ? 'Mark unread' : 'Mark read' })).toBeInTheDocument();
			for (const copy of projections()) expect(copy?.keywords?.$seen).toBe(read);
		};
		child().querySelector<HTMLElement>('.sj-mailrow__subject')!.focus();
		return { container, messages, openThread, store, projections, child, toolbar, expectReadState };
	}

	const refusedEdit: writes.MailWriteResult = {
		kind: 'online', response: { notUpdated: { e1: { type: 'serverFail', description: 'Edit failed' } } },
	};
	const acceptedEdit: writes.MailWriteResult = { kind: 'online', response: { updated: { e1: null } } };

	it.each([
		{ queued: false, readFirst: false }, { queued: false, readFirst: true },
		{ queued: true, readFirst: false }, { queued: true, readFirst: true },
	])('keeps follow-up independent of rejected Mark unread (queued $queued, read first $readFirst)', async ({ queued, readFirst }) => {
		const view = await openReadThread();
		const read = deferred<writes.MailWriteResult>();
		const flag = deferred<writes.MailWriteResult>();
		const write = vi.spyOn(writes, 'emailSet').mockReturnValueOnce(read.promise).mockReturnValueOnce(flag.promise);
		const record = vi.spyOn(view.store, 'recordFlagChange');
		const counts = vi.spyOn(view.store, 'refreshMailboxes');
		await fireEvent.click(within(view.child()).getByRole('button', { name: 'Mark unread' }));
		await waitFor(() => expect(write).toHaveBeenCalledOnce());
		view.expectReadState(false);
		await fireEvent.click(view.toolbar().getByRole('button', { name: 'Flag for follow-up' }));
		const picker = within(screen.getByRole('dialog', { name: 'Follow up' }));
		await fireEvent.click(picker.getByRole('button', { name: 'Tomorrow' }));
		await waitFor(() => expect(write).toHaveBeenCalledTimes(2));
		expect(write.mock.calls[0][1]).toEqual({ e1: { keywords: { $seen: false } } });
		const patch = write.mock.calls[1][1]?.e1 as Partial<Email>;
		expect(patch.flagDueAt).toEqual(expect.any(String));
		expect(patch).toEqual({ keywords: { $flagged: true }, flagDueAt: patch.flagDueAt, flagReminderAt: patch.flagDueAt });

		const rejectRead = async () => {
			read.resolve(refusedEdit);
			await waitFor(() => expect(view.container.querySelector('.sj-inbox-error')).toHaveTextContent('Could not save the change'));
		};
		const finishFollowUp = async () => {
			if (!queued) {
				const saved = view.messages[0];
				view.messages[0] = { ...saved, ...patch, keywords: { ...saved.keywords, ...patch.keywords } };
			}
			flag.resolve(queued ? { kind: 'queued', operation: 'edit', offline: true } : acceptedEdit);
			const notice = queued ? 'Change queued on this device.' : 'Flagged — due ';
			await waitFor(() => expect(toasts.some(item => item.message.startsWith(notice))).toBe(true));
		};
		if (readFirst) await rejectRead();
		await finishFollowUp();
		if (!readFirst) await rejectRead();
		expect(record).toHaveBeenCalledTimes(queued ? 0 : 1);
		expect(counts).not.toHaveBeenCalled();
		const checkResult = () => {
			view.expectReadState(true);
			const chip = view.container.querySelector('.sj-reading-body__followup-chip');
			if (queued) expect(chip).toBeNull();
			else expect(chip).toHaveTextContent('Due');
			for (const copy of view.projections()) {
				expect(copy?.keywords).toEqual({ $seen: true, $answered: true, $flagged: !queued });
				expect(copy?.flagDueAt).toBe(queued ? undefined : patch.flagDueAt);
				expect(copy?.flagReminderAt).toBe(queued ? undefined : patch.flagReminderAt);
			}
		};
		checkResult();
		const previous = view.projections();
		const error = within(view.container.querySelector<HTMLElement>('.sj-inbox-error')!);
		await fireEvent.click(error.getByRole('button', { name: 'Retry' }));
		await view.openThread();
		view.projections().forEach((copy, index) => expect(copy).not.toBe(previous[index]));
		checkResult();
		expect(write).toHaveBeenCalledTimes(2);
	});

	it('restores the schedule after an unstar fails while the pane marks the message unread', async () => {
		const schedule = { flagDueAt: '2026-09-01T12:00:00Z', flagReminderAt: '2026-09-01T11:00:00Z' };
		const view = await openReadThread(schedule);
		const unstar = deferred<writes.MailWriteResult>();
		const dispatch = vi.spyOn(EmailActionStore.prototype, 'dispatch');
		const write = vi.spyOn(writes, 'emailSet').mockReturnValueOnce(unstar.promise).mockResolvedValueOnce(acceptedEdit);
		await fireEvent.click(within(view.child()).getByRole('button', { name: 'Unstar' }));
		await waitFor(() => expect(write).toHaveBeenCalledOnce());
		expect(view.container.querySelector('.sj-reading-body__followup-chip')).toBeNull();
		await fireEvent.click(view.toolbar().getByRole('button', { name: 'Mark unread' }));
		await waitFor(() => expect(write).toHaveBeenCalledTimes(2));
		expect(write.mock.calls[1][1]).toEqual({ e1: { keywords: { $seen: false } } });
		await dispatch.mock.results[1].value;
		await tick();
		unstar.resolve(refusedEdit);
		await waitFor(() => expect(view.container.querySelector('.sj-inbox-error')).toHaveTextContent('Could not save the change'));
		view.expectReadState(false);
		for (const copy of view.projections()) {
			expect(copy).toMatchObject({ ...schedule, keywords: { $flagged: true, $seen: false, $answered: true } });
		}
		expect(view.container.querySelector('.sj-reading-body__followup-chip')).toHaveTextContent('Due');
	});

	async function reply(text: string) {
		await open();
		const input = document.querySelector('.sj-reading-body__reply textarea') as HTMLTextAreaElement;
		await fireEvent.input(input, { target: { value: text } });
		await fireEvent.click(screen.getByRole('button', { name: /^Send$/ }));
		return input;
	}

	// Undo-send is measured from submission. Hover or keyboard focus can
	// pause toast dismissal, but cannot extend the server deadline.
	it.each([1750, 5000])('limits inline Cancel after a %i ms submission delay', async elapsed => {
		const view = await inbox('delayed');
		const now = Date.parse('2030-01-01T00:00:00Z');
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
		const pending = deferred<writes.MailWriteResult>();
		const submit = vi.spyOn(writes, 'emailSubmissionSet').mockReturnValueOnce(pending.promise);
		const input = await reply('Got it');
		await waitFor(() => expect(view.emailSetRequests).toHaveLength(1));
		view.resolveEmailSet({ created: { 'reply-1': { id: 'stage' } } });
		await waitFor(() => expect(submit).toHaveBeenCalledOnce());
		expect(submit.mock.calls[0][0]['sub-1']).toMatchObject({
			emailId: 'stage', sendAt: '2030-01-01T00:00:05.000Z', onSendUndoWindowSeconds: 5,
		});
		clock.mockReturnValue(now + elapsed);
		const receipt = { id: 'stage', emailId: 'stage', undoStatus: 'pending', sendAt: '2030-01-01T00:00:05Z' };
		pending.resolve({ kind: 'online', response: { accountId: '1', created: { 'sub-1': receipt } } });
		await waitFor(() => expect(input).toHaveValue(''));
		if (elapsed === 5000) {
			expect(toasts.some(item => item.message === 'Message sent')).toBe(true);
			expect(toasts.some(item => item.actionLabel === 'Cancel')).toBe(false);
		} else {
			const cancel = await screen.findByRole('button', { name: 'Cancel' });
			expect(toasts.find(item => item.actionLabel === 'Cancel')).toMatchObject({
				message: 'Sending in 4s…', durationMs: 3250,
			});
			await fireEvent.focusIn(cancel);
			clock.mockReturnValue(now + 5000);
			await fireEvent.click(cancel);
			expect(await screen.findByText('Could not cancel the message. Check its status.')).toBeVisible();
		}
		expect(view.cancellations).toEqual([]);
		expect(submit).toHaveBeenCalledOnce();
	});

	it.each(['refused', 'failed', 'mailbox change'])('reports an inline Cancel outcome only in its mailbox (%s)', async outcome => {
		const view = await inbox('cancel');
		vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2030-01-01T00:00:00Z'));
		const pending = Promise.withResolvers<{ cancelled: boolean; messageId: string }>();
		const request = vi.spyOn(jmap, 'emailSubmissionCancel').mockReturnValueOnce(pending.promise);
		await reply('Got it');
		await waitFor(() => expect(view.emailSetRequests).toHaveLength(1));
		view.resolveEmailSet({ created: { 'reply-1': { id: 'stage' } } });
		await waitFor(() => expect(toasts.some(item => item.actionLabel === 'Cancel')).toBe(true));
		const cancel = toasts.find(item => item.actionLabel === 'Cancel')!.onAction!;
		const done = cancel();
		await cancel();
		expect(request).toHaveBeenCalledOnce();
		expect(request).toHaveBeenCalledWith('stage', '1');
		if (outcome === 'mailbox change') {
			mailbox('shared');
			await waitFor(() => expect(view.container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
		}
		if (outcome === 'failed') pending.reject(new Error('private detail'));
		else pending.resolve({ cancelled: false, messageId: 'stage' });
		await done;
		expect(toasts.some(item => item.message === 'Could not cancel the message. Check its status.'))
			.toBe(outcome !== 'mailbox change');
		expect(toasts.some(item => item.message.includes('private detail'))).toBe(false);
		expect(view.emailSetRequests).toHaveLength(1);
		expect(view.submissions).toHaveLength(1);
	});

	it('keeps Cancel bound to an accepted reply after selecting another message in the same mailbox', async () => {
		const view = await inbox('accepted', 'pair');
		await reply('Send this');
		await waitFor(() => expect(view.emailSetRequests).toHaveLength(1));
		view.resolveEmailSet({ created: { 'reply-1': { id: 'first-reply' } } });
		await waitFor(() => expect(toasts.some((item) => item.actionLabel === 'Cancel')).toBe(true));
		const cancel = toasts.find((item) => item.actionLabel === 'Cancel')!.onAction!;
		await open('Other message');
		await cancel();
		await cancel();
		expect(view.cancellations).toEqual([{ accountId: '1', emailId: 'first-reply' }]);
	});

	it.each(['before submission', 'refused', 'unknown'])('closes and reopens the same reply across %s', async (phase) => {
		await inbox('reopen-' + phase);
		const settled = observeActions();
		const wait = deferred<writes.MailWriteResult>();
		const draft = { kind: 'online' as const, response: { created: { 'reply-1': { id: 'stage' } } } };
		const create = vi.spyOn(writes, 'emailSet').mockReturnValueOnce(phase === 'before submission' ? wait.promise : Promise.resolve(draft));
		const submit = vi.spyOn(writes, 'emailSubmissionSet').mockReturnValueOnce(wait.promise);
		await reply('old reply');
		await waitFor(() => expect(phase === 'before submission' ? create : submit).toHaveBeenCalledOnce());
		await fireEvent.click(screen.getByRole('button', { name: /^Back$/ }));
		await open();
		const input = document.querySelector('.sj-reading-body__reply textarea') as HTMLTextAreaElement;
		expect(input.value).toBe('');
		await fireEvent.input(input, { target: { value: 'new reply' } });
		const send = screen.getByRole('button', { name: /^Send$/ });
		const schedule = screen.getByRole('button', { name: 'Schedule send' });
		expect(send).toBeDisabled();
		expect(schedule).toBeDisabled();
		if (phase === 'before submission') wait.resolve(draft);
		else if (phase === 'unknown') wait.resolve({ kind: 'unknown' });
		else wait.resolve({ kind: 'online', response: {
			notCreated: { 'sub-1': { type: 'overQuota', description: 'private detail' } },
		} });
		await settled();
		expect(submit).toHaveBeenCalledTimes(phase === 'before submission' ? 0 : 1);
		expect(input.value).toBe('new reply');
		expect(toasts.some((item) => item.actionLabel === 'Cancel' || item.message.includes('private detail'))).toBe(false);
		for (const button of [send, schedule]) {
			if (phase === 'unknown') expect(button).toBeDisabled();
			else await waitFor(() => expect(button).toBeEnabled());
		}
	});

	it.each([
		{ phase: 'draft', outcome: { kind: 'queued', offline: true, operation: 'create' }, notice: 'Draft queued on this device. Sending has not started.' },
		{ phase: 'submission', outcome: { kind: 'queued', offline: true, operation: 'submission' }, notice: 'Message queued on this device. Delivery is pending.' },
		{ phase: 'browser', outcome: { offline: true }, notice: 'This action is unavailable offline.' },
		{ phase: 'uncertain', outcome: { kind: 'unknown' }, notice: 'The result is unconfirmed. Check the mailbox before trying again.' },
	] as const)('reports the $phase inline outcome without a sent or Cancel notice', async ({ phase, outcome, notice }) => {
		await inbox('reply-' + phase);
		const submitted = phase === 'submission' || phase === 'uncertain';
		vi.spyOn(writes, 'emailSet').mockResolvedValueOnce(submitted
			? { kind: 'online', response: { created: { 'reply-1': { id: 'created' } } } } : outcome);
		const submit = vi.spyOn(writes, 'emailSubmissionSet').mockResolvedValueOnce(outcome);
		const input = await reply('Typed reply');
		await waitFor(() => expect(toasts.some((item) => item.message === notice)).toBe(true));
		expect(submit).toHaveBeenCalledTimes(submitted ? 1 : 0);
		expect(input.value).toBe(phase === 'submission' ? '' : 'Typed reply');
		expect(toasts.some((item) => item.actionLabel === 'Cancel' || /Sending in/.test(item.message))).toBe(false);
	});

	const edits = [
		{ state: 'queued', result: { kind: 'queued', offline: true, operation: 'edit' }, message: 'Change queued on this device.' },
		{ state: 'browser', result: { offline: true }, message: 'This action is unavailable offline.' },
		{ state: 'unknown', result: { kind: 'unknown' }, message: 'The result is unconfirmed. Check the mailbox before trying again.' },
	] as const;
	const trashButton = () => within(screen.getByRole('toolbar', { name: 'Message actions' }))
		.getByRole('button', { name: 'Move to Trash' });

	it.each(['read', 'send_as', 'send_on_behalf', 'unresolved'])(
		'shared %s cannot move to Trash by button or shortcut without a write grant',
		async (grant) => {
			if (grant === 'unresolved') {
				mailbox('shared');
				setupInboxTest([testEmail({ keywords: { $seen: true } })]);
				await renderInbox();
			} else {
				await inbox('limited', 'inbox', grant);
			}
			await open();
			const dispatch = vi.spyOn(EmailActionStore.prototype, 'dispatch');
			const write = vi.spyOn(writes, 'emailSet');
			await fireEvent.click(trashButton());
			expect(document.querySelector('.sj-inbox-error')).toHaveTextContent('Read only');
			await fireEvent.keyDown(document.body, { key: '#' });
			await tick();
			expect(dispatch).not.toHaveBeenCalled();
			expect(write).not.toHaveBeenCalled();
			expect(screen.getByRole('heading', { name: 'Test Email' })).toBeInTheDocument();
			expect(screen.queryByText('You no longer have access to this mailbox')).toBeNull();
			expect(toasts).toHaveLength(0);
		},
	);

	it.each([false, true])('requires an explicit send grant to offer a shared read receipt (send_as = %s)', async sendAs => {
		mailbox('shared');
		const { mockFetch } = setupInboxTest(
			[testEmail({ keywords: { $seen: true }, readReceiptRequested: true })],
			sendAs ? ['full_access', 'send_as'] : ['full_access'],
		);
		const { container } = await renderInbox();
		await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('Full access'));
		await open();
		await tick();
		const receipts = () => mockFetch.mock.calls.filter(([input]) => String(input).includes('/auth/me/read-receipt'));
		if (sendAs) {
			const prompt = await screen.findByRole('region', { name: 'Send a read receipt?' });
			expect(prompt).toBeVisible();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Send' }));
			await waitFor(() => expect(receipts()).toHaveLength(1));
		} else {
			expect(screen.queryByRole('region', { name: 'Send a read receipt?' })).toBeNull();
			expect(receipts()).toHaveLength(0);
		}
	});

	it.each(['send_as', 'send_on_behalf', 'full_access'])('opens the full composer for a %s reply draft', async grant => {
		const { container } = await inbox('delegated-reply', 'inbox', grant);
		const strip = container.querySelector('.sj-inbox__shared-strip');
		if (grant === 'full_access') {
			expect(strip).toHaveTextContent('Full access');
			expect(strip).not.toHaveTextContent(/Can send/);
		} else {
			expect(strip).toHaveTextContent(grant === 'send_as' ? 'Can send as' : 'Can send on behalf');
		}
		await open();
		expect(document.querySelector('.sj-reading-body__reply textarea')).toBeNull();
		expect(screen.getByRole('button', { name: 'Reply' })).toBeEnabled();
	});

	it('moves the selected message only in its full-access shared mailbox', async () => {
		await inbox('sharedMove', 'inbox', 'full_access');
		await open();
		const write = vi.spyOn(writes, 'emailSet').mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'shared', updated: { sharedMove: null } },
		});
		await fireEvent.keyDown(document.body, { key: '#' });
		await waitFor(() => expect(toasts.some((t) =>
			t.message === 'Conversation moved to Trash' && t.actionLabel === 'Undo')).toBe(true));
		expect(write).toHaveBeenCalledTimes(1);
		expect(write.mock.calls[0].slice(0, 4)).toEqual([null, { sharedMove: { mailboxIds: { mb2: true } } }, null, 'shared']);
	});

	it.each(edits)('trash displays $state without claiming success', async ({ state, result, message }) => {
		const { container } = await inbox('trash-' + state);
		await open();
		const write = vi.spyOn(writes, 'emailSet').mockResolvedValueOnce(result);
		await fireEvent.click(trashButton());
		await waitFor(() => expect(write).toHaveBeenCalledOnce());
		if (state === 'queued') await waitFor(() => expect(toasts.some((t) => t.message === message)).toBe(true));
		else await waitFor(() => expect(container.querySelector('.sj-inbox-error')).toHaveTextContent(message));
		expect(toasts.some((t) => t.actionLabel === 'Undo' || t.message === 'Conversation moved to Trash')).toBe(false);
		expect(screen.getByRole('heading', { name: 'Test Email' })).toBeInTheDocument();
	});

	it.each(['forbidden', 'accountNotFound'] as const)('shared full access Trash confirmed %s shows only access removal', async (reason) => {
		const { container } = await inbox('shared-trash-' + reason, 'inbox', 'full_access');
		await open();
		const write = vi.spyOn(writes, 'emailSet').mockRejectedValueOnce(new jmap.JmapMethodError(reason, 'private detail'));
		await fireEvent.click(trashButton());
		await screen.findByText('You no longer have access to this mailbox');
		expect(write.mock.calls[0][3]).toBe('shared');
		expect(container.querySelector('.sj-inbox-error')).toBeNull();
		expect(container.textContent).not.toContain('private detail');
	});

	it.each(['membership', 'receipt'])('thread refuses incomplete %s without offering Undo', async missing => {
		const view = await inbox('first', 'thread');
		if (missing === 'membership') view.threads.set('1', [{ id: 't1', emailIds: ['first'] }]);
		const settled = observeActions();
		const write = vi.spyOn(writes, 'emailSet').mockResolvedValueOnce({
			kind: 'online', response: { accountId: '1', updated: { first: null } },
		});
		await fireEvent.click(await screen.findByRole('button', { name: 'Archive thread' }));
		await settled();
		expect(view.threadReads).toEqual([{ accountId: '1', ids: ['t1'] }]);
		expect(write).toHaveBeenCalledTimes(missing === 'membership' ? 0 : 1);
		expect(view.container.querySelector('.sj-inbox-error')).toHaveTextContent('The result is unconfirmed.');
		expect(toasts.some(item => item.actionLabel === 'Undo' || item.message === 'Conversation archived')).toBe(false);
	});

	for (const mode of ['thread', 'spam'] as const) {
		it.each(edits)(mode + ' displays $state without claiming success', async ({ state, result, message }) => {
			const { container } = await inbox(mode + '-' + state, mode);
			if (mode === 'spam') await open();
			const write = vi.spyOn(writes, 'emailSet').mockResolvedValueOnce(result);
			await fireEvent.click(await screen.findByRole('button', { name: mode === 'spam' ? 'Not Spam' : 'Archive thread' }));
			await waitFor(() => expect(write).toHaveBeenCalledOnce());
			if (state === 'queued') await waitFor(() => expect(toasts.some((t) => t.message === message)).toBe(true));
			else await waitFor(() => expect(container.querySelector('.sj-inbox-error')).toHaveTextContent(message));
			expect(toasts.some((t) => t.actionLabel === 'Undo' || t.message === 'Conversation archived')).toBe(false);
		});

		it(mode + ' shows only the shared access removal on a confirmed denial', async () => {
			const { container } = await inbox('shared-' + mode, mode, 'full_access');
			if (mode === 'spam') await open();
			const write = vi.spyOn(writes, 'emailSet').mockRejectedValueOnce(new jmap.JmapMethodError('forbidden', 'private detail'));
			await fireEvent.click(await screen.findByRole('button', { name: mode === 'spam' ? 'Not Spam' : 'Archive thread' }));
			await screen.findByText('You no longer have access to this mailbox');
			expect(write.mock.calls[0][3]).toBe('shared');
			expect(container.querySelector('.sj-inbox-error')).toBeNull();
			expect(container.textContent).not.toContain('private detail');
		});
	}

	for (const action of ['focus', 'spam'] as const) {
		async function pendingMove() {
			const view = await inbox('moving', action === 'spam' ? 'spam' : 'inbox');
			if (action === 'spam') await open();
			const settled = observeActions();
			const wait = deferred<void>();
			const move = action === 'focus'
				? vi.spyOn(jmap, 'setMessageFocus').mockReturnValueOnce(wait.promise)
				: vi.spyOn(writes, 'emailSet').mockImplementationOnce(async () => {
					await wait.promise;
					return { kind: 'online' as const, response: { updated: { moving: null } } };
				});
			const button = await screen.findByRole('button', { name: action === 'focus' ? 'Move to Other' : 'Not Spam' });
			await fireEvent.click(button);
			await waitFor(() => expect(move).toHaveBeenCalledOnce());
			return { ...view, button, move, finish: async () => { wait.resolve(); await settled(); } };
		}

		it(action + ' ignores duplicate activation without an error banner', async () => {
			const { container, button, move, finish } = await pendingMove();
			await fireEvent.click(button);
			await tick();
			const error = container.querySelector('.sj-inbox-error')?.textContent;
			await finish();
			expect(move).toHaveBeenCalledOnce();
			expect(error).toBeUndefined();
			expect(container.querySelector('.sj-inbox-error')).toBeNull();
			if (action === 'focus') expect(toasts.filter((item) => item.message === 'Moved to Other')).toHaveLength(1);
		});

		it(action + ' suppresses stale completion after a mailbox switch', async () => {
			const { container, finish } = await pendingMove();
			mailbox('shared');
			await waitFor(() => expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('shared@example.test'));
			await finish();
			expect(container.querySelector('.sj-inbox-error')).toBeNull();
			expect(toasts.some((item) => item.message.startsWith('Moved to'))).toBe(false);
		});

		it(action + ' does not reload or publish after the inbox has unmounted', async () => {
			const { unmount, mockFetch, finish } = await pendingMove();
			unmount();
			mockFetch.mockClear();
			await finish();
			expect(mockFetch.mock.calls.some(([, init]) => String(init?.body).includes('Email/query'))).toBe(false);
			expect(toasts.some((item) => item.message.startsWith('Moved to'))).toBe(false);
		});

		it(action + ' honors the shared mutation grant even when the user can send', async () => {
			const { container } = await inbox('read-only', action === 'spam' ? 'spam' : 'inbox', 'send_as');
			if (action === 'spam') await open();
			const move = vi.spyOn(jmap, 'setMessageFocus');
			const edit = vi.spyOn(writes, 'emailSet');
			const button = await screen.findByRole('button', { name: action === 'focus' ? 'Mark unread' : 'Not Spam' });
			// Focus is personal-only. Exercise the shared row's mutation guard as well.
			expect(container.querySelector('.sj-inbox__shared-strip')).toHaveTextContent('Can send as');
			expect(screen.queryByRole('button', { name: /^Move to (Other|Focused)$/ })).toBeNull();
			await fireEvent.click(button);
			expect(container.querySelector('.sj-inbox-error')).toHaveTextContent('Read only');
			expect(move).not.toHaveBeenCalled();
			expect(edit).not.toHaveBeenCalled();
			expect(toasts.some((item) => item.message.startsWith('Moved to'))).toBe(false);
		});
	}

	it('reports an offline Focus change without exposing the raw failure or a success notification', async () => {
		const { container } = await inbox('no-link');
		vi.spyOn(jmap, 'setMessageFocus').mockRejectedValueOnce(new Error('internal transport detail'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Move to Other' }));
		await waitFor(() => expect(container.querySelector('.sj-inbox-error')).toHaveTextContent('Could not save the change.'));
		expect(container.textContent).not.toContain('internal transport detail');
		expect(toasts.some((item) => item.message.startsWith('Moved to'))).toBe(false);
	});

	it('does not announce failed Recall for a duplicate activation while the first is pending', async () => {
		const { mockFetch } = await inbox('recall', 'sent');
		await open();
		const settled = observeActions();
		const pending = deferred<Response>();
		const recall = vi.fn(() => pending.promise);
		vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) =>
			String(input).endsWith('/recall') ? recall() : mockFetch(input, init));
		const button = await screen.findByRole('button', { name: 'Recall' });
		await fireEvent.click(button);
		await waitFor(() => expect(recall).toHaveBeenCalledOnce());
		await fireEvent.click(button);
		pending.resolve(new Response(JSON.stringify({ recalled_count: 1 }), { status: 200 }));
		await settled();
		expect(recall).toHaveBeenCalledTimes(1);
		expect(toasts.some((item) => item.message === 'Recalled from 1 mailbox(es).')).toBe(true);
		expect(toasts.some((item) => item.message === 'Could not recall this message.')).toBe(false);
	});
});
