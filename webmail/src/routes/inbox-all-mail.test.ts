import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { page } from '$app/stores';
import { clearToasts, toasts } from '$lib/components/ui';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import { InboxStore } from '$lib/stores/inboxStore.svelte';
import { loadSession, resetJmapAuthContext } from '$lib/jmap/client';
import * as mailWrites from '$lib/jmap/offline-client';
import { endMailLogin, personalLease, updateMailIdentity } from '$lib/offline/personalSession';
import { offline } from '$lib/offline/state.svelte';
import { BRIDGE_VERSION } from '$lib/native/types';
import { getWebmailSyncCoordinator, resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import { resetStores } from '$lib/test-utils';
import type { Email, JmapSession, Mailbox } from '$lib/types/jmap';
import InboxPage from './inbox/+page.svelte';

vi.hoisted(() => {
	if (!window.matchMedia) vi.stubGlobal('matchMedia', () => new EventTarget());
});

vi.mock('$app/stores', async (original) => {
	const { writable } = await import('svelte/store');
	return {
		...await original<typeof import('$app/stores')>(),
		page: writable({ url: new URL('/inbox', location.origin) }),
	};
});

function navigate(search = '') {
	const route = page as unknown as { set(value: { url: URL }): void };
	route.set({ url: new URL('/inbox' + search, location.origin) });
}

const member = {
	email: 'reader@example.test', userId: 7, accountType: 'member', isAdmin: false, hasMailbox: true,
} as const;
const mail = 'urn:ietf:params:jmap:mail';
const session: JmapSession = {
	apiUrl: location.origin + '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '',
	username: member.email, state: 's1', primaryAccounts: { [mail]: '200' },
	accounts: {
		'3': {
			name: 'team@example.test', isPersonal: false, isReadOnly: true,
			accountCapabilities: { 'urn:setjoin:params:jmap:mail': { delegateGrants: ['read'] } },
		},
		'200': { name: member.email, isPersonal: true, accountCapabilities: { [mail]: {} } },
	},
	capabilities: { 'urn:ietf:params:jmap:core': {}, [mail]: {} },
	effectiveCapabilities: { apps: { mail: true }, features: {} },
};

const folders: Mailbox[] = [
	{ id: '11', name: 'Inbox', role: 'inbox' },
	{ id: '12', name: 'Trash', role: 'trash' },
	{ id: '13', name: 'Finance', totalEmails: 3 },
	{ id: '14', name: 'Sent', role: 'sent' },
	{ id: '15', name: 'Spam', role: 'spam' },
	{ id: '16', name: 'Projects' },
	// A normal user label whose name matches a server-derived role. The server
	// maps tags.tag_type='user' to mayRename/mayDelete; role alone is name-based.
	{ id: '17', name: 'Archive', role: 'archive', myRights: { mayRename: true, mayDelete: true } },
	{ id: '18', name: 'Quarantined' },
];

function message(id: number, subject: string, ...tags: string[]): Email {
	return {
		id: String(id), threadId: String(id), subject,
		mailboxIds: Object.fromEntries(tags.map(tag => [tag, true])),
		keywords: {}, receivedAt: new Date(Date.UTC(2026, 0, 1, 0, id)).toISOString(),
		from: [{ name: 'Desk', email: 'desk@example.test' }],
	};
}

// Independent wire fixtures. The server owns membership, ordering and the total.
const archivedVisible = [
	message(104, 'Harbor archive', '17'), message(103, 'Harbor labels', '13', '16', '17'),
];
// Quarantine clears the location tag and adds the Quarantined system tag, so a
// bare `inArchive` (no location-group tag) matches it; All Mail excludes it.
const quarantine = message(107, 'Harbor quarantine', '18');
const archived = [...archivedVisible, quarantine];
const allMail = [
	...archivedVisible, message(102, 'Inbox control', '11'),
	...Array.from({ length: 49 }, (_, i) => message(101 - i, 'Harbor sent ' + i, '14')),
];
const unfiltered = [
	message(106, 'Harbor trash', '12', '13', '17'),
	message(105, 'Harbor spam', '15', '13', '17'), ...allMail, quarantine,
];
const delegated = [message(301, 'Team letter', '31')];

interface Args {
	accountId: string;
	filter?: { inAllMail?: boolean; inArchive?: boolean; inMailbox?: string; text?: string };
	position?: number;
	limit?: number;
	ids?: string[];
	emailId?: string;
	emailIds?: string[];
}

function gateway(scheduledId?: string) {
	let discoveries = 0;
	let emailSignal: AbortSignal | null | undefined;
	const calls: { method: string; args: Args }[] = [];
	const requests = (method: string) => calls.filter(call => call.method === method).map(call => call.args);
	const faults = { nextQuery: '', vanished: '', refuseCancellation: false };
	let pause: { method: string; until: Promise<void> } | undefined;
	function hold(method: string) {
		let resume!: () => void;
		const until = new Promise<void>(resolve => { resume = resolve; });
		pause = { method, until };
		return resume;
	}

	async function reply([method, args, call]: [string, Args, string]) {
		const { accountId, ids = [], emailIds = [], position = 0, limit = 20, filter = {} } = args;
		const rows = accountId === '3' ? delegated : unfiltered;
		calls.push({ method, args });
		if (pause?.method === method) {
			const waiting = pause;
			pause = undefined;
			await waiting.until;
		}
		switch (method) {
			case 'Mailbox/query': {
				const ids = accountId === '3' ? ['31'] : folders.map(folder => folder.id);
				return [method, { accountId, ids, total: ids.length, position, state: '1' }, call];
			}
			case 'Mailbox/get':
				return [method, {
					accountId, state: '1', list: accountId === '3' ? [{ id: '31', role: 'inbox', name: 'Inbox' }] : folders,
				}, call];
			case 'SavedSearch/list':
				return [method, { accountId, list: [
					{ id: '8', name: 'Saved harbor', query: 'label:Finance Harbor', position: 0 },
				] }, call];
			case 'Email/query': {
				const failure = faults.nextQuery;
				faults.nextQuery = '';
				if (failure === 'unavailable') return ['error', { type: 'serverFail' }, call];
				if (failure === 'missing') return [method, { accountId, total: 0, position }, call];
				let scope = rows;
				if (accountId === '200' && filter.inAllMail) scope = scope.filter(row => allMail.includes(row));
				if (accountId === '200' && filter.inArchive) scope = scope.filter(row => archived.includes(row));
				const matches = scope.filter(row =>
					(!filter.inMailbox || row.mailboxIds[filter.inMailbox]) &&
					(!filter.text || row.subject?.includes(filter.text)));
				return [method, {
					accountId: failure === 'account' ? '3' : accountId,
					position, total: matches.length, queryState: '1',
					ids: matches.slice(position, position + limit).map(row => row.id),
				}, failure === 'call' ? 'another' : call];
			}
			case 'EmailSubmission/query':
				return [method, { accountId, ids: scheduledId ? ['sub'] : [], total: scheduledId ? 1 : 0, position }, call];
			case 'EmailSubmission/get':
				return [method, { accountId, list: ids.map(id => ({ id, emailId: scheduledId, sendAt: '2030-01-01T12:00:00Z' })) }, call];
			case 'EmailSubmission/cancel': {
				const cancelled = !faults.refuseCancellation && scheduledId !== undefined && scheduledId === args.emailId;
				if (cancelled) scheduledId = undefined;
				return [method, { accountId, messageId: args.emailId, cancelled }, call];
			}
			case 'Email/get': {
				const list = rows.filter(row => ids.includes(row.id) && row.id !== faults.vanished).reverse();
				const notFound = ids.filter(id => !list.some(row => row.id === id));
				return [method, { accountId, list, notFound, state: '1' }, call];
			}
			case 'SearchSnippet/get':
				return [method, {
					accountId, list: emailIds.map(emailId => ({
						emailId, subject: rows.find(row => row.id === emailId)?.subject ?? '', preview: filter.text ?? '',
					})),
				}, call];
			default:
				return [method, { accountId, list: [] }, call];
		}
	}

	vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = new URL(input instanceof Request ? input.url : String(input), location.origin);
		if (url.pathname === '/.well-known/jmap') { discoveries++; return Response.json(session); }
		if (scheduledId && url.pathname === '/api/user/vip-senders') return Response.json({ senders: ['vip@example.test'] });
		if (url.pathname !== '/jmap') return Response.json({});
		const body = JSON.parse(String(init?.body)) as { methodCalls: [string, Args, string][] };
		if (body.methodCalls.some(([method]) => method === 'Email/get')) emailSignal = init?.signal;
		return Response.json({ methodResponses: await Promise.all(body.methodCalls.map(reply)) });
	});
	return { requests, faults, hold, emailSignal: () => emailSignal, discoveries: () => discoveries };
}

beforeEach(() => {
	vi.stubGlobal('fetch', async () => { throw new Error('Unexpected request before fixture setup'); });
	resetStores();
	resetJmapAuthContext();
	updateMailIdentity(member, true, false);
	user.set(member);
	authenticated.set(true);
	authInitializing.set(false);
	jmapSession.set(session);
	offline.setWorkOffline(false);
	vi.stubGlobal('innerWidth', 1440);
	navigate();
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	resetWebmailSyncRuntimeForTests();
	offline.setWorkOffline(false);
	endMailLogin();
	resetJmapAuthContext();
	resetStores();
	vi.unstubAllGlobals();
});

async function search(value: string) {
	const input = screen.getByPlaceholderText(/Search mail/);
	await fireEvent.input(input, { target: { value } });
	await fireEvent.keyDown(input, { key: 'Enter' });
}

function expectNoEmptyResult() {
	expect(screen.queryByText(/Nothing here|No messages found|No matches\./)).not.toBeInTheDocument();
}

async function personalList() {
	await loadSession();
	const store = new InboxStore();
	await store.refreshMailboxes();
	store.view = 'all';
	return store;
}

// Use the mounted view for navigation and rendered counts. Browser layout and
// pointer hit targets are checked separately at real breakpoints.
function admitCache() {
	const lease = { origin: location.origin, userId: 7, mailboxId: '200', isCurrent: () => true };
	vi.spyOn(personalLease, 'subscribe').mockImplementation(run => {
		run(lease);
		return () => {};
	});
	vi.spyOn(offline, 'controlsActive', 'get').mockReturnValue(true);
	const db = {
		exec: vi.fn(async () => 1),
		query: vi.fn(async () => [{ value: '11', id: '102', received_at: 500, subject: 'Local copy' }]),
	};
	vi.stubGlobal('setjoinNative', { version: BRIDGE_VERSION, capabilities: ['mailDb'], db });
	return db;
}

describe('personal Inbox with an admitted cache', () => {
	it('withdraws personal cache before the first shared mailbox finishes loading', async () => {
		const api = gateway();
		admitCache();
		offline.setWorkOffline(true);
		render(InboxPage);
		await screen.findByText('Local copy');
		const resume = api.hold('Mailbox/get');
		navigate('?mbx=3');
		try {
			await waitFor(() => expect(api.requests('Mailbox/get')[0]?.accountId).toBe('3'));
			expect(screen.queryByText('Local copy')).not.toBeInTheDocument();
		} finally {
			resume();
		}
	});

	it('opens an unread cached row without nudges, discovery or automatic writes', async () => {
		const api = gateway();
		admitCache();
		offline.setWorkOffline(true);
		render(InboxPage);
		await fireEvent.click(await screen.findByText('Local copy'));
		await waitFor(() => expect(screen.getAllByText('Local copy').length).toBeGreaterThan(1));
		expect(api.requests('Email/nudges')).toHaveLength(0);
		expect(api.requests('Email/set')).toHaveLength(0);
		expect(api.discoveries()).toBe(0);
	});

	it('reports a cached Inbox Archive as queued without offering Undo', async () => {
		clearToasts();
		const api = gateway();
		admitCache();
		const write = vi.spyOn(mailWrites, 'emailSet').mockResolvedValue({ kind: 'queued', offline: true, operation: 'edit' });
		offline.setWorkOffline(true);
		try {
			render(InboxPage);
			await fireEvent.click(await screen.findByText('Local copy'));
			await screen.findByRole('heading', { name: 'Local copy' });
			const toolbar = document.querySelector<HTMLElement>('.sj-reading-pane__toolbar')!;
			await fireEvent.click(within(toolbar).getByRole('button', { name: 'Archive' }));
			await waitFor(() => expect(toasts).toHaveLength(1));
			expect(toasts[0].message).toBe('Change queued on this device.');
			expect(toasts[0].onAction).toBeUndefined();
			expect(toasts[0].actionLabel).toBeUndefined();
			expect(write).toHaveBeenCalledExactlyOnceWith(null, { '102': { 'mailboxIds/11': null } },
				null, null, { current: expect.any(Function) });
			expect(api.discoveries()).toBe(0);
		} finally {
			clearToasts();
		}
	});

	it('starts locally before discovery and retires pending detail reads on the next disconnect', async () => {
		const api = gateway();
		const db = admitCache();
		offline.setWorkOffline(true);
		render(InboxPage);
		await screen.findByText('Local copy');
		expect(api.discoveries()).toBe(0);
		expect(api.requests('Mailbox/get')).toHaveLength(0);
		expect(api.requests('Email/query')).toHaveLength(0);
		offline.setWorkOffline(false);
		const online = await screen.findByText('Inbox control');
		expect(screen.queryByText('Local copy')).not.toBeInTheDocument();
		expect(db.exec).toHaveBeenCalled();
		const queries = api.requests('Email/query').length;
		const details = api.requests('Email/get').length;
		const resume = api.hold('Email/get');
		await fireEvent.click(online);
		await waitFor(() => expect(api.requests('Email/get')).toHaveLength(details + 1));
		const pending = api.emailSignal();
		expect(pending?.aborted).toBe(false);
		const link = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		window.dispatchEvent(new Event('offline'));
		await screen.findByText('Local copy');
		expect(pending?.aborted).toBe(true);
		resume();
		await fireEvent.click(screen.getByText('Local copy'));
		expect(screen.queryByText('Inbox control')).not.toBeInTheDocument();
		expect(api.requests('Thread/get')).toHaveLength(0);
		expect(api.requests('Email/get')).toHaveLength(details + 1);
		link.mockReturnValue(true);
		window.dispatchEvent(new Event('online'));
		await screen.findByText('Inbox control');
		expect(api.requests('Email/query').length).toBeGreaterThan(queries);
		expect(screen.queryByText('Local copy')).not.toBeInTheDocument();
	});
});

describe('personal Inbox without an admitted cache', () => {
	it('keeps a disconnected start and search unconfirmed until reconnect', async () => {
		const api = gateway();
		offline.setWorkOffline(true);
		render(InboxPage);
		await screen.findByText(/Offline Inbox unavailable/);
		await search('Inbox control');
		expectNoEmptyResult();
		expect(screen.queryByText('No matching messages')).not.toBeInTheDocument();
		expect(api.requests('Email/query')).toHaveLength(0);
		expect(api.requests('Email/get')).toHaveLength(0);
		offline.setWorkOffline(false);
		await screen.findByText('Inbox control');
		expect(screen.queryByText(/Offline Inbox unavailable/)).not.toBeInTheDocument();
	});

	it('withdraws the visible personal page on link loss and reloads it on reconnect', async () => {
		const api = gateway();
		const link = vi.spyOn(navigator, 'onLine', 'get');
		try {
			render(InboxPage);
			await screen.findByText('Inbox control');
			const before = api.requests('Email/query').length;
			link.mockReturnValue(false);
			window.dispatchEvent(new Event('offline'));
			await screen.findByText(/Offline Inbox unavailable/);
			expect(screen.queryByText('Inbox control')).not.toBeInTheDocument();
			expectNoEmptyResult();
			link.mockReturnValue(true);
			window.dispatchEvent(new Event('online'));
			await screen.findByText('Inbox control');
			expect(api.requests('Email/query').length).toBeGreaterThan(before);
		} finally {
			link.mockRestore();
		}
	});
});

describe('Scheduled in the inbox', () => {
	beforeEach(clearToasts);
	afterEach(clearToasts);

	it('confirms cancellation only after the receipt, without offering Undo or submitting again', async () => {
		const api = gateway('102');
		navigate('?folder=scheduled');
		render(InboxPage);
		const cancel = await screen.findByRole('button', { name: 'Cancel send', hidden: true });
		const resume = api.hold('EmailSubmission/cancel');
		try {
			await fireEvent.click(cancel);
			await waitFor(() => expect(api.requests('EmailSubmission/cancel')).toEqual([{ accountId: '200', emailId: '102' }]));
			expect(toasts).toHaveLength(0);
		} finally {
			resume();
		}
		expect(await screen.findByText('Nothing here')).toBeVisible();
		await waitFor(() => expect(toasts).toHaveLength(1));
		expect(toasts[0].message).toBe('Scheduled send cancelled');
		expect(toasts[0].actionLabel).toBeUndefined();
		expect(toasts[0].onAction).toBeUndefined();
		expect(api.requests('EmailSubmission/query')).toHaveLength(2);
		expect(api.requests('EmailSubmission/set')).toHaveLength(0);
	});

	it('refreshes the scheduled row without a success toast when cancellation is refused', async () => {
		const api = gateway('102');
		api.faults.refuseCancellation = true;
		navigate('?folder=scheduled');
		render(InboxPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Cancel send', hidden: true }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save the change.');
		expect(screen.getByRole('button', { name: 'Cancel send', hidden: true })).toBeEnabled();
		expect(toasts).toHaveLength(0);
		expect(api.requests('EmailSubmission/cancel')).toHaveLength(1);
		expect(api.requests('EmailSubmission/query')).toHaveLength(2);
		expect(api.requests('EmailSubmission/set')).toHaveLength(0);
	});

	it('keeps submission actions but withdraws search, filters and sort until a label is selected', async () => {
		const api = gateway('102');
		const { container } = render(InboxPage);
		await screen.findByText('Inbox control');
		expect(await screen.findByRole('button', { name: 'VIP' })).toBeVisible();
		await search('unmatched');
		expect(await screen.findByText('No matching messages')).toBeVisible();
		expect(screen.getByRole('region', { name: 'Review search filters' })).toBeVisible();
		const queries = api.requests('Email/query').length;
		const scheduled = screen.getByRole('button', { name: 'Scheduled' });
		scheduled.focus();
		await fireEvent.click(scheduled);
		expect(await screen.findByRole('button', { name: 'Cancel send', hidden: true })).toBeEnabled();
		expect(container.querySelector('[data-mail-scheduled]')).toBeInTheDocument();
		expect(screen.queryByRole('textbox', { name: 'Search mail' })).toBeNull();
		expect(screen.queryByRole('group', { name: 'Quick filters' })).toBeNull();
		expect(screen.queryByRole('region', { name: 'Review search filters' })).toBeNull();
		expect(screen.queryByRole('button', { name: /^(VIP|Save search|Clear search|Ascending|Descending)$/ })).toBeNull();
		expect(screen.queryByLabelText('Sort by')).toBeNull();
		expect(await fireEvent.keyDown(scheduled, { key: '/' })).toBe(true);
		expect(scheduled).toHaveFocus();
		expect(api.requests('EmailSubmission/query')).toEqual([{ accountId: '200', filter: {}, limit: 50 }]);
		expect(api.requests('Email/query')).toHaveLength(queries);

		await fireEvent.click(screen.getByRole('button', { name: 'Archive · Tag' }));
		await screen.findByText('Harbor labels');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inMailbox: '17', inAllMail: true });
		expect(screen.queryByRole('button', { name: 'Cancel send', hidden: true })).toBeNull();
		expect(container.querySelector('[data-mail-scheduled]')).toBeNull();
		expect(screen.getByLabelText('Sort by')).toBeEnabled();
		const input = screen.getByRole('textbox', { name: 'Search mail' });
		expect(input).toHaveValue('');
		await fireEvent.keyDown(document.body, { key: '/' });
		expect(input).toHaveFocus();
	});

	it('keeps the compact folder drawer and saved searches usable from an empty Scheduled deep link', async () => {
		vi.stubGlobal('matchMedia', (media: string) => ({
			matches: media === '(max-width: 1279px)', media,
			addEventListener: vi.fn(), removeEventListener: vi.fn(),
		}));
		const api = gateway();
		navigate('?folder=scheduled');
		render(InboxPage);
		expect(await screen.findByText('Nothing here')).toBeVisible();
		expect(screen.queryByText('No matching messages')).toBeNull();
		expect(screen.getByLabelText('Mail view')).toHaveValue('scheduled');
		expect(screen.queryByRole('textbox', { name: 'Search mail' })).toBeNull();
		expect(api.requests('Email/query')).toHaveLength(0);
		const opener = screen.getByRole('button', { name: 'Mail folders, Scheduled' });
		opener.focus();
		await fireEvent.click(opener);
		const drawer = within(screen.getByRole('dialog', { name: 'Mail folders' }));
		await fireEvent.click(await drawer.findByRole('button', { name: 'Saved harbor' }));
		expect(await screen.findByText('Harbor labels')).toBeVisible();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(opener).toHaveFocus();
		expect(opener).toHaveTextContent('Saved harbor');
		expect(screen.getByRole('textbox', { name: 'Search mail' })).toHaveValue('label:Finance Harbor');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inMailbox: '13', inAllMail: true, text: 'Harbor' });
		expect(api.requests('EmailSubmission/query')).toHaveLength(1);
	});
});

describe('All Mail in the inbox', () => {
	it('opens a single personal destination including a tagless archive, separate from Archive', async () => {
		const api = gateway();
		const { container } = render(InboxPage);
		await screen.findByText('Inbox control');
		const sidebar = within(screen.getByRole('navigation'));
		await fireEvent.click(sidebar.getByRole('button', { name: 'Archive' }));
		await screen.findByText('Harbor archive');
		// Archive keeps the All Mail scope so quarantined mail (no location tag) stays hidden.
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inArchive: true, inAllMail: true });
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '2');

		const all = sidebar.getByRole('button', { name: 'All Mail' });
		await fireEvent.click(all);
		await screen.findByText('Inbox control');
		expect(all).toHaveAttribute('aria-current', 'true');
		expect(api.requests('Email/query').at(-1)).toMatchObject({ accountId: '200', limit: 50 });
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inAllMail: true });
		expect(screen.getAllByText('Harbor archive')).toHaveLength(1);
		expect(screen.getAllByText('Harbor labels')).toHaveLength(1);
		expect(screen.queryByText(/Harbor (trash|spam)/)).not.toBeInTheDocument();
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '50');
		expect(container).toHaveTextContent(/\b1\s*(?:[-–—]|to)\s*50\s*(?:of|\/)\s*52\b/i);
		expect(screen.getByRole('button', { name: /load more.*2 remaining/i })).toBeEnabled();
		expect(api.requests('Email/set')).toHaveLength(0);
		expect(api.requests('Mailbox/set')).toHaveLength(0);
	});

	it('keeps archive, Trash and Spam scopes separate from All Mail after switching away', async () => {
		const api = gateway();
		const lastFilter = () => api.requests('Email/query').at(-1)?.filter;
		navigate('?folder=all');
		render(InboxPage);
		await screen.findByText('Harbor archive');
		const sidebar = within(screen.getByRole('navigation'));
		expect(lastFilter()).toEqual({ inAllMail: true });

		await fireEvent.click(sidebar.getByRole('button', { name: 'Archive' }));
		await waitFor(() => expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '2'));
		expect(lastFilter()).toEqual({ inArchive: true, inAllMail: true });

		await fireEvent.click(sidebar.getByRole('button', { name: 'All Mail' }));
		await waitFor(() => expect(lastFilter()).toEqual({ inAllMail: true }));
		const beforeTrash = api.requests('Email/query').length;
		await fireEvent.click(sidebar.getByRole('button', { name: 'Trash' }));
		await screen.findByText('Harbor trash');
		expect(api.requests('Email/query').length).toBeGreaterThan(beforeTrash);
		expect(lastFilter()).toEqual({ inMailbox: '12' });
		expect(screen.getByRole('link', { name: 'Recover deleted mail' })).toHaveAttribute('href', '/recover');
		expect(lastFilter()).not.toHaveProperty('inAllMail');

		await fireEvent.click(sidebar.getByRole('button', { name: 'All Mail' }));
		await waitFor(() => expect(lastFilter()).toEqual({ inAllMail: true }));
		expect(screen.queryByRole('link', { name: 'Recover deleted mail' })).toBeNull();
		await search('in:Spam Harbor');
		await screen.findByText('Harbor spam');
		expect(lastFilter()).toEqual({ inMailbox: '15', text: 'Harbor' });
		expect(lastFilter()).not.toHaveProperty('inAllMail');
		expect(screen.queryByText('Harbor trash')).not.toBeInTheDocument();

		// Explicitly choosing Trash replaces the old search scope: the old `in:Spam`
		// must not keep showing Spam from Trash, and Trash's /recover link returns.
		const beforeTrashWithSearch = api.requests('Email/query').length;
		await fireEvent.click(sidebar.getByRole('button', { name: 'Trash' }));
		await screen.findByText('Harbor trash');
		await waitFor(() => expect(api.requests('Email/query').length).toBeGreaterThan(beforeTrashWithSearch));
		expect(lastFilter()).toEqual({ inMailbox: '12' });
		expect(screen.getByRole('link', { name: 'Recover deleted mail' })).toHaveAttribute('href', '/recover');
		expect(screen.queryByText('Harbor spam')).not.toBeInTheDocument();

		// An explicit Archive/All Mail click is also a range choice, not a text filter
		// over the previous destination.
		await search('in:Spam Harbor');
		await screen.findByText('Harbor spam');
		expect(lastFilter()).toEqual({ inMailbox: '15', text: 'Harbor' });
		const beforeArchiveWithSearch = api.requests('Email/query').length;
		await fireEvent.click(sidebar.getByRole('button', { name: 'Archive' }));
		await waitFor(() => expect(api.requests('Email/query').length).toBeGreaterThan(beforeArchiveWithSearch));
		expect(lastFilter()).toEqual({ inArchive: true, inAllMail: true });
		const beforeAllMailWithSearch = api.requests('Email/query').length;
		await fireEvent.click(sidebar.getByRole('button', { name: 'All Mail' }));
		await waitFor(() => expect(api.requests('Email/query').length).toBeGreaterThan(beforeAllMailWithSearch));
		expect(lastFilter()).toEqual({ inAllMail: true });

		expect(api.requests('Email/set')).toHaveLength(0);
		expect(api.requests('Mailbox/set')).toHaveLength(0);
	});

	it('hides a quarantined row from Archive and All Mail while keeping the tagless archive', async () => {
		const api = gateway();
		render(InboxPage);
		await screen.findByText('Inbox control');
		const sidebar = within(screen.getByRole('navigation'));
		await fireEvent.click(sidebar.getByRole('button', { name: 'Archive' }));
		await screen.findByText('Harbor archive');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inArchive: true, inAllMail: true });
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '2');
		expect(screen.queryByText('Harbor quarantine')).not.toBeInTheDocument();

		await fireEvent.click(sidebar.getByRole('button', { name: 'All Mail' }));
		await screen.findByText('Inbox control');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inAllMail: true });
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '50');
		expect(screen.queryByText('Harbor quarantine')).not.toBeInTheDocument();
	});

	it('keeps a user label named Archive inside All Mail instead of escaping to Trash and Spam', async () => {
		const api = gateway();
		navigate('?folder=all');
		render(InboxPage);
		await screen.findByText('Harbor archive');

		await search('in:Archive Harbor');

		await screen.findByText('Harbor archive');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({
			inAllMail: true, inMailbox: '17', text: 'Harbor',
		});
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '2');
		expect(screen.queryByText('Harbor trash')).not.toBeInTheDocument();
		expect(screen.queryByText('Harbor spam')).not.toBeInTheDocument();

		const sidebar = within(screen.getByRole('navigation'));
		const label = sidebar.getByRole('button', { name: 'Archive · Tag' });
		await fireEvent.click(label);
		await waitFor(() => expect(api.requests('Email/query').at(-1)?.filter).toEqual({
			inAllMail: true, inMailbox: '17',
		}));
		expect(label).toHaveAttribute('aria-current', 'true');
		expect(sidebar.getByRole('button', { name: 'Archive' })).not.toHaveAttribute('aria-current');
		expect(await screen.findByText('Harbor labels')).toBeVisible();
		expect(screen.queryByText(/Harbor (trash|spam)/)).toBeNull();
	});

	it('uses the filtered total and next offset, then keeps All Mail scope for a label and keyword search', async () => {
		const api = gateway();
		navigate('?folder=all');
		const { container } = render(InboxPage);
		await screen.findByText('Harbor archive');
		await search('Harbor');
		await waitFor(() => expect(api.requests('SearchSnippet/get')).toHaveLength(1));
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inAllMail: true, text: 'Harbor' });
		const more = await screen.findByRole('button', { name: /load more.*1 remaining/i });
		expect(container).toHaveTextContent(/\b1\s*(?:[-–—]|to)\s*50\s*(?:of|\/)\s*51\b/i);
		await fireEvent.click(more);
		await waitFor(() => expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '51'));
		expect(api.requests('Email/query').at(-1)).toMatchObject({
			accountId: '200', filter: { inAllMail: true, text: 'Harbor' }, position: 50, limit: 50,
		});
		expect(api.requests('Email/get').at(-1)).toMatchObject({ accountId: '200', ids: ['53'] });
		expect(api.requests('SearchSnippet/get').at(-1)).toMatchObject({
			accountId: '200', filter: { inAllMail: true, text: 'Harbor' }, emailIds: ['53'],
		});
		expect(screen.queryByRole('button', { name: /load more/i })).not.toBeInTheDocument();
		expect(container).toHaveTextContent(/\b1\s*(?:[-–—]|to)\s*51\s*(?:of|\/)\s*51\b/i);

		const sidebar = within(screen.getByRole('navigation'));
		await fireEvent.click(sidebar.getByRole('button', { name: /^Finance\b/ }));
		await waitFor(() => expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '1'));
		const narrowed = api.requests('Email/query').at(-1);
		expect(narrowed?.position ?? 0).toBe(0);
		expect(narrowed?.filter).toEqual({ inAllMail: true, inMailbox: '13' });
		expect(screen.getByText('Harbor labels')).toBeVisible();
		expect(screen.queryByText('Harbor archive')).not.toBeInTheDocument();
		expect(container).not.toHaveTextContent(/\bof 51\b/i);

		await search('Harbor');
		await screen.findByText('Harbor labels');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({
			inAllMail: true, inMailbox: '13', text: 'Harbor',
		});
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '1');

		await search('in:Trash Harbor');
		await screen.findByText('Harbor trash');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inMailbox: '12', text: 'Harbor' });
	});

	it('restores a saved label and text search inside All Mail, even from Inbox', async () => {
		const api = gateway();
		render(InboxPage);
		await screen.findByText('Inbox control');
		await fireEvent.click(await screen.findByRole('button', { name: 'Saved harbor' }));
		await screen.findByText('Harbor labels');
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({
			inAllMail: true, inMailbox: '13', text: 'Harbor',
		});
		expect(screen.getByRole('grid')).toHaveAttribute('aria-rowcount', '1');
		expect(screen.queryByText(/Harbor (trash|spam)/)).not.toBeInTheDocument();
	});

	it('ignores a personal All Mail deep link in a delegated workspace', async () => {
		const api = gateway();
		navigate('?mbx=3&folder=all');
		render(InboxPage);
		await screen.findByText('Team letter');
		expect(screen.queryByRole('button', { name: 'All Mail' })).not.toBeInTheDocument();
		expect(screen.queryByRole('option', { name: 'All Mail' })).not.toBeInTheDocument();
		expect(api.requests('Email/query')).toHaveLength(1);
		expect(api.requests('Email/query')[0]).toMatchObject({ accountId: '3', filter: { inMailbox: '31' } });
		expect(api.requests('Email/query')[0].filter).not.toHaveProperty('inAllMail');
	});

	it('removes personal rows and pagination before delegated folder discovery returns', async () => {
		const api = gateway();
		navigate('?folder=all');
		render(InboxPage);
		await screen.findByText('Harbor archive');
		const resume = api.hold('Mailbox/get');
		let personalRowsVisible: boolean;
		let paginationVisible: boolean;
		try {
			navigate('?mbx=3');
			await waitFor(() => expect(api.requests('Mailbox/get').at(-1)?.accountId).toBe('3'));
			personalRowsVisible = screen.queryByText('Harbor archive') !== null;
			paginationVisible = screen.queryByRole('button', { name: /load more/i }) !== null;
		} finally {
			resume();
		}
		await screen.findByText('Team letter');
		expect(personalRowsVisible).toBe(false);
		expect(paginationVisible).toBe(false);
		expect(api.requests('Email/get').at(-1)).toMatchObject({ accountId: '3', ids: ['301'] });
	});

	it.each(['unavailable', 'missing', 'account', 'call'])(
		'shows a retry for a %s query response and reserves zero results for a confirmed empty search',
		async failure => {
			const api = gateway();
			navigate('?folder=all');
			render(InboxPage);
			await screen.findByText('Harbor archive');
			api.faults.nextQuery = failure;
			await search('Absent');
			const retry = await screen.findByRole('button', { name: /retry|try again/i });
			expectNoEmptyResult();
			expect(screen.queryByText('Harbor archive')).not.toBeInTheDocument();
			await fireEvent.click(retry);
			await screen.findByText(/^No matches\./);
			expect(api.requests('Email/query').slice(-2).map(request => request.filter)).toEqual([
				{ inAllMail: true, text: 'Absent' }, { inAllMail: true, text: 'Absent' },
			]);
			expect(screen.queryByRole('button', { name: /retry|try again/i })).not.toBeInTheDocument();
		},
	);

	it('keeps an offline All Mail search unavailable without falling back to Inbox cache or network', async () => {
		const api = gateway();
		navigate('?folder=all');
		render(InboxPage);
		await screen.findByText('Harbor archive');
		const reads = () => ['Email/query', 'Email/get', 'SearchSnippet/get'].map(name => api.requests(name).length);
		const before = reads();
		const db = admitCache();
		offline.setWorkOffline(true);
		// Positive control for this bridge. The personal Inbox still reads its cache.
		const inbox = new InboxStore();
		await inbox.loadEmails();
		expect(db.query).toHaveBeenCalled();
		db.query.mockClear();
		await search('Harbor');
		const retry = await screen.findByRole('button', { name: /retry|try again|reconnect/i });
		expect(screen.getByRole('alert')).toHaveTextContent(/connect|offline|online/i);
		expectNoEmptyResult();
		expect(reads()).toEqual(before);
		expect(db.query).not.toHaveBeenCalled();
		offline.setWorkOffline(false);
		await fireEvent.click(retry);
		await screen.findByText('Harbor archive');
		await waitFor(() => expect(api.requests('SearchSnippet/get')).toHaveLength(1));
		expect(api.requests('Email/query').at(-1)).toMatchObject({
			accountId: '200', filter: { inAllMail: true, text: 'Harbor' },
		});
	});
});

describe('All Mail deep-link recovery after a failed initial read', () => {
	it('restores ?t= after the initial read fails and the user retries', async () => {
		const api = gateway();
		api.faults.nextQuery = 'unavailable';
		navigate('?folder=all&t=104');
		render(InboxPage);
		const retry = await screen.findByRole('button', { name: /retry|try again/i });
		expect(screen.queryByRole('heading', { name: 'Harbor archive' })).not.toBeInTheDocument();

		await fireEvent.click(retry);

		await screen.findByRole('heading', { name: 'Harbor archive' });
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inAllMail: true });
		expect(api.requests('Thread/get')).toHaveLength(1);
	});

	it('restores ?t= when a reconnect reload succeeds after the initial read failed', async () => {
		const api = gateway();
		api.faults.nextQuery = 'unavailable';
		navigate('?folder=all&t=104');
		render(InboxPage);
		await screen.findByRole('button', { name: /retry|try again/i });
		expect(screen.queryByRole('heading', { name: 'Harbor archive' })).not.toBeInTheDocument();

		const coordinator = getWebmailSyncCoordinator('member');
		coordinator.handleReconnect();
		await coordinator.flush();

		await screen.findByRole('heading', { name: 'Harbor archive' });
		expect(api.requests('Email/query').at(-1)?.filter).toEqual({ inAllMail: true });
		expect(api.requests('Thread/get')).toHaveLength(1);
	});
});

describe('All Mail paging and changes of scope', () => {
	it('consumes query IDs in order even when a message vanishes between query and get', async () => {
		const api = gateway();
		api.faults.vanished = '103';
		const store = await personalList();
		await store.loadEmails();
		expect(store.emails.map(row => row.id).slice(0, 3)).toEqual(['104', '102', '101']);
		expect(store.emails).toHaveLength(49);
		expect(store.currentPosition).toBe(50);
		expect(store.totalEmails).toBe(52);
		expect(store.hasMore).toBe(true);
		await store.loadEmails(false);
		expect(api.requests('Email/query').at(-1)?.position).toBe(50);
		expect(store.emails.slice(-2).map(row => row.id)).toEqual(['54', '53']);
		expect(new Set(store.emails.map(row => row.id)).size).toBe(51);
		expect(store.currentPosition).toBe(52);
		expect(store.hasMore).toBe(false);
	});

	it('discards an older second page whose snippets finish after a new search', async () => {
		const api = gateway();
		const store = await personalList();
		store.rawSearch = 'Harbor';
		await store.loadEmails();
		const resume = api.hold('SearchSnippet/get');
		const prior = store.loadEmails(false);
		try {
			await waitFor(() => expect(api.requests('SearchSnippet/get')).toHaveLength(2));
			store.rawSearch = 'Inbox';
			await store.loadEmails();
		} finally {
			resume();
			await prior;
		}
		expect(store.emails.map(row => row.id)).toEqual(['102']);
		expect(store.totalEmails).toBe(1);
		expect(store.currentPosition).toBe(1);
		expect(store.hasMore).toBe(false);
		expect(store.loadingMore).toBe(false);
	});

	it('cannot publish personal search results into a new shared account', async () => {
		const api = gateway();
		const store = await personalList();
		store.rawSearch = 'Harbor';
		const resume = api.hold('SearchSnippet/get');
		const prior = store.loadEmails();
		try {
			await waitFor(() => expect(api.requests('SearchSnippet/get')).toHaveLength(1));
			store.accountOverride = '3';
			store.view = 'inbox';
			store.rawSearch = '';
			await store.refreshMailboxes();
			await store.loadEmails();
		} finally {
			resume();
			await prior;
		}
		expect(store.emails.map(row => row.id)).toEqual(['301']);
		expect([...store.threads.keys()]).toEqual(['301']);
		expect(store.totalEmails).toBe(1);
		expect(store.accessRevoked).toBe(false);
		expect(api.requests('SearchSnippet/get')[0].accountId).toBe('200');
	});

	it('does not repopulate a revoked shared view from a late Email/get', async () => {
		const api = gateway();
		await loadSession();
		const store = new InboxStore();
		store.accountOverride = '3';
		await store.refreshMailboxes();
		const resume = api.hold('Email/get');
		const prior = store.loadEmails();
		try {
			await waitFor(() => expect(api.requests('Email/get')).toHaveLength(1));
			store.revokeSharedMailbox('3');
		} finally {
			resume();
			await prior;
		}
		expect(store.accessRevoked).toBe(true);
		expect(store.emails).toEqual([]);
		expect(store.threads.size).toBe(0);
		expect(store.totalEmails).toBe(0);
		expect(store.currentPosition).toBe(0);
		expect(store.hasMore).toBe(false);
	});
});
