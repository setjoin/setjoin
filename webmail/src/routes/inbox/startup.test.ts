import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import Inbox from './+page.svelte';

const route = vi.hoisted(() => ({
	url: 'https://example.test/inbox',
	discover: vi.fn(),
	folders: vi.fn(),
	list: vi.fn(),
	messageList: vi.fn(),
	sidebar: vi.fn(),
	tagRequest: vi.fn(),
}));

vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return { page: readable<{ url: URL }>(undefined, set => { set({ url: new URL(route.url) }); }) };
});
vi.mock('$lib/stores/auth', async importOriginal => {
	const { readable } = await import('svelte/store');
	return {
		...await importOriginal<typeof import('$lib/stores/auth')>(),
		user: readable({ hasMailbox: true, email: 'member@example.test' }),
	};
});
vi.mock('$lib/offline/personalSession', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/personalSession')>(),
	captureMailLogin: () => () => true,
	onlineMailPrimary: () => 'primary',
}));
vi.mock('$lib/jmap/client', async importOriginal => ({
	...await importOriginal<typeof import('$lib/jmap/client')>(),
	loadSession: route.discover,
	getDelegatedAccounts: () => [],
}));
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({
	getWebmailSyncCoordinator: () => ({ register: () => () => {} }),
}));
vi.mock('$lib/sync/webmail/adapters/jmapOnline', () => ({ createInboxSyncAdapter: vi.fn() }));
vi.mock('$lib/stores/vipSenders.svelte', () => ({ vipSenders: { senders: [], load: async () => {} } }));
vi.mock('$lib/jmap/quicksteps', () => ({ listQuickSteps: async () => [] }));
vi.mock('$lib/http', async importOriginal => ({
	...await importOriginal<typeof import('$lib/http')>(),
	typedFetch: (path: string, options: RequestInit) => path === '/jmap' ? route.tagRequest(options) : Promise.resolve({}),
}));
vi.mock('$lib/components/NudgeBanner.svelte', () => ({ default: () => ({}) }));
vi.mock('$lib/components/OfflineStatus.svelte', () => ({ default: () => ({}) }));
vi.mock('$lib/components/mail/MailSidebar.svelte', () => ({
	default: (_anchor: unknown, props: unknown) => { route.sidebar(props); return {}; },
	SHARED_VIEW_IDS: ['inbox'], VIEWS: [],
}));
vi.mock('$lib/components/mail/MessageList.svelte', () => ({
	default: (_anchor: unknown, props: unknown) => { route.messageList(props); return {}; },
}));
vi.mock('$lib/stores/inboxStore.svelte', async () => {
	const { fromStore, writable } = await import('svelte/store');
	return {
		InboxStore: class {
			view = 'inbox';
			online = true;
			rawSearch = '';
			accountOverride: string | null = null;
			mailboxes = [];
			bundles = [];
			savedSearches = [];
			threadList = [];
			threads = new SvelteMap([['thread', { expanded: false }]]);
			workspaceSignal = new AbortController().signal;
			issue = fromStore(writable<string | null>(null));
			get listIssue() { return this.issue.current; }
			set listIssue(value: string | null) { this.issue.current = value; }
			refreshMailboxes() { return route.folders(this.accountOverride); }
			loadEmails() { return route.list(this.accountOverride, this.threads); }
			loadBundles() {}
			loadSavedSearches() {}
			resetSavedSearches() {}
			teardown() {}
		},
	};
});

let target: HTMLDivElement;
let inbox: ReturnType<typeof mount> | undefined;
beforeEach(() => {
	vi.clearAllMocks();
	route.url = 'https://example.test/inbox';
	target = document.createElement('div');
	document.body.append(target);
	route.discover.mockResolvedValue({ primaryAccounts: { 'urn:ietf:params:jmap:mail': 'primary' } });
});
afterEach(async () => {
	if (inbox) await unmount(inbox);
	inbox = undefined;
	target.remove();
});

it.each([null, 'shared'])('retries discovery before querying the requested mailbox %s', async account => {
	if (account) route.url += '?mbx=' + account;
	route.discover.mockRejectedValueOnce(new Error('discovery failed'));
	inbox = mount(Inbox, { target });
	const retry = () => target.querySelector<HTMLButtonElement>('.sj-inbox__read-error button');
	await vi.waitFor(() => expect(retry()).toBeTruthy());
	expect(target.querySelector('.sj-inbox__read-error')?.getAttribute('role')).toBe('alert');
	expect(route.folders).not.toHaveBeenCalled();
	expect(route.list).not.toHaveBeenCalled();

	const button = retry();
	if (!button) throw new Error('Missing discovery retry');
	button.click();
	button.click();
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	await tick();
	expect(route.discover).toHaveBeenCalledTimes(2);
	expect(route.folders.mock.calls).toEqual([[account]]);
	expect(route.list.mock.calls[0][0]).toBe(account);
	expect(route.discover.mock.invocationCallOrder[1]).toBeLessThan(route.folders.mock.invocationCallOrder[0]);
	expect(route.folders.mock.invocationCallOrder[0]).toBeLessThan(route.list.mock.invocationCallOrder[0]);
	expect(retry()).toBeNull();
});

it('keeps the thread map reactive through expansion and collapse', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { actions } = route.messageList.mock.calls[0][0];
	for (const expanded of [true, false]) {
		actions.onToggleThread('thread');
		await actions.onLoadMore();
		const threads = route.list.mock.lastCall?.[1];
		expect(threads).toBeInstanceOf(SvelteMap);
		expect(threads.get('thread').expanded).toBe(expanded);
	}
});

it('does not refresh folders for a tag receipt arriving after teardown', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	let acknowledge!: () => void;
	route.tagRequest.mockReturnValueOnce(new Promise(resolve => {
		acknowledge = () => resolve({ methodResponses: [['Mailbox/set', { accountId: 'primary', destroyed: ['finance'] }, 't1']] });
	}));
	const pending = route.sidebar.mock.calls[0][0].onDeleteTag('finance');
	expect(route.tagRequest).toHaveBeenCalledTimes(1);
	expect(JSON.parse(route.tagRequest.mock.calls[0][0].body).methodCalls).toEqual([
		['Mailbox/set', { accountId: 'primary', destroy: ['finance'] }, 't1'],
	]);
	await unmount(inbox);
	inbox = undefined;
	acknowledge();
	await pending;
	expect(route.folders.mock.calls).toEqual([[null]]);
});
