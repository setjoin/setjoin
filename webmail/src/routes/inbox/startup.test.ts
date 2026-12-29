import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { composeStore } from '$lib/stores/compose';
import { EmailActionStore } from '$lib/stores/emailActionStore.svelte';
import type { Email } from '$lib/types/jmap';
import Inbox from './+page.svelte';

const route = vi.hoisted(() => ({
	url: 'https://example.test/inbox',
	navigate: vi.fn(),
	replaceState: vi.fn(),
	discover: vi.fn(),
	folders: vi.fn(),
	list: vi.fn(),
	adapter: vi.fn(),
	messageList: vi.fn(),
	readingPane: vi.fn(),
	tabs: vi.fn(),
	mailWork: vi.fn(),
	bundle: vi.fn(),
	nudge: vi.fn(),
	loadBundles: vi.fn(),
	httpRequest: vi.fn(),
	emailGet: vi.fn(),
	open: vi.fn(),
	goto: vi.fn(),
	toast: vi.fn(),
	sidebar: vi.fn(),
	tagRequest: vi.fn(),
}));

vi.mock('$app/navigation', () => ({ goto: route.goto, replaceState: route.replaceState }));
vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return { page: readable<{ url: URL }>(undefined, set => {
		route.navigate.mockImplementation((url: string) => set({ url: new URL(url) }));
		set({ url: new URL(route.url) });
	}) };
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
	emailGet: route.emailGet,
	getDelegatedAccounts: () => [],
}));
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({
	getWebmailSyncCoordinator: () => ({ register: () => () => {} }),
}));
vi.mock('$lib/sync/webmail/adapters/jmapOnline', () => ({ createInboxSyncAdapter: route.adapter }));
vi.mock('$lib/mail/mailWork', async importOriginal => ({
	...await importOriginal<typeof import('$lib/mail/mailWork')>(),
	mailWorkGet: route.mailWork,
}));
vi.mock('$lib/stores/vipSenders.svelte', () => ({ vipSenders: { senders: [], load: async () => {} } }));
vi.mock('$lib/jmap/quicksteps', () => ({ listQuickSteps: async () => [] }));
vi.mock('$lib/http', async importOriginal => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: route.httpRequest,
	typedFetch: (path: string, options: RequestInit) => path === '/jmap' ? route.tagRequest(options) : Promise.resolve({}),
}));
vi.mock('$lib/components/ui', async importOriginal => ({
	...await importOriginal<typeof import('$lib/components/ui')>(),
	Tabs: (_anchor: unknown, props: unknown) => { route.tabs(props); return {}; },
	showToast: route.toast,
}));
vi.mock('$lib/components/NewsletterBundle.svelte', () => ({
	default: (_anchor: unknown, props: unknown) => { route.bundle(props); return {}; },
}));
vi.mock('$lib/components/NudgeBanner.svelte', () => ({ default: () => { route.nudge(); return {}; } }));
vi.mock('$lib/components/OfflineStatus.svelte', () => ({ default: () => ({}) }));
vi.mock('$lib/components/mail/MailSidebar.svelte', () => ({
	default: (_anchor: unknown, props: unknown) => { route.sidebar(props); return {}; },
	SHARED_VIEW_IDS: ['inbox'], VIEWS: [],
}));
vi.mock('$lib/components/mail/MessageList.svelte', () => ({
	default: (_anchor: unknown, props: unknown) => { route.messageList(props); return {}; },
}));
vi.mock('$lib/components/mail/ReadingPane.svelte', () => ({
	default: (_anchor: unknown, props: unknown) => { route.readingPane(props); return {}; },
}));
vi.mock('$lib/stores/inboxStore.svelte', async () => {
	const { fromStore, writable } = await import('svelte/store');
	return {
		InboxStore: class {
			folder = fromStore(writable('inbox'));
			get view() { return this.folder.current; }
			set view(value: string) { this.folder.current = value; }
			label = fromStore(writable<string | null>(null));
			get tagFilter() { return this.label.current; }
			set tagFilter(value: string | null) { this.label.current = value; }
			otherTagId = 'other';
			focusTab = 'focused';
			setFocusTab(tab: string) {
				this.focusTab = tab;
				this.selectedEmail = null;
			}
			network = fromStore(writable(true));
			get online() { return this.network.current; }
			set online(value: boolean) { this.network.current = value; }
			withdrawInbox = vi.fn();
			query = fromStore(writable(''));
			get rawSearch() { return this.query.current; }
			set rawSearch(value: string) { this.query.current = value; }
			applied = fromStore(writable(''));
			get appliedSearch() { return this.applied.current; }
			set appliedSearch(value: string) { this.applied.current = value; }
			account = fromStore(writable<string | null>(null));
			get accountOverride() { return this.account.current; }
			set accountOverride(value: string | null) { this.account.current = value; }
			mailboxes = [];
			bundles = [{ listId: 'news@example.test', latestEmailId: 'first' }, { latestEmailId: 'second' }];
			emails = [];
			selection = fromStore(writable<Email | null>(null));
			get selectedEmail() { return this.selection.current; }
			set selectedEmail(value: Email | null) { this.selection.current = value; }
			loadSelectedEmail = route.open;
			loadThread() {}
			savedSearches = [];
			rows = fromStore(writable<{ id: string; emails: Email[] }[]>([{ id: 'thread', emails: [] }]));
			get threadList() { return this.rows.current; }
			set threadList(value: { id: string; emails: Email[] }[]) { this.rows.current = value; }
			listConfirmed = false;
			busy = fromStore(writable(false));
			get loading() { return this.busy.current; }
			set loading(value: boolean) { this.busy.current = value; }
			threads = new SvelteMap([['thread', { expanded: false }]]);
			workspaceSignal = new AbortController().signal;
			issue = fromStore(writable<string | null>(null));
			get listIssue() { return this.issue.current; }
			set listIssue(value: string | null) { this.issue.current = value; }
			refreshMailboxes() { return route.folders(this.accountOverride); }
			async loadEmails() {
				await route.list(this.accountOverride, this.threads);
				this.listConfirmed = true;
				this.loading = false;
			}
			loadBundles = route.loadBundles;
			selectView() {}
			selectTag() {}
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
	route.mailWork.mockResolvedValue({ list: [] });
});
afterEach(async () => {
	if (inbox) await unmount(inbox);
	vi.restoreAllMocks();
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

it('releases the personal list while the initial shared mailbox work lookup is still pending', async () => {
	route.url += '?mbx=shared';
	let finish!: () => void;
	route.mailWork.mockReturnValueOnce(new Promise(resolve => {
		finish = () => resolve({ list: [] });
	}));
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.mailWork).toHaveBeenCalledWith('shared', ['thread']));
	await tick();
	expect(route.messageList.mock.lastCall?.[0].loading).toBe(false);
	route.navigate('https://example.test/inbox');
	await vi.waitFor(() => expect(route.list.mock.calls.map(([account]) => account)).toEqual(['shared', null]));
	await tick();
	expect(route.messageList.mock.lastCall?.[0].loading).toBe(false);
	finish();
	await tick();
	expect(route.messageList.mock.lastCall?.[0].loading).toBe(false);
});

it('publishes shared work for all loaded threads only after the last batch arrives', async () => {
	route.url += '?mbx=shared';
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.mailWork).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	const list = route.messageList.mock.lastCall?.[0];
	const ids = Array.from({ length: 257 }, (_, i) => String(i + 1));
	store.threadList = ids.map(id => ({ id, emails: [] }));
	const first = { threadId: '1' };
	const last = { threadId: '257' };
	let finish!: () => void;
	route.mailWork.mockResolvedValueOnce({ list: [first] }).mockReturnValueOnce(new Promise(resolve => {
		finish = () => resolve({ list: [last] });
	}));
	await list.actions.onLoadMore();
	await tick();
	expect(route.mailWork.mock.calls.slice(1)).toEqual([
		['shared', ids.slice(0, 256)],
		['shared', ['257']],
	]);
	expect(list.workByThread).toEqual({});
	finish();
	await vi.waitFor(() => expect(list.workByThread).toEqual({ '1': first, '257': last }));
});

it('refreshes work after a shared folder reload and discards the previous folder response', async () => {
	route.url += '?mbx=shared';
	let finish!: () => void;
	route.mailWork.mockReturnValueOnce(new Promise(resolve => {
		finish = () => resolve({ list: [{ threadId: 'thread' }] });
	}));
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.mailWork).toHaveBeenCalledWith('shared', ['thread']));
	const { store } = route.adapter.mock.calls[0][0];
	const list = route.messageList.mock.lastCall?.[0];
	const sent = { threadId: 'sent-thread' };
	route.mailWork.mockResolvedValueOnce({ list: [sent] });
	store.selectView = (view: string) => {
		store.view = view;
		store.loading = true;
	};
	route.sidebar.mock.lastCall?.[0].onSelectView('sent');
	expect(store.view).toBe('sent');
	store.threadList = [{ id: sent.threadId, emails: [] }];
	await tick();
	expect(route.mailWork).toHaveBeenCalledTimes(1);
	store.loading = false;
	await vi.waitFor(() => expect(list.workByThread).toEqual({ 'sent-thread': sent }));
	expect(route.mailWork.mock.lastCall).toEqual(['shared', ['sent-thread']]);

	finish();
	await tick();
	expect(list.workByThread).toEqual({ 'sent-thread': sent });
	store.threadList = [{ id: sent.threadId, emails: [], expanded: true }];
	await tick();
	expect(route.mailWork).toHaveBeenCalledTimes(2);
});

it('stops a paged work lookup when the shared mailbox changes', async () => {
	route.url += '?mbx=shared';
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.mailWork).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	store.threadList = Array.from({ length: 257 }, (_, i) => ({ id: String(i + 1), emails: [] }));
	let finish!: () => void;
	route.mailWork.mockReturnValueOnce(new Promise(resolve => {
		finish = () => resolve({ list: [{ threadId: '1' }] });
	}));
	await route.messageList.mock.lastCall?.[0].actions.onLoadMore();
	expect(route.mailWork).toHaveBeenCalledTimes(2);
	route.navigate('https://example.test/inbox');
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledWith(null, expect.anything()));
	finish();
	await tick();
	expect(route.mailWork).toHaveBeenCalledTimes(2);
});

it.each(['bundle', 'row', 'failed bundle'])('respects a newer %s selection when a newsletter lookup resolves late', async source => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { onselect } = route.bundle.mock.calls[0][0];
	const second = { id: 'second', threadId: 'newer', mailboxIds: {} };
	let finish!: () => void;
	route.emailGet.mockReturnValueOnce(new Promise(resolve => {
		finish = () => resolve([{ id: 'first', threadId: 'older', mailboxIds: {} }]);
	}));
	const pending = onselect({ messageId: 'first' });
	expect(route.emailGet.mock.calls[0][0]).toEqual(['first']);
	if (source === 'row') {
		await route.messageList.mock.calls[0][0].actions.onOpen(second);
	} else {
		if (source === 'failed bundle') route.emailGet.mockRejectedValueOnce(new Error('unavailable'));
		else route.emailGet.mockResolvedValueOnce([second]);
		await onselect({ messageId: 'second' });
	}
	finish();
	await pending;
	const failed = source === 'failed bundle';
	expect(route.open.mock.calls.map(([email]) => email.id)).toEqual(failed ? [] : ['second']);
	expect(route.goto.mock.calls.map(([url]) => url)).toEqual(failed ? [] : ['/inbox?t=newer']);
	expect(route.toast).toHaveBeenCalledTimes(failed ? 1 : 0);
});

it.each(['search reset', 'view mode change'])('keeps the pane closed after a %s during a newsletter lookup', async change => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	let finish!: () => void;
	route.emailGet.mockReturnValueOnce(new Promise(resolve => {
		finish = () => resolve([{ id: 'first', threadId: 'older', mailboxIds: {} }]);
	}));
	const pending = route.bundle.mock.calls[0][0].onselect({ messageId: 'first' });
	expect(route.emailGet).toHaveBeenCalledTimes(1);
	if (change === 'search reset') {
		const chip = target.querySelector<HTMLButtonElement>('.sj-inbox__chip');
		if (!chip) throw new Error('Missing quick filter');
		chip.click();
		await tick();
		expect(chip.getAttribute('aria-pressed')).toBe('true');
		chip.click();
		await tick();
		expect(chip.getAttribute('aria-pressed')).toBe('false');
		expect(route.list).toHaveBeenCalledTimes(3);
		expect(route.bundle).toHaveBeenCalledTimes(2);
	} else {
		route.tabs.mock.calls[0][0].onChange('flat');
	}
	finish();
	await pending;
	expect(route.open).not.toHaveBeenCalled();
	expect(route.goto).not.toHaveBeenCalled();
	expect(route.toast).not.toHaveBeenCalled();
});

it('rejects missing, mismatched and ambiguous newsletter rows before navigation', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { onselect } = route.bundle.mock.calls[0][0];
	for (const rows of [[], [{ id: 'other' }], [{ id: 'first' }, { id: 'other' }]]) {
		route.emailGet.mockResolvedValueOnce(rows);
		await onselect({ messageId: 'first' });
	}
	expect(route.toast).toHaveBeenCalledTimes(3);
	expect(route.open).not.toHaveBeenCalled();
	expect(route.goto).not.toHaveBeenCalled();
});

it('binds receipt consent to the opened message and retires the request on a mailbox switch', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	const { onOpen } = route.messageList.mock.calls[0][0].actions;
	await onOpen({ id: 'first', mailboxIds: {} });
	await tick();
	const first = route.readingPane.mock.lastCall?.[0].actions.onReadReceipt;
	await onOpen({ id: 'second', mailboxIds: {} });
	await tick();
	await first(true);
	expect(route.httpRequest).not.toHaveBeenCalled();

	let finish!: () => void;
	route.httpRequest.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; }));
	const readingPaneCall = route.readingPane.mock.lastCall?.[0];
	if (!readingPaneCall) throw new Error('expected readingPane call');
	const pending = readingPaneCall.actions.onReadReceipt(false);
	expect(route.httpRequest).toHaveBeenCalledWith('/auth/me/read-receipt', expect.objectContaining({
		method: 'POST', signal: store.workspaceSignal,
		body: JSON.stringify({ messageId: 'second', consent: false }),
	}));
	const { stillCurrent } = route.httpRequest.mock.calls[0][1];
	expect(stillCurrent()).toBe(true);
	route.navigate('https://example.test/inbox?mbx=shared');
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(2));
	expect(stillCurrent()).toBe(false);
	finish();
	await pending;
});

it.each(['success', 'failure'])('ignores late unsubscribe %s after switching mailboxes', async outcome => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	let finish!: () => void;
	route.httpRequest.mockReturnValueOnce(new Promise<void>((resolve, reject) => {
		finish = () => outcome === 'success' ? resolve() : reject(new Error('unavailable'));
	}));
	const pending = route.bundle.mock.calls[0][0].onunsubscribe({ senderAddr: 'news@example.test' });
	expect(route.httpRequest).toHaveBeenCalledWith('/api/messages/first/unsubscribe', expect.objectContaining({ method: 'POST' }));
	const { stillCurrent } = route.httpRequest.mock.calls[0][1];
	expect(stillCurrent()).toBe(true);
	route.navigate('https://example.test/inbox?mbx=shared');
	await vi.waitFor(() => expect(route.list.mock.calls.map(([account]) => account)).toEqual([null, 'shared']));
	expect(stillCurrent()).toBe(false);
	finish();
	await pending;
	expect(route.toast).not.toHaveBeenCalled();
	expect(route.loadBundles).toHaveBeenCalledTimes(1);
});

it('distinguishes user labels named Drafts and Trash from system folders when opening mail', async () => {
	const compose = vi.spyOn(composeStore, 'open').mockReturnValue(1);
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	store.mailboxes = [
		{ id: 'label', name: 'Trash', role: 'trash', tagType: 'user' },
		{ id: 'notes', name: 'Drafts', role: 'drafts', tagType: 'user' },
		{ id: 'trash', role: 'trash', tagType: 'system' },
		{ id: 'drafts', role: 'drafts', tagType: 'system' },
	];
	const listCall = route.messageList.mock.lastCall?.[0];
	if (!listCall) throw new Error('expected messageList call');
	const { onOpen } = listCall.actions;
	store.appliedSearch = 'in:Trash';
	await onOpen({ id: 'deleted', keywords: { $draft: true }, mailboxIds: { trash: true } });
	store.appliedSearch = 'tag:Drafts';
	await onOpen({ id: 'ordinary', mailboxIds: { notes: true } });
	expect(route.open.mock.calls.map(([email]) => email.id)).toEqual(['deleted', 'ordinary']);
	expect(compose).not.toHaveBeenCalled();

	store.view = 'trash';
	store.appliedSearch = 'in:Drafts';
	await onOpen({ id: 'editable', mailboxIds: { drafts: true, label: true } });
	expect(compose).toHaveBeenCalledTimes(1);
	expect(compose).toHaveBeenCalledWith({ draftId: 'editable' });
});

it('uses the search result location for the reading pane and Trash action under the Trash sidebar', async () => {
	const dispatch = vi.spyOn(EmailActionStore.prototype, 'dispatch').mockResolvedValue(null);
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	store.view = 'trash';
	store.selectedRole = 'trash';
	store.mailboxes = [
		{ id: 'label', name: 'Trash', role: 'trash', tagType: 'user' },
		{ id: 'inbox', role: 'inbox', tagType: 'system' },
		{ id: 'trash', role: 'trash', tagType: 'system' },
	];
	store.appliedSearch = 'in:Inbox';
	const listCall = route.messageList.mock.lastCall?.[0];
	if (!listCall) throw new Error('expected messageList call');
	const { onOpen, onTrash } = listCall.actions;
	const result = { id: 'result', mailboxIds: { label: true, inbox: true } };
	await onOpen(result);
	await tick();
	const pane = route.readingPane.mock.lastCall?.[0];
	expect(pane.currentRole).toBe('inbox');
	await pane.actions.onTrash();
	expect(dispatch).toHaveBeenCalledWith({ type: 'trash', email: result }, expect.any(Function));
	await onTrash({ id: 'deleted', mailboxIds: { trash: true } });
	expect(dispatch).toHaveBeenCalledTimes(1);
});

it('does not carry the Sent role into tag results with a different or ambiguous location', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	store.view = 'sent';
	store.selectedRole = 'sent';
	store.tagFilter = 'label';
	store.mailboxes = [
		{ id: 'label', name: 'Sent', role: 'sent', tagType: 'user' },
		{ id: 'sent', role: 'sent', tagType: 'system' },
		{ id: 'inbox', role: 'inbox', tagType: 'system' },
	];
	const listCall = route.messageList.mock.lastCall?.[0];
	if (!listCall) throw new Error('expected messageList call');
	const { onOpen } = listCall.actions;
	await onOpen({ id: 'received', mailboxIds: { label: true, inbox: true } });
	await tick();
	expect(route.readingPane.mock.lastCall?.[0].currentRole).toBe('inbox');
	await onOpen({ id: 'conflict', mailboxIds: { label: true, sent: true, inbox: true } });
	await tick();
	expect(route.readingPane.mock.lastCall?.[0].currentRole).toBeNull();
});

it('keeps personal Inbox controls and recovery hidden until the displayed search clears', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	const list = route.messageList.mock.lastCall?.[0];
	store.rawSearch = 'in:Sent';
	store.appliedSearch = store.rawSearch;
	await tick();
	store.rawSearch = '';
	await tick();
	expect(route.bundle).toHaveBeenCalledTimes(1);
	expect(route.nudge).toHaveBeenCalledTimes(1);
	expect(list.onFocusTab).toBeUndefined();
	expect(list.actions.onMoveFocus).toBeUndefined();

	store.view = 'trash';
	await tick();
	expect(target.querySelector('a[href="/recover"]')).toBeNull();
	store.appliedSearch = '';
	await tick();
	expect(target.querySelector('a[href="/recover"]')).toBeTruthy();
	store.view = 'inbox';
	await tick();
	expect(route.bundle).toHaveBeenCalledTimes(2);
	expect(route.nudge).toHaveBeenCalledTimes(2);
	expect(list.onFocusTab).toBeTypeOf('function');
	expect(list.actions.onMoveFocus).toBeTypeOf('function');
});

it('withdraws the personal focus action when switching to a shared Inbox', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const list = route.messageList.mock.lastCall?.[0];
	expect(list.actions.onMoveFocus).toBeTypeOf('function');
	route.navigate('https://example.test/inbox?mbx=shared');
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(2));
	expect(route.messageList.mock.lastCall?.[0].actions.onMoveFocus).toBeUndefined();
});

it.each(['search', 'view mode', 'folder', 'tag', 'focus tab'])('does not reopen a thread on push after changing %s', async change => {
	if (change === 'view mode') route.url += '?mbx=shared';
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	const email = { id: 'first', threadId: 'thread', mailboxIds: {} };
	store.emails = [email];
	store.threadList = [{ id: 'thread', emails: [email] }];
	await route.messageList.mock.calls[0][0].actions.onOpen(email);
	const url = new URL(route.url);
	url.searchParams.set('t', 'thread');
	url.hash = 'list';
	route.navigate(url.href);
	await tick();
	expect(store.selectedEmail?.id).toBe('first');

	if (change === 'search') {
		const chip = target.querySelector<HTMLButtonElement>('.sj-inbox__chip');
		if (!chip) throw new Error('Missing quick filter');
		chip.click();
	} else if (change === 'view mode') {
		route.tabs.mock.calls[0][0].onChange('flat');
	} else if (change === 'folder') {
		route.sidebar.mock.calls[0][0].onSelectView('sent');
	} else if (change === 'focus tab') {
		route.messageList.mock.lastCall?.[0].onFocusTab('other');
		expect(store.focusTab).toBe('other');
	} else {
		route.sidebar.mock.calls[0][0].onSelectTag('finance');
	}
	await tick();
	const replacement = route.replaceState.mock.lastCall?.[0];
	expect(replacement.href).toBe(route.url + '#list');
	expect(store.selectedEmail).toBeNull();
	store.onAfterPushReload();
	expect(store.selectedEmail).toBeNull();
	route.navigate(replacement.href);
	await tick();
	store.onAfterPushReload();
	expect(store.selectedEmail).toBeNull();
});

async function mountLinkedThread() {
	route.url += '?t=thread';
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	const email = { id: 'first', threadId: 'thread', mailboxIds: {} };
	store.emails = [email];
	store.threadList = [{ id: 'thread', emails: [email] }];
	store.onAfterPushReload();
	await tick();
	expect(store.selectedEmail?.id).toBe('first');
	return store;
}

it('deactivates the reading overlay while the selected mailbox differs from the URL', async () => {
	const store = await mountLinkedThread();
	const pane = target.querySelector('.sj-inbox__reading');
	expect(pane?.classList.contains('sj-inbox__reading--active')).toBe(true);

	store.accountOverride = 'shared';
	await tick();
	expect(store.selectedEmail?.id).toBe('first');
	expect(pane?.querySelector('.sj-inbox__empty-reading')).toBeTruthy();
	expect(pane?.classList.contains('sj-inbox__reading--active')).toBe(false);
});

it('never mounts the personal selection under the destination mailbox during a switch', async () => {
	const store = await mountLinkedThread();
	expect(route.readingPane.mock.lastCall?.[0].accountId).toBe('primary');
	route.readingPane.mockClear();
	route.navigate('https://example.test/inbox?mbx=shared');
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(2));
	await tick();
	expect(store.selectedEmail).toBeNull();
	expect(route.readingPane).not.toHaveBeenCalled();

	await route.messageList.mock.lastCall?.[0].actions.onOpen({ id: 'first', mailboxIds: {} });
	await tick();
	expect(route.readingPane.mock.lastCall?.[0].accountId).toBe('shared');
});

it('ignores a push for the closed thread while Back navigation is pending', async () => {
	const store = await mountLinkedThread();
	route.readingPane.mock.lastCall?.[0].onBack();
	expect(route.goto.mock.lastCall?.[0]).toBe('/inbox');
	expect(store.selectedEmail).toBeNull();
	store.onAfterPushReload();
	expect(store.selectedEmail).toBeNull();
});

it('keeps a new selection through a push before navigation commits and allows a later return', async () => {
	const store = await mountLinkedThread();
	const next = { id: 'second', threadId: 'next', mailboxIds: {} };
	store.emails.push(next);
	store.threadList.push({ id: 'next', emails: [next] });
	const opening = route.messageList.mock.calls[0][0].actions.onOpen(next);
	expect(route.goto.mock.lastCall?.[0]).toBe('/inbox?t=next');
	store.onAfterPushReload();
	await opening;
	expect(store.selectedEmail?.id).toBe('second');
	expect(route.open.mock.calls[0][1]()).toBe(true);

	route.navigate('https://example.test/inbox?t=next');
	await tick();
	route.navigate(route.url);
	await tick();
	store.onAfterPushReload();
	expect(store.selectedEmail?.id).toBe('first');
});

it.each([true, false])('keeps a dismissed thread closed across reconnect with folders cached: %s', async cached => {
	const store = await mountLinkedThread();
	store.primaryFolders = cached ? [] : null;
	route.tabs.mock.calls[0][0].onChange('flat');
	await tick();
	expect(route.replaceState.mock.lastCall?.[0].search).toBe('');
	expect(store.selectedEmail).toBeNull();
	store.online = false;
	await tick();
	expect(store.withdrawInbox).toHaveBeenCalledTimes(1);
	store.online = true;
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(2));
	expect(route.folders).toHaveBeenCalledTimes(cached ? 1 : 2);
	expect(store.selectedEmail).toBeNull();
	store.onAfterPushReload();
	expect(store.selectedEmail).toBeNull();

	route.navigate(route.url);
	await tick();
	store.onAfterPushReload();
	expect(store.selectedEmail?.id).toBe('first');
});

it('keeps the opened thread member on push until it leaves the refreshed thread', async () => {
	inbox = mount(Inbox, { target });
	await vi.waitFor(() => expect(route.list).toHaveBeenCalledTimes(1));
	const { store } = route.adapter.mock.calls[0][0];
	const first = { id: 'first', threadId: 'thread', mailboxIds: {} };
	const second = { id: 'second', threadId: 'thread', mailboxIds: {} };
	store.emails = [first, second];
	store.threadList = [{ id: 'thread', emails: store.emails }];
	await route.messageList.mock.calls[0][0].actions.onOpen(second);
	expect(route.goto.mock.calls[0][0]).toBe('/inbox?t=thread');
	route.navigate('https://example.test/inbox?t=thread');
	await tick();

	const refreshed = { ...second, subject: 'Updated' };
	store.emails = [first, refreshed];
	store.threadList = [{ id: 'thread', emails: store.emails }];
	store.onAfterPushReload();
	expect(store.selectedEmail).toEqual(refreshed);

	store.emails = [first];
	store.threadList = [{ id: 'thread', emails: store.emails }];
	store.onAfterPushReload();
	expect(store.selectedEmail).toEqual(first);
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
