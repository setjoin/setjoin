import { afterEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { authenticated, checkAuth, logout, user } from './auth';
import { composeStore } from './compose';
import { ComposeStore } from './composeStore.svelte';
import { InboxStore } from './inboxStore.svelte';
import { DRAFT_RECOVERY_STORAGE_KEY } from './draftRecovery';
import { endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';
import { getAccountId, loadSession } from '$lib/jmap/client';
import { recordSend, suggestRecipients } from '$lib/utils/contactRanking';
import { mailIdentity } from '$lib/mail/identity';
import en from '$lib/i18n/en';
import de from '$lib/i18n/de';
import zh from '$lib/i18n/zh';

const mail = 'urn:ietf:params:jmap:mail';
const alias = 'sales@example.test';
function signIn(id: number, initial = false) {
	const member = { userId: id, email: 'member' + id + '@example.test', isAdmin: false, hasMailbox: true };
	if (initial) {
		updateMailIdentity(member, true, false);
		user.set(member);
		authenticated.set(true);
	}
	return {
		username: member.email,
		accounts: { [id]: { name: member.email, isPersonal: true } },
		primaryAccounts: { [mail]: String(id) }
	};
}

const folders = (account: string) => ['Inbox', 'Sent', 'Archive'].map(name => ({
	id: account + '-' + name, name, role: name.toLowerCase()
}));
const message = (subject: string) => ({
	id: '7', threadId: '8', subject, bodyText: subject, receivedAt: '2024-06-15T00:00:00Z', mailboxIds: {}
});

function server() {
	let discovery = signIn(31, true);
	const holds = new Map<string, ReturnType<typeof Promise.withResolvers<void>>>();
	const signals = new Map<string, AbortSignal>();
	const queries: unknown[] = [];
	vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = input instanceof Request ? input.url : String(input);
		if (url.includes('/auth/me')) {
			return Response.json({
				email: discovery.username, user_id: Number(discovery.primaryAccounts[mail]),
				is_admin: false, has_mailbox: true, account_type: 'member'
			});
		}
		if (url.includes('/auth/logout')) {
			await holds.get('logout')?.promise;
			return new Response(null, { status: 204 });
		}
		if (url.includes('.well-known')) {
			const snapshot = discovery;
			await holds.get('discovery')?.promise;
			return Response.json(snapshot);
		}
		const calls = JSON.parse(String(init?.body)).methodCalls;
		const [[method, args, callId]] = calls;
		const account = args.accountId;
		const key = method === 'Mailbox/get' && args.properties ? 'anchor' : method;
		if (init?.signal) signals.set(key, init.signal);
		if (method === 'Email/query') queries.push(args);
		// Deliberately ignore cancellation and deliver the captured owner's data.
		await holds.get(key)?.promise;
		const rows: Record<string, object> = {
			'Mailbox/get': { list: [
				{ ...folders('foreign')[0], myRights: { mayCreateChild: true, maySubmit: false } },
				...folders(account)
			] },
			'Email/query': { ids: ['7'], total: 1, position: 0 },
			'Email/get': { list: [message('private-' + account)] },
			'Thread/get': { list: [{ id: '8', emailIds: ['7'] }] },
			'SearchSnippet/get': { list: [{ emailId: '7', subject: 'snippet-' + account }] },
			'ContactCard/query': { ids: ['7'], state: 's1', position: 0, total: 1 },
			'ContactCard/get': { list: [{ id: '7', email: 'contact-' + account + '@example.test' }] },
			'ContactCard/galSearch': { list: [{ id: '7', email: 'gal-' + account + '@example.test' }] }
		};
		if (!rows[method]) throw new Error('Unexpected call ' + method);
		const methodResponses = [[method, { accountId: account, ...rows[method] }, callId]];
		if (calls[1]?.[0] === 'Mailbox/query') {
			const ids = folders(account).map(row => row.id);
			methodResponses.push(['Mailbox/query', { accountId: account, ids, total: ids.length, position: 0 }, calls[1][2]]);
		}
		return Response.json({ methodResponses });
	}));
	return {
		queries, signals,
		async switchLogin() {
			discovery = signIn(42);
			expect(await checkAuth()).toBe(true);
		},
		hold(method: string) {
			const deferred = Promise.withResolvers<void>();
			holds.set(method, deferred);
			return (fail = false) => {
				holds.delete(method);
				if (fail) deferred.reject(new Error('stale response'));
				else deferred.resolve();
			};
		}
	};
}

afterEach(() => {
	endMailLogin();
	user.set(null);
	authenticated.set(false);
	vi.unstubAllGlobals();
});

describe('isolated mail sessions', () => {
	it('selects Inbox, Sent and Archive by the discovered owner despite identical names and reused message IDs', async () => {
		const api = server();
		for (const owner of ['31', '42']) {
			if (owner === '42') await api.switchLogin();
			await loadSession();
			const inbox = new InboxStore();
			await inbox.refreshMailboxes();
			expect(inbox.mailboxes).toEqual(folders(owner).map(folder => ({ ...folder, accountId: owner })));
			for (const folder of ['inbox', 'sent', 'archive'] as const) {
				inbox.view = folder;
				await inbox.loadEmails();
				expect(inbox.emails.map(row => row.subject)).toEqual(['private-' + owner]);
				expect(api.queries.at(-1)).toMatchObject({
					accountId: owner, filter: folder === 'archive'
						? { inArchive: true } : { inMailbox: owner + (folder === 'sent' ? '-Sent' : '-Inbox') }
				});
			}
			inbox.teardown();
		}
	});

	it.each(['switch', 'logout'])('revokes visible data before a slow %s and ignores delayed reads', async boundary => {
		const api = server();
		await loadSession();
		const inbox = new InboxStore();
		await inbox.refreshMailboxes();
		const editor = new ComposeStore();
		editor.fromEmail = alias;
		editor.bodyHtml = 'old draft';
		const id = composeStore.open({ body: editor.bodyHtml, from: alias })!;
		composeStore.minimize(id);
		sessionStorage.setItem(DRAFT_RECOVERY_STORAGE_KEY, 'old snapshot');
		recordSend('old@example.test');
		inbox.rawSearch = 'private';
		const resumes = ['Mailbox/get', 'Email/get', 'ContactCard/galSearch', 'ContactCard/get', 'discovery'].map(api.hold);
		const discovery = loadSession().catch(error => error);
		const reads = [inbox.refreshMailboxes(), inbox.loadEmails()];
		inbox.selectedEmail = message('old');
		inbox.threadEmails = [message('old')];
		reads.push(inbox.loadThread(inbox.selectedEmail));
		editor.onGalInput('to', 'old');
		await vi.waitFor(() => expect([...api.signals.keys()]).toEqual(expect.arrayContaining([
			'Mailbox/get', 'Email/get', 'Thread/get', 'ContactCard/galSearch', 'ContactCard/get'
		])));
		const signals = [...api.signals.values()];
		const finishLogout = api.hold('logout');
		const leaving = boundary === 'logout' ? logout() : await api.switchLogin();
		expect(signals.every(signal => signal.aborted)).toBe(true);
		expect(inbox.mailboxes).toEqual([]);
		expect(inbox.selectedEmail).toBeNull();
		expect(inbox.threadEmails).toEqual([]);
		expect(inbox.rawSearch).toBe('');
		expect(inbox.view).toBe('inbox');
		expect(editor.fromEmail).toBe('');
		expect(editor.bodyHtml).toBe('');
		expect(get(composeStore).sessions).toEqual([]);
		expect(composeStore.collectLiveSnapshots()).toEqual([]);
		expect(suggestRecipients('')).toEqual([]);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		if (boundary === 'logout') {
			expect(composeStore.open()).toBeNull();
		} else {
			composeStore.open({ from: 'new@example.test' });
			recordSend('new@example.test');
		}
		resumes.forEach(resume => resume());
		finishLogout();
		await Promise.all([...reads, leaving]);
		expect(await discovery).toBeInstanceOf(Error);
		expect(inbox.emails).toEqual([]);
		expect(inbox.threadEmails).toEqual([]);
		expect(inbox.mailboxes).toEqual([]);
		expect(editor.galResults).toEqual([]);
		expect(editor.personalResults).toEqual([]);
		expect(editor.cacheSuggestions).toEqual([]);
		expect(editor.galShow).toBe(false);
		expect(composeStore.collectLiveSnapshots().map(draft => draft.from)).toEqual(boundary === 'logout' ? [] : ['new@example.test']);
		expect(suggestRecipients('').map(row => row.email)).toEqual(boundary === 'logout' ? [] : ['new@example.test']);
		if (boundary === 'switch') expect(await getAccountId()).toBe('42');
	});

	it('keeps a late search highlight out of the new mailbox with the same message ID', async () => {
		const api = server();
		await loadSession();
		const inbox = new InboxStore();
		const release = api.hold('SearchSnippet/get');
		inbox.rawSearch = 'private';
		const old = inbox.loadEmails();
		await vi.waitFor(() => expect(api.signals.has('SearchSnippet/get')).toBe(true));
		inbox.accountOverride = '42';
		expect(api.signals.get('SearchSnippet/get')?.aborted).toBe(true);
		await inbox.refreshMailboxes();
		await inbox.loadEmails();
		release();
		await old;
		expect(inbox.emails).toEqual([message('private-42')]);
		expect(inbox.appliedSearch).toBe('');
		expect(inbox.mailboxes).toEqual(folders('42').map(folder => ({ ...folder, accountId: '42' })));
	});

	it('retires remote suggestions and pending personal lookups on an explicit From change', async () => {
		const api = server();
		await loadSession();
		const editor = new ComposeStore();
		const resume = api.hold('ContactCard/galSearch');
		editor.onGalInput('to', 'private');
		await vi.waitFor(() => expect(api.signals.has('ContactCard/get')).toBe(true));
		editor.switchSenderMailbox('42');
		expect(api.signals.get('ContactCard/galSearch')?.aborted).toBe(true);
		resume();
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(editor.galResults).toEqual([]);
		expect(editor.personalResults).toEqual([]);
		expect(editor.galShow).toBe(false);
	});

	it.each(['success', 'failure'])('drops a delayed folder %s and message body across A → B → A', async outcome => {
		const api = server();
		await loadSession();
		const inbox = new InboxStore();
		const release = api.hold('Email/get');
		const old = inbox.workspaceSignal;
		inbox.selectedEmail = message('original');
		const body = inbox.loadThread(inbox.selectedEmail);
		const releaseFolders = api.hold('Mailbox/get');
		const tree = inbox.refreshMailboxes();
		await vi.waitFor(() => expect(api.signals.has('Email/get')).toBe(true));
		inbox.accountOverride = '42';
		expect(old.aborted).toBe(true);
		expect(inbox.selectedEmail).toBeNull();
		inbox.accountOverride = null;
		inbox.selectedEmail = message('current');
		inbox.threadEmails = [message('current')];
		inbox.mailboxes = [{ id: 'new', name: 'Inbox' }];
		releaseFolders(outcome === 'failure');
		release();
		await Promise.all([body, tree]);
		expect(inbox.threadEmails.map(row => row.subject)).toEqual(['current']);
		expect(inbox.mailboxes.map(folder => folder.id)).toEqual(['new']);
		expect(inbox.accessRevoked).toBe(false);
	});

	it('separates mailbox and alias keys and recipient history across a sender switch', async () => {
		server();
		const keys = [
			mailIdentity('primary', '31', alias), mailIdentity('shared', '42', alias),
			mailIdentity('alias', '31', alias), mailIdentity('alias', '42', alias)
		];
		expect(new Set(keys.map(row => row.key)).size).toBe(4);
		recordSend('personal@example.test');
		recordSend('shared@example.test', undefined, undefined, '42');
		const editor = new ComposeStore();
		editor.mailboxes = folders('31');
		editor.refreshLocalSuggestions('');
		expect(editor.cacheSuggestions.map(row => row.email)).toEqual(['personal@example.test']);
		const old = editor.mailboxSignal;
		editor.switchSenderMailbox('42');
		expect(old.aborted).toBe(true);
		expect(editor.mailboxes).toEqual([]);
		expect(editor.cacheSuggestions).toEqual([]);
		editor.refreshLocalSuggestions('');
		expect(editor.cacheSuggestions.map(row => row.email)).toEqual(['shared@example.test']);
	});

	it('omits unresolved mailbox label segments without losing the identity kind', () => {
		expect(mailIdentity('primary', '', '').label).toBe('Primary mailbox');
		expect(mailIdentity('primary', '', alias).label).toBe('Primary mailbox · ' + alias);
		expect(mailIdentity('shared', '42', '').label).toBe('Shared mailbox · 42');
		expect(mailIdentity('shared', '42', alias).label).toBe('Shared mailbox · ID 42 · ' + alias);
	});

	it('keeps translated labels and placeholders in parity', () => {
		const keys = (bundle: Record<string, string>) => Object.keys(bundle).filter(k => k.startsWith('mail_scope.')).sort();
		expect(keys(en)).toHaveLength(10);
		for (const bundle of [zh, de]) {
			expect(keys(bundle)).toEqual(keys(en));
			for (const key of keys(en)) {
				expect(bundle[key].trim()).not.toBe('');
				expect(bundle[key].match(/\{\w+\}/g)?.sort()).toEqual(en[key].match(/\{\w+\}/g)?.sort());
			}
		}
	});
});
